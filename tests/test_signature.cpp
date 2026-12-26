// SPDX-License-Identifier: BSD-3-Clause
// The signature check, with real signatures and with every way to damage them.
#include "signature.hpp"
#include "signature_config.hpp"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <memory>
#include <random>
#include <sqlite3.h>
#include <string>
#include <sys/resource.h>
#include <unistd.h>
#include <vector>
using namespace npw;
namespace fs = std::filesystem;
using R = SignatureReason;
using S = SignatureState;

static int failed = 0, passed = 0;
#define CHECK(x) do { if (x) ++passed; else { ++failed; std::cerr << "FAIL " << __LINE__ << ": " #x "\n"; } } while (0)

static std::string slurp(const fs::path &p) {
    std::ifstream f(p, std::ios::binary);
    if (!f) { std::cerr << "cannot read " << p << "\n"; std::exit(2); }
    return {std::istreambuf_iterator<char>(f), {}};
}
static void write(const fs::path &p, const std::string &s) { std::ofstream(p, std::ios::binary) << s; }
static Sha256 digest(const std::string &hex) {
    Sha256 out{};
    for (std::size_t i = 0; i < out.size(); ++i) out[i] = static_cast<unsigned char>(std::stoi(hex.substr(i * 2, 2), nullptr, 16));
    return out;
}

// SQLite edits the JSON: rows("SELECT json_set(?1, ?2, ?3)", {json, path, value})
using Row = std::vector<std::string>;
static std::vector<Row> rows(const char *sql, const std::vector<std::string> &args) {
    static sqlite3 *db = [] { sqlite3 *d = nullptr; sqlite3_open(":memory:", &d); return d; }();
    sqlite3_stmt *s = nullptr;
    if (sqlite3_prepare_v2(db, sql, -1, &s, nullptr) != SQLITE_OK) { std::cerr << sqlite3_errmsg(db) << "\n"; std::exit(2); }
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-cstyle-cast,performance-no-int-to-ptr): how SQLITE_TRANSIENT is defined
    for (int i = 0; const auto &a : args) sqlite3_bind_text(s, ++i, a.data(), static_cast<int>(a.size()), SQLITE_TRANSIENT);
    std::vector<Row> out;
    int step = 0;
    while ((step = sqlite3_step(s)) == SQLITE_ROW) {
        Row &r = out.emplace_back();
        for (int i = 0; i < sqlite3_column_count(s); ++i) {
            const auto *t = reinterpret_cast<const char *>(sqlite3_column_text(s, i));
            r.emplace_back(t ? t : "");
        }
    }
    if (step != SQLITE_DONE) { std::cerr << sql << ": " << sqlite3_errmsg(db) << "\n"; std::exit(2); }
    sqlite3_finalize(s);
    return out;
}
static std::string get(const std::string &json, const std::string &path) { return rows("SELECT json_extract(?1, ?2)", {json, path})[0][0]; }
static std::string set(const std::string &json, const std::string &path, const std::string &v) { return rows("SELECT json_set(?1, ?2, ?3)", {json, path, v})[0][0]; }
static std::string put(const std::string &json, const std::string &path, const std::string &v) { return rows("SELECT json_set(?1, ?2, json(?3))", {json, path, v})[0][0]; }
static std::string drop(const std::string &json, const std::string &path) { return rows("SELECT json_remove(?1, ?2)", {json, path})[0][0]; }
static std::string replaced(std::string s, const std::string &from, const std::string &to) {
    const auto at = s.find(from);
    if (at == std::string::npos) { std::cerr << "nothing to replace: " << from << "\n"; std::exit(2); }
    return s.replace(at, from.size(), to);
}

static std::string decoded(const std::string &base64) {
    std::string out;
    unsigned acc = 0;
    int bits = 0;
    for (const char c : base64) {
        const auto v = std::string_view("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/").find(c);
        if (v == std::string_view::npos) break;
        acc = acc << 6 | static_cast<unsigned>(v);
        bits += 6;
        if (bits < 8) continue;
        bits -= 8;
        out += static_cast<char>(acc >> bits);
    }
    return out;
}

struct Signed {
    std::string name, bundle, identity, issuer, root;
    Sha256 sha;
    SignatureResult check(const std::string &b) const { return verify_digest(sha, b, identity, issuer, root); }
};
static bool is(const SignatureResult &r, R why) {
    if (r.state == S::Invalid && r.reason == why && r.identity.empty() && r.signed_at == 0) return true;
    std::cerr << "  got: " << static_cast<int>(r.state) << " " << reason_code(r.reason) << " " << r.detail << "\n";
    return false;
}
static bool valid(const SignatureResult &r) {
    if (r.state == S::Valid && r.reason == R::None && !r.identity.empty() && r.signed_at > 0) return true;
    std::cerr << "  got: " << reason_code(r.reason) << " " << r.detail << "\n";
    return false;
}

static const std::string kMaterial = "$.verificationMaterial", kEntry = kMaterial + ".tlogEntries[0]", kProof = kEntry + ".inclusionProof",
                         kStamp = kMaterial + ".timestampVerificationData.rfc3161Timestamps[0].signedTimestamp";

// Changes, removes and adds, one place at a time. Nothing may stay valid
// except what the caller lists: parts that are only hints or not needed.
static void tamper(const Signed &s, const std::vector<std::string> &optional) {
    int changed = 0, harmless = 0;
    // A copy of the authority's certificate in the timestamp is not used: the trusted root has its own.
    const std::string token = decoded(get(s.bundle, kStamp)), authority = decoded(get(s.root, "$.timestampAuthorities[0].certChain.certificates[0].rawBytes"));
    const std::size_t copy = token.find(authority), copy_end = copy == std::string::npos ? copy : copy + authority.size();
    const auto accepts = [&](const std::string &json) { return s.check(json).state != S::Invalid; };
    for (const Row &n : rows("SELECT fullkey, type, atom FROM json_tree(?1)", {s.bundle})) {
        const auto &[path, type, value] = std::tie(n[0], n[1], n[2]);
        if (path != "$" && accepts(drop(s.bundle, path)) != std::ranges::contains(optional, path)) {
            ++failed;
            std::cerr << "FAIL " << s.name << ": without " << path << "\n";
        }
        if (type == "object" && accepts(set(s.bundle, path + ".extra", "x"))) { ++failed; std::cerr << "FAIL " << s.name << ": extra field in " << path << "\n"; }
        if (type != "text") continue;
        for (const std::string other : {"", " ", "AAAA"}) if (accepts(set(s.bundle, path, other))) { ++failed; std::cerr << "FAIL " << path << " = '" << other << "'\n"; }
        for (std::size_t i = 0; i < value.size(); i += value.size() < 100 ? 1 : 17) {
            std::string v = value;
            v[i] = v[i] == 'A' ? 'B' : v[i] >= '0' && v[i] < '9' ? static_cast<char>(v[i] + 1) : 'A';
            ++changed;
            if (!accepts(set(s.bundle, path, v))) continue;
            // A few bytes of the envelope around a timestamp are signed by nobody.
            if (path == kStamp && i * 3 / 4 + 1 >= copy && i * 3 / 4 < copy_end) continue;
            if (path == kStamp) ++harmless;
            else { ++failed; std::cerr << "FAIL " << s.name << ": " << path << " changed at " << i << "\n"; }
        }
    }
    std::cout << s.name << ": " << changed << " changed characters, " << harmless << " harmless ones in the timestamp envelope\n";
    CHECK(changed > 500 && harmless < 10);
}

// Each kind of trusted key has a time. Outside of it, its signatures do not count.
static void windows(const Signed &s, const std::string &time, const std::string &before, const std::string &after, const std::vector<std::pair<std::string, R>> &keys) {
    for (const auto &key : keys) {
        const std::string &at = key.first;
        const R why = key.second;
        Signed w = s;
        const auto with = [&](const std::string &start, const std::string &end) {
            w.root = put(s.root, at + ".validFor", end.empty() ? R"({"start":")" + start + "\"}" : R"({"start":")" + start + R"(","end":")" + end + "\"}");
            return w.check(s.bundle);
        };
        CHECK(valid(with("2000-01-01T00:00:00Z", "")));
        CHECK(valid(with(before, after)));
        CHECK(is(with("2000-01-01T00:00:00Z", before), why));
        CHECK(is(with(after, ""), why));
        if (why != R::CertificateLog) CHECK(valid(with(time, time)));   // both ends belong to it
        w.root = drop(s.root, at + ".validFor.start");
        CHECK(is(w.check(s.bundle), R::TrustedRoot));
        CHECK(is(with("2000-02-30T00:00:00Z", ""), R::TrustedRoot));
        CHECK(is(with("yesterday", ""), R::TrustedRoot));
    }
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    const fs::path data = argv[1];
    const std::string beacon = NPW_SIGNING_IDENTITY, github = NPW_SIGNING_ISSUER, prod(kTrustedRoot);
    const Sha256 a_sha = digest("a0cfc71271d6e278e57cd332ff957c3f7043fdda354c4cbb190a30d56efa01bf");
    const std::string cosign = "keyless@projectsigstore.iam.gserviceaccount.com", google = "https://accounts.google.com";
    const Signed bin{"cosign", slurp(data / "cosign-linux-amd64.sigstore.json"), cosign, google, prod,
                     digest("51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe")};
    const Signed sums{"cosign checksums", slurp(data / "cosign_checksums.txt.sigstore.json"), cosign, google, prod,
                      digest("a993a0ba9c9b2a0dbf20eef97d5a1cd29b969e606c9ba6488ba568025b553a61")};
    const Signed v1{"v0.1", slurp(data / "a-v0.1.sigstore.json"), beacon, github, prod, a_sha};
    const Signed v3{"v0.3", slurp(data / "a-v0.3.sigstore.json"), beacon, github, prod, a_sha};
    const Signed rekor2{"rekor2", slurp(data / "a-rekor2.sigstore.json"), beacon, github, slurp(data / "staging_root.json"), a_sha};

    // As they are
    for (const Signed *s : {&bin, &sums, &v1, &v3, &rekor2}) CHECK(valid(s->check(s->bundle)));
    CHECK(bin.check(bin.bundle).identity == cosign && bin.check(bin.bundle).signed_at == 1797527706);
    CHECK(rekor2.check(rekor2.bundle).signed_at == 1749729740);   // from the timestamp service
    CHECK(valid(v1.check(set(v1.bundle, "$.mediaType", "application/vnd.dev.sigstore.bundle+json;version=0.2"))));
    CHECK(valid(v3.check(set(v3.bundle, "$.mediaType", "application/vnd.dev.sigstore.bundle.v0.3+json"))));

    // Who
    for (const std::string who : {"", "*", "keyless@projectsigstore.iam.gserviceaccount.co", "Keyless@projectsigstore.iam.gserviceaccount.com",
                                  "keyless@projectsigstore.iam.gserviceaccount.com ", "someone@example.org"})
        CHECK(is(verify_digest(bin.sha, bin.bundle, who, google, prod), R::Identity));
    for (const std::string issuer : {"", "https://accounts.google.com/", "http://accounts.google.com", "https://token.actions.githubusercontent.com"})
        CHECK(is(verify_digest(bin.sha, bin.bundle, cosign, issuer, prod), R::Issuer));
    CHECK(is(verify_digest(v3.sha, v3.bundle, beacon + "x", github, prod), R::Identity));
    CHECK(is(verify_digest(v3.sha, v3.bundle, replaced(beacon, "refs/heads/main", "refs/tags/v1"), github, prod), R::Identity));

    // Other bytes, also when the hint in the bundle is changed to match
    Sha256 other = bin.sha;
    other[31] ^= 1;
    CHECK(is(verify_digest(other, bin.bundle, cosign, google, prod), R::Digest));
    CHECK(is(verify_digest(other, drop(bin.bundle, "$.messageSignature.messageDigest"), cosign, google, prod), R::Signature));
    CHECK(is(sums.check(bin.bundle), R::Digest));

    // Parts of another, equally real signature of the same signer
    const auto from = [&](const std::string &path) { return put(bin.bundle, path, rows("SELECT ?1 -> ?2", {sums.bundle, path})[0][0]); };
    CHECK(is(bin.check(from("$.messageSignature")), R::Digest));
    CHECK(is(bin.check(set(bin.bundle, "$.messageSignature.signature", get(sums.bundle, "$.messageSignature.signature"))), R::Signature));
    CHECK(is(bin.check(from(kMaterial + ".certificate")), R::Signature));
    CHECK(is(bin.check(from(kMaterial + ".tlogEntries")), R::LogEntry));
    CHECK(is(bin.check(from(kEntry + ".inclusionProof")), R::LogProof));
    CHECK(is(bin.check(from(kEntry + ".inclusionPromise")), R::LogProof));
    CHECK(is(bin.check(from(kProof + ".checkpoint")), R::LogProof));
    CHECK(is(bin.check(from(kMaterial + ".timestampVerificationData")), R::Timestamp));

    // Proofs taken away or doubled
    CHECK(is(bin.check(drop(bin.bundle, kProof)), R::LogProof));
    CHECK(is(bin.check(drop(bin.bundle, kProof + ".checkpoint")), R::LogProof));
    CHECK(is(bin.check(drop(bin.bundle, kProof + ".hashes")), R::LogProof));
    CHECK(is(bin.check(drop(bin.bundle, kEntry + ".inclusionPromise")), R::LogProof));
    CHECK(is(bin.check(drop(bin.bundle, kMaterial + ".tlogEntries")), R::LogEntry));
    CHECK(is(bin.check(put(bin.bundle, kMaterial + ".tlogEntries", "[]")), R::LogEntry));
    CHECK(is(bin.check(put(bin.bundle, kMaterial + ".tlogEntries[1]", rows("SELECT ?1 -> ?2", {bin.bundle, kEntry})[0][0])), R::LogEntry));
    CHECK(is(rekor2.check(drop(rekor2.bundle, kMaterial + ".timestampVerificationData")), R::Timestamp));
    CHECK(is(rekor2.check(put(rekor2.bundle, kMaterial + ".timestampVerificationData", "{}")), R::Timestamp));
    CHECK(valid(bin.check(put(bin.bundle, kMaterial + ".timestampVerificationData", "{}"))));   // Rekor v1 signs a time
    CHECK(is(rekor2.check(set(rekor2.bundle, kEntry + ".integratedTime", "1749729740")), R::LogEntry));
    CHECK(is(rekor2.check(set(rekor2.bundle, kEntry + ".logIndex", "736")), R::LogEntry));

    // Another trusted log than the one that signed
    const std::string first = get(rekor2.root, "$.tlogs[0].logId.keyId"), second = get(rekor2.root, "$.tlogs[1].logId.keyId");
    const std::string used = get(rekor2.bundle, kEntry + ".logId.keyId");
    CHECK(used == first || used == second);
    CHECK(is(rekor2.check(set(rekor2.bundle, kEntry + ".logId.keyId", used == first ? second : first)), R::LogProof));
    CHECK(is(bin.check(set(bin.bundle, kEntry + ".logId.keyId", first)), R::LogEntry));

    // Another trust root
    CHECK(is(verify_digest(rekor2.sha, rekor2.bundle, beacon, github, prod), R::LogEntry));
    for (const std::string list : {"$.tlogs", "$.certificateAuthorities", "$.ctlogs", "$.timestampAuthorities"}) {
        const R why = list == "$.tlogs" ? R::LogEntry : list == "$.ctlogs" ? R::CertificateLog : list == "$.timestampAuthorities" ? R::Timestamp : R::Certificate;
        for (const Signed *s : {&bin, &rekor2}) {
            Signed w = *s;
            w.root = put(s->root, list, "[]");
            CHECK(is(w.check(w.bundle), why));
            w.root = put(s->root, list, rows("SELECT ?1 -> ?2", {s == &bin ? rekor2.root : prod, list})[0][0]);
            CHECK(is(w.check(w.bundle), why));
        }
    }
    for (const std::string root : {"", "{}", "null", "[]"}) CHECK(is(verify_digest(bin.sha, bin.bundle, cosign, google, root), R::TrustedRoot));
    CHECK(is(verify_digest(bin.sha, bin.bundle, cosign, google, set(prod, "$.mediaType", "application/vnd.dev.sigstore.trustedroot+json;version=9")), R::TrustedRoot));

    // Times. bin: 2026-12-17T17:15:06Z, rekor2: 2025-06-12T12:02:20Z
    windows(bin, "2026-12-17T17:15:06Z", "2026-12-17T17:00:00Z", "2026-12-17T17:30:00.5Z",
            {{"$.tlogs[0].publicKey", R::LogProof}, {"$.certificateAuthorities[1]", R::Certificate}, {"$.ctlogs[1].publicKey", R::CertificateLog}, {"$.timestampAuthorities[0]", R::Timestamp}});
    windows(rekor2, "2025-06-12T12:02:20Z", "2025-06-12T12:00:00Z", "2025-06-12T12:10:00Z",
            {{used == first ? "$.tlogs[0].publicKey" : "$.tlogs[1].publicKey", R::LogProof}, {"$.certificateAuthorities[0]", R::Certificate}, {"$.timestampAuthorities[0]", R::Timestamp}});

    // Formats this program does not know
    for (const std::string type : {"application/vnd.dev.sigstore.bundle.v0.4+json", "application/vnd.dev.sigstore.bundle+json;version=0.10", "application/json"})
        CHECK(is(v3.check(set(v3.bundle, "$.mediaType", type)), R::UnsupportedFormat));
    CHECK(is(v3.check(put(drop(v3.bundle, "$.messageSignature"), "$.dsseEnvelope", R"({"payload":"e30=","payloadType":"x","signatures":[{"sig":"AAAA"}]})")), R::UnsupportedFormat));
    CHECK(is(v3.check(put(drop(v3.bundle, kMaterial + ".certificate"), kMaterial + ".publicKey", R"({"hint":"x"})")), R::UnsupportedFormat));
    CHECK(is(v3.check(set(v3.bundle, "$.messageSignature.messageDigest.algorithm", "SHA2_512")), R::UnsupportedFormat));
    CHECK(is(v3.check(set(v3.bundle, kEntry + ".kindVersion.version", "0.0.3")), R::UnsupportedFormat));
    CHECK(is(v3.check(set(v3.bundle, kEntry + ".kindVersion.version", "0.0.2")), R::LogEntry));
    CHECK(v3.check(set(v3.bundle, "$.mediaType", "application/vnd.dev.sigstore.bundle+json;version=0.1")).state == S::Invalid);   // certificate in the wrong place
    CHECK(v1.check(set(v1.bundle, "$.mediaType", "application/vnd.dev.sigstore.bundle.v0.3+json")).state == S::Invalid);
    // An intermediate certificate in an old bundle is not used, a root is refused.
    const auto with_ca = [&](const char *path) {
        return v1.check(put(v1.bundle, kMaterial + ".x509CertificateChain.certificates[1]", R"({"rawBytes":")" + get(prod, path) + "\"}"));
    };
    CHECK(valid(with_ca("$.certificateAuthorities[1].certChain.certificates[0].rawBytes")));
    CHECK(is(with_ca("$.certificateAuthorities[1].certChain.certificates[1].rawBytes"), R::Certificate));

    // JSON that two programs could read in two ways
    const std::string type = R"("application/vnd.dev.sigstore.bundle.v0.3+json")", minified = rows("SELECT json(?1)", {bin.bundle})[0][0];
    CHECK(valid(bin.check(minified)));
    for (const std::string &bad : {std::string(), std::string("{"), minified + "x", minified + minified, minified.substr(0, minified.size() - 1),
                                   replaced(minified, "{", R"({"mediaType":)" + type + ","), replaced(minified, "{", R"({"\u006dediaType":)" + type + ","),
                                   replaced(minified, "{", "{/* */"), replaced(minified, R"("mediaType")", "mediaType"), replaced(minified, "}", ",}"),
                                   minified + std::string(1, '\0'), minified + std::string(1, '\0') + "x", minified + std::string(2 << 20, ' '),
                                   std::string(5000, '['), std::string("\xff\xfe{}")})
        CHECK(is(bin.check(bad), R::BundleUnreadable));
    // Numbers have one form
    const std::string size = get(bin.bundle, kProof + ".treeSize");
    for (const std::string &n : {"0" + size, "+" + size, "-" + size, " " + size, size + " ", size + ".0", std::string("0x10"), std::string("99999999999999999999")})
        CHECK(is(bin.check(set(bin.bundle, kProof + ".treeSize", n)), R::BundleUnreadable));
    CHECK(is(bin.check(put(bin.bundle, kProof + ".treeSize", size)), R::BundleUnreadable));
    // and so has base64
    const std::string sig = get(bin.bundle, "$.messageSignature.signature");
    for (const std::string &b : {sig + "\n", sig + "====", sig.substr(0, sig.size() - 1), "\n" + sig, replaced(sig, sig.substr(0, 1), "-")})
        CHECK(is(bin.check(set(bin.bundle, "$.messageSignature.signature", b)), R::BundleUnreadable));

    // Every field
    const std::string hint = "$.messageSignature.messageDigest", stamps = kMaterial + ".timestampVerificationData";
    tamper(bin, {hint, stamps, stamps + ".rfc3161Timestamps", stamps + ".rfc3161Timestamps[0]"});
    tamper(v3, {hint});
    tamper(rekor2, {hint});

    // Random damage to the text and to what is inside base64: no crash, and never valid
    std::mt19937 rng(20261226);
    const std::string token = get(rekor2.bundle, kStamp), leaf = get(rekor2.bundle, kMaterial + ".certificate.rawBytes");
    const std::string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (int i = 0; i < 400; ++i) {
        std::string t = minified;
        for (int n = 0; n < 1 + i % 4; ++n) {
            const std::size_t at = rng() % (t.find("rfc3161Timestamps") - 1);   // the envelope of the timestamp has unsigned bytes
            t[at] = static_cast<char>(t[at] ^ (1 + rng() % 255));
        }
        if (bin.check(t).state != S::Invalid && t != minified) { ++failed; std::cerr << "FAIL random damage " << i << "\n"; }
        std::string k = token, l = leaf;
        k[rng() % (k.size() - 4)] = alphabet[rng() % 64];
        k.erase(rng() % 8 ? 0 : rng() % (k.size() / 4) * 4, rng() % 8 ? 0 : 4);
        l[rng() % (l.size() - 4)] = alphabet[rng() % 64];
        const auto r = rekor2.check(set(rekor2.bundle, kStamp, k));
        if (r.state == S::Valid && r.signed_at != 1749729740) { ++failed; std::cerr << "FAIL another time\n"; }
        if (l != leaf && rekor2.check(set(rekor2.bundle, kMaterial + ".certificate.rawBytes", l)).state != S::Invalid) { ++failed; std::cerr << "FAIL another certificate\n"; }
    }

    // Files, and the check of the program itself: this test is built for the signer of a.txt
    std::string dir = (fs::temp_directory_path() / "npwsig.XXXXXX").string();
    if (!mkdtemp(dir.data())) return 2;
    const fs::path file = fs::path(dir) / "a.txt", bundle = file.string() + ".sigstore.json";
    const std::string content = slurp(data / "a.txt");
    const auto files = [&] { return verify_signature(file, bundle, beacon, github, prod); };
    const auto missing = [](const SignatureResult &r, R why) { return r.state == S::Missing && r.reason == why && r.identity.empty(); };
    unsetenv("APPIMAGE");
    CHECK(missing(check_self(), R::NotAppImage));
    setenv("APPIMAGE", "", 1);
    CHECK(missing(check_self(), R::NotAppImage));
    setenv("APPIMAGE", file.c_str(), 1);
    write(file, content);
    CHECK(missing(files(), R::NoBundle) && missing(check_self(), R::NoBundle));
    write(bundle, v3.bundle);
    CHECK(valid(files()) && valid(check_self()) && check_self().identity == beacon);
    std::string damaged = content;
    damaged[damaged.size() / 2] ^= 1;
    for (const std::string &bytes : {damaged, content + "\n", content.substr(1), std::string()}) {
        write(file, bytes);
        CHECK(is(files(), R::Digest) && is(check_self(), R::Digest));
    }
    write(file, content);
    write(bundle, bin.bundle);
    CHECK(is(check_self(), R::Digest));
    write(bundle, "");
    CHECK(is(check_self(), R::BundleUnreadable));
    fs::remove(bundle);
    fs::create_directory(bundle);
    CHECK(is(check_self(), R::BundleUnreadable));
    fs::remove(bundle);
    fs::create_symlink("nowhere", bundle);
    CHECK(is(check_self(), R::BundleUnreadable));   // it is there, and it is broken
    fs::remove(bundle);
    write(bundle, v3.bundle);
    fs::remove(file);
    CHECK(is(check_self(), R::FileUnreadable));
    fs::create_directory(file);
    CHECK(is(check_self(), R::FileUnreadable));
    fs::remove_all(dir);

    // A small bundle must not ask for gigabytes: each value repeats the names above it.
    std::string numbers = "1";
    for (int i = 0; i < 2000; ++i) numbers += ",1";
    const auto peak = [] { rusage use{}; getrusage(RUSAGE_SELF, &use); return use.ru_maxrss / 1024; };   // MB
    const auto before = peak();
    CHECK(is(verify_digest({}, "{\"" + std::string(200000, 'a') + "\":[" + numbers + "]}", "i", "i", kTrustedRoot), R::BundleUnreadable));
    CHECK(peak() - before < 100);

    std::cout << passed << " passed, " << failed << " failed\n";
    return failed != 0;
}
