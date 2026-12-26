// SPDX-License-Identifier: BSD-3-Clause
// PROTOTYPE, not part of the program. Verifies a cosign v3 keyless signature
// (bundle v0.3) without any network, with only OpenSSL's libcrypto and SQLite's
// JSON functions. It shows that the check in GOALS.md M6 is feasible.
//
//   g++-14 -std=c++23 -O2 sigstore_verify.cpp -lcrypto -lsqlite3 -o sigstore_verify
//   ./sigstore_verify FILE BUNDLE TRUSTED_ROOT IDENTITY ISSUER
//
// Checked: digest, signature, certificate chain at signing time, identity,
// issuer, Rekor inclusion proof, Rekor checkpoint signature (ECDSA log), the
// signed entry timestamp, and that the log entry is about this signature.
// NOT checked yet: the SCT in the certificate (CT log), RFC 3161 timestamps,
// and Rekor v2 (Ed25519 checkpoints, no integrated time). See GOALS.md.
#include <algorithm>
#include <cstdint>
#include <format>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <sqlite3.h>
#include <stdexcept>
#include <string>
#include <vector>

template <auto F> struct Del { template <class T> void operator()(T *p) const { F(p); } };
using Cert = std::unique_ptr<X509, Del<X509_free>>;
using Key = std::unique_ptr<EVP_PKEY, Del<EVP_PKEY_free>>;

static void need(bool ok, const std::string &what) {
    if (!ok) throw std::runtime_error("FAILED: " + what);
    std::cout << "ok  " << what << "\n";
}
static std::string slurp(const std::string &p) {
    std::ifstream f(p, std::ios::binary);
    if (!f) throw std::runtime_error("cannot read " + p);
    return {std::istreambuf_iterator<char>(f), {}};
}
static std::string sha256(std::string_view s) {
    std::string out(32, '\0');
    SHA256(reinterpret_cast<const unsigned char *>(s.data()), s.size(), reinterpret_cast<unsigned char *>(out.data()));
    return out;
}
static std::string unbase64(std::string_view in) {
    std::string s(in), out(s.size() / 4 * 3 + 3, '\0');
    const int n = EVP_DecodeBlock(reinterpret_cast<unsigned char *>(out.data()), reinterpret_cast<const unsigned char *>(s.data()), static_cast<int>(s.size()));
    if (n < 0) throw std::runtime_error("bad base64");
    out.resize(static_cast<std::size_t>(n) - (s.ends_with("==") ? 2 : s.ends_with("=") ? 1 : 0));
    return out;
}
static std::string hex(std::string_view s) {
    std::string o;
    for (unsigned char c : s) o += std::format("{:02x}", c);
    return o;
}

class Json {
public:
    explicit Json(std::string text) : text_(std::move(text)) { sqlite3_open(":memory:", &db_); }
    ~Json() { sqlite3_close(db_); }
    Json(const Json &) = delete;
    std::string at(const std::string &path) const {
        sqlite3_stmt *s = nullptr;
        sqlite3_prepare_v2(db_, "SELECT json_extract(?1, ?2)", -1, &s, nullptr);
        sqlite3_bind_text(s, 1, text_.data(), static_cast<int>(text_.size()), SQLITE_STATIC);
        sqlite3_bind_text(s, 2, path.data(), static_cast<int>(path.size()), SQLITE_STATIC);
        std::string out;
        if (sqlite3_step(s) == SQLITE_ROW && sqlite3_column_text(s, 0)) out = reinterpret_cast<const char *>(sqlite3_column_text(s, 0));
        sqlite3_finalize(s);
        return out;
    }
    std::string must(const std::string &path) const {
        auto v = at(path);
        if (v.empty()) throw std::runtime_error("missing " + path);
        return v;
    }
private:
    std::string text_;
    sqlite3 *db_ = nullptr;
};

static Cert cert(const std::string &der) {
    auto *p = reinterpret_cast<const unsigned char *>(der.data());
    Cert c(d2i_X509(nullptr, &p, static_cast<long>(der.size())));
    if (!c) throw std::runtime_error("bad certificate");
    return c;
}
static bool verify(EVP_PKEY *key, std::string_view data, std::string_view sig) {
    std::unique_ptr<EVP_MD_CTX, Del<EVP_MD_CTX_free>> c(EVP_MD_CTX_new());
    return EVP_DigestVerifyInit(c.get(), nullptr, EVP_sha256(), nullptr, key) == 1 &&
           EVP_DigestVerify(c.get(), reinterpret_cast<const unsigned char *>(sig.data()), sig.size(),
                            reinterpret_cast<const unsigned char *>(data.data()), data.size()) == 1;
}
static std::string issuer_of(X509 *c) {
    std::unique_ptr<ASN1_OBJECT, Del<ASN1_OBJECT_free>> oid(OBJ_txt2obj("1.3.6.1.4.1.57264.1.8", 1));
    const int i = X509_get_ext_by_OBJ(c, oid.get(), -1);
    if (i < 0) return {};
    const ASN1_OCTET_STRING *v = X509_EXTENSION_get_data(X509_get_ext(c, i));   // a DER UTF8String
    auto *p = ASN1_STRING_get0_data(v);
    std::unique_ptr<ASN1_UTF8STRING, Del<ASN1_UTF8STRING_free>> s(d2i_ASN1_UTF8STRING(nullptr, &p, ASN1_STRING_length(v)));
    return s ? std::string(reinterpret_cast<const char *>(ASN1_STRING_get0_data(s.get())), static_cast<std::size_t>(ASN1_STRING_length(s.get()))) : "";
}
static std::vector<std::string> names_of(X509 *c) {
    std::vector<std::string> out;
    auto *all = static_cast<GENERAL_NAMES *>(X509_get_ext_d2i(c, NID_subject_alt_name, nullptr, nullptr));
    for (int i = 0; i < sk_GENERAL_NAME_num(all); ++i) {
        const GENERAL_NAME *n = sk_GENERAL_NAME_value(all, i);
        if (n->type != GEN_EMAIL && n->type != GEN_URI) continue;
        const ASN1_IA5STRING *s = n->d.ia5;
        out.emplace_back(reinterpret_cast<const char *>(ASN1_STRING_get0_data(s)), static_cast<std::size_t>(ASN1_STRING_length(s)));
    }
    GENERAL_NAMES_free(all);
    return out;
}

// RFC 6962 inclusion proof.
static std::string root_from_proof(std::string hash, std::uint64_t index, std::uint64_t size, const std::vector<std::string> &path) {
    std::uint64_t fn = index, sn = size - 1;
    for (const auto &p : path) {
        if (sn == 0) throw std::runtime_error("proof too long");
        if ((fn & 1) || fn == sn) {
            hash = sha256("\x01" + p + hash);
            while (!(fn & 1) && fn != 0) { fn >>= 1; sn >>= 1; }
        } else hash = sha256("\x01" + hash + p);
        fn >>= 1; sn >>= 1;
    }
    if (sn != 0) throw std::runtime_error("proof too short");
    return hash;
}

int main(int argc, char **argv) try {
    if (argc != 6) { std::cerr << "usage: FILE BUNDLE TRUSTED_ROOT IDENTITY ISSUER\n"; return 2; }
    const std::string file = slurp(argv[1]), identity = argv[4], issuer = argv[5];
    const Json bundle(slurp(argv[2])), root(slurp(argv[3]));
    need(bundle.must("$.mediaType") == "application/vnd.dev.sigstore.bundle.v0.3+json", "bundle format v0.3");

    const std::string sig = unbase64(bundle.must("$.messageSignature.signature"));
    const Cert leaf = cert(unbase64(bundle.must("$.verificationMaterial.certificate.rawBytes")));
    need(verify(X509_get0_pubkey(leaf.get()), file, sig), "signature over the file");
    need(std::ranges::contains(names_of(leaf.get()), identity), "identity " + identity);
    need(issuer_of(leaf.get()) == issuer, "issuer " + issuer);

    // The log entry.
    const std::string e = "$.verificationMaterial.tlogEntries[0]";
    const std::string body = unbase64(bundle.must(e + ".canonicalizedBody")), log_id = unbase64(bundle.must(e + ".logId.keyId"));
    Key rekor;
    for (int i = 0; !root.at(std::format("$.tlogs[{}].logId.keyId", i)).empty(); ++i)
        if (unbase64(root.at(std::format("$.tlogs[{}].logId.keyId", i))) == log_id) {
            const std::string der = unbase64(root.must(std::format("$.tlogs[{}].publicKey.rawBytes", i)));
            auto *p = reinterpret_cast<const unsigned char *>(der.data());
            rekor.reset(d2i_PUBKEY(nullptr, &p, static_cast<long>(der.size())));
        }
    need(rekor != nullptr, "log is in the trusted root");
    const std::string set = std::format(R"({{"body":"{}","integratedTime":{},"logID":"{}","logIndex":{}}})",
        bundle.must(e + ".canonicalizedBody"), bundle.must(e + ".integratedTime"), hex(log_id), bundle.must(e + ".logIndex"));
    need(verify(rekor.get(), set, unbase64(bundle.must(e + ".inclusionPromise.signedEntryTimestamp"))), "signed entry timestamp");

    std::vector<std::string> path;
    for (int i = 0;; ++i) {
        const auto h = bundle.at(std::format("{}.inclusionProof.hashes[{}]", e, i));
        if (h.empty()) break;
        path.push_back(unbase64(h));
    }
    const std::uint64_t size = std::stoull(bundle.must(e + ".inclusionProof.treeSize"));
    const std::string top = root_from_proof(sha256(std::string("\0", 1) + body), std::stoull(bundle.must(e + ".inclusionProof.logIndex")), size, path);
    need(top == unbase64(bundle.must(e + ".inclusionProof.rootHash")), std::format("inclusion proof ({} hashes, tree of {})", path.size(), size));

    // Checkpoint: "origin\nsize\nroot\n\n— name base64(4-byte key hint + signature)\n"
    const std::string cp = bundle.must(e + ".inclusionProof.checkpoint.envelope");
    const auto split = cp.find("\n\n");
    if (split == cp.npos) throw std::runtime_error("bad checkpoint");
    const std::string note = cp.substr(0, split + 1);
    const auto l1 = note.find('\n'), l2 = note.find('\n', l1 + 1), l3 = note.find('\n', l2 + 1);
    need(std::stoull(note.substr(l1 + 1, l2 - l1 - 1)) == size && unbase64(note.substr(l2 + 1, l3 - l2 - 1)) == top, "checkpoint states this tree");
    bool signed_by_log = false;
    for (auto p = cp.find("\u2014 ", split); p != cp.npos; p = cp.find("\u2014 ", p + 1)) {
        const auto end = cp.find('\n', p), space = cp.rfind(' ', end);
        const std::string s = unbase64(cp.substr(space + 1, end - space - 1));
        signed_by_log = signed_by_log || (s.size() > 4 && verify(rekor.get(), note, std::string_view(s).substr(4)));
    }
    need(signed_by_log, "checkpoint signature");

    const Json entry(body);
    need(entry.must("$.kind") == "hashedrekord" && entry.must("$.spec.data.hash.value") == hex(sha256(file)) &&
         unbase64(entry.must("$.spec.signature.content")) == sig, "log entry is about this file and signature");
    const std::string pem = unbase64(entry.must("$.spec.signature.publicKey.content"));
    std::unique_ptr<BIO, Del<BIO_free>> bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    const Cert logged(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr));
    need(logged && X509_cmp(logged.get(), leaf.get()) == 0, "log entry is about this certificate");

    // The certificate lives ten minutes; judge it at the time the log saw it.
    std::unique_ptr<X509_STORE, Del<X509_STORE_free>> store(X509_STORE_new());
    std::unique_ptr<STACK_OF(X509), Del<[](STACK_OF(X509) *s) { sk_X509_pop_free(s, X509_free); }>> mid(sk_X509_new_null());
    for (int a = 0; !root.at(std::format("$.certificateAuthorities[{}].uri", a)).empty(); ++a)
        for (int i = 0;; ++i) {
            const auto raw = root.at(std::format("$.certificateAuthorities[{}].certChain.certificates[{}].rawBytes", a, i));
            if (raw.empty()) break;
            Cert c = cert(unbase64(raw));
            if (X509_self_signed(c.get(), 0) == 1) X509_STORE_add_cert(store.get(), c.get());
            else sk_X509_push(mid.get(), c.release());
        }
    std::unique_ptr<X509_STORE_CTX, Del<X509_STORE_CTX_free>> ctx(X509_STORE_CTX_new());
    X509_STORE_CTX_init(ctx.get(), store.get(), leaf.get(), mid.get());
    X509_VERIFY_PARAM *param = X509_STORE_CTX_get0_param(ctx.get());
    X509_VERIFY_PARAM_set_time(param, std::stoll(bundle.must(e + ".integratedTime")));
    X509_VERIFY_PARAM_set_purpose(param, X509_PURPOSE_ANY);
    need(X509_verify_cert(ctx.get()) == 1, "certificate chain at signing time");
    need(X509_get_extended_key_usage(leaf.get()) == XKU_CODE_SIGN, "certificate is for code signing");
    std::cout << "VERIFIED (prototype: SCT not checked)\n";
} catch (const std::exception &e) {
    std::cerr << e.what() << "\n";
    return 1;
}
