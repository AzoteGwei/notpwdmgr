// SPDX-License-Identifier: BSD-3-Clause
// Offline verification of a Sigstore bundle, following the Sigstore client
// specification. Only what cosign writes for a signed file is accepted:
// message signatures over SHA-256 with an ECDSA P-256 key, and exactly one
// entry in a transparency log. Everything else fails, including fields that
// this code does not know.
//
// The clock of the machine is never used. An offline machine may be wrong by
// years, and the certificate lives for ten minutes: it is judged at the time
// that the log or the timestamp service signed.
#include "signature.hpp"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstring>
#include <ctime>
#include <exception>
#include <fstream>
#include <initializer_list>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <system_error>
#include <utility>
#include <vector>

#include <openssl/asn1.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/opensslv.h>
#include <openssl/ts.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <sqlite3.h>

namespace npw {
namespace {

using Reason = SignatureReason;
using Millis = std::int64_t;   // since 1970, UTC

constexpr std::size_t kMaxBundle = 1 << 20;   // real ones have 6 to 20 KB
constexpr std::size_t kMaxJsonPath = 300;     // real ones have less than 100
constexpr std::size_t kMaxProof = 64;         // a tree has less than 2^63 leaves
constexpr int kSecurityLevel = 2;             // 112 bits: no SHA-1, no short keys

struct Failure : std::runtime_error {
    Failure(Reason r, const std::string &what) : std::runtime_error(what), reason(r) {}
    Reason reason;
};
[[noreturn]] void fail(Reason r, const std::string &what) { throw Failure(r, what); }
void need(bool ok, Reason r, const std::string &what) {
    if (!ok) fail(r, what);
}

template <auto F> struct Free {
    template <class T> void operator()(T *p) const noexcept { F(p); }
};
template <class T, auto F> using Handle = std::unique_ptr<T, Free<F>>;
using Cert = Handle<X509, X509_free>;
using Key = Handle<EVP_PKEY, EVP_PKEY_free>;
using Digester = Handle<EVP_MD_CTX, EVP_MD_CTX_free>;
using Oid = Handle<ASN1_OBJECT, ASN1_OBJECT_free>;
using Store = Handle<X509_STORE, X509_STORE_free>;
using CertStack = Handle<STACK_OF(X509), [](STACK_OF(X509) *s) { sk_X509_pop_free(s, X509_free); }>;

// OpenSSL frees what it handed out through OPENSSL_free, which is a macro.
struct Buffer {
    Buffer() = default;
    ~Buffer() { OPENSSL_free(data); }
    Buffer(const Buffer &) = delete;
    Buffer &operator=(const Buffer &) = delete;
    Buffer(Buffer &&) = delete;
    Buffer &operator=(Buffer &&) = delete;
    std::string str(int size, Reason r) const {
        need(size > 0 && data, r, "cannot encode");
        return {reinterpret_cast<const char *>(data), static_cast<std::size_t>(size)};
    }
    unsigned char *data = nullptr;
};

const unsigned char *bytes(std::string_view s) { return reinterpret_cast<const unsigned char *>(s.data()); }
template <class Asn1> std::string text(const Asn1 *s) {
    return {reinterpret_cast<const char *>(ASN1_STRING_get0_data(s)), static_cast<std::size_t>(ASN1_STRING_length(s))};
}

std::string sha256(std::string_view s) {
    std::string out(EVP_MAX_MD_SIZE, '\0');
    unsigned n = 0;
    need(EVP_Digest(s.data(), s.size(), reinterpret_cast<unsigned char *>(out.data()), &n, EVP_sha256(), nullptr) == 1,
         Reason::Internal, "SHA-256 is not available");
    out.resize(n);
    return out;
}

std::string hex(std::string_view s) {
    constexpr std::string_view digits = "0123456789abcdef";
    std::string out;
    out.reserve(s.size() * 2);
    for (const char c : s) {
        const auto b = static_cast<unsigned char>(c);
        out += digits[b >> 4];
        out += digits[b & 15];
    }
    return out;
}

// RFC 4648 with padding. One value has one spelling: no white space, no other
// alphabet, no left-over bits. OpenSSL's decoder accepts all of these.
std::string unbase64(std::string_view in, Reason r, const std::string &what) {
    constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    need(in.size() % 4 == 0, r, what + ": bad base64 length");
    std::size_t pad = 0;
    while (pad < 2 && !in.empty() && in.back() == '=') { in.remove_suffix(1); ++pad; }
    std::string out;
    out.reserve(in.size() * 3 / 4 + 1);
    std::uint32_t acc = 0;
    int bits = 0;
    for (const char c : in) {
        const auto v = alphabet.find(c);
        need(v != std::string_view::npos, r, what + ": bad base64 character");
        acc = (acc << 6 | static_cast<std::uint32_t>(v)) & 0xffffff;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out += static_cast<char>(acc >> bits & 0xff);
        }
    }
    need((acc & ((1U << bits) - 1)) == 0, r, what + ": bad base64 padding");
    return out;
}

// A decimal number in its only canonical form.
std::uint64_t number(std::string_view s, Reason r, const std::string &what) {
    std::uint64_t v = 0;
    const auto [end, err] = std::from_chars(s.data(), s.data() + s.size(), v);
    need(!s.empty() && err == std::errc() && end == s.data() + s.size() && (s.size() == 1 || s[0] != '0') &&
             v <= static_cast<std::uint64_t>(INT64_MAX),
         r, what + ": bad number");
    return v;
}

// RFC 3339 as Sigstore writes it: "2022-12-31T23:59:59.999Z".
Millis date(const std::string &s) {
    const std::string what = "bad date " + s;
    const auto part = [&](std::size_t at, std::size_t n) {
        int v = 0;
        const auto [end, err] = std::from_chars(s.data() + at, s.data() + at + n, v);
        need(s[at] != '-' && err == std::errc() && end == s.data() + at + n, Reason::TrustedRoot, what);
        return v;
    };
    need(s.size() >= 20 && s[4] == '-' && s[7] == '-' && s[10] == 'T' && s[13] == ':' && s[16] == ':' && s.back() == 'Z',
         Reason::TrustedRoot, what);
    using namespace std::chrono;
    const year_month_day day{year(part(0, 4)), month(static_cast<unsigned>(part(5, 2))), std::chrono::day(static_cast<unsigned>(part(8, 2)))};
    const int h = part(11, 2), m = part(14, 2), sec = part(17, 2);
    need(day.ok() && h < 24 && m < 60 && sec < 60, Reason::TrustedRoot, what);
    int ms = 0;
    if (s.size() > 20) {
        need(s[19] == '.' && s.size() > 21, Reason::TrustedRoot, what);
        const auto fraction = s.substr(20, s.size() - 21);
        need(std::ranges::all_of(fraction, [](char c) { return c >= '0' && c <= '9'; }), Reason::TrustedRoot, what);
        std::string three = fraction.substr(0, 3);
        three.resize(3, '0');
        ms = std::stoi(three);
    }
    return duration_cast<milliseconds>(sys_days(day).time_since_epoch() + hours(h) + minutes(m) + seconds(sec)).count() + ms;
}

// A JSON document as a flat map: "$.a.b[0].c" -> value. SQLite is linked
// already, so its parser is used; the strictness is added here. A name that
// appears twice is refused, because two programs could read two values.
class Json {
public:
    Json(std::string_view text, Reason r, std::string what) : reason_(r), what_(std::move(what)) {
        need(!text.empty() && text.size() <= kMaxBundle && text.find('\0') == std::string_view::npos, r, what_ + ": not a JSON text");
        sqlite3 *raw = nullptr;
        const int opened = sqlite3_open_v2(":memory:", &raw, SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOMUTEX, nullptr);
        const Handle<sqlite3, sqlite3_close> db(raw);
        need(opened == SQLITE_OK, Reason::Internal, "cannot start the JSON parser");
        // json_tree also reads JSON5, json_valid accepts only RFC 8259.
        const auto valid = query(db.get(), "SELECT json_valid(?1)", text);
        need(sqlite3_step(valid.get()) == SQLITE_ROW && sqlite3_column_int(valid.get(), 0) == 1, r, what_ + ": not valid JSON");

        const auto rows = query(db.get(), "SELECT id, parent, key, type, atom FROM json_tree(?1)", text);
        std::map<sqlite3_int64, std::string> paths;
        int step = SQLITE_ROW;
        while ((step = sqlite3_step(rows.get())) == SQLITE_ROW) {
            std::string path = "$";
            if (sqlite3_column_type(rows.get(), 1) != SQLITE_NULL) {
                path = paths.at(sqlite3_column_int64(rows.get(), 1));
                const std::string key = column(rows.get(), 2);
                if (sqlite3_column_type(rows.get(), 2) == SQLITE_INTEGER) path += "[" + key + "]";
                else {
                    // Also refuses names with escapes, which SQLite does not decode everywhere.
                    need(!key.empty() && std::ranges::all_of(key, [](char c) {
                             return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
                         }), r, what_ + ": strange name in " + path);
                    path += "." + key;
                }
                // Every value below repeats it, so a long name would cost gigabytes.
                need(path.size() <= kMaxJsonPath, r, what_ + ": a name is too long");
            }
            paths[sqlite3_column_int64(rows.get(), 0)] = path;
            const bool added = nodes_.try_emplace(path, Node{column(rows.get(), 3), column(rows.get(), 4)}).second;
            need(added, r, what_ + ": " + path + " appears twice");
        }
        need(step == SQLITE_DONE && !nodes_.empty(), r, what_ + ": cannot read the JSON");
    }

    // In protobuf's JSON, null is the same as a field that is not there.
    bool has(const std::string &path) {
        const auto it = nodes_.find(path);
        if (it == nodes_.end()) return false;
        touch(path);
        return it->second.type != "null";
    }
    std::string str(const std::string &path) {
        const auto it = nodes_.find(path);
        need(it != nodes_.end() && it->second.type == "text" && !it->second.value.empty(), reason_, what_ + ": no text at " + path);
        touch(path);
        return it->second.value;
    }
    std::string base64(const std::string &path) { return unbase64(str(path), reason_, what_ + ": " + path); }
    // Protobuf writes 64-bit numbers as text, and leaves a zero out.
    std::uint64_t uint(const std::string &path) {
        return nodes_.contains(path) ? number(str(path), reason_, what_ + ": " + path) : 0;
    }
    std::size_t count(const std::string &path) {
        std::size_t n = 0;
        if (!nodes_.contains(path)) return 0;
        need(nodes_.at(path).type == "array", reason_, what_ + ": no list at " + path);
        touch(path);
        while (nodes_.contains(path + "[" + std::to_string(n) + "]")) ++n;
        return n;
    }
    // A field that nobody asked for may change the meaning of the others.
    void all_used() const {
        for (const auto &[path, node] : nodes_) need(node.used, reason_, what_ + ": unknown field " + path);
    }

private:
    struct Node {
        std::string type, value;
        bool used = false;
    };
    using Statement = Handle<sqlite3_stmt, sqlite3_finalize>;
    static Statement query(sqlite3 *db, const char *sql, std::string_view arg) {
        sqlite3_stmt *s = nullptr;
        const int prepared = sqlite3_prepare_v2(db, sql, -1, &s, nullptr);
        Statement out(s);
        need(prepared == SQLITE_OK && sqlite3_bind_text(s, 1, arg.data(), static_cast<int>(arg.size()), SQLITE_STATIC) == SQLITE_OK,
             Reason::Internal, "SQLite has no JSON functions");
        return out;
    }
    static std::string column(sqlite3_stmt *s, int i) {
        const auto *p = reinterpret_cast<const char *>(sqlite3_column_text(s, i));
        return p ? std::string(p, static_cast<std::size_t>(sqlite3_column_bytes(s, i))) : std::string();
    }
    void touch(std::string path) {
        for (;;) {
            nodes_.at(path).used = true;
            const auto cut = path.find_last_of(".[");
            if (cut == std::string::npos) return;
            path.resize(cut);
        }
    }
    Reason reason_;
    std::string what_;
    std::map<std::string, Node> nodes_;
};

// Both ends belong to the range. The start must be there.
struct Range {
    Millis start = 0;
    std::optional<Millis> end;
    static Range read(Json &j, const std::string &at) {
        Range r{date(j.str(at + ".start")), {}};
        if (j.has(at + ".end")) r.end = date(j.str(at + ".end"));
        return r;
    }
    bool contains(Millis t) const { return t >= start && (!end || t <= *end); }
};

Cert certificate(const std::string &der, Reason r) {
    const auto *p = bytes(der);
    Cert c(d2i_X509(nullptr, &p, static_cast<long>(der.size())));
    need(c && p == bytes(der) + der.size(), r, "not a certificate");
    return c;
}

// A signing key of a log, with the hash that goes with it.
struct LogKey {
    std::string id, host;
    const EVP_MD *md = nullptr;   // null for Ed25519, which has its own
    Key key;
    Range valid;

    bool signed_this(std::string_view data, std::string_view sig) const {
        const Digester c(EVP_MD_CTX_new());
        return c && EVP_DigestVerifyInit(c.get(), nullptr, md, nullptr, key.get()) == 1 &&
               EVP_DigestVerify(c.get(), bytes(sig), sig.size(), bytes(data), data.size()) == 1;
    }
    // The log with this ID. The other logs are not looked at: a key type that
    // is unknown here does not matter as long as it is not used.
    static LogKey find(Json &root, const std::string &list, const std::string &id, Reason unknown) {
        for (std::size_t i = 0; i < root.count(list); ++i) {
            const std::string at = list + "[" + std::to_string(i) + "]";
            if (root.base64(at + ".logId.keyId") != id) continue;
            LogKey k;
            k.id = id;
            k.host = root.str(at + ".baseUrl");
            if (const auto scheme = k.host.find("://"); scheme != std::string::npos) k.host.erase(0, scheme + 3);
            const std::string kind = root.str(at + ".publicKey.keyDetails");
            if (kind == "PKIX_ECDSA_P256_SHA_256") k.md = EVP_sha256();
            else if (kind == "PKIX_ECDSA_P384_SHA_384") k.md = EVP_sha384();
            else need(kind == "PKIX_ED25519", Reason::TrustedRoot, "unknown key type " + kind);
            need(root.str(at + ".hashAlgorithm") == "SHA2_256", Reason::TrustedRoot, "unknown tree hash");
            const std::string der = root.base64(at + ".publicKey.rawBytes");
            const auto *p = bytes(der);
            k.key.reset(d2i_PUBKEY(nullptr, &p, static_cast<long>(der.size())));
            need(k.key != nullptr, Reason::TrustedRoot, "bad log key");
            k.valid = Range::read(root, at + ".publicKey.validFor");
            return k;
        }
        fail(unknown, "unknown log " + hex(id));
    }
};

// A certificate authority or a timestamp authority of the trusted root. The
// last certificate is the root, the others lead to it.
struct Authority {
    Range valid;
    std::vector<Cert> chain;

    static std::vector<Authority> read(Json &root, const std::string &list) {
        std::vector<Authority> out;
        for (std::size_t i = 0; i < root.count(list); ++i) {
            const std::string at = list + "[" + std::to_string(i) + "]";
            Authority a{Range::read(root, at + ".validFor"), {}};
            for (std::size_t c = 0; c < root.count(at + ".certChain.certificates"); ++c)
                a.chain.push_back(certificate(root.base64(at + ".certChain.certificates[" + std::to_string(c) + "].rawBytes"), Reason::TrustedRoot));
            if (!a.chain.empty()) out.push_back(std::move(a));
        }
        return out;
    }
    // Trusts only the root, and judges everything at time t.
    Store store(Millis t) const {
        Store s(X509_STORE_new());
        need(s && X509_STORE_add_cert(s.get(), chain.back().get()) == 1, Reason::Internal, "cannot make a store");
        X509_VERIFY_PARAM *param = X509_STORE_get0_param(s.get());
        X509_VERIFY_PARAM_set_time(param, static_cast<std::time_t>(t / 1000));
        X509_VERIFY_PARAM_set_auth_level(param, kSecurityLevel);
        return s;
    }
    CertStack others() const {
        CertStack s(sk_X509_new_null());
        need(s != nullptr, Reason::Internal, "out of memory");
        for (const auto &c : std::span(chain).first(chain.size() - 1)) {
            need(X509_up_ref(c.get()) == 1, Reason::Internal, "cannot share a certificate");
            if (sk_X509_push(s.get(), c.get()) > 0) continue;
            X509_free(c.get());
            fail(Reason::Internal, "out of memory");
        }
        return s;
    }
};

// Who issued the certificate, judged at time t.
Cert issuer_at(X509 *leaf, const std::vector<Authority> &authorities, Millis t) {
    std::string why = "no certificate authority";
    for (const auto &a : authorities) {
        const Store store = a.store(t);
        const CertStack others = a.others();
        const Handle<X509_STORE_CTX, X509_STORE_CTX_free> ctx(X509_STORE_CTX_new());
        need(ctx && X509_STORE_CTX_init(ctx.get(), store.get(), leaf, others.get()) == 1, Reason::Internal, "cannot verify a chain");
        if (X509_verify_cert(ctx.get()) != 1) {
            why = X509_verify_cert_error_string(X509_STORE_CTX_get_error(ctx.get()));
            continue;
        }
        if (!a.valid.contains(t)) { why = "signed outside the time of this certificate authority"; continue; }
        STACK_OF(X509) *chain = X509_STORE_CTX_get0_chain(ctx.get());
        need(sk_X509_num(chain) > 1, Reason::Certificate, "the certificate signed itself");
        Cert issuer(X509_dup(sk_X509_value(chain, 1)));
        need(issuer != nullptr, Reason::Internal, "out of memory");
        return issuer;
    }
    fail(Reason::Certificate, why);
}

// The content of an extension, if it is there. RFC 5280 allows it only once.
std::optional<std::string> extension(X509 *c, const char *oid) {
    const Oid id(OBJ_txt2obj(oid, 1));
    need(id != nullptr, Reason::Internal, "bad object identifier");
    const int i = X509_get_ext_by_OBJ(c, id.get(), -1);
    if (i < 0) return {};
    need(X509_get_ext_by_OBJ(c, id.get(), i) < 0, Reason::Certificate, std::string("two extensions ") + oid);
    return text(X509_EXTENSION_get_data(X509_get_ext(c, i)));
}

void check_usage(X509 *leaf) {
    need(X509_check_ca(leaf) == 0, Reason::Certificate, "this is the certificate of an authority");
    need(X509_get_key_usage(leaf) == KU_DIGITAL_SIGNATURE, Reason::Certificate, "wrong key usage");
    const Handle<EXTENDED_KEY_USAGE, EXTENDED_KEY_USAGE_free> usage(
        static_cast<EXTENDED_KEY_USAGE *>(X509_get_ext_d2i(leaf, NID_ext_key_usage, nullptr, nullptr)));
    need(usage && sk_ASN1_OBJECT_num(usage.get()) == 1 && OBJ_obj2nid(sk_ASN1_OBJECT_value(usage.get(), 0)) == NID_code_sign,
         Reason::Certificate, "not a code signing certificate");
}

void check_identity(X509 *leaf, const std::string &identity) {
    const Handle<GENERAL_NAMES, GENERAL_NAMES_free> names(
        static_cast<GENERAL_NAMES *>(X509_get_ext_d2i(leaf, NID_subject_alt_name, nullptr, nullptr)));
    need(names && sk_GENERAL_NAME_num(names.get()) == 1, Reason::Identity, "not exactly one name in the certificate");
    const GENERAL_NAME *n = sk_GENERAL_NAME_value(names.get(), 0);
    int type = 0;
    const void *value = GENERAL_NAME_get0_value(n, &type);
    need(type == GEN_URI || type == GEN_EMAIL, Reason::Identity, "unknown kind of name");
    // Compares the whole length, so a zero byte inside cannot hide anything.
    const std::string name = text(static_cast<const ASN1_IA5STRING *>(value));
    need(!identity.empty() && name == identity, Reason::Identity, "signed by " + name);
}

// Fulcio writes the issuer twice: as a plain string (v1) and as DER (v2).
void check_issuer(X509 *leaf, const std::string &issuer) {
    const auto v1 = extension(leaf, "1.3.6.1.4.1.57264.1.1"), v2 = extension(leaf, "1.3.6.1.4.1.57264.1.8");
    need(!issuer.empty() && (v1 || v2), Reason::Issuer, "no issuer in the certificate");
    if (v1) need(*v1 == issuer, Reason::Issuer, "issuer is " + *v1);
    if (!v2) return;
    const auto *p = bytes(*v2);
    const Handle<ASN1_UTF8STRING, ASN1_UTF8STRING_free> s(d2i_ASN1_UTF8STRING(nullptr, &p, static_cast<long>(v2->size())));
    need(s && p == bytes(*v2) + v2->size(), Reason::Issuer, "bad issuer extension");
    need(text(s.get()) == issuer, Reason::Issuer, "issuer is " + text(s.get()));
}

// Big-endian fields of TLS structures.
class Reader {
public:
    explicit Reader(std::string_view s) : s_(s) {}
    std::string_view take(std::size_t n) {
        need(n <= s_.size(), Reason::CertificateLog, "the certificate timestamp is cut off");
        const auto out = s_.substr(0, n);
        s_.remove_prefix(n);
        return out;
    }
    std::uint64_t num(std::size_t n) {
        std::uint64_t v = 0;
        for (const char c : take(n)) v = v << 8 | static_cast<unsigned char>(c);
        return v;
    }
    std::string_view block() { return take(num(2)); }
    bool done() const { return s_.empty(); }

private:
    std::string_view s_;
};
std::string joined(std::initializer_list<std::string_view> parts) {
    std::string out;
    for (const auto part : parts) out += part;
    return out;
}
std::string big_endian(std::uint64_t v, unsigned n) {
    std::string out;
    while (n-- > 0) out += static_cast<char>(v >> (8 * n) & 0xff);
    return out;
}

// RFC 6962: the log signed the certificate as it was before these timestamps
// were put into it. Every timestamp has to come from a trusted log.
void check_certificate_log(X509 *leaf, X509 *issuer, Json &root) {
    constexpr const char *kOid = "1.3.6.1.4.1.11129.2.4.2";
    const std::string ext = extension(leaf, kOid).value_or("");
    need(!ext.empty(), Reason::CertificateLog, "no certificate timestamp");
    const auto *p = bytes(ext);
    const Handle<ASN1_OCTET_STRING, ASN1_OCTET_STRING_free> list(d2i_ASN1_OCTET_STRING(nullptr, &p, static_cast<long>(ext.size())));
    need(list && p == bytes(ext) + ext.size(), Reason::CertificateLog, "bad certificate timestamp");

    const Cert before(X509_dup(leaf));
    const Oid oid(OBJ_txt2obj(kOid, 1));
    need(before && oid, Reason::Internal, "out of memory");
    const Handle<X509_EXTENSION, X509_EXTENSION_free> removed(X509_delete_ext(before.get(), X509_get_ext_by_OBJ(before.get(), oid.get(), -1)));
    Buffer tbs, spki;
    const std::string body = tbs.str(i2d_re_X509_tbs(before.get(), &tbs.data), Reason::Internal);
    const std::string key_hash = sha256(spki.str(i2d_X509_PUBKEY(X509_get_X509_PUBKEY(issuer), &spki.data), Reason::Internal));

    const std::string raw = text(list.get());
    Reader outer(raw), all(outer.block());
    need(outer.done() && !all.done(), Reason::CertificateLog, "bad list of certificate timestamps");
    while (!all.done()) {
        Reader sct(all.block());
        need(sct.num(1) == 0, Reason::CertificateLog, "unknown version of a certificate timestamp");
        const auto log = LogKey::find(root, "$.ctlogs", std::string(sct.take(32)), Reason::CertificateLog);
        const std::uint64_t time = sct.num(8);
        const auto extensions = sct.block();
        const auto algorithm = sct.num(2);
        const auto sig = sct.block();
        need(sct.done() && algorithm == 0x0403 && log.md == EVP_sha256(), Reason::CertificateLog, "unknown signature algorithm of a certificate timestamp");
        const std::string data = joined({std::string(2, '\0'), big_endian(time, 8), big_endian(1, 2), key_hash,
                                         big_endian(body.size(), 3), body, big_endian(extensions.size(), 2), extensions});
        need(log.signed_this(data, sig), Reason::CertificateLog, "wrong signature of a certificate timestamp");
        need(time <= static_cast<std::uint64_t>(INT64_MAX) && log.valid.contains(static_cast<Millis>(time)),
             Reason::CertificateLog, "certificate timestamp outside the time of its log");
    }
}

// The time in an RFC 3161 token, after checking who made it and for what.
Millis timestamp(const std::string &der, const std::string &sig, const std::vector<Authority> &authorities) {
    const auto *p = bytes(der);
    const Handle<TS_RESP, TS_RESP_free> resp(d2i_TS_RESP(nullptr, &p, static_cast<long>(der.size())));
    need(resp && p == bytes(der) + der.size(), Reason::Timestamp, "not a timestamp");
    TS_TST_INFO *info = TS_RESP_get_tst_info(resp.get());
    need(info != nullptr, Reason::Timestamp, "empty timestamp");
    need(TS_TST_INFO_get_ext_by_critical(info, 1, -1) < 0, Reason::Timestamp, "unknown critical extension in the timestamp");

    TS_MSG_IMPRINT *imprint = TS_TST_INFO_get_msg_imprint(info);
    const ASN1_OBJECT *hash = nullptr;
    X509_ALGOR_get0(&hash, nullptr, nullptr, TS_MSG_IMPRINT_get_algo(imprint));
    need(OBJ_obj2nid(hash) == NID_sha256, Reason::Timestamp, "unknown hash in the timestamp");
    need(text(TS_MSG_IMPRINT_get_msg(imprint)) == sha256(sig), Reason::Timestamp, "the timestamp is for another signature");

    std::tm tm{};
    need(ASN1_TIME_to_tm(TS_TST_INFO_get_time(info), &tm) == 1, Reason::Timestamp, "bad time in the timestamp");
    const Millis t = static_cast<Millis>(timegm(&tm)) * 1000;

    std::string why = "no timestamp authority";
    for (const auto &a : authorities) {
        const Handle<TS_VERIFY_CTX, TS_VERIFY_CTX_free> ctx(TS_VERIFY_CTX_new());
        need(ctx != nullptr, Reason::Internal, "out of memory");
        TS_VERIFY_CTX_set_flags(ctx.get(), TS_VFY_VERSION | TS_VFY_SIGNATURE);
        // Both now belong to ctx.
#if OPENSSL_VERSION_NUMBER >= 0x30400000L
        TS_VERIFY_CTX_set0_store(ctx.get(), a.store(t).release());
        TS_VERIFY_CTX_set0_certs(ctx.get(), a.others().release());
#else
        TS_VERIFY_CTX_set_store(ctx.get(), a.store(t).release());
        TS_VERIFY_CTX_set_certs(ctx.get(), a.others().release());
#endif
        if (TS_RESP_verify_response(ctx.get(), resp.get()) != 1) {
            const char *e = ERR_reason_error_string(ERR_peek_last_error());
            why = std::string("the timestamp is not trusted: ") + (e ? e : "?");
            continue;
        }
        if (a.valid.contains(t)) return t;
        why = "timestamp outside the time of its authority";
    }
    fail(Reason::Timestamp, why);
}

// RFC 9162, 2.1.3.2: the root of the tree, from one leaf and its proof.
std::string tree_root(std::string hash, std::uint64_t index, std::uint64_t size, const std::vector<std::string> &path) {
    need(index < size, Reason::LogProof, "the entry is outside the tree");
    std::uint64_t fn = index, sn = size - 1;
    for (const auto &p : path) {
        need(sn != 0 && p.size() == 32, Reason::LogProof, "bad inclusion proof");
        if ((fn & 1) || fn == sn) {
            hash = sha256(joined({"\x01", p, hash}));
            while (!(fn & 1) && fn != 0) { fn >>= 1; sn >>= 1; }
        } else hash = sha256(joined({"\x01", hash, p}));
        fn >>= 1;
        sn >>= 1;
    }
    need(sn == 0, Reason::LogProof, "the inclusion proof is too short");
    return hash;
}

// C2SP signed note: "origin\nsize\nroot\n[more lines\n]\n" and then lines with
// "— name base64(4 bytes of the key ID, signature)". Signatures by others,
// such as witnesses, are ignored; the log's own must be there.
void check_checkpoint(const std::string &note, const LogKey &log, bool v1, std::uint64_t size, const std::string &root) {
    const auto bad = [](const char *what) { fail(Reason::LogProof, std::string("checkpoint: ") + what); };
    const auto split = note.find("\n\n");
    if (split == std::string::npos || !note.ends_with('\n')) bad("not a signed note");
    const std::string signed_part = note.substr(0, split + 1);
    std::vector<std::string> lines;
    for (std::size_t at = 0; at < signed_part.size();) {
        const auto end = signed_part.find('\n', at);
        lines.push_back(signed_part.substr(at, end - at));
        at = end + 1;
    }
    if (lines.size() < 3) bad("too short");
    // Rekor v1 adds the number of its tree to the name of the log.
    if (lines[0] != log.host && !(v1 && lines[0].starts_with(log.host + " - "))) bad("from another log");
    if (number(lines[1], Reason::LogProof, "checkpoint size") != size) bad("another tree size");
    if (unbase64(lines[2], Reason::LogProof, "checkpoint root") != root) bad("another root hash");

    const std::string start = "\u2014 " + log.host + " ";
    for (std::size_t at = split + 2; at < note.size();) {
        const auto end = note.find('\n', at);
        const std::string line = note.substr(at, end - at);
        at = end + 1;
        if (!line.starts_with("\u2014 ")) bad("strange signature line");
        if (!line.starts_with(start)) continue;
        const std::string sig = unbase64(line.substr(start.size()), Reason::LogProof, "checkpoint signature");
        if (sig.size() > 4 && log.id.starts_with(sig.substr(0, 4)) && log.signed_this(signed_part, std::string_view(sig).substr(4))) return;
    }
    bad("not signed by the log");
}

std::string from_pem(std::string_view pem) {
    constexpr std::string_view head = "-----BEGIN CERTIFICATE-----\n", tail = "-----END CERTIFICATE-----\n";
    need(pem.starts_with(head) && pem.ends_with(tail) && pem.size() > head.size() + tail.size(), Reason::LogEntry, "the log entry has no certificate");
    std::string b(pem.substr(head.size(), pem.size() - head.size() - tail.size()));
    std::erase(b, '\n');
    return unbase64(b, Reason::LogEntry, "certificate in the log entry");
}

// The entry must state exactly this digest, signature and certificate.
void check_entry(const std::string &body, bool v1, const std::string &digest, const std::string &sig, const std::string &cert) {
    Json e(body, Reason::LogEntry, "log entry");
    need(e.str("$.kind") == "hashedrekord" && e.str("$.apiVersion") == (v1 ? "0.0.1" : "0.0.2"), Reason::LogEntry, "another kind of log entry");
    std::string logged_digest, logged_sig, logged_cert;
    if (v1) {
        need(e.str("$.spec.data.hash.algorithm") == "sha256", Reason::LogEntry, "another hash in the log entry");
        logged_digest = e.str("$.spec.data.hash.value");
        logged_sig = e.base64("$.spec.signature.content");
        logged_cert = from_pem(e.base64("$.spec.signature.publicKey.content"));
    } else {
        const std::string at = "$.spec.hashedRekordV002";
        need(e.str(at + ".data.algorithm") == "SHA2_256" && e.str(at + ".signature.verifier.keyDetails") == "PKIX_ECDSA_P256_SHA_256",
             Reason::LogEntry, "another algorithm in the log entry");
        logged_digest = hex(e.base64(at + ".data.digest"));
        logged_sig = e.base64(at + ".signature.content");
        logged_cert = e.base64(at + ".signature.verifier.x509Certificate.rawBytes");
    }
    e.all_used();
    need(logged_digest == hex(digest), Reason::LogEntry, "the log entry is about another file");
    need(logged_sig == sig, Reason::LogEntry, "the log entry is about another signature");
    need(logged_cert == cert, Reason::LogEntry, "the log entry is about another certificate");
}

// Checks the log entry and returns the times that a trusted party signed.
std::vector<Millis> check_log(Json &b, Json &root, const std::string &digest, const std::string &sig, const std::string &cert) {
    const std::string material = "$.verificationMaterial", at = material + ".tlogEntries[0]", proof = at + ".inclusionProof";
    need(b.count(material + ".tlogEntries") == 1, Reason::LogEntry, "not exactly one log entry");
    const std::string version = b.str(at + ".kindVersion.version"), kind = b.str(at + ".kindVersion.kind");
    need(kind == "hashedrekord" && (version == "0.0.1" || version == "0.0.2"), Reason::UnsupportedFormat, "unknown log entry " + kind + " " + version);
    const bool v1 = version == "0.0.1";

    const std::string id = b.base64(at + ".logId.keyId"), body64 = b.str(at + ".canonicalizedBody");
    const auto log = LogKey::find(root, "$.tlogs", id, Reason::LogEntry);
    const std::string body = b.base64(at + ".canonicalizedBody");
    check_entry(body, v1, digest, sig, cert);

    need(b.has(proof), Reason::LogProof, "no inclusion proof");
    std::vector<std::string> path;
    const std::size_t steps = b.count(proof + ".hashes");
    need(steps <= kMaxProof, Reason::LogProof, "the inclusion proof is too long");
    for (std::size_t i = 0; i < steps; ++i) path.push_back(b.base64(proof + ".hashes[" + std::to_string(i) + "]"));
    const std::uint64_t index = b.uint(proof + ".logIndex"), size = b.uint(proof + ".treeSize"), global = b.uint(at + ".logIndex");
    const std::string top = tree_root(sha256(std::string(1, '\0') + body), index, size, path);
    need(top == b.base64(proof + ".rootHash"), Reason::LogProof, "wrong inclusion proof");
    need(b.has(proof + ".checkpoint"), Reason::LogProof, "no checkpoint");
    check_checkpoint(b.str(proof + ".checkpoint.envelope"), log, v1, size, top);

    std::vector<Millis> times;
    if (v1) {
        // The log's promise, over a canonical JSON text (RFC 8785) of these four.
        const std::uint64_t time = b.uint(at + ".integratedTime");
        need(b.has(at + ".inclusionPromise") && time > 0 && time <= INT64_MAX / 1000, Reason::LogProof, "no signed entry timestamp");
        const std::string set = R"({"body":")" + body64 + R"(","integratedTime":)" + std::to_string(time) + R"(,"logID":")" + hex(id) +
                                R"(","logIndex":)" + std::to_string(global) + "}";
        need(log.signed_this(set, b.base64(at + ".inclusionPromise.signedEntryTimestamp")), Reason::LogProof, "wrong signed entry timestamp");
        times.push_back(static_cast<Millis>(time) * 1000);
    } else {
        // Rekor v2 states no time, and a shard has only one numbering.
        need(!b.has(at + ".inclusionPromise") && b.uint(at + ".integratedTime") == 0, Reason::LogEntry, "this log does not sign a time");
        need(global == index, Reason::LogEntry, "two different positions in the log");
    }

    const std::string stamps = material + ".timestampVerificationData";
    if (b.has(stamps) && b.count(stamps + ".rfc3161Timestamps") > 0) {
        const auto authorities = Authority::read(root, "$.timestampAuthorities");
        for (std::size_t i = 0; i < b.count(stamps + ".rfc3161Timestamps"); ++i)
            times.push_back(timestamp(b.base64(stamps + ".rfc3161Timestamps[" + std::to_string(i) + "].signedTimestamp"), sig, authorities));
    }
    need(!times.empty(), Reason::Timestamp, "no trusted time");
    for (const Millis t : times) need(log.valid.contains(t), Reason::LogProof, "signed outside the time of this log");
    return times;
}

std::string leaf_certificate(Json &b, int version) {
    const std::string at = "$.verificationMaterial";
    need(!b.has(at + ".publicKey"), Reason::UnsupportedFormat, "signed with a plain key, not with an identity");
    if (version >= 3) return b.base64(at + ".certificate.rawBytes");
    // Older bundles have a chain. Only the trusted root says which other
    // certificates count, so the rest is read and not used.
    const std::string list = at + ".x509CertificateChain.certificates";
    for (std::size_t i = 1; i < b.count(list); ++i) {
        const Cert c = certificate(b.base64(list + "[" + std::to_string(i) + "].rawBytes"), Reason::Certificate);
        need(X509_self_signed(c.get(), 0) == 0, Reason::Certificate, "the bundle brings its own root certificate");
    }
    return b.base64(list + "[0].rawBytes");
}

std::int64_t check_bundle(const std::string &digest, std::string_view bundle_json, const std::string &identity,
                          const std::string &issuer, std::string_view trusted_root) {
    Json root(trusted_root, Reason::TrustedRoot, "trusted root"), b(bundle_json, Reason::BundleUnreadable, "bundle");
    const std::string root_type = root.str("$.mediaType"), type = b.str("$.mediaType");
    need(root_type == "application/vnd.dev.sigstore.trustedroot+json;version=0.1" ||
             root_type == "application/vnd.dev.sigstore.trustedroot.v0.2+json",
         Reason::TrustedRoot, "unknown trusted root " + root_type);
    const std::map<std::string, int, std::less<>> types{
        {"application/vnd.dev.sigstore.bundle+json;version=0.1", 1}, {"application/vnd.dev.sigstore.bundle+json;version=0.2", 2},
        {"application/vnd.dev.sigstore.bundle+json;version=0.3", 3}, {"application/vnd.dev.sigstore.bundle.v0.3+json", 3}};
    need(types.contains(type), Reason::UnsupportedFormat, "unknown bundle " + type);
    need(!b.has("$.dsseEnvelope"), Reason::UnsupportedFormat, "this is an attestation (DSSE), not a signature of a file");

    const std::string der = leaf_certificate(b, types.at(type));
    const Cert leaf = certificate(der, Reason::Certificate);
    const std::string sig = b.base64("$.messageSignature.signature");
    // Only a hint, but the most useful one: it tells a damaged file from a bad signature.
    if (b.has("$.messageSignature.messageDigest")) {
        const std::string algorithm = b.str("$.messageSignature.messageDigest.algorithm");
        need(algorithm == "SHA2_256", Reason::UnsupportedFormat, "unknown hash " + algorithm);
        need(b.base64("$.messageSignature.messageDigest.digest") == digest, Reason::Digest, "signed for another file");
    }
    EVP_PKEY *key = X509_get0_pubkey(leaf.get());
    std::array<char, 32> curve{};
    need(key && EVP_PKEY_is_a(key, "EC") == 1 && EVP_PKEY_get_group_name(key, curve.data(), curve.size(), nullptr) == 1 &&
             std::string_view(curve.data()) == "prime256v1",
         Reason::UnsupportedFormat, "the signing key is not ECDSA P-256");
    const Handle<EVP_PKEY_CTX, EVP_PKEY_CTX_free> ctx(EVP_PKEY_CTX_new(key, nullptr));
    need(ctx && EVP_PKEY_verify_init(ctx.get()) == 1 && EVP_PKEY_CTX_set_signature_md(ctx.get(), EVP_sha256()) == 1,
         Reason::Internal, "cannot verify ECDSA");
    need(EVP_PKEY_verify(ctx.get(), bytes(sig), sig.size(), bytes(digest), digest.size()) == 1, Reason::Signature, "wrong signature");

    const auto times = check_log(b, root, digest, sig, der);
    const auto authorities = Authority::read(root, "$.certificateAuthorities");
    Cert issuer_cert;
    for (const Millis t : times) issuer_cert = issuer_at(leaf.get(), authorities, t);
    check_usage(leaf.get());
    check_certificate_log(leaf.get(), issuer_cert.get(), root);
    check_identity(leaf.get(), identity);
    check_issuer(leaf.get(), issuer);
    b.all_used();
    return times.front() / 1000;
}

template <class F> SignatureResult guarded(const F &work) noexcept {
    SignatureResult out;
    out.state = SignatureState::Invalid;
    out.reason = Reason::Internal;
    try {
        // No configuration file: it could load other code. No atexit handler:
        // the program may end while a background thread is still in here.
        need(OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG | OPENSSL_INIT_NO_ATEXIT, nullptr) == 1, Reason::Internal, "cannot start libcrypto");
        ERR_clear_error();
        work(out);
        ERR_clear_error();
    } catch (const Failure &e) {
        ERR_clear_error();
        out.reason = e.reason;
        try { out.detail = e.what(); } catch (const std::exception &) { out.detail.clear(); }
    } catch (const std::exception &) {
        ERR_clear_error();
    }
    return out;
}

void check_into(SignatureResult &out, const std::string &digest, std::string_view bundle_json, const std::string &identity,
                const std::string &issuer, std::string_view trusted_root) {
    out.signed_at = check_bundle(digest, bundle_json, identity, issuer, trusted_root);
    out.identity = identity;
    out.reason = Reason::None;
    out.state = SignatureState::Valid;
}

std::string hash_file(const std::filesystem::path &file, const std::stop_token &stop) {
    std::ifstream f(file, std::ios::binary);
    need(f.is_open(), Reason::FileUnreadable, "cannot open " + file.string());
    const Digester c(EVP_MD_CTX_new());
    need(c && EVP_DigestInit_ex(c.get(), EVP_sha256(), nullptr) == 1, Reason::Internal, "SHA-256 is not available");
    std::vector<char> block(1 << 16);
    while (f.read(block.data(), static_cast<std::streamsize>(block.size())) || f.gcount() > 0) {
        need(!stop.stop_requested(), Reason::Internal, "stopped");
        need(EVP_DigestUpdate(c.get(), block.data(), static_cast<std::size_t>(f.gcount())) == 1, Reason::Internal, "cannot hash");
    }
    // A disc with a bad sector ends here, and not in a wrong digest.
    need(f.eof() && !f.bad(), Reason::FileUnreadable, "cannot read " + file.string());
    std::string out(32, '\0');
    need(EVP_DigestFinal_ex(c.get(), reinterpret_cast<unsigned char *>(out.data()), nullptr) == 1, Reason::Internal, "cannot hash");
    return out;
}

std::string read_bundle(const std::filesystem::path &file) {
    std::ifstream f(file, std::ios::binary);
    std::string out(kMaxBundle + 1, '\0');
    f.read(out.data(), static_cast<std::streamsize>(out.size()));
    need(f.eof() && !f.bad(), Reason::BundleUnreadable, "cannot read " + file.string());
    out.resize(static_cast<std::size_t>(f.gcount()));
    return out;
}

}  // namespace

SignatureResult verify_digest(const Sha256 &digest, std::string_view bundle_json, const std::string &identity,
                              const std::string &issuer, std::string_view trusted_root) noexcept {
    return guarded([&](SignatureResult &out) {
        check_into(out, std::string(digest.begin(), digest.end()), bundle_json, identity, issuer, trusted_root);
    });
}

SignatureResult verify_signature(const std::filesystem::path &file, const std::filesystem::path &bundle, const std::string &identity,
                                 const std::string &issuer, std::string_view trusted_root, const std::stop_token &stop) noexcept {
    return guarded([&](SignatureResult &out) {
        std::error_code err;
        if (std::filesystem::symlink_status(bundle, err).type() == std::filesystem::file_type::not_found) {
            out.state = SignatureState::Missing;
            out.reason = Reason::NoBundle;
            return;
        }
        const std::string json = read_bundle(bundle);
        check_into(out, hash_file(file, stop), json, identity, issuer, trusted_root);
    });
}

}  // namespace npw
