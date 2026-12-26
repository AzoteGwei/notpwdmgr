// SPDX-License-Identifier: BSD-3-Clause
#include "otp.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <charconv>
#include <cstring>
#include <optional>
#include <utility>

namespace npw {
namespace {

// ---- SHA-1 and SHA-2, FIPS 180-4 ----
// Written here because a cryptographic library would be a new dependency for
// three hash functions. The hashed data and everything derived from it stay in
// the hasher object, which wipes itself.

// The first 64 bits of the fractional parts of the cube roots of the first 80
// primes, and of the square roots of the first 8. SHA-256 uses their upper halves.
constexpr std::array<std::uint64_t, 80> kRoots3{
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
};
constexpr std::array<std::uint64_t, 8> kRoots2{
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
};

template <class W> W load(const unsigned char *p) {
    W w = 0;
    for (std::size_t i = 0; i < sizeof(W); ++i) w = static_cast<W>(w << 8) | p[i];
    return w;
}

template <class W> void store(char *p, W w) {
    for (std::size_t i = sizeof(W); i-- > 0; w >>= 8) p[i] = static_cast<char>(w & 0xff);
}

struct Sha1 {
    using Word = std::uint32_t;
    static constexpr std::size_t kBlock = 64, kDigest = 20;
    std::array<Word, 5> h{0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0};
    std::array<Word, 5> s{};
    std::array<Word, 80> w{};

    void block(const unsigned char *p) {
        for (std::size_t i = 0; i < 16; ++i) w[i] = load<Word>(p + 4 * i);
        for (std::size_t i = 16; i < 80; ++i) w[i] = std::rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        s = h;
        auto &[a, b, c, d, e] = s;
        for (std::size_t i = 0; i < 80; ++i) {
            const Word f = i < 20   ? ((b & c) | (~b & d)) + 0x5a827999
                           : i < 40 ? (b ^ c ^ d) + 0x6ed9eba1
                           : i < 60 ? ((b & c) | (b & d) | (c & d)) + 0x8f1bbcdc
                                    : (b ^ c ^ d) + 0xca62c1d6;
            const Word t = std::rotl(a, 5) + f + e + w[i];
            e = d; d = c; c = std::rotl(b, 30); b = a; a = t;
        }
        for (std::size_t i = 0; i < h.size(); ++i) h[i] += s[i];
    }
};

// Rotations in the order of FIPS 180-4, 4.1.2 and 4.1.3: Σ0, Σ1, σ0, σ1. The
// last number of each σ is a shift.
struct Sha256Numbers {
    static constexpr std::size_t kRounds = 64;
    static constexpr std::array<int, 12> kTurn{2, 13, 22, 6, 11, 25, 7, 18, 3, 17, 19, 10};
};
struct Sha512Numbers {
    static constexpr std::size_t kRounds = 80;
    static constexpr std::array<int, 12> kTurn{28, 34, 39, 14, 18, 41, 1, 8, 7, 19, 61, 6};
};

template <class W, class N> struct Sha2 {
    using Word = W;
    static constexpr std::size_t kBlock = 16 * sizeof(W), kDigest = 8 * sizeof(W);
    std::array<W, 8> h{};
    std::array<W, 8> s{};
    std::array<W, N::kRounds> w{};

    static constexpr W top(std::uint64_t v) { return static_cast<W>(v >> (64 - 8 * sizeof(W))); }
    template <std::size_t I> static W big(W x) {
        return std::rotr(x, N::kTurn[I]) ^ std::rotr(x, N::kTurn[I + 1]) ^ std::rotr(x, N::kTurn[I + 2]);
    }
    template <std::size_t I> static W small(W x) {
        return std::rotr(x, N::kTurn[I]) ^ std::rotr(x, N::kTurn[I + 1]) ^ (x >> N::kTurn[I + 2]);
    }

    Sha2() { std::transform(kRoots2.begin(), kRoots2.end(), h.begin(), top); }
    void block(const unsigned char *p) {
        for (std::size_t i = 0; i < 16; ++i) w[i] = load<W>(p + sizeof(W) * i);
        for (std::size_t i = 16; i < w.size(); ++i) w[i] = small<9>(w[i - 2]) + w[i - 7] + small<6>(w[i - 15]) + w[i - 16];
        s = h;
        auto &[a, b, c, d, e, f, g, k] = s;
        for (std::size_t i = 0; i < w.size(); ++i) {
            const W t1 = k + big<3>(e) + ((e & f) ^ (~e & g)) + top(kRoots3[i]) + w[i];
            const W t2 = big<0>(a) + ((a & b) ^ (a & c) ^ (b & c));
            k = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
        }
        for (std::size_t i = 0; i < h.size(); ++i) h[i] += s[i];
    }
};
using Sha256 = Sha2<std::uint32_t, Sha256Numbers>;
using Sha512 = Sha2<std::uint64_t, Sha512Numbers>;

template <class H> class Hasher {
public:
    Hasher() = default;
    ~Hasher() { secure_zero(this, sizeof *this); }
    Hasher(const Hasher &) = delete;
    Hasher &operator=(const Hasher &) = delete;
    Hasher(Hasher &&) = delete;
    Hasher &operator=(Hasher &&) = delete;

    void add(std::string_view text) {
        total_ += text.size();
        while (!text.empty()) {
            const std::size_t n = std::min(text.size(), buffer_.size() - used_);
            std::memcpy(buffer_.data() + used_, text.data(), n);
            text.remove_prefix(n);
            used_ += n;
            if (used_ == buffer_.size()) flush();
        }
    }
    Secret finish() {
        // SHA-512 has 16 bytes for the length. The upper 8 stay zero: no
        // message in memory needs them.
        constexpr std::size_t kLength = 2 * sizeof(typename H::Word);
        const std::uint64_t bits = total_ * 8;
        buffer_[used_++] = 0x80;
        if (used_ > buffer_.size() - kLength) {
            std::fill(buffer_.begin() + static_cast<std::ptrdiff_t>(used_), buffer_.end(), 0);
            flush();
        }
        std::fill(buffer_.begin() + static_cast<std::ptrdiff_t>(used_), buffer_.end(), 0);
        store(reinterpret_cast<char *>(buffer_.data() + buffer_.size() - sizeof bits), bits);
        flush();
        Secret out(H::kDigest);
        for (std::size_t i = 0; i < core_.h.size(); ++i) store(out.data() + i * sizeof(typename H::Word), core_.h[i]);
        return out;
    }

private:
    void flush() { core_.block(buffer_.data()); used_ = 0; }
    H core_;
    std::array<unsigned char, H::kBlock> buffer_{};
    std::size_t used_ = 0;
    std::uint64_t total_ = 0;
};

template <class H> Secret hash_of(std::string_view message) {
    Hasher<H> h;
    h.add(message);
    return h.finish();
}

template <class H> Secret hmac_of(std::string_view key, std::string_view message) {
    Secret pad = key.size() > H::kBlock ? hash_of<H>(key) : Secret(key);
    pad.resize(H::kBlock);
    const auto flip = [&](char with) { for (std::size_t i = 0; i < pad.size(); ++i) pad.data()[i] = static_cast<char>(pad.data()[i] ^ with); };
    flip(0x36);
    Hasher<H> inner;
    inner.add(pad.view());
    inner.add(message);
    const Secret first = inner.finish();
    flip(0x36 ^ 0x5c);
    Hasher<H> outer;
    outer.add(pad.view());
    outer.add(first.view());
    return outer.finish();
}

// ---- text ----

char lower(char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; }

bool same(std::string_view a, std::string_view b) {
    return std::equal(a.begin(), a.end(), b.begin(), b.end(), [](char x, char y) { return lower(x) == lower(y); });
}

std::string_view trim(std::string_view s) {
    const auto a = s.find_first_not_of(" \t\r\n");
    return a == std::string_view::npos ? std::string_view() : s.substr(a, s.find_last_not_of(" \t\r\n") - a + 1);
}

// The part before the first `c`, which is removed from `s` together with `c`.
std::string_view cut(std::string_view &s, char c) {
    const auto at = std::min(s.find(c), s.size());
    const auto first = s.substr(0, at);
    s.remove_prefix(std::min(at + 1, s.size()));
    return first;
}

int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    c = lower(c);
    return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

// '+' stays '+'. Web forms use it for a space, but in an otpauth address it may
// as well be a digit of a Base64 secret; to_uri() writes %2B, which is clear.
Secret unescape(std::string_view s) {
    Secret out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] != '%') { out.push_back(s[i]); continue; }
        const bool whole = i + 2 < s.size();
        const int hi = whole ? hex_value(s[i + 1]) : -1;
        const int lo = whole ? hex_value(s[i + 2]) : -1;
        if (hi < 0 || lo < 0) throw OtpError(OtpProblem::BadText);
        out.push_back(static_cast<char>(hi * 16 + lo));
        i += 2;
    }
    return out;
}

void put_escaped(Secret &out, char c) {
    static constexpr std::string_view kHex = "0123456789ABCDEF";
    const auto b = static_cast<unsigned char>(c);
    out.push_back('%');
    out.push_back(kHex[b >> 4]);
    out.push_back(kHex[b & 15]);
}

void escape(Secret &out, std::string_view s) {
    for (const char c : s) {
        const char l = lower(c);
        if ((l >= 'a' && l <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~') out.push_back(c);
        else put_escaped(out, c);
    }
}

// UTF-8 without control characters: these names go into labels and node names.
bool readable(std::string_view s) {
    for (std::size_t i = 0; i < s.size();) {
        const auto c = static_cast<unsigned char>(s[i]);
        const std::size_t n = c < 0x80 ? 1 : (c & 0xe0) == 0xc0 ? 2 : (c & 0xf0) == 0xe0 ? 3 : (c & 0xf8) == 0xf0 ? 4 : 0;
        if (n == 0 || i + n > s.size()) return false;
        char32_t v = n == 1 ? c : c & (0x7fU >> n);
        for (std::size_t k = 1; k < n; ++k) {
            const auto next = static_cast<unsigned char>(s[i + k]);
            if ((next & 0xc0) != 0x80) return false;
            v = v << 6 | (next & 0x3fU);
        }
        static constexpr std::array<char32_t, 5> kSmallest{0, 0, 0x80, 0x800, 0x10000};
        if (v < kSmallest[n] || v > 0x10ffff || (v >= 0xd800 && v < 0xe000)) return false;
        if (v < 0x20 || (v >= 0x7f && v < 0xa0)) return false;
        i += n;
    }
    return true;
}

std::string name_from(std::string_view raw) {
    const Secret s = unescape(raw);
    const std::string_view t = trim(s.view());
    if (!readable(t)) throw OtpError(OtpProblem::BadText);
    return std::string(t);
}

std::uint64_t number(std::string_view raw, std::uint64_t least, std::uint64_t most, OtpProblem otherwise) {
    const Secret s = unescape(raw);
    const std::string_view t = s.view();
    std::uint64_t v = 0;
    const auto [end, error] = std::from_chars(t.data(), t.data() + t.size(), v);
    if (t.empty() || error != std::errc() || end != t.data() + t.size() || v < least || v > most) throw OtpError(otherwise);
    return v;
}

OtpHash algorithm(std::string_view raw) {
    const Secret s = unescape(raw);
    std::string_view t = s.view();
    if (t.size() > 4 && same(t.substr(0, 4), "hmac")) t.remove_prefix(4);
    for (auto [name, hash] : {std::pair{"sha1", OtpHash::Sha1}, {"sha-1", OtpHash::Sha1},
                              {"sha256", OtpHash::Sha256}, {"sha-256", OtpHash::Sha256},
                              {"sha512", OtpHash::Sha512}, {"sha-512", OtpHash::Sha512}})
        if (same(t, name)) return hash;
    throw OtpError(OtpProblem::BadAlgorithm);
}

constexpr std::string_view kBase32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
constexpr std::string_view kSteam = "23456789BCDFGHJKMNPQRTVWXY";
constexpr int kSteamPeriod = 30;
constexpr int kSteamDigits = 5;
constexpr std::size_t kSteamKeyBytes = 20;

int base32_value(char c) {
    c = lower(c);
    if (c >= 'a' && c <= 'z') return c - 'a';
    return c >= '2' && c <= '7' ? c - '2' + 26 : -1;
}

int base64_value(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+' || c == '-') return 62;
    return c == '/' || c == '_' ? 63 : -1;
}

// Skips the characters in `gaps`. Padding may be missing, but where it is there
// it must be the right amount. Nothing when the text is not in this encoding.
std::optional<Secret> decode(std::string_view s, unsigned bits, int (*value)(char), std::string_view gaps) {
    Secret out;
    out.reserve(s.size());
    const std::size_t group = bits == 5 ? 8 : 4;
    std::uint32_t hold = 0;
    unsigned have = 0;
    std::size_t digits = 0, padding = 0;
    for (const char c : s) {
        if (gaps.find(c) != std::string_view::npos) continue;
        if (c == '=') { ++padding; continue; }
        const int v = value(c);
        if (v < 0 || padding) return std::nullopt;
        ++digits;
        hold = (hold << bits | static_cast<unsigned>(v)) & 0xffff;
        have += bits;
        if (have >= 8) { have -= 8; out.push_back(static_cast<char>(hold >> have & 0xff)); }
    }
    // A whole digit left over means that some are missing.
    secure_zero(&hold, sizeof hold);
    if (have >= bits || (padding && (padding >= group || (digits + padding) % group))) return std::nullopt;
    return out;
}

} // namespace

Secret sha(OtpHash h, std::string_view message) {
    switch (h) {
    case OtpHash::Sha256: return hash_of<Sha256>(message);
    case OtpHash::Sha512: return hash_of<Sha512>(message);
    case OtpHash::Sha1: break;
    }
    return hash_of<Sha1>(message);
}

Secret hmac(OtpHash h, std::string_view key, std::string_view message) {
    switch (h) {
    case OtpHash::Sha256: return hmac_of<Sha256>(key, message);
    case OtpHash::Sha512: return hmac_of<Sha512>(key, message);
    case OtpHash::Sha1: break;
    }
    return hmac_of<Sha1>(key, message);
}

// ---- reading ----

void Otp::read_key(std::string_view text) {
    auto key = decode(text, 5, base32_value, " \t\r\n-");
    // Only for Steam, whose files hold Base64. Elsewhere a Base32 secret that
    // lost a digit would quietly become a different, valid key. Where a text can
    // be read both ways, the length of Steam's keys decides.
    if (steam_ && (!key || key->size() != kSteamKeyBytes)) {
        auto other = decode(text, 6, base64_value, " \t\r\n");
        if (other && (!key || other->size() == kSteamKeyBytes)) key = std::move(other);
    }
    if (!key) throw OtpError(OtpProblem::BadSecret);
    if (key->empty()) throw OtpError(OtpProblem::NoSecret);
    key_ = std::move(*key);
    check_length();
}

// Escapes and Base32 are longer than what was read. The stored form has to be
// readable again, also when the counter has grown.
void Otp::check_length() const {
    std::size_t length = to_uri().size();
    if (type_ == Type::Hotp) length += std::to_string(kMaxCounter).size() - std::to_string(counter_).size();
    if (length > kMaxText) throw OtpError(OtpProblem::TooLong);
}

// "Issuer:account". The colon may be escaped, but one that is not decides.
void Otp::read_label(std::string_view raw) {
    if (raw.find(':') != std::string_view::npos) {
        issuer_ = name_from(cut(raw, ':'));
        account_ = name_from(raw);
        return;
    }
    account_ = name_from(raw);
    if (const auto at = account_.find(':'); at != std::string::npos) {
        issuer_ = trim(std::string_view(account_).substr(0, at));
        account_ = trim(std::string_view(account_).substr(at + 1));
    }
}

void Otp::read_query(std::string_view query, bool steam_host) {
    struct Known { std::string_view name; std::optional<std::string_view> value; };
    std::array<Known, 6> known{{{"secret", {}}, {"issuer", {}}, {"algorithm", {}}, {"digits", {}}, {"encoder", {}},
                                {type_ == Type::Hotp ? "counter" : "period", {}}}};
    while (!query.empty()) {
        const std::string_view part = cut(query, '&');
        if (part.empty()) continue;
        std::string_view value = part;
        const Secret name = unescape(cut(value, '='));
        const auto k = std::find_if(known.begin(), known.end(), [&](const Known &x) { return same(x.name, name.view()); });
        if (k != known.end()) {
            if (k->value) throw OtpError(OtpProblem::Repeated);
            k->value = value;
            continue;
        }
        (void)unescape(value);           // refuses a broken escape
        extra_.push_back('&');
        for (const char c : part) {
            if (c > ' ' && c < 0x7f) extra_.push_back(c);
            else put_escaped(extra_, c);
        }
    }
    const auto &[secret, issuer, algo, digits, encoder, step] = known;

    if (encoder.value && !same(*encoder.value, "steam")) throw OtpError(OtpProblem::BadType);
    steam_ = steam_host || encoder.value;
    if (steam_ && type_ != Type::Totp) throw OtpError(OtpProblem::BadType);

    if (algo.value) hash_ = algorithm(*algo.value);
    if (digits.value) digits_ = static_cast<int>(number(*digits.value, steam_ ? kSteamDigits : 6, 8, OtpProblem::BadDigits));
    if (type_ == Type::Hotp) {
        if (!step.value) throw OtpError(OtpProblem::BadCounter);
        counter_ = number(*step.value, 0, kMaxCounter, OtpProblem::BadCounter);
    } else if (step.value) {
        period_ = static_cast<int>(number(*step.value, 1, kMaxPeriod, OtpProblem::BadPeriod));
    }
    if (steam_) {
        if (hash_ != OtpHash::Sha1) throw OtpError(OtpProblem::BadAlgorithm);
        if (period_ != kSteamPeriod) throw OtpError(OtpProblem::BadPeriod);
        digits_ = kSteamDigits;          // exporters write 5, 6 or nothing here
    }

    if (issuer.value) {
        std::string named = name_from(*issuer.value);
        if (!named.empty()) {
            // Two different names: the parameter wins, and the other one stays visible.
            if (!issuer_.empty() && issuer_ != named) account_ = issuer_ + ":" + account_;
            issuer_ = std::move(named);
        }
    }

    if (!secret.value) throw OtpError(OtpProblem::NoSecret);
    read_key(unescape(*secret.value).view());
}

Otp Otp::parse(std::string_view text) {
    if (text.size() > kMaxText) throw OtpError(OtpProblem::TooLong);
    text = trim(text);
    constexpr std::string_view kScheme = "otpauth://", kSteamScheme = "steam://";
    if (same(text.substr(0, kSteamScheme.size()), kSteamScheme)) {
        text.remove_prefix(kSteamScheme.size());
        return from_secret(unescape(text).view(), true);
    }
    if (!same(text.substr(0, kScheme.size()), kScheme)) throw OtpError(OtpProblem::NotOtp);
    text.remove_prefix(kScheme.size());

    std::string_view place = cut(text, '?');
    const std::string_view type = cut(place, '/');
    Otp o;
    if (same(type, "hotp")) o.type_ = Type::Hotp;
    else if (!same(type, "totp") && !same(type, "steam")) throw OtpError(OtpProblem::BadType);
    o.read_label(place);
    o.read_query(text, same(type, "steam"));
    return o;
}

Otp Otp::from_secret(std::string_view text, bool steam) {
    if (text.size() > kMaxText) throw OtpError(OtpProblem::TooLong);
    Otp o;
    if (steam) {
        o.steam_ = true;
        o.digits_ = kSteamDigits;
        o.period_ = kSteamPeriod;
        o.issuer_ = "Steam";
    }
    o.read_key(text);
    return o;
}

// ---- changing ----

Otp::Fields Otp::fields() const { return {type_, steam_, hash_, digits_, period_, counter_, issuer_, account_}; }

void Otp::change(const Fields &f) {
    if (f.steam && f.type != Type::Totp) throw OtpError(OtpProblem::BadType);
    if (!f.steam && (f.digits < 6 || f.digits > 8)) throw OtpError(OtpProblem::BadDigits);
    if (!f.steam && (f.period < 1 || f.period > kMaxPeriod)) throw OtpError(OtpProblem::BadPeriod);
    if (f.counter > kMaxCounter) throw OtpError(OtpProblem::BadCounter);
    for (const std::string &name : {f.issuer, f.account})
        if (!readable(name)) throw OtpError(OtpProblem::BadText);
    Fields next = f;
    next.issuer = trim(f.issuer);
    next.account = trim(f.account);
    if (f.steam) { next.hash = OtpHash::Sha1; next.digits = kSteamDigits; next.period = kSteamPeriod; }
    const auto put = [this](Fields g) {
        type_ = g.type; steam_ = g.steam; hash_ = g.hash; digits_ = g.digits; period_ = g.period; counter_ = g.counter;
        issuer_ = std::move(g.issuer); account_ = std::move(g.account);
    };
    Fields before = fields();
    put(std::move(next));
    try { check_length(); }
    catch (...) { put(std::move(before)); throw; }
    // The other type did not use this one. Now it would be there twice.
    drop_extra(type_ == Type::Hotp ? "counter" : "period");
}

void Otp::keep_extras_of(const Otp &other) {
    Secret before = std::exchange(extra_, other.extra_.clone());
    drop_extra(type_ == Type::Hotp ? "counter" : "period");
    try { check_length(); }
    catch (...) { extra_ = std::move(before); throw; }
}

void Otp::drop_extra(std::string_view name) {
    Secret kept;
    std::string_view rest = extra_.view();
    while (!rest.empty()) {
        const std::string_view part = cut(rest, '&');
        std::string_view value = part;
        if (part.empty() || same(unescape(cut(value, '=')).view(), name)) continue;
        kept.push_back('&');
        kept.append(part);
    }
    extra_ = std::move(kept);
}

// ---- writing ----

Secret Otp::key_text() const {
    Secret out;
    out.reserve(key_.size() * 8 / 5 + 1);
    std::uint32_t hold = 0;
    unsigned have = 0;
    for (const char c : key_.view()) {
        hold = (hold << 8 | static_cast<unsigned char>(c)) & 0xfff;
        for (have += 8; have >= 5; have -= 5) out.push_back(kBase32[hold >> (have - 5) & 31]);
    }
    if (have) out.push_back(kBase32[hold << (5 - have) & 31]);
    secure_zero(&hold, sizeof hold);
    return out;
}

Secret Otp::to_uri() const {
    Secret out(type_ == Type::Hotp ? "otpauth://hotp/" : "otpauth://totp/");
    escape(out, issuer_);
    // An account with a colon would be read as "Issuer:account" without this one.
    if (!issuer_.empty() || account_.find(':') != std::string::npos) out.push_back(':');
    escape(out, account_);
    out.append("?secret=");
    out.append(key_text().view());
    if (!issuer_.empty()) { out.append("&issuer="); escape(out, issuer_); }
    out.append(hash_ == OtpHash::Sha1 ? "&algorithm=SHA1" : hash_ == OtpHash::Sha256 ? "&algorithm=SHA256" : "&algorithm=SHA512");
    out.append("&digits=" + std::to_string(digits_));
    if (type_ == Type::Hotp) out.append("&counter=" + std::to_string(counter_));
    else out.append("&period=" + std::to_string(period_));
    if (steam_) out.append("&encoder=steam");
    out.append(extra_.view());
    return out;
}

// ---- codes ----

Secret Otp::hotp(std::uint64_t counter) const {
    std::array<char, 8> message{};
    store(message.data(), counter);
    const Secret mac = hmac(hash_, key_.view(), {message.data(), message.size()});
    const auto *m = reinterpret_cast<const unsigned char *>(mac.data());
    std::uint32_t v = load<std::uint32_t>(m + (m[mac.size() - 1] & 15)) & 0x7fffffff;
    Secret code(static_cast<std::size_t>(digits_));
    const auto n = static_cast<std::uint32_t>(steam_ ? kSteam.size() : 10);
    for (std::size_t i = 0; i < code.size(); ++i, v /= n)       // the low digit comes out first
        code.data()[steam_ ? i : code.size() - 1 - i] = steam_ ? kSteam[v % n] : static_cast<char>('0' + v % n);
    return code;
}

Secret Otp::code_at(std::int64_t unix_time) const {
    if (type_ != Type::Totp) throw OtpError(OtpProblem::NotTimeBased);
    if (unix_time < 0) throw OtpError(OtpProblem::BadTime);
    return hotp(static_cast<std::uint64_t>(unix_time / period_));
}

int Otp::seconds_left(std::int64_t unix_time) const {
    if (type_ != Type::Totp) throw OtpError(OtpProblem::NotTimeBased);
    if (unix_time < 0) throw OtpError(OtpProblem::BadTime);
    return period_ - static_cast<int>(unix_time % period_);
}

void Otp::next_counter() {
    if (counter_ >= kMaxCounter) throw OtpError(OtpProblem::BadCounter);
    ++counter_;
}

} // namespace npw
