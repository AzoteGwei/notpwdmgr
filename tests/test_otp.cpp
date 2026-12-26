// SPDX-License-Identifier: BSD-3-Clause
#include "../src/otp.hpp"
#include <array>
#include <functional>
#include <iostream>
#include <random>
#include <vector>
using namespace npw;
using enum OtpProblem;

static int failed = 0, passed = 0;
#define CHECK(x) do { if (x) ++passed; else { ++failed; std::cerr << "FAIL " << __LINE__ << ": " #x "\n"; } } while (0)

static bool refuses(const std::function<void()> &f, OtpProblem why) {
    try { f(); } catch (const OtpError &e) {
        if (e.problem == why) return true;
        std::cerr << "  other problem: " << static_cast<int>(e.problem) << "\n";
    }
    return false;
}
static bool refuses(const std::string &uri, OtpProblem why) { return refuses([&] { Otp::parse(uri); }, why); }
static std::string hex(const Secret &s) {
    std::string o;
    for (const unsigned char c : s.view()) { o += "0123456789abcdef"[c >> 4]; o += "0123456789abcdef"[c & 15]; }
    return o;
}
static std::string rep(const std::string &s, std::size_t n) { std::string o; while (n--) o += s; return o; }
static std::string uri(const Otp &o) { return std::string(o.to_uri().view()); }
static std::string at(const Otp &o, std::int64_t t) { return std::string(o.code_at(t).view()); }
static std::string normal(const std::string &s) { return uri(Otp::parse(s)); }

int main() {
    using enum OtpHash;

    // SHA: FIPS 180 examples (NIST CSRC "Examples with Intermediate Values", SHAVS)
    const std::string two = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    const std::string four = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    CHECK(hex(sha(Sha1, "abc")) == "a9993e364706816aba3e25717850c26c9cd0d89d");
    CHECK(hex(sha(Sha1, "")) == "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    CHECK(hex(sha(Sha1, two)) == "84983e441c3bd26ebaae4aa1f95129e5e54670f1");
    CHECK(hex(sha(Sha1, std::string(1000000, 'a'))) == "34aa973cd4c4daa4f61eeb2bdbad27316534016f");
    CHECK(hex(sha(Sha256, "abc")) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    CHECK(hex(sha(Sha256, "")) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    CHECK(hex(sha(Sha256, two)) == "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    CHECK(hex(sha(Sha256, std::string(1000000, 'a'))) == "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    CHECK(hex(sha(Sha512, "abc")) == "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                                     "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
    CHECK(hex(sha(Sha512, "")) == "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
                                  "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e");
    CHECK(hex(sha(Sha512, four)) == "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018"
                                    "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909");
    CHECK(hex(sha(Sha512, std::string(1000000, 'a'))) == "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb"
                                                         "de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b");

    // Every length around the block and padding limits, against Python's hashlib:
    // H(H("") || H("x") || ... || H("x" * 299))
    const auto lengths = [](OtpHash which) {
        Secret all;
        for (std::size_t n = 0; n < 300; ++n) all.append(sha(which, std::string(n, 'x')).view());
        return hex(sha(which, all.view()));
    };
    CHECK(lengths(Sha1) == "4ee55c5e082bdd64918ce81e1c13898cfa230941");
    CHECK(lengths(Sha256) == "3068c8c08e804c2be19cb16d8f13fb8cbdff841c789d00ce28ded624674b6d55");
    CHECK(lengths(Sha512) == "0a6a4d91c9c127e3ffd49e748cac6b599e1ce1039f1d92bdcdce57e91acc2b7d"
                             "13aa0183989b5e7fdc7a2b84a968d350d022db27b68c0b4fa2d71fdb45537c00");

    // HMAC: RFC 2202 (SHA-1) and RFC 4231 (SHA-256, SHA-512), every case but the truncated one
    struct Mac { std::string key, data; const char *sha1, *sha256, *sha512; };
    const std::string count25 = [] { std::string s; for (char c = 1; c <= 25; ++c) s += c; return s; }();
    const std::string bigger = "Test Using Larger Than Block-Size Key - Hash Key First";
    const std::string both = "This is a test using a larger than block-size key and a larger than block-size data. "
                             "The key needs to be hashed before being used by the HMAC algorithm.";
    for (const Mac &m : std::vector<Mac>{
             {rep("\x0b", 20), "Hi There", "b617318655057264e28bc0b6fb378c8ef146be00",
              "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
              "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"},
             {"Jefe", "what do ya want for nothing?", "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
              "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
              "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"},
             {rep("\xaa", 20), rep("\xdd", 50), "125d7342b9ac11cd91a39af48aa17b4f63f175d3",
              "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
              "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb"},
             {count25, rep("\xcd", 50), "4c9007f4026250c6bc8414f9bf50c86c2d7235da",
              "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
              "b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3dba91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd"},
             {rep("\xaa", 80), bigger, "aa4ae5e15272d00e95705637ce8a3b55ed402112", nullptr, nullptr},
             {rep("\xaa", 80), "Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data",
              "e8e99d0f45237d786d6bbaa7965c7808bbff1a91", nullptr, nullptr},
             {rep("\x0c", 20), "Test With Truncation", "4c1a03424b55e07fe7f27be1d58bb9324a9a5a04", nullptr, nullptr},
             {rep("\xaa", 131), bigger, nullptr, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
              "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598"},
             {rep("\xaa", 131), both, nullptr, "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
              "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58"}}) {
        if (m.sha1) CHECK(hex(hmac(Sha1, m.key, m.data)) == m.sha1);
        if (m.sha256) CHECK(hex(hmac(Sha256, m.key, m.data)) == m.sha256);
        if (m.sha512) CHECK(hex(hmac(Sha512, m.key, m.data)) == m.sha512);
    }

    // RFC 4226, appendix D
    const std::string b32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    Otp h = Otp::parse("otpauth://hotp/a?secret=" + b32 + "&counter=0");
    CHECK(h.key() == "12345678901234567890" && h.type() == Otp::Type::Hotp);
    constexpr std::array hotp{"755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"};
    for (std::uint64_t i = 0; i < 10; ++i) { CHECK(h.hotp(i).view() == hotp[i]); CHECK(h.counter() == i); h.next_counter(); }
    CHECK(uri(h).find("&counter=10") != std::string::npos);

    // RFC 6238, appendix B. The keys for SHA-256 and SHA-512 are 32 and 64 bytes
    // long; the text of the RFC does not say so, its program does.
    const std::string sha256 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA";
    const std::string sha512 = rep(b32, 3) + "GEZDGNA";
    const Otp t1 = Otp::parse("otpauth://totp/a?digits=8&secret=" + b32);
    const Otp t2 = Otp::parse("otpauth://totp/a?digits=8&algorithm=SHA256&secret=" + sha256);
    const Otp t5 = Otp::parse("otpauth://totp/a?digits=8&algorithm=SHA512&secret=" + sha512);
    CHECK(t2.key() == "12345678901234567890123456789012" && t5.key().size() == 64 && t5.key().ends_with("901234"));
    struct Time { std::int64_t t; const char *a, *b, *c; };
    for (const Time &v : {Time{59, "94287082", "46119246", "90693936"}, {1111111109, "07081804", "68084774", "25091201"},
                          {1111111111, "14050471", "67062674", "99943326"}, {1234567890, "89005924", "91819424", "93441116"},
                          {2000000000, "69279037", "90698825", "38618901"}, {20000000000, "65353130", "77737706", "47863826"}}) {
        CHECK(at(t1, v.t) == v.a); CHECK(at(t2, v.t) == v.b); CHECK(at(t5, v.t) == v.c);
    }
    CHECK(t1.seconds_left(59) == 1 && t1.seconds_left(60) == 30 && t1.seconds_left(0) == 30);
    CHECK(at(Otp::parse("otpauth://totp/a?digits=7&secret=" + b32), 59) == "4287082");
    CHECK(at(Otp::parse("otpauth://totp/a?digits=8&period=59&secret=" + b32), 59) == "94287082");   // step 1 again

    // Steam, GOALS.md, in every spelling
    const std::string b64 = "MTIzNDU2Nzg5MDEyMzQ1Njc4OTA=";
    for (const std::string &s : std::vector<std::string>{"steam://" + b32, "STEAM://" + b64, "steam://MTIzNDU2Nzg5MDEyMzQ1Njc4OTA",
                                 "steam://MTIzNDU2Nzg5MDEyMzQ1Njc4OTA%3D", "otpauth://totp/Steam:me?secret=" + b32 + "&encoder=steam",
                                 "otpauth://totp/Steam:me?secret=" + b64 + "&encoder=Steam&digits=5&period=30&algorithm=SHA1",
                                 "otpauth://steam/Steam:me?digits=6&secret=" + b32}) {
        const Otp s1 = Otp::parse(s);
        CHECK(s1.steam() && s1.digits() == 5 && s1.issuer() == "Steam");
        CHECK(at(s1, 59) == "PV9M4" && at(s1, 1111111109) == "PY4YB" && at(s1, 1234567890) == "VHHQY");
        CHECK(at(Otp::parse(uri(s1)), 59) == "PV9M4");
    }
    CHECK(normal("steam://" + b64) == "otpauth://totp/Steam:?secret=" + b32 + "&issuer=Steam&algorithm=SHA1&digits=5&period=30&encoder=steam");
    // Base64 whose digits are all Base32 digits too, with the '-' of the URL alphabet
    CHECK(Otp::from_secret("abcdefghijklm-nopqrstuvwxyz", true).key().size() == 20);

    // secrets as people paste them
    for (const char *s : {"gezd gnbv gy3t qojq gezd gnbv gy3t qojq", "GEZD-GNBV-GY3T-QOJQ-GEZD-GNBV-GY3T-QOJQ", "\tGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\r\n"})
        CHECK(Otp::from_secret(s).key() == "12345678901234567890");
    CHECK(Otp::from_secret("MZXW6").key() == "foo" && Otp::from_secret("MZXW6===").key() == "foo" && Otp::from_secret("mzxw6yq=").key() == "foob");
    CHECK(Otp::parse("otpauth://totp/a?secret=mzxw%206-yq%3D").key() == "foob");
    for (const char *s : {"MZXW6=", "MZXW6====", "MZXW6YTB========", "MZX", "MZXW1", "MZ=XW6", "M", "MZXW6YTBO=====", "!", "MTIzNDU2Nzg5MDEyMzQ1Njc4OTA="})
        CHECK(refuses([&] { Otp::from_secret(s); }, BadSecret));
    CHECK(refuses([&] { Otp::from_secret(" - "); }, NoSecret) && refuses([&] { Otp::from_secret("M", true); }, BadSecret));

    // names
    const auto who = [](const std::string &label, const std::string &rest = "") {
        const Otp o = Otp::parse("otpauth://totp/" + label + "?secret=MZXW6" + rest);
        const Otp back = Otp::parse(uri(o));
        CHECK(back.issuer() == o.issuer() && back.account() == o.account() && uri(back) == uri(o));
        return o.issuer() + "|" + o.account();
    };
    CHECK(who("ACME%20Co:john@example.com") == "ACME Co|john@example.com");
    CHECK(who("ACME%20Co%3A%20john") == "ACME Co|john");
    CHECK(who("john", "&issuer=ACME") == "ACME|john");
    CHECK(who("ACME:john", "&issuer=ACME") == "ACME|john");
    CHECK(who("Private:john", "&issuer=ACME") == "ACME|Private:john");
    CHECK(who("ACME:john", "&issuer=") == "ACME|john");
    CHECK(who("A%3AB:c%3Ad") == "A:B|c:d");
    CHECK(who(":a%3Ab") == "|a:b");
    CHECK(who("%E9%8A%80%E8%A1%8C:%E6%88%91") == "銀行|我" && who("銀行:我") == "銀行|我");
    CHECK(who("a/b%3F%26%23+%25") == "|a/b?&#+%" && who("") == "|" && who("a#b") == "|a#b");
    CHECK(Otp::parse("otpauth://totp?secret=MZXW6").account().empty());

    // the stored form
    CHECK(normal("  OTPAUTH://TOTP/a%3ab?Secret=mzxw6&Algorithm=hmacSHA256\n") ==
          "otpauth://totp/a:b?secret=MZXW6&issuer=a&algorithm=SHA256&digits=6&period=30");
    CHECK(normal("otpauth://hotp/a?secret=MZXW6&counter=9223372036854775807&digits=8") ==
          "otpauth://hotp/a?secret=MZXW6&algorithm=SHA1&digits=8&counter=9223372036854775807");
    // parameters of other programs stay, in their order and spelling; also twice
    CHECK(normal("otpauth://totp/a?image=https%3A%2F%2Fx%2Fy.png&&secret=MZXW6&x&x=1+2&counter=3&n=\xe9 b") ==
          "otpauth://totp/a?secret=MZXW6&algorithm=SHA1&digits=6&period=30&image=https%3A%2F%2Fx%2Fy.png&x&x=1+2&counter=3&n=%E9%20b");

    // hostile and broken
    const std::string base = "otpauth://totp/a?secret=MZXW6";
    CHECK(refuses("", NotOtp) && refuses("otpauth:/totp/a?secret=MZXW6", NotOtp) && refuses("https://totp/a?secret=MZXW6", NotOtp));
    CHECK(refuses("MZXW6", NotOtp) && refuses("otpauth", NotOtp) && refuses("otpauth://", BadType));
    CHECK(refuses("otpauth://motp/a?secret=MZXW6", BadType) && refuses("otpauth-migration://offline?data=x", NotOtp));
    CHECK(refuses(base + "&encoder=other", BadType) && refuses(base + "&encoder=", BadType));
    CHECK(refuses("otpauth://hotp/a?secret=MZXW6&counter=1&encoder=steam", BadType));
    CHECK(refuses("otpauth://totp/a", NoSecret) && refuses("otpauth://totp/a?secret", NoSecret) && refuses("otpauth://totp/a?secret=&digits=6", NoSecret) && refuses("steam://", NoSecret));
    CHECK(refuses("otpauth://totp/a?secret=MZXW1", BadSecret) && refuses(base + "&SECRET=MZXW6", Repeated) && refuses(base + "&digits=6&digits=8", Repeated));
    for (const char *d : {"5", "9", "0", "", "-6", "+6", "6.0", "0x6", " 6", "6%00", "4294967302", "18446744073709551622", "99999999999999999999999"})
        CHECK(refuses(base + "&digits=" + d, BadDigits));
    for (const char *p : {"0", "-30", "", "86401", "4294967326", "18446744073709551646", "1e3"})
        CHECK(refuses(base + "&period=" + p, BadPeriod));
    for (const char *c : {"", "-1", "9223372036854775808", "18446744073709551616", "x"})
        CHECK(refuses("otpauth://hotp/a?secret=MZXW6&counter=" + std::string(c), BadCounter));
    CHECK(refuses("otpauth://hotp/a?secret=MZXW6", BadCounter));
    CHECK(refuses(base + "&algorithm=MD5", BadAlgorithm) && refuses(base + "&algorithm=", BadAlgorithm) && refuses(base + "&algorithm=hmac", BadAlgorithm));
    CHECK(refuses(base + "&encoder=steam&algorithm=SHA256", BadAlgorithm) && refuses(base + "&encoder=steam&period=60", BadPeriod) && refuses(base + "&encoder=steam&digits=4", BadDigits));
    for (const char *l : {"%", "%4", "%zz", "a%00b", "a%0a", "%7F", "%C2%85", "%FF", "%C0%AF", "%ED%A0%80", "%F4%90%80%80", "%E9%8A", "%-1"})
        CHECK(refuses("otpauth://totp/" + std::string(l) + "x?secret=MZXW6", BadText));
    CHECK(refuses(base + "&x=%", BadText) && refuses(base + "&%=x", BadText) && refuses(base + "&issuer=%01", BadText));
    CHECK(refuses(base + "&x=" + std::string(Otp::kMaxText, 'a'), TooLong) && refuses([] { Otp::from_secret(std::string(5000, 'A')); }, TooLong));
    // short enough to read, too long to write: it must not become unreadable
    CHECK(refuses("otpauth://totp/" + rep("我", 1000) + "?secret=MZXW6", TooLong));
    {
        const std::string s = "otpauth://hotp/a?secret=MZXW6&counter=9&x=";
        const std::size_t room = Otp::kMaxText - normal("otpauth://hotp/a?secret=MZXW6&counter=9223372036854775807&x=").size();
        CHECK(refuses(s + std::string(room + 1, 'x'), TooLong));
        Otp o = Otp::parse(s + std::string(room, 'x')); o.next_counter(); CHECK(Otp::parse(uri(o)).counter() == 10);
    }
    CHECK(refuses([&] { t1.code_at(-1); }, BadTime) && refuses([&] { t1.seconds_left(INT64_MIN); }, BadTime) && at(t1, INT64_MAX).size() == 8);
    CHECK(refuses([&] { h.code_at(1); }, NotTimeBased) && refuses([&] { h.seconds_left(1); }, NotTimeBased));
    CHECK(refuses([] { Otp o = Otp::parse("otpauth://hotp/a?secret=MZXW6&counter=9223372036854775807"); o.next_counter(); }, BadCounter));

    // Damaged addresses: refused with a code, or read and stable when written.
    std::mt19937 rng(1);
    const std::array<std::string, 5> seeds{base + "&issuer=x%3Ay&digits=8&image=a", "otpauth://hotp/A:b%20c?counter=12&secret=MZXW6YTB&algorithm=SHA512",
                                           "steam://" + b64, "otpauth://steam/S:%E6%88%91?secret=" + b64, normal(base)};
    const std::string glue = "%:&?=/#+ 09aA-\n\xe6\xff";
    int read = 0;
    for (int i = 0; i < 100000; ++i) {
        std::string s = seeds[rng() % seeds.size()];
        for (unsigned n = 1 + rng() % 4; n--;) {
            const std::size_t p = rng() % s.size();
            switch (rng() % 4) {
            case 0: s[p] = glue[rng() % glue.size()]; break;
            case 1: s.insert(p, 1, glue[rng() % glue.size()]); break;
            case 2: s.erase(p, 1 + rng() % 3); s += 'x'; break;
            default: s.insert(p, s.substr(rng() % s.size(), rng() % 12)); break;
            }
        }
        try {
            const Otp o = Otp::parse(s);
            ++read;
            const std::string w = uri(o);
            const Otp back = Otp::parse(w);
            if (uri(back) != w || back.key() != o.key() || back.issuer() != o.issuer() || back.account() != o.account() ||
                back.hotp(7).view() != o.hotp(7).view() || back.steam() != o.steam()) { ++failed; std::cerr << "not stable: " << s << "\n -> " << w << "\n"; break; }
        } catch (const OtpError &) { continue; }
    }
    CHECK(read > 10000);

    std::cout << passed << " passed, " << failed << " failed\n";
    return failed != 0;
}
