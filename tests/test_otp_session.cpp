// SPDX-License-Identifier: BSD-3-Clause
// What the windows for one-time passwords do, without the windows.
#include "../src/otp_session.hpp"
#include "../src/wiped_memory.hpp"

#include <array>
#include <cstdlib>
#include <filesystem>
#include <functional>
#include <iostream>
#include <string>
#include <time.h>
#include <vector>
using namespace npw;

static int failed = 0, passed = 0;
#define CHECK(x) do { if (x) ++passed; else { ++failed; std::cerr << "FAIL " << __LINE__ << ": " #x "\n"; } } while (0)

static std::string str(const Secret &s) { return std::string(s.view()); }
static bool refuses(const std::function<void()> &f, OtpProblem why) {
    try { f(); } catch (const OtpError &e) { return e.problem == why; }
    return false;
}
static const std::string kKey = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";      // 12345678901234567890

static void test_change() {
    using enum OtpProblem;
    Otp o = Otp::parse("otpauth://totp/GitHub:alice?secret=" + kKey + "&image=x%20y&counter=7");
    Otp::Fields f = o.fields();
    CHECK(f.issuer == "GitHub" && f.account == "alice" && f.digits == 6 && f.period == 30 && !f.steam);
    const std::string before = str(o.to_uri());
    o.change(f);
    CHECK(str(o.to_uri()) == before && str(o.key_text()) == kKey);
    f.digits = 8;
    o.change(f);
    CHECK(str(o.code_at(59)) == "94287082");

    // To a counter: the address has a "counter" that the time-based one did not use.
    f.type = Otp::Type::Hotp;
    f.digits = 6;
    f.counter = 1;
    o.change(f);
    CHECK(str(o.hotp(o.counter())) == "287082");
    CHECK(str(Otp::parse(o.to_uri().view()).to_uri()) == str(o.to_uri()) && str(o.to_uri()).find("image=x%20y") != std::string::npos);

    f = {.type = Otp::Type::Totp, .steam = true, .hash = OtpHash::Sha512, .digits = 8, .period = 5, .issuer = " Steam ", .account = "a:b"};
    o.change(f);
    CHECK(str(o.code_at(59)) == "PV9M4" && o.issuer() == "Steam" && o.digits() == 5 && o.period() == 30);
    CHECK(Otp::parse(o.to_uri().view()).fields() == o.fields());

    // Nothing changes when something is wrong.
    const std::string good = str(o.to_uri());
    const auto bad = [&](auto edit, OtpProblem why) {
        Otp::Fields g{.issuer = "new", .account = {}};
        edit(g);
        return refuses([&] { o.change(g); }, why) && str(o.to_uri()) == good;
    };
    CHECK(bad([](auto &g) { g.digits = 5; }, BadDigits) && bad([](auto &g) { g.digits = 9; }, BadDigits));
    CHECK(bad([](auto &g) { g.period = 0; }, BadPeriod) && bad([](auto &g) { g.period = Otp::kMaxPeriod + 1; }, BadPeriod));
    CHECK(bad([](auto &g) { g.type = Otp::Type::Hotp; g.counter = Otp::kMaxCounter + 1; }, BadCounter));
    CHECK(bad([](auto &g) { g.type = Otp::Type::Hotp; g.steam = true; }, BadType));
    CHECK(bad([](auto &g) { g.account = "a\nb"; }, BadText) && bad([](auto &g) { g.issuer = "\xff"; }, BadText));
    CHECK(bad([](auto &g) { g.account = std::string(Otp::kMaxText, 'x'); }, TooLong));

    // A new key under the old settings, as the editor does it
    Otp next = Otp::from_secret("mzxw 6ytb");
    next.keep_extras_of(o);
    next.change(o.fields());
    CHECK(next.fields() == o.fields() && next.key() == "fooba" && str(next.to_uri()).ends_with("&image=x%20y"));
}

static void test_text() {
    CHECK(str(grouped(Secret("123456"))) == "123 456" && str(grouped(Secret("1234567"))) == "123 4567" && str(grouped(Secret("12345678"))) == "1234 5678");
    CHECK(str(grouped(Secret("PV9M4"))) == "PV9M4" && str(grouped(Secret())).empty());
    CHECK(str(hidden_code(6)) == "••• •••" && str(hidden_code(5)) == "•••••");
    CHECK(is_address("otpauth://totp/") && is_address(" STEAM://x") && is_address("https://x") && !is_address(kKey) && !is_address("ab/+=="));
}

static void test_time() {
    OtpClock &clock = OtpClock::get();
    CHECK(clock.offset() == 0);
    clock.set_offset(-40);
    CHECK(clock.now() - OtpClock::machine() + 40 <= 1);
    clock.set_offset(INT64_MAX);
    CHECK(clock.offset() == OtpClock::kMostOffset);
    clock.set_offset(INT64_MIN);
    CHECK(clock.offset() == -OtpClock::kMostOffset);
    clock.set_offset(0);

    CHECK(parse_offset("30") == 30 && parse_offset(" +30 ") == 30 && parse_offset("-5") == -5 && parse_offset("0") == 0);
    for (const char *s : {"", "+", "-", "+-5", "--5", "1.5", "5 s", "x", "99999999999999", "99999999999999999999"}) CHECK(!parse_offset(s));
    CHECK(offset_text(30) == "+0:00:30" && offset_text(-43205) == "-12:00:05" && offset_text(0) == "+0:00:00");

    for (const char *zone : {"UTC", "Asia/Taipei", "America/St_Johns"}) {
        setenv("TZ", zone, 1);
        tzset();
        const std::int64_t t = 1782000000;
        const std::string text = local_time_text(t);
        CHECK(parse_local_time(text.substr(0, 19), 0) == t);
        CHECK(parse_local_time(text.substr(11, 8), t + 60) == t);
    }
    setenv("TZ", "Asia/Taipei", 1);
    tzset();
    CHECK(local_time_text(1111111109) == "2005-03-18 09:58:29 (UTC+08:00)" && parse_local_time("2005-3-18T9:58:29", 0) == 1111111109);
    CHECK(parse_local_time("2005-03-18 09:58", 0) == 1111111080);
    setenv("TZ", "America/St_Johns", 1);
    tzset();
    CHECK(local_time_text(1111111109).ends_with("(UTC-03:30)"));
    for (const char *s : {"", "12", "2026-02-30 12:00:00", "2026-13-01 12:00", "24:00", "12:60", "12:00:60", "12:00:00:00", "-1:00", "12:00 x", "2026-01-01", "1969-01-01 12:00", "2026-01-01-01 12:00"})
        CHECK(!parse_local_time(s, 1782000000));
    CHECK(surely_wrong(0) && surely_wrong(1111111109) && !surely_wrong(OtpClock::machine()));
}

static void test_counter() {
    const std::string path = "otp-session-test.npw";
    std::filesystem::remove(path);
    {
        const auto v = Vault::create(path);
        Fields f;
        f.name = "bank";
        const Id id = v->add(kRoot, f, Kind::Otp, "otpauth://hotp/Bank:me?secret=" + kKey + "&counter=0&x=1");
        // RFC 4226, appendix D
        const std::array<const char *, 10> codes{"755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"};
        for (std::size_t i = 0; i < codes.size(); ++i) {
            const TakenCode got = take_next_code(*v, id);
            CHECK(got.code == codes[i] && got.counter == i);
        }
        const Otp now = Otp::parse(v->content(id).view());
        CHECK(now.counter() == codes.size() && now.issuer() == "Bank" && str(now.to_uri()).ends_with("&x=1"));
        CHECK(v->history(id).empty() && v->get(id).kind == Kind::Otp);
        // A change by the user still leaves a version.
        v->set_content(id, Kind::Otp, "otpauth://hotp/Bank:me?secret=MZXW6&counter=0");
        CHECK(v->history(id).size() == 1);

        const Id used_up = v->add(kRoot, f, Kind::Otp, "otpauth://hotp/a?secret=MZXW6&counter=9223372036854775807");
        const std::string stored = str(v->content(used_up));
        CHECK(refuses([&] { take_next_code(*v, used_up); }, OtpProblem::BadCounter) && v->content(used_up) == stored);
        const Id timed = v->add(kRoot, f, Kind::Otp, "otpauth://totp/a?secret=MZXW6");
        CHECK(refuses([&] { take_next_code(*v, timed); }, OtpProblem::BadType) && !v->check());
    }
    {   // No code when the counter cannot be stored.
        std::filesystem::permissions(path, std::filesystem::perms::owner_read);
        const auto v = Vault::open(path);
        if (v->read_only()) {
            bool refused = false;
            try { take_next_code(*v, v->children(kRoot).front().id); }
            catch (const Error &e) { refused = e.problem == Problem::ReadOnly; }
            CHECK(refused);
        } else std::cout << "not tested as root: a read-only vault\n";
    }
    std::filesystem::remove(path);
}

int main() {
    sqlite_uses_wiped_memory();
    test_change();
    test_text();
    test_time();
    test_counter();
    std::cout << passed << " passed, " << failed << " failed\n";
    return failed != 0;
}
