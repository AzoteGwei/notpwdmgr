// SPDX-License-Identifier: BSD-3-Clause
#include "otp_session.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdlib>
#include <ctime>
#include <format>

namespace npw {
namespace {

std::string_view trim(std::string_view s) {
    const auto a = s.find_first_not_of(" \t\r\n");
    return a == std::string_view::npos ? std::string_view() : s.substr(a, s.find_last_not_of(" \t\r\n") - a + 1);
}

// "a<by>b<by>c": whole numbers without a sign, at least `least` of them.
template <std::size_t N> bool numbers(std::string_view s, char by, std::size_t least, std::array<int, N> &out) {
    std::size_t n = 0;
    for (;;) {
        const auto [end, error] = std::from_chars(s.data(), s.data() + s.size(), out[n]);
        if (error != std::errc() || out[n] < 0) return false;
        ++n;
        s.remove_prefix(static_cast<std::size_t>(end - s.data()));
        if (s.empty()) return n >= least;
        if (s.front() != by || n == N) return false;
        s.remove_prefix(1);
    }
}

} // namespace

OtpClock &OtpClock::get() {
    static OtpClock the;
    return the;
}

std::int64_t OtpClock::machine() { return std::time(nullptr); }

void OtpClock::set_offset(std::int64_t seconds) { offset_ = std::clamp(seconds, -kMostOffset, kMostOffset); }

bool surely_wrong(std::int64_t unix_time) {
    constexpr std::int64_t kStartOf2026 = 1767225600;
    return unix_time < kStartOf2026;
}

std::optional<std::int64_t> parse_offset(std::string_view s) {
    s = trim(s);
    if (s.starts_with('+')) {
        s.remove_prefix(1);
        if (s.starts_with('-')) return std::nullopt;
    }
    std::int64_t v = 0;
    const auto [end, error] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (s.empty() || error != std::errc() || end != s.data() + s.size()) return std::nullopt;
    if (v < -OtpClock::kMostOffset || v > OtpClock::kMostOffset) return std::nullopt;
    return v;
}

std::string offset_text(std::int64_t s) {
    const std::int64_t a = std::abs(s);
    return std::format("{}{}:{:02}:{:02}", s < 0 ? '-' : '+', a / 3600, a / 60 % 60, a % 60);
}

std::optional<std::int64_t> parse_local_time(std::string_view s, std::int64_t today) {
    s = trim(s);
    std::tm t{};
    const std::time_t day = today;
    if (!localtime_r(&day, &t)) return std::nullopt;
    if (const auto gap = s.find_first_of(" T"); gap != s.npos) {
        std::array<int, 3> d{};
        if (!numbers(s.substr(0, gap), '-', 3, d) || d[0] < 1970 || d[0] > 9999) return std::nullopt;
        t.tm_year = d[0] - 1900;
        t.tm_mon = d[1] - 1;
        t.tm_mday = d[2];
        s = trim(s.substr(gap + 1));
    }
    std::array<int, 3> c{};
    if (!numbers(s, ':', 2, c)) return std::nullopt;
    t.tm_hour = c[0];
    t.tm_min = c[1];
    t.tm_sec = c[2];
    t.tm_isdst = -1;
    const std::tm asked = t;
    const std::time_t out = std::mktime(&t);
    // mktime turns February 30 into March 2 and 25:00 into the next day.
    if (t.tm_mon != asked.tm_mon || t.tm_mday != asked.tm_mday || t.tm_hour != asked.tm_hour || t.tm_min != asked.tm_min || t.tm_sec != asked.tm_sec)
        return std::nullopt;
    return out;
}

std::string local_time_text(std::int64_t unix_time) {
    std::tm t{};
    const std::time_t when = unix_time;
    if (!localtime_r(&when, &t)) return "?";
    const long zone = std::labs(t.tm_gmtoff) / 60;
    return std::format("{:04}-{:02}-{:02} {:02}:{:02}:{:02} (UTC{}{:02}:{:02})", t.tm_year + 1900, t.tm_mon + 1, t.tm_mday,
                       t.tm_hour, t.tm_min, t.tm_sec, t.tm_gmtoff < 0 ? '-' : '+', zone / 60, zone % 60);
}

Secret grouped(const Secret &code) {
    Secret out;
    out.reserve(code.size() + 1);
    const std::size_t first = code.size() < 6 ? code.size() : code.size() / 2;
    out.append(code.view().substr(0, first));
    if (first < code.size()) {
        out.push_back(' ');
        out.append(code.view().substr(first));
    }
    return out;
}

Secret hidden_code(int digits) {
    const Secret shape = grouped(Secret(std::string(static_cast<std::size_t>(digits), '.')));
    Secret out;
    for (const char c : shape.view()) out.append(c == ' ' ? " " : "•");
    return out;
}

bool is_address(std::string_view s) { return s.find("://") != s.npos; }

TakenCode take_next_code(Vault &v, Id id) {
    Otp o = Otp::parse(v.content(id).view());
    if (o.type() != Otp::Type::Hotp) throw OtpError(OtpProblem::BadType);
    TakenCode out{o.hotp(o.counter()), o.counter()};
    o.next_counter();
    v.replace_content(id, o.to_uri().view());
    return out;
}

} // namespace npw
