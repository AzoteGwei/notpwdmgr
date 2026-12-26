// SPDX-License-Identifier: BSD-3-Clause
#include "icon_name.hpp"

#include <algorithm>
#include <array>
#include <cstdint>

namespace npw {
namespace {

using std::string_view;
constexpr std::size_t kMaxName = 300;

bool alpha(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
bool digit(char c) { return c >= '0' && c <= '9'; }

string_view trim(string_view s) {
    const auto blank = [](char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; };
    while (!s.empty() && blank(s.front())) s.remove_prefix(1);
    while (!s.empty() && blank(s.back())) s.remove_suffix(1);
    return s;
}

// "https://user@www.example.com:443/path" -> "www.example.com". A bare address
// such as "me@example.com" says who the user is, not what the entry is for.
std::string host_of(string_view s) {
    if (const auto scheme = s.find("://"); scheme != s.npos) {
        s.remove_prefix(scheme + 3);
        s = s.substr(0, s.find_first_of("/?#\\"));
        if (const auto at = s.rfind('@'); at != s.npos) s.remove_prefix(at + 1);
    }
    s = s.substr(0, s.find('/'));
    if (const auto port = s.rfind(':'); port != s.npos && std::ranges::all_of(s.substr(port + 1), digit)) s = s.substr(0, port);
    if (s.size() > 253 || s.find('.') == s.npos) return {};
    std::size_t label = 0;
    for (const char c : s) {
        if (c == '.') {
            if (label == 0) return {};
            label = 0;
        } else if (alpha(c) || digit(c) || c == '-') {
            if (++label > 63) return {};
        } else {
            return {};
        }
    }
    const string_view top = s.substr(s.rfind('.') + 1);
    if (top.size() < 2 || !std::ranges::all_of(top, alpha)) return {};
    return lower_ascii(s);
}

// Fills in domain, key and common_domain.
BrandGuess from_host(string_view text, const std::string &host) {
    constexpr std::array<string_view, 10> kSecond{"ac", "co", "com", "edu", "go", "gov", "ne", "net", "or", "org"};
    // Two letters, but sold to everybody: these say nothing about a country.
    constexpr std::array<string_view, 16> kOpen{"ai", "cc", "co", "fm", "gg", "gl", "io", "la", "ly", "me", "sh", "so", "to", "tv", "vc", "ws"};
    const auto last = host.rfind('.');
    const string_view top = string_view(host).substr(last + 1);
    auto begin = host.rfind('.', last - 1);
    bool country = top.size() == 2 && std::ranges::find(kOpen, top) == kOpen.end();
    if (begin != host.npos && top.size() == 2) {
        const string_view second = string_view(host).substr(begin + 1, last - begin - 1);
        if (std::ranges::find(kSecond, second) != kSecond.end()) {
            country = second == "co" || second == "com";
            begin = begin == 0 ? host.npos : host.rfind('.', begin - 1);
        }
    }
    BrandGuess g;
    g.text = text;
    g.domain = begin == host.npos ? host : host.substr(begin + 1);
    g.key = brand_key(string_view(g.domain).substr(0, g.domain.find('.')));
    g.common_domain = country || top == "com";
    return g;
}

// "GitHub (work)", "GitHub: me", "GitHub - old" -> "GitHub"
string_view cut_note(string_view s) {
    constexpr std::array<string_view, 14> kMarks{"(", "[", "（", "［", "【", "「", ": ", "：", " - ", " – ", " — ", " | ", " / ", "｜"};
    std::size_t end = s.size();
    for (const string_view m : kMarks) end = std::min(end, s.find(m));
    // "GitHub:me@example.com" is how otpauth:// labels look.
    if (const auto colon = s.find(':'); colon != s.npos && s.substr(colon, 3) != "://") end = std::min(end, colon);
    return trim(s.substr(0, end));
}

// "GitHub backup codes" -> "GitHub". Only words that cannot be part of a brand's name.
string_view cut_last_word(string_view s) {
    constexpr std::array<string_view, 41> kWords{
        "account", "login", "password", "passwords", "work", "personal", "home", "backup", "2fa", "mfa", "totp", "hotp", "otp",
        "recovery", "codes", "code", "key", "keys", "token", "old", "new", "test", "admin", "main",
        /*data*/ "帳號", "帐号", "賬號", "账号", "密碼", "密码", "口令", "個人", "个人", "工作", "公司", "備用", "备用", "恢復碼", "恢复码", "登錄", "登录"};
    const auto space = s.rfind(' ');
    if (space == s.npos) return {};
    if (std::ranges::find(kWords, lower_ascii(s.substr(space + 1))) == kWords.end()) return {};
    return trim(s.substr(0, space));
}

} // namespace

std::string lower_ascii(string_view s) {
    std::string out(s);
    for (char &c : out)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
    return out;
}

bool clean_utf8(string_view s, bool allow_line_breaks) {
    for (std::size_t i = 0; i < s.size();) {
        const auto lead = static_cast<unsigned char>(s[i]);
        if (lead < 0x80) {
            const bool line = lead == '\n' || lead == '\r' || lead == '\t';
            if (lead == 0x7f || (lead < 0x20 && !(line && allow_line_breaks))) return false;
            ++i;
            continue;
        }
        const std::size_t n = lead >= 0xf0 ? 4 : lead >= 0xe0 ? 3 : 2;
        if (lead < 0xc2 || lead > 0xf4 || i + n > s.size()) return false;
        std::uint32_t c = lead & (0xffu >> (n + 1));
        for (std::size_t k = 1; k < n; ++k) {
            const auto next = static_cast<unsigned char>(s[i + k]);
            if ((next & 0xc0) != 0x80) return false;
            c = c << 6 | (next & 0x3fu);
        }
        if ((n == 3 && c < 0x800) || (n == 4 && (c < 0x10000 || c > 0x10ffff)) || (c >= 0xd800 && c < 0xe000) || c < 0xa0) return false;
        // Marks that turn the direction of the text around can make one name look like another.
        if ((c >= 0x202a && c <= 0x202e) || (c >= 0x2066 && c <= 0x2069)) return false;
        i += n;
    }
    return true;
}

std::string brand_key(string_view name) {
    std::string out;
    for (const char c : lower_ascii(name)) {
        if (c == '+') out += "plus";
        else if (c == '&') out += "and";
        else if (c == '#') out += "sharp";
        // "É" is C3 89 and "é" C3 A9: the capitals of Western Europe, without the multiplication sign.
        else if (const auto u = static_cast<unsigned char>(c); u >= 0x80 && u <= 0x9e && u != 0x97 && out.ends_with('\xc3')) out += static_cast<char>(u + 0x20);
        else if (alpha(c) || digit(c) || u >= 0x80) out += c;
    }
    return out;
}

std::vector<BrandGuess> brand_guesses(string_view name) {
    std::vector<BrandGuess> out;
    if (name.size() > kMaxName) return out;
    const auto add = [&out](string_view part) {
        if (std::string key = brand_key(part); !key.empty() && part.find('@') == part.npos)
            out.push_back({.text = std::string(part), .key = std::move(key), .domain = {}});
        if (const std::string host = host_of(part); !host.empty()) out.push_back(from_host(part, host));
    };
    string_view part = trim(name);
    add(part);
    if (const string_view shorter = cut_note(part); shorter.size() < part.size()) add(part = shorter);
    while (!(part = cut_last_word(part)).empty()) add(part);
    return out;
}

} // namespace npw
