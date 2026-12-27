// SPDX-License-Identifier: BSD-3-Clause
#include "assets.hpp"
#include "icon_name.hpp"
#include "sqlite.hpp"
#include "wiped_memory.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <filesystem>
#include <format>
#include <tuple>
#include <utility>

namespace npw {
namespace {

// The emoji that the icon page offers, and the Lucide icon that stands for each.
constexpr std::array<std::pair<std::string_view, std::string_view>, 60> kLucide{{
    {"📁", "folder"}, {"📂", "folder-open"}, {"🗂️", "folders"}, {"🔑", "key-round"}, {"🗝️", "key"}, {"🔒", "lock"},
    {"🔐", "lock-keyhole"}, {"🛡️", "shield"}, {"🪪", "id-card"}, {"📝", "notebook-pen"}, {"📄", "file-text"}, {"📎", "paperclip"},
    {"📜", "scroll-text"}, {"🧾", "receipt-text"}, {"💾", "save"}, {"💿", "disc"}, {"🖥️", "monitor"}, {"💻", "laptop"},
    {"📱", "smartphone"}, {"🌐", "globe"}, {"☁️", "cloud"}, {"📡", "satellite-dish"}, {"✉️", "mail"}, {"💬", "message-circle"},
    {"👤", "user"}, {"👥", "users"}, {"🏠", "house"}, {"🏢", "building"}, {"🏦", "landmark"}, {"💳", "credit-card"},
    {"🪙", "coins"}, {"🪟", "grid-2x2"}, {"🐧", "terminal"}, {"🤖", "bot"}, {"🍎", "apple"}, {"🐙", "git-branch"},
    {"🎮", "gamepad-2"}, {"🛒", "shopping-cart"}, {"✈️", "plane"}, {"🚗", "car"}, {"🔍", "search"}, {"⏱️", "timer"},
    {"⚙️", "settings"}, {"🧰", "wrench"}, {"🧪", "flask-conical"}, {"📦", "package"}, {"🗄️", "archive"}, {"⭐", "star"},
    {"❤️", "heart"}, {"❗", "circle-alert"}, {"❓", "circle-question-mark"}, {"✅", "circle-check"}, {"🚫", "ban"},
    {"🔥", "flame"}, {"❄️", "snowflake"}, {"✏️", "pencil"}, {"🗑️", "trash-2"}, {"🙂", "smile"}, {"🕘", "history"}, {"ℹ️", "info"},
}};

// Twemoji names files after the code points: "1f511", "1f468-200d-1f4bb". The
// variation selector is left out, except in sequences with a joiner.
std::string twemoji_name(std::string_view s) {
    const bool joined = s.find("\u200d") != s.npos;
    std::string out;
    for (std::size_t i = 0; i < s.size();) {
        const auto lead = static_cast<unsigned char>(s[i]);
        const std::size_t n = lead < 0x80 ? 1 : lead < 0xe0 ? 2 : lead < 0xf0 ? 3 : 4;
        if (i + n > s.size()) return {};
        char32_t c = n == 1 ? lead : lead & (0xff >> (n + 1));
        for (std::size_t k = 1; k < n; ++k) c = c << 6 | (static_cast<unsigned char>(s[i + k]) & 0x3f);
        i += n;
        if (c == 0xfe0f && !joined) continue;
        out += std::format("{}{:x}", out.empty() ? "" : "-", static_cast<unsigned>(c));
    }
    return out;
}

// The text must outlive the next step of the statement or be copied at once.
std::string_view column(sqlite3_stmt *s, int n) {
    const auto *p = reinterpret_cast<const char *>(sqlite3_column_text(s, n));
    return p ? std::string_view(p, static_cast<std::size_t>(sqlite3_column_bytes(s, n))) : std::string_view();
}

std::vector<std::string> split_words(std::string_view text) {
    std::vector<std::string> out;
    std::string word;
    for (const char c : lower_ascii(text) + " ") {
        if (c == ' ' || c == '\t' || c == '\n' || c == '-' || c == '_' || c == ',') {
            if (!word.empty()) out.push_back(std::exchange(word, {}));
        } else {
            word += c;
        }
    }
    return out;
}

constexpr int kNoMatch = 1000;

// How well one word fits, 0 is best. The title is lower case; the keywords have
// a line break before and after each.
int fit(std::string_view word, std::string_view title, std::string_view words) {
    if (title == word) return 0;
    const std::size_t at = title.find(word);
    if (at == 0) return title.size() > word.size() && title[word.size()] == ' ' ? 1 : 2;
    if (words.find("\n" + std::string(word) + "\n") != words.npos) return 3;
    if (at != title.npos && title[at - 1] == ' ') return 4;
    if (words.find("\n" + std::string(word)) != words.npos) return 5;
    if (words.find(" " + std::string(word)) != words.npos) return 6;
    // "art" is in "heart": only longer pieces say something. A Chinese character has three bytes.
    if (word.size() >= 3 && at != title.npos) return 7;
    if (word.size() >= 3 && static_cast<unsigned char>(word.front()) >= 0x80 && words.find(word) != words.npos) return 7;
    return kNoMatch;
}

constexpr std::array<const char *, 3> kPacks{"twemoji", "lucide", "simple"};

// Relative luminance of "#rrggbb" as WCAG defines it: 0 is black, 1 is white.
double luminance(std::string_view colour) {
    constexpr std::array<double, 3> kWeight{0.2126, 0.7152, 0.0722};
    if (colour.size() != 7) return 0;
    double sum = 0;
    for (std::size_t i = 0; i < 3; ++i) {
        unsigned v = 0;
        std::from_chars(colour.data() + 1 + 2 * i, colour.data() + 3 + 2 * i, v, 16);
        const double c = v / 255.0;
        sum += kWeight[i] * (c <= 0.04045 ? c / 12.92 : std::pow((c + 0.055) / 1.055, 2.4));
    }
    return sum;
}

} // namespace

const Assets &Assets::get() {
    static const Assets the;
    return the;
}

Assets::Assets() {
    namespace fs = std::filesystem;
    std::error_code none;
    const fs::path here = fs::read_symlink("/proc/self/exe", none).parent_path();
    for (const fs::path &dir : {here / "../share/notpwdmgr", here}) {
        if (!fs::exists(dir / "icons.db", none)) continue;
        folder_ = dir.lexically_normal().string();
        sqlite_uses_wiped_memory();       // tests come here first
        // immutable: the file sits in a read-only image, so no lock files.
        sqlite3 *db = nullptr;
        const int rc = sqlite3_open_v2((file_address(folder_ + "/icons.db") + "?immutable=1").c_str(), &db,
                                       SQLITE_OPEN_READONLY | SQLITE_OPEN_URI, nullptr);
        db_.reset(db);
        if (rc != SQLITE_OK) db_.reset();
        return;
    }
}

void Assets::Close::operator()(sqlite3 *db) const { sqlite3_close(db); }
void Assets::Finalize::operator()(sqlite3_stmt *s) const { sqlite3_finalize(s); }

// Null without the assets, or when icons.db is from an older version. The
// texts must stay alive as long as the statement.
Assets::Statement Assets::query(const char *sql, std::string_view first, std::string_view second) const {
    sqlite3_stmt *s = nullptr;
    if (!db_ || sqlite3_prepare_v2(db_.get(), sql, -1, &s, nullptr) != SQLITE_OK) return nullptr;
    Statement out(s);
    int n = 1;
    for (const std::string_view v : {first, second})
        if (n <= sqlite3_bind_parameter_count(s)) sqlite3_bind_text64(s, n++, v.empty() ? "" : v.data(), v.size(), SQLITE_STATIC, SQLITE_UTF8);
    return out;
}

std::string Assets::svg(const char *pack, std::string_view name) const {
    const Statement s = query("SELECT svg FROM icon WHERE pack=? AND name=?", pack, name);
    return s && sqlite3_step(s.get()) == SQLITE_ROW ? std::string(column(s.get(), 0)) : std::string();
}

std::string Assets::twemoji(std::string_view emoji) const {
    std::string name = twemoji_name(emoji);
    std::string out = svg("twemoji", name);
    // A few sequences with a joiner have no selector in the file name ("👁️\u200d🗨️").
    if (out.empty() && name.find("-fe0f") != name.npos) {
        for (std::size_t p = 0; (p = name.find("-fe0f")) != name.npos;) name.erase(p, 5);
        out = svg("twemoji", name);
    }
    return out;
}

std::string Assets::lucide(std::string_view name, std::string_view colour) const {
    std::string s = svg("lucide", name);
    constexpr std::string_view mark = "currentColor";
    for (std::size_t p = 0; (p = s.find(mark, p)) != s.npos; p += colour.size()) s.replace(p, mark.size(), colour);
    return s;
}

std::string Assets::lucide_for(std::string_view emoji) {
    const auto it = std::ranges::find(kLucide, emoji, &std::pair<std::string_view, std::string_view>::first);
    return it == kLucide.end() ? std::string() : std::string(it->second);
}

// ---- Simple Icons ----

std::optional<IconHit> Assets::brand(std::string_view slug) const {
    const Statement s = query("SELECT title, colour FROM meta WHERE pack='simple' AND name=?", slug);
    if (!s || sqlite3_step(s.get()) != SQLITE_ROW) return std::nullopt;
    return IconHit{.set = IconSet::Simple, .name = std::string(slug), .title = std::string(column(s.get(), 0)), .emoji = {},
                   .colour = std::string(column(s.get(), 1))};
}

std::string Assets::simple(std::string_view slug, std::string_view colour) const {
    std::string s = svg("simple", slug);
    std::string own;
    if (colour.empty())
        if (const auto b = brand(slug)) colour = own = b->colour;
    // The logos have no colour at all: the paths take it from the outermost element.
    if (s.starts_with("<svg ") && !colour.empty()) s.insert(5, std::format("fill=\"{}\" ", colour));
    return s;
}

std::string Assets::simple_tile(std::string_view slug) const {
    const std::string s = svg("simple", slug);
    const auto b = brand(slug);
    const std::size_t from = s.find("<path"), to = s.rfind("</svg>");
    if (!b || from == s.npos || to == s.npos || to < from) return {};
    const double light = luminance(b->colour);
    return std::format("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\">"
                       "<rect x=\".25\" y=\".25\" width=\"23.5\" height=\"23.5\" rx=\"5\" fill=\"{}\"{}/>"
                       "<g transform=\"translate(4.8 4.8) scale(.6)\" fill=\"{}\">{}</g></svg>",
                       b->colour, light > 0.85 ? " stroke=\"#b8b8b8\" stroke-width=\".5\"" : "", light > 0.45 ? "#1a1a1a" : "#ffffff",
                       std::string_view(s).substr(from, to - from));
}

// ---- finding ----

std::vector<IconHit> Assets::search(std::string_view text, std::size_t limit, std::optional<IconSet> only) const {
    const std::vector<std::string> wanted = split_words(text);
    std::string whole;
    for (const std::string &w : wanted) whole += (whole.empty() ? "" : " ") + w;

    struct Found { int score = 0; std::int64_t order = 0; std::size_t length = 0; IconHit hit; };
    std::vector<Found> found;
    for (std::size_t set = 0; set < kPacks.size(); ++set) {
        if (only && static_cast<std::size_t>(*only) != set) continue;
        const Statement s = query("SELECT name, title, colour, emoji, words, ord FROM meta WHERE pack=?", kPacks[set]);
        while (s && sqlite3_step(s.get()) == SQLITE_ROW) {
            const std::string title = lower_ascii(column(s.get(), 1));
            const std::string_view words = column(s.get(), 4);
            int score = 0;
            if (!whole.empty()) {
                // "credit card" as a whole counts more than both words somewhere.
                score = fit(whole, title, words);
                if (score == kNoMatch) {
                    int sum = 0;
                    for (const std::string &w : wanted) sum = std::max(sum, fit(w, title, words));
                    score = sum == kNoMatch ? kNoMatch : 10 + sum;
                }
            }
            // The hand with each skin tone comes after everything else that fits as well.
            const std::int64_t order = sqlite3_column_int64(s.get(), 5);
            if (score == kNoMatch) continue;
            found.push_back({score + (order >= 100000 ? 100 : 0), order, wanted.empty() ? 0 : title.size(),
                             {static_cast<IconSet>(set), std::string(column(s.get(), 0)), std::string(column(s.get(), 1)),
                              std::string(column(s.get(), 3)), std::string(column(s.get(), 2))}});
        }
    }
    std::ranges::stable_sort(found, {}, [](const Found &f) {
        // Within a score a short title is closer to what was typed.
        return std::tuple(f.score, f.length, f.hit.set, f.order);
    });
    if (found.size() > limit) found.resize(limit);
    std::vector<IconHit> out;
    out.reserve(found.size());
    for (Found &f : found) out.push_back(std::move(f.hit));
    return out;
}

std::optional<IconHit> Assets::suggest(std::string_view name_or_issuer) const {
    // The rules are explained at brands() in tools/fetch_assets.py.
    constexpr int kAlways = 0, kSameSpelling = 2;      // 1 is: only for a domain
    for (const BrandGuess &g : brand_guesses(name_or_issuer)) {
        if (!g.domain.empty()) {
            const Statement own = query("SELECT slug FROM domain WHERE domain=?", g.domain);
            if (own && sqlite3_step(own.get()) == SQLITE_ROW) return brand(column(own.get(), 0));
            if (g.key.size() < 4) continue;
            // An address nobody recorded. "signal.com" is not signal.org's; but
            // a brand with a .com also has its country domains.
            const Statement s = query("SELECT slug FROM brand WHERE key=?1 AND rule=0 AND (EXISTS(SELECT 1 FROM domain WHERE domain=?1||'.com')"
                                      " OR NOT EXISTS(SELECT 1 FROM domain WHERE domain.slug=brand.slug))", g.key);
            if (g.common_domain && s && sqlite3_step(s.get()) == SQLITE_ROW) return brand(column(s.get(), 0));
            continue;
        }
        const Statement s = query("SELECT slug, rule FROM brand WHERE key=?", g.key);
        if (!s || sqlite3_step(s.get()) != SQLITE_ROW) continue;
        const int rule = sqlite3_column_int(s.get(), 1);
        auto hit = brand(column(s.get(), 0));
        if (rule == kAlways || (rule == kSameSpelling && hit && hit->title == g.text)) return hit;
    }
    return std::nullopt;
}

} // namespace npw
