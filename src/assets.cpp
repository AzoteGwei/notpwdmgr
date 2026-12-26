// SPDX-License-Identifier: BSD-3-Clause
#include "assets.hpp"
#include "wiped_memory.hpp"

#include <algorithm>
#include <array>
#include <filesystem>
#include <format>
#include <sqlite3.h>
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
        sqlite_uses_wiped_memory();       // this is the first use of SQLite
        // immutable: the file sits in a read-only image, so no lock files.
        if (sqlite3_open_v2(("file:" + folder_ + "/icons.db?immutable=1").c_str(), &db_, SQLITE_OPEN_READONLY | SQLITE_OPEN_URI,
                            nullptr) != SQLITE_OK) {
            sqlite3_close(db_);
            db_ = nullptr;
        }
        return;
    }
}

Assets::~Assets() { sqlite3_close(db_); }

std::string Assets::svg(const char *pack, std::string_view name) const {
    sqlite3_stmt *s = nullptr;
    if (!db_ || sqlite3_prepare_v2(db_, "SELECT svg FROM icon WHERE pack=? AND name=?", -1, &s, nullptr) != SQLITE_OK) return {};
    sqlite3_bind_text(s, 1, pack, -1, SQLITE_STATIC);
    sqlite3_bind_text(s, 2, name.data(), static_cast<int>(name.size()), SQLITE_STATIC);
    std::string out;
    if (sqlite3_step(s) == SQLITE_ROW) out = reinterpret_cast<const char *>(sqlite3_column_text(s, 0));
    sqlite3_finalize(s);
    return out;
}

std::string Assets::twemoji(std::string_view emoji) const { return svg("twemoji", twemoji_name(emoji)); }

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

} // namespace npw
