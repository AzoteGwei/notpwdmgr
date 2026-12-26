// SPDX-License-Identifier: BSD-3-Clause
#pragma once
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

struct sqlite3;
struct sqlite3_stmt;

namespace npw {

enum class IconStyle : std::uint8_t { Twemoji, Lucide, System };
enum class IconSet : std::uint8_t { Twemoji, Lucide, Simple };

// A picked icon goes into the vault in one of the two forms it always had, so
// that older versions show it too: an emoji as "e:<emoji>" (IconHit::emoji),
// everything else drawn to a PNG and stored with Vault::add_icon ("i:<id>").
// A new prefix such as "b:github" would need no PNG, but older versions would
// fall back to the folder, and so would this one after the brand leaves
// Simple Icons, which happens twice a year.
struct IconHit {
    IconSet set = IconSet::Twemoji;
    std::string name;       // for lucide(), simple()
    std::string title;      // "red heart", "key round", "GitHub"
    std::string emoji;      // Twemoji only: the character, for "e:<emoji>" in the vault
    std::string colour;     // Simple Icons only: the brand's colour, "#181717"
};

// The fonts and icons that come with the program. Without them (a plain
// developer build) every lookup is empty and the system's fonts are used.
class Assets {
public:
    static const Assets &get();
    Assets(const Assets &) = delete;
    Assets &operator=(const Assets &) = delete;
    Assets(Assets &&) = delete;
    Assets &operator=(Assets &&) = delete;

    bool found() const { return db_ != nullptr; }
    const std::string &folder() const { return folder_; }
    std::string twemoji(std::string_view emoji) const;                       // SVG text, or empty
    std::string lucide(std::string_view name, std::string_view colour) const;
    static std::string lucide_for(std::string_view emoji);                   // "🔑" -> "key-round"
    // A logo of Simple Icons by its short name ("github"). Without a colour it gets the brand's own.
    std::string simple(std::string_view slug, std::string_view colour = {}) const;
    // The logo in white or black on a rounded square in the brand's colour.
    // Many brands are black or white, which alone disappears on one of the themes.
    std::string simple_tile(std::string_view slug) const;

    // Every icon in the program by name or keyword, best first; all words have
    // to match. Emoji have Chinese keywords too. An empty text lists everything.
    std::vector<IconHit> search(std::string_view text, std::size_t limit, std::optional<IconSet> only = {}) const;
    // The logo for an entry called "GitHub", "github.com" or "GitHub (work)".
    // Empty unless there is little doubt: "Root" is not the insurance company.
    std::optional<IconHit> suggest(std::string_view name_or_issuer) const;

private:
    struct Close { void operator()(sqlite3 *) const; };
    struct Finalize { void operator()(sqlite3_stmt *) const; };
    using Statement = std::unique_ptr<sqlite3_stmt, Finalize>;

    Assets();
    ~Assets() = default;
    std::string svg(const char *pack, std::string_view name) const;
    Statement query(const char *sql, std::string_view first = {}, std::string_view second = {}) const;
    std::optional<IconHit> brand(std::string_view slug) const;
    std::string folder_;
    std::unique_ptr<sqlite3, Close> db_;
};

} // namespace npw
