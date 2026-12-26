// SPDX-License-Identifier: BSD-3-Clause
#pragma once
#include <string>
#include <string_view>

struct sqlite3;

namespace npw {

enum class IconStyle { Twemoji, Lucide, System };

// The fonts and icons that come with the program. Without them (a plain
// developer build) every lookup is empty and the system's fonts are used.
class Assets {
public:
    static const Assets &get();
    Assets(const Assets &) = delete;
    Assets &operator=(const Assets &) = delete;

    bool found() const { return db_ != nullptr; }
    const std::string &folder() const { return folder_; }
    std::string twemoji(std::string_view emoji) const;                       // SVG text, or empty
    std::string lucide(std::string_view name, std::string_view colour) const;
    static std::string lucide_for(std::string_view emoji);                   // "🔑" -> "key-round"

private:
    Assets();
    ~Assets();
    std::string svg(const char *pack, std::string_view name) const;
    std::string folder_;
    sqlite3 *db_ = nullptr;
};

} // namespace npw
