// SPDX-License-Identifier: BSD-3-Clause
// The list in the About window against what the build really takes: the lock
// files, the libraries that are linked, and the folder of licences.
#include "components.hpp"

#include <algorithm>
#include <filesystem>
#include <format>
#include <fstream>
#include <iostream>
#include <iterator>
#include <openssl/crypto.h>
#include <regex>
#include <set>
#include <sqlite3.h>
#include <string>
#include <wx/version.h>
#include <zlib.h>

namespace fs = std::filesystem;
using npw::kComponents;

namespace {
int failed = 0;
void check(bool good, const std::string &what) {
    if (good) return;
    ++failed;
    std::cerr << "FAIL " << what << "\n";
}
std::string read(const fs::path &p) {
    std::ifstream f(p, std::ios::binary);
    check(f.is_open(), "no file " + p.string());
    return {std::istreambuf_iterator<char>(f), {}};
}
std::string version(std::string_view name) {
    const auto *c = std::ranges::find(kComponents, name, &npw::Component::name);
    check(c != kComponents.end(), "not listed: " + std::string(name));
    return c == kComponents.end() ? "" : std::string(c->version);
}
void has(const std::string &text, const std::string &wanted, const std::string &where) {
    check(text.contains(wanted), where + " does not say " + wanted);
}
std::string pragma(const char *sql) {
    sqlite3 *db = nullptr;
    std::string out;
    if (sqlite3_open(":memory:", &db) == SQLITE_OK)
        sqlite3_exec(db, sql, [](void *to, int, char **value, char **) { *static_cast<std::string *>(to) = value[0] ? value[0] : ""; return 0; }, &out, nullptr);
    sqlite3_close(db);
    return out;
}
// Name ID 5 is "Version 2.015; ...", in the font of a collection that comes first.
double font_revision(const fs::path &p) {
    const std::string d = read(p);
    const auto u32 = [&](std::size_t at) { std::uint32_t n = 0; for (int i = 0; i < 4; ++i) n = n << 8 | static_cast<unsigned char>(d.at(at + static_cast<std::size_t>(i))); return n; };
    const std::size_t font = d.starts_with("ttcf") ? u32(12) : 0;
    for (std::size_t t = font + 12; t < font + 12 + std::size_t{16} * (u32(font + 4) >> 16); t += 16)
        if (d.compare(t, 4, "head") == 0) return u32(u32(t + 8) + 4) / 65536.0;
    return 0;
}
} // namespace

int main(int, char **argv) try {
    const fs::path root = argv[1];
    std::set<std::string> listed{"meson.build"};
    for (const npw::Component &c : kComponents) {
        check(!c.name.empty() && !c.licence.empty() && (!c.here || !c.version.empty()), "empty field: " + std::string(c.name));
        const fs::path text = c.file == "LICENSE" ? root / c.file : root / "licenses" / c.file;
        check(fs::exists(text) && fs::file_size(text) > 50, "no licence text " + text.string());
        listed.emplace(c.file);
    }
    for (const auto &f : fs::directory_iterator(root / "licenses"))
        check(listed.contains(f.path().filename().string()), "not in the About window: " + f.path().string());

    const std::string assets = read(root / "tools/assets.lock"), programs = read(root / "tools/programs.lock"),
        sq = read(root / "tools/build-sq.sh"), deps = read(root / "tools/build-deps.sh");
    has(assets, "\ntwemoji-" + version("Twemoji") + ".tar.gz ", "assets.lock");
    has(assets, "/v" + version("Twemoji Mozilla") + "/", "assets.lock");
    has(assets, "\nlucide-static-" + version("Lucide") + ".tgz ", "assets.lock");
    has(assets, "\nsimple-icons-" + version("Simple Icons") + ".tgz ", "assets.lock");
    has(assets, "CLDR " + version("Unicode CLDR") + ".", "assets.lock");
    has(programs, "\nage-v" + version("age") + "-", "programs.lock");
    has(sq, "SQ=" + version("sq") + " ", "build-sq.sh");
    has(read(root / "licenses/sq.txt"), "sq " + version("sq") + " ", "licenses/sq.txt");
    has(read(root / "licenses/age.txt"), "age " + version("age") + " ", "licenses/age.txt");
    has(deps, "runtime-x86_64 " + version("AppImage runtime"), "build-deps.sh");
    has(read(root / "tools/trusted_root.lock"), "/" + version("Sigstore trusted root"), "trusted_root.lock");
    if (fs::exists(root / "assets/NotoSans.ttf"))
        for (const auto &[name, file] : {std::pair{"Noto Sans", "NotoSans.ttf"}, {"Noto Sans Mono", "NotoSansMono.ttf"}, {"Noto Sans CJK", "NotoSansCJK-VF.ttc"}})
            check(std::format("{:.3f}", font_revision(root / "assets" / file)) == version(name), std::string(file) + " is not version " + version(name));

    has(pragma("PRAGMA cipher_version") + " ", version("SQLCipher") + " ", "SQLCipher itself");
    check(sqlite3_libversion() == version("SQLite"), "SQLite is " + std::string(sqlite3_libversion()));
    check(OpenSSL_version(OPENSSL_VERSION_STRING) == version("OpenSSL (libcrypto)"), "OpenSSL is " + std::string(OpenSSL_version(OPENSSL_VERSION_STRING)));
    has(std::string(zlibVersion()) + ".", version("zlib") + ".", "zlib itself");
    has(version("wxWidgets"), std::format("{}.{}.{}", wxMAJOR_VERSION, wxMINOR_VERSION, wxRELEASE_NUMBER), "The list");
    if (failed) return 1;
    std::cout << kComponents.size() << " components\n";
} catch (const std::exception &e) {
    std::cerr << e.what() << "\n";
    return 1;
}
