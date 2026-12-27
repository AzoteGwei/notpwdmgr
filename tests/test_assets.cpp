// SPDX-License-Identifier: BSD-3-Clause
// The icons that come with the program: icons.db as tools/fetch_assets.py makes it.
#include "../src/assets.hpp"
#include "../src/svg_check.hpp"

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <map>
#include <set>
using namespace npw;

static int failed = 0, passed = 0;
#define CHECK(x) do { if (x) ++passed; else { ++failed; std::cerr << "FAIL " << __LINE__ << ": " #x "\n"; } } while (0)

static bool finds(const char *text, IconSet set, const char *name, std::size_t among = 5) {
    std::string got;
    for (const IconHit &h : Assets::get().search(text, among, set)) {
        if (h.name == name) return true;
        got += h.name + ", ";
    }
    std::cerr << "  \"" << text << "\" gives " << got << "\n";
    return false;
}
static bool suggests(const char *text, const char *slug) {
    const auto h = Assets::get().suggest(text);
    const std::string got = h ? h->name : "";
    if (got != slug) std::cerr << "  \"" << text << "\" gives \"" << got << "\"\n";
    return got == slug;
}

// A copy of this test, in a folder whose name means something in an address.
static bool found_in_odd_folder() {
    namespace fs = std::filesystem;
    std::string where = (fs::temp_directory_path() / "npw#1?a=b%41.XXXXXX").string();
    if (!mkdtemp(where.data())) return false;
    fs::copy_file("/proc/self/exe", where + "/test");
    fs::create_symlink(fs::read_symlink("/proc/self/exe").parent_path() / "icons.db", where + "/icons.db");
    const int status = std::system(("'" + where + "/test' only-look").c_str());
    fs::remove_all(where);
    return status == 0;
}

int main(int argc, char **) {
    const Assets &a = Assets::get();
    if (argc > 1) return a.search("", 1).empty() ? 1 : 0;
    if (a.search("", 1).empty()) {
        std::cout << "skipped: no icons.db, or one from an older version; run tools/fetch_assets.py\n";
        return 77;       // Meson's code for a skipped test
    }

    const auto all = a.search("", 100000);
    std::map<IconSet, std::size_t> count;
    std::set<std::pair<IconSet, std::string>> names;
    int empty = 0;
    std::map<std::string, int> refused;
    for (const IconHit &h : all) {
        ++count[h.set];
        names.emplace(h.set, h.name);
        // What the search shows has to be there under the name it gives, and
        // the check for foreign icons has to accept every one of ours.
        for (const std::string &s : {h.set == IconSet::Twemoji ? a.twemoji(h.emoji) : h.set == IconSet::Lucide ? a.lucide(h.name, "#123456") : a.simple(h.name),
                                     h.set == IconSet::Simple ? a.simple_tile(h.name) : a.lucide("key", "red")}) {
            if (s.empty()) { ++empty; std::cerr << "  no picture: " << h.name << "\n"; }
            else if (const SvgProblem p = check_svg(s); p != SvgProblem::None) { std::cerr << "  " << h.name << ": " << describe(p) << "\n"; ++refused[h.name]; }
        }
    }
    CHECK(empty == 0 && refused.empty());
    CHECK(names.size() == all.size());
    CHECK(found_in_odd_folder());
    CHECK(count[IconSet::Twemoji] > 3900 && count[IconSet::Lucide] > 1500 && count[IconSet::Simple] > 3300);

    CHECK(a.simple("github").find("fill=\"#181717\"") != std::string::npos);
    CHECK(a.simple("github", "#ffffff").find("fill=\"#ffffff\"") != std::string::npos);
    CHECK(a.simple("no such brand").empty() && a.simple_tile("no such brand").empty() && a.simple("../github").empty() && a.simple("").empty());
    CHECK(a.simple_tile("github").find("fill=\"#ffffff\"") != std::string::npos);
    CHECK(a.simple_tile("snapchat").find("fill=\"#1a1a1a\"") != std::string::npos);      // yellow needs a dark logo
    for (const char *e : {"🔑", "🗝️", "❤️", "👁️\u200d🗨️", "🇹🇼", "👨\u200d👩\u200d👧", "#️⃣", "🧑🏽\u200d💻"}) CHECK(!a.twemoji(e).empty());
    // logos that must not be shipped
    for (const char *s : {"gnuprivacyguard", "letsencrypt", "sass", "tauri", "broadcom", "anki", "vuedotjs"}) CHECK(a.simple(s).empty());

    CHECK(finds("key", IconSet::Twemoji, "1f511", 2) && finds("key", IconSet::Lucide, "key", 1) && finds("KEY round", IconSet::Lucide, "key-round", 1));
    CHECK(finds("password", IconSet::Lucide, "lock") || finds("password", IconSet::Lucide, "key-round", 20));
    CHECK(finds("鑰匙", IconSet::Twemoji, "1f511") && finds("钥匙", IconSet::Twemoji, "1f511") && finds("銀行", IconSet::Twemoji, "1f3e6") && finds("台灣", IconSet::Twemoji, "1f1f9-1f1fc"));
    CHECK(finds("credit card", IconSet::Twemoji, "1f4b3", 1) && finds("waving hand", IconSet::Twemoji, "1f44b", 1));
    CHECK(finds("github", IconSet::Simple, "github", 1) && finds("twitter", IconSet::Simple, "x", 3) && finds("aeromexico", IconSet::Simple, "aeromexico", 1));
    CHECK(a.search("github", 5).front().name == "github");
    CHECK(a.search("zzzzqqqq", 5).empty() && a.search("hand", 7).size() == 7 && a.search("hand", 0).empty());
    CHECK(a.search("%", 500).size() < 20 && a.search("' OR 1=1 --", 5).empty() && a.search("_", 5).size() == 5);
    // skin tones do not crowd out the rest
    for (const IconHit &h : a.search("hand", 30)) CHECK(h.title.find("skin tone") == std::string::npos);
    CHECK(finds("waving hand dark", IconSet::Twemoji, "1f44b-1f3ff"));

    for (const auto &[text, slug] : std::map<const char *, const char *>{
             {"GitHub", "github"}, {"github", "github"}, {"github.com", "github"}, {"GitHub (work)", "github"}, {"GitHub: alice@example.com", "github"},
             {"https://www.github.com/login", "github"}, {"Google - family", "google"}, {"accounts.google.com", "google"}, {"google.co.uk", "google"},
             {"Steam", "steam"}, {"PayPal password", "paypal"}, {"Twitter", "x"}, {"X", "x"}, {"x.com", "x"}, {"Discord 帳號", "discord"}, {"Proton", "proton"}, {"proton.me", "proton"},
             {"signal.org", "signal"}, {"wikipedia.org", ""}, {"Node.js", "nodedotjs"}, {"dotnet", "dotnet"}, {"Stack Overflow", "stackoverflow"}, {"HP", "hp"}, {"box.com", "box"},
             {"notion.so", "notion"}, {"notion.com", "notion"}, {"T-Mobile", "deutschetelekom"}, {"Aeroméxico", "aeromexico"}, {"AEROMÉXICO", "aeromexico"}, {"Bitwarden", "bitwarden"},
             // No answer is better than a wrong one.
             {"", ""}, {"Root", ""}, {"root (server)", ""}, {"Notes", ""}, {"Wire", ""}, {"Mix", ""}, {"Charles", ""}, {"Monica", ""}, {"x", ""}, {"hp", ""}, {"R", ""}, {"C", ""}, {"Go", ""},
             {"Bank", ""}, {"Home", ""}, {"Key", ""}, {"Work", ""}, {"Visa", ""}, {"Box", ""}, {"HDB", ""}, {"alice@github.com", ""}, {"alice.github.io", ""}, {"signal.com", ""},
             {"https://github.com@evil.example/", ""}, {"github.com.evil.example", ""}, {"githubb", ""}, {"My GitHub backup server", ""}, {"Amazon", ""}, {"Microsoft", ""},
             {"個人", ""}, {"銀行", ""}, {"GitHub and GitLab", ""}})
        CHECK(suggests(text, slug));

    const auto begin = std::chrono::steady_clock::now();
    for (int i = 0; i < 20; ++i) (void)a.search("hand wave", 50);
    std::cout << "one search takes " << std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - begin).count() / 20 << " ms\n";
    std::cout << passed << " passed, " << failed << " failed\n";
    return failed != 0;
}
