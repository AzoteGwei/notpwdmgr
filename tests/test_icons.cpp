// SPDX-License-Identifier: BSD-3-Clause
// Icon packs from outside, the SVG check, and reading a brand out of a name.
// With arguments: opens these real packs and says what is in them.
#include "../src/icon_name.hpp"
#include "../src/icon_pack.hpp"
#include "../src/svg_check.hpp"
#include "zip_maker.hpp"

#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <optional>
#include <sstream>
using namespace npw;

static int failed = 0, passed = 0;
#define CHECK(x) do { if (x) ++passed; else { ++failed; std::cerr << "FAIL " << __LINE__ << ": " #x "\n"; } } while (0)

static bool refuses(PackProblem why, const std::function<void()> &f) {
    try { f(); } catch (const PackError &e) {
        if (e.problem == why) return true;
        std::cerr << "  other reason: " << e.what() << "\n";
        return false;
    }
    std::cerr << "  accepted\n";
    return false;
}
static bool refuses(PackProblem why, const std::string &zip) { return refuses(why, [&] { IconPack::open(zip); }); }
static bool svg_is(SvgProblem why, const std::string &svg) {
    const SvgProblem got = check_svg(svg);
    if (got != why) std::cerr << "  got: " << describe(got) << "\n";
    return got == why;
}

static const std::string kSvg = R"(<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="M1 1h22v22z"/></svg>)";
static std::string svg(const std::string &inside, const std::string &attributes = R"(viewBox="0 0 24 24")") {
    return "<svg xmlns=\"http://www.w3.org/2000/svg\" " + attributes + ">" + inside + "</svg>";
}
static Entry entry(std::string name, std::string content = kSvg, const std::function<void(Entry &)> &change = {}) {
    Entry e;
    e.name = std::move(name);
    e.content = std::move(content);
    if (change) change(e);
    return e;
}
static const std::string kJson = R"({"uuid":"x","name":"Test pack","version":1,"icons":[
 {"name":"GitHub","filename":"icons/1/GitHub.svg","category":null,"issuer":["GitHub","GitHub Enterprise"]},
 {"name":"GitHub Alt","filename":"icons/2/GitHub.svg","category":"Variants","issuer":["GitHub"]},
 {"name":"1040.com","filename":"icons/1/1040.svg","issuer":["1040.com"]},
 {"name":"X","filename":"icons/1/x.svg","issuer":["X","Twitter"]},
 {"name":"Gone","filename":"icons/1/gone.svg","issuer":["Gone"]},
 {"name":"Bitmap","filename":"icons/1/bitmap.png","issuer":["Bitmap"]},
 {"name":"Up","filename":"../../etc/passwd.svg","issuer":["Up"]},
 "text", 7, null, ["a"], {}, {"name":5,"filename":[]}
]})";
static std::vector<Entry> good() {
    return {entry("icons/", "", [](Entry &e) { e.deflate = false; }), entry("icons/1/GitHub.svg"),
            entry("icons/2/GitHub.svg", svg("<circle r=\"3\"/>")), entry("icons/1/1040.svg"),
            entry("icons/1/x.svg", svg("<script>1</script>")), entry("icons/1/bitmap.png", "png"), entry("pack.json", kJson)};
}
static std::string with(const Entry &e) { auto all = good(); all.insert(all.begin() + 3, e); return make_zip(all); }

static void test_good_pack() {
    for (const bool deflate : {true, false}) {
        auto all = good();
        for (Entry &e : all) e.deflate = deflate && e.name != "icons/";
        const IconPack p = IconPack::open(make_zip(all, "a comment"));
        CHECK(p.name() == "Test pack");
        CHECK(p.icons().size() == 4 && p.skipped() == 9);
        CHECK(p.icons()[0].name == "GitHub" && p.icons()[0].issuers == (std::vector<std::string>{"GitHub", "GitHub Enterprise"}));
        CHECK(p.icons()[0].category.empty() && p.icons()[1].category == "Variants");
        CHECK(p.svg(0) == kSvg);
        CHECK(p.svg(1) == svg("<circle r=\"3\"/>"));
        CHECK(refuses(PackProblem::BadSvg, [&] { (void)p.svg(3); }));

        CHECK(p.suggest("GitHub") == 0 && p.suggest("github.com") == 0 && p.suggest("GitHub (work)") == 0 && p.suggest("github:me@example.com") == 0);
        CHECK(p.suggest("GitHub Enterprise") == 0 && p.suggest("1040.com") == 2 && p.suggest("Twitter") == 3 && p.suggest("X") == 3);
        CHECK(!p.suggest("") && !p.suggest("x") && !p.suggest("GitLab") && !p.suggest("me@github.com") && !p.suggest("github.io") && !p.suggest("Git"));
        CHECK(!p.suggest("me.github.io") && !p.suggest("x.com") && !p.suggest("GitHubber") && !p.suggest(std::string(5000, 'a')));
        CHECK(p.search("github", 10) == (std::vector<std::size_t>{0, 1}));
        CHECK(p.search("hub", 1).size() == 1 && p.search("", 100).size() == 4 && p.search("nothing", 100).empty());
    }
    const std::string zip = make_zip({entry("a.svg", kSvg, [](Entry &e) { e.deflate = false; }), entry("pack.json", R"({"icons":[{"name":"A","filename":"a.svg"}]})")});
    CHECK(IconPack::open(zip).icons().size() == 1);
}

static void test_hostile_zip() {
    CHECK(refuses(PackProblem::NotZip, std::string()));
    CHECK(refuses(PackProblem::NotZip, std::string("PK\5\6")));
    CHECK(refuses(PackProblem::NotZip, std::string(100000, 'x')));
    CHECK(refuses(PackProblem::TooLarge, std::string(kMaxPack + 1, 'x')));
    const std::string zip = make_zip(good());
    CHECK(refuses(PackProblem::NotZip, "#!/bin/sh\n" + zip));       // bytes in front
    CHECK(refuses(PackProblem::NotZip, zip + "x"));                 // bytes behind
    // the comment holds an end record of its own
    CHECK(refuses(PackProblem::NotZip, make_zip(good(), make_zip({}) + "tail")));
    CHECK(refuses(PackProblem::NotZip, make_zip(good(), make_zip({entry("pack.json", kJson)}))));
    {
        // ... that even works: two complete zips in one file
        const std::string inner = make_zip({entry("icons/1/GitHub.svg"), entry("pack.json", kJson)});
        const std::string outer = make_zip(good(), inner);
        std::string both = outer;
        const std::size_t shift = outer.size() - inner.size();
        const auto move = [&](std::size_t at) {
            std::uint32_t v = 0;
            for (std::size_t i = 4; i-- > 0;) v = v << 8 | static_cast<unsigned char>(both[at + i]);
            std::string moved;
            le(moved, v + static_cast<std::uint32_t>(shift), 4);
            both.replace(at, 4, moved);
        };
        move(both.size() - 6);
        for (std::size_t at = shift; (at = both.find("PK\1\2", at)) != both.npos; ++at) move(at + 42);
        CHECK(refuses(PackProblem::Damaged, both));
    }
    for (std::size_t cut = 0; cut < zip.size(); cut += 7) {
        try { IconPack::open(zip.substr(0, cut)); CHECK(!"a cut zip was accepted"); } catch (const PackError &) { ++passed; }
    }

    for (const char *name : {"../a.svg", "a/../b.svg", "/a.svg", "a\\b.svg", "C:a.svg", "C:/a.svg", "a//b.svg", "./a.svg", "a/.", "a/..", "..", "/", "//", "a\nb.svg",
                             "a\x01.svg", "\xff.svg", "\xc0\xae\xc0\xae/a.svg", "a\u202egvs.exe"})
        CHECK(refuses(PackProblem::BadName, with(entry(name, name[std::string_view(name).size() - 1] == '/' ? "" : kSvg))));
    CHECK(refuses(PackProblem::BadName, with(entry(std::string("a\0b.svg", 7)))));
    CHECK(refuses(PackProblem::BadName, with(entry(""))));
    CHECK(refuses(PackProblem::BadName, with(entry(std::string(600, 'n')))));

    CHECK(refuses(PackProblem::DuplicateName, with(entry("icons/1/GitHub.svg"))));
    CHECK(refuses(PackProblem::DuplicateName, with(entry("pack.json", "{}"))));
    for (const std::uint32_t flag : {1u, 1u << 6, 1u << 13})
        CHECK(refuses(PackProblem::Encrypted, with(entry("a", "a", [&](Entry &e) { e.flags |= flag; }))));
    CHECK(refuses(PackProblem::Unsupported, with(entry("a", "a", [](Entry &e) { e.flags |= 1u << 5; }))));
    for (const int method : {1, 9, 12, 14, 93, 95, 99}) CHECK(refuses(PackProblem::Unsupported, with(entry("a", "a", [&](Entry &e) { e.method = method; }))));
    CHECK(refuses(PackProblem::Unsupported, with(entry("a", "/etc/passwd", [](Entry &e) { e.attributes = 0120777u << 16; }))));

    // zip64
    const std::string extra64("\1\0\10\0\0\0\0\0\0\0\0\0", 12);
    CHECK(refuses(PackProblem::Zip64, with(entry("a", "a", [&](Entry &e) { e.extra = extra64; }))));
    CHECK(refuses(PackProblem::Zip64, with(entry("a", "a", [&](Entry &e) { e.local_extra = extra64; }))));
    CHECK(refuses(PackProblem::Zip64, with(entry("a", "a", [](Entry &e) { e.size_off = -2; }))));
    { std::string z = zip; for (std::size_t i = z.size() - 14; i < z.size() - 10; ++i) z[i] = '\xff'; CHECK(refuses(PackProblem::Zip64, z)); }
    { std::string z = zip; z.insert(z.size() - 22, std::string("PK\6\7") + std::string(16, '\0')); CHECK(refuses(PackProblem::Zip64, z)); }
    CHECK(refuses(PackProblem::Damaged, with(entry("a", "a", [](Entry &e) { e.extra = std::string("\7\0\377\0x", 5); }))));
    CHECK(refuses(PackProblem::Damaged, with(entry("a", "a", [](Entry &e) { e.extra = "x"; }))));

    // headers that lie
    CHECK(refuses(PackProblem::Damaged, with(entry("a", "abc", [](Entry &e) { e.local_name = "b"; }))));
    CHECK(refuses(PackProblem::Damaged, with(entry("a", "abc", [](Entry &e) { e.local_size_off = 1; }))));
    CHECK(refuses(PackProblem::Damaged, with(entry("a", "abc", [](Entry &e) { e.offset = 7; }))));
    CHECK(refuses(PackProblem::Damaged, with(entry("a", "abc", [](Entry &e) { e.offset = 0x7fffffff; }))));
    CHECK(refuses(PackProblem::Damaged, with(entry("a", "abc", [](Entry &e) { e.deflate = false; e.size_off = 1; }))));
    CHECK(refuses(PackProblem::Damaged, with(entry("dir/", "abc"))));
    // the same bytes under the same name, listed twice
    CHECK(refuses(PackProblem::Overlap, [&] {
        auto all = good();
        Entry twice = all[1];
        twice.offset = 36;      // behind "icons/", which has 30 + 6 bytes
        all.push_back(twice);
        IconPack::open(make_zip(all));
    }));
    // a file that swallows the next one
    CHECK(refuses(PackProblem::Overlap, with(entry("a", "abc", [](Entry &e) { e.packed_off = 40; }))));

    const auto json_entry = [&](const std::function<void(Entry &)> &change) {
        auto all = good();
        change(all.back());
        return make_zip(all);
    };
    CHECK(refuses(PackProblem::Damaged, json_entry([](Entry &e) { e.crc_off = 1; })));
    CHECK(refuses(PackProblem::Damaged, json_entry([](Entry &e) { e.size_off = 1; })));
    CHECK(refuses(PackProblem::Damaged, json_entry([](Entry &e) { e.size_off = -1; })));
    CHECK(refuses(PackProblem::Damaged, json_entry([](Entry &e) { e.packed_off = -1; })));
    CHECK(refuses(PackProblem::Damaged, json_entry([](Entry &e) { e.deflate = false; e.method = 8; })));

    // bombs
    CHECK(refuses(PackProblem::SuspiciousRatio, with(entry("a", std::string(10 << 20, 'a')))));
    // claims little, unpacks to much: found out without unpacking all of it
    CHECK(refuses(PackProblem::Damaged, json_entry([](Entry &e) { e.content = std::string(10 << 20, ' '); e.size_off = 100 - (10 << 20); })));
    CHECK(refuses(PackProblem::TooLarge, with(entry("a", "a", [](Entry &e) { e.size_off = 300 << 20; e.packed_off = 4 << 20; }))));
    {
        std::vector<Entry> many;
        for (std::size_t i = 0; i <= kMaxPackEntries; ++i) many.push_back(entry(std::to_string(i), "", [](Entry &e) { e.deflate = false; }));
        CHECK(refuses(PackProblem::TooManyEntries, make_zip(many)));
    }
}

static void test_json() {
    const auto pack = [](const std::string &json) { return make_zip({entry("a.svg"), entry("pack.json", json)}); };
    CHECK(refuses(PackProblem::NoPackJson, make_zip({entry("a.svg")})));
    CHECK(refuses(PackProblem::NoPackJson, make_zip({entry("sub/pack.json", kJson)})));
    CHECK(refuses(PackProblem::NoPackJson, make_zip({})));
    for (const char *bad : {"", "null", "[]", "1", "{", "{\"icons\":[}", "{\"icons\":{}}", "{\"icons\":null}", "{}", "{'icons':[]}", "{\"icons\":[],}",
                            "{\"icons\":[]} x", "{\"icons\":[NaN]}", "/**/{\"icons\":[]}", "\xff{\"icons\":[]}", "{\"icons\":[\"\xc3\"]}"})
        CHECK(refuses(PackProblem::BadPackJson, pack(bad)));
    CHECK(refuses(PackProblem::BadPackJson, pack(std::string("{\"icons\":[]}\0", 13))));
    CHECK(refuses(PackProblem::BadPackJson, pack("{\"icons\":" + std::string(3000, '[') + std::string(3000, ']') + "}")));
    CHECK(refuses(PackProblem::NoIcons, pack("{\"icons\":[]}")));
    CHECK(refuses(PackProblem::NoIcons, pack(R"({"icons":[{"name":"a\nb","filename":"a.svg"},{"name":"\u202ea","filename":"a.svg"},{"name":"","filename":"a.svg"}]})")));
    CHECK(refuses(PackProblem::NoIcons, pack("{\"icons\":[{\"name\":\"" + std::string(201, 'n') + "\",\"filename\":\"a.svg\"}]}")));
    const IconPack p = IconPack::open(pack(R"({"name":5,"icons":[{"name":"A","filename":"a.svg","issuer":"text","category":7},
        {"name":"B","filename":"a.svg","issuer":[1,null,["x"],"","ok"]},{"name":"C","filename":"a.svg","issuer":{"k":"v"}}]})"));
    CHECK(p.name().empty() && p.icons().size() == 3 && p.icons()[0].category.empty());
    CHECK(p.icons()[1].issuers == std::vector<std::string>{"ok"});
    std::string many = "{\"icons\":[";
    for (int i = 0; i < 20001; ++i) many += "1,";
    CHECK(refuses(PackProblem::TooManyEntries, pack(many + "1]}")));
}

static void test_svg() {
    using enum SvgProblem;
    CHECK(svg_is(None, kSvg));
    CHECK(svg_is(None, "\xef\xbb\xbf<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<!-- made by hand -->\n" + kSvg + "\n"));
    CHECK(svg_is(None, svg("<title>A &amp; B</title><defs><linearGradient id=\"a\" x1=\"26076\"/><linearGradient id='b' xlink:href=\"#a\"/></defs>"
                           "<style>.a{fill:url(#a)} .b{stroke-width:2px;stroke-dasharray:2}</style><rect class=\"a\" width=\"100%\" height=\"24px\" style=\"fill:#fff\"/>")));
    CHECK(svg_is(None, svg("<path d=\"M12 0a12 12 0 1124 24A1 1 0 01.5.5M1e1-3.5.5z\"/>")));      // flags without spaces
    CHECK(svg_is(None, svg("<g transform=\"translate(4.8, 4.8) scale(.01)\"><path d=\"M0 0h10240\"/></g>")));
    CHECK(svg_is(None, svg("<path d=\"\"/>", "width=\"24\" height=\"24\"")));
    CHECK(svg_is(None, svg("<path d=\"M0 0a5000 5000 0 0 1 9 9\"/>")) && svg_is(WildNumber, svg("<path d=\"M0 0a5000 5000 0 1 1 9 9\"/>")));
    CHECK(svg_is(TooLarge, svg(std::string(kMaxSvg, ' '))));
    CHECK(svg_is(NotText, svg("\xff")) && svg_is(NotText, svg(std::string("\0", 1))) && svg_is(NotText, svg("\x1b")));
    CHECK(svg_is(NotText, std::string("\xff\xfe<\0s\0v\0g\0", 10)));
    CHECK(svg_is(NotSvg, "") && svg_is(NotSvg, "hello") && svg_is(NotSvg, "<html></html>") && svg_is(NotSvg, "<!-- x -->"));
    CHECK(svg_is(Doctype, "<!DOCTYPE svg [<!ENTITY a \"b\">]>" + kSvg) && svg_is(Doctype, svg("<![CDATA[x]]>")) && svg_is(Doctype, svg("<title>&lol;</title>")));
    for (const char *s : {"<script>1</script>", "<SCRIPT/>", "<svg:script/>", "<foreignObject/>", "<animate/>", "<animateTransform/>", "<set/>",
                          "<path onload=\"x\"/>", "<path ONCLICK=\"x\"/>", "<a href=\"javascript:x\"/>", "<path fill=\" JavaScript:x\"/>"})
        CHECK(svg_is(Script, svg(s)));
    CHECK(svg_is(Image, svg("<image href=\"#a\"/>")) && svg_is(Image, svg("<x:Image/>")) && svg_is(Image, svg("<feImage/>")));
    for (const char *s : {"<use href=\"http://example.com/a.svg#b\"/>", "<use xlink:href=\"b.svg\"/>", "<a href=\"data:text/html,x\"/>", "<path fill=\"url(http://x/#a)\"/>",
                          "<path fill=\"url( 'file:///etc/passwd')\"/>", "<path style=\"fill:URL(//x)\"/>", "<style>@import 'x';</style>", "<style>a{fill:\\75rl(x)}</style>",
                          "<style>a{fill:url(x)}</style>", "<g xml:base=\"http://x/\"/>"})
        CHECK(svg_is(ExternalReference, svg(s)));
    for (const char *s : {"<g>", "</g>", "<g></path>", "<path d=\"M0 0\" d=\"M1 1\"/>", "<path d=M0/>", "<path d/>", "<path d=\"M0 0/>", "<path d=\"M0 0\"fill=\"red\"/>",
                          "<path d=\"M0 0 5\" x=\"a>b\"/>", "< path/>", "<path d=\"1 1\"/>", "<path d=\"M0 0 B1 1\"/>", "<path d=\"M0 0a1 1 0 5 0 1 1\"/>", "<svg/>",
                          "<!-- <path d=\"M0 0\"/> -->", "<!-- open", "<?php x ?>", "<style><g>a</g></style>", "<title>a & b</title>", "<path transform=\"scale\"/>", "<"})
        CHECK(svg_is(Malformed, svg(s)));
    // nanosvg reads past the end of the text for these
    CHECK(svg_is(Malformed, svg("<path fill=\"url(#a\"/>")) && svg_is(Malformed, svg("<path style=\"fill:url(#a;stroke:url(#b)\"/>")));
    CHECK(svg_is(Malformed, kSvg + kSvg) && svg_is(Malformed, kSvg + "x") && svg_is(Malformed, "<svg viewBox=\"0 0 24 24\">"));
    for (const char *a : {"", "viewBox=\"0 0 0 0\"", "viewBox=\"0 0 24\"", "viewBox=\"0 0 -1 24\"", "viewBox=\"0 0 24 2400\"", "viewBox=\"0 0 1e-9 1e-9\"", "viewBox=\"0 0 1e9 1e9\"",
                          "viewBox=\"1e6 0 24 24\"", "width=\"1\" height=\"9999\" viewBox=\"0 0 24 24\"", "width=\"24\"", "width=\"0\" viewBox=\"0 0 24 24\"", "width=\"inf\" viewBox=\"0 0 24 24\""})
        CHECK(svg_is(BadSize, svg("", a)));
    for (const char *s : {"<path d=\"M0 0h1e9\"/>", "<path d=\"M0 0h1e999\"/>", "<circle r=\"99999\"/>", "<circle r=\"20in\"/>", "<circle r=\"nan\"/>", "<path stroke-width=\"1000\"/>",
                          "<path style=\"stroke-width: 9e9\"/>", "<style>a{stroke-width:9e9}</style>", "<path stroke-width=\"5em\"/>",
                          "<g transform=\"scale(100)\"><g transform=\"matrix(100 0 0 100 0 0)\"><path d=\"M0 0h1\"/></g></g>", "<g transform=\"skewX(89.99999)\"><path d=\"M0 0h1\"/></g>",
                          "<path style=\"transform:scale(9999)\"/>", "<path d=\"M0 0h300h300\" stroke-dasharray=\".001\"/>", "<path d=\"M0 0h10\" stroke-dasharray=\"0 1e-9\"/>", "<path d=\"M0 0h99h99h99\" style=\"stroke-dasharray:.05\"/>",
                          "<path d=\"M100000000000000000000000000000000000000000000000000000000000000000000e-70 0\"/>", "<polygon points=\"0 0 1e8 5\"/>"})
        CHECK(svg_is(WildNumber, svg(s)));
    std::string many, deep, wide = "<g";
    for (std::size_t i = 0; i < kMaxSvgElements; ++i) many += "<g/>";
    for (int i = 0; i < 70; ++i) { deep += "<g>"; wide += " a" + std::to_string(i) + "=\"\""; }
    CHECK(svg_is(TooComplex, svg(many)) && svg_is(TooComplex, svg(deep)) && svg_is(TooComplex, svg(wide + "/>")));
}

static void test_names() {
    const auto keys = [](const char *s) { std::string out; for (const BrandGuess &g : brand_guesses(s)) out += g.key + (g.domain.empty() ? "" : "@" + g.domain) + (g.common_domain ? "+" : "") + " "; return out; };
    CHECK(keys("GitHub") == "github ");
    CHECK(keys("  GitHub (work) ") == "githubwork github ");
    CHECK(keys("GitHub: me@example.com") == "github " && keys("GitHub:me") == "githubme github ");
    CHECK(keys("GitHub backup codes") == "githubbackupcodes githubbackup github ");
    CHECK(keys("GitHub 恢復碼") == "github恢復碼 github ");
    CHECK(keys("Disney+") == "disneyplus " && keys("H&M") == "handm " && keys("C#") == "csharp ");
    CHECK(keys("https://user:pw@www.github.com:443/login?x=y") == "github@github.com+ ");
    CHECK(keys("https://github.com@evil.example/") == "evil@evil.example ");
    CHECK(keys("https://evil.example\\@github.com/") == "evil@evil.example ");
    CHECK(keys("accounts.google.co.uk") == "accountsgooglecouk google@google.co.uk+ ");
    CHECK(keys("me.github.io") == "megithubio github@github.io ");
    CHECK(keys("me@github.com").empty() && keys("192.168.0.1") == "19216801 " && keys("").empty() && keys("()").empty());
    for (const char *s : {".", "..", "a..b", ".com", "a.", "://", "http://", ":", "- ", "[", "\xff\xff", "com.uk", "-.-"}) (void)brand_guesses(s);
    ++passed;
}

static int show(int count, char **paths) {
    for (int i = 1; i < count; ++i) {
        const std::ifstream f(paths[i], std::ios::binary);
        std::stringstream s;
        s << f.rdbuf();
        try {
            const IconPack p = IconPack::open(s.str());
            std::map<std::string, int> bad;
            std::size_t bytes = 0;
            for (std::size_t n = 0; n < p.icons().size(); ++n) {
                try { bytes += p.svg(n).size(); } catch (const PackError &e) { ++bad[p.icons()[n].name + ": " + e.what()]; }
            }
            std::cout << paths[i] << ": \"" << p.name() << "\", " << p.icons().size() << " icons, " << p.skipped() << " skipped, " << bytes << " bytes of SVG, "
                      << bad.size() << " refused\n";
            for (const auto &[what, n] : bad) std::cout << "  " << what << "\n";
            for (const char *q : {"GitHub", "github.com", "Steam", "Google (work)", "Amazon", "Microsoft: me@example.com", "Root", "Nothing at all"}) {
                const auto hit = p.suggest(q);
                std::cout << "  " << q << " -> " << (hit ? p.icons()[*hit].name : "-") << "\n";
            }
        } catch (const PackError &e) {
            std::cout << paths[i] << ": " << e.what() << "\n";
            return 1;
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 1) return show(argc, argv);
    test_good_pack();
    test_hostile_zip();
    test_json();
    test_svg();
    test_names();
    std::cout << passed << " passed, " << failed << " failed\n";
    return failed != 0;
}
