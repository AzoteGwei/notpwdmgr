// SPDX-License-Identifier: BSD-3-Clause
#include "../src/icon_catalogue.hpp"
#include "zip_maker.hpp"

#include <algorithm>
#include <iostream>
#include <set>
using namespace npw;

static int failed = 0, passed = 0;
#define CHECK(x) do { if (x) ++passed; else { ++failed; std::cerr << "FAIL " << __LINE__ << ": " #x "\n"; } } while (0)

static std::string pack(const std::string &name) {
    const std::string svg = R"(<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 2 2"><path d="M0 0h2v2z"/></svg>)";
    return make_zip({{"pack.json", R"({"uuid":"1","name":")" + name + R"(","version":1,"icons":[
        {"name":"Microsoft","filename":"SVG/ms.svg","category":"","issuer":["Microsoft"]},
        {"name":"GitHub Alt","filename":"SVG/gh.svg","category":"","issuer":["GitHub"]},
        {"name":"Broken","filename":"SVG/bad.svg","category":"","issuer":["Broken"]}]})"},
        {"SVG/ms.svg", svg}, {"SVG/gh.svg", svg}, {"SVG/bad.svg", "<svg><script/></svg>"}});
}

int main() {
    IconCatalogue c;
    const auto first = c.find("");
    CHECK(first.size() >= 55 && first.front().emoji == "📁" && first[3].emoji == "🔑" && first == c.find("  "));
    CHECK(!c.pack() && c.find("", IconSource::Pack).empty() && !c.suggest("Microsoft") && !c.suggest(""));

    const bool assets = Assets::get().found();
    if (assets) {
        const auto all = c.find("");
        CHECK(all.size() == Assets::get().search("", 100000).size());
        std::set<std::pair<IconSource, std::string>> names;
        for (const IconOffer &o : all) names.emplace(o.source, o.name);
        CHECK(names.size() == all.size());                 // each once, also the ones that were moved to the front
        for (std::size_t i = 0; i < 55; ++i) CHECK(!c.svg(all[i]).empty() && all[i].title != all[i].emoji);
        CHECK(c.find("github").front().name == "github" && c.find("lock", IconSource::Lucide).front().name == "lock");
        CHECK(c.find("key", IconSource::Twemoji).front().emoji == "🔑");
        CHECK(c.suggest("GitHub")->source == IconSource::Simple && c.svg(*c.suggest("GitHub")).find("<rect") != std::string::npos);
        CHECK(c.svg(c.find("key", IconSource::Lucide).front()).find("currentColor") == std::string::npos);
    } else {
        std::cout << "not tested without icons.db: the program's own icons\n";
    }

    c.load_pack(pack("One"));
    CHECK(c.pack() && c.pack()->name() == "One" && c.find("", IconSource::Pack).size() == 3);
    CHECK(c.find("").front().emoji == "📁" && c.find("").back().source == IconSource::Pack);
    CHECK(c.find("microsoft").front().title == "Microsoft" && c.find("github").front().title == "GitHub Alt");
    CHECK(c.suggest("Microsoft (work)")->title == "Microsoft" && c.suggest("GitHub")->source == IconSource::Pack);
    const IconOffer ms = *c.suggest("Microsoft"), broken = c.find("broken", IconSource::Pack).front();
    CHECK(c.svg(ms).starts_with("<svg") && c.svg(broken).empty());

    // A bad one leaves the good one, and a new one does not give a wrong picture for an old choice.
    try { c.load_pack("PK nonsense"); CHECK(false); }
    catch (const PackError &e) { CHECK(e.problem == PackProblem::NotZip); }
    CHECK(c.pack() && c.pack()->name() == "One");
    IconOffer old = ms;
    old.name = "Something else";
    CHECK(c.svg(old).empty());
    old = ms;
    old.in_pack = 99;
    CHECK(c.svg(old).empty());

    std::cout << passed << " passed, " << failed << " failed\n";
    return failed != 0;
}
