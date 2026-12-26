// SPDX-License-Identifier: BSD-3-Clause
// The reader of icon packs with libFuzzer. A checksum or a length that does not
// fit ends most mutated zips at once, so the first byte chooses what the rest is:
// a whole zip, the headers of a zip that is put together again around them, the
// pack.json of a correct zip, one SVG, or a name.
#include "../zip_maker.hpp"
#include "icon_name.hpp"
#include "icon_pack.hpp"
#include "svg_check.hpp"

#include <algorithm>
#include <cstdlib>

using namespace npw;

namespace {

void require(bool ok) { if (!ok) std::abort(); }

void open(std::string zip) {
    try {
        const IconPack p = IconPack::open(std::move(zip));
        require(!p.icons().empty());
        for (std::size_t i = 0; i < std::min<std::size_t>(p.icons().size(), 20); ++i) {
            const PackIcon &icon = p.icons()[i];
            require(clean_utf8(icon.name, false) && !icon.name.empty());
            for (const char *q : {"", "github.com"}) (void)p.search(q, 5);
            if (const auto hit = p.suggest(icon.name)) require(*hit < p.icons().size());
            try { require(check_svg(p.svg(i)) == SvgProblem::None); } catch (const PackError &) {}
        }
    } catch (const PackError &) {      // anything else is a bug
    }
}

const std::string kSvg = "<svg viewBox=\"0 0 9 9\"><path d=\"M1 1h2\"/></svg>";

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size) {
    if (size == 0) return 0;
    const std::string rest(reinterpret_cast<const char *>(data) + 1, size - 1);
    Entry svg{.name = "a.svg", .content = kSvg}, json{.name = "pack.json", .content = R"({"name":"p","icons":[{"name":"A","filename":"a.svg","issuer":["b"]}]})"};
    switch (data[0] % 5) {
    case 0:
        open(rest);
        break;
    case 1: {
        // The headers and the directory of a good zip, with bytes changed: place, value, place, value...
        std::string zip = make_zip({svg, json, {.name = "b/c", .content = "x", .deflate = false}});
        for (std::size_t i = 0; i + 2 < rest.size(); i += 3) {
            const std::size_t at = (static_cast<unsigned char>(rest[i]) << 8 | static_cast<unsigned char>(rest[i + 1])) % zip.size();
            zip[at] = rest[i + 2];
        }
        open(std::move(zip));
        break;
    }
    case 2:
        json.content = rest;
        json.deflate = false;
        open(make_zip({svg, json}));
        break;
    case 3:
        if (check_svg(rest) == SvgProblem::None) require(rest.find("<svg") != rest.npos && rest.find("<!DOCTYPE") == rest.npos && rest.find('\0') == rest.npos);
        break;
    case 4:
        for (const BrandGuess &g : brand_guesses(rest)) require(!g.text.empty());
        break;
    }
    return 0;
}
