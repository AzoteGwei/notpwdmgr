// SPDX-License-Identifier: BSD-3-Clause
// Reads a brand out of what somebody typed as a name, or what an otpauth://
// address gives as the issuer. A wrong logo misleads, no logo does not: when in
// doubt these functions give nothing.
#pragma once
#include <string>
#include <string_view>
#include <vector>

namespace npw {

// What two spellings of a name have in common: "Disney+" and "disney plus"
// give "disneyplus". tools/fetch_assets.py has the same rule.
std::string brand_key(std::string_view name);

struct BrandGuess {
    std::string text;            // a part of the name, as it was typed
    std::string key;             // brand_key(text), or of the label of a domain
    std::string domain;          // "example.co.uk" when text is a host name or an address
    bool common_domain = false;  // under .com or a country, where a brand is usually its owner
};

// The best guess first: "GitHub (work)" gives "GitHub (work)", then "GitHub".
std::vector<BrandGuess> brand_guesses(std::string_view name);

std::string lower_ascii(std::string_view);
// Whole and shortest form, no control characters. Text from outside is checked
// once, so that nothing behind it has to.
bool clean_utf8(std::string_view, bool allow_line_breaks);

} // namespace npw
