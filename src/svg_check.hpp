// SPDX-License-Identifier: BSD-3-Clause
// Looks at an SVG from outside before it goes to nanosvg, the renderer inside
// wxWidgets. nanosvg neither runs scripts nor opens files, but it believes
// every number: a few bytes can ask for gigabytes of line segments.
#pragma once
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace npw {

constexpr std::size_t kMaxSvg = 256u << 10;      // the largest real icon known is 124 KiB
constexpr std::size_t kMaxSvgElements = 5000;

enum class SvgProblem : std::uint8_t {
    None,
    TooLarge,            // more than kMaxSvg
    NotText,             // not UTF-8, or control characters
    NotSvg,              // the outermost element is something else
    Malformed,           // not well-formed, or readable in two ways
    Doctype,             // DOCTYPE, ENTITY, CDATA and unknown entities
    Script,              // script, foreignObject, animation, on... attributes
    Image,               // a picture inside the picture
    ExternalReference,   // anything but "#name"
    TooComplex,          // too many elements, attributes or levels
    BadSize,             // no usable size
    WildNumber,          // coordinates far outside of the picture and the like
};

SvgProblem check_svg(std::string_view svg);
// One English phrase, for tests and logs. The interface has its own sentences.
const char *describe(SvgProblem);

} // namespace npw
