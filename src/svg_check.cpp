// SPDX-License-Identifier: BSD-3-Clause
#include "svg_check.hpp"
#include "icon_name.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <optional>
#include <string>
#include <vector>

namespace npw {
namespace {

using std::string_view;

constexpr std::size_t kMaxDepth = 64;
constexpr std::size_t kMaxAttributes = 64;
constexpr double kReach = 16;             // how many pictures away a coordinate may be
constexpr double kMaxShape = 16;          // longest side : shortest side
constexpr double kMaxDashes = 10000;       // drawing time grows with the square
constexpr double kMaxPlain = 1e7;         // for numbers that cannot cost anything
constexpr std::size_t kMaxDigits = 40;    // nanosvg reads the first 63 characters of a number and drops the rest

struct Reject { SvgProblem why; };        // never leaves this file

[[noreturn]] void reject(SvgProblem why) { throw Reject{why}; }

bool blank(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; }
bool letter(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
bool digit(char c) { return c >= '0' && c <= '9'; }
template <std::size_t N> bool one_of(string_view s, const std::array<string_view, N> &list) { return std::ranges::find(list, s) != list.end(); }

// Reads the numbers of an attribute one after the other.
class Numbers {
public:
    explicit Numbers(string_view s) : s_(s) {}

    void skip_separators() { while (!s_.empty() && (blank(s_.front()) || s_.front() == ',')) s_.remove_prefix(1); }
    bool done() { skip_separators(); return s_.empty(); }
    char peek() const { return s_.empty() ? '\0' : s_.front(); }
    void take(std::size_t n = 1) { s_.remove_prefix(n); }
    string_view rest() const { return s_; }

    std::optional<double> next() {
        skip_separators();
        std::size_t n = 0;
        if (n < s_.size() && (s_[n] == '+' || s_[n] == '-')) ++n;
        const std::size_t first = n;
        while (n < s_.size() && digit(s_[n])) ++n;
        std::size_t digits = n - first;
        if (n < s_.size() && s_[n] == '.') {
            const std::size_t point = n++;
            while (n < s_.size() && digit(s_[n])) ++n;
            digits += n - point - 1;
        }
        if (digits == 0) return std::nullopt;
        if (n < s_.size() && (s_[n] == 'e' || s_[n] == 'E')) {
            std::size_t e = n + 1;
            if (e < s_.size() && (s_[e] == '+' || s_[e] == '-')) ++e;
            if (e < s_.size() && digit(s_[e])) {
                while (e < s_.size() && digit(s_[e])) ++e;
                n = e;
            }
        }
        if (n > kMaxDigits) reject(SvgProblem::WildNumber);
        const std::size_t plus = s_.front() == '+' ? 1 : 0;      // from_chars does not know it
        double v = 0;
        if (std::from_chars(s_.data() + plus, s_.data() + n, v).ec != std::errc()) reject(SvgProblem::WildNumber);
        take(n);
        return v;
    }

private:
    string_view s_;
};

class Checker {
public:
    explicit Checker(string_view s) : s_(s) {}

    void run() {
        if (s_.starts_with("\xef\xbb\xbf")) s_.remove_prefix(3);
        while (at_ < s_.size()) {
            if (s_[at_] == '<') markup();
            else text();
        }
        if (!open_.empty()) reject(SvgProblem::Malformed);
        if (elements_ == 0) reject(SvgProblem::NotSvg);
        // How long the lines are is known only here: the dashes may come first.
        if (dash_ > 0 && length_ / dash_ > kMaxDashes) reject(SvgProblem::WildNumber);
        if (stroke_ * largest_scale_ > box_ * 4) reject(SvgProblem::WildNumber);
    }

private:
    struct Level { std::string name; double scale; };

    bool starts(string_view what) const { return s_.substr(at_).starts_with(what); }

    void text() {
        const std::size_t end = std::min(s_.find('<', at_), s_.size());
        const string_view t = s_.substr(at_, end - at_);
        at_ = end;
        if (open_.empty()) {
            if (!std::ranges::all_of(t, blank)) reject(elements_ ? SvgProblem::Malformed : SvgProblem::NotSvg);
            return;
        }
        entities(t);
        if (open_.back().name == "style") {
            css(t);
            // The rules look like "a{b:c;d:e}".
            for (std::size_t p = 0; p < t.size();) {
                const std::size_t next = std::min(t.find_first_of("{};", p), t.size());
                declaration(t.substr(p, next - p));
                p = next + 1;
            }
        }
    }

    void markup() {
        if (starts("<!--")) {
            const std::size_t end = s_.find("-->", at_ + 4);
            // nanosvg ends a comment at the first '>' and would draw what is commented out.
            if (end == s_.npos || s_.substr(at_ + 4, end - at_ - 4).find_first_of("<>") != s_.npos) reject(SvgProblem::Malformed);
            at_ = end + 3;
        } else if (starts("<!")) {
            reject(SvgProblem::Doctype);
        } else if (starts("<?")) {
            const std::size_t end = s_.find("?>", at_);
            if (!starts("<?xml ") || at_ != 0 || end == s_.npos || s_.substr(2, end - 2).find_first_of("<>") != s_.npos) reject(SvgProblem::Malformed);
            at_ = end + 2;
        } else if (starts("</")) {
            at_ += 2;
            const string_view n = name();
            skip_blanks();
            if (open_.empty() || open_.back().name != n || !starts(">")) reject(SvgProblem::Malformed);
            ++at_;
            open_.pop_back();
        } else {
            ++at_;
            element();
        }
    }

    void skip_blanks() { while (at_ < s_.size() && blank(s_[at_])) ++at_; }

    string_view name() {
        const std::size_t from = at_;
        while (at_ < s_.size() && (letter(s_[at_]) || digit(s_[at_]) || s_[at_] == ':' || s_[at_] == '-' || s_[at_] == '_' || s_[at_] == '.')) ++at_;
        if (at_ == from) reject(SvgProblem::Malformed);
        return s_.substr(from, at_ - from);
    }

    struct Attribute { string_view name, value; };

    void element() {
        const string_view tag = name();
        std::vector<Attribute> attributes;
        bool closed = false;
        while (true) {
            const std::size_t before = at_;
            skip_blanks();
            if (starts(">")) { ++at_; break; }
            if (starts("/>")) { at_ += 2; closed = true; break; }
            if (at_ == before) reject(SvgProblem::Malformed);
            Attribute a;
            a.name = name();
            skip_blanks();
            if (!starts("=")) reject(SvgProblem::Malformed);
            ++at_;
            skip_blanks();
            const char quote = at_ < s_.size() ? s_[at_] : '\0';
            if (quote != '"' && quote != '\'') reject(SvgProblem::Malformed);
            const std::size_t end = s_.find(quote, ++at_);
            if (end == s_.npos) reject(SvgProblem::Malformed);
            a.value = s_.substr(at_, end - at_);
            at_ = end + 1;
            // '>' is allowed in XML, but nanosvg takes it for the end of the element.
            if (a.value.find_first_of("<>") != a.value.npos) reject(SvgProblem::Malformed);
            if (std::ranges::find(attributes, a.name, &Attribute::name) != attributes.end()) reject(SvgProblem::Malformed);
            if (attributes.size() == kMaxAttributes) reject(SvgProblem::TooComplex);
            attributes.push_back(a);
        }
        if (++elements_ > kMaxSvgElements || open_.size() == kMaxDepth) reject(SvgProblem::TooComplex);
        allowed_element(tag);
        if (!open_.empty() && open_.back().name == "style") reject(SvgProblem::Malformed);
        const bool root = open_.empty();
        if (root != (tag == "svg") || (root && elements_ != 1)) reject(elements_ == 1 ? SvgProblem::NotSvg : SvgProblem::Malformed);

        Level level{std::string(tag), root ? 1.0 : open_.back().scale};
        if (root) picture_size(attributes);
        for (const Attribute &a : attributes) {
            common(a);
            if (a.name == "transform") level.scale *= growth(a.value);
        }
        if (!std::isfinite(level.scale) || level.scale > 1e6) reject(SvgProblem::WildNumber);
        largest_scale_ = std::max(largest_scale_, level.scale);
        // Gradients are only looked up, never followed point by point.
        if (!root && !tag.ends_with("Gradient") && tag != "stop")
            for (const Attribute &a : attributes) geometry(a, level.scale);
        if (!closed) open_.push_back(std::move(level));
    }

    static void allowed_element(string_view tag) {
        constexpr std::array<string_view, 9> kActive{"script", "foreignobject", "iframe", "object", "embed", "audio", "video", "handler", "set"};
        constexpr std::array<string_view, 2> kImage{"image", "feimage"};
        const std::string plain = lower_ascii(tag.substr(tag.rfind(':') + 1));      // npos + 1 is 0
        if (one_of(plain, kActive) || plain.starts_with("animate")) reject(SvgProblem::Script);
        if (one_of(plain, kImage)) reject(SvgProblem::Image);
    }

    static void entities(string_view t) {
        constexpr std::array<string_view, 5> kKnown{"amp", "lt", "gt", "quot", "apos"};
        for (std::size_t p = 0; (p = t.find('&', p)) != t.npos; ++p) {
            const std::size_t end = t.find(';', p);
            if (end == t.npos) reject(SvgProblem::Malformed);
            const string_view e = t.substr(p + 1, end - p - 1);
            if (e.starts_with('#') && e.size() > 1 && e.size() < 9) continue;       // a character by its number
            if (!one_of(e, kKnown)) reject(SvgProblem::Doctype);
        }
    }

    void common(const Attribute &a) {
        const std::string name = lower_ascii(a.name.substr(a.name.rfind(':') + 1));
        entities(a.value);
        if (name.starts_with("on")) reject(SvgProblem::Script);
        const std::string value = lower_ascii(a.value);
        if (value.find("javascript:") != value.npos) reject(SvgProblem::Script);
        if (name == "href" || name == "src" || name == "base") {
            if (!a.value.starts_with('#')) reject(SvgProblem::ExternalReference);
        }
        if (a.name == "style") {
            css(a.value);
            for (std::size_t p = 0; p < a.value.size();) {
                const std::size_t next = std::min(a.value.find(';', p), a.value.size());
                declaration(a.value.substr(p, next - p));
                p = next + 1;
            }
        } else {
            references(value);
            declaration(a.name, a.value);
        }
    }

    static void references(string_view lower) {
        for (std::size_t p = 0; (p = lower.find("url(", p)) != lower.npos; p += 4) {
            // nanosvg looks for the ')' beyond the end of the text when there is none.
            const std::size_t end = lower.find(')', p);
            if (end == lower.npos) reject(SvgProblem::Malformed);
            string_view target = lower.substr(p + 4, end - p - 4);
            while (!target.empty() && (blank(target.front()) || target.front() == '"' || target.front() == '\'')) target.remove_prefix(1);
            if (!target.starts_with('#')) reject(SvgProblem::ExternalReference);
        }
    }

    // CSS has its own ways to spell and to load things. Icons need none of them.
    static void css(string_view t) {
        if (t.find_first_of("\\@&") != t.npos || t.find("/*") != t.npos) reject(SvgProblem::ExternalReference);
        const std::string lower = lower_ascii(t);
        references(lower);
        // nanosvg would apply it, and growth() would not know.
        if (lower.find("transform") != lower.npos) reject(SvgProblem::WildNumber);
    }

    void declaration(string_view d) {
        const std::size_t colon = d.find(':');
        if (colon == d.npos) return;
        string_view n = d.substr(0, colon);
        while (!n.empty() && blank(n.front())) n.remove_prefix(1);
        while (!n.empty() && blank(n.back())) n.remove_suffix(1);
        references(lower_ascii(d));        // the ')' has to come before the ';'
        declaration(n, d.substr(colon + 1));
    }

    void declaration(string_view name, string_view value) {
        while (!value.empty() && blank(value.front())) value.remove_prefix(1);
        if (name == "stroke-width") {
            stroke_ = std::max(stroke_, std::fabs(single(value)));
        } else if (name == "stroke-dasharray" && !value.starts_with("none")) {
            // nanosvg has no style sheets, so what stands there costs nothing.
            if (!open_.empty() && open_.back().name == "style") return;
            Numbers n(value);
            double shortest = 0;
            while (!n.done()) {
                const auto v = n.next();
                if (!v || *v < 0) reject(SvgProblem::WildNumber);
                if (n.rest().starts_with("px")) n.take(2);
                if (*v > 0 && (shortest == 0 || *v < shortest)) shortest = *v;
            }
            if (shortest > 0) dash_ = dash_ > 0 ? std::min(dash_, shortest) : shortest;
        }
    }

    // One number, and at most "px" or "%" after it. Other units make it larger.
    static double single(string_view value) {
        Numbers n(value);
        const auto v = n.next();
        if (!v) reject(SvgProblem::WildNumber);
        const string_view unit = n.rest();
        if (!unit.empty() && !blank(unit.front()) && !unit.starts_with("px") && !unit.starts_with('%') && !unit.starts_with('!'))
            reject(SvgProblem::WildNumber);
        return *v;
    }

    void picture_size(const std::vector<Attribute> &attributes) {
        std::array<double, 2> size{0, 0};
        for (const Attribute &a : attributes) {
            if (a.name == "width" || a.name == "height") {
                Numbers n(a.value);
                const auto v = n.next();
                if (!v || *v <= 0 || *v > 1e5) reject(SvgProblem::BadSize);
                // "100%" and "1em" mean: ask the viewBox.
                const string_view unit = n.rest();
                if (!unit.empty() && unit != "px" && unit != "%" && unit != "em" && unit != "pt" && unit != "mm") reject(SvgProblem::BadSize);
                size[a.name == "width" ? 0 : 1] = *v;
            }
        }
        for (const Attribute &a : attributes) {
            if (a.name != "viewBox") continue;
            Numbers n(a.value);
            std::array<double, 4> v{};
            for (double &x : v) {
                const auto got = n.next();
                if (!got) reject(SvgProblem::BadSize);
                x = *got;
            }
            if (!n.done()) reject(SvgProblem::BadSize);
            shape(v[2], v[3]);
            box_ = std::max(v[2], v[3]);
            if (std::max(std::fabs(v[0]), std::fabs(v[1])) > box_ * kReach) reject(SvgProblem::BadSize);
        }
        if (size[0] > 0 && size[1] > 0) shape(size[0], size[1]);
        if (box_ == 0) {
            if (size[0] == 0 || size[1] == 0) reject(SvgProblem::BadSize);
            box_ = std::max(size[0], size[1]);
        }
    }

    static void shape(double w, double h) {
        if (!(w >= 0.01 && h >= 0.01 && w <= 1e6 && h <= 1e6) || std::max(w, h) > std::min(w, h) * kMaxShape) reject(SvgProblem::BadSize);
    }

    // How much larger a transform can make things.
    static double growth(string_view t) {
        double all = 1;
        while (true) {
            while (!t.empty() && (blank(t.front()) || t.front() == ',')) t.remove_prefix(1);
            if (t.empty()) return all;
            const std::size_t open = t.find('('), close = t.find(')');
            if (open == t.npos || close == t.npos || close < open) reject(SvgProblem::Malformed);
            string_view f = t.substr(0, open);
            while (!f.empty() && blank(f.back())) f.remove_suffix(1);
            std::array<double, 6> v{};
            std::size_t count = 0;
            for (Numbers n(t.substr(open + 1, close - open - 1)); !n.done();) {
                const auto x = n.next();
                if (!x || count == v.size() || std::fabs(*x) > kMaxPlain) reject(SvgProblem::WildNumber);
                v[count++] = *x;
            }
            t.remove_prefix(close + 1);
            if (f == "matrix") all *= std::max(std::fabs(v[0]) + std::fabs(v[2]), std::fabs(v[1]) + std::fabs(v[3]));
            else if (f == "scale") all *= std::max(std::fabs(v[0]), std::fabs(v[1]));
            else if (f == "skewX" || f == "skewY") all *= 1 + std::fabs(std::tan(v[0] / 180 * 3.14159265358979));
            else if (f != "translate" && f != "rotate") reject(SvgProblem::Malformed);
        }
    }

    void measure(double v, double scale) {
        v = std::fabs(v);
        if (v * scale > box_ * kReach || v > kMaxPlain) reject(SvgProblem::WildNumber);
        length_ += v * 3;      // a line can use a number twice, and the way back once more
    }

    void geometry(const Attribute &a, double scale) {
        constexpr std::array<string_view, 13> kCoordinates{"x", "y", "x1", "y1", "x2", "y2", "cx", "cy", "r", "rx", "ry", "width", "height"};
        if (a.name == "d") {
            path(a.value, scale);
        } else if (a.name == "points") {
            for (Numbers n(a.value); !n.done();) {
                const auto v = n.next();
                if (!v) reject(SvgProblem::Malformed);
                measure(*v, scale);
            }
        } else if (one_of(a.name, kCoordinates) && !a.value.empty()) {
            measure(a.value == "auto" ? 0 : single(a.value), scale);
        }
    }

    void path(string_view d, double scale) {
        char command = '\0';
        std::size_t argument = 0;
        std::array<double, 2> radius{};
        for (Numbers n(d); !n.done();) {
            const char c = n.peek();
            if (letter(c)) {
                if (string_view("MmLlHhVvCcSsQqTtAaZz").find(c) == string_view::npos) reject(SvgProblem::Malformed);
                command = c;
                argument = 0;
                n.take();
                continue;
            }
            if (command == '\0') reject(SvgProblem::Malformed);
            // The two flags of an arc need no space after them: "a1 1 0 015 5".
            const std::size_t place = argument++ % 7;
            if ((command == 'a' || command == 'A') && (place == 3 || place == 4)) {
                if (c != '0' && c != '1') reject(SvgProblem::Malformed);
                n.take();
                if (place == 3 && c == '1')
                    for (const double r : radius) measure(r, scale);
                continue;
            }
            const auto v = n.next();
            if (!v) reject(SvgProblem::Malformed);
            if ((command == 'a' || command == 'A') && place < 3) {
                // Lines that are almost straight have a huge radius in many real icons. The
                // short way around is no longer for that, only the long way is.
                if (std::fabs(*v) > kMaxPlain) reject(SvgProblem::WildNumber);
                if (place < 2) radius.at(place) = *v;
                continue;
            }
            measure(*v, scale);
        }
    }

    string_view s_;
    std::size_t at_ = 0;
    std::size_t elements_ = 0;
    std::vector<Level> open_;
    double box_ = 0;             // the longer side of the picture, in its own units
    double stroke_ = 0;          // the widest line
    double dash_ = 0;            // the shortest dash
    double length_ = 0;          // at least as long as all lines together
    double largest_scale_ = 1;
};

} // namespace

SvgProblem check_svg(string_view svg) {
    if (svg.size() > kMaxSvg) return SvgProblem::TooLarge;
    if (!clean_utf8(svg, true)) return SvgProblem::NotText;
    try {
        Checker(svg).run();
    } catch (const Reject &r) {
        return r.why;
    }
    return SvgProblem::None;
}

const char *describe(SvgProblem p) {
    switch (p) {
    case SvgProblem::None: return "no problem";
    case SvgProblem::TooLarge: return "the SVG is too large";
    case SvgProblem::NotText: return "not UTF-8 text";
    case SvgProblem::NotSvg: return "not an SVG";
    case SvgProblem::Malformed: return "malformed SVG";
    case SvgProblem::Doctype: return "DOCTYPE, CDATA or unknown entity";
    case SvgProblem::Script: return "script or animation";
    case SvgProblem::Image: return "embedded image";
    case SvgProblem::ExternalReference: return "reference to something outside of the SVG";
    case SvgProblem::TooComplex: return "too many elements";
    case SvgProblem::BadSize: return "no usable size";
    case SvgProblem::WildNumber: return "a number is out of all proportion";
    }
    return "unknown";
}

} // namespace npw
