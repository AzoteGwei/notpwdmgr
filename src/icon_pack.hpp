// SPDX-License-Identifier: BSD-3-Clause
// Reads an Aegis icon pack: a zip with a pack.json and one SVG per icon, as
// aegis-icons and aegis-simple-icons publish them. The file is untrusted. It
// is checked as a whole before anything is unpacked, nothing is written to
// disk, and an icon is only unpacked when somebody asks for it.
#pragma once
#include <cstddef>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace npw {

constexpr std::size_t kMaxPack = 64u << 20;           // the zip
constexpr std::size_t kMaxPackEntries = 20000;
constexpr std::size_t kMaxPackJson = 8u << 20;
constexpr std::size_t kMaxUnpacked = 256u << 20;      // everything together
constexpr std::size_t kMaxPackRatio = 100;            // unpacked : packed, for files above 64 KiB

enum class PackProblem : std::uint8_t {
    TooLarge,          // the zip, one of its files, or all of them unpacked
    TooManyEntries,
    NotZip,            // no zip, cut off, or bytes in front of it
    Zip64,             // larger than any icon pack has to be
    Encrypted,
    Unsupported,       // several disks, compression other than deflate, links
    BadName,           // "..", absolute, backslash, control characters
    DuplicateName,
    Overlap,           // two files share bytes
    Damaged,           // headers that contradict each other, checksum, broken deflate
    SuspiciousRatio,   // a zip bomb
    NoPackJson,
    BadPackJson,
    NoIcons,           // pack.json lists nothing that is in the zip
    BadSvg,            // check_svg() refused it
};
const char *describe(PackProblem);

struct PackError : std::runtime_error {
    explicit PackError(PackProblem p) : std::runtime_error(describe(p)), problem(p) {}
    PackProblem problem;
};

struct PackIcon {
    std::string name;
    std::vector<std::string> issuers;
    std::string category;        // often empty
};

class IconPack {
public:
    // Takes the whole file. Throws PackError.
    static IconPack open(std::string zip);

    const std::string &name() const { return name_; }
    const std::vector<PackIcon> &icons() const { return icons_; }
    std::size_t skipped() const { return skipped_; }   // listed, but missing, not an SVG or without a usable name

    // Has passed check_svg(). Throws PackError; the other icons are still good.
    std::string svg(std::size_t icon) const;
    // The icon for an entry with this name or issuer. Nothing when unsure.
    std::optional<std::size_t> suggest(std::string_view name_or_issuer) const;
    // Positions in icons(), best first.
    std::vector<std::size_t> search(std::string_view text, std::size_t limit) const;

private:
    struct File {
        std::size_t data = 0;            // where its bytes start in zip_
        std::uint32_t packed = 0, size = 0, crc = 0;
        bool deflated = false;
    };
    IconPack() = default;
    std::string unpack(const File &) const;
    void read_directory();
    void read_json(const std::string &json);

    std::string zip_, name_;
    std::vector<std::pair<std::string, File>> files_;   // sorted by name
    std::vector<PackIcon> icons_;
    std::vector<File> pictures_;                        // of icons_, in the same order
    std::vector<std::pair<std::string, std::size_t>> keys_;   // sorted (brand key, position in icons_)
    std::size_t skipped_ = 0;
};

} // namespace npw
