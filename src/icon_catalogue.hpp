// SPDX-License-Identifier: BSD-3-Clause
// Everything the icon page can offer: the icons that come with the program and
// the pack that the user has loaded. No GUI code in here.
#pragma once
#include "assets.hpp"
#include "icon_pack.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace npw {

enum class IconSource : std::uint8_t { Twemoji, Lucide, Simple, Pack };       // the first three as in IconSet

struct IconOffer {
    IconSource source = IconSource::Twemoji;
    std::string name;            // of the icon in its set
    std::string title;           // for people
    std::string emoji;           // Twemoji only
    std::size_t in_pack = 0;     // Pack only: which one
    friend bool operator==(const IconOffer &, const IconOffer &) = default;
};

class IconCatalogue {
public:
    // The one of the program. Its pack stays until the program ends or another
    // one is loaded, also when the vault is closed: it comes from outside, and
    // nothing in it is a secret.
    static IconCatalogue &get();

    // The bytes of the zip. Throws PackError, and then the pack before it stays.
    void load_pack(std::string zip);
    const IconPack *pack() const { return pack_ ? &*pack_ : nullptr; }

    // Best first. Without a text everything, with the usual ones in front.
    std::vector<IconOffer> find(std::string_view text, std::optional<IconSource> only = {}) const;
    // For a node of that name, or a password of that issuer. The user's own pack
    // goes first: whoever loads one wants its icons.
    std::optional<IconOffer> suggest(std::string_view name_or_issuer) const;
    // Empty when the icon is broken or gone.
    std::string svg(const IconOffer &) const;

private:
    std::optional<IconPack> pack_;
};

} // namespace npw
