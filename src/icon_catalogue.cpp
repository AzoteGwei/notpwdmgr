// SPDX-License-Identifier: BSD-3-Clause
#include "icon_catalogue.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <iterator>
#include <map>

namespace npw {
namespace {

constexpr std::array kUsual{
    "📁", "📂", "🗂️", "🔑", "🗝️", "🔒", "🔐", "🛡️", "🪪", "📝", "📄", "📎", "📜", "🧾", "💾", "💿",
    "🖥️", "💻", "📱", "🌐", "☁️", "📡", "✉️", "💬", "👤", "👥", "🏠", "🏢", "🏦", "💳", "🪙", "🪟",
    "🐧", "🤖", "🍎", "🐙", "🎮", "🛒", "✈️", "🚗", "🔍", "⏱️", "⚙️", "🧰", "🧪", "📦", "🗄️", "⭐",
    "❤️", "❗", "❓", "✅", "🚫", "🔥", "❄️"};

// A Lucide icon has no colour of its own, and in the vault it is a finished
// picture. This one has a contrast above 3:1 on white and on a dark theme, and
// can be told from the blue of a selected row.
constexpr std::string_view kLineColour = "#d07a24";

IconOffer offer_of(IconHit h) {
    return {static_cast<IconSource>(h.set), std::move(h.name), std::move(h.title), std::move(h.emoji)};
}

IconOffer offer_of(const IconPack &pack, std::size_t i) {
    return {.source = IconSource::Pack, .name = pack.icons()[i].name, .title = pack.icons()[i].name, .emoji = {}, .in_pack = i};
}

// Selectors differ between keyboards, tables and lists.
std::string plain(std::string s) {
    for (std::size_t p = 0; (p = s.find("\ufe0f")) != s.npos;) s.erase(p, 3);
    return s;
}

void usual_first(std::vector<IconOffer> &all) {
    std::map<std::string, std::size_t> place;
    for (const char *e : kUsual) place.emplace(plain(e), place.size());
    std::vector<IconOffer> usual(kUsual.size());
    for (std::size_t i = 0; i < kUsual.size(); ++i) usual[i] = {.source = IconSource::Twemoji, .name = {}, .title = kUsual[i], .emoji = kUsual[i]};
    std::erase_if(all, [&](IconOffer &o) {
        const auto at = o.emoji.empty() ? place.end() : place.find(plain(o.emoji));
        if (at == place.end()) return false;
        // The spelling of the list stays: vaults have it, and it picks the Lucide icon.
        o.emoji = kUsual[at->second];
        usual[at->second] = std::move(o);
        return true;
    });
    all.insert(all.begin(), std::make_move_iterator(usual.begin()), std::make_move_iterator(usual.end()));
}

} // namespace

IconCatalogue &IconCatalogue::get() {
    static IconCatalogue the;
    return the;
}

void IconCatalogue::load_pack(std::string zip) { pack_ = IconPack::open(std::move(zip)); }

std::vector<IconOffer> IconCatalogue::find(std::string_view text, std::optional<IconSource> only) const {
    constexpr std::size_t kPackFirst = 12;      // of the pack, before the others get their turn
    const bool everything = text.find_first_not_of(" \t\n") == text.npos;
    if (everything) text = {};
    std::vector<IconOffer> out;
    if (only != IconSource::Pack) {
        std::optional<IconSet> set;
        if (only) set = static_cast<IconSet>(*only);
        for (IconHit &h : Assets::get().search(text, SIZE_MAX, set)) out.push_back(offer_of(std::move(h)));
        if (everything && (!only || *only == IconSource::Twemoji)) usual_first(out);
    }
    if (pack_ && (!only || *only == IconSource::Pack)) {
        std::vector<IconOffer> own;
        for (const std::size_t i : pack_->search(text, SIZE_MAX)) own.push_back(offer_of(*pack_, i));
        const auto cut = everything && !only ? own.begin() : own.begin() + static_cast<std::ptrdiff_t>(std::min(own.size(), kPackFirst));
        out.insert(out.end(), cut, own.end());
        out.insert(out.begin(), own.begin(), cut);
    }
    return out;
}

std::optional<IconOffer> IconCatalogue::suggest(std::string_view name) const {
    if (pack_)
        if (const auto i = pack_->suggest(name)) return offer_of(*pack_, *i);
    if (auto hit = Assets::get().suggest(name)) return offer_of(std::move(*hit));
    return std::nullopt;
}

std::string IconCatalogue::svg(const IconOffer &o) const {
    switch (o.source) {
    case IconSource::Twemoji: return Assets::get().twemoji(o.emoji);
    case IconSource::Lucide: return Assets::get().lucide(o.name, kLineColour);
    case IconSource::Simple: return Assets::get().simple_tile(o.name);
    case IconSource::Pack: break;
    }
    // The pack may have been replaced since.
    if (!pack_ || o.in_pack >= pack_->icons().size() || pack_->icons()[o.in_pack].name != o.name) return {};
    try { return pack_->svg(o.in_pack); }
    catch (const PackError &) { return {}; }
}

} // namespace npw
