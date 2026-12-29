// SPDX-License-Identifier: BSD-3-Clause
#pragma once
#include "keys.hpp"

class wxWindow;

namespace npw {

enum class SubkeyAction : std::uint8_t { Close, Expire, Replace, Add, Rotate, Revoke, Export };

struct SubkeyChoice {
    SubkeyAction action = SubkeyAction::Close;
    PgpIdentity identity;
    std::size_t index = 0;
    const PgpKey &selected() const { return identity.keys.at(index); }
};

std::optional<KeyDraft> change_subkey(wxWindow *, const SubkeyChoice &, Secret);
SubkeyChoice choose_subkey(wxWindow *, const Node &, Secret, bool read_only);

} // namespace npw
