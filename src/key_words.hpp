// SPDX-License-Identifier: BSD-3-Clause
// Keys in the user's words, for every window that shows one.
#pragma once
#include "keys.hpp"
#include "ui.hpp"

namespace npw {

constexpr bool holds_private_key(Kind k) { return k == Kind::Age || k == Kind::Pgp || k == Kind::Ssh; }
constexpr bool holds_key(Kind k) { return holds_private_key(k) || k == Kind::Recipient; }

wxString type_name(const KeyInfo &);
wxString usage_status(const PgpStatus &, bool own);
bool needs_attention(const PgpStatus &);
wxString abilities(const PgpKey &);                          // "sign, log in"
wxString state_words(KeyState, const std::string &day);      // "Good until 2031-05-06"
wxString state_words(const PgpIdentity &, const PgpKey &);
// What the user should know before relying on it, or nothing.
wxString key_warning(Kind, const KeyInfo &);

// One line for a card in a list, made without running a program. The public
// key is there when it can be copied at once.
struct KeyGlance {
    wxString line;
    Secret public_key;
};
KeyGlance glance_words(Kind, const Secret &content);

} // namespace npw
