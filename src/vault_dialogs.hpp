// SPDX-License-Identifier: BSD-3-Clause
// The windows about encrypted vaults: which kind to make, passphrases, copies.
#pragma once
#include "session.hpp"
#include "vault.hpp"

#include <functional>
#include <memory>
#include <optional>
#include <wx/string.h>

class wxWindow;

namespace npw {

// Work that takes a noticeable time: deriving a key from a passphrase, writing
// a copy. A window asks for the passphrases it needs, does the work on another
// thread and stays until it is done.
struct SlowWork {
    enum class Ask : std::uint8_t { Nothing, Passphrase, NewPassphrase, OldAndNew };
    wxString title;
    wxString text;                   // above the fields
    wxString button;                 // starts it
    wxString doing;                  // while it runs: "Opening the vault…"
    Ask ask = Ask::Nothing;          // Nothing: starts at once
    // On the other thread. When it throws, the window shows why and asks again.
    std::function<void(const Secret &old, const Secret &fresh)> run;
    // Also on a thread of its own choice, again and again until run() returns.
    // Without it, Cancel waits for run() and then drops what it did.
    std::function<void()> stop;
    OpenDialogs *uses_vault = nullptr;      // set when run() uses the open vault, which must stay open that long
};
// False when the user cancelled it.
bool do_slow_work(wxWindow *, const SlowWork &);

// Not a bare vault: an encrypted one, or no vault at all.
bool may_be_encrypted(const std::string &path);

// True for an encrypted one. Nothing when the user cancelled.
std::optional<bool> ask_kind_of_vault(wxWindow *);

// These return the vault to open next, or null when the user cancelled.
std::unique_ptr<Vault> create_encrypted(wxWindow *, const wxString &path);
std::unique_ptr<Vault> open_encrypted(wxWindow *, const wxString &path);
std::unique_ptr<Vault> save_encrypted_copy(wxWindow *, const Vault &, OpenDialogs &);

void save_bare_copy(wxWindow *, const Vault &, OpenDialogs &);
void change_passphrase(wxWindow *, Vault &, OpenDialogs &);

} // namespace npw
