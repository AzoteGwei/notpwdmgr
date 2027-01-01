// SPDX-License-Identifier: BSD-3-Clause
#include "key_change_dialog.hpp"
#include "background.hpp"
#include "key_words.hpp"
#include "messages.hpp"

#include <map>

namespace npw {
namespace {

wxString describe_copy(const KeyDraft &copy) {
    wxString text = kind_name(copy.kind);
    if (!holds_key(copy.kind)) return text;
    const auto &info = copy.info;
    if (!info.pgp) return text + "\n" + U(info.fingerprint.empty() ? info.id() : info.fingerprint);
    text += U(" · ") + type_name(info);
    text += "\n" + (info.expires.empty() ? tr("No expiration reminder") : wxString::Format(tr("Expiration reminder: %s"), U(info.expires)));
    for (const PgpKey &key : info.identity().keys) {
        text += "\n" + (key.primary ? tr("Primary key") : abilities(key)) + U(" · ") + state_words(info.identity(), key);
        if (copy.kind == Kind::Pgp) {
            switch (key.secret) {
            case PgpSecret::Open: text += U(" · ") + tr("Private key available"); break;
            case PgpSecret::Locked: text += U(" · ") + tr("Private key locked"); break;
            case PgpSecret::Elsewhere: text += U(" · ") + tr("Private key kept elsewhere"); break;
            case PgpSecret::None: text += U(" · ") + tr("Public key only"); break;
            }
        }
        text += "\n" + U(grouped(key.fingerprint));
    }
    return text;
}

bool has_secret(const PgpKey &key) {
    return key.secret == PgpSecret::Open || key.secret == PgpSecret::Locked;
}

wxString preview(const KeyChange &change) {
    const auto &before = change.before(), &after = change.after();
    wxString text;
    const auto line = [&](const wxString &s) { text += s + "\n"; };
    if (change.unreadable()) {
        line(tr("The current key can’t be read. You can’t compare fingerprints or see which private keys, subkeys or revocation records you may lose. Check the new content against a trusted copy before continuing."));
        line(tr("History will keep the current data, but it may still be unreadable."));
    } else if (holds_key(before.kind) && holds_key(after.kind) && before.info.id() != after.info.id())
        line(tr("This is a different key. Verify the new fingerprint with its owner through another channel."));
    if (const std::string date = change.removed_reminder(); !date.empty())
        line(wxString::Format(tr("The expiration reminder for %s will be removed."), U(date)));
    if (before.info.pgp) {
        std::map<std::string_view, const PgpKey *> next;
        if (after.info.pgp && before.info.fingerprint == after.info.fingerprint)
            for (const PgpKey &key : after.info.identity().keys) next.emplace(key.fingerprint, &key);
        for (const PgpKey &old : before.info.identity().keys) {
            const auto it = next.find(old.fingerprint);
            const PgpKey *match = it == next.end() ? nullptr : it->second;
            const wxString id = U(grouped(old.fingerprint));
            if (!match && !old.primary) line(wxString::Format(tr("Subkey to remove: %s"), id));
            if (has_secret(old) && (!match || !has_secret(*match))) line(wxString::Format(tr("Private key to remove: %s"), id));
            if (old.revoked && (!match || !match->revoked)) line(wxString::Format(tr("Revocation record to remove: %s"), id));
        }
        if (before.kind == Kind::Pgp) {
            const auto cert = split_pgp(before.content.view()).revocation;
            if (!cert.empty() && (after.kind != Kind::Pgp || cert != split_pgp(after.content.view()).revocation))
                line(tr("The current revocation certificate will only be available in History."));
        }
    }
    if (change.restoring() && (before.kind == Kind::Pgp || before.info.pgp || after.info.pgp))
        line(tr("Restoring an older copy cannot undo a published revocation."));
    if (!change.unreadable() && before.kind != Kind::None && (before.kind != after.kind || before.content != after.content))
        line(tr("The current content will remain in History."));
    line("");
    line(tr("Current content"));
    line(change.unreadable() ? kind_name(before.kind) : describe_copy(before));
    line("");
    line(change.restoring() ? tr("Version to restore") : tr("Replacement"));
    line(describe_copy(after));
    return text;
}

} // namespace

bool review_key_change(wxWindow *parent, Vault &vault, KeyChange change) {
    const TraceWipe wipe;
    wxDialog dialog(parent, wxID_ANY, tr("Review key changes"), wxDefaultPosition, parent->FromDIP(wxSize(660, 480)), wxDEFAULT_DIALOG_STYLE | wxRESIZE_BORDER);
    auto *rows = new wxBoxSizer(wxVERTICAL);
    auto *summary = new wxTextCtrl(&dialog, wxID_ANY, tr("Reading the key…"), wxDefaultPosition, wxDefaultSize, wxTE_READONLY | wxTE_MULTILINE | wxTE_CHARWRAP);
    const int gap = dialog.FromDIP(12);
    rows->Add(summary, 1, wxEXPAND | wxALL, gap);
    auto *buttons = new wxBoxSizer(wxHORIZONTAL);
    auto *cancel = new wxButton(&dialog, wxID_CANCEL, tr("Cancel"));
    auto *apply = new wxButton(&dialog, wxID_OK, change.restoring() ? tr("Restore this version") : tr("Replace key"));
    apply->Disable();
    buttons->Add(cancel, 0, wxRIGHT, gap);
    buttons->Add(apply);
    rows->Add(buttons, 0, wxALIGN_RIGHT | wxLEFT | wxRIGHT | wxBOTTOM, gap);
    dialog.SetSizer(rows);
    cancel->SetDefault();
    cancel->SetFocus();

    // The worker borrows the copies only. It is joined before either goes away.
    Background job;
    job.run([&change](const std::stop_token &stop) {
        change.check(Keys(), stop);
        return true;
    }, [&](bool) {
        attempt(&dialog, [&] {
            summary->ChangeValue(preview(change));
            summary->ShowPosition(0);
            apply->Enable();
        });
    }, [summary, restoring = change.restoring()](const std::exception &e) {
        wxString error = explain(e);
        if (restoring) error += "\n\n" + tr("Couldn’t restore this version. In History, select it and choose “View or save…”.");
        summary->ChangeValue(error);
    });
    if (dialog.ShowModal() != wxID_OK || !apply->IsEnabled()) return false;
    job.stop();
    if (!change.commit(vault)) throw Complaint(tr("The item or its history changed. Review the changes again."));
    return true;
}

} // namespace npw
