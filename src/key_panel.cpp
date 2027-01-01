// SPDX-License-Identifier: BSD-3-Clause
#include "key_panel.hpp"
#include "messages.hpp"

#include <algorithm>
#include <wx/wrapsizer.h>
#include <wx/wupdlock.h>

namespace npw {
namespace {

constexpr int kPad = 14;                 // around the content of the card
constexpr int kEdges = 2 * kPad + 4;

} // namespace

KeyPanel::KeyPanel(wxScrolledWindow *page, const Vault &v, const Node &n, const PageLinks &links)
    : wxPanel(page, wxID_ANY, wxDefaultPosition, wxDefaultSize, wxBORDER_THEME), page_(page), vault_(v), node_(n), links_(links),
      body_(new wxBoxSizer(wxVERTICAL)) {
    SetBackgroundColour(card_colour());
    auto *all = new wxBoxSizer(wxVERTICAL);
    all->Add(label(this, kind_name(n.kind), 0, true), 0, wxLEFT | wxRIGHT | wxTOP, FromDIP(kPad));
    all->Add(body_, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, FromDIP(kPad));
    SetSizer(all);
    body_->Add(text(this, tr("Reading the key…"), true), 0, wxTOP, FromDIP(8));
    Bind(wxEVT_SIZE, [this](wxSizeEvent &e) {
        e.Skip();
        if (e.GetSize().x == width_) return;      // else a new height would bring us here again
        width_ = e.GetSize().x;
        lay_out();
    });
    inspect();
}

KeyPanel::~KeyPanel() {
    if (!secret_) return;
    // The page is frozen while it is filled again, and then the field shows another buffer: see set_secret().
    while (secret_->IsFrozen()) secret_->Thaw();
    clear_secret(secret_);
}

wxStaticText *KeyPanel::text(wxWindow *parent, const wxString &t, bool dim) {
    auto *l = label(parent, t, 0, false, dim);
    texts_.push_back({l, kEdges});
    return l;
}

void KeyPanel::lay_out() {
    const int room = width_ > 0 ? width_ : page_->GetClientSize().x - FromDIP(40);
    for (const Text &t : texts_) wrap_secret(t.label, std::max(FromDIP(120), room - FromDIP(t.margin)));
    Layout();
    InvalidateBestSize();
    page_->FitInside();
    page_->Layout();
}

void KeyPanel::inspect() {
    try {
        if (static_cast<std::size_t>(node_.size) > kMaxKeyText) throw KeyError(KeyProblem::TooBig);
        // Read here, because the vault belongs to this thread.
        job_.run([kind = node_.kind, content = vault_.content(node_.id)](const std::stop_token &stop) {
            const Keys keys;
            Seen s{keys.describe(kind, content.view(), stop), {}, {}};
            if (!s.info.public_key.empty()) s.public_text = s.info.public_key;
            else if (kind == Kind::Recipient) s.public_text = content.view();
            else {
                try { s.public_text = keys.pgp().public_certificate(split_pgp(content.view()).key, stop); }
                catch (const PgpError &e) { s.export_error = e; }
            }
            return s;
        }, [this](const Seen &s) { show(s); },
        [this](const std::exception &e) { show_problem(explain(e)); });
    } catch (const std::exception &e) { show_problem(explain(e)); }
}

void KeyPanel::show_problem(const wxString &why) {
    const wxWindowUpdateLocker quiet(page_);
    body_->Clear(true);
    texts_.clear();
    body_->Add(text(this, why), 0, wxTOP, FromDIP(8));
    if (!vault_.read_only()) {
        auto *again = button(this, tr("Replace…"));
        again->Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { links_.key(node_.id, KeyTask::Replace); });
        body_->Add(again, 0, wxTOP, FromDIP(10));
    }
    if (holds_private_key(node_.kind)) fill_private();      // whatever it is, it is still the user's
    lay_out();
}

void KeyPanel::show(const Seen &s) {
    const wxWindowUpdateLocker quiet(page_);
    body_->Clear(true);
    texts_.clear();
    fill_facts(s.info);
    if (s.info.pgp && s.info.pgp->keys.size() > 1) fill_subkeys(*s.info.pgp);
    fill_buttons(s);
    if (holds_private_key(node_.kind)) fill_private();
    lay_out();
    // The date in the tree is a copy, and restoring an old version from the
    // history changes only the key.
    if (s.info.pgp && s.info.expires != node_.expires && !vault_.read_only()) links_.key_expires(node_.id, s.info.expires);
}

void KeyPanel::fill_facts(const KeyInfo &info) {
    const int gap = FromDIP(8);
    const auto fact = [&](const wxString &name, const wxString &value) {
        body_->Add(label(this, name, -1, false, true), 0, wxTOP, gap);
        auto *l = text(this, value);
        body_->Add(l, 0, wxEXPAND | wxTOP, FromDIP(1));
        return l;
    };
    if (const wxString warning = key_warning(node_.kind, info); !warning.empty()) body_->Add(text(this, U("⚠️ ") + warning), 0, wxTOP, gap);
    fact(tr("Type"), type_name(info));
    if (!info.public_key.empty()) {
        // A post-quantum key is two thousand characters long.
        constexpr std::size_t most = 800;
        use_mono(fact(tr("Public key"), U(info.public_key.size() > most ? short_form(info) : info.public_key)));
    }
    if (info.pgp) {
        use_mono(fact(tr("Fingerprint"), U(grouped(info.fingerprint))));
        wxString names;
        for (const PgpUserId &u : info.pgp->user_ids) {
            if (!names.empty()) names += "\n";
            names += u.revoked ? wxString::Format(tr("%s (revoked)"), U(u.text)) : u.valid ? U(u.text) : wxString::Format(tr("%s (invalid)"), U(u.text));
        }
        fact(tr("User IDs"), names.empty() ? tr("none") : names);
        fact(tr("Key uses"), usage_status(info.pgp->status(), node_.kind == Kind::Pgp));
        const PgpKey &primary = info.pgp->primary();
        fact(tr("Primary key"), state_words(*info.pgp, primary) + U(" · ") + U(primary.algorithm) + U(" · ") +
                                    wxString::Format(tr("created on %s"), nice_time(primary.created).Left(10)));
        if (node_.kind == Kind::Pgp && (primary.secret == PgpSecret::Elsewhere || primary.secret == PgpSecret::None))
            body_->Add(text(this, tr("To change expiration dates, use a copy that includes the primary private key."), true), 0, wxTOP, gap);
    } else if (!info.fingerprint.empty()) use_mono(fact(tr("Fingerprint"), U(info.fingerprint)));
    if (node_.kind == Kind::Ssh) {
        wxString protection = info.locked ? tr("Enter the key’s passphrase each time you sign.") : tr("No passphrase");
        if (!info.locked && !vault_.encrypted()) protection += "\n" + tr("This vault is unencrypted. Anyone with the file can read the private key.");
        fact(tr("Passphrase"), protection);
    }
}

void KeyPanel::fill_subkeys(const PgpIdentity &id) {
    body_->Add(label(this, tr("Subkeys"), -1, false, true), 0, wxTOP, FromDIP(8));
    constexpr int between = 16;
    auto *g = new wxFlexGridSizer(3, FromDIP(6), FromDIP(between));
    std::vector<wxStaticText *> last;
    int first = 0, second = 0;           // the width of the columns that are not broken
    for (std::size_t i = 1; i < id.keys.size(); ++i) {
        const PgpKey &k = id.keys[i];
        auto *use = label(this, abilities(k)), *state = label(this, state_words(id, k));
        if (state_of(id, k) != KeyState::Good) state->SetForegroundColour(wxColour(200, 40, 40));
        auto *rest = label(this, U(k.algorithm) + U(" · ") + U(short_form(k.fingerprint)), 0, false, true);
        for (wxStaticText *l : {use, state, rest}) g->Add(l);
        last.push_back(rest);
        first = std::max(first, use->GetBestSize().x);
        second = std::max(second, state->GetBestSize().x);
    }
    for (wxStaticText *l : last) texts_.push_back({l, kEdges + 2 * between + ToDIP(first + second)});
    body_->Add(g, 0, wxTOP, FromDIP(3));
}

void KeyPanel::fill_buttons(const Seen &s) {
    auto *row = new wxWrapSizer(wxHORIZONTAL, wxREMOVE_LEADING_SPACES);
    const auto add = [&](const wxString &name, std::function<void(wxButton *)> f, bool possible = true) {
        auto *b = button(this, name);
        b->Enable(possible);
        b->Bind(wxEVT_BUTTON, [this, b, f = std::move(f)](wxCommandEvent &) { attempt(this, [&] { f(b); }); });
        row->Add(b, 0, wxRIGHT | wxTOP, FromDIP(8));
    };
    const auto task = [this](KeyTask t) { return [this, t](wxButton *) { links_.key(node_.id, t); }; };
    if (s.export_error) {
        body_->Add(text(this, tr("Couldn’t export the public key. Retry the export from this card.") + "\n" + explain(*s.export_error)), 0, wxTOP, FromDIP(8));
        add(tr("Retry public key export"), [this](wxButton *) { links_.open(node_.id); });
    } else {
        add(tr("Copy public key"), [this, t = s.public_text](wxButton *b) {
            if (copy_secret(Secret(t))) b->SetLabel(tr("Copied"));
            else say(this, tr("The clipboard is busy. Try again in a moment."), wxICON_WARNING);
        });
        const wxString ending = s.info.pgp ? U(".asc") : node_.kind == Kind::Ssh ? U(".pub") : U(".txt");
        // The dialog may outlive this card, when the vault closes under it.
        add(tr("Save public key…"), [this, t = s.public_text, name = U(node_.name) + ending](wxButton *) {
            links_.save_public_key(name, t);
        });
    }
    const bool writable = !vault_.read_only();
    if (s.info.pgp) add(tr("Manage subkeys…"), task(KeyTask::Manage));
    if (node_.kind == Kind::Pgp) {
        const PgpIdentity &identity = s.info.identity();
        const PgpKey &primary = identity.primary();
        add(tr("Change expiration date…"), task(KeyTask::Extend), writable && primary.secret == PgpSecret::Open && !primary.revoked);
        // GnuPG knows no other version, and a hot package is made for it.
        const bool has_open_subkey = std::ranges::any_of(identity.keys, [](const PgpKey &k) {
            return !k.primary && k.secret == PgpSecret::Open;
        });
        if (primary.version == 4 && !primary.revoked && primary.secret == PgpSecret::Open && has_open_subkey)
            add(tr("Export all private subkeys…"), task(KeyTask::HotPackage));
        add(tr("Revocation certificate…"), task(KeyTask::Revocation));
    }
    add(tr("Replace…"), task(KeyTask::Replace), writable);
    body_->Add(row, 0, wxEXPAND | wxTOP, FromDIP(8));
}

void KeyPanel::fill_private() {
    body_->Add(label(this, tr("Private key"), -1, false, true), 0, wxTOP, FromDIP(14));
    if (node_.kind == Kind::Pgp)
        body_->Add(text(this, tr("Showing or copying this key includes any attached revocation certificate. Anyone with the certificate can revoke the entire key.")), 0, wxTOP, FromDIP(4));
    dots_ = label(this, U("••••••••••••"));
    body_->Add(dots_, 0, wxTOP, FromDIP(2));
    secret_ = new wxTextCtrl(this, wxID_ANY, "", wxDefaultPosition, wxSize(-1, FromDIP(170)), wxTE_MULTILINE | wxTE_READONLY);
    use_mono(secret_);
    secret_->Hide();
    body_->Add(secret_, 0, wxEXPAND | wxTOP, FromDIP(2));
    auto *row = new wxWrapSizer(wxHORIZONTAL, wxREMOVE_LEADING_SPACES);
    show_ = button(this, tr("Show private key"));
    show_->Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { attempt(this, [this] { toggle_private(); }); });
    copy_secret_ = button(this, tr("Copy private key"));
    copy_secret_->Hide();
    copy_secret_->Bind(wxEVT_BUTTON, [this](wxCommandEvent &) {
        attempt(this, [this] { if (copy_secret(vault_.content(node_.id))) copy_secret_->SetLabel(tr("Copied")); });
    });
    for (wxButton *b : {show_, copy_secret_}) row->Add(b, 0, wxRIGHT | wxTOP, FromDIP(8));
    body_->Add(row, 0, wxEXPAND);
}

void KeyPanel::toggle_private() {
    const bool open = !secret_->IsShown();
    if (open) {
        const Secret content = vault_.content(node_.id);
        if (!is_text_or_save(this, U(node_.name), content)) return;
        set_secret(secret_, content);
    } else clear_secret(secret_);
    secret_->Show(open);
    dots_->Show(!open);
    copy_secret_->Show(open);
    show_->SetLabel(open ? tr("Hide private key") : tr("Show private key"));
    lay_out();
}

} // namespace npw
