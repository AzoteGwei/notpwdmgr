// SPDX-License-Identifier: BSD-3-Clause
#include "subkey_dialog.hpp"
#include "background.hpp"
#include "key_words.hpp"
#include "key_dialogs.hpp"
#include "messages.hpp"

#include <algorithm>
#include <wx/scrolwin.h>
#include <wx/wrapsizer.h>

namespace npw {
namespace {

wxString private_part(PgpSecret secret) {
    switch (secret) {
    case PgpSecret::Open: return tr("Private key available");
    case PgpSecret::Locked: return tr("Private key locked");
    case PgpSecret::Elsewhere: return tr("Private key kept elsewhere");
    case PgpSecret::None: return tr("Public key only");
    }
    return tr("Unknown");
}

std::optional<SubkeyPurpose> single_use(const PgpKey &k) {
    if (k.primary || k.certifies || static_cast<int>(k.signs) + k.encrypts + k.authenticates != 1) return {};
    if (k.encrypts) return SubkeyPurpose::Encrypt;
    return k.signs ? SubkeyPurpose::Sign : SubkeyPurpose::Authenticate;
}

class AddDialog final : public KeyDialog {
public:
    AddDialog(wxWindow *parent, const SubkeyChoice &choice, Secret content)
        : KeyDialog(parent, choice.action == SubkeyAction::Rotate ? tr("Rotate subkey") : tr("Add subkey")),
          suites_(subkey_suites(choice.identity.primary())), content_(std::make_shared<Secret>(std::move(content))) {
        const PgpKey &primary = choice.identity.primary();
        rows()->Add(text(wxString::Format(tr("Primary key fingerprint\n%s"), U(grouped(primary.fingerprint)))));
        rows()->Add(text(tr("Subkey usage")), 0, wxTOP, FromDIP(10));
        purpose_ = new wxChoice(form(), wxID_ANY);
        purpose_->Append(tr("Signing"));
        purpose_->Append(tr("Encryption"));
        purpose_->Append(tr("Authentication"));
        purpose_->SetSelection(0);
        rows()->Add(purpose_, 0, wxEXPAND | wxTOP, FromDIP(4));
        if (choice.action == SubkeyAction::Rotate) {
            const PgpKey &old = choice.selected();
            const auto purpose = single_use(old);
            if (!purpose) throw PgpError(PgpProblem::Unsupported);
            purpose_->SetSelection(static_cast<int>(*purpose));
            purpose_->Disable();
            rows()->Add(text(wxString::Format(tr("The old subkey %s will remain in the vault. You can change its expiration date or revoke it separately."), U(grouped(old.fingerprint)))), 0, wxTOP, FromDIP(10));
            if (old.encrypts)
                rows()->Add(text(tr("Senders may continue to encrypt messages with the old subkey.")), 0, wxTOP, FromDIP(4));
        }
        rows()->Add(text(tr("Algorithm")), 0, wxTOP, FromDIP(10));
        algorithm_ = new wxChoice(form(), wxID_ANY);
        rows()->Add(algorithm_, 0, wxEXPAND | wxTOP, FromDIP(4));
        algorithms();
        purpose_->Bind(wxEVT_CHOICE, [this](wxCommandEvent &) { algorithms(); });
        if (can_export_subkeys(choice.identity)) {
            auto *warning = text(tr("With an RSA subkey, you can only export all private subkeys together."));
            rows()->Add(warning, 0, wxTOP, FromDIP(8));
            const auto update = [this, warning] {
                const int index = algorithm_->GetSelection();
                warning->Show(index >= 0 && suites_.at(static_cast<std::size_t>(index)).name.starts_with("rsa"));
            };
            update();
            algorithm_->Bind(wxEVT_CHOICE, [this, update](wxCommandEvent &) { update(); lay_out(); });
        }
        day_ = new DayField(form(), primary.expires ? last_day(*primary.expires) : "");
        rows()->Add(day_, 0, wxTOP, FromDIP(10));
        rows()->Add(text(primary.expires ? tr("Without a separate date, this subkey expires with the primary key.")
                                         : tr("This subkey won’t expire unless you set a date.")), 0, wxTOP, FromDIP(4));
        finish(choice.action == SubkeyAction::Rotate ? tr("Rotate subkey") : tr("Add subkey"));
    }

    KeyDraft take() { return std::move(made_); }

private:
    void algorithms() {
        const int index = std::max(0, algorithm_->GetSelection());
        const auto purpose = static_cast<SubkeyPurpose>(purpose_->GetSelection());
        algorithm_->Clear();
        for (const auto &suite : suites_) {
            algorithm_->Append(U(std::string(suite.algorithm(purpose))) + " (" + U(std::string(suite.name)) + ")");
        }
        algorithm_->SetSelection(index);
    }

    void accept() override {
        const auto suite = suites_.at(static_cast<std::size_t>(algorithm_->GetSelection())).name;
        const auto purpose = static_cast<SubkeyPurpose>(purpose_->GetSelection());
        const auto end = day_->value();
        working(tr("Adding the subkey…"));
        job().run([keys = keys(), content = content_, purpose, end, suite](const std::stop_token &stop) {
            return keys.add_subkey(content->view(), purpose, end, suite, stop);
        }, [this](KeyDraft &&d) { made_ = std::move(d); EndModal(wxID_OK); },
           [this](const std::exception &e) { failed(e); });
    }

    const std::vector<SubkeySuite> suites_;
    std::shared_ptr<Secret> content_;
    wxChoice *algorithm_ = nullptr;
    wxChoice *purpose_ = nullptr;
    DayField *day_ = nullptr;
    KeyDraft made_;
};

class RevokeDialog final : public KeyDialog {
public:
    RevokeDialog(wxWindow *parent, const SubkeyChoice &choice, Secret content)
        : KeyDialog(parent, tr("Revoke subkey")), content_(std::make_shared<Secret>(std::move(content))),
          fingerprint_(choice.selected().fingerprint) {
        const int gap = FromDIP(10);
        const auto &key = choice.selected();
        rows()->Add(text(abilities(key) + U(" · ") + U(key.algorithm) + "\n" + U(grouped(fingerprint_))));
        const PgpTime now = pgp_now();
        const auto before = choice.identity.status(now);
        auto changed = choice.identity;
        changed.keys.at(choice.index).revoked = true;
        const auto after = changed.status(now);
        const auto warn = [&](const PgpUse &was, const PgpUse &left, const wxString &message) {
            if (was.available() && !left.available()) rows()->Add(text(message), 0, wxTOP, gap);
        };
        warn(before.signing, after.signing, tr("This is the last usable signing key."));
        warn(before.encryption, after.encryption, tr("This is the last usable encryption key."));
        warn(before.authentication, after.authentication, tr("This is the last usable authentication key."));
        rows()->Add(text(tr("Reason for revocation")), 0, wxTOP, gap);
        reason_ = new wxChoice(form(), wxID_ANY);
        reason_->Append(tr("The private key was compromised"));
        reason_->Append(tr("Replaced by another subkey"));
        reason_->Append(tr("The subkey is no longer used"));
        rows()->Add(reason_, 0, wxEXPAND | wxTOP, gap);
        rows()->Add(text(tr("Share the updated public key so others stop using this subkey. Restoring an older copy cannot undo a published revocation.")), 0, wxTOP, gap);
        finish(tr("Revoke subkey"));
        auto *cancel = dynamic_cast<wxButton *>(FindWindow(wxID_CANCEL));
        cancel->SetDefault();
        cancel->SetFocus();
        yes()->Disable();
        reason_->Bind(wxEVT_CHOICE, [this](wxCommandEvent &) { yes()->Enable(); });
    }

    KeyDraft take() { return std::move(made_); }

private:
    void accept() override {
        if (reason_->GetSelection() == wxNOT_FOUND) return;
        const auto reason = static_cast<SubkeyReason>(reason_->GetSelection());
        const wxString review = tr("Revoke this subkey?") + "\n\n" + U(grouped(fingerprint_)) + "\n" + reason_->GetStringSelection();
        if (!ask(this, review, tr("Revoke subkey"), true)) return;
        working(tr("Revoking the subkey…"));
        job().run([keys = keys(), content = content_, fingerprint = fingerprint_, reason](const std::stop_token &stop) {
            return keys.revoke_subkey(content->view(), fingerprint, reason, stop);
        }, [this](KeyDraft &&d) { made_ = std::move(d); EndModal(wxID_OK); },
           [this](const std::exception &e) { failed(e); });
    }

    std::shared_ptr<Secret> content_;
    const std::string fingerprint_;
    wxChoice *reason_ = nullptr;
    KeyDraft made_;
};

class SubkeyDialog final : public wxDialog {
public:
    SubkeyDialog(wxWindow *parent, const Node &node, Secret content, bool read_only)
        : wxDialog(parent, wxID_ANY, tr("Manage subkeys"), wxDefaultPosition, parent->FromDIP(wxSize(650, 510)),
                   wxDEFAULT_DIALOG_STYLE | wxRESIZE_BORDER), node_(node), read_only_(read_only) {
        auto *all = new wxBoxSizer(wxVERTICAL);
        page_ = new wxScrolledWindow(this, wxID_ANY, wxDefaultPosition, wxDefaultSize, wxVSCROLL);
        page_->SetScrollRate(0, FromDIP(12));
        page_->SetSizer(new wxBoxSizer(wxVERTICAL));
        all->Add(page_, 1, wxEXPAND | wxALL, FromDIP(12));
        auto *close = new wxButton(this, wxID_CANCEL, tr("Close"));
        all->Add(close, 0, wxALIGN_RIGHT | wxRIGHT | wxBOTTOM, FromDIP(12));
        SetSizer(all);
        close->SetDefault();
        heading_ = label(page_, tr("Reading the key…"), 1, true);
        page_->GetSizer()->Add(heading_, 0, wxEXPAND);
        CentreOnParent();
        job_.run([kind = node.kind, data = std::move(content)](const std::stop_token &stop) {
            return Keys().describe(kind, data.view(), stop);
        }, [this](KeyInfo info) {
            attempt(this, [&] {
                choice_.identity = std::move(info.pgp.value());
                fill();
            });
        }, [this](const std::exception &e) {
            heading_->SetLabelText(explain(e));
            const auto fit = [this] {
                wrap_secret(heading_, std::max(FromDIP(150), page_->GetClientSize().x - FromDIP(16)));
                page_->Layout();
                page_->FitInside();
            };
            page_->Bind(wxEVT_SIZE, [fit](wxSizeEvent &event) { event.Skip(); fit(); });
            fit();
        });
    }

    SubkeyChoice take() { return std::move(choice_); }

private:
    void fill() {
        const auto &id = choice_.identity;
        const PgpKey &primary = id.primary();
        const int gap = FromDIP(8);
        auto *box = page_->GetSizer();
        heading_->SetLabelText(wxString::Format(tr("Primary key · OpenPGP v%d"), primary.version) + U(" · ") + state_words(id, primary));
        fingerprint_ = label(page_, U(grouped(primary.fingerprint)));
        use_mono(fingerprint_);
        box->Add(fingerprint_, 0, wxEXPAND | wxTOP, gap);
        list_ = new wxListBox(page_, wxID_ANY, wxDefaultPosition, FromDIP(wxSize(-1, 145)), 0, nullptr, wxLB_SINGLE | wxLB_HSCROLL);
        for (const PgpKey &key : id.keys) {
            const wxString use = key.primary ? tr("Primary key") : abilities(key);
            list_->Append(use + U(" · ") + state_words(id, key) + U(" · ") + U(short_form(key.fingerprint)));
        }
        box->Add(list_, 0, wxEXPAND | wxTOP, gap);
        details_ = label(page_, "");
        box->Add(details_, 0, wxEXPAND | wxTOP, gap);
        auto *actions = new wxWrapSizer(wxHORIZONTAL, wxREMOVE_LEADING_SPACES);
        const auto action = [&](const wxString &name, SubkeyAction task) {
            auto *b = button(page_, name);
            b->Bind(wxEVT_BUTTON, [this, task](wxCommandEvent &) { choice_.action = task; EndModal(wxID_OK); });
            actions->Add(b, 0, wxRIGHT | wxTOP, gap);
            return b;
        };
        auto *copy = button(page_, tr("Copy fingerprint"));
        copy->Bind(wxEVT_BUTTON, [this](wxCommandEvent &) {
            attempt(this, [&] {
                if (!copy_secret(Secret(choice_.selected().fingerprint)))
                    say(this, tr("The clipboard is busy. Try again in a moment."), wxICON_WARNING);
            });
        });
        actions->Add(copy, 0, wxRIGHT | wxTOP, gap);
        if (node_.kind == Kind::Pgp) {
            expire_ = action(tr("Change expiration date…"), SubkeyAction::Expire);
            const bool add = !read_only_ && primary.certifies && primary.secret == PgpSecret::Open &&
                id.status().primary == KeyState::Good && !subkey_suites(primary).empty();
            action(tr("Add subkey…"), SubkeyAction::Add)->Enable(add);
            if (add) rotate_ = action(tr("Rotate subkey…"), SubkeyAction::Rotate);
            if (!read_only_ && primary.certifies && primary.secret == PgpSecret::Open && id.status().primary == KeyState::Good)
                revoke_ = action(tr("Revoke subkey…"), SubkeyAction::Revoke);
            if (can_export_subkeys(id)) action(tr("Export selected private subkeys…"), SubkeyAction::Export);
            if (primary.secret != PgpSecret::Open)
                box->Add(label(page_, tr("To change expiration dates, use a copy that includes the primary private key.")), 0, wxEXPAND | wxTOP, gap);
        }
        action(tr("Replace…"), SubkeyAction::Replace)->Enable(!read_only_);
        box->Add(actions, 0, wxEXPAND | wxTOP, gap);
        list_->Bind(wxEVT_LISTBOX, [this](wxCommandEvent &) { select(); });
        page_->Bind(wxEVT_SIZE, [this](wxSizeEvent &e) {
            e.Skip();
            select();
        });
        list_->SetSelection(id.keys.size() > 1 ? 1 : 0);
        select();
        list_->SetFocus();
    }

    void select() {
        if (list_->GetSelection() == wxNOT_FOUND) return;
        choice_.index = static_cast<std::size_t>(list_->GetSelection());
        const PgpKey &key = choice_.selected();
        const PgpKey &primary = choice_.identity.primary();
        wxString detail = U(grouped(key.fingerprint)) + "\n" + U(key.algorithm) + U(" · ") +
                          wxString::Format(tr("created on %s"), nice_time(key.created)) + "\n" + private_part(key.secret);
        if (!key.primary && primary.expires && (!key.expires || *key.expires > *primary.expires))
            detail += U(" · ") + tr("Expires with the primary key");
        details_->SetLabelText(detail);
        const int width = std::max(FromDIP(150), page_->GetClientSize().x - FromDIP(16));
        for (auto *line : {heading_, fingerprint_, details_}) wrap_secret(line, width);
        if (rotate_) rotate_->Enable(single_use(key).has_value() && !key.revoked);
        if (revoke_) revoke_->Enable(!key.primary && !key.revoked);
        if (expire_) expire_->Enable(!read_only_ && !key.revoked && !primary.revoked && primary.secret == PgpSecret::Open);
        page_->Layout();
        page_->FitInside();
    }

    const Node node_;
    const bool read_only_;
    SubkeyChoice choice_;
    wxScrolledWindow *page_ = nullptr;
    wxStaticText *heading_ = nullptr, *fingerprint_ = nullptr, *details_ = nullptr;
    wxListBox *list_ = nullptr;
    wxButton *expire_ = nullptr, *rotate_ = nullptr, *revoke_ = nullptr;
    Background job_;
};

} // namespace

std::optional<KeyDraft> change_subkey(wxWindow *parent, const SubkeyChoice &choice, Secret content) {
    if (choice.action == SubkeyAction::Revoke) {
        RevokeDialog d(parent, choice, std::move(content));
        if (d.ShowModal() == wxID_OK) return d.take();
        return {};
    }
    AddDialog d(parent, choice, std::move(content));
    if (d.ShowModal() == wxID_OK) return d.take();
    return {};
}

SubkeyChoice choose_subkey(wxWindow *parent, const Node &n, Secret content, bool read_only) {
    SubkeyDialog d(parent, n, std::move(content), read_only);
    return d.ShowModal() == wxID_OK ? d.take() : SubkeyChoice{};
}

} // namespace npw
