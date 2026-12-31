// SPDX-License-Identifier: BSD-3-Clause
#include "key_dialogs.hpp"
#include "messages.hpp"

#include <algorithm>
#include <array>
#include <wx/checklst.h>
#include <wx/filename.h>
#include <wx/gauge.h>
#include <wx/wrapsizer.h>

namespace npw {
namespace {

constexpr int kEdge = 14, kGap = 8;
constexpr int kTextWidth = 560;

void show_all(const std::vector<wxWindow *> &windows, bool visible) { for (wxWindow *w : windows) w->Show(visible); }

wxString trimmed(const wxTextCtrl *t) { return t->GetValue().Strip(wxString::both); }

} // namespace

// ---- a day ----

DayField::DayField(wxWindow *parent, const std::string &day) : wxPanel(parent) {
    auto *h = new wxBoxSizer(wxHORIZONTAL);
    ends_ = new wxCheckBox(this, wxID_ANY, tr("Expires on"));
    ends_->SetValue(!day.empty());
    day_ = new wxTextCtrl(this, wxID_ANY, day.empty() ? today_plus(2) : U(day), wxDefaultPosition, FromDIP(wxSize(140, -1)));
    day_->Enable(!day.empty());
    auto *quick = button(this, tr("Presets ▾"));
    h->Add(ends_, 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, FromDIP(kGap));
    h->Add(day_, 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, FromDIP(kGap));
    h->Add(quick, 0, wxALIGN_CENTER_VERTICAL);
    SetSizer(h);
    ends_->Bind(wxEVT_CHECKBOX, [this](wxCommandEvent &e) { day_->Enable(e.IsChecked()); });
    quick->Bind(wxEVT_BUTTON, [this, quick](wxCommandEvent &) {
        constexpr std::array years{1, 2, 3, 5};
        const std::array names{tr("In 1 year"), tr("In 2 years"), tr("In 3 years"), tr("In 5 years")};
        constexpr int first = 1000;
        wxMenu m;
        for (std::size_t i = 0; i < names.size(); ++i) m.Append(first + static_cast<int>(i), names[i]);
        const int got = quick->GetPopupMenuSelectionFromUser(m, 0, quick->GetSize().y);
        if (got < first) return;
        ends_->SetValue(true);
        day_->Enable();
        day_->ChangeValue(today_plus(years[got - first]));
    });
}

std::optional<PgpTime> DayField::value() const {
    if (!ends_->GetValue()) return std::nullopt;
    const std::optional<PgpTime> t = end_of_day(S(trimmed(day_)));
    if (!t) throw Complaint(tr("Enter an expiration date in YYYY-MM-DD format, such as 2030-12-31."));
    return t;
}

// ---- the frame of all of them ----

KeyDialog::KeyDialog(wxWindow *parent, const wxString &title)
    : wxDialog(parent, wxID_ANY, title, wxDefaultPosition, wxDefaultSize, wxDEFAULT_DIALOG_STYLE | wxRESIZE_BORDER),
      form_(new wxPanel(this)), rows_(new wxBoxSizer(wxVERTICAL)) {
    form_->SetSizer(rows_);
}

void KeyDialog::EndModal(int answer) {
    try {
        if (answer == wxID_OK && before_ok_) before_ok_();
    } catch (const std::exception &e) { failed(e); return; }
    job_.stop();
    wxDialog::EndModal(answer);
}

void KeyDialog::finish(const wxString &yes, bool can_cancel) {
    auto *all = new wxBoxSizer(wxVERTICAL);
    form_->SetMinSize(FromDIP(wxSize(kTextWidth, -1)));
    all->Add(form_, 1, wxEXPAND | wxALL, FromDIP(kEdge));
    status_ = label(this, "");
    gauge_ = new wxGauge(this, wxID_ANY, 100, wxDefaultPosition, FromDIP(wxSize(-1, 6)));
    all->Add(status_, 0, wxEXPAND | wxLEFT | wxRIGHT, FromDIP(kEdge));
    all->Add(gauge_, 0, wxEXPAND | wxLEFT | wxRIGHT | wxTOP, FromDIP(kEdge));
    status_->Hide();
    gauge_->Hide();
    auto *h = new wxBoxSizer(wxHORIZONTAL);
    h->AddStretchSpacer();
    if (can_cancel) {
        auto *no = button(this, tr("Cancel"));
        no->SetId(wxID_CANCEL);
        h->Add(no, 0, wxRIGHT, FromDIP(kGap));
    }
    yes_ = button(this, yes);
    yes_->SetId(can_cancel ? wxID_OK : wxID_CANCEL);         // the one that Esc presses
    h->Add(yes_);
    all->Add(h, 0, wxEXPAND | wxALL, FromDIP(kEdge));
    if (can_cancel) Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { attempt(this, [this] { accept(); }); }, wxID_OK);
    yes_->SetDefault();
    SetSizer(all);
    pulse_.SetOwner(this);
    Bind(wxEVT_TIMER, [this](wxTimerEvent &) { gauge_->Pulse(); }, pulse_.GetId());
    Bind(wxEVT_SIZE, [this](wxSizeEvent &e) {
        e.Skip();
        for (wxStaticText *t : texts_) wrap_secret(t, std::max(FromDIP(200), GetClientSize().x - 2 * FromDIP(kEdge)));
    });
    lay_out();
    CentreOnParent();
}

wxStaticText *KeyDialog::text(const wxString &t, bool dim) {
    auto *l = label(form_, t, 0, false, dim);
    texts_.push_back(l);
    return l;
}

void KeyDialog::set_text(wxStaticText *l, const wxString &t) {
    l->SetLabelText(t);
    l->Show(!t.empty());
}

// Grows with what became visible, and never shrinks what the user made larger.
void KeyDialog::lay_out() {
    const int width = std::max(GetClientSize().x - 2 * FromDIP(kEdge), FromDIP(kTextWidth));
    for (wxStaticText *t : texts_) wrap_secret(t, width);
    const wxSize now = GetSize();
    GetSizer()->SetSizeHints(this);
    const wxSize screen = wxGetClientDisplayRect().GetSize();
    const wxSize least = GetMinSize();
    SetMinSize(wxSize(std::min(least.x, screen.x), std::min(least.y, screen.y)));
    SetSize(wxSize(std::max(now.x, least.x), std::max(now.y, least.y)));
    Layout();
}

void KeyDialog::working(const wxString &what) {
    form_->Disable();
    yes_->Disable();
    status_->SetLabelText(what);
    status_->Show();
    gauge_->Show();
    pulse_.Start(100);
    lay_out();
    if (auto *no = FindWindow(wxID_CANCEL)) no->SetFocus();        // or Esc would go to a field that is off
}

void KeyDialog::idle() {
    pulse_.Stop();
    gauge_->Hide();
    status_->Hide();
    form_->Enable();
    yes_->Enable();
    Layout();
}

void KeyDialog::failed(const std::exception &e) {
    idle();
    say(this, explain(e), wxICON_ERROR);
}

// ---- new ----

NewKeyDialog::NewKeyDialog(wxWindow *parent, const wxString &place) : KeyDialog(parent, tr("New key")) {
    rows()->Add(text(wxString::Format(tr("Location: %s"), place), true), 0, wxBOTTOM, FromDIP(kGap));
    struct Offer { wxString name, about; };
    const std::array offers{
        Offer{tr("age, post-quantum (recommended)"), tr("Encrypt text and files with post-quantum protection. Recipients need age 1.3 or later.")},
        Offer{tr("age, classic (X25519)"), tr("For recipients using older versions of age. Encrypt separately for classic and post-quantum keys.")},
        Offer{tr("OpenPGP v4 (GnuPG and YubiKey)"), tr("Encrypt, sign and authenticate with most OpenPGP tools. This format doesn’t offer post-quantum protection.")},
        Offer{tr("OpenPGP v6 (post-quantum)"), tr("Encrypt and sign for long-term use. GnuPG and YubiKeys don’t support this key format yet.")},
        Offer{tr("SSH (Ed25519)"), tr("Sign files and log in to servers. notpwdmgr doesn’t use SSH keys for decryption.")},
    };
    for (const Offer &o : offers) {
        auto *r = new wxRadioButton(form(), wxID_ANY, o.name, wxDefaultPosition, wxDefaultSize, choices_.empty() ? wxRB_GROUP : 0);
        r->Bind(wxEVT_RADIOBUTTON, [this](wxCommandEvent &) { chose(); });
        choices_.push_back(r);
        rows()->Add(r, 0, wxTOP, FromDIP(6));
        auto *detail = text(o.about, true);
        details_.push_back(detail);
        rows()->Add(detail, 0, wxTOP, FromDIP(1));
        detail->Show(choices_.size() == 1);
    }
    auto *both = text(tr("You can keep both versions in this vault. For example, keep your v6 key offline and export your v4 private subkeys for daily use."));
    rows()->Add(both, 0, wxTOP, FromDIP(kGap));
    for_pgp_.push_back(both);

    auto *g = new wxFlexGridSizer(2, FromDIP(kGap), FromDIP(kGap));
    g->AddGrowableCol(1);
    const auto row = [&](const wxString &l, wxWindow *w, bool pgp) {
        auto *t = label(form(), l);
        g->Add(t, 0, wxALIGN_CENTER_VERTICAL);
        g->Add(w, 1, wxEXPAND);
        if (pgp) for (wxWindow *x : {static_cast<wxWindow *>(t), w}) for_pgp_.push_back(x);
    };
    row(tr("Your name"), owner_ = new wxTextCtrl(form(), wxID_ANY, ""), true);
    row(tr("Your email address"), mail_ = new wxTextCtrl(form(), wxID_ANY, ""), true);
    mail_->SetHint(tr("Optional"));
    auto *remark_name = label(form(), tr("Comment"));
    g->Add(remark_name, 0, wxALIGN_CENTER_VERTICAL);
    g->Add(remark_ = new wxTextCtrl(form(), wxID_ANY, ""), 1, wxEXPAND);
    remark_->SetHint(tr("Visible to anyone with the public key"));
    for_ssh_ = {remark_name, remark_};
    row(tr("Item name"), name_ = new wxTextCtrl(form(), wxID_ANY, ""), false);
    rows()->Add(g, 0, wxEXPAND | wxTOP, FromDIP(kEdge));
    day_ = new DayField(form(), S(today_plus(2)));
    rows()->Add(day_, 0, wxTOP, FromDIP(kGap));
    for_pgp_.push_back(day_);
    name_->Bind(wxEVT_TEXT, [this](wxCommandEvent &) { name_typed_ = true; });
    for (wxTextCtrl *t : {owner_, remark_}) t->Bind(wxEVT_TEXT, [this](wxCommandEvent &) { chose(); });
    choices_.front()->SetValue(true);
    show_all(for_ssh_, false);
    finish(tr("Generate key"));
    chose();
    CentreOnParent();
    choices_.front()->SetFocus();
}

NewKeyDialog::Choice NewKeyDialog::chosen() const {
    const auto at = std::ranges::find_if(choices_, [](const wxRadioButton *r) { return r->GetValue(); });
    return static_cast<Choice>(at == choices_.end() ? 0 : at - choices_.begin());
}

void NewKeyDialog::chose() {
    const Choice c = chosen();
    const bool pgp = c == V4 || c == V6;
    if (!name_typed_) {
        const wxString owner = pgp ? trimmed(owner_) : c == Ssh ? trimmed(remark_) : wxString();
        const std::array by_type{tr("age key"), tr("age key, classic"), tr("OpenPGP key"), tr("OpenPGP key, version 6"), tr("SSH key")};
        name_->ChangeValue(owner.empty() ? by_type.at(c) : owner);
    }
    if (details_.at(c)->IsShown() && day_->IsShown() == pgp && remark_->IsShown() == (c == Ssh)) return;
    for (std::size_t i = 0; i < details_.size(); ++i) details_.at(i)->Show(i == c);
    show_all(for_pgp_, pgp);
    show_all(for_ssh_, c == Ssh);
    lay_out();
}

void NewKeyDialog::accept() {
    const Choice c = chosen();
    if (trimmed(name_).empty()) throw Error(Problem::NameEmpty);
    const auto work = [&](auto make) {
        working(tr("Generating key…"));
        job().run([keys = keys(), make](const std::stop_token &stop) { return make(keys, stop); },
                  [this](KeyDraft &&d) {
                      made_ = std::move(d);
                      made_.name = S(trimmed(name_));
                      EndModal(wxID_OK);
                  },
                  [this](const std::exception &e) { failed(e); });
    };
    if (c == Hybrid || c == X25519) {
        work([type = c == Hybrid ? AgeKeyType::Hybrid : AgeKeyType::X25519](const Keys &k, const std::stop_token &stop) { return k.new_age(type, stop); });
        return;
    }
    if (c == Ssh) {
        work([comment = S(trimmed(remark_))](const Keys &k, const std::stop_token &stop) { return k.new_ssh(comment, stop); });
        return;
    }
    const wxString owner = trimmed(owner_), mail = trimmed(mail_);
    if (owner.empty() && mail.empty()) throw Complaint(tr("Enter a name, an email address or both for this OpenPGP key."));
    if (owner.find_first_of("<>") != wxString::npos) throw Complaint(tr("Remove < and > from the name. Enter the email address in its own field."));
    if (!mail.empty() && (mail.find('@') == wxString::npos || mail.find_first_of("<> \t") != wxString::npos))
        throw Complaint(tr("Enter a valid email address or leave this field blank."));
    const wxString user_id = mail.empty() ? owner : owner.empty() ? "<" + mail + ">" : owner + " <" + mail + ">";
    work([profile = c == V4 ? PgpProfile::V4 : PgpProfile::V6PostQuantum, id = S(user_id), end = day_->value()](const Keys &k, const std::stop_token &stop) {
        return k.new_pgp(profile, id, end, stop);
    });
}

// ---- import ----

ImportKeyDialog::ImportKeyDialog(wxWindow *parent, Icons &icons, const wxString &title, KeyPurpose purpose, std::optional<Kind> replaced, bool encrypted)
    : KeyDialog(parent, title), icons_(icons), purpose_(purpose), replaced_(replaced), encrypted_(encrypted) {}

ImportKeyDialog::ImportKeyDialog(wxWindow *parent, Icons &icons, const wxString &place, KeyPurpose purpose, bool encrypted)
    : ImportKeyDialog(parent, icons, purpose == KeyPurpose::Own ? tr("Import private key") : tr("Add recipient"), purpose, std::nullopt, encrypted) {
    const wxString where = "\n" + wxString::Format(tr("Location: %s"), place);
    build((purpose == KeyPurpose::Own ? tr("Paste your age, OpenPGP or OpenSSH private key, or choose a key file.")
                                      : tr("Paste the recipient’s age public key (age1…), SSH public key (one line from a .pub file) or OpenPGP public key, or choose a key file.")) + where);
}

ImportKeyDialog::ImportKeyDialog(wxWindow *parent, Icons &icons, const Node &old, bool encrypted)
    : ImportKeyDialog(parent, icons, tr("Replace key"), holds_private_key(old.kind) ? KeyPurpose::Own : KeyPurpose::Recipient, old.kind, encrypted) {
    build(wxString::Format(tr("Paste the replacement key for “%s” or choose a key file. The current key will move to History."), U(old.name)));
}

void ImportKeyDialog::build(const wxString &intro) {
    rows()->Add(text(intro), 0, wxBOTTOM, FromDIP(kGap));
    paste_ = new wxTextCtrl(form(), wxID_ANY, "", wxDefaultPosition, FromDIP(wxSize(-1, 130)), wxTE_MULTILINE);
    use_mono(paste_);
    rows()->Add(paste_, 1, wxEXPAND);
    auto *h = new wxBoxSizer(wxHORIZONTAL);
    auto *pick = button(form(), tr("Choose file…"));
    file_ = label(form(), "", 0, false, true);
    file_->SetWindowStyle(wxST_ELLIPSIZE_MIDDLE);
    h->Add(pick, 0, wxRIGHT, FromDIP(kGap));
    h->Add(file_, 1, wxALIGN_CENTER_VERTICAL);
    rows()->Add(h, 0, wxEXPAND | wxTOP, FromDIP(kGap));

    result_ = text("");
    rows()->Add(result_, 0, wxTOP, FromDIP(kEdge));

    wxString prompt = tr("Enter the key’s passphrase. The imported copy will have no passphrase.");
    if (!encrypted_) prompt += "\n" + tr("This vault is unencrypted. Anyone with the file can read the private key.");
    locked_ = text(prompt);
    rows()->Add(locked_, 0, wxTOP, FromDIP(kEdge));
    unlock_ = new wxPanel(form());
    auto *u = new wxBoxSizer(wxHORIZONTAL);
    passphrase_ = new wxTextCtrl(unlock_, wxID_ANY, "", wxDefaultPosition, FromDIP(wxSize(260, -1)), wxTE_PASSWORD | wxTE_PROCESS_ENTER);
    use_mono(passphrase_);
    auto *open = button(unlock_, tr("Unlock"));
    u->Add(passphrase_, 1, wxALIGN_CENTER_VERTICAL | wxRIGHT, FromDIP(kGap));
    u->Add(open, 0, wxALIGN_CENTER_VERTICAL);
    unlock_->SetSizer(u);
    rows()->Add(unlock_, 0, wxEXPAND | wxTOP, FromDIP(kGap));
    passphrase_->Bind(wxEVT_TEXT_ENTER, [this](wxCommandEvent &) { look(); });
    open->Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { look(); });

    node_ = new wxPanel(form());
    auto *n = new wxBoxSizer(wxHORIZONTAL);
    icon_ = new wxButton(node_, wxID_ANY, "", wxDefaultPosition, FromDIP(wxSize(44, 36)));
    icon_->SetToolTip(tr("Choose an icon"));
    icon_->Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { pick_icon(); });
    name_ = new wxTextCtrl(node_, wxID_ANY, "");
    n->Add(label(node_, tr("Item name")), 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, FromDIP(kGap));
    n->Add(icon_, 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, FromDIP(kGap));
    n->Add(name_, 1, wxALIGN_CENTER_VERTICAL);
    node_->SetSizer(n);
    rows()->Add(node_, 0, wxEXPAND | wxTOP, FromDIP(kGap));
    show_all({result_, locked_, unlock_, node_}, false);

    pick->Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { choose_file(); });
    const auto dropped = [this](const wxArrayString &f, wxPoint) { if (!f.empty()) load(f[0]); };
    accept_files(form(), dropped);
    accept_files(paste_, dropped);                 // or GTK pastes the name of the file
    wait_.SetOwner(this, wxWindow::NewControlId());
    Bind(wxEVT_TIMER, [this](wxTimerEvent &) { look(); }, wait_.GetId());
    paste_->Bind(wxEVT_TEXT, [this](wxCommandEvent &) {
        job().stop();       // A previous result must not re-enable Store during the typing delay.
        show_all({result_, locked_, unlock_, node_}, false);
        from_file_.clear();
        file_name_.clear();
        file_->SetLabelText("");
        clear_secret(passphrase_);
        found_.clear();
        yes()->Disable();
        constexpr int pause = 350;
        wait_.StartOnce(pause);
    });
    finish(replaced_ ? tr("Replace") : tr("Store"));
    yes()->Disable();
    paste_->SetFocus();
}

void ImportKeyDialog::choose_file() {
    FileDialog d(this, tr("Choose a key file"), "", "", "*", wxFD_OPEN | wxFD_FILE_MUST_EXIST);
    if (d.ShowModal() == wxID_OK) load(d.GetPath());
}

void ImportKeyDialog::load(const wxString &path) {
    // Asked first: reading a film to find out that it is no key takes long.
    if (wxFileName(path).GetSize() > wxULongLong(kMaxKeyText)) { say(this, explain(KeyProblem::TooBig), wxICON_ERROR); return; }
    Secret data;
    if (!read_file(this, path, data)) return;
    clear_secret(paste_);
    clear_secret(passphrase_);
    from_file_ = std::move(data);
    file_name_ = wxFileName(path).GetName();
    file_->SetLabelText(wxFileName(path).GetFullName());
    look();
}

void ImportKeyDialog::look() {
    wait_.Stop();
    found_.clear();
    yes()->Disable();
    Secret given = from_file_.empty() ? get_secret(paste_) : from_file_.clone();
    if (given.empty()) {
        job().stop();
        show_all({result_, locked_, unlock_, node_}, false);
        lay_out();
        return;
    }
    set_text(result_, tr("Reading the key…"));
    lay_out();
    job().run([keys = keys(), given = std::move(given), purpose = purpose_, phrase = get_secret(passphrase_)](const std::stop_token &stop) {
        return keys.recognise(given.view(), purpose, phrase.view(), stop);
    }, [this](std::vector<KeyDraft> &&d) {
        found_ = std::move(d);
        show_found();
    }, [this](const std::exception &e) { show_problem(e); });
}

void ImportKeyDialog::show_problem(const std::exception &e) {
    const auto *pgp = dynamic_cast<const PgpError *>(&e);
    const bool locked = pgp && (pgp->problem == PgpProblem::LockedKey || pgp->problem == PgpProblem::WrongPassphrase);
    // The words of sq add nothing to either of them.
    set_text(result_, !locked ? explain(e) : pgp->problem == PgpProblem::WrongPassphrase ? explain(PgpError(PgpProblem::WrongPassphrase)) : wxString());
    show_all({locked_, unlock_}, locked);
    node_->Hide();
    lay_out();
    if (locked) { passphrase_->SetFocus(); passphrase_->SelectAll(); }
}

wxString ImportKeyDialog::bare_warning() const {
    if (encrypted_ || !holds_private_key(found_.front().kind)) return {};
    // One file can include SSH keys both with and without passphrases, even beyond the preview.
    if (std::ranges::all_of(found_, [](const KeyDraft &d) { return d.info.locked; }))
        return trn("This vault is unencrypted. Anyone with the file can copy the SSH private key. Its passphrase still protects it.",
                   "This vault is unencrypted. Anyone with the file can copy the SSH private keys. Their passphrases still protect them.", found_.size());
    if (found_.size() > 1)
        return tr("This vault is unencrypted. Anyone with the file can read every private key that has no passphrase.");
    return tr("This vault is unencrypted. Anyone with the file can read the private key.");
}

void ImportKeyDialog::show_found() {
    if (replaced_ && (found_.size() != 1 || found_.front().kind != *replaced_)) {
        found_.clear();
        show_problem(Complaint(tr("Choose one key of the same type to replace this key. Import other keys as separate items.")));
        return;
    }
    constexpr std::size_t most = 5;
    wxString lines;
    for (std::size_t i = 0; i < std::min(found_.size(), most); ++i) {
        const KeyDraft &draft = found_.at(i);
        const KeyInfo &info = draft.info;
        if (i) lines += "\n";
        lines += U("✅ ") + type_name(info) + U(" · ") + U(short_form(info));
        if (draft.kind == Kind::Ssh) lines += U(" · ") + (info.locked ? tr("With passphrase") : tr("No passphrase"));
        if (!info.owner.empty()) lines += U(" · ") + U(info.owner);
        if (info.pgp) lines += U(" · ") + usage_status(info.pgp->status(), found_.at(i).kind == Kind::Pgp);
    }
    if (found_.size() > most) lines += "\n" + wxString::Format(tr("And %zu more."), found_.size() - most);
    if (found_.size() > 1) lines += "\n" + tr("Each key will be saved as a separate item.");
    const KeyDraft &one = found_.front();
    if (const wxString warning = key_warning(one.kind, one.info); !warning.empty()) lines += "\n" + U("⚠️ ") + warning;
    if (one.unlocked) lines += "\n" + tr("Key unlocked. The imported copy won’t have a passphrase. The original file won’t change.");
    if (one.kind == Kind::Ssh && std::ranges::any_of(found_, [](const KeyDraft &d) { return d.info.locked; }))
        lines += "\n" + tr("SSH keys keep their passphrases. You’ll need the passphrase each time you sign with a protected key.");
    if (const wxString warning = bare_warning(); !warning.empty()) lines += "\n" + U("⚠️ ") + warning;
    if (purpose_ == KeyPurpose::Own && one.kind == Kind::Recipient) lines += "\n" + tr("This public key will be stored as a recipient.");
    if (one.kind == Kind::Pgp && split_pgp(one.content.view()).revocation.empty())
        lines += "\n" + tr("This copy has no revocation certificate.");
    set_text(result_, lines);
    show_all({locked_, unlock_}, false);
    node_->Show(!replaced_ && found_.size() == 1);
    if (found_.size() == 1) {
        // A public key without a name in it: only the user can know whose it is.
        const wxString other = one.kind == Kind::Recipient ? wxString() : type_name(one.info);
        name_->ChangeValue(!one.name.empty() ? U(one.name) : !file_name_.empty() ? file_name_ : other);
        name_->SetHint(one.kind == Kind::Recipient ? tr("Recipient’s name") : wxString());
        show_icon();
    }
    yes()->Enable();
    lay_out();
    if (node_->IsShown()) { name_->SetFocus(); name_->SelectAll(); }
    else yes()->SetFocus();
}

void ImportKeyDialog::show_icon() {
    Node n;
    n.kind = found_.front().kind;
    n.icon = found_.front().icon;
    icon_->SetBitmap(icons_.get(this, n, FromDIP(24)));
}

void ImportKeyDialog::pick_icon() {
    constexpr std::array choices{"", "🔑", "🗝️", "🔐", "🛡️", "👤", "👥", "💻", "🖥️", "🏠", "🏢", "✉️"};
    constexpr int first = 1000;
    wxMenu m;
    for (std::size_t i = 0; i < choices.size(); ++i) {
        auto *item = new wxMenuItem(&m, first + static_cast<int>(i), i ? U(choices[i]) : tr("By type"));
        item->SetBitmap(icons_.emoji(this, i ? std::string(choices[i]) : Icons::automatic(found_.front().kind), FromDIP(20)));
        m.Append(item);
    }
    const int got = icon_->GetPopupMenuSelectionFromUser(m, 0, icon_->GetSize().y);
    if (got < first || found_.empty()) return;
    found_.front().icon = got == first ? std::string() : std::string("e:") + choices[got - first];
    show_icon();
}

void ImportKeyDialog::accept() {
    if (found_.empty()) return;
    if (found_.size() == 1 && !replaced_) {
        if (trimmed(name_).empty()) throw Error(Problem::NameEmpty);
        found_.front().name = S(trimmed(name_));
    }
    if (const wxString warning = bare_warning(); !warning.empty()) {
        const wxString action = replaced_ ? tr("Replace private key") : trn("Store private key", "Store private keys", found_.size());
        if (!ask(this, warning, action, true)) return;
    }
    for (std::size_t i = 0; i < found_.size(); ++i)
        if (found_[i].name.empty()) found_[i].name = S(type_name(found_[i].info)) + " " + std::to_string(i + 1);
    EndModal(wxID_OK);
}

void ImportKeyDialog::forget() {
    wait_.Stop();
    clear_secret(paste_);
    clear_secret(passphrase_);
    from_file_.clear();
    found_.clear();
}

// ---- extend ----

ExtendDialog::ExtendDialog(wxWindow *parent, const Node &n, Secret content, std::string selected)
    : KeyDialog(parent, tr("Change expiration date")), selected_(std::move(selected)), content_(std::make_shared<Secret>(std::move(content))) {
    rows()->Add(text(n.expires.empty() ? wxString::Format(tr("“%s” has no expiration reminder."), U(n.name))
                                       : wxString::Format(tr("The expiration reminder for “%s” is %s."), U(n.name), U(n.expires))));
    wxString later = today_plus(2);
    for (const int years : {3, 5}) if (later <= U(n.expires)) later = today_plus(years);
    rows()->Add(day_ = new DayField(form(), S(later)), 0, wxTOP, FromDIP(kGap));
    all_ = new wxRadioButton(form(), wxID_ANY, tr("Primary key and all subkeys"), wxDefaultPosition, wxDefaultSize, wxRB_GROUP);
    some_ = new wxRadioButton(form(), wxID_ANY, tr("Selected keys only"));
    rows()->Add(all_, 0, wxTOP, FromDIP(kEdge));
    rows()->Add(some_, 0, wxTOP, FromDIP(6));
    list_ = new wxCheckListBox(form(), wxID_ANY, wxDefaultPosition, FromDIP(wxSize(-1, 120)));
    list_->Disable();
    rows()->Add(list_, 1, wxEXPAND | wxTOP, FromDIP(4));
    rows()->Add(text(tr("Subkeys can’t expire later than the primary key. Changing the date won’t invalidate the revocation certificate."), true), 0, wxTOP, FromDIP(kGap));
    rows()->Add(text(tr("Share the updated public key with everyone who has a copy. Existing copies keep the old dates.")), 0, wxTOP, FromDIP(kGap));
    for (wxRadioButton *r : {all_, some_}) r->Bind(wxEVT_RADIOBUTTON, [this](wxCommandEvent &) { list_->Enable(some_->GetValue()); });
    finish(tr("Change expiration date"));
    working(tr("Reading the key…"));
    job().run([keys = keys(), content = content_](const std::stop_token &stop) { return keys.describe(Kind::Pgp, content->view(), stop); },
              [this](const KeyInfo &info) { show_keys(info); }, [this](const std::exception &e) { failed(e); });
}

void ExtendDialog::show_keys(const KeyInfo &info) {
    before_ = info.identity();
    some_->SetValue(!selected_.empty());
    for (const PgpKey &k : before_.keys) {
        if (k.revoked) continue;
        const wxString what = k.primary ? tr("Primary key") : abilities(k);
        list_->Append(what + U(" · ") + U(short_form(k.fingerprint)) + U(" · ") + state_words(before_, k));
        if (selected_ == k.fingerprint) list_->Check(list_->GetCount() - 1);
        fingerprints_.push_back(k.fingerprint);
    }
    idle();
    list_->Enable(some_->GetValue());
    day_->SetFocus();
}

bool ExtendDialog::confirm(const PgpIdentity &after, const std::vector<std::string> &selected) {
    const auto effective = [](const PgpIdentity &id, const PgpKey &k) {
        const auto limit = id.primary().expires;
        return limit && (!k.expires || *limit < *k.expires) ? limit : k.expires;
    };
    const auto date = [](std::optional<PgpTime> t) { return t ? U(last_day(*t)) : tr("Never expires"); };
    wxString preview;
    for (const PgpKey &old : before_.keys) {
        const auto next = std::ranges::find(after.keys, old.fingerprint, &PgpKey::fingerprint);
        if (next == after.keys.end()) throw PgpError(PgpProblem::BadKey);
        const auto from = effective(before_, old), to = effective(after, *next);
        const bool chosen = std::ranges::find(selected, old.fingerprint) != selected.end();
        if (!chosen && (from == to || old.revoked)) continue;
        if (!preview.empty()) preview += "\n\n";
        preview += old.primary ? tr("Primary key") : abilities(old);
        if (!chosen) preview += U(" · ") + tr("Limited by primary key expiration");
        preview += "\n" + U(grouped(old.fingerprint)) + "\n" + date(from) + U(" → ") + date(to);
    }
    wxDialog d(this, wxID_ANY, tr("Review expiration dates"), wxDefaultPosition, FromDIP(wxSize(580, 390)), wxDEFAULT_DIALOG_STYLE | wxRESIZE_BORDER);
    auto *box = new wxBoxSizer(wxVERTICAL);
    auto *list = new wxTextCtrl(&d, wxID_ANY, preview, wxDefaultPosition, wxDefaultSize, wxTE_READONLY | wxTE_MULTILINE);
    use_mono(list);
    box->Add(list, 1, wxEXPAND | wxALL, FromDIP(kGap));
    auto *bar = new wxBoxSizer(wxHORIZONTAL);
    auto *cancel = new wxButton(&d, wxID_CANCEL, tr("Cancel"));
    bar->Add(cancel, 0, wxRIGHT, FromDIP(kGap));
    bar->Add(new wxButton(&d, wxID_OK, tr("Change expiration date")));
    box->Add(bar, 0, wxALIGN_RIGHT | wxALL, FromDIP(kGap));
    d.SetSizer(box);
    cancel->SetDefault();
    cancel->SetFocus();
    return d.ShowModal() == wxID_OK;
}

void ExtendDialog::accept() {
    std::vector<std::string> only;
    for (std::size_t i = 0; i < fingerprints_.size(); ++i)
        if (all_->GetValue() || list_->IsChecked(static_cast<unsigned>(i))) only.push_back(fingerprints_.at(i));
    if (only.empty()) throw Complaint(tr("Select at least one key."));
    const std::optional<PgpTime> end = day_->value();
    working(tr("Changing the expiration date…"));
    job().run([keys = keys(), content = content_, end, only](const std::stop_token &stop) { return keys.renew(content->view(), end, only, stop); },
              [this, only](KeyDraft &&d) {
                  idle();
                  attempt(this, [&] {
                      if (!confirm(d.info.identity(), only)) return;
                      made_ = std::move(d);
                      EndModal(wxID_OK);
                  });
              }, [this](const std::exception &e) { failed(e); });
}

// ---- hot package ----

HotPackageDialog::HotPackageDialog(wxWindow *parent, const Node &n, Secret content, const PgpIdentity *selection)
    : KeyDialog(parent, selection ? tr("Export selected private subkeys") : tr("Export all private subkeys")),
      content_(std::make_shared<Secret>(std::move(content))) {
    if (selection) {
        rows()->Add(text(tr("Select the private subkeys to export. The export excludes the primary private key and revocation certificate.")));
        list_ = new wxCheckListBox(form(), wxID_ANY, wxDefaultPosition, FromDIP(wxSize(-1, 135)), 0, nullptr, wxLB_HSCROLL);
        for (const PgpKey &k : selection->keys) {
            if (k.primary) continue;
            fingerprints_.push_back(k.fingerprint);
            list_->Append(abilities(k) + U(" · ") + U(grouped(k.fingerprint)) + U(" · ") + state_words(*selection, k));
        }
        rows()->Add(list_, 0, wxEXPAND | wxTOP, FromDIP(kGap));
    } else rows()->Add(text(wxString::Format(tr("Export all private subkeys for “%s” to use on another computer or a YubiKey. The export excludes the primary private key and revocation certificate. Anyone who obtains the subkeys may be able to sign, decrypt or authenticate as you."), U(n.name))));
    rows()->Add(text(tr("Set a passphrase to protect the exported subkeys. GnuPG will ask for it. If you leave both fields blank, anyone with the file can use the subkeys.")), 0, wxTOP, FromDIP(kGap));
    auto *g = new wxFlexGridSizer(2, FromDIP(kGap), FromDIP(kGap));
    g->AddGrowableCol(1);
    const auto row = [&](const wxString &l) {
        auto *t = new wxTextCtrl(form(), wxID_ANY, "", wxDefaultPosition, wxDefaultSize, wxTE_PASSWORD);
        use_mono(t);
        g->Add(label(form(), l), 0, wxALIGN_CENTER_VERTICAL);
        g->Add(t, 1, wxEXPAND);
        return t;
    };
    first_ = row(tr("Export passphrase (optional)"));
    second_ = row(tr("Confirm passphrase"));
    rows()->Add(g, 0, wxEXPAND | wxTOP, FromDIP(kEdge));
    auto *show = new wxCheckBox(form(), wxID_ANY, tr("Show passphrase"));
    show->Bind(wxEVT_CHECKBOX, [this](wxCommandEvent &e) {
        for (wxTextCtrl *t : {first_, second_}) hide_text(t, !e.IsChecked());
    });
    rows()->Add(show, 0, wxTOP, FromDIP(kGap));
    finish(tr("Export private subkeys"));
    if (list_) list_->SetFocus();
    else first_->SetFocus();
}

void HotPackageDialog::accept() {
    Secret phrase = get_secret(first_);
    if (phrase != get_secret(second_)) throw Complaint(tr("The passphrases don’t match. Enter both again."));
    open_ = phrase.empty();
    std::vector<std::string> only;
    if (list_) {
        wxString review = tr("Export these private subkeys?");
        for (unsigned i = 0; i < list_->GetCount(); ++i) {
            if (!list_->IsChecked(i)) continue;
            only.push_back(fingerprints_.at(i));
            review += "\n\n" + list_->GetString(i);
        }
        if (only.empty()) throw Complaint(tr("Select at least one key."));
        if (open_) review += "\n\n" + tr("Anyone with the exported file can use these private subkeys without a passphrase.");
        if (!ask(this, review, tr("Export selected private subkeys"), true)) return;
    } else if (open_) {
        if (!ask(this, tr("Anyone with the exported file can use these private subkeys without a passphrase."), tr("Export private subkeys"), true)) return;
    }
    working(tr("Exporting private subkeys…"));
    job().run([keys = keys(), content = content_, phrase = std::move(phrase), only](const std::stop_token &stop) {
        const auto key = split_pgp(content->view()).key;
        if (!only.empty()) return keys.pgp().export_subkeys(key, phrase.view(), only, stop);
        return keys.pgp().hot_package(key, phrase.view(), stop);
    }, [this](Secret &&s) { made_ = std::move(s); EndModal(wxID_OK); }, [this](const std::exception &e) { failed(e); });
}

void HotPackageDialog::forget() {
    for (wxTextCtrl *t : {first_, second_}) clear_secret(t);
    content_->clear();
    made_.clear();
}

// ---- to take away ----

KeyTextDialog::KeyTextDialog(wxWindow *parent, const wxString &title, const wxString &explanation, Secret content, const wxString &file_name)
    : KeyDialog(parent, title), text_(std::move(content)) {
    rows()->Add(text(explanation));
    field_ = new wxTextCtrl(form(), wxID_ANY, "", wxDefaultPosition, FromDIP(wxSize(-1, 220)), wxTE_MULTILINE | wxTE_READONLY);
    use_mono(field_);
    set_secret(field_, text_);
    rows()->Add(field_, 1, wxEXPAND | wxTOP, FromDIP(kGap));
    auto *h = new wxBoxSizer(wxHORIZONTAL);
    auto *copy = button(form(), tr("Copy")), *save = button(form(), tr("Save as…"));
    copy->Bind(wxEVT_BUTTON, [this, copy](wxCommandEvent &) { if (copy_secret(text_)) copy->SetLabel(tr("Copied")); });
    save->Bind(wxEVT_BUTTON, [this, file_name](wxCommandEvent &) { save_file(this, file_name, text_); });
    for (wxButton *b : {copy, save}) h->Add(b, 0, wxRIGHT, FromDIP(kGap));
    rows()->Add(h, 0, wxTOP, FromDIP(kGap));
    finish(tr("Close"), false);
}

void KeyTextDialog::forget() {
    clear_secret(field_);
    text_.clear();
}

} // namespace npw
