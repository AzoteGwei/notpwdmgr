// SPDX-License-Identifier: BSD-3-Clause
#include "otp_editor.hpp"
#include "messages.hpp"

#include <algorithm>
#include <charconv>
#include <utility>
#include <wx/checkbox.h>
#include <wx/choice.h>
#include <wx/wrapsizer.h>
#include <wx/wupdlock.h>

namespace npw {

OtpEditor::OtpEditor(wxWindow *parent, bool read_only)
    : wxScrolledWindow(parent, wxID_ANY, wxDefaultPosition, wxDefaultSize, wxVSCROLL), read_only_(read_only) {
    SetScrollRate(0, FromDIP(10));
    ticker_ = std::make_shared<OtpTicker>(this);
    const int gap = FromDIP(8);
    auto *v = new wxBoxSizer(wxVERTICAL);

    auto *key_row = new wxBoxSizer(wxHORIZONTAL);
    key_ = new wxTextCtrl(this, wxID_ANY, "", wxDefaultPosition, wxDefaultSize, wxTE_PASSWORD);
    use_mono(key_);
    if (!read_only_) key_->SetHint(tr("Paste the secret key or an otpauth:// or steam:// link"));
    auto *show = new wxCheckBox(this, wxID_ANY, tr("Show"));
    key_row->Add(label(this, tr("Secret key")), 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, gap);
    key_row->Add(key_, 1, wxALIGN_CENTER_VERTICAL);
    key_row->Add(show, 0, wxALIGN_CENTER_VERTICAL | wxLEFT, gap);
    v->Add(key_row, 0, wxEXPAND);
    // Next to the key, where the eyes are; the rest may be below the edge of a small window.
    problem_ = label(this, "");
    v->Add(problem_, 0, wxEXPAND | wxTOP, gap);
    preview_ = new wxPanel(this);
    v->Add(preview_, 0, wxEXPAND | wxTOP, gap);

    auto *names = new wxBoxSizer(wxHORIZONTAL);
    names->Add(label(this, tr("Website")), 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, gap);
    names->Add(issuer_ = new wxTextCtrl(this, wxID_ANY, ""), 1);
    names->Add(label(this, tr("Account")), 0, wxALIGN_CENTER_VERTICAL | wxLEFT | wxRIGHT, gap);
    names->Add(account_ = new wxTextCtrl(this, wxID_ANY, ""), 1);
    v->Add(names, 0, wxEXPAND | wxTOP, gap);

    auto *how = new wxWrapSizer(wxHORIZONTAL, wxREMOVE_LEADING_SPACES);
    const auto field = [gap](wxSizer *row, wxStaticText *name, wxWindow *w) {
        // One piece, so that a line never ends between a name and its field.
        auto *pair = new wxBoxSizer(wxHORIZONTAL);
        pair->Add(name, 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, gap);
        pair->Add(w, 0, wxALIGN_CENTER_VERTICAL);
        row->Add(pair, 0, wxTOP | wxRIGHT, gap);
    };
    method_ = new wxChoice(this, wxID_ANY);
    for (const wxString &s : {tr("Time-based (TOTP)"), tr("Counter-based (HOTP)"), tr("Steam")}) method_->Append(s);
    method_->SetSelection(ByTime);
    field(how, label(this, tr("Method")), method_);
    numbers_ = new wxPanel(this);
    auto *numbers = new wxWrapSizer(wxHORIZONTAL, wxREMOVE_LEADING_SPACES);
    hash_ = new wxChoice(numbers_, wxID_ANY);
    for (const char *s : {"SHA-1", "SHA-256", "SHA-512"}) hash_->Append(s);          // in the order of OtpHash
    hash_->SetSelection(0);
    field(numbers, label(numbers_, tr("Algorithm")), hash_);
    digits_ = new wxChoice(numbers_, wxID_ANY);
    for (const char *s : {"6", "7", "8"}) digits_->Append(s);
    digits_->SetSelection(0);
    field(numbers, label(numbers_, tr("Digits")), digits_);
    step_name_ = label(numbers_, tr("Interval (seconds)"));
    auto *step = new wxBoxSizer(wxHORIZONTAL);
    period_ = new wxTextCtrl(numbers_, wxID_ANY, "30", wxDefaultPosition, FromDIP(wxSize(70, -1)));
    counter_ = new wxTextCtrl(numbers_, wxID_ANY, "0");
    step->Add(step_name_, 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, gap);
    step->Add(period_, 0, wxALIGN_CENTER_VERTICAL);
    step->Add(counter_, 0, wxALIGN_CENTER_VERTICAL);
    counter_->Hide();
    numbers->Add(step, 0, wxTOP | wxRIGHT, gap);
    numbers_->SetSizer(numbers);
    v->Add(how, 0, wxEXPAND);
    v->Add(numbers_, 0, wxEXPAND);

    body_ = v;
    auto *all = new wxBoxSizer(wxHORIZONTAL);
    all->Add(v, 1, wxEXPAND | wxRIGHT, FromDIP(10));      // room for the scroll bar
    SetSizer(all);
    rebuild_bar();

    show->Bind(wxEVT_CHECKBOX, [this](wxCommandEvent &e) { hide_text(key_, !e.IsChecked()); });
    Bind(wxEVT_SIZE, [this](wxSizeEvent &e) {
        e.Skip();
        if (std::exchange(width_, e.GetSize().x) != e.GetSize().x)
            CallAfter([this] { if (IsBeingDeleted()) return; preview(); });
    });
    if (read_only_) {
        for (auto *field : {issuer_, account_, period_, counter_, key_}) field->SetEditable(false);
        for (auto *choice : {method_, hash_, digits_}) choice->Disable();
        return;
    }
    key_->Bind(wxEVT_TEXT, [this](wxCommandEvent &) {
        // Somebody who types an address wants to finish it; a pasted one is complete.
        const std::size_t before = std::exchange(key_length_, get_secret(key_).size());
        if (key_length_ > before + 1) CallAfter([this] { take_address(); });
        changed();
    });
    key_->Bind(wxEVT_TEXT_PASTE, [this](wxClipboardTextEvent &e) { e.Skip(); CallAfter([this] { take_address(); }); });
    key_->Bind(wxEVT_KILL_FOCUS, [this](wxFocusEvent &e) { e.Skip(); CallAfter([this] { take_address(); }); });
    for (wxTextCtrl *t : {issuer_, account_, period_, counter_}) t->Bind(wxEVT_TEXT, [this](wxCommandEvent &) { changed(); });
    for (wxChoice *c : {method_, hash_, digits_}) pass_wheel_on(c);
    for (wxChoice *c : {hash_, digits_}) c->Bind(wxEVT_CHOICE, [this](wxCommandEvent &) { changed(); });
    method_->Bind(wxEVT_CHOICE, [this](wxCommandEvent &) {
        if (method_->GetSelection() == Steam && issuer_->IsEmpty()) issuer_->ChangeValue("Steam");
        method_changed();
        changed();
    });
}

OtpEditor::~OtpEditor() { clear_secret(key_); }

bool OtpEditor::empty() const { return get_secret(key_).empty(); }
wxString OtpEditor::issuer() const { return issuer_->GetValue(); }

void OtpEditor::load(const Secret &address) {
    clear_secret(key_);
    key_length_ = 0;
    base_.reset();
    stored_.clear();
    as_loaded_.clear();
    if (!address.empty()) {
        Otp o = Otp::parse(address.view());
        show_fields(o);
        stored_ = address.clone();
        as_loaded_ = o.to_uri();
        base_ = std::move(o);
    }
    preview();
}

void OtpEditor::show_fields(const Otp &o) {
    const Otp::Fields f = o.fields();
    set_secret(key_, o.key_text());
    key_length_ = o.key_text().size();
    issuer_->ChangeValue(U(f.issuer));
    account_->ChangeValue(U(f.account));
    method_->SetSelection(f.steam ? Steam : f.type == Otp::Type::Hotp ? ByCounter : ByTime);
    if (!f.steam) {
        hash_->SetSelection(static_cast<int>(f.hash));
        digits_->SetSelection(f.digits - 6);
        period_->ChangeValue(U(std::to_string(f.period)));
    }
    counter_->ChangeValue(U(std::to_string(f.counter)));
    method_changed();
}

Otp::Fields OtpEditor::fields() const {
    Otp::Fields f;
    const int method = method_->GetSelection();
    f.steam = method == Steam;
    f.type = method == ByCounter ? Otp::Type::Hotp : Otp::Type::Totp;
    f.hash = static_cast<OtpHash>(hash_->GetSelection());
    f.digits = 6 + digits_->GetSelection();
    f.issuer = S(issuer_->GetValue());
    f.account = S(account_->GetValue());
    const auto number = [](const wxTextCtrl *t, auto &out, OtpProblem otherwise) {
        const std::string n = S(t->GetValue().Strip(wxString::both));
        const auto [end, error] = std::from_chars(n.data(), n.data() + n.size(), out);
        if (n.empty() || error != std::errc() || end != n.data() + n.size()) throw OtpError(otherwise);
    };
    if (method == ByTime) number(period_, f.period, OtpProblem::BadPeriod);
    if (method == ByCounter) number(counter_, f.counter, OtpProblem::BadCounter);
    return f;
}

Otp OtpEditor::read() const {
    const Secret key = get_secret(key_);
    if (is_address(key.view())) return Otp::parse(key.view());
    const Otp::Fields f = fields();
    Otp o = Otp::from_secret(key.view(), f.steam);
    o.change(f);
    if (base_) o.keep_extras_of(*base_);
    return o;
}

Secret OtpEditor::content() const {
    if (empty()) throw Complaint(tr("Paste the secret key or setup link from the website."));
    Secret out = read().to_uri();
    return out == as_loaded_ ? stored_.clone() : std::move(out);
}

void OtpEditor::take_address() {
    const Secret key = get_secret(key_);
    if (!is_address(key.view())) return;
    try {
        Otp o = Otp::parse(key.view());
        show_fields(o);
        base_ = std::move(o);
    } catch (const OtpError &) { return; }         // the preview says what is wrong
    changed();
}

void OtpEditor::method_changed() {
    const int method = method_->GetSelection();
    numbers_->Show(method != Steam);               // Steam has no choice in these
    period_->Show(method == ByTime);
    counter_->Show(method == ByCounter);
    step_name_->SetLabel(method == ByCounter ? tr("Next counter value") : tr("Interval (seconds)"));
}

void OtpEditor::changed() {
    preview();
    if (change_told_) change_told_();
}

void OtpEditor::rebuild_bar() {
    if (bar_) { bar_->Destroy(); bar_ = nullptr; }
    bar_ = new OtpTimeBar(this, ticker_, [this] { rebuild_bar(); preview(); });
    body_->Add(bar_, 0, wxEXPAND | wxTOP, FromDIP(8));
}

// Shows the code, or what is wrong.
void OtpEditor::preview() {
    const wxWindowUpdateLocker still(this);
    const int room = std::max(FromDIP(200), GetClientSize().x - FromDIP(8));
    preview_->DestroyChildren();
    wxString wrong;
    bool timed = false;
    if (read_only_ && method_->GetSelection() == ByCounter)
        wrong = tr("This vault is read-only. Generating a code requires saving the new counter value. Reopen the vault with write access.");
    else if (!empty()) {
        try {
            Otp o = read();
            timed = o.type() == Otp::Type::Totp;
            const TakenCode next{timed ? Secret() : o.hotp(o.counter()), o.counter()};
            auto *h = new wxBoxSizer(wxHORIZONTAL);
            h->Add(label(preview_, timed ? tr("Current code") : tr("Next code")), 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, FromDIP(10));
            auto *view = new OtpView(preview_, std::move(o), ticker_, 6);
            if (!timed) view->show(next);
            h->Add(view, 0, wxALIGN_CENTER_VERTICAL);
            preview_->SetSizer(h, true);
        } catch (const OtpError &e) { wrong = explain(e.problem); }
    }
    preview_->Show(!empty() && wrong.empty());
    problem_->SetLabelText(wrong);
    if (!wrong.empty()) wrap_secret(problem_, room);
    problem_->Show(!wrong.empty());
    bar_->Show(timed);
    bar_->hint()->SetLabelText(OtpTimeBar::hint_text());
    wrap_secret(bar_->hint(), room - FromDIP(24));
    GetSizer()->Layout();
    FitInside();
}

} // namespace npw
