// SPDX-License-Identifier: BSD-3-Clause
#include "page.hpp"
#include "messages.hpp"

#include <algorithm>
#include <wx/wupdlock.h>

namespace npw {

Page::Page(wxWindow *parent, const PageLinks &links)
    : wxScrolledWindow(parent, wxID_ANY, wxDefaultPosition, wxDefaultSize, wxVSCROLL), links_(links) {
    SetScrollRate(0, FromDIP(12));
    accept_files(this, [this](const wxArrayString &files, wxPoint) { links_.files(files); }, links_.defer);
    Bind(wxEVT_SIZE, [this](wxSizeEvent &e) { e.Skip(); wrap_all(); });
}

void Page::clear() {
    built_ = false;
    DestroyChildren();
    texts_.clear();
    secrets_.clear();
}

void Page::clear(wxWindow *part) {
    const auto inside = [&](const auto &t) { return part->IsDescendant(t.label); };
    std::erase_if(texts_, inside);
    std::erase_if(secrets_, inside);
    part->DestroyChildren();
}

void Page::build() {
    const wxWindowUpdateLocker quiet(this);
    clear();
    built_ = true;
    auto *s = new wxBoxSizer(wxVERTICAL);
    try { fill(s); }
    catch (const std::exception &e) { s->Add(label(this, explain(e)), 0, wxALL, FromDIP(20)); }
    SetSizer(s, true);
    Scroll(0, 0);
    wrap_all();
}

void Page::wrap(wxStaticText *l, const wxString &whole_text, int margin) {
    std::erase_if(texts_, [l](const Text &t) { return t.label == l; });          // it may get another text
    texts_.push_back({l, whole_text, margin});
}

void Page::wrap(wxStaticText *l, const Secret &text, int margin) {
    set_secret(l, text);
    secrets_.push_back({l, margin});
}

void Page::wrap_all() {
    const int room = GetClientSize().x;
    const int least = FromDIP(160);
    if (room > 0)
        for (const Text &t : texts_) {
            t.label->SetLabelText(t.whole);
            // Pango can break a line between Chinese characters without spaces.
            wrap_secret(t.label, std::max(least, room - t.margin));
        }
    for (const SecretText &t : secrets_) wrap_secret(t.label, std::max(least, room - t.margin));
    FitInside();
    Layout();
}

void WelcomePage::fill(wxSizer *s) {
    actions_ = nullptr; // A failed rebuild must not reuse the previous sizer.
    intro_ = new wxBoxSizer(wxVERTICAL);
    const auto centred = [&](wxWindow *w, int above) { intro_->Add(w, 0, wxALIGN_CENTER_HORIZONTAL | wxTOP, FromDIP(above)); };
    s->AddStretchSpacer(1);
    centred(new wxStaticBitmap(this, wxID_ANY, icons_.emoji(this, "🗄️", FromDIP(96))), 0);
    centred(label(this, "notpwdmgr", 10, true), 12);
    const wxString motto = tr("Manage passwords, keys and files offline.");
    auto *line = label(this, motto, 0, false, true);
    centred(line, 6);
    wrap(line, motto, FromDIP(24));
    s->Add(intro_, 0, wxALIGN_CENTER_HORIZONTAL);
    auto *create = button(this, tr("New vault…"));
    auto *open = button(this, tr("Open vault…"));
    create->Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { links().new_vault(); });
    open->Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { links().open_vault(); });
    actions_ = new wxBoxSizer(wxHORIZONTAL);
    actions_->Add(create, 0, wxRIGHT, FromDIP(10));
    actions_->Add(open);
    s->Add(actions_, 0, wxALIGN_CENTER_HORIZONTAL | wxTOP, FromDIP(12));
    const wxString hint = tr("Or drop a .npw file here to open it");
    auto *drop = label(this, hint, -1, false, true);
    s->Add(drop, 0, wxALIGN_CENTER_HORIZONTAL | wxTOP, FromDIP(14));
    wrap(drop, hint, FromDIP(24));
    s->AddStretchSpacer(2);
}

void WelcomePage::wrap_all() {
    if (!actions_ || GetChildren().empty()) return Page::wrap_all();
    const wxSize room = GetClientSize();
    auto *first = actions_->GetItem(std::size_t{0});
    actions_->SetOrientation(wxHORIZONTAL);
    first->SetFlag(wxRIGHT);
    if (actions_->GetMinSize().x > room.x) {
        actions_->SetOrientation(wxVERTICAL);
        first->SetFlag(wxBOTTOM);
    }
    GetSizer()->Show(intro_, room.y >= FromDIP(260) + 5 * GetCharHeight());
    Page::wrap_all();
}

} // namespace npw
