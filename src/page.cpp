// SPDX-License-Identifier: BSD-3-Clause
#include "page.hpp"
#include "messages.hpp"

#include <algorithm>
#include <wx/wupdlock.h>

namespace npw {

Page::Page(wxWindow *parent, const PageLinks &links)
    : wxScrolledWindow(parent, wxID_ANY, wxDefaultPosition, wxDefaultSize, wxVSCROLL), links_(links) {
    SetScrollRate(0, FromDIP(12));
    accept_files(this, [this](const wxArrayString &files, wxPoint) { links_.files(files); });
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
    if (room > FromDIP(200))
        for (const Text &t : texts_) {
            t.label->SetLabelText(t.whole);
            t.label->Wrap(std::max(least, room - t.margin));
        }
    for (const SecretText &t : secrets_) wrap_secret(t.label, std::max(least, room - t.margin));
    FitInside();
    Layout();
}

void WelcomePage::fill(wxSizer *s) {
    const auto centred = [&](wxWindow *w, int above) { s->Add(w, 0, wxALIGN_CENTER_HORIZONTAL | wxTOP, FromDIP(above)); };
    s->AddStretchSpacer(1);
    centred(new wxStaticBitmap(this, wxID_ANY, icons_.emoji(this, "🗄️", FromDIP(96))), 0);
    centred(label(this, "notpwdmgr", 10, true), 12);
    const wxString motto = tr("Others have already built the safe. This is the drawer inside it.");
    auto *line = label(this, motto, 0, false, true);
    centred(line, 6);
    wrap(line, motto, FromDIP(24));
    auto *h = new wxBoxSizer(wxHORIZONTAL);
    auto *create = button(this, tr("New vault…"));
    auto *open = button(this, tr("Open vault…"));
    create->Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { links().new_vault(); });
    open->Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { links().open_vault(); });
    h->Add(create, 0, wxRIGHT, FromDIP(10));
    h->Add(open);
    s->Add(h, 0, wxALIGN_CENTER_HORIZONTAL | wxTOP, FromDIP(22));
    centred(label(this, tr("Or drop a .npw file here"), -1, false, true), 14);
    s->AddStretchSpacer(2);
}

} // namespace npw
