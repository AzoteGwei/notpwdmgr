// SPDX-License-Identifier: BSD-3-Clause
#include "lock_page.hpp"

#include <wx/filename.h>

namespace npw {

LockedPage::LockedPage(wxWindow *parent, const PageLinks &links, Icons &icons, std::function<void()> unlock, std::function<void()> close)
    : Page(parent, links), icons_(icons), unlock_(std::move(unlock)), close_(std::move(close)) {}

void LockedPage::show(const wxString &path, const std::vector<wxString> &interrupted) {
    path_ = path;
    interrupted_ = interrupted;
    build();
}

void LockedPage::fill(wxSizer *s) {
    const auto centred = [&](wxWindow *w, int above) { s->Add(w, 0, wxALIGN_CENTER_HORIZONTAL | wxTOP, FromDIP(above)); };
    const auto line = [&](const wxString &text, int above, bool dim) {
        auto *l = label(this, text, 0, false, dim);
        l->SetWindowStyle(wxALIGN_CENTRE_HORIZONTAL);
        wrap(l, text, FromDIP(60));
        centred(l, above);
    };
    s->AddStretchSpacer(1);
    centred(new wxStaticBitmap(this, wxID_ANY, icons_.emoji(this, "🔒", FromDIP(96))), 12);
    auto *name = label(this, wxFileName(path_).GetFullName(), 10, true);
    wrap(name, wxFileName(path_).GetFullName(), FromDIP(60));
    centred(name, 12);
    line(tr("The vault is locked."), 6, true);
    for (const wxString &title : interrupted_)
        line(wxString::Format(tr("The window “%s” was open. What you typed there and did not save is gone."), title), 14, false);
    auto *h = new wxBoxSizer(wxHORIZONTAL);
    auto *unlock = button(this, tr("Unlock…"));
    auto *close = button(this, tr("Close vault"));
    unlock->Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { unlock_(); });
    close->Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { close_(); });
    h->Add(unlock, 0, wxRIGHT, FromDIP(10));
    h->Add(close);
    s->Add(h, 0, wxALIGN_CENTER_HORIZONTAL | wxTOP, FromDIP(22));
    s->AddStretchSpacer(2);
    unlock->SetFocus();              // Enter is enough
}

} // namespace npw
