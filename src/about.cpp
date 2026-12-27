// SPDX-License-Identifier: BSD-3-Clause
#include "about.hpp"
#include "components.hpp"
#include "messages.hpp"
#include "session.hpp"
#include "ui.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <vector>
#include <wx/artprov.h>
#include <wx/display.h>
#include <wx/listctrl.h>

namespace npw {
namespace {

constexpr int kTextWidth = 460;

wxString limits_of_the_check() {
    return tr("This check finds a damaged file. It does not prove that the program is genuine: whoever can replace the program can also replace the check. "
              "For that, run “cosign verify-blob” on another machine.");
}

wxString licence_text(std::string_view name) {
    namespace fs = std::filesystem;
    std::error_code none;
    const fs::path here = fs::read_symlink("/proc/self/exe", none).parent_path(), installed = here / "../share/licenses/notpwdmgr";
    for (const fs::path &dir : {installed, installed / "third-party", here / "licenses"}) {
        std::ifstream f(dir / name, std::ios::binary);
        if (!f) continue;
        const std::string text{std::istreambuf_iterator<char>(f), {}};
        if (!text.empty()) return U(text);
    }
    return tr("The text of this license is missing from this copy of the program. You find it in the folder “licenses” of the source code.");
}

class AboutDialog : public wxDialog {
public:
    AboutDialog(wxWindow *parent, const std::optional<SignatureResult> &);

private:
    void show_licence(long row);
    std::vector<Component> parts_;
    wxTextCtrl *text_ = nullptr;
};

AboutDialog::AboutDialog(wxWindow *parent, const std::optional<SignatureResult> &check)
    : wxDialog(parent, wxID_ANY, tr("About notpwdmgr"), wxDefaultPosition, wxDefaultSize, wxDEFAULT_DIALOG_STYLE | wxRESIZE_BORDER) {
    std::ranges::copy_if(kComponents, std::back_inserter(parts_), &Component::here);
    const int m = FromDIP(16), width = FromDIP(700);
    auto *all = new wxBoxSizer(wxVERTICAL);
    const auto line = [&](const wxString &text, int above, bool dim = false) {
        auto *l = label(this, text, 0, false, dim);
        wrap_secret(l, width);
        all->Add(l, 0, wxLEFT | wxRIGHT | wxTOP, m);
        all->GetItem(l)->SetBorder(m);
        if (above == 0) all->GetItem(l)->SetFlag(wxLEFT | wxRIGHT);
    };
    all->Add(label(this, "notpwdmgr " NPW_VERSION, 6, true), 0, wxLEFT | wxRIGHT | wxTOP, m);
    line(tr("A password manager that never uses the network."), 0);
    line(check ? explain(*check) : tr("The program is still checking its own file. Open this window again in a moment."), 1);
    if (check && check->state != SignatureState::NotConfigured) line(limits_of_the_check(), 0, true);

    line(tr("The program consists of these parts. Choose one to read its license:"), 1);
    auto *list = new wxListCtrl(this, wxID_ANY, wxDefaultPosition, FromDIP(wxSize(700, 120)), wxLC_REPORT | wxLC_SINGLE_SEL);
    list->AppendColumn(tr("Part"));
    list->AppendColumn(tr("Version"));
    list->AppendColumn(tr("License"));
    for (long row = 0; const Component &c : parts_) {
        list->InsertItem(row, U(std::string(c.name)));
        list->SetItem(row, 1, U(std::string(c.version)));
        list->SetItem(row, 2, U(std::string(c.licence)));
        ++row;
    }
    for (int column = 0; column < 3; ++column) list->SetColumnWidth(column, wxLIST_AUTOSIZE);
    all->Add(list, 2, wxEXPAND | wxLEFT | wxRIGHT | wxTOP, FromDIP(8));
    all->GetItem(list)->SetBorder(m);
    text_ = new wxTextCtrl(this, wxID_ANY, "", wxDefaultPosition, FromDIP(wxSize(700, 120)), wxTE_MULTILINE | wxTE_READONLY);
    use_mono(text_);
    text_->SetName(tr("License"));
    all->Add(text_, 3, wxEXPAND | wxLEFT | wxRIGHT | wxTOP, m);
    auto *close = new wxButton(this, wxID_CANCEL, tr("Close"));
    all->Add(close, 0, wxALIGN_RIGHT | wxALL, m);
    SetSizerAndFit(all);
    // Higher where the screen has room.
    const int room = wxDisplay(parent).GetClientArea().height * 9 / 10;
    SetSize(GetSize().x, std::max(GetSize().y, std::min(room, GetSize().y + FromDIP(180))));
    CentreOnParent();

    list->Bind(wxEVT_LIST_ITEM_SELECTED, [this](wxListEvent &e) { show_licence(e.GetIndex()); });
    list->SetItemState(0, wxLIST_STATE_SELECTED | wxLIST_STATE_FOCUSED, wxLIST_STATE_SELECTED | wxLIST_STATE_FOCUSED);
    list->SetFocus();
}

void AboutDialog::show_licence(long row) {
    text_->ChangeValue(licence_text(parts_.at(static_cast<std::size_t>(row)).file));
    text_->SetInsertionPoint(0);
    text_->ShowPosition(0);
}

bool is_bad(const SignatureResult &r) { return r.state == SignatureState::Missing || r.state == SignatureState::Invalid; }

} // namespace

SelfCheck::SelfCheck(wxEvtHandler &to, std::function<void()> done)
    : done_(std::move(done)), thread_([this, &to](const std::stop_token &stop) {
          SignatureResult r = check_self(stop);
          if (stop.stop_requested()) return;
          to.CallAfter([this, r = std::move(r)] {
              result_ = r;
              done_();
          });
      }) {}

bool SelfCheck::warn(wxWindow *parent, const OpenDialogs &others) {
    if (!result_ || !is_bad(*result_)) return false;
    wxDialog d(parent, wxID_ANY, "notpwdmgr");
    auto *all = new wxBoxSizer(wxVERTICAL);
    auto *top = new wxBoxSizer(wxHORIZONTAL);
    auto *texts = new wxBoxSizer(wxVERTICAL);
    const int m = d.FromDIP(16);
    top->Add(new wxStaticBitmap(&d, wxID_ANY, wxArtProvider::GetBitmap(wxART_WARNING, wxART_MESSAGE_BOX)), 0, wxRIGHT, m);
    wxString text = explain(*result_);
    if (result_->state == SignatureState::Missing)
        text += "\n\n" + tr("So the program may be damaged, or it is not an official release. If you are not sure, download it again on another machine and check it there with cosign.");
    if (others.any()) text += "\n\n" + tr("If you quit now, what you typed in the open window and did not save is lost.");
    auto *l = label(&d, text);
    wrap_secret(l, d.FromDIP(kTextWidth));
    texts->Add(l);
    top->Add(texts);
    all->Add(top, 0, wxALL, m);
    auto *row = new wxBoxSizer(wxHORIZONTAL);
    row->AddStretchSpacer();
    auto *go_on = new wxButton(&d, wxID_IGNORE, tr("Continue anyway"));
    auto *quit = new wxButton(&d, wxID_EXIT, tr("Quit"));
    row->Add(go_on, 0, wxRIGHT, d.FromDIP(8));
    row->Add(quit);
    all->Add(row, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, m);
    for (wxButton *b : {go_on, quit}) b->Bind(wxEVT_BUTTON, [&d](wxCommandEvent &e) { d.EndModal(e.GetId()); });
    d.SetEscapeId(wxID_EXIT);        // so wxID_CANCEL only comes from OpenDialogs
    d.SetSizerAndFit(all);
    d.CentreOnParent();
    quit->SetDefault();
    quit->SetFocus();
    const int answer = d.ShowModal();
    constexpr int kLater = 300;      // milliseconds
    if (answer == wxID_CANCEL) again_.StartOnce(kLater);
    return answer == wxID_EXIT;
}

void show_about(wxWindow *parent, const std::optional<SignatureResult> &check) { AboutDialog(parent, check).ShowModal(); }

int print_signature_check() {
    const SignatureResult r = check_self();
    std::cout << explain(r).utf8_string() << "\n";
    if (r.state != SignatureState::NotConfigured) std::cout << limits_of_the_check().utf8_string() << "\n";
    if (is_bad(r)) std::cout << reason_code(r.reason) << (r.detail.empty() ? "" : ": ") << r.detail << "\n";
    return r.state == SignatureState::Valid ? 0 : r.state == SignatureState::NotConfigured ? 2 : 1;
}

} // namespace npw
