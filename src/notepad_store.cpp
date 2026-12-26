// SPDX-License-Identifier: BSD-3-Clause
#include "notepad_store.hpp"
#include "messages.hpp"

#include <map>
#include <utility>
#include <vector>

namespace npw {
namespace {
struct NodeRef : wxTreeItemData {
    explicit NodeRef(Id i) : id(i) {}
    Id id;
};
}

NoteStoreDialog::NoteStoreDialog(wxWindow *parent, Vault &vault, Icons &icons, const wxString &name, Kind kind, std::shared_ptr<const Secret> content)
    // The page itself may be emptied while this is open, and with it its children.
    : wxDialog(wxGetTopLevelParent(parent), wxID_ANY, tr("Store in the vault"), wxDefaultPosition, wxDefaultSize, wxDEFAULT_DIALOG_STYLE | wxRESIZE_BORDER),
      vault_(&vault), icons_(icons), kind_(kind), content_(std::move(content)) {
    const int m = FromDIP(14);
    auto *s = new wxBoxSizer(wxVERTICAL);
    s->Add(label(this, tr("Name:")), 0, wxLEFT | wxRIGHT | wxTOP, m);
    name_ = new wxTextCtrl(this, wxID_ANY, name);
    s->Add(name_, 0, wxEXPAND | wxLEFT | wxRIGHT, m);
    s->Add(label(this, tr("Put it below:")), 0, wxLEFT | wxRIGHT | wxTOP, m);
    tree_ = new wxTreeCtrl(this, wxID_ANY, wxDefaultPosition, FromDIP(wxSize(440, 280)),
                           wxTR_HAS_BUTTONS | wxTR_TWIST_BUTTONS | wxTR_NO_LINES | wxTR_FULL_ROW_HIGHLIGHT | wxTR_SINGLE | wxBORDER_THEME);
    tree_->SetSpacing(FromDIP(12));
    fill_tree();
    s->Add(tree_, 1, wxEXPAND | wxLEFT | wxRIGHT, m);
    s->Add(label(this, wxString::Format(tr("Type: %s. Size: %s."), kind_name(kind_), nice_size(static_cast<std::int64_t>(content_->size()))), 0, false, true), 0,
           wxLEFT | wxRIGHT | wxTOP, m);
    auto *h = new wxBoxSizer(wxHORIZONTAL);
    h->AddStretchSpacer();
    h->Add(new wxButton(this, wxID_CANCEL, tr("Cancel")), 0, wxRIGHT, FromDIP(8));
    auto *ok = new wxButton(this, wxID_OK, tr("Store"));
    h->Add(ok);
    s->Add(h, 0, wxEXPAND | wxALL, m);
    ok->SetDefault();
    ok->Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { attempt(this, [this] { store(); }); });
    SetSizerAndFit(s);
    CentreOnParent();
    name_->SetFocus();
    name_->SelectAll();
}

void NoteStoreDialog::fill_tree() {
    std::map<Id, std::vector<Node>> kids;
    for (Node &n : vault_->all()) kids[n.parent].push_back(std::move(n));
    wxVector<wxBitmapBundle> pictures;
    pictures.push_back(wxBitmapBundle(icons_.emoji(this, "🗄️", FromDIP(18))));
    std::map<std::string, int> known;
    const auto picture = [&](const Node &n) {
        const auto [it, fresh] = known.try_emplace(n.icon.empty() ? Icons::automatic(n.kind) : n.icon, static_cast<int>(pictures.size()));
        if (fresh) pictures.push_back(wxBitmapBundle(icons_.get(this, n, FromDIP(18))));
        return it->second;
    };
    const wxTreeItemId root = tree_->AddRoot(tr("Top level of the vault"), 0, -1, new NodeRef(kRoot));
    const auto grow = [&](const auto &self, const wxTreeItemId &under, Id parent) -> void {
        for (const Node &n : kids[parent]) self(self, tree_->AppendItem(under, U(n.name), picture(n), -1, new NodeRef(n.id)), n.id);
    };
    grow(grow, root, kRoot);
    tree_->SetImages(pictures);
    tree_->Expand(root);
    tree_->SelectItem(root);
}

Id NoteStoreDialog::chosen() const {
    const wxTreeItemId item = tree_->GetSelection();
    const auto *ref = item.IsOk() ? dynamic_cast<const NodeRef *>(tree_->GetItemData(item)) : nullptr;
    return ref ? ref->id : kRoot;
}

void NoteStoreDialog::give_up() {
    vault_ = nullptr;
    content_.reset();
    if (IsModal()) EndModal(wxID_CANCEL);
}

void NoteStoreDialog::store() {
    if (!vault_) return;
    const wxBusyCursor busy;
    Fields f;
    f.name = stored_as_ = S(name_->GetValue());
    vault_->add(chosen(), f, kind_, content_->view());
    EndModal(wxID_OK);
}

} // namespace npw
