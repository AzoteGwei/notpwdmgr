// SPDX-License-Identifier: BSD-3-Clause
#include "notepad_people.hpp"
#include "key_words.hpp"
#include "messages.hpp"

#include <cstdint>
#include <utility>
#include <wx/dataview.h>
#include <wx/settings.h>

#pragma GCC diagnostic error "-Wswitch"

namespace npw {
namespace {
enum Column : std::uint8_t { kChosen, kName, kWhere, kRemark, kColumns };
}

wxString explain(const NoteKey &k) {
    switch (k.trouble) {
    case KeyTrouble::None: return {};
    case KeyTrouble::Unreadable: return tr("The content of this node is damaged, so its key cannot be read. Take it from a backup.");
    case KeyTrouble::HardwareKey: return explain(AgeError(AgeProblem::HardwareKey));
    case KeyTrouble::Unsupported: return explain(AgeError(AgeProblem::UnsupportedKey));
    case KeyTrouble::PrivateKey: return tr("This node should hold a public key, but there is a private key in it. Nothing is encrypted to it. If somebody sent it to you, tell them that they need a new key.");
    case KeyTrouble::NotKey: return tr("There is no key in this node that the program knows. Copy the whole key again and store it there.");
    case KeyTrouble::Mixed: return tr("This node holds keys that cannot be used together in one message. Give each of them a node of its own.");
    case KeyTrouble::CannotEncrypt: return k.info ? key_warning(k.kind, *k.info) : wxString();
    }
    return {};
}

wxString key_words(const NoteKey &k) {
    if (k.only_signs()) return k.locked ? tr("My SSH key, with a passphrase") : tr("My SSH key");
    if (k.trouble == KeyTrouble::HardwareKey) return tr("Security key: can only sign");
    if (k.info && k.info->pgp) {
        const PgpStatus status = k.info->pgp->status();
        if (status.primary != KeyState::Good) return state_words(status.primary, {});
        if (!status.encryption.available()) return tr("Cannot encrypt");
    }
    if (!k.can_receive()) return tr("Cannot be used");
    switch (k.family) {
    case KeyFamily::Pgp: return k.own() ? tr("My PGP key") : tr("PGP key");
    case KeyFamily::AgePostQuantum: return k.own() ? tr("My age key, post-quantum") : tr("age key, post-quantum");
    case KeyFamily::Age: return k.own() ? tr("My age key") : k.ssh ? tr("SSH key, for age") : tr("age key");
    case KeyFamily::None: break;
    }
    return {};
}

// Asks the list for everything, so that nothing has to be kept in step.
class PeopleList::Model : public wxDataViewVirtualListModel {
public:
    explicit Model(PeopleList &list) : list_(list) {}

    void GetValueByRow(wxVariant &v, unsigned row, unsigned column) const override {
        const Row &r = list_.rows_.at(row);
        switch (static_cast<Column>(column)) {
        case kChosen: v = list_.chosen(r); break;
        case kName: {
            const int size = list_.FromDIP(20);
            if (r.group) {
                v << wxDataViewIconText(wxString::Format(tr("Everybody with the tag “%s”"), U(r.group->tag)), wxBitmapBundle(list_.icons_.emoji(&list_, "👥", size)));
                break;
            }
            Node n;
            n.icon = r.key->icon;
            n.kind = r.key->kind;
            v << wxDataViewIconText(U(r.key->name), wxBitmapBundle(list_.icons_.get(&list_, n, size)));
            break;
        }
        case kWhere: v = r.key ? U(r.key->where) : wxString(); break;
        case kRemark: v = list_.remark(r); break;
        case kColumns: break;
        }
    }
    bool SetValueByRow(const wxVariant &v, unsigned row, unsigned column) override {
        if (column != kChosen || v.GetBool() == list_.chosen(list_.rows_.at(row))) return false;
        list_.toggle(row);
        return true;
    }
    bool IsEnabledByRow(unsigned row, unsigned) const override { return list_.possible(list_.rows_.at(row)); }
    // Not every theme shows a disabled row in another colour.
    bool GetAttrByRow(unsigned row, unsigned, wxDataViewItemAttr &attr) const override {
        if (list_.possible(list_.rows_.at(row))) return false;
        attr.SetColour(mix(wxSystemSettings::GetColour(wxSYS_COLOUR_WINDOWTEXT), card_colour(), 0.6));
        attr.SetItalic(true);
        return true;
    }

private:
    PeopleList &list_;
};

PeopleList::PeopleList(wxWindow *parent, Icons &icons, const std::vector<NoteKey> &keys, Receivers &receivers, std::function<void()> changed, std::function<void()> resized)
    : wxPanel(parent), icons_(icons), keys_(keys), groups_(key_groups(keys)), receivers_(receivers), changed_(std::move(changed)), resized_(std::move(resized)), model_(new Model(*this)) {
    auto *s = new wxBoxSizer(wxVERTICAL);
    list_ = new wxDataViewCtrl(this, wxID_ANY, wxDefaultPosition, FromDIP(wxSize(-1, 172)), wxDV_ROW_LINES | wxDV_SINGLE | wxDV_NO_HEADER);
    list_->AssociateModel(model_);
    model_->DecRef();
    list_->AppendToggleColumn("", kChosen, wxDATAVIEW_CELL_ACTIVATABLE, FromDIP(36));
    auto *name = list_->AppendIconTextColumn("", kName, wxDATAVIEW_CELL_INERT, FromDIP(250));
    auto *remark = list_->AppendTextColumn("", kRemark, wxDATAVIEW_CELL_INERT, FromDIP(210));
    auto *where = list_->AppendTextColumn("", kWhere, wxDATAVIEW_CELL_INERT, FromDIP(150));
    for (wxDataViewColumn *c : {name, remark, where}) c->GetRenderer()->EnableEllipsize(wxELLIPSIZE_END);
    s->Add(list_, 1, wxEXPAND);
    about_ = label(this, "", 0, false, true);
    s->Add(about_, 0, wxEXPAND | wxTOP, FromDIP(4));
    SetSizer(s);
    // Enter, the space bar and a double click.
    list_->Bind(wxEVT_DATAVIEW_ITEM_ACTIVATED, [this](wxDataViewEvent &e) {
        const std::size_t row = model_->GetRow(e.GetItem());
        CallAfter([this, row] { if (row < rows_.size()) toggle(row); });
    });
    list_->Bind(wxEVT_DATAVIEW_SELECTION_CHANGED, [this](wxDataViewEvent &) { explain_row(); });
    Bind(wxEVT_SIZE, [this](wxSizeEvent &e) { e.Skip(); explain_row(); });
    set_filter({});
}

void PeopleList::set_filter(const std::string &filter) {
    filter_ = filter;
    rows_.clear();
    for (const KeyGroup &g : groups_) if (matches(g, filter_)) rows_.push_back({.key = nullptr, .group = &g});
    // Those who can be chosen first: the others are only there to say why not.
    for (const bool usable : {true, false})
        for (const NoteKey &k : keys_) if (!k.only_signs() && k.can_receive() == usable && matches(k, filter_)) rows_.push_back({.key = &k, .group = nullptr});
    model_->Reset(static_cast<unsigned>(rows_.size()));
    explain_row();
}

void PeopleList::refresh() {
    for (unsigned i = 0; i < rows_.size(); ++i) model_->RowChanged(i);
    explain_row();
}

void PeopleList::reload() {
    groups_ = key_groups(keys_);
    set_filter(filter_);
}

bool PeopleList::chosen(const Row &r) const { return r.key ? receivers_.has(r.key->id) : receivers_.has_all(*r.group); }
bool PeopleList::possible(const Row &r) const { return receivers_.accepts(r.key ? r.key->family : r.group->family); }

wxString PeopleList::remark(const Row &r) const {
    if (r.key) return key_words(*r.key);
    const std::size_t n = r.group->members.size();
    switch (r.group->family) {
    case KeyFamily::Pgp: return wxString::Format(tr("PGP keys: %zu"), n);
    case KeyFamily::AgePostQuantum: return wxString::Format(tr("age keys, post-quantum: %zu"), n);
    case KeyFamily::Age: return wxString::Format(tr("age keys: %zu"), n);
    case KeyFamily::None: break;
    }
    return {};
}

void PeopleList::toggle(std::size_t row) {
    const Row &r = rows_.at(row);
    if (r.key) {
        if (receivers_.has(r.key->id)) receivers_.remove(r.key->id);
        else if (!receivers_.add(*r.key)) return;
    } else if (receivers_.has_all(*r.group)) receivers_.remove(*r.group);
    else if (!receivers_.add(*r.group)) return;
    // Not from inside the event of the control that is about to be painted anew.
    CallAfter([this] { refresh(); changed_(); });
}

void PeopleList::explain_row() {
    const wxDataViewItem item = list_->GetSelection();
    const std::size_t row = item.IsOk() ? model_->GetRow(item) : rows_.size();
    wxString text;
    if (row < rows_.size()) {
        const Row &r = rows_[row];
        if (r.key && !r.key->can_receive()) text = explain(*r.key);
        else if (r.key && r.key->info && r.key->info->pgp) text = usage_status(r.key->info->pgp->status(), r.key->own());
        else if (r.key && r.key->family != KeyFamily::Pgp && expired(r.key->expires)) text = wxString::Format(tr("The node of this key says that it expired on %s. Ask for a new key before you use it."), U(r.key->expires));
        else if (r.group && r.group->elsewhere + r.group->unusable > 0)
            text = wxString::Format(tr("This tag has more members. They need a message of their own, because their keys are of another type: %zu. They cannot receive anything: %zu."), r.group->elsewhere, r.group->unusable);
    }
    about_->SetLabelText(text);
    about_->Wrap(std::max(FromDIP(160), GetClientSize().x));
    const int before = about_->IsShown() ? about_->GetMinSize().y : 0;
    const int now = text.empty() ? 0 : about_->GetBestSize().y;
    about_->SetMinSize(wxSize(-1, now));
    about_->Show(!text.empty());
    Layout();
    if (now != before) CallAfter(resized_);
}

} // namespace npw
