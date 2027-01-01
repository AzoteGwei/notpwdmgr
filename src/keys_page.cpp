// SPDX-License-Identifier: BSD-3-Clause
#include "keys_page.hpp"

#include <algorithm>
#include <memory>
#include <utility>
#include <wx/imaglist.h>
#include <wx/listctrl.h>
#include <wx/srchctrl.h>
#include <wx/wrapsizer.h>
#include <wx/wupdlock.h>

namespace npw {
namespace {
// Minimum column widths in DIP; their sum (840) fits the default 1180x760 window.
constexpr std::array kMinColumnWidths{115, 120, 168, 155, 182, 100};
} // namespace

void KeysPage::show(const Vault &v) {
    job_.stop();
    vault_ = &v;
    rows_.clear();
    if (!attempt(this, [&] {
            for (Node &n : v.all()) {
                if (!holds_key(n.kind)) continue;
                Row r;
                for (const Node &above : v.path_to(n.parent)) r.place += (r.place.empty() ? "" : " › ") + above.name;
                r.node = std::move(n);
                rows_.push_back(std::move(r));
            }
        })) rows_.clear();
    waiting_ = rows_.size();
    build();
    inspect_all();
}

void KeysPage::leave() {
    job_.stop();
    Page::leave();
    list_ = nullptr;
    count_ = nullptr;
    rows_.clear();
    shown_.clear();
    vault_ = nullptr;
}

void KeysPage::fill(wxSizer *s) {
    const int m = FromDIP(18);
    title_ = label(this, "", 7, true);
    s->Add(title_, 0, wxLEFT | wxRIGHT | wxTOP, m);
    auto *bar = new wxWrapSizer(wxHORIZONTAL, wxREMOVE_LEADING_SPACES);
    const auto action = [&](std::function<void()> f) {
        auto *b = button(this, "");
        b->Enable(!vault_->read_only());
        b->Bind(wxEVT_BUTTON, [f = std::move(f)](wxCommandEvent &) { f(); });
        bar->Add(b, 0, wxRIGHT | wxTOP, FromDIP(8));
        return b;
    };
    actions_ = {action([this] { links().new_key(); }),
                action([this] { links().import_key(KeyPurpose::Own); }),
                action([this] { links().import_key(KeyPurpose::Recipient); })};
    s->Add(bar, 0, wxEXPAND | wxLEFT | wxRIGHT, m);

    auto *h = new wxWrapSizer(wxHORIZONTAL, wxREMOVE_LEADING_SPACES);
    find_ = new wxSearchCtrl(this, wxID_ANY, text_, wxDefaultPosition, FromDIP(wxSize(240, -1)));
    find_->ShowCancelButton(true);
    find_->Bind(wxEVT_TEXT, [this](wxCommandEvent &) { text_ = find_->GetValue(); arrange(); });
    find_->Bind(wxEVT_SEARCH_CANCEL, [this](wxCommandEvent &) { find_->Clear(); });
    which_ = new wxChoice(this, wxID_ANY);
    which_->Bind(wxEVT_CHOICE, [this](wxCommandEvent &) { filter_ = static_cast<Filter>(which_->GetSelection()); arrange(); });
    count_ = label(this, "", 0, false, true);
    for (wxWindow *w : {static_cast<wxWindow *>(find_), static_cast<wxWindow *>(which_), static_cast<wxWindow *>(count_)})
        h->Add(w, 0, wxALIGN_CENTER_VERTICAL | wxRIGHT | wxTOP, FromDIP(8));
    s->Add(h, 0, wxEXPAND | wxLEFT | wxRIGHT, m);

    list_ = new wxListCtrl(this, wxID_ANY, wxDefaultPosition, FromDIP(wxSize(-1, 200)), wxLC_REPORT | wxLC_SINGLE_SEL);
    for (const int width : kMinColumnWidths) list_->AppendColumn("", wxLIST_FORMAT_LEFT, FromDIP(width));
    list_->Bind(wxEVT_SIZE, [this, width = 0](wxSizeEvent &e) mutable {
        e.Skip();
        const int now = list_->GetClientSize().x;
        if (now <= 0 || std::exchange(width, now) == now) return;
        CallAfter([this] { if (IsBeingDeleted() || !list_) return; fit_columns(); });
    });
    s->Add(list_, 1, wxEXPAND | wxALL, m);
    list_->Bind(wxEVT_LIST_COL_CLICK, [this](wxListEvent &e) {
        if (e.GetColumn() < 0) return;
        const auto c = static_cast<Column>(e.GetColumn());
        ascending_ = c != sorted_by_ || !ascending_;
        sorted_by_ = c;
        arrange();
    });
    // The list has no event for a click alone: the arrow keys select too, and
    // must not leave the page. Its rows are in a window inside it.
    for (wxWindow *inner : list_->GetChildren())
        inner->Bind(wxEVT_LEFT_UP, [this, inner](wxMouseEvent &e) {
            e.Skip();
            const long at = list_->GetNextItem(-1, wxLIST_NEXT_ALL, wxLIST_STATE_SELECTED);
            wxRect row;
            // HitTest() of this version is wrong by the height of the header.
            if (at >= 0 && list_->GetItemRect(at, row) && row.Contains(row.x, list_->ScreenToClient(inner->ClientToScreen(e.GetPosition())).y)) open_selected();
        });
    list_->Bind(wxEVT_LIST_ITEM_ACTIVATED, [this](wxListEvent &) { open_selected(); });

    auto *pictures = new wxImageList(FromDIP(20), FromDIP(20), true, static_cast<int>(rows_.size()) + 1);
    for (const Row &r : rows_) pictures->Add(icons_.get(this, r.node, FromDIP(20)));
    list_->AssignImageList(pictures, wxIMAGE_LIST_SMALL);
    language_changed();
}

void KeysPage::fit_columns() {
    if (!list_) return;
    const int available = list_->GetClientSize().x;
    if (available <= 0) return;
    std::array<int, kMinColumnWidths.size()> mins{};
    int min_total = 0;
    for (std::size_t i = 0; i < kMinColumnWidths.size(); ++i) {
        mins[i] = FromDIP(kMinColumnWidths[i]);
        min_total += mins[i];
    }
    if (min_total <= 0 || available <= min_total) {
        for (std::size_t i = 0; i < mins.size(); ++i) list_->SetColumnWidth(static_cast<int>(i), mins[i]);
        return;
    }
    const int extra = available - min_total;
    int used = 0;
    for (std::size_t i = 0; i < mins.size(); ++i) {
        const int share = i + 1 == mins.size() ? extra - used : extra * mins[i] / min_total;
        used += share;
        list_->SetColumnWidth(static_cast<int>(i), mins[i] + share);
    }
}

void KeysPage::language_changed() {
    if (!list_) return;
    const wxWindowUpdateLocker quiet(this);
    title_->SetLabelText(tr("Keys and recipients"));
    relabel(actions_[0], tr("New key…"));
    relabel(actions_[1], tr("Import private key…"));
    relabel(actions_[2], tr("Add recipient…"));
    find_->SetDescriptiveText(tr("Filter keys and recipients"));
    which_->Clear();
    for (const wxString &t : {tr("All"), tr("Private keys"), tr("Recipients"), tr("Expired, revoked or expiring soon")}) which_->Append(t);
    which_->SetSelection(filter_);
    int column = 0;
    for (const wxString &name : {tr("Name"), tr("Type"), tr("Fingerprint or public key"), tr("Expiration reminder"), tr("Key uses"), tr("Location")}) {
        wxListItem item;
        item.SetText(name);
        list_->SetColumn(column++, item);
    }
    arrange();
}

void KeysPage::open_selected() {
    const long at = list_->GetNextItem(-1, wxLIST_NEXT_ALL, wxLIST_STATE_SELECTED);
    if (at >= 0 && static_cast<std::size_t>(at) < shown_.size()) links().open(rows_[shown_[at]].node.id);
}

wxString KeysPage::cell(const Row &r, Column c) {
    switch (c) {
    case Name: return U(r.node.name);
    case Type: return r.info ? type_name(*r.info) : kind_name(r.node.kind);
    case Key: return r.info ? U(short_form(*r.info)) : r.unreadable ? tr("unreadable") : tr("reading…");
    case Expires: return U(r.info && r.info->pgp ? r.info->expires : r.node.expires);
    case Uses: return r.info && r.info->pgp ? usage_status(r.info->pgp->status(), r.node.kind == Kind::Pgp) : wxString();
    case Where: return r.place.empty() ? tr("top level") : U(r.place);
    }
    return {};
}

bool KeysPage::wanted(const Row &r) const {
    if (filter_ == Own && !holds_private_key(r.node.kind)) return false;
    if (filter_ == Recipients && r.node.kind != Kind::Recipient) return false;
    if (filter_ == Attention) {
        constexpr int months = 3;
        const wxString day = U(r.info && r.info->pgp ? r.info->expires : r.node.expires);
        const bool soon = !day.empty() && day <= today_plus(0, months);
        if (!soon && !r.unreadable && (!r.info || !r.info->pgp || !needs_attention(r.info->pgp->status()))) return false;
    }
    if (text_.empty()) return true;
    wxString all;
    for (const Column c : {Name, Type, Key, Expires, Uses, Where}) all += cell(r, c) + "\n";
    // Somebody may type a part of the fingerprint that the short form leaves out.
    if (r.info) {
        all += U(r.info->fingerprint) + "\n" + U(grouped(r.info->fingerprint)) + "\n" + U(r.info->public_key);
        if (r.info->pgp) for (const PgpUserId &u : r.info->pgp->user_ids) all += "\n" + U(u.text);
    }
    return all.Lower().Contains(text_.Lower().Strip(wxString::both));
}

void KeysPage::arrange() {
    if (!list_) return;
    const long selected = list_->GetNextItem(-1, wxLIST_NEXT_ALL, wxLIST_STATE_SELECTED);
    const Id kept = selected >= 0 && static_cast<std::size_t>(selected) < shown_.size() ? rows_[shown_[selected]].node.id : kRoot;
    struct Entry { std::size_t row; wxString key; };
    std::vector<Entry> order;
    for (std::size_t i = 0; i < rows_.size(); ++i) if (wanted(rows_[i])) order.push_back({i, cell(rows_[i], sorted_by_).Lower()});
    std::ranges::stable_sort(order, [this](const Entry &a, const Entry &b) {
        // What has no date is not the most urgent, in either direction.
        if (sorted_by_ == Expires && a.key.empty() != b.key.empty()) return b.key.empty();
        return ascending_ ? a.key < b.key : b.key < a.key;
    });
    shown_.clear();
    for (const Entry &e : order) shown_.push_back(e.row);

    const wxWindowUpdateLocker quiet(list_);
    list_->DeleteAllItems();
    list_->ShowSortIndicator(sorted_by_, ascending_);
    for (std::size_t i = 0; i < shown_.size(); ++i) {
        const Row &r = rows_[shown_[i]];
        const auto at = static_cast<long>(i);
        list_->InsertItem(at, U(r.node.name), static_cast<int>(shown_[i]));
        show_row(at, r);
        if (r.node.id == kept) list_->SetItemState(at, wxLIST_STATE_SELECTED | wxLIST_STATE_FOCUSED, wxLIST_STATE_SELECTED | wxLIST_STATE_FOCUSED);
    }
    wxString count = rows_.empty() ? tr("No keys yet. Generate or import a key.") : wxString::Format(tr("%zu of %zu"), shown_.size(), rows_.size());
    if (waiting_) count += U(" · ") + wxString::Format(tr("%zu still being read"), waiting_);
    count_->SetLabelText(count);
    Layout();
}

void KeysPage::show_row(long at, const Row &r) {
    for (const Column c : {Type, Key, Expires, Uses, Where}) list_->SetItem(at, c, cell(r, c));
    if (r.unreadable || (r.info && r.info->pgp ? needs_attention(r.info->pgp->status()) : expired(r.node.expires))) list_->SetItemTextColour(at, wxColour(200, 40, 40));
}

void KeysPage::inspect_all() {
    struct Work { std::size_t row; Kind kind; Secret content; };
    std::vector<Work> work;
    for (std::size_t i = 0; i < rows_.size(); ++i) {
        const Node &n = rows_[i].node;
        try {
            if (static_cast<std::size_t>(n.size) > kMaxKeyText) throw KeyError(KeyProblem::TooBig);
            work.push_back({i, n.kind, vault_->content(n.id)});
        } catch (const std::exception &) { rows_[i].unreadable = true; --waiting_; }
    }
    if (work.empty()) { arrange(); return; }
    job_.start([this, work = std::move(work)](const std::stop_token &stop, const Background::Post &post) mutable {
        const Keys keys;
        const auto describe = [&](const Work &w) -> std::optional<KeyInfo> {
            try { return keys.describe(w.kind, w.content.view(), stop); }
            catch (const std::exception &) { return std::nullopt; }
        };
        for (Work &w : work) {
            if (stop.stop_requested()) return;
            auto found = std::make_shared<std::optional<KeyInfo>>(describe(w));
            w.content.clear();
            post([this, row = w.row, found] {
                Row &r = rows_[row];
                --waiting_;
                r.unreadable = !found->has_value();
                r.info = std::move(*found);
                // One row when that is enough: sorting a long table again for
                // each of its rows would block the window after all.
                const auto at = std::ranges::find(shown_, row);
                const bool plain = text_.empty() && filter_ != Attention && (sorted_by_ == Name || sorted_by_ == Where);
                constexpr std::size_t some = 16;
                if (plain && at != shown_.end() && waiting_ % some != 0) show_row(at - shown_.begin(), r);
                else if (waiting_ % some == 0) arrange();
            });
        }
    });
}

} // namespace npw
