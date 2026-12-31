// SPDX-License-Identifier: BSD-3-Clause
#include "tree_pane.hpp"
#include "node_page.hpp"

#include <algorithm>
#include <set>
#include <utility>
#include <wx/settings.h>
#include <wx/treectrl.h>
#include <wx/wupdlock.h>

namespace npw {
namespace {

struct NodeRef : wxTreeItemData {
    explicit NodeRef(Id i) : id(i) {}
    Id id;
};

// True until the end of the block, also when an exception ends it.
class While {
public:
    explicit While(bool &flag) : flag_(flag), before_(std::exchange(flag, true)) {}
    ~While() { flag_ = before_; }
    While(const While &) = delete;
    While &operator=(const While &) = delete;
    While(While &&) = delete;
    While &operator=(While &&) = delete;

private:
    bool &flag_;
    const bool before_;
};

} // namespace

TreePane::TreePane(wxWindow *parent, Icons &icons, TreeEvents events) : wxPanel(parent), icons_(icons), events_(std::move(events)) {
    auto *s = new wxBoxSizer(wxVERTICAL);
    tree_ = new wxTreeCtrl(this, wxID_ANY, wxDefaultPosition, wxDefaultSize,
                           wxTR_HIDE_ROOT | wxTR_HAS_BUTTONS | wxTR_TWIST_BUTTONS | wxTR_NO_LINES | wxTR_LINES_AT_ROOT |
                               wxTR_FULL_ROW_HIGHLIGHT | wxTR_SINGLE | wxBORDER_THEME);
    tree_->SetSpacing(FromDIP(12));
    tree_->SetIndent(FromDIP(9));
    line_ = new wxWindow(tree_, wxID_ANY);
    line_->SetBackgroundColour(wxSystemSettings::GetColour(wxSYS_COLOUR_HIGHLIGHT));
    line_->Hide();
    s->Add(tree_, 1, wxEXPAND);
    tags_ = new wxScrolledWindow(this, wxID_ANY, wxDefaultPosition, wxDefaultSize, wxVSCROLL);
    tags_->SetScrollRate(0, FromDIP(12));
    tags_->Hide();
    s->Add(tags_, 0, wxEXPAND);
    SetSizer(s);
    Bind(wxEVT_SIZE, [this](wxSizeEvent &e) { e.Skip(); fit_tags(); });
    bind();
}

Id TreePane::id_of(const wxTreeItemId &item) const {
    if (!item.IsOk() || item == tree_->GetRootItem()) return kRoot;
    const auto *ref = dynamic_cast<const NodeRef *>(tree_->GetItemData(item));
    return ref ? ref->id : kRoot;
}

void TreePane::bind() {
    accept_files(tree_, [this](const wxArrayString &f, wxPoint at) {
        int where = 0;
        events_.files(f, id_of(tree_->HitTest(at, where)));
    }, events_.defer);
    tree_->Bind(wxEVT_TREE_SEL_CHANGED, [this](wxTreeEvent &e) {
        if (!quiet_ && e.GetItem().IsOk()) events_.selected(id_of(e.GetItem()));
    });
    tree_->Bind(wxEVT_TREE_ITEM_ACTIVATED, [this](wxTreeEvent &) { events_.defer(events_.activated); });
    tree_->Bind(wxEVT_KEY_DOWN, [this](wxKeyEvent &e) {
        const int key = e.GetKeyCode();
        const bool can = writable_ && id_of(tree_->GetSelection()) != kRoot;
        if (dragged_ != kRoot) { if (key == WXK_ESCAPE) end_drag(); }      // nothing else may happen now
        else if (can && key == WXK_DELETE) events_.defer(events_.remove);
        // Without this the tree takes Alt+arrow as plain arrow and only moves the selection.
        else if (can && e.AltDown() && (key == WXK_UP || key == WXK_DOWN)) events_.defer([this, by = key == WXK_UP ? -1 : 1] { events_.shift(by); });
        else e.Skip();
    });
    tree_->Bind(wxEVT_TREE_ITEM_MENU, [this](wxTreeEvent &e) {
        if (e.GetItem().IsOk()) events_.menu(id_of(e.GetItem()));
    });
    tree_->Bind(wxEVT_RIGHT_UP, [this](wxMouseEvent &e) {
        int where = 0;
        if (open_ && dragged_ == kRoot && !tree_->HitTest(e.GetPosition(), where).IsOk()) events_.menu(kRoot);
        else e.Skip();
    });
    // Dragging a node stays inside this window: nothing goes through the
    // desktop's drag and drop, so no other program can see it. The tree's own
    // dragging can only drop onto a node, not between two, so it is not allowed
    // to begin.
    tree_->Bind(wxEVT_TREE_BEGIN_DRAG, [this](wxTreeEvent &e) {
        const Id id = id_of(e.GetItem());
        if (!writable_ || id == kRoot || dragged_ != kRoot) return;
        dragged_ = id;
        tree_->CaptureMouse();
        tree_->SetCursor(wxCursor(wxCURSOR_HAND));
    });
    tree_->Bind(wxEVT_MOTION, [this](wxMouseEvent &e) {
        if (dragged_ == kRoot) e.Skip();
        else if (!e.LeftIsDown()) end_drag();
        else drag(e.GetPosition());
    });
    tree_->Bind(wxEVT_LEFT_UP, [this](wxMouseEvent &e) {
        e.Skip();                        // the tree notes that the button is up
        const Id moving = dragged_;
        if (moving == kRoot) return;
        const auto drop = drop_at(e.GetPosition());
        end_drag();
        if (drop) events_.defer([this, moving, to = drop->parent, before = drop->before] { events_.move(moving, to, before); });
    });
    tree_->Bind(wxEVT_MOUSE_CAPTURE_LOST, [this](wxMouseCaptureLostEvent &) { end_drag(); });
}

// The upper and the lower edge of a line mean before and after that node, the
// rest means inside it. Below the last line is the end of the top level.
std::optional<TreePane::Drop> TreePane::drop_at(wxPoint at) const {
    if (!tree_->GetClientRect().Contains(at)) return std::nullopt;
    int where = 0;
    const wxTreeItemId item = tree_->HitTest(at, where);
    if (!item.IsOk()) {
        int bottom = 0;
        wxTreeItemId last = tree_->GetLastChild(tree_->GetRootItem());
        while (last.IsOk() && tree_->IsExpanded(last) && tree_->ItemHasChildren(last)) last = tree_->GetLastChild(last);
        if (wxRect r; last.IsOk() && tree_->GetBoundingRect(last, r)) bottom = r.GetBottom() + 1;
        return Drop{.parent = kRoot, .before = kRoot, .onto = {}, .line = bottom};
    }
    for (wxTreeItemId up = item; up.IsOk() && up != tree_->GetRootItem(); up = tree_->GetItemParent(up))
        if (id_of(up) == dragged_) return std::nullopt;        // not into itself
    wxRect r;
    if (!tree_->GetBoundingRect(item, r)) return std::nullopt;
    const Id parent = id_of(tree_->GetItemParent(item));
    const int edge = r.height / 4;
    if (at.y < r.y + edge) return Drop{.parent = parent, .before = id_of(item), .onto = {}, .line = r.y};
    if (at.y < r.y + r.height - edge) return Drop{.parent = id_of(item), .before = kRoot, .onto = item, .line = -1};
    if (tree_->IsExpanded(item) && tree_->ItemHasChildren(item)) {     // its first child is what comes next
        wxTreeItemIdValue cookie{};
        return Drop{.parent = id_of(item), .before = id_of(tree_->GetFirstChild(item, cookie)), .onto = {}, .line = r.GetBottom() + 1};
    }
    wxTreeItemId next = tree_->GetNextSibling(item);
    if (next.IsOk() && id_of(next) == dragged_) next = tree_->GetNextSibling(next);
    return Drop{.parent = parent, .before = id_of(next), .onto = {}, .line = r.GetBottom() + 1};
}

void TreePane::show_drop(const std::optional<Drop> &drop) {
    const wxTreeItemId onto = drop ? drop->onto : wxTreeItemId();
    if (onto != lit_) {
        if (lit_.IsOk()) tree_->SetItemDropHighlight(lit_, false);
        if (onto.IsOk()) tree_->SetItemDropHighlight(onto, true);
        lit_ = onto;
    }
    if (drop && drop->line >= 0) {
        const int thick = FromDIP(3);
        const wxSize room = tree_->GetClientSize();
        line_->SetSize(0, std::clamp(drop->line - thick / 2, 0, std::max(0, room.y - thick)), room.x, thick);
        line_->Show();
    } else line_->Hide();
}

void TreePane::drag(wxPoint at) {
    const int edge = FromDIP(12), height = tree_->GetClientSize().y;
    if (at.y < edge) tree_->ScrollLines(-1);
    else if (at.y > height - edge) tree_->ScrollLines(1);
    const auto drop = drop_at(at);
    tree_->SetCursor(wxCursor(drop ? wxCURSOR_HAND : wxCURSOR_NO_ENTRY));
    show_drop(drop);
}

void TreePane::select(Id id) {
    const While ours(quiet_);
    if (const auto it = items_.find(id); it != items_.end()) {
        tree_->SelectItem(it->second);
        tree_->EnsureVisible(it->second);
    } else tree_->UnselectAll();
}

void TreePane::expand(Id id) {
    if (const auto it = items_.find(id); it != items_.end()) tree_->Expand(it->second);
}
void TreePane::expand_all() { tree_->ExpandAll(); }
void TreePane::collapse_all() { tree_->CollapseAll(); }

// A window that is destroyed must not hold the mouse.
TreePane::~TreePane() { end_drag(); }

// Also when the vault closes or something new arrives in the middle of it.
void TreePane::end_drag() {
    if (std::exchange(dragged_, kRoot) == kRoot) return;
    show_drop(std::nullopt);
    tree_->SetCursor(wxNullCursor);
    if (tree_->HasCapture()) tree_->ReleaseMouse();
}

void TreePane::fill(const Vault *vault) {
    // Everything that can fail comes first.
    std::map<Id, std::vector<Node>> kids;
    if (vault) for (Node &n : vault->all()) kids[n.parent].push_back(std::move(n));
    fill_tags(vault);

    const While ours(quiet_);
    const wxWindowUpdateLocker still(tree_);
    open_ = vault != nullptr;
    writable_ = vault && !vault->read_only();
    std::set<Id> open;
    for (const auto &[id, item] : items_) if (tree_->IsExpanded(item)) open.insert(id);
    end_drag();
    tree_->DeleteAllItems();
    items_.clear();
    if (!vault) return;

    wxVector<wxBitmapBundle> pictures;
    std::map<std::string, int> known;
    const auto picture = [&](const Node &n) {
        const auto [it, fresh] = known.try_emplace(n.icon.empty() ? Icons::automatic(n.kind) : n.icon, static_cast<int>(pictures.size()));
        if (fresh) pictures.push_back(wxBitmapBundle(icons_.get(this, n, FromDIP(18))));
        return it->second;
    };
    const auto grow = [&](const auto &self, const wxTreeItemId &under, Id parent) -> void {
        for (const Node &n : kids[parent]) {
            const wxTreeItemId item = tree_->AppendItem(under, U(n.name), picture(n), -1, new NodeRef(n.id));
            items_[n.id] = item;
            self(self, item, n.id);
            if (open.contains(n.id) && n.children) tree_->Expand(item);
        }
    };
    grow(grow, tree_->AddRoot(""), kRoot);
    tree_->SetImages(pictures);
}

void TreePane::fill_tags(const Vault *vault) {
    constexpr std::size_t kMost = 24;
    const std::vector<std::string> all = vault ? vault->all_tags() : std::vector<std::string>();
    const bool soon = vault && !expiring_soon(*vault).empty();
    tags_->Scroll(0, 0);
    tags_->DestroyChildren();
    if (!all.empty() || soon) {
        label(tags_, tr("Tags"), 0, true);
        for (std::size_t i = 0; i < std::min(all.size(), kMost); ++i) {
            auto *c = chip(tags_, U(all[i]), [this, t = all[i]] { events_.tag(t); });
            c->SetWindowStyle(wxST_ELLIPSIZE_END);
            c->SetToolTip(U(all[i]));
        }
        if (soon) chip(tags_, U("⏰ ") + tr("Expires within three months"), events_.expiring);
    }
    tags_->Show(!all.empty() || soon);
    fit_tags();
}

void TreePane::fit_tags() {
    if (!tags_->IsShown()) { Layout(); return; }
    // Measure against the pane so a scrollbar appearing or disappearing cannot change the line breaks.
    const int edge = FromDIP(10), gap = FromDIP(6);
    const wxSize pane = GetClientSize();
    const int width = std::max(1, pane.x - 2 * edge - wxSystemSettings::GetMetric(wxSYS_VSCROLL_X, tags_));
    tags_->SetSizer(nullptr);
    auto *v = new wxBoxSizer(wxVERTICAL);
    wxBoxSizer *row = nullptr;
    int used = 0;
    for (auto *child : tags_->GetChildren()) {
        auto *tag = dynamic_cast<wxStaticText *>(child);
        if (!tag) continue;
        if (tag->HasFlag(wxST_ELLIPSIZE_END)) {
            const wxSize size = tag->GetTextExtent(tag->GetLabelText());
            tag->SetMinSize(wxSize(std::min(width, size.x), size.y));
        } else wrap_secret(tag, width);
        if (v->IsEmpty()) {
            v->Add(tag, 0, wxLEFT | wxTOP, edge);
            continue;
        }
        const int length = tag->GetMinSize().x;
        if (!row || used + gap + length > width) {
            row = new wxBoxSizer(wxHORIZONTAL);
            v->Add(row, 0, wxLEFT | wxTOP, edge);
            used = 0;
        }
        row->Add(tag, 0, wxLEFT, used ? gap : 0);
        used += (used ? gap : 0) + length;
    }
    v->AddSpacer(edge);
    tags_->SetSizer(v);
    tags_->SetMinSize(wxSize(1, std::min(v->GetMinSize().y, pane.y * 2 / 5)));
    Layout();
    tags_->FitInside();
}

} // namespace npw
