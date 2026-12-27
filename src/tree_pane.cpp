// SPDX-License-Identifier: BSD-3-Clause
#include "tree_pane.hpp"
#include "node_page.hpp"

#include <set>
#include <utility>
#include <wx/treectrl.h>
#include <wx/wrapsizer.h>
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
    s->Add(tree_, 1, wxEXPAND);
    tags_ = new wxPanel(this);
    s->Add(tags_, 0, wxEXPAND);
    SetSizer(s);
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
    });
    tree_->Bind(wxEVT_TREE_SEL_CHANGED, [this](wxTreeEvent &e) {
        if (!quiet_ && e.GetItem().IsOk()) events_.selected(id_of(e.GetItem()));
    });
    tree_->Bind(wxEVT_TREE_ITEM_ACTIVATED, [this](wxTreeEvent &) { CallAfter(events_.activated); });
    tree_->Bind(wxEVT_KEY_DOWN, [this](wxKeyEvent &e) {
        const int key = e.GetKeyCode();
        const bool can = writable_ && id_of(tree_->GetSelection()) != kRoot;
        if (can && key == WXK_DELETE) CallAfter(events_.remove);
        // Without this the tree takes Alt+arrow as plain arrow and only moves the selection.
        else if (can && e.AltDown() && (key == WXK_UP || key == WXK_DOWN)) CallAfter([this, by = key == WXK_UP ? -1 : 1] { events_.shift(by); });
        else e.Skip();
    });
    tree_->Bind(wxEVT_TREE_ITEM_MENU, [this](wxTreeEvent &e) {
        if (e.GetItem().IsOk()) events_.menu(id_of(e.GetItem()));
    });
    // Dragging a node stays inside this window: nothing goes through the
    // desktop's drag and drop, so no other program can see it.
    tree_->Bind(wxEVT_TREE_BEGIN_DRAG, [this](wxTreeEvent &e) {
        const Id id = id_of(e.GetItem());
        if (!writable_ || id == kRoot) return;
        dragged_ = id;
        e.Allow();
    });
    tree_->Bind(wxEVT_TREE_END_DRAG, [this](wxTreeEvent &e) {
        const Id moving = std::exchange(dragged_, kRoot);
        const Id to = id_of(e.GetItem());
        const bool outside = !e.GetItem().IsOk() && !tree_->GetClientRect().Contains(e.GetPoint());
        if (moving != kRoot && moving != to && !outside) CallAfter([this, moving, to] { events_.move(moving, to); });
    });
    // A dialog has opened, for example. Not at once: wxWidgets still counts the mouse as ours.
    tree_->Bind(wxEVT_MOUSE_CAPTURE_LOST, [this](wxMouseCaptureLostEvent &) { CallAfter([this] { end_drag(); }); });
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

// wxTreeCtrl keeps pointers to its items as long as a node is dragged, and the
// mouse as well. The vault may close at that moment, or something new arrive.
void TreePane::end_drag() {
    if (std::exchange(dragged_, kRoot) == kRoot) return;       // also tells wxEVT_TREE_END_DRAG that nothing moves
    if (!tree_->HasCapture()) tree_->CaptureMouse();           // the tree gives it back
    wxMouseEvent up(wxEVT_LEFT_UP);
    up.SetEventObject(tree_);
    up.SetPosition(wxPoint(-1, -1));
    tree_->HandleWindowEvent(up);
}

void TreePane::fill(const Vault *vault) {
    // Everything that can fail comes first.
    std::map<Id, std::vector<Node>> kids;
    if (vault) for (Node &n : vault->all()) kids[n.parent].push_back(std::move(n));
    fill_tags(vault);

    const While ours(quiet_);
    const wxWindowUpdateLocker still(tree_);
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
    tags_->DestroyChildren();
    auto *v = new wxBoxSizer(wxVERTICAL);
    if (!all.empty() || soon) {
        v->Add(label(tags_, tr("Tags"), 0, true), 0, wxLEFT | wxTOP, FromDIP(10));
        auto *w = new wxWrapSizer(wxHORIZONTAL, wxREMOVE_LEADING_SPACES);
        const auto add = [&](const wxString &text, std::function<void()> f) { w->Add(chip(tags_, text, std::move(f)), 0, wxRIGHT | wxBOTTOM, FromDIP(6)); };
        for (std::size_t i = 0; i < std::min(all.size(), kMost); ++i) add(U(all[i]), [this, t = all[i]] { events_.tag(t); });
        if (soon) add(U("⏰ ") + tr("Expires within three months"), events_.expiring);
        v->Add(w, 0, wxEXPAND | wxALL, FromDIP(10));
    }
    tags_->SetSizer(v, true);
    Layout();
}

} // namespace npw
