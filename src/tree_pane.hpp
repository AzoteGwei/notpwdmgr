// SPDX-License-Identifier: BSD-3-Clause
// The left side of the main window: the tree of nodes, and the tags below it.
#pragma once
#include "ui.hpp"

#include <functional>
#include <map>
#include <optional>
#include <string>
#include <wx/panel.h>
#include <wx/scrolwin.h>
#include <wx/treebase.h>

class wxTreeCtrl;

namespace npw {

// What the user did. Nothing here changes the vault by itself. Everything but
// selected and menu arrives after the tree's own event is over, so the receiver
// may open windows and fill the tree again.
struct TreeEvents {
    Defer defer;
    std::function<void(Id)> selected;
    std::function<void(Id)> menu;                               // wanted for that node, or the root, at the pointer
    std::function<void()> activated, remove;                    // the selected node
    std::function<void(int)> shift;                             // the selected node, -1 is up
    std::function<void(Id, Id, Id)> move;                       // a node, its new parent, and the node that comes after it; kRoot: none
    std::function<void(const wxArrayString &, Id)> files;       // dropped onto that node, or the root
    std::function<void(const std::string &)> tag;
    std::function<void()> expiring;
};

class TreePane : public wxPanel {
public:
    TreePane(wxWindow *parent, Icons &, TreeEvents);
    ~TreePane() override;
    TreePane(const TreePane &) = delete;
    TreePane &operator=(const TreePane &) = delete;
    TreePane(TreePane &&) = delete;
    TreePane &operator=(TreePane &&) = delete;

    // Shows the vault, or nothing. Branches that were open stay open. When the
    // vault cannot be read it throws, and the tree stays as it was.
    void fill(const Vault *);
    void fill_tags(const Vault *);
    bool contains(Id id) const { return items_.contains(id); }
    std::size_t size() const { return items_.size(); }
    void select(Id);                    // kRoot: none. Sends no event
    void expand(Id);
    void expand_all();
    void collapse_all();

private:
    void bind();
    void fit_tags();
    struct Drop { Id parent = kRoot, before = kRoot; wxTreeItemId onto; int line = -1; };      // onto: the item that takes it, or a line at that height
    std::optional<Drop> drop_at(wxPoint) const;
    void show_drop(const std::optional<Drop> &);
    void drag(wxPoint);
    void end_drag();
    Id id_of(const wxTreeItemId &) const;

    Icons &icons_;
    const TreeEvents events_;
    wxTreeCtrl *tree_ = nullptr;
    wxScrolledWindow *tags_ = nullptr;
    std::map<Id, wxTreeItemId> items_;
    Id dragged_ = kRoot;
    wxTreeItemId lit_;                  // would take the dragged node
    wxWindow *line_ = nullptr;          // or it would go there, between two others
    bool open_ = false;
    bool writable_ = false;
    bool quiet_ = false;                // the selection changes by our own hand
};

} // namespace npw
