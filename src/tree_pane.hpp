// SPDX-License-Identifier: BSD-3-Clause
// The left side of the main window: the tree of nodes, and the tags below it.
#pragma once
#include "ui.hpp"

#include <functional>
#include <map>
#include <string>
#include <wx/panel.h>
#include <wx/treebase.h>

class wxTreeCtrl;

namespace npw {

// What the user did. Nothing here changes the vault by itself. Everything but
// selected and menu arrives after the tree's own event is over, so the receiver
// may open windows and fill the tree again.
struct TreeEvents {
    std::function<void(Id)> selected;
    std::function<void(Id)> menu;                               // wanted for that node, at the pointer
    std::function<void()> activated, remove;                    // the selected node
    std::function<void(int)> shift;                             // the selected node, -1 is up
    std::function<void(Id, Id)> move;                           // a node, and its new parent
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
    bool contains(Id id) const { return items_.contains(id); }
    std::size_t size() const { return items_.size(); }
    void select(Id);                    // kRoot: none. Sends no event
    void expand(Id);
    void expand_all();
    void collapse_all();

private:
    void bind();
    void fill_tags(const Vault *);
    void end_drag();
    Id id_of(const wxTreeItemId &) const;

    Icons &icons_;
    const TreeEvents events_;
    wxTreeCtrl *tree_ = nullptr;
    wxPanel *tags_ = nullptr;
    std::map<Id, wxTreeItemId> items_;
    Id dragged_ = kRoot;
    bool writable_ = false;
    bool quiet_ = false;                // the selection changes by our own hand
};

} // namespace npw
