// SPDX-License-Identifier: BSD-3-Clause
#pragma once
#include "guard.hpp"
#include "ui.hpp"
#include <functional>
#include <wx/frame.h>
#include <wx/timer.h>
#include <wx/treebase.h>

class wxScrolledWindow;
class wxSearchCtrl;
class wxSplitterWindow;
class wxTreeCtrl;

namespace npw {

class MainFrame : public wxFrame {
public:
    explicit MainFrame(bool sandboxed);
    ~MainFrame() override;
    void open_vault(const wxString &path);

private:
    void build_menu();
    void bind_tree();
    bool attempt(const std::function<void()> &);       // shows errors instead of throwing

    bool accept_place(const wxString &path, bool creating);
    void new_vault();
    void use(std::unique_ptr<Vault>);
    void close_vault();
    void watch();

    void add_node(Id parent, Kind);
    void add_files(Id parent);
    void store_files(const wxArrayString &, Id parent);
    void dropped(const wxArrayString &, Id onto);
    void edit(Id);
    void remove_selected();
    void select(Id);

    bool searching() const;
    void clear_search();

    Id id_of(const wxTreeItemId &) const;
    void fill_tree();
    void use_icons(IconStyle);
    void refresh_all();
    void fill_tags();
    void show_page();
    void wrap_page();
    void page_welcome(wxSizer *);
    void page_node(wxSizer *);
    void page_results(wxSizer *);
    void add_menu(wxButton *under);
    wxSizer *path_line(wxWindow *, const std::vector<Node> &, bool with_last);
    wxWindow *chip(wxWindow *, const wxString &, std::function<void()>);
    wxWindow *card(const Node &, bool self, bool found);

    const bool sandboxed_;
    std::unique_ptr<Vault> vault_;
    Icons icons_;
    Location place_;
    Id selected_ = kRoot, dragged_ = kRoot;
    std::string tag_;
    bool expiring_ = false, filling_ = false;

    wxSplitterWindow *split_ = nullptr;
    wxTreeCtrl *tree_ = nullptr;
    std::map<Id, wxTreeItemId> items_;
    wxPanel *tags_ = nullptr;
    std::vector<std::pair<int, std::string>> tools_;     // toolbar button, emoji
    wxScrolledWindow *page_ = nullptr;
    wxSearchCtrl *search_ = nullptr;
    wxTimer watch_, search_wait_;
    // texts that must be re-wrapped when the page changes width: control, full text, margin
    std::vector<std::pair<std::pair<wxStaticText *, wxString>, int>> wrapped_;
    std::vector<std::pair<wxStaticText *, int>> secrets_;       // the same for content: control, margin
};

} // namespace npw
