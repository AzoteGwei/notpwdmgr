// SPDX-License-Identifier: BSD-3-Clause
// The main window: menus, the open vault, and which page is visible.
#pragma once
#include "guard.hpp"
#include "keys_page.hpp"
#include "node_page.hpp"
#include "notepad_page.hpp"
#include "page.hpp"
#include "tree_pane.hpp"
#include "ui.hpp"

#include <functional>
#include <wx/frame.h>
#include <wx/timer.h>

class wxSearchCtrl;
class wxSplitterWindow;

namespace npw {

class MainFrame : public wxFrame {
public:
    explicit MainFrame(bool sandboxed);
    void open_vault(const wxString &path);

private:
    void build_menu();                  // again whenever the language changes, like the tools
    void bind_menu();                   // only once
    wxMenu *language_menu();
    void build_tools();
    void build_content();
    TreeEvents tree_events();
    PageLinks page_links();
    std::function<void()> later(std::function<void()>);     // runs it after the current event, and shows what it throws

    bool accept_place(const wxString &path, bool creating);
    void new_vault();
    void ask_open();
    void use(std::unique_ptr<Vault>);
    void close_vault();
    void watch();
    void use_icons(IconStyle);
    void choose_language(const std::string &code);     // the user did
    bool switch_language(const std::string &code);     // false: nothing to do

    void add_node(Id parent, Kind);
    void add_files(Id parent);
    void store_files(const wxArrayString &, Id parent);
    void dropped(const wxArrayString &, Id onto);
    void edit();
    void shift(int);
    void move(Id, Id new_parent);
    void remove_selected();
    void add_menu(wxButton *under);

    // Keys, in main_frame_keys.cpp.
    void new_key(Id parent);
    void import_key(Id parent, KeyPurpose);
    void store_keys(const std::vector<KeyDraft> &, Id parent);
    void key_task(Id, KeyTask);
    void extend_key(const Node &);
    void replace_key(const Node &);
    void show_revocation(const Node &);
    void make_hot_package(const Node &);
    void key_expires(Id, const std::string &day);
    wxString place_of(Id) const;
    void show_keys();

    void open(Id);                      // shows that node, here and in the tree
    void find(const Search &);
    void clear_search();
    void refresh_all();                 // after the vault has changed
    void show_page();
    void open_notepad();
    bool may_drop_note();               // asks the user when the Notepad holds a text of theirs
    void turn_to(Page &);                // makes that page the visible one

    const bool sandboxed_;
    std::unique_ptr<Vault> vault_;
    Icons icons_;
    std::string without_vault_;         // the language when the vault does not name one
    Location place_;
    Id selected_ = kRoot;
    Search search_;                     // empty: the page shows the selected node
    bool all_keys_ = false;             // or all keys, when there is no search

    const PageLinks links_;
    wxSplitterWindow *split_ = nullptr;
    TreePane *tree_ = nullptr;
    WelcomePage *welcome_ = nullptr;
    NodePage *node_ = nullptr;
    ResultsPage *results_ = nullptr;
    NotepadPage *notepad_ = nullptr;
    bool at_notepad_ = false;           // until a node or a search is asked for
    KeysPage *keys_ = nullptr;
    Page *page_ = nullptr;              // the visible one of them
    std::vector<std::pair<int, std::string>> tools_;     // toolbar button, emoji
    wxSearchCtrl *search_box_ = nullptr;
    wxTimer watch_, search_wait_;
};

} // namespace npw
