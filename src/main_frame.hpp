// SPDX-License-Identifier: BSD-3-Clause
// The main window: menus, the open vault, and which page is visible.
#pragma once
#include "about.hpp"
#include "guard.hpp"
#include "keys_page.hpp"
#include "lock_page.hpp"
#include "node_page.hpp"
#include "notepad_page.hpp"
#include "page.hpp"
#include "session.hpp"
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
    void open_first(const wxString &path);      // when the program starts; after a warning, if there is one

private:
    void build_menu();                  // again whenever the language changes, like the tools
    void bind_menu();                   // only once
    wxMenu *language_menu();
    void build_tools();
    void build_content();
    void fit_tree();
    void fit_search(int room = -1);
    TreeEvents tree_events();
    PageLinks page_links();
    std::function<void()> later(std::function<void()>);     // runs it after the current event, see unless_asking()
    void unless_asking(const std::function<void()> &);      // not while a dialog is open; shows what it throws

    bool accept_place(const wxString &path, bool creating);
    void new_vault();
    void ask_open();
    void use(std::unique_ptr<Vault>);
    void close_vault();
    void locked();                      // by the session
    void self_checked();                // the program's own file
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
    void manage_subkeys(const Node &);
    void extend_key(const Node &, const std::string &selected = {});
    void save_pgp(const Node &, Secret original, KeyDraft change);
    void replace_key(const Node &);
    void show_revocation(const Node &);
    void make_hot_package(const Node &, const PgpIdentity *selection = nullptr);
    void key_expires(Id, const std::string &day);
    wxString place_of(Id) const;
    void show_keys();

    void open(Id);                      // shows that node, here and in the tree
    void find(const Search &);
    void clear_search();
    void refresh_all();                 // after the vault has changed
    void show_page();
    void open_notepad();
    // Asks the user when the Notepad holds a text of theirs. Not before a lock
    // after a pause: nobody would answer, and the text must not wait on the
    // screen. The page that asks for the passphrase says that it is gone.
    bool may_drop_note();
    void turn_to(Page &);                // makes that page the visible one

    const bool sandboxed_;
    // The rule for everything that uses the vault:
    //
    // As long as a modal dialog is open, this pointer stays the same. That holds
    // for every wxDialog with ShowModal(), without any code of its own, because
    // OpenDialogs hears of each of them. So a dialog may keep a Vault &, and the
    // function that showed it may go on using vault_ when it returns.
    // - The file goes away: the vault stays in memory until the last dialog has
    //   closed. Every write throws Problem::FileGone. A dialog that saves shows
    //   that, for example with say(this, explain(e)), and stays open, so that
    //   typed text can be copied. One that only gives back what to store calls
    //   vault.check_in_place() before it ends with wxID_OK.
    // - An encrypted vault locks: ShowModal() returns wxID_CANCEL, and new
    //   dialogs return it at once. Then the vault closes. What a dialog keeps
    //   that is secret has to go in its destructor.
    // A window without ShowModal() is not covered: it must not refer to the vault.
    // Only use() changes this pointer. Whoever wants to close the vault from a
    // timer or an event goes through session_.dialogs().close_then().
    std::unique_ptr<Vault> vault_;
    Session session_;
    wxString first_path_;               // waits for the answer to a warning
    wxString locked_path_;              // of the vault to unlock; empty when none is locked
    Icons icons_;
    std::string without_vault_;         // the language when the vault does not name one
    Location place_;
    Id selected_ = kRoot;
    Search search_;                     // empty: the page shows the selected node
    bool all_keys_ = false;             // or all keys, when there is no search

    const PageLinks links_;
    wxSplitterWindow *split_ = nullptr;
    int tree_width_ = 0;                 // as the user wants it; a narrow window gives less
    TreePane *tree_ = nullptr;
    WelcomePage *welcome_ = nullptr;
    NodePage *node_ = nullptr;
    ResultsPage *results_ = nullptr;
    LockedPage *locked_ = nullptr;
    std::vector<wxString> lost_;        // what it says about text that a lock threw away
    bool told_gone_ = false;            // that the file went away while the Notepad has text
    NotepadPage *notepad_ = nullptr;
    bool at_notepad_ = false;           // until a node or a search is asked for
    KeysPage *keys_ = nullptr;
    Page *page_ = nullptr;              // the visible one of them
    std::vector<std::pair<int, std::string>> tools_;     // toolbar button, emoji
    wxSearchCtrl *search_box_ = nullptr;
    wxTimer watch_, search_wait_;
    SelfCheck self_check_{*this, [this] { self_checked(); }};
};

} // namespace npw
