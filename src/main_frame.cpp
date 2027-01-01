// SPDX-License-Identifier: BSD-3-Clause
#include "main_frame.hpp"
#include "key_dialogs.hpp"
#include "language.hpp"
#include "messages.hpp"
#include "vault_dialogs.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <optional>
#include <utility>
#include <wx/filedlg.h>
#include <wx/filename.h>
#include <wx/splitter.h>
#include <wx/srchctrl.h>
#include <wx/wupdlock.h>

namespace npw {

constexpr int kSearchDelayMs = 180;

enum : std::uint16_t {
    ID_NewVault = wxID_HIGHEST + 1, ID_CloseVault, ID_Check, ID_AddFolder, ID_AddPassword, ID_AddMemo, ID_AddFile, ID_AddOtp,
    ID_NewKey, ID_ImportKey, ID_AddRecipient, ID_AddTop, ID_Edit, ID_Up, ID_Down, ID_Delete, ID_ToTop, ID_Expand, ID_Collapse, ID_Find, ID_Keys, ID_Notepad,
    ID_Twemoji, ID_Lucide, ID_System,     // same order as IconStyle
    ID_Lock, ID_Passphrase, ID_SaveEncrypted, ID_SaveBare
};

MainFrame::MainFrame(bool sandboxed)
    : wxFrame(nullptr, wxID_ANY, "notpwdmgr"), sandboxed_(sandboxed), session_([this] { locked(); }), icons_(nullptr), without_vault_(language()), links_(page_links()) {
    build_menu();
    bind_menu();
    build_tools();
    build_content();
    CreateStatusBar(3);
    const std::array widths{-4, -3, -1};
    SetStatusWidths(static_cast<int>(widths.size()), widths.data());
    SetStatusBarPane(-1);                // or wxWidgets explains "Open" there, in its own words

    watch_.SetOwner(this);
    Bind(wxEVT_TIMER, [this](wxTimerEvent &) {
        if (!IsBeingDeleted()) attempt(this, [this] { watch(); });
    }, watch_.GetId());
    search_wait_.SetOwner(this);
    Bind(wxEVT_TIMER, [this](wxTimerEvent &) {
        if (IsBeingDeleted() || !vault_) return;
        // A modal loop can consume the one-shot timer. Retry the latest text
        // after dismissal. Switching vaults cancels the timer in clear_search().
        if (session_.dialogs().any() || session_.dialogs().closing()) {
            search_wait_.StartOnce(kSearchDelayMs);
            return;
        }
        attempt(this, [this] { search_ = {.text = S(search_box_->GetValue()), .tag = {}}; at_notepad_ = false; show_page(); });
    }, search_wait_.GetId());
    watch_.Start(2000);
    SetSize(FromDIP(wxSize(1180, 760)));
    // A tiling window manager gives each window a place and does not ask for its
    // least size. What does not fit there is cut off, and nobody can click it.
    SetMinSize(FromDIP(wxSize(420, 300)));
    Centre();
    refresh_all();
}

std::function<void()> MainFrame::later(std::function<void()> f) {
    return [this, f = std::move(f)] {
        CallAfter([this, f, when = session_.generation()] {
            if (when == session_.generation()) unless_asking(f);
        });
    };
}

// Two quick clicks or keys wait together. When the first one opens a dialog,
// the second one runs inside it: "Delete" would ask twice, and the second
// answer would delete another node. The same holds for a file that is dropped
// on this window while a dialog is open.
void MainFrame::unless_asking(const std::function<void()> &f) {
    if (!IsBeingDeleted() && !session_.dialogs().any() && !session_.dialogs().closing()) attempt(this, f);
}

void MainFrame::build_tools() {
    auto *bar = CreateToolBar(wxTB_HORIZONTAL | wxTB_FLAT);
    const wxSize pic = FromDIP(wxSize(22, 22));
    bar->SetToolBitmapSize(pic);
    tools_.clear();
    const auto tool = [&](int id, const char *emoji, const wxString &tip) {
        bar->AddTool(id, tip, icons_.emoji(this, emoji, pic.x), tip);
        tools_.emplace_back(id, emoji);
    };
    tool(wxID_OPEN, "📂", tr("Open a vault"));
    bar->AddSeparator();
    tool(ID_AddFolder, "📁", tr("Add a folder"));
    tool(ID_AddPassword, "🔒", tr("Add a password"));
    tool(ID_AddMemo, "📝", tr("Add a memo"));
    tool(ID_AddFile, "📎", tr("Add an attachment"));
    tool(ID_Keys, "🔑", tr("Keys and recipients"));
    bar->AddSeparator();
    tool(ID_Edit, "✏️", tr("Edit item"));
    tool(ID_Delete, "🗑️", tr("Delete item"));
    bar->AddSeparator();
    tool(ID_Notepad, "🗒️", tr("Encrypt, decrypt, sign and verify in Notepad"));
    bar->AddSeparator();
    search_box_ = new wxSearchCtrl(bar, wxID_ANY, "", wxDefaultPosition, FromDIP(wxSize(370, -1)));
    search_box_->SetDescriptiveText(tr("Search names, descriptions and tags (Ctrl+F)"));
    search_box_->ShowCancelButton(true);
    search_box_->Enable(vault_ != nullptr);
    bar->AddControl(search_box_);
    bar->Realize();
    fit_search();
    search_box_->Bind(wxEVT_TEXT, [this](wxCommandEvent &) { search_wait_.StartOnce(kSearchDelayMs); });
    search_box_->Bind(wxEVT_SEARCH_CANCEL, [this](wxCommandEvent &) { search_box_->Clear(); });
}

void MainFrame::build_content() {
    split_ = new wxSplitterWindow(this, wxID_ANY, wxDefaultPosition, wxDefaultSize, wxSP_LIVE_UPDATE | wxSP_THIN_SASH);
    tree_ = new TreePane(split_, icons_, tree_events());
    page_ = welcome_ = new WelcomePage(split_, links_, icons_);
    node_ = new NodePage(split_, links_, icons_);
    results_ = new ResultsPage(split_, links_, icons_);
    notepad_ = new NotepadPage(split_, links_, icons_);
    keys_ = new KeysPage(split_, links_, icons_);
    locked_ = new LockedPage(split_, links_, icons_, later([this] { open_vault(locked_path_); }), later([this] { close_vault(); }));
    for (Page *p : {static_cast<Page *>(node_), static_cast<Page *>(results_), static_cast<Page *>(notepad_), static_cast<Page *>(keys_), static_cast<Page *>(locked_)}) p->Hide();
    tree_width_ = FromDIP(290);
    split_->SplitVertically(tree_, page_, tree_width_);
    split_->SetMinimumPaneSize(FromDIP(120));
    split_->Bind(wxEVT_SPLITTER_SASH_POS_CHANGED, [this](wxSplitterEvent &e) { tree_width_ = e.GetSashPosition(); e.Skip(); });
    split_->Bind(wxEVT_SIZE, [this](wxSizeEvent &e) { fit_tree(); e.Skip(); });
    Bind(wxEVT_SIZE, [this](wxSizeEvent &e) { fit_search(e.GetSize().x); e.Skip(); });
}

// In a narrow window the tree leaves most of the room to the page. It gets its
// width back when the window grows.
void MainFrame::fit_tree() {
    const int room = split_->GetClientSize().x;
    if (split_->IsSplit() && room > 0) split_->SetSashPosition(std::min(tree_width_, room * 2 / 5));
}

// A tool bar hides what does not fit, so the search box shrinks first.
void MainFrame::fit_search(int room) {
    if (!search_box_) return;
    if (room < 0) room = GetClientSize().x;
    const int buttons = FromDIP(400), width = std::clamp(room - buttons, FromDIP(90), FromDIP(370));
    if (search_box_->GetMinSize().x == width) return;
    fit_tool_control(search_box_, width);
}

TreeEvents MainFrame::tree_events() {
    const auto guarded = [this](auto f) { return [this, f](const auto &...a) { unless_asking([&] { f(a...); }); }; };
    return {
        .defer = [this](std::function<void()> f) { later(std::move(f))(); },
        .selected = guarded([this](Id id) { selected_ = id; at_notepad_ = false; clear_search(); show_page(); }),
        .menu = guarded([this](Id id) {
            open(id);
            wxMenu m;
            const auto add = [&](std::initializer_list<int> ids) {
                for (const int i : ids) {
                    const wxMenuItem *same = GetMenuBar()->FindItem(i);
                    m.Append(i, same->GetItemLabel())->Enable(same->IsEnabled());
                }
            };
            add({ID_AddFolder, ID_AddPassword, ID_AddOtp, ID_AddMemo, ID_AddFile});
            m.AppendSeparator();
            add({ID_NewKey, ID_ImportKey, ID_AddRecipient});
            m.AppendSeparator();
            if (id != kRoot) add({ID_Edit, ID_Up, ID_Down, ID_ToTop, ID_Delete});
            else add({ID_Expand, ID_Collapse});
            tree_->PopupMenu(&m);
        }),
        .activated = [this] { edit(); },
        .remove = [this] { remove_selected(); },
        .shift = [this](int by) { shift(by); },
        .move = [this](Id id, Id to, Id before) { vault_->place(id, to, before); selected_ = id; refresh_all(); },
        .files = [this](const wxArrayString &f, Id onto) { dropped(f, onto); },
        .tag = guarded([this](const std::string &t) { find({.text = {}, .tag = t}); }),
        .expiring = guarded([this] { find({.text = {}, .tag = {}, .expiring = true}); }),
    };
}

PageLinks MainFrame::page_links() {
    PageLinks to;
    to.defer = [this](std::function<void()> f) { later(std::move(f))(); };
    to.open = [this](Id id) { later([this, id] { open(id); })(); };
    to.show_tag = [this](const std::string &t) { later([this, t] { find({.text = {}, .tag = t}); })(); };
    to.back = later([this] { open(selected_); });
    to.edit = later([this] { edit(); });
    to.new_vault = later([this] { new_vault(); });
    to.open_vault = later([this] { ask_open(); });
    to.add_menu = [this](wxButton *b) { add_menu(b); };
    to.changed = later([this] { refresh_all(); });
    to.files = [this](const wxArrayString &f) { dropped(f, selected_); };
    to.next_code = [this](Id id) { return take_next_code(*vault_, id); };
    to.new_key = later([this] { new_key(selected_); });
    to.import_key = [this](KeyPurpose p) { later([this, p] { import_key(selected_, p); })(); };
    to.key = [this](Id id, KeyTask t) { later([this, id, t] { key_task(id, t); })(); };
    to.save_public_key = [this](const wxString &name, const std::string &text) {
        later([this, name, text] { save_file(this, name, Secret(text)); })();
    };
    to.key_expires = [this](Id id, const std::string &day) { later([this, id, day] { key_expires(id, day); })(); };
    return to;
}

void MainFrame::build_menu() {
    auto *file = new wxMenu, *node = new wxMenu, *view = new wxMenu, *help = new wxMenu;
    file->Append(ID_NewVault, tr("New vault…\tCtrl+N"));
    file->Append(wxID_OPEN, tr("Open vault…\tCtrl+O"));
    file->Append(ID_CloseVault, tr("Close vault\tCtrl+W"));
    file->Append(ID_Lock, tr("Lock\tCtrl+L"));
    file->AppendSeparator();
    file->Append(ID_SaveEncrypted, tr("Save encrypted copy…"));
    file->Append(ID_SaveBare, tr("Save unencrypted copy…"));
    file->Append(ID_Passphrase, tr("Change passphrase…"));
    file->AppendSeparator();
    file->Append(ID_Check, tr("Check the vault for damage"));
    file->AppendSeparator();
    file->Append(wxID_EXIT, tr("Quit\tCtrl+Q"));
    node->Append(ID_AddFolder, tr("Add folder…\tCtrl+Shift+N"));
    node->Append(ID_AddPassword, tr("Add password…\tCtrl+Shift+P"));
    node->Append(ID_AddOtp, tr("Add one-time password…\tCtrl+Shift+O"));
    node->Append(ID_AddMemo, tr("Add memo…\tCtrl+Shift+M"));
    node->Append(ID_AddFile, tr("Add attachment…\tCtrl+Shift+A"));
    node->AppendSeparator();
    node->Append(ID_NewKey, tr("New key…\tCtrl+Shift+K"));
    node->Append(ID_ImportKey, tr("Import private key…\tCtrl+Shift+I"));
    node->Append(ID_AddRecipient, tr("Add recipient…\tCtrl+Shift+R"));
    node->AppendSeparator();
    node->Append(ID_AddTop, tr("Add at the top level…"));
    node->AppendSeparator();
    node->Append(ID_Edit, tr("Edit…\tF2"));
    node->Append(ID_Up, tr("Move up\tAlt+Up"));
    node->Append(ID_Down, tr("Move down\tAlt+Down"));
    node->Append(ID_ToTop, tr("Move to the top level"));
    node->AppendSeparator();
    node->Append(ID_Delete, tr("Delete…"));
    view->Append(ID_Find, tr("Search\tCtrl+F"));
    view->Append(ID_Notepad, tr("Notepad\tCtrl+E"));
    view->Append(ID_Keys, tr("Keys and recipients\tCtrl+K"));
    view->Append(ID_Expand, tr("Expand all"));
    view->Append(ID_Collapse, tr("Collapse all"));
    auto *icons = new wxMenu;
    icons->AppendRadioItem(ID_Twemoji, "Twemoji");
    icons->AppendRadioItem(ID_Lucide, "Lucide");
    icons->AppendRadioItem(ID_System, tr("System emoji font"));
    view->AppendSubMenu(icons, tr("Icon style"));
    view->AppendSubMenu(language_menu(), tr("Language"));
    help->Append(wxID_ABOUT, tr("About"));
    auto *bar = new wxMenuBar;
    bar->Append(file, tr("&Vault"));
    bar->Append(node, tr("I&tem"));
    bar->Append(view, tr("V&iew"));
    bar->Append(help, tr("&Help"));
    SetMenuBar(bar);
}

wxMenu *MainFrame::language_menu() {
    auto *menu = new wxMenu;
    for (const Language &l : languages()) {
        const int id = menu->AppendRadioItem(wxID_ANY, l.name)->GetId();
        if (l.code == language()) menu->Check(id, true);
        // Later, because it deletes this menu.
        menu->Bind(wxEVT_MENU, [this, code = l.code](wxCommandEvent &) { later([this, code] { choose_language(code); })(); }, id);
    }
    return menu;
}

void MainFrame::bind_menu() {
    // A command may already be queued when its menu item becomes disabled.
    const auto enabled = [this](int id) -> std::optional<bool> {
        const bool open = vault_ != nullptr, writable = open && !vault_->read_only();
        if (id == ID_CloseVault) return open || !locked_path_.empty();
        if (id == ID_SaveEncrypted) return open && !vault_->encrypted();
        if (id == ID_Lock || id == ID_SaveBare) return open && vault_->encrypted();
        if (id == ID_Passphrase) return writable && vault_->encrypted();
        if (id == ID_Check || id == ID_Find || id == ID_Keys || id == ID_Notepad || id == ID_Expand || id == ID_Collapse) return open;
        if (id >= ID_AddFolder && id <= ID_AddTop) return writable;
        if (id == ID_Edit) return open && selected_ != kRoot;
        if (id >= ID_Up && id <= ID_ToTop) return writable && selected_ != kRoot;
        return std::nullopt;
    };
    const auto on = [this, enabled](int id, auto f) {
        Bind(wxEVT_MENU, [this, enabled, id, f](wxCommandEvent &) {
            if (enabled(id).value_or(true)) unless_asking(f);
        }, id);
    };
    on(ID_NewVault, [this] { new_vault(); });
    on(wxID_OPEN, [this] { ask_open(); });
    on(ID_CloseVault, [this] { if (may_drop_note()) close_vault(); });
    on(ID_Lock, [this] { if (may_drop_note()) session_.lock(); });
    on(ID_SaveEncrypted, [this] { if (!may_drop_note()) return; if (auto v = save_encrypted_copy(this, *vault_, session_.dialogs())) use(std::move(v)); });
    on(ID_SaveBare, [this] { save_bare_copy(this, *vault_, session_.dialogs()); });
    on(ID_Passphrase, [this] { change_passphrase(this, *vault_, session_.dialogs()); });
    on(ID_Notepad, [this] { open_notepad(); });
    Bind(wxEVT_CLOSE_WINDOW, [this](wxCloseEvent &e) {
        if (e.CanVeto() && !may_drop_note()) e.Veto();
        else e.Skip();
    });
    on(ID_Check, [this] {
        const wxBusyCursor busy;
        const std::optional<Error> bad = vault_->check();
        say(this, bad ? tr("Vault check failed.") + "\n" + explain(*bad) : tr("The vault passed all checks. All content is readable."),
            bad ? wxICON_ERROR : wxICON_INFORMATION);
    });
    on(wxID_EXIT, [this] { Close(); });
    on(ID_AddFolder, [this] { add_node(selected_, Kind::None); });
    on(ID_AddPassword, [this] { add_node(selected_, Kind::Password); });
    on(ID_AddOtp, [this] { add_node(selected_, Kind::Otp); });
    on(ID_AddMemo, [this] { add_node(selected_, Kind::Memo); });
    on(ID_AddFile, [this] { add_files(selected_); });
    on(ID_NewKey, [this] { new_key(selected_); });
    on(ID_ImportKey, [this] { import_key(selected_, KeyPurpose::Own); });
    on(ID_AddRecipient, [this] { import_key(selected_, KeyPurpose::Recipient); });
    on(ID_Keys, [this] { show_keys(); });
    on(ID_AddTop, [this] { add_node(kRoot, Kind::None); });
    on(ID_Edit, [this] { edit(); });
    on(ID_Up, [this] { shift(-1); });
    on(ID_Down, [this] { shift(1); });
    on(ID_ToTop, [this] { move(selected_, kRoot); });
    on(ID_Delete, [this] { remove_selected(); });
    on(ID_Find, [this] { search_box_->SetFocus(); });
    on(ID_Expand, [this] { tree_->expand_all(); });
    on(ID_Collapse, [this] { tree_->collapse_all(); });
    for (const int id : {ID_Twemoji, ID_Lucide, ID_System})
        on(id, [this, id] {
            use_icons(static_cast<IconStyle>(id - ID_Twemoji));
            refresh_all();
            if (vault_ && !vault_->read_only()) vault_->set_setting("icons", std::to_string(id - ID_Twemoji));
        });
    on(wxID_ABOUT, [this] { show_about(this, self_check_.result()); });
    Bind(wxEVT_UPDATE_UI, [enabled](wxUpdateUIEvent &e) {
        if (const auto can = enabled(e.GetId())) e.Enable(*can);
    });
}

// The vault remembers the choice, because a system like Tails forgets everything
// else. One that is read-only cannot, so there it only lasts until the end.
void MainFrame::choose_language(const std::string &code) {
    without_vault_ = code;
    if (vault_ && !vault_->read_only()) vault_->set_setting("language", code);
    if (!switch_language(code)) return;
    // The Notepad may touch a multiline secret. The frame must have thawed.
    page_->language_changed();
    tree_->fill_tags(vault_.get());
    watch();
}

// Opening a different vault will fill its page from scratch. Only a language
// choice in the menu needs to update the page already on screen.
bool MainFrame::switch_language(const std::string &code) {
    if (code == language() || !use_language(code)) return false;
    const wxWindowUpdateLocker still(this);
    tell_toolkit_language(code);
    use_our_fonts();
    const std::unique_ptr<wxMenuBar> old_menu(GetMenuBar());
    SetMenuBar(nullptr);
    build_menu();
    const wxString sought = search_box_->GetValue();
    search_box_ = nullptr;               // goes away with the old tool bar, which also changes the size of the window's inside
    delete GetToolBar();                 // it tells the frame
    build_tools();
    search_box_->ChangeValue(sought);
    use_icons(icons_.style());
    // No SendSizeEvent() here: GTK would lay out nothing more until the user
    // changes the size of the window, and every page would stay empty.
    return true;
}

void MainFrame::use_icons(IconStyle style) {
    icons_.set_style(style);
    GetMenuBar()->Check(ID_Twemoji + static_cast<int>(style), true);
    // Both opening a vault and rebuilding the toolbar in another language come through here.
    const bool details = vault_ && vault_->read_only();
    GetMenuBar()->SetLabel(ID_Edit, details ? tr("Details…\tF2") : tr("Edit…\tF2"));
    GetToolBar()->SetToolShortHelp(ID_Edit, details ? tr("Item details") : tr("Edit item"));
    const int size = FromDIP(22);
    for (auto &[id, emoji] : tools_) {
        if (id == ID_Edit) emoji = details ? "ℹ️" : "✏️";
        GetToolBar()->SetToolNormalBitmap(id, icons_.emoji(this, emoji, size));
    }
}

// ---- vault ----

bool MainFrame::accept_place(const wxString &path, bool creating) {
    wxString why;
    if (auto nics = online_interfaces(); !nics.empty()) {
        wxString names;
        for (auto &n : nics) names += U(n) + " ";
        why = wxString::Format(tr("Active network interfaces: %s\nUse unencrypted vaults only on an offline computer."), names);
    }
    if (creating) {
        if (locate(S(wxFileName(path).GetPath())).place() == Place::Plain)
            why += (why.empty() ? "" : "\n\n") + tr("This disk is unencrypted. Keep unencrypted vaults on an encrypted volume such as VeraCrypt or LUKS.");
    }
    if (why.empty()) return true;
    return ask(this, why, creating ? tr("Create unencrypted vault") : tr("Open unencrypted vault"), true);
}

void MainFrame::new_vault() {
    const std::optional<bool> encrypted = ask_kind_of_vault(this);
    if (!encrypted) return;
    FileDialog d(this, tr("New vault"), "", tr("vault.npw"), tr("notpwdmgr vaults (*.npw)|*.npw"), wxFD_SAVE);
    if (d.ShowModal() != wxID_OK) return;
    wxString path = d.GetPath();
    if (!path.Lower().EndsWith(".npw")) path += ".npw";
    if ((!*encrypted && !accept_place(path, true)) || !may_drop_note()) return;
    auto fresh = *encrypted ? create_encrypted(this, path) : Vault::create(S(path));
    if (!fresh) return;
    if (language() != kEnglish) fresh->set_setting("language", language());
    use(std::move(fresh));
}

void MainFrame::ask_open() {
    FileDialog d(this, tr("Open a vault"), "", "", tr("notpwdmgr vaults (*.npw)|*.npw|All files|*"), wxFD_OPEN | wxFD_FILE_MUST_EXIST);
    if (d.ShowModal() == wxID_OK) open_vault(d.GetPath());
}

void MainFrame::open_vault(const wxString &path) {
    attempt(this, [&] {
        if (!wxFileExists(path)) throw Complaint(wxString::Format(tr("Couldn’t find %s. Check that the volume is mounted."), path));
        if (may_be_encrypted(S(path))) {
            if (!may_drop_note()) return;
            if (auto v = open_encrypted(this, path)) use(std::move(v));
            return;
        }
        if (!accept_place(path, false) || !may_drop_note()) return;
        use(Vault::open(S(path)));
    });
}

// Never while a dialog is open: it, and the function that opened it, still use
// the old vault. See OpenDialogs::close_then().
void MainFrame::use(std::unique_ptr<Vault> v) {
    page_->leave();                      // it refers to the old one
    notepad_->forget();
    at_notepad_ = false;
    vault_ = std::move(v);
    locked_path_.clear();
    session_.guard(vault_ && vault_->encrypted());
    IconStyle style = icons_.style();
    if (const std::string s = vault_ ? vault_->setting("icons") : ""; s == "0" || s == "1" || s == "2")
        style = static_cast<IconStyle>(s[0] - '0');
    icons_ = Icons(vault_.get());
    use_icons(style);
    // A vault without a choice, or with a language that this program lacks,
    // takes the one from the command line or the menu.
    const std::string own = vault_ ? vault_->setting("language") : "";
    const bool known = std::ranges::find(languages(), own, &Language::code) != languages().end();
    switch_language(known ? own : without_vault_);
    place_ = vault_ ? locate(vault_->path()) : Location{};
    selected_ = kRoot;
    clear_search();
    refresh_all();
    watch();
}

void MainFrame::close_vault() { use(nullptr); }

void MainFrame::locked() {
    if (!vault_ || !vault_->encrypted() || IsBeingDeleted()) return;
    const wxString path = U(vault_->path());
    // The page that asks for the passphrase keeps the language of the vault.
    const std::string later = std::exchange(without_vault_, language());
    lost_.clear();
    for (const wxString &title : session_.dialogs().interrupted())
        lost_.push_back(wxString::Format(tr("Locking the vault discarded unsaved changes in “%s”."), title));
    if (notepad_->unsaved()) lost_.push_back(tr("Locking the vault discarded unsaved text in Notepad."));
    close_vault();
    without_vault_ = later;
    locked_path_ = path;
    refresh_all();
}

void MainFrame::self_checked() {
    if (IsBeingDeleted()) return;
    wxWindow *front = session_.dialogs().innermost();
    if (self_check_.warn(front ? front : this, session_.dialogs())) session_.dialogs().close_then([this] { Close(true); });
    else if (!first_path_.empty() && !session_.dialogs().any()) open_vault(std::exchange(first_path_, {}));
}

void MainFrame::open_first(const wxString &path) {
    if (session_.dialogs().any()) first_path_ = path;
    else open_vault(path);
}

void MainFrame::watch() {
    const bool gone = vault_ && !vault_->in_place();
    // A dialog or the Notepad may hold text that is nowhere else. So the vault
    // waits until the user has closed the one and emptied the other. Nothing is
    // written meanwhile, and saving says why.
    if (gone && !session_.dialogs().any() && !(notepad_->unsaved() && told_gone_))
        session_.dialogs().close_then([this, when = session_.generation()] {
            if (when != session_.generation() || IsBeingDeleted()) return;
            told_gone_ = notepad_->unsaved();
            if (told_gone_) {
                say(this, tr("The vault file is unavailable. Its volume may have been unmounted. The vault is still open because Notepad has unsaved text. Copy the text to a safe place, then close the vault."), wxICON_WARNING);
                return;
            }
            close_vault();
            say(this, tr("The vault closed because its file is unavailable. The volume may have been unmounted."), wxICON_WARNING);
        });
    if (!gone) told_gone_ = false;
    wxString where = locked_path_.empty() ? tr("No vault is open") : U("🔒 ") + tr("The vault is locked.");
    if (vault_) {
        const Place safety = place_.place();
        const wxString light = safety == Place::Encrypted ? U("🟢 ") : safety == Place::Plain ? U("🔴 ") : U("🟡 ");
        const wxString name = wxFileName(U(vault_->path())).GetFullName() + U(" · ");
        if (vault_->encrypted()) where = U("🟢 ") + name + tr("encrypted vault");     // wherever the file is
        else where = light + name + tr("unencrypted vault") + U(" · ") + describe(place_);
        if (vault_->read_only()) where += U(" · ") + tr("read-only");
        if (gone) where = U("🔴 ") + name + tr("vault file unavailable");
    }
    auto nics = online_interfaces();
    wxString names;
    for (auto &n : nics) {
        if (!names.empty()) names += " ";
        names += U(n);
    }
    wxString net = nics.empty() ? U("🟢 ") + tr("No active network interfaces") : U(vault_ && !vault_->encrypted() ? "🔴 " : "🟡 ") + wxString::Format(tr("Active network interfaces: %s"), names);
    if (!sandboxed_) net += U(" · ⚠️ ") + tr("Network access could not be blocked");
    const wxString count = vault_ ? wxString::Format(trn("%zu item", "%zu items", tree_->size()), tree_->size()) : wxString();
    int field = 0;
    for (const wxString &now : {where, net, count}) {
        if (GetStatusBar()->GetStatusText(field) != now) SetStatusText(now, field);
        ++field;
    }
}

// ---- nodes ----

void MainFrame::add_node(Id parent, Kind kind) {
    EditDialog d(this, *vault_, icons_, kRoot, parent, kind);
    if (d.ShowModal() != wxID_OK) return;
    selected_ = d.result();
    clear_search();
    refresh_all();
}

void MainFrame::add_files(Id parent) {
    FileDialog d(this, tr("Choose files to store in the vault"), "", "", tr("All files|*"), wxFD_OPEN | wxFD_FILE_MUST_EXIST | wxFD_MULTIPLE);
    if (d.ShowModal() != wxID_OK) return;
    wxArrayString paths;
    d.GetPaths(paths);
    store_files(paths, parent);
}

void MainFrame::store_files(const wxArrayString &paths, Id parent) {
    int stored = 0;
    attempt(this, [&] {
        const wxBusyCursor busy;
        for (auto &p : paths) {
            Secret data;
            if (!read_file(this, p, data)) continue;
            Fields f;
            f.name = S(wxFileName(p).GetFullName());
            if (f.name.size() > kMaxNameBytes) f.name = S(wxFileName(p).GetFullName().Left(60));
            vault_->add(parent, f, Kind::File, data.view());
            ++stored;
        }
    });
    if (!stored) return;
    clear_search();
    selected_ = parent;
    refresh_all();
    if (parent != kRoot) tree_->expand(parent);
}

void MainFrame::dropped(const wxArrayString &paths, Id onto) {
    if (paths.empty()) return;
    if (paths.size() == 1 && paths[0].Lower().EndsWith(".npw")) {
        if (!vault_) { open_vault(paths[0]); return; }
    }
    if (!vault_) { say(this, tr("Open a vault before adding files.")); return; }
    if (vault_->read_only()) { say(this, tr("This vault is read-only. You can’t add files.")); return; }
    const wxString into = onto != kRoot ? wxString::Format(tr("“%s”"), U(vault_->get(onto).name)) : tr("the top level");
    const wxString what = paths.size() == 1 ? wxFileName(paths[0]).GetFullName() : wxString::Format(trn("%zu file", "%zu files", paths.size()), paths.size());
    if (ask(this, wxString::Format(tr("Store %s in %s?\n\nOriginal files will stay where they are."), what, into), tr("Store")))
        store_files(paths, onto);
}

void MainFrame::edit() {
    if (selected_ == kRoot) return;
    EditDialog d(this, *vault_, icons_, selected_, kRoot, Kind::None);
    d.ShowModal();
    refresh_all();                     // the history page may have changed things even on cancel
}

void MainFrame::shift(int by) {
    vault_->shift(selected_, by);
    refresh_all();
}

void MainFrame::move(Id id, Id to) {
    vault_->move(id, to);
    selected_ = id;
    refresh_all();
}

void MainFrame::remove_selected() {
    if (selected_ == kRoot) return;
    const Node n = vault_->get(selected_);
    const auto below = static_cast<std::size_t>(vault_->subtree_count(selected_) - 1);
    const wxString q = below ? wxString::Format(trn("Delete “%s” and the %zu item below it?", "Delete “%s” and the %zu items below it?", below), U(n.name), below)
                             : wxString::Format(tr("Delete “%s”?"), U(n.name));
    const wxString warn = below ? tr("This also deletes all history for these items. You can’t undo this.")
                                : tr("This also deletes its history. You can’t undo this.");
    if (!ask(this, q + "\n\n" + warn, tr("Delete"), true)) return;
    vault_->remove(n.id);                // the one that the question was about
    selected_ = n.parent;
    refresh_all();
}

void MainFrame::add_menu(wxButton *under) {
    wxMenu m;
    for (const int id : {ID_AddFolder, ID_AddPassword, ID_AddOtp, ID_AddMemo, ID_AddFile}) m.Append(id, GetMenuBar()->FindItem(id)->GetItemLabelText());
    m.AppendSeparator();
    for (const int id : {ID_NewKey, ID_ImportKey, ID_AddRecipient}) m.Append(id, GetMenuBar()->FindItem(id)->GetItemLabelText());
    under->PopupMenu(&m, 0, under->GetSize().y);
}

// ---- what is visible ----

void MainFrame::open(Id id) {
    clear_search();
    at_notepad_ = false;
    selected_ = id;
    tree_->select(id);
    show_page();
}

void MainFrame::find(const Search &what) {
    clear_search();
    at_notepad_ = false;
    search_ = what;
    show_page();
}

void MainFrame::open_notepad() {
    if (!vault_) return;
    clear_search();
    at_notepad_ = true;
    selected_ = kRoot;                   // "Delete" must not mean a node that nobody sees any more
    tree_->select(kRoot);
    show_page();
}

bool MainFrame::may_drop_note() {
    if (!notepad_->unsaved()) return true;
    return ask(this, tr("Continuing will discard unsaved text in Notepad. To keep it, cancel and copy the text to a safe place first."), tr("Discard unsaved text"), true);
}

void MainFrame::clear_search() {
    search_ = {};
    all_keys_ = false;
    search_box_->ChangeValue("");
    search_wait_.Stop();
}

void MainFrame::refresh_all() {
    if (search_box_) search_box_->Enable(vault_ != nullptr);
    tree_->fill(vault_.get());
    if (!tree_->contains(selected_)) selected_ = kRoot;
    if (vault_ && selected_ != kRoot && search_.empty()) tree_->select(selected_);
    show_page();
    watch();
    SetTitle(vault_ ? wxFileName(U(vault_->path())).GetFullName() + U(" — notpwdmgr") : wxString("notpwdmgr"));
}

void MainFrame::turn_to(Page &next) {
    if (&next == page_) return;
    page_->leave();
    split_->ReplaceWindow(page_, &next);
    page_->Hide();
    next.Show();
    renew_tab_order(&next);
    page_ = &next;
}

void MainFrame::show_page() {
    // The Notepad moves its text in and out, which a frozen field cannot do.
    std::optional<wxWindowUpdateLocker> still;
    if (!at_notepad_ && page_ != notepad_) still.emplace(split_);
    if (!vault_ && !locked_path_.empty()) { turn_to(*locked_); locked_->show(locked_path_, lost_); }
    else if (!vault_) { turn_to(*welcome_); welcome_->show(); }
    else if (at_notepad_) { turn_to(*notepad_); notepad_->show(*vault_); }
    else if (!search_.empty()) { turn_to(*results_); results_->show(*vault_, search_); }
    else if (all_keys_) { turn_to(*keys_); keys_->show(*vault_); }
    else { turn_to(*node_); node_->show(*vault_, selected_); }
}

} // namespace npw
