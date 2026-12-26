// SPDX-License-Identifier: BSD-3-Clause
#include "main_frame.hpp"
#include "messages.hpp"
#include "vault_dialogs.hpp"

#include <array>
#include <cstdint>
#include <utility>
#include <wx/filedlg.h>
#include <wx/filename.h>
#include <wx/splitter.h>
#include <wx/srchctrl.h>
#include <wx/wupdlock.h>

namespace npw {

enum : std::uint16_t {
    ID_NewVault = wxID_HIGHEST + 1, ID_CloseVault, ID_Check, ID_AddFolder, ID_AddPassword, ID_AddMemo, ID_AddFile,
    ID_AddTop, ID_Edit, ID_Up, ID_Down, ID_Delete, ID_ToTop, ID_Expand, ID_Collapse, ID_Find,
    ID_Twemoji, ID_Lucide, ID_System,     // same order as IconStyle
    ID_Lock, ID_Passphrase, ID_SaveEncrypted, ID_SaveBare
};

MainFrame::MainFrame(bool sandboxed)
    : wxFrame(nullptr, wxID_ANY, "notpwdmgr"), sandboxed_(sandboxed), session_([this] { locked(); }), icons_(nullptr), links_(page_links()) {
    build_menu();
    build_tools();
    build_content();
    CreateStatusBar(3);
    const std::array widths{-4, -3, -1};
    SetStatusWidths(static_cast<int>(widths.size()), widths.data());

    watch_.SetOwner(this);
    Bind(wxEVT_TIMER, [this](wxTimerEvent &) { watch(); }, watch_.GetId());
    watch_.Start(2000);
    SetSize(FromDIP(wxSize(1180, 760)));
    SetMinSize(FromDIP(wxSize(720, 460)));
    Centre();
    refresh_all();
}

std::function<void()> MainFrame::later(std::function<void()> f) {
    return [this, f = std::move(f)] { CallAfter([this, f] { attempt(this, f); }); };
}

void MainFrame::build_tools() {
    auto *bar = CreateToolBar(wxTB_HORIZONTAL | wxTB_FLAT);
    const wxSize pic = FromDIP(wxSize(22, 22));
    bar->SetToolBitmapSize(pic);
    const auto tool = [&](int id, const char *emoji, const wxString &tip) {
        bar->AddTool(id, tip, icons_.emoji(this, emoji, pic.x), tip);
        tools_.emplace_back(id, emoji);
    };
    tool(wxID_OPEN, "📂", tr("打開庫"));
    bar->AddSeparator();
    tool(ID_AddFolder, "📁", tr("加文件夾"));
    tool(ID_AddPassword, "🔒", tr("加口令"));
    tool(ID_AddMemo, "📝", tr("加備忘"));
    tool(ID_AddFile, "📎", tr("加附件"));
    bar->AddSeparator();
    tool(ID_Edit, "✏️", tr("編輯節點"));
    tool(ID_Delete, "🗑️", tr("刪除節點"));
    bar->AddSeparator();
    search_box_ = new wxSearchCtrl(bar, wxID_ANY, "", wxDefaultPosition, FromDIP(wxSize(420, -1)));
    search_box_->SetDescriptiveText(tr("搜尋名稱、描述、標籤（Ctrl+F）"));
    search_box_->ShowCancelButton(true);
    bar->AddControl(search_box_);
    bar->Realize();
    search_box_->Bind(wxEVT_TEXT, [this](wxCommandEvent &) { search_wait_.StartOnce(180); });
    search_box_->Bind(wxEVT_SEARCH_CANCEL, [this](wxCommandEvent &) { search_box_->Clear(); });
    search_wait_.SetOwner(this);
    Bind(wxEVT_TIMER, [this](wxTimerEvent &) { search_ = {.text = S(search_box_->GetValue()), .tag = {}}; show_page(); }, search_wait_.GetId());
}

void MainFrame::build_content() {
    split_ = new wxSplitterWindow(this, wxID_ANY, wxDefaultPosition, wxDefaultSize, wxSP_LIVE_UPDATE | wxSP_THIN_SASH);
    tree_ = new TreePane(split_, icons_, tree_events());
    page_ = welcome_ = new WelcomePage(split_, links_, icons_);
    node_ = new NodePage(split_, links_, icons_);
    results_ = new ResultsPage(split_, links_, icons_);
    locked_ = new LockedPage(split_, links_, icons_, later([this] { open_vault(locked_path_); }), later([this] { close_vault(); }));
    for (Page *p : {static_cast<Page *>(node_), static_cast<Page *>(results_), static_cast<Page *>(locked_)}) p->Hide();
    split_->SplitVertically(tree_, page_, FromDIP(290));
    split_->SetMinimumPaneSize(FromDIP(180));
}

TreeEvents MainFrame::tree_events() {
    const auto guarded = [this](auto f) { return [this, f](auto... a) { attempt(this, [&] { f(a...); }); }; };
    return {
        .selected = [this](Id id) { selected_ = id; clear_search(); show_page(); },
        .menu = [this](Id id) {
            open(id);
            wxMenu m;
            const auto add = [&](std::initializer_list<int> ids) { for (const int i : ids) m.Append(i, GetMenuBar()->FindItem(i)->GetItemLabel()); };
            add({ID_AddFolder, ID_AddPassword, ID_AddMemo, ID_AddFile});
            m.AppendSeparator();
            add({ID_Edit, ID_Up, ID_Down, ID_ToTop, ID_Delete});
            tree_->PopupMenu(&m);
        },
        .activated = guarded([this] { edit(); }),
        .remove = guarded([this] { remove_selected(); }),
        .shift = guarded([this](int by) { shift(by); }),
        .move = guarded([this](Id id, Id to) { move(id, to); }),
        .files = guarded([this](const wxArrayString &f, Id onto) { dropped(f, onto); }),
        .tag = [this](const std::string &t) { find({.text = {}, .tag = t}); },
        .expiring = [this] { find({.text = {}, .tag = {}, .expiring = true}); },
    };
}

PageLinks MainFrame::page_links() {
    PageLinks to;
    to.open = [this](Id id) { later([this, id] { open(id); })(); };
    to.show_tag = [this](const std::string &t) { later([this, t] { find({.text = {}, .tag = t}); })(); };
    to.back = later([this] { open(selected_); });
    to.edit = later([this] { edit(); });
    to.new_vault = later([this] { new_vault(); });
    to.open_vault = later([this] { ask_open(); });
    to.add_menu = [this](wxButton *b) { add_menu(b); };
    to.files = [this](const wxArrayString &f) { later([this, f] { dropped(f, selected_); })(); };
    return to;
}

void MainFrame::build_menu() {
    auto *file = new wxMenu, *node = new wxMenu, *view = new wxMenu, *help = new wxMenu;
    file->Append(ID_NewVault, tr("新建庫…\tCtrl+N"));
    file->Append(wxID_OPEN, tr("打開庫…\tCtrl+O"));
    file->Append(ID_CloseVault, tr("關閉庫\tCtrl+W"));
    file->Append(ID_Lock, tr("Lock\tCtrl+L"));
    file->AppendSeparator();
    file->Append(ID_SaveEncrypted, tr("Save encrypted copy…"));
    file->Append(ID_SaveBare, tr("Save bare copy…"));
    file->Append(ID_Passphrase, tr("Change passphrase…"));
    file->AppendSeparator();
    file->Append(ID_Check, tr("檢查庫是否完好"));
    file->AppendSeparator();
    file->Append(wxID_EXIT, tr("退出\tCtrl+Q"));
    node->Append(ID_AddFolder, tr("加文件夾…\tCtrl+Shift+N"));
    node->Append(ID_AddPassword, tr("加口令…\tCtrl+Shift+P"));
    node->Append(ID_AddMemo, tr("加備忘…\tCtrl+Shift+M"));
    node->Append(ID_AddFile, tr("加附件…\tCtrl+Shift+A"));
    node->Append(ID_AddTop, tr("在最上層加節點…"));
    node->AppendSeparator();
    node->Append(ID_Edit, tr("編輯…\tF2"));
    node->Append(ID_Up, tr("上移\tAlt+Up"));
    node->Append(ID_Down, tr("下移\tAlt+Down"));
    node->Append(ID_ToTop, tr("移到最上層"));
    node->AppendSeparator();
    node->Append(ID_Delete, tr("刪除…"));
    view->Append(ID_Find, tr("搜尋\tCtrl+F"));
    view->Append(ID_Expand, tr("全部展開"));
    view->Append(ID_Collapse, tr("全部收起"));
    auto *icons = new wxMenu;
    icons->AppendRadioItem(ID_Twemoji, "Twemoji");
    icons->AppendRadioItem(ID_Lucide, "Lucide");
    icons->AppendRadioItem(ID_System, tr("系統的 emoji 字體"));
    view->AppendSubMenu(icons, tr("圖標樣式"));
    help->Append(wxID_ABOUT, tr("關於"));
    auto *bar = new wxMenuBar;
    bar->Append(file, tr("庫"));
    bar->Append(node, tr("節點"));
    bar->Append(view, tr("檢視"));
    bar->Append(help, tr("說明"));
    SetMenuBar(bar);

    auto on = [this](int id, auto f) { Bind(wxEVT_MENU, [this, f](wxCommandEvent &) { attempt(this, f); }, id); };
    on(ID_NewVault, [this] { new_vault(); });
    on(wxID_OPEN, [this] { ask_open(); });
    on(ID_CloseVault, [this] { close_vault(); });
    on(ID_Lock, [this] { session_.lock(); });
    on(ID_SaveEncrypted, [this] { if (auto v = save_encrypted_copy(this, *vault_, session_.dialogs())) use(std::move(v)); });
    on(ID_SaveBare, [this] { save_bare_copy(this, *vault_, session_.dialogs()); });
    on(ID_Passphrase, [this] { change_passphrase(this, *vault_, session_.dialogs()); });
    on(ID_Check, [this] {
        const wxBusyCursor busy;
        const std::optional<Error> bad = vault_->check();
        say(this, bad ? tr("發現問題：") + "\n" + explain(*bad) : tr("庫是完好的，每一份內容都讀得出來。"),
            bad ? wxICON_ERROR : wxICON_INFORMATION);
    });
    on(wxID_EXIT, [this] { Close(); });
    on(ID_AddFolder, [this] { add_node(selected_, Kind::None); });
    on(ID_AddPassword, [this] { add_node(selected_, Kind::Password); });
    on(ID_AddMemo, [this] { add_node(selected_, Kind::Memo); });
    on(ID_AddFile, [this] { add_files(selected_); });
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
    Bind(wxEVT_UPDATE_UI, [this](wxUpdateUIEvent &e) {
        const int id = e.GetId();
        const bool open = vault_ != nullptr, writable = open && !vault_->read_only();
        if (id == ID_CloseVault) e.Enable(open || !locked_path_.empty());
        if (id == ID_SaveEncrypted) e.Enable(open && !vault_->encrypted());
        if (id == ID_Lock || id == ID_SaveBare) e.Enable(open && vault_->encrypted());
        if (id == ID_Passphrase) e.Enable(writable && vault_->encrypted());
        if (id == ID_Check || id == ID_Find || id == ID_Expand || id == ID_Collapse) e.Enable(open);
        if (id >= ID_AddFolder && id <= ID_AddTop) e.Enable(writable);
        if (id == ID_Edit) e.Enable(open && selected_ != kRoot);
        if (id >= ID_Up && id <= ID_ToTop) e.Enable(writable && selected_ != kRoot);
    });
}

void MainFrame::use_icons(IconStyle style) {
    icons_.set_style(style);
    GetMenuBar()->Check(ID_Twemoji + static_cast<int>(style), true);
    const int size = FromDIP(22);
    for (auto &[id, emoji] : tools_) GetToolBar()->SetToolNormalBitmap(id, icons_.emoji(this, emoji, size));
}

// ---- vault ----

bool MainFrame::accept_place(const wxString &path, bool creating) {
    wxString why;
    if (auto nics = online_interfaces(); !nics.empty()) {
        wxString names;
        for (auto &n : nics) names += U(n) + " ";
        why = wxString::Format(tr("這台機器有網卡在線：%s\n裸庫沒有加密，只該在斷網的機器上使用。"), names);
    }
    if (creating) {
        if (locate(S(wxFileName(path).GetPath())).place() == Place::Plain)
            why += (why.empty() ? "" : "\n\n") + tr("這個文件夾在未加密的磁盤上。裸庫要放進 VeraCrypt 或 LUKS 卷才安全。");
    }
    if (why.empty()) return true;
    return ask(this, why, tr("只是試用，繼續"), true);
}

void MainFrame::new_vault() {
    const std::optional<bool> encrypted = ask_kind_of_vault(this);
    if (!encrypted) return;
    FileDialog d(this, tr("新建庫"), "", tr("保險庫.npw"), tr("notpwdmgr 庫 (*.npw)|*.npw"), wxFD_SAVE);
    if (d.ShowModal() != wxID_OK) return;
    wxString path = d.GetPath();
    if (!path.Lower().EndsWith(".npw")) path += ".npw";
    if (*encrypted) {
        if (auto v = create_encrypted(this, path)) use(std::move(v));
        return;
    }
    if (!accept_place(path, true)) return;
    use(Vault::create(S(path)));
}

void MainFrame::ask_open() {
    FileDialog d(this, tr("打開庫"), "", "", tr("notpwdmgr 庫 (*.npw)|*.npw|所有文件|*"), wxFD_OPEN | wxFD_FILE_MUST_EXIST);
    if (d.ShowModal() == wxID_OK) open_vault(d.GetPath());
}

void MainFrame::open_vault(const wxString &path) {
    attempt(this, [&] {
        if (!wxFileExists(path)) throw Complaint(wxString::Format(tr("找不到 %s"), path));
        if (may_be_encrypted(S(path))) {
            if (auto v = open_encrypted(this, path)) use(std::move(v));
            return;
        }
        if (!accept_place(path, false)) return;
        use(Vault::open(S(path)));
    });
}

void MainFrame::use(std::unique_ptr<Vault> v) {
    page_->leave();                      // it refers to the old one
    vault_ = std::move(v);
    locked_path_.clear();
    session_.guard(vault_ && vault_->encrypted());
    IconStyle style = icons_.style();
    if (const std::string s = vault_ ? vault_->setting("icons") : ""; s == "0" || s == "1" || s == "2")
        style = static_cast<IconStyle>(s[0] - '0');
    icons_ = Icons(vault_.get());
    use_icons(style);
    place_ = vault_ ? locate(vault_->path()) : Location{};
    selected_ = kRoot;
    clear_search();
    refresh_all();
    watch();
}

void MainFrame::close_vault() { use(nullptr); }

void MainFrame::locked() {
    const wxString path = U(vault_->path());
    close_vault();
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
    if (vault_ && !wxFileExists(U(vault_->path()))) {
        close_vault();
        say(this, tr("庫文件不見了，可能是加密卷已經卸載。庫已關閉。"), wxICON_WARNING);
        return;
    }
    wxString where = locked_path_.empty() ? tr("沒有打開庫") : U("🔒 ") + tr("The vault is locked.");
    if (vault_) {
        const Place safety = place_.place();
        const wxString light = safety == Place::Encrypted ? U("🟢 ") : safety == Place::Plain ? U("🔴 ") : U("🟡 ");
        const wxString name = wxFileName(U(vault_->path())).GetFullName() + U(" · ");
        if (vault_->encrypted()) where = U("🟢 ") + name + tr("encrypted vault");     // wherever the file is
        else where = light + name + tr("bare vault") + U(" · ") + describe(place_);
        if (vault_->read_only()) where += U(" · ") + tr("只讀");
    }
    auto nics = online_interfaces();
    wxString names;
    for (auto &n : nics) names += U(n) + " ";
    wxString net = nics.empty() ? U("🟢 ") + tr("沒有網卡在線") : U(vault_ && !vault_->encrypted() ? "🔴 " : "🟡 ") + wxString::Format(tr("網卡在線：%s"), names);
    if (!sandboxed_) net += U("⚠️ ") + tr("本程序的斷網限制沒有生效");
    const wxString count = vault_ ? wxString::Format(tr("%zu 個節點"), tree_->size()) : wxString();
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
    FileDialog d(this, tr("選擇要存進保險庫的文件"), "", "", "*", wxFD_OPEN | wxFD_FILE_MUST_EXIST | wxFD_MULTIPLE);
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
    if (!vault_) { say(this, tr("先打開一個庫，才能把文件存進去。")); return; }
    if (vault_->read_only()) { say(this, tr("庫是只讀的，不能修改。")); return; }
    const wxString into = onto != kRoot ? wxString::Format(tr("「%s」"), U(vault_->get(onto).name)) : tr("最上層");
    const wxString what = paths.size() == 1 ? wxFileName(paths[0]).GetFullName() : wxString::Format(tr("%zu 個文件"), paths.size());
    if (ask(this, wxString::Format(tr("把 %s 存到%s？\n\n原文件不會被刪除。"), what, into), tr("存進去")))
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
    const auto below = vault_->subtree_count(selected_) - 1;
    const wxString q = below ? wxString::Format(tr("刪除「%s」和它下面的 %lld 個節點？"), U(n.name), static_cast<long long>(below))
                             : wxString::Format(tr("刪除「%s」？"), U(n.name));
    if (!ask(this, q + "\n\n" + tr("連同歷史一起刪掉，找不回來。"), tr("刪除"), true)) return;
    vault_->remove(selected_);
    selected_ = n.parent;
    refresh_all();
}

void MainFrame::add_menu(wxButton *under) {
    wxMenu m;
    for (const int id : {ID_AddFolder, ID_AddPassword, ID_AddMemo, ID_AddFile}) m.Append(id, GetMenuBar()->FindItem(id)->GetItemLabelText());
    under->PopupMenu(&m, 0, under->GetSize().y);
}

// ---- what is visible ----

void MainFrame::open(Id id) {
    clear_search();
    selected_ = id;
    tree_->select(id);
    show_page();
}

void MainFrame::find(const Search &what) {
    clear_search();
    search_ = what;
    show_page();
}

void MainFrame::clear_search() {
    search_ = {};
    search_box_->ChangeValue("");
    search_wait_.Stop();
}

void MainFrame::refresh_all() {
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
    page_ = &next;
}

void MainFrame::show_page() {
    const wxWindowUpdateLocker still(split_);
    if (!vault_ && !locked_path_.empty()) { turn_to(*locked_); locked_->show(locked_path_, session_.dialogs().interrupted()); }
    else if (!vault_) { turn_to(*welcome_); welcome_->show(); }
    else if (!search_.empty()) { turn_to(*results_); results_->show(*vault_, search_); }
    else { turn_to(*node_); node_->show(*vault_, selected_); }
}

} // namespace npw
