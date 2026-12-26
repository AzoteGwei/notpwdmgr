// SPDX-License-Identifier: BSD-3-Clause
#include "guard.hpp"
#include "main_frame.hpp"

#include <map>
#include <set>
#include <utility>

#include <wx/dnd.h>
#include <wx/filedlg.h>
#include <wx/filename.h>
#include <wx/scrolwin.h>
#include <wx/splitter.h>
#include <wx/srchctrl.h>
#include <wx/treectrl.h>
#include <wx/wrapsizer.h>

namespace npw {

namespace {
struct NodeRef : wxTreeItemData {
    explicit NodeRef(Id i) : id(i) {}
    const Id id;
};
} // namespace

namespace {

constexpr int kExpiringSoonMonths = 3;
constexpr std::string_view kDots = "••••••••••••";        // a hidden password, whatever its length

struct Drop : wxFileDropTarget {
    explicit Drop(std::function<void(const wxArrayString &, wxPoint)> f) : take(std::move(f)) {}
    bool OnDropFiles(wxCoord x, wxCoord y, const wxArrayString &files) override {
        // Leave the drop handler before opening any window.
        wxTheApp->CallAfter([f = take, files, at = wxPoint(x, y)] { f(files, at); });
        return true;
    }
    std::function<void(const wxArrayString &, wxPoint)> take;
};

void clickable(wxWindow *w, std::function<void()> f) {
    w->SetCursor(wxCURSOR_HAND);
    w->Bind(wxEVT_LEFT_UP, [f = std::move(f)](wxMouseEvent &) { wxTheApp->CallAfter(f); });
}

// How many bytes the first `most` characters of UTF-8 text take.
std::size_t bytes_of(std::string_view s, std::size_t most) {
    std::size_t at = 0;
    for (; at < s.size(); ++at)
        if ((static_cast<unsigned char>(s[at]) & 0xc0) != 0x80 && most-- == 0) break;
    return at;
}

// Keeps a memo card readable: a few lines, none of them endless.
Secret excerpt(std::string_view text) {
    Secret out;
    for (int lines = 0; !text.empty(); ++lines) {
        if (lines) out.push_back('\n');
        if (lines == 6) { out.append("…"); break; }
        const std::string_view line = text.substr(0, text.find('\n'));
        text.remove_prefix(std::min(line.size() + 1, text.size()));
        const std::size_t shown = bytes_of(line, 160);
        out.append(line.substr(0, shown));
        if (shown < line.size()) out.append("…");
    }
    return out;
}

} // namespace

enum {
    ID_NewVault = wxID_HIGHEST + 1, ID_CloseVault, ID_Check, ID_AddFolder, ID_AddPassword, ID_AddMemo, ID_AddFile,
    ID_AddTop, ID_Edit, ID_Up, ID_Down, ID_Delete, ID_ToTop, ID_Expand, ID_Collapse, ID_Find,
    ID_Twemoji, ID_Lucide, ID_System      // same order as IconStyle
};

MainFrame::MainFrame(bool sandboxed) : wxFrame(nullptr, wxID_ANY, "notpwdmgr"), sandboxed_(sandboxed), icons_(nullptr) {
    build_menu();

    auto *bar = CreateToolBar(wxTB_HORIZONTAL | wxTB_FLAT);
    const wxSize pic = FromDIP(wxSize(22, 22));
    bar->SetToolBitmapSize(pic);
    auto tool = [&](int id, const char *emoji, const char *tip) {
        bar->AddTool(id, U(tip), icons_.emoji(this, emoji, pic.x), U(tip));
        tools_.emplace_back(id, emoji);
    };
    tool(wxID_OPEN, "📂", "打開庫");
    bar->AddSeparator();
    tool(ID_AddFolder, "📁", "加文件夾");
    tool(ID_AddPassword, "🔒", "加口令");
    tool(ID_AddMemo, "📝", "加備忘");
    tool(ID_AddFile, "📎", "加附件");
    bar->AddSeparator();
    tool(ID_Edit, "✏️", "編輯節點");
    tool(ID_Delete, "🗑️", "刪除節點");
    bar->AddSeparator();
    search_ = new wxSearchCtrl(bar, wxID_ANY, "", wxDefaultPosition, FromDIP(wxSize(420, -1)));
    search_->SetDescriptiveText(U("搜尋名稱、描述、標籤（Ctrl+F）"));
    search_->ShowCancelButton(true);
    bar->AddControl(search_);
    bar->Realize();
    search_->Bind(wxEVT_TEXT, [this](wxCommandEvent &) { search_wait_.StartOnce(180); });
    search_->Bind(wxEVT_SEARCH_CANCEL, [this](wxCommandEvent &) { search_->Clear(); });
    search_wait_.SetOwner(this);
    Bind(wxEVT_TIMER, [this](wxTimerEvent &) { tag_.clear(); expiring_ = false; show_page(); }, search_wait_.GetId());

    split_ = new wxSplitterWindow(this, wxID_ANY, wxDefaultPosition, wxDefaultSize, wxSP_LIVE_UPDATE | wxSP_THIN_SASH);
    auto *left = new wxPanel(split_);
    auto *ls = new wxBoxSizer(wxVERTICAL);
    tree_ = new wxTreeCtrl(left, wxID_ANY, wxDefaultPosition, wxDefaultSize,
                           wxTR_HIDE_ROOT | wxTR_HAS_BUTTONS | wxTR_TWIST_BUTTONS | wxTR_NO_LINES | wxTR_LINES_AT_ROOT |
                               wxTR_FULL_ROW_HIGHLIGHT | wxTR_SINGLE | wxBORDER_THEME);
    tree_->SetSpacing(FromDIP(12));
    tree_->SetIndent(FromDIP(9));
    ls->Add(tree_, 1, wxEXPAND);
    tags_ = new wxPanel(left);
    ls->Add(tags_, 0, wxEXPAND);
    left->SetSizer(ls);
    page_ = new wxScrolledWindow(split_, wxID_ANY, wxDefaultPosition, wxDefaultSize, wxVSCROLL);
    page_->SetScrollRate(0, FromDIP(12));
    split_->SplitVertically(left, page_, FromDIP(290));
    split_->SetMinimumPaneSize(FromDIP(180));

    CreateStatusBar(3);
    const int widths[] = {-4, -3, -1};
    SetStatusWidths(3, widths);

    bind_tree();
    page_->SetDropTarget(new Drop([this](const wxArrayString &f, wxPoint) { dropped(f, selected_); }));
    tree_->SetDropTarget(new Drop([this](const wxArrayString &f, wxPoint at) {
        int where = 0;
        dropped(f, id_of(tree_->HitTest(at, where)));
    }));
    page_->Bind(wxEVT_SIZE, [this](wxSizeEvent &e) { e.Skip(); wrap_page(); });

    watch_.SetOwner(this);
    Bind(wxEVT_TIMER, [this](wxTimerEvent &) { watch(); }, watch_.GetId());
    watch_.Start(2000);
    SetSize(FromDIP(wxSize(1180, 760)));
    SetMinSize(FromDIP(wxSize(720, 460)));
    Centre();
    refresh_all();
}

MainFrame::~MainFrame() = default;

void MainFrame::build_menu() {
    auto *file = new wxMenu, *node = new wxMenu, *view = new wxMenu, *help = new wxMenu;
    file->Append(ID_NewVault, U("新建庫…\tCtrl+N"));
    file->Append(wxID_OPEN, U("打開庫…\tCtrl+O"));
    file->Append(ID_CloseVault, U("關閉庫\tCtrl+W"));
    file->AppendSeparator();
    file->Append(ID_Check, U("檢查庫是否完好"));
    file->AppendSeparator();
    file->Append(wxID_EXIT, U("退出\tCtrl+Q"));
    node->Append(ID_AddFolder, U("加文件夾…\tCtrl+Shift+N"));
    node->Append(ID_AddPassword, U("加口令…\tCtrl+Shift+P"));
    node->Append(ID_AddMemo, U("加備忘…\tCtrl+Shift+M"));
    node->Append(ID_AddFile, U("加附件…\tCtrl+Shift+A"));
    node->Append(ID_AddTop, U("在最上層加節點…"));
    node->AppendSeparator();
    node->Append(ID_Edit, U("編輯…\tF2"));
    node->Append(ID_Up, U("上移\tAlt+Up"));
    node->Append(ID_Down, U("下移\tAlt+Down"));
    node->Append(ID_ToTop, U("移到最上層"));
    node->AppendSeparator();
    node->Append(ID_Delete, U("刪除…"));
    view->Append(ID_Find, U("搜尋\tCtrl+F"));
    view->Append(ID_Expand, U("全部展開"));
    view->Append(ID_Collapse, U("全部收起"));
    auto *icons = new wxMenu;
    icons->AppendRadioItem(ID_Twemoji, "Twemoji");
    icons->AppendRadioItem(ID_Lucide, "Lucide");
    icons->AppendRadioItem(ID_System, U("系統的 emoji 字體"));
    view->AppendSubMenu(icons, U("圖標樣式"));
    help->Append(wxID_ABOUT, U("關於"));
    auto *bar = new wxMenuBar;
    bar->Append(file, U("庫"));
    bar->Append(node, U("節點"));
    bar->Append(view, U("檢視"));
    bar->Append(help, U("說明"));
    SetMenuBar(bar);

    auto on = [this](int id, auto f) { Bind(wxEVT_MENU, [this, f](wxCommandEvent &) { attempt(f); }, id); };
    on(ID_NewVault, [this] { new_vault(); });
    on(wxID_OPEN, [this] {
        FileDialog d(this, U("打開庫"), "", "", U("notpwdmgr 庫 (*.npw)|*.npw|所有文件|*"), wxFD_OPEN | wxFD_FILE_MUST_EXIST);
        if (d.ShowModal() == wxID_OK) open_vault(d.GetPath());
    });
    on(ID_CloseVault, [this] { close_vault(); });
    on(ID_Check, [this] {
        wxBusyCursor busy;
        std::string bad = vault_->check();
        say(this, bad.empty() ? U("庫是完好的，每一份內容都讀得出來。") : U("發現問題：\n") + U(bad),
            bad.empty() ? wxICON_INFORMATION : wxICON_ERROR);
    });
    on(wxID_EXIT, [this] { Close(); });
    on(ID_AddFolder, [this] { add_node(selected_, Kind::None); });
    on(ID_AddPassword, [this] { add_node(selected_, Kind::Password); });
    on(ID_AddMemo, [this] { add_node(selected_, Kind::Memo); });
    on(ID_AddFile, [this] { add_files(selected_); });
    on(ID_AddTop, [this] { add_node(kRoot, Kind::None); });
    on(ID_Edit, [this] { edit(selected_); });
    on(ID_Up, [this] { vault_->shift(selected_, -1); refresh_all(); });
    on(ID_Down, [this] { vault_->shift(selected_, 1); refresh_all(); });
    on(ID_ToTop, [this] { vault_->move(selected_, kRoot); refresh_all(); });
    on(ID_Delete, [this] { remove_selected(); });
    on(ID_Find, [this] { search_->SetFocus(); });
    on(ID_Expand, [this] { tree_->ExpandAll(); });
    on(ID_Collapse, [this] { tree_->CollapseAll(); });
    for (int id : {ID_Twemoji, ID_Lucide, ID_System})
        on(id, [this, id] {
            use_icons(static_cast<IconStyle>(id - ID_Twemoji));
            refresh_all();
            if (vault_ && !vault_->read_only()) vault_->set_setting("icons", std::to_string(id - ID_Twemoji));
        });
    on(wxID_ABOUT, [this] {
        say(this, U("notpwdmgr " NPW_VERSION "\n\n一個從不聯網的「密碼」管理器。\n\n"
                       "BSD-3-Clause。使用 wxWidgets、SQLite、zlib 和 " NPW_ALLOCATOR "。\n"
                       "圖標：Twemoji（CC-BY 4.0，Twitter 與貢獻者）、Lucide（ISC）。字體：Noto（OFL 1.1）。\n"
                       "許可證全文附在 AppImage 裏的 usr/share/licenses。"));
    });
    Bind(wxEVT_UPDATE_UI, [this](wxUpdateUIEvent &e) {
        const int id = e.GetId();
        const bool open = vault_ != nullptr, edit = open && !vault_->read_only();
        if (id == ID_CloseVault || id == ID_Check || id == ID_Find || id == ID_Expand || id == ID_Collapse) e.Enable(open);
        if (id >= ID_AddFolder && id <= ID_AddTop) e.Enable(edit);
        if (id == ID_Edit) e.Enable(open && selected_);
        if (id >= ID_Up && id <= ID_ToTop) e.Enable(edit && selected_);
    });
}

Id MainFrame::id_of(const wxTreeItemId &item) const {
    if (!item.IsOk() || item == tree_->GetRootItem()) return kRoot;
    auto *ref = static_cast<NodeRef *>(tree_->GetItemData(item));
    return ref ? ref->id : kRoot;
}

void MainFrame::bind_tree() {
    tree_->Bind(wxEVT_TREE_SEL_CHANGED, [this](wxTreeEvent &e) {
        if (filling_ || !e.GetItem().IsOk()) return;
        selected_ = id_of(e.GetItem());
        clear_search();
        show_page();
    });
    tree_->Bind(wxEVT_TREE_ITEM_ACTIVATED, [this](wxTreeEvent &) { CallAfter([this] { attempt([this] { edit(selected_); }); }); });
    tree_->Bind(wxEVT_KEY_DOWN, [this](wxKeyEvent &e) {
        if (e.GetKeyCode() == WXK_DELETE && selected_ && vault_ && !vault_->read_only()) CallAfter([this] { attempt([this] { remove_selected(); }); });
        // Without this the tree takes Alt+arrow as plain arrow and only moves the selection.
        else if (e.AltDown() && (e.GetKeyCode() == WXK_UP || e.GetKeyCode() == WXK_DOWN) && selected_ && vault_ && !vault_->read_only())
            CallAfter([this, by = e.GetKeyCode() == WXK_UP ? -1 : 1] { attempt([&] { vault_->shift(selected_, by); refresh_all(); }); });
        else e.Skip();
    });
    tree_->Bind(wxEVT_TREE_ITEM_MENU, [this](wxTreeEvent &e) {
        if (!vault_ || !e.GetItem().IsOk()) return;
        select(id_of(e.GetItem()));
        wxMenu m;
        for (int id : {ID_AddFolder, ID_AddPassword, ID_AddMemo, ID_AddFile}) m.Append(id, GetMenuBar()->FindItem(id)->GetItemLabel());
        m.AppendSeparator();
        for (int id : {ID_Edit, ID_Up, ID_Down, ID_ToTop, ID_Delete}) m.Append(id, GetMenuBar()->FindItem(id)->GetItemLabel());
        tree_->PopupMenu(&m);
    });
    // Dragging a node stays inside this window: nothing goes through the
    // desktop's drag and drop, so no other program can see it.
    tree_->Bind(wxEVT_TREE_BEGIN_DRAG, [this](wxTreeEvent &e) {
        dragged_ = id_of(e.GetItem());
        if (vault_ && !vault_->read_only() && dragged_) e.Allow();
    });
    tree_->Bind(wxEVT_TREE_END_DRAG, [this](wxTreeEvent &e) {
        const Id moving = std::exchange(dragged_, kRoot), to = id_of(e.GetItem());
        const bool outside = !e.GetItem().IsOk() && !tree_->GetClientRect().Contains(e.GetPoint());
        if (!moving || moving == to || outside) return;
        CallAfter([this, moving, to] {
            attempt([&] {
                vault_->move(moving, to);
                selected_ = moving;
                refresh_all();
            });
        });
    });
}

void MainFrame::use_icons(IconStyle style) {
    icons_.set_style(style);
    GetMenuBar()->Check(ID_Twemoji + static_cast<int>(style), true);
    const int size = FromDIP(22);
    for (auto &[id, emoji] : tools_) GetToolBar()->SetToolNormalBitmap(id, icons_.emoji(this, emoji, size));
}

// ---- vault ----

bool MainFrame::attempt(const std::function<void()> &f) {
    try { f(); return true; }
    catch (const std::exception &e) {
        say(this, U(e.what()), wxICON_ERROR);
        return false;
    }
}

bool MainFrame::accept_place(const wxString &path, bool creating) {
    wxString why;
    if (auto nics = online_interfaces(); !nics.empty()) {
        why = U("這台機器有網卡在線：");
        for (auto &n : nics) why += U(n) + " ";
        why += U("\n裸庫沒有加密，只該在斷網的機器上使用。");
    }
    if (creating) {
        Location l = locate(S(wxFileName(path).GetPath()));
        if (l.place == Place::Plain) why += (why.empty() ? "" : "\n\n") + U("這個文件夾") + U(l.text) + U("。裸庫要放進 VeraCrypt 或 LUKS 卷才安全。");
    }
    if (why.empty()) return true;
    return ask(this, why, U("只是試用，繼續"), true);
}

void MainFrame::new_vault() {
    FileDialog d(this, U("新建庫"), "", U("保險庫.npw"), U("notpwdmgr 庫 (*.npw)|*.npw"), wxFD_SAVE);
    if (d.ShowModal() != wxID_OK) return;
    wxString path = d.GetPath();
    if (!path.Lower().EndsWith(".npw")) path += ".npw";
    if (!accept_place(path, true)) return;
    use(Vault::create(S(path)));
}

void MainFrame::open_vault(const wxString &path) {
    attempt([&] {
        if (!wxFileExists(path)) throw Error("找不到 " + S(path));
        if (!accept_place(path, false)) return;
        use(Vault::open(S(path)));
    });
}

void MainFrame::use(std::unique_ptr<Vault> v) {
    vault_ = std::move(v);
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

void MainFrame::watch() {
    if (vault_ && !wxFileExists(U(vault_->path()))) {
        close_vault();
        say(this, U("庫文件不見了，可能是加密卷已經卸載。庫已關閉。"), wxICON_WARNING);
        return;
    }
    wxString where = U("沒有打開庫");
    if (vault_) {
        const char *light = place_.place == Place::Encrypted ? "🟢 " : place_.place == Place::Plain ? "🔴 " : "🟡 ";
        where = U(light) + wxFileName(U(vault_->path())).GetFullName() + U(" · ") + U(place_.text);
        if (vault_->read_only()) where += U(" · 只讀");
    }
    auto nics = online_interfaces();
    wxString net = nics.empty() ? U("🟢 沒有網卡在線") : U(vault_ ? "🔴 網卡在線：" : "🟡 網卡在線：");
    for (auto &n : nics) net += U(n) + " ";
    if (!sandboxed_) net += U("⚠️ 本程序的斷網限制沒有生效");
    wxString count = vault_ ? wxString::Format(U("%zu 個節點"), items_.size()) : wxString();
    const wxString now[] = {where, net, count};
    for (int i = 0; i < 3; ++i)
        if (GetStatusBar()->GetStatusText(i) != now[i]) SetStatusText(now[i], i);
}

// ---- nodes ----

void MainFrame::add_node(Id parent, Kind kind) {
    EditDialog d(this, *vault_, icons_, 0, parent, kind);
    if (d.ShowModal() != wxID_OK) return;
    selected_ = d.result();
    clear_search();
    refresh_all();
}

void MainFrame::add_files(Id parent) {
    FileDialog d(this, U("選擇要存進保險庫的文件"), "", "", "*", wxFD_OPEN | wxFD_FILE_MUST_EXIST | wxFD_MULTIPLE);
    if (d.ShowModal() != wxID_OK) return;
    wxArrayString paths;
    d.GetPaths(paths);
    store_files(paths, parent);
}

void MainFrame::store_files(const wxArrayString &paths, Id parent) {
    int stored = 0;
    attempt([&] {
        wxBusyCursor busy;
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
    if (parent) tree_->Expand(items_.at(parent));
}

void MainFrame::dropped(const wxArrayString &paths, Id onto) {
    if (paths.empty()) return;
    if (paths.size() == 1 && paths[0].Lower().EndsWith(".npw")) {
        if (!vault_) { open_vault(paths[0]); return; }
    }
    if (!vault_) { say(this, U("先打開一個庫，才能把文件存進去。")); return; }
    if (vault_->read_only()) { say(this, U("庫是只讀的，不能修改。")); return; }
    wxString into = onto ? U("「") + U(vault_->get(onto).name) + U("」") : U("最上層");
    wxString what = paths.size() == 1 ? wxFileName(paths[0]).GetFullName() : wxString::Format(U("%zu 個文件"), paths.size());
    if (ask(this, U("把 ") + what + U(" 存到") + into + U("？\n\n原文件不會被刪除。"), U("存進去")))
        store_files(paths, onto);
}

void MainFrame::edit(Id id) {
    if (!id) return;
    EditDialog d(this, *vault_, icons_, id, kRoot, Kind::None);
    d.ShowModal();
    refresh_all();                     // the history page may have changed things even on cancel
}

void MainFrame::remove_selected() {
    if (!selected_) return;
    Node n = vault_->get(selected_);
    const auto below = vault_->subtree_count(selected_) - 1;
    wxString q = U("刪除「") + U(n.name) + U("」") + (below ? wxString::Format(U("和它下面的 %lld 個節點"), static_cast<long long>(below)) : wxString()) +
                 U("？\n\n連同歷史一起刪掉，找不回來。");
    if (!ask(this, q, U("刪除"), true)) return;
    vault_->remove(selected_);
    selected_ = n.parent;
    refresh_all();
}

void MainFrame::select(Id id) {
    clear_search();
    selected_ = id;
    filling_ = true;
    if (auto it = items_.find(id); it != items_.end()) {
        tree_->SelectItem(it->second);
        tree_->EnsureVisible(it->second);
    } else tree_->UnselectAll();
    filling_ = false;
    show_page();
}

// ---- search ----

bool MainFrame::searching() const { return expiring_ || !tag_.empty() || !search_->IsEmpty(); }

void MainFrame::clear_search() {
    tag_.clear();
    expiring_ = false;
    search_->ChangeValue("");
    search_wait_.Stop();
}

// ---- drawing ----

void MainFrame::fill_tree() {
    std::set<Id> open;
    for (auto &[id, item] : items_) if (tree_->IsExpanded(item)) open.insert(id);
    tree_->DeleteAllItems();
    items_.clear();
    if (!vault_) return;

    std::map<Id, std::vector<Node>> kids;
    for (auto &n : vault_->all()) kids[n.parent].push_back(std::move(n));
    wxVector<wxBitmapBundle> pictures;
    std::map<std::string, int> known;
    auto picture = [&](const Node &n) {
        auto [it, fresh] = known.try_emplace(n.icon.empty() ? Icons::automatic(n.kind) : n.icon, static_cast<int>(pictures.size()));
        if (fresh) pictures.push_back(wxBitmapBundle(icons_.get(this, n, FromDIP(18))));
        return it->second;
    };
    std::function<void(wxTreeItemId, Id)> grow = [&](wxTreeItemId under, Id parent) {
        for (auto &n : kids[parent]) {
            wxTreeItemId item = tree_->AppendItem(under, U(n.name), picture(n), -1, new NodeRef(n.id));
            items_[n.id] = item;
            grow(item, n.id);
            if (open.count(n.id) && n.children) tree_->Expand(item);
        }
    };
    grow(tree_->AddRoot(""), kRoot);
    tree_->SetImages(pictures);
}

void MainFrame::refresh_all() {
    filling_ = true;
    tree_->Freeze();
    fill_tree();
    if (!items_.count(selected_)) selected_ = kRoot;
    tree_->Thaw();
    filling_ = false;
    fill_tags();
    if (vault_ && selected_ && !searching()) select(selected_);
    else show_page();
    watch();
    SetTitle(vault_ ? wxFileName(U(vault_->path())).GetFullName() + U(" — notpwdmgr") : wxString("notpwdmgr"));
}

wxWindow *MainFrame::chip(wxWindow *p, const wxString &text, std::function<void()> f) {
    auto *c = label(p, "  " + text + "  ");
    c->SetBackgroundColour(chip_colour());
    if (f) clickable(c, std::move(f));
    return c;
}

void MainFrame::fill_tags() {
    tags_->DestroyChildren();
    auto *v = new wxBoxSizer(wxVERTICAL);
    if (vault_) {
        auto all = vault_->all_tags();
        const bool soon = !vault_->expiring_by(S(today_plus(0, kExpiringSoonMonths))).empty();
        if (!all.empty() || soon) {
            v->Add(label(tags_, U("標籤"), 0, true), 0, wxLEFT | wxTOP, FromDIP(10));
            auto *w = new wxWrapSizer(wxHORIZONTAL, wxREMOVE_LEADING_SPACES);
            for (std::size_t i = 0; i < all.size() && i < 24; ++i)
                w->Add(chip(tags_, U(all[i]), [this, t = all[i]] { clear_search(); tag_ = t; show_page(); }), 0, wxRIGHT | wxBOTTOM, FromDIP(6));
            if (soon) w->Add(chip(tags_, U("⏰ 三個月內到期"), [this] { clear_search(); expiring_ = true; show_page(); }), 0, wxRIGHT | wxBOTTOM, FromDIP(6));
            v->Add(w, 0, wxEXPAND | wxALL, FromDIP(10));
        }
    }
    tags_->SetSizer(v, true);
    tags_->GetParent()->Layout();
}

void MainFrame::show_page() {
    page_->Freeze();
    page_->DestroyChildren();
    wrapped_.clear();
    secrets_.clear();
    auto *s = new wxBoxSizer(wxVERTICAL);
    try {
        if (!vault_) page_welcome(s);
        else if (searching()) page_results(s);
        else page_node(s);
    } catch (const std::exception &e) {
        s->Add(label(page_, U(e.what())), 0, wxALL, FromDIP(20));
    }
    page_->SetSizer(s, true);
    page_->Scroll(0, 0);
    wrap_page();
    page_->Thaw();
}

void MainFrame::wrap_page() {
    const int room = page_->GetClientSize().x;
    if (room > FromDIP(200))
        for (auto &[text, margin] : wrapped_) {
            text.first->SetLabelText(text.second);
            text.first->Wrap(std::max(FromDIP(160), room - margin));
        }
    for (auto &[text, margin] : secrets_) wrap_secret(text, std::max(FromDIP(160), room - margin));
    page_->FitInside();
    page_->Layout();
}

void MainFrame::page_welcome(wxSizer *s) {
    s->AddStretchSpacer(1);
    auto *pic = new wxStaticBitmap(page_, wxID_ANY, icons_.emoji(this, "🗄️", FromDIP(96)));
    s->Add(pic, 0, wxALIGN_CENTER_HORIZONTAL);
    s->Add(label(page_, "notpwdmgr", 10, true), 0, wxALIGN_CENTER_HORIZONTAL | wxTOP, FromDIP(12));
    s->Add(label(page_, U("保險箱別人已經造好了，這是裏面那個抽屜。"), 0, false, true), 0, wxALIGN_CENTER_HORIZONTAL | wxTOP, FromDIP(6));
    auto *h = new wxBoxSizer(wxHORIZONTAL);
    auto *a = button(page_, U("新建庫…")), *b = button(page_, U("打開庫…"));
    a->Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { wxPostEvent(this, wxCommandEvent(wxEVT_MENU, ID_NewVault)); });
    b->Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { wxPostEvent(this, wxCommandEvent(wxEVT_MENU, wxID_OPEN)); });
    h->Add(a, 0, wxRIGHT, FromDIP(10));
    h->Add(b);
    s->Add(h, 0, wxALIGN_CENTER_HORIZONTAL | wxTOP, FromDIP(22));
    s->Add(label(page_, U("也可以把 .npw 文件拖進來"), -1, false, true), 0, wxALIGN_CENTER_HORIZONTAL | wxTOP, FromDIP(14));
    s->AddStretchSpacer(2);
}

wxSizer *MainFrame::path_line(wxWindow *p, const std::vector<Node> &way, bool with_last) {
    auto *h = new wxWrapSizer(wxHORIZONTAL);
    auto add = [&](const wxString &t, Id id) {
        auto *l = label(p, t, -1, false, true);
        clickable(l, [this, id] { select(id); });
        h->Add(l);
    };
    add(U("保險庫"), kRoot);
    for (std::size_t i = 0; i < way.size() - (with_last ? 0 : 1); ++i) {
        h->Add(label(p, U("  ›  "), -1, false, true));
        add(U(way[i].name), way[i].id);
    }
    return h;
}

void MainFrame::page_node(wxSizer *s) {
    const int m = FromDIP(18);
    std::vector<Node> kids = vault_->children(selected_);
    if (selected_) {
        auto way = vault_->path_to(selected_);
        const Node &n = way.back();
        s->Add(path_line(page_, way, false), 0, wxEXPAND | wxLEFT | wxRIGHT | wxTOP, m);
        auto *h = new wxBoxSizer(wxHORIZONTAL);
        h->Add(new wxStaticBitmap(page_, wxID_ANY, icons_.get(this, n, FromDIP(48))), 0, wxRIGHT | wxALIGN_CENTER_VERTICAL, FromDIP(14));
        auto *v = new wxBoxSizer(wxVERTICAL);
        auto *title = label(page_, U(n.name), 7, true);
        v->Add(title);
        wrapped_.push_back({{title, U(n.name)}, FromDIP(330)});
        auto *t = new wxWrapSizer(wxHORIZONTAL, wxREMOVE_LEADING_SPACES);
        for (auto &g : vault_->tags(n.id)) t->Add(chip(page_, U(g), [this, g] { clear_search(); tag_ = g; show_page(); }), 0, wxRIGHT, FromDIP(6));
        if (!n.expires.empty()) {
            auto *x = label(page_, U(expired(n.expires) ? "⏰ 已於 " : "⏰ ") + U(n.expires) + U(expired(n.expires) ? " 到期" : " 到期"));
            if (expired(n.expires)) x->SetForegroundColour(wxColour(200, 40, 40));
            t->Add(x);
        }
        v->Add(t, 0, wxTOP, FromDIP(4));
        h->Add(v, 1, wxALIGN_CENTER_VERTICAL);
        auto *e = button(page_, U("編輯…")), *a = button(page_, U("加子節點 ▾"));
        e->Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { CallAfter([this] { attempt([this] { edit(selected_); }); }); });
        a->Bind(wxEVT_BUTTON, [this, a](wxCommandEvent &) { add_menu(a); });
        a->Enable(!vault_->read_only());
        h->Add(e, 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, FromDIP(8));
        h->Add(a, 0, wxALIGN_CENTER_VERTICAL);
        s->Add(h, 0, wxEXPAND | wxALL, m);
        if (!n.descr.empty()) {
            auto *d = label(page_, U(n.descr));
            wrapped_.push_back({{d, U(n.descr)}, 2 * m + FromDIP(8)});
            s->Add(d, 0, wxLEFT | wxRIGHT | wxBOTTOM, m);
        }
        if (n.kind != Kind::None) s->Add(card(n, true, false), 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, FromDIP(12));
        if (kids.empty() && n.kind == Kind::None)
            s->Add(label(page_, U("這裏還是空的。用「加子節點」，或直接把文件拖進來。"), 0, false, true), 0, wxLEFT, m);
    } else {
        auto *h = new wxBoxSizer(wxHORIZONTAL);
        h->Add(label(page_, U("保險庫"), 7, true), 1, wxALIGN_CENTER_VERTICAL);
        auto *a = button(page_, U("加節點 ▾"));
        a->Enable(!vault_->read_only());
        a->Bind(wxEVT_BUTTON, [this, a](wxCommandEvent &) { add_menu(a); });
        h->Add(a, 0, wxALIGN_CENTER_VERTICAL);
        s->Add(h, 0, wxEXPAND | wxALL, m);
        if (kids.empty()) s->Add(label(page_, U("還沒有節點。先加一個，比如「PGP」或「帳號」。"), 0, false, true), 0, wxLEFT, m);
    }
    constexpr std::size_t kMost = 200;
    for (std::size_t i = 0; i < kids.size() && i < kMost; ++i)
        s->Add(card(kids[i], false, false), 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, FromDIP(12));
    if (kids.size() > kMost)
        s->Add(label(page_, wxString::Format(U("還有 %zu 個沒有鋪開，請在左邊的樹裏看。"), kids.size() - kMost), 0, false, true), 0, wxALL, m);
}

void MainFrame::page_results(wxSizer *s) {
    std::vector<Node> found;
    wxString title;
    if (expiring_) { found = vault_->expiring_by(S(today_plus(0, kExpiringSoonMonths))); title = U("三個月內到期"); }
    else if (!tag_.empty()) { found = vault_->with_tag(tag_); title = U("標籤「") + U(tag_) + U("」"); }
    else { found = vault_->search(S(search_->GetValue())); title = U("搜尋「") + search_->GetValue() + U("」"); }
    auto *h = new wxBoxSizer(wxHORIZONTAL);
    h->Add(label(page_, title + wxString::Format(U("：%zu 項"), found.size()), 4, true), 1, wxALIGN_CENTER_VERTICAL);
    auto *x = button(page_, U("清除"));
    x->Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { CallAfter([this] { select(selected_); }); });
    h->Add(x);
    s->Add(h, 0, wxEXPAND | wxALL, FromDIP(18));
    for (std::size_t i = 0; i < found.size() && i < 200; ++i)
        s->Add(card(found[i], false, true), 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, FromDIP(12));
}

void MainFrame::add_menu(wxButton *under) {
    wxMenu m;
    for (int id : {ID_AddFolder, ID_AddPassword, ID_AddMemo, ID_AddFile}) m.Append(id, GetMenuBar()->FindItem(id)->GetItemLabelText());
    under->PopupMenu(&m, 0, under->GetSize().y);
}

// One node as a card: `self` is the page's own content, `found` a search hit.
wxWindow *MainFrame::card(const Node &n, bool self, bool found) {
    auto *c = new wxPanel(page_, wxID_ANY, wxDefaultPosition, wxDefaultSize, wxBORDER_THEME);
    c->SetBackgroundColour(card_colour());
    auto *h = new wxBoxSizer(wxHORIZONTAL);
    auto *pic = new wxStaticBitmap(c, wxID_ANY, icons_.get(this, n, FromDIP(30)));
    h->Add(pic, 0, wxALL | wxALIGN_CENTER_VERTICAL, FromDIP(12));
    auto *v = new wxBoxSizer(wxVERTICAL);
    auto *name = label(c, self ? kind_name(n.kind) : U(n.name), 0, true);
    if (!self) { clickable(name, [this, id = n.id] { select(id); }); clickable(pic, [this, id = n.id] { select(id); }); }
    if (found) { auto way = vault_->path_to(n.id); if (way.size() > 1) v->Add(path_line(c, way, false), 0, wxBOTTOM, FromDIP(2)); }
    v->Add(name);
    const int side = FromDIP(360);

    std::vector<std::pair<wxString, std::function<void(wxButton *)>>> acts;
    auto copy = [this, id = n.id](wxButton *b) {
        if (copy_secret(vault_->content(id))) b->SetLabel(U("已複製"));
    };
    wxString foot;
    if (n.kind == Kind::Password) {
        auto *value = label(c, "", 1);
        set_secret(value, Secret(kDots));
        secrets_.push_back({value, side});
        v->Add(value, 0, wxTOP, FromDIP(4));
        acts.push_back({U("顯示"), [this, value, id = n.id](wxButton *b) {
            const bool hidden = b->GetLabel() == U("顯示");
            set_secret(value, hidden ? vault_->content(id) : Secret(kDots));
            b->SetLabel(U(hidden ? "隱藏" : "顯示"));
            wrap_page();
        }});
        acts.push_back({U("複製"), copy});
        foot = U("口令 · 改於 ") + nice_time(n.written).Left(10);
    } else if (n.kind == Kind::Memo) {
        Secret text = vault_->content(n.id);
        if (!self) text = excerpt(text.view());
        auto *value = label(c, "", 1);
        set_secret(value, text);
        secrets_.push_back({value, side});
        v->Add(value, 0, wxTOP, FromDIP(4));
        acts.push_back({U("複製"), copy});
        foot = U("備忘");
    } else if (n.kind == Kind::File) {
        v->Add(label(c, nice_size(n.size), 1), 0, wxTOP, FromDIP(4));
        acts.push_back({U("另存爲…"), [this, id = n.id](wxButton *) { save_file(this, U(vault_->get(id).name), vault_->content(id)); }});
        foot = U("附件");
    }
    if (!self && n.children) foot += (foot.empty() ? "" : U(" · ")) + wxString::Format(U("裏面有 %d 項"), n.children);
    if (!self && foot.empty()) foot = U("空文件夾");
    if (!self && !n.descr.empty()) {
        wxString d = U(std::string(excerpt(n.descr).view()));
        auto *t = label(c, d, 0, false, true);
        wrapped_.push_back({{t, d}, side});
        v->Add(t, 0, wxTOP, FromDIP(4));
    }
    if (!self && !n.expires.empty()) foot += (expired(n.expires) ? U(" · ⏰ 已於 ") : U(" · ⏰ ")) + U(n.expires) + U(" 到期");
    v->Add(label(c, foot, -1, false, true), 0, wxTOP, FromDIP(4));
    h->Add(v, 1, wxTOP | wxBOTTOM | wxALIGN_CENTER_VERTICAL, FromDIP(10));
    if (!self) acts.push_back({U("打開"), [this, id = n.id](wxButton *) { CallAfter([this, id] { select(id); }); }});
    for (auto &[text, f] : acts) {
        auto *b = button(c, text);
        b->Bind(wxEVT_BUTTON, [this, b, f](wxCommandEvent &) { attempt([&] { f(b); }); });
        h->Add(b, 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, FromDIP(8));
    }
    c->SetSizer(h);
    return c;
}

} // namespace npw
