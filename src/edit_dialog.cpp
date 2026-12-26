// SPDX-License-Identifier: BSD-3-Clause
#include "key_words.hpp"
#include "messages.hpp"
#include "ui.hpp"

#include <array>
#include <wx/filedlg.h>
#include <wx/filename.h>
#include <wx/listctrl.h>
#include <wx/scrolwin.h>
#include <wx/simplebook.h>
#include <wx/spinctrl.h>
#include <wx/wrapsizer.h>

namespace npw {
namespace {
constexpr std::array kKinds{Kind::None, Kind::Password, Kind::Memo, Kind::File, Kind::Age, Kind::Recipient, Kind::Otp, Kind::Pgp, Kind::Ssh};

enum Editor : std::uint8_t { NoEditor, PasswordEditor, TextEditor, FileEditor, KeyEditor };       // in the order of their pages
Editor editor_for(Kind k) {
    switch (k) {
    case Kind::None: break;
    case Kind::Password: return PasswordEditor;
    case Kind::File: return FileEditor;
    case Kind::Memo: case Kind::Otp: return TextEditor;
    // One wrong letter ends a key, and its text need not be on the screen.
    case Kind::Age: case Kind::Recipient: case Kind::Pgp: case Kind::Ssh: return KeyEditor;
    }
    return NoEditor;
}

constexpr std::array kEmoji{
    "📁", "📂", "🗂️", "🔑", "🗝️", "🔒", "🔐", "🛡️", "🪪", "📝", "📄", "📎", "📜", "🧾", "💾", "💿",
    "🖥️", "💻", "📱", "🌐", "☁️", "📡", "✉️", "💬", "👤", "👥", "🏠", "🏢", "🏦", "💳", "🪙", "🪟",
    "🐧", "🤖", "🍎", "🐙", "🎮", "🛒", "✈️", "🚗", "🔍", "⏱️", "⚙️", "🧰", "🧪", "📦", "🗄️", "⭐",
    "❤️", "❗", "❓", "✅", "🚫", "🔥", "❄️"};

wxTextCtrl *area(wxWindow *p, int height) {
    auto *t = new wxTextCtrl(p, wxID_ANY, "", wxDefaultPosition, wxSize(-1, p->FromDIP(height)), wxTE_MULTILINE);
    t->SetMargins(8, 6);
    return t;
}
} // namespace

EditDialog::EditDialog(wxWindow *parent, Vault &v, Icons &ic, Id id, Id parent_node, Kind preset)
    : wxDialog(parent, wxID_ANY, id ? tr("Edit node") : tr("New node"), wxDefaultPosition, wxDefaultSize,
               wxDEFAULT_DIALOG_STYLE | wxRESIZE_BORDER),
      vault_(v), icons_(ic), id_(id), parent_(parent_node) {
    if (id_) { node_ = v.get(id_); parent_ = node_.parent; }
    else node_.kind = preset;
    icon_ = node_.icon;

    auto *all = new wxBoxSizer(wxVERTICAL);
    wxString where = tr("Vault");
    for (auto &n : v.path_to(id_ ? id_ : parent_)) where += U("  ›  ") + U(n.name);
    if (!id_) where += U("  ›  ") + tr("New node");
    auto *head = label(this, where, 1, true);
    head->SetWindowStyle(wxST_ELLIPSIZE_MIDDLE);
    all->Add(head, 0, wxEXPAND | wxALL, FromDIP(14));

    auto *body = new wxBoxSizer(wxHORIZONTAL);
    auto *side = new wxPanel(this, wxID_ANY, wxDefaultPosition, wxDefaultSize, wxBORDER_THEME);
    side->SetBackgroundColour(card_colour());
    auto *ss = new wxBoxSizer(wxVERTICAL);
    const std::array titles{tr("Node"), tr("Icon"), tr("History"), tr("Properties")};
    constexpr std::array pics{"✏️", "🙂", "🕘", "ℹ️"};
    for (int i = 0; i < (id_ ? 4 : 2); ++i) {
        auto *c = new wxPanel(side);
        auto *cs = new wxBoxSizer(wxVERTICAL);
        auto *b = new wxStaticBitmap(c, wxID_ANY, icons_.emoji(this, pics[i], FromDIP(28)));
        auto *t = label(c, titles[i]);
        cs->Add(b, 0, wxALIGN_CENTER_HORIZONTAL | wxTOP, FromDIP(12));
        cs->Add(t, 0, wxALIGN_CENTER_HORIZONTAL | wxTOP | wxBOTTOM, FromDIP(6));
        c->SetSizer(cs);
        for (wxWindow *w : {static_cast<wxWindow *>(c), static_cast<wxWindow *>(b), static_cast<wxWindow *>(t)}) {
            w->Bind(wxEVT_LEFT_UP, [this, i](wxMouseEvent &) { select_page(i); });
            w->SetCursor(wxCURSOR_HAND);
        }
        ss->Add(c, 0, wxEXPAND);
        side_.push_back(c);
    }
    side->SetSizer(ss);
    side->SetMinSize(FromDIP(wxSize(92, -1)));
    body->Add(side, 0, wxEXPAND);
    book_ = new wxSimplebook(this);
    book_->AddPage(page_node(book_), "");
    book_->AddPage(page_icon(book_), "");
    if (id_) {
        book_->AddPage(page_history(book_), "");
        book_->AddPage(page_properties(book_), "");
    }
    body->Add(book_, 1, wxEXPAND);
    all->Add(body, 1, wxEXPAND | wxLEFT | wxRIGHT, FromDIP(14));

    auto *buttons = CreateButtonSizer(wxOK | wxCANCEL);
    all->Add(buttons, 0, wxEXPAND | wxALL, FromDIP(12));
    if (auto *ok = FindWindow(wxID_OK)) { ok->SetLabel(tr("OK")); ok->Enable(!vault_.read_only()); }
    if (auto *no = FindWindow(wxID_CANCEL)) no->SetLabel(tr("Cancel"));
    Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { if (save()) EndModal(wxID_OK); }, wxID_OK);

    SetSizer(all);
    SetSize(FromDIP(wxSize(880, 660)));
    SetMinSize(FromDIP(wxSize(640, 520)));
    CentreOnParent();
    select_page(0);
    load_content();
    name_->SetFocus();
    name_->SelectAll();
}

EditDialog::~EditDialog() {
    for (auto *field : {password_, password_open_, memo_}) clear_secret(field);
}

void EditDialog::select_page(int i) {
    book_->ChangeSelection(i);
    for (std::size_t k = 0; k < side_.size(); ++k) {
        side_[k]->SetBackgroundColour(static_cast<int>(k) == i ? chip_colour() : card_colour());
        side_[k]->Refresh();
    }
}

// ---- page 1: the node ----

wxWindow *EditDialog::page_node(wxWindow *book) {
    auto *p = new wxPanel(book);
    auto *g = new wxFlexGridSizer(2, FromDIP(10), FromDIP(12));
    g->AddGrowableCol(1);
    auto row = [&](const wxString &l, wxWindow *w) {
        g->Add(label(p, l), 0, wxALIGN_RIGHT | wxTOP, FromDIP(7));
        g->Add(w, 1, wxEXPAND);
    };
    row(tr("Name"), name_ = new wxTextCtrl(p, wxID_ANY, U(node_.name)));
    row(tr("Description"), descr_ = area(p, 80));
    descr_->ChangeValue(U(node_.descr));
    shown_name_ = S(name_->GetValue());
    shown_descr_ = S(descr_->GetValue());
    wxString tags;
    if (id_) for (auto &t : vault_.tags(id_)) tags += (tags.empty() ? "" : ", ") + U(t);
    row(tr("Tags"), tags_ = new wxTextCtrl(p, wxID_ANY, tags));
    shown_tags_ = S(tags_->GetValue());
    tags_->SetHint(tr("Separate them with commas"));

    auto *ex = new wxPanel(p);
    auto *es = new wxBoxSizer(wxHORIZONTAL);
    has_expiry_ = new wxCheckBox(ex, wxID_ANY, "");
    has_expiry_->SetValue(!node_.expires.empty());
    expires_ = new wxTextCtrl(ex, wxID_ANY, node_.expires.empty() ? today_plus(1) : U(node_.expires));
    expires_->Enable(!node_.expires.empty());
    auto *later = button(ex, tr("Choose ▾"));
    es->Add(has_expiry_, 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, FromDIP(6));
    es->Add(expires_, 1, wxALIGN_CENTER_VERTICAL);
    es->Add(later, 0, wxLEFT, FromDIP(8));
    ex->SetSizer(es);
    has_expiry_->Bind(wxEVT_CHECKBOX, [this](wxCommandEvent &e) { expires_->Enable(e.IsChecked()); });
    later->Bind(wxEVT_BUTTON, [this, later](wxCommandEvent &) {
        struct Choice { wxString text; int y, m; };
        const std::array choice{Choice{tr("In 3 months"), 0, 3}, Choice{tr("In 6 months"), 0, 6}, Choice{tr("In 1 year"), 1, 0},
                                Choice{tr("In 2 years"), 2, 0}, Choice{tr("In 5 years"), 5, 0}};
        wxMenu m;
        for (int i = 0; i < 5; ++i) m.Append(1000 + i, choice[i].text);
        const int got = later->GetPopupMenuSelectionFromUser(m, 0, later->GetSize().y);
        if (got < 1000) return;
        has_expiry_->SetValue(true);
        expires_->Enable();
        expires_->ChangeValue(today_plus(choice[got - 1000].y, choice[got - 1000].m));
    });
    row(tr("Expires"), ex);

    kind_ = new wxChoice(p, wxID_ANY);
    // A key has windows of its own that look whether it is one. Here it can only stay.
    for (const Kind k : kKinds) if (!holds_key(k) || k == node_.kind) kinds_.push_back(k);
    for (const Kind k : kinds_) kind_->Append(kind_name(k));
    g->Add(label(p, tr("Content")), 0, wxALIGN_RIGHT | wxTOP, FromDIP(7));
    g->Add(kind_);
    kind_->Bind(wxEVT_CHOICE, [this](wxCommandEvent &) {
        show_editor(chosen_kind());
        // Other content has no date of its own, so the user chooses it again.
        if (holds_key(chosen_kind())) load_key();
        else expires_->GetParent()->Enable();
    });

    g->AddSpacer(0);
    auto *content = new wxBoxSizer(wxVERTICAL);
    notice_ = label(p, "", 0, false, true);
    notice_->Hide();
    content->Add(notice_, 0, wxEXPAND | wxBOTTOM, FromDIP(8));
    editor_ = new wxSimplebook(p);
    content->Add(editor_, 1, wxEXPAND);
    editor_->AddPage(new wxPanel(editor_), "");
    {   // password
        auto *q = new wxPanel(editor_);
        auto *v = new wxBoxSizer(wxVERTICAL);
        password_ = new wxTextCtrl(q, wxID_ANY, "", wxDefaultPosition, wxDefaultSize, wxTE_PASSWORD);
        password_open_ = new wxTextCtrl(q, wxID_ANY, "");
        password_open_->Hide();
        for (wxTextCtrl *f : {password_, password_open_}) use_mono(f);
        v->Add(password_, 0, wxEXPAND);
        v->Add(password_open_, 0, wxEXPAND);
        auto *h = new wxBoxSizer(wxHORIZONTAL);
        auto *show = new wxCheckBox(q, wxID_ANY, tr("Show"));
        auto *len = new wxSpinCtrl(q, wxID_ANY, "24", wxDefaultPosition, wxDefaultSize, wxSP_ARROW_KEYS, 8, 128, 24);
        auto *sym = new wxCheckBox(q, wxID_ANY, tr("Symbols"));
        sym->SetValue(true);
        auto *gen = button(q, tr("Generate"));
        h->Add(show, 0, wxALIGN_CENTER_VERTICAL);
        h->AddStretchSpacer();
        h->Add(label(q, tr("Length")), 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, FromDIP(6));
        h->Add(len, 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, FromDIP(10));
        h->Add(sym, 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, FromDIP(10));
        h->Add(gen, 0, wxALIGN_CENTER_VERTICAL);
        v->Add(h, 0, wxEXPAND | wxTOP, FromDIP(8));
        q->SetSizer(v);
        auto reveal = [this, q](bool open) {
            wxTextCtrl *from = open ? password_ : password_open_, *to = open ? password_open_ : password_;
            if (!from->IsShown()) return;
            set_secret(to, get_secret(from));
            clear_secret(from);
            from->Hide();
            to->Show();
            q->Layout();
        };
        show->Bind(wxEVT_CHECKBOX, [reveal](wxCommandEvent &e) { reveal(e.IsChecked()); });
        gen->Bind(wxEVT_BUTTON, [this, len, sym, show, reveal](wxCommandEvent &) {
            show->SetValue(true);
            reveal(true);
            set_secret(password_open_, random_password(len->GetValue(), sym->GetValue()));
        });
        editor_->AddPage(q, "");
    }
    {   // memo
        auto *q = new wxPanel(editor_);
        auto *v = new wxBoxSizer(wxVERTICAL);
        v->Add(memo_ = area(q, 120), 1, wxEXPAND);
        use_mono(memo_);             // recovery codes are kept here
        q->SetSizer(v);
        editor_->AddPage(q, "");
    }
    {   // file
        auto *q = new wxPanel(editor_);
        auto *h = new wxBoxSizer(wxHORIZONTAL);
        auto *pick = button(q, tr("Choose file…"));
        file_info_ = label(q, tr("Nothing chosen yet"), 0, false, true);
        h->Add(pick, 0, wxALIGN_CENTER_VERTICAL);
        h->Add(file_info_, 1, wxALIGN_CENTER_VERTICAL | wxLEFT, FromDIP(12));
        auto *v = new wxBoxSizer(wxVERTICAL);
        v->Add(h, 0, wxEXPAND);
        q->SetSizer(v);
        pick->Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { choose_file(); });
        editor_->AddPage(q, "");
    }
    {   // key
        auto *q = new wxPanel(editor_);
        auto *v = new wxBoxSizer(wxVERTICAL);
        key_info_ = label(q, "", 0, false, true);
        v->Add(key_info_, 0, wxEXPAND);
        q->SetSizer(v);
        editor_->AddPage(q, "");
    }
    g->Add(content, 1, wxEXPAND);
    g->AddGrowableRow(5);
    auto *o = new wxBoxSizer(wxVERTICAL);
    o->Add(g, 1, wxEXPAND | wxLEFT | wxTOP, FromDIP(14));
    p->SetSizer(o);
    return p;
}

void EditDialog::show_editor(Kind k) {
    for (std::size_t i = 0; i < kinds_.size(); ++i) if (kinds_[i] == k) kind_->SetSelection(static_cast<int>(i));
    editor_->ChangeSelection(editor_for(k));
    if (icon_.empty()) mark_icon();
    show_notice();
}

void EditDialog::show_notice() {
    notice_->Show(untouchable_ && chosen_kind() == node_.kind);
    notice_->GetParent()->Layout();
}

// Where this kind is typed; null for the others.
wxTextCtrl *EditDialog::content_field(Kind k) const {
    if (editor_for(k) == TextEditor) return memo_;
    if (k == Kind::Password) return password_->IsShown() ? password_ : password_open_;
    return nullptr;
}

Kind EditDialog::chosen_kind() const { return kinds_[std::max(0, kind_->GetSelection())]; }

void EditDialog::load_content() {
    if (id_) node_ = vault_.get(id_);
    untouchable_ = false;
    show_editor(node_.kind);            // first: it moves the focus, and that selects the text in a field
    wxTextCtrl *field = content_field(node_.kind);
    if (id_ && field) {
        const auto refuse = [&](const wxString &why) {
            untouchable_ = true;
            clear_secret(field);
            notice_->SetLabelText(why + "\n" + tr("Leave the field below empty to keep it as it is. If you write something new, it moves to the history."));
            notice_->Wrap(FromDIP(620));
        };
        try {
            const Secret data = vault_.content(id_);
            set_secret(field, data);
            // Compared, because a field has limits of its own: a zero byte, a length.
            if (get_secret(field) != data) refuse(tr("The present content is not text, or it is too long to be shown here."));
        } catch (const Error &e) { refuse(explain(e)); }
        show_notice();
    }
    if (id_ && node_.kind == Kind::File) file_info_->SetLabel(wxString::Format(tr("%s stored now. A new file will replace it."), nice_size(node_.size)));
    file_loaded_ = false;
    if (holds_key(node_.kind)) load_key();
}

// The key itself is not shown. Its date belongs to it: only the key can change it.
void EditDialog::load_key() {
    wxString about = tr("The key stays as it is. To see, copy, extend or replace it, close this window and use the buttons on the page of the node.");
    bool dated = node_.kind == Kind::Pgp;
    try { dated = dated || pgp_armor(vault_.content(id_).view()) != PgpArmor::None; }
    catch (const Error &e) { about = explain(e); }
    if (dated) {
        about += "\n" + tr("The last day comes from the key, so it cannot be changed here.");
        expires_->GetParent()->Disable();
        has_expiry_->SetValue(!node_.expires.empty());
        expires_->ChangeValue(U(node_.expires));
    }
    key_info_->SetLabelText(about);
    key_info_->Wrap(FromDIP(560));
    key_info_->GetParent()->Layout();
}

void EditDialog::choose_file() {
    FileDialog d(this, tr("Choose files to store in the vault"), "", "", tr("All files|*"), wxFD_OPEN | wxFD_FILE_MUST_EXIST);
    if (d.ShowModal() != wxID_OK || !read_file(this, d.GetPath(), file_data_)) return;
    file_loaded_ = true;
    file_info_->SetLabelText(wxString::Format(tr("%s, %s"), d.GetFilename(), nice_size(static_cast<std::int64_t>(file_data_.size()))));
    if (name_->IsEmpty()) name_->ChangeValue(d.GetFilename());
}

// ---- page 2: the icon ----

wxWindow *EditDialog::page_icon(wxWindow *book) {
    auto *p = new wxPanel(book);
    auto *v = new wxBoxSizer(wxVERTICAL);
    auto *top = new wxBoxSizer(wxHORIZONTAL);
    icon_preview_ = new wxStaticBitmap(p, wxID_ANY, icons_.emoji(this, "📁", FromDIP(48)));
    top->Add(icon_preview_, 0, wxRIGHT, FromDIP(14));
    auto *radios = new wxBoxSizer(wxVERTICAL);
    icon_auto_ = new wxRadioButton(p, wxID_ANY, tr("Choose by type of content"), wxDefaultPosition, wxDefaultSize, wxRB_GROUP);
    icon_emoji_ = new wxRadioButton(p, wxID_ANY, tr("Use an emoji"));
    icon_png_ = new wxRadioButton(p, wxID_ANY, tr("Use my own picture"));
    for (auto *r : {icon_auto_, icon_emoji_, icon_png_}) radios->Add(r, 0, wxBOTTOM, FromDIP(4));
    top->Add(radios, 1);
    v->Add(top, 0, wxEXPAND | wxLEFT | wxTOP, FromDIP(14));

    auto *grid = new wxScrolledWindow(p, wxID_ANY, wxDefaultPosition, wxDefaultSize, wxBORDER_THEME | wxVSCROLL);
    grid->SetScrollRate(0, 10);
    grid->SetBackgroundColour(card_colour());
    auto *w = new wxWrapSizer(wxHORIZONTAL, wxREMOVE_LEADING_SPACES);
    for (const char *e : kEmoji) {
        auto *cell = new wxPanel(grid);
        auto *cs = new wxBoxSizer(wxVERTICAL);
        auto *b = new wxStaticBitmap(cell, wxID_ANY, icons_.emoji(this, e, FromDIP(28)));
        cs->Add(b, 0, wxALL, FromDIP(6));
        cell->SetSizer(cs);
        const std::string value = std::string("e:") + e;
        for (wxWindow *x : {static_cast<wxWindow *>(cell), static_cast<wxWindow *>(b)}) {
            x->Bind(wxEVT_LEFT_UP, [this, value](wxMouseEvent &) { icon_ = value; mark_icon(); });
            x->SetCursor(wxCURSOR_HAND);
        }
        emoji_cells_.emplace_back(value, cell);
        w->Add(cell, 0, wxALL, FromDIP(2));
    }
    grid->SetSizer(w);
    v->Add(grid, 1, wxEXPAND | wxLEFT | wxTOP, FromDIP(14));

    auto *h = new wxBoxSizer(wxHORIZONTAL);
    h->Add(label(p, tr("Another emoji")), 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, FromDIP(8));
    emoji_ = new wxTextCtrl(p, wxID_ANY, "", wxDefaultPosition, FromDIP(wxSize(70, -1)));
    h->Add(emoji_, 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, FromDIP(20));
    auto *pick = button(p, tr("Choose PNG…"));
    h->Add(pick, 0, wxALIGN_CENTER_VERTICAL);
    h->Add(label(p, tr("Stored in the vault as 128×128"), -1, false, true), 0, wxALIGN_CENTER_VERTICAL | wxLEFT, FromDIP(10));
    v->Add(h, 0, wxLEFT | wxTOP, FromDIP(14));
    p->SetSizer(v);

    icon_auto_->Bind(wxEVT_RADIOBUTTON, [this](wxCommandEvent &) { icon_.clear(); mark_icon(); });
    icon_emoji_->Bind(wxEVT_RADIOBUTTON, [this](wxCommandEvent &) { if (icon_.rfind("e:", 0) != 0) icon_ = "e:📁"; mark_icon(); });
    auto choose = [this](wxCommandEvent &) {
        FileDialog d(this, tr("Choose a PNG picture"), "", "", tr("PNG pictures|*.png;*.PNG"), wxFD_OPEN | wxFD_FILE_MUST_EXIST);
        if (d.ShowModal() == wxID_OK) {
            try { icon_ = vault_.add_icon(Icons::shrink_png(d.GetPath())); }
            catch (const std::exception &e) { say(this, explain(e), wxICON_ERROR); }
        }
        mark_icon();
    };
    icon_png_->Bind(wxEVT_RADIOBUTTON, choose);
    pick->Bind(wxEVT_BUTTON, choose);
    emoji_->Bind(wxEVT_TEXT, [this](wxCommandEvent &) {
        const wxString t = emoji_->GetValue().Strip(wxString::both);
        if (t.empty() || t.length() > 12) return;
        icon_ = "e:" + S(t);
        mark_icon();
    });
    mark_icon();
    return p;
}

void EditDialog::mark_icon() {
    if (!icon_preview_) return;
    Node n;
    n.icon = icon_;
    n.kind = kind_ ? chosen_kind() : node_.kind;
    icon_preview_->SetBitmap(icons_.get(this, n, FromDIP(48)));
    icon_auto_->SetValue(icon_.empty());
    icon_emoji_->SetValue(icon_.rfind("e:", 0) == 0);
    icon_png_->SetValue(icon_.rfind("i:", 0) == 0);
    for (auto &[value, cell] : emoji_cells_) {
        cell->SetBackgroundColour(value == icon_ ? chip_colour() : card_colour());
        cell->Refresh();
    }
}

// ---- page 3: history ----

wxWindow *EditDialog::page_history(wxWindow *book) {
    auto *p = new wxPanel(book);
    auto *v = new wxBoxSizer(wxVERTICAL);
    v->Add(label(p, tr("Whenever the content changes, the old version stays here. Actions on this page take effect at once."), 0, false, true), 0, wxBOTTOM, FromDIP(10));
    versions_ = new wxListCtrl(p, wxID_ANY, wxDefaultPosition, wxDefaultSize, wxLC_REPORT | wxLC_SINGLE_SEL);
    versions_->AppendColumn(tr("Written"), wxLIST_FORMAT_LEFT, FromDIP(180));
    versions_->AppendColumn(tr("Replaced"), wxLIST_FORMAT_LEFT, FromDIP(180));
    versions_->AppendColumn(tr("Type"), wxLIST_FORMAT_LEFT, FromDIP(140));
    versions_->AppendColumn(tr("Size"), wxLIST_FORMAT_LEFT, FromDIP(100));
    v->Add(versions_, 1, wxEXPAND);
    auto *h = new wxBoxSizer(wxHORIZONTAL);
    auto *view = button(p, tr("View")), *back = button(p, tr("Restore this version")), *gone = button(p, tr("Erase for good"));
    for (auto *b : {view, back, gone}) h->Add(b, 0, wxRIGHT, FromDIP(8));
    v->Add(h, 0, wxTOP, FromDIP(10));
    auto *o = new wxBoxSizer(wxVERTICAL);
    o->Add(v, 1, wxEXPAND | wxLEFT | wxTOP, FromDIP(14));
    p->SetSizer(o);

    auto enable = [this, view, back, gone] {
        const bool some = chosen_version() != 0;
        view->Enable(some);
        back->Enable(some && !vault_.read_only());
        gone->Enable(some && !vault_.read_only());
    };
    versions_->Bind(wxEVT_LIST_ITEM_SELECTED, [enable](wxListEvent &) { enable(); });
    versions_->Bind(wxEVT_LIST_ITEM_DESELECTED, [enable](wxListEvent &) { enable(); });
    auto guarded = [this, enable](auto action) {
        return [this, enable, action](wxCommandEvent &) {
            try { if (const Id v2 = chosen_version()) action(v2); }
            catch (const std::exception &e) { say(this, explain(e), wxICON_ERROR); }
            enable();
            versions_->SetFocus();   // the button may be disabled now, and would swallow Esc
        };
    };
    view->Bind(wxEVT_BUTTON, guarded([this](Id v2) {
        const auto &h2 = history_[versions_->GetNextItem(-1, wxLIST_NEXT_ALL, wxLIST_STATE_SELECTED)];
        const Secret old = vault_.version_content(v2);
        if (h2.kind == Kind::File) save_file(this, U(node_.name), old);
        else if (is_text_or_save(this, U(node_.name), old)) show_text(this, tr("Old version"), old);
    }));
    back->Bind(wxEVT_BUTTON, guarded([this](Id v2) { vault_.restore(v2); load_content(); load_history(); }));
    gone->Bind(wxEVT_BUTTON, guarded([this](Id v2) {
        if (!ask(this, tr("An erased version cannot be brought back. Erase this old version?"), tr("Erase"), true)) return;
        vault_.purge_version(v2);
        load_history();
    }));
    load_history();
    enable();
    return p;
}

Id EditDialog::chosen_version() const {
    const long at = versions_ ? versions_->GetNextItem(-1, wxLIST_NEXT_ALL, wxLIST_STATE_SELECTED) : -1;
    return at < 0 || at >= static_cast<long>(history_.size()) ? 0 : history_[at].id;
}

void EditDialog::load_history() {
    history_ = vault_.history(id_);
    versions_->DeleteAllItems();
    for (std::size_t i = 0; i < history_.size(); ++i) {
        const long at = versions_->InsertItem(static_cast<long>(i), nice_time(history_[i].written));
        versions_->SetItem(at, 1, nice_time(history_[i].replaced));
        versions_->SetItem(at, 2, kind_name(history_[i].kind));
        versions_->SetItem(at, 3, nice_size(history_[i].size));
    }
}

// ---- page 4: properties ----

wxWindow *EditDialog::page_properties(wxWindow *book) {
    auto *p = new wxPanel(book);
    auto *g = new wxFlexGridSizer(2, FromDIP(10), FromDIP(12));
    g->AddGrowableCol(1);
    auto row = [&](const wxString &l, const wxString &value) {
        g->Add(label(p, l), 0, wxALIGN_RIGHT | wxALIGN_CENTER_VERTICAL);
        g->Add(new wxTextCtrl(p, wxID_ANY, value, wxDefaultPosition, wxDefaultSize, wxTE_READONLY), 1, wxEXPAND);
    };
    row(tr("Created"), nice_time(node_.created));
    row(tr("Changed"), nice_time(node_.modified));
    row(tr("ID"), U(node_.uuid));
    row(tr("Content size"), node_.kind == Kind::None ? tr("No content") : nice_size(node_.size));
    row(tr("Level"), wxString::Format(tr("Level %d of %d at most"), vault_.depth(id_), kMaxDepth));
    const auto below = static_cast<std::size_t>(vault_.subtree_count(id_) - 1);
    row(tr("Below it"), wxString::Format(trn("%zu node", "%zu nodes", below), below));
    auto *o = new wxBoxSizer(wxVERTICAL);
    o->Add(g, 0, wxEXPAND | wxLEFT | wxTOP, FromDIP(14));
    p->SetSizer(o);
    return p;
}

// ---- save ----

bool EditDialog::save() {
    try {
        Fields f;
        // A field that nobody touched keeps the stored text, which it may not be
        // able to show: another program can have written anything.
        f.name = S(name_->GetValue());
        if (id_ && f.name == shown_name_) f.name = node_.name;
        f.descr = S(descr_->GetValue());
        if (f.descr == shown_descr_) f.descr = node_.descr;
        f.icon = icon_;
        const std::string tags = S(tags_->GetValue());
        f.tags = id_ && tags == shown_tags_ ? vault_.tags(id_) : split_tags(tags);
        if (has_expiry_->GetValue()) {
            f.expires = S(expires_->GetValue().Strip(wxString::both));
            if (f.expires.empty()) throw Complaint(tr("Expiry is ticked, but there is no date. Enter a date, or remove the tick."));
        }
        const Kind k = chosen_kind();
        Secret typed;
        if (const wxTextCtrl *field = content_field(k)) typed = get_secret(field);
        const bool keep = id_ && k == node_.kind && (holds_key(k) || (k == Kind::File ? !file_loaded_ : untouchable_ && typed.empty()));
        if (id_ && holds_private_key(node_.kind) && k != node_.kind &&
            !ask(this, tr("There is a private key in this node, and another type of content would take its place. The key would move to the history. Without it, nothing that was encrypted to it can be opened.\n\nReplace the private key?"), tr("Replace"), true))
            return false;
        if (k == Kind::File && !keep) {
            if (!file_loaded_) throw Complaint(tr("No file is chosen for the attachment. Press “Choose file…”, or change the content to another type."));
        }
        const std::string_view data = k == Kind::File ? file_data_.view() : typed.view();
        if (id_ && node_.kind != Kind::None && !holds_private_key(node_.kind) && k == Kind::None &&
            !ask(this, tr("With the content set to “None”, the present content moves to the history. Continue?"), tr("Continue")))
            return false;
        if (!id_) id_ = vault_.add(parent_, f, k, data);
        else {
            vault_.update(id_, f);
            if (!keep) vault_.set_content(id_, k, data);
        }
        return true;
    } catch (const std::exception &e) {
        select_page(0);
        say(this, explain(e), wxICON_ERROR);
        return false;
    }
}

} // namespace npw
