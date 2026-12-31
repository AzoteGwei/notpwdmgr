// SPDX-License-Identifier: BSD-3-Clause
#include "icon_picker.hpp"
#include "key_change_dialog.hpp"
#include "key_words.hpp"
#include "messages.hpp"
#include "otp_editor.hpp"
#include "ui.hpp"

#include <algorithm>
#include <array>
#include <utility>
#include <wx/dcclient.h>
#include <wx/display.h>
#include <wx/filedlg.h>
#include <wx/filename.h>
#include <wx/listctrl.h>
#include <wx/simplebook.h>
#include <wx/spinctrl.h>

namespace npw {
namespace {
constexpr std::array kKinds{Kind::None, Kind::Password, Kind::Memo, Kind::File, Kind::Age, Kind::Recipient, Kind::Otp, Kind::Pgp, Kind::Ssh};

enum Editor : std::uint8_t { NoEditor, PasswordEditor, TextEditor, FileEditor, KeyEditor, CodeEditor };       // in the order of their pages
Editor editor_for(Kind k) {
    switch (k) {
    case Kind::None: break;
    case Kind::Password: return PasswordEditor;
    case Kind::File: return FileEditor;
    case Kind::Memo: return TextEditor;
    case Kind::Otp: return CodeEditor;
    // One wrong letter ends a key, and its text need not be on the screen.
    case Kind::Age: case Kind::Recipient: case Kind::Pgp: case Kind::Ssh: return KeyEditor;
    }
    return NoEditor;
}

wxTextCtrl *area(wxWindow *p, int height) {
    auto *t = new wxTextCtrl(p, wxID_ANY, "", wxDefaultPosition, wxSize(-1, p->FromDIP(height)), wxTE_MULTILINE);
    t->SetMargins(8, 6);
    return t;
}
} // namespace

// One of the tabs at the left. As in every row of tabs, Tab stops only at the
// chosen one, and the arrow keys choose another.
class SideTab : public wxWindow {
public:
    SideTab(wxWindow *parent, const wxBitmap &picture, const wxString &title, const std::function<void()> &chosen)
        : wxWindow(parent, wxID_ANY, wxDefaultPosition, wxDefaultSize, wxWANTS_CHARS, title) {
        auto *b = new wxStaticBitmap(this, wxID_ANY, picture);
        auto *t = label(this, title);
        auto *s = new wxBoxSizer(wxVERTICAL);
        s->Add(b, 0, wxALIGN_CENTER_HORIZONTAL | wxTOP, FromDIP(12));
        s->Add(t, 0, wxALIGN_CENTER_HORIZONTAL | wxTOP | wxBOTTOM, FromDIP(6));
        SetSizer(s);
        for (wxWindow *w : {static_cast<wxWindow *>(this), static_cast<wxWindow *>(b), static_cast<wxWindow *>(t)}) {
            w->Bind(wxEVT_LEFT_UP, [this, chosen](wxMouseEvent &) { chosen(); SetFocus(); });
            w->SetCursor(wxCURSOR_HAND);
        }
        Bind(wxEVT_PAINT, [this](wxPaintEvent &) {
            wxPaintDC dc(this);
            if (!chosen_ || !HasFocus()) return;
            dc.SetPen(wxPen(wxSystemSettings::GetColour(wxSYS_COLOUR_HIGHLIGHT), FromDIP(2)));
            dc.SetBrush(*wxTRANSPARENT_BRUSH);
            dc.DrawRectangle(wxRect(GetClientSize()).Deflate(FromDIP(2)));
        });
        for (const auto &type : {wxEVT_SET_FOCUS, wxEVT_KILL_FOCUS}) Bind(type, [this](wxFocusEvent &e) { e.Skip(); Refresh(); });
    }
    bool AcceptsFocusFromKeyboard() const override { return chosen_ && wxWindow::AcceptsFocusFromKeyboard(); }
    bool chosen() const { return chosen_; }
    void mark(bool chosen) {
        chosen_ = chosen;
        SetBackgroundColour(chosen ? chip_colour() : card_colour());
        Refresh();
    }

private:
    bool chosen_ = false;
};

EditDialog::EditDialog(wxWindow *parent, Vault &v, Icons &ic, Id id, Id parent_node, Kind preset)
    : wxDialog(parent, wxID_ANY, v.read_only() ? tr("Item details") : id ? tr("Edit item") : tr("New item"), wxDefaultPosition, wxDefaultSize,
               wxDEFAULT_DIALOG_STYLE | wxRESIZE_BORDER),
      vault_(v), icons_(ic), id_(id), parent_(parent_node) {
    if (id_) { node_ = v.get(id_); parent_ = node_.parent; }
    else node_.kind = preset;

    const bool details = v.read_only();
    auto *all = new wxBoxSizer(wxVERTICAL);
    wxString where = tr("Vault");
    for (auto &n : v.path_to(id_ ? id_ : parent_)) where += U("  ›  ") + U(n.name);
    if (!id_) where += U("  ›  ") + tr("New item");
    auto *head = label(this, where, 1, true);
    head->SetWindowStyle(wxST_ELLIPSIZE_MIDDLE);
    all->Add(head, 0, wxEXPAND | wxALL, FromDIP(14));
    if (details) all->Add(label(this, tr("This vault is read-only."), 0, true), 0, wxLEFT | wxBOTTOM, FromDIP(14));

    auto *body = new wxBoxSizer(wxHORIZONTAL);
    auto *side = new wxPanel(this, wxID_ANY, wxDefaultPosition, wxDefaultSize, wxBORDER_THEME);
    side->SetBackgroundColour(card_colour());
    auto *ss = new wxBoxSizer(wxVERTICAL);
    book_ = new wxSimplebook(this);
    const auto tab = [&](const wxBitmap &picture, const wxString &title, wxWindow *page) {
        const int i = static_cast<int>(side_.size());
        book_->AddPage(page, "");
        auto *c = new SideTab(side, picture, title, [this, i] { select_page(i); });
        c->Bind(wxEVT_KEY_DOWN, [this, i](wxKeyEvent &e) { tab_key(e, i); });
        // A panel gives the focus to its first child, not to the chosen one. Not from within the event: GTK is still at it.
        c->Bind(wxEVT_SET_FOCUS, [this, c](wxFocusEvent &e) {
            e.Skip();
            if (!c->chosen()) CallAfter([this, c] { if (c->HasFocus()) side_[book_->GetSelection()]->SetFocus(); });
        });
        ss->Add(c, 0, wxEXPAND);
        side_.push_back(c);
    };
    const int size = FromDIP(28);
    tab(details ? icons_.get(this, node_, size) : icons_.emoji(this, "✏️", size), tr("Item"), page_node(book_));
    if (!details) {
        icon_ = new IconPicker(book_, icons_, node_.icon, node_.kind);
        tab(icons_.emoji(this, "🙂", size), tr("Icon"), icon_);
        if (!id_) suggest_icons();
    }
    if (id_) {
        tab(icons_.emoji(this, "🕘", size), tr("History"), page_history(book_));
        tab(icons_.emoji(this, "ℹ️", size), tr("Properties"), page_properties(book_));
    }
    side->SetSizer(ss);
    side->SetMinSize(wxSize(std::max(FromDIP(92), ss->GetMinSize().x + FromDIP(12)), -1));
    body->Add(side, 0, wxEXPAND);
    body->Add(book_, 1, wxEXPAND);
    all->Add(body, 1, wxEXPAND | wxLEFT | wxRIGHT, FromDIP(14));

    if (details) {
        auto *close = new wxButton(this, wxID_CANCEL, tr("Close"));
        close->SetDefault();
        all->Add(close, 0, wxALIGN_RIGHT | wxALL, FromDIP(12));
    } else {
        all->Add(CreateButtonSizer(wxOK | wxCANCEL), 0, wxEXPAND | wxALL, FromDIP(12));
        if (auto *ok = FindWindow(wxID_OK)) ok->SetLabel(tr("OK"));
        if (auto *no = FindWindow(wxID_CANCEL)) no->SetLabel(tr("Cancel"));
        Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { if (save()) EndModal(wxID_OK); }, wxID_OK);
    }

    SetSizer(all);
    SetSize(FromDIP(wxSize(880, 660)));
    SetMinSize(FromDIP(wxSize(640, 520)));
    select_page(0);
    load_content();
    CentreOnParent();
    if (details) side_.front()->SetFocus();
    else { name_->SetFocus(); name_->SelectAll(); }
}

EditDialog::~EditDialog() {
    for (auto *field : {password_, password_open_, memo_}) clear_secret(field);
}

void EditDialog::select_page(int i) {
    book_->ChangeSelection(i);
    for (std::size_t k = 0; k < side_.size(); ++k) side_[k]->mark(static_cast<int>(k) == i);
}

void EditDialog::tab_key(wxKeyEvent &e, int i) {
    const int last = static_cast<int>(side_.size()) - 1;
    const auto go = [&](int to) { select_page(to); side_[to]->SetFocus(); };
    switch (e.GetKeyCode()) {
    case WXK_UP: case WXK_LEFT: go(std::max(i - 1, 0)); break;
    case WXK_DOWN: case WXK_RIGHT: go(std::min(i + 1, last)); break;
    case WXK_HOME: go(0); break;
    case WXK_END: go(last); break;
    // Into the page. Enter must not press OK here: it would close the window on somebody who wants to open a page.
    case WXK_SPACE: case WXK_RETURN: case WXK_NUMPAD_ENTER: side_[i]->Navigate(); break;
    // wxWANTS_CHARS takes this from the dialog
    case WXK_TAB: side_[i]->Navigate(e.ShiftDown() ? wxNavigationKeyEvent::IsBackward : wxNavigationKeyEvent::IsForward); break;
    default: e.Skip();
    }
}

// ---- page 1: the node ----

wxWindow *EditDialog::page_node(wxWindow *book) {
    const bool details = vault_.read_only();
    auto *p = new wxPanel(book);
    auto *g = new wxFlexGridSizer(2, FromDIP(10), FromDIP(12));
    g->AddGrowableCol(1);
    auto row = [&](const wxString &l, wxWindow *w) {
        g->Add(label(p, l), 0, wxALIGN_RIGHT | wxTOP, FromDIP(7));
        g->Add(w, 1, wxEXPAND);
    };
    g->Add(label(p, tr("Name")), 0, wxALIGN_RIGHT | wxTOP, FromDIP(7));
    name_box_ = new wxBoxSizer(wxVERTICAL);
    name_box_->Add(name_ = new wxTextCtrl(p, wxID_ANY, U(node_.name)), 0, wxEXPAND);
    g->Add(name_box_, 1, wxEXPAND);
    row(tr("Description"), descr_ = area(p, 80));
    descr_->ChangeValue(U(node_.descr));
    shown_name_ = S(name_->GetValue());
    shown_descr_ = S(descr_->GetValue());
    wxString tags;
    if (id_) for (auto &t : vault_.tags(id_)) tags += (tags.empty() ? "" : ", ") + U(t);
    row(tr("Tags"), tags_ = new wxTextCtrl(p, wxID_ANY, tags));
    shown_tags_ = S(tags_->GetValue());
    if (!details) tags_->SetHint(tr("Separate tags with commas"));

    auto *ex = new wxPanel(p);
    auto *es = new wxBoxSizer(wxHORIZONTAL);
    has_expiry_ = new wxCheckBox(ex, wxID_ANY, "");
    has_expiry_->SetValue(!node_.expires.empty());
    expires_ = new wxTextCtrl(ex, wxID_ANY, !details && node_.expires.empty() ? today_plus(1) : U(node_.expires));
    expires_->Enable(!node_.expires.empty());
    auto *later = button(ex, tr("Presets ▾"));
    es->Add(has_expiry_, 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, FromDIP(6));
    es->Add(expires_, 1, wxALIGN_CENTER_VERTICAL);
    es->Add(later, 0, wxLEFT, FromDIP(8));
    if (details) {
        has_expiry_->Hide();
        later->Hide();
    }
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
    offer_kinds();
    kind_->Enable(!details);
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
        h->Add(show, 0, wxALIGN_CENTER_VERTICAL);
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
        if (!details) {
            auto *len = new wxSpinCtrl(q, wxID_ANY, "24", wxDefaultPosition, wxDefaultSize, wxSP_ARROW_KEYS, 8, 128, 24);
            auto *sym = new wxCheckBox(q, wxID_ANY, tr("Symbols"));
            sym->SetValue(true);
            auto *gen = button(q, tr("Generate"));
            h->AddStretchSpacer();
            h->Add(label(q, tr("Length")), 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, FromDIP(6));
            h->Add(len, 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, FromDIP(10));
            h->Add(sym, 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, FromDIP(10));
            h->Add(gen, 0, wxALIGN_CENTER_VERTICAL);
            gen->Bind(wxEVT_BUTTON, [this, len, sym, show, reveal](wxCommandEvent &) {
                show->SetValue(true);
                reveal(true);
                set_secret(password_open_, random_password(len->GetValue(), sym->GetValue()));
            });
        }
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
        file_info_ = label(q, tr("No file selected"), 0, false, true);
        pick->Show(!details);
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
    if (details)
        for (auto *field : {name_, descr_, tags_, expires_, password_, password_open_, memo_}) field->SetEditable(false);
    editor_->AddPage(otp_ = new OtpEditor(editor_, details), "");
    editor_->Bind(wxEVT_SIZE, [this, width = 0](wxSizeEvent &e) mutable {
        e.Skip();
        if (std::exchange(width, e.GetSize().x) == e.GetSize().x) return;
        if (!notice_->GetLabel().empty() || !key_info_->GetLabel().empty())
            CallAfter([this] { if (IsBeingDeleted()) return; wrap_hints(); });
    });
    g->Add(content, 1, wxEXPAND);
    g->AddGrowableRow(5);
    auto *o = new wxBoxSizer(wxVERTICAL);
    o->Add(g, 1, wxEXPAND | wxLEFT | wxTOP, FromDIP(14));
    p->SetSizer(o);
    return p;
}

// A key has windows of its own that look whether it is one. Here it can only
// stay, or come back from the history.
void EditDialog::offer_kinds() {
    kinds_.clear();
    kind_->Clear();
    for (const Kind k : kKinds) if (!holds_key(k) || k == node_.kind) kinds_.push_back(k);
    for (const Kind k : kinds_) kind_->Append(kind_name(k));
}

void EditDialog::show_editor(Kind k) {
    for (std::size_t i = 0; i < kinds_.size(); ++i) if (kinds_[i] == k) kind_->SetSelection(static_cast<int>(i));
    editor_->ChangeSelection(editor_for(k));
    if (icon_) icon_->set_kind(k);
    show_notice();
    make_room();
}

// The editor of codes is higher than the others, and how much depends on the
// language and the font. Its lines wrap, so its height is known after a layout.
void EditDialog::make_room() {
    if (editor_for(chosen_kind()) != CodeEditor) return;
    Layout();
    const int missing = otp_->GetSizer()->CalcMin().y - otp_->GetClientSize().y;
    const int most = wxDisplay(GetParent()).GetClientArea().height;
    if (const wxSize now = GetSize(); missing > 0 && now.y < most) SetSize(now.x, std::min(now.y + missing, most));
}

void EditDialog::wrap_hints() {
    // Only the height should constrain the next layout when the window shrinks.
    const int room = std::max(FromDIP(150), editor_->GetClientSize().x);
    for (auto *line : {notice_, key_info_}) {
        if (line->GetLabel().empty()) continue;
        wrap_secret(line, room);
        line->SetMinSize(wxSize(1, line->GetMinSize().y));
    }
    notice_->GetParent()->Layout();
    key_info_->GetParent()->Layout();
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
    offer_kinds();                      // another one than before, when an old version was restored
    expires_->GetParent()->Enable();    // load_key() may turn it off
    show_editor(node_.kind);            // first: it moves the focus, and that selects the text in a field
    wxTextCtrl *field = content_field(node_.kind);
    if (id_ && (field || node_.kind == Kind::Otp)) {
        const auto refuse = [&](const wxString &why) {
            untouchable_ = true;
            if (field) clear_secret(field);
            notice_->SetLabelText(vault_.read_only() ? why : why + "\n" + tr("Leave this field blank to keep the current content. If you enter new content, the current version moves to History."));
            wrap_hints();
        };
        try {
            const Secret data = vault_.content(id_);
            if (field) set_secret(field, data);
            else otp_->load(data);
            // Compared, because a field has limits of its own: a zero byte, a length.
            if (field && get_secret(field) != data) refuse(tr("The current content is too long to display or isn’t text."));
        } catch (const Error &e) { refuse(explain(e)); }
        catch (const OtpError &e) { refuse(explain(e.problem)); }
        show_notice();
        make_room();
    }
    if (id_ && node_.kind == Kind::File) {
        const wxString size = nice_size(node_.size);
        file_info_->SetLabelText(vault_.read_only() ? size : wxString::Format(tr("Current file size: %s. Choosing another file will replace it."), size));
    }
    file_loaded_ = false;
    if (holds_key(node_.kind)) load_key();
}

// Whether the first page holds content that the vault does not have.
bool EditDialog::content_typed() const {
    const Kind k = chosen_kind();
    if (k != node_.kind) return true;
    if (k == Kind::File) return file_loaded_;
    const wxTextCtrl *field = content_field(k);
    if (untouchable_) return field ? !get_secret(field).empty() : !otp_->empty();
    if (field) return get_secret(field) != vault_.content(id_);
    if (k != Kind::Otp) return false;
    try { return otp_->content() != vault_.content(id_); }
    catch (const Error &) { throw; }
    catch (const std::exception &) { return true; }          // half an address, for example
}

// The key itself is not shown. Its date belongs to it: only the key can change it.
void EditDialog::load_key() {
    if (vault_.read_only()) {
        key_info_->SetLabelText(tr("To view or copy this key, close this window and use the key card."));
        wrap_hints();
        return;
    }
    wxString about = tr("To view, copy or replace this key, or change its expiration date, close this window and use the key card.");
    bool dated = node_.kind == Kind::Pgp;
    try { dated = dated || pgp_armor(vault_.content(id_).view()) != PgpArmor::None; }
    catch (const Error &e) { about = explain(e); }
    if (dated) {
        about += "\n" + tr("The key determines its expiration date. You can’t change it here.");
        expires_->GetParent()->Disable();
        has_expiry_->SetValue(!node_.expires.empty());
        expires_->ChangeValue(U(node_.expires));
    }
    key_info_->SetLabelText(about);
    wrap_hints();
}

void EditDialog::choose_file() {
    FileDialog d(this, tr("Choose files to store in the vault"), "", "", tr("All files|*"), wxFD_OPEN | wxFD_FILE_MUST_EXIST);
    if (d.ShowModal() != wxID_OK || !read_file(this, d.GetPath(), file_data_)) return;
    file_loaded_ = true;
    file_info_->SetLabelText(wxString::Format(tr("%s, %s"), d.GetFilename(), nice_size(static_cast<std::int64_t>(file_data_.size()))));
    if (name_->IsEmpty()) name_->ChangeValue(d.GetFilename());
}

// ---- page 2: the icon ----

// Only for a new node: an old one has had its chance.
void EditDialog::suggest_icons() {
    const auto update = [this] {
        suggestion_->update(name_->GetValue(), chosen_kind() == Kind::Otp ? otp_->issuer() : wxString());
        make_room();
    };
    suggestion_ = new IconSuggestion(name_->GetParent(), *icon_);
    name_box_->Add(suggestion_, 0, wxTOP, FromDIP(6));
    name_->Bind(wxEVT_TEXT, [update](wxCommandEvent &e) { e.Skip(); update(); });
    otp_->on_change(update);
    icon_->on_change(update);
}

// ---- page 3: history ----

wxWindow *EditDialog::page_history(wxWindow *book) {
    auto *p = new wxPanel(book);
    auto *v = new wxBoxSizer(wxVERTICAL);
    if (!vault_.read_only()) v->Add(label(p, tr("View text or save attachments. Restores and deletions take effect immediately."), 0, false, true), 0, wxBOTTOM, FromDIP(10));
    versions_ = new wxListCtrl(p, wxID_ANY, wxDefaultPosition, wxDefaultSize, wxLC_REPORT | wxLC_SINGLE_SEL);
    versions_->AppendColumn(tr("Saved"), wxLIST_FORMAT_LEFT, FromDIP(180));
    versions_->AppendColumn(tr("Replaced"), wxLIST_FORMAT_LEFT, FromDIP(180));
    versions_->AppendColumn(tr("Type"), wxLIST_FORMAT_LEFT, FromDIP(140));
    versions_->AppendColumn(tr("Size"), wxLIST_FORMAT_LEFT, FromDIP(100));
    v->Add(versions_, 1, wxEXPAND);
    auto *h = new wxBoxSizer(wxHORIZONTAL);
    auto *view = button(p, tr("View or save…")), *back = button(p, tr("Restore this version")), *gone = button(p, tr("Delete permanently…"));
    for (auto *b : {view, back, gone}) h->Add(b, 0, wxRIGHT, FromDIP(8));
    if (vault_.read_only()) {
        back->Hide();
        gone->Hide();
    }
    v->Add(h, 0, wxTOP, FromDIP(10));
    auto *o = new wxBoxSizer(wxVERTICAL);
    o->Add(v, 1, wxEXPAND | wxLEFT | wxTOP, FromDIP(14));
    p->SetSizer(o);

    auto enable = [this, view, back, gone] {
        const long at = versions_->GetNextItem(-1, wxLIST_NEXT_ALL, wxLIST_STATE_SELECTED);
        const bool some = at >= 0 && at < static_cast<long>(history_.size());
        const bool known = some && history_[static_cast<std::size_t>(at)].known_kind;
        view->Enable(some);
        back->Enable(some && !vault_.read_only() && known);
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
        else if (is_text_or_save(this, U(node_.name), old)) show_text(this, tr("Previous version"), old);
    }));
    back->Bind(wxEVT_BUTTON, guarded([this](Id v2) {
        if (content_typed() && !ask(this, tr("Restoring this version will replace the unsaved content on the Item tab."), tr("Discard unsaved content"), true)) return;
        const auto version = std::ranges::find(history_, v2, &Version::id);
        if (version == history_.end()) throw Error(Problem::NoSuchVersion);
        const std::string old_date = node_.expires;
        if (holds_key(version->kind) || holds_key(node_.kind)) {
            if (!review_key_change(this, vault_, KeyChange(vault_, node_, *version))) return;
        } else vault_.restore(v2);
        load_content();
        // OK also saves the fields on the first page. Never put the previous
        // key's date back when the restored content is no longer a PGP key.
        if (node_.expires != old_date) {
            has_expiry_->SetValue(!node_.expires.empty());
            expires_->ChangeValue(U(node_.expires));
            expires_->Enable(!node_.expires.empty());
        }
        load_history();
    }));
    gone->Bind(wxEVT_BUTTON, guarded([this](Id v2) {
        if (!ask(this, tr("Permanently delete this version? You can’t undo this."), tr("Delete version"), true)) return;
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
        versions_->SetItem(at, 2, history_[i].known_kind ? kind_name(history_[i].kind) : tr("Unrecognized"));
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
    row(tr("Modified"), nice_time(node_.modified));
    row(tr("ID"), U(node_.uuid));
    row(tr("Content size"), node_.kind == Kind::None ? tr("No content") : nice_size(node_.size));
    row(tr("Level"), wxString::Format(tr("%d of %d"), vault_.depth(id_), kMaxDepth));
    const auto below = static_cast<std::size_t>(vault_.subtree_count(id_) - 1);
    row(tr("Items below"), wxString::Format(trn("%zu item", "%zu items", below), below));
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
        f.icon = icon_->icon();
        const std::string tags = S(tags_->GetValue());
        f.tags = id_ && tags == shown_tags_ ? vault_.tags(id_) : split_tags(tags);
        if (has_expiry_->GetValue()) {
            f.expires = S(expires_->GetValue().Strip(wxString::both));
            if (f.expires.empty()) throw Complaint(tr("Enter an expiration date or clear the Expires checkbox."));
        }
        const Kind k = chosen_kind();
        Secret typed;
        if (const wxTextCtrl *field = content_field(k)) typed = get_secret(field);
        if (k == Kind::Otp && !(untouchable_ && k == node_.kind && otp_->empty())) typed = otp_->content();
        const bool keep = id_ && k == node_.kind && (holds_key(k) || (k == Kind::File ? !file_loaded_ : untouchable_ && typed.empty()));
        if (id_ && holds_private_key(node_.kind) && k != node_.kind &&
            !ask(this, tr("Replace this private key with another type of content?\n\nThe key will move to History. You’ll need it to decrypt anything encrypted with its public key."), tr("Replace"), true))
            return false;
        if (k == Kind::File && !keep) {
            if (!file_loaded_) throw Complaint(tr("Choose an attachment or select another content type."));
        }
        const std::string_view data = k == Kind::File ? file_data_.view() : typed.view();
        if (id_ && node_.kind != Kind::None && !holds_private_key(node_.kind) && k == Kind::None &&
            !ask(this, tr("Move the current content to History and turn this item into a folder?"), tr("Continue")))
            return false;
        if (!id_) id_ = vault_.add(parent_, f, k, data);
        else {
            vault_.update(id_, f);
            if (!keep) vault_.set_content(id_, k, data);
        }
        if (!icon_->png().empty()) {             // last, or a mistake above would leave it in the vault
            f.icon = vault_.add_icon(icon_->png());
            vault_.update(id_, f);
        }
        return true;
    } catch (const std::exception &e) {
        select_page(0);
        say(this, explain(e), wxICON_ERROR);
        return false;
    }
}

} // namespace npw
