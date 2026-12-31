// SPDX-License-Identifier: BSD-3-Clause
#pragma once
#include "assets.hpp"
#include "text.hpp"
#include "vault.hpp"
#include <functional>
#include <map>
#include <wx/dnd.h>
#include <wx/dialog.h>
#include <wx/filedlg.h>
#include <wx/wx.h>

class wxSimplebook;
class wxListCtrl;

namespace npw {
class IconPicker;
class IconSuggestion;
class OtpEditor;
class SideTab;

wxString kind_name(Kind);
wxString nice_size(std::int64_t bytes);
wxString nice_time(std::int64_t unix_time);
wxString today_plus(int years, int months = 0);
bool expired(const std::string &day);

wxColour mix(const wxColour &a, const wxColour &b, double t);
wxColour dim_text();
wxColour card_colour();
wxColour chip_colour();
wxStaticText *label(wxWindow *, const wxString &, int bigger = 0, bool bold = false, bool dim = false);
wxButton *button(wxWindow *, const wxString &);
void relabel(wxButton *, const wxString &text);         // for one of these: it gets the size for the new text
// Runs f after the click event is over, so it may open windows or delete this one.
void clickable(wxWindow *, std::function<void()> f);
wxWindow *chip(wxWindow *, const wxString &, std::function<void()> f);      // a tag that can be clicked
// Files dropped on the window, and where. A long-lived window supplies the
// vault's queue so a delayed drop cannot land in a different vault.
using Defer = std::function<void(std::function<void()>)>;
void accept_files(wxWindow *, std::function<void(const wxArrayString &, wxPoint)> f, Defer = {});
// For a field with several lines on such a window: files dropped on the field
// count as dropped on the window. Text can no longer be dropped on it.
void leave_drops_to_parent(wxTextCtrl *);

// Call it when a window was shown or got its first controls. wxGTK decides once
// which children the Tab key can reach, and forgets those that were empty or
// hidden at that moment.
void renew_tab_order(wxWindow *);

// Draws emoji and stored PNGs to bitmaps, and keeps them.
class Icons {
public:
    explicit Icons(const Vault *v = nullptr) : vault_(v) {}
    wxBitmap get(const wxWindow *for_window, const Node &, int size);
    wxBitmap emoji(const wxWindow *for_window, const std::string &, int size);
    static std::string automatic(Kind);
    void set_style(IconStyle s) { style_ = s; cache_.clear(); }
    IconStyle style() const { return style_; }
    static std::string shrink_png(const wxString &path);     // file -> 128 px PNG
private:
    const Vault *vault_;
    IconStyle style_ = IconStyle::Twemoji;
    std::map<std::string, wxBitmap> cache_;
};

// One window edits every kind of node. With id == 0 it creates one.
class EditDialog : public wxDialog {
public:
    EditDialog(wxWindow *parent, Vault &, Icons &, Id id, Id parent_node, Kind preset);
    ~EditDialog() override;        // empties the fields that show content
    EditDialog(const EditDialog &) = delete;
    EditDialog &operator=(const EditDialog &) = delete;
    EditDialog(EditDialog &&) = delete;
    EditDialog &operator=(EditDialog &&) = delete;
    Id result() const { return id_; }

private:
    wxWindow *page_node(wxWindow *);
    wxWindow *page_history(wxWindow *);
    wxWindow *page_properties(wxWindow *);
    void select_page(int);
    void tab_key(wxKeyEvent &, int page);
    void offer_kinds();
    void show_editor(Kind);
    void make_room();
    void show_notice();
    void wrap_hints();
    void load_content();
    bool content_typed() const;
    void load_key();
    void load_history();
    void choose_file();
    void suggest_icons();
    bool save();
    Kind chosen_kind() const;
    wxTextCtrl *content_field(Kind) const;
    Id chosen_version() const;

    Vault &vault_;
    Icons &icons_;
    Id id_, parent_;
    Node node_;
    Secret file_data_;
    bool file_loaded_ = false;
    bool untouchable_ = false;     // the stored content cannot be shown, so an empty field does not mean empty content
    std::string shown_name_, shown_descr_, shown_tags_;      // what the fields made of the stored texts

    std::vector<SideTab *> side_;
    wxSimplebook *book_ = nullptr;
    wxTextCtrl *name_ = nullptr, *descr_ = nullptr, *tags_ = nullptr, *expires_ = nullptr;
    wxCheckBox *has_expiry_ = nullptr;
    wxChoice *kind_ = nullptr;
    std::vector<Kind> kinds_;      // in the order of that list
    wxSimplebook *editor_ = nullptr;
    wxTextCtrl *password_ = nullptr, *password_open_ = nullptr, *memo_ = nullptr;
    wxStaticText *file_info_ = nullptr, *notice_ = nullptr, *key_info_ = nullptr;
    wxBoxSizer *name_box_ = nullptr;      // below the name is room for the suggested icon
    IconPicker *icon_ = nullptr;
    IconSuggestion *suggestion_ = nullptr;
    OtpEditor *otp_ = nullptr;
    wxListCtrl *versions_ = nullptr;
    std::vector<Version> history_;
};

class FileDialog : public wxFileDialog {
public:
    // The parent can be a page: it deletes its children when it is filled again, so the window above it gets the dialog.
    FileDialog(wxWindow *parent, const wxString &title, const wxString &folder, const wxString &name, const wxString &kinds, long style)
        : wxFileDialog(wxGetTopLevelParent(parent), title, folder, name, kinds, style) {}
    int ShowModal() override;      // leaves no trace in the desktop's list of recent files
};
void name_program();
void add_fonts();      // before GTK starts
void allocate(wxTopLevelWindow *);     // before Show(), or tools and buttons get no room for a moment and GTK complains
void fit_tool_control(wxWindow *, int width);     // updates GTK's size request inside a GtkToolItem
void use_mono(wxWindow *);     // for passwords and keys: 0 and O, 1, l and I look different. Keeps the size
wxImage system_emoji(const std::string &, int size);     // drawn with the system's font, not ours. Not Ok() when that lacks it
void use_our_fonts();  // after GTK has started, and again when the language changes
// The file dialog and the menu of a text field belong to GTK, which has its own
// translations. Before GTK starts, after it, and when the language changes.
void tell_toolkit_language(const std::string &code);

// No exception may pass through the event loop: shows it instead. False if there was one.
bool attempt(wxWindow *, const std::function<void()> &);

// Message windows with our own button texts (the toolkit's are not translated).
void say(wxWindow *, const wxString &, long icon = wxICON_INFORMATION);
bool ask(wxWindow *, const wxString &question, const wxString &yes, bool dangerous = false);
void show_text(wxWindow *, const wxString &title, const Secret &text);   // read-only, can be copied
bool read_file(wxWindow *, const wxString &path, Secret &out);
bool save_file(wxWindow *, const wxString &suggested, const Secret &data);
// True when it is text. Else it offers to save it as a file, because no control
// can show it: content written by other programs may be anything.
bool is_text_or_save(wxWindow *, const wxString &name, const Secret &);
bool copy_secret(const Secret &);                                        // to the clipboard

// Content never goes through a wxString: one assignment to a control makes
// several copies of it, in UTF-32 and UTF-8, which wxWidgets frees as they are.
// These talk to GTK directly. GTK overwrites the buffer of a one-line field
// itself; what a label, a memo field and Pango free is left to the allocator.
// Never use them on a field with several lines inside a wxWindowUpdateLocker.
void set_secret(wxTextCtrl *, const Secret &);           // sends no event
Secret get_secret(const wxTextCtrl *);
void clear_secret(wxTextCtrl *);
// Turning the wheel over a list changes its choice in GTK. On a page that
// scrolls this happens by accident, so the page gets the wheel instead.
void pass_wheel_on(wxChoice *);
void hide_text(wxTextCtrl *, bool hide);                 // dots instead of letters, in a one-line field
bool is_text(const Secret &);                            // else the controls above show nothing
void set_secret(wxStaticText *, const Secret &);
void wrap_secret(wxStaticText *, int width);             // also gives the label its size; good for any text

} // namespace npw
