// SPDX-License-Identifier: BSD-3-Clause
// The icon page of the edit window, and the suggestion on its first page.
#pragma once
#include "icon_catalogue.hpp"
#include "ui.hpp"

#include <functional>
#include <list>
#include <map>
#include <optional>
#include <string>
#include <vector>
#include <wx/panel.h>
#include <wx/scrolwin.h>
#include <wx/timer.h>

class wxSearchCtrl;

namespace npw {

// Thousands of icons, of which only the visible ones are ever drawn. They are
// drawn between events, so that scrolling does not wait for them.
class IconGrid : public wxScrolledWindow {
public:
    explicit IconGrid(wxWindow *parent);
    void show(std::vector<IconOffer>);
    void mark(const std::optional<IconOffer> &);           // the chosen one
    void focus_first();
    using Told = std::function<void(const IconOffer &)>;
    void on_choose(Told f) { chosen_told_ = std::move(f); }
    void on_look(Told f) { look_told_ = std::move(f); }    // the pointer or the keyboard is there

private:
    int columns() const;
    int cell() const { return FromDIP(44); }
    wxRect place(int index) const;                         // in the window, scrolled
    int at(wxPoint) const;                                 // -1: none
    void resize();
    void paint(wxPaintEvent &);
    void draw_some(wxIdleEvent &);
    void key(wxKeyEvent &);
    void go(int index);
    void choose(int index);

    struct Picture { wxBitmap bitmap; std::list<std::string>::iterator used; };
    const wxBitmap *picture(const std::string &key);       // null: not drawn yet
    std::map<std::string, Picture> pictures_;
    std::list<std::string> recent_;                        // of pictures_, the last used one first
    std::vector<int> waiting_;                             // visible, and not drawn yet
    std::vector<IconOffer> offers_;
    std::optional<IconOffer> chosen_;
    Told chosen_told_, look_told_;
    int cursor_ = 0;
};

class IconPicker : public wxPanel {
public:
    // `icon` as in Node::icon
    IconPicker(wxWindow *parent, Icons &, std::string icon, Kind);

    void set_kind(Kind);                                   // the automatic icon depends on it
    bool automatic() const { return icon_.empty() && png_.empty(); }
    const std::optional<IconOffer> &chosen() const { return chosen_; }      // in this window
    void choose(const IconOffer &);
    void choose_automatic();

    // What to store. A new picture is not in the vault yet: `png` has it, and
    // `icon` is what the node had, so that a failed save leaves nothing behind.
    const std::string &icon() const { return icon_; }
    const std::string &png() const { return png_; }
    wxBitmap picture(int size) const;
    void on_change(std::function<void()> f) { change_told_ = std::move(f); }

private:
    void find();
    void changed();
    void fill_sources();
    void load_pack();
    void choose_file();
    std::optional<IconSource> source() const;

    Icons &icons_;
    std::function<void()> change_told_;
    std::string icon_, before_, png_;
    Kind kind_;
    std::optional<IconOffer> chosen_;
    wxStaticBitmap *preview_ = nullptr;
    wxStaticText *what_ = nullptr, *look_ = nullptr;
    wxButton *auto_ = nullptr;
    wxSearchCtrl *search_ = nullptr;
    wxChoice *sources_ = nullptr;
    IconGrid *grid_ = nullptr;
    wxTimer wait_;
};

// "Suggested icon: GitHub [Use it]". Does nothing by itself.
class IconSuggestion : public wxPanel {
public:
    IconSuggestion(wxWindow *parent, IconPicker &);
    // After any of them, or the choice in the picker, has changed.
    void update(const wxString &name, const wxString &issuer);

private:
    IconPicker &picker_;
    std::optional<IconOffer> offer_;
    bool used_ = false;                                    // by the button here
    wxStaticBitmap *picture_ = nullptr;
    wxStaticText *text_ = nullptr;
    wxButton *use_ = nullptr;
    void refresh();
};

wxImage draw_svg(const std::string &svg, int px);          // not Ok when it is broken

} // namespace npw
