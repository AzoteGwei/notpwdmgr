// SPDX-License-Identifier: BSD-3-Clause
// What the right side of the main window can show.
//
// To add a page: derive from Page, give it a show() with what it needs, create
// it hidden in MainFrame's constructor and turn to it with MainFrame::turn_to().
// Pages live as long as the window, so one may keep its state while another is
// visible; content of the vault it has to drop in leave(). When the user chooses
// another language, language_changed() is called.
#pragma once
#include "keys.hpp"
#include "otp_session.hpp"
#include "ui.hpp"

#include <cstdint>
#include <functional>
#include <string>
#include <vector>
#include <wx/scrolwin.h>

namespace npw {

// What can be done with a node that holds a key; the window runs the dialogs.
enum class KeyTask : std::uint8_t { Extend, Replace, Revocation, HotPackage, Manage };

// What a page asks the window to do. Actions run after the event handler
// returns, except add_menu, next_code and files (already deferred by
// accept_files). Another click may have opened a dialog first, in which
// case the deferred action is skipped.
struct PageLinks {
    Defer defer;
    std::function<void(Id)> open;                          // go to a node, or to the root
    std::function<void(const std::string &)> show_tag;
    std::function<void()> back;                            // from the results to the node
    std::function<void()> edit, new_vault, open_vault;
    std::function<void(wxButton *)> add_menu;              // below that button
    std::function<void(const wxArrayString &)> files;      // dropped on the page
    std::function<void()> changed;                         // the page has added something to the vault
    std::function<TakenCode(Id)> next_code;                // take_next_code(); may throw
    std::function<void()> new_key;
    std::function<void(KeyPurpose)> import_key;
    std::function<void(Id, KeyTask)> key;
    std::function<void(const wxString &, const std::string &)> save_public_key;
    std::function<void(Id, const std::string &)> key_expires;      // the last day that was found in the key itself
};

class Page : public wxScrolledWindow {
public:
    Page(wxWindow *parent, const PageLinks &);
    // Another page takes this one's place, or the vault closes. This one is
    // about to be hidden, and hidden controls must not hold content.
    virtual void leave() { clear(); }
    // tr() answers in another language now. Called on the visible page.
    // A page that keeps something the user has typed must not
    // build itself again here, but give its controls new texts.
    virtual void language_changed() { if (built_) build(); }

protected:
    // Replaces everything on the page. What fill() throws is shown as text.
    void build();
    virtual void fill(wxSizer *) = 0;
    void clear();
    void clear(wxWindow *part);          // the same for what is inside one window of the page

    // Labels whose lines are broken again whenever the page changes its width.
    // The margin is what the page needs beside the label.
    void wrap(wxStaticText *, const wxString &whole_text, int margin);
    void wrap(wxStaticText *, const Secret &, int margin);
    virtual void wrap_all();

    const PageLinks &links() const { return links_; }

private:
    struct Text { wxStaticText *label; wxString whole; int margin; };
    struct SecretText { wxStaticText *label; int margin; };     // GTK keeps the text, see wrap_secret()
    const PageLinks &links_;
    bool built_ = false;                // by build(), and not cleared since
    std::vector<Text> texts_;
    std::vector<SecretText> secrets_;
};

class WelcomePage : public Page {
public:
    WelcomePage(wxWindow *parent, const PageLinks &links, Icons &icons) : Page(parent, links), icons_(icons) {}
    void show() { build(); }

private:
    void fill(wxSizer *) override;
    void wrap_all() override;
    wxBoxSizer *intro_ = nullptr, *actions_ = nullptr;
    Icons &icons_;
};

} // namespace npw
