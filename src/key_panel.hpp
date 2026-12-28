// SPDX-License-Identifier: BSD-3-Clause
// The card of a node that holds a key, on that node's own page.
#pragma once
#include "background.hpp"
#include "key_words.hpp"
#include "page.hpp"

#include <wx/panel.h>

namespace npw {

// Lives no longer than the page keeps the vault; see Page::leave().
class KeyPanel : public wxPanel {
public:
    KeyPanel(wxScrolledWindow *page, const Vault &, const Node &, const PageLinks &);
    ~KeyPanel() override;
    KeyPanel(const KeyPanel &) = delete;
    KeyPanel &operator=(const KeyPanel &) = delete;
    KeyPanel(KeyPanel &&) = delete;
    KeyPanel &operator=(KeyPanel &&) = delete;

private:
    struct Seen {
        KeyInfo info;
        std::string public_text;         // to give away
        std::optional<PgpError> export_error;
    };
    void inspect();
    void show(const Seen &);
    void show_problem(const wxString &);
    void fill_facts(const KeyInfo &);
    void fill_subkeys(const PgpIdentity &);
    void fill_buttons(const Seen &);
    void fill_private();
    void toggle_private();
    wxStaticText *text(wxWindow *parent, const wxString &, bool dim = false);
    void lay_out();                      // after something has changed its size

    wxScrolledWindow *page_;
    const Vault &vault_;
    const Node node_;
    const PageLinks &links_;
    struct Text { wxStaticText *label; int margin; };
    std::vector<Text> texts_;            // broken again when the width changes
    int width_ = 0;
    wxBoxSizer *body_ = nullptr;
    wxStaticText *dots_ = nullptr;
    wxTextCtrl *secret_ = nullptr;
    wxButton *show_ = nullptr, *copy_secret_ = nullptr;
    Background job_;                     // last: it goes first
};

} // namespace npw
