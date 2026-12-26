// SPDX-License-Identifier: BSD-3-Clause
// Asks where in the tree a result of the Notepad should go, and under which name.
#pragma once
#include "ui.hpp"

#include <string>
#include <wx/treectrl.h>

namespace npw {

class NoteStoreDialog : public wxDialog {
public:
    // Nothing is stored before the user has pressed the button. The content has
    // to live as long as the dialog.
    NoteStoreDialog(wxWindow *parent, Vault &, Icons &, const wxString &name, Kind, const Secret &content);
    const std::string &name() const { return stored_as_; }      // after wxID_OK

private:
    void fill_tree();
    Id chosen() const;
    void store();

    Vault &vault_;
    Icons &icons_;
    const Kind kind_;
    const Secret &content_;
    std::string stored_as_;
    wxTextCtrl *name_ = nullptr;
    wxTreeCtrl *tree_ = nullptr;
};

} // namespace npw
