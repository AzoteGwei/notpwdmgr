// SPDX-License-Identifier: BSD-3-Clause
// Asks where in the tree a result of the Notepad should go, and under which name.
#pragma once
#include "ui.hpp"

#include <memory>
#include <string>
#include <wx/treectrl.h>

namespace npw {

class NoteStoreDialog : public wxDialog {
public:
    // Nothing is stored before the user has pressed the button.
    NoteStoreDialog(wxWindow *parent, Vault &, Icons &, const wxString &name, Kind, std::shared_ptr<const Secret> content);
    // The vault is closing, because its volume went away for example. The dialog
    // forgets the vault and the content, and ends as if it was cancelled.
    void give_up();
    const std::string &name() const { return stored_as_; }      // after wxID_OK

private:
    void fill_tree();
    Id chosen() const;
    void store();

    Vault *vault_;                       // null after give_up()
    Icons &icons_;
    const Kind kind_;
    std::shared_ptr<const Secret> content_;
    std::string stored_as_;
    wxTextCtrl *name_ = nullptr;
    wxTreeCtrl *tree_ = nullptr;
};

} // namespace npw
