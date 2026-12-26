// SPDX-License-Identifier: BSD-3-Clause
// What the window shows after it has locked an encrypted vault.
#pragma once
#include "page.hpp"

namespace npw {

class LockedPage : public Page {
public:
    // unlock, close: called after the click is over
    LockedPage(wxWindow *parent, const PageLinks &, Icons &, std::function<void()> unlock, std::function<void()> close);
    void show(const wxString &path, const std::vector<wxString> &interrupted);

private:
    void fill(wxSizer *) override;
    Icons &icons_;
    std::function<void()> unlock_, close_;
    wxString path_;
    std::vector<wxString> interrupted_;      // titles of the dialogs that were open
};

} // namespace npw
