// SPDX-License-Identifier: BSD-3-Clause
// The list from which the receivers of a message are chosen.
#pragma once
#include "notepad_keys.hpp"
#include "ui.hpp"

#include <functional>
#include <string>
#include <vector>

class wxDataViewCtrl;

namespace npw {

// Why a key cannot receive a message, and what to do.
wxString explain(const NoteKey &);
// "age key", "PGP key"...
wxString key_words(const NoteKey &);

class PeopleList : public wxPanel {
public:
    // The list changes what was chosen itself, and says so after each change.
    // resized: it needs more or less height than before.
    PeopleList(wxWindow *parent, Icons &, const std::vector<NoteKey> &, Receivers &, std::function<void()> changed, std::function<void()> resized);
    void set_filter(const std::string &);
    void refresh();                      // after somebody else has changed what was chosen
    void reload();                       // after judge() has changed the keys

private:
    class Model;
    struct Row {
        const NoteKey *key = nullptr;    // one of the two is set
        const KeyGroup *group = nullptr;
    };
    void toggle(std::size_t row);
    void explain_row();
    bool chosen(const Row &) const;
    bool possible(const Row &) const;
    wxString remark(const Row &) const;

    Icons &icons_;
    const std::vector<NoteKey> &keys_;
    std::vector<KeyGroup> groups_;
    Receivers &receivers_;
    std::function<void()> changed_, resized_;
    std::string filter_;
    std::vector<Row> rows_;
    Model *model_;                       // the control shares it
    wxDataViewCtrl *list_ = nullptr;
    wxStaticText *about_ = nullptr;      // the marked row in a whole sentence
};

} // namespace npw
