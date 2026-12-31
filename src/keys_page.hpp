// SPDX-License-Identifier: BSD-3-Clause
// All keys and recipients of the vault in one table.
#pragma once
#include "background.hpp"
#include "key_words.hpp"
#include "page.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

class wxListCtrl;
class wxSearchCtrl;

namespace npw {

class KeysPage : public Page {
public:
    KeysPage(wxWindow *parent, const PageLinks &links, Icons &icons) : Page(parent, links), icons_(icons) {}
    void show(const Vault &);
    void leave() override;
    void language_changed() override;

private:
    enum Column : std::uint8_t { Name, Type, Key, Expires, Uses, Where };
    enum Filter : std::uint8_t { All, Own, Recipients, Attention };
    struct Row {
        Node node;
        std::string place;               // the names above it
        std::optional<KeyInfo> info;     // empty until it has been looked at
        bool unreadable = false;
    };
    void fill(wxSizer *) override;
    void fit_columns();
    void inspect_all();
    void arrange();                      // filters, sorts and shows the rows again
    void show_row(long at, const Row &);
    static wxString cell(const Row &, Column);
    bool wanted(const Row &) const;
    void open_selected();

    Icons &icons_;
    const Vault *vault_ = nullptr;       // while the page is visible
    std::vector<Row> rows_;
    std::vector<std::size_t> shown_;     // positions in rows_, in the order of the table
    std::size_t waiting_ = 0;

    wxStaticText *title_ = nullptr;
    std::array<wxButton *, 3> actions_{};
    wxSearchCtrl *find_ = nullptr;
    wxChoice *which_ = nullptr;
    wxListCtrl *list_ = nullptr;
    wxStaticText *count_ = nullptr;
    // These stay as the user left them, also while another page is visible.
    Column sorted_by_ = Name;
    bool ascending_ = true;
    Filter filter_ = All;
    wxString text_;
    Background job_;
};

} // namespace npw
