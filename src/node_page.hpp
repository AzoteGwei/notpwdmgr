// SPDX-License-Identifier: BSD-3-Clause
// The pages that show nodes as cards.
#pragma once
#include "otp_view.hpp"
#include "page.hpp"

namespace npw {

class CardPage : public Page {
public:
    CardPage(wxWindow *parent, const PageLinks &links, Icons &icons) : Page(parent, links), icons_(icons) {}
    void leave() override { Page::leave(); vault_ = nullptr; }

protected:
    enum class Card : std::uint8_t {
        Self,      // the content of the node that the page is about
        Child,
        Found,     // a search hit: says where it is
    };
    wxWindow *card(const Node &, Card);
    // Where the clock goes when one of the cards after it has a code.
    void time_bar(wxSizer *);
    wxSizer *path_line(wxWindow *, const std::vector<Node> &way);      // without the last one

    void use(const Vault &v) { vault_ = &v; }
    const Vault &vault() const { return *vault_; }
    Icons &icons() const { return icons_; }

private:
    const Vault *vault_ = nullptr;      // while the page is visible
    Icons &icons_;
    std::shared_ptr<OtpTicker> ticker_ = std::make_shared<OtpTicker>(this);
    OtpTimeBar *time_bar_ = nullptr;    // while the page is filled
};

// One node, or the root, with what is below it.
class NodePage : public CardPage {
public:
    using CardPage::CardPage;
    void show(const Vault &, Id);

private:
    void fill(wxSizer *) override;
    void fill_head(wxSizer *, const std::vector<Node> &way);
    Id id_ = kRoot;
};

struct Search {
    std::string text, tag;              // the first that is set counts: expiring, tag, text
    bool expiring = false;
    bool empty() const { return text.empty() && tag.empty() && !expiring; }
};

class ResultsPage : public CardPage {
public:
    using CardPage::CardPage;
    void show(const Vault &, const Search &);

private:
    void fill(wxSizer *) override;
    Search search_;
};

// "Soon" for the results and for the list of tags.
std::vector<Node> expiring_soon(const Vault &);

} // namespace npw
