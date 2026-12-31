// SPDX-License-Identifier: BSD-3-Clause
#include "node_page.hpp"
#include "key_panel.hpp"
#include "messages.hpp"

#include <algorithm>
#include <wx/wrapsizer.h>

namespace npw {
namespace {

constexpr std::string_view kDots = "••••••••••••";        // a hidden password, whatever its length
constexpr std::size_t kMostCards = 200;

// How many bytes the first `most` characters of UTF-8 text take.
std::size_t bytes_of(std::string_view s, std::size_t most) {
    std::size_t at = 0;
    for (; at < s.size(); ++at)
        if ((static_cast<unsigned char>(s[at]) & 0xc0) != 0x80 && most-- == 0) break;
    return at;
}

wxString due(const std::string &day) {
    return wxString::Format(expired(day) ? tr("Expired on %s") : tr("Expires on %s"), U(day));
}

// Keeps a memo card readable: a few lines, none of them endless.
Secret excerpt(std::string_view text) {
    Secret out;
    for (int lines = 0; !text.empty(); ++lines) {
        if (lines) out.push_back('\n');
        if (lines == 6) { out.append("…"); break; }
        const std::string_view line = text.substr(0, text.find('\n'));
        text.remove_prefix(std::min(line.size() + 1, text.size()));
        const std::size_t shown = bytes_of(line, 160);
        out.append(line.substr(0, shown));
        if (shown < line.size()) out.append("…");
    }
    return out;
}

} // namespace

std::vector<Node> expiring_soon(const Vault &v) {
    constexpr int kMonths = 3;
    return v.expiring_by(S(today_plus(0, kMonths)));
}

wxSizer *CardPage::path_line(wxWindow *p, const std::vector<Node> &way) {
    auto *h = new wxWrapSizer(wxHORIZONTAL);
    const auto add = [&](const wxString &t, Id id) {
        auto *l = label(p, t, -1, false, true);
        clickable(l, [this, id] { links().open(id); });
        h->Add(l);
    };
    add(tr("Vault"), kRoot);
    for (std::size_t i = 0; i + 1 < way.size(); ++i) {
        h->Add(label(p, U("  ›  "), -1, false, true));
        add(U(way[i].name), way[i].id);
    }
    return h;
}

void CardPage::time_bar(wxSizer *s) {
    time_bar_ = new OtpTimeBar(this, ticker_, [this] { build(); });
    time_bar_->Hide();
    wrap(time_bar_->hint(), OtpTimeBar::hint_text(), FromDIP(60));
    s->Add(time_bar_, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, FromDIP(12));
}

wxWindow *CardPage::card(const Node &n, Card what) {
    const bool self = what == Card::Self;
    auto *c = new wxPanel(this, wxID_ANY, wxDefaultPosition, wxDefaultSize, wxBORDER_THEME);
    c->SetBackgroundColour(card_colour());
    auto *h = new wxBoxSizer(wxHORIZONTAL);
    auto *pic = new wxStaticBitmap(c, wxID_ANY, icons_.get(this, n, FromDIP(30)));
    h->Add(pic, 0, wxALL | wxALIGN_CENTER_VERTICAL, FromDIP(12));
    auto *v = new wxBoxSizer(wxVERTICAL);
    auto *name = label(c, self ? kind_name(n.kind) : U(n.name), 0, true);
    if (!self) for (wxWindow *w : {static_cast<wxWindow *>(name), static_cast<wxWindow *>(pic)}) clickable(w, [this, id = n.id] { links().open(id); });
    if (what == Card::Found) { auto way = vault().path_to(n.id); if (way.size() > 1) v->Add(path_line(c, way), 0, wxBOTTOM, FromDIP(2)); }
    v->Add(name);
    const int side = FromDIP(360);
    const int gap = FromDIP(4);

    struct Action { wxString text; std::function<void(wxButton *)> run; };
    std::vector<Action> actions;
    const auto copy = [this, n](wxButton *b) {
        const Secret text = vault().content(n.id);
        if (is_text_or_save(this, U(n.name), text) && copy_secret(text)) b->SetLabel(tr("Copied"));
    };
    const Action save{tr("Save as…"), [this, n](wxButton *) { save_file(this, U(n.name), vault().content(n.id)); }};
    const auto content = [&](const Secret &text) {
        auto *value = label(c, "", 1);
        use_mono(value);
        wrap(value, text, side);
        v->Add(value, 0, wxTOP, gap);
        return value;
    };
    const auto explanation = [&](const wxString &text) {
        auto *t = label(c, text, 0, false, true);
        wrap(t, text, side);
        v->Add(t, 0, wxTOP, gap);
    };
    wxString foot;
    switch (n.kind) {
    case Kind::Otp: {
        if (!self) foot = kind_name(n.kind);
        try {
            auto *code = new OtpView(c, Otp::parse(vault().content(n.id).view()), ticker_, self ? 12 : 7);
            v->Add(code, 0, wxTOP, gap);
            if (code->timed()) time_bar_->Show();
            else {
                actions.push_back({tr("Next code"), [this, code, id = n.id](wxButton *) { code->show(links().next_code(id)); }});
                if (vault().read_only()) explanation(tr("This vault is read-only. Generating a code requires saving the new counter value. Reopen the vault with write access."));
            }
            actions.push_back({tr("Copy"), [code](wxButton *b) { code->copy(b); }});
            if (const wxString whose = code->whose(); !whose.empty()) explanation(whose);
            break;
        } catch (const OtpError &e) { explanation(explain(e.problem)); }
        catch (const Error &e) { explanation(explain(e)); }
        actions.push_back({tr("Copy stored text"), copy});
        break;
    }
    case Kind::Age: case Kind::Recipient: case Kind::Pgp: case Kind::Ssh:
        // Only what may be given away: the rest is on the node's own page.
        try {
            KeyGlance key = glance_words(n.kind, vault().content(n.id));
            explanation(key.line);
            if (!key.public_key.empty())
                actions.push_back({tr("Copy public key"), [t = std::make_shared<const Secret>(std::move(key.public_key))](wxButton *b) { if (copy_secret(*t)) b->SetLabel(tr("Copied")); }});
        } catch (const Error &e) { explanation(explain(e)); }
        foot = kind_name(n.kind);
        break;
    case Kind::Password: {
        auto *value = content(Secret(kDots));
        actions.push_back({tr("Show"), [this, value, n, hidden = true](wxButton *b) mutable {
            const Secret text = hidden ? vault().content(n.id) : Secret(kDots);
            if (!is_text_or_save(this, U(n.name), text)) return;
            set_secret(value, text);
            hidden = !hidden;
            b->SetLabel(hidden ? tr("Show") : tr("Hide"));
            wrap_all();
        }});
        actions.push_back({tr("Copy"), copy});
        foot = kind_name(n.kind) + U(" · ") + wxString::Format(tr("modified on %s"), nice_time(n.written).Left(10));
        break;
    }
    case Kind::Memo: {
        // One that cannot be read must not hide the others.
        try {
            const Secret text = vault().content(n.id);
            const bool readable = is_text(text);
            if (readable) content(self ? text.clone() : excerpt(text.view()));
            else explanation(tr("This memo can’t be displayed as text. Save it as a file to open it in another app."));
            actions.push_back(readable ? Action{tr("Copy"), copy} : save);
        } catch (const Error &e) { explanation(explain(e)); }
        foot = kind_name(n.kind);
        break;
    }
    case Kind::File:
        v->Add(label(c, nice_size(n.size), 1), 0, wxTOP, gap);
        actions.push_back(save);
        foot = tr("Attachment");
        break;
    case Kind::None: break;
    }
    if (!self) {
        if (n.children) foot += (foot.empty() ? wxString() : U(" · ")) + wxString::Format(trn("%d item inside", "%d items inside", n.children), n.children);
        if (foot.empty()) foot = tr("Empty folder");
        if (!n.descr.empty()) {
            const wxString d = U(std::string(excerpt(n.descr).view()));
            auto *t = label(c, d, 0, false, true);
            wrap(t, d, side);
            v->Add(t, 0, wxTOP, gap);
        }
        if (!n.expires.empty()) foot += U(" · ⏰ ") + due(n.expires);
        actions.push_back({tr("Open"), [this, id = n.id](wxButton *) { links().open(id); }});
    }
    if (!foot.empty()) {
        auto *last = label(c, foot, -1, false, true);
        wrap(last, foot, side);
        v->Add(last, 0, wxTOP, gap);
    }
    h->Add(v, 1, wxTOP | wxBOTTOM | wxALIGN_CENTER_VERTICAL, FromDIP(10));
    for (Action &a : actions) {
        auto *b = button(c, a.text);
        b->Bind(wxEVT_BUTTON, [this, b, run = std::move(a.run)](wxCommandEvent &) mutable { attempt(this, [&] { run(b); }); });
        h->Add(b, 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, FromDIP(8));
    }
    c->SetSizer(h);
    return c;
}

// ---- one node ----

void NodePage::show(const Vault &v, Id id) {
    use(v);
    id_ = id;
    build();
}

void NodePage::fill_head(wxSizer *s, const std::vector<Node> &way) {
    const int m = FromDIP(18);
    const Node &n = way.back();
    s->Add(path_line(this, way), 0, wxEXPAND | wxLEFT | wxRIGHT | wxTOP, m);
    auto *h = new wxBoxSizer(wxHORIZONTAL);
    h->Add(new wxStaticBitmap(this, wxID_ANY, icons().get(this, n, FromDIP(48))), 0, wxRIGHT | wxALIGN_CENTER_VERTICAL, FromDIP(14));
    auto *v = new wxBoxSizer(wxVERTICAL);
    auto *title = label(this, U(n.name), 7, true);
    v->Add(title);
    wrap(title, U(n.name), FromDIP(330));
    auto *t = new wxWrapSizer(wxHORIZONTAL, wxREMOVE_LEADING_SPACES);
    for (const auto &g : vault().tags(n.id)) t->Add(chip(this, U(g), [this, g] { links().show_tag(g); }), 0, wxRIGHT, FromDIP(6));
    if (!n.expires.empty()) {
        auto *x = label(this, U("⏰ ") + due(n.expires));
        if (expired(n.expires)) x->SetForegroundColour(wxColour(200, 40, 40));
        t->Add(x);
    }
    v->Add(t, 0, wxTOP, FromDIP(4));
    h->Add(v, 1, wxALIGN_CENTER_VERTICAL);
    auto *edit = button(this, vault().read_only() ? tr("Details…") : tr("Edit…"));
    edit->Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { links().edit(); });
    h->Add(edit, 0, wxALIGN_CENTER_VERTICAL);
    if (!vault().read_only()) {
        auto *add = button(this, tr("Add…"));
        add->Bind(wxEVT_BUTTON, [this, add](wxCommandEvent &) { links().add_menu(add); });
        h->Add(add, 0, wxALIGN_CENTER_VERTICAL | wxLEFT, FromDIP(8));
    }
    s->Add(h, 0, wxEXPAND | wxALL, m);
    if (!n.descr.empty()) {
        auto *d = label(this, U(n.descr));
        wrap(d, U(n.descr), 2 * m + FromDIP(8));
        s->Add(d, 0, wxLEFT | wxRIGHT | wxBOTTOM, m);
    }
}

void NodePage::fill(wxSizer *s) {
    const int m = FromDIP(18);
    const auto hint = [&](const wxString &message, int borders = wxLEFT | wxRIGHT) {
        auto *line = label(this, message, 0, false, true);
        wrap(line, message, 2 * m + FromDIP(8));
        s->Add(line, 0, borders, m);
    };
    const std::vector<Node> kids = vault().children(id_);
    if (id_ != kRoot) {
        const auto way = vault().path_to(id_);
        const Node &n = way.back();
        fill_head(s, way);
        time_bar(s);
        if (holds_key(n.kind)) s->Add(new KeyPanel(this, vault(), n, links()), 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, FromDIP(12));
        else if (n.kind != Kind::None) s->Add(card(n, Card::Self), 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, FromDIP(12));
        else if (kids.empty()) hint(vault().read_only() ? tr("Empty folder") : tr("Choose “Add…” or drop files here."));
    } else {
        auto *h = new wxBoxSizer(wxHORIZONTAL);
        h->Add(label(this, tr("Vault"), 7, true), 1, wxALIGN_CENTER_VERTICAL);
        auto *a = button(this, tr("Add…"));
        a->Enable(!vault().read_only());
        a->Bind(wxEVT_BUTTON, [this, a](wxCommandEvent &) { links().add_menu(a); });
        h->Add(a, 0, wxALIGN_CENTER_VERTICAL);
        s->Add(h, 0, wxEXPAND | wxALL, m);
        time_bar(s);
        if (kids.empty())
            hint(vault().read_only() ? tr("This vault is read-only and contains no items.")
                                     : tr("Your vault is empty. Choose “Add…” to add a password, key or attachment."));
    }
    for (std::size_t i = 0; i < std::min(kids.size(), kMostCards); ++i)
        s->Add(card(kids[i], Card::Child), 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, FromDIP(12));
    if (kids.size() > kMostCards) {
        const std::size_t more = kids.size() - kMostCards;
        hint(wxString::Format(trn("See the list on the left for %zu more item.", "See the list on the left for %zu more items.", more), more), wxALL);
    }
}

// ---- search results ----

void ResultsPage::show(const Vault &v, const Search &search) {
    use(v);
    search_ = search;
    build();
}

void ResultsPage::fill(wxSizer *s) {
    std::vector<Node> found;
    wxString title;
    if (search_.expiring) {
        found = expiring_soon(vault());
        title = wxString::Format(trn("Expires within three months: %zu item", "Expires within three months: %zu items", found.size()), found.size());
    } else if (!search_.tag.empty()) {
        found = vault().with_tag(search_.tag);
        title = wxString::Format(trn("Tag “%s”: %zu item", "Tag “%s”: %zu items", found.size()), U(search_.tag), found.size());
    } else {
        found = vault().search(search_.text);
        title = wxString::Format(trn("Search “%s”: %zu item", "Search “%s”: %zu items", found.size()), U(search_.text), found.size());
    }
    auto *h = new wxBoxSizer(wxHORIZONTAL);
    h->Add(label(this, title, 4, true), 1, wxALIGN_CENTER_VERTICAL);
    auto *x = button(this, tr("Clear"));
    x->Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { links().back(); });
    h->Add(x);
    s->Add(h, 0, wxEXPAND | wxALL, FromDIP(18));
    time_bar(s);
    for (std::size_t i = 0; i < std::min(found.size(), kMostCards); ++i)
        s->Add(card(found[i], Card::Found), 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, FromDIP(12));
}

} // namespace npw
