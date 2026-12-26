// SPDX-License-Identifier: BSD-3-Clause
#include "node_page.hpp"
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
    return wxString::Format(expired(day) ? tr("已於 %s 到期") : tr("%s 到期"), U(day));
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
    add(tr("保險庫"), kRoot);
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
        if (is_text_or_save(this, U(n.name), text) && copy_secret(text)) b->SetLabel(tr("已複製"));
    };
    const Action save{tr("另存爲…"), [this, n](wxButton *) { save_file(this, U(n.name), vault().content(n.id)); }};
    const auto content = [&](const Secret &text) {
        auto *value = label(c, "", 1);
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
                if (vault().read_only()) explanation(tr("The vault is read-only, so the counter cannot be stored and there is no code."));
            }
            actions.push_back({tr("Copy"), [code](wxButton *b) { code->copy(b); }});
            if (const wxString whose = code->whose(); !whose.empty()) explanation(whose);
            break;
        } catch (const OtpError &e) { explanation(explain(e.problem)); }
        catch (const Error &e) { explanation(explain(e)); }
        actions.push_back({tr("Copy the stored text"), copy});
        break;
    }
    case Kind::Age: case Kind::Pgp:
    case Kind::Password: {
        auto *value = content(Secret(kDots));
        actions.push_back({tr("顯示"), [this, value, n, hidden = true](wxButton *b) mutable {
            const Secret text = hidden ? vault().content(n.id) : Secret(kDots);
            if (!is_text_or_save(this, U(n.name), text)) return;
            set_secret(value, text);
            hidden = !hidden;
            b->SetLabel(hidden ? tr("顯示") : tr("隱藏"));
            wrap_all();
        }});
        actions.push_back({tr("複製"), copy});
        foot = kind_name(n.kind) + U(" · ") + wxString::Format(tr("改於 %s"), nice_time(n.written).Left(10));
        break;
    }
    case Kind::Recipient:
    case Kind::Memo: {
        // One that cannot be read must not hide the others.
        try {
            const Secret text = vault().content(n.id);
            const bool readable = is_text(text);
            if (readable) content(self ? text.clone() : excerpt(text.view()));
            else explanation(tr("這份備忘不是文字，顯示不了。可以把它另存成文件，用別的程序打開。"));
            actions.push_back(readable ? Action{tr("複製"), copy} : save);
        } catch (const Error &e) { explanation(explain(e)); }
        foot = kind_name(n.kind);
        break;
    }
    case Kind::File:
        v->Add(label(c, nice_size(n.size), 1), 0, wxTOP, gap);
        actions.push_back(save);
        foot = tr("附件");
        break;
    case Kind::None: break;
    }
    if (!self) {
        if (n.children) foot += (foot.empty() ? wxString() : U(" · ")) + wxString::Format(tr("裏面有 %d 項"), n.children);
        if (foot.empty()) foot = tr("空文件夾");
        if (!n.descr.empty()) {
            const wxString d = U(std::string(excerpt(n.descr).view()));
            auto *t = label(c, d, 0, false, true);
            wrap(t, d, side);
            v->Add(t, 0, wxTOP, gap);
        }
        if (!n.expires.empty()) foot += U(" · ⏰ ") + due(n.expires);
        actions.push_back({tr("打開"), [this, id = n.id](wxButton *) { links().open(id); }});
    }
    if (!foot.empty()) v->Add(label(c, foot, -1, false, true), 0, wxTOP, gap);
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
    auto *edit = button(this, tr("編輯…"));
    auto *add = button(this, tr("加子節點 ▾"));
    edit->Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { links().edit(); });
    add->Bind(wxEVT_BUTTON, [this, add](wxCommandEvent &) { links().add_menu(add); });
    add->Enable(!vault().read_only());
    h->Add(edit, 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, FromDIP(8));
    h->Add(add, 0, wxALIGN_CENTER_VERTICAL);
    s->Add(h, 0, wxEXPAND | wxALL, m);
    if (!n.descr.empty()) {
        auto *d = label(this, U(n.descr));
        wrap(d, U(n.descr), 2 * m + FromDIP(8));
        s->Add(d, 0, wxLEFT | wxRIGHT | wxBOTTOM, m);
    }
}

void NodePage::fill(wxSizer *s) {
    const int m = FromDIP(18);
    const std::vector<Node> kids = vault().children(id_);
    if (id_ != kRoot) {
        const auto way = vault().path_to(id_);
        const Node &n = way.back();
        fill_head(s, way);
        time_bar(s);
        if (n.kind != Kind::None) s->Add(card(n, Card::Self), 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, FromDIP(12));
        else if (kids.empty()) s->Add(label(this, tr("這裏還是空的。用「加子節點」，或直接把文件拖進來。"), 0, false, true), 0, wxLEFT, m);
    } else {
        auto *h = new wxBoxSizer(wxHORIZONTAL);
        h->Add(label(this, tr("保險庫"), 7, true), 1, wxALIGN_CENTER_VERTICAL);
        auto *a = button(this, tr("加節點 ▾"));
        a->Enable(!vault().read_only());
        a->Bind(wxEVT_BUTTON, [this, a](wxCommandEvent &) { links().add_menu(a); });
        h->Add(a, 0, wxALIGN_CENTER_VERTICAL);
        s->Add(h, 0, wxEXPAND | wxALL, m);
        time_bar(s);
        if (kids.empty()) s->Add(label(this, tr("還沒有節點。先加一個，比如「PGP」或「帳號」。"), 0, false, true), 0, wxLEFT, m);
    }
    for (std::size_t i = 0; i < std::min(kids.size(), kMostCards); ++i)
        s->Add(card(kids[i], Card::Child), 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, FromDIP(12));
    if (kids.size() > kMostCards)
        s->Add(label(this, wxString::Format(tr("還有 %zu 個沒有鋪開，請在左邊的樹裏看。"), kids.size() - kMostCards), 0, false, true), 0, wxALL, m);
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
        title = wxString::Format(tr("三個月內到期：%zu 項"), found.size());
    } else if (!search_.tag.empty()) {
        found = vault().with_tag(search_.tag);
        title = wxString::Format(tr("標籤「%s」：%zu 項"), U(search_.tag), found.size());
    } else {
        found = vault().search(search_.text);
        title = wxString::Format(tr("搜尋「%s」：%zu 項"), U(search_.text), found.size());
    }
    auto *h = new wxBoxSizer(wxHORIZONTAL);
    h->Add(label(this, title, 4, true), 1, wxALIGN_CENTER_VERTICAL);
    auto *x = button(this, tr("清除"));
    x->Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { links().back(); });
    h->Add(x);
    s->Add(h, 0, wxEXPAND | wxALL, FromDIP(18));
    time_bar(s);
    for (std::size_t i = 0; i < std::min(found.size(), kMostCards); ++i)
        s->Add(card(found[i], Card::Found), 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, FromDIP(12));
}

} // namespace npw
