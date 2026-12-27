// SPDX-License-Identifier: BSD-3-Clause
#include "icon_picker.hpp"
#include "messages.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <utility>
#include <wx/bmpbndl.h>
#include <wx/choice.h>
#include <wx/dcbuffer.h>
#include <wx/filename.h>
#include <wx/mstream.h>
#include <wx/srchctrl.h>
#include <wx/wrapsizer.h>

namespace npw {
namespace {

constexpr int kStored = 128;                     // pixels, as Icons::shrink_png does it

std::string key_of(const IconOffer &o) {
    return std::to_string(static_cast<int>(o.source)) + (o.emoji.empty() ? o.name : o.emoji);
}

wxString set_name(IconSource s) {
    switch (s) {
    case IconSource::Twemoji: return "Twemoji";
    case IconSource::Lucide: return "Lucide";
    case IconSource::Simple: return "Simple Icons";
    case IconSource::Pack: break;
    }
    const IconPack *pack = IconCatalogue::get().pack();
    return pack && !pack->name().empty() ? U(pack->name()) : tr("Your icon pack");
}

std::string png_of(const wxImage &img) {
    wxMemoryOutputStream out;
    if (!img.SaveFile(out, wxBITMAP_TYPE_PNG)) return {};
    std::string png(out.GetSize(), '\0');
    out.CopyTo(png.data(), png.size());
    return png;
}

} // namespace

wxImage draw_svg(const std::string &svg, int px) {
    if (svg.empty()) return {};
    const wxLogNull quiet;
    const wxSize box(px, px);
    const wxBitmapBundle b = wxBitmapBundle::FromSVG(svg.c_str(), box);
    return b.IsOk() ? b.GetBitmap(box).ConvertToImage() : wxImage();
}

// ---- the grid ----

IconGrid::IconGrid(wxWindow *parent)
    : wxScrolledWindow(parent, wxID_ANY, wxDefaultPosition, wxDefaultSize, wxBORDER_THEME | wxVSCROLL | wxWANTS_CHARS) {
    SetBackgroundStyle(wxBG_STYLE_PAINT);
    SetBackgroundColour(card_colour());
    SetScrollRate(0, cell());
    Bind(wxEVT_PAINT, &IconGrid::paint, this);
    Bind(wxEVT_IDLE, &IconGrid::draw_some, this);
    Bind(wxEVT_KEY_DOWN, &IconGrid::key, this);
    Bind(wxEVT_SIZE, [this](wxSizeEvent &e) { e.Skip(); resize(); });
    for (const auto &type : {wxEVT_SET_FOCUS, wxEVT_KILL_FOCUS}) Bind(type, [this](wxFocusEvent &e) { e.Skip(); Refresh(); });
    Bind(wxEVT_LEFT_DOWN, [this](wxMouseEvent &e) {
        SetFocus();
        if (const int i = at(e.GetPosition()); i >= 0) { go(i); choose(i); }
    });
    Bind(wxEVT_MOTION, [this](wxMouseEvent &e) {
        if (const int i = at(e.GetPosition()); i >= 0 && look_told_) look_told_(offers_[i]);
    });
}

int IconGrid::columns() const { return std::max(1, GetClientSize().x / cell()); }

wxRect IconGrid::place(int i) const {
    const wxPoint p = CalcScrolledPosition(wxPoint(i % columns() * cell(), i / columns() * cell()));
    return {p, wxSize(cell(), cell())};
}

int IconGrid::at(wxPoint p) const {
    const wxPoint q = CalcUnscrolledPosition(p);
    const int column = q.x / cell(), i = q.y / cell() * columns() + column;
    return column < columns() && i < static_cast<int>(offers_.size()) ? i : -1;
}

void IconGrid::resize() {
    const int rows = (static_cast<int>(offers_.size()) + columns() - 1) / columns();
    SetVirtualSize(wxSize(GetClientSize().x, rows * cell()));
    Refresh();
}

void IconGrid::show(std::vector<IconOffer> offers) {
    offers_ = std::move(offers);
    cursor_ = 0;
    Scroll(0, 0);
    resize();
}

void IconGrid::mark(const std::optional<IconOffer> &o) {
    chosen_ = o;
    Refresh();
}

void IconGrid::focus_first() {
    if (offers_.empty()) return;
    SetFocus();
    go(0);
}

const wxBitmap *IconGrid::picture(const std::string &key) {
    const auto it = pictures_.find(key);
    if (it == pictures_.end()) return nullptr;
    recent_.splice(recent_.begin(), recent_, it->second.used);
    return &it->second.bitmap;
}

void IconGrid::paint(wxPaintEvent &) {
    wxAutoBufferedPaintDC dc(this);
    dc.SetBackground(card_colour());
    dc.Clear();
    waiting_.clear();
    const int first = std::max(0, CalcUnscrolledPosition(wxPoint(0, 0)).y / cell() * columns());
    const int last = std::min(static_cast<int>(offers_.size()), first + (GetClientSize().y / cell() + 2) * columns());
    const int pad = FromDIP(6);
    dc.SetBrush(*wxTRANSPARENT_BRUSH);
    for (int i = first; i < last; ++i) {
        const wxRect r = place(i);
        if (chosen_ == offers_[i]) {
            dc.SetPen(*wxTRANSPARENT_PEN);
            dc.SetBrush(chip_colour());
            dc.DrawRectangle(r);
            dc.SetBrush(*wxTRANSPARENT_BRUSH);
        }
        if (const wxBitmap *b = picture(key_of(offers_[i]))) {
            if (b->IsOk()) dc.DrawBitmap(*b, r.x + pad, r.y + pad, true);
        } else waiting_.push_back(i);
        if (i == cursor_ && HasFocus()) {
            dc.SetPen(wxPen(wxSystemSettings::GetColour(wxSYS_COLOUR_HIGHLIGHT), FromDIP(2)));
            dc.DrawRectangle(wxRect(r).Deflate(FromDIP(2)));
        }
    }
}

// Draws for a few milliseconds and lets the next event in.
void IconGrid::draw_some(wxIdleEvent &e) {
    e.Skip();
    if (waiting_.empty()) return;
    constexpr std::size_t kKeep = 600;           // more than fits into any window
    constexpr auto kSlice = std::chrono::milliseconds(12);
    const auto begin = std::chrono::steady_clock::now();
    const double scale = GetContentScaleFactor();
    const int px = std::max(1, static_cast<int>(FromDIP(32) * scale));
    std::ranges::reverse(waiting_);              // from the top
    while (!waiting_.empty() && std::chrono::steady_clock::now() - begin < kSlice) {
        const int i = waiting_.back();
        waiting_.pop_back();
        const std::string key = key_of(offers_[i]);
        if (pictures_.contains(key)) continue;
        const wxImage img = draw_svg(IconCatalogue::get().svg(offers_[i]), px);
        recent_.push_front(key);
        pictures_[key] = {img.IsOk() ? wxBitmap(img, wxBITMAP_SCREEN_DEPTH, scale) : wxBitmap(), recent_.begin()};
        RefreshRect(place(i));
    }
    std::ranges::reverse(waiting_);
    for (; pictures_.size() > kKeep; recent_.pop_back()) pictures_.erase(recent_.back());
    if (!waiting_.empty()) e.RequestMore();
}

void IconGrid::go(int i) {
    if (offers_.empty()) return;
    cursor_ = std::clamp(i, 0, static_cast<int>(offers_.size()) - 1);
    const int row = cursor_ / columns(), top = GetViewStart().y, rows = std::max(1, GetClientSize().y / cell());
    if (row < top) Scroll(0, row);
    else if (row >= top + rows) Scroll(0, row - rows + 1);
    Refresh();
    if (look_told_) look_told_(offers_[cursor_]);
}

void IconGrid::choose(int i) {
    if (i >= 0 && i < static_cast<int>(offers_.size()) && chosen_told_) chosen_told_(offers_[i]);
}

void IconGrid::key(wxKeyEvent &e) {
    const int page = std::max(1, GetClientSize().y / cell()) * columns();
    switch (e.GetKeyCode()) {
    case WXK_LEFT: go(cursor_ - 1); break;
    case WXK_RIGHT: go(cursor_ + 1); break;
    case WXK_UP: if (cursor_ >= columns()) go(cursor_ - columns()); break;
    case WXK_DOWN: go(cursor_ + columns()); break;
    case WXK_PAGEUP: go(cursor_ - page); break;
    case WXK_PAGEDOWN: go(cursor_ + page); break;
    case WXK_HOME: go(0); break;
    case WXK_END: go(static_cast<int>(offers_.size()) - 1); break;
    case WXK_SPACE: case WXK_RETURN: case WXK_NUMPAD_ENTER: choose(cursor_); break;
    // wxWANTS_CHARS takes these from the dialog
    case WXK_TAB: Navigate(e.ShiftDown() ? wxNavigationKeyEvent::IsBackward : wxNavigationKeyEvent::IsForward); break;
    default: e.Skip();
    }
}

// ---- the page ----

IconPicker::IconPicker(wxWindow *parent, Icons &icons, std::string icon, Kind kind)
    : wxPanel(parent), icons_(icons), icon_(std::move(icon)), before_(icon_), kind_(kind), wait_(this) {
    const int gap = FromDIP(8);
    auto *v = new wxBoxSizer(wxVERTICAL);
    auto *top = new wxBoxSizer(wxHORIZONTAL);
    preview_ = new wxStaticBitmap(this, wxID_ANY, picture(FromDIP(48)));
    top->Add(preview_, 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, FromDIP(14));
    what_ = label(this, "");
    what_->SetWindowStyle(wxST_ELLIPSIZE_END);
    top->Add(what_, 1, wxALIGN_CENTER_VERTICAL | wxRIGHT, gap);
    auto_ = button(this, tr("Use the automatic icon"));
    top->Add(auto_, 0, wxALIGN_CENTER_VERTICAL);
    v->Add(top, 0, wxEXPAND);

    auto *row = new wxBoxSizer(wxHORIZONTAL);
    search_ = new wxSearchCtrl(this, wxID_ANY);
    search_->SetDescriptiveText(tr("Search all icons"));
    search_->ShowCancelButton(true);
    row->Add(search_, 1, wxALIGN_CENTER_VERTICAL | wxRIGHT, gap);
    row->Add(sources_ = new wxChoice(this, wxID_ANY), 0, wxALIGN_CENTER_VERTICAL);
    v->Add(row, 0, wxEXPAND | wxTOP, gap);

    v->Add(grid_ = new IconGrid(this), 1, wxEXPAND | wxTOP, gap);
    look_ = label(this, " ", 0, false, true);
    look_->SetWindowStyle(wxST_ELLIPSIZE_END);
    v->Add(look_, 0, wxEXPAND | wxTOP, gap / 2);

    auto *own = new wxWrapSizer(wxHORIZONTAL, wxREMOVE_LEADING_SPACES);
    auto *pack = button(this, tr("Load an Aegis icon pack…"));
    auto *file = button(this, tr("Choose a PNG picture…"));
    for (wxButton *b : {pack, file}) own->Add(b, 0, wxRIGHT | wxTOP, gap);
    v->Add(own, 0, wxEXPAND);
    auto *law = label(this, tr("Brand logos are trademarks of their owners, who have nothing to do with this program."), -1, false, true);
    v->Add(law, 0, wxEXPAND | wxTOP, gap);
    auto *o = new wxBoxSizer(wxVERTICAL);
    o->Add(v, 1, wxEXPAND | wxLEFT | wxTOP, FromDIP(14));
    SetSizer(o);
    // By the width of the page, not of the label: breaking the lines changes
    // that one, and the two would chase each other for ever.
    Bind(wxEVT_SIZE, [this, law, text = law->GetLabelText(), width = 0](wxSizeEvent &e) mutable {
        e.Skip();
        const int now = GetClientSize().x - FromDIP(14);
        if (now <= 0 || std::exchange(width, now) == now) return;
        CallAfter([this, law, text, now] { law->SetLabelText(text); law->Wrap(now); Layout(); });
    });

    auto_->Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { choose_automatic(); });
    search_->Bind(wxEVT_TEXT, [this](wxCommandEvent &) { wait_.StartOnce(120); });
    search_->Bind(wxEVT_SEARCH_CANCEL, [this](wxCommandEvent &) { search_->Clear(); });
    // Enter would close the window. Here it goes on to what was found.
    for (const auto &type : {wxEVT_SEARCH, wxEVT_TEXT_ENTER})
        search_->Bind(type, [this](wxCommandEvent &) { wait_.Stop(); find(); grid_->focus_first(); });
    search_->Bind(wxEVT_CHAR_HOOK, [this](wxKeyEvent &e) {
        if (e.GetKeyCode() == WXK_DOWN) grid_->focus_first(); else e.Skip();
    });
    Bind(wxEVT_TIMER, [this](wxTimerEvent &) { find(); });
    sources_->Bind(wxEVT_CHOICE, [this](wxCommandEvent &) { find(); });
    pack->Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { attempt(this, [this] { load_pack(); }); });
    file->Bind(wxEVT_BUTTON, [this](wxCommandEvent &) { attempt(this, [this] { choose_file(); }); });
    grid_->on_choose([this](const IconOffer &offer) { attempt(this, [&] { choose(offer); }); });
    grid_->on_look([this](const IconOffer &offer) { look_->SetLabelText(U(offer.title) + U(" — ") + set_name(offer.source)); });
    fill_sources();
    find();
    changed();
}

void IconPicker::fill_sources() {
    sources_->Clear();
    sources_->Append(tr("All icons"));
    for (const IconSource s : {IconSource::Twemoji, IconSource::Lucide, IconSource::Simple}) sources_->Append(set_name(s));
    if (IconCatalogue::get().pack()) sources_->Append(set_name(IconSource::Pack));
    sources_->SetSelection(0);
}

std::optional<IconSource> IconPicker::source() const {
    const int at = sources_->GetSelection();
    return at < 1 ? std::nullopt : std::optional(static_cast<IconSource>(at - 1));
}

void IconPicker::find() {
    auto found = IconCatalogue::get().find(S(search_->GetValue()), source());
    const std::size_t count = found.size();
    look_->SetLabelText(count ? wxString::Format(trn("%zu icon. Click it, or use the arrow keys and the space bar.", "%zu icons. Click one, or use the arrow keys and the space bar.", count), count)
                              : tr("Nothing found. Some brands are missing here, such as Microsoft and Amazon; an Aegis icon pack may have them."));
    grid_->show(std::move(found));
}

wxBitmap IconPicker::picture(int size) const {
    if (!png_.empty()) {
        wxMemoryInputStream in(png_.data(), png_.size());
        wxImage img;
        const double scale = GetContentScaleFactor();
        const int px = std::max(1, static_cast<int>(size * scale));
        if (img.LoadFile(in, wxBITMAP_TYPE_PNG)) return {img.Scale(px, px, wxIMAGE_QUALITY_HIGH), wxBITMAP_SCREEN_DEPTH, scale};
    }
    Node n;
    n.icon = icon_;
    n.kind = kind_;
    return icons_.get(this, n, size);
}

void IconPicker::changed() {
    preview_->SetBitmap(picture(FromDIP(48)));
    wxString what;
    if (automatic()) what = tr("Automatic, by kind of content");
    else if (chosen_) what = U(chosen_->title) + U(" — ") + set_name(chosen_->source);
    else if (icon_.starts_with("e:")) what = tr("An emoji");
    else if (!png_.empty()) what = tr("Your own picture");
    else what = tr("A picture from the vault");
    what_->SetLabelText(what);
    auto_->Enable(!automatic());
    std::optional<IconOffer> marked = chosen_;
    if (!marked && icon_.starts_with("e:"))
        for (const IconOffer &o : IconCatalogue::get().find("", IconSource::Twemoji))
            if (o.emoji == std::string_view(icon_).substr(2)) { marked = o; what_->SetLabelText(U(o.title) + U(" — ") + set_name(o.source)); break; }
    grid_->mark(marked);
    Layout();
    if (change_told_) change_told_();
}

void IconPicker::set_kind(Kind k) {
    if (std::exchange(kind_, k) != k && automatic()) changed();
}

void IconPicker::choose(const IconOffer &o) {
    if (o.source == IconSource::Twemoji) {       // the vault has a form for these, which follows the icon style
        png_.clear();
        icon_ = "e:" + o.emoji;
    } else {
        const wxImage img = draw_svg(IconCatalogue::get().svg(o), kStored);
        std::string png = img.IsOk() ? png_of(img) : std::string();
        if (png.empty()) throw Complaint(explain(PackProblem::BadSvg));
        png_ = std::move(png);
        icon_ = before_;
    }
    chosen_ = o;
    changed();
}

void IconPicker::choose_automatic() {
    png_.clear();
    icon_.clear();
    chosen_.reset();
    changed();
}

void IconPicker::load_pack() {
    FileDialog d(this, tr("Choose the zip file of an Aegis icon pack"), "", "", tr("Icon packs (*.zip)|*.zip;*.ZIP|All files|*"), wxFD_OPEN | wxFD_FILE_MUST_EXIST);
    if (d.ShowModal() != wxID_OK) return;
    // Before the whole file is read
    if (const wxULongLong size = wxFileName::GetSize(d.GetPath()); size != wxInvalidSize && size > kMaxPack) throw PackError(PackProblem::TooLarge);
    Secret zip;
    if (!read_file(this, d.GetPath(), zip)) return;
    {
        const wxBusyCursor busy;
        IconCatalogue::get().load_pack(std::string(zip.view()));
    }
    fill_sources();
    sources_->SetSelection(static_cast<int>(sources_->GetCount()) - 1);
    search_->ChangeValue("");
    find();
    const std::size_t skipped = IconCatalogue::get().pack()->skipped();
    if (skipped) look_->SetLabelText(wxString::Format(trn("Loaded, but %zu icon of the pack cannot be used. The pack stays in memory until the program closes.", "Loaded, but %zu icons of the pack cannot be used. The pack stays in memory until the program closes.", skipped), skipped));
    else look_->SetLabelText(tr("Loaded. The pack stays in memory until the program closes; the vault gets only the icons that you choose."));
    grid_->SetFocus();
}

void IconPicker::choose_file() {
    FileDialog d(this, tr("Choose a PNG picture"), "", "", tr("PNG pictures|*.png;*.PNG"), wxFD_OPEN | wxFD_FILE_MUST_EXIST);
    if (d.ShowModal() != wxID_OK) return;
    png_ = Icons::shrink_png(d.GetPath());
    icon_ = before_;
    chosen_.reset();
    changed();
}

// ---- the suggestion ----

IconSuggestion::IconSuggestion(wxWindow *parent, IconPicker &picker) : wxPanel(parent), picker_(picker) {
    auto *h = new wxBoxSizer(wxHORIZONTAL);
    picture_ = new wxStaticBitmap(this, wxID_ANY, picker.picture(FromDIP(22)));
    h->Add(picture_, 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, FromDIP(8));
    text_ = label(this, "", 0, false, true);
    h->Add(text_, 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, FromDIP(10));
    use_ = button(this, tr("Use this icon"));
    h->Add(use_, 0, wxALIGN_CENTER_VERTICAL);
    SetSizer(h);
    Hide();
    use_->Bind(wxEVT_BUTTON, [this](wxCommandEvent &) {
        attempt(this, [this] {
            if (used_) { used_ = false; picker_.choose_automatic(); }
            else if (offer_) {
                used_ = true;                    // first, because the choice comes back as update()
                try { picker_.choose(IconOffer(*offer_)); }
                catch (...) { used_ = false; throw; }
            }
            refresh();
        });
    });
}

void IconSuggestion::update(const wxString &name, const wxString &issuer) {
    if (used_ && picker_.chosen() == offer_) return;       // another name does not take it away
    used_ = false;
    const IconCatalogue &all = IconCatalogue::get();
    auto offer = all.suggest(S(name));
    if (!offer) offer = all.suggest(S(issuer));
    // Whoever has chosen an icon needs no advice.
    if (!picker_.automatic()) offer.reset();
    if (offer == offer_ && IsShown() == offer.has_value()) return;
    offer_ = std::move(offer);
    refresh();
}

void IconSuggestion::refresh() {
    if (offer_) {
        const double scale = GetContentScaleFactor();
        const int size = FromDIP(22);
        const wxImage img = draw_svg(IconCatalogue::get().svg(*offer_), std::max(1, static_cast<int>(size * scale)));
        if (img.IsOk()) picture_->SetBitmap(wxBitmap(img, wxBITMAP_SCREEN_DEPTH, scale));
        else offer_.reset();
    }
    if (offer_) {
        text_->SetLabelText(wxString::Format(used_ ? tr("The icon will be: %s") : tr("Suggested icon: %s"), U(offer_->title)));
        const wxString action = used_ ? tr("Do not use it") : tr("Use this icon");
        use_->SetLabel(action);
        use_->SetMinSize(wxSize(use_->GetTextExtent(action).x + FromDIP(30), FromDIP(32)));
    }
    Show(offer_.has_value());
    Layout();
    GetParent()->Layout();
}

} // namespace npw
