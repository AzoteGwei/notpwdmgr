// SPDX-License-Identifier: BSD-3-Clause
#include "guard.hpp"
#include "messages.hpp"
#include "save.hpp"
#include "ui.hpp"

#include <wx/clipbrd.h>
#include <wx/datetime.h>
#include <wx/ffile.h>
#include <wx/filedlg.h>
#include <wx/filename.h>
#include <wx/graphics.h>
#include <wx/imagpng.h>
#include <wx/mstream.h>
#include <wx/settings.h>
#include <wx/weakref.h>

#include <algorithm>
#include <cstring>
#include <system_error>
#include <unistd.h>

namespace npw {

wxString kind_name(Kind k) {
    switch (k) {
    case Kind::Password: return tr("Password");
    case Kind::Memo: return tr("Memo");
    case Kind::File: return tr("Attachment");
    case Kind::Age: return tr("age private key");
    case Kind::Recipient: return tr("Recipient’s public key");
    case Kind::Otp: return tr("One-time password");
    case Kind::Pgp: return tr("OpenPGP private key");
    case Kind::Ssh: return tr("SSH private key");
    case Kind::None: break;
    }
    return tr("None (folder only)");
}

wxString nice_size(std::int64_t n) {
    if (n < 1024) return wxString::Format(trn("%lld byte", "%lld bytes", static_cast<std::size_t>(n)), static_cast<long long>(n));
    const auto size = static_cast<double>(n);
    if (n < std::int64_t{1024} * 1024) return wxString::Format("%.1f KiB", size / 1024);
    return wxString::Format("%.1f MiB", size / (1024 * 1024));
}

wxString nice_time(std::int64_t t) {
    return wxDateTime(static_cast<time_t>(t)).Format("%Y-%m-%d %H:%M:%S");
}

wxString today_plus(int years, int months) {
    return (wxDateTime::Today() + wxDateSpan(years, months)).FormatISODate();
}

bool expired(const std::string &day) {
    return !day.empty() && U(day) < wxDateTime::Today().FormatISODate();
}

wxColour mix(const wxColour &a, const wxColour &b, double t) {
    auto m = [t](int x, int y) { return static_cast<unsigned char>(x + (y - x) * t); };
    return wxColour(m(a.Red(), b.Red()), m(a.Green(), b.Green()), m(a.Blue(), b.Blue()));
}

wxColour card_colour() { return wxSystemSettings::GetColour(wxSYS_COLOUR_LISTBOX); }
wxColour dim_text() { return mix(wxSystemSettings::GetColour(wxSYS_COLOUR_WINDOWTEXT), card_colour(), 0.38); }
wxColour chip_colour() { return mix(card_colour(), wxSystemSettings::GetColour(wxSYS_COLOUR_HIGHLIGHT), 0.2); }

wxStaticText *label(wxWindow *p, const wxString &text, int bigger, bool bold, bool dim) {
    // The text may hold '&', which a label would swallow as an accelerator.
    wxString safe = text;
    safe.Replace("&", "&&");
    auto *t = new wxStaticText(p, wxID_ANY, safe);
    wxFont f = t->GetFont();
    f.SetPointSize(f.GetPointSize() + bigger);
    if (bold) f.MakeBold();
    t->SetFont(f);
    if (dim) t->SetForegroundColour(dim_text());
    return t;
}

wxButton *button(wxWindow *p, const wxString &text) {
    auto *b = new wxButton(p, wxID_ANY, text);
    relabel(b, text);
    return b;
}

void relabel(wxButton *b, const wxString &text) {
    b->SetLabel(text);
    const wxSize size = b->GetTextExtent(text);
    b->SetMinSize(wxSize(size.x + b->FromDIP(30), std::max(b->FromDIP(32), size.y + b->FromDIP(12))));
}

void clickable(wxWindow *w, std::function<void()> f) {
    w->SetCursor(wxCURSOR_HAND);
    // A chip may rebuild its own row, destroying itself during f().
    w->Bind(wxEVT_LEFT_UP, [owner = wxWeakRef<wxWindow>(w), f = std::move(f)](wxMouseEvent &) {
        wxApp::GetInstance()->CallAfter([owner, f] { if (owner && !owner->IsBeingDeleted()) f(); });
    });
}

wxWindow *chip(wxWindow *p, const wxString &text, std::function<void()> f) {
    auto *c = label(p, "  " + text + "  ");
    c->SetBackgroundColour(chip_colour());
    clickable(c, std::move(f));
    return c;
}

namespace {
struct Drop : wxFileDropTarget {
    Drop(wxWindow *w, std::function<void(const wxArrayString &, wxPoint)> f, Defer later)
        : owner(w), take(std::move(f)), defer(std::move(later)) {}
    bool OnDropFiles(wxCoord x, wxCoord y, const wxArrayString &files) override {
        const auto run = [w = owner, f = take, files, at = wxPoint(x, y)] {
            if (w && !w->IsBeingDeleted()) f(files, at);
        };
        if (defer) defer(run);
        else wxApp::GetInstance()->CallAfter(run);
        return true;
    }
    wxWeakRef<wxWindow> owner;
    std::function<void(const wxArrayString &, wxPoint)> take;
    Defer defer;
};
} // namespace

void accept_files(wxWindow *w, std::function<void(const wxArrayString &, wxPoint)> f, Defer defer) {
    w->SetDropTarget(new Drop(w, std::move(f), std::move(defer)));
}

void renew_tab_order(wxWindow *w) {
    if (wxWindow *before = w->GetPrevSibling()) w->MoveAfterInTabOrder(before);
    else if (wxWindow *after = w->GetNextSibling()) w->MoveBeforeInTabOrder(after);
}

// ---- icons ----

std::string Icons::automatic(Kind k) {
    switch (k) {
    case Kind::Password: return "🔒";
    case Kind::Memo: return "📝";
    case Kind::File: return "📄";
    case Kind::Age: case Kind::Pgp: case Kind::Ssh: return "🔑";
    case Kind::Recipient: return "👤";
    case Kind::Otp: return "⏱️";
    case Kind::None: break;
    }
    return "📁";
}

static wxBitmap from_image(const wxImage &img, double scale) { return wxBitmap(img, wxBITMAP_SCREEN_DEPTH, scale); }

wxBitmap Icons::emoji(const wxWindow *w, const std::string &text, int size) {
    const double scale = w->GetContentScaleFactor();
    const std::string key = "e" + std::to_string(size) + "@" + std::to_string(scale) + text;
    if (auto it = cache_.find(key); it != cache_.end()) return it->second;
    const int px = std::max(1, static_cast<int>(size * scale));
    if (style_ == IconStyle::System)
        if (const wxImage own = system_emoji(text, px); own.IsOk()) return cache_[key] = from_image(own, scale);
    const Assets &assets = Assets::get();
    std::string svg;
    if (style_ == IconStyle::Lucide) {
        const std::string colour = S(wxSystemSettings::GetColour(wxSYS_COLOUR_WINDOWTEXT).GetAsString(wxC2S_HTML_SYNTAX));
        svg = assets.lucide(Assets::lucide_for(text), colour);
    }
    // Lucide and old fonts lack some emoji; the coloured one is better than none.
    if (svg.empty()) svg = assets.twemoji(text);
    if (!svg.empty()) {
        const wxSize box(px, px);
        if (auto b = wxBitmapBundle::FromSVG(svg.c_str(), box); b.IsOk())
            return cache_[key] = from_image(b.GetBitmap(box).ConvertToImage(), scale);
    }
    wxImage img(px, px);
    img.InitAlpha();
    std::memset(img.GetAlpha(), 0, static_cast<std::size_t>(px) * px);
    {
        std::unique_ptr<wxGraphicsContext> gc(wxGraphicsContext::Create(img));
        wxFont f = w->GetFont();
        f.SetPixelSize(wxSize(0, std::max(1, px * 3 / 4)));
        gc->SetFont(f, wxSystemSettings::GetColour(wxSYS_COLOUR_WINDOWTEXT));
        double tw = 0, th = 0;
        gc->GetTextExtent(U(text), &tw, &th);
        // Emoji fill the width of their cell but not its height.
        const double fit = px / std::max({tw, th * 0.85, 1.0});
        gc->Translate((px - tw * fit) / 2, (px - th * fit) / 2);
        gc->Scale(fit, fit);
        gc->DrawText(U(text), 0, 0);
    }
    return cache_[key] = from_image(img, scale);
}

wxBitmap Icons::get(const wxWindow *w, const Node &n, int size) {
    if (n.icon.rfind("e:", 0) == 0) return emoji(w, n.icon.substr(2), size);
    if (n.icon.rfind("i:", 0) == 0 && vault_) {
        const double scale = w->GetContentScaleFactor();
        const std::string key = n.icon + "/" + std::to_string(size) + "@" + std::to_string(scale);
        if (auto it = cache_.find(key); it != cache_.end()) return it->second;
        std::string png = vault_->icon_png(n.icon);
        wxMemoryInputStream in(png.data(), png.size());
        wxImage img;
        const wxLogNull quiet;
        if (!png.empty() && img.LoadFile(in, wxBITMAP_TYPE_PNG)) {
            const int px = std::max(1, static_cast<int>(size * scale));
            return cache_[key] = from_image(img.Scale(px, px, wxIMAGE_QUALITY_HIGH), scale);
        }
    }
    return emoji(w, automatic(n.kind), size);
}

std::string Icons::shrink_png(const wxString &path) {
    Secret raw;
    if (!read_file(nullptr, path, raw)) throw Complaint(tr("Couldn’t read the file. Check that it still exists and that you have permission to read it."));
    auto be32 = [&](std::size_t at) {
        std::uint32_t v = 0;
        for (int i = 0; i < 4; ++i) v = v << 8 | static_cast<unsigned char>(raw.data()[at + i]);
        return v;
    };
    // Check the claimed size first, so a small file cannot unpack into gigabytes.
    if (raw.size() < 33 || raw.view().compare(0, 8, "\x89PNG\r\n\x1a\n", 8) != 0) throw Complaint(tr("Convert this image to PNG before using it as an icon."));
    if (be32(16) == 0 || be32(20) == 0 || be32(16) > 4096 || be32(20) > 4096) throw Complaint(tr("Resize the image to at most 4096 pixels wide and 4096 pixels high."));
    wxMemoryInputStream in(raw.data(), raw.size());
    wxImage img;
    const wxLogNull quiet;
    if (!img.LoadFile(in, wxBITMAP_TYPE_PNG)) throw Complaint(tr("Couldn’t open this PNG image. The file may be damaged. Choose another image."));
    if (!img.HasAlpha()) img.InitAlpha();
    const double k = 128.0 / std::max(img.GetWidth(), img.GetHeight());
    img.Rescale(std::max(1, wxRound(img.GetWidth() * k)), std::max(1, wxRound(img.GetHeight() * k)), wxIMAGE_QUALITY_HIGH);
    wxImage square(128, 128);
    square.InitAlpha();
    std::memset(square.GetAlpha(), 0, std::size_t{128} * 128);
    square.Paste(img, (128 - img.GetWidth()) / 2, (128 - img.GetHeight()) / 2);
    wxMemoryOutputStream out;
    if (!square.SaveFile(out, wxBITMAP_TYPE_PNG)) throw Complaint(tr("Couldn’t convert this image. Choose another one."));
    std::string png(out.GetSize(), '\0');
    out.CopyTo(png.data(), png.size());
    return png;
}

// ---- messages ----

bool attempt(wxWindow *w, const std::function<void()> &f) {
    try { f(); return true; }
    catch (const std::exception &e) {
        say(w, explain(e), wxICON_ERROR);
        return false;
    }
}

void say(wxWindow *w, const wxString &text, long icon) {
    wxMessageDialog d(wxGetTopLevelParent(w), text, "notpwdmgr", wxOK | icon);
    d.SetOKLabel(tr("OK"));
    d.ShowModal();
}

bool ask(wxWindow *w, const wxString &question, const wxString &yes, bool dangerous) {
    wxMessageDialog d(wxGetTopLevelParent(w), question, "notpwdmgr", wxYES_NO | (dangerous ? wxNO_DEFAULT | wxICON_WARNING : wxICON_QUESTION));
    d.SetYesNoLabels(yes, tr("Cancel"));
    return d.ShowModal() == wxID_YES;
}

void show_text(wxWindow *w, const wxString &title, const Secret &text) {
    // Not w itself: a page deletes its children when it is filled again.
    wxDialog d(wxGetTopLevelParent(w), wxID_ANY, title, wxDefaultPosition, w->FromDIP(wxSize(560, 380)), wxDEFAULT_DIALOG_STYLE | wxRESIZE_BORDER);
    auto *v = new wxBoxSizer(wxVERTICAL);
    auto *field = new wxTextCtrl(&d, wxID_ANY, "", wxDefaultPosition, wxDefaultSize, wxTE_MULTILINE | wxTE_READONLY);
    use_mono(field);
    set_secret(field, text);
    v->Add(field, 1, wxEXPAND | wxALL, d.FromDIP(12));
    v->Add(new wxButton(&d, wxID_CANCEL, tr("Close")), 0, wxALIGN_RIGHT | wxRIGHT | wxBOTTOM, d.FromDIP(12));
    d.SetSizer(v);
    d.ShowModal();
    clear_secret(field);
}

bool is_text_or_save(wxWindow *w, const wxString &name, const Secret &content) {
    if (is_text(content)) return true;
    if (ask(w, tr("This content can’t be displayed or copied as text. Save it as a file?"), tr("Save as…"))) save_file(w, name, content);
    return false;
}

namespace {
// Holds the text itself, because wxTextDataObject keeps a wxString of it.
class SecretData : public wxTextDataObject {
public:
    explicit SecretData(Secret s) : text_(std::move(s)) {}
    size_t GetDataSize(const wxDataFormat &) const override { return text_.size(); }
    bool GetDataHere(const wxDataFormat &, void *out) const override {
        if (!text_.empty()) std::memcpy(out, text_.data(), text_.size());
        return true;
    }
private:
    Secret text_;
};
} // namespace

bool copy_secret(const Secret &text) {
    if (!wxTheClipboard->Open()) return false;
    wxTheClipboard->SetData(new SecretData(text.clone()));
    wxTheClipboard->Close();
    return true;
}

// ---- files ----

bool read_file(wxWindow *w, const wxString &path, Secret &out) {
    const wxLogNull quiet;
    wxFFile f;
    const wxString name = wxFileName(path).GetFullName();
    auto fail = [&](const wxString &why) {
        if (w) say(w, wxString::Format(tr("%s: %s"), name, why), wxICON_ERROR);
        return false;
    };
    if (wxDirExists(path)) return fail(tr("Choose a file to attach. Folders can’t be attached."));
    if (!f.Open(path, "rb")) return fail(tr("Couldn’t open the file. Check your read permissions."));
    // or stdio keeps a piece of the file in its own buffer
    if (std::setvbuf(f.fp(), nullptr, _IONBF, 0) != 0) return fail(tr("Couldn’t open the file. Check your read permissions."));
    const wxFileOffset len = f.Length();
    if (len < 0 || static_cast<std::size_t>(len) > kMaxContent) return fail(tr("Choose a file up to 500 MiB."));
    out.resize(static_cast<std::size_t>(len));
    if (f.Read(out.data(), out.size()) != out.size()) return fail(tr("Couldn’t finish reading the file. Try again."));
    return true;
}

bool save_file(wxWindow *w, const wxString &suggested, const Secret &data) {
    wxString name = suggested;
    name.Replace("/", U("／"));
    FileDialog d(w, tr("Save as"), "", name, tr("All files|*"), wxFD_SAVE | wxFD_OVERWRITE_PROMPT);
    if (d.ShowModal() != wxID_OK) return false;
    const std::string path = S(d.GetPath());
    if (locate(S(wxFileName(d.GetPath()).GetPath())).place() == Place::Plain &&
        !ask(w, tr("This disk is unencrypted. The vault won’t protect files saved here.\n\nSave anyway?"), tr("Save"), true))
        return false;
    const std::error_code e = save_whole(path, data.view());
    if (e == std::errc::text_file_busy) say(w, tr("This file is an open vault. Choose another file name."), wxICON_ERROR);
    else if (e) say(w, wxString::Format(tr("Couldn’t save the file. %s"), U(e.message())), wxICON_ERROR);
    return !e;
}

} // namespace npw
