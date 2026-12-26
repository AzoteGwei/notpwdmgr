// SPDX-License-Identifier: BSD-3-Clause
// The few things that need GTK itself.
#include "ui.hpp"
#include <fontconfig/fontconfig.h>
#include <gtk/gtk.h>
#include <set>
#include <string.h>
#include <wx/choice.h>
#include <wx/stattext.h>
#include <wx/textctrl.h>

namespace npw {
namespace {

std::set<std::string> recent_files() {
    std::set<std::string> out;
    GList *all = gtk_recent_manager_get_items(gtk_recent_manager_get_default());
    for (GList *i = all; i; i = i->next) out.insert(gtk_recent_info_get_uri(static_cast<GtkRecentInfo *>(i->data)));
    g_list_free_full(all, reinterpret_cast<GDestroyNotify>(gtk_recent_info_unref));
    return out;
}

// GTK wants valid UTF-8 that ends with a zero byte. Content that is not text
// becomes empty, as it does in wxString; is_text() tells.
Secret for_gtk(const Secret &s) {
    Secret z;
    z.reserve(s.size() + 1);
    if (is_text(s)) z.append(s.view());
    z.push_back('\0');
    return z;
}

// What GTK_ENTRY() and the like do, without their C casts.
bool is_a(GtkWidget *w, GType type) { return g_type_check_instance_is_a(reinterpret_cast<GTypeInstance *>(w), type) != FALSE; }
template <class T> T *as(GtkWidget *w, GType type) {
    return reinterpret_cast<T *>(g_type_check_instance_cast(reinterpret_cast<GTypeInstance *>(w), type));
}

// The entry, or null for a field with several lines.
GtkEntry *entry_of(const wxTextCtrl *c) {
    return is_a(c->m_widget, GTK_TYPE_ENTRY) ? as<GtkEntry>(c->m_widget, GTK_TYPE_ENTRY) : nullptr;
}
// wxWidgets puts the text view into a scrolled window.
GtkTextBuffer *buffer_of(const wxTextCtrl *c) {
    GtkWidget *view = gtk_bin_get_child(as<GtkBin>(c->m_widget, GTK_TYPE_BIN));
    return gtk_text_view_get_buffer(as<GtkTextView>(view, GTK_TYPE_TEXT_VIEW));
}

} // namespace

// GLib also refuses a zero byte inside, at which GTK would stop reading.
bool is_text(const Secret &s) { return s.empty() || g_utf8_validate(s.data(), static_cast<gssize>(s.size()), nullptr); }

void set_secret(wxTextCtrl *c, const Secret &s) {
    const wxEventBlocker quiet(c);
    const Secret z = for_gtk(s);
    if (GtkEntry *e = entry_of(c)) gtk_entry_set_text(e, z.data());
    else gtk_text_buffer_set_text(buffer_of(c), z.data(), static_cast<gint>(z.size() - 1));
}

void pass_wheel_on(wxChoice *c) {
    const auto pass = +[](GtkWidget *w, GdkEvent *e, gpointer) -> gboolean {
        for (GtkWidget *up = gtk_widget_get_parent(w); up; up = gtk_widget_get_parent(up))
            if (is_a(up, GTK_TYPE_SCROLLED_WINDOW)) return gtk_widget_event(up, e);
        return TRUE;
    };
    g_signal_connect(c->m_widget, "scroll-event", reinterpret_cast<GCallback>(pass), nullptr);
}

void hide_text(wxTextCtrl *c, bool hide) { gtk_entry_set_visibility(entry_of(c), hide ? FALSE : TRUE); }

void clear_secret(wxTextCtrl *c) { set_secret(c, Secret()); }

Secret get_secret(const wxTextCtrl *c) {
    if (GtkEntry *e = entry_of(c)) return Secret(std::string_view(gtk_entry_get_text(e)));    // not a copy
    GtkTextBuffer *b = buffer_of(c);
    GtkTextIter from, to;
    gtk_text_buffer_get_bounds(b, &from, &to);
    gchar *copy = gtk_text_buffer_get_text(b, &from, &to, TRUE);
    const std::string_view text(copy);
    Secret out(text);
    secure_zero(copy, text.size());
    g_free(copy);
    return out;
}

void set_secret(wxStaticText *l, const Secret &s) { gtk_label_set_text(as<GtkLabel>(l->m_widget, GTK_TYPE_LABEL), for_gtk(s).data()); }

// GTK breaks the lines, so nobody has to keep the text to break it again.
void wrap_secret(wxStaticText *l, int width) {
    auto *label = as<GtkLabel>(l->m_widget, GTK_TYPE_LABEL);
    gtk_label_set_line_wrap_mode(label, PANGO_WRAP_WORD_CHAR);
    gtk_label_set_line_wrap(label, FALSE);
    int natural = 0, height = 0;
    gtk_widget_get_preferred_width(l->m_widget, nullptr, &natural);
    gtk_label_set_line_wrap(label, TRUE);
    const int w = std::min(natural, width);
    gtk_widget_get_preferred_height_for_width(l->m_widget, w, nullptr, &height);
    l->SetMinSize(wxSize(w, height));
}

// GTK notes every chosen file in ~/.local/share/recently-used.xbel, a moment
// after the dialog closes. Taking the new entries back before that moment
// keeps the names off the disk; entries of other programs stay.
int FileDialog::ShowModal() {
    const auto before = recent_files();
    const int answer = wxFileDialog::ShowModal();
    for (const std::string &uri : recent_files())
        if (!before.count(uri)) gtk_recent_manager_remove_item(gtk_recent_manager_get_default(), uri.c_str(), nullptr);
    return answer;
}

// Inside an AppImage the program is started as "AppRun". The desktop needs the
// real name to find the icon.
void name_program() { g_set_prgname("notpwdmgr"); }

// The program's own fonts, for this process only.
void add_fonts() {
    const std::string &dir = Assets::get().folder();
    if (dir.empty() || !FcInit()) return;
    for (const char *f : {"NotoSans.ttf", "NotoSansMono.ttf", "NotoSansCJK-VF.ttc", "TwemojiMozilla.ttf"})
        FcConfigAppFontAddFile(nullptr, reinterpret_cast<const FcChar8 *>((dir + "/" + f).c_str()));
}

// Latin from Noto Sans, Chinese from Noto Sans CJK, emoji from Twemoji. The
// size stays what the user chose for the desktop.
void use_our_fonts() {
    if (Assets::get().folder().empty()) return;
    GtkSettings *settings = gtk_settings_get_default();
    gchar *current = nullptr;
    g_object_get(settings, "gtk-font-name", &current, nullptr);
    PangoFontDescription *font = pango_font_description_from_string(current ? current : "Sans 11");
    pango_font_description_set_family_static(font, "Noto Sans,Noto Sans CJK TC,Twemoji Mozilla");
    gchar *ours = pango_font_description_to_string(font);
    g_object_set(settings, "gtk-font-name", ours, nullptr);
    g_free(ours);
    pango_font_description_free(font);
    g_free(current);
}

} // namespace npw
