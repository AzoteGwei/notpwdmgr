// SPDX-License-Identifier: BSD-3-Clause
// The few things that need GTK itself.
#include "ui.hpp"
#include <fontconfig/fontconfig.h>
#include <gtk/gtk.h>
#include <set>

namespace npw {
namespace {

std::set<std::string> recent_files() {
    std::set<std::string> out;
    GList *all = gtk_recent_manager_get_items(gtk_recent_manager_get_default());
    for (GList *i = all; i; i = i->next) out.insert(gtk_recent_info_get_uri(static_cast<GtkRecentInfo *>(i->data)));
    g_list_free_full(all, reinterpret_cast<GDestroyNotify>(gtk_recent_info_unref));
    return out;
}

} // namespace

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
