// SPDX-License-Identifier: BSD-3-Clause
// The fonts that come with the program. They are added for this process only,
// and nothing is written: neither a font nor a setting of the user.
#include "ui.hpp"

#include <algorithm>
#include <cairo.h>
#include <fontconfig/fontconfig.h>
#include <gtk/gtk.h>
#include <memory>
#include <pango/pangocairo.h>
#include <pango/pangofc-fontmap.h>
#include <wx/settings.h>

namespace npw {
namespace {

template <auto free> struct With { template <class T> void operator()(T *p) const { free(p); } };
using Description = std::unique_ptr<PangoFontDescription, With<pango_font_description_free>>;
using Surface = std::unique_ptr<cairo_surface_t, With<cairo_surface_destroy>>;
using Cairo = std::unique_ptr<cairo_t, With<cairo_destroy>>;
using Object = std::unique_ptr<void, With<g_object_unref>>;

const FcChar8 *fc(const std::string &s) { return reinterpret_cast<const FcChar8 *>(s.c_str()); }

// Pango asks for the family "emoji", and nothing else, whenever it draws one.
// This comes before the rules of the system and looks at the first family only:
// they may add "emoji" to every text, and our font must not win there.
constexpr const char *kEmojiRule = R"(<?xml version="1.0"?>
<!DOCTYPE fontconfig SYSTEM "urn:fontconfig:fonts.dtd">
<fontconfig>
  <match target="pattern">
    <test name="family" qual="first"><string>emoji</string></test>
    <edit name="family" mode="prepend_first" binding="strong"><string>Twemoji Mozilla</string></edit>
  </match>
</fontconfig>)";

// One character can look different in Taiwan, China and Japan, so the language
// says which face of Noto Sans CJK comes first.
std::string with_the_others(const std::string &latin) {
    // TRANSLATORS: not a sentence but the font for Chinese characters. Traditional
    // Chinese has "Noto Sans CJK TC", simplified "SC", Hong Kong "HK", Japanese
    // "JP", Korean "KR". For any other language repeat the English one.
    return latin + "," + S(tr("Noto Sans CJK TC")) + ",Twemoji Mozilla";
}

PangoFontMap *fonts_of_the_system() {
    static const Object map{[] {
        PangoFontMap *m = pango_cairo_font_map_new_for_font_type(CAIRO_FONT_TYPE_FT);
        if (FcConfig *c = FcInitLoadConfigAndFonts()) {
            pango_fc_font_map_set_config(reinterpret_cast<PangoFcFontMap *>(m), c);
            FcConfigDestroy(c);          // the map keeps it
        }
        return m;
    }()};
    return static_cast<PangoFontMap *>(map.get());
}

} // namespace

void add_fonts() {
    const std::string &dir = Assets::get().folder();
    if (dir.empty()) return;
    FcConfig *ours = FcConfigCreate();
    if (!ours) return;
    FcConfigParseAndLoadFromMemory(ours, reinterpret_cast<const FcChar8 *>(kEmojiRule), FcFalse);
    FcConfigParseAndLoad(ours, nullptr, FcFalse);     // the system's settings, for this process
    for (const char *f : {"NotoSans.ttf", "NotoSansMono.ttf", "NotoSansCJK-VF.ttc", "TwemojiMozilla.ttf"})
        FcConfigAppFontAddFile(ours, fc(dir + "/" + f));
    if (FcConfigBuildFonts(ours)) FcConfigSetCurrent(ours);
    FcConfigDestroy(ours);
}

// Latin from Noto Sans, Chinese from Noto Sans CJK, emoji from Twemoji. The
// size stays what the user chose for the desktop.
void use_our_fonts() {
    if (Assets::get().folder().empty()) return;
    GtkSettings *settings = gtk_settings_get_default();
    gchar *current = nullptr;
    g_object_get(settings, "gtk-font-name", &current, nullptr);
    const Description font(pango_font_description_from_string(current ? current : "Sans 11"));
    pango_font_description_set_family(font.get(), with_the_others("Noto Sans").c_str());
    gchar *ours = pango_font_description_to_string(font.get());
    g_object_set(settings, "gtk-font-name", ours, nullptr);
    g_free(ours);
    g_free(current);
}

// Not wxWindow::SetFont(): it takes a list of families for the name of one.
void use_mono(wxWindow *w) {
    std::string families = "monospace";
    if (!Assets::get().folder().empty()) {
        families = '"' + with_the_others("Noto Sans Mono") + '"';
        for (std::size_t at = 0; (at = families.find(',', at)) != families.npos; at += 3) families.replace(at, 1, "\",\"");
    }
    const Object style(gtk_css_provider_new());
    auto *css = static_cast<GtkCssProvider *>(style.get());
    gtk_css_provider_load_from_data(css, ("* { font-family: " + families + "; }").c_str(), -1, nullptr);
    const auto give = [css](GtkWidget *to) {
        // Above what wxWidgets sets when it copies a font.
        gtk_style_context_add_provider(gtk_widget_get_style_context(to), reinterpret_cast<GtkStyleProvider *>(css), GTK_STYLE_PROVIDER_PRIORITY_USER);
    };
    give(w->m_widget);
    // A field with several lines is inside a scrolled window.
    if (g_type_check_instance_is_a(reinterpret_cast<GTypeInstance *>(w->m_widget), GTK_TYPE_BIN))
        if (GtkWidget *inner = gtk_bin_get_child(reinterpret_cast<GtkBin *>(w->m_widget))) give(inner);
}

wxImage system_emoji(const std::string &text, int size) {
    const Surface picture(cairo_image_surface_create(CAIRO_FORMAT_ARGB32, size, size));
    {
        const Cairo pen(cairo_create(picture.get()));
        const Object context(pango_font_map_create_context(fonts_of_the_system()));
        const Object layout(pango_layout_new(static_cast<PangoContext *>(context.get())));
        auto *l = static_cast<PangoLayout *>(layout.get());
        const Description font(pango_font_description_from_string("sans"));
        pango_font_description_set_absolute_size(font.get(), size * 0.75 * PANGO_SCALE);
        pango_layout_set_font_description(l, font.get());
        pango_layout_set_text(l, text.data(), static_cast<int>(text.size()));
        if (pango_layout_get_unknown_glyphs_count(l) > 0) return {};
        const wxColour ink = wxSystemSettings::GetColour(wxSYS_COLOUR_WINDOWTEXT);      // of a font without colours
        constexpr double kMost = 255;
        cairo_set_source_rgb(pen.get(), ink.Red() / kMost, ink.Green() / kMost, ink.Blue() / kMost);
        int w = 0, h = 0;
        pango_layout_get_pixel_size(l, &w, &h);
        // Emoji fill the width of their cell but not its height.
        const double fit = size / std::max({double(w), h * 0.85, 1.0});
        cairo_translate(pen.get(), (size - w * fit) / 2, (size - h * fit) / 2);
        cairo_scale(pen.get(), fit, fit);
        pango_cairo_show_layout(pen.get(), l);
    }
    GdkPixbuf *pixels = gdk_pixbuf_get_from_surface(picture.get(), 0, 0, size, size);
    return pixels ? wxBitmap(pixels).ConvertToImage() : wxImage(size, size);      // the bitmap owns the pixels
}

} // namespace npw
