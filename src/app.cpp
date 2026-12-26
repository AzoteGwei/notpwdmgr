// SPDX-License-Identifier: BSD-3-Clause
#include "about.hpp"
#include "guard.hpp"
#include "icon_png.hpp"
#include "language.hpp"
#include "main_frame.hpp"
#include "wiped_memory.hpp"

#include <cstdint>
#include <iostream>
#include <string>
#include <sys/resource.h>
#include <sys/stat.h>
#include <vector>
#include <wx/icon.h>
#include <wx/imagpng.h>
#include <wx/mstream.h>

using npw::S, npw::tr;

namespace {
// What the command line asks for.
struct Wishes {
    enum What : std::uint8_t { Window, Version, NetworkTest, CheckSignature, Help } what = Window;
    std::string language = npw::kEnglish, vault;
};

Wishes read_arguments(const std::vector<std::string> &given) {
    Wishes w;
    for (std::size_t i = 0; i < given.size(); ++i) {
        const std::string &a = given[i];
        if (a == "--version") w.what = Wishes::Version;
        else if (a == "--network-test") w.what = Wishes::NetworkTest;
        else if (a == "--check-signature") w.what = Wishes::CheckSignature;
        else if (a == "--help") w.what = Wishes::Help;
        else if (a.starts_with("--lang=")) w.language = a.substr(std::string_view("--lang=").size());
        else if (a == "--lang") w.language = i + 1 < given.size() ? given[++i] : "";
        else if (w.vault.empty()) w.vault = a;
    }
    return w;
}

class App : public wxApp {
public:
    explicit App(bool sandboxed) : sandboxed_(sandboxed) {}
    bool OnInit() override {
        SetAppName("notpwdmgr");
        npw::tell_toolkit_language(npw::language());     // GTK has just set the locale
        npw::use_our_fonts();
        wxImage::AddHandler(new wxPNGHandler);
        auto *f = new npw::MainFrame(sandboxed_);
        wxMemoryInputStream png(npw::kIconPng.data(), npw::kIconPng.size());
        wxImage picture;
        picture.LoadFile(png, wxBITMAP_TYPE_PNG);
        wxIcon ic;
        ic.CopyFromBitmap(wxBitmap(picture));
        f->SetIcon(ic);
        npw::allocate(f);
        f->Show();
        // Read again, because GTK has taken its own options out.
        std::vector<std::string> left;
        for (int i = 1; i < argc; ++i) left.push_back(S(argv[i]));
        if (const std::string vault = read_arguments(left).vault; !vault.empty())
            f->CallAfter([f, path = npw::U(vault)] { f->open_first(path); });
        return true;
    }

private:
    bool sandboxed_;
};

wxString help() {
    wxString codes;
    for (const npw::Language &l : npw::languages()) codes += (codes.empty() ? "" : ", ") + npw::U(l.code);
    return wxString::Format(tr("Usage: notpwdmgr [--lang LANGUAGE] [VAULT.npw]\n"
                               "\n"
                               "  --lang LANGUAGE   language of the window: %s.\n"
                               "                    A vault that has a language of its own changes it.\n"
                               "  --network-test    check that the program cannot use the network\n"
                               "  --check-signature check that the file of this program is not damaged\n"
                               "  --version         print the version\n"), codes);
}
} // namespace

int main(int argc, char **argv) {
    umask(077);
    const rlimit none{0, 0};
    setrlimit(RLIMIT_CORE, &none);               // a crash must not write memory to disk
    const bool sandboxed = npw::forbid_network() && npw::network_is_forbidden();
    const Wishes wishes = read_arguments({argv + 1, argv + argc});
    if (!npw::use_language(wishes.language)) {
        std::cerr << S(wxString::Format(tr("There is no language “%s”. Choose one of these:"), npw::U(wishes.language)));
        for (const npw::Language &l : npw::languages()) std::cerr << ' ' << l.code;
        std::cerr << '\n';
        return 2;
    }
    if (wishes.what == Wishes::Version) { std::cout << "notpwdmgr " NPW_VERSION "\n"; return 0; }
    if (wishes.what == Wishes::NetworkTest) {
        std::cout << S(sandboxed ? tr("The network block works.") : tr("The network block does not work.")) << '\n';
        return sandboxed ? 0 : 1;
    }
    if (wishes.what == Wishes::CheckSignature) return npw::print_signature_check();
    if (wishes.what == Wishes::Help) { std::cout << S(help()); return 0; }
    npw::sqlite_uses_wiped_memory();             // before the icons, the first use of SQLite
    npw::name_program();
    npw::add_fonts();
    npw::tell_toolkit_language(npw::language());
    wxApp::CheckBuildOptions(WX_BUILD_OPTIONS_SIGNATURE, "notpwdmgr");
    wxApp::SetInstance(new App(sandboxed));      // wxEntry deletes it
    return wxEntry(argc, argv);
}
