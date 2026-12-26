// SPDX-License-Identifier: BSD-3-Clause
#include "about.hpp"
#include "guard.hpp"
#include "icon_png.hpp"
#include "main_frame.hpp"
#include "wiped_memory.hpp"

#include <iostream>
#include <sys/resource.h>
#include <sys/stat.h>
#include <wx/icon.h>
#include <wx/imagpng.h>
#include <wx/mstream.h>

namespace {
class App : public wxApp {
public:
    explicit App(bool sandboxed) : sandboxed_(sandboxed) {}
    bool OnInit() override {
        SetAppName("notpwdmgr");
        npw::use_our_fonts();
        wxImage::AddHandler(new wxPNGHandler);
        auto *f = new npw::MainFrame(sandboxed_);
        wxMemoryInputStream png(npw::kIconPng.data(), npw::kIconPng.size());
        wxImage picture;
        picture.LoadFile(png, wxBITMAP_TYPE_PNG);
        wxIcon ic;
        ic.CopyFromBitmap(wxBitmap(picture));
        f->SetIcon(ic);
        f->Show();
        if (argc > 1) f->CallAfter([f, path = wxString(argv[1])] { f->open_first(path); });
        return true;
    }

private:
    bool sandboxed_;
};
} // namespace

int main(int argc, char **argv) {
    umask(077);
    const rlimit none{0, 0};
    setrlimit(RLIMIT_CORE, &none);               // a crash must not write memory to disk
    const bool sandboxed = npw::forbid_network() && npw::network_is_forbidden();
    if (argc > 1) {
        const std::string a = argv[1];
        if (a == "--version") { std::cout << "notpwdmgr " NPW_VERSION "\n"; return 0; }
        if (a == "--network-test") {
            std::cout << (sandboxed ? "斷網限制有效\n" : "斷網限制沒有生效\n");
            return sandboxed ? 0 : 1;
        }
        if (a == "--check-signature") return npw::print_signature_check();
        if (a == "--help") {
            std::cout << "用法：notpwdmgr [庫.npw]\n      notpwdmgr --network-test   檢查斷網限制是否有效\n"
                      << npw::tr("      notpwdmgr --check-signature   check that the program file is not damaged").utf8_string() << "\n";
            return 0;
        }
    }
    npw::sqlite_uses_wiped_memory();             // before the icons, the first use of SQLite
    npw::name_program();
    npw::add_fonts();
    wxApp::CheckBuildOptions(WX_BUILD_OPTIONS_SIGNATURE, "notpwdmgr");
    wxApp::SetInstance(new App(sandboxed));      // wxEntry deletes it
    return wxEntry(argc, argv);
}
