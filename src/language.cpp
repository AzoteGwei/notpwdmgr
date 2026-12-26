// SPDX-License-Identifier: BSD-3-Clause
#include "language.hpp"
#include "text.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <system_error>
#include <utility>
#include <wx/arrstr.h>
#include <wx/buffer.h>
#include <wx/log.h>
#include <wx/translation.h>

namespace npw {
namespace {
namespace fs = std::filesystem;

constexpr const char *kDomain = "notpwdmgr";

// Installed, or in Meson's build folder. Empty when there is none.
const fs::path &folder() {
    static const fs::path found = [] {
        std::error_code none;
        const fs::path here = fs::read_symlink("/proc/self/exe", none).parent_path();
        for (const fs::path &dir : {here / "../share/notpwdmgr/locale", here / "po"})
            if (fs::is_directory(dir, none)) return dir;
        return fs::path();
    }();
    return found;
}

// wxWidgets' own loader also looks in the folders of the system and in one that
// an environment variable names, where another program may have put anything.
// This one has a single language and reads it from our folder.
class Loader : public wxTranslationsLoader {
public:
    explicit Loader(std::string code) : code_(std::move(code)) {}

    // Null when there is no such file, or it is no catalogue.
    wxMsgCatalog *LoadCatalog(const wxString &domain, const wxString &) override {
        // Not through wxFile: --help comes before wxWidgets knows how file names are encoded.
        std::ifstream in(folder() / code_ / "LC_MESSAGES" / (std::string(kDomain) + ".mo"), std::ios::binary);
        const std::string bytes{std::istreambuf_iterator<char>(in), {}};
        if (bytes.empty()) return nullptr;
        wxCharBuffer copy(bytes.size());
        std::ranges::copy(bytes, copy.data());
        const wxLogNull quiet;
        return wxMsgCatalog::CreateFromData(copy, domain);
    }
    wxArrayString GetAvailableTranslations(const wxString &) const override {
        wxArrayString codes;
        codes.push_back(U(code_));
        return codes;
    }

private:
    std::string code_;
};

// Null when there is no usable catalogue.
std::unique_ptr<wxTranslations> load(const std::string &code) {
    auto texts = std::make_unique<wxTranslations>();
    texts->SetLoader(new Loader(code));      // it belongs to texts now
    texts->SetLanguage(U(code));
    // A catalogue that is missing or broken makes wxWidgets write to the log.
    const wxLogNull quiet;
    if (!texts->AddCatalog(kDomain)) return nullptr;
    return texts;
}

std::string &current() {
    static std::string code = kEnglish;
    return code;
}

} // namespace

const std::vector<Language> &languages() {
    static const std::vector<Language> all = [] {
        std::vector<Language> found;
        std::error_code none;
        for (fs::directory_iterator i(folder(), none), end; !none && i != end; i.increment(none)) {
            const std::string code = i->path().filename().string();
            const auto texts = load(code);
            if (!texts || code == kEnglish) continue;
            // TRANSLATORS: the name of your language, as its speakers write it. It is shown in the menu.
            const wxString *name = texts->GetTranslatedString(wxTRANSLATE("English"), kDomain);
            found.push_back({code, name ? *name : U(code)});
        }
        std::ranges::sort(found, {}, &Language::code);
        found.insert(found.begin(), {kEnglish, "English"});
        return found;
    }();
    return all;
}

bool use_language(const std::string &code) {
    if (std::ranges::find(languages(), code, &Language::code) == languages().end()) return false;
    auto texts = code == kEnglish ? std::make_unique<wxTranslations>() : load(code);
    if (!texts) return false;
    wxTranslations::Set(texts.release());  // wxWidgets deletes it, and the one before
    current() = code;
    return true;
}

const std::string &language() { return current(); }

} // namespace npw
