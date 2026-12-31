// SPDX-License-Identifier: BSD-3-Clause
// The catalogues that Meson has compiled: found, switched, and read right.
// Arguments: the codes of the languages in po/.
#include "../src/language.hpp"
#include "../src/text.hpp"

#include <algorithm>
#include <iostream>
#include <set>
#include <string>
#include <vector>
using namespace npw;

static int failed = 0, passed = 0;
#define CHECK(x) do { if (x) ++passed; else { ++failed; std::cerr << "FAIL " << __LINE__ << ": " #x "\n"; } } while (0)

int main(int argc, char **argv) {
    // No language of the system and no folder that it names may have a say.
    for (const char *name : {"LANG", "LANGUAGE", "LC_ALL", "LC_MESSAGES"}) setenv(name, "zh_TW.UTF-8", 1);
    CHECK(language() == kEnglish && tr("Cancel") == "Cancel");

    std::vector<std::string> expected{kEnglish};
    expected.insert(expected.end(), argv + 1, argv + argc);
    std::vector<std::string> found;
    std::set<wxString> names;
    for (const Language &l : languages()) {
        found.push_back(l.code);
        names.insert(l.name);
        CHECK(use_language(l.code) && language() == l.code);
        CHECK(tr("English") == l.name && !l.name.empty());
        // a sentence that no catalogue has stays as it is
        CHECK(tr("No such sentence, 100%.") == "No such sentence, 100%.");
        CHECK(S(wxString::Format(tr("“%s”"), U("銀行 100%s"))).find("銀行 100%s") != std::string::npos);
        for (const std::size_t n : {0UZ, 1UZ, 2UZ, 5000000000UZ})
            CHECK(wxString::Format(trn("%zu item", "%zu items", n), n).Contains(std::to_string(n)));
    }
    CHECK(found == expected);
    CHECK(names.size() == found.size());

    CHECK(use_language("zh_TW") && S(tr("Cancel")) == "取消" && S(tr("Icon")) == "圖示");
    CHECK(S(tr("Item")) == "項目" && S(tr("I&tem")) == "項目(&N)");
    CHECK(S(wxString::Format(trn("%zu item", "%zu items", 1), std::size_t{1})) == "1 個項目");
    // what wxWidgets says by itself, which asks no catalogue by name
    CHECK(S(wxGetTranslation("&Cancel")) == "取消(&C)");
    CHECK(use_language("zh_CN") && S(tr("Icon")) == "图标" && S(tr("Memo")) == "备注");
    CHECK(S(tr("Item")) == "项目" && S(tr("I&tem")) == "项目(&N)");
    CHECK(S(wxString::Format(trn("%zu item", "%zu items", 2), std::size_t{2})) == "2 个项目");
    for (const char *wrong : {"", "fr", "zh", "../zh_TW", "zh_TW/", "ZH_TW"}) CHECK(!use_language(wrong) && language() == "zh_CN");
    CHECK(S(tr("Icon")) == "图标");

    CHECK(use_language(kEnglish) && tr("Icon") == "Icon" && wxGetTranslation("&Cancel") == "&Cancel");
    CHECK(tr("I&tem") == "I&tem");
    CHECK(wxString::Format(trn("%zu item", "%zu items", 1), std::size_t{1}) == "1 item");
    CHECK(wxString::Format(trn("%zu item", "%zu items", 0), std::size_t{0}) == "0 items");
    CHECK(wxString::Format("%2$s %1$s", wxString("a"), wxString("b")) == "b a");      // a translation may need another order

    std::cout << passed << " passed, " << failed << " failed\n";
    return failed != 0;
}
