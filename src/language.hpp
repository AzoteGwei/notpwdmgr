// SPDX-License-Identifier: BSD-3-Clause
// The languages of the program: English, which is in the source, and one for
// every catalogue (.mo file) that comes with it. Never the system's choice.
#pragma once
#include <string>
#include <vector>
#include <wx/string.h>

namespace npw {

inline constexpr const char *kEnglish = "en";

struct Language {
    std::string code;      // "zh_TW", the name of the folder
    wxString name;         // as its speakers write it
};

// English first, then the others by their code. Looked up once.
const std::vector<Language> &languages();

// From now on tr() answers in this language, and so does what wxWidgets says by
// itself. False when there is no such language; then nothing changes. Text that
// is visible already has to be made again by the caller.
bool use_language(const std::string &code);
const std::string &language();

} // namespace npw
