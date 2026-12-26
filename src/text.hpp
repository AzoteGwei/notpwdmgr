// SPDX-License-Identifier: BSD-3-Clause
// Text for the window, from and to UTF-8, and in the language of the user.
#pragma once
#include <algorithm>
#include <cstddef>
#include <limits>
#include <string>
#include <wx/string.h>
#include <wx/translation.h>

namespace npw {

inline wxString U(const std::string &s) { return wxString::FromUTF8(s); }
inline std::string S(const wxString &s) { return s.ToStdString(wxConvUTF8); }

// Marks a sentence that the user reads, always as a literal and always whole: a
// translator cannot do anything with halves of sentences. The literal is plain
// English; po/ has the translations and tools/po.sh finds the literals.
// Placeholders are filled in by wxString::Format. In the window's thread only,
// because the language can change at any time.
inline wxString tr(const char *sentence) { return wxGetTranslation(wxString::FromUTF8(sentence)); }

// The same for a sentence with a number, which many languages need in several
// forms. The number itself still goes into wxString::Format.
inline wxString trn(const char *one, const char *many, std::size_t n) {
    constexpr std::size_t kMost = std::numeric_limits<int>::max();
    return wxGetTranslation(wxString::FromUTF8(one), wxString::FromUTF8(many), static_cast<unsigned>(std::min(n, kMost)));
}

} // namespace npw
