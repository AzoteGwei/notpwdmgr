// SPDX-License-Identifier: BSD-3-Clause
// Text for the window, from and to UTF-8.
#pragma once
#include <string>
#include <wx/string.h>

namespace npw {

inline wxString U(const std::string &s) { return wxString::FromUTF8(s); }
inline std::string S(const wxString &s) { return s.ToStdString(wxConvUTF8); }

// Marks a sentence that the user reads, always as a literal and always whole: a
// translator cannot do anything with halves of sentences. Placeholders are
// filled in by wxString::Format.
inline wxString tr(const char *sentence) { return wxString::FromUTF8(sentence); }

} // namespace npw
