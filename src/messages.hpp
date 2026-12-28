// SPDX-License-Identifier: BSD-3-Clause
// The one place that turns the codes of the other modules into sentences: what
// happened, and what to do next. Its .cpp lists every code, and the compiler
// refuses it when one is missing.
#pragma once
#include "age.hpp"
#include "guard.hpp"
#include "icon_pack.hpp"
#include "keys.hpp"
#include "otp.hpp"
#include "pgp.hpp"
#include "signature.hpp"
#include "ssh_sig.hpp"
#include "svg_check.hpp"
#include "text.hpp"
#include "vault.hpp"

#include <exception>

namespace npw {

struct NoteError;

// For what the window code finds wrong itself: the sentence is there already.
struct Complaint : std::exception {
    explicit Complaint(wxString s) : sentence(std::move(s)) {}
    const char *what() const noexcept override { return "npw::Complaint"; }
    wxString sentence;
};

// Anything that an event handler may catch.
wxString explain(const std::exception &);

wxString explain(const Error &);
wxString explain(const AgeError &);
wxString explain(const PgpError &);
wxString explain(const SshError &);
wxString explain(const NoteError &);
wxString explain(KeyProblem);
wxString explain(OtpProblem);
wxString explain(PackProblem);
wxString explain(SvgProblem);
wxString explain(const SignatureResult &);

// Half a sentence for the status bar: "on a disk without encryption".
wxString describe(const Location &);

} // namespace npw
