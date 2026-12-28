// SPDX-License-Identifier: BSD-3-Clause
// Every code has a sentence of its own, and the placeholders fit. That no code
// is forgotten is the compiler's work; see messages.cpp.
#include "../src/messages.hpp"
#include "../src/language.hpp"
#include "../src/notepad_work.hpp"

#include <bit>
#include <cstdint>
#include <iostream>
#include <set>
#include <stdexcept>
using namespace npw;

static int failed = 0, passed = 0;
#define CHECK(x) do { if (x) ++passed; else { ++failed; std::cerr << "FAIL " << __LINE__ << ": " #x "\n"; } } while (0)

// Codes are numbered from 0, so the first without a sentence is behind the last.
template <class Code, class Say> static bool all_worded(Code last_known, Say say) {
    std::set<std::string> seen;
    for (int i = 0; i <= UINT8_MAX; ++i) {
        const std::string text = S(say(static_cast<Code>(i)));
        if (text.empty()) return i > static_cast<int>(last_known);
        if (text.find('%') != std::string::npos || !seen.insert(text).second) {
            std::cerr << "  " << i << ": " << text << "\n";
            return false;
        }
    }
    return false;
}

static void every_code() {
    CHECK(all_worded(Problem::NoMemory, [](Problem p) { return explain(Error(p, "名", 7)); }));
    CHECK(all_worded(NoteProblem::Cancelled, [](NoteProblem p) { return explain(NoteError(p)); }));
    CHECK(all_worded(AgeProblem::Failed, [](AgeProblem p) { return explain(AgeError(p)); }));
    CHECK(all_worded(PgpProblem::Failed, [](PgpProblem p) { return explain(PgpError(p)); }));
    CHECK(all_worded(SshProblem::Failed, [](SshProblem p) { return explain(SshError(p)); }));
    CHECK(all_worded(KeyProblem::TooBig, [](KeyProblem p) { return explain(p); }));
    CHECK(all_worded(OtpProblem::NotTimeBased, [](OtpProblem p) { return explain(p); }));
    CHECK(all_worded(PackProblem::BadSvg, [](PackProblem p) { return explain(p); }));
    CHECK(all_worded(SvgProblem::WildNumber, [](SvgProblem p) { return explain(p); }));
    CHECK(all_worded(Medium::NotFound, [](Medium m) { return describe({.medium = m, .type = "nfs"}); }));
    for (const SignatureState state : {SignatureState::Missing, SignatureState::Invalid}) {
        const wxString unknown = explain(SignatureResult{.state = state, .reason = std::bit_cast<SignatureReason>(std::uint8_t{UINT8_MAX}), .identity = {}, .detail = {}});
        CHECK(all_worded(SignatureReason::Internal, [&](SignatureReason r) {
            const wxString text = explain(SignatureResult{.state = state, .reason = r, .identity = {}, .detail = {}});
            return text == unknown ? wxString() : text;
        }));
    }
    CHECK(explain(SignatureResult{.state = SignatureState::Valid, .identity = "me@example.org", .detail = {}}).Contains("me@example.org"));
}

int main(int argc, char **argv) {
    wxSetAssertHandler([](const wxString &, int, const wxString &, const wxString &cond, const wxString &msg) {
        std::cerr << "  assert " << cond << ": " << msg << "\n";
        ++failed;
    });
    // in English and in every language that the arguments name
    every_code();
    for (int i = 1; i < argc; ++i) { CHECK(use_language(argv[i])); every_code(); }
    CHECK(use_language(kEnglish));

    // through the base class, as attempt() sees them
    const auto caught = [](const std::exception &e) { return S(explain(e)); };
    CHECK(caught(Error(Problem::DamagedContent, "銀行")).find("“銀行”") != std::string::npos);
    CHECK(caught(Error(Problem::OtherVersion, {}, 9)).find(" 9") != std::string::npos);
    CHECK(caught(Error(Problem::Database, {}, 0, "disk I/O error")).find("disk I/O error") != std::string::npos);
    CHECK(caught(Error(Problem::DamagedContent, "100%s")).find("100%s") != std::string::npos);
    CHECK(caught(NoteError(NoteProblem::CannotWrite, "no space")).find("no space") != std::string::npos);
    CHECK(caught(AgeError(AgeProblem::NotAge)) == S(explain(AgeError(AgeProblem::NotAge))));
    CHECK(caught(PgpError(PgpProblem::NotPgp)) == S(explain(PgpError(PgpProblem::NotPgp))));
    CHECK(caught(SshError(SshProblem::BadKey)) == S(explain(SshError(SshProblem::BadKey))));
    CHECK(caught(KeyError(KeyProblem::Nothing)) == S(explain(KeyProblem::Nothing)));
    CHECK(caught(OtpError(OtpProblem::NoSecret)) == S(explain(OtpProblem::NoSecret)));
    CHECK(caught(PackError(PackProblem::NotZip)) == S(explain(PackProblem::NotZip)));
    CHECK(caught(Complaint("Own words.")) == "Own words.");
    CHECK(caught(std::bad_alloc()) == S(explain(Error(Problem::NoMemory))));
    CHECK(caught(std::runtime_error("other")).find("other") != std::string::npos);

    std::cout << passed << " passed, " << failed << " failed\n";
    return failed != 0;
}
