// SPDX-License-Identifier: BSD-3-Clause
#include "sq_process.hpp"
#include "pgp.hpp"
#include "sq_output.hpp"

#include <filesystem>
#include <system_error>
#include <unistd.h>

namespace npw {

Pgp::Pgp() {
    namespace fs = std::filesystem;
    // Beside this program, also inside an AppImage. Never through PATH.
    std::error_code none;
    const fs::path here = fs::read_symlink("/proc/self/exe", none).parent_path();
    const fs::path installed = (here / "../libexec/notpwdmgr/sq").lexically_normal();
    sq_ = fs::exists(installed, none) ? installed : here / "bundled-sq";
}

bool Pgp::available() const { return access(sq_.c_str(), X_OK) == 0; }

RunResult run_sq(const std::string &program, std::vector<std::string> args, const std::vector<std::string_view> &inputs,
                 const std::stop_token &stop, RunLimits limits) {
    // Others can read the command line: nothing of the user may be in it, which
    // is what "@" is for, an option of tools/sq.patch.
    // No store for keys and certificates, no settings, and never a question.
    args.insert(args.begin(), {"--home=none", "--key-store=none", "--cert-store=none", "--batch"});
    RunResult r;
    try {
        r = run(program, args, inputs, limits, stop);
    } catch (const std::system_error &e) {
        const bool missing = e.code() == std::errc::no_such_file_or_directory || e.code() == std::errc::permission_denied ||
                             e.code() == std::errc::not_a_directory || e.code() == std::errc::executable_format_error;
        throw PgpError(missing ? PgpProblem::ProgramMissing : PgpProblem::Failed, program + ": " + e.what());
    }
    switch (r.end) {
    case RunEnd::Exited: return r;
    case RunEnd::Signalled: throw PgpError(PgpProblem::Killed, "signal " + std::to_string(r.status) + "\n" + sq::detail_of(r.err));
    case RunEnd::TooMuchOutput: throw PgpError(PgpProblem::TooBig);
    case RunEnd::TimedOut: throw PgpError(PgpProblem::TimedOut);
    case RunEnd::Cancelled: throw PgpError(PgpProblem::Cancelled);
    }
    std::unreachable();
}

} // namespace npw
