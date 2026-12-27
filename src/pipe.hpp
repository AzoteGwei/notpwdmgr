// SPDX-License-Identifier: BSD-3-Clause
// Runs a separate program. Secrets reach it through pipes and nothing else:
// arguments and the environment of a process can be read by others, and files
// stay on the disk. The one exception is run_with_ssh_key().
#pragma once
#include "secret.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

namespace npw {

struct RunLimits {
    std::size_t out = 64u << 20;         // more output than this kills the program
    std::size_t expected_out = 0;        // reserved when output begins, to grow without copying
    std::size_t err = 64u << 10;         // the rest is read and dropped
    std::chrono::milliseconds time{0};   // 0: as long as it takes
};

enum class RunEnd : std::uint8_t { Exited, Signalled, TooMuchOutput, TimedOut, Cancelled };

struct RunResult {
    RunEnd end = RunEnd::Exited;
    int status = 0;                      // the exit status, or the signal's number
    Secret out;                          // partial unless end is Exited
    Secret err;
};

// The path under which the program sees inputs[i]; inputs[0] is also its
// standard input. Such a pipe can be read once.
std::string input_path(std::size_t i);

// program is an absolute path; PATH is never searched. args does not include
// the program's name, and must not hold a secret. Every input is written while
// the output is read, so sizes do not matter. The caller keeps the bytes of
// inputs alive.
//
// The program starts with an empty environment, in /, without a controlling
// terminal, with default signals and with no file descriptors but its pipes. It
// inherits the network filter of guard.hpp, "no new privileges" and the core
// limit of forbid_core_dumps(). It can NOT inherit PR_SET_DUMPABLE: execve sets that back to 1,
// so another process of the same user may read its memory while it runs, unless
// the system forbids it (kernel.yama.ptrace_scope).
//
// Blocks; call it from a worker thread. If the calling process dies, the
// program sees its input end and its output closed.
//
// Throws std::system_error when the program cannot be started, with the
// reason: no_such_file_or_directory, permission_denied...
RunResult run(const std::string &program, const std::vector<std::string> &args,
              const std::vector<std::string_view> &inputs, const RunLimits &limits = {}, const std::stop_token &stop = {});

// THE EXCEPTION to "secrets go through pipes", approved for signing with SSH
// keys and for nothing else. ssh-keygen opens the private key three times and
// a pipe can be read once, so it gets a file that exists in memory only:
// without a name in any folder, for this user only, not executable, sealed
// against changes, open in this one program, and overwritten when it has ended,
// however it ends.
struct SshKeyInMemory {
    std::string_view private_key;        // in OpenSSH's own format; anything else is refused with EINVAL
    // Put before inputs[0], because ssh-keygen without a terminal asks for a
    // passphrase on its standard input. Empty, or ends with a line end.
    std::string_view passphrase_line;
};
// Like run(). The program sees the key at input_path(inputs.size()); there must
// be at least one input. Needs Linux 5.1.
RunResult run_with_ssh_key(const std::string &program, const std::vector<std::string> &args, const SshKeyInMemory &key,
                           const std::vector<std::string_view> &inputs, const RunLimits &limits = {}, const std::stop_token &stop = {});

} // namespace npw
