// SPDX-License-Identifier: BSD-3-Clause
// Signatures of "ssh-keygen -Y", made and checked by the ssh-keygen of the
// system. It opens the private key three times and so cannot take it from a
// pipe: see run_with_ssh_key() in pipe.hpp.
#pragma once
#include "ssh_key.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace npw {

constexpr std::size_t kMaxSshData = 500u << 20;       // as much as a node can hold

bool is_ssh_signature(std::string_view text);

enum class SshVerdict : std::uint8_t {
    Good,
    UnknownSigner,      // the signature fits the data, but nobody in the list made it
    Bad,
};

struct SshVerified {
    SshVerdict verdict = SshVerdict::Bad;
    std::optional<std::size_t> signer;   // the position of the key that the signature names
    std::string name_space;              // what the signer said it is for: "file", "git"... To be shown to the user:
                                         // what cannot be seen is escaped, as in "file\u{200b}"
};

// The calls block and throw SshError.
class SshSig {
public:
    explicit SshSig(std::string program = "/usr/bin/ssh-keygen") : program_(std::move(program)) {}
    bool available() const;
    // As "ssh-keygen -l" shows it: SHA256:...
    std::string fingerprint(std::string_view key, const std::stop_token & = {}) const;
    // The data must be for exactly this purpose when it is checked: "file" for
    // files, "git" for commits, or name@domain. It is visible to other users of
    // the computer while ssh-keygen runs. A key with a passphrase throws
    // LockedKey when none is given, and stays locked.
    std::string sign(std::string_view data, std::string_view private_key, const std::string &name_space, std::string_view passphrase = {}, const std::stop_token & = {}) const;
    // Each key is one line of a .pub file.
    SshVerified verify(std::string_view data, std::string_view signature, const std::vector<std::string_view> &keys, const std::stop_token & = {}) const;

private:
    std::string program_;
};

} // namespace npw
