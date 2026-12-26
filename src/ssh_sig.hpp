// SPDX-License-Identifier: BSD-3-Clause
// Signatures made by "ssh-keygen -Y sign", checked by the ssh-keygen of the
// system. Making them is not here: ssh-keygen opens the private key three times
// and so cannot take it from a pipe, and a file would leave it on the disk.
#pragma once
#include <cstddef>
#include <cstdint>
#include <exception>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace npw {

enum class SshProblem : std::uint8_t {
    NotSignature,       // not what "ssh-keygen -Y sign" writes
    BadKey,             // not a public key; see SshError::which
    ProgramMissing,     // OpenSSH is not installed
    TimedOut,
    Cancelled,
    Failed,             // anything else; see detail
};

struct SshError : std::exception {
    explicit SshError(SshProblem p, std::string d = {}, std::vector<std::size_t> w = {})
        : problem(p), detail(std::move(d)), which(std::move(w)) {}
    const char *what() const noexcept override { return "ssh"; }
    SshProblem problem;
    std::string detail;
    std::vector<std::size_t> which;
};

struct SshKey {
    std::string type;                    // ssh-ed25519...
    std::string blob;                    // the key itself, decoded: compare this one
    std::string encoded;                 // the same in Base64
    std::string comment;
};
// One line of a .pub file. Also keys that age cannot encrypt to, such as
// ecdsa-... and those inside security keys (sk-...). Nothing for a private key
// and for a line whose parts contradict each other.
std::optional<SshKey> parse_ssh_key(std::string_view line);

bool is_ssh_signature(std::string_view text);

enum class SshVerdict : std::uint8_t {
    Good,
    UnknownSigner,      // the signature fits the data, but nobody in the list made it
    Bad,
};

struct SshVerified {
    SshVerdict verdict = SshVerdict::Bad;
    std::optional<std::size_t> signer;   // the position of the key that the signature names
    std::string name_space;              // what the signer said it is for: "file", "git"... To be shown to the user
};

// The calls block and throw SshError.
class SshSig {
public:
    explicit SshSig(std::string program = "/usr/bin/ssh-keygen") : program_(std::move(program)) {}
    bool available() const;
    // As "ssh-keygen -l" shows it: SHA256:...
    std::string fingerprint(std::string_view key, const std::stop_token & = {}) const;
    // Each key is one line of a .pub file.
    SshVerified verify(std::string_view data, std::string_view signature, const std::vector<std::string_view> &keys, const std::stop_token & = {}) const;

private:
    std::string program_;
};

} // namespace npw
