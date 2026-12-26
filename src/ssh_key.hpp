// SPDX-License-Identifier: BSD-3-Clause
// SSH keys as text: ".pub" lines, and private keys in OpenSSH's own format.
// Only reading and writing; the cryptography belongs to ssh-keygen and sq.
#pragma once
#include "secret.hpp"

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

class Pgp;

enum class SshProblem : std::uint8_t {
    NotSignature,       // not what "ssh-keygen -Y sign" writes
    BadKey,             // not a public key; see SshError::which
    ProgramMissing,     // OpenSSH is not installed
    TimedOut,
    Cancelled,
    BadPrivateKey,      // not a private key, or damaged
    UnsupportedKey,     // a private key in an older format, or of a type that ssh-keygen gave up
    HardwareKey,        // sk-...: the secret is inside a security key, and this is only a note about it
    LockedKey,          // a passphrase is needed
    WrongPassphrase,
    BadNamespace,       // empty, too long, or with control characters
    BadComment,         // too long, or with control characters
    TooBig,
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
    std::string line() const { return type + " " + encoded + (comment.empty() ? "" : " " + comment); }     // as in a .pub file
};
// One line of a .pub file. Also keys that age cannot encrypt to, such as
// ecdsa-... and those inside security keys (sk-...). Nothing for a private key
// and for a line whose parts contradict each other.
std::optional<SshKey> parse_ssh_key(std::string_view line);

struct SshPrivateKey {
    SshKey public_key;                   // without a comment when the key is locked: the comment is locked too
    bool locked = false;                 // protected by a passphrase
    Secret text;                         // the key again, with the line ends that ssh-keygen wants
};
// Reads what is not secret. Needs no program, and no passphrase. Throws
// SshError: BadPrivateKey, UnsupportedKey or HardwareKey.
SshPrivateKey parse_ssh_private_key(std::string_view text);

// A new ssh-ed25519 key without a passphrase: the vault protects it. sq makes
// the key pair, because ssh-keygen can only write a new key into a file. Blocks,
// and throws SshError or PgpError.
Secret new_ssh_key(const Pgp &, std::string_view comment, const std::stop_token & = {});

// SSH writes a string as four bytes of length and the bytes.
std::optional<std::string_view> next_ssh_string(std::string_view &rest);
// Strict, except for line ends when they are allowed.
std::optional<Secret> decode_base64(std::string_view s, bool lines);

} // namespace npw
