// SPDX-License-Identifier: BSD-3-Clause
// age encryption, done by the official age programs that ship beside this one.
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

constexpr std::size_t kMaxAgePlain = 500u << 20;      // as much as a node can hold

enum class AgeProblem : std::uint8_t {
    WrongKey,           // no identity fits. A header damaged in the right place looks the same
    PassphraseNeeded,   // encrypted with a passphrase, not to keys
    NotAge,             // the data is not an age file at all
    Damaged,            // changed or cut short
    TooBig,
    BadIdentity,        // not a usable private key; see AgeError::which
    BadRecipient,       // not a usable public key; see which
    PrivateKeyAsRecipient,
    HardwareKey,        // an SSH key inside a security key: it can sign, but never decrypt
    UnsupportedKey,     // a plugin's key, or an SSH type that age cannot encrypt to
    MixedRecipients,    // post-quantum and classic ones together; which lists the classic ones
    ProgramMissing,
    TimedOut,
    Cancelled,
    Killed,
    Failed,             // anything else; see detail
};

struct AgeError : std::exception {
    explicit AgeError(AgeProblem p, std::string d = {}, std::vector<std::size_t> w = {})
        : problem(p), detail(std::move(d)), which(std::move(w)) {}
    const char *what() const noexcept override { return "age"; }
    AgeProblem problem;
    std::string detail;                  // what the program wrote to its standard error; never a private key
    std::vector<std::size_t> which;      // positions in the list that the caller gave
};

enum class AgeFormat : std::uint8_t { None, Binary, Armor };
// Looks only at the beginning. White space before an armored file is allowed.
AgeFormat age_format(std::string_view data);

enum class RecipientType : std::uint8_t {
    X25519, Hybrid, SshEd25519, SshRsa,                        // usable
    HardwareKey, Unsupported, PrivateKey, Unknown,             // not usable
};
constexpr bool usable(RecipientType t) { return t <= RecipientType::SshRsa; }
constexpr bool post_quantum(RecipientType t) { return t == RecipientType::Hybrid; }
// One line, without white space around it. Unknown also means a typing
// mistake: the check sum of age1... is verified.
RecipientType classify_recipient(std::string_view line);

struct Recipient {
    std::string text;
    RecipientType type = RecipientType::Unknown;
};
// The lines of a recipients file, without comments and empty lines.
std::vector<Recipient> parse_recipients(std::string_view text);

enum class AgeKeyType : std::uint8_t { X25519, Hybrid };      // Hybrid resists quantum computers: ML-KEM-768 + X25519

struct AgeIdentity {
    AgeKeyType type = AgeKeyType::X25519;
    Secret key;                          // the line AGE-SECRET-KEY-...
    std::string public_key;              // as claimed by the comment above it; may be empty
};
// The keys of an identity file. Throws BadIdentity, with the position among
// the keys, on a line that is not a private key of age itself.
std::vector<AgeIdentity> parse_identities(std::string_view text);

struct AgeOpened {
    Secret plain;
    std::optional<std::size_t> identity;       // the first one that fits, if it could be found out
    std::vector<std::size_t> unusable;         // identities that were skipped because they do not parse
};

// Every call blocks, may be made from any thread, and throws AgeError.
class Age {
public:
    Age();                                     // the programs that ship with this one
    explicit Age(const std::string &folder) : age_(folder + "/age"), keygen_(folder + "/age-keygen") {}
    bool available() const;

    // What a node of kind "age" stores: a standard identity file with one key,
    // which the command line age can use as it is.
    Secret generate(AgeKeyType, const std::stop_token & = {}) const;
    // Turns pasted text into that form, one entry for each key in it. The
    // public keys are computed, not taken from the comments.
    std::vector<Secret> identity_files(std::string_view text, const std::stop_token & = {}) const;
    std::vector<std::string> public_keys(std::string_view identity_text, const std::stop_token & = {}) const;

    // The result is not secret, but it is as large as the plain text, and this
    // way it needs no copy.
    Secret encrypt(std::string_view plain, const std::vector<std::string> &recipients, AgeFormat, const std::stop_token & = {}) const;
    // Each identity is the text of an identity file.
    AgeOpened decrypt(std::string_view data, const std::vector<std::string_view> &identities, const std::stop_token & = {}) const;

private:
    std::string age_, keygen_;
};

} // namespace npw
