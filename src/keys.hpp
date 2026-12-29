// SPDX-License-Identifier: BSD-3-Clause
// What the nodes that hold keys contain: recognising a pasted key, making the
// content of a node from it, and reading it back. No GUI code in here.
#pragma once
#include "age.hpp"
#include "pgp.hpp"
#include "ssh_sig.hpp"
#include "vault.hpp"

#include <cstdint>
#include <exception>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

namespace npw {

constexpr std::size_t kMaxKeyText = 4u << 20;        // more is no key; a certificate with very many signatures is smaller

constexpr bool holds_private_key(Kind k) { return k == Kind::Age || k == Kind::Pgp || k == Kind::Ssh; }
constexpr bool holds_key(Kind k) { return holds_private_key(k) || k == Kind::Recipient; }

struct SubkeySuite {
    std::string_view name, signing, encryption;
    std::string_view algorithm(SubkeyPurpose purpose) const {
        return purpose == SubkeyPurpose::Encrypt ? encryption : signing;
    }
};

// The first entry is the default for this primary key.
std::vector<SubkeySuite> subkey_suites(const PgpKey &primary);

enum class KeyProblem : std::uint8_t {
    Nothing,            // empty
    Unknown,            // no key of any type that we know
    PrivateNotPublic,   // a private key where somebody's public key was asked for
    EncryptedIdentity,  // an identity file of age that is itself encrypted
    SeveralKeys,        // two PGP private keys, or a private key and somebody else's public one
    NotItsRevocation,   // what follows a PGP private key belongs to no key or to another one
    OutlivesPrimary,    // a subkey alone cannot end after its primary key
    TooBig,
};

struct KeyError : std::exception {
    explicit KeyError(KeyProblem p) : problem(p) {}
    const char *what() const noexcept override { return "key"; }
    KeyProblem problem;
};

enum class KeyType : std::uint8_t {
    AgeX25519, AgeHybrid,
    Pgp,
    SshEd25519, SshRsa,
    SshEcdsa, SshHardware,       // these two only check signatures: age cannot encrypt to them
};

// All about a key except its secret.
struct KeyInfo {
    KeyType type = KeyType::AgeX25519;
    std::string public_key;              // one line, for age and SSH
    std::string fingerprint;             // for PGP and SSH; empty when ssh-keygen is not installed
    std::optional<PgpIdentity> pgp;
    const PgpIdentity &identity() const;     // KeyError when it is no PGP key
    std::string owner;                   // the name in the user ID or the SSH comment. May be empty
    std::string expires;                 // as Node::expires
    bool locked = false;                 // an SSH private key with a passphrase, which is stored as it is

    bool can_encrypt(PgpTime at = pgp_now()) const;            // to it
    bool post_quantum(PgpTime at = pgp_now()) const;
    std::string id() const;              // equal for two copies of the same key, also when its dates differ
};

// The primary key. A reminder about one lost use does not invalidate the others.
KeyState state_of(const KeyInfo &, PgpTime at = pgp_now());

// "1234 5678 … 9ABC DEF0", or the two ends of a public key. To tell keys apart
// in a list, not to compare them for safety.
std::string short_form(const KeyInfo &);
std::string short_form(std::string_view pgp_fingerprint);
std::string grouped(std::string_view fingerprint);   // in blocks of four

// One node that does not exist yet.
struct KeyDraft {
    Kind kind = Kind::Age;
    Secret content;
    KeyInfo info;
    std::string name;                    // proposed; empty when the key does not name anybody
    std::string icon;                    // as Node::icon
    bool unlocked = false;               // it had a passphrase, and the content has none
};

// The parts of a node of kind Pgp.
struct PgpText {
    std::string_view key, revocation;    // the second is empty when there is none
};
PgpText split_pgp(std::string_view content);
// For mutations, reject extra blocks or data that a display-only split would ignore.
PgpText checked_pgp(std::string_view content);
Secret join_pgp(std::string_view key, std::string_view revocation);

enum class KeyPurpose : std::uint8_t {
    Own,                // a private key; a public one is recognised as well
    Recipient,          // somebody's public key, never a private one
};

// Every call blocks, may be made from any thread, and throws KeyError or the
// errors of the three modules below it.
class Keys {
public:
    Keys() = default;
    Keys(Age age, Pgp pgp, SshSig ssh) : age_(std::move(age)), pgp_(std::move(pgp)), ssh_(std::move(ssh)) {}
    const Pgp &pgp() const { return pgp_; }

    KeyDraft new_age(AgeKeyType, const std::stop_token & = {}) const;
    KeyDraft new_pgp(PgpProfile, std::string_view user_id, std::optional<PgpTime> expires, const std::stop_token & = {}) const;

    // Ed25519, without a passphrase. Others see the comment.
    KeyDraft new_ssh(std::string_view comment, const std::stop_token & = {}) const;

    // Pasted text or a file. Several age keys or recipients give several
    // drafts. Throws PgpError LockedKey when it needs a passphrase, and
    // WrongPassphrase. A locked SSH key stays locked: ssh-keygen can only unlock
    // one in a file. SshError says why an SSH private key cannot be used.
    std::vector<KeyDraft> recognise(std::string_view text, KeyPurpose, std::string_view passphrase = {}, const std::stop_token & = {}) const;

    // What a node holds. The public key of an age identity is computed: the
    // comment in the file may say anything.
    KeyInfo describe(Kind, std::string_view content, const std::stop_token & = {}) const;
    // Another last day for a node of kind Pgp, with the same revocation
    // certificate below the new key. `only` as in Pgp::set_expiry.
    KeyDraft renew(std::string_view content, std::optional<PgpTime> expires, const std::vector<std::string> &only = {}, const std::stop_token & = {}) const;

    // Rotation starts with the same operation. No existing key is retired or deleted.
    KeyDraft add_subkey(std::string_view content, SubkeyPurpose, std::optional<PgpTime> expires,
                        std::string_view suite = {}, const std::stop_token & = {}) const;

    KeyDraft revoke_subkey(std::string_view content, std::string_view fingerprint, SubkeyReason, const std::stop_token & = {}) const;

private:
    KeyInfo describe_pgp(std::string_view key, const std::stop_token &) const;
    KeyDraft own_pgp(std::string_view key, std::string_view passphrase, const std::vector<std::string_view> &below, const std::stop_token &) const;
    KeyDraft recipient(std::string_view line, std::size_t position, const std::stop_token &) const;

    Age age_;
    Pgp pgp_;
    SshSig ssh_;
};

// The same without running any program: for lists that must be there at once.
// Nothing for PGP and for what is no key. Believes the comment in an age file.
std::optional<KeyInfo> glance(Kind, std::string_view content);

} // namespace npw
