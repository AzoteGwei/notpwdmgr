// SPDX-License-Identifier: BSD-3-Clause
// OpenPGP, done by the program sq (Sequoia PGP) that ships beside this one; see
// tools/build-sq.sh. It is told to keep no store of its own, so nothing is
// written outside the vault.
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

constexpr std::size_t kMaxPgpPlain = 500u << 20;      // as much as a node can hold

enum class PgpProblem : std::uint8_t {
    WrongKey,           // no key fits
    PassphraseNeeded,   // encrypted with a passphrase, not to keys
    NotPgp,             // the data is not what was asked for: no message, no signature
    Damaged,            // changed or cut short
    TooBig,
    BadKey,             // not a usable key; see PgpError::which
    CannotEncrypt,      // expired, revoked, or without a part that encrypts; see which
    CannotSign,         // the same for signing
    LockedKey,          // the secret part is protected by a passphrase: use unlock()
    WrongPassphrase,
    NoPrimarySecret,    // only the primary key can do this, and its secret is not here
    Unsupported,        // a version or algorithm that this operation cannot handle
    BadUserId,          // empty, too long, or with control characters
    BadDate,            // in the past, or before the key was made
    ProgramMissing,
    TimedOut,
    Cancelled,
    Killed,
    Failed,             // anything else; see detail
};

struct PgpError : std::exception {
    explicit PgpError(PgpProblem p, std::string d = {}, std::vector<std::size_t> w = {})
        : problem(p), detail(std::move(d)), which(std::move(w)) {}
    const char *what() const noexcept override { return "pgp"; }
    PgpProblem problem;
    std::string detail;                  // what sq wrote to its standard error
    std::vector<std::size_t> which;      // positions in the list that the caller gave
};

enum class PgpArmor : std::uint8_t { None, Message, PublicKey, PrivateKey, Signature, Cleartext, Other };
// What an armored block says it is. White space before it is allowed.
PgpArmor pgp_armor(std::string_view data);

enum class PgpProfile : std::uint8_t {
    V4,                 // Ed25519 and Curve25519 in the old encoding, for GnuPG and YubiKeys
    V6PostQuantum,      // RFC 9580 and RFC 9980: ML-DSA-65 + Ed25519 and ML-KEM-768 + X25519. GnuPG cannot read it
};

enum class SubkeyPurpose : std::uint8_t { Sign, Encrypt, Authenticate };

enum class SubkeyReason : std::uint8_t { Compromised, Superseded, Retired };

using PgpTime = std::int64_t;            // seconds since 1970, UTC

PgpTime pgp_now();

// The date that a node shows, YYYY-MM-DD: the last day on which the key works.
std::string last_day(PgpTime expires);
// The other way: the last second of that day. Empty for a text that is no date.
std::optional<PgpTime> end_of_day(std::string_view day);

enum class PgpSecret : std::uint8_t {
    None,               // only the public part
    Open,
    Locked,             // protected by a passphrase
    Elsewhere,          // a note that it is on a smart card, or was left out on purpose
};

struct PgpKey {
    std::string fingerprint;             // hexadecimal, upper case
    std::string algorithm;               // in sq's words
    int version = 0;
    bool primary = false;
    bool certifies = false, signs = false, encrypts = false, authenticates = false;
    bool post_quantum = false;
    PgpSecret secret = PgpSecret::None;
    PgpTime created = 0;
    std::optional<PgpTime> expires;      // nothing: never
    bool revoked = false;
    std::string invalid;                 // why it cannot be used now, in sq's words; empty when it can
};

struct PgpUserId {
    std::string text;                    // control characters are escaped
    bool revoked = false;
    bool valid = true;
};

enum class KeyState : std::uint8_t { Good, Expired, Revoked, Unusable };

struct PgpUse {
    std::optional<KeyState> state;       // empty when the file has no key for this use
    bool available() const { return state == KeyState::Good; }
    // Only keys suitable for new messages. Let sq judge old messages individually.
    bool open = false, locked = false;
    bool post_quantum = false, classic = false;
};

struct PgpStatus {
    KeyState primary = KeyState::Unusable;
    PgpUse signing, encryption, authentication;
    std::optional<PgpTime> reminder;
};

struct PgpIdentity {
    std::vector<PgpKey> keys;            // the primary key first, then as in the file
    std::vector<PgpUserId> user_ids;
    const PgpKey &primary() const { return keys.front(); }
    PgpStatus status(PgpTime at = pgp_now()) const;
    // When the first ability is lost: the primary key expires, or the last
    // subkey that can sign, encrypt or authenticate. What the node should show.
    std::optional<PgpTime> expires() const;
};

KeyState state_of(const PgpIdentity &, const PgpKey &, PgpTime at = pgp_now());
bool can_export_subkeys(const PgpIdentity &);

struct PgpNewKey {
    Secret key;                          // armored, not protected by a passphrase: the vault protects it
    Secret revocation;                   // armored. Whoever has it can end the key's life
};

enum class PgpVerdict : std::uint8_t {
    Good,
    KeyNotValid,        // the key was expired, revoked or weak when it was made. sq stops there: the text may be another one
    UnknownSigner,      // none of the certificates that were given
    Bad,                // the text or the signature was changed
};
struct PgpSignature {
    PgpVerdict verdict = PgpVerdict::Bad;
    std::string signer;                  // the fingerprint of the certificate. For UnknownSigner what the signature claims
};

struct PgpOpened {
    Secret plain;
    std::string key;                     // the fingerprint of the identity that opened it; empty for a message that was only signed
    std::vector<PgpSignature> signatures;     // empty: the message was not signed
    std::vector<std::size_t> unusable;        // keys that were skipped: damaged, or without a secret
};

struct PgpVerified {
    std::vector<PgpSignature> signatures;     // never empty
    Secret text;                         // what was signed; empty for a detached signature
    bool good() const;                   // at least one good signature and no bad one
};

// Every call blocks, may be made from any thread, and throws PgpError. Keys
// are given armored or binary.
class Pgp {
public:
    Pgp();                                    // the program that ships with this one
    explicit Pgp(std::string program) : sq_(std::move(program)) {}
    bool available() const;

    // One primary key that only certifies, and one subkey each to sign, to
    // encrypt and to authenticate. All of them expire together.
    PgpNewKey generate(PgpProfile, std::string_view user_id, std::optional<PgpTime> expires, const std::stop_token & = {}) const;
    // A key or certificate file with exactly one identity.
    PgpIdentity inspect(std::string_view key, const std::stop_token & = {}) const;
    // Changes the date of the primary key and every subkey that is not revoked,
    // or only of the fingerprints in only. A subkey ends with the primary key
    // at the latest. Returns the whole new key.
    Secret set_expiry(std::string_view key, std::optional<PgpTime> expires, const std::vector<std::string> &only = {}, const std::stop_token & = {}) const;
    Secret add_subkey(std::string_view key, std::string_view suite, SubkeyPurpose, std::optional<PgpTime> expires, const std::stop_token &) const;
    Secret revoke_subkey(std::string_view key, std::string_view fingerprint, SubkeyReason, const std::stop_token &) const;
    // The same key or certificate as text.
    Secret armored(std::string_view key, const std::stop_token & = {}) const;
    // And as packets, for split_packets().
    Secret dearmored(std::string_view key, const std::stop_token & = {}) const;
    // Armored, without any secret.
    std::string public_certificate(std::string_view key, const std::stop_token & = {}) const;
    Secret revocation_certificate(std::string_view key, const std::stop_token & = {}) const;
    // Removes the passphrase of an imported key, or sets one for the journey to
    // another computer.
    Secret unlock(std::string_view key, std::string_view passphrase, const std::stop_token & = {}) const;
    Secret lock(std::string_view key, std::string_view passphrase, const std::stop_token & = {}) const;
    // The subkeys with their secrets and the primary key without, as "gpg
    // --export-secret-subkeys" makes it. Version 4 keys only. An empty
    // passphrase leaves the subkeys open.
    Secret hot_package(std::string_view key, std::string_view passphrase, const std::stop_token & = {}) const;

    // Only the named subkeys, by full fingerprint. An empty selection is an
    // error. Limited to complete version 4 Ed25519 / Curve25519 keys.
    Secret export_subkeys(std::string_view key, std::string_view passphrase, const std::vector<std::string> &only,
                          const std::stop_token & = {}) const;

    // Every recipient is checked before and after: sq would leave out one that
    // it cannot read. signer may be empty. The result is not secret, but it is large, and this
    // way it needs no copy.
    Secret encrypt(std::string_view plain, const std::vector<std::string_view> &recipients, std::string_view signer, bool armor, const std::stop_token & = {}) const;
    // Also opens a message that is signed and not encrypted.
    PgpOpened decrypt(std::string_view data, const std::vector<std::string_view> &keys, const std::vector<std::string_view> &signers, const std::stop_token & = {}) const;

    Secret sign_detached(std::string_view data, std::string_view key, bool armor, const std::stop_token & = {}) const;
    Secret sign_message(std::string_view data, std::string_view key, bool armor, const std::stop_token & = {}) const;
    Secret sign_cleartext(std::string_view text, std::string_view key, const std::stop_token & = {}) const;
    // A bad signature is a result, not an error.
    PgpVerified verify_detached(std::string_view data, std::string_view signature, const std::vector<std::string_view> &signers, const std::stop_token & = {}) const;
    // A signed message or a cleartext signature.
    PgpVerified verify(std::string_view message, const std::vector<std::string_view> &signers, const std::stop_token & = {}) const;

private:
    Secret join(const std::vector<std::string_view> &certificates, const std::stop_token &) const;
    Secret sign(std::string_view data, std::string_view key, std::vector<std::string> how, const std::stop_token &) const;
    PgpVerified check(std::vector<std::string> how, std::string_view data, std::string_view signature, const std::vector<std::string_view> &signers, const std::stop_token &) const;

    std::string sq_;
};

// The framing of OpenPGP, RFC 9580 section 4.2. No cryptography.
struct PgpPacket {
    int tag = 0;
    std::size_t from = 0, body = 0, to = 0;   // positions in the data
};
std::vector<PgpPacket> split_packets(std::string_view binary);
// Puts GnuPG's "gnu-dummy" note in place of the primary key's secret.
Secret without_primary_secret(std::string_view binary_key);

// Like without_primary_secret, with the other subkeys reduced to public packets.
Secret selected_secrets(std::string_view binary, const PgpIdentity &, const std::vector<std::string> &only);
void check_selected_secrets(std::string_view binary, const PgpIdentity &, const std::vector<std::string> &only, PgpSecret expected);

} // namespace npw
