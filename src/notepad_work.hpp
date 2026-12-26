// SPDX-License-Identifier: BSD-3-Clause
// The work behind the Notepad: encrypt, sign, open, check. It joins age, sq and
// ssh-keygen with the keys of the vault, and says who is who in names and nodes.
// No window code. Every call blocks and belongs on a worker thread, so nothing
// here touches the vault: the caller hands over what is needed.
#pragma once
#include "age.hpp"
#include "notepad_keys.hpp"
#include "pgp.hpp"
#include "secret.hpp"
#include "ssh_sig.hpp"

#include <cstddef>
#include <cstdint>
#include <exception>
#include <map>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace npw {

enum class NoteProblem : std::uint8_t {
    NothingToOpen,      // no message in it
    Incomplete,         // an armored block without its last line
    NoAgeKey,           // the vault has no key that could be tried
    NoPgpKey,
    KeyGone,            // a chosen key cannot be used after all
    CannotRead,         // the file; see detail
    CannotWrite,        // the same
    NotFile,            // a folder or a device
    TooBig,
    Cancelled,
};

struct NoteError : std::exception {
    explicit NoteError(NoteProblem p, std::string d = {}) : problem(p), detail(std::move(d)) {}
    const char *what() const noexcept override { return "notepad"; }
    NoteProblem problem;
    std::string detail;
};

// An error of age, sq or ssh-keygen, together with the nodes it is about.
struct NoteFailure : std::exception {
    // NOLINTNEXTLINE(bugprone-throw-keyword-missing): the pointer is kept, not thrown
    NoteFailure(std::exception_ptr c, std::vector<std::string> n) : cause(std::move(c)), about(std::move(n)) {}
    const char *what() const noexcept override { return "notepad"; }
    std::exception_ptr cause;
    std::vector<std::string> about;      // names
};

// Either the text or the path of a file. The file is read by the work itself.
struct NoteInput {
    Secret text;
    std::string path;                    // empty: use the text
    NoteInput clone() const { return {text.clone(), path}; }
};

struct KeyText {
    Id id = 0;
    std::string name;
    Secret text;                         // see the lists below
    bool own = false;                    // only for public SSH keys: the private one is in this vault
};
// Everything that may open a message or have signed one.
struct KeyBunch {
    std::vector<KeyText> age;            // identity files
    std::vector<KeyText> pgp;            // private keys, without their revocation certificates
    std::vector<KeyText> certificates;   // public OpenPGP keys
    std::vector<KeyText> ssh;            // lines of public SSH keys, one in each entry
};
// Reads them from the vault: call it on the thread that owns the vault.
KeyBunch collect_keys(const Vault &, const std::vector<NoteKey> &);
// The chosen ones. For an own key it is the private one, whose public part the
// work computes; the comment in the file could be wrong. Throws KeyGone.
std::vector<KeyText> collect_receivers(const Vault &, const std::vector<NoteKey> &, const Receivers &);

struct NoteSignature {
    // From best to worst. They mean very different things and must never look alike.
    enum class Verdict : std::uint8_t { Good, KeyNotValid, UnknownSigner, Bad };
    Verdict verdict = Verdict::Bad;
    std::optional<Id> node;              // whose key it is, when the vault has it
    std::string name;
    bool own = false;                    // made with a private key of this vault
    std::string fingerprint;             // what the signature claims, when the signer is unknown
    std::string name_space;              // SSH only: what the signer said it is for
};

struct NoteResult {
    Secret data;                         // the plain text, the encrypted message or the signature
    bool has_data = false;               // false: only a verdict, of a signature apart from its text
    bool opened = false;                 // data is what was inside a message, so it may be secret
    std::optional<Id> key;               // the node that opened it
    std::string key_name, key_fingerprint;
    std::vector<NoteSignature> signatures;
    std::vector<std::string> skipped;    // nodes whose keys could not be read, by name
    bool more_around = false;            // there was text around the message, and it is not in data
    KeyFamily family = KeyFamily::None;  // of the message
};

class NoteWork {
public:
    NoteWork() = default;
    NoteWork(Age age, Pgp pgp, SshSig ssh) : age_(std::move(age)), pgp_(std::move(pgp)), ssh_(std::move(ssh)) {}

    // signer: a private OpenPGP key, or null. Only for KeyFamily::Pgp.
    NoteResult encrypt(NoteInput, KeyFamily, const std::vector<KeyText> &receivers, const KeyText *signer, bool armored, const std::stop_token & = {});
    // The text with its signature around it, or only the signature.
    NoteResult sign(NoteInput, const KeyText &signer, bool cleartext, const std::stop_token & = {});
    // An SSH signature alone. The signer is a private OpenSSH key. The name space
    // says what the signature is for; it is not secret, see SshSig::sign().
    NoteResult sign_ssh(NoteInput, const KeyText &signer, const std::string &name_space, const Secret &passphrase, const std::stop_token & = {});
    // Finds the key by itself.
    NoteResult open(NoteInput, const KeyBunch &, const std::stop_token & = {});
    // A signature that is apart from what it signs, of OpenPGP or SSH.
    NoteResult check(NoteInput signed_data, NoteInput signature, const KeyBunch &, const std::stop_token & = {});

private:
    struct Signers {                     // the public keys that can be asked about
        std::vector<Secret> texts;
        std::vector<const KeyText *> who;
        std::vector<bool> own;
        std::vector<std::string_view> views() const;
    };
    Signers signers(const KeyBunch &, NoteResult &, const std::stop_token &);
    // Leaves out the certificates that sq cannot read, and says which.
    void drop_broken(Signers &, NoteResult &, const std::stop_token &);
    void name(std::vector<PgpSignature>, const Signers &, NoteResult &, const std::stop_token &);
    const std::vector<std::string> &fingerprints(std::string_view certificate, const std::stop_token &);
    void open_age(std::string_view, const KeyBunch &, NoteResult &, const std::stop_token &);
    void open_pgp(const Recognised &, const KeyBunch &, NoteResult &, const std::stop_token &);

    Age age_;
    Pgp pgp_;
    SshSig ssh_;
    std::map<std::string, std::vector<std::string>, std::less<>> known_;      // of public certificates: sq needs some time for each
};

// The whole file, at most that many bytes. Throws NoteError.
Secret read_whole(const std::string &path, std::size_t most, const std::stop_token & = {});
// The beginning, to see what it is.
Secret read_head(const std::string &path);
// Writes beside the target first, so that a failure leaves an older file of
// that name as it was. Only the user can read the new one. Throws NoteError.
void write_whole(const std::string &path, std::string_view data, const std::stop_token & = {});

} // namespace npw
