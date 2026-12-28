// SPDX-License-Identifier: BSD-3-Clause
// What the Notepad has to know before any program runs: what a text is, which
// nodes hold keys, what each of them can do, and who can go into one message.
// Nothing here starts a program or opens a window.
#pragma once
#include "age.hpp"
#include "keys.hpp"
#include "secret.hpp"
#include "vault.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace npw {

enum class NoteKind : std::uint8_t {
    Plain,              // nothing that we know: something to encrypt or to sign
    AgeMessage,
    PgpMessage,         // encrypted, or only signed: the outside does not tell
    PgpCleartext,       // readable text with its signature below
    PgpSignature,       // a signature alone. What it signs has to be found elsewhere
    SshSignature,       // the same, from "ssh-keygen -Y sign"
    PublicKey,          // somebody's key, which belongs into the tree and not here
    PrivateKey,
};
constexpr bool opens(NoteKind k) { return k == NoteKind::AgeMessage || k == NoteKind::PgpMessage || k == NoteKind::PgpCleartext; }
constexpr bool is_signature(NoteKind k) { return k == NoteKind::PgpSignature || k == NoteKind::SshSignature; }

struct Recognised {
    NoteKind kind = NoteKind::Plain;
    std::string_view body;               // the part that the programs should get, inside the data that was given
    bool armored = false;
    bool complete = true;                // false: it begins, but its last line is missing
    bool more_around = false;            // text before or after it. For a signed text that part is NOT signed
};
// Armored blocks may have other text around them, as in a mail. They have to
// begin in the first 64 KB, so that a large file is not searched in vain.
constexpr std::size_t kNoteHead = 64u << 10;
Recognised recognise(std::string_view data);

// Who can go into one message. The members of one family can be mixed freely,
// members of different families never. age itself refuses to mix post-quantum
// recipients with others, because the weakest one decides.
enum class KeyFamily : std::uint8_t { None, Age, AgePostQuantum, Pgp };

enum class KeyTrouble : std::uint8_t {
    None,
    Unreadable,         // the vault cannot give the content
    HardwareKey,        // sk-ssh-...: it can sign, but nothing can be encrypted to it
    Unsupported,        // ecdsa-... and the like, or an age plugin
    PrivateKey,         // a private key in a node for public ones
    NotKey,
    Mixed,              // several keys of different families in one node
    CannotEncrypt,      // expired, revoked or without a part for it: see NoteKey::info
};

// How a key signs. Each method has options of its own on the page.
enum class SignMethod : std::uint8_t { None, Pgp, Ssh };

struct NoteKey {
    Id id = 0;
    Kind kind = Kind::Recipient;
    std::string name, icon, where;       // where: the names above it
    std::string expires;                 // as the node says
    std::vector<std::string> tags;       // its own, and those of the nodes above it
    KeyFamily family = KeyFamily::None;  // None: it cannot receive, see trouble
    KeyTrouble trouble = KeyTrouble::None;
    bool ssh = false;                    // an SSH key: may have made an SSH signature
    bool locked = false;                 // kind Ssh: a passphrase is needed for every signature
    std::vector<std::string> lines;      // public keys of age and SSH, one each. For an own age key what its comment claims
    std::string certificate;             // an OpenPGP public key
    std::optional<KeyInfo> info;         // of a PGP key, once judge() was told

    bool own() const { return kind != Kind::Recipient; }
    bool can_receive() const { return family != KeyFamily::None; }
    // An own SSH key is only for signing. A message to it could not be opened
    // here, so it is not offered as a receiver.
    bool only_signs() const { return kind == Kind::Ssh; }
    // The method is known before sq checks the key. Require can_sign() for
    // a new signature, even when this key can still open an old message.
    bool can_sign(PgpTime at = pgp_now()) const;
    SignMethod signs_with() const {
        if (trouble != KeyTrouble::None && trouble != KeyTrouble::CannotEncrypt) return SignMethod::None;
        return kind == Kind::Pgp ? SignMethod::Pgp : kind == Kind::Ssh ? SignMethod::Ssh : SignMethod::None;
    }
};

// Judges the content of one node of kind Recipient, Age, Pgp or Ssh. Keeps only
// what is public of it.
NoteKey read_note_key(Kind, std::string_view content);
// All of them in the order of the tree. A damaged one is there too, with its trouble.
std::vector<NoteKey> note_keys(const Vault &);

// Only sq knows whether a PGP key can receive, and that takes a moment. So it
// is told later, with what Keys::describe() says.
void judge(NoteKey &, KeyInfo, PgpTime at = pgp_now());

// A tag stands for everybody who has it. One tag is one group for each family
// in it, so that choosing a group can never mix two families.
struct KeyGroup {
    std::string tag;
    KeyFamily family = KeyFamily::None;
    std::vector<Id> members;
    std::size_t elsewhere = 0;           // members of the tag with a key of another family
    std::size_t unusable = 0;            // members of the tag that cannot receive at all
};
std::vector<KeyGroup> key_groups(const std::vector<NoteKey> &);

// The people that were chosen. It never holds two families.
class Receivers {
public:
    KeyFamily family() const { return ids_.empty() ? KeyFamily::None : family_; }
    bool accepts(KeyFamily f) const { return f != KeyFamily::None && (ids_.empty() || f == family_); }
    bool has(Id id) const { return ids_.contains(id); }
    bool has_all(const KeyGroup &) const;
    bool empty() const { return ids_.empty(); }
    std::size_t size() const { return ids_.size(); }
    const std::set<Id> &ids() const { return ids_; }

    // False, and nothing changes, when it does not go with the others.
    bool add(const NoteKey &);
    bool add(const KeyGroup &);
    void remove(Id id) { ids_.erase(id); }
    void remove(const KeyGroup &g) { for (const Id id : g.members) ids_.erase(id); }
    void clear() { ids_.clear(); }
    // After the vault has changed: forgets who is gone or has another key now.
    void keep_only(const std::vector<NoteKey> &);

private:
    std::set<Id> ids_;
    KeyFamily family_ = KeyFamily::None;
};

// Every word of the filter is somewhere in the name, the place or a tag.
// Upper and lower case are the same for Latin letters without accents.
bool matches(const NoteKey &, std::string_view filter);
bool matches(const KeyGroup &, std::string_view filter);

enum class NoteResultType : std::uint8_t { Encrypted, Opened, Cleartext, Signature };
// A name for the result, from the name of the file that it was made from
// (empty: from the text field). A signature without a family is one of SSH.
std::string result_name(std::string_view source, NoteResultType, KeyFamily, bool armored);

} // namespace npw
