// SPDX-License-Identifier: BSD-3-Clause
#include "messages.hpp"
#include "notepad_work.hpp"

#include <new>
#include <wx/datetime.h>

// No switch in this file has a default: a new code without a sentence must not compile.
#pragma GCC diagnostic error "-Wswitch"

namespace npw {
namespace {

// What the system or another program said. It stays in its own language, so it
// is kept apart from our sentence.
wxString with_detail(const wxString &sentence, const std::string &detail) {
    return detail.empty() ? sentence : sentence + "\n\n" + wxString::Format(tr("Technical details: %s"), U(detail));
}

wxString node_name(const Error &e) { return e.name.empty() ? tr("this node") : wxString::Format(tr("“%s”"), U(e.name)); }

wxString sentence(const Error &e) {
    switch (e.problem) {
    case Problem::NameEmpty: return tr("The name is empty. Please enter a name.");
    case Problem::NameTooLong: return wxString::Format(tr("The name is too long. The limit is %zu bytes, about %zu Chinese characters. A long explanation can go into the description."), kMaxNameBytes, kMaxNameBytes / 3);
    case Problem::NameLineBreak: return tr("A name cannot have line breaks. A long explanation can go into the description.");
    case Problem::BadDay: return tr("This expiry date is not clear. Please write it like 2027-03-01.");
    case Problem::ContentTooBig: return wxString::Format(tr("The content is too big. The limit is %zu MB for each node. Split the file first, or keep it somewhere else."), kMaxContent >> 20);
    case Problem::TooDeep: return wxString::Format(tr("Nodes can be nested %d levels deep, and this would be deeper. Choose a place higher up."), kMaxDepth);
    case Problem::IntoItself: return tr("A node cannot move into itself. Choose another place.");
    case Problem::NoSuchNode: return tr("This node no longer exists. Choose another one in the tree on the left.");
    case Problem::NoSuchVersion: return tr("This old version no longer exists. It may have been erased just now.");
    case Problem::FileExists: return tr("A file with this name already exists, and it will not be overwritten. Choose another file name.");
    case Problem::CannotCreate: return tr("The file could not be created. Check that the folder is writable, or choose another place.");
    case Problem::CannotOpen: return tr("The file could not be opened. Check that the encrypted volume is still mounted and that you are allowed to read the file.");
    case Problem::NotVault: return tr("This is not a notpwdmgr vault. It may be the wrong file, or the file is damaged.");
    case Problem::NeedsPassphrase: return tr("This file is not a plain vault. If it is an encrypted vault, enter its passphrase.");
    case Problem::WrongPassphrase: return tr("The vault does not open. The passphrase is wrong, or this file is not an encrypted vault, or its beginning is damaged. Encryption makes these three look the same. Check capital letters and the input method, then try again.");
    case Problem::BadPassphrase: return wxString::Format(tr("The passphrase cannot be empty or longer than %zu bytes."), kMaxPassphrase);
    case Problem::NotEncrypted: return tr("This vault is not encrypted and has no passphrase. If you remember it as encrypted, somebody has replaced the file. Do not use it.");
    case Problem::OtherDatabase: return tr("This is an SQLite file, but not a notpwdmgr vault. Choose another file.");
    case Problem::OtherVersion:
        return wxString::Format(tr("The vault has format version %lld, which this program does not know. Open it with a newer notpwdmgr."), static_cast<long long>(e.number));
    case Problem::OtherSchema: return tr("The structure of the vault is wrong. It may be damaged, or another program has changed it. To be safe, it was not opened. Use a backup.");
    case Problem::UnfinishedChanges:
        return tr("The -wal or -journal file beside the vault still holds changes that were not finished, and the vault is read-only, so they cannot be added. Copy both files to a writable place and open the vault there.");
    case Problem::AlreadyOpen: return tr("This vault is already open in another window. Use that window, or close it first.");
    case Problem::FileGone:
        return tr("Nothing was saved: the vault file is no longer in its place. It was moved, deleted or replaced, or its volume was unmounted. If this window has something that you typed, copy it to a safe place before you close the window. If you put the same file back, you can save again.");
    case Problem::ReadOnly: return tr("The vault is read-only and cannot be changed. To change it, copy it to a writable place and open the copy.");
    case Problem::UnknownKind: return wxString::Format(tr("The type of the content of %s is unknown. A newer version may have written it: open the vault with a newer notpwdmgr. Otherwise the vault is damaged: use a backup."), node_name(e));
    case Problem::DamagedContent: return wxString::Format(tr("The content of %s is damaged and cannot be read. Get it back from a backup."), node_name(e));
    case Problem::DamagedOldVersion: return wxString::Format(tr("An old version of %s is damaged and cannot be read. The present content is not affected. You can erase the damaged version in the history."), node_name(e));
    case Problem::DamagedTree: return tr("The tree in the vault is damaged: a node has a wrong parent. Use a backup.");
    case Problem::DamagedFile: return tr("The vault file is damaged. Do not write to it any more, and use a backup.");
    case Problem::DiskFull: return tr("The disk is full, and this change was not saved. Free some space and try again.");
    case Problem::Disk: return tr("Reading or writing the disk failed, and nothing was completed. Check that the encrypted volume is still mounted and the disk is not broken, then try again.");
    case Problem::Busy: return tr("Another program is using this vault file, and nothing was completed. Close that program and try again.");
    case Problem::Database: return tr("The database reported an error, and nothing was completed. Use “Check the vault for damage” to find out more.");
    case Problem::NoRandom: return tr("The random numbers of the system are not available, so nothing was done. Restart this machine and try again.");
    case Problem::NoMemory: return tr("There is not enough memory, and nothing was completed. Close other programs and try again.");
    }
    return {};
}

wxString sentence(const PgpError &e) {
    switch (e.problem) {
    case PgpProblem::WrongKey: return tr("None of the OpenPGP private keys in this vault could decrypt the message. Ask the sender which public key they used.");
    case PgpProblem::PassphraseNeeded: return tr("This message was encrypted with a passphrase. Notepad requires a private key for decryption. Ask the sender to encrypt the message with your public key.");
    case PgpProblem::NotPgp: return tr("Couldn’t recognize the OpenPGP content. Copy it again, including the first and last lines.");
    case PgpProblem::Damaged: return tr("The OpenPGP content may have changed or be incomplete. Nothing was displayed. Ask for a new copy.");
    case PgpProblem::TooBig: return wxString::Format(tr("OpenPGP supports up to %zu MiB at a time. Split the content into smaller parts."), kMaxPgpPlain >> 20);
    case PgpProblem::BadKey: return tr("Invalid or incomplete OpenPGP key. Export it again or copy the entire key.");
    case PgpProblem::CannotEncrypt: return tr("Can’t encrypt with this key. It may have expired, been revoked or lack an encryption subkey. Ask the owner for an updated public key.");
    case PgpProblem::CannotSign: return tr("No usable private signing key is available. The key may have expired, been revoked or lack the private signing material. Choose another key.");
    case PgpProblem::LockedKey: return tr("Unlock this private key with its passphrase first.");
    case PgpProblem::WrongPassphrase: return tr("Incorrect private key passphrase. Check Caps Lock and your input method, then try again.");
    case PgpProblem::NoPrimarySecret: return tr("This operation requires the primary private key. Use a copy that includes it.");
    case PgpProblem::Unsupported: return tr("This key’s version or algorithm doesn’t support this operation. Choose a different key.");
    case PgpProblem::BadUserId: return tr("Enter a short user ID without control characters, such as “Name <email address>”.");
    case PgpProblem::BadDate: return tr("The expiration date has passed or predates the key. Check your computer’s clock and choose a later date.");
    case PgpProblem::ProgramMissing: return tr("The bundled sq program is missing. Reinstall notpwdmgr.");
    case PgpProblem::TimedOut: return tr("sq timed out and was stopped. Try again.");
    case PgpProblem::Cancelled: return tr("Cancelled.");
    case PgpProblem::Killed: return tr("The system stopped sq, possibly because it ran out of memory. Close other apps and try again.");
    case PgpProblem::Failed: return tr("sq failed. Check the technical details for more information.");
    }
    return {};
}

wxString sentence(const SshError &e) {
    switch (e.problem) {
    case SshProblem::NotSignature: return tr("Invalid SSH signature. Copy the entire signature, starting with -----BEGIN SSH SIGNATURE-----.");
    case SshProblem::BadKey: return tr("Invalid SSH public key. Copy one complete line from the .pub file.");
    case SshProblem::ProgramMissing: return tr("Install OpenSSH to sign or verify SSH signatures. The ssh-keygen command is missing.");
    case SshProblem::TimedOut: return tr("ssh-keygen timed out and was stopped. Try again.");
    case SshProblem::Cancelled: return tr("Cancelled.");
    case SshProblem::BadPrivateKey: return tr("Invalid SSH private key. Copy it again, including the first and last lines.");
    case SshProblem::UnsupportedKey: return tr("Unsupported SSH private key type or format. Generate an Ed25519 key or use “ssh-keygen -p” to convert a copy of this key.");
    case SshProblem::HardwareKey: return tr("This app can’t sign with a hardware-backed SSH key. Choose another key.");
    case SshProblem::LockedKey: return tr("Enter the SSH key’s passphrase to sign. The key stays protected in the vault.");
    case SshProblem::WrongPassphrase: return tr("Incorrect SSH key passphrase. Check Caps Lock and your input method, then try again.");
    case SshProblem::BadNamespace: return tr("Enter a short signature purpose without control characters. Use “file” for a file.");
    case SshProblem::BadComment: return tr("Shorten the SSH key comment and remove any control characters, or leave it blank.");
    case SshProblem::TooBig: return wxString::Format(tr("The file exceeds the %zu MiB signing limit. You can sign a checksum of the file instead."), kMaxSshData >> 20);
    case SshProblem::Failed: return tr("ssh-keygen failed. Check the technical details for more information.");
    }
    return {};
}

wxString sentence(const NoteError &e) {
    switch (e.problem) {
    case NoteProblem::NothingToOpen: return tr("No encrypted message or signature found. Copy the entire message or signature, including the first and last lines.");
    case NoteProblem::Incomplete: return tr("The message is incomplete. Copy it again, including the final line that starts with -----END.");
    case NoteProblem::NoAgeKey: return tr("No age private key in this vault can decrypt the message. Import the matching private key first.");
    case NoteProblem::NoPgpKey: return tr("No OpenPGP private key in this vault can decrypt the message. Import the matching private key first.");
    case NoteProblem::KeyGone: return tr("A selected key is no longer available. Select your keys again.");
    case NoteProblem::CannotRead: return tr("Couldn’t read the file. Check that it still exists and that you can read it.");
    case NoteProblem::OpenVault: return tr("This file is an open vault. Choose another file name.");
    case NoteProblem::CannotWrite: return tr("Couldn’t save the file. Check free space and write permissions, or choose another folder.");
    case NoteProblem::NotFile: return tr("Choose a file. To use a folder, put it in an archive first.");
    case NoteProblem::TooBig: return tr("The file exceeds the size limit for this operation. Detached signatures must be 1 MiB or smaller. If you’re verifying a signature, check that you selected the correct file.");
    case NoteProblem::Cancelled: return tr("Operation cancelled.");
    }
    return {};
}

wxString sentence(const AgeError &e) {
    switch (e.problem) {
    case AgeProblem::WrongKey: return tr("No private key in this vault could decrypt the message. It may be for another recipient or have a damaged header. Ask the sender which public key they used.");
    case AgeProblem::PassphraseNeeded: return tr("This message was encrypted with a passphrase. Use age on the command line or ask the sender to encrypt it with your public key.");
    case AgeProblem::NotAge: return tr("Couldn’t recognize an age message. Copy the entire message, including the first and last lines.");
    case AgeProblem::Damaged: return tr("The encrypted content may have changed or be incomplete. Nothing was displayed. Ask for a new copy.");
    case AgeProblem::TooBig: return wxString::Format(tr("The content exceeds the %zu MiB limit. Split it into smaller parts."), kMaxAgePlain >> 20);
    case AgeProblem::BadIdentity: return tr("Invalid age private key. Copy the entire line starting with AGE-SECRET-KEY-.");
    case AgeProblem::BadRecipient: return tr("Invalid public key. For an age key, copy the entire line starting with age1.");
    case AgeProblem::PrivateKeyAsRecipient: return tr("Recipients need a public key. If someone sent you their private key, tell them it’s exposed and must be replaced.");
    case AgeProblem::HardwareKey: return tr("This hardware-backed SSH key only supports signing. Ask its owner for an age public key.");
    case AgeProblem::UnsupportedKey: return tr("Unsupported public key type. Ask the owner for an age, ssh-ed25519 or ssh-rsa public key.");
    case AgeProblem::MixedRecipients: return tr("Encrypt separately for post-quantum and classic keys. Mixing them would weaken protection for all recipients.");
    case AgeProblem::ProgramMissing: return tr("The bundled age program is missing. Reinstall notpwdmgr.");
    case AgeProblem::TimedOut: return tr("age timed out and was stopped. Try again.");
    case AgeProblem::Cancelled: return tr("Cancelled.");
    case AgeProblem::Killed: return tr("The system stopped age, possibly because it ran out of memory. Close other apps and try again.");
    case AgeProblem::Failed: return tr("age failed. Check the technical details for more information.");
    }
    return {};
}

wxString broken_signature(SignatureReason why) {
    switch (why) {
    case SignatureReason::None: return tr("The reason is unknown.");
    case SignatureReason::NotAppImage: return tr("The program was not started from an AppImage, so there is no file to check.");
    case SignatureReason::NoBundle: return tr("There is no .sigstore.json signature file beside the program. Put it into the same folder as the AppImage.");
    case SignatureReason::FileUnreadable: return tr("The file of the program cannot be read to its end. The disk may be broken.");
    case SignatureReason::BundleUnreadable: return tr("The signature file cannot be read, or it is damaged.");
    case SignatureReason::UnsupportedFormat: return tr("The format of the signature file is newer than this program, which does not know it.");
    case SignatureReason::Digest: return tr("The file of the program is not the one that was signed. Most likely it was damaged while downloading or burning.");
    case SignatureReason::Signature: return tr("The signature is wrong.");
    case SignatureReason::Certificate: return tr("The certificate of the signature is wrong, or had expired when it was used.");
    case SignatureReason::CertificateLog: return tr("The certificate of the signature has no proof that it is in the public log.");
    case SignatureReason::Identity: return tr("Somebody else signed it, not the publisher of this program.");
    case SignatureReason::Issuer: return tr("The identity of the signer is vouched for by another organisation than the expected one.");
    case SignatureReason::LogEntry: return tr("The entry in the public log is about another file.");
    case SignatureReason::LogProof: return tr("The proof of the public log is wrong.");
    case SignatureReason::Timestamp: return tr("The signature has no trusted time.");
    case SignatureReason::TrustedRoot: return tr("The trusted root inside the program cannot be used. Get a newer version.");
    case SignatureReason::Internal: return tr("The check itself failed.");
    }
    return {};
}

} // namespace

wxString explain(KeyProblem p) {
    switch (p) {
    case KeyProblem::Nothing: return tr("Paste a key or choose a key file.");
    case KeyProblem::Unknown: return tr("Unrecognized key. Copy the entire age, OpenPGP or SSH key, including the first and last lines.");
    case KeyProblem::PrivateNotPublic: return tr("This is a private key. Nothing was stored. Add the recipient’s public key instead. If someone sent you their private key, tell them it’s exposed and must be replaced. For your own key, choose “Import private key…”.");
    case KeyProblem::EncryptedIdentity: return tr("This age key file is encrypted. Decrypt it with “age --decrypt” before importing it.");
    case KeyProblem::SeveralKeys: return tr("Import one OpenPGP private key at a time. Remove any unrelated public keys.");
    case KeyProblem::NotItsRevocation: return tr("The text after the private key isn’t a matching revocation certificate. Paste the private key on its own.");
    case KeyProblem::OutlivesPrimary: return tr("The subkey would expire after its primary key. Choose an earlier date or extend the primary key’s expiration date.");
    case KeyProblem::TooBig: return wxString::Format(tr("The key exceeds the %zu MiB limit. Choose a smaller file."), kMaxKeyText >> 20);
    }
    return {};
}

wxString explain(OtpProblem p) {
    switch (p) {
    case OtpProblem::TooLong: return tr("This text is too long to be the address of a one-time password. Paste only the line that begins with otpauth://, or only the secret.");
    case OtpProblem::NotOtp: return tr("This is not the address of a one-time password. It should begin with otpauth:// or steam://. If you only have the secret, enter it as a secret.");
    case OtpProblem::BadType: return tr("This type of one-time password is not supported. TOTP, HOTP and Steam are.");
    case OtpProblem::BadText: return tr("The name in the address cannot be read. Copy the whole address again.");
    case OtpProblem::Repeated: return tr("The address gives the same item twice, and it is not clear which one counts. Get a new one from the website.");
    case OtpProblem::NoSecret: return tr("There is no secret in it. Copy the whole address again.");
    case OtpProblem::BadSecret: return tr("The secret is wrong. A character may be mistyped. A secret has only the letters A to Z and the digits 2 to 7. One for Steam can also be Base64.");
    case OtpProblem::BadAlgorithm: return tr("This algorithm is not supported. SHA-1, SHA-256 and SHA-512 are.");
    case OtpProblem::BadDigits: return tr("The number of digits is wrong. One-time passwords have 6 to 8 digits.");
    case OtpProblem::BadPeriod: return tr("The period is wrong. Enter a number of seconds, usually 30.");
    case OtpProblem::BadCounter: return tr("The value of the counter is wrong or used up. Get a new secret from the website.");
    case OtpProblem::BadTime: return tr("The clock of this machine is wrong, so the codes would not work. Set the clock first.");
    case OtpProblem::NotTimeBased: return tr("This one-time password counts uses (HOTP) and has no countdown. Press once for each code.");
    }
    return {};
}

wxString explain(const Error &e) { return with_detail(sentence(e), e.detail); }
wxString explain(const NoteError &e) { return with_detail(sentence(e), e.detail); }
wxString explain(const AgeError &e) { return with_detail(sentence(e), e.detail); }
wxString explain(const PgpError &e) { return with_detail(sentence(e), e.detail); }
wxString explain(const SshError &e) { return with_detail(sentence(e), e.detail); }

wxString explain(PackProblem p) {
    switch (p) {
    case PackProblem::TooLarge: return tr("The icon pack is too big. Choose another one.");
    case PackProblem::TooManyEntries: return tr("The icon pack has too many files. Choose another one.");
    case PackProblem::NotZip: return tr("This is not a complete zip file. Download the icon pack again and choose the zip itself, without unpacking it.");
    case PackProblem::Zip64: return tr("This zip uses the Zip64 format for huge files, which an icon pack does not need. Pack it again in the ordinary format.");
    case PackProblem::Encrypted: return tr("This zip has a password. Unpack it and pack it again without a password.");
    case PackProblem::Unsupported: return tr("This zip uses a compression method that is not supported. Pack it again with ordinary deflate.");
    case PackProblem::BadName: return tr("The icon pack has unsafe file names. Somebody may have tampered with it, so it was not loaded. Download it again from the original project.");
    case PackProblem::DuplicateName: return tr("The icon pack has two files with the same name, and it is not clear which one counts. Download it again from the original project.");
    case PackProblem::Overlap: return tr("Files in the icon pack overlap. It may be malicious, so it was not loaded. Download it again from the original project.");
    case PackProblem::Damaged: return tr("The icon pack is damaged. Download it again.");
    case PackProblem::SuspiciousRatio: return tr("The icon pack would unpack to an absurd size. It may be malicious, so it was not loaded. Download it again from the original project.");
    case PackProblem::NoPackJson: return tr("This zip has no pack.json, so it is not an Aegis icon pack. Choose another file.");
    case PackProblem::BadPackJson: return tr("The pack.json of the icon pack cannot be understood. Download it again, or choose another icon pack.");
    case PackProblem::NoIcons: return tr("The icon pack has no usable icons. Choose another one.");
    case PackProblem::BadSvg: return tr("This icon cannot be used: its SVG is incomplete or unsafe. Choose another icon.");
    }
    return {};
}

wxString explain(SvgProblem p) {
    switch (p) {
    case SvgProblem::None: return tr("This SVG can be used.");
    case SvgProblem::TooLarge: return wxString::Format(tr("The SVG is too big. The limit is %zu KB. Choose a simpler icon."), kMaxSvg >> 10);
    case SvgProblem::NotText: return tr("This is not an SVG in text form. If it is a .svgz file, unpack it first.");
    case SvgProblem::NotSvg: return tr("This file is not an SVG picture. Choose another file.");
    case SvgProblem::Malformed: return tr("This SVG is malformed. Download it again, or choose another icon.");
    case SvgProblem::Doctype: return tr("This SVG has a DOCTYPE or defines entities. To be safe, it was not loaded. Save it as plain SVG in a drawing program.");
    case SvgProblem::Script: return tr("This SVG has a script or an animation. To be safe, it was not loaded. Save it as plain SVG in a drawing program.");
    case SvgProblem::Image: return tr("This SVG has another picture inside and cannot be used. Choose an icon made only of lines and areas.");
    case SvgProblem::ExternalReference: return tr("This SVG refers to other files. To be safe, it was not loaded. Choose another icon.");
    case SvgProblem::TooComplex: return tr("This SVG is too complex. Choose a simpler icon.");
    case SvgProblem::BadSize: return tr("This SVG does not state a usable size. Choose another icon.");
    case SvgProblem::WildNumber: return tr("The coordinates in this SVG are absurdly large, so it cannot be drawn. Choose another icon.");
    }
    return {};
}

// Never says that the program is genuine: whoever can replace it can also
// remove this check. See signature.hpp.
wxString explain(const SignatureResult &r) {
    switch (r.state) {
    case SignatureState::NotConfigured: return tr("This build was made without a signature check.");
    case SignatureState::Valid:
        return wxString::Format(tr("The file is intact, the same as when it was signed.\nSigned by: %s\nSigned at: %s"), U(r.identity),
                                wxDateTime(static_cast<time_t>(r.signed_at)).Format("%Y-%m-%d %H:%M"));
    case SignatureState::Missing:
        return tr("The program was not checked for damage.") + "\n" + broken_signature(r.reason);
    case SignatureState::Invalid:
        return tr("This program may be damaged, or it is not an official release. Download it again on a machine that is online, and verify it with cosign.") + "\n" + broken_signature(r.reason);
    }
    return {};
}

wxString describe(const Location &l) {
    switch (l.medium) {
    case Medium::VeraCrypt: return tr("in a VeraCrypt volume");
    case Medium::Luks: return tr("in a LUKS encrypted volume");
    case Medium::OtherCrypt: return tr("in an encrypted volume");
    case Medium::Memory: return tr("in memory, lost at shutdown");
    case Medium::PlainDisk: return tr("on a disk without encryption");
    case Medium::FileSystem: return wxString::Format(tr("on %s, encryption unknown"), U(l.type));
    case Medium::UnknownDisk: return tr("encryption of the disk unknown");
    case Medium::NotFound: return tr("place of the file unknown");
    }
    return {};
}

wxString explain(const std::exception &e) {
    if (const auto *known = dynamic_cast<const Complaint *>(&e)) return known->sentence;
    if (const auto *known = dynamic_cast<const Error *>(&e)) return explain(*known);
    if (const auto *known = dynamic_cast<const NoteError *>(&e)) return explain(*known);
    if (const auto *known = dynamic_cast<const AgeError *>(&e)) return explain(*known);
    if (const auto *known = dynamic_cast<const PgpError *>(&e)) return explain(*known);
    if (const auto *known = dynamic_cast<const SshError *>(&e)) return explain(*known);
    if (const auto *known = dynamic_cast<const KeyError *>(&e)) return explain(known->problem);
    if (const auto *known = dynamic_cast<const OtpError *>(&e)) return explain(known->problem);
    if (const auto *known = dynamic_cast<const PackError *>(&e)) return explain(known->problem);
    if (dynamic_cast<const std::bad_alloc *>(&e)) return explain(Error(Problem::NoMemory));
    return with_detail(tr("The program made an error, and nothing was completed. Try again."), e.what());
}

} // namespace npw
