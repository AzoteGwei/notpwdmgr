// SPDX-License-Identifier: BSD-3-Clause
// Checks a cosign keyless signature (a Sigstore bundle) without any network.
//
// This finds a damaged file, a bad burn or a wrong version. It is NOT a
// defence against someone who can replace the program: they can remove the
// check as well. The real verification is done by the user with cosign, before
// the file reaches the offline machine. See DEVELOPMENT_SIGNING.md.
#pragma once
#include <array>
#include <cstdint>
#include <filesystem>
#include <stop_token>
#include <string>
#include <string_view>

namespace npw {

enum class SignatureState : std::uint8_t {
    NotConfigured,   // built without an identity: nothing to say, nothing to warn about
    Valid,
    Missing,         // there is nothing to check
    Invalid,
};

// Why. The words for the user belong to the window code.
enum class SignatureReason : std::uint8_t {
    None,
    NotAppImage,          // Missing: $APPIMAGE is not set
    NoBundle,             // Missing: no <file>.sigstore.json next to the file
    FileUnreadable,
    BundleUnreadable,     // not readable, too big, not JSON, not base64, unknown or missing fields
    UnsupportedFormat,    // a bundle version, content or algorithm that this program does not know
    Digest,               // signed for other bytes: the usual result of a damaged file
    Signature,
    Certificate,          // chain, validity at signing time, key usage
    CertificateLog,       // the signed certificate timestamp (CT)
    Identity,             // signed by someone else
    Issuer,
    LogEntry,             // the log entry is about something else, or the log is unknown
    LogProof,             // inclusion proof, checkpoint or signed entry timestamp
    Timestamp,            // RFC 3161, or no trusted time at all
    TrustedRoot,          // the embedded trust root cannot be used
    Internal,
};

struct SignatureResult {
    SignatureState state = SignatureState::NotConfigured;
    SignatureReason reason = SignatureReason::None;
    std::string identity;          // who signed; only when Valid
    std::int64_t signed_at = 0;    // Unix time stated by the log or the timestamp service; only when Valid
    std::string detail;            // English, for logs and tests; not for the user
};

using Sha256 = std::array<unsigned char, 32>;

const char *reason_code(SignatureReason reason) noexcept;

// The program's own file, against the identity it was built for. Reads the
// whole AppImage, so call it from a background thread. Never throws. After a
// stop is requested it returns soon, with a result that means nothing.
SignatureResult check_self(const std::stop_token &stop = {}) noexcept;

// These two exist only where libcrypto is linked. They never throw, use no
// network and no clock, and keep no state between calls.
SignatureResult verify_signature(const std::filesystem::path &file, const std::filesystem::path &bundle,
                                 const std::string &identity, const std::string &issuer,
                                 std::string_view trusted_root, const std::stop_token &stop = {}) noexcept;
SignatureResult verify_digest(const Sha256 &digest, std::string_view bundle_json,
                              const std::string &identity, const std::string &issuer,
                              std::string_view trusted_root) noexcept;

}  // namespace npw
