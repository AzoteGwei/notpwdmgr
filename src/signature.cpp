// SPDX-License-Identifier: BSD-3-Clause
#include "signature.hpp"
#include <cstdlib>
#include <exception>
#ifdef NPW_SIGNING_IDENTITY
#include "signature_config.hpp"
#endif

namespace npw {

const char *reason_code(SignatureReason reason) noexcept {
    switch (reason) {
    case SignatureReason::None: return "none";
    case SignatureReason::NotAppImage: return "not-appimage";
    case SignatureReason::NoBundle: return "no-bundle";
    case SignatureReason::FileUnreadable: return "file-unreadable";
    case SignatureReason::BundleUnreadable: return "bundle-unreadable";
    case SignatureReason::UnsupportedFormat: return "unsupported-format";
    case SignatureReason::Digest: return "digest";
    case SignatureReason::Signature: return "signature";
    case SignatureReason::Certificate: return "certificate";
    case SignatureReason::CertificateLog: return "certificate-log";
    case SignatureReason::Identity: return "identity";
    case SignatureReason::Issuer: return "issuer";
    case SignatureReason::LogEntry: return "log-entry";
    case SignatureReason::LogProof: return "log-proof";
    case SignatureReason::Timestamp: return "timestamp";
    case SignatureReason::TrustedRoot: return "trusted-root";
    case SignatureReason::Internal: return "internal";
    }
    return "internal";
}

SignatureResult check_self([[maybe_unused]] const std::stop_token &stop) noexcept {
    SignatureResult result;
#ifdef NPW_SIGNING_IDENTITY
    result.state = SignatureState::Invalid;
    result.reason = SignatureReason::Internal;
    try {
        // Set by the AppImage runtime: the path of the file that was started.
        const char *image = std::getenv("APPIMAGE");
        if (!image || !*image) {
            result.state = SignatureState::Missing;
            result.reason = SignatureReason::NotAppImage;
            return result;
        }
        const std::string file = image;
        return verify_signature(file, file + ".sigstore.json", NPW_SIGNING_IDENTITY, NPW_SIGNING_ISSUER, kTrustedRoot, stop);
    } catch (const std::exception &) {
        return result;   // out of memory
    }
#endif
    return result;
}

}  // namespace npw
