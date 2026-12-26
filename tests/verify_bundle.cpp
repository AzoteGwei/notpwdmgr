// SPDX-License-Identifier: BSD-3-Clause
// Runs the program's signature check on any file, for tools/sigstore_conformance.py
// and for comparing with cosign by hand.
#include "signature.hpp"
#include "signature_config.hpp"
#include <fstream>
#include <iostream>
#include <iterator>

int main(int argc, char **argv) {
    if (argc != 5 && argc != 6) {
        std::cerr << "usage: verify_bundle FILE BUNDLE IDENTITY ISSUER [TRUSTED_ROOT]\n";
        return 2;
    }
    std::string root(kTrustedRoot);
    if (argc == 6) {
        std::ifstream f(argv[5], std::ios::binary);
        root.assign(std::istreambuf_iterator<char>(f), {});
    }
    const auto r = npw::verify_signature(argv[1], argv[2], argv[3], argv[4], root);
    if (r.state == npw::SignatureState::Valid) std::cout << "valid " << r.signed_at << " " << r.identity << "\n";
    else std::cout << npw::reason_code(r.reason) << " " << r.detail << "\n";
    return r.state == npw::SignatureState::Valid ? 0 : 1;
}
