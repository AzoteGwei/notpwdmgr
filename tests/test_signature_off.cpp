// SPDX-License-Identifier: BSD-3-Clause
// A program that was built without an identity never warns, whatever is around it.
#include "signature.hpp"
#include <cstdlib>
#include <iostream>

int main() {
    for (const char *image : {"", "/does/not/exist.AppImage", "/bin/sh"}) {
        setenv("APPIMAGE", image, 1);
        const auto r = npw::check_self();
        if (r.state != npw::SignatureState::NotConfigured || r.reason != npw::SignatureReason::None || !r.identity.empty()) {
            std::cerr << "FAIL: warns without an identity\n";
            return 1;
        }
    }
    std::cout << "ok\n";
}
