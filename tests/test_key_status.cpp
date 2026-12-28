// SPDX-License-Identifier: BSD-3-Clause
// Fixed-time checks of key status, independent of sq.
#include "../src/keys.hpp"

#include <iostream>

using namespace npw;

namespace {

int g_failed = 0;
#define CHECK(x) do { if (!(x)) { ++g_failed; std::cerr << "FAIL " << __LINE__ << ": " #x "\n"; } } while (0)

constexpr PgpTime kNow = 1800000000;

KeyInfo with_classic_encryption() {
    KeyInfo info;
    info.type = KeyType::Pgp;
    auto &keys = info.pgp.emplace().keys;
    keys.resize(2);
    keys.front().primary = true;
    keys.front().certifies = true;
    keys.back().encrypts = true;
    return info;
}

void lost_signing() {
    KeyInfo info = with_classic_encryption();
    PgpIdentity &id = info.pgp.value();
    PgpKey &signer = id.keys.emplace_back();
    signer.signs = true;
    signer.expires = kNow;
    CHECK(id.expires() == kNow);
    CHECK(state_of(id, signer, kNow - 1) == KeyState::Good);
    CHECK(state_of(id, signer, kNow) == KeyState::Expired);
    CHECK(state_of(info, kNow) == KeyState::Good && info.can_encrypt(kNow));
}

void lost_post_quantum() {
    KeyInfo info = with_classic_encryption();
    PgpIdentity &id = info.pgp.value();
    PgpKey &hybrid = id.keys.emplace_back();
    hybrid.encrypts = true;
    hybrid.post_quantum = true;
    hybrid.expires = kNow;
    CHECK(!id.expires());
    CHECK(info.post_quantum(kNow - 1));
    CHECK(!info.post_quantum(kNow) && info.can_encrypt(kNow));
}

} // namespace

int main() {
    lost_signing();
    lost_post_quantum();
    return g_failed == 0 ? 0 : 1;
}
