// SPDX-License-Identifier: BSD-3-Clause
// Fixed-time checks of key status, independent of sq.
#include "../src/notepad_keys.hpp"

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
    const PgpStatus status = id.status(kNow);
    CHECK(status.reminder == kNow && id.expires() == kNow);
    CHECK(status.signing.state == KeyState::Expired && status.encryption.available());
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
    const PgpUse before = id.status(kNow - 1).encryption;
    CHECK(before.classic && before.post_quantum && info.post_quantum(kNow - 1));
    CHECK(!info.post_quantum(kNow) && info.can_encrypt(kNow));
}

void primary_limit() {
    KeyInfo info = with_classic_encryption();
    PgpIdentity &id = info.pgp.value();
    PgpKey &primary = id.keys.front();
    primary.expires = kNow;
    primary.secret = PgpSecret::Elsewhere;
    PgpKey &sub = id.keys.back();
    sub.signs = true;
    sub.secret = PgpSecret::Open;
    sub.expires = kNow + 1;
    const PgpStatus before = id.status(kNow - 1);
    CHECK(before.reminder == kNow && before.signing.open && before.encryption.open);
    const PgpStatus after = id.status(kNow);
    CHECK(after.primary == KeyState::Expired && after.signing.state == KeyState::Expired);
    CHECK(!after.signing.open && !info.can_encrypt(kNow));
    primary.revoked = true;
    CHECK(id.status(kNow).encryption.state == KeyState::Revoked);
}

void last_for_each_use() {
    KeyInfo info = with_classic_encryption();
    PgpIdentity &id = info.pgp.value();
    id.keys.back().expires = kNow;
    PgpKey &next = id.keys.emplace_back();
    next.encrypts = true;
    next.expires = kNow + 2;
    CHECK(id.status(kNow).reminder == kNow + 2 && info.can_encrypt(kNow));
    PgpKey &login = id.keys.emplace_back();
    login.authenticates = true;
    login.expires = kNow + 1;
    CHECK(id.expires() == kNow + 1);
    login.revoked = true;
    const PgpStatus status = id.status(kNow);
    CHECK(status.authentication.state == KeyState::Revoked && status.reminder == kNow + 2);
    CHECK(!status.signing.state && !status.encryption.open && status.encryption.available());
    id.keys.at(2).invalid = "rejected";
    CHECK(id.status(kNow).encryption.state == KeyState::Unusable && !info.can_encrypt(kNow));
}

void note_signer() {
    NoteKey note;
    note.kind = Kind::Pgp;
    note.family = KeyFamily::Pgp;
    CHECK(!note.can_sign(kNow));
    KeyInfo info = with_classic_encryption();
    PgpIdentity &id = info.pgp.value();
    id.keys.front().secret = PgpSecret::Elsewhere;
    id.keys.back().expires = kNow;
    PgpKey &signer = id.keys.emplace_back();
    signer.signs = true;
    judge(note, info, kNow);
    CHECK(!note.can_receive() && !note.can_sign(kNow));
    signer.secret = PgpSecret::Locked;
    judge(note, info, kNow);
    CHECK(id.status(kNow).signing.locked && !note.can_sign(kNow));
    signer.secret = PgpSecret::Open;
    judge(note, info, kNow);
    CHECK(!note.can_receive() && note.can_sign(kNow));
    signer.revoked = true;
    id.keys.at(1).expires.reset();
    judge(note, info, kNow);
    CHECK(note.can_receive() && !note.can_sign(kNow));
}

} // namespace

int main() {
    lost_signing();
    lost_post_quantum();
    primary_limit();
    last_for_each_use();
    note_signer();
    return g_failed == 0 ? 0 : 1;
}
