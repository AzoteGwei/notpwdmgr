// SPDX-License-Identifier: BSD-3-Clause
#include "key_words.hpp"

namespace npw {

wxString type_name(const KeyInfo &info) {
    switch (info.type) {
    case KeyType::AgeHybrid: return tr("age key, post-quantum");
    case KeyType::AgeX25519: return tr("age key, classic");
    case KeyType::Pgp: {
        const int version = info.pgp ? info.pgp->primary().version : 0;
        return wxString::Format(info.post_quantum() ? tr("OpenPGP key v%d, post-quantum") : tr("OpenPGP key v%d"), version);
    }
    case KeyType::SshEd25519: return tr("SSH key, Ed25519");
    case KeyType::SshRsa: return tr("SSH key, RSA");
    case KeyType::SshEcdsa: return tr("SSH key, ECDSA");
    case KeyType::SshHardware: return tr("SSH key inside a security key");
    }
    return {};
}

wxString abilities(const PgpKey &k) {
    wxString all;
    const auto add = [&](bool can, const wxString &what) { if (can) all += (all.empty() ? wxString() : wxString(", ")) + what; };
    add(k.certifies, tr("certify"));
    add(k.signs, tr("sign"));
    add(k.encrypts, tr("encrypt"));
    add(k.authenticates, tr("log in"));
    return all.empty() ? tr("no use") : all;
}

wxString state_words(KeyState state, const std::string &day) {
    switch (state) {
    case KeyState::Good: return day.empty() ? tr("Never expires") : wxString::Format(tr("Good until %s"), U(day));
    case KeyState::Expired: return day.empty() ? tr("Expired") : wxString::Format(tr("Expired after %s"), U(day));
    case KeyState::Revoked: return tr("Revoked");
    case KeyState::Unusable: return tr("Cannot be used");
    }
    return {};
}

wxString state_words(const PgpIdentity &id, const PgpKey &k) {
    const KeyState state = state_of(id, k);
    if (state == KeyState::Good && !k.expires && id.primary().expires) return tr("Ends with the primary key");
    return state_words(state, k.expires ? last_day(*k.expires) : "");
}

wxString key_warning(Kind kind, const KeyInfo &info) {
    if (kind == Kind::Ssh) return {};        // it is there to sign, whatever its type
    if (info.type == KeyType::SshHardware)
        return tr("The private half of this key never leaves its security key, and that can only sign. So age cannot encrypt to it. You can use this key to check SSH signatures. To send something secret to its owner, ask for an age key.");
    if (info.type == KeyType::SshEcdsa)
        return tr("age cannot encrypt to an ECDSA key. You can use this key to check SSH signatures. To send something secret to its owner, ask for an age key.");
    switch (state_of(info)) {
    case KeyState::Revoked: return tr("This key was revoked: its owner says that nobody should use it any more. Please ask for the new one.");
    case KeyState::Expired: return tr("This key, or an important part of it, has expired. Other people cannot use it until it is extended.");
    case KeyState::Unusable: return tr("This key cannot be used: the programs of today reject its signatures or its algorithm. Please replace it.");
    case KeyState::Good: break;
    }
    return info.can_encrypt() ? wxString() : tr("Nobody can encrypt to this key: it has no part for that which works today.");
}

KeyGlance glance_words(Kind kind, const Secret &content) {
    if (const std::optional<KeyInfo> info = glance(kind, content.view()))
        return {type_name(*info) + U(" · ") + U(short_form(*info)), Secret(info->public_key)};
    if (kind == Kind::Recipient && pgp_armor(content.view()) == PgpArmor::PublicKey) return {tr("OpenPGP public key"), content.clone()};
    if (kind == Kind::Pgp) return {tr("OpenPGP private key. Open it to see its fingerprint and its dates."), {}};
    return {tr("This is not a key that the program can read. Open it to see why."), {}};
}

} // namespace npw
