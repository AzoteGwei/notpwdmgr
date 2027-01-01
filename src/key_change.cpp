// SPDX-License-Identifier: BSD-3-Clause
#include "key_change.hpp"
#include "wiped_memory.hpp"

#include <algorithm>
#include <utility>

namespace npw {
namespace {

// Older nodes and the demo vault can leave blank lines between blocks.
// Reject non-whitespace there, even though split_pgp() tolerates it for display.
std::string_view skip_space(std::string_view text) {
    const auto at = text.find_first_not_of(" \t\r\n");
    return at == text.npos ? std::string_view{} : text.substr(at);
}

// An old node may have been edited outside the program. inspect() alone
// cannot rule out an unbound secret subkey in a public certificate.
void check_public(const Pgp &pgp, std::string_view block, const std::stop_token &stop) {
    const TraceWipe wipe;
    block = skip_space(block);
    constexpr std::string_view end = "-----END PGP PUBLIC KEY BLOCK-----";
    const auto at = block.find(end);
    if (pgp_armor(block) != PgpArmor::PublicKey || block.find("-----BEGIN PGP ", 1) != block.npos ||
        at == block.npos || !skip_space(block.substr(at + end.size())).empty())
        throw PgpError(PgpProblem::BadKey);
    const Secret binary = pgp.dearmored(block, stop);
    constexpr int secret_key = 5, public_key = 6, secret_subkey = 7;
    const auto packets = split_packets(binary.view());
    if (std::ranges::any_of(packets, [](const PgpPacket &p) { return p.tag == secret_key || p.tag == secret_subkey; }))
        throw KeyError(KeyProblem::PrivateNotPublic);
    if (std::ranges::count(packets, public_key, &PgpPacket::tag) != 1) throw PgpError(PgpProblem::BadKey);
}

void inspect(const Keys &keys, KeyDraft &d, const std::stop_token &stop) {
    const TraceWipe wipe;
    if (!holds_key(d.kind)) return;
    const std::string_view text = d.content.view();
    if (d.kind == Kind::Recipient && pgp_armor(text) == PgpArmor::PrivateKey) throw KeyError(KeyProblem::PrivateNotPublic);
    d.info = keys.describe(d.kind, text, stop);
    if (!d.info.pgp) return;
    if (d.kind == Kind::Recipient) return check_public(keys.pgp(), text, stop);
    const PgpText parts = checked_pgp(text);
    if (std::ranges::none_of(d.info.identity().keys, [](const PgpKey &k) { return k.secret == PgpSecret::Open || k.secret == PgpSecret::Locked; }))
        throw PgpError(PgpProblem::BadKey);
    if (parts.revocation.empty()) return;
    check_public(keys.pgp(), parts.revocation, stop);
    const PgpIdentity rev = keys.pgp().inspect(parts.revocation, stop);
    if (!rev.primary().revoked || rev.primary().fingerprint != d.info.fingerprint) throw KeyError(KeyProblem::NotItsRevocation);
}

// Only a content error on the current copy permits recovery. Missing tools,
// timeouts and unexpected failures must still block the change.
bool inspect_current(const Keys &keys, KeyDraft &current, const std::stop_token &stop) {
    try {
        inspect(keys, current, stop);
        return true;
    } catch (const KeyError &e) {
        if (e.problem != KeyProblem::Unknown && e.problem != KeyProblem::PrivateNotPublic &&
            e.problem != KeyProblem::NotItsRevocation && e.problem != KeyProblem::TooBig)
            throw;
    } catch (const PgpError &e) {
        if (e.problem != PgpProblem::BadKey && e.problem != PgpProblem::Damaged) throw;
    } catch (const AgeError &e) {
        if (e.problem != AgeProblem::BadIdentity) throw;
    } catch (const SshError &e) {
        if (e.problem != SshProblem::BadPrivateKey && e.problem != SshProblem::BadKey) throw;
    }
    // A later check (e.g. the attached revocation certificate) can fail
    // after describe() has already supplied a plausible fingerprint.
    current.info = {};
    return false;
}

} // namespace

KeyChange::KeyChange(const Vault &v, const Node &node, Secret replacement) : node_(node) {
    const TraceWipe wipe;
    if (v.read_only()) throw Error(Problem::ReadOnly);
    before_.kind = after_.kind = node.kind;
    if (holds_key(node.kind) && (node.size < 0 || static_cast<std::size_t>(node.size) > kMaxKeyText)) {
        damaged_ = v.stored_content(node.id);
    } else {
        try {
            before_.content = v.content(node.id);
        } catch (const Error &e) {
            if ((e.problem != Problem::DamagedContent && e.problem != Problem::ContentTooBig) || !holds_key(node.kind)) throw;
            damaged_ = v.stored_content(node.id);
        }
    }
    after_.content = std::move(replacement);
}

KeyChange::KeyChange(const Vault &v, const Node &node, const Version &version)
    : KeyChange(v, node, v.version_content(version.id)) {
    if (!version.known_kind) throw Error(Problem::UnknownKind, node.name);
    version_ = version.id;
    after_.kind = version.kind;
}

void KeyChange::check(const Keys &keys, const std::stop_token &stop) {
    checked_ = false;
    unreadable_ = damaged_.has_value() || !inspect_current(keys, before_, stop);
    inspect(keys, after_, stop);
    checked_ = !stop.stop_requested();
}

bool KeyChange::updates_expiration() const {
    // A damaged recipient may have lost all evidence of its PGP origin.
    // Readable age and SSH recipients keep their manually chosen dates.
    return before_.kind == Kind::Pgp || before_.info.pgp || after_.info.pgp || (unreadable_ && before_.kind == Kind::Recipient);
}

std::string KeyChange::removed_reminder() const {
    return updates_expiration() && after_.info.expires.empty() ? node_.expires : std::string{};
}

bool KeyChange::commit(Vault &v) {
    const TraceWipe wipe;
    if (!std::exchange(checked_, false)) return false;
    v.check_in_place();
    const Node now = v.get(node_.id);
    // Several edits in the same second can share a timestamp.
    if (now.uuid != node_.uuid || now.kind != before_.kind || now.size != node_.size || now.expires != node_.expires) return false;
    if (damaged_ ? v.stored_content(now.id) != *damaged_ : v.content(now.id) != before_.content) return false;
    if (restoring()) {
        const auto versions = v.history(node_.id);
        const auto found = std::ranges::find(versions, version_, &Version::id);
        if (found == versions.end() || !found->known_kind || found->kind != after_.kind || v.version_content(version_) != after_.content) return false;
    }
    std::optional<std::string> expires;
    if (updates_expiration()) expires = after_.info.expires;
    v.set_content(node_.id, after_.kind, after_.content.view(), expires);
    return true;
}

} // namespace npw
