// SPDX-License-Identifier: BSD-3-Clause
#include "keys.hpp"

#include <algorithm>
#include <chrono>
#include <utility>

namespace npw {
namespace {

using Views = std::vector<std::string_view>;

constexpr std::string_view kSpace = " \t\r\n";
constexpr std::string_view kPgpBegin = "-----BEGIN PGP ", kPgpEnd = "-----END PGP ", kDashes = "-----";
constexpr std::size_t kMostKeys = 200;               // in one paste: each may become a node

std::string_view trim(std::string_view s) {
    const std::size_t from = s.find_first_not_of(kSpace);
    return from == s.npos ? std::string_view() : s.substr(from, s.find_last_not_of(kSpace) - from + 1);
}

// The armored blocks in a text, wherever they are: mail programs and people
// write something above and below.
Views pgp_blocks(std::string_view text) {
    Views all;
    for (std::size_t from = 0; (from = text.find(kPgpBegin, from)) != text.npos;) {
        std::size_t end = text.find(kPgpEnd, from);
        if (end != text.npos) end = text.find(kDashes, end + kPgpEnd.size());
        if (end == text.npos) throw PgpError(PgpProblem::Damaged, "a block without an end");
        end += kDashes.size();
        all.push_back(text.substr(from, end - from));
        from = end;
    }
    return all;
}

bool is_binary_pgp(std::string_view data) {
    constexpr int secret_key = 5, public_key = 6;
    if (data.empty() || !(static_cast<unsigned char>(data.front()) & 0x80)) return false;
    try {
        const std::vector<PgpPacket> packets = split_packets(data);
        return !packets.empty() && (packets.front().tag == secret_key || packets.front().tag == public_key);
    } catch (const PgpError &) { return false; }
}

// The name in "Name <mail>", or the mail address when there is no name.
std::string owner_in(std::string_view user_id) {
    const std::size_t mail = user_id.rfind('<');
    std::string_view name = trim(user_id.substr(0, mail));
    if (name.empty() && mail != user_id.npos) name = user_id.substr(mail + 1, user_id.find('>', mail) - mail - 1);
    return std::string(name);
}

std::string node_name(std::string s) {
    if (s.size() > kMaxNameBytes) {
        std::size_t n = kMaxNameBytes;
        while (n > 0 && (static_cast<unsigned char>(s[n]) & 0xc0) == 0x80) --n;
        s.resize(n);
    }
    std::ranges::replace_if(s, [](char c) { return static_cast<unsigned char>(c) < ' ' || c == '\x7f'; }, ' ');
    return std::string(trim(s));
}

std::string icon_for(Kind kind, const KeyInfo &info) {
    if (kind == Kind::Ssh) return {};    // that of the kind
    if (info.type == KeyType::SshHardware) return "e:🗝️";
    if (info.type == KeyType::SshEd25519 || info.type == KeyType::SshRsa || info.type == KeyType::SshEcdsa) return "e:💻";
    if (kind != Kind::Recipient && info.post_quantum()) return "e:🛡️";
    return {};
}

KeyDraft draft(Kind kind, Secret content, KeyInfo info) {
    KeyDraft d;
    d.kind = kind;
    d.content = std::move(content);
    d.name = node_name(info.owner);
    d.icon = icon_for(kind, info);
    d.info = std::move(info);
    return d;
}

std::optional<KeyType> ssh_type(const SshKey &k) {
    if (k.type.starts_with("sk-")) return KeyType::SshHardware;
    if (k.type == "ssh-ed25519") return KeyType::SshEd25519;
    if (k.type == "ssh-rsa") return KeyType::SshRsa;
    if (k.type.starts_with("ecdsa-")) return KeyType::SshEcdsa;
    return std::nullopt;
}

std::optional<KeyInfo> glance_line(std::string_view line) {
    KeyInfo info;
    info.public_key = line;
    const RecipientType type = classify_recipient(line);
    if (type == RecipientType::X25519 || type == RecipientType::Hybrid) {
        info.type = type == RecipientType::Hybrid ? KeyType::AgeHybrid : KeyType::AgeX25519;
        return info;
    }
    const std::optional<SshKey> ssh = parse_ssh_key(line);
    const std::optional<KeyType> known = ssh ? ssh_type(*ssh) : std::nullopt;
    if (!known) return std::nullopt;
    info.type = *known;
    info.owner = ssh->comment;
    return info;
}

// What age-keygen prints, and writes above the private key.
std::string_view without_caption(std::string_view line) {
    for (const std::string_view caption : {"# public key:", "Public key:"})
        if (line.starts_with(caption)) return trim(line.substr(caption.size()));
    return line;
}

// SSH private keys, also of the formats that are not supported: PEM and PuTTY.
Views ssh_blocks(std::string_view text) {
    constexpr std::string_view begin = "-----BEGIN ", end = "-----END ", what = "PRIVATE KEY-----", putty = "PuTTY-User-Key-File-";
    if (text.starts_with(putty)) return {text};
    Views all;
    for (std::size_t from = 0; (from = text.find(begin, from)) != text.npos;) {
        const std::size_t line = std::min(text.find('\n', from), text.size());
        if (!text.substr(from, line - from).contains(what)) { from = line; continue; }
        std::size_t last = text.find(end, line);
        if (last != text.npos) last = text.find(kDashes, last + end.size());
        last = last == text.npos ? text.size() : last + kDashes.size();          // cut short: the parser says so
        all.push_back(text.substr(from, last - from));
        from = last;
    }
    return all;
}

KeyInfo ssh_private_info(const SshPrivateKey &k) {
    const std::optional<KeyType> type = ssh_type(k.public_key);
    if (!type) throw SshError(SshProblem::UnsupportedKey);
    KeyInfo info;
    info.type = *type;
    info.public_key = k.public_key.line();
    info.owner = k.public_key.comment;
    info.locked = k.locked;
    return info;
}

} // namespace

// ---- KeyInfo ----

bool KeyInfo::can_encrypt() const {
    if (type == KeyType::SshEcdsa || type == KeyType::SshHardware) return false;
    if (!pgp) return true;
    return state_of(*pgp, pgp->primary()) == KeyState::Good &&
           std::ranges::any_of(pgp->keys, [&](const PgpKey &k) { return k.encrypts && state_of(*pgp, k) == KeyState::Good; });
}

bool KeyInfo::post_quantum() const {
    if (pgp) return std::ranges::any_of(pgp->keys, [](const PgpKey &k) { return k.encrypts && k.post_quantum && !k.revoked; });
    return type == KeyType::AgeHybrid;
}

std::string KeyInfo::id() const {
    if (type == KeyType::Pgp) return fingerprint;
    const std::optional<SshKey> ssh = parse_ssh_key(public_key);         // the comment does not count
    return ssh ? ssh->encoded : public_key;
}

KeyState state_of(const PgpIdentity &id, const PgpKey &k) {
    const PgpTime now = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    if (k.revoked) return KeyState::Revoked;
    if (k.expires && *k.expires <= now) return KeyState::Expired;
    // sq repeats for every subkey what is wrong with the primary key
    if (!k.primary) if (const KeyState above = state_of(id, id.primary()); above != KeyState::Good) return above;
    return k.invalid.empty() ? KeyState::Good : KeyState::Unusable;
}

KeyState state_of(const KeyInfo &info) {
    if (!info.pgp) return KeyState::Good;
    const KeyState primary = state_of(*info.pgp, info.pgp->primary());
    if (primary != KeyState::Good) return primary;
    const PgpTime now = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    const std::optional<PgpTime> first = info.pgp->expires();
    return first && *first <= now ? KeyState::Expired : KeyState::Good;
}

std::string grouped(std::string_view fingerprint) {
    std::string s;
    for (std::size_t i = 0; i < fingerprint.size(); ++i) {
        if (i && i % 4 == 0) s += ' ';
        s += fingerprint[i];
    }
    return s;
}

std::string short_form(std::string_view f) {
    constexpr std::size_t half = 8;
    return f.size() <= 2 * half ? std::string(f) : grouped(f.substr(0, half)) + " … " + grouped(f.substr(f.size() - half));
}

std::string short_form(const KeyInfo &info) {
    constexpr std::size_t half = 8;
    if (info.type == KeyType::Pgp) return short_form(info.fingerprint);
    if (!info.fingerprint.empty()) {
        constexpr std::size_t shown = 18;
        return info.fingerprint.size() <= shown ? info.fingerprint : info.fingerprint.substr(0, shown) + "…";
    }
    const std::string key = info.id();
    return key.size() <= 3 * half ? key : key.substr(0, 2 * half) + "…" + key.substr(key.size() - half);
}

// ---- the content of a node ----

PgpText split_pgp(std::string_view content) {
    PgpText parts;
    try {
        for (const std::string_view b : pgp_blocks(content)) {
            const PgpArmor what = pgp_armor(b);
            if (parts.key.empty() && what == PgpArmor::PrivateKey) parts.key = b;
            else if (!parts.key.empty() && parts.revocation.empty() && what == PgpArmor::PublicKey) parts.revocation = b;
        }
    } catch (const PgpError &) { parts = {}; }
    if (parts.key.empty()) parts.key = content;      // damaged: sq says how
    return parts;
}

Secret join_pgp(std::string_view key, std::string_view revocation) {
    Secret all;
    all.reserve(key.size() + revocation.size() + 2);
    for (const std::string_view part : {trim(key), trim(revocation)}) {
        if (part.empty()) continue;
        all.append(part);
        all.push_back('\n');
    }
    return all;
}

std::optional<KeyInfo> glance(Kind kind, std::string_view content) {
    if (content.size() > kMaxKeyText) return std::nullopt;
    if (kind == Kind::Recipient) return glance_line(trim(content));
    if (kind == Kind::Ssh) {
        try { return ssh_private_info(parse_ssh_private_key(content)); }
        catch (const SshError &) { return std::nullopt; }
    }
    if (kind != Kind::Age) return std::nullopt;
    try {
        const std::vector<AgeIdentity> ids = parse_identities(content);
        KeyInfo info;
        info.type = ids.front().type == AgeKeyType::Hybrid ? KeyType::AgeHybrid : KeyType::AgeX25519;
        info.public_key = ids.front().public_key;
        return info;
    } catch (const AgeError &) { return std::nullopt; }
}

const PgpIdentity &KeyInfo::identity() const {
    if (!pgp) throw KeyError(KeyProblem::Unknown);
    return *pgp;
}

KeyInfo Keys::describe_pgp(std::string_view key, const std::stop_token &stop) const {
    KeyInfo info;
    info.type = KeyType::Pgp;
    info.pgp = pgp_.inspect(key, stop);
    info.fingerprint = info.pgp->primary().fingerprint;
    if (const std::optional<PgpTime> t = info.pgp->expires()) info.expires = last_day(*t);
    const auto usable_one = std::ranges::find_if(info.pgp->user_ids, [](const PgpUserId &u) { return u.valid && !u.revoked; });
    if (usable_one != info.pgp->user_ids.end()) info.owner = owner_in(usable_one->text);
    else if (!info.pgp->user_ids.empty()) info.owner = owner_in(info.pgp->user_ids.front().text);
    return info;
}

KeyInfo Keys::describe(Kind kind, std::string_view content, const std::stop_token &stop) const {
    if (content.size() > kMaxKeyText) throw KeyError(KeyProblem::TooBig);
    if (kind == Kind::Pgp) return describe_pgp(split_pgp(content).key, stop);
    if (kind == Kind::Recipient && pgp_armor(content) != PgpArmor::None) {
        KeyInfo info = describe_pgp(content, stop);
        // Whatever its first line says: this is what the user gives away.
        if (std::ranges::any_of(info.identity().keys, [](const PgpKey &k) { return k.secret != PgpSecret::None; })) throw KeyError(KeyProblem::PrivateNotPublic);
        return info;
    }
    std::optional<KeyInfo> info = kind == Kind::Ssh ? ssh_private_info(parse_ssh_private_key(content)) : glance(kind, content);
    if (!info) throw KeyError(KeyProblem::Unknown);
    if (kind == Kind::Age) info->public_key = age_.public_keys(content, stop).front();
    else if (info->type != KeyType::AgeX25519 && info->type != KeyType::AgeHybrid) {
        try { info->fingerprint = ssh_.fingerprint(info->public_key, stop); }
        catch (const SshError &e) { if (e.problem != SshProblem::ProgramMissing) throw; }
    }
    return std::move(*info);
}

// ---- making and importing ----

KeyDraft Keys::new_age(AgeKeyType type, const std::stop_token &stop) const {
    Secret made = age_.generate(type, stop);
    KeyInfo info = describe(Kind::Age, made.view(), stop);
    return draft(Kind::Age, std::move(made), std::move(info));
}

KeyDraft Keys::new_ssh(std::string_view comment, const std::stop_token &stop) const {
    Secret made = new_ssh_key(pgp_, comment, stop);
    KeyInfo info = describe(Kind::Ssh, made.view(), stop);
    return draft(Kind::Ssh, std::move(made), std::move(info));
}

KeyDraft Keys::new_pgp(PgpProfile profile, std::string_view user_id, std::optional<PgpTime> expires, const std::stop_token &stop) const {
    const PgpNewKey made = pgp_.generate(profile, user_id, expires, stop);
    KeyInfo info = describe_pgp(made.key.view(), stop);
    return draft(Kind::Pgp, join_pgp(made.key.view(), made.revocation.view()), std::move(info));
}

KeyDraft Keys::own_pgp(std::string_view key, std::string_view passphrase, const Views &below, const std::stop_token &stop) const {
    KeyInfo info = describe_pgp(key, stop);
    const auto locked = [&] { return std::ranges::any_of(info.identity().keys, [](const PgpKey &k) { return k.secret == PgpSecret::Locked; }); };
    Secret open;
    const bool had_passphrase = locked();
    if (had_passphrase) {
        if (passphrase.empty()) throw PgpError(PgpProblem::LockedKey);
        open = pgp_.unlock(key, passphrase, stop);
        key = open.view();
        info = describe_pgp(key, stop);
        if (locked()) throw PgpError(PgpProblem::WrongPassphrase);
    }
    std::string_view given;
    for (const std::string_view b : below) {
        std::optional<KeyInfo> other;
        try { other = describe_pgp(b, stop); }
        catch (const PgpError &e) { if (e.problem != PgpProblem::BadKey) throw; }
        if (!other) throw KeyError(KeyProblem::NotItsRevocation);
        if (other->fingerprint != info.fingerprint) throw KeyError(KeyProblem::SeveralKeys);
        if (other->identity().primary().revoked && given.empty()) given = b;       // else its own public half, which the private one contains
    }
    Secret made;
    if (given.empty() && info.identity().primary().secret == PgpSecret::Open && !info.identity().primary().revoked) {
        made = pgp_.revocation_certificate(key, stop);
        given = made.view();
    }
    KeyDraft d = draft(Kind::Pgp, join_pgp(key, given), std::move(info));
    d.unlocked = had_passphrase;
    return d;
}

KeyDraft Keys::recipient(std::string_view line, std::size_t position, const std::stop_token &stop) const {
    if (glance_line(line)) return draft(Kind::Recipient, Secret(line), describe(Kind::Recipient, line, stop));
    const bool unsupported = classify_recipient(line) == RecipientType::Unsupported && !line.starts_with("ecdsa-");
    throw AgeError(unsupported ? AgeProblem::UnsupportedKey : AgeProblem::BadRecipient, {}, {position});
}

std::vector<KeyDraft> Keys::recognise(std::string_view text, KeyPurpose purpose, std::string_view passphrase, const std::stop_token &stop) const {
    const bool own = purpose == KeyPurpose::Own;
    if (text.size() > kMaxKeyText) throw KeyError(KeyProblem::TooBig);
    if (is_binary_pgp(text)) {
        const Secret armored = pgp_.armored(text, stop);
        return recognise(armored.view(), purpose, passphrase, stop);
    }
    text = trim(text);
    if (text.empty()) throw KeyError(KeyProblem::Nothing);
    if (age_format(text) != AgeFormat::None) throw KeyError(own ? KeyProblem::EncryptedIdentity : KeyProblem::Unknown);

    std::vector<KeyDraft> all;
    if (text.contains(kPgpBegin)) {
        Views secret, open;
        for (const std::string_view b : pgp_blocks(text)) {
            const PgpArmor what = pgp_armor(b);
            if (what == PgpArmor::PrivateKey) secret.push_back(b);
            else if (what == PgpArmor::PublicKey) open.push_back(b);
        }
        if (!secret.empty() && !own) throw KeyError(KeyProblem::PrivateNotPublic);
        if (secret.size() > 1 || open.size() > kMostKeys) throw KeyError(KeyProblem::SeveralKeys);
        if (!secret.empty()) all.push_back(own_pgp(secret.front(), passphrase, open, stop));
        else for (const std::string_view b : open) all.push_back(draft(Kind::Recipient, join_pgp(b, {}), describe(Kind::Recipient, b, stop)));
        if (all.empty()) throw KeyError(KeyProblem::Unknown);
        return all;
    }
    if (const Views private_ssh = ssh_blocks(text); !private_ssh.empty()) {
        if (!own) throw KeyError(KeyProblem::PrivateNotPublic);
        if (private_ssh.size() > kMostKeys) throw KeyError(KeyProblem::SeveralKeys);
        for (const std::string_view b : private_ssh) {
            Secret key = parse_ssh_private_key(b).text;
            KeyInfo info = describe(Kind::Ssh, key.view(), stop);
            all.push_back(draft(Kind::Ssh, std::move(key), std::move(info)));
        }
        return all;
    }
    if (text.contains("AGE-SECRET-KEY-") || text.contains("AGE-PLUGIN-")) {
        if (!own) throw KeyError(KeyProblem::PrivateNotPublic);
        std::vector<Secret> files = age_.identity_files(text, stop);
        if (files.size() > kMostKeys) throw KeyError(KeyProblem::SeveralKeys);
        for (Secret &f : files) {
            KeyInfo info = describe(Kind::Age, f.view(), stop);
            all.push_back(draft(Kind::Age, std::move(f), std::move(info)));
        }
        return all;
    }

    // One public key in each line, as in a file of recipients.
    Views lines;
    for (std::string_view rest = text; !rest.empty();) {
        const std::size_t end = rest.find('\n');
        const std::string_view line = without_caption(trim(rest.substr(0, end)));
        rest.remove_prefix(end == rest.npos ? rest.size() : end + 1);
        if (!line.empty() && !line.starts_with('#')) lines.push_back(line);
    }
    // Among good ones, or when it begins like one, it is a damaged key and not something else.
    const auto like_key = [](std::string_view l) {
        return glance_line(l) || std::ranges::any_of(Views{"age1", "ssh-", "ecdsa-", "sk-"}, [&](std::string_view s) { return l.starts_with(s); });
    };
    if (std::ranges::none_of(lines, like_key)) throw KeyError(KeyProblem::Unknown);
    if (lines.size() > kMostKeys) throw KeyError(KeyProblem::SeveralKeys);
    for (std::size_t i = 0; i < lines.size(); ++i) all.push_back(recipient(lines[i], i, stop));
    return all;
}

KeyDraft Keys::renew(std::string_view content, std::optional<PgpTime> expires, const std::vector<std::string> &only, const std::stop_token &stop) const {
    const PgpText parts = split_pgp(content);
    if (!only.empty()) {
        const PgpKey primary = pgp_.inspect(parts.key, stop).primary();
        if (primary.expires && (!expires || *expires > *primary.expires) && std::ranges::find(only, primary.fingerprint) == only.end())
            throw KeyError(KeyProblem::OutlivesPrimary);
    }
    const Secret longer = pgp_.set_expiry(parts.key, expires, only, stop);
    KeyInfo info = describe_pgp(longer.view(), stop);
    return draft(Kind::Pgp, join_pgp(longer.view(), parts.revocation), std::move(info));
}

} // namespace npw
