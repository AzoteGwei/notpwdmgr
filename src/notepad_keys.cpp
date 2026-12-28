// SPDX-License-Identifier: BSD-3-Clause
#include "notepad_keys.hpp"
#include "ssh_sig.hpp"

#include <algorithm>
#include <array>
#include <iterator>
#include <map>
#include <optional>
#include <string>
#include <utility>

using namespace std::string_literals;

namespace npw {
namespace {

constexpr std::string_view kSpace = " \t\r\n";

std::string_view trim(std::string_view s) {
    const std::size_t from = s.find_first_not_of(kSpace);
    return from == s.npos ? std::string_view() : s.substr(from, s.find_last_not_of(kSpace) - from + 1);
}

struct Block {
    std::string_view begin, end;
    NoteKind kind;
};
constexpr std::array kBlocks{
    Block{"-----BEGIN AGE ENCRYPTED FILE-----", "-----END AGE ENCRYPTED FILE-----", NoteKind::AgeMessage},
    Block{"-----BEGIN PGP MESSAGE-----", "-----END PGP MESSAGE-----", NoteKind::PgpMessage},
    Block{"-----BEGIN PGP SIGNED MESSAGE-----", "-----END PGP SIGNATURE-----", NoteKind::PgpCleartext},
    Block{"-----BEGIN PGP SIGNATURE-----", "-----END PGP SIGNATURE-----", NoteKind::PgpSignature},
    Block{"-----BEGIN SSH SIGNATURE-----", "-----END SSH SIGNATURE-----", NoteKind::SshSignature},
    Block{"-----BEGIN PGP PUBLIC KEY BLOCK-----", "-----END PGP PUBLIC KEY BLOCK-----", NoteKind::PublicKey},
    Block{"-----BEGIN PGP PRIVATE KEY BLOCK-----", "-----END PGP PRIVATE KEY BLOCK-----", NoteKind::PrivateKey},
    Block{"-----BEGIN OPENSSH PRIVATE KEY-----", "-----END OPENSSH PRIVATE KEY-----", NoteKind::PrivateKey},
};

// Where a line begins with that, or npos.
std::size_t line_with(std::string_view text, std::string_view start, std::size_t from = 0) {
    for (std::size_t at = from; (at = text.find(start, at)) != text.npos; ++at)
        if (at == 0 || text[at - 1] == '\n') return at;
    return text.npos;
}

// Of a binary OpenPGP file only the first packet is judged. The highest bit
// alone would not do: PNG and others have it too, so the version has to fit.
std::optional<NoteKind> binary_pgp(std::string_view data) {
    const auto byte = [&](std::size_t i) { return i < data.size() ? static_cast<unsigned char>(data[i]) : 0u; };
    const unsigned head = byte(0);
    if (!(head & 0x80)) return std::nullopt;
    const bool new_format = head & 0x40;
    const unsigned tag = new_format ? head & 0x3f : head >> 2 & 0xf;
    std::size_t body = 0;
    if (new_format) body = byte(1) < 192 || (byte(1) >= 224 && byte(1) < 255) ? 2 : byte(1) < 224 ? 3 : 6;
    else body = std::array<std::size_t, 4>{2, 3, 5, 1}.at(head & 3);
    if (body >= data.size()) return std::nullopt;
    const unsigned first = byte(body);
    switch (tag) {
    case 1: return first == 3 || first == 6 ? std::optional(NoteKind::PgpMessage) : std::nullopt;                    // a session key for somebody
    case 2: return first >= 3 && first <= 6 && first != 5 ? std::optional(NoteKind::PgpSignature) : std::nullopt;
    case 3: return first >= 4 && first <= 6 ? std::optional(NoteKind::PgpMessage) : std::nullopt;                    // the same for a passphrase
    case 4: return first == 3 || first == 6 ? std::optional(NoteKind::PgpMessage) : std::nullopt;                    // a signed message
    case 8: return first <= 3 ? std::optional(NoteKind::PgpMessage) : std::nullopt;                                  // compressed
    case 5: return first == 4 || first == 6 ? std::optional(NoteKind::PrivateKey) : std::nullopt;
    case 6: return first == 4 || first == 6 ? std::optional(NoteKind::PublicKey) : std::nullopt;
    default: return std::nullopt;
    }
}

KeyFamily family_of(RecipientType t) {
    if (!usable(t)) return KeyFamily::None;
    return post_quantum(t) ? KeyFamily::AgePostQuantum : KeyFamily::Age;
}

KeyTrouble trouble_of(RecipientType t) {
    switch (t) {
    case RecipientType::X25519: case RecipientType::Hybrid: case RecipientType::SshEd25519: case RecipientType::SshRsa: return KeyTrouble::None;
    case RecipientType::HardwareKey: return KeyTrouble::HardwareKey;
    case RecipientType::Unsupported: return KeyTrouble::Unsupported;
    case RecipientType::PrivateKey: return KeyTrouble::PrivateKey;
    case RecipientType::Unknown: break;
    }
    return KeyTrouble::NotKey;
}

NoteKey read_lines(std::string_view content) {
    NoteKey k;
    bool first = true;
    for (Recipient &r : parse_recipients(content)) {
        const KeyTrouble bad = trouble_of(r.type);
        const KeyFamily f = family_of(r.type);
        // The first thing that is wrong stays: with a part of its keys missing,
        // somebody could not read the message.
        if (k.trouble == KeyTrouble::None) k.trouble = bad == KeyTrouble::None && !first && f != k.family ? KeyTrouble::Mixed : bad;
        if (first) k.family = f;
        first = false;
        if (bad == KeyTrouble::PrivateKey) { wipe(r.text); continue; }
        k.ssh |= parse_ssh_key(r.text).has_value();
        k.lines.push_back(std::move(r.text));
    }
    if (first) k.trouble = KeyTrouble::NotKey;
    if (k.trouble != KeyTrouble::None) k.family = KeyFamily::None;
    return k;
}

std::string lower(std::string_view s) {
    std::string out(s);
    for (char &c : out) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return out;
}

bool has_words(const std::string &text, std::string_view filter) {
    const std::string wanted = lower(filter);
    std::string_view rest = wanted;
    while (!(rest = trim(rest)).empty()) {
        const std::string_view word = rest.substr(0, rest.find_first_of(kSpace));
        if (!text.contains(word)) return false;
        rest.remove_prefix(word.size());
    }
    return true;
}

} // namespace

Recognised recognise(std::string_view data) {
    Recognised all{.kind = NoteKind::Plain, .body = data};
    if (age_format(data) == AgeFormat::Binary) return {.kind = NoteKind::AgeMessage, .body = data};
    if (const auto k = binary_pgp(data)) return {.kind = *k, .body = data};

    const std::string_view head = data.substr(0, kNoteHead);
    const Block *found = nullptr;
    std::size_t from = head.npos;
    const std::size_t start = head.find_first_not_of(kSpace);
    for (const Block &b : kBlocks) {
        // Spaces before the very first line do no harm.
        const std::size_t at = start != head.npos && head.substr(start).starts_with(b.begin) ? start : line_with(head, b.begin);
        if (at < from) { from = at; found = &b; }
    }
    if (found) {
        const std::size_t end = line_with(data, found->end, from);
        const std::size_t to = end == data.npos ? data.size() : end + found->end.size();
        return {.kind = found->kind, .body = data.substr(from, to - from), .armored = true, .complete = end != data.npos,
                .more_around = !trim(data.substr(0, from)).empty() || !trim(data.substr(to)).empty()};
    }
    if (line_with(head, "AGE-SECRET-KEY-") != head.npos) all.kind = NoteKind::PrivateKey;
    else if (const std::string_view line = trim(head); head.size() == data.size() && line.find('\n') == line.npos) {
        const RecipientType t = classify_recipient(line);
        if (t != RecipientType::Unknown && t != RecipientType::PrivateKey) all.kind = NoteKind::PublicKey;
    }
    return all;
}

bool NoteKey::can_sign(PgpTime at) const {
    const SignMethod method = signs_with();
    if (method != SignMethod::Pgp) return method == SignMethod::Ssh;
    return info && info->pgp && info->pgp->status(at).signing.open;
}

void judge(NoteKey &k, KeyInfo info, PgpTime at) {
    if (k.family == KeyFamily::Pgp || k.trouble == KeyTrouble::CannotEncrypt) {
        const bool usable = info.can_encrypt(at);
        k.family = usable ? KeyFamily::Pgp : KeyFamily::None;
        k.trouble = usable ? KeyTrouble::None : KeyTrouble::CannotEncrypt;
    }
    k.info = std::move(info);
}

NoteKey read_note_key(Kind kind, std::string_view content) {
    NoteKey k;
    if (kind == Kind::Pgp) {
        // More around it: a damaged node, which split_pgp() does not take apart.
        // Its revocation certificate must not go anywhere.
        const Recognised r = recognise(split_pgp(content).key);
        if (r.kind != NoteKind::PrivateKey || !r.armored || !r.complete || r.more_around) k.trouble = KeyTrouble::NotKey;
        else k.family = KeyFamily::Pgp;
    } else if (kind == Kind::Ssh) {
        try {
            const SshPrivateKey key = parse_ssh_private_key(content);
            k.ssh = true;
            k.locked = key.locked;
            k.lines.push_back(key.public_key.line());
        } catch (const SshError &e) {
            k.trouble = e.problem == SshProblem::HardwareKey ? KeyTrouble::HardwareKey : e.problem == SshProblem::UnsupportedKey ? KeyTrouble::Unsupported : KeyTrouble::NotKey;
        }
    } else if (kind == Kind::Age) {
        try {
            for (const AgeIdentity &id : parse_identities(content)) {
                const KeyFamily f = id.type == AgeKeyType::Hybrid ? KeyFamily::AgePostQuantum : KeyFamily::Age;
                if (k.family != KeyFamily::None && k.family != f) k.trouble = KeyTrouble::Mixed;
                k.family = f;
                if (!id.public_key.empty()) k.lines.push_back(id.public_key);
            }
        } catch (const AgeError &) {
            k.trouble = KeyTrouble::NotKey;
        }
    } else if (const Recognised r = recognise(content); r.armored) {
        if (r.kind == NoteKind::PrivateKey) k.trouble = KeyTrouble::PrivateKey;
        else if (r.kind != NoteKind::PublicKey || !r.complete) k.trouble = KeyTrouble::NotKey;
        else {
            k.family = KeyFamily::Pgp;
            k.certificate = std::string(r.body) + "\n";
        }
    } else {
        k = read_lines(content);
    }
    if (k.trouble != KeyTrouble::None) k.family = KeyFamily::None;
    k.kind = kind;
    return k;
}

std::vector<NoteKey> note_keys(const Vault &vault) {
    std::vector<NoteKey> keys;
    std::map<Id, std::vector<std::string>> tags;               // of the folders, asked for once
    const auto tags_of = [&](Id id) -> const std::vector<std::string> & {
        const auto it = tags.find(id);
        return it != tags.end() ? it->second : tags.emplace(id, vault.tags(id)).first->second;
    };
    for (const Node &n : vault.all()) {
        if (n.kind != Kind::Recipient && n.kind != Kind::Age && n.kind != Kind::Pgp && n.kind != Kind::Ssh) continue;
        NoteKey k;
        try {
            const Secret content = vault.content(n.id);
            k = read_note_key(n.kind, content.view());
        } catch (const Error &) {
            k.trouble = KeyTrouble::Unreadable;                // must not hide the others
        }
        k.id = n.id;
        k.kind = n.kind;
        k.name = n.name;
        k.icon = n.icon;
        k.expires = n.expires;
        for (const Node &above : vault.path_to(n.id)) {
            if (above.id != n.id) k.where += (k.where.empty() ? "" : " › ") + above.name;
            for (const std::string &t : tags_of(above.id)) if (std::ranges::find(k.tags, t) == k.tags.end()) k.tags.push_back(t);
        }
        keys.push_back(std::move(k));
    }
    return keys;
}

std::vector<KeyGroup> key_groups(const std::vector<NoteKey> &keys) {
    struct Tag {
        std::map<KeyFamily, std::vector<Id>> usable;
        std::size_t count = 0, unusable = 0;
    };
    std::map<std::string, Tag> tags;
    for (const NoteKey &k : keys) {
        if (k.only_signs()) continue;
        for (const std::string &t : k.tags) {
            Tag &tag = tags[t];
            if (k.can_receive()) { tag.usable[k.family].push_back(k.id); ++tag.count; }
            else ++tag.unusable;
        }
    }
    std::vector<KeyGroup> groups;
    for (auto &[name, tag] : tags)
        for (auto &[family, members] : tag.usable) {
            const std::size_t elsewhere = tag.count - members.size();
            groups.push_back({.tag = name, .family = family, .members = std::move(members), .elsewhere = elsewhere, .unusable = tag.unusable});
        }
    return groups;
}

bool Receivers::has_all(const KeyGroup &g) const {
    return !g.members.empty() && std::ranges::all_of(g.members, [&](Id id) { return has(id); });
}

bool Receivers::add(const NoteKey &k) {
    if (!accepts(k.family)) return false;
    family_ = k.family;
    ids_.insert(k.id);
    return true;
}

bool Receivers::add(const KeyGroup &g) {
    if (!accepts(g.family) || g.members.empty()) return false;
    family_ = g.family;
    ids_.insert(g.members.begin(), g.members.end());
    return true;
}

void Receivers::keep_only(const std::vector<NoteKey> &keys) {
    std::erase_if(ids_, [&](Id id) {
        const auto k = std::ranges::find(keys, id, &NoteKey::id);
        return k == keys.end() || k->family != family_;
    });
}

bool matches(const NoteKey &k, std::string_view filter) {
    std::string text = k.name + "\n" + k.where;
    for (const std::string &t : k.tags) text += "\n" + t;
    return has_words(lower(text), filter);
}

bool matches(const KeyGroup &g, std::string_view filter) { return has_words(lower(g.tag), filter); }

std::string result_name(std::string_view source, NoteResultType type, KeyFamily family, bool armored) {
    const bool pgp = family == KeyFamily::Pgp;
    const std::string base = source.empty() ? "message" : std::string(source);
    switch (type) {
    case NoteResultType::Encrypted: return base + (!pgp ? ".age"s : armored ? ".asc"s : ".pgp"s);
    case NoteResultType::Cleartext: return base + ".asc";
    case NoteResultType::Signature: return base + (pgp ? ".asc"s : ".sig"s);
    case NoteResultType::Opened: break;
    }
    for (const std::string_view end : {".age", ".pgp", ".gpg", ".asc"})
        if (source.size() > end.size() && lower(source).ends_with(end)) return std::string(source.substr(0, source.size() - end.size()));
    return source.empty() ? "message.txt" : base + ".opened";
}

} // namespace npw
