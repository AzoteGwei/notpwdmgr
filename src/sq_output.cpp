// SPDX-License-Identifier: BSD-3-Clause
#include "sq_output.hpp"

#include <algorithm>
#include <charconv>
#include <chrono>

namespace npw::sq {
namespace {

namespace chr = std::chrono;
constexpr std::string_view kSpace = " \t\r\n";

std::string_view trim(std::string_view s) {
    const std::size_t from = s.find_first_not_of(kSpace);
    return from == s.npos ? std::string_view() : s.substr(from, s.find_last_not_of(kSpace) - from + 1);
}

std::string_view next_line(std::string_view &rest) {
    const std::size_t end = rest.find('\n');
    const std::string_view line = rest.substr(0, end);
    rest.remove_prefix(end == rest.npos ? rest.size() : end + 1);
    return line;
}

// The rest of the text when it begins like that.
std::optional<std::string_view> after(std::string_view s, std::string_view start) {
    if (!s.starts_with(start)) return std::nullopt;
    return s.substr(start.size());
}

std::string_view hex_at_start(std::string_view s) { return s.substr(0, s.find_first_not_of("0123456789ABCDEF")); }

std::optional<int> number(std::string_view s) {
    int n = 0;
    const auto [end, error] = std::from_chars(s.data(), s.data() + s.size(), n);
    if (s.empty() || error != std::errc() || end != s.data() + s.size()) return std::nullopt;
    return n;
}

// What "sq packet dump" says about the key packets, in their order.
struct DumpedKey {
    std::string fingerprint;
    int version = 0;
    bool secret_packet = false;
    PgpSecret secret = PgpSecret::None;
};
std::vector<DumpedKey> parse_dump(std::string_view text) {
    std::vector<DumpedKey> all;
    bool in_key = false;
    while (!text.empty()) {
        const std::string_view line = next_line(text);
        if (!line.empty() && line.front() != ' ') {
            in_key = line.starts_with("Secret-Key Packet") || line.starts_with("Secret-Subkey Packet") || line.starts_with("Public-Key Packet") ||
                     line.starts_with("Public-Subkey Packet");
            if (in_key) all.emplace_back().secret_packet = line.starts_with("Secret-");
        } else if (in_key) {
            DumpedKey &k = all.back();
            if (const auto v = after(line, "    Version: ")) k.version = number(trim(*v)).value_or(0);
            else if (const auto f = after(line, "    Fingerprint: ")) k.fingerprint = trim(*f);
            else if (line == "        Unencrypted") k.secret = PgpSecret::Open;
            else if (line == "        Encrypted") k.secret = PgpSecret::Locked;
            else if (line.starts_with("        S2K: Private")) k.secret = PgpSecret::Elsewhere;
        }
    }
    return all;
}

} // namespace

// YYYY-MM-DD, and " HH:MM:SS" when there is more.
std::optional<PgpTime> parse_time(std::string_view s) {
    if (s.size() < 10 || s.at(4) != '-' || s.at(7) != '-') return std::nullopt;
    const auto y = number(s.substr(0, 4)), m = number(s.substr(5, 2)), d = number(s.substr(8, 2));
    if (!y || !m || !d || *m < 1 || *d < 1) return std::nullopt;
    const chr::year_month_day day{chr::year{*y}, chr::month{static_cast<unsigned>(*m)}, chr::day{static_cast<unsigned>(*d)}};
    if (!day.ok()) return std::nullopt;
    PgpTime t = chr::sys_seconds(chr::sys_days(day)).time_since_epoch().count();
    if (s.size() == 10) return t;
    if (s.size() < 19 || s.at(10) != ' ' || s.at(13) != ':' || s.at(16) != ':') return std::nullopt;
    const auto hour = number(s.substr(11, 2)), minute = number(s.substr(14, 2)), second = number(s.substr(17, 2));
    if (!hour || !minute || !second || *hour < 0 || *hour > 23 || *minute < 0 || *minute > 59 || *second < 0 || *second > 59) return std::nullopt;
    t += *hour * 3600 + *minute * 60 + *second;
    return t;
}

std::string detail_of(const Secret &err) { return std::string(trim(err.view())); }

// sq has one exit status for everything, so its words have to be read. The
// shipped version is pinned, and test_pgp checks these cases.
PgpProblem problem_of(std::string_view err) {
    const auto says = [&](std::string_view s) { return err.contains(s); };
    if (says("Password prompt")) return PgpProblem::PassphraseNeeded;
    if (says("Missing secret key material")) return PgpProblem::WrongKey;
    for (const std::string_view s : {"EOF", "failed to fill whole buffer", "Malformed", "manipulated", "unexpected", "Unexpected", "nvalid", "corrupt", "Decryption failed"})
        if (says(s)) return PgpProblem::Damaged;
    return PgpProblem::Failed;
}

// "sq inspect" writes names right-aligned before column 17, and remarks about
// the thing before them after column 19. It escapes line ends in user IDs.
Inspection parse_inspect(std::string_view text) {
    constexpr std::size_t colon = 17, value_at = 19;
    Inspection all;
    PgpKey *key = nullptr;
    bool created = false;
    const auto check_key = [&] {
        if (key && (!created || key->algorithm.empty())) throw PgpError(PgpProblem::Failed, "incomplete key in sq inspect");
    };
    PgpUserId *user_id = nullptr;
    const std::string_view kind = next_line(text);
    if (kind.ends_with(": No OpenPGP data.")) throw PgpError(PgpProblem::BadKey, std::string(kind));
    // A standalone GnuPG revocation has only an alleged signer. It cannot
    // establish which certificate the revocation belongs to.
    const bool revocation = kind.ends_with(": Revocation Certificate.");
    if (revocation && !text.contains("Fingerprint: ") && text.contains("Alleged signer: "))
        throw PgpError(PgpProblem::BadKey, std::string(kind));
    if (!revocation && !kind.ends_with(": Transferable Secret Key.") && !kind.ends_with(": OpenPGP Certificate."))
        throw PgpError(PgpProblem::Failed, "unexpected output of sq inspect");
    while (!text.empty()) {
        const std::string_view line = next_line(text);
        if (line.starts_with("Note: There is another block")) throw PgpError(PgpProblem::BadKey, std::string(line));
        if (line.size() <= value_at) continue;
        const std::string_view value = line.substr(value_at);
        if (trim(line.substr(0, value_at)).empty()) {
            const auto invalid = after(value, "Invalid: ");
            const bool revoked = value == "Revoked:";
            if (user_id) {
                user_id->revoked |= revoked;
                user_id->valid &= !invalid && !revoked;
            } else if (key) {
                key->revoked |= revoked;
                if (invalid && key->invalid.empty()) key->invalid = *invalid;
            }
            continue;
        }
        if (line.at(colon) != ':') continue;
        const std::string_view name = trim(line.substr(0, colon));
        if (name == "Fingerprint" || name == "Subkey") {
            check_key();
            if ((name == "Fingerprint") != all.keys.empty() || user_id || hex_at_start(value) != value)
                throw PgpError(PgpProblem::Failed, "unexpected fingerprint in sq inspect");
            const auto [it, added] = all.keys.try_emplace(std::string(value));
            if (!added) throw PgpError(PgpProblem::Failed, "duplicate fingerprint in sq inspect");
            key = &it->second;
            created = false;
            key->fingerprint = value;
            key->primary = name == "Fingerprint";
        } else if (name == "UserID") {
            user_id = &all.user_ids.emplace_back();
            user_id->text = value;
        } else if (!key || user_id) {
            continue;
        } else if (name == "Public-key algo") {
            key->algorithm = value;
            key->post_quantum = value.starts_with("ML-") || value.starts_with("SLH-DSA");
        } else if (name == "Curve") {
            key->algorithm += " " + std::string(value);
        } else if (name == "Public-key size" && key->algorithm.starts_with("RSA")) {
            key->algorithm += ", " + std::string(value);
        } else if (name == "Creation time") {
            const auto time = parse_time(value);
            if (!time || value.size() < 19 || created) throw PgpError(PgpProblem::Failed, "unexpected creation time in sq inspect");
            key->created = *time;
            created = true;
        } else if (name == "Expiration time") {
            key->expires = parse_time(value);
            if (value.size() < 19 || !key->expires) throw PgpError(PgpProblem::Failed, "unexpected output of sq");
        } else if (name == "Key flags") {
            key->certifies = value.contains("certification");
            key->signs = value.contains("signing");
            key->encrypts = value.contains("encryption");
            key->authenticates = value.contains("authentication");
        }
    }
    check_key();
    return all;
}

// What sq says about the signatures in a message. The names after a
// fingerprint are chosen by strangers, but cannot begin a new line.
std::vector<PgpSignature> parse_verdicts(std::string_view text) {
    std::vector<PgpSignature> all;
    std::ptrdiff_t good = 0;
    bool counted = false;
    const auto add = [&](PgpVerdict v, std::string_view who) { all.push_back({v, std::string(hex_at_start(who))}); };
    while (!text.empty()) {
        const std::string_view line = next_line(text);
        if (const auto a = after(line, "Authenticated signature made by ")) add(PgpVerdict::Good, *a);
        else if (const auto n = after(line, "Authenticated level ")) {
            constexpr std::string_view by = " made by ";
            const std::size_t at = n->find(by);
            if (at != n->npos) add(PgpVerdict::Good, n->substr(at + by.size()));
        } else if (line.starts_with("Can't authenticate ")) {
            constexpr std::string_view by = " made by ";
            const std::size_t at = line.find(by);
            add(PgpVerdict::UnknownSigner, at == line.npos ? std::string_view() : line.substr(at + by.size()));
        } else if (const auto k = after(line, "Signing key on ")) add(PgpVerdict::KeyNotValid, *k);
        else if (const auto e = after(line, "Error verifying ")) {
            constexpr std::string_view by = " made by ";
            const std::size_t at = e->find(by);
            add(PgpVerdict::Bad, at == e->npos ? std::string_view() : e->substr(at + by.size()));
        } else if (line.starts_with("Malformed signature") || line.starts_with("Error parsing signature") || line.starts_with("Unknown error parsing signature"))
            add(PgpVerdict::Bad, {});
        else if (const std::size_t at = line.find("\u00a0authenticated signature"); const auto n = number(line.substr(0, at))) {      // a space that does not break
            if (at == line.npos) continue;
            good = *n;
            counted = true;
        }
    }
    // sq counts them too. Without its number, the words above mean nothing.
    if (!counted || good != std::ranges::count(all, PgpVerdict::Good, &PgpSignature::verdict)) throw PgpError(PgpProblem::Failed, "unexpected output of sq");
    return all;
}

PgpIdentity read_packets(Inspection found, std::string_view dump) {
    PgpIdentity id;
    for (const DumpedKey &d : parse_dump(dump)) {
        if ((d.version != 4 && d.version != 6) || d.fingerprint.size() != (d.version == 4 ? 40u : 64u))
            throw PgpError(PgpProblem::Failed, "unexpected key version or fingerprint in sq packet dump");
        if (d.secret_packet != (d.secret != PgpSecret::None))
            throw PgpError(PgpProblem::Failed, "unexpected secret material in sq packet dump");
        const auto k = found.keys.find(d.fingerprint);
        if (d.secret_packet && k == found.keys.end()) throw PgpError(PgpProblem::Failed, "unmatched secret key packet");
        if (k == found.keys.end()) continue;                     // the same subkey twice, or one without a signature
        k->second.version = d.version;
        k->second.secret = d.secret;
        id.keys.push_back(std::move(k->second));
        found.keys.erase(k);
    }
    if (id.keys.empty() || !id.keys.front().primary || !found.keys.empty()) throw PgpError(PgpProblem::Failed, "unexpected output of sq");
    for (PgpKey &k : id.keys) k.revoked |= id.primary().revoked;
    id.user_ids = std::move(found.user_ids);
    return id;
}

void check_recipients(std::string_view said, std::set<std::string, std::less<>> wanted) {
    // Someone who was chosen must be able to read the result.
    while (!said.empty()) {
        if (!next_line(said).starts_with(" - encrypted for ")) continue;
        if (const auto who = after(next_line(said), "   - using ")) if (const auto w = wanted.find(trim(*who)); w != wanted.end()) wanted.erase(w);
    }
    if (!wanted.empty()) throw PgpError(PgpProblem::Failed, "a recipient was left out: " + *wanted.begin());
}

std::string decrypted_by(std::string_view text) {
    while (!text.empty())
        if (const auto by = after(next_line(text), "Decrypted by ")) {
            const std::string_view fingerprint = hex_at_start(*by);
            if (!fingerprint.empty()) return std::string(fingerprint);
        }
    return {};
}

} // namespace npw::sq
