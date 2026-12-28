// SPDX-License-Identifier: BSD-3-Clause
#include "pgp.hpp"
#include "pipe.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <system_error>
#include <unistd.h>

namespace npw {
namespace {

namespace chr = std::chrono;
using Views = std::vector<std::string_view>;
using Args = std::vector<std::string>;

constexpr std::string_view kSpace = " \t\r\n";
constexpr std::size_t kSmallOutput = 4u << 20;       // for keys, also with many signatures
constexpr std::size_t kMaxUserId = 1024;
constexpr std::size_t kKeysAtOnce = 32;              // each needs a pipe of its own
constexpr chr::seconds kShort{120};
constexpr std::string_view kStdout = "--output=-";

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

std::string file(std::string_view option, std::size_t input) { return std::string(option) + "=" + input_path(input); }

std::string iso(PgpTime t, bool with_time) {
    const chr::sys_seconds at{chr::seconds{t}};
    const auto day = chr::floor<chr::days>(at);
    const chr::year_month_day d{day};
    const chr::hh_mm_ss<chr::seconds> c{at - day};
    std::array<char, 40> b{};
    const int year = static_cast<int>(d.year());
    const unsigned month = static_cast<unsigned>(d.month()), dom = static_cast<unsigned>(d.day());
    const int n = with_time ? std::snprintf(b.data(), b.size(), "%04d-%02u-%02uT%02d:%02d:%02dZ", year, month, dom, static_cast<int>(c.hours().count()),
                                            static_cast<int>(c.minutes().count()), static_cast<int>(c.seconds().count()))
                            : std::snprintf(b.data(), b.size(), "%04d-%02u-%02u", year, month, dom);
    return {b.data(), static_cast<std::size_t>(n)};
}

std::optional<int> number(std::string_view s) {
    int n = 0;
    const auto [end, error] = std::from_chars(s.data(), s.data() + s.size(), n);
    if (s.empty() || error != std::errc() || end != s.data() + s.size()) return std::nullopt;
    return n;
}

// YYYY-MM-DD, and " HH:MM:SS" when there is more.
std::optional<PgpTime> parse_time(std::string_view s) {
    if (s.size() < 10 || s[4] != '-' || s[7] != '-') return std::nullopt;
    const auto y = number(s.substr(0, 4)), m = number(s.substr(5, 2)), d = number(s.substr(8, 2));
    if (!y || !m || !d || *m < 1 || *d < 1) return std::nullopt;
    const chr::year_month_day day{chr::year{*y}, chr::month{static_cast<unsigned>(*m)}, chr::day{static_cast<unsigned>(*d)}};
    if (!day.ok()) return std::nullopt;
    PgpTime t = chr::sys_seconds(chr::sys_days(day)).time_since_epoch().count();
    if (s.size() == 10) return t;
    if (s.size() < 19 || s[13] != ':' || s[16] != ':') return std::nullopt;
    const auto hour = number(s.substr(11, 2)), minute = number(s.substr(14, 2)), second = number(s.substr(17, 2));
    if (!hour || !minute || !second) return std::nullopt;
    t += *hour * 3600 + *minute * 60 + *second;
    return t;
}

std::string detail_of(const Secret &err) { return std::string(trim(err.view())); }

RunResult run_sq(const std::string &program, Args args, const Views &inputs, const std::stop_token &stop,
                 RunLimits limits = {.out = kSmallOutput, .time = kShort}) {
    // Others can read the command line: nothing of the user may be in it, which
    // is what "@" is for, an option of tools/sq.patch.
    // No store for keys and certificates, no settings, and never a question.
    args.insert(args.begin(), {"--home=none", "--key-store=none", "--cert-store=none", "--batch"});
    RunResult r;
    try {
        r = run(program, args, inputs, limits, stop);
    } catch (const std::system_error &e) {
        const bool missing = e.code() == std::errc::no_such_file_or_directory || e.code() == std::errc::permission_denied ||
                             e.code() == std::errc::not_a_directory || e.code() == std::errc::executable_format_error;
        throw PgpError(missing ? PgpProblem::ProgramMissing : PgpProblem::Failed, program + ": " + e.what());
    }
    switch (r.end) {
    case RunEnd::Exited: return r;
    case RunEnd::Signalled: throw PgpError(PgpProblem::Killed, "signal " + std::to_string(r.status) + "\n" + detail_of(r.err));
    case RunEnd::TooMuchOutput: throw PgpError(PgpProblem::TooBig);
    case RunEnd::TimedOut: throw PgpError(PgpProblem::TimedOut);
    case RunEnd::Cancelled: throw PgpError(PgpProblem::Cancelled);
    }
    std::unreachable();
}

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

// The first armored block in a text.
std::string_view block(std::string_view text) {
    constexpr std::string_view begin = "-----BEGIN PGP ", end = "\n-----END PGP ", dashes = "-----";
    const std::size_t from = text.find(begin);
    if (from == text.npos) return {};
    std::size_t to = text.find(end, from);
    if (to != text.npos) to = text.find(dashes, to + end.size());
    return to == text.npos ? std::string_view() : text.substr(from, to + dashes.size() - from);
}

// What "sq packet dump" says about the key packets, in their order.
struct DumpedKey {
    std::string fingerprint;
    int version = 0;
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
            if (in_key) all.emplace_back();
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

struct Inspected {
    std::map<std::string, PgpKey> keys;
    std::string primary;
    std::vector<PgpUserId> user_ids;
};
// "sq inspect" writes names right-aligned before column 17, and remarks about
// the thing before them after column 19. It escapes line ends in user IDs.
Inspected parse_inspect(std::string_view text) {
    constexpr std::size_t colon = 17, value_at = 19;
    Inspected all;
    PgpKey *key = nullptr;
    PgpUserId *user_id = nullptr;
    const std::string_view kind = next_line(text);
    // A revocation certificate is a certificate too, as long as it says for which key.
    const bool revocation = kind.ends_with(": Revocation Certificate.") && text.contains("Fingerprint: ");
    if (!revocation && !kind.ends_with(": Transferable Secret Key.") && !kind.ends_with(": OpenPGP Certificate.")) throw PgpError(PgpProblem::BadKey, std::string(kind));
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
        if (line[colon] != ':') continue;
        const std::string_view name = trim(line.substr(0, colon));
        if (name == "Fingerprint" || name == "Subkey") {
            key = &all.keys[std::string(value)];
            key->fingerprint = value;
            key->primary = name == "Fingerprint";
            if (key->primary) all.primary = value;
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
            key->created = parse_time(value).value_or(0);
        } else if (name == "Expiration time") {
            key->expires = parse_time(value);
            if (!key->expires) throw PgpError(PgpProblem::Failed, "unexpected output of sq");
        } else if (name == "Key flags") {
            key->certifies = value.contains("certification");
            key->signs = value.contains("signing");
            key->encrypts = value.contains("encryption");
            key->authenticates = value.contains("authentication");
        }
    }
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

const char *profile_name(PgpProfile p) { return p == PgpProfile::V4 ? "--profile=rfc4880" : "--profile=rfc9580"; }
const char *suite_name(PgpProfile p) { return p == PgpProfile::V4 ? "--cipher-suite=cv25519" : "--cipher-suite=mldsa65-ed25519"; }

void wait_a_second(const std::stop_token &stop) {
    std::mutex m;
    std::unique_lock lock(m);
    std::condition_variable_any().wait_for(lock, stop, chr::milliseconds{1100}, [] { return false; });
    if (stop.stop_requested()) throw PgpError(PgpProblem::Cancelled);
}

std::string expiration(std::optional<PgpTime> t) { return "--expiration=" + (t ? iso(*t, true) : std::string("never")); }

void require_primary_secret(const PgpIdentity &id) {
    if (id.primary().secret == PgpSecret::Locked) throw PgpError(PgpProblem::LockedKey);
    if (id.primary().secret != PgpSecret::Open) throw PgpError(PgpProblem::NoPrimarySecret);
}

Secret expect_block(RunResult r, std::string_view type) {
    if (r.status != 0) throw PgpError(PgpProblem::Failed, detail_of(r.err));
    if (!r.out.view().starts_with(type)) throw PgpError(PgpProblem::Failed, "unexpected output of sq");
    return std::move(r.out);
}

constexpr std::string_view kPrivateBlock = "-----BEGIN PGP PRIVATE KEY BLOCK-----", kPublicBlock = "-----BEGIN PGP PUBLIC KEY BLOCK-----";

RunLimits for_data(std::size_t in) {
    const std::size_t most = in + in / 2 + kSmallOutput;       // padding and armor
    return {.out = most, .expected_out = in + in / 3 + kSmallOutput / 4};
}

} // namespace

PgpTime pgp_now() { return chr::duration_cast<chr::seconds>(chr::system_clock::now().time_since_epoch()).count(); }

PgpArmor pgp_armor(std::string_view data) {
    constexpr std::size_t space = 1024;
    const std::size_t from = data.substr(0, space).find_first_not_of(kSpace);
    if (from == data.npos) return PgpArmor::None;
    const auto what = after(data.substr(from), "-----BEGIN PGP ");
    if (!what) return PgpArmor::None;
    if (what->starts_with("MESSAGE-----")) return PgpArmor::Message;
    if (what->starts_with("PUBLIC KEY BLOCK-----")) return PgpArmor::PublicKey;
    if (what->starts_with("PRIVATE KEY BLOCK-----")) return PgpArmor::PrivateKey;
    if (what->starts_with("SIGNATURE-----")) return PgpArmor::Signature;
    if (what->starts_with("SIGNED MESSAGE-----")) return PgpArmor::Cleartext;
    return PgpArmor::Other;
}

// A key that ends at midnight does not work on the day that begins then.
std::string last_day(PgpTime expires) { return iso(expires - 1, false); }

std::optional<PgpTime> end_of_day(std::string_view day) {
    constexpr PgpTime seconds = PgpTime{24} * 60 * 60;
    if (day.size() != 10) return std::nullopt;
    const std::optional<PgpTime> t = parse_time(day);
    return t ? std::optional(*t + seconds - 1) : std::nullopt;
}

namespace {

KeyState key_state(const PgpKey &k, PgpTime at, KeyState primary = KeyState::Good) {
    if (k.revoked) return KeyState::Revoked;
    if (k.expires && *k.expires <= at) return KeyState::Expired;
    // sq repeats for every subkey what is wrong with the primary key.
    if (primary != KeyState::Good) return primary;
    return k.created <= at && k.invalid.empty() ? KeyState::Good : KeyState::Unusable;
}

} // namespace

KeyState state_of(const PgpIdentity &id, const PgpKey &k, PgpTime at) {
    return key_state(k, at, key_state(id.primary(), at));
}

PgpStatus PgpIdentity::status(PgpTime at) const {
    PgpStatus result;
    result.primary = key_state(primary(), at);
    result.reminder = primary().expires;
    const auto use = [&](bool PgpKey::*ability) {
        PgpUse u;
        std::optional<PgpTime> last;
        bool forever = false;
        for (const PgpKey &k : keys) {
            if (!(k.*ability)) continue;
            // The reminder tracks the last non-revoked key, even for a public
            // copy or a key that sq's current policy rejects.
            if (!k.revoked) {
                if (!k.expires) forever = true;
                else if (!last || *last < *k.expires) last = k.expires;
            }
            const KeyState state = key_state(k, at, result.primary);
            if (state == KeyState::Good) {
                u.state = state;
                u.open |= k.secret == PgpSecret::Open;
                u.locked |= k.secret == PgpSecret::Locked;
                u.post_quantum |= k.post_quantum;
                u.classic |= !k.post_quantum;
            } else if (!u.state || *u.state == KeyState::Revoked || (*u.state == KeyState::Expired && state == KeyState::Unusable)) {
                // Say revoked only when all keys were revoked, expired only
                // when renewing a date could restore this use.
                u.state = state;
            }
        }
        if (!forever && last && (!result.reminder || *last < *result.reminder)) result.reminder = last;
        return u;
    };
    result.signing = use(&PgpKey::signs);
    result.encryption = use(&PgpKey::encrypts);
    result.authentication = use(&PgpKey::authenticates);
    return result;
}

std::optional<PgpTime> PgpIdentity::expires() const { return status().reminder; }

bool PgpVerified::good() const {
    const auto count = [&](PgpVerdict v) { return std::ranges::count(signatures, v, &PgpSignature::verdict); };
    return count(PgpVerdict::Good) > 0 && count(PgpVerdict::Bad) == 0;
}

Pgp::Pgp() {
    namespace fs = std::filesystem;
    // Beside this program, also inside an AppImage. Never through PATH.
    std::error_code none;
    const fs::path here = fs::read_symlink("/proc/self/exe", none).parent_path();
    const fs::path installed = (here / "../libexec/notpwdmgr/sq").lexically_normal();
    sq_ = fs::exists(installed, none) ? installed : here / "bundled-sq";
}

bool Pgp::available() const { return access(sq_.c_str(), X_OK) == 0; }

PgpNewKey Pgp::generate(PgpProfile profile, std::string_view user_id, std::optional<PgpTime> expires, const std::stop_token &stop) const {
    const auto control = [](char c) { return static_cast<unsigned char>(c) < ' ' || c == '\x7f'; };
    if (user_id.empty() || user_id.size() > kMaxUserId || std::ranges::any_of(user_id, control)) throw PgpError(PgpProblem::BadUserId);
    if (expires && *expires <= pgp_now()) throw PgpError(PgpProblem::BadDate);
    const std::string more = "--userid=" + std::string(user_id) + '\0' + expiration(expires) + '\0';
    RunResult r = run_sq(sq_, {"key", "generate", "--own-key", "--without-password", "--allow-non-canonical-userids", profile_name(profile), suite_name(profile),
                               std::string(kStdout), "--rev-cert=/dev/fd/2", "@" + input_path(0)}, {more}, stop);
    if (r.status != 0) throw PgpError(r.err.view().contains("UTF-8") ? PgpProblem::BadUserId : PgpProblem::Failed, detail_of(r.err));
    PgpNewKey made{{}, Secret(block(r.err.view()))};
    made.revocation.push_back('\n');
    made.key = expect_block(std::move(r), kPrivateBlock);
    if (!made.revocation.view().starts_with(kPublicBlock)) throw PgpError(PgpProblem::Failed, "no revocation certificate");
    return made;
}

PgpIdentity Pgp::inspect(std::string_view key, const std::stop_token &stop) const {
    if (key.empty()) throw PgpError(PgpProblem::BadKey);
    const RunResult seen = run_sq(sq_, {"inspect", input_path(0)}, {key}, stop);
    if (seen.status != 0) throw PgpError(PgpProblem::BadKey, detail_of(seen.err));
    Inspected found = parse_inspect(seen.out.view());
    const RunResult dump = run_sq(sq_, {"packet", "dump", std::string(kStdout), input_path(0)}, {key}, stop, {.out = kMaxPgpPlain, .time = kShort});
    if (dump.status != 0) throw PgpError(PgpProblem::BadKey, detail_of(dump.err));

    PgpIdentity id;
    for (const DumpedKey &d : parse_dump(dump.out.view())) {
        const auto k = found.keys.find(d.fingerprint);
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

Secret Pgp::set_expiry(std::string_view key, std::optional<PgpTime> expires, const std::vector<std::string> &only, const std::stop_token &stop) const {
    const PgpIdentity id = inspect(key, stop);
    require_primary_secret(id);
    std::string more = expiration(expires) + '\0';
    std::size_t chosen = 0;
    for (const PgpKey &k : id.keys) {
        if (only.empty() ? k.revoked : std::ranges::find(only, k.fingerprint) == only.end()) continue;
        if (expires && *expires <= std::max(k.created, pgp_now())) throw PgpError(PgpProblem::BadDate);
        more += "--key=" + k.fingerprint + '\0';
        ++chosen;
    }
    if (chosen == 0 || (!only.empty() && chosen != only.size())) throw PgpError(PgpProblem::BadKey, "no such subkey");
    // A signature is dated in seconds, and of two in one second either may
    // count. So look at the result, and when it is the old one, wait and repeat.
    const auto wanted = [&](const PgpIdentity &made) {
        constexpr PgpTime never = std::numeric_limits<PgpTime>::max();
        const PgpTime most = made.primary().expires.value_or(never);        // sq ends the subkeys with the primary key
        for (const PgpKey &k : made.keys) {
            const bool chosen_one = only.empty() ? !k.revoked : std::ranges::find(only, k.fingerprint) != only.end();
            const PgpTime want = k.primary ? expires.value_or(never) : std::min(most, expires.value_or(never));
            if (chosen_one && std::abs(k.expires.value_or(never) - want) > 1) return false;         // sq rounds
        }
        return true;
    };
    for (int attempt = 0; attempt < 3; ++attempt) {
        if (attempt > 0) wait_a_second(stop);
        Secret made = expect_block(run_sq(sq_, {"key", "subkey", "expire", file("--cert-file", 0), std::string(kStdout), "@" + input_path(1)}, {key, more}, stop),
                                   kPrivateBlock);
        if (wanted(inspect(made.view(), stop))) return made;
    }
    throw PgpError(PgpProblem::Failed, "the date did not change");
}

Secret Pgp::add_subkey(std::string_view key, PgpProfile profile, SubkeyPurpose purpose, std::optional<PgpTime> expires, const std::stop_token &stop) const {
    Args args{"key", "subkey", "add", file("--cert-file", 0), suite_name(profile), "--without-password", std::string(kStdout), "@" + input_path(1)};
    switch (purpose) {
    case SubkeyPurpose::Sign: args.emplace_back("--can-sign"); break;
    case SubkeyPurpose::Encrypt: args.emplace_back("--can-encrypt=universal"); break;
    case SubkeyPurpose::Authenticate: args.emplace_back("--can-authenticate"); break;
    }
    const std::string more = expiration(expires) + '\0';
    return expect_block(run_sq(sq_, std::move(args), {key, more}, stop), kPrivateBlock);
}

Secret Pgp::revoke_subkey(std::string_view key, std::string_view fingerprint, SubkeyReason reason, const std::stop_token &stop) const {
    if ((fingerprint.size() != 40 && fingerprint.size() != 64) || fingerprint.find_first_not_of("0123456789ABCDEF") != fingerprint.npos)
        throw PgpError(PgpProblem::BadKey);
    std::string more = "--key=" + std::string(fingerprint) + '\0';
    switch (reason) {
    case SubkeyReason::Compromised: more += "--reason=compromised"; break;
    case SubkeyReason::Superseded: more += "--reason=superseded"; break;
    case SubkeyReason::Retired: more += "--reason=retired"; break;
    }
    more += '\0';
    // sq emits only the revocation certificate. Merging it with the original
    // keeps the private parts needed for messages encrypted before revocation.
    const Secret cert = expect_block(run_sq(sq_, {"key", "subkey", "revoke", file("--cert-file", 0), "--message=", std::string(kStdout), "@" + input_path(1)},
                                           {key, more}, stop), kPublicBlock);
    return expect_block(run_sq(sq_, {"keyring", "merge", std::string(kStdout), input_path(0), input_path(1)}, {key, cert.view()}, stop), kPrivateBlock);
}

Secret Pgp::armored(std::string_view key, const std::stop_token &stop) const {
    if (pgp_armor(key) != PgpArmor::None) return Secret(key);
    RunResult r = run_sq(sq_, {"packet", "armor", std::string(kStdout), input_path(0)}, {key}, stop);
    if (r.status != 0 || pgp_armor(r.out.view()) == PgpArmor::None) throw PgpError(PgpProblem::BadKey, detail_of(r.err));
    return std::move(r.out);
}

Secret Pgp::dearmored(std::string_view key, const std::stop_token &stop) const {
    if (pgp_armor(key) == PgpArmor::None) return Secret(key);
    RunResult r = run_sq(sq_, {"packet", "dearmor", std::string(kStdout), input_path(0)}, {key}, stop);
    if (r.status != 0) throw PgpError(PgpProblem::BadKey, detail_of(r.err));
    return std::move(r.out);
}

std::string Pgp::public_certificate(std::string_view key, const std::stop_token &stop) const {
    const PgpIdentity id = inspect(key, stop);
    if (std::ranges::all_of(id.keys, [](const PgpKey &k) { return k.secret == PgpSecret::None; })) return std::string(armored(key, stop).view());
    const Secret made = expect_block(run_sq(sq_, {"key", "delete", file("--cert-file", 0), std::string(kStdout)}, {key}, stop), kPublicBlock);
    // It is about to be given away.
    for (const PgpKey &k : inspect(made.view(), stop).keys) if (k.secret != PgpSecret::None) throw PgpError(PgpProblem::Failed, "a secret was left");
    return std::string(made.view());
}

Secret Pgp::revocation_certificate(std::string_view key, const std::stop_token &stop) const {
    require_primary_secret(inspect(key, stop));
    return expect_block(run_sq(sq_, {"key", "revoke", file("--cert-file", 0), "--reason=unspecified", "--message=", std::string(kStdout)}, {key}, stop), kPublicBlock);
}

Secret Pgp::unlock(std::string_view key, std::string_view passphrase, const std::stop_token &stop) const {
    RunResult r = run_sq(sq_, {file("--password-file", 1), "key", "password", file("--cert-file", 0), "--clear-password", std::string(kStdout)}, {key, passphrase}, stop);
    if (r.status != 0) {
        const PgpProblem p = problem_of(r.err.view());
        throw PgpError(p == PgpProblem::PassphraseNeeded ? PgpProblem::WrongPassphrase : r.err.view().contains("protection mechanism") ? PgpProblem::Unsupported : PgpProblem::BadKey,
                       detail_of(r.err));
    }
    return expect_block(std::move(r), kPrivateBlock);
}

Secret Pgp::lock(std::string_view key, std::string_view passphrase, const std::stop_token &stop) const {
    if (passphrase.empty()) throw PgpError(PgpProblem::WrongPassphrase);
    const PgpIdentity id = inspect(key, stop);
    for (const PgpKey &k : id.keys) {
        if (k.secret == PgpSecret::Locked) throw PgpError(PgpProblem::LockedKey);
        if (k.secret == PgpSecret::Elsewhere) throw PgpError(PgpProblem::Unsupported);
    }
    return expect_block(run_sq(sq_, {"key", "password", file("--cert-file", 0), file("--new-password-file", 1), std::string(kStdout)}, {key, passphrase}, stop), kPrivateBlock);
}

Secret Pgp::hot_package(std::string_view key, std::string_view passphrase, const std::stop_token &stop) const {
    const PgpIdentity id = inspect(key, stop);
    if (id.primary().secret == PgpSecret::None) throw PgpError(PgpProblem::BadKey);
    if (std::ranges::any_of(id.keys, [](const PgpKey &k) { return k.version != 4; })) throw PgpError(PgpProblem::Unsupported, "not a version 4 key");
    // sq cannot set a passphrase once the primary secret is gone.
    const Secret locked = passphrase.empty() ? Secret(key) : lock(key, passphrase, stop);
    const Secret binary = dearmored(locked.view(), stop);
    const Secret without = without_primary_secret(binary.view());
    Secret made = expect_block(run_sq(sq_, {"packet", "armor", "--label=key", std::string(kStdout), input_path(0)}, {without.view()}, stop), kPrivateBlock);
    const PgpIdentity left = inspect(made.view(), stop);
    if (left.primary().secret != PgpSecret::Elsewhere || left.primary().fingerprint != id.primary().fingerprint || left.keys.size() != id.keys.size())
        throw PgpError(PgpProblem::Failed, "the primary secret was not removed");
    return made;
}

// Armored blocks can follow each other in one file.
Secret Pgp::join(const Views &certificates, const std::stop_token &stop) const {
    Secret all;
    for (std::size_t i = 0; i < certificates.size(); ++i) {
        try {
            all.append(armored(certificates[i], stop).view());
        } catch (const PgpError &e) {
            if (e.problem == PgpProblem::BadKey) throw PgpError(PgpProblem::BadKey, e.detail, {i});
            throw;
        }
        all.push_back('\n');
    }
    return all;
}

Secret Pgp::encrypt(std::string_view plain, const Views &recipients, std::string_view signer, bool armor, const std::stop_token &stop) const {
    if (plain.size() > kMaxPgpPlain) throw PgpError(PgpProblem::TooBig);
    if (recipients.empty()) throw PgpError(PgpProblem::BadKey);
    std::set<std::string, std::less<>> wanted;
    for (std::size_t i = 0; i < recipients.size(); ++i) {
        try {
            const PgpIdentity id = inspect(recipients[i], stop);
            if (!id.status().encryption.available()) throw PgpError(PgpProblem::CannotEncrypt);
            wanted.insert(id.primary().fingerprint);
        } catch (PgpError &e) {
            if (e.problem == PgpProblem::BadKey || e.problem == PgpProblem::CannotEncrypt) e.which = {i};
            throw;
        }
    }
    const Secret to = join(recipients, stop);
    Args args{"encrypt", file("--for-file", 1), std::string(kStdout)};
    if (!armor) args.emplace_back("--binary");
    args.push_back(signer.empty() ? "--without-signature" : file("--signer-file", 2));
    Views inputs{plain, to.view()};
    if (!signer.empty()) inputs.push_back(signer);
    RunResult r = run_sq(sq_, std::move(args), inputs, stop, for_data(plain.size()));
    if (r.status != 0) {
        if (!signer.empty() && !r.err.view().contains("Cannot encrypt")) sign({}, signer, {"--signature-file=-"}, stop);      // says why
        throw PgpError(r.err.view().contains("Cannot encrypt") ? PgpProblem::CannotEncrypt : PgpProblem::Failed, detail_of(r.err));
    }
    // Someone who was chosen must be able to read the result.
    std::string_view said = r.err.view();
    while (!said.empty()) {
        if (!next_line(said).starts_with(" - encrypted for ")) continue;
        if (const auto who = after(next_line(said), "   - using ")) if (const auto w = wanted.find(trim(*who)); w != wanted.end()) wanted.erase(w);
    }
    if (!wanted.empty()) throw PgpError(PgpProblem::Failed, "a recipient was left out: " + *wanted.begin());
    return std::move(r.out);
}

PgpOpened Pgp::decrypt(std::string_view data, const Views &keys, const Views &signers, const std::stop_token &stop) const {
    if (data.size() / 3 > kMaxPgpPlain) throw PgpError(PgpProblem::TooBig);
    const PgpArmor armor = pgp_armor(data);
    const bool binary = armor == PgpArmor::None && !data.empty() && (static_cast<unsigned char>(data.front()) & 0x80);
    if (armor != PgpArmor::Message && !binary) throw PgpError(PgpProblem::NotPgp);

    PgpOpened opened;
    const Secret from = join(signers, stop);
    std::string last_words;
    for (std::size_t first = 0; first == 0 || first < keys.size(); first += kKeysAtOnce) {
        std::vector<std::size_t> batch;
        for (std::size_t i = first; i < std::min(keys.size(), first + kKeysAtOnce); ++i) batch.push_back(i);
        for (;;) {
            Args args{"decrypt", "--signatures=0", std::string(kStdout)};
            Views inputs{data};
            const auto give = [&](std::string_view option, std::string_view what) { args.push_back(file(option, inputs.size())); inputs.push_back(what); };
            for (const std::size_t i : batch) give("--recipient-file", keys[i]);
            if (!signers.empty()) give("--signer-file", from.view());
            RunResult r = run_sq(sq_, std::move(args), inputs, stop, {.out = kMaxPgpPlain, .expected_out = data.size()});
            const std::string_view err = r.err.view();
            if (r.status == 0) {
                opened.plain = std::move(r.out);
                opened.signatures = parse_verdicts(err);
                for (std::string_view rest = err; !rest.empty() && opened.key.empty();)
                    if (const auto by = after(next_line(rest), "Decrypted by ")) opened.key = hex_at_start(*by);
                std::ranges::sort(opened.unusable);
                return opened;
            }
            // One bad key must not hide the good ones: leave it out, ask again.
            std::size_t bad = 0;
            for (std::size_t i = 0; i < batch.size() && !bad; ++i) {
                const std::string path = input_path(i + 1);
                if (err.contains("Failed to load key from file " + path + "\n") || err.contains("Cert in file " + path + " does not contain")) bad = i + 1;
            }
            if (bad) {
                opened.unusable.push_back(batch[bad - 1]);
                batch.erase(batch.begin() + static_cast<std::ptrdiff_t>(bad) - 1);
                continue;
            }
            if (err.contains("--signer-file")) throw PgpError(PgpProblem::BadKey, detail_of(r.err));
            const PgpProblem p = problem_of(err);
            if (p != PgpProblem::WrongKey) throw PgpError(p, detail_of(r.err), std::move(opened.unusable));
            last_words = detail_of(r.err);
            break;
        }
    }

    // sq says the same when a key fits and the rest is damaged, or when it is
    // locked. The message names its recipients, unless they are hidden.
    std::ranges::sort(opened.unusable);
    constexpr std::string_view list = "(recipients: ";
    const std::size_t at = last_words.find(list);
    const std::string recipients = at == last_words.npos ? std::string() : last_words.substr(at);
    for (std::size_t i = 0; i < keys.size(); ++i) {
        if (std::ranges::binary_search(opened.unusable, i)) continue;
        for (const PgpKey &k : inspect(keys[i], stop).keys) {
            const std::string short_id = k.version == 4 ? k.fingerprint.substr(k.fingerprint.size() - 16) : k.fingerprint.substr(0, 16);
            if (!recipients.contains(k.fingerprint) && !recipients.contains(" " + short_id + ",") && !recipients.contains(" " + short_id + ")")) continue;
            if (k.secret == PgpSecret::Locked) throw PgpError(PgpProblem::LockedKey, last_words, {i});
            if (k.secret == PgpSecret::Open) throw PgpError(PgpProblem::Damaged, last_words, std::move(opened.unusable));
        }
    }
    throw PgpError(PgpProblem::WrongKey, last_words, std::move(opened.unusable));
}

Secret Pgp::sign(std::string_view data, std::string_view key, Args how, const std::stop_token &stop) const {
    if (data.size() > kMaxPgpPlain) throw PgpError(PgpProblem::TooBig);
    how.insert(how.begin(), {"sign", file("--signer-file", 1)});
    RunResult r = run_sq(sq_, std::move(how), {data, key}, stop, for_data(data.size()));
    if (r.status == 0) return std::move(r.out);
    const PgpUse signing = inspect(key, stop).status().signing;
    if (signing.locked) throw PgpError(PgpProblem::LockedKey, detail_of(r.err));
    if (signing.open) throw PgpError(PgpProblem::Failed, detail_of(r.err));
    throw PgpError(PgpProblem::CannotSign, detail_of(r.err));
}

Secret Pgp::sign_detached(std::string_view data, std::string_view key, bool armor, const std::stop_token &stop) const {
    Args how{"--signature-file=-"};
    if (!armor) how.emplace_back("--binary");
    return sign(data, key, std::move(how), stop);
}

Secret Pgp::sign_message(std::string_view data, std::string_view key, bool armor, const std::stop_token &stop) const {
    Args how{"--message", std::string(kStdout)};
    if (!armor) how.emplace_back("--binary");
    return sign(data, key, std::move(how), stop);
}

Secret Pgp::sign_cleartext(std::string_view text, std::string_view key, const std::stop_token &stop) const {
    return sign(text, key, {"--cleartext", std::string(kStdout)}, stop);
}

PgpVerified Pgp::check(Args how, std::string_view data, std::string_view signature, const Views &signers, const std::stop_token &stop) const {
    const Secret from = join(signers, stop);
    how.insert(how.begin(), {"verify", "--signatures=0"});
    Views inputs{data};
    if (!signature.empty()) inputs.push_back(signature);
    if (!signers.empty()) {
        how.push_back(file("--signer-file", inputs.size()));
        inputs.push_back(from.view());
    }
    RunResult r = run_sq(sq_, std::move(how), inputs, stop, {.out = kMaxPgpPlain, .expected_out = signature.empty() ? data.size() : 0});
    const std::string_view err = r.err.view();
    if (r.status != 0) {
        if (err.contains("Failed to resolve --signer-file")) throw PgpError(PgpProblem::BadKey, detail_of(r.err));
        const bool other = err.contains("Expected a ") || err.contains("Malformed OpenPGP message");
        throw PgpError(other ? PgpProblem::NotPgp : problem_of(err), detail_of(r.err));
    }
    PgpVerified v{parse_verdicts(err), std::move(r.out)};
    if (v.signatures.empty()) throw PgpError(PgpProblem::NotPgp, "there is no signature");
    return v;
}

PgpVerified Pgp::verify_detached(std::string_view data, std::string_view signature, const Views &signers, const std::stop_token &stop) const {
    if (signature.empty()) throw PgpError(PgpProblem::NotPgp);
    return check({file("--signature-file", 1)}, data, signature, signers, stop);
}

PgpVerified Pgp::verify(std::string_view message, const Views &signers, const std::stop_token &stop) const {
    const PgpArmor armor = pgp_armor(message);
    const bool binary = armor == PgpArmor::None && !message.empty() && (static_cast<unsigned char>(message.front()) & 0x80);
    if (armor != PgpArmor::Cleartext && armor != PgpArmor::Message && !binary) throw PgpError(PgpProblem::NotPgp);
    return check({armor == PgpArmor::Cleartext ? "--cleartext" : "--message", std::string(kStdout)}, message, {}, signers, stop);
}

} // namespace npw
