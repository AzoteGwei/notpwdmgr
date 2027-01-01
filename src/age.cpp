// SPDX-License-Identifier: BSD-3-Clause
#include "age.hpp"
#include "pipe.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <system_error>
#include <unistd.h>
#include <utility>

namespace npw {
namespace {

constexpr std::string_view kIntro = "age-encryption.org/";
constexpr std::string_view kArmorBegin = "-----BEGIN AGE ENCRYPTED FILE-----";
constexpr std::string_view kSpace = " \t\r\n";
constexpr std::string_view kPublicKey = "# public key:";
constexpr std::size_t kArmorSpace = 1024;            // how much white space age accepts before the armor
constexpr std::size_t kMaxRecipientLine = 8u << 10;  // age's own limit
constexpr std::size_t kMaxHeader = 16u << 20;
constexpr std::size_t kChunk = 64u << 10, kTag = 16, kNonce = 16;
constexpr std::size_t kX25519Bytes = 32, kSeedBytes = 32, kHybridBytes = 1216;
constexpr std::size_t kSmallOutput = 1u << 20;
constexpr std::chrono::seconds kKeygenTime{30};

std::string_view trim(std::string_view s) {
    const std::size_t from = s.find_first_not_of(kSpace);
    return from == s.npos ? std::string_view() : s.substr(from, s.find_last_not_of(kSpace) - from + 1);
}

// Cuts the first line off, without its end.
std::string_view next_line(std::string_view &rest) {
    const std::size_t end = rest.find('\n');
    std::string_view line = rest.substr(0, end);
    rest.remove_prefix(end == rest.npos ? rest.size() : end + 1);
    if (line.ends_with('\r')) line.remove_suffix(1);
    return line;
}

// Bech32 (BIP 173) without its length limit, as age uses it. Reads in place:
// the text may be a private key.
bool bech32(std::string_view s, std::string_view prefix, std::size_t bytes) {
    constexpr std::string_view digits = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    constexpr std::array<std::uint32_t, 5> generator{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3};
    constexpr std::size_t sum_digits = 6;
    if (!s.starts_with(prefix) || s.size() != prefix.size() + 1 + (bytes * 8 + 4) / 5 + sum_digits || s[prefix.size()] != '1') return false;
    const auto lower = [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; };
    const bool upper = prefix.front() >= 'A' && prefix.front() <= 'Z';
    std::uint32_t sum = 1;
    const auto add = [&](std::uint32_t v) {
        const std::uint32_t top = sum >> 25;
        sum = (sum & 0x1ffffff) << 5 ^ v;
        for (std::size_t i = 0; i < generator.size(); ++i) if (top >> i & 1) sum ^= generator[i];
    };
    for (const char c : prefix) add(static_cast<unsigned char>(lower(c)) >> 5);
    add(0);
    for (const char c : prefix) add(static_cast<unsigned char>(lower(c)) & 31);
    for (const char c : s.substr(prefix.size() + 1)) {
        if (upper ? c >= 'a' && c <= 'z' : c >= 'A' && c <= 'Z') return false;     // mixed case
        const std::size_t v = digits.find(lower(c));
        if (v == digits.npos) return false;
        add(static_cast<std::uint32_t>(v));
    }
    return sum == 1;
}

std::optional<AgeKeyType> identity_type(std::string_view line) {
    if (bech32(line, "AGE-SECRET-KEY-PQ-", kSeedBytes)) return AgeKeyType::Hybrid;
    if (bech32(line, "AGE-SECRET-KEY-", kSeedBytes)) return AgeKeyType::X25519;
    return std::nullopt;
}

// An SSH public key line whose encoded part begins with the same type.
bool ssh_key(std::string_view line, std::string_view type, std::string_view encoded_type) {
    return line.starts_with(type) && line.substr(type.size()).starts_with(" ") &&
           line.substr(type.size() + 1).starts_with(encoded_type);
}

int base64_digit(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    return c == '/' ? 63 : -1;
}

// The part of an age file that names its recipients. Empty when it has no
// proper end; judging the rest is left to age.
std::string binary_header(std::string_view data) {
    std::string decoded;
    if (age_format(data) == AgeFormat::Armor) {
        data.remove_prefix(data.find(kArmorBegin));
        next_line(data);
        for (std::size_t seen = 0; !data.empty() && decoded.size() < kMaxHeader;) {
            std::uint32_t bits = 0;
            int have = 0;
            for (const char c : next_line(data)) {
                const int v = base64_digit(c);
                if (v < 0) break;
                bits = bits << 6 | static_cast<std::uint32_t>(v);
                have += 6;
                if (have < 8) continue;
                have -= 8;
                decoded += static_cast<char>(bits >> have & 0xff);
            }
            const std::size_t end = decoded.find("\n---", seen);
            if (end != decoded.npos && decoded.find('\n', end + 1) != decoded.npos) break;
            seen = end != decoded.npos ? end : decoded.size() - std::min<std::size_t>(decoded.size(), 3);
        }
        data = decoded;
    }
    const std::size_t last = data.substr(0, kMaxHeader).find("\n---");
    if (!data.starts_with(kIntro) || last == data.npos) return {};
    const std::size_t end = data.find('\n', last + 1);
    return end == data.npos ? std::string() : std::string(data.substr(0, end + 1));
}

// How many recipients a header names. "grease" is noise that some programs add.
std::size_t count_recipients(std::string_view header) {
    std::size_t n = 0;
    while (!header.empty()) {
        const std::string_view line = next_line(header);
        n += line.starts_with("-> ") && !line.substr(0, line.find(' ', 3)).ends_with("-grease");
    }
    return n;
}

// The program's own words, for a "details" box. age does not print private
// keys; this makes sure that a future version cannot either.
std::string detail_of(Secret &err) {
    constexpr std::string_view mark = "AGE-SECRET-KEY-";
    const std::string_view text = err.view();
    for (std::size_t at = 0; (at = text.find(mark, at)) != text.npos;) {
        const std::size_t end = std::min(text.find_first_of(" \t\r\n\"", at), text.size());
        std::fill(err.data() + at + mark.size(), err.data() + end, '*');
        at = end;
    }
    return std::string(trim(text));
}

RunResult run_tool(const std::string &program, const std::vector<std::string> &args, const std::vector<std::string_view> &inputs,
                   const RunLimits &limits, const std::stop_token &stop) {
    RunResult r;
    try {
        r = run(program, args, inputs, limits, stop);
    } catch (const std::system_error &e) {
        const std::string why = program + ": " + e.what();
        const bool missing = e.code() == std::errc::no_such_file_or_directory || e.code() == std::errc::permission_denied ||
                             e.code() == std::errc::not_a_directory || e.code() == std::errc::executable_format_error;
        throw AgeError(missing ? AgeProblem::ProgramMissing : AgeProblem::Failed, why);
    }
    switch (r.end) {
    case RunEnd::Exited: return r;
    case RunEnd::Signalled: throw AgeError(AgeProblem::Killed, "signal " + std::to_string(r.status) + "\n" + detail_of(r.err));
    case RunEnd::TooMuchOutput: throw AgeError(AgeProblem::TooBig);
    case RunEnd::TimedOut: throw AgeError(AgeProblem::TimedOut);
    case RunEnd::Cancelled: throw AgeError(AgeProblem::Cancelled);
    }
    std::unreachable();
}

// age has one exit status for everything, so its words have to be read. The
// shipped version is pinned, and test_age checks every one of these cases.
AgeProblem decrypt_problem(std::string_view err) {
    const auto says = [&](std::string_view s) { return err.contains(s); };
    if (says("matched any of the recipients") || says("did not match any of the recipients")) return AgeProblem::WrongKey;
    if (says("file is passphrase-encrypted")) return AgeProblem::PassphraseNeeded;
    if (says("identit") && says("reading \"")) return AgeProblem::BadIdentity;
    for (const std::string_view s : {"failed to read header", "invalid header intro", "bad header MAC", "failed to read nonce", "unexpected EOF",
                                     "payload chunk", "trailing data", "last chunk is empty", "invalid armor", "recipient block",
                                     "failed to parse X25519 recipient", "failed to parse mlkem768x25519 recipient", "invalid X25519 recipient",
                                     "invalid mlkem768x25519 recipient"})
        if (says(s)) return AgeProblem::Damaged;
    return AgeProblem::Failed;
}

Secret run_decrypt(const std::string &age, std::string_view data, const Secret &keys, const RunLimits &limits, const std::stop_token &stop) {
    // Whatever came out before an error is not authentic as a whole, and must
    // not be shown: it is wiped with r.
    RunResult r = run_tool(age, {"--decrypt", "--identity", input_path(1)}, {data, keys.view()}, limits, stop);
    if (r.status != 0) throw AgeError(decrypt_problem(r.err.view()), detail_of(r.err));
    return std::move(r.out);
}

// Each key as a line of its own, in the order of the callers' list.
struct KeyLines {
    std::vector<std::pair<std::size_t, Secret>> of;      // position in the list, lines

    Secret join(std::size_t from, std::size_t to) const {
        std::size_t size = 0;
        for (std::size_t i = from; i < to; ++i) size += of[i].second.size();
        Secret all;
        all.reserve(size);
        for (std::size_t i = from; i < to; ++i) all.append(of[i].second.view());
        return all;
    }
};

} // namespace

AgeFormat age_format(std::string_view data) {
    if (data.starts_with(kIntro)) return AgeFormat::Binary;
    const std::size_t from = data.substr(0, kArmorSpace + 1).find_first_not_of(kSpace);
    return from != data.npos && data.substr(from).starts_with(kArmorBegin) ? AgeFormat::Armor : AgeFormat::None;
}

RecipientType classify_recipient(std::string_view line) {
    if (line.size() > kMaxRecipientLine) return RecipientType::Unknown;
    if (line.starts_with("AGE-") || line.starts_with("-----BEGIN")) return RecipientType::PrivateKey;
    if (bech32(line, "age", kX25519Bytes)) return RecipientType::X25519;
    if (line.starts_with("age1pq1")) return bech32(line, "age1pq", kHybridBytes) ? RecipientType::Hybrid : RecipientType::Unknown;
    if (line.find_first_of("\r\n") != line.npos) return RecipientType::Unknown;
    // age1NAME1...: a plugin, which age would look up through PATH.
    if (line.starts_with("age1")) return line.substr(4).contains('1') ? RecipientType::Unsupported : RecipientType::Unknown;
    if (line.starts_with("sk-ssh-") || line.starts_with("sk-ecdsa-")) return RecipientType::HardwareKey;
    if (ssh_key(line, "ssh-ed25519", "AAAAC3NzaC1lZDI1NTE5")) return RecipientType::SshEd25519;
    if (ssh_key(line, "ssh-rsa", "AAAAB3NzaC1yc2E")) return RecipientType::SshRsa;
    if (line.starts_with("ecdsa-sha2-") || line.starts_with("ssh-dss ")) return RecipientType::Unsupported;
    return RecipientType::Unknown;
}

std::vector<Recipient> parse_recipients(std::string_view text) {
    std::vector<Recipient> all;
    while (!text.empty()) {
        const std::string_view line = trim(next_line(text));
        if (!line.empty() && !line.starts_with('#')) all.push_back({std::string(line), classify_recipient(line)});
    }
    return all;
}

std::vector<AgeIdentity> parse_identities(std::string_view text) {
    std::vector<AgeIdentity> all;
    std::string claimed;
    while (!text.empty()) {
        const std::string_view line = trim(next_line(text));
        if (line.starts_with(kPublicKey)) claimed = trim(line.substr(kPublicKey.size()));
        if (line.empty() || line.starts_with('#')) continue;
        const std::optional<AgeKeyType> type = identity_type(line);
        if (!type) throw AgeError(AgeProblem::BadIdentity, {}, {all.size()});
        all.push_back({*type, Secret(line), std::exchange(claimed, {})});
    }
    if (all.empty()) throw AgeError(AgeProblem::BadIdentity);
    return all;
}

Age::Age() {
    namespace fs = std::filesystem;
    // Beside this program, also inside an AppImage. Never through PATH.
    std::error_code none;
    const fs::path here = fs::read_symlink("/proc/self/exe", none).parent_path();
    const fs::path installed = (here / "../libexec/notpwdmgr").lexically_normal();
    const bool built = !fs::exists(installed / "age", none);       // running from the build folder
    age_ = built ? here / "bundled-age" : installed / "age";
    keygen_ = built ? here / "bundled-age-keygen" : installed / "age-keygen";
}

bool Age::available() const { return access(age_.c_str(), X_OK) == 0 && access(keygen_.c_str(), X_OK) == 0; }

Secret Age::generate(AgeKeyType type, const std::stop_token &stop) const {
    // Said explicitly, because the default differs between versions of age.
    RunResult r = run_tool(keygen_, {type == AgeKeyType::Hybrid ? "-pq=true" : "-pq=false"}, {}, {.out = kSmallOutput, .time = kKeygenTime}, stop);
    if (r.status != 0) throw AgeError(AgeProblem::Failed, detail_of(r.err));
    const std::vector<AgeIdentity> made = parse_identities(r.out.view());
    const RecipientType wanted = type == AgeKeyType::Hybrid ? RecipientType::Hybrid : RecipientType::X25519;
    if (made.size() != 1 || made[0].type != type || classify_recipient(made[0].public_key) != wanted)
        throw AgeError(AgeProblem::Failed, "unexpected output of age-keygen");
    return std::move(r.out);
}

std::vector<std::string> Age::public_keys(std::string_view identity_text, const std::stop_token &stop) const {
    const std::vector<AgeIdentity> ids = parse_identities(identity_text);
    Secret keys;
    keys.reserve(identity_text.size() + 1);
    for (const AgeIdentity &id : ids) { keys.append(id.key.view()); keys.push_back('\n'); }
    RunResult r = run_tool(keygen_, {"-y"}, {keys.view()}, {.time = kKeygenTime}, stop);
    // parse_identities already checked each private line. A tool failure
    // must not authorize recovery of a valid key.
    if (r.status != 0) throw AgeError(AgeProblem::Failed, detail_of(r.err));
    std::vector<std::string> all;
    for (Recipient &p : parse_recipients(r.out.view())) if (usable(p.type)) all.push_back(std::move(p.text));
    if (all.size() != ids.size()) throw AgeError(AgeProblem::Failed, "unexpected output of age-keygen");
    return all;
}

std::vector<Secret> Age::identity_files(std::string_view text, const std::stop_token &stop) const {
    const std::vector<std::string> keys = public_keys(text, stop);
    std::vector<Secret> all;
    Secret file;
    file.reserve(text.size() + kMaxRecipientLine);
    while (!text.empty() && all.size() < keys.size()) {
        const std::string_view line = trim(next_line(text));
        if (line.empty() || line.starts_with(kPublicKey)) continue;
        if (!line.starts_with('#')) {
            file.append(kPublicKey);
            file.push_back(' ');
            file.append(keys[all.size()]);
            file.push_back('\n');
        }
        file.append(line);
        file.push_back('\n');
        if (line.starts_with('#')) continue;
        all.push_back(file.clone());
        file.clear();
    }
    return all;
}

Secret Age::encrypt(std::string_view plain, const std::vector<std::string> &recipients, AgeFormat format, const std::stop_token &stop) const {
    if (plain.size() > kMaxAgePlain) throw AgeError(AgeProblem::TooBig);
    if (recipients.empty()) throw AgeError(AgeProblem::BadRecipient);
    std::vector<std::size_t> classic;
    std::string lines;
    for (std::size_t i = 0; i < recipients.size(); ++i) {
        const RecipientType type = classify_recipient(recipients[i]);
        if (type == RecipientType::HardwareKey) throw AgeError(AgeProblem::HardwareKey, {}, {i});
        if (type == RecipientType::Unsupported) throw AgeError(AgeProblem::UnsupportedKey, {}, {i});
        if (type == RecipientType::PrivateKey) throw AgeError(AgeProblem::PrivateKeyAsRecipient, {}, {i});
        if (type == RecipientType::Unknown) throw AgeError(AgeProblem::BadRecipient, {}, {i});
        if (!post_quantum(type)) classic.push_back(i);
        lines += recipients[i] + "\n";
    }
    if (!classic.empty() && classic.size() < recipients.size()) throw AgeError(AgeProblem::MixedRecipients, {}, std::move(classic));

    std::vector<std::string> args{"--encrypt"};
    if (format == AgeFormat::Armor) args.emplace_back("--armor");
    args.insert(args.end(), {"--recipients-file", input_path(1)});
    // A stanza is at most a third longer than the key that it is made for.
    std::size_t size = plain.size() + (plain.size() / kChunk + 1) * kTag + lines.size() * 2 + kSmallOutput;
    if (format == AgeFormat::Armor) size = size / 48 * 65 + kSmallOutput;
    RunResult r = run_tool(age_, args, {plain, lines}, {.out = size, .expected_out = size}, stop);
    if (r.status != 0) {
        const std::string detail = detail_of(r.err);
        AgeProblem p = AgeProblem::Failed;
        if (detail.contains("incompatible recipients")) p = AgeProblem::MixedRecipients;
        else if (detail.contains("recipient")) p = AgeProblem::BadRecipient;
        std::vector<std::size_t> which;
        constexpr std::string_view at = "malformed recipient at line ";
        if (const std::size_t pos = detail.find(at); pos != detail.npos) which.push_back(std::strtoul(detail.c_str() + pos + at.size(), nullptr, 10) - 1);
        throw AgeError(p, detail, std::move(which));
    }
    // age skips some SSH keys, such as short RSA ones, with only a warning.
    // Someone who was chosen would then be unable to read the result.
    if (count_recipients(binary_header(r.out.view())) != recipients.size()) throw AgeError(AgeProblem::BadRecipient, detail_of(r.err));
    return std::move(r.out);
}

AgeOpened Age::decrypt(std::string_view data, const std::vector<std::string_view> &identities, const std::stop_token &stop) const {
    if (age_format(data) == AgeFormat::None) throw AgeError(AgeProblem::NotAge);
    if (data.size() / 3 > kMaxAgePlain) throw AgeError(AgeProblem::TooBig);
    AgeOpened opened;
    KeyLines keys;
    for (std::size_t i = 0; i < identities.size(); ++i) {
        try {
            Secret lines;
            lines.reserve(identities[i].size() + 1);
            for (const AgeIdentity &id : parse_identities(identities[i])) { lines.append(id.key.view()); lines.push_back('\n'); }
            keys.of.emplace_back(i, std::move(lines));
        } catch (const AgeError &) {
            opened.unusable.push_back(i);        // one bad key must not hide the good ones
        }
    }
    if (keys.of.empty()) throw AgeError(AgeProblem::BadIdentity, {}, std::move(opened.unusable));

    try {
        opened.plain = run_decrypt(age_, data, keys.join(0, keys.of.size()), {.out = kMaxAgePlain, .expected_out = data.size()}, stop);
    } catch (AgeError &e) {
        e.which = std::move(opened.unusable);
        throw;
    }

    // age does not say which key it used. Asked again with only the header and
    // half of the keys, it fails in a different way when the right one is
    // among them, and no plain text is involved.
    std::size_t from = 0, to = keys.of.size();
    const std::string header = to > 1 ? binary_header(data) + std::string(kNonce, '\0') : std::string();
    try {
        while (to - from > 1) {
            const std::size_t middle = from + (to - from) / 2;
            bool fits = true;
            try {
                run_decrypt(age_, header, keys.join(from, middle), {}, stop);
            } catch (const AgeError &e) {
                if (e.problem != AgeProblem::WrongKey && e.problem != AgeProblem::Damaged) throw;
                fits = e.problem == AgeProblem::Damaged;
            }
            (fits ? to : from) = middle;
        }
        opened.identity = keys.of[from].first;
    } catch (const AgeError &) {
        opened.identity.reset();                 // the plain text is there, and that is what was asked for
    }
    return opened;
}

} // namespace npw
