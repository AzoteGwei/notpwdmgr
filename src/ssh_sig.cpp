// SPDX-License-Identifier: BSD-3-Clause
#include "ssh_sig.hpp"
#include "pipe.hpp"
#include "wiped_memory.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <format>
#include <system_error>
#include <unistd.h>

namespace npw {
namespace {

constexpr std::string_view kBegin = "-----BEGIN SSH SIGNATURE-----", kEnd = "-----END SSH SIGNATURE-----";
constexpr std::string_view kSpace = " \t\r\n";
constexpr std::size_t kMaxText = 64u << 10;          // no key or signature is longer
constexpr std::size_t kMaxNamespace = 256;
constexpr std::chrono::seconds kShort{30};

std::string_view trim(std::string_view s) {
    const std::size_t from = s.find_first_not_of(kSpace);
    return from == s.npos ? std::string_view() : s.substr(from, s.find_last_not_of(kSpace) - from + 1);
}

// It is going to be an argument of a program, and be shown to the user.
bool good_namespace(std::string_view s) {
    return !s.empty() && s.size() <= kMaxNamespace && std::ranges::none_of(s, [](char c) { return static_cast<unsigned char>(c) < ' ' || c == '\x7f'; });
}

// The character at the front of a text in UTF-8, and its size: 0 when there is none.
std::pair<char32_t, std::size_t> first_character(std::string_view s) {
    const auto byte = [&](std::size_t i) { return static_cast<unsigned char>(s[i]); };
    const std::size_t n = byte(0) < 0x80 ? 1 : (byte(0) & 0xe0) == 0xc0 ? 2 : (byte(0) & 0xf0) == 0xe0 ? 3 : (byte(0) & 0xf8) == 0xf0 ? 4 : 0;
    if (n == 0 || n > s.size()) return {0, 0};
    char32_t c = n == 1 ? byte(0) : byte(0) & (0x7fU >> n);
    for (std::size_t i = 1; i < n; ++i) {
        if ((byte(i) & 0xc0) != 0x80) return {0, 0};
        c = c << 6 | (byte(i) & 0x3fU);
    }
    constexpr std::array<char32_t, 5> smallest{0, 0, 0x80, 0x800, 0x10000};
    if (c < smallest.at(n) || c > 0x10ffff || (c >= 0xd800 && c < 0xe000)) return {0, 0};
    return {c, n};
}

// Characters that nobody sees, or that turn the text around them.
bool invisible(char32_t c) {
    struct Range { char32_t from, to; };
    constexpr std::array ranges{Range{0x80, 0xa0}, Range{0xad, 0xad}, Range{0x34f, 0x34f}, Range{0x61c, 0x61c}, Range{0x115f, 0x1160}, Range{0x17b4, 0x17b5},
                                Range{0x180b, 0x180f}, Range{0x2000, 0x200f}, Range{0x2028, 0x202f}, Range{0x205f, 0x206f}, Range{0x3000, 0x3000}, Range{0x3164, 0x3164},
                                Range{0xfe00, 0xfe0f}, Range{0xfeff, 0xfeff}, Range{0xffa0, 0xffa0}, Range{0xfff0, 0xfffb}, Range{0xe0000, 0xe0fff}};
    return std::ranges::any_of(ranges, [c](Range r) { return c >= r.from && c <= r.to; });
}

// The signer can choose any bytes. "file" with an invisible character behind
// it is another purpose, and must not look like "file".
std::string visible(std::string_view s) {
    std::string out;
    while (!s.empty()) {
        const auto [c, size] = first_character(s);
        if (size == 0) out += std::format("\\x{:02x}", static_cast<unsigned>(static_cast<unsigned char>(s.front())));
        else if (c == '\\') out += "\\\\";
        else if (invisible(c)) out += std::format("\\u{{{:x}}}", static_cast<std::uint32_t>(c));
        else out += s.substr(0, size);
        s.remove_prefix(std::max<std::size_t>(size, 1));
    }
    return out;
}

struct Parts {
    std::string key, name_space;
};
std::optional<Parts> parse_signature(std::string_view text) {
    constexpr std::string_view magic("SSHSIG\0\0\0\1", 10);     // and the version
    text = trim(text);
    if (text.size() > kMaxText || !text.starts_with(kBegin) || !text.ends_with(kEnd) || text.size() < kBegin.size() + kEnd.size()) return std::nullopt;
    const std::optional<Secret> blob = decode_base64(text.substr(kBegin.size(), text.size() - kBegin.size() - kEnd.size()), true);
    if (!blob || !blob->view().starts_with(magic)) return std::nullopt;
    std::string_view rest = blob->view().substr(magic.size());
    const auto key = next_ssh_string(rest), name_space = next_ssh_string(rest);
    if (!key || !name_space || !good_namespace(*name_space)) return std::nullopt;
    return Parts{std::string(*key), std::string(*name_space)};
}

RunResult run_tool(const std::string &program, const std::vector<std::string> &args, const std::vector<std::string_view> &inputs,
                   std::chrono::milliseconds time, const std::stop_token &stop, const SshKeyInMemory *key = nullptr) {
    const RunLimits limits{.out = kMaxText, .time = time};
    RunResult r;
    try {
        r = key ? run_with_ssh_key(program, args, *key, inputs, limits, stop) : run(program, args, inputs, limits, stop);
    } catch (const std::system_error &e) {
        throw SshError(e.code() == std::errc::no_such_file_or_directory ? SshProblem::ProgramMissing : SshProblem::Failed, program + ": " + e.what());
    }
    if (r.end == RunEnd::Cancelled) throw SshError(SshProblem::Cancelled);
    if (r.end == RunEnd::TimedOut) throw SshError(SshProblem::TimedOut);
    if (r.end != RunEnd::Exited) throw SshError(SshProblem::Failed, std::string(r.err.view()));
    return r;
}

} // namespace

bool is_ssh_signature(std::string_view text) { return parse_signature(text).has_value(); }

bool SshSig::available() const { return access(program_.c_str(), X_OK) == 0; }

std::string SshSig::fingerprint(std::string_view key, const std::stop_token &stop) const {
    const std::optional<SshKey> k = parse_ssh_key(key);
    if (!k) throw SshError(SshProblem::BadKey, {}, {0});
    const std::string line = k->type + " " + k->encoded + "\n";
    const RunResult r = run_tool(program_, {"-l", "-f", input_path(0)}, {line}, kShort, stop);
    const std::string_view out = r.out.view();              // 256 SHA256:... no comment (ED25519)
    const std::size_t from = out.find("SHA256:");
    if (r.status == 255 && trim(r.err.view()) == input_path(0) + " is not a public key file.")
        throw SshError(SshProblem::BadKey, std::string(r.err.view()), {0});
    if (r.status != 0 || from == out.npos) throw SshError(SshProblem::Failed, std::string(r.err.view()));
    return std::string(out.substr(from, out.find(' ', from) - from));
}

std::string SshSig::sign(std::string_view data, std::string_view private_key, const std::string &name_space, std::string_view passphrase,
                         const std::stop_token &stop) const {
    const TraceWipe after;
    if (data.size() > kMaxSshData) throw SshError(SshProblem::TooBig);
    if (!good_namespace(name_space)) throw SshError(SshProblem::BadNamespace);
    const SshPrivateKey key = parse_ssh_private_key(private_key);
    Secret line;
    if (key.locked) {
        if (passphrase.empty()) throw SshError(SshProblem::LockedKey);
        // ssh-keygen reads one line of at most 1023 bytes. More would end up in
        // front of the data, and be signed.
        constexpr std::size_t most = 1023;
        if (passphrase.size() > most || passphrase.find_first_of(std::string_view("\r\n\0", 3)) != passphrase.npos) throw SshError(SshProblem::WrongPassphrase);
        line.reserve(passphrase.size() + 1);
        line.append(passphrase);
        line.push_back('\n');
    }
    const SshKeyInMemory in_memory{.private_key = key.text.view(), .passphrase_line = line.view()};
    const RunResult r = run_tool(program_, {"-Y", "sign", "-n", name_space, "-f", input_path(1)}, {data}, {}, stop, &in_memory);
    if (r.status != 0) {
        const std::string_view err = r.err.view();
        if (err.contains("incorrect passphrase")) throw SshError(SshProblem::WrongPassphrase);
        const bool damaged = err.contains("invalid format") || err.contains("error in libcrypto") || err.contains("No private key found");
        throw SshError(damaged ? SshProblem::BadPrivateKey : SshProblem::Failed, std::string(err));
    }
    const std::optional<Parts> made = parse_signature(r.out.view());
    if (!made || made->key != key.public_key.blob || made->name_space != name_space) throw SshError(SshProblem::Failed, "unexpected output of ssh-keygen");
    return std::string(r.out.view());
}

SshVerified SshSig::verify(std::string_view data, std::string_view signature, const std::vector<std::string_view> &keys, const std::stop_token &stop) const {
    const std::optional<Parts> parts = parse_signature(signature);
    if (!parts) throw SshError(SshProblem::NotSignature);
    SshVerified v;
    v.name_space = visible(parts->name_space);
    std::string allowed;
    for (std::size_t i = 0; i < keys.size(); ++i) {
        const std::optional<SshKey> k = parse_ssh_key(keys[i]);
        if (!k) throw SshError(SshProblem::BadKey, {}, {i});
        if (v.signer || k->blob != parts->key) continue;
        v.signer = i;
        allowed = "signer " + k->type + " " + k->encoded + "\n";
    }
    const std::string clean(trim(signature));
    // ssh-keygen compares the keys again: what was parsed here only picks the
    // one to ask about. The data has no time limit, it may be large.
    const std::vector<std::string> args = v.signer
        ? std::vector<std::string>{"-Y", "verify", "-n", parts->name_space, "-s", input_path(1), "-I", "signer", "-f", input_path(2)}
        : std::vector<std::string>{"-Y", "check-novalidate", "-n", parts->name_space, "-s", input_path(1)};
    std::vector<std::string_view> inputs{data, clean};
    if (v.signer) inputs.emplace_back(allowed);
    const RunResult r = run_tool(program_, args, inputs, {}, stop);
    if (r.status == 0) v.verdict = v.signer ? SshVerdict::Good : SshVerdict::UnknownSigner;
    // Anything else, such as an old ssh-keygen without -Y, says nothing about the signature.
    else if (!r.err.view().contains("Signature verification failed") && !r.err.view().contains("Could not verify signature") && !r.out.view().contains("Could not verify signature"))
        throw SshError(SshProblem::Failed, std::string(r.err.view()));
    return v;
}

} // namespace npw
