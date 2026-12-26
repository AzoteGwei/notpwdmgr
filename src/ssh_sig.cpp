// SPDX-License-Identifier: BSD-3-Clause
#include "ssh_sig.hpp"
#include "pipe.hpp"

#include <algorithm>
#include <array>
#include <chrono>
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

// Strict, except for line ends when they are allowed.
std::optional<std::string> base64(std::string_view s, bool lines) {
    constexpr std::string_view digits = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    std::uint32_t bits = 0;
    std::size_t seen = 0, padding = 0;
    for (const char c : s) {
        if (lines && (c == '\n' || c == '\r')) continue;
        ++seen;
        if (c == '=') { ++padding; continue; }
        const std::size_t v = digits.find(c);
        if (v == digits.npos || padding) return std::nullopt;
        bits = bits << 6 | static_cast<std::uint32_t>(v);
        const std::size_t have = seen * 6 % 8;
        if (have != 6) out += static_cast<char>(bits >> have & 0xff);
    }
    if (seen % 4 != 0 || padding > 2) return std::nullopt;
    return out;
}

// SSH writes a string as four bytes of length and the bytes.
std::optional<std::string_view> next_string(std::string_view &rest) {
    if (rest.size() < 4) return std::nullopt;
    std::size_t n = 0;
    for (const char c : rest.substr(0, 4)) n = n << 8 | static_cast<unsigned char>(c);
    if (n > rest.size() - 4) return std::nullopt;
    const std::string_view s = rest.substr(4, n);
    rest.remove_prefix(4 + n);
    return s;
}

struct Parts {
    std::string key, name_space;
};
std::optional<Parts> parse_signature(std::string_view text) {
    constexpr std::string_view magic("SSHSIG\0\0\0\1", 10);     // and the version
    text = trim(text);
    if (text.size() > kMaxText || !text.starts_with(kBegin) || !text.ends_with(kEnd) || text.size() < kBegin.size() + kEnd.size()) return std::nullopt;
    const std::optional<std::string> blob = base64(text.substr(kBegin.size(), text.size() - kBegin.size() - kEnd.size()), true);
    if (!blob || !blob->starts_with(magic)) return std::nullopt;
    std::string_view rest = std::string_view(*blob).substr(magic.size());
    const auto key = next_string(rest), name_space = next_string(rest);
    // It is going to be an argument of a program, and be shown to the user.
    const auto odd = [](char c) { return static_cast<unsigned char>(c) < ' ' || c == '\x7f'; };
    if (!key || !name_space || name_space->empty() || name_space->size() > kMaxNamespace || std::ranges::any_of(*name_space, odd)) return std::nullopt;
    return Parts{std::string(*key), std::string(*name_space)};
}

RunResult run_tool(const std::string &program, const std::vector<std::string> &args, const std::vector<std::string_view> &inputs,
                   std::chrono::milliseconds time, const std::stop_token &stop) {
    RunResult r;
    try {
        r = run(program, args, inputs, {.out = kMaxText, .time = time}, stop);
    } catch (const std::system_error &e) {
        throw SshError(e.code() == std::errc::no_such_file_or_directory ? SshProblem::ProgramMissing : SshProblem::Failed, program + ": " + e.what());
    }
    if (r.end == RunEnd::Cancelled) throw SshError(SshProblem::Cancelled);
    if (r.end == RunEnd::TimedOut) throw SshError(SshProblem::TimedOut);
    if (r.end != RunEnd::Exited) throw SshError(SshProblem::Failed, std::string(r.err.view()));
    return r;
}

} // namespace

std::optional<SshKey> parse_ssh_key(std::string_view line) {
    constexpr std::array<std::string_view, 7> types{"ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
                                                    "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com"};
    line = trim(line);
    if (line.size() > kMaxText || line.find_first_of("\r\n") != line.npos) return std::nullopt;
    SshKey k;
    const std::size_t first = std::min(line.find_first_of(" \t"), line.size());
    k.type = line.substr(0, first);
    if (std::ranges::find(types, k.type) == types.end()) return std::nullopt;
    line = trim(line.substr(first));
    const std::size_t second = std::min(line.find_first_of(" \t"), line.size());
    k.encoded = line.substr(0, second);
    k.comment = trim(line.substr(second));
    std::optional<std::string> blob = base64(k.encoded, false);
    if (!blob) return std::nullopt;
    k.blob = std::move(*blob);
    std::string_view rest = k.blob;
    if (next_string(rest) != k.type || rest.empty()) return std::nullopt;
    while (!rest.empty()) if (!next_string(rest)) return std::nullopt;       // cut short
    return k;
}

bool is_ssh_signature(std::string_view text) { return parse_signature(text).has_value(); }

bool SshSig::available() const { return access(program_.c_str(), X_OK) == 0; }

std::string SshSig::fingerprint(std::string_view key, const std::stop_token &stop) const {
    const std::optional<SshKey> k = parse_ssh_key(key);
    if (!k) throw SshError(SshProblem::BadKey, {}, {0});
    const std::string line = k->type + " " + k->encoded + "\n";
    const RunResult r = run_tool(program_, {"-l", "-f", input_path(0)}, {line}, kShort, stop);
    const std::string_view out = r.out.view();              // 256 SHA256:... no comment (ED25519)
    const std::size_t from = out.find("SHA256:");
    if (r.status != 0 || from == out.npos) throw SshError(SshProblem::BadKey, std::string(r.err.view()), {0});
    return std::string(out.substr(from, out.find(' ', from) - from));
}

SshVerified SshSig::verify(std::string_view data, std::string_view signature, const std::vector<std::string_view> &keys, const std::stop_token &stop) const {
    const std::optional<Parts> parts = parse_signature(signature);
    if (!parts) throw SshError(SshProblem::NotSignature);
    SshVerified v;
    v.name_space = parts->name_space;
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
        ? std::vector<std::string>{"-Y", "verify", "-n", v.name_space, "-s", input_path(1), "-I", "signer", "-f", input_path(2)}
        : std::vector<std::string>{"-Y", "check-novalidate", "-n", v.name_space, "-s", input_path(1)};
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
