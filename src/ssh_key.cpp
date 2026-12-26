// SPDX-License-Identifier: BSD-3-Clause
#include "ssh_key.hpp"
#include "pgp.hpp"
#include "wiped_memory.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <sys/random.h>
#include <system_error>

namespace npw {
namespace {

constexpr std::string_view kDigits = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
constexpr std::string_view kSpace = " \t\r\n";
constexpr std::string_view kBegin = "-----BEGIN OPENSSH PRIVATE KEY-----", kEnd = "-----END OPENSSH PRIVATE KEY-----";
constexpr std::string_view kMagic("openssh-key-v1\0", 15);
constexpr std::string_view kEd25519 = "ssh-ed25519";
constexpr std::size_t kMaxText = 64u << 10;          // no key is longer
constexpr std::size_t kMaxComment = 256;
constexpr std::size_t kLineWidth = 70;
constexpr std::size_t kHalf = 32;                    // an Ed25519 key is a seed and a point of this size

std::string_view trim(std::string_view s) {
    const std::size_t from = s.find_first_not_of(kSpace);
    return from == s.npos ? std::string_view() : s.substr(from, s.find_last_not_of(kSpace) - from + 1);
}

std::optional<std::size_t> next_number(std::string_view &rest) {
    if (rest.size() < 4) return std::nullopt;
    std::size_t n = 0;
    for (const char c : rest.substr(0, 4)) n = n << 8 | static_cast<unsigned char>(c);
    rest.remove_prefix(4);
    return n;
}

void put_number(Secret &to, std::size_t n) {
    for (int shift = 24; shift >= 0; shift -= 8) to.push_back(static_cast<char>(n >> shift & 0xff));
}
void put_string(Secret &to, std::string_view s) {
    put_number(to, s.size());
    to.append(s);
}

Secret encode_base64(std::string_view s) {
    Secret out;
    for (std::size_t i = 0; i < s.size(); i += 3) {
        const std::string_view three = s.substr(i, 3);
        std::uint32_t bits = 0;
        for (std::size_t k = 0; k < 3; ++k) bits = bits << 8 | (k < three.size() ? static_cast<unsigned char>(three[k]) : 0u);
        for (std::size_t k = 0; k < 4; ++k) out.push_back(k <= three.size() ? kDigits[bits >> (18 - 6 * k) & 0x3f] : '=');
    }
    return out;
}

// How many strings a private key of this type has between its type and its
// comment.
std::optional<int> private_fields(std::string_view type) {
    if (type == kEd25519) return 2;                          // public, private
    if (type == "ssh-rsa") return 6;                         // n, e, d, iqmp, p, q
    if (type.starts_with("ecdsa-sha2-nistp")) return 3;      // curve, public, private
    return std::nullopt;
}

struct Pair {
    Secret seed;
    std::string point;
};
// The key in an unprotected version 4 EdDSA packet: RFC 9580, 5.5.3 and
// 5.5.5.5. sq is asked for exactly this, so anything else is an error.
Pair ed25519_pair(std::string_view packet) {
    constexpr std::size_t created = 4;
    constexpr std::string_view algorithm("\x16\x09\x2b\x06\x01\x04\x01\xda\x47\x0f\x01", 11);       // EdDSA, and the curve
    constexpr std::string_view point_head("\x01\x07\x40", 3), open("\0", 1);
    const auto take = [&](std::size_t n) {
        if (n > packet.size()) throw SshError(SshProblem::Failed, "unexpected output of sq");
        const std::string_view part = packet.substr(0, n);
        packet.remove_prefix(n);
        return part;
    };
    const auto expect = [&](std::string_view what) { if (take(what.size()) != what) throw SshError(SshProblem::Failed, "unexpected output of sq"); };
    expect("\x04");
    take(created);
    expect(algorithm);
    expect(point_head);
    Pair p{Secret(kHalf), std::string(take(kHalf))};
    expect(open);
    // A number: its size in bits, and no zeros in front.
    const std::string_view size = take(2);
    const std::string_view seed = take(((static_cast<unsigned char>(size[0]) * 256u) + static_cast<unsigned char>(size[1]) + 7) / 8);
    if (seed.size() > kHalf) throw SshError(SshProblem::Failed, "unexpected output of sq");
    std::ranges::copy(seed, p.seed.data() + (kHalf - seed.size()));
    return p;
}

} // namespace

std::optional<std::string_view> next_ssh_string(std::string_view &rest) {
    std::string_view after = rest;
    const std::optional<std::size_t> n = next_number(after);
    if (!n || *n > after.size()) return std::nullopt;
    rest = after.substr(*n);
    return after.substr(0, *n);
}

std::optional<Secret> decode_base64(std::string_view s, bool lines) {
    Secret out;
    out.reserve(s.size());
    std::uint32_t bits = 0;
    std::size_t seen = 0, padding = 0;
    for (const char c : s) {
        if (lines && (c == '\n' || c == '\r')) continue;
        ++seen;
        if (c == '=') { ++padding; continue; }
        const std::size_t v = kDigits.find(c);
        if (v == kDigits.npos || padding) return std::nullopt;
        bits = bits << 6 | static_cast<std::uint32_t>(v);
        const std::size_t have = seen * 6 % 8;
        if (have != 6) out.push_back(static_cast<char>(bits >> have & 0xff));
    }
    if (seen % 4 != 0 || padding > 2) return std::nullopt;
    return out;
}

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
    const std::optional<Secret> blob = decode_base64(k.encoded, false);
    if (!blob) return std::nullopt;
    k.blob = blob->view();
    std::string_view rest = k.blob;
    if (next_ssh_string(rest) != k.type || rest.empty()) return std::nullopt;
    while (!rest.empty()) if (!next_ssh_string(rest)) return std::nullopt;       // cut short
    return k;
}

SshPrivateKey parse_ssh_private_key(std::string_view text) {
    const TraceWipe after;
    text = trim(text);
    if (text.size() > kMaxText) throw SshError(SshProblem::BadPrivateKey);
    if (text.starts_with("PuTTY-User-Key-File") || (text.starts_with("-----BEGIN ") && text.substr(0, text.find('\n')).contains("PRIVATE KEY-----") && !text.starts_with(kBegin)))
        throw SshError(SshProblem::UnsupportedKey);
    if (!text.starts_with(kBegin) || !text.ends_with(kEnd) || text.size() < kBegin.size() + kEnd.size()) throw SshError(SshProblem::BadPrivateKey);
    const std::string_view middle = text.substr(kBegin.size(), text.size() - kBegin.size() - kEnd.size());
    const std::optional<Secret> blob = decode_base64(middle, true);
    if (!blob || !blob->view().starts_with(kMagic)) throw SshError(SshProblem::BadPrivateKey);

    // OpenSSH's PROTOCOL.key: how it is locked, how many keys, the public one,
    // the private one.
    std::string_view rest = blob->view().substr(kMagic.size());
    const auto cipher = next_ssh_string(rest), kdf = next_ssh_string(rest), kdf_options = next_ssh_string(rest);
    const auto count = next_number(rest);
    const auto open = next_ssh_string(rest), closed = next_ssh_string(rest);
    if (!cipher || !kdf || !kdf_options || !count || !open || !closed) throw SshError(SshProblem::BadPrivateKey);
    std::string_view fields = *open;
    const auto type = next_ssh_string(fields);
    if (!type) throw SshError(SshProblem::BadPrivateKey);
    if (type->starts_with("sk-")) throw SshError(SshProblem::HardwareKey);
    const std::optional<int> parts = private_fields(*type);
    if (*count != 1 || !parts) throw SshError(SshProblem::UnsupportedKey);

    SshPrivateKey key;
    key.locked = *cipher != "none";
    std::optional<SshKey> known = parse_ssh_key(std::string(*type) + " " + std::string(encode_base64(*open).view()));
    if (!known) throw SshError(SshProblem::BadPrivateKey);
    key.public_key = std::move(*known);
    if (!key.locked) {
        std::string_view inside = *closed;
        const auto check = next_number(inside), again = next_number(inside);
        if (!check || check != again || next_ssh_string(inside) != type) throw SshError(SshProblem::BadPrivateKey);
        for (int i = *parts; i > 0; --i) if (!next_ssh_string(inside)) throw SshError(SshProblem::BadPrivateKey);
        const auto comment = next_ssh_string(inside);
        if (!comment) throw SshError(SshProblem::BadPrivateKey);
        // It becomes part of a line.
        for (const char c : *comment) key.public_key.comment += static_cast<unsigned char>(c) < ' ' || c == '\x7f' ? ' ' : c;
    }

    key.text.reserve(text.size() + 1);
    for (const char c : text) if (c != '\r') key.text.push_back(c);
    key.text.push_back('\n');
    return key;
}

Secret new_ssh_key(const Pgp &pgp, std::string_view comment, const std::stop_token &stop) {
    const TraceWipe after;
    constexpr int secret_key = 5;                    // the packet's number
    constexpr std::size_t block = 8;
    if (comment.size() > kMaxComment || std::ranges::any_of(comment, [](char c) { return static_cast<unsigned char>(c) < ' ' || c == '\x7f'; }))
        throw SshError(SshProblem::BadComment);
    const PgpNewKey made = pgp.generate(PgpProfile::V4, "ssh", {}, stop);          // only its numbers are used
    const Secret binary = pgp.dearmored(made.key.view(), stop);
    const std::vector<PgpPacket> packets = split_packets(binary.view());
    if (packets.empty() || packets.front().tag != secret_key) throw SshError(SshProblem::Failed, "unexpected output of sq");
    const Pair pair = ed25519_pair(binary.view().substr(packets.front().body, packets.front().to - packets.front().body));

    Secret open;
    put_string(open, kEd25519);
    put_string(open, pair.point);
    // The same random number twice shows ssh-keygen that a passphrase was right.
    std::uint32_t check = 0;
    if (getrandom(&check, sizeof check, 0) != static_cast<ssize_t>(sizeof check)) throw std::system_error(errno, std::generic_category(), "getrandom");
    Secret both = pair.seed.clone();
    both.append(pair.point);
    Secret closed;
    put_number(closed, check);
    put_number(closed, check);
    put_string(closed, kEd25519);
    put_string(closed, pair.point);
    put_string(closed, both.view());
    put_string(closed, comment);
    for (char pad = 1; closed.size() % block != 0; ++pad) closed.push_back(pad);

    Secret blob(kMagic);
    put_string(blob, "none");
    put_string(blob, "none");
    put_string(blob, "");
    put_number(blob, 1);
    put_string(blob, open.view());
    put_string(blob, closed.view());
    const Secret encoded = encode_base64(blob.view());
    Secret text(kBegin);
    text.push_back('\n');
    for (std::string_view left = encoded.view(); !left.empty(); left.remove_prefix(std::min(left.size(), kLineWidth))) {
        text.append(left.substr(0, kLineWidth));
        text.push_back('\n');
    }
    text.append(kEnd);
    text.push_back('\n');
    parse_ssh_private_key(text.view());
    return text;
}

} // namespace npw
