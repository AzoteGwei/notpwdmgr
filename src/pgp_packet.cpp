// SPDX-License-Identifier: BSD-3-Clause
// Only the framing of OpenPGP packets (RFC 9580). No cryptography.
#include "pgp.hpp"

#include <algorithm>
#include <array>

namespace npw {
namespace {

constexpr int kSecretKey = 5, kSecretSubkey = 7;

// A cursor that refuses to leave the data.
class Reader {
public:
    explicit Reader(std::string_view s, std::size_t at = 0) : s_(s), at_(at) {}
    std::size_t at() const { return at_; }
    std::size_t left() const { return s_.size() - at_; }
    std::size_t byte() { skip(1); return static_cast<unsigned char>(s_[at_ - 1]); }
    std::size_t number(int bytes) {
        std::size_t n = 0;
        while (bytes-- > 0) n = n << 8 | byte();
        return n;
    }
    void skip(std::size_t n) {
        if (n > left()) throw PgpError(PgpProblem::Damaged, "a packet is cut short");
        at_ += n;
    }

private:
    std::string_view s_;
    std::size_t at_;
};

// A body of unknown size or in pieces is only allowed for data, never for keys.
std::size_t body_size(Reader &r, std::size_t head) {
    if (!(head & 0x40)) {                            // the old format
        const std::size_t type = head & 3;
        return type == 3 ? r.left() : r.number(1 << type);
    }
    const std::size_t first = r.byte();
    if (first < 192) return first;
    if (first < 224) return ((first - 192) << 8) + r.byte() + 192;
    if (first == 255) return r.number(4);
    throw PgpError(PgpProblem::Unsupported, "a packet in pieces");
}

void skip_mpi(Reader &r, int count) {
    while (count-- > 0) r.skip((r.number(2) + 7) / 8);
}

// The part of a version 4 key packet that is not secret.
std::size_t public_size(std::string_view body) {
    constexpr std::size_t created = 4;
    Reader r(body);
    if (r.byte() != 4) throw PgpError(PgpProblem::Unsupported, "not a version 4 key");
    r.skip(created);
    switch (r.byte()) {
    case 1: case 2: case 3: skip_mpi(r, 2); break;                                            // RSA
    case 16: skip_mpi(r, 3); break;                                                           // Elgamal
    case 17: skip_mpi(r, 4); break;                                                           // DSA
    case 18: r.skip(r.byte()); skip_mpi(r, 1); r.skip(r.byte()); break;                       // ECDH: curve, point, KDF
    case 19: case 22: r.skip(r.byte()); skip_mpi(r, 1); break;                                // ECDSA, old Ed25519
    case 25: case 27: r.skip(32); break;                                                      // X25519, Ed25519
    case 26: r.skip(56); break;                                                               // X448
    case 28: r.skip(57); break;                                                               // Ed448
    // Guessing where the secret begins could leave a part of it behind.
    default: throw PgpError(PgpProblem::Unsupported, "an unknown key algorithm");
    }
    return r.at();
}

} // namespace

std::vector<PgpPacket> split_packets(std::string_view binary) {
    std::vector<PgpPacket> all;
    for (Reader r(binary); r.left();) {
        PgpPacket p;
        p.from = r.at();
        const std::size_t head = r.byte();
        if (!(head & 0x80)) throw PgpError(PgpProblem::Damaged, "not a packet");
        p.tag = static_cast<int>(head & 0x40 ? head & 0x3f : head >> 2 & 0xf);
        const std::size_t size = body_size(r, head);
        p.body = r.at();
        r.skip(size);
        p.to = r.at();
        all.push_back(p);
    }
    return all;
}

Secret without_primary_secret(std::string_view key) {
    // Protected, with no cipher, by the S2K "GNU" number 1: there is no secret.
    constexpr std::array<char, 8> dummy{'\xff', 0, 0x65, 0, 'G', 'N', 'U', 1};
    const std::vector<PgpPacket> packets = split_packets(key);
    const auto is_key = [](const PgpPacket &p) { return p.tag == kSecretKey; };
    if (packets.empty() || !is_key(packets.front()) || std::ranges::count_if(packets, is_key) != 1) throw PgpError(PgpProblem::BadKey);
    if (std::ranges::none_of(packets, [](const PgpPacket &p) { return p.tag == kSecretSubkey; }))
        throw PgpError(PgpProblem::Unsupported, "no subkey with a secret");

    const PgpPacket &primary = packets.front();
    const std::string_view body = key.substr(primary.body, primary.to - primary.body);
    const std::string_view open = body.substr(0, public_size(body));
    Secret made;
    made.reserve(key.size() + dummy.size() + 6);
    const std::size_t size = open.size() + dummy.size();
    made.push_back(static_cast<char>(0xc0 | kSecretKey));
    made.push_back('\xff');                          // a length of four bytes follows
    for (int shift = 24; shift >= 0; shift -= 8) made.push_back(static_cast<char>(size >> shift & 0xff));
    made.append(open);
    made.append({dummy.data(), dummy.size()});
    made.append(key.substr(primary.to));
    return made;
}

} // namespace npw
