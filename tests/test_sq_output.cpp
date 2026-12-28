// SPDX-License-Identifier: BSD-3-Clause
// Excerpts from the bundled sq 1.5.1, with only the key headers and relevant
// fields kept from packet dump. No sq executable is needed to run this test.
#include "../src/sq_output.hpp"

#include <iostream>

using namespace npw;

namespace {

int g_failed = 0;
#define CHECK(x) do { if (!(x)) { ++g_failed; std::cerr << "FAIL " << __LINE__ << ": " #x "\n"; } } while (0)

template <class F> bool rejects(F parse) {
    try { parse(); }
    catch (const PgpError &) { return true; }
    return false;
}

// tests/data/pgp/alice.asc. Inspect can list the subkeys in a different
// order from the packets. Match fingerprints, never positions.
constexpr std::string_view kInspect = R"(tests/data/pgp/alice.asc: OpenPGP Certificate.

      Fingerprint: 5852C2D0CA963477DC889674076FA33B662B3B32
  Public-key algo: EdDSA
  Public-key size: 256 bits
            Curve: Ed25519
    Creation time: 2026-12-26 21:21:06 UTC
        Key flags: certification

           Subkey: 0C3D1571FD83B4942570C449FCCCA22BF59CDFEE
  Public-key algo: EdDSA
  Public-key size: 256 bits
            Curve: Ed25519
    Creation time: 2026-12-26 21:21:06 UTC
        Key flags: signing

           Subkey: E98ECAF5EBA543A4EF6A519B411085EF77A481A9
  Public-key algo: ECDH
  Public-key size: 256 bits
            Curve: Curve25519
    Creation time: 2026-12-26 21:21:06 UTC
        Key flags: transport encryption, data-at-rest encryption

           Subkey: 5DE31B8FB022A8D98D7206F276FAAE1C13CDB91C
  Public-key algo: EdDSA
  Public-key size: 256 bits
            Curve: Ed25519
    Creation time: 2026-12-26 21:21:06 UTC
        Key flags: authentication

           UserID: Alice Example
)";

constexpr std::string_view kDump = R"(Public-Key Packet, new CTB, 51 bytes
    Version: 4
    Fingerprint: 5852C2D0CA963477DC889674076FA33B662B3B32
Public-Subkey Packet, new CTB, 51 bytes
    Version: 4
    Fingerprint: 5DE31B8FB022A8D98D7206F276FAAE1C13CDB91C
Public-Subkey Packet, new CTB, 51 bytes
    Version: 4
    Fingerprint: 0C3D1571FD83B4942570C449FCCCA22BF59CDFEE
Public-Subkey Packet, new CTB, 56 bytes
    Version: 4
    Fingerprint: E98ECAF5EBA543A4EF6A519B411085EF77A481A9
)";

void certificate() {
    const PgpIdentity id = sq::read_packets(sq::parse_inspect(kInspect), kDump);
    CHECK(id.keys.size() == 4 && id.primary().version == 4 && id.primary().certifies);
    CHECK(id.primary().algorithm == "EdDSA Ed25519" && id.primary().secret == PgpSecret::None);
    CHECK(id.keys.at(1).authenticates && id.keys.at(2).signs && id.keys.back().encrypts);
    CHECK(id.user_ids.at(0).text == "Alice Example");
    CHECK(rejects([] { sq::read_packets(sq::parse_inspect(kInspect), kDump.substr(0, kDump.rfind("Public-Subkey"))); }));
    std::string old(kDump);
    old.erase(old.find("    Version: "), std::string_view("    Version: 4").size());
    CHECK(rejects([&] { sq::read_packets(sq::parse_inspect(kInspect), old); }));
    std::string missing(kInspect);
    missing.replace(missing.find("Creation time"), 13, "Unknown field");
    CHECK(rejects([&] { sq::parse_inspect(missing); }));
    CHECK(rejects([] { sq::parse_inspect(std::string(kInspect) + "Note: There is another block.\n"); }));
}

// A throwaway v6 secret key. The "Unencrypted" marker is metadata, never
// include actual private material in these fixtures.
void secret() {
    constexpr std::string_view inspect = R"(-: Transferable Secret Key.

      Fingerprint: 6F78C67C35EAAEC23FBAB343C88A4C23CC3D1823E7160ED54C3C70C87A3067D7
  Public-key algo: ML-DSA-65+Ed25519
       Secret key: Unencrypted
    Creation time: 2026-12-28 06:45:54 UTC
  Expiration time: 2029-12-28 00:12:15 UTC (creation time + 2years 11months 30days 9h 16m 45s)
        Key flags: certification

           Subkey: 7E83138E538202B131814697A178D898FD01F34364D8642953E61C35BC84D615
  Public-key algo: ML-KEM-768+X25519
       Secret key: Unencrypted
    Creation time: 2026-12-28 06:45:54 UTC
  Expiration time: 2029-12-28 00:12:15 UTC (creation time + 2years 11months 30days 9h 16m 45s)
        Key flags: transport encryption, data-at-rest encryption
)";
    constexpr std::string_view dump = R"(Secret-Key Packet, new CTB, 2059 bytes
    Version: 6
    Fingerprint: 6F78C67C35EAAEC23FBAB343C88A4C23CC3D1823E7160ED54C3C70C87A3067D7
        Unencrypted
Secret-Subkey Packet, new CTB, 1323 bytes
    Version: 6
    Fingerprint: 7E83138E538202B131814697A178D898FD01F34364D8642953E61C35BC84D615
        Unencrypted
)";
    const PgpIdentity id = sq::read_packets(sq::parse_inspect(inspect), dump);
    CHECK(rejects([&] { sq::read_packets(sq::parse_inspect(inspect), dump.substr(0, dump.rfind("        Unencrypted"))); }));
    CHECK(rejects([&] { sq::read_packets(sq::parse_inspect(inspect), std::string(dump) + std::string(dump.substr(dump.find("Secret-Subkey")))); }));
    CHECK(id.primary().version == 6 && id.primary().secret == PgpSecret::Open);
    const PgpUse encryption = id.status(id.primary().created).encryption;
    CHECK(encryption.open && encryption.post_quantum && !encryption.classic);
    CHECK(last_day(id.expires().value()) == "2029-12-28");
}

void signatures() {
    constexpr std::string_view good = "Authenticated signature made by 5852C2D0CA963477DC889674076FA33B662B3B32 (Alice Example)\n";
    CHECK(rejects([] { sq::parse_verdicts("1\u00a0authenticated signature.\n"); }));
    CHECK(rejects([&] { sq::parse_verdicts(good); }));
    const auto verdicts = sq::parse_verdicts(std::string(good) + "\n1\u00a0authenticated signature.\n");
    CHECK(verdicts.size() == 1 && verdicts.front().verdict == PgpVerdict::Good && verdicts.front().signer == "5852C2D0CA963477DC889674076FA33B662B3B32");
}

} // namespace

int main() {
    certificate();
    secret();
    signatures();
    return g_failed == 0 ? 0 : 1;
}
