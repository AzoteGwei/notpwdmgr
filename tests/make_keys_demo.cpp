// SPDX-License-Identifier: BSD-3-Clause
// Writes a vault with keys and recipients, for screenshots and manual tests of
// the Notepad. The keys are made on the spot and belong to nobody. Given a
// folder as well, it writes there what the other side of a conversation has.
#include "pgp.hpp"
#include "age.hpp"
#include "pipe.hpp"
#include "ssh_key.hpp"
#include "vault.hpp"

#include <filesystem>
#include <ctime>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <utility>
#include <vector>
using namespace npw;

namespace {
Fields fields(std::string name, std::string icon = "", std::vector<std::string> tags = {}, std::string descr = "", std::string expires = "") {
    Fields f;
    f.name = std::move(name); f.icon = std::move(icon); f.tags = std::move(tags); f.descr = std::move(descr); f.expires = std::move(expires);
    return f;
}
}

int main(int argc, char **argv) {
    if (argc < 2 || argc > 3) { std::cerr << "usage: make_keys_demo NEW.npw [FOLDER]\n"; return 2; }
    const Age age;
    const Pgp pgp;
    std::filesystem::remove(argv[1]);
    const auto v = Vault::create(argv[1]);
    const auto out = [&](const char *name, std::string_view s) {
        if (argc == 3) std::ofstream(std::filesystem::path(argv[2]) / name, std::ios::binary).write(s.data(), static_cast<std::streamsize>(s.size()));
    };
    const auto age_public = [&](AgeKeyType t, const char *name) {
        const Secret k = age.generate(t);
        out(name, k.view());
        return age.public_keys(k.view()).at(0);
    };

    const Id mine = v->add(kRoot, fields("My keys", "e:🗝️"));
    const Secret classic = age.generate(AgeKeyType::X25519), quantum = age.generate(AgeKeyType::Hybrid);
    v->add(mine, fields("Alice, age"), Kind::Age, classic.view());
    v->add(mine, fields("Alice, age post-quantum"), Kind::Age, quantum.view());
    out("alice.pub", age.public_keys(classic.view()).at(0) + "\n");
    const PgpNewKey own = pgp.generate(PgpProfile::V4, "Alice <alice@example.org>", std::nullopt);
    v->add(mine, fields("Alice, PGP"), Kind::Pgp, std::string(own.key.view()) + "\n" + std::string(own.revocation.view()));
    out("alice.asc", pgp.public_certificate(own.key.view()));

    v->add(mine, fields("Alice, SSH"), Kind::Ssh, new_ssh_key(pgp, "alice@example.org").view());
    if (argc == 3) {                                           // only ssh-keygen can lock a key, and only in a file
        const std::string locked = (std::filesystem::path(argv[2]) / "alice_locked").string();
        std::filesystem::remove(locked);
        const RunResult r = run("/usr/bin/ssh-keygen", {"-q", "-t", "ed25519", "-N", "opensesame", "-C", "alice locked", "-f", locked}, {}, {});
        if (r.status != 0) { std::cerr << r.err.view(); return 1; }
        std::ifstream in(locked, std::ios::binary);
        v->add(mine, fields("Alice, SSH with a passphrase"), Kind::Ssh, std::string(std::istreambuf_iterator<char>(in), {}));
    }

    const Id people = v->add(kRoot, fields("People", "e:👥"));
    const Id bob = v->add(people, fields("Bob", "e:👨", {"family"}, "Compared the fingerprints face to face."));
    v->add(bob, fields("Bob's laptop", "e:💻"), Kind::Recipient, age_public(AgeKeyType::X25519, "bob.key"));
    const PgpNewKey carol = pgp.generate(PgpProfile::V4, "Carol <carol@example.org>", std::nullopt);
    out("carol.key", carol.key.view());
    v->add(people, fields("Carol", "e:👩", {"family", "work"}), Kind::Recipient, pgp.public_certificate(carol.key.view()));
    v->add(people, fields("Dave", "", {"work"}, "", "2026-11-01"), Kind::Recipient, age_public(AgeKeyType::X25519, "dave.key"));
    v->add(people, fields("Erin, post-quantum", "", {"work"}), Kind::Recipient, age_public(AgeKeyType::Hybrid, "erin.key"));
    v->add(people, fields("Frank's security key", "", {"work"}), Kind::Recipient,
           "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fAAAABHNzaDo= frank");
    // Expires before anybody has opened the vault.
    v->add(people, fields("Grace", "", {"work"}), Kind::Recipient,
           pgp.public_certificate(pgp.generate(PgpProfile::V4, "Grace <grace@example.org>", time(nullptr) + 3).key.view()));
    v->add(kRoot, fields("A long letter"), Kind::Memo, "Dear Bob,\nthis is a memo.");
}
