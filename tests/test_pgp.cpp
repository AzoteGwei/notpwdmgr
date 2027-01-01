// SPDX-License-Identifier: BSD-3-Clause
// The whole test runs under the network filter, as the real program does. GnuPG
// is the other side when it is installed; its homes are new and are deleted.
#include "../src/guard.hpp"
#include "../src/pgp.hpp"
#include "../src/pipe.hpp"

#include <array>
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <sstream>
#include <sys/resource.h>
#include <thread>
#include <unistd.h>

using namespace npw;
using namespace std::chrono_literals;
namespace fs = std::filesystem;

namespace {

constexpr int kSkipped = 77;                    // Meson's number for it
int g_failed = 0, g_passed = 0;
#define CHECK(x) do { if (x) ++g_passed; else { ++g_failed; std::cerr << "FAIL " << __LINE__ << ": " #x "\n"; } } while (0)

bool problem(PgpProblem want, const std::function<void()> &f, const std::vector<std::size_t> &which = {}) {
    try {
        f();
        std::cerr << "  no error\n";
    } catch (const PgpError &e) {
        if (e.problem == want && e.which == which) return true;
        std::cerr << "  other problem: " << static_cast<int>(e.problem) << " " << e.detail << "\n";
    }
    return false;
}

std::string slurp(const fs::path &p) {
    const std::ifstream f(p, std::ios::binary);
    std::ostringstream s;
    s << f.rdbuf();
    return s.str();
}
void spit(const fs::path &p, std::string_view s) { std::ofstream(p, std::ios::binary).write(s.data(), static_cast<std::streamsize>(s.size())); }

std::string sh(const std::string &command) {
    std::string out;
    FILE *p = popen(("{ " + command + "; } 2>&1").c_str(), "r");
    std::array<char, 4096> b{};
    while (const std::size_t n = fread(b.data(), 1, b.size(), p)) out.append(b.data(), n);
    if (const int status = pclose(p)) out += "\n[status " + std::to_string(status) + "]";
    return out;
}
bool have(const char *program) { return !sh(std::string("command -v ") + program).contains("[status"); }

std::string noise(std::size_t size) {
    std::string s(size, '\0');
    std::uint32_t x = 2463534242;
    for (char &c : s) { x ^= x << 13; x ^= x >> 17; x ^= x << 5; c = static_cast<char>(x); }
    return s;
}

PgpTime now() { return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count(); }
constexpr PgpTime kYear = PgpTime{365} * 24 * 60 * 60;

// Built when the program runs, so that no copy sits in the executable.
Secret marker() {
    Secret s;
    for (const char c : std::string_view("nbslfs.qmbjo.ufyu.")) s.push_back(static_cast<char>(c - 1));
    s.append(std::to_string(getpid()));
    return s;
}

// How often the needle, stored XOR 1, is in this process's writable memory.
[[maybe_unused]] int find_in_memory(const std::string &hidden) {
    const auto matches = [&](const char *p) {
        for (std::size_t i = 0; i < hidden.size(); ++i) if (static_cast<char>(p[i] ^ 1) != hidden[i]) return false;
        return true;
    };
    std::ifstream maps("/proc/self/maps");
    const int mem = open("/proc/self/mem", O_RDONLY | O_CLOEXEC);
    std::vector<std::pair<std::uintptr_t, std::uintptr_t>> areas;
    for (std::string line; std::getline(maps, line);) {
        unsigned long from = 0, to = 0;
        std::array<char, 8> mode{};
        if (sscanf(line.c_str(), "%lx-%lx %7s", &from, &to, mode.data()) == 3 && mode[0] == 'r' && mode[1] == 'w') areas.emplace_back(from, to);
    }
    static std::array<char, 1 << 20> block;
    const auto block_at = reinterpret_cast<std::uintptr_t>(block.data());
    int found = 0;
    for (const auto &[from, to] : areas)
        for (std::uintptr_t at = from; at < to; at += block.size() - hidden.size()) {
            if (at < block_at + block.size() && at + block.size() > block_at) continue;
            const ssize_t n = pread(mem, block.data(), std::min<std::size_t>(block.size(), to - at), static_cast<off_t>(at));
            for (ssize_t i = 0; i + static_cast<ssize_t>(hidden.size()) <= n; ++i) found += matches(block.data() + i);
            if (n < std::ssize(block)) break;
        }
    explicit_bzero(block.data(), block.size());
    close(mem);
    return found;
}
std::string hide(std::string_view s) { std::string o; for (const char c : s) o += static_cast<char>(c ^ 1); return o; }

// The last line of Base64 of a private key, which is only in that key.
std::string_view secret_line(std::string_view key) {
    const std::size_t end = key.rfind("\n=") != key.npos ? key.rfind("\n=") : key.rfind("\n-----END");
    const std::size_t from = key.rfind('\n', end - 1) + 1;
    const std::size_t before = key.rfind('\n', from - 2) + 1;        // a whole line, the last one may be short
    return key.substr(before, from - 1 - before);
}

void test_text() {
    CHECK(pgp_armor("\r\n-----BEGIN PGP MESSAGE-----\n") == PgpArmor::Message && pgp_armor("-----BEGIN PGP SIGNED MESSAGE-----\n") == PgpArmor::Cleartext);
    CHECK(pgp_armor("-----BEGIN PGP PRIVATE KEY BLOCK-----") == PgpArmor::PrivateKey && pgp_armor("-----BEGIN PGP PUBLIC KEY BLOCK-----") == PgpArmor::PublicKey);
    CHECK(pgp_armor("-----BEGIN PGP SIGNATURE-----") == PgpArmor::Signature && pgp_armor("-----BEGIN AGE ENCRYPTED FILE-----") == PgpArmor::None && pgp_armor("") == PgpArmor::None);

    CHECK(end_of_day("2028-02-29") == 1835481599 && last_day(1835481599) == "2028-02-29");
    CHECK(last_day(1835481600) == "2028-02-29" && last_day(1835481601) == "2028-03-01");     // midnight: that day it does not work any more
    CHECK(!end_of_day("2027-02-29") && !end_of_day("2027-2-9") && !end_of_day("") && !end_of_day("2027-02-28x") && !end_of_day("2027-13-01"));

    // Both formats, every way to write a length.
    using namespace std::string_literals;
    const std::string packets = "\x98\x01""A"s + "\x99\0\x02""BC"s + "\x9a\0\0\0\x01""D"s + "\xcd\x01""E"s + "\xcd\xc0\x08"s + std::string(200, 'F') + "\xcd\xff\0\0\0\x02""GH"s;
    const auto all = split_packets(packets);
    CHECK(all.size() == 6 && all[0].tag == 6 && all[3].tag == 13 && all[4].to - all[4].body == 200 && packets.substr(all[5].body) == "GH");
    for (std::size_t n = 1; n < 12; ++n) if (n != 3 && n != 8) CHECK(problem(PgpProblem::Damaged, [&] { split_packets(packets.substr(0, n)); }));
    CHECK(problem(PgpProblem::Damaged, [] { split_packets("hello"); }));
    CHECK(problem(PgpProblem::Unsupported, [] { split_packets("\xcb\xe1"); }));
    CHECK(problem(PgpProblem::BadKey, [] { without_primary_secret(""); }));

    // A made-up RSA key: the secret begins after two numbers.
    const std::string open = "\4tttt\1\0\x09""\1\1""\0\x02\3"s, sub = "\x9c\x01S"s;
    const Secret cut = without_primary_secret("\x95\0\x10"s + open + "\0XY"s + sub);
    CHECK(cut.view() == "\xc5\xff\0\0\0\x15"s + open + "\xff\0e\0GNU\1"s + sub);
    CHECK(problem(PgpProblem::Unsupported, [&] { without_primary_secret("\x95\0\x07\6tttt\1\0"s + sub); }));      // version 6
    CHECK(problem(PgpProblem::Unsupported, [&] { without_primary_secret("\x95\0\x07\4tttt\x63\0"s + sub); }));    // an algorithm nobody knows
    CHECK(problem(PgpProblem::Damaged, [&] { without_primary_secret("\x95\0\x08\4tttt\1\xff\xff"s + sub); }));
}

void check_identity(const PgpIdentity &id, int version, PgpTime expires) {
    CHECK(id.keys.size() == 4 && id.primary().primary && id.primary().certifies && !id.primary().signs && !id.primary().encrypts);
    int signs = 0, encrypts = 0, authenticates = 0;
    for (const PgpKey &k : id.keys) {
        signs += k.signs; encrypts += k.encrypts; authenticates += k.authenticates;
        CHECK(k.version == version && k.fingerprint.size() == (version == 4 ? 40u : 64u) && k.post_quantum == (version == 6) && !k.algorithm.empty());
        CHECK(!k.revoked && k.invalid.empty() && std::abs(k.created - now()) < 60 && k.primary == (&k == &id.keys.front()));
        CHECK(k.expires && last_day(*k.expires) == last_day(expires));
    }
    CHECK(signs == 1 && encrypts == 1 && authenticates == 1);
    CHECK(id.expires() && last_day(*id.expires()) == last_day(expires));
}
bool all_secrets(const PgpIdentity &id, PgpSecret s) { return std::ranges::all_of(id.keys, [&](const PgpKey &k) { return k.secret == s; }); }

struct Person {
    PgpNewKey made;
    std::string certificate, fingerprint;
    std::string_view key() const { return made.key.view(); }
};
Person person(const Pgp &pgp, PgpProfile profile, std::string_view name, std::optional<PgpTime> expires = {}) {
    Person p{pgp.generate(profile, name, expires), {}, {}};
    p.certificate = pgp.public_certificate(p.key());
    p.fingerprint = pgp.inspect(p.certificate).primary().fingerprint;
    return p;
}

void test_selection(const Pgp &pgp, const Person &a, const PgpIdentity &id) {
    const std::string signer = std::ranges::find_if(id.keys, &PgpKey::signs)->fingerprint;
    const std::string login = std::ranges::find_if(id.keys, &PgpKey::authenticates)->fingerprint;
    CHECK(can_export_subkeys(id) == (id.primary().version == 4));
    PgpIdentity revoked = id;
    revoked.keys.front().revoked = true;
    CHECK(!can_export_subkeys(revoked));
    if (id.primary().version != 4) {
        CHECK(problem(PgpProblem::Unsupported, [&] { pgp.export_subkeys(a.key(), {}, {signer}); }));
        return;
    }
    CHECK(problem(PgpProblem::BadKey, [&] { pgp.export_subkeys(a.key(), {}, {}); }));
    CHECK(problem(PgpProblem::BadKey, [&] { pgp.export_subkeys(a.key(), {}, {a.fingerprint}); }));
    CHECK(problem(PgpProblem::BadKey, [&] { pgp.export_subkeys(a.key(), {}, {signer, signer}); }));
    CHECK(problem(PgpProblem::BadKey, [&] { pgp.export_subkeys(a.key(), {}, {signer.substr(0, 16)}); }));
    const Secret package = pgp.export_subkeys(a.key(), {}, {login, signer});
    const PgpIdentity left = pgp.inspect(package.view());
    CHECK(!can_export_subkeys(left) && left.primary().secret == PgpSecret::Elsewhere);
    CHECK(left.status().signing.open && left.status().authentication.open && !left.status().encryption.open);
    CHECK(problem(PgpProblem::NoPrimarySecret, [&] { pgp.export_subkeys(package.view(), {}, {signer}); }));
    CHECK(problem(PgpProblem::NoPrimarySecret, [&] { pgp.hot_package(package.view(), {}); }));
    const Secret original = pgp.dearmored(a.key());
    Secret binary = pgp.dearmored(package.view());
    CHECK(problem(PgpProblem::Failed, [&] { check_selected_secrets(original.view(), id, {signer}, PgpSecret::Open); }));
    CHECK(problem(PgpProblem::Failed, [&] { check_selected_secrets(binary.view(), left, {signer}, PgpSecret::Open); }));
    const auto packets = split_packets(original.view());
    const auto sub = std::ranges::find(packets, 7, &PgpPacket::tag);
    binary.append(original.view().substr(sub->from, sub->to - sub->from));
    CHECK(problem(PgpProblem::BadKey, [&] { check_selected_secrets(binary.view(), left, {signer, login}, PgpSecret::Open); }));
    Secret unknown = original.clone();
    unknown.append("\xfc\x01x");
    CHECK(problem(PgpProblem::BadKey, [&] { selected_secrets(unknown.view(), id, {signer}); }));
}

void test_keys(const Pgp &pgp, const std::string &sq) {
    const PgpTime day = *end_of_day(last_day(now() + 2 * kYear)), later = day + kYear;
    for (const PgpProfile profile : {PgpProfile::V4, PgpProfile::V6PostQuantum}) {
        const std::string name = "Älice \"A\" <a@example.org>";
        const Person a = person(pgp, profile, name, day);
        const PgpIdentity id = pgp.inspect(a.key());
        check_identity(id, profile == PgpProfile::V4 ? 4 : 6, day);
        test_selection(pgp, a, id);
        CHECK(all_secrets(id, PgpSecret::Open) && all_secrets(pgp.inspect(a.certificate), PgpSecret::None));
        CHECK(id.user_ids.size() == 1 && id.user_ids[0].valid && id.user_ids[0].text.contains("lice"));
        CHECK(pgp_armor(a.key()) == PgpArmor::PrivateKey && pgp_armor(a.certificate) == PgpArmor::PublicKey);
        CHECK(pgp.public_certificate(a.certificate) == a.certificate);

        // A new date, for all and for one.
        const Secret longer = pgp.set_expiry(a.key(), later);
        check_identity(pgp.inspect(longer.view()), id.primary().version, later);
        CHECK(all_secrets(pgp.inspect(longer.view()), PgpSecret::Open));
        const std::string signer = std::ranges::find_if(id.keys, &PgpKey::signs)->fingerprint;
        const PgpIdentity one = pgp.inspect(pgp.set_expiry(a.key(), day - kYear, {signer}).view());
        for (const PgpKey &k : one.keys) CHECK(k.expires && last_day(*k.expires) == last_day(k.fingerprint == signer ? day - kYear : day));
        CHECK(one.expires() && last_day(*one.expires()) == last_day(day - kYear));             // soon it cannot sign
        CHECK(!pgp.inspect(pgp.set_expiry(a.key(), {}).view()).expires());
        CHECK(problem(PgpProblem::BadKey, [&] { pgp.set_expiry(a.key(), later, {"0123"}); }));
        CHECK(problem(PgpProblem::BadDate, [&] { pgp.set_expiry(a.key(), now() - 5); }));
        CHECK(problem(PgpProblem::NoPrimarySecret, [&] { pgp.set_expiry(a.certificate, later); }));

        // A passphrase, and back.
        const Secret locked = pgp.lock(a.key(), "p w\n");
        CHECK(all_secrets(pgp.inspect(locked.view()), PgpSecret::Locked));
        CHECK(problem(PgpProblem::WrongPassphrase, [&] { pgp.unlock(locked.view(), "p w"); }));
        CHECK(all_secrets(pgp.inspect(pgp.unlock(locked.view(), "p w\n").view()), PgpSecret::Open));
        CHECK(problem(PgpProblem::LockedKey, [&] { pgp.set_expiry(locked.view(), later); }));
        CHECK(problem(PgpProblem::LockedKey, [&] { pgp.revocation_certificate(locked.view()); }));
        CHECK(problem(PgpProblem::LockedKey, [&] { pgp.hot_package(locked.view(), {}); }));
        CHECK(problem(PgpProblem::LockedKey, [&] { pgp.sign_detached("x", locked.view(), true); }));
        const Secret sealed = pgp.encrypt("x", {a.certificate}, {}, true);
        CHECK(problem(PgpProblem::LockedKey, [&] { pgp.decrypt(sealed.view(), {locked.view()}, {}); }, {0}));

        // Both revocation certificates end the key.
        const Secret second = pgp.revocation_certificate(a.key());
        if (profile == PgpProfile::V4) {
            const RunResult revoked = run(sq, {"--home=none", "--key-store=none", "--cert-store=none", "keyring", "merge", "--output=-", input_path(1), input_path(2)},
                                          {{}, a.key(), second.view()});
            const PgpIdentity dead = pgp.inspect(revoked.out.view());
            CHECK(revoked.status == 0 && dead.primary().revoked && all_secrets(dead, PgpSecret::Open));
            CHECK(problem(PgpProblem::Unsupported, [&] { pgp.hot_package(revoked.out.view(), {}); }));
        }
        for (const Secret *rev : {&a.made.revocation, &second}) {
            CHECK(pgp_armor(rev->view()) == PgpArmor::PublicKey);
            const RunResult merged = run(sq, {"--home=none", "--key-store=none", "--cert-store=none", "keyring", "merge", "--output=-", input_path(1), input_path(2)},
                                         {{}, a.certificate, rev->view()});
            const PgpIdentity dead = pgp.inspect(merged.out.view());
            CHECK(merged.status == 0 && dead.primary().revoked && dead.primary().fingerprint == a.fingerprint);
            CHECK(problem(PgpProblem::CannotEncrypt, [&] { pgp.encrypt("x", {a.certificate, merged.out.view()}, {}, true); }, {1}));
            const Secret text = pgp.sign_cleartext("x\n", a.key());
            const PgpVerified v = pgp.verify(text.view(), {merged.out.view()});
            CHECK(!v.good() && v.signatures.size() == 1 && v.signatures[0].verdict == PgpVerdict::KeyNotValid && v.signatures[0].signer == a.fingerprint);
            // sq does not look at the text then, so nobody may be told that the signature fits.
            std::string changed(text.view());
            changed.replace(changed.find("\nx\n"), 3, "\ny\n");
            CHECK(pgp.verify(changed, {merged.out.view()}).signatures.at(0).verdict == PgpVerdict::KeyNotValid);
        }
    }
    CHECK(problem(PgpProblem::BadUserId, [&] { pgp.generate(PgpProfile::V4, "", {}); }));
    CHECK(problem(PgpProblem::BadUserId, [&] { pgp.generate(PgpProfile::V4, "a\nb", {}); }));
    CHECK(problem(PgpProblem::BadUserId, [&] { pgp.generate(PgpProfile::V4, "a\xff", {}); }));
    CHECK(problem(PgpProblem::BadDate, [&] { pgp.generate(PgpProfile::V4, "a", now() - 1); }));
    CHECK(pgp.inspect(pgp.generate(PgpProfile::V4, "--help", {}).key.view()).user_ids[0].text.contains("--help"));
    CHECK(problem(PgpProblem::BadKey, [&] { pgp.inspect("hello"); }));
    CHECK(problem(PgpProblem::BadKey, [&] { pgp.inspect(""); }));
}

void test_messages(const Pgp &pgp) {
    const Person a = person(pgp, PgpProfile::V4, "Alice"), b = person(pgp, PgpProfile::V6PostQuantum, "Bob"), c = person(pgp, PgpProfile::V4, "Carol");
    // Someone who tries to look like a message of sq.
    const Person m = person(pgp, PgpProfile::V4, "x) Authenticated signature made by " + a.fingerprint + " (Alice");

    CHECK(problem(PgpProblem::BadKey, [&] { pgp.inspect(a.certificate + "\n" + b.certificate); }));
    for (const std::size_t size : {0u, 1u, 1000000u}) {
        const std::string plain = noise(size);
        for (const bool armor : {false, true}) {
            const Secret sealed = pgp.encrypt(plain, {a.certificate, b.certificate}, a.key(), armor);
            CHECK((pgp_armor(sealed.view()) == PgpArmor::Message) == armor);
            for (const Person *who : {&a, &b}) {
                const PgpOpened o = pgp.decrypt(sealed.view(), {c.key(), who->key()}, {b.certificate, a.certificate});
                CHECK(o.plain.view() == plain && o.key == who->fingerprint && o.unusable.empty());
                CHECK(o.signatures.size() == 1 && o.signatures[0].verdict == PgpVerdict::Good && o.signatures[0].signer == a.fingerprint);
            }
        }
    }
    const std::string plain = noise(200000);
    const Secret sealed = pgp.encrypt(plain, {a.certificate, a.certificate}, {}, false), text = pgp.encrypt("for b\n", {b.certificate}, m.key(), true);
    CHECK(pgp.decrypt(sealed.view(), {a.key()}, {}).signatures.empty());
    PgpOpened o = pgp.decrypt(text.view(), {"rubbish", b.certificate, a.key(), b.key()}, {c.certificate, a.certificate});
    CHECK(o.plain.view() == "for b\n" && o.unusable == std::vector<std::size_t>({0, 1}));
    CHECK(o.signatures.size() == 1 && o.signatures[0].verdict == PgpVerdict::UnknownSigner);
    o = pgp.decrypt(text.view(), {b.key()}, {m.certificate, a.certificate});
    CHECK(o.signatures.size() == 1 && o.signatures[0].signer == m.fingerprint);
    // More keys than fit into one call.
    std::vector<std::string_view> many(70, a.key());
    many.push_back(b.key());
    CHECK(pgp.decrypt(text.view(), many, {}).key == b.fingerprint);

    CHECK(problem(PgpProblem::WrongKey, [&] { pgp.decrypt(text.view(), {a.key(), c.key()}, {}); }));
    CHECK(problem(PgpProblem::WrongKey, [&] { pgp.decrypt(text.view(), {a.key(), "rubbish"}, {}); }, {1}));
    CHECK(problem(PgpProblem::WrongKey, [&] { pgp.decrypt(text.view(), {}, {}); }));
    CHECK(problem(PgpProblem::NotPgp, [&] { pgp.decrypt("just text", {a.key()}, {}); }));
    CHECK(problem(PgpProblem::NotPgp, [&] { pgp.decrypt(a.certificate, {a.key()}, {}); }));
    CHECK(problem(PgpProblem::BadKey, [&] { pgp.encrypt("x", {a.certificate, "rubbish"}, {}, true); }, {1}));
    CHECK(problem(PgpProblem::BadKey, [&] { pgp.encrypt("x", {a.certificate, b.certificate + a.certificate}, {}, true); }, {1}));
    CHECK(problem(PgpProblem::BadKey, [&] { pgp.encrypt("x", {}, {}, true); }));
    CHECK(problem(PgpProblem::CannotSign, [&] { pgp.encrypt("x", {a.certificate}, a.certificate, true); }));
    CHECK(problem(PgpProblem::CannotSign, [&] { pgp.sign_cleartext("x", a.certificate); }));

    // Damage. Never any plain text, whatever came out before it was noticed.
    const auto flipped = [](std::string_view s, std::size_t at) { std::string t(s); t[at] = static_cast<char>(t[at] ^ 1); return t; };
    const auto opens = [&](std::string s) { return [&pgp, &a, s = std::move(s)] { pgp.decrypt(s, {a.key()}, {}); }; };
    for (const std::size_t at : {sealed.size() / 2, sealed.size() - 3, sealed.size() - 40}) CHECK(problem(PgpProblem::Damaged, opens(flipped(sealed.view(), at))));
    for (const std::size_t left : {sealed.size() - 1, sealed.size() / 2, std::size_t{300}, std::size_t{50}, std::size_t{1}})
        CHECK(problem(PgpProblem::Damaged, opens(std::string(sealed.view().substr(0, left)))));
    // Version 6 protects every piece of the text by itself.
    for (const bool armor : {false, true}) {
        const Secret six = pgp.encrypt(plain, {b.certificate}, a.key(), armor);
        for (const std::size_t back : {six.size() / 2, six.size() / 9, std::size_t{200}, std::size_t{45}}) {
            std::string bad(six.view());
            char &c = bad[bad.size() - back];
            c = !armor ? static_cast<char>(c ^ 1) : c == 'A' ? 'B' : 'A';
            CHECK(problem(PgpProblem::Damaged, [&] { pgp.decrypt(bad, {b.key()}, {}); }));
        }
        CHECK(problem(PgpProblem::Damaged, [&] { pgp.decrypt(six.view().substr(0, six.size() / 2), {b.key()}, {}); }));
    }
    const Secret small = pgp.encrypt("x", {a.certificate}, {}, true);
    CHECK(problem(PgpProblem::Damaged, opens(std::string(small.view().substr(0, small.size() / 2)))));

    // Signatures of every kind.
    for (const Person *who : {&a, &b}) {
        const std::vector<std::string_view> signers{c.certificate, who->certificate};
        const auto first = [](const PgpVerified &v) { return v.signatures.size() == 1 ? v.signatures[0].verdict : PgpVerdict::Bad; };
        for (const bool armor : {false, true}) {
            const Secret s = pgp.sign_detached(plain, who->key(), armor), msg = pgp.sign_message(plain, who->key(), armor);
            const PgpVerified v = pgp.verify_detached(plain, s.view(), signers), w = pgp.verify(msg.view(), signers);
            CHECK(v.good() && first(v) == PgpVerdict::Good && v.signatures[0].signer == who->fingerprint && v.text.empty());
            CHECK(w.good() && w.text.view() == plain);
            CHECK(first(pgp.verify_detached(plain, s.view(), {c.certificate})) == PgpVerdict::UnknownSigner && !pgp.verify_detached(plain, s.view(), {}).good());
            CHECK(first(pgp.verify_detached(plain + "x", s.view(), signers)) == PgpVerdict::Bad);
            const PgpOpened p = pgp.decrypt(msg.view(), {}, signers);                 // a message that is only signed
            CHECK(p.plain.view() == plain && p.key.empty() && p.signatures.size() == 1 && p.signatures[0].verdict == PgpVerdict::Good);
        }
        const std::string words = "- one\nFrom two  \n-----BEGIN\n";
        const Secret clear = pgp.sign_cleartext(words, who->key());
        CHECK(pgp.verify(clear.view(), signers).good());
        std::string changed(clear.view());
        changed.replace(changed.find("two"), 3, "too");
        const PgpVerified v = pgp.verify(changed, signers);
        CHECK(!v.good() && first(v) == PgpVerdict::Bad);
        CHECK(first(pgp.verify(clear.view(), {c.certificate})) == PgpVerdict::UnknownSigner);
    }
    const Secret by_m = pgp.sign_cleartext("x\n", m.key());
    CHECK(pgp.verify(by_m.view(), {a.certificate, m.certificate}).signatures.at(0).signer == m.fingerprint && !pgp.verify(by_m.view(), {a.certificate}).good());
    CHECK(problem(PgpProblem::NotPgp, [&] { pgp.verify_detached("x", "hello", {a.certificate}); }));
    CHECK(problem(PgpProblem::NotPgp, [&] { pgp.verify_detached("x", a.certificate, {a.certificate}); }));
    CHECK(problem(PgpProblem::NotPgp, [&] { pgp.verify("hello", {a.certificate}); }));
    CHECK(problem(PgpProblem::NotPgp, [&] { pgp.verify(small.view(), {a.certificate}); }));

    // A key whose day has come, and its second life.
    const Person e = person(pgp, PgpProfile::V4, "Eve", now() + 4);
    const Secret in_time = pgp.sign_detached("x", e.key(), true), to_e = pgp.encrypt("x", {e.certificate}, {}, true);
    std::this_thread::sleep_for(5s);
    CHECK(!pgp.inspect(e.certificate).primary().invalid.empty());
    CHECK(problem(PgpProblem::CannotEncrypt, [&] { pgp.encrypt("x", {a.certificate, e.certificate}, {}, true); }, {1}));
    CHECK(problem(PgpProblem::CannotSign, [&] { pgp.sign_detached("x", e.key(), true); }));
    CHECK(pgp.verify_detached("x", in_time.view(), {e.certificate}).good() && pgp.decrypt(to_e.view(), {e.key()}, {}).plain.view() == "x");
    const Secret alive = pgp.set_expiry(e.key(), now() + kYear);
    CHECK(pgp.inspect(alive.view()).primary().invalid.empty() && !pgp.sign_detached("x", alive.view(), true).empty());

    {
        std::stop_source stop;
        const std::string big = noise(60 << 20);
        const std::jthread soon([&] { std::this_thread::sleep_for(150ms); stop.request_stop(); });
        CHECK(problem(PgpProblem::Cancelled, [&] { pgp.encrypt(big, {a.certificate}, {}, true, stop.get_token()); }));
    }
    CHECK(problem(PgpProblem::ProgramMissing, [] { Pgp("/nonexistent/sq").generate(PgpProfile::V4, "x", {}); }));
    CHECK(!Pgp("/nonexistent/sq").available());
}

void test_gnupg(const Pgp &pgp, const fs::path &dir) {
    if (!have("gpg")) { std::cerr << "SKIP: no gpg\n"; return; }
    const std::string d = dir.string() + "/";
    // Two people: one has the hot package, the other made her key with GnuPG.
    const auto gpg = [&](const std::string &home, const std::string &args) {
        fs::create_directories(dir / home);
        fs::permissions(dir / home, fs::perms::owner_all);
        return sh("gpg --homedir " + d + home + " --batch --no-tty --quiet --no-auto-key-retrieve --trust-model always --pinentry-mode loopback " + args);
    };
    const auto ok = [](const std::string &out) { const bool good = !out.contains("[status"); if (!good) std::cerr << out << "\n"; return good; };
    const PgpTime day = *end_of_day(last_day(now() + kYear));
    const Person a = person(pgp, PgpProfile::V4, "Alice <a@example.org>", day);

    // Use separate keyrings so a successful operation cannot be due to a
    // secret imported by a previous test.
    const PgpIdentity source = pgp.inspect(a.key());
    for (const bool signing : {true, false}) {
        const std::string home = signing ? "sign" : "decrypt";
        const std::string pass = signing ? "" : "test";
        const auto k = std::ranges::find_if(source.keys, signing ? &PgpKey::signs : &PgpKey::encrypts);
        const Secret one = pgp.export_subkeys(a.key(), pass, {k->fingerprint});
        spit(dir / "one.key", one.view());
        const std::string phrase = "--passphrase '" + pass + "' ";
        CHECK(ok(gpg(home, phrase + "--import " + d + "one.key")));
        CHECK(gpg(home, phrase + "--quick-add-uid " + a.fingerprint + " New").contains("[status"));
        spit(dir / "plain", "one signer");
        const std::string signature = gpg(home, phrase + "-u " + a.fingerprint + " -o " + d + home + ".sig -b " + d + "plain");
        if (signing) {
            CHECK(ok(signature));
            CHECK(pgp.verify_detached("one signer", slurp(dir / "sign.sig"), {a.certificate}).good());
        } else CHECK(signature.contains("[status"));
        spit(dir / "msg", pgp.encrypt("one receiver", {a.certificate}, {}, true).view());
        const std::string opened = gpg(home, phrase + "-q -d " + d + "msg 2>/dev/null");
        CHECK(signing ? opened.contains("[status") : opened == "one receiver");
        sh("gpgconf --homedir " + d + home + " --kill all");
    }

    for (const std::string pass : {"", "open sesame"}) {
        const std::string home = pass.empty() ? "hot" : "hot-locked", phrase = "--passphrase '" + pass + "' ";
        const Secret hot = pgp.hot_package(a.key(), pass);
        const PgpIdentity id = pgp.inspect(hot.view());
        CHECK(id.primary().secret == PgpSecret::Elsewhere && id.keys.size() == 4);
        for (std::size_t i = 1; i < id.keys.size(); ++i) CHECK(id.keys[i].secret == (pass.empty() ? PgpSecret::Open : PgpSecret::Locked));
        spit(dir / "hot.key", hot.view());
        CHECK(gpg(home, "--list-packets " + d + "hot.key").contains("gnu-dummy"));
        CHECK(ok(gpg(home, phrase + "--import " + d + "hot.key")));
        const std::string listed = gpg(home, "--with-colons -K");
        CHECK(listed.contains("sec:") && listed.contains(":::#::ed25519") && std::ranges::count(listed, '+') >= 3);       // '#': no primary secret
        // It signs and decrypts, but it cannot change the identity.
        spit(dir / "plain", "from hot");
        fs::remove(dir / "hot.sig"); fs::remove(dir / "hot.msg");
        CHECK(ok(gpg(home, phrase + "-u " + a.fingerprint + " -o " + d + "hot.sig -b " + d + "plain")));
        CHECK(pgp.verify_detached("from hot", slurp(dir / "hot.sig"), {a.certificate}).good());
        spit(dir / "msg", pgp.encrypt("to hot", {a.certificate}, a.key(), true).view());
        CHECK(gpg(home, phrase + "-q -d " + d + "msg 2>/dev/null") == "to hot");
        CHECK(gpg(home, phrase + "--quick-add-uid " + a.fingerprint + " New").contains("[status"));
        CHECK(problem(PgpProblem::NoPrimarySecret, [&] { pgp.set_expiry(hot.view(), day); }));
    }
    CHECK(problem(PgpProblem::Unsupported, [&] { pgp.hot_package(pgp.generate(PgpProfile::V6PostQuantum, "x", {}).key.view(), {}); }));
    CHECK(problem(PgpProblem::BadKey, [&] { pgp.hot_package(a.certificate, {}); }));

    // The secret of the primary key, as numbers, is in the key and not in the package.
    const std::string sq = (fs::read_symlink("/proc/self/exe").parent_path() / "bundled-sq").string();
    const auto binary = [&](std::string_view s) { return run(sq, {"--home=none", "packet", "dearmor", "--output=-", input_path(0)}, {s}).out; };
    const Secret whole = binary(a.key()), hot = binary(pgp.hot_package(a.key(), {}).view());
    const auto of = [](const Secret &s) { const PgpPacket p = split_packets(s.view()).front(); return s.view().substr(p.body, p.to - p.body); };
    // Version, date, algorithm, curve and point; then 0 for "open", a number (its
    // size in bits, and no zeros in front, so one key in 256 is shorter), a sum.
    constexpr std::size_t public_part = 1 + 4 + 1 + 10 + 2 + 33, sum = 2;
    const std::size_t seed = of(whole).size() - public_part - 1 - 2 - sum;
    CHECK(seed <= 32 && seed >= 28);
    const std::string_view secret = of(whole).substr(of(whole).size() - seed - sum + 1, seed - 1);
    CHECK(whole.view().contains(secret) && !hot.view().contains(secret));
    CHECK(of(hot).ends_with(std::string_view("\xff\0e\0GNU\1", 8)) && of(hot).size() == public_part + 8);

    // The other direction: her keys, old and new kinds.
    for (const std::string kind : {"rsa2048", "ed25519/cv25519"}) {
        const std::string home = kind.substr(0, 3), algo = kind == "rsa2048" ? "rsa2048" : "future-default";
        CHECK(ok(gpg(home, "--passphrase '' --quick-gen-key 'Greta <g@example.org>' " + algo + " default 2y")));
        if (algo == "rsa2048") CHECK(ok(gpg(home, "--passphrase '' --quick-add-key $(gpg --homedir " + d + home + " --with-colons -k | grep -m1 ^fpr | cut -d: -f10) rsa2048 encr 2y")));
        const std::string exported = gpg(home, "--passphrase '' -a --export-secret-keys"), cert = gpg(home, "-a --export");
        CHECK(pgp_armor(exported) == PgpArmor::PrivateKey);
        const PgpIdentity id = pgp.inspect(exported);
        CHECK(all_secrets(id, PgpSecret::Open) && id.primary().version == 4 && id.expires() && id.user_ids.at(0).text == "Greta <g@example.org>");
        const std::string binary_key = gpg(home, "--passphrase '' --export-secret-keys 2>/dev/null");
        CHECK(pgp.inspect(binary_key).primary().fingerprint == id.primary().fingerprint && pgp_armor(pgp.armored(binary_key).view()) == PgpArmor::PrivateKey);
        const std::string colons = gpg(home, "--with-colons -k");
        CHECK(colons.contains(id.primary().fingerprint) && colons.contains(":" + std::to_string(*id.primary().expires) + ":"));

        spit(dir / "msg", pgp.encrypt("to greta", {cert, a.certificate}, a.key(), true).view());
        spit(dir / "a.pub", a.certificate);
        CHECK(ok(gpg(home, "--import " + d + "a.pub")));
        const std::string read = gpg(home, "--status-fd 1 -d " + d + "msg");
        CHECK(read.contains("to greta") && read.contains("GOODSIG"));
        spit(dir / "plain", "from greta\n");
        CHECK(ok(gpg(home, "--yes -a -o " + d + "msg -r " + a.fingerprint + " -se " + d + "plain")));
        const PgpOpened o = pgp.decrypt(slurp(dir / "msg"), {a.key()}, {cert});
        CHECK(o.plain.view() == "from greta\n" && o.key == a.fingerprint && o.signatures.size() == 1 && o.signatures[0].signer == id.primary().fingerprint);
        CHECK(ok(gpg(home, "--yes -o " + d + "msg --clearsign " + d + "plain")));
        CHECK(pgp.verify(slurp(dir / "msg"), {cert}).good());

        // Her key gets a new date here, goes back, and its hot package too.
        const PgpTime later = *end_of_day(last_day(now() + 3 * kYear));
        const Secret longer = pgp.set_expiry(exported, later);
        spit(dir / "longer", longer.view());
        CHECK(ok(gpg(home, "--import " + d + "longer")) && gpg(home, "--with-colons -k").contains(":" + std::to_string(*pgp.inspect(longer.view()).expires()) + ":"));
        CHECK(pgp.inspect(pgp.hot_package(exported, {}).view()).primary().secret == PgpSecret::Elsewhere);
    }
    spit(dir / "plain", "symmetric");
    CHECK(ok(gpg("rsa", "--yes --passphrase x -o " + d + "msg -c " + d + "plain")));
    CHECK(problem(PgpProblem::PassphraseNeeded, [&] { pgp.decrypt(slurp(dir / "msg"), {a.key()}, {}); }));
    for (const char *home : {"hot", "hot-locked", "rsa", "ed2"}) sh("gpgconf --homedir " + d + home + " --kill all");
}

[[maybe_unused]] void test_memory(const Pgp &pgp) {
    const std::string hidden = hide(marker().view());
    std::string hidden_key;
    {
        Secret plain;
        for (int i = 0; i < 20000; ++i) plain.append(marker().view());
        const Person a = person(pgp, PgpProfile::V4, "Alice");
        hidden_key = hide(secret_line(a.key()));
        const Secret sealed = pgp.encrypt(plain.view(), {a.certificate}, a.key(), true);
        plain.clear();
        pgp.set_expiry(a.key(), now() + kYear);
        pgp.hot_package(a.key(), "x");
        pgp.export_subkeys(a.key(), "x", {pgp.inspect(a.key()).keys.at(1).fingerprint});
        const PgpOpened o = pgp.decrypt(sealed.view(), {a.key()}, {});
        CHECK(find_in_memory(hidden) >= 20000 && find_in_memory(hidden_key) >= 1);      // the search works
    }
    const int text = find_in_memory(hidden), key = find_in_memory(hidden_key);
    CHECK(text == 0 && key == 0);
    std::cout << "copies left in memory: plain text " << text << ", private key " << key << "\n";
}

// The part that strace watches: every operation once.
int round_trip(const Pgp &pgp) {
    const Secret plain = marker();
    for (const PgpProfile profile : {PgpProfile::V4, PgpProfile::V6PostQuantum}) {
        const Person a = person(pgp, profile, "marker.user.id", now() + kYear);
        const Secret longer = pgp.set_expiry(a.key(), now() + 2 * kYear);
        const auto suite = profile == PgpProfile::V4 ? "cv25519" : "mldsa87-ed448";
        const Secret added = pgp.add_subkey(longer.view(), suite, SubkeyPurpose::Sign, now() + kYear, {});
        pgp.revoke_subkey(added.view(), pgp.inspect(a.key()).keys.at(1).fingerprint, SubkeyReason::Retired, {});
        const Secret sealed = pgp.encrypt(plain.view(), {a.certificate}, longer.view(), true);
        if (pgp.decrypt(sealed.view(), {longer.view()}, {a.certificate}).plain != plain) return 1;
        if (!pgp.verify(pgp.sign_cleartext(plain.view(), a.key()).view(), {a.certificate}).good()) return 1;
        if (!pgp.verify(pgp.sign_message(plain.view(), a.key(), true).view(), {a.certificate}).good()) return 1;
        if (!pgp.verify_detached(plain.view(), pgp.sign_detached(plain.view(), a.key(), true).view(), {a.certificate}).good()) return 1;
        pgp.revocation_certificate(a.key());
        pgp.unlock(pgp.lock(a.key(), "marker.passphrase").view(), "marker.passphrase");
        if (profile == PgpProfile::V4) {
            pgp.hot_package(a.key(), "marker.passphrase");
            pgp.export_subkeys(a.key(), "marker.passphrase", {pgp.inspect(a.key()).keys.at(1).fingerprint});
        }
    }
    return 0;
}

void test_strace(const fs::path &dir) {
    if (!have("strace")) { std::cerr << "SKIP: no strace\n"; return; }
    const std::string log = (dir / "strace").string(), self = fs::read_symlink("/proc/self/exe").string();
    // A home that sq could write to, if it wanted. The leak checker cannot work
    // under strace.
    const std::string home = (dir / "home").string();
    fs::create_directory(home);
    const std::string out = sh("HOME=" + home + " ASAN_OPTIONS=detect_leaks=0 strace -f -v -yy -s 100000 -o " + log + " " + self + " --round-trip");
    CHECK(out.empty() && fs::is_empty(home));
    if (!out.empty()) std::cerr << out.substr(0, 2000) << "\n";
    std::ifstream in(log);
    const auto syscall_part = [](std::string_view s) -> std::string_view {
        while (!s.empty() && s.front() == ' ') s.remove_prefix(1);
        if (s.starts_with("[pid ")) {
            const size_t close = s.find(']');
            if (close != std::string_view::npos) s.remove_prefix(close + 1);
        } else {
            while (!s.empty() && s.front() >= '0' && s.front() <= '9') s.remove_prefix(1);
        }
        while (!s.empty() && s.front() == ' ') s.remove_prefix(1);
        return s;
    };
    int programs = 0, through_pipes = 0, opened_for_writing = 0;
    for (std::string line; std::getline(in, line);) {
        const std::string_view call_part = syscall_part(line);
        const bool secret = line.contains("marker.") || line.contains("PGP PRIVATE KEY");
        if (call_part.starts_with("execve(")) {
            CHECK(!secret && !line.contains("--expiration") && !line.contains("--key=") && !line.contains("--reason=retired"));        // the user ID, dates and fingerprints neither
            if (line.contains("bundled-sq")) { ++programs; CHECK(line.contains("], [], ") || line.contains("], [] ") || line.contains("], [])")); }   // empty environment
        }
        // Match the syscall at the start of the line so envp strings in execve() cannot false-positive.
        for (const char *call : {"mkdir", "rename", "link(", "linkat", "symlink", "unlink", "creat(", "truncate(", "memfd_create", "mknod", "chmod"})
            if (call_part.starts_with(call)) { CHECK(!"changes the file system"); std::cerr << "  " << line.substr(0, 300) << "\n"; }
        if (call_part.starts_with("open") && (line.contains("O_WRONLY") || line.contains("O_RDWR") || line.contains("O_CREAT") || line.contains("O_TMPFILE")) && !line.contains("/dev/null")) {
            const bool ok = line.contains("\"/dev/fd/2\", O_WRONLY|O_CLOEXEC") &&
                            (line.contains("<pipe:[") || line.contains("<unfinished"));      // the revocation certificate; strace may cut the line in two
            CHECK(ok);
            if (!ok) std::cerr << "  " << line.substr(0, 300) << "\n";
            ++opened_for_writing;
        }
        if (!secret) continue;
        const bool ok = (line.contains("read(") || line.contains("write(") || line.contains("writev(") || line.contains("resumed>")) && (line.contains("<pipe:[") || line.contains("resumed>"));
        CHECK(ok);
        if (!ok) std::cerr << "  " << line.substr(0, 300) << "\n";
        through_pipes += ok;
    }
    CHECK(programs > 60 && through_pipes > 100 && opened_for_writing == 2);
    std::cout << "strace: " << programs << " runs of sq, " << through_pipes << " lines with a secret or a user ID, all on pipes; no file was written\n";
}

int large(const Pgp &pgp) {
    const Person a = person(pgp, PgpProfile::V4, "Alice"), b = person(pgp, PgpProfile::V6PostQuantum, "Bob");
    const auto timed = [](const char *what, const std::function<void()> &f) {
        const auto start = std::chrono::steady_clock::now();
        f();
        rusage u{};
        getrusage(RUSAGE_CHILDREN, &u);
        std::cout << what << ": " << std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count() << " s\n";
    };
    const std::string plain = noise(kMaxPgpPlain);
    for (const Person *who : {&a, &b}) {
        Secret sealed;
        timed("encrypt and sign", [&] { sealed = pgp.encrypt(plain, {who->certificate}, who->key(), true); });
        PgpOpened o;
        timed("decrypt", [&] { o = pgp.decrypt(sealed.view(), {who->key()}, {who->certificate}); });
        CHECK(o.plain.view() == plain && o.signatures.at(0).verdict == PgpVerdict::Good);
        o = {};
        sealed.data()[sealed.size() - 200] ^= 1;
        timed("damaged at the end", [&] { CHECK(problem(PgpProblem::Damaged, [&] { pgp.decrypt(sealed.view(), {who->key()}, {}); })); });
    }
    CHECK(problem(PgpProblem::TooBig, [&] { pgp.encrypt(plain + "x", {a.certificate}, {}, false); }));
    return g_failed != 0;
}

} // namespace

int main(int argc, char **argv) try {
    const rlimit none{0, 0};
    setrlimit(RLIMIT_CORE, &none);
    if (!forbid_network() || !network_is_forbidden()) { std::cerr << "no network filter\n"; return 1; }
    const Pgp pgp;
    const std::string mode = argc > 1 ? argv[1] : "";
    if (mode == "--round-trip") return round_trip(pgp);
    test_text();
    if (!pgp.available()) {
        std::cerr << "no sq: run tools/build-sq.sh\n" << g_passed << " passed, " << g_failed << " failed\n";
        return g_failed ? 1 : kSkipped;
    }
    if (mode == "--large") return large(pgp);

    std::string name = "/tmp/npwpgp.XXXXXX";
    const fs::path dir = mkdtemp(name.data());
#ifndef __SANITIZE_ADDRESS__                   // its shadow memory is terabytes long
    test_memory(pgp);
#endif
    test_keys(pgp, (fs::read_symlink("/proc/self/exe").parent_path() / "bundled-sq").string());
    test_messages(pgp);
    test_gnupg(pgp, dir);
    test_strace(dir);
    fs::remove_all(dir);
    std::cout << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed != 0;
} catch (const PgpError &e) {
    std::cerr << "FAIL: problem " << static_cast<int>(e.problem) << " " << e.detail << "\n";
    return 1;
}
