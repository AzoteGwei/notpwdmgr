// SPDX-License-Identifier: BSD-3-Clause
// The Notepad without its window: what a text is, who goes together, and whole
// ways through age, sq and ssh-keygen with the keys of a vault. The commands
// age, gpg and ssh-keygen are the other side when they are installed. Everything
// runs under the network filter, and every key is made here.
#include "../src/guard.hpp"
#include "../src/notepad_work.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <sstream>
#include <string>
#include <thread>
#include <unistd.h>

using namespace npw;
using namespace std::chrono_literals;
using namespace std::string_literals;
using namespace std::string_view_literals;
namespace fs = std::filesystem;
using Verdict = NoteSignature::Verdict;

namespace {

int g_failed = 0, g_passed = 0;
#define CHECK(x) do { if (x) ++g_passed; else { ++g_failed; std::cerr << "FAIL " << __LINE__ << ": " #x "\n"; } } while (0)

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
bool have(const char *program) { return !sh("command -v "s + program).contains("[status"); }

std::string noise(std::size_t size) {
    std::string s(size, '\0');
    std::uint32_t x = 2463534242;
    for (char &c : s) { x ^= x << 13; x ^= x >> 17; x ^= x << 5; c = static_cast<char>(x); }
    return s;
}

NoteInput text(std::string_view s) { return {Secret(s), {}}; }
NoteInput file(const fs::path &p) { return {Secret(), p.string()}; }

// The kind of failure in words, with the names it is about.
std::string failure(const std::function<void()> &f) {
    const auto words = [](const std::exception &e) -> std::string {
        if (const auto *a = dynamic_cast<const AgeError *>(&e)) return "age " + std::to_string(static_cast<int>(a->problem));
        if (const auto *p = dynamic_cast<const PgpError *>(&e)) return "pgp " + std::to_string(static_cast<int>(p->problem));
        if (const auto *s = dynamic_cast<const SshError *>(&e)) return "ssh " + std::to_string(static_cast<int>(s->problem));
        if (const auto *n = dynamic_cast<const NoteError *>(&e)) return "note " + std::to_string(static_cast<int>(n->problem));
        return e.what();
    };
    try {
        f();
    } catch (const NoteFailure &e) {
        std::string all;
        try { std::rethrow_exception(e.cause); } catch (const std::exception &cause) { all = words(cause); }
        for (const std::string &n : e.about) all += " " + n;
        return all;
    } catch (const std::exception &e) {
        return words(e);
    }
    return "none";
}
std::string say(AgeProblem p) { return "age " + std::to_string(static_cast<int>(p)); }
std::string say(PgpProblem p) { return "pgp " + std::to_string(static_cast<int>(p)); }
std::string say(SshProblem p) { return "ssh " + std::to_string(static_cast<int>(p)); }
std::string say(NoteProblem p) { return "note " + std::to_string(static_cast<int>(p)); }

struct Folder {
    Folder() : path(fs::temp_directory_path() / ("npw-notepad-" + std::to_string(getpid()))) { fs::create_directory(path); }
    ~Folder() { std::error_code e; fs::remove_all(path, e); }
    Folder(const Folder &) = delete;
    Folder &operator=(const Folder &) = delete;
    Folder(Folder &&) = delete;
    Folder &operator=(Folder &&) = delete;
    fs::path path;
};

Fields named(std::string name, std::vector<std::string> tags = {}) {
    Fields f;
    f.name = std::move(name);
    f.tags = std::move(tags);
    return f;
}
const NoteKey &key(const std::vector<NoteKey> &keys, std::string_view name) {
    const auto k = std::ranges::find(keys, name, &NoteKey::name);
    if (k == keys.end()) { std::cerr << "no key " << name << "\n"; std::abort(); }
    return *k;
}

// ---- what a text is ----

void test_recognise() {
    const auto kind = [](std::string_view s) { return recognise(s).kind; };
    CHECK(kind("") == NoteKind::Plain && kind("Hello") == NoteKind::Plain && kind(" \n ") == NoteKind::Plain);
    CHECK(kind("age-encryption.org/v1\n-> X") == NoteKind::AgeMessage);
    const std::string age = "-----BEGIN AGE ENCRYPTED FILE-----\nYWdl\n-----END AGE ENCRYPTED FILE-----";
    CHECK(recognise(age).body == age && recognise(age).complete && recognise(age).armored && !recognise(age).more_around);
    CHECK(recognise("\n  " + age + "\n\n").body == age);
    const std::string mail = "Hi Bob,\r\nhere it is:\r\n" + age + "\r\nBye\r\n";
    CHECK(recognise(mail).body == age && recognise(mail).more_around);
    CHECK(!recognise(age.substr(0, 45)).complete);
    CHECK(kind("he wrote -----BEGIN AGE ENCRYPTED FILE----- to me") == NoteKind::Plain);
    CHECK(kind("-----BEGIN PGP MESSAGE-----\n\nx\n-----END PGP MESSAGE-----") == NoteKind::PgpMessage);
    // A signed text that quotes another message is still the signed text.
    const std::string clear = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n- -----BEGIN PGP MESSAGE-----\nhi\n-----BEGIN PGP SIGNATURE-----\n\nx\n-----END PGP SIGNATURE-----\n";
    CHECK(kind(clear) == NoteKind::PgpCleartext && recognise(clear).complete);
    CHECK(kind("-----BEGIN PGP SIGNATURE-----\n\nx\n-----END PGP SIGNATURE-----") == NoteKind::PgpSignature);
    CHECK(kind("-----BEGIN SSH SIGNATURE-----\nx\n-----END SSH SIGNATURE-----") == NoteKind::SshSignature);
    CHECK(kind("-----BEGIN PGP PUBLIC KEY BLOCK-----\n") == NoteKind::PublicKey && kind("-----BEGIN PGP PRIVATE KEY BLOCK-----\n") == NoteKind::PrivateKey);
    CHECK(kind("# created: 2026\nAGE-SECRET-KEY-1ABC\n") == NoteKind::PrivateKey);
    CHECK(kind("sk-ssh-ed25519@openssh.com AAAA me") == NoteKind::PublicKey);
    CHECK(kind("ssh-ed25519 is a kind of key") == NoteKind::Plain);
    // Binary files whose first byte could begin an OpenPGP packet.
    CHECK(kind("\x89PNG\r\n\x1a\n\0\0\0\rIHDR"sv) == NoteKind::Plain);
    CHECK(kind("\xff\xd8\xff\xe0\0\x10JFIF"sv) == NoteKind::Plain && kind("\xef\xbb\xbfHello") == NoteKind::Plain && kind("\x8b") == NoteKind::Plain);
    CHECK(kind("\u4f60\u597d") == NoteKind::Plain && kind("\u00e9t\u00e9") == NoteKind::Plain);
    // Far behind the beginning nothing is looked for.
    CHECK(kind(std::string(kNoteHead, 'x') + "\n" + age) == NoteKind::Plain);
}

void test_names() {
    const auto name = [](std::string_view s, NoteResultType t, KeyFamily f = KeyFamily::Age, bool armored = false) { return result_name(s, t, f, armored); };
    CHECK(name("a.pdf", NoteResultType::Encrypted) == "a.pdf.age" && name("a.pdf", NoteResultType::Encrypted, KeyFamily::Pgp) == "a.pdf.pgp");
    CHECK(name("", NoteResultType::Encrypted, KeyFamily::Pgp, true) == "message.asc" && name("a.pdf", NoteResultType::Signature, KeyFamily::Pgp) == "a.pdf.asc");
    CHECK(name("a.pdf.AGE", NoteResultType::Opened) == "a.pdf" && name("a.pdf.gpg", NoteResultType::Opened) == "a.pdf" && name("a", NoteResultType::Opened) == "a.opened");
    CHECK(name("", NoteResultType::Opened) == "message.txt" && name(".age", NoteResultType::Opened) == ".age.opened");
}

// ---- which keys there are ----

struct Made {
    std::string alice, bob, quantum;                     // age public keys
    Secret alice_file, quantum_file;
    PgpNewKey carol, dave;
    std::string carol_public, dave_public;
};

Made make_all() {
    const Age age;
    const Pgp pgp;
    Made k;
    k.alice_file = age.generate(AgeKeyType::X25519);
    k.alice = age.public_keys(k.alice_file.view()).at(0);
    k.bob = age.public_keys(age.generate(AgeKeyType::X25519).view()).at(0);
    k.quantum_file = age.generate(AgeKeyType::Hybrid);
    k.quantum = age.public_keys(k.quantum_file.view()).at(0);
    k.carol = pgp.generate(PgpProfile::V4, "Carol <carol@example.org>", std::nullopt);
    k.dave = pgp.generate(PgpProfile::V4, "Dave <dave@example.org>", std::nullopt);
    k.carol_public = pgp.public_certificate(k.carol.key.view());
    k.dave_public = pgp.public_certificate(k.dave.key.view());
    return k;
}

std::string pgp_node(const PgpNewKey &k) { return std::string(k.key.view()) + "\n" + std::string(k.revocation.view()); }

constexpr std::string_view kHardware = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fAAAABHNzaDo= token";
constexpr std::string_view kEcdsa = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAAAEAAAAAA== me";

void test_judging(const Made &k) {
    const auto read = [](Kind kind, std::string_view s) { return read_note_key(kind, s); };
    NoteKey one = read(Kind::Recipient, k.bob + "\n");
    CHECK(one.family == KeyFamily::Age && one.lines == std::vector{k.bob} && !one.ssh && !one.own());
    CHECK(read(Kind::Recipient, k.quantum).family == KeyFamily::AgePostQuantum);
    one = read(Kind::Recipient, kHardware);
    CHECK(!one.can_receive() && one.trouble == KeyTrouble::HardwareKey && one.ssh);
    one = read(Kind::Recipient, kEcdsa);
    CHECK(!one.can_receive() && one.trouble == KeyTrouble::Unsupported);
    CHECK(read(Kind::Recipient, "hello").trouble == KeyTrouble::NotKey && read(Kind::Recipient, "").trouble == KeyTrouble::NotKey);
    CHECK(read(Kind::Recipient, k.bob.substr(1)).trouble == KeyTrouble::NotKey);
    CHECK(read(Kind::Recipient, k.bob + "\n" + k.alice).lines.size() == 2);
    one = read(Kind::Recipient, k.bob + "\n" + k.quantum);
    CHECK(one.trouble == KeyTrouble::Mixed && !one.can_receive());
    one = read(Kind::Recipient, k.alice_file.view());
    CHECK(one.trouble == KeyTrouble::PrivateKey && one.lines.empty() && !one.can_receive());
    one = read(Kind::Recipient, k.carol.key.view());
    CHECK(one.trouble == KeyTrouble::PrivateKey && one.certificate.empty() && !one.can_receive());
    one = read(Kind::Recipient, "Carol's key:\n" + k.carol_public);
    CHECK(one.family == KeyFamily::Pgp && one.certificate == k.carol_public && one.signs_with() == SignMethod::None);

    one = read(Kind::Age, k.alice_file.view());
    CHECK(one.family == KeyFamily::Age && one.lines == std::vector{k.alice} && one.own() && one.signs_with() == SignMethod::None);
    CHECK(read(Kind::Age, k.quantum_file.view()).family == KeyFamily::AgePostQuantum);
    CHECK(read(Kind::Age, "nonsense").trouble == KeyTrouble::NotKey);

    // The revocation certificate is below the key and must stay there.
    const std::string node = pgp_node(k.carol);
    one = read(Kind::Pgp, node);
    CHECK(one.family == KeyFamily::Pgp && one.signs_with() == SignMethod::Pgp && one.certificate.empty());
    const std::string_view block = split_pgp(node).key;
    CHECK(block == std::string_view(k.carol.key.view()).substr(0, block.size()) && block.ends_with("-----END PGP PRIVATE KEY BLOCK-----"));
    CHECK(node.contains("PUBLIC KEY BLOCK") && !block.contains("PUBLIC KEY BLOCK"));
    CHECK(split_pgp(std::string(k.carol.revocation.view()) + node).key == block);          // the certificate first
    CHECK(read(Kind::Pgp, k.carol.revocation.view()).signs_with() == SignMethod::None);
    // A damaged node: neither the key nor what follows it goes anywhere.
    CHECK(read(Kind::Pgp, node.substr(0, 200)).trouble == KeyTrouble::NotKey);
    CHECK(read(Kind::Pgp, node.substr(0, node.size() - 60)).trouble == KeyTrouble::NotKey);
}

std::unique_ptr<Vault> make_vault(const fs::path &p, const Made &k) {
    auto v = Vault::create(p.string());
    const Id mine = v->add(kRoot, named("Mine", {"me"}));
    v->add(mine, named("Alice age"), Kind::Age, k.alice_file.view());
    v->add(mine, named("Alice quantum"), Kind::Age, k.quantum_file.view());
    v->add(mine, named("Carol key"), Kind::Pgp, pgp_node(k.carol));
    const Id people = v->add(kRoot, named("People"));
    const Id bob = v->add(people, named("Bob", {"family", "work"}));
    v->add(bob, named("Bob laptop"), Kind::Recipient, k.bob);
    v->add(people, named("Dave", {"work"}), Kind::Recipient, k.dave_public);
    v->add(people, named("Token", {"work"}), Kind::Recipient, kHardware);
    v->add(people, named("Password"), Kind::Password, "x");
    return v;
}

void test_choosing(const Vault &v) {
    const std::vector<NoteKey> keys = note_keys(v);
    CHECK(keys.size() == 6);
    const NoteKey &bob = key(keys, "Bob laptop"), &dave = key(keys, "Dave"), &alice = key(keys, "Alice age"), &quantum = key(keys, "Alice quantum");
    CHECK(bob.where == "People › Bob" && bob.tags == std::vector({"family"s, "work"s}) && alice.tags == std::vector{"me"s});

    const std::vector<KeyGroup> groups = key_groups(keys);
    const auto group = [&](std::string_view tag, KeyFamily f) { return *std::ranges::find_if(groups, [&](const KeyGroup &g) { return g.tag == tag && g.family == f; }); };
    CHECK(groups.size() == 6);                                       // family 1, me 3, work 2
    const KeyGroup work = group("work", KeyFamily::Age);
    CHECK(work.members == std::vector{bob.id} && work.elsewhere == 1 && work.unusable == 1);

    Receivers to;
    CHECK(to.family() == KeyFamily::None && to.accepts(KeyFamily::Pgp) && !to.accepts(KeyFamily::None));
    CHECK(!to.add(key(keys, "Token")) && to.empty());
    CHECK(to.add(work) && to.has(bob.id) && to.has_all(work) && to.family() == KeyFamily::Age);
    CHECK(!to.add(dave) && !to.add(quantum) && !to.add(group("work", KeyFamily::Pgp)) && to.size() == 1);
    CHECK(to.add(alice) && to.size() == 2);
    to.remove(bob.id);
    to.remove(alice.id);
    CHECK(to.empty() && to.add(dave) && to.family() == KeyFamily::Pgp);       // nobody left: free again
    std::vector<NoteKey> fewer = keys;
    std::erase_if(fewer, [&](const NoteKey &k) { return k.id == dave.id; });
    to.keep_only(fewer);
    CHECK(to.empty());

    CHECK(matches(bob, "") && matches(bob, "LAPTOP") && matches(bob, "peop fam") && !matches(bob, "laptop dave") && matches(work, "WOR") && !matches(work, "bob"));
}

// ---- whole ways ----

void test_age(NoteWork &work, const Vault &v, const Made &k, const fs::path &dir) {
    const std::vector<NoteKey> keys = note_keys(v);
    const KeyBunch bunch = collect_keys(v, keys);
    CHECK(bunch.age.size() == 2 && bunch.pgp.size() == 1 && bunch.certificates.size() == 1 && bunch.ssh.size() == 1);
    CHECK(!bunch.pgp[0].text.view().contains("PUBLIC KEY BLOCK"));
    Receivers to;
    to.add(key(keys, "Alice age"));
    to.add(key(keys, "Bob laptop"));
    const std::vector<KeyText> receivers = collect_receivers(v, keys, to);
    NoteResult made = work.encrypt(text("Hello \u4f60\u597d"), to.family(), receivers, nullptr, true);
    CHECK(made.has_data && !made.opened && recognise(made.data.view()).kind == NoteKind::AgeMessage && recognise(made.data.view()).armored);
    const NoteResult back = work.open(text("Look:\n" + std::string(made.data.view())), bunch);
    CHECK(back.data == "Hello \u4f60\u597d" && back.key_name == "Alice age" && back.key == key(keys, "Alice age").id && back.opened && back.more_around);
    CHECK(back.signatures.empty() && back.family == KeyFamily::Age);

    spit(dir / "in.bin", noise(200000));
    made = work.encrypt(file(dir / "in.bin"), to.family(), receivers, nullptr, false);
    CHECK(recognise(made.data.view()).kind == NoteKind::AgeMessage && !recognise(made.data.view()).armored);
    write_whole((dir / "in.bin.age").string(), made.data.view());
    CHECK(work.open(file(dir / "in.bin.age"), bunch).data.view() == noise(200000));
    CHECK(fs::status(dir / "in.bin.age").permissions() == (fs::perms::owner_read | fs::perms::owner_write) && !fs::exists(dir / "in.bin.age.part"));

    // An own key without the comment above it, as another program may have stored it.
    std::vector<KeyText> bare;
    bare.push_back({98, "Bare", std::move(parse_identities(k.alice_file.view()).at(0).key)});
    CHECK(work.open(text(work.encrypt(text("x"), KeyFamily::Age, bare, nullptr, true).data.view()), bunch).key_name == "Alice age");

    KeyBunch others;
    others.age.push_back({99, "Other", Age().generate(AgeKeyType::X25519)});
    CHECK(failure([&] { work.open(file(dir / "in.bin.age"), others); }) == say(AgeProblem::WrongKey));
    CHECK(failure([&] { work.open(file(dir / "in.bin.age"), KeyBunch()); }) == say(NoteProblem::NoAgeKey));
    std::string bad(made.data.view());
    bad[bad.size() / 2] ^= 1;
    CHECK(failure([&] { work.open(text(bad), bunch); }) == say(AgeProblem::Damaged));
    CHECK(failure([&] { work.open(text(bad.substr(0, 100000)), bunch); }) == say(AgeProblem::Damaged));
    CHECK(failure([&] { work.open(text("-----BEGIN AGE ENCRYPTED FILE-----\nYWdl\n"), bunch); }) == say(NoteProblem::Incomplete));
    CHECK(failure([&] { work.open(text("hello"), bunch); }) == say(NoteProblem::NothingToOpen));
    CHECK(failure([&] { work.open(file(dir / "nothing"), bunch); }) == say(NoteProblem::CannotRead) && failure([&] { work.open(file(dir), bunch); }) == say(NoteProblem::NotFile));

    if (!have("age")) { std::cout << "no age command: skipped\n"; return; }
    // age 1.4 warns on stderr for classic keys even on successful operations.
    const auto age_ok = [](const std::string &output) {
        return output.empty() || output == "age: warning: the encrypted file could be decrypted by a future quantum computer, see https://age-encryption.org/pq-warning\n";
    };
    spit(dir / "alice.key", k.alice_file.view());
    CHECK(age_ok(sh("age -d -i " + (dir / "alice.key").string() + " " + (dir / "in.bin.age").string() + " | cmp - " + (dir / "in.bin").string())));
    CHECK(age_ok(sh("echo from the command | age -a -r " + k.bob + " -r " + k.alice + " -o " + (dir / "cli.age").string())));
    CHECK(work.open(text(slurp(dir / "cli.age")), bunch).data == "from the command\n");
}

void test_pgp(NoteWork &work, const Vault &v, const Made &k, const fs::path &dir) {
    const std::vector<NoteKey> keys = note_keys(v);
    const KeyBunch bunch = collect_keys(v, keys);
    Receivers to;
    CHECK(to.add(key(keys, "Carol key")) && to.add(key(keys, "Dave")));
    const std::vector<KeyText> receivers = collect_receivers(v, keys, to);
    const KeyText &carol = bunch.pgp.at(0);
    KeyBunch dave_side;
    dave_side.pgp.push_back({7, "Dave himself", k.dave.key.clone()});

    const NoteResult made = work.encrypt(text("Hello"), to.family(), receivers, &carol, true);
    NoteResult back = work.open(text(made.data.view()), bunch);
    CHECK(back.data == "Hello" && back.key_name == "Carol key" && back.key_fingerprint.size() == 40);
    CHECK(back.signatures.size() == 1 && back.signatures[0].verdict == Verdict::Good && back.signatures[0].name == "Carol key" && back.signatures[0].own);
    back = work.open(text(made.data.view()), dave_side);
    CHECK(back.key_name == "Dave himself" && back.signatures.size() == 1 && back.signatures[0].verdict == Verdict::UnknownSigner && back.signatures[0].name.empty() && !back.signatures[0].fingerprint.empty());

    KeyBunch stranger;
    stranger.pgp.push_back({8, "Eve", Pgp().generate(PgpProfile::V4, "Eve", std::nullopt).key});
    CHECK(failure([&] { work.open(text(made.data.view()), stranger); }) == say(PgpProblem::WrongKey));
    CHECK(failure([&] { work.open(text(made.data.view()), KeyBunch()); }) == say(NoteProblem::NoPgpKey));
    std::string bad(made.data.view());
    bad[bad.size() / 2] = bad[bad.size() / 2] == 'A' ? 'B' : 'A';
    CHECK(failure([&] { work.open(text(bad), bunch); }) == say(PgpProblem::Damaged));

    // Signatures.
    const NoteResult clear = work.sign(text("I agree.\n- really\n"), carol, true);
    CHECK(recognise(clear.data.view()).kind == NoteKind::PgpCleartext);
    KeyBunch reader;
    reader.certificates.push_back({9, "Broken", Secret("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nAAAA\n-----END PGP PUBLIC KEY BLOCK-----\n")});
    reader.certificates.push_back({10, "Carol", Secret(k.carol_public)});
    back = work.open(text("Before\n" + std::string(clear.data.view()) + "After\n"), reader);
    CHECK(back.signatures.size() == 1 && back.signatures[0].verdict == Verdict::Good && back.signatures[0].name == "Carol" && !back.signatures[0].own);
    CHECK(back.more_around && !back.data.view().contains("Before") && back.data.view().starts_with("I agree.\n- really") && !back.key);
    CHECK(back.skipped == std::vector{"Broken"s});                   // it does not stop the others
    std::string changed(clear.data.view());
    changed.replace(changed.find("agree"), 5, "argue");
    CHECK(work.open(text(changed), reader).signatures.at(0).verdict == Verdict::Bad);

    spit(dir / "contract.pdf", noise(100000));
    const NoteResult apart = work.sign(file(dir / "contract.pdf"), carol, false);
    CHECK(recognise(apart.data.view()).kind == NoteKind::PgpSignature);
    back = work.check(file(dir / "contract.pdf"), text(apart.data.view()), reader);
    CHECK(!back.has_data && back.signatures.size() == 1 && back.signatures[0].verdict == Verdict::Good && back.signatures[0].name == "Carol");
    CHECK(work.check(text("another"), text(apart.data.view()), reader).signatures.at(0).verdict == Verdict::Bad);
    CHECK(work.check(file(dir / "contract.pdf"), text(apart.data.view()), KeyBunch()).signatures.at(0).verdict == Verdict::UnknownSigner);
    CHECK(failure([&] { work.check(text("x"), text("no signature"), reader); }) == say(NoteProblem::NothingToOpen));

    // A key with a passphrase of its own: the name is in the error.
    const KeyText locked{11, "Locked", Pgp().lock(k.carol.key.view(), "p")};
    CHECK(failure([&] { work.sign(text("x"), locked, true); }) == say(PgpProblem::LockedKey) + " Locked");

    if (!have("gpg")) { std::cout << "no gpg command: skipped\n"; return; }
    const fs::path home = dir / "gnupg";
    fs::create_directory(home);
    fs::permissions(home, fs::perms::owner_all);
    spit(dir / "dave.key", k.dave.key.view());
    spit(dir / "carol.pub", k.carol_public);
    spit(dir / "carol.asc", made.data.view());
    const std::string gpg = "gpg --homedir " + home.string() + " --batch --yes --quiet --trust-model always ";
    sh(gpg + "--import " + (dir / "dave.key").string() + " " + (dir / "carol.pub").string());
    CHECK(sh(gpg + "-d " + (dir / "carol.asc").string() + " 2>/dev/null") == "Hello");
    CHECK(sh(gpg + "-d " + (dir / "carol.asc").string()).contains("Good signature"));
    spit(dir / "clear.asc", clear.data.view());
    CHECK(sh(gpg + "--verify " + (dir / "clear.asc").string()).contains("Good signature"));
    spit(dir / "apart.asc", apart.data.view());
    CHECK(sh(gpg + "--verify " + (dir / "apart.asc").string() + " " + (dir / "contract.pdf").string()).contains("Good signature"));
    CHECK(!sh("echo from gpg | " + gpg + "-a -s -e -u dave@example.org -r carol@example.org -o " + (dir / "gpg.asc").string()).contains("[status"));
    back = work.open(text(slurp(dir / "gpg.asc")), bunch);
    CHECK(back.data == "from gpg\n" && back.signatures.at(0).verdict == Verdict::Good && back.signatures.at(0).name == "Dave" && !back.signatures.at(0).own);
    for (const char *how : {"--clearsign", "-s", "-e -r carol@example.org"}) {                 // the last two are binary
        CHECK(!sh("echo from gpg | " + gpg + "-u dave@example.org -o " + (dir / "gpg.out").string() + " " + how).contains("[status"));
        CHECK(work.open(file(dir / "gpg.out"), bunch).data.view().starts_with("from gpg"));
    }
    CHECK(!sh(gpg + "-u dave@example.org -b -o " + (dir / "gpg.sig").string() + " " + (dir / "contract.pdf").string()).contains("[status"));
    CHECK(work.check(file(dir / "contract.pdf"), file(dir / "gpg.sig"), bunch).signatures.at(0).verdict == Verdict::Good);

    // Dave revokes the key: the signature must not count as good any more.
    spit(dir / "dave.rev", k.dave.revocation.view());
    sh(gpg + "--import " + (dir / "dave.rev").string());
    const std::string revoked = sh(gpg + "-a --export dave@example.org");
    CHECK(revoked.contains("BEGIN PGP PUBLIC KEY BLOCK"));
    KeyBunch later;
    later.certificates.push_back({11, "Dave", Secret(revoked)});
    const NoteSignature ended = work.check(file(dir / "contract.pdf"), file(dir / "gpg.sig"), later).signatures.at(0);
    CHECK(ended.verdict == Verdict::KeyNotValid && ended.name == "Dave" && ended.node == Id{11});

    // Nobody can choose a revoked key as a receiver. An own one that has expired still opens old messages.
    const Keys all;
    NoteKey gone = read_note_key(Kind::Recipient, revoked);
    CHECK(gone.can_receive());
    judge(gone, all.describe(Kind::Recipient, revoked));
    CHECK(!gone.can_receive() && gone.trouble == KeyTrouble::CannotEncrypt && state_of(gone.info.value()) == KeyState::Revoked);
    Receivers nobody;
    CHECK(!nobody.add(gone) && nobody.empty());
    const Secret expired = Pgp().set_expiry(k.carol.key.view(), time(nullptr) + 3);        // sq refuses a day in the past
    std::this_thread::sleep_for(std::chrono::seconds(4));
    NoteKey old = read_note_key(Kind::Pgp, expired.view());
    judge(old, all.describe(Kind::Pgp, expired.view()));
    CHECK(!old.can_receive() && old.signs_with() == SignMethod::Pgp);
    NoteKey fine = read_note_key(Kind::Pgp, pgp_node(k.carol));
    judge(fine, all.describe(Kind::Pgp, pgp_node(k.carol)));
    CHECK(fine.can_receive() && fine.trouble == KeyTrouble::None);
    sh("gpgconf --homedir " + home.string() + " --kill all");
}

// Mallory's certificate has Alice's key in it, see tests/data/pgp/README.md.
void test_borrowed_key(NoteWork &work, const fs::path &data) {
    KeyBunch bunch;
    bunch.certificates.push_back({1, "Mallory", Secret(slurp(data / "mallory.asc"))});
    bunch.certificates.push_back({2, "Alice", Secret(slurp(data / "alice.asc"))});
    const NoteResult r = work.open(file(data / "alice-signed.asc"), bunch);
    CHECK(r.data == "hi\n" && r.signatures.size() == 1 && r.signatures[0].verdict == Verdict::Good);
    CHECK(r.signatures.at(0).name == "Alice" && r.signatures.at(0).node == Id{2});
}

void test_ssh(NoteWork &work, const fs::path &dir) {
    if (!have("ssh-keygen")) { std::cout << "no ssh-keygen command: skipped\n"; return; }
    const std::string key = (dir / "id").string(), other = (dir / "id2").string();
    sh("ssh-keygen -q -t ed25519 -N '' -C me -f " + key + " && ssh-keygen -q -t ecdsa -N '' -C other -f " + other);
    spit(dir / "note", "signed\n");
    CHECK(!sh("ssh-keygen -Y sign -n git -f " + key + " " + (dir / "note").string()).contains("[status"));
    KeyBunch bunch;
    bunch.ssh.push_back({1, "Other", Secret(slurp(other + ".pub"))});
    const auto check = [&](NoteInput in) { return work.check(std::move(in), file(dir / "note.sig"), bunch).signatures.at(0); };
    NoteSignature s = check(file(dir / "note"));
    CHECK(s.verdict == Verdict::UnknownSigner && s.name_space == "git" && !s.node);
    bunch.ssh.push_back({2, "Frank", Secret(slurp(key + ".pub"))});
    s = check(file(dir / "note"));
    CHECK(s.verdict == Verdict::Good && s.name == "Frank" && s.node == Id{2} && s.name_space == "git");
    s = check(text("signed"));                                       // one line end less
    CHECK(s.verdict == Verdict::Bad);

    // Signing. The vault has the key twice, as an own one and as a public one.
    const std::string locked = (dir / "id3").string(), old = (dir / "id4").string();
    sh("ssh-keygen -q -t ed25519 -N opensesame -C locked -f " + locked + " && ssh-keygen -q -t rsa -b 2048 -m PEM -N '' -f " + old);
    fs::remove(dir / "ssh.npw");
    const auto v = Vault::create((dir / "ssh.npw").string());
    v->add(kRoot, named("Me in public"), Kind::Recipient, slurp(key + ".pub"));
    const Id own = v->add(kRoot, named("Me"), Kind::Ssh, slurp(key));
    v->add(kRoot, named("Locked"), Kind::Ssh, slurp(locked));
    v->add(kRoot, named("Old"), Kind::Ssh, slurp(old));
    const std::vector<NoteKey> keys = note_keys(*v);
    CHECK(::key(keys, "Me").signs_with() == SignMethod::Ssh && !::key(keys, "Me").locked && !::key(keys, "Me").can_receive() && ::key(keys, "Me").own());
    CHECK(::key(keys, "Locked").signs_with() == SignMethod::Ssh && ::key(keys, "Locked").locked);
    CHECK(::key(keys, "Old").signs_with() == SignMethod::None && ::key(keys, "Old").trouble == KeyTrouble::Unsupported);
    CHECK(::key(keys, "Me in public").signs_with() == SignMethod::None);
    const KeyBunch all = collect_keys(*v, keys);
    CHECK(all.ssh.size() == 3 && all.ssh[0].own && all.ssh[1].own && !all.ssh[2].own && all.pgp.empty() && all.age.empty());

    const KeyText me{own, "Me", Secret(slurp(key))}, shut{9, "Locked", Secret(slurp(locked))};
    const NoteResult made = work.sign_ssh(file(dir / "note"), me, "file", Secret());
    CHECK(made.has_data && !made.opened && recognise(made.data.view()).kind == NoteKind::SshSignature);
    s = work.check(file(dir / "note"), text(made.data.view()), all).signatures.at(0);
    CHECK(s.verdict == Verdict::Good && s.own && s.node == own && s.name == "Me" && s.name_space == "file");
    spit(dir / "made.sig", made.data.view());
    spit(dir / "allowed", "me " + slurp(key + ".pub"));
    CHECK(sh("ssh-keygen -Y verify -f " + (dir / "allowed").string() + " -I me -n file -s " + (dir / "made.sig").string() + " < " + (dir / "note").string()).contains("Good \"file\" signature for me"));
    CHECK(failure([&] { work.sign_ssh(text("x"), shut, "file", Secret()); }) == say(SshProblem::LockedKey) + " Locked");
    CHECK(failure([&] { work.sign_ssh(text("x"), shut, "file", Secret("wrong")); }) == say(SshProblem::WrongPassphrase) + " Locked");
    CHECK(failure([&] { work.sign_ssh(text("x"), me, "", Secret()); }) == say(SshProblem::BadNamespace) + " Me");
    s = work.check(text("x"), text(work.sign_ssh(text("x"), shut, "git", Secret("opensesame")).data.view()), all).signatures.at(0);
    CHECK(s.verdict == Verdict::Good && s.name == "Locked" && s.own && s.name_space == "git");
    CHECK(result_name("a.pdf", NoteResultType::Signature, KeyFamily::None, true) == "a.pdf.sig" && result_name("a.pdf", NoteResultType::Signature, KeyFamily::Pgp, true) == "a.pdf.asc");
}

void test_cancel(NoteWork &work, const Made &k, const fs::path &dir) {
    spit(dir / "large", noise(60u << 20));
    std::vector<KeyText> to;
    to.push_back({1, "Bob", Secret(k.bob)});
    std::stop_source stop;
    std::string ended;
    std::jthread t([&] { ended = failure([&] { work.encrypt(file(dir / "large"), KeyFamily::Age, to, nullptr, true, stop.get_token()); }); });
    std::this_thread::sleep_for(30ms);
    const auto from = std::chrono::steady_clock::now();
    stop.request_stop();
    t.join();
    CHECK(std::chrono::steady_clock::now() - from < 1s);
    CHECK(ended == say(AgeProblem::Cancelled) || ended == say(NoteProblem::Cancelled));
    CHECK(failure([&] { write_whole((dir / "out").string(), "x", stop.get_token()); }) == say(NoteProblem::Cancelled) && !fs::exists(dir / "out") && !fs::exists(dir / "out.part"));
    CHECK(failure([&] { write_whole((dir / "no/such").string(), "x"); }) == say(NoteProblem::CannotWrite));
}

// 500 MB each way through age and sq, and one byte too many.
void test_large(NoteWork &work, const Made &k, const fs::path &dir) {
    const fs::path plain = dir / "in", sealed = dir / "sealed";
    spit(plain, noise(kMaxContent));
    KeyBunch bunch;
    bunch.age.push_back({1, "Alice", k.alice_file.clone()});
    bunch.pgp.push_back({2, "Carol", k.carol.key.clone()});
    std::vector<KeyText> age_to, pgp_to;
    age_to.push_back({1, "Alice", Secret(k.alice)});
    pgp_to.push_back({2, "Carol", Secret(k.carol_public)});
    const auto timed = [](const char *what, const auto &f) {
        const auto from = std::chrono::steady_clock::now();
        auto r = f();
        std::cout << what << ": " << std::chrono::duration<double>(std::chrono::steady_clock::now() - from).count() << " s\n";
        return r;
    };
    const std::string same = "cmp " + plain.string() + " " + (dir / "back").string();
    for (const KeyFamily f : {KeyFamily::Age, KeyFamily::Pgp}) {
        const bool pgp = f == KeyFamily::Pgp;
        {
            const NoteResult r = timed(pgp ? "sq encrypts" : "age encrypts", [&] { return work.encrypt(file(plain), f, pgp ? pgp_to : age_to, nullptr, false); });
            write_whole(sealed.string(), r.data.view());
        }
        const NoteResult r = timed(pgp ? "sq decrypts" : "age decrypts", [&] { return work.open(file(sealed), bunch); });
        write_whole((dir / "back").string(), r.data.view());
        CHECK(sh(same).empty());
    }
    const NoteResult signature = timed("sq signs", [&] { return work.sign(file(plain), bunch.pgp[0], false); });
    CHECK(timed("sq checks", [&] { return work.check(file(plain), text(signature.data.view()), bunch); }).signatures.at(0).verdict == Verdict::Good);
    std::ofstream(plain, std::ios::app) << 'x';
    CHECK(failure([&] { work.encrypt(file(plain), KeyFamily::Age, age_to, nullptr, false); }) == say(NoteProblem::TooBig));
}

} // namespace

int main(int argc, char **argv) {
    forbid_network();
    test_recognise();
    test_names();
    if (!Age().available() || !Pgp().available()) { std::cerr << "age or sq is missing: run tools/fetch_programs.py and tools/build-sq.sh\n"; return g_failed ? 1 : 77; }
    const Folder folder;
    const Made keys = make_all();
    NoteWork work;
    if (argc > 1 && argv[1] == "--large"s) {
        test_large(work, keys, folder.path);
    } else {
        test_judging(keys);
        const auto vault = make_vault(folder.path / "t.npw", keys);
        test_choosing(*vault);
        test_age(work, *vault, keys, folder.path);
        test_pgp(work, *vault, keys, folder.path);
        test_borrowed_key(work, argc > 1 ? argv[1] : "tests/data/pgp");
        test_ssh(work, folder.path);
        test_cancel(work, keys, folder.path);
    }
    std::cout << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed ? 1 : 0;
}
