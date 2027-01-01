// SPDX-License-Identifier: BSD-3-Clause
// Recognising keys, and the nodes made from them. Runs under the network
// filter. GnuPG and ssh-keygen are the other side when they are installed.
#include "../src/guard.hpp"
#include "../src/keys.hpp"
#include "../src/key_change.hpp"
#include "../src/wiped_memory.hpp"
#include "scan_memory.hpp"

#include <chrono>
#include <ctime>
#include <thread>
#include <array>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <sstream>
#include <sqlite3.h>

using namespace npw;
namespace fs = std::filesystem;

namespace {

int g_failed = 0, g_passed = 0;
#define CHECK(x) do { if (x) ++g_passed; else { ++g_failed; std::cerr << "FAIL " << __LINE__ << ": " #x "\n"; } } while (0)

template <class E, class P> bool problem(P want, const std::function<void()> &f) {
    try {
        f();
        std::cerr << "  no error\n";
    } catch (const E &e) {
        if (e.problem == want) return true;
        std::cerr << "  other problem: " << static_cast<int>(e.problem) << "\n";
    } catch (const std::exception &e) { std::cerr << "  other error: " << e.what() << "\n"; }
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

// A folder that goes away with the test.
class Folder {
public:
    Folder() {
        std::string name = (fs::temp_directory_path() / "npw-keys-XXXXXX").string();
        if (!mkdtemp(name.data())) std::abort();
        path_ = name;
    }
    ~Folder() { std::error_code none; fs::remove_all(path_, none); }
    Folder(const Folder &) = delete;
    Folder &operator=(const Folder &) = delete;
    Folder(Folder &&) = delete;
    Folder &operator=(Folder &&) = delete;
    fs::path operator/(const char *name) const { return path_ / name; }
private:
    fs::path path_;
};

class Gpg {
public:
    explicit Gpg(const fs::path &home) : home_(home) {
        fs::create_directories(home);
        fs::permissions(home, fs::perms::owner_all);
    }
    ~Gpg() { sh("gpgconf --homedir " + home_.string() + " --kill all"); }
    Gpg(const Gpg &) = delete;
    Gpg &operator=(const Gpg &) = delete;
    Gpg(Gpg &&) = delete;
    Gpg &operator=(Gpg &&) = delete;
    std::string operator()(const std::string &args) const {
        return sh("gpg --homedir " + home_.string() + " --batch --no-tty --quiet --trust-model always --pinentry-mode loopback --passphrase '' " + args);
    }
private:
    fs::path home_;
};

constexpr const char *kDay = "2031-05-06", *kLater = "2033-07-08";

void test_recovery(const Keys &keys, Kind kind, const Secret &good, const std::string &expires = {}) {
    const Folder dir;
    auto v = Vault::create((dir / "recovery.npw").string());
    const Id id = v->add(kRoot, {.name = "Damaged", .descr = {}, .icon = {}, .expires = {}, .tags = {"team"}}, kind, "broken");
    const Node node = v->get(id);
    KeyChange replace(*v, node, good.clone());
    replace.check(keys);
    CHECK(replace.unreadable() && replace.after().info.expires == expires && replace.commit(*v));
    CHECK(v->content(id) == good && v->get(id).expires == expires && v->version_content(v->history(id).front().id) == "broken");

    v->set_content(id, kind, "damaged", "");
    const Version old = v->history(id).front();
    KeyChange stale(*v, v->get(id), old);
    stale.check(keys);
    v->replace_content(id, "changed");
    CHECK(stale.unreadable() && !stale.commit(*v) && v->content(id) == "changed");
    KeyChange restore(*v, v->get(id), old);
    restore.check(keys);
    CHECK(restore.unreadable() && restore.commit(*v) && !restore.commit(*v));
    CHECK(v->get(id).uuid == node.uuid && v->tags(id) == std::vector<std::string>{"team"});
    CHECK(v->content(id) == good && v->get(id).expires == expires && v->version_content(v->history(id).front().id) == "changed");

    if (kind != Kind::Age && kind != Kind::Ssh) return;
    v->set_content(id, Kind::Memo, "memo");
    v->set_content(id, kind, good.view());
    KeyChange to_memo(*v, v->get(id), v->history(id).front());
    for (const char *program : {"/bin/false", "/bin/true"}) {
        const Folder tools;
        fs::create_symlink(program, tools / "age-keygen");
        const Keys failed{Age((tools / ".").string()), Pgp(), SshSig(program)};
        if (kind == Kind::Age) CHECK(problem<AgeError>(AgeProblem::Failed, [&] { to_memo.check(failed); }));
        else CHECK(problem<SshError>(SshProblem::Failed, [&] { to_memo.check(failed); }));
        CHECK(!to_memo.commit(*v) && v->content(id) == good);
    }
}

void test_damaged_storage(const Keys &keys, const KeyDraft &good) {
    const Folder dir;
    const auto path = (dir / "storage.npw").string();
    auto v = Vault::create(path);
    const Id id = v->add(kRoot, {.name = "Damaged", .descr = {}, .icon = {}, .expires = {}, .tags = {}}, good.kind, good.content.view());
    v->set_content(id, good.kind, "broken");
    const Version saved = v->history(id).front();
    const auto alter = [&](const char *sql) {
        v.reset();
        sqlite3 *db = nullptr;
        const int rc = sqlite3_open(path.c_str(), &db);
        const std::unique_ptr<sqlite3, decltype(&sqlite3_close)> close(db, sqlite3_close);
        if (rc != SQLITE_OK || sqlite3_exec(db, sql, nullptr, nullptr, nullptr) != SQLITE_OK) throw Error(Problem::Database);
        v = Vault::open(path);
    };
    alter("UPDATE node SET content=x'0102', sz=100");
    CHECK(problem<Error>(Problem::DamagedContent, [&] { v->content(id); }));
    KeyChange invalid(*v, v->get(id), Secret("damaged"));
    CHECK(problem<KeyError>(KeyProblem::Unknown, [&] { invalid.check(keys); }));
    CHECK(!invalid.commit(*v));
    KeyChange stale(*v, v->get(id), saved);
    stale.check(keys);
    // Same IDs, timestamps, declared size and decompression error.
    alter("UPDATE node SET content=x'0103'");
    CHECK(stale.unreadable() && !stale.commit(*v) && v->history(id).size() == 1);
    KeyChange resize(*v, v->get(id), good.content.clone());
    resize.check(keys);
    alter("UPDATE node SET sz=101");
    CHECK(!resize.commit(*v));

    KeyChange restore(*v, v->get(id), saved);
    restore.check(keys);
    CHECK(restore.unreadable() && restore.commit(*v) && v->content(id) == good.content);
    const Version broken = v->history(id).front();
    CHECK(broken.size == 101 && problem<Error>(Problem::DamagedContent, [&] { const KeyChange bad(*v, v->get(id), broken); }));
    alter("UPDATE node SET content=x'0104', sz=99");
    KeyChange replace(*v, v->get(id), good.content.clone());
    replace.check(keys);
    CHECK(replace.unreadable() && replace.commit(*v) && v->content(id) == good.content);

    // Unknown versions are exposed as files for export. The type check is
    // needed even when the preview already showed a file.
    alter("UPDATE history SET kind='file' WHERE id=(SELECT min(id) FROM history)");
    KeyChange changed(*v, v->get(id), v->history(id).back());
    changed.check(keys);
    alter("UPDATE history SET kind='future' WHERE id=(SELECT min(id) FROM history)");
    CHECK(!changed.commit(*v));
    CHECK(problem<Error>(Problem::UnknownKind, [&] { const KeyChange unknown(*v, v->get(id), v->history(id).back()); }));
    CHECK(v->content(id) == good.content && v->history(id).size() == 3);

    // Oversized key nodes can be replaced, while oversized replacements are still rejected.
    const Secret huge(std::string(kMaxKeyText + 1, 'x'));
    v->set_content(id, good.kind, huge.view());
    CHECK(v->get(id).size == static_cast<std::int64_t>(kMaxKeyText + 1));
    KeyChange too_big(*v, v->get(id), huge.clone());
    CHECK(problem<KeyError>(KeyProblem::TooBig, [&] { too_big.check(keys); }));
    CHECK(!too_big.commit(*v));
    KeyChange stale_big(*v, v->get(id), good.content.clone());
    stale_big.check(keys);
    v->replace_content(id, std::string(kMaxKeyText + 1, 'y'));
    CHECK(stale_big.unreadable() && !stale_big.commit(*v));
    KeyChange replace_big(*v, v->get(id), good.content.clone());
    replace_big.check(keys);
    CHECK(replace_big.unreadable() && replace_big.commit(*v) && v->content(id) == good.content);
}

void test_age(const Keys &keys) {
    const Age age;
    for (const AgeKeyType type : {AgeKeyType::Hybrid, AgeKeyType::X25519}) {
        const KeyDraft made = keys.new_age(type);
        if (type == AgeKeyType::X25519) {
            test_recovery(keys, made.kind, made.content);
            test_damaged_storage(keys, made);
        }
        CHECK(made.kind == Kind::Age && made.info.can_encrypt() && made.info.post_quantum() == (type == AgeKeyType::Hybrid));
        CHECK(made.info.expires.empty() && made.name.empty() && !made.unlocked && !made.info.pgp);
        CHECK(age.decrypt(age.encrypt("x", {made.info.public_key}, AgeFormat::Armor).view(), {made.content.view()}).plain.view() == "x");
        CHECK(short_form(made.info).size() < 40 && short_form(made.info).starts_with("age1"));
        const auto seen = glance(Kind::Age, made.content.view());
        CHECK(seen && seen->public_key == made.info.public_key && seen->type == made.info.type);

        // The comment may lie, so the key itself is asked.
        const std::string line(parse_identities(made.content.view()).front().key.view());
        const KeyDraft other = keys.new_age(type);
        const std::string lie = "# public key: " + other.info.public_key + "\n" + line + "\n";
        CHECK(glance(Kind::Age, lie)->public_key == other.info.public_key && keys.describe(Kind::Age, lie).public_key == made.info.public_key);

        // Only the private line, with other people's spaces around it.
        const auto one = keys.recognise("\r\n  " + line + " \r\n\r\n", KeyPurpose::Own);
        CHECK(one.size() == 1 && one[0].kind == Kind::Age && one[0].info.id() == made.info.id());
        const auto two = keys.recognise(line + "\n" + std::string(other.content.view()), KeyPurpose::Own);
        CHECK(two.size() == 2 && two[1].info.public_key == other.info.public_key);

        // Private where public was asked for: refused, alone and among others.
        CHECK(problem<KeyError>(KeyProblem::PrivateNotPublic, [&] { keys.recognise(line, KeyPurpose::Recipient); }));
        CHECK(problem<KeyError>(KeyProblem::PrivateNotPublic, [&] { keys.recognise(made.info.public_key + "\n" + line, KeyPurpose::Recipient); }));

        const auto to = keys.recognise("# public key: " + made.info.public_key + "\n", KeyPurpose::Recipient);
        CHECK(to.size() == 1 && to[0].kind == Kind::Recipient && to[0].content.view() == made.info.public_key && to[0].info.id() == made.info.id());
        CHECK(keys.recognise("Public key: " + made.info.public_key, KeyPurpose::Own).at(0).kind == Kind::Recipient);
        std::string typo = made.info.public_key;
        typo.back() = typo.back() == 'q' ? 'p' : 'q';
        CHECK(problem<AgeError>(AgeProblem::BadRecipient, [&] { keys.recognise(typo, KeyPurpose::Recipient); }));
        const Folder dir;
        auto v = Vault::create((dir / "recipient.npw").string());
        const Id id = v->add(kRoot, {.name = "Recipient", .descr = {}, .icon = {}, .expires = kDay, .tags = {}}, Kind::Recipient, made.info.public_key);
        KeyChange replace(*v, v->get(id), Secret(other.info.public_key));
        replace.check(keys);
        CHECK(replace.removed_reminder().empty() && replace.commit(*v) && v->get(id).expires == kDay);
        v->replace_content(id, typo);
        KeyChange recover(*v, v->get(id), v->history(id).front());
        recover.check(keys);
        CHECK(recover.unreadable() && recover.removed_reminder() == kDay && recover.commit(*v) && v->get(id).expires.empty());
        CHECK(problem<AgeError>(AgeProblem::BadIdentity, [&] { keys.recognise(line.substr(0, line.size() - 1), KeyPurpose::Own); }));
        CHECK(problem<KeyError>(KeyProblem::EncryptedIdentity, [&] {
            keys.recognise(age.encrypt(made.content.view(), {made.info.public_key}, AgeFormat::Armor).view(), KeyPurpose::Own);
        }));
    }
}

void test_ssh(const Keys &keys, const Folder &dir) {
    if (!have("ssh-keygen")) { std::cerr << "SKIP: no ssh-keygen\n"; return; }
    for (const std::string type : {"ed25519", "ecdsa", "rsa"}) {
        const std::string file = (dir / type.c_str()).string();
        CHECK(!sh("ssh-keygen -q -N '' -C 'bob@laptop' -t " + type + " -f " + file).contains("[status"));
        const std::string line = slurp(file + ".pub");
        const KeyDraft d = std::move(keys.recognise(line, KeyPurpose::Recipient).at(0));
        CHECK(d.kind == Kind::Recipient && d.name == "bob@laptop" && d.icon == "e:💻" && line == std::string(d.content.view()) + "\n");
        CHECK(d.info.can_encrypt() == (type != "ecdsa") && sh("ssh-keygen -l -f " + file + ".pub").contains(d.info.fingerprint) && !d.info.fingerprint.empty());
        CHECK(problem<KeyError>(KeyProblem::PrivateNotPublic, [&] { keys.recognise(slurp(file), KeyPurpose::Recipient); }));
        // The private key, with something around it, and then the same one locked.
        const KeyDraft own = std::move(keys.recognise("My key:\r\n" + slurp(file) + "bye\n", KeyPurpose::Own).at(0));
        CHECK(own.kind == Kind::Ssh && own.name == "bob@laptop" && own.icon.empty() && !own.info.locked && own.content.view() == slurp(file));
        CHECK(own.info.public_key + "\n" == line && own.info.id() == d.info.id() && own.info.fingerprint == d.info.fingerprint && own.info.type == d.info.type);
        CHECK(own.info.expires.empty() && glance(Kind::Ssh, own.content.view())->public_key == own.info.public_key);
        CHECK(problem<SshError>(SshProblem::BadPrivateKey, [&] { keys.recognise(slurp(file).substr(0, 200), KeyPurpose::Own); }));
        CHECK(keys.recognise(slurp(file) + "\n" + slurp(file), KeyPurpose::Own).size() == 2);
        CHECK(!sh("ssh-keygen -q -p -P '' -N secret -f " + file).contains("[status"));
        const KeyDraft locked = std::move(keys.recognise(slurp(file), KeyPurpose::Own).at(0));
        CHECK(locked.info.locked && !locked.unlocked && locked.name.empty() && locked.info.id() == d.info.id() && locked.content.view() == slurp(file));
        // Another comment is the same key.
        CHECK(glance(Kind::Recipient, line.substr(0, line.find(" bob")))->id() == d.info.id());
        CHECK(problem<AgeError>(AgeProblem::BadRecipient, [&] { keys.recognise(line.substr(0, 40), KeyPurpose::Recipient); }));
    }
    // A key inside a security key, made up from its parts: type, 32 bytes, application.
    const std::string sk = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fAAAABHNzaDo= yubi";
    const KeyDraft d = std::move(keys.recognise(sk, KeyPurpose::Recipient).at(0));
    CHECK(d.info.type == KeyType::SshHardware && !d.info.can_encrypt() && d.icon == "e:🗝️" && d.name == "yubi");
    const Keys without(Age(), Pgp(), SshSig("/nonexistent"));
    CHECK(without.describe(Kind::Recipient, sk).fingerprint.empty());
    // Formats that are only explained.
    const std::string pem = (dir / "pem").string();
    CHECK(!sh("ssh-keygen -q -N '' -m PEM -t rsa -f " + pem).contains("[status"));
    CHECK(problem<SshError>(SshProblem::UnsupportedKey, [&] { keys.recognise(slurp(pem), KeyPurpose::Own); }));
    const std::string putty = "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\n";
    CHECK(problem<SshError>(SshProblem::UnsupportedKey, [&] { keys.recognise(putty, KeyPurpose::Own); }));
    CHECK(problem<KeyError>(KeyProblem::PrivateNotPublic, [&] { keys.recognise(putty, KeyPurpose::Recipient); }));
    // A new one, and ssh-keygen agrees about its public half.
    const KeyDraft made = keys.new_ssh("eve@desk");
    test_recovery(keys, made.kind, made.content);
    const std::string mine = (dir / "made").string();
    { std::ofstream(mine) << made.content.view(); }
    CHECK(!sh("chmod 600 " + mine).contains("[status") && sh("ssh-keygen -y -f " + mine) == made.info.public_key + "\n");
    CHECK(made.kind == Kind::Ssh && made.name == "eve@desk" && made.info.type == KeyType::SshEd25519);
    CHECK(problem<SshError>(SshProblem::BadComment, [&] { keys.new_ssh("a\nb"); }));
    // Several in one file.
    CHECK(keys.recognise("# team\n" + sk + "\n\n" + slurp(dir / "rsa.pub"), KeyPurpose::Recipient).size() == 2);
}

void test_text(const Keys &keys) {
    CHECK(problem<KeyError>(KeyProblem::Nothing, [&] { keys.recognise(" \r\n", KeyPurpose::Own); }));
    CHECK(problem<KeyError>(KeyProblem::Unknown, [&] { keys.recognise("hello\nworld", KeyPurpose::Recipient); }));
    CHECK(problem<KeyError>(KeyProblem::Unknown, [&] { keys.recognise("-----BEGIN PGP MESSAGE-----\n\nxxxx\n-----END PGP MESSAGE-----", KeyPurpose::Own); }));
    CHECK(problem<KeyError>(KeyProblem::TooBig, [&] { keys.recognise(std::string(kMaxKeyText + 1, 'a'), KeyPurpose::Own); }));
    CHECK(problem<PgpError>(PgpProblem::Damaged, [&] { keys.recognise("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmDME", KeyPurpose::Recipient); }));
    CHECK(problem<KeyError>(KeyProblem::Unknown, [&] { keys.describe(Kind::Recipient, "changed by hand"); }));
    CHECK(problem<PgpError>(PgpProblem::BadKey, [&] { keys.describe(Kind::Pgp, "changed by hand"); }));
    CHECK(!glance(Kind::Pgp, "x") && !glance(Kind::Memo, "x") && !glance(Kind::Age, "x"));
    CHECK(grouped("ABCDEF") == "ABCD EF" && join_pgp("", "").empty());
}

void test_suites(const Keys &keys, const KeyDraft &initial) {
    const Pgp &pgp = keys.pgp();
    const auto &id = initial.info.identity();
    const auto suites = subkey_suites(id.primary());
    const bool v4 = id.primary().version == 4;
    CHECK(suites.size() == (v4 ? 4u : 7u));
    CHECK(suites.at(0).name == (v4 ? "cv25519" : "mldsa65-ed25519"));
    CHECK(problem<PgpError>(PgpProblem::Unsupported, [&] {
        keys.add_subkey(initial.content.view(), SubkeyPurpose::Sign, {}, v4 ? "cv448" : "unknown");
    }));
    // Make sq use the new key. A round trip with a second usable key could
    // pass without exercising the algorithm under test.
    for (const SubkeyPurpose purpose : {SubkeyPurpose::Sign, SubkeyPurpose::Encrypt, SubkeyPurpose::Authenticate}) {
        const auto flag = purpose == SubkeyPurpose::Sign ? &PgpKey::signs :
                          purpose == SubkeyPurpose::Encrypt ? &PgpKey::encrypts : &PgpKey::authenticates;
        const auto old = std::ranges::find_if(id.keys, flag);
        const auto base = keys.revoke_subkey(initial.content.view(), old->fingerprint, SubkeyReason::Retired);
        for (const auto &suite : suites) {
            const auto made = keys.add_subkey(base.content.view(), purpose, end_of_day(kDay), suite.name);
            const auto &after = made.info.identity();
            CHECK(std::ranges::count_if(after.keys, [&](const PgpKey &k) {
                return k.*flag && !k.revoked && k.algorithm == suite.algorithm(purpose) && k.version == id.primary().version;
            }) == 1);
            const auto key = split_pgp(made.content.view()).key;
            const std::string cert = pgp.public_certificate(key);
            if (purpose == SubkeyPurpose::Sign) {
                CHECK(pgp.verify(pgp.sign_message("test", key, true).view(), {cert}).good());
            } else if (purpose == SubkeyPurpose::Encrypt) {
                const auto message = pgp.encrypt("test", {cert}, {}, false);
                CHECK(pgp.decrypt(message.view(), {key}, {}).plain == "test");
                CHECK(problem<PgpError>(PgpProblem::WrongKey, [&] { pgp.decrypt(message.view(), {split_pgp(initial.content.view()).key}, {}); }));
            } else CHECK(pgp.inspect(cert).status().authentication.available());
        }
    }
}

void test_rotation(const Keys &keys, const KeyDraft &initial) {
    const Pgp &pgp = keys.pgp();
    const PgpText original = split_pgp(initial.content.view());
    const std::string certificate = pgp.public_certificate(original.key);
    const Secret old_message = pgp.encrypt("before", {certificate}, original.key, false);
    KeyDraft rotated;
    std::string_view content = initial.content.view();
    std::size_t count = initial.info.identity().keys.size();
    for (const SubkeyPurpose purpose : {SubkeyPurpose::Sign, SubkeyPurpose::Encrypt, SubkeyPurpose::Authenticate}) {
        const auto end = purpose == SubkeyPurpose::Authenticate ? std::nullopt : end_of_day(kDay);
        rotated = keys.add_subkey(content, purpose, end);
        content = rotated.content.view();
        ++count;
        CHECK(rotated.info.fingerprint == initial.info.fingerprint && rotated.info.identity().keys.size() == count);
        CHECK(split_pgp(content).revocation == original.revocation);
    }
    const auto key = split_pgp(content).key;
    const std::string updated = pgp.public_certificate(key);
    const Secret message = pgp.encrypt("after", {updated}, key, false);
    CHECK(pgp.decrypt(old_message.view(), {key}, {updated}).plain == "before");
    CHECK(pgp.decrypt(message.view(), {key}, {updated}).plain == "after");
    CHECK(pgp.verify(pgp.sign_message("signed", key, true).view(), {updated}).good());
    CHECK(problem<KeyError>(KeyProblem::OutlivesPrimary, [&] { keys.add_subkey(content, SubkeyPurpose::Sign, end_of_day("2038-01-01")); }));
    CHECK(problem<PgpError>(PgpProblem::BadDate, [&] { keys.add_subkey(content, SubkeyPurpose::Sign, pgp_now() - 1); }));

    const std::string old = std::ranges::find_if(initial.info.identity().keys, &PgpKey::encrypts)->fingerprint;
    const auto revoke = [&](std::string_view from, std::string_view fingerprint) {
        return keys.revoke_subkey(from, fingerprint, SubkeyReason::Superseded);
    };
    CHECK(problem<PgpError>(PgpProblem::BadKey, [&] { revoke(content, initial.info.fingerprint); }));
    CHECK(problem<PgpError>(PgpProblem::BadKey, [&] { revoke(content, short_form(old)); }));
    const KeyDraft changed = revoke(content, old);
    const PgpText kept = split_pgp(changed.content.view());
    CHECK(kept.revocation == original.revocation && changed.info.can_encrypt());
    CHECK(problem<PgpError>(PgpProblem::BadKey, [&] { revoke(changed.content.view(), old); }));
    CHECK(problem<PgpError>(PgpProblem::BadKey, [&] { keys.renew(changed.content.view(), end_of_day(kDay), {old}); }));
    const std::string public_key = pgp.public_certificate(kept.key);
    const auto imported = keys.recognise(public_key, KeyPurpose::Recipient);
    const auto &subkeys = imported.at(0).info.identity().keys;
    const auto removed = std::ranges::find(subkeys, old, &PgpKey::fingerprint);
    CHECK(removed != subkeys.end() && removed->revoked);
    CHECK(pgp.decrypt(old_message.view(), {kept.key}, {public_key}).plain == "before");
    const Secret newer = pgp.encrypt("new", {public_key}, {}, false);
    CHECK(pgp.decrypt(newer.view(), {kept.key}, {}).plain == "new");
    CHECK(problem<PgpError>(PgpProblem::WrongKey, [&] { pgp.decrypt(newer.view(), {original.key}, {}); }));
    for (const auto reason : {SubkeyReason::Retired, SubkeyReason::Compromised}) {
        const KeyDraft last = keys.revoke_subkey(initial.content.view(), old, reason);
        CHECK(!last.info.can_encrypt() && last.info.identity().status().encryption.state == KeyState::Revoked);
    }
}

// Dates must already be correct when the tree is read after reopening,
// before any key card could have repaired them.
void test_key_change(const Keys &keys, const KeyDraft &first, const KeyDraft &later, const KeyDraft &other) {
    const Folder dir;
    const std::string path = (dir / "changes.npw").string();
    for (const Kind kind : {Kind::Pgp, Kind::Recipient}) {
        const auto content = [&](const KeyDraft &d) {
            return kind == Kind::Pgp ? d.content.clone() : Secret(keys.pgp().public_certificate(split_pgp(d.content.view()).key));
        };
        auto v = Vault::create(path + kind_code(kind));
        Secret original = content(first);
        const Secret changed = content(later);
        test_recovery(keys, kind, changed, kLater);
        if (kind == Kind::Pgp) {
            const PgpText parts = split_pgp(first.content.view());
            original = Secret(parts.key);
            original.append("\n\n");
            original.append(parts.revocation);
        }
        const Id id = v->add(kRoot, {.name = first.name, .descr = {}, .icon = {}, .expires = kDay, .tags = {}}, kind, original.view());
        KeyChange replace(*v, v->get(id), changed.clone());
        replace.check(keys);
        CHECK(replace.commit(*v) && v->history(id).size() == 1 && v->get(id).expires == kLater);
        const Version version = v->history(id).front();
        KeyChange restore(*v, v->get(id), version);
        restore.check(keys);
        CHECK(restore.commit(*v) && !restore.commit(*v));
        v.reset();
        v = Vault::open(path + kind_code(kind));
        CHECK(v->get(id).expires == kDay && v->content(id) == original && v->history(id).size() == 2);
        CHECK(v->version_content(version.id) == original && v->version_content(v->history(id).front().id) == changed);

        KeyChange stale(*v, v->get(id), changed.clone());
        stale.check(keys);
        v->set_content(id, kind, "damaged");
        CHECK(!stale.commit(*v) && v->content(id) == "damaged" && v->history(id).size() == 3);
        KeyChange damaged(*v, v->get(id), version);
        damaged.check(keys);
        CHECK(damaged.unreadable() && damaged.commit(*v) && v->version_content(version.id) == original);
        KeyChange bad_history(*v, v->get(id), v->history(id).front());
        if (kind == Kind::Pgp) CHECK(problem<PgpError>(PgpProblem::BadKey, [&] { bad_history.check(keys); }));
        else CHECK(problem<KeyError>(KeyProblem::Unknown, [&] { bad_history.check(keys); }));
        CHECK(!bad_history.commit(*v) && v->version_content(v->history(id).front().id) == "damaged");

        if (kind == Kind::Pgp) {
            KeyChange wrong(*v, v->get(id), join_pgp(split_pgp(original.view()).key, split_pgp(other.content.view()).revocation));
            CHECK(problem<KeyError>(KeyProblem::NotItsRevocation, [&] { wrong.check(keys); }));
        } else {
            KeyChange secret(*v, v->get(id), first.content.clone());
            CHECK(problem<KeyError>(KeyProblem::PrivateNotPublic, [&] { secret.check(keys); }));
        }
        CHECK(v->get(id).expires == kDay && v->content(id) == original && v->history(id).size() == 4);

        // The target needs no sq. A failure to start or finish inspecting the
        // current key must never be mistaken for permission to overwrite it.
        const Id second = v->add(kRoot, {.name = "Other", .descr = {}, .icon = {}, .expires = {}, .tags = {}}, Kind::Memo, "memo");
        v->set_content(second, kind, original.view(), kDay);
        KeyChange unavailable(*v, v->get(second), v->history(second).front());
        const Keys missing(Age(), Pgp("/nonexistent"), SshSig());
        CHECK(problem<PgpError>(PgpProblem::ProgramMissing, [&] { unavailable.check(missing); }));
        CHECK(!unavailable.commit(*v));
        for (const char *program : {"/bin/false", "/bin/true", "/bin/echo"}) {
            const Keys failed{Age(), Pgp(program), SshSig()};
            CHECK(problem<PgpError>(PgpProblem::Failed, [&] { unavailable.check(failed); }));
            CHECK(!unavailable.commit(*v) && v->history(second).size() == 1);
        }
        std::stop_source stop;
        stop.request_stop();
        CHECK(problem<PgpError>(PgpProblem::Cancelled, [&] { unavailable.check(keys, stop.get_token()); }));
        CHECK(!unavailable.commit(*v) && v->content(second) == original);

        // A truncated certificate no longer yields metadata, but the date
        // still belongs to it, not to the memo that replaces it.
        v->replace_content(second, original.view().substr(0, 70));
        KeyChange recover(*v, v->get(second), v->history(second).front());
        recover.check(keys);
        CHECK(recover.unreadable() && recover.removed_reminder() == kDay && recover.commit(*v));
        CHECK(v->content(second) == "memo" && v->get(second).expires.empty());
    }
}

void test_pgp(const Keys &keys) {
    const Pgp &pgp = keys.pgp();
    for (const PgpProfile profile : {PgpProfile::V4, PgpProfile::V6PostQuantum}) {
        const bool v4 = profile == PgpProfile::V4;
        const KeyDraft made = keys.new_pgp(profile, "Alice <a@example.org>", end_of_day(kDay));
        CHECK(made.kind == Kind::Pgp && made.name == "Alice" && made.info.expires == kDay && made.info.post_quantum() == !v4 && made.info.can_encrypt());
        const PgpText parts = split_pgp(made.content.view());
        CHECK(pgp_armor(parts.key) == PgpArmor::PrivateKey && pgp_armor(parts.revocation) == PgpArmor::PublicKey && join_pgp(parts.key, parts.revocation) == made.content);
        CHECK(pgp.inspect(parts.revocation).primary().revoked && pgp.inspect(parts.revocation).primary().fingerprint == made.info.fingerprint);
        CHECK(short_form(made.info).starts_with(made.info.fingerprint.substr(0, 4)) && state_of(made.info) == KeyState::Good);

        // Extended: all, or one subkey, and the revocation certificate stays.
        Secret spaced(parts.key);
        spaced.append("\n\n");
        spaced.append(parts.revocation);
        const KeyDraft longer = keys.renew(spaced.view(), end_of_day(kLater));
        spaced.append("\nextra");
        CHECK(problem<PgpError>(PgpProblem::BadKey, [&] { checked_pgp(spaced.view()); }));
        CHECK(longer.info.expires == kLater && longer.info.id() == made.info.id() && split_pgp(longer.content.view()).revocation == parts.revocation);
        const std::string signer = std::ranges::find_if(made.info.pgp->keys, &PgpKey::signs)->fingerprint;
        const KeyDraft shorter = keys.renew(longer.content.view(), end_of_day(kDay), {signer});
        CHECK(shorter.info.expires == kDay && split_pgp(shorter.content.view()).revocation == parts.revocation);
        CHECK(keys.renew(made.content.view(), {}).info.expires.empty());
        CHECK(problem<KeyError>(KeyProblem::OutlivesPrimary, [&] { keys.renew(made.content.view(), end_of_day(kLater), {signer}); }));
        CHECK(problem<KeyError>(KeyProblem::OutlivesPrimary, [&] { keys.renew(made.content.view(), {}, {signer}); }));
        const KeyDraft both = keys.renew(made.content.view(), end_of_day(kLater), {signer, made.info.fingerprint});
        CHECK(both.info.pgp->primary().expires == longer.info.pgp->primary().expires);

        const KeyDraft limited = keys.renew(longer.content.view(), end_of_day(kDay), {made.info.fingerprint});
        CHECK(limited.info.expires == kDay && std::ranges::all_of(limited.info.identity().keys, [](const PgpKey &k) {
            return k.expires && last_day(*k.expires) == (k.primary ? kDay : kLater);
        }));
        CHECK(problem<PgpError>(PgpProblem::BadKey, [&] { keys.renew(made.content.view(), end_of_day(kDay), {signer, signer}); }));

        test_suites(keys, longer);
        test_rotation(keys, longer);

        // What a node holds can be imported again and is the same.
        const auto again = keys.recognise("My key:\n" + std::string(longer.content.view()) + "bye\n", KeyPurpose::Own);
        CHECK(again.size() == 1 && again[0].content == longer.content && again[0].info.expires == kLater);
        // Without its revocation certificate it gets a new one.
        const auto fresh = keys.recognise(parts.key, KeyPurpose::Own);
        CHECK(pgp.inspect(split_pgp(fresh.at(0).content.view()).revocation).primary().revoked);

        const std::string certificate = pgp.public_certificate(parts.key);
        const auto to = keys.recognise(certificate, KeyPurpose::Recipient);
        CHECK(to.size() == 1 && to[0].kind == Kind::Recipient && to[0].info.expires == kDay && to[0].name == "Alice" && to[0].info.can_encrypt());
        CHECK(keys.describe(Kind::Recipient, to[0].content.view()).fingerprint == made.info.fingerprint);
        CHECK(problem<KeyError>(KeyProblem::PrivateNotPublic, [&] { keys.recognise(made.content.view(), KeyPurpose::Recipient); }));
        CHECK(problem<KeyError>(KeyProblem::PrivateNotPublic, [&] { keys.recognise(certificate + "\n" + std::string(parts.key), KeyPurpose::Recipient); }));

        // The first line of a block can lie, and a node can be changed by hand: a
        // private key must not be offered as the public one.
        std::string lying(parts.key);
        for (std::size_t at = 0; (at = lying.find("PRIVATE KEY BLOCK", at)) != lying.npos;) lying.replace(at, 7, "PUBLIC");
        CHECK(problem<KeyError>(KeyProblem::PrivateNotPublic, [&] { keys.recognise(lying, KeyPurpose::Recipient); }));
        CHECK(problem<KeyError>(KeyProblem::PrivateNotPublic, [&] { keys.describe(Kind::Recipient, lying); }));
        CHECK(problem<KeyError>(KeyProblem::PrivateNotPublic, [&] { keys.describe(Kind::Recipient, parts.key); }));

        // The revocation certificate of somebody else must not be stored with it.
        const KeyDraft bob = keys.new_pgp(PgpProfile::V4, "<bob@example.org>", {});
        test_key_change(keys, made, longer, bob);
        CHECK(bob.name == "bob@example.org" && bob.info.expires.empty());
        CHECK(problem<KeyError>(KeyProblem::NotItsRevocation, [&] {
            keys.renew(join_pgp(parts.key, split_pgp(bob.content.view()).revocation).view(), end_of_day(kLater));
        }));
        CHECK(problem<KeyError>(KeyProblem::SeveralKeys, [&] { keys.recognise(join_pgp(parts.key, split_pgp(bob.content.view()).revocation).view(), KeyPurpose::Own); }));
        CHECK(problem<KeyError>(KeyProblem::SeveralKeys, [&] { keys.recognise(join_pgp(parts.key, split_pgp(bob.content.view()).key).view(), KeyPurpose::Own); }));
        CHECK(keys.recognise(certificate + "\n" + pgp.public_certificate(split_pgp(bob.content.view()).key), KeyPurpose::Recipient).size() == 2);

        // With a passphrase.
        const Secret locked = pgp.lock(parts.key, "open sesame");
        CHECK(problem<PgpError>(PgpProblem::LockedKey, [&] { keys.recognise(locked.view(), KeyPurpose::Own); }));
        CHECK(problem<PgpError>(PgpProblem::WrongPassphrase, [&] { keys.recognise(locked.view(), KeyPurpose::Own, "open"); }));
        const auto opened = keys.recognise(locked.view(), KeyPurpose::Own, "open sesame");
        CHECK(opened.at(0).unlocked && opened[0].info.pgp->primary().secret == PgpSecret::Open && !split_pgp(opened[0].content.view()).revocation.empty());

        // Revoked is worse than any date.
        const KeyInfo dead = keys.describe(Kind::Recipient, parts.revocation);
        CHECK(state_of(dead) == KeyState::Revoked && !dead.can_encrypt());
    }
}

// The nodes in a vault, compared with what GnuPG says about the same key.
void test_vault_and_gnupg(const Keys &keys, const Folder &dir) {
    const auto v = Vault::create((dir / "v.npw").string());
    const KeyDraft made = keys.new_pgp(PgpProfile::V4, "Alice <a@example.org>", end_of_day(kDay));
    const Id id = v->add(kRoot, {.name = made.name, .descr = {}, .icon = made.icon, .expires = made.info.expires, .tags = {"mine"}}, made.kind, made.content.view());
    CHECK(v->get(id).expires == kDay);
    // Of two self-signatures of the same second, no program can say which is newer.
    while (std::time(nullptr) <= made.info.identity().primary().created + 1) std::this_thread::sleep_for(std::chrono::milliseconds(50));
    const KeyDraft longer = keys.renew(v->content(id).view(), end_of_day(kLater));
    v->set_content(id, Kind::Pgp, longer.content.view(), longer.info.expires);
    CHECK(v->get(id).expires == kLater && v->history(id).size() == 1 && v->tags(id).size() == 1 && v->get(id).icon == made.icon);
    v->set_content(id, Kind::Pgp, longer.content.view(), std::string(kDay));            // the same content, another date
    CHECK(v->get(id).expires == kDay && v->history(id).size() == 1);
    v->set_expires(id, kLater);
    const auto refused = [&](const std::function<void()> &f) { return problem<Error>(Problem::BadDay, f); };
    CHECK(refused([&] { v->set_expires(id, "2027-02-30"); }) && refused([&] { v->set_content(id, Kind::Memo, "x", std::string("soon")); }));
    CHECK(v->get(id).kind == Kind::Pgp && v->get(id).expires == kLater);

    if (!have("gpg")) { std::cerr << "SKIP: no gpg\n"; return; }
    const Secret stored = v->content(id);
    const PgpText parts = split_pgp(stored.view());
    const auto ok = [](const std::string &out) { const bool good = !out.contains("[status"); if (!good) std::cerr << out << "\n"; return good; };
    const auto day_of = [](const std::string &listing) {                                // field 7 of the first key
        std::size_t at = listing.find("pub:") == listing.npos ? listing.find("sec:") : listing.find("pub:");
        for (int i = 0; i < 6; ++i) at = listing.find(':', at) + 1;
        return last_day(std::stoll(listing.substr(at)));
    };
    {
        const Gpg gpg(dir / "all");
        spit(dir / "node", parts.key);
        CHECK(ok(gpg("--import " + (dir / "node").string())));
        const std::string listed = gpg("--with-colons -k");
        CHECK(day_of(listed) == v->get(id).expires && listed.contains(longer.info.fingerprint));
        std::cout << "tree: " << v->get(id).expires << ", gpg: " << day_of(listed) << "\n";
        // Force GnuPG to use the new encryption subkey. Its public copy must
        // also work with sq while the original private subkeys remain usable.
        const KeyDraft rotated = keys.add_subkey(stored.view(), SubkeyPurpose::Encrypt, end_of_day(kDay));
        const auto &previous = longer.info.identity().keys;
        const auto added = std::ranges::find_if(rotated.info.identity().keys, [&](const PgpKey &k) {
            return std::ranges::find(previous, k.fingerprint, &PgpKey::fingerprint) == previous.end();
        });
        CHECK(added != rotated.info.identity().keys.end());
        if (added != rotated.info.identity().keys.end()) {
            const PgpText now = split_pgp(rotated.content.view());
            spit(dir / "rotated", now.key);
            CHECK(ok(gpg("--import " + (dir / "rotated").string())));
            const std::string open = gpg("-a --export");
            spit(dir / "from-sq", keys.pgp().encrypt("from sq", {open}, {}, true).view());
            CHECK(gpg("-d " + (dir / "from-sq").string() + " 2>/dev/null") == "from sq");
            spit(dir / "plain", "from gpg");
            CHECK(ok(gpg("-o " + (dir / "from-gpg").string() + " -e -r " + added->fingerprint + "! " + (dir / "plain").string())));
            CHECK(keys.pgp().decrypt(slurp(dir / "from-gpg"), {now.key}, {}).plain == "from gpg");
        }
        // The certificate that was kept still ends the key.
        spit(dir / "rev", parts.revocation);
        CHECK(ok(gpg("--import " + (dir / "rev").string())) && gpg("--with-colons -k").contains("pub:r:"));
    }
    {
        const Gpg gpg(dir / "hot");
        spit(dir / "hot.asc", keys.pgp().hot_package(parts.key, {}).view());
        CHECK(ok(gpg("--import " + (dir / "hot.asc").string())));
        const std::string listed = gpg("-K");
        CHECK(listed.contains("sec#") && listed.contains("ssb "));
        std::cout << listed;
        // A hot package can be imported too: there is no primary key to make a revocation certificate with.
        const auto hot = keys.recognise(slurp(dir / "hot.asc"), KeyPurpose::Own);
        CHECK(hot.at(0).info.pgp->primary().secret == PgpSecret::Elsewhere && split_pgp(hot[0].content.view()).revocation.empty());
    }
    // Keys made by GnuPG, armored, binary, and with a passphrase.
    const Gpg gpg(dir / "greta");
    CHECK(ok(gpg("--quick-gen-key 'Greta <g@example.org>' future-default default 2y")));
    const std::string binary = gpg("--export-secret-keys 2>/dev/null"), armored = gpg("-a --export-secret-keys 2>/dev/null"), open = gpg("--export 2>/dev/null");
    const std::string day = day_of(gpg("--with-colons -k"));
    for (const std::string &text : {binary, armored}) {
        const auto d = keys.recognise(text, KeyPurpose::Own);
        CHECK(d.at(0).kind == Kind::Pgp && d[0].name == "Greta" && d[0].info.expires == day && pgp_armor(d[0].content.view()) == PgpArmor::PrivateKey);
        CHECK(problem<KeyError>(KeyProblem::PrivateNotPublic, [&] { keys.recognise(text, KeyPurpose::Recipient); }));
    }
    const auto to = keys.recognise(open, KeyPurpose::Recipient);
    CHECK(to.at(0).kind == Kind::Recipient && pgp_armor(to[0].content.view()) == PgpArmor::PublicKey && to[0].info.expires == day);
    // GnuPG's own revocation certificate does not say which key it is for.
    std::string rev = sh("cat " + (dir / "greta").string() + "/openpgp-revocs.d/*.rev");
    rev.erase(rev.find(":-----"), 1);
    CHECK(problem<KeyError>(KeyProblem::NotItsRevocation, [&] { keys.recognise(armored + "\n" + rev, KeyPurpose::Own); }));
    const Gpg tom_gpg(dir / "tom");
    CHECK(ok(tom_gpg("--passphrase secret --quick-gen-key 'Tom <t@example.org>' future-default default 1y")));
    const std::string with_pass = tom_gpg("--passphrase secret -a --export-secret-keys 2>/dev/null");
    CHECK(problem<PgpError>(PgpProblem::LockedKey, [&] { keys.recognise(with_pass, KeyPurpose::Own); }));
    const auto tom = keys.recognise(with_pass, KeyPurpose::Own, "secret");
    CHECK(tom.at(0).unlocked && tom[0].name == "Tom" && !split_pgp(tom[0].content.view()).revocation.empty());
}

#if defined(__GLIBC__) && !defined(__SANITIZE_ADDRESS__)
void test_memory(const Keys &keys) {
    std::vector<Needle> needles;
    {
        const TraceWipe after;
        const KeyDraft age = keys.new_age(AgeKeyType::X25519);
        needles.emplace_back(parse_identities(age.content.view()).front().key.view().substr(30));
        const KeyDraft pgp = keys.new_pgp(PgpProfile::V4, "Memory <m@example.org>", end_of_day(kDay));
        const std::string_view key = split_pgp(pgp.content.view()).key;
        // The primary secret is the first packet: 51 bytes of public key, then
        // the secret, which begins in the second line of 64 characters.
        needles.emplace_back(key.substr(key.find("\n\n") + 2 + 65 + 10, 16));
        const auto a = keys.recognise(age.content.view(), KeyPurpose::Own);
        const auto p = keys.recognise(pgp.content.view(), KeyPurpose::Own);
        const Secret locked = keys.pgp().lock(key, "open sesame");
        CHECK(keys.recognise(locked.view(), KeyPurpose::Own, "open sesame").size() == 1);
        const KeyDraft longer = keys.renew(pgp.content.view(), end_of_day(kLater));
        CHECK(scan_own_memory(needles)[0] >= 2 && scan_own_memory(needles)[1] >= 2);     // the scanner can see them
    }
    const std::vector<long> left = scan_own_memory(needles);
    std::cout << "copies left: age " << left[0] << ", PGP " << left[1] << "\n";
    CHECK(left[0] == 0 && left[1] == 0);
}
#endif

} // namespace

int main() {
    if (!forbid_network()) std::cerr << "no network filter\n";
    const Keys keys;
    if (!Age().available() || !Pgp().available()) { std::cerr << "SKIP: age or sq is not built\n"; return 77; }
    try {
        const Folder dir;
        test_text(keys);
        test_age(keys);
        test_ssh(keys, dir);
        test_pgp(keys);
        test_vault_and_gnupg(keys, dir);
#if defined(__GLIBC__) && !defined(__SANITIZE_ADDRESS__)
        test_memory(keys);
#endif
    } catch (const PgpError &e) { std::cerr << "PGP " << static_cast<int>(e.problem) << ": " << e.detail << "\n"; ++g_failed; }
    catch (const AgeError &e) { std::cerr << "age " << static_cast<int>(e.problem) << ": " << e.detail << "\n"; ++g_failed; }
    catch (const std::exception &e) { std::cerr << "unexpected: " << e.what() << "\n"; ++g_failed; }
    std::cout << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed != 0;
}
