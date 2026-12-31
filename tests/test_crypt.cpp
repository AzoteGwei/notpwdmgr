// SPDX-License-Identifier: BSD-3-Clause
// Encrypted vaults against the sqlcipher command (first argument) and the
// stock sqlite3. NPW_OLD_SQLCIPHER can name another one, for example Ubuntu's.
#include "../src/idle.hpp"
#include "../src/vault.hpp"
#include <array>
#include <algorithm>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <sstream>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
using namespace npw;
namespace fs = std::filesystem;

namespace {
int failed = 0, passed = 0;
#define CHECK(x) do { if (x) ++passed; else { ++failed; std::cerr << "FAIL " << __LINE__ << ": " #x "\n"; } } while (0)

bool refuses(const std::function<void()> &f, Problem why) {
    try { f(); } catch (const Error &e) {
        if (e.problem == why) return true;
        std::cerr << "  other reason: " << static_cast<int>(e.problem) << " " << e.detail << "\n";
    }
    return false;
}
std::string slurp(const std::string &p) { const std::ifstream f(p, std::ios::binary); std::stringstream s; s << f.rdbuf(); return s.str(); }
void spit(const std::string &p, const std::string &s) { std::ofstream(p, std::ios::binary) << s; }
Fields named(const std::string &n) { Fields f; f.name = n; return f; }
std::string sh(const std::string &c) {
    std::string o;
    FILE *p = popen((c + " 2>&1").c_str(), "r");
    std::array<char, 4096> b{};
    while (const std::size_t n = fread(b.data(), 1, b.size(), p)) o.append(b.data(), n);
    pclose(p);
    return o;
}
std::string sql_text(const std::string &s) {
    std::string o = "'";
    for (const char c : s) { o += c; if (c == '\'') o += c; }
    return o + "'";
}
// Runs SQL in a command such as sqlcipher; the script goes through a file, so
// that no shell looks at the passphrase.
std::string run(const std::string &tool, const std::string &file, const std::string &sql, const std::string &folder = ".") {
    std::string name = "/tmp/npwsql.XXXXXX";
    close(mkstemp(name.data()));
    spit(name, sql);
    const std::string out = sh("cd '" + folder + "' && " + tool + " -batch '" + file + "' < " + name);
    unlink(name.c_str());
    return out;
}
std::string unlock(const std::string &passphrase) { return "PRAGMA key = " + sql_text(passphrase) + ";\n"; }
bool plain_file(const std::string &p) { return slurp(p).starts_with("SQLite format 3"); }

std::string binary_data() { std::string b; for (int i = 0; i < 70000; ++i) b += static_cast<char>(i * 7919 >> 5); return b; }
const std::string kMarker = "MARKER-hunter2-secret";
const std::string kPass = "correct horse battery staple";

void fill(Vault &v) {
    Fields f = named("Microsoft");
    f.descr = "MARKER-description 個人\n帳號"; f.tags = {"個人", "恢復密鑰"}; f.expires = "2027-03-01"; f.icon = v.add_icon("png-bytes");
    const Id ms = v.add(kRoot, f);
    const Id pw = v.add(ms, named("密碼"), Kind::Password, "first");
    v.set_content(pw, Kind::Password, kMarker);
    v.set_content(pw, Kind::Password, "third");
    v.add(ms, named("恢復密鑰.pdf"), Kind::File, binary_data());
    v.add(ms, named("空"), Kind::Memo, "");
    std::string memo;
    for (int i = 0; i < 500; ++i) memo += kMarker + " line\n";
    v.add(kRoot, named("備忘"), Kind::Memo, memo);
}

std::string g_dir, g_cli;

// Every row and the schema, as text.
std::string dump(const std::string &tool, const std::string &file, const std::string &before = {}) {
    return run(tool, file, before + "PRAGMA application_id; PRAGMA user_version;\n.dump\n");
}

// What a user gets out with the documented command.
std::string unpacked(const std::string &tool, const std::string &file, const std::string &before = {}) {
    const std::string to = g_dir + "/out";
    fs::remove_all(to);
    fs::create_directory(to);
    // README's command, after making the folders that writefile does not make itself.
    run(tool, file, before + "SELECT writefile(path, sqlar_uncompress(content, sz)) FROM files;\n", to);
    return sh("cd '" + to + "' && find . -type f | sort | xargs -d '\\n' sha256sum");
}

void basics() {
    const std::string file = g_dir + "/a.npw";
    CHECK(refuses([&] { Vault::create(file, ""); }, Problem::BadPassphrase));
    CHECK(refuses([&] { Vault::create(file, std::string(kMaxPassphrase + 1, 'x')); }, Problem::BadPassphrase));
    CHECK(!fs::exists(file));
    {
        auto v = Vault::create(file, kPass);
        CHECK(v->encrypted());
        struct stat st{}; stat(file.c_str(), &st); CHECK((st.st_mode & 0777) == 0600);
        fill(*v);
        v->set_setting("icons", "1");
        CHECK(!v->check());
        CHECK(refuses([&] { Vault::open(file, kPass); }, Problem::AlreadyOpen));
    }
    const std::string bytes = slurp(file);
    CHECK(!plain_file(file) && bytes.size() % 4096 == 0);
    CHECK(bytes.find("MARKER") == bytes.npos && bytes.find("CREATE") == bytes.npos);
    CHECK(refuses([&] { Vault::open(file); }, Problem::NeedsPassphrase));
    CHECK(refuses([&] { Vault::open(file, ""); }, Problem::BadPassphrase));
    CHECK(refuses([&] { Vault::open(file, "Correct horse battery staple"); }, Problem::WrongPassphrase));
    CHECK(refuses([&] { Vault::open(file, kPass + " "); }, Problem::WrongPassphrase));
    CHECK(slurp(file) == bytes);                     // refused, and nothing written
    auto v = Vault::open(file, kPass);
    CHECK(v->encrypted() && v->setting("icons") == "1" && v->search("Microsoft").size() == 1 && !v->check());

    // A bare vault does not take a passphrase: it may stand where an encrypted one was.
    const std::string bare = g_dir + "/bare.npw";
    CHECK(!Vault::create(bare)->encrypted());
    CHECK(refuses([&] { Vault::open(bare, kPass); }, Problem::NotEncrypted));
    CHECK(refuses([&] { Vault::open(bare)->change_passphrase(kPass); }, Problem::NotEncrypted));

    spit(g_dir + "/junk", "hello");
    CHECK(refuses([&] { Vault::open(g_dir + "/junk"); }, Problem::NotVault));
    CHECK(refuses([&] { Vault::open(g_dir + "/junk", kPass); }, Problem::NotVault));
    spit(g_dir + "/junk", {});
    CHECK(refuses([&] { Vault::open(g_dir + "/junk"); }, Problem::NotVault));
    spit(g_dir + "/junk", binary_data());            // cannot be told from an encrypted vault
    CHECK(refuses([&] { Vault::open(g_dir + "/junk"); }, Problem::NeedsPassphrase));
    CHECK(refuses([&] { Vault::open(g_dir + "/junk", kPass); }, Problem::WrongPassphrase));
}

void commands_agree(const std::string &cli) {
    const std::string bare = g_dir + "/interop-bare.npw";
    { auto v = Vault::create(bare); fill(*v); }
    const std::string all = dump(cli, bare), files = unpacked("sqlite3", bare);    // versions write .dump a little differently
    CHECK(all.find("INSERT INTO history") != all.npos && files.find("備忘") != files.npos);

    std::string longest(kMaxPassphrase, 'x');
    longest.back() = 'y';
    int n = 0;
    for (const std::string &pass : {kPass, std::string("a"), std::string("密碼🔑 é"), std::string("it's; -- \"quoted\" \\ %s"), std::string(" lead and trail "), longest}) {
        // ours, read by the command
        const std::string ours = g_dir + "/ours" + std::to_string(++n) + ".npw";
        Vault::open(bare)->save_encrypted_copy(ours, pass);
        CHECK(dump(cli, ours, unlock(pass)) == "ok\n" + all);
        CHECK(run(cli, ours, unlock(pass) + "PRAGMA cipher_integrity_check; PRAGMA integrity_check;") == "ok\nok\n");
        CHECK(run(cli, ours, unlock(pass + "x") + "SELECT count(*) FROM node;").find("not a database") != std::string::npos);
        // the command's, read by us
        const std::string theirs = g_dir + "/theirs" + std::to_string(n) + ".npw";
        CHECK(run(cli, bare, "ATTACH '" + theirs + "' AS e KEY " + sql_text(pass) + ";\nSELECT sqlcipher_export('e');\n"
            "PRAGMA e.application_id=" + std::to_string(0x6e707764) + "; PRAGMA e.user_version=1;") == "\n");
        auto v = Vault::open(theirs, pass);
        CHECK(!v->check() && v->count() == 5);
        v->add(kRoot, named("written by us"));
        v.reset();
        CHECK(run(cli, theirs, unlock(pass) + "SELECT count(*) FROM node;") == "ok\n6\n");
    }
    CHECK(unpacked(cli, g_dir + "/ours1.npw", unlock(kPass)) == files);
}

void convert(bool with_setting) {
    const std::string tag = with_setting ? "-set" : "-0.1.0";       // 0.1.0 had no table for settings
    const std::string bare = g_dir + "/c" + tag, locked = bare + ".locked", again = bare + ".again", other = bare + ".other";
    { auto v = Vault::create(bare); fill(*v); if (with_setting) v->set_setting("language", "zh_TW"); }
    const std::string bytes = slurp(bare), all = dump("sqlite3", bare), files = unpacked("sqlite3", bare);
    CHECK((all.find("CREATE TABLE setting") != all.npos) == with_setting);
    {
        auto v = Vault::open(bare);
        CHECK(refuses([&] { v->save_encrypted_copy(locked, ""); }, Problem::BadPassphrase) && !fs::exists(locked));
        v->save_encrypted_copy(locked, kPass);
        CHECK(refuses([&] { v->save_encrypted_copy(locked, kPass); }, Problem::FileExists));
        CHECK(refuses([&] { v->save_bare_copy(bare); }, Problem::FileExists));
        CHECK(refuses([&] { v->save_bare_copy(g_dir + "/no/such/folder"); }, Problem::CannotCreate));
        CHECK(!v->check() && v->count() == 5);        // still in use, unharmed
        v->add(kRoot, named("after"));                // no transaction was left open
        v->remove(v->search("after")[0].id);
    }
    if (!with_setting) spit(bare, bytes);             // adding and removing changed it
    struct stat st{}; stat(locked.c_str(), &st); CHECK((st.st_mode & 0777) == 0600);
    CHECK(slurp(locked).find("MARKER") == std::string::npos);
    CHECK(refuses([&] { Vault::open(locked); }, Problem::NeedsPassphrase));
    const std::string locked_bytes = slurp(locked);
    {
        auto v = Vault::open(locked, kPass);
        CHECK(v->setting("language") == (with_setting ? "zh_TW" : ""));
        v->save_bare_copy(again);
        v->save_encrypted_copy(other, "another");
    }
    CHECK(slurp(locked) == locked_bytes);
    CHECK(plain_file(again) && !Vault::open(again)->encrypted());
    CHECK(dump("sqlite3", again) == all && unpacked("sqlite3", again) == files);
    CHECK(!Vault::open(other, "another")->check());
    CHECK(refuses([&] { Vault::open(other, kPass); }, Problem::WrongPassphrase));
    for (const auto &e : fs::directory_iterator(g_dir)) CHECK(e.path().string().find("-journal") == std::string::npos);
}

// Neither the file nor its folder can be written: a CD-R.
void read_only() {
    const std::string ro = g_dir + "/ro", rw = g_dir + "/rw";
    fs::create_directory(ro);
    fs::create_directory(rw);
    fs::permissions(g_dir, fs::perms(0755));
    fs::permissions(rw, fs::perms(0777));
    { auto v = Vault::create(ro + "/a", kPass); fill(*v); }
    fs::copy_file(ro + "/a", ro + "/pending");
    spit(ro + "/pending-wal", "pending changes");
    fs::create_symlink(ro + "/pending", rw + "/link");
    fs::permissions(ro + "/pending", fs::perms(0444));
    fs::permissions(ro + "/a", fs::perms(0444));
    fs::permissions(ro, fs::perms(0555));
    const pid_t child = fork();
    if (!child) {
        if (geteuid() == 0 && (setgid(65534) || setuid(65534))) _exit(9);
        try {
            for (const auto &path : {ro + "/pending", rw + "/link"})
                if (!refuses([&] { Vault::open(path, kPass); }, Problem::UnfinishedChanges)) _exit(4);
            auto v = Vault::open(ro + "/a", kPass);
            if (!v->read_only() || !refuses([&] { v->change_passphrase("x"); }, Problem::ReadOnly) ||
                !refuses([&] { v->add(kRoot, named("x")); }, Problem::ReadOnly)) _exit(1);
            v->save_bare_copy(rw + "/bare");
            v->save_encrypted_copy(rw + "/locked", "x");
            _exit(Vault::open(rw + "/bare")->count() == 5 && Vault::open(rw + "/locked", "x")->count() == 5 ? 0 : 3);
        } catch (const Error &e) { std::cerr << static_cast<int>(e.problem) << e.detail << "\n"; _exit(2); }
    }
    int status = 0;
    waitpid(child, &status, 0);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

void change_passphrase() {
    const std::string file = g_dir + "/change";
    {
        auto v = Vault::create(file, kPass);
        fill(*v);
        CHECK(refuses([&] { v->change_passphrase(""); }, Problem::BadPassphrase));
        v->change_passphrase("second 口令");
        v->add(kRoot, named("later"));
        CHECK(!v->check());
    }
    CHECK(refuses([&] { Vault::open(file, kPass); }, Problem::WrongPassphrase));
    CHECK(Vault::open(file, "second 口令")->count() == 6);

    // Killed in the middle: one of the two opens it, and nothing is missing.
    { auto v = Vault::open(file, "second 口令"); for (int i = 0; i < 60; ++i) v->add(kRoot, named(std::to_string(i)), Kind::File, binary_data() + std::to_string(i)); }
    int with_old = 0, halfway = 0;
    for (int round = 0; round < 6; ++round) {
        const std::string copy = file + std::to_string(round);
        fs::copy_file(file, copy);
        std::array<int, 2> ready{};
        if (pipe(ready.data())) std::abort();
        const pid_t child = fork();
        if (!child) {
            auto v = Vault::open(copy, "second 口令");
            if (write(ready[1], "x", 1) != 1) _exit(1);
            v->change_passphrase("third");
            _exit(0);
        }
        char c = 0;
        if (read(ready[0], &c, 1) != 1) std::abort();
        // It writes only after deriving the key; wait for the journal, then a little.
        for (int i = 0; i < 100000 && !fs::exists(copy + "-journal"); ++i) usleep(50);
        usleep(static_cast<useconds_t>(round * round * 4000));
        kill(child, SIGKILL);
        waitpid(child, nullptr, 0);
        close(ready[0]);
        close(ready[1]);
        halfway += fs::exists(copy + "-journal");
        std::unique_ptr<Vault> v;
        try { v = Vault::open(copy, "second 口令"); ++with_old; }
        catch (const Error &e) { CHECK(e.problem == Problem::WrongPassphrase); v = Vault::open(copy, "third"); }
        CHECK(!v->check() && v->count() == 66);
    }
    std::cout << "passphrase change killed 6 times, " << halfway << " with a journal left; the old one opened " << with_old << "\n";
}

void ask_old_passphrase() {
    const std::string file = g_dir + "/asked";
    auto v = Vault::create(file, kPass);
    fill(*v);
    const std::string bytes = slurp(file);
    CHECK(v->passphrase_is(kPass) && !v->passphrase_is("wrong") && !v->passphrase_is(kPass + " "));
    CHECK(refuses([&] { (void)v->passphrase_is(""); }, Problem::BadPassphrase));
    CHECK(slurp(file) == bytes);
    CHECK(refuses([&] { Vault::open(file, kPass); }, Problem::AlreadyOpen));      // still ours
    v->change_passphrase("next");
    CHECK(v->passphrase_is("next") && !v->passphrase_is(kPass));
    const std::string bare = g_dir + "/asked-bare";
    CHECK(refuses([&] { (void)Vault::create(bare)->passphrase_is(kPass); }, Problem::NotEncrypted));
}

void stopped() {
    const std::string file = g_dir + "/long", copy = g_dir + "/long.copy";
    auto v = Vault::create(file, kPass);
    for (int i = 0; i < 16; ++i) v->add(kRoot, named(std::to_string(i)), Kind::File, random_password(1 << 20, true).view());
    for (const bool bare : {true, false}) {
        std::jthread nag([&](const std::stop_token &end) {
            while (!end.stop_requested()) { v->stop_saving(); std::this_thread::sleep_for(std::chrono::microseconds(200)); }
        });
        CHECK(refuses([&] { bare ? v->save_bare_copy(copy) : v->save_encrypted_copy(copy, "x"); }, Problem::Database));
        nag.request_stop();
        nag.join();
        CHECK(!fs::exists(copy) && !fs::exists(copy + "-journal"));
        CHECK(v->count() == 16 && !v->check());
        v->save_bare_copy(copy);                      // nothing is left attached
        CHECK(Vault::open(copy)->count() == 16);
        fs::remove(copy);
    }
}

void damage() {
    const std::string file = g_dir + "/whole", broken = g_dir + "/broken";
    { auto v = Vault::create(file, kPass); fill(*v); }
    const std::string bytes = slurp(file);
    const std::size_t pages = bytes.size() / 4096;
    for (std::size_t page = 0; page < pages; ++page) {
        std::string b = bytes;
        b[page * 4096 + 1000] ^= 1;
        spit(broken, b);
        if (page == 0) { CHECK(refuses([&] { Vault::open(broken, kPass); }, Problem::WrongPassphrase)); continue; }
        bool noticed = false;
        try { noticed = Vault::open(broken, kPass)->check().has_value(); }
        catch (const Error &e) { noticed = e.problem == Problem::DamagedFile; }
        CHECK(noticed);
    }
    for (const std::size_t size : {std::size_t{100}, std::size_t{4095}, std::size_t{4096}, std::size_t{10000}, bytes.size() - 4096, bytes.size() - 1}) {
        spit(broken, bytes.substr(0, size));
        bool right = false;
        try { right = Vault::open(broken, kPass)->check().has_value(); }
        catch (const Error &e) { right = e.problem == (size < 4096 ? Problem::NotVault : Problem::DamagedFile); }
        CHECK(right);
    }
}

void idle() {
    using namespace std::chrono_literals;
    const IdleDeadline::Time t0(1000h);
    IdleDeadline d(5min, t0);
    CHECK(!d.passed(t0) && !d.passed(t0 + 5min - 1ns) && d.passed(t0 + 5min));
    CHECK(d.left(t0) == 300000ms && d.left(t0 + 5min - 1ns) == 1ms && d.left(t0 + 6min) == 0ms);
    CHECK(d.touch(t0 + 4min) && !d.passed(t0 + 8min) && d.passed(t0 + 9min));
    CHECK(!d.touch(t0 + 12h) && d.passed(t0 + 12h));      // asleep: activity afterwards does not bring it back
    const auto a = BootClock::now(), b = BootClock::now();
    CHECK(b >= a && kIdleLock == 5min && kClipboardClear == 30s);
}
} // namespace

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    g_cli = "'" + fs::absolute(argv[1]).string() + "'";
    std::string where = "/tmp/npwcrypt.XXXXXX";
    g_dir = mkdtemp(where.data());
    CHECK(run(g_cli, ":memory:", "PRAGMA cipher_version;").starts_with("4."));
    idle();
    basics();
    commands_agree(g_cli);
    if (const char *old = std::getenv("NPW_OLD_SQLCIPHER")) {
        std::cout << "also with " << run(old, ":memory:", "PRAGMA cipher_version;");
        for (const auto &e : fs::directory_iterator(g_dir)) if (e.path().filename().string().starts_with("ours") || e.path().filename().string().starts_with("theirs") || e.path().filename().string().starts_with("interop")) fs::remove(e.path());
        commands_agree(old);
    }
    convert(true);
    convert(false);
    read_only();
    change_passphrase();
    ask_old_passphrase();
    stopped();
    damage();
    sh("chmod -R u+w '" + g_dir + "'");
    fs::remove_all(g_dir);
    std::cout << passed << " passed, " << failed << " failed\n";
    return failed != 0;
}
