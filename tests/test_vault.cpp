// SPDX-License-Identifier: BSD-3-Clause
#include "../src/save.hpp"
#include "../src/guard.hpp"
#include "../src/vault.hpp"
#include <array>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <fcntl.h>
#include <iostream>
#include <sstream>
#include <sched.h>
#include <sqlite3.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
using namespace npw;

static int failed = 0, passed = 0;
#define CHECK(x) do { if (x) ++passed; else { ++failed; std::cerr << "FAIL " << __LINE__ << ": " #x "\n"; } } while (0)
static bool refuses(const std::function<void()> &f, Problem why) {
    try { f(); } catch (const Error &e) {
        if (e.problem == why) return true;
        std::cerr << "  other reason: " << static_cast<int>(e.problem) << " " << e.detail << "\n";
    }
    return false;
}
static std::string slurp(const std::string &p) { const std::ifstream f(p, std::ios::binary); std::stringstream s; s << f.rdbuf(); return s.str(); }
static Fields F(const std::string &n) { Fields f; f.name = n; return f; }
static std::string sh(const std::string &c) { std::string o; FILE *p = popen((c + " 2>&1").c_str(), "r"); std::array<char, 4096> b{}; while (const size_t n = fread(b.data(), 1, b.size(), p)) o.append(b.data(), n); pclose(p); return o; }

// In a child, with a disk of its own at `where` that has 8 MB. fill(n) leaves n bytes free on it.
static bool on_small_disk(const std::string &where, const std::function<bool(const std::function<void(off_t)> &)> &f) {
    const pid_t c = fork();
    if (!c) {
        if (unshare(CLONE_NEWNS) || mount("none", "/", nullptr, MS_REC | MS_PRIVATE, nullptr) ||
            mount("small", where.c_str(), "tmpfs", 0, "size=8m")) { std::cout << "skipped: no disk of our own\n"; _exit(0); }
        const auto fill = [&](off_t room) {
            const Fd big(::open((where + "/filler").c_str(), O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0600));
            const std::string block(4096, 'x');
            while (write(big.get(), block.data(), block.size()) > 0) {}
            if (ftruncate(big.get(), lseek(big.get(), 0, SEEK_CUR) - room) != 0) _exit(3);
        };
        bool ok = false;
        try { ok = f(fill); } catch (const Error &e) { std::cerr << "  problem " << static_cast<int>(e.problem) << " " << e.detail << "\n"; }
        _exit(ok ? 0 : 1);
    }
    int st = 0;
    waitpid(c, &st, 0);
    return WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

// A saved file must not take the place of a vault that is open, and a failure
// must leave the old file.
void test_save(const std::string &dir) {
    namespace fs = std::filesystem;
    const std::string vault = dir + "/open.npw", link = dir + "/open-link", out = dir + "/saved";
    const auto text = [](const std::string &path) { std::ifstream f(path, std::ios::binary); return std::string(std::istreambuf_iterator<char>(f), {}); };
    fs::create_symlink(vault, link);
    {
        const auto v = Vault::create(vault);
        const Id id = v->add(kRoot, F("a"));
        CHECK(save_whole(vault, "x") == std::errc::text_file_busy && save_whole(link, "x") == std::errc::text_file_busy);
        CHECK(v->get(id).name == "a" && fs::file_size(vault) > 1000);
    }
    CHECK(!save_whole(link, "x") && text(vault) == "x" && fs::is_symlink(link));        // closed: as the user wishes
    CHECK(!save_whole(out, "first") && !save_whole(out, "second") && text(out) == "second" && !fs::exists(out + ".part"));
    std::stop_source stop;           // NOLINT(misc-const-correctness): the request changes its state
    stop.request_stop();
    CHECK(save_whole(out, "third", stop.get_token()) == std::errc::operation_canceled && text(out) == "second" && !fs::exists(out + ".part"));
    CHECK(save_whole(dir + "/no/such", "x") == std::errc::no_such_file_or_directory);
}

// Two disks below one volume, in a copy of the shape of /sys.
void test_crypt_layer(const std::string &dir) {
    namespace fs = std::filesystem;
    const fs::path sys = fs::path(dir) / "sys";
    const auto device = [&](const std::string &name, const std::string &uuid, const std::vector<std::string> &below) {
        fs::create_directories(sys / name / "dm");
        fs::create_directories(sys / name / "slaves");
        std::ofstream(sys / name / "dm/uuid") << uuid << "\n";
        for (const std::string &b : below) fs::create_directory_symlink(sys / b, sys / name / "slaves" / b);
        return sys / name;
    };
    device("sda", "", {}); device("sdb", "", {});
    device("locked-a", "CRYPT-LUKS2-1", {"sda"}); device("locked-b", "CRYPT-LUKS2-2", {"sdb"});
    CHECK(crypt_layer(device("both", "LVM-1", {"locked-a", "locked-b"})).medium == Medium::Luks);
    CHECK(crypt_layer(device("half", "LVM-2", {"locked-a", "sdb"})).place() == Place::Plain);
    CHECK(crypt_layer(device("top", "LVM-3", {"both"})).medium == Medium::Luks && crypt_layer(device("bad", "LVM-4", {"half"})).place() == Place::Plain);
}

int main() {
    std::string tmpl = "/tmp/npwtest.XXXXXX";
    std::string dir = mkdtemp(tmpl.data()), file = dir + "/a.npw";
    std::string binary; for (int i = 0; i < 70000; ++i) binary += static_cast<char>(i * 7919 >> 5);
    const std::string secret = "MARKER-hunter2-secret";
    test_save(dir);
    test_crypt_layer(dir);
    {
        auto v = Vault::create(file);
        struct stat st{}; stat(file.c_str(), &st); CHECK((st.st_mode & 0777) == 0600);
        CHECK(refuses([&] { Vault::create(file); }, Problem::FileExists));
        CHECK(refuses([&] { Vault::open(file); }, Problem::AlreadyOpen));

        Fields f = F("  Microsoft  "); f.descr = "個人\n帳號"; f.tags = {"個人", "恢復密鑰", "個人"}; f.expires = "2027-03-01"; f.icon = "e:🪟";
        Id ms = v->add(kRoot, f);
        const Node n = v->get(ms);
        CHECK(n.name == "Microsoft" && n.descr == f.descr && n.expires == f.expires && n.icon == f.icon && n.uuid.size() == 32);
        CHECK(v->tags(ms).size() == 2);
        f.expires = "2027-02-30"; CHECK(refuses([&] { v->update(ms, f); }, Problem::BadDay));
        CHECK(refuses([&] { v->add(kRoot, F("   ")); }, Problem::NameEmpty));
        CHECK(refuses([&] { v->add(kRoot, F(std::string(201, 'x'))); }, Problem::NameTooLong));
        CHECK(refuses([&] { v->add(999, F("x")); }, Problem::NoSuchNode));

        // content, history, restore, purge
        const Id pw = v->add(ms, F("密碼"), Kind::Password, "first");
        v->set_content(pw, Kind::Password, secret);
        v->set_content(pw, Kind::Password, secret);          // unchanged: no new version
        v->set_content(pw, Kind::Password, "third");
        CHECK(v->content(pw) == "third" && v->history(pw).size() == 2);
        CHECK(v->version_content(v->history(pw)[0].id) == secret);
        v->restore(v->history(pw)[1].id);
        CHECK(v->content(pw) == "first" && v->history(pw).size() == 3);
        CHECK(slurp(file).find(secret) != std::string::npos);
        for (auto &h : v->history(pw)) if (v->version_content(h.id) == secret) v->purge_version(h.id);
        CHECK(slurp(file).find(secret) == std::string::npos);

        const Id bin = v->add(ms, F("恢復密鑰.pdf"), Kind::File, binary);
        CHECK(v->content(bin) == binary && v->get(bin).size == 70000);
        for (const Kind k : {Kind::Age, Kind::Recipient, Kind::Otp, Kind::Pgp, Kind::Ssh}) {
            const Id one = v->add(ms, F("new kind"), k, "text");
            CHECK(v->get(one).kind == k && v->content(one) == "text" && kind_from(kind_code(k)) == k);
            v->remove(one);
        }
        const Id empty = v->add(ms, F("空"), Kind::Memo, "");
        CHECK(v->content(empty).empty() && v->get(empty).kind == Kind::Memo);

        // depth limit and moves
        Id p = kRoot; std::vector<Id> chain;
        for (int i = 1; i <= kMaxDepth; ++i) chain.push_back(p = v->add(p, F("層" + std::to_string(i))));
        CHECK(v->depth(p) == 16 && v->subtree_height(chain[0]) == 16 && v->subtree_count(chain[0]) == 16);
        CHECK(refuses([&] { v->add(p, F("17")); }, Problem::TooDeep));
        CHECK(refuses([&] { v->move(chain[0], chain[5]); }, Problem::IntoItself));
        CHECK(refuses([&] { v->move(chain[0], chain[0]); }, Problem::IntoItself));
        CHECK(refuses([&] { v->move(chain[0], ms); }, Problem::TooDeep));
        CHECK(refuses([&] { v->move(ms, chain[14]); }, Problem::TooDeep));   // ms has children
        v->move(chain[8], ms); CHECK(v->depth(chain[15]) == 9);
        v->move(chain[8], kRoot); CHECK(v->depth(chain[8]) == 1);
        CHECK(refuses([&] { v->place(chain[0], chain[5], kRoot); }, Problem::IntoItself));
        {
            const Id box = v->add(kRoot, F("order"));
            const Id a = v->add(box, F("a")), b = v->add(box, F("b")), c = v->add(box, F("c")), far = v->add(kRoot, F("far"));
            const auto order = [&] {
                std::string names;
                for (const Node &n : v->children(box)) names += n.name + " ";
                return names;
            };
            v->place(c, box, a); CHECK(order() == "c a b ");
            v->place(c, box, kRoot); CHECK(order() == "a b c ");
            v->place(a, box, a); CHECK(order() == "a b c ");
            v->place(far, box, b); CHECK(order() == "a far b c " && v->get(far).parent == box);
            v->place(b, kRoot, box); CHECK(order() == "a far c " && v->get(b).parent == kRoot);
            v->remove(b); v->remove(box);
        }

        // order
        auto names = [&] { std::string s; for (auto &c : v->children(ms)) s += c.name + "|"; return s; };
        CHECK(names() == "密碼|恢復密鑰.pdf|空|");
        v->shift(empty, -1); CHECK(names() == "密碼|空|恢復密鑰.pdf|");
        v->shift(pw, -1); CHECK(names() == "密碼|空|恢復密鑰.pdf|");

        // search never looks at contents
        CHECK(v->search("micro").size() == 1 && v->search("帳號").size() == 1 && v->search("恢復").size() == 2);
        CHECK(v->search("first").empty() && v->search("%").empty() && v->search("_").empty());
        CHECK(v->with_tag("個人").size() == 1 && v->expiring_by("2027-03-01").size() == 1 && v->expiring_by("2027-02-28").empty());

        // icons
        const std::string ic = v->add_icon("png-bytes"); CHECK(ic == v->add_icon("png-bytes") && v->icon_png(ic) == "png-bytes");
        Fields g = F("空"); g.icon = ic; v->update(empty, g); CHECK(v->icon_png(v->get(empty).icon) == "png-bytes");
        g.icon = ""; v->update(empty, g); CHECK(v->icon_png(ic).empty());

        // delete takes the whole branch, its tags and its history, and leaves no trace
        const Id tmp = v->add(kRoot, F("MARKER-branch")); const Id kid = v->add(tmp, F("k"), Kind::Memo, "MARKER-gone-content");
        v->set_content(kid, Kind::Memo, "x"); v->remove(tmp);
        CHECK(!v->exists(kid) && slurp(file).find("MARKER-") == std::string::npos);
        CHECK(!v->check());

        // names that are awkward as files
        v->add(ms, F("a/b"), Kind::Memo, "slash"); v->add(ms, F("a/b"), Kind::Memo, "twin"); v->add(ms, F("content"), Kind::Memo, "c");
        v->add(ms, F(".."), Kind::Memo, "dots"); v->set_content(ms, Kind::Memo, "own content");
    }
    // the stock tool unpacks everything, byte for byte
    const std::string unpack = sh("mkdir " + dir + "/out && cd " + dir + "/out && sqlite3 ../a.npw \"SELECT writefile(path, sqlar_uncompress(content, sz)) FROM files\" && echo __NPW_OK__");
    if (unpack.find("__NPW_OK__") == std::string::npos) {
        std::string which = sh("which sqlite3");
        while (!which.empty() && (which.back() == '\n' || which.back() == '\r')) which.pop_back();
        std::cerr << "sqlite3 unpack failed (sqlite3=" << which << "): " << unpack << "\n";
    }
    const std::string m = dir + "/out/Microsoft/";
    CHECK(slurp(m + "恢復密鑰.pdf") == binary); CHECK(slurp(m + "content") == "own content"); CHECK(slurp(m + "description.txt") == "個人\n帳號");
    CHECK(slurp(m + "a／b") == "slash"); CHECK(slurp(m + ".._") == "dots");
    CHECK(sh("ls " + m + " | grep -c 'a／b #'") == "1\n"); CHECK(sh("cat " + m + "content\\ \\#*") == "c");

    // the file goes away while it is open
    {
        const std::string here = dir + "/here.npw", away = dir + "/away.npw";
        auto v = Vault::create(here);
        const Id id = v->add(kRoot, F("a"), Kind::Memo, "before");
        const auto nothing_written = [&] {
            const std::string was = slurp(away);
            bool all = !v->in_place() && v->content(id) == "before";
            all = refuses([&] { v->add(kRoot, F("b")); }, Problem::FileGone) && all;
            all = refuses([&] { v->update(id, F("b")); }, Problem::FileGone) && all;
            all = refuses([&] { v->set_content(id, Kind::Memo, "after"); }, Problem::FileGone) && all;
            all = refuses([&] { v->remove(id); }, Problem::FileGone) && all;
            all = refuses([&] { v->set_setting("icons", "1"); }, Problem::FileGone) && all;
            return all && slurp(away) == was;
        };
        CHECK(v->in_place());
        std::filesystem::rename(here, away);
        CHECK(nothing_written());
        CHECK(!std::filesystem::exists(here) && !std::filesystem::exists(here + "-journal"));
        std::filesystem::copy_file(file, here);              // another file under the name
        const std::string other = slurp(here);
        CHECK(nothing_written());
        CHECK(slurp(here) == other);
        std::filesystem::rename(away, here);                 // the same one is back
        v->set_content(id, Kind::Memo, "after");
        CHECK(v->in_place() && v->content(id) == "after");
        v.reset();
        CHECK(Vault::open(here)->content(id) == "after");
        std::filesystem::remove(here);
    }

    // reopen, read-only, foreign files
    { auto v = Vault::open(file); CHECK(v->search("Microsoft").size() == 1 && !v->read_only()); }
    {
        sh("mkdir " + dir + "/ro && cp " + file + " " + dir + "/ro/ && chmod 755 " + dir + " && chmod 444 " + dir + "/ro/a.npw && chmod 555 " + dir + "/ro");
        const pid_t c = fork();
        if (!c) {
            if (geteuid() == 0 && (setgid(65534) || setuid(65534))) _exit(9);
            try { auto v = Vault::open(dir + "/ro/a.npw"); const bool ok = v->read_only() && v->count() > 5 && refuses([&] { v->add(kRoot, F("x")); }, Problem::ReadOnly); _exit(ok ? 0 : 1); }
            catch (const std::exception &e) { std::cerr << e.what() << "\n"; _exit(2); }
        }
        int st = 0; waitpid(c, &st, 0); CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    }
    std::ofstream(dir + "/junk") << "hello"; CHECK(refuses([&] { Vault::open(dir + "/junk"); }, Problem::NotVault));
    sh("sqlite3 " + dir + "/other.db 'create table t(a)'"); CHECK(refuses([&] { Vault::open(dir + "/other.db"); }, Problem::OtherDatabase));
    sh("cp " + file + " " + dir + "/new.npw; sqlite3 " + dir + "/new.npw 'pragma user_version=9'"); CHECK(refuses([&] { Vault::open(dir + "/new.npw"); }, Problem::OtherVersion));
    try { Vault::open(dir + "/new.npw"); } catch (const Error &e) { CHECK(e.number == 9); }
    CHECK(refuses([&] { Vault::open(dir + "/none"); }, Problem::CannotOpen));

    {   // renaming a node must not change when its content was written
        auto v = Vault::create(dir + "/time.npw"); const Id a = v->add(kRoot, F("a"), Kind::Password, "one");
        const auto first = v->get(a).written; sleep(2);
        v->update(a, F("b")); CHECK(v->get(a).written == first && v->get(a).modified > first);
        v->set_content(a, Kind::Password, "two");
        CHECK(v->history(a).size() == 1 && v->history(a)[0].written == first && v->history(a)[0].replaced > first);
    }

    {
        auto v = Vault::create(dir + "/set.npw"); CHECK(v->setting("icons").empty());
        v->set_setting("icons", "1"); v->set_setting("icons", "2"); CHECK(v->setting("icons") == "2");
    }
    CHECK(Vault::open(dir + "/set.npw")->setting("icons") == "2");

    {   // A future content type is still exportable, but must not become a live node.
        const std::string path = dir + "/future.npw";
        auto v = Vault::create(path);
        const Id id = v->add(kRoot, F("memo"), Kind::Memo, "old");
        v->set_content(id, Kind::Memo, "current");
        v.reset();
        sh("sqlite3 " + path + " \"UPDATE history SET kind='future_type'\"");
        v = Vault::open(path);
        const Version old = v->history(id).at(0);
        CHECK(!old.known_kind && old.kind == Kind::File && v->version_content(old.id) == "old");
        CHECK(refuses([&] { v->restore(old.id); }, Problem::UnknownKind));
        v.reset();
        v = Vault::open(path);
        CHECK(v->content(id) == "current" && v->history(id).size() == 1 && v->version_content(old.id) == "old");
    }

    {   // damage is found, named, and can be repaired
        const std::string bad = dir + "/bad.npw";
        { auto v = Vault::create(bad); const Id a = v->add(kRoot, F("a"), Kind::Memo, "old"); v->set_content(a, Kind::Memo, "new"); v->add(a, F("b"), Kind::Memo, "b"); }
        const auto problem = [&](const std::string &sql) {
            sh("cp " + bad + " " + bad + "2; sqlite3 " + bad + "2 \"" + sql + "\"");
            return Vault::open(bad + "2")->check();
        };
        auto e = problem("UPDATE history SET content=x'00', sz=5"); CHECK(e && e->problem == Problem::DamagedOldVersion && e->name == "a");
        e = problem("DELETE FROM node WHERE name='a'"); CHECK(e && e->problem == Problem::DamagedTree);
        e = problem("UPDATE node SET content=x'0102', sz=5 WHERE name='a'"); CHECK(e && e->problem == Problem::DamagedContent && e->name == "a");
        auto v = Vault::open(bad + "2"); const Id a = v->search("a")[0].id;
        CHECK(refuses([&] { v->content(a); }, Problem::DamagedContent));
        v->set_content(a, Kind::Memo, "good"); CHECK(v->content(a) == "good" && v->history(a).size() == 2);
        CHECK(refuses([&] { v->version_content(v->history(a)[0].id); }, Problem::DamagedContent));
        CHECK(sh("sqlite3 " + bad + "2 'SELECT hex(content) FROM history ORDER BY id DESC LIMIT 1'") == "0102\n");
    }

    {   // a vault that another tool has switched to WAL, in a folder with an awkward name
        const std::string odd = dir + "/100% #1?a=b", wal = odd + "/w.npw", q = "'" + wal + "'";
        sh("mkdir '" + odd + "'"); Vault::create(wal)->add(kRoot, F("one"));
        CHECK(sh("sqlite3 " + q + " 'PRAGMA journal_mode=WAL'") == "wal\n");
        sh("mkdir '" + odd + "/ro'; cp " + q + " '" + odd + "/ro/'");
        { auto v = Vault::open(wal); v->add(kRoot, F("two")); CHECK(v->count() == 2 && sh("ls '" + odd + "'") == "ro\nw.npw\n"); }
        CHECK(sh("sqlite3 " + q + " 'PRAGMA journal_mode'") == "delete\n");
        const std::string ro = odd + "/ro/w.npw";
        const auto as_nobody = [&](const std::function<bool()> &f) {
            sh("chmod 755 " + dir + " '" + odd + "'; chmod 444 '" + odd + "/ro/'*; chmod 555 '" + odd + "/ro'");
            const pid_t c = fork();
            if (!c) {
                bool ok = false;
                try { ok = (geteuid() != 0 || (!setgid(65534) && !setuid(65534))) && f(); }
                catch (const Error &e) { std::cerr << "  problem " << static_cast<int>(e.problem) << " " << e.detail << "\n"; }
                _exit(ok ? 0 : 1);
            }
            int st = 0; waitpid(c, &st, 0);
            sh("chmod 755 '" + odd + "/ro'");
            return WIFEXITED(st) && WEXITSTATUS(st) == 0;
        };
        CHECK(as_nobody([&] { auto v = Vault::open(ro); return v->read_only() && v->count() == 1 && !v->check(); }));
        std::ofstream(ro + "-wal") << "something";
        CHECK(as_nobody([&] { return refuses([&] { Vault::open(ro); }, Problem::UnfinishedChanges); }));
        // the journal is not beside a link, but beside the file
        sh("ln -s '" + ro + "' '" + odd + "/link.npw'");
        CHECK(as_nobody([&] { return refuses([&] { Vault::open(odd + "/link.npw"); }, Problem::UnfinishedChanges); }));
        // stopped in the middle of a change: without its journal this file is damaged
        sh("chmod 755 '" + odd + "/ro'; rm -f '" + odd + "/ro/'*");
        { auto v = Vault::create(odd + "/hot.npw"); v->add(kRoot, F("big"), Kind::File, binary + binary); }
        const pid_t c = fork();
        if (!c) {
            sqlite3 *db = nullptr;
            sqlite3_open((odd + "/hot.npw").c_str(), &db);
            sqlite3_exec(db, "PRAGMA cache_size=2; BEGIN; UPDATE node SET content=randomblob(140000)", nullptr, nullptr, nullptr);
            sh("cp '" + odd + "/hot.npw' '" + ro + "'; cp '" + odd + "/hot.npw-journal' '" + ro + "-journal'");
            _exit(0);
        }
        waitpid(c, nullptr, 0);
        CHECK(as_nobody([&] { return refuses([&] { Vault::open(ro); }, Problem::UnfinishedChanges); }));
    }

    CHECK(Vault::open("/" + dir + "/set.npw")->setting("icons") == "2");      // two slashes at the front

    if (geteuid() == 0) {   // no space left
        const std::string small = dir + "/small";
        sh("mkdir " + small);
        CHECK(on_small_disk(small, [&](const auto &fill) {
            // What cannot be made leaves nothing, so that it can be tried again.
            for (const char *pass : {"", "secret"}) {
                const auto create = [&] { return *pass ? Vault::create(small + "/v", pass) : Vault::create(small + "/v"); };
                fill(4096);
                if (!refuses([&] { create(); }, Problem::DiskFull) || !sh("ls " + small + "/v*").starts_with("ls:")) return false;
                fill(100000);
                create()->add(kRoot, F("a"));
                sh("rm " + small + "/v");
            }
            return true;
        }));
        CHECK(on_small_disk(small, [&](const auto &fill) {
            // Deleting works, and says so, although the file cannot be made smaller.
            auto v = Vault::create(small + "/v");
            v->add(kRoot, F("big"), Kind::File, random_password(1000000, true).view());
            const Id a = v->add(kRoot, F("a"), Kind::Memo, "MARKER-one"), b = v->add(kRoot, F("b"), Kind::Memo, "MARKER-two");
            v->set_content(a, Kind::Memo, "x");
            const auto size = slurp(small + "/v").size();
            fill(200000);
            v->purge_version(v->history(a)[0].id);
            v->remove(b);
            const std::string left = slurp(small + "/v");
            return left.size() == size && left.find("MARKER") == std::string::npos && v->history(a).empty() && !v->exists(b) && !v->check();
        }));
        CHECK(on_small_disk(small, [&](const auto &fill) {
            auto v = Vault::create(small + "/v", "old");
            v->add(kRoot, F("big"), Kind::File, random_password(1000000, true).view());
            fill(200000);
            if (!refuses([&] { v->change_passphrase("new"); }, Problem::DiskFull)) return false;
            v->set_setting("after", "1");
            v.reset();
            v = Vault::open(small + "/v", "old");
            return v->setting("after") == "1" && !v->check();
        }));
    } else {
        std::cerr << "skipped: disk-full tests require root\n";
    }

    // killed in the middle of many writes: the file opens and is sound
    for (int round = 0; round < 5; ++round) {
        const std::string k = dir + "/kill" + std::to_string(round);
        std::array<int, 2> ready{};
        CHECK(pipe(ready.data()) == 0);
        const pid_t c = fork();
        if (!c) {
            auto v = Vault::create(k);
            for (int i = 0;; ++i) {
                v->add(kRoot, F("n" + std::to_string(i)), Kind::File, binary);
                if (i == 0 && write(ready[1], "x", 1) != 1) _exit(1);
            }
        }
        // Not before the first node is there: on a busy machine that takes a while.
        close(ready[1]);
        char first = 0;
        CHECK(read(ready[0], &first, 1) == 1);
        close(ready[0]);
        usleep(60000 + round * 37000); kill(c, SIGKILL); waitpid(c, nullptr, 0);
        auto v = Vault::open(k); CHECK(!v->check()); auto all = v->children(kRoot); CHECK(!all.empty());
        CHECK(all.empty() || v->content(all.back().id) == binary);
    }
    for (const bool lowered : {false, true}) {   // a crash leaves no memory on a disk
        const pid_t c = fork();
        if (!c) {
            const rlimit none{0, 0};
            if (lowered && (setrlimit(RLIMIT_CORE, &none) || (geteuid() == 0 && setuid(65534)))) _exit(9);
            forbid_core_dumps();
            rlimit now{};
            getrlimit(RLIMIT_CORE, &now);
            if (now.rlim_cur != 1 && prctl(PR_GET_DUMPABLE) != 0) _exit(1);
            signal(SIGABRT, SIG_DFL);
            abort();
        }
        int st = 0; waitpid(c, &st, 0); CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGABRT && !WCOREDUMP(st));
    }
    CHECK(split_tags(" a，b、a ; c\n") == (std::vector<std::string>{"a", "b", "c"}));
    CHECK(valid_day("2028-02-29") && !valid_day("2027-02-29") && !valid_day("2027-13-01") && !valid_day("27-1-1") && valid_day(""));
    CHECK(random_password(24, true).size() == 24 && random_password(24, true) != random_password(24, true));
    sh("chmod -R u+w " + dir + "; rm -r " + dir);
    std::cout << passed << " passed, " << failed << " failed\n";
    return failed != 0;
}
