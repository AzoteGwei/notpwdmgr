// SPDX-License-Identifier: BSD-3-Clause
#include "../src/vault.hpp"
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <functional>
#include <iostream>
#include <sstream>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
using namespace npw;

static int failed = 0, passed = 0;
#define CHECK(x) do { if (x) ++passed; else { ++failed; std::cerr << "FAIL " << __LINE__ << ": " #x "\n"; } } while (0)
static bool refuses(const std::function<void()> &f, const char *why) {
    try { f(); } catch (const Error &e) {
        if (std::string(e.what()).find(why) != std::string::npos) return true;
        std::cerr << "  other reason: " << e.what() << "\n";
    }
    return false;
}
static std::string slurp(const std::string &p) { std::ifstream f(p, std::ios::binary); std::stringstream s; s << f.rdbuf(); return s.str(); }
static Fields F(const std::string &n) { Fields f; f.name = n; return f; }
static std::string sh(const std::string &c) { std::string o; FILE *p = popen((c + " 2>&1").c_str(), "r"); char b[4096]; while (size_t n = fread(b, 1, sizeof b, p)) o.append(b, n); pclose(p); return o; }

int main() {
    char tmpl[] = "/tmp/npwtest.XXXXXX";
    std::string dir = mkdtemp(tmpl), file = dir + "/a.npw";
    std::string binary; for (int i = 0; i < 70000; ++i) binary += static_cast<char>(i * 7919 >> 5);
    const std::string secret = "MARKER-hunter2-secret";
    {
        auto v = Vault::create(file);
        struct stat st; stat(file.c_str(), &st); CHECK((st.st_mode & 0777) == 0600);
        CHECK(refuses([&] { Vault::create(file); }, "已存在"));
        CHECK(refuses([&] { Vault::open(file); }, "另一個窗口"));

        Fields f = F("  Microsoft  "); f.descr = "個人\n帳號"; f.tags = {"個人", "恢復密鑰", "個人"}; f.expires = "2027-03-01"; f.icon = "e:🪟";
        Id ms = v->add(kRoot, f);
        Node n = v->get(ms);
        CHECK(n.name == "Microsoft" && n.descr == f.descr && n.expires == f.expires && n.icon == f.icon && n.uuid.size() == 32);
        CHECK(v->tags(ms).size() == 2);
        f.expires = "2027-02-30"; CHECK(refuses([&] { v->update(ms, f); }, "到期日"));
        CHECK(refuses([&] { v->add(kRoot, F("   ")); }, "不能爲空"));
        CHECK(refuses([&] { v->add(kRoot, F(std::string(201, 'x'))); }, "太長"));
        CHECK(refuses([&] { v->add(999, F("x")); }, "不存在"));

        // content, history, restore, purge
        Id pw = v->add(ms, F("密碼"), Kind::Password, "first");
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

        Id bin = v->add(ms, F("恢復密鑰.pdf"), Kind::File, binary);
        CHECK(v->content(bin) == binary && v->get(bin).size == 70000);
        Id empty = v->add(ms, F("空"), Kind::Memo, "");
        CHECK(v->content(empty).empty() && v->get(empty).kind == Kind::Memo);

        // depth limit and moves
        Id p = kRoot; std::vector<Id> chain;
        for (int i = 1; i <= kMaxDepth; ++i) chain.push_back(p = v->add(p, F("層" + std::to_string(i))));
        CHECK(v->depth(p) == 16 && v->subtree_height(chain[0]) == 16 && v->subtree_count(chain[0]) == 16);
        CHECK(refuses([&] { v->add(p, F("17")); }, "16 層"));
        CHECK(refuses([&] { v->move(chain[0], chain[5]); }, "子孫"));
        CHECK(refuses([&] { v->move(chain[0], chain[0]); }, "子孫"));
        CHECK(refuses([&] { v->move(chain[0], ms); }, "16 層"));
        CHECK(refuses([&] { v->move(ms, chain[14]); }, "16 層"));   // ms has children
        v->move(chain[8], ms); CHECK(v->depth(chain[15]) == 9);
        v->move(chain[8], kRoot); CHECK(v->depth(chain[8]) == 1);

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
        std::string ic = v->add_icon("png-bytes"); CHECK(ic == v->add_icon("png-bytes") && v->icon_png(ic) == "png-bytes");
        Fields g = F("空"); g.icon = ic; v->update(empty, g); CHECK(v->icon_png(v->get(empty).icon) == "png-bytes");
        g.icon = ""; v->update(empty, g); CHECK(v->icon_png(ic).empty());

        // delete takes the whole branch, its tags and its history, and leaves no trace
        Id tmp = v->add(kRoot, F("MARKER-branch")); Id kid = v->add(tmp, F("k"), Kind::Memo, "MARKER-gone-content");
        v->set_content(kid, Kind::Memo, "x"); v->remove(tmp);
        CHECK(!v->exists(kid) && slurp(file).find("MARKER-") == std::string::npos);
        CHECK(v->check().empty());

        // names that are awkward as files
        v->add(ms, F("a/b"), Kind::Memo, "slash"); v->add(ms, F("a/b"), Kind::Memo, "twin"); v->add(ms, F("content"), Kind::Memo, "c");
        v->add(ms, F(".."), Kind::Memo, "dots"); v->set_content(ms, Kind::Memo, "own content");
    }
    // the stock tool unpacks everything, byte for byte
    sh("mkdir " + dir + "/out && cd " + dir + "/out && sqlite3 ../a.npw \"SELECT writefile(path, sqlar_uncompress(content, sz)) FROM files\"");
    std::string m = dir + "/out/Microsoft/";
    CHECK(slurp(m + "恢復密鑰.pdf") == binary); CHECK(slurp(m + "content") == "own content"); CHECK(slurp(m + "description.txt") == "個人\n帳號");
    CHECK(slurp(m + "a／b") == "slash"); CHECK(slurp(m + ".._") == "dots");
    CHECK(sh("ls " + m + " | grep -c 'a／b #'") == "1\n"); CHECK(sh("cat " + m + "content\\ \\#*") == "c");

    // reopen, read-only, foreign files
    { auto v = Vault::open(file); CHECK(v->search("Microsoft").size() == 1 && !v->read_only()); }
    if (geteuid() == 0) {
        sh("mkdir " + dir + "/ro && cp " + file + " " + dir + "/ro/ && chmod 755 " + dir + " && chmod 444 " + dir + "/ro/a.npw && chmod 555 " + dir + "/ro");
        pid_t c = fork();
        if (!c) {
            if (setgid(65534) || setuid(65534)) _exit(9);
            try { auto v = Vault::open(dir + "/ro/a.npw"); bool ok = v->read_only() && v->count() > 5 && refuses([&] { v->add(kRoot, F("x")); }, "只讀"); _exit(ok ? 0 : 1); }
            catch (const std::exception &e) { std::cerr << e.what() << "\n"; _exit(2); }
        }
        int st; waitpid(c, &st, 0); CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    }
    std::ofstream(dir + "/junk") << "hello"; CHECK(refuses([&] { Vault::open(dir + "/junk"); }, "不是裸庫"));
    sh("sqlite3 " + dir + "/other.db 'create table t(a)'"); CHECK(refuses([&] { Vault::open(dir + "/other.db"); }, "不是 notpwdmgr"));
    sh("cp " + file + " " + dir + "/new.npw; sqlite3 " + dir + "/new.npw 'pragma user_version=9'"); CHECK(refuses([&] { Vault::open(dir + "/new.npw"); }, "版本是 9"));
    CHECK(refuses([&] { Vault::open(dir + "/none"); }, "不能打開"));

    {   // renaming a node must not change when its content was written
        auto v = Vault::create(dir + "/time.npw"); Id a = v->add(kRoot, F("a"), Kind::Password, "one");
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

    // killed in the middle of many writes: the file opens and is sound
    for (int round = 0; round < 5; ++round) {
        std::string k = dir + "/kill" + std::to_string(round);
        pid_t c = fork();
        if (!c) { auto v = Vault::create(k); for (int i = 0;; ++i) v->add(kRoot, F("n" + std::to_string(i)), Kind::File, binary); }
        usleep(60000 + round * 37000); kill(c, SIGKILL); waitpid(c, nullptr, 0);
        auto v = Vault::open(k); CHECK(v->check().empty()); auto all = v->children(kRoot); CHECK(!all.empty());
        CHECK(all.empty() || v->content(all.back().id) == binary);
    }
    CHECK(split_tags(" a，b、a ; c\n") == (std::vector<std::string>{"a", "b", "c"}));
    CHECK(valid_day("2028-02-29") && !valid_day("2027-02-29") && !valid_day("2027-13-01") && !valid_day("27-1-1") && valid_day(""));
    CHECK(random_password(24, true).size() == 24 && random_password(24, true) != random_password(24, true));
    sh("chmod -R u+w " + dir + "; rm -r " + dir);
    std::cout << passed << " passed, " << failed << " failed\n";
    return failed != 0;
}
