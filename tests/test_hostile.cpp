// SPDX-License-Identifier: BSD-3-Clause
// Damaged and hostile vault files. Each case was found by tests/fuzz/fuzz_vault.cpp
// or by thinking like it, and crashed, hung or lied before it was fixed.
#include "../src/vault.hpp"
#include <cstdlib>
#include <functional>
#include <iostream>
#include <sqlite3.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
using namespace npw;

static int failed = 0, passed = 0;
static std::string dir;
#define CHECK(x) do { if (x) ++passed; else { ++failed; std::cerr << "FAIL " << __LINE__ << ": " #x "\n"; } } while (0)

static Fields F(const std::string &n) { Fields f; f.name = n; return f; }

// 1 = a, 2 = a/b, 3 = a/b/c, 4 = d; 2 has content and one old version.
static std::string hostile(const std::string &sql) {
    static int n = 0;
    const std::string file = dir + "/" + std::to_string(++n) + ".npw";
    {
        const auto v = Vault::create(file);
        const Id a = v->add(kRoot, F("a")), b = v->add(a, F("b"), Kind::Memo, "one");
        v->add(b, F("c"));
        v->add(kRoot, F("d"));
        v->set_content(b, Kind::Memo, "two");
    }
    sqlite3 *db = nullptr;
    sqlite3_open(file.c_str(), &db);
    char *why = nullptr;
    if (sqlite3_exec(db, ("PRAGMA writable_schema=ON;" + sql).c_str(), nullptr, nullptr, &why) != SQLITE_OK) {
        ++failed;
        std::cerr << "test is wrong: " << why << "\n";
    }
    sqlite3_free(why);
    sqlite3_close(db);
    return file;
}

// In a child, because the failure is a crash, a hang or a lot of memory.
static bool survives(const std::function<bool()> &f) {
    const pid_t c = fork();
    if (!c) {
        alarm(60);
        const auto peak = [] { rusage use{}; getrusage(RUSAGE_SELF, &use); return use.ru_maxrss / 1024; };   // MB
        const auto before = peak();         // the parent's memory counts too
        bool ok = false;
        try { ok = f(); } catch (const Error &e) { std::cerr << "  problem " << static_cast<int>(e.problem) << " " << e.detail << "\n"; }
        _exit(ok && peak() - before < 300 ? 0 : 1);
    }
    int st = 0;
    waitpid(c, &st, 0);
    return WIFEXITED(st) && WEXITSTATUS(st) == 0;
}
static bool throws(const std::function<void()> &f) { try { f(); } catch (const Error &) { return true; } return false; }
[[maybe_unused]] static bool not_opened(const std::string &sql) {
    return survives([file = hostile(sql)] { return throws([&] { Vault::open(file); }); });
}

int main() {
    std::string tmpl = "/tmp/npwhostile.XXXXXX";
    dir = mkdtemp(tmpl.data());

    CHECK(survives([f = hostile("")] { const auto v = Vault::open(f); return !v->check() && v->all().size() == 4; }));

    // unpack: a small file must not ask for gigabytes
    for (const char *sz : {"2147483647", "524288001", "400000000"})
        CHECK(survives([f = hostile(std::string("UPDATE node SET content=x'789c030000000001', sz=") + sz + " WHERE id=2")] {
            const auto v = Vault::open(f);
            return throws([&] { v->content(2); }) && v->check();
        }));

    // shift: the index of siblings has lost the node
    CHECK(survives([f = hostile("CREATE TEMP TABLE keep AS SELECT * FROM sqlite_schema WHERE name='node_parent';"
                                "DELETE FROM sqlite_schema WHERE name='node_parent'; PRAGMA writable_schema=RESET; PRAGMA writable_schema=ON;"
                                "UPDATE node SET parent=1 WHERE id=4; INSERT INTO sqlite_schema SELECT * FROM keep")] {
        const auto v = Vault::open(f);
        return v->children(1).size() == 1 && throws([&] { v->shift(4, -1); }) && v->check();
    }));

    // the schema is code from the file's author
    CHECK(survives([f = hostile("CREATE TRIGGER t AFTER INSERT ON node BEGIN DELETE FROM node WHERE id=1; END;"
                                "CREATE TRIGGER u AFTER UPDATE ON node BEGIN INSERT INTO tag WITH RECURSIVE c(i) AS"
                                " (VALUES(1) UNION ALL SELECT i+1 FROM c) SELECT 1,i FROM c; END")] {
        const auto v = Vault::open(f);
        v->add(kRoot, F("new"));
        v->update(4, F("other"));
        return v->exists(1) && v->tags(1).empty();
    }));
    const std::string forever = "WITH RECURSIVE c(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM c)";
    CHECK(not_opened("DROP TABLE node; CREATE VIEW node AS " + forever + " SELECT i id,NULL uuid,NULL parent,1 ord,'x' name,'' kind,"
                     "NULL content,0 sz,'' descr,'' icon,'' expires,0 created,0 modified,0 written FROM c"));
    CHECK(not_opened("DROP TABLE tag; CREATE VIEW tag AS " + forever + " SELECT i node, i name FROM c"));
    // Written by hand, because the SQLite of the AppImage has no fts5 to create one with.
    CHECK(not_opened("DROP TABLE tag; INSERT INTO sqlite_schema VALUES('table','tag','tag',0,'CREATE VIRTUAL TABLE tag USING fts5(node,name)')"));
    CHECK(not_opened("DROP TABLE history"));
    CHECK(not_opened("ALTER TABLE node DROP COLUMN descr"));
    CHECK(not_opened("ALTER TABLE node ADD COLUMN x AS (hex(zeroblob(400000000)))"));
    CHECK(not_opened("DELETE FROM tag; ALTER TABLE tag ADD COLUMN x DEFAULT (hex(zeroblob(400000000)))"));
    CHECK(not_opened("CREATE TABLE more(a); CREATE INDEX i ON more(hex(zeroblob(400000000)))"));
    CHECK(not_opened("CREATE INDEX i ON node(name) WHERE hex(zeroblob(400000000)) > name"));
    CHECK(survives([f = hostile("UPDATE sqlite_schema SET sql=replace(sql,'name     TEXT','name TEXT CHECK(length(hex(zeroblob(400000000)))>0)')")] {
        const auto v = Vault::open(f);
        v->add(kRoot, F("new"));
        return !v->check();
    }));
    CHECK(survives([f = hostile("CREATE TABLE more(a); ALTER TABLE node ADD COLUMN mine; CREATE VIEW mine AS SELECT 1")] {
        const auto v = Vault::open(f);          // harmless additions stay possible
        v->remove(v->add(kRoot, F("new")));
        return !v->check();
    }));

    // the tree is drawn by recursion
    CHECK(not_opened("PRAGMA foreign_keys=OFF; UPDATE node SET id=0 WHERE id=4"));
    CHECK(not_opened("PRAGMA foreign_keys=OFF; UPDATE node SET id=0, parent=0 WHERE id=4"));
    const std::string chain = "INSERT INTO node(id,uuid,parent,ord,name,created,modified,written) WITH RECURSIVE c(i) AS"
                              " (VALUES(1000) UNION ALL SELECT i+1 FROM c WHERE i<20000) SELECT i,randomblob(16),";
    CHECK(not_opened(chain + "iif(i=1000,NULL,i-1),1,'x',0,0,0 FROM c"));
    CHECK(not_opened(chain + "iif(i=1000,'text',i-0.5),1,'x',0,0,0 FROM c"));
    CHECK(not_opened("UPDATE node SET kind='unknown' WHERE id=3"));
    // A loop hangs nowhere in the tree: nothing to draw, but its nodes are lost to the user.
    CHECK(survives([f = hostile("UPDATE node SET parent=3 WHERE id=1")] {
        const auto v = Vault::open(f);
        const auto bad = v->check();
        const bool told = bad && bad->problem == Problem::DamagedTree;
        return told && throws([&] { v->path_to(3); }) && throws([&] { v->move(4, 3); }) && throws([&] { v->add(3, F("x")); }) &&
               v->subtree_count(1) == 3 && v->subtree_height(1) == 100 && (v->remove(1), v->count() == 1) && !v->check();
    }));

    // an icon of 30000 x 30000 pixels in 33 bytes
    CHECK(survives([f = hostile("INSERT INTO icon VALUES(7,x'89504e470d0a1a0a0000000d49484452000075300000753001000000001122334400000000');"
                                "INSERT INTO icon VALUES(8,x'89504e470d0a1a0a0000000d49484452000000400000004001000000001122334400000000');"
                                "UPDATE node SET icon='i:7' WHERE id=1; UPDATE node SET icon='i:8' WHERE id=2")] {
        const auto v = Vault::open(f);
        return v->icon_png("i:7").empty() && v->icon_png("i:8").size() == 37;
    }));

    if (std::system(("rm -r " + dir).c_str()) != 0) ++failed;
    std::cout << passed << " passed, " << failed << " failed\n";
    return failed != 0;
}
