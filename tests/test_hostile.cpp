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
        alarm(20);
        bool ok = false;
        try { ok = f(); } catch (const Error &e) { std::cerr << "  " << e.what() << "\n"; }
        _exit(ok ? 0 : 1);
    }
    int st = 0;
    rusage use{};
    wait4(c, &st, 0, &use);
    return WIFEXITED(st) && WEXITSTATUS(st) == 0 && use.ru_maxrss < 300 * 1024;
}
static bool throws(const std::function<void()> &f) { try { f(); } catch (const Error &) { return true; } return false; }
[[maybe_unused]] static bool not_opened(const std::string &sql) {
    return survives([file = hostile(sql)] { return throws([&] { Vault::open(file); }); });
}

int main() {
    char tmpl[] = "/tmp/npwhostile.XXXXXX";
    dir = mkdtemp(tmpl);

    CHECK(survives([f = hostile("")] { const auto v = Vault::open(f); return v->check().empty() && v->all().size() == 4; }));

    // unpack: a small file must not ask for gigabytes
    for (const char *sz : {"2147483647", "524288001", "400000000"})
        CHECK(survives([f = hostile(std::string("UPDATE node SET content=x'789c030000000001', sz=") + sz + " WHERE id=2")] {
            const auto v = Vault::open(f);
            return throws([&] { v->content(2); }) && !v->check().empty();
        }));

    // shift: the index of siblings has lost the node
    CHECK(survives([f = hostile("CREATE TEMP TABLE keep AS SELECT * FROM sqlite_schema WHERE name='node_parent';"
                                "DELETE FROM sqlite_schema WHERE name='node_parent'; PRAGMA writable_schema=RESET; PRAGMA writable_schema=ON;"
                                "UPDATE node SET parent=1 WHERE id=4; INSERT INTO sqlite_schema SELECT * FROM keep")] {
        const auto v = Vault::open(f);
        return v->children(1).size() == 1 && throws([&] { v->shift(4, -1); }) && !v->check().empty();
    }));

    if (std::system(("rm -r " + dir).c_str()) != 0) ++failed;
    std::cout << passed << " passed, " << failed << " failed\n";
    return failed != 0;
}
