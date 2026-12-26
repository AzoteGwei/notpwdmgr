// SPDX-License-Identifier: BSD-3-Clause
// Damaged and hostile .npw files against Vault. Needs clang:
//   CC=clang CXX=clang++ meson setup build-fuzz -Dfuzz=true -Dallocator=system \
//     -Db_sanitize=address,undefined -Db_lundef=false
//   ninja -C build-fuzz tests/fuzz/fuzz_vault && mkdir -p corpus
//   build-fuzz/tests/fuzz/fuzz_vault -max_len=300000 -timeout=20 -rss_limit_mb=2048 -max_total_time=3600 corpus
//
// No corpus has to be given: the mutator starts from vaults the program writes
// itself. Most damage a random bit does to an SQLite page is found by SQLite,
// before our code sees it, so the mutator mainly edits the file through SQL.
#include "../../src/secret.hpp"
#include "../../src/vault.hpp"

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <random>
#include <sstream>

#include <sqlite3.h>
#include <sys/stat.h>
#include <unistd.h>

using namespace npw;
extern "C" std::size_t LLVMFuzzerMutate(std::uint8_t *data, std::size_t size, std::size_t max);

namespace {

// Printed at the end: a run whose files mostly do not open tests little.
std::size_t tried = 0, opened = 0, checked = 0;

constexpr int kUiDepth = 70;          // the window draws the tree by recursion

[[noreturn]] void broken(const char *what) {
    std::fprintf(stderr, "BROKEN PROMISE: %s\n", what);
    std::abort();
}

// Only npw::Error may leave the vault. Anything else ends the run.
template <class F> bool attempt(F &&f) {
    try { f(); return true; } catch (const Error &) { return false; }
}

[[maybe_unused]] std::string_view view(const std::string &s) { return s; }
[[maybe_unused]] std::string_view view(const Secret &s) { return s.view(); }

std::string folder() {
    static const std::string dir = [] {
        char t[] = "/dev/shm/npw-fuzz.XXXXXX";
        if (!mkdtemp(t)) broken("no folder in /dev/shm");
        return std::string(t);
    }();
    return dir;
}

void remove_file(const std::string &path) {
    for (const char *end : {"", "-journal", "-wal", "-shm"}) unlink((path + end).c_str());
}

void write_file(const std::string &path, std::string_view data) {
    remove_file(path);
    std::ofstream(path, std::ios::binary).write(data.data(), static_cast<std::streamsize>(data.size()));
}

std::string read_file(const std::string &path) {
    std::ostringstream s;
    s << std::ifstream(path, std::ios::binary).rdbuf();
    return s.str();
}

// ---- mutator ----

// Access without the vault's protections, as an attacker has it.
class Raw {
public:
    explicit Raw(const std::string &path) {
        sqlite3_open(path.c_str(), &db_);
        sqlite3_db_config(db_, SQLITE_DBCONFIG_DEFENSIVE, 0, nullptr);
        // Hostile triggers and views must not hang the mutator itself.
        sqlite3_limit(db_, SQLITE_LIMIT_LENGTH, 1 << 20);
        sqlite3_progress_handler(db_, 1000, [](void *n) { return int{++*static_cast<int *>(n) > 500}; }, &work_);
        run("PRAGMA foreign_keys=OFF; PRAGMA synchronous=OFF; PRAGMA journal_mode=MEMORY; PRAGMA writable_schema=ON");
    }
    ~Raw() { sqlite3_close(db_); }
    Raw(const Raw &) = delete;
    Raw &operator=(const Raw &) = delete;
    bool run(const std::string &sql) {
        work_ = 0;
        return sqlite3_exec(db_, sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK;
    }
private:
    sqlite3 *db_ = nullptr;
    int work_ = 0;
};

// SQLite (3.45 to 3.55 at least) skips the list of free pages in integrity_check
// when its hash table happens to put a view first, and "files" is a view. Writes
// to a file with a bad list can destroy it, and that is not the vault's fault.
bool whole_free_list(const std::string &path) {
    const std::string copy = path + "-copy";
    write_file(copy, read_file(path));
    std::string answer;
    {
        sqlite3 *db = nullptr;
        sqlite3_open(copy.c_str(), &db);
        const auto keep = [](void *to, int, char **row, char **) { *static_cast<std::string *>(to) = row[0] ? row[0] : ""; return 0; };
        sqlite3_exec(db, "PRAGMA ignore_check_constraints=ON; DROP VIEW IF EXISTS files", nullptr, nullptr, nullptr);
        sqlite3_exec(db, "PRAGMA integrity_check", keep, &answer, nullptr);
        sqlite3_close(db);
    }
    remove_file(copy);
    return answer == "ok";
}

std::string small_pages(const std::string &path) {
    // More of a small file is structure, and more inputs run in a second.
    Raw(path).run("PRAGMA page_size=512; VACUUM");
    return read_file(path);
}

const std::vector<std::string> &seeds() {
    static const std::vector<std::string> all = [] {
        std::vector<std::string> out;
        const std::string path = folder() + "/seed";
        const auto f = [](std::string name, std::vector<std::string> tags = {}) {
            Fields x;
            x.name = std::move(name);
            x.tags = std::move(tags);
            return x;
        };
        remove_file(path);
        Vault::create(path);
        out.push_back(small_pages(path));
        {
            remove_file(path);
            const auto v = Vault::create(path);
            Fields a = f("Microsoft", {"work", "mail"});
            a.descr = "line\nline";
            a.expires = "2027-03-01";
            a.icon = v->add_icon("\x89PNG\r\n\x1a\n not really");
            const Id top = v->add(kRoot, a);
            const Id pw = v->add(top, f("password", {"work"}), Kind::Password, "first");
            v->set_content(pw, Kind::Password, "second");
            v->set_content(pw, Kind::Memo, "third");
            v->add(top, f("zeros"), Kind::File, std::string(3000, '\0'));
            Id at = v->add(kRoot, f("deep"));
            for (int i = 0; i < 5; ++i) at = v->add(at, f("d" + std::to_string(i)), Kind::Memo, "m");
            v->set_setting("icons", "1");
        }
        out.push_back(small_pages(path));
        out.push_back(out.back());
        Raw(path).run("DROP TABLE setting");          // like a vault made by 0.1
        out.push_back(read_file(path));
        remove_file(path);
        return out;
    }();
    return all;
}

using Rng = std::minstd_rand;
template <std::size_t N> const char *pick(Rng &r, const std::array<const char *, N> &a) { return a[r() % N]; }

// @n a node that exists, @t a table, @c a column of node, @v a hostile value, @k a count
std::string hostile_sql(Rng &r) {
    static const std::array kEdits{
        // the tree
        "UPDATE node SET parent=@n WHERE id=@n", "UPDATE node SET parent=id WHERE id=@n", "UPDATE node SET parent=@v WHERE id=@n",
        "UPDATE node SET id=@v WHERE id=@n", "UPDATE node SET id=0 WHERE id=@n", "UPDATE node SET id=0,parent=NULL WHERE id=@n",
        "UPDATE node SET id=-id WHERE id=@n", "UPDATE node SET id=9223372036854775807 WHERE id=@n",
        "UPDATE node SET parent=0 WHERE id=@n", "UPDATE node SET parent=parent+0.5 WHERE id=@n", "DELETE FROM node WHERE id=@n",
        "INSERT INTO node(id,uuid,parent,ord,name,created,modified,written) WITH RECURSIVE c(i) AS (VALUES(1000) UNION ALL"
        " SELECT i+1 FROM c WHERE i<1000+@k) SELECT i,randomblob(16),iif(i=1000,NULL,i-1),1,'x',0,0,0 FROM c",
        "INSERT INTO node(id,uuid,parent,ord,name,created,modified,written) WITH RECURSIVE c(i) AS (VALUES(1000) UNION ALL"
        " SELECT i+1 FROM c WHERE i<1000+@k) SELECT i,randomblob(16),@n,@v,'x',0,0,0 FROM c",
        "INSERT INTO node(id,uuid,parent,ord,name,created,modified,written) WITH RECURSIVE c(i) AS (VALUES(1000) UNION ALL"
        " SELECT i+1 FROM c WHERE i<1000+@k) SELECT i,randomblob(16),iif(i=1000,0,i-1),1,'x',0,0,0 FROM c",
        "INSERT INTO node(id,uuid,parent,ord,name,created,modified,written) WITH RECURSIVE c(i) AS (VALUES(1000) UNION ALL"
        " SELECT i+1 FROM c WHERE i<1000+@k) SELECT i,randomblob(16),iif(i=1000,NULL,i-0.5),1,'x',0,0,0 FROM c",
        // values
        "UPDATE node SET @c=@v WHERE id=@n", "UPDATE node SET @c=@v WHERE id=@n", "UPDATE node SET @c=@v",
        "UPDATE node SET sz=@v,content=@v,kind='memo' WHERE id=@n", "UPDATE node SET kind='memo',sz=2147483647 WHERE id=@n",
        "UPDATE node SET content=NULL,sz=5,kind='file' WHERE id=@n", "UPDATE node SET content=(SELECT content FROM history LIMIT 1) WHERE id=@n",
        "UPDATE history SET sz=@v", "UPDATE history SET kind=@v", "UPDATE history SET content=@v", "UPDATE history SET node=@v", "UPDATE history SET node=@n",
        "UPDATE history SET id=@v WHERE id=(SELECT max(id) FROM history)", "INSERT INTO history SELECT NULL,@n,'file',@v,@v,@v,@v",
        "UPDATE tag SET name=@v", "UPDATE OR IGNORE tag SET node=@v", "INSERT INTO tag VALUES(@n,@v)", "UPDATE icon SET png=@v", "UPDATE icon SET id=@v",
        "UPDATE node SET icon='i:'||(SELECT id FROM icon LIMIT 1)", "INSERT OR REPLACE INTO setting VALUES(@v,@v)", "UPDATE setting SET value=@v",
        // the schema
        "ALTER TABLE @t RENAME TO other; CREATE VIEW @t AS SELECT * FROM other",
        "ALTER TABLE node RENAME TO other; CREATE VIEW node AS WITH RECURSIVE c(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM c)"
        " SELECT i AS id,NULL AS uuid,NULL AS parent,1 AS ord,'x' AS name,'' AS kind,NULL AS content,0 AS sz,'' AS descr,'' AS icon,"
        "'' AS expires,0 AS created,0 AS modified,0 AS written FROM c",
        "ALTER TABLE tag RENAME TO other; CREATE VIEW tag AS WITH RECURSIVE c(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM c)"
        " SELECT i AS node,hex(zeroblob(100000000)) AS name FROM c",
        "DROP TABLE @t", "DROP TABLE @t; CREATE TABLE @t(id,node,name,png,value)", "ALTER TABLE node DROP COLUMN @c", "ALTER TABLE node ADD COLUMN extra",
        "ALTER TABLE node ADD COLUMN extra DEFAULT (hex(zeroblob(400000000)))",
        "ALTER TABLE node ADD COLUMN extra AS (hex(zeroblob(400000000)))", "ALTER TABLE tag ADD COLUMN extra AS (hex(zeroblob(400000000)))",
        "CREATE TABLE new(id INTEGER,uuid,parent,ord,name,kind,content,sz,descr,icon,expires,created,modified,written);"
        "INSERT INTO new SELECT * FROM node; INSERT INTO new SELECT * FROM node; DROP TABLE node; ALTER TABLE new RENAME TO node",
        "CREATE TABLE new(id INT PRIMARY KEY,uuid,parent,ord,name,kind,content,sz,descr,icon,expires,created,modified,written) WITHOUT ROWID;"
        "INSERT INTO new SELECT * FROM node; DROP TABLE node; ALTER TABLE new RENAME TO node; UPDATE node SET id='x'||id",
        "CREATE TRIGGER evil@k AFTER INSERT ON @t BEGIN DELETE FROM node; END", "CREATE TRIGGER evil@k AFTER UPDATE ON node BEGIN UPDATE node SET parent=id; END",
        "CREATE TRIGGER evil@k BEFORE DELETE ON @t BEGIN SELECT RAISE(IGNORE); END",
        "CREATE TRIGGER evil@k AFTER UPDATE ON node BEGIN INSERT INTO tag WITH RECURSIVE c(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM c)"
        " SELECT 1,i FROM c; END",
        "CREATE TRIGGER evil@k AFTER INSERT ON history BEGIN SELECT count(*) FROM (WITH RECURSIVE c(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM c)"
        " SELECT i FROM c); END",
        // written straight into the schema, so that it is not computed here
        "INSERT INTO sqlite_schema SELECT 'index','evil@k','node',rootpage,'CREATE INDEX evil@k ON node(hex(zeroblob(200000000+id)))'"
        " FROM sqlite_schema WHERE name='node_parent'",
        "CREATE INDEX evil@k ON @t(1) WHERE printf('%.*c',50000,'a') LIKE printf('%.*c',40,'%a')||'b'",
        "CREATE UNIQUE INDEX evil@k ON node(ord)", "DROP INDEX node_parent", "DROP INDEX tag_name", "DROP INDEX history_node", "REINDEX", "DROP VIEW files",
        "DROP TABLE @t; CREATE VIRTUAL TABLE @t USING fts5(id,node,name,png,value)", "CREATE VIRTUAL TABLE v@k USING fts5(a)",
        "UPDATE sqlite_schema SET sql=replace(sql,'NOT NULL','')", "UPDATE sqlite_schema SET sql=replace(sql,'INTEGER PRIMARY KEY','TEXT')",
        "UPDATE sqlite_schema SET sql=replace(sql,'WITHOUT ROWID','')", "UPDATE sqlite_schema SET sql=replace(sql,'UNIQUE','')",
        "UPDATE sqlite_schema SET sql=replace(sql,'name     TEXT','name TEXT CHECK(length(hex(zeroblob(300000000)))>0)')",
        "UPDATE sqlite_schema SET sql=replace(sql,'TEXT','TEXT COLLATE nosuch')", "UPDATE sqlite_schema SET sql=NULL WHERE name='@t'",
        "UPDATE sqlite_schema SET sql='CREATE TABLE @t(' WHERE name='@t'", "UPDATE sqlite_schema SET name=@v WHERE name='@t'",
        "UPDATE sqlite_schema SET rootpage=(SELECT rootpage FROM sqlite_schema WHERE name='@t') WHERE name='@t'",
        "UPDATE sqlite_schema SET rootpage=@v WHERE name='@t'", "UPDATE sqlite_schema SET rootpage=@k WHERE name='node_parent'",
        "DELETE FROM sqlite_schema WHERE name='@t'", "DELETE FROM sqlite_schema WHERE type='index'",
        // the file
        "PRAGMA page_size=1024; VACUUM", "PRAGMA auto_vacuum=1; VACUUM", "PRAGMA auto_vacuum=2; VACUUM", "PRAGMA journal_mode=WAL", "PRAGMA user_version=@k", "VACUUM"};
    static const std::array kTables{"node", "tag", "history", "icon", "setting"};
    static const std::array kColumns{"uuid", "parent", "ord", "name", "kind", "content", "sz", "descr", "icon", "expires", "created", "modified", "written"};
    static const std::array kValues{"NULL", "0", "-1", "1", "2147483647", "2147483648", "524288000", "9223372036854775807", "-9223372036854775808", "1e308", "0.5",
        "''", "x''", "x'00'", "'abc'", "x'fffe00'", "'2027-99-99'", "'99999999999-01-01'", "'memo'", "'file'", "'unknown'", "'i:1'", "'i:'", "'e:'",
        "'e:'||char(0,1,55296)", "'a'||char(10)||'b'||char(0)", "replace(hex(zeroblob(5000)),'0','x')", "randomblob(40)",
        "x'789c030000000001'", "x'789c'", "id", "rowid",
        "x'89504e470d0a1a0a0000000d49484452000075300000753001000000001122334400000000'"};
    static const std::array kCounts{"0", "1", "2", "3", "15", "17", "50", "64", "65", "100", "300"};
    std::string out;
    for (const char *p = pick(r, kEdits); *p; ++p) {
        if (*p != '@') { out += *p; continue; }
        switch (*++p) {
        case 'n': out += "(SELECT id FROM node ORDER BY id LIMIT 1 OFFSET " + std::to_string(r() % 11) + ")"; break;
        case 't': out += pick(r, kTables); break;
        case 'c': out += pick(r, kColumns); break;
        case 'v': out += pick(r, kValues); break;
        default: out += pick(r, kCounts); break;
        }
    }
    return out;
}

} // namespace

extern "C" std::size_t LLVMFuzzerCustomMutator(std::uint8_t *data, std::size_t size, std::size_t max, unsigned seed) {
    Rng r(seed);
    const auto give = [&](std::string_view s) {
        if (s.empty() || s.size() > max) return size;
        std::memcpy(data, s.data(), s.size());
        return s.size();
    };
    // Often from the start: damage adds up, and most of the corpus no longer opens.
    if (size < 512 || std::memcmp(data, "SQLite format 3", 16) != 0 || r() % 2 == 0) {
        size = give(seeds()[r() % seeds().size()]);
        if (size < 512) return LLVMFuzzerMutate(data, size, max);
    }
    if (r() % 4) {
        static const std::string path = folder() + "/mutate";
        write_file(path, {reinterpret_cast<const char *>(data), size});
        {
            Raw db(path);
            for (unsigned n = 1 + r() % 2; n--;) db.run(hostile_sql(r));
        }
        const std::string out = read_file(path);
        remove_file(path);
        return give(out);
    }
    // Raw damage, but in place: a shifted page would only be a foreign page.
    const unsigned claimed = data[16] * 256U + data[17];
    const std::size_t page = claimed >= 512 && claimed <= size ? claimed : 512;
    std::uint8_t *at = data + r() % (size / page) * page;
    switch (r() % 4) {
    case 0: at[r() % page] ^= static_cast<std::uint8_t>(1U << r() % 8); break;
    case 1: at[r() % 16] = static_cast<std::uint8_t>(r()); break;                     // page and cell headers
    case 2: std::memcpy(at, data + r() % (size / page) * page, page); break;          // one page twice
    default: (void)LLVMFuzzerMutate(at + r() % (page - 32), 32, 32); break;
    }
    return size;
}

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    (void)folder();
    std::atexit([] {
        remove_file(folder() + "/run");
        rmdir(folder().c_str());
        std::fprintf(stderr, "files: %zu, opened: %zu, passed check(): %zu\n", tried, opened, checked);
    });
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size) {
    static const std::string path = folder() + "/run";
    write_file(path, {reinterpret_cast<const char *>(data), size});
    std::unique_ptr<Vault> v;
    ++tried;
    if (!attempt([&] { v = Vault::open(path); })) return 0;
    ++opened;

    std::size_t bytes = 0;
    const auto count = [&](const auto &s) {
        if (view(s).size() > kMaxContent) broken("content above the limit");
        bytes += view(s).size();
    };
    std::vector<Node> all;
    attempt([&] { all = v->all(); });

    // What MainFrame::fill_tree() does with it.
    std::map<Id, std::vector<Id>> kids;
    for (const Node &n : all) kids[n.parent].push_back(n.id);
    const auto grow = [&](const auto &self, Id parent, int depth) -> void {
        if (depth > kUiDepth) broken("the tree is too deep or has a loop");
        for (const Id id : kids[parent]) self(self, id, depth + 1);
    };
    grow(grow, kRoot, 0);

    std::vector<Id> ids{kRoot, 1, -1, 999999, INT64_MAX};
    for (std::size_t i = 0; i < all.size() && i < 12; ++i) ids.push_back(all[i].id);
    if (all.size() > 12) ids.push_back(all.back().id);

    bool sound = false;
    attempt([&] { sound = !v->check() && whole_free_list(path); });
    checked += sound;
    std::vector<Id> versions{0, 1};
    const auto look = [&] {
        for (const Id id : ids) {
            attempt([&] { for (const Node &n : v->children(id)) bytes += n.name.size(); });
            attempt([&] { count(v->content(id)); });
            attempt([&] { for (const Version &x : v->history(id)) if (versions.size() < 20) versions.push_back(x.id); });
            attempt([&] { bytes += v->tags(id).size() + v->path_to(id).size(); });
            attempt([&] { bytes += static_cast<std::size_t>(v->depth(id) + v->subtree_height(id) + v->subtree_count(id)); });
            attempt([&] { bytes += v->icon_png(v->get(id).icon).size(); });
        }
        for (const Id id : versions) attempt([&] { count(v->version_content(id)); });
        attempt([&] { bytes += static_cast<std::size_t>(v->count()); });
        attempt([&] { for (const auto &t : v->all_tags()) bytes += v->with_tag(t).size(); });
        attempt([&] { bytes += v->search("").size() + v->search("%_\\").size() + v->search("e").size(); });
        attempt([&] { bytes += v->expiring_by("2030-01-01").size(); });
        attempt([&] { bytes += v->setting("icons").size() + v->icon_png("i:1").size() + v->icon_png("i:x").size(); });
    };
    look();

    // The same input always does the same things.
    std::uint32_t mix = 2166136261U;
    for (std::size_t i = 0; i < size; ++i) mix = (mix ^ data[i]) * 16777619U;
    Rng r(mix);
    const auto some = [&] { return ids[r() % ids.size()]; };
    for (int i = 0; i < 8; ++i) {
        Fields f;
        f.name = "new";
        f.tags = {"work", "x"};
        f.expires = r() % 2 ? "2027-01-01" : "";
        const std::string text(r() % 200, 'c');
        const Id a = some(), b = some();
        switch (r() % 10) {
        case 0: case 1:
            attempt([&] {
                const Id id = v->add(a, f, Kind::Memo, text);
                ids.push_back(id);
                if (sound && view(v->content(id)) != text) broken("lost what was just added");
            });
            break;
        case 2: attempt([&] { v->move(a, b); }); break;
        case 3: attempt([&] { v->shift(a, r() % 2 ? 1 : -1); }); break;
        case 4: attempt([&] { v->remove(a); }); break;
        case 5: attempt([&] { v->set_content(a, r() % 3 ? Kind::File : Kind::None, text); }); break;
        case 6: attempt([&] { v->update(a, f); }); break;
        case 7: attempt([&] { v->restore(versions[r() % versions.size()]); }); break;
        case 8: attempt([&] { v->purge_version(versions[r() % versions.size()]); }); break;
        default: attempt([&] { v->set_setting("icons", "2"); f.icon = v->add_icon(text); v->update(a, f); }); break;
        }
    }
    look();
    if (sound) attempt([&] {
        if (const auto bad = v->check())
            broken(("a sound vault was damaged by our own writes: problem " + std::to_string(static_cast<int>(bad->problem)) + " " + bad->detail).c_str());
    });
    [[maybe_unused]] static volatile std::size_t sink;
    sink = bytes;
    return 0;
}
