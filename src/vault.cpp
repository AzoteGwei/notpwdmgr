// SPDX-License-Identifier: BSD-3-Clause
#include "vault.hpp"
#include "schema.hpp"
#include "wiped_memory.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <ctime>
#include <map>
#include <set>

#include <fcntl.h>
#include <sqlite3.h>
#include <sys/file.h>
#include <sys/random.h>
#include <unistd.h>
#define ZLIB_CONST      // next_in points to const
#include <zlib.h>

namespace npw {
namespace {

// More than kMaxDepth, so that a vault somebody deepened by other means still opens.
constexpr int kMaxReadDepth = kMaxDepth * 4;

void fill_random(void *p, std::size_t n) {
    auto *b = static_cast<unsigned char *>(p);
    while (n) {
        ssize_t got = getrandom(b, n, 0);
        if (got < 0) {
            if (errno == EINTR) continue;
            throw Error("系統隨機數不可用");
        }
        b += got;
        n -= static_cast<std::size_t>(got);
    }
}

// zlib keeps up to 64 KB of the text in its window, so its memory is wiped too.
voidpf zlib_alloc(voidpf, uInt count, uInt size) { return wiped_alloc(std::size_t{count} * size); }
void zlib_free(voidpf, voidpf p) { wiped_free(p); }

z_stream zlib_stream(std::string_view in, Secret &out) {
    z_stream z{};
    z.zalloc = zlib_alloc;
    z.zfree = zlib_free;
    z.next_in = reinterpret_cast<const Bytef *>(in.data());
    z.avail_in = static_cast<uInt>(in.size());          // both sizes are far below 4 GB
    z.next_out = reinterpret_cast<Bytef *>(out.data());
    z.avail_out = static_cast<uInt>(out.size());
    return z;
}

// Empty when compression does not help: then the raw bytes are stored.
Secret pack(std::string_view raw) {
    if (raw.size() > kMaxContent) throw Error("內容太大：一份最多 500 MB");
    Secret out(compressBound(raw.size()));
    z_stream z = zlib_stream(raw, out);
    if (deflateInit(&z, 9) != Z_OK) throw Error("壓縮失敗");
    const int end = deflate(&z, Z_FINISH);
    const std::size_t len = z.total_out;
    deflateEnd(&z);
    if (end != Z_STREAM_END) throw Error("壓縮失敗");
    if (len >= raw.size()) return {};
    out.resize(len);
    return out;
}

Secret unpack(std::string_view stored, std::int64_t size) {
    if (static_cast<std::int64_t>(stored.size()) == size) return Secret(stored);
    // Before the memory is allocated: the size is only a claim of the file, and
    // deflate makes at most 1032 bytes out of one.
    constexpr std::uint64_t kMaxRatio = 1032;
    if (size < 0 || static_cast<std::uint64_t>(size) > std::min<std::uint64_t>(kMaxContent, stored.size() * kMaxRatio))
        throw Error("內容長度不合理，庫可能已損壞");
    Secret out(static_cast<std::size_t>(size));
    Secret nothing(1);                                  // zlib refuses a null output
    z_stream z = zlib_stream(stored, size ? out : nothing);
    if (!size) z.avail_out = 0;
    if (inflateInit(&z) != Z_OK) throw Error("內容解壓失敗，庫可能已損壞");
    const int end = inflate(&z, Z_FINISH);
    const bool whole = end == Z_STREAM_END && z.total_out == out.size();
    inflateEnd(&z);
    if (!whole) throw Error("內容解壓失敗，庫可能已損壞");
    return out;
}

class Stmt {
public:
    Stmt(sqlite3 *db, const std::string &sql) : db_(db) {
        if (sqlite3_prepare_v2(db, sql.c_str(), -1, &st_, nullptr) != SQLITE_OK) fail();
    }
    ~Stmt() { sqlite3_finalize(st_); }
    Stmt(const Stmt &) = delete;
    Stmt &operator=(const Stmt &) = delete;

    Stmt &bind(std::int64_t v) { return ok(sqlite3_bind_int64(st_, ++n_, v)); }
    Stmt &bind(const std::string &v) {
        return ok(sqlite3_bind_text64(st_, ++n_, v.data(), v.size(), SQLITE_TRANSIENT, SQLITE_UTF8));
    }
    // SQLite reads the caller's memory instead of copying it, so the bytes must
    // outlive this statement: declare their owner first.
    Stmt &blob(std::string_view v) {
        // A null pointer would store NULL, not an empty blob.
        return ok(sqlite3_bind_blob64(st_, ++n_, v.empty() ? "" : v.data(), v.size(), SQLITE_STATIC));
    }
    Stmt &blob(std::string &&) = delete;
    Stmt &blob(Secret &&) = delete;
    Stmt &null() { return ok(sqlite3_bind_null(st_, ++n_)); }
    Stmt &parent(Id id) { return id == kRoot ? null() : bind(id); }

    bool step() {
        int rc = sqlite3_step(st_);
        if (rc == SQLITE_ROW) return true;
        if (rc != SQLITE_DONE) fail();
        return false;
    }
    void run() { while (step()) {} }

    std::int64_t integer(int c) const { return sqlite3_column_int64(st_, c); }
    std::string bytes(int c) const { return std::string(view(c)); }
    // SQLite's own memory, valid until the next step.
    std::string_view view(int c) const {
        const auto *p = static_cast<const char *>(sqlite3_column_blob(st_, c));
        return p ? std::string_view(p, static_cast<std::size_t>(sqlite3_column_bytes(st_, c))) : std::string_view();
    }

private:
    Stmt &ok(int rc) { if (rc != SQLITE_OK) fail(); return *this; }
    [[noreturn]] void fail() const { throw Error(std::string("數據庫錯誤：") + sqlite3_errmsg(db_)); }
    sqlite3 *db_;
    sqlite3_stmt *st_ = nullptr;
    int n_ = 0;
};

// The schema in the file is program code by whoever wrote the file: a view or an
// expression in it can run forever, fill the memory or show data that is not
// there. So a vault has plain tables only, with the columns this program made.
// The texts are not compared, because 0.1 or the sqlite3 tool may have written
// them differently.
void check_schema(sqlite3 *db) {
    static const char *const kBad = "庫的結構不對，可能已損壞，或者被別的程序改過。爲了安全沒有打開它，請用備份";
    if (Stmt(db, "SELECT 1 FROM pragma_table_list t WHERE t.schema='main' AND (t.type='virtual' OR t.type='table' AND"
                 " (EXISTS(SELECT 1 FROM pragma_table_xinfo(t.name) WHERE hidden<>0) OR EXISTS(SELECT 1 FROM"
                 " pragma_index_list(t.name) i, pragma_index_xinfo(i.name) x WHERE i.partial OR x.cid=-2)))").step())
        throw Error(kBad);

    sqlite3 *raw = nullptr;
    const int rc = sqlite3_open(":memory:", &raw);
    const std::unique_ptr<sqlite3, decltype(&sqlite3_close)> model(raw, sqlite3_close);
    if (rc != SQLITE_OK || sqlite3_exec(raw, kSchema, nullptr, nullptr, nullptr) != SQLITE_OK) throw Error("SQLite 不可用");
    for (const char *table : {"node", "tag", "history", "icon"}) {
        const auto columns = [&](sqlite3 *from) {
            Stmt s(from, "SELECT c.name, c.type||' '||c.pk||' '||t.wr, c.dflt_value IS NOT NULL FROM pragma_table_list(?1) t,"
                         " pragma_table_xinfo(?1) c WHERE t.schema='main' AND t.type='table'");
            s.bind(std::string(table));
            std::map<std::string, std::pair<std::string, bool>> out;
            while (s.step()) out[s.bytes(0)] = {s.bytes(1), s.integer(2) != 0};
            return out;
        };
        const auto want = columns(raw), have = columns(db);
        for (const auto &[name, column] : want)
            if (const auto it = have.find(name); it == have.end() || it->second.first != column.first) throw Error(kBad);
        // INSERT computes the default of a column it does not know.
        for (const auto &[name, column] : have)
            if (!want.contains(name) && column.second) throw Error(kBad);
    }
}

class Transaction {
public:
    explicit Transaction(sqlite3 *db) : db_(db) { run("BEGIN IMMEDIATE"); }
    ~Transaction() { if (!done_) sqlite3_exec(db_, "ROLLBACK", nullptr, nullptr, nullptr); }
    Transaction(const Transaction &) = delete;
    Transaction &operator=(const Transaction &) = delete;
    void commit() { run("COMMIT"); done_ = true; }
private:
    void run(const char *sql) {
        if (sqlite3_exec(db_, sql, nullptr, nullptr, nullptr) != SQLITE_OK)
            throw Error(std::string("寫入失敗：") + sqlite3_errmsg(db_));
    }
    sqlite3 *db_;
    bool done_ = false;
};

std::string hex(const std::string &b) {
    static const char *d = "0123456789abcdef";
    std::string s;
    for (unsigned char c : b) { s += d[c >> 4]; s += d[c & 15]; }
    return s;
}

std::string trim(const std::string &s) {
    const char *ws = " \t\r\n";
    auto a = s.find_first_not_of(ws);
    return a == std::string::npos ? "" : s.substr(a, s.find_last_not_of(ws) - a + 1);
}

std::string checked_name(const std::string &raw) {
    std::string n = trim(raw);
    if (n.empty()) throw Error("名稱不能爲空");
    if (n.size() > kMaxNameBytes) throw Error("名稱太長：最多 200 字節，約 66 個漢字");
    if (n.find_first_of(std::string("\n\r\0", 3)) != std::string::npos) throw Error("名稱不能換行");
    return n;
}

const char *kNodeColumns =
    "SELECT id, ifnull(parent,0), name, kind, sz, descr, icon, expires, created, modified, written, uuid,"
    " (SELECT count(*) FROM node k WHERE k.parent = node.id) FROM node ";

Node read_node(const Stmt &s) {
    Node n;
    n.id = s.integer(0);
    n.parent = s.integer(1);
    n.name = s.bytes(2);
    auto kind = kind_from(s.bytes(3));
    if (!kind) throw Error("「" + n.name + "」的內容類型不認識，請用新版本打開");
    n.kind = *kind;
    n.size = s.integer(4);
    n.descr = s.bytes(5);
    n.icon = s.bytes(6);
    n.expires = s.bytes(7);
    n.created = s.integer(8);
    n.modified = s.integer(9);
    n.written = s.integer(10);
    n.uuid = hex(s.bytes(11));
    n.children = static_cast<int>(s.integer(12));
    return n;
}

// How many nodes hang on the root. The window draws the tree by recursion, so a
// tree that it cannot draw is an error: ids that occur twice (possible in a
// damaged file), the id that stands for the root, or no end in sight.
std::size_t count_in_tree(const std::vector<Node> &all) {
    std::set<Id> ids;
    std::map<Id, std::vector<Id>> kids;
    for (const Node &n : all) {
        if (n.id == kRoot || !ids.insert(n.id).second) throw Error("樹裏有重複的節點，庫已損壞，請用備份");
        kids[n.parent].push_back(n.id);
    }
    std::size_t count = 0;
    std::vector<Id> level{kRoot};
    for (int depth = 0; !level.empty(); ++depth) {
        if (depth > kMaxReadDepth) throw Error("樹太深，庫可能已損壞，請用備份");
        std::vector<Id> next;
        for (const Id id : level)
            if (const auto it = kids.find(id); it != kids.end()) next.insert(next.end(), it->second.begin(), it->second.end());
        count += next.size();
        level = std::move(next);
    }
    return count;
}

// A PNG of a few bytes can claim a size that takes gigabytes to draw. The
// program itself stores 128 x 128. What is not a PNG is refused by the decoder.
bool drawable(const std::string &png) {
    constexpr std::uint32_t kMaxSide = 4096;
    if (png.size() < 24 || png.compare(0, 8, "\x89PNG\r\n\x1a\n") != 0) return true;
    const auto side = [&](std::size_t at) {
        std::uint32_t v = 0;
        for (std::size_t i = 0; i < 4; ++i) v = v << 8 | static_cast<unsigned char>(png[at + i]);
        return v;
    };
    return side(16) <= kMaxSide && side(20) <= kMaxSide;
}

std::string like_pattern(const std::string &text) {
    std::string p = "%";
    for (char c : text) { if (c == '%' || c == '_' || c == '\\') p += '\\'; p += c; }
    return p + "%";
}

} // namespace

const char *kind_code(Kind k) {
    switch (k) {
    case Kind::Password: return "password";
    case Kind::Memo: return "memo";
    case Kind::File: return "file";
    case Kind::None: break;
    }
    return "";
}

std::optional<Kind> kind_from(const std::string &s) {
    for (Kind k : {Kind::None, Kind::Password, Kind::Memo, Kind::File})
        if (s == kind_code(k)) return k;
    return std::nullopt;
}

bool valid_day(const std::string &s) {
    if (s.empty()) return true;
    if (s.size() != 10 || s[4] != '-' || s[7] != '-') return false;
    for (int i : {0, 1, 2, 3, 5, 6, 8, 9})
        if (s[i] < '0' || s[i] > '9') return false;
    int y = std::stoi(s.substr(0, 4)), m = std::stoi(s.substr(5, 2)), d = std::stoi(s.substr(8, 2));
    if (y < 1970 || m < 1 || m > 12 || d < 1) return false;
    static const std::array<int, 12> days{31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    bool leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    return d <= days[m - 1] + (m == 2 && leap);
}

std::vector<std::string> split_tags(const std::string &text) {
    std::vector<std::string> out;
    std::string s = text;
    for (const char *sep : {"，", "、", ";", "；", "\n"})
        for (std::size_t p; (p = s.find(sep)) != std::string::npos;) s.replace(p, std::strlen(sep), ",");
    for (std::size_t a = 0; a <= s.size();) {
        auto b = std::min(s.find(',', a), s.size());
        std::string t = trim(s.substr(a, b - a));
        if (!t.empty() && std::find(out.begin(), out.end(), t) == out.end()) out.push_back(t);
        a = b + 1;
    }
    return out;
}

Secret random_password(int length, bool symbols) {
    // No 0 O 1 l I: these get copied off a screen by hand.
    std::string set = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    if (symbols) set += "!#$%&*+-=?@_";
    const unsigned limit = 256 - 256 % set.size();
    const auto want = static_cast<std::size_t>(std::max(length, 0));
    Secret out;
    out.reserve(want);
    Secret random(64);                  // whoever has these bytes has the password
    while (out.size() < want) {
        fill_random(random.data(), random.size());
        for (const char c : random.view()) {
            const auto b = static_cast<unsigned char>(c);
            if (b < limit && out.size() < want) out.push_back(set[b % set.size()]);
        }
    }
    return out;
}

// ---- open and close ----

std::unique_ptr<Vault> Vault::create(const std::string &path) {
    std::unique_ptr<Vault> v(new Vault);
    v->open_db(path, true);
    return v;
}

std::unique_ptr<Vault> Vault::open(const std::string &path) {
    std::unique_ptr<Vault> v(new Vault);
    v->open_db(path, false);
    return v;
}

void Vault::open_db(const std::string &path, bool create) {
    sqlite_uses_wiped_memory();
    path_ = path;
    if (create) {
        lock_fd_ = ::open(path.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (lock_fd_ < 0)
            throw Error(errno == EEXIST ? "同名文件已存在，不會覆蓋它" : std::string("不能建立文件：") + strerror(errno));
    } else {
        lock_fd_ = ::open(path.c_str(), O_RDWR | O_CLOEXEC);
        if (lock_fd_ < 0 && (errno == EACCES || errno == EROFS || errno == EPERM)) {
            read_only_ = true;
            lock_fd_ = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
        }
        if (lock_fd_ < 0) throw Error(std::string("不能打開文件：") + strerror(errno));
        char head[16] = {};
        if (pread(lock_fd_, head, 16, 0) != 16 || std::memcmp(head, "SQLite format 3", 16) != 0)
            throw Error("這不是裸庫。它可能是加密庫，但這個版本還不能打開加密庫");
    }
    // SQLite uses fcntl locks; flock is independent of them. This descriptor
    // must outlive the connection, because closing it drops those fcntl locks.
    if (flock(lock_fd_, LOCK_EX | LOCK_NB) != 0 && errno == EWOULDBLOCK)
        throw Error("這個庫已經在另一個窗口裏打開");

    int flags = read_only_ ? SQLITE_OPEN_READONLY : SQLITE_OPEN_READWRITE;
    if (sqlite3_open_v2(path.c_str(), &db_, flags, nullptr) != SQLITE_OK)
        throw Error(std::string("不能打開庫：") + sqlite3_errmsg(db_));
    sqlite3_busy_timeout(db_, 2000);
    sqlite3_db_config(db_, SQLITE_DBCONFIG_DEFENSIVE, 1, nullptr);
    sqlite3_db_config(db_, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0, nullptr);
    // This program has no triggers or CHECKs and never reads the view "files".
    // Foreign keys do not depend on these.
    sqlite3_db_config(db_, SQLITE_DBCONFIG_ENABLE_TRIGGER, 0, nullptr);
    sqlite3_db_config(db_, SQLITE_DBCONFIG_ENABLE_VIEW, 0, nullptr);
    exec("PRAGMA foreign_keys=ON; PRAGMA secure_delete=ON; PRAGMA temp_store=MEMORY;"
         "PRAGMA synchronous=EXTRA; PRAGMA cell_size_check=ON;"
         "PRAGMA ignore_check_constraints=ON;");

    if (create) {
        exec("PRAGMA page_size=4096; PRAGMA journal_mode=DELETE;");
        Transaction t(db_);
        exec(kSchema);
        exec(("PRAGMA application_id=" + std::to_string(kAppId)).c_str());
        exec(("PRAGMA user_version=" + std::to_string(kSchemaVersion)).c_str());
        t.commit();
        return;
    }
    Stmt app(db_, "PRAGMA application_id");
    app.step();
    if (app.integer(0) != kAppId) throw Error("這是 SQLite 文件，但不是 notpwdmgr 的庫");
    Stmt ver(db_, "PRAGMA user_version");
    ver.step();
    if (ver.integer(0) != kSchemaVersion)
        throw Error("庫的格式版本是 " + std::to_string(ver.integer(0)) + "，這個程序只認版本 " +
                    std::to_string(kSchemaVersion));
    check_schema(db_);
    all();                          // refuse now what the window could not show later
}

Vault::~Vault() {
    sqlite3_close(db_);
    if (lock_fd_ >= 0) ::close(lock_fd_);
}

std::string Vault::check() const {
    const TraceWipe after;
    Stmt s(db_, "PRAGMA integrity_check(5)");
    std::string out;
    while (s.step()) out += (out.empty() ? "" : "\n") + s.bytes(0);
    if (out != "ok") return out;
    Stmt f(db_, "PRAGMA foreign_key_check");
    if (f.step()) return "有節點指向不存在的上級";
    if (const auto nodes = all(); count_in_tree(nodes) != nodes.size()) return "有些節點不在樹裏，它們的上級連成了環";
    // Decompress everything once: catches damage SQLite itself cannot see.
    Stmt n(db_, "SELECT name, content, sz FROM node WHERE kind<>'' UNION ALL SELECT '舊版本', content, sz FROM history");
    while (n.step()) {
        try { unpack(n.view(1), n.integer(2)); }
        catch (const Error &e) { return "「" + n.bytes(0) + "」：" + e.what(); }
    }
    return {};
}

void Vault::exec(const char *sql) const {
    if (sqlite3_exec(db_, sql, nullptr, nullptr, nullptr) != SQLITE_OK)
        throw Error(std::string("數據庫錯誤：") + sqlite3_errmsg(db_));
}

void Vault::check_writable() const {
    if (read_only_) throw Error("庫是只讀的，不能修改");
}

// ---- reading ----

std::vector<Node> Vault::query(const std::string &rest, const std::vector<std::string> &args) const {
    Stmt s(db_, kNodeColumns + rest);
    for (auto &a : args) s.bind(a);
    std::vector<Node> out;
    while (s.step()) out.push_back(read_node(s));
    return out;
}

Node Vault::get(Id id) const {
    Stmt s(db_, std::string(kNodeColumns) + "WHERE id=?");
    s.bind(id);
    if (!s.step()) throw Error("節點不存在");
    return read_node(s);
}

bool Vault::exists(Id id) const {
    Stmt s(db_, "SELECT 1 FROM node WHERE id=?");
    return s.bind(id).step();
}

std::vector<Node> Vault::children(Id parent) const {
    Stmt s(db_, std::string(kNodeColumns) + "WHERE parent IS ? ORDER BY ord, id");
    s.parent(parent);
    std::vector<Node> out;
    while (s.step()) out.push_back(read_node(s));
    return out;
}

std::vector<Node> Vault::all() const {
    auto out = query("ORDER BY parent, ord, id", {});
    count_in_tree(out);
    return out;
}

std::vector<Node> Vault::path_to(Id id) const {
    std::vector<Node> out;
    for (Id at = id; at != kRoot;) {
        if (out.size() > static_cast<std::size_t>(kMaxReadDepth)) throw Error("樹裏有環，庫可能已損壞");
        out.push_back(get(at));
        at = out.back().parent;
    }
    std::reverse(out.begin(), out.end());
    return out;
}

int Vault::depth(Id id) const { return static_cast<int>(path_to(id).size()); }

int Vault::subtree_height(Id id) const {
    Stmt s(db_, "WITH RECURSIVE t(id,d) AS (SELECT ?,1 UNION ALL SELECT n.id,d+1 FROM node n JOIN t ON n.parent=t.id"
                " WHERE d<100) SELECT max(d) FROM t");
    s.bind(id).step();
    return static_cast<int>(s.integer(0));
}

std::int64_t Vault::subtree_count(Id id) const {
    Stmt s(db_, "WITH RECURSIVE t(id) AS (SELECT ? UNION SELECT n.id FROM node n JOIN t ON n.parent=t.id)"
                " SELECT count(*) FROM t");
    s.bind(id).step();
    return s.integer(0);
}

std::int64_t Vault::count() const {
    Stmt s(db_, "SELECT count(*) FROM node");
    s.step();
    return s.integer(0);
}

Secret Vault::content(Id id) const {
    const TraceWipe after;
    Stmt s(db_, "SELECT content, sz FROM node WHERE id=?");
    if (!s.bind(id).step()) throw Error("節點不存在");
    return unpack(s.view(0), s.integer(1));
}

std::vector<std::string> Vault::tags(Id id) const {
    Stmt s(db_, "SELECT name FROM tag WHERE node=? ORDER BY name");
    s.bind(id);
    std::vector<std::string> out;
    while (s.step()) out.push_back(s.bytes(0));
    return out;
}

std::vector<std::string> Vault::all_tags() const {
    Stmt s(db_, "SELECT name FROM tag GROUP BY name ORDER BY count(*) DESC, name");
    std::vector<std::string> out;
    while (s.step()) out.push_back(s.bytes(0));
    return out;
}

std::vector<Node> Vault::search(const std::string &text) const {
    // Names, descriptions and tags only. Contents are never searched, so a
    // secret typed into the search box cannot reveal which node holds it.
    std::string p = like_pattern(trim(text));
    return query("WHERE name LIKE ? ESCAPE '\\' OR descr LIKE ? ESCAPE '\\' OR id IN"
                 " (SELECT node FROM tag WHERE name LIKE ? ESCAPE '\\') ORDER BY name LIMIT 500", {p, p, p});
}

std::vector<Node> Vault::with_tag(const std::string &tag) const {
    return query("WHERE id IN (SELECT node FROM tag WHERE name=?) ORDER BY name", {tag});
}

std::vector<Node> Vault::expiring_by(const std::string &day) const {
    return query("WHERE expires<>'' AND expires<=? ORDER BY expires, name", {day});
}

// ---- writing ----

void Vault::set_tags(Id id, const std::vector<std::string> &tags) {
    Stmt(db_, "DELETE FROM tag WHERE node=?").bind(id).run();
    for (auto &t : std::set<std::string>(tags.begin(), tags.end()))
        Stmt(db_, "INSERT INTO tag(node,name) VALUES(?,?)").bind(id).bind(t).run();
}

Id Vault::add(Id parent, const Fields &f, Kind kind, std::string_view data) {
    const TraceWipe after;
    check_writable();
    std::string name = checked_name(f.name);
    if (!valid_day(f.expires)) throw Error("到期日要寫成 2027-03-01 這樣");
    if (depth(parent) >= kMaxDepth) throw Error("最多嵌套 16 層");
    std::string uuid(16, '\0');
    fill_random(uuid.data(), uuid.size());
    uuid[6] = static_cast<char>((uuid[6] & 0x0f) | 0x40);
    uuid[8] = static_cast<char>((uuid[8] & 0x3f) | 0x80);
    const std::int64_t now = std::time(nullptr);
    const Secret packed = pack(data);
    Transaction t(db_);
    Stmt s(db_, "INSERT INTO node(uuid,parent,ord,name,kind,content,sz,descr,icon,expires,created,modified,written)"
                " VALUES(?,?,(SELECT ifnull(max(ord),0)+1 FROM node WHERE parent IS ?),?,?,?,?,?,?,?,?,?,?)");
    s.blob(uuid).parent(parent).parent(parent).bind(name).bind(std::string(kind_code(kind)));
    if (kind == Kind::None) s.null().bind(std::int64_t{0});
    else s.blob(packed.empty() ? data : packed.view()).bind(static_cast<std::int64_t>(data.size()));
    s.bind(f.descr).bind(f.icon).bind(f.expires).bind(now).bind(now).bind(now).run();
    Id id = sqlite3_last_insert_rowid(db_);
    set_tags(id, f.tags);
    t.commit();
    return id;
}

void Vault::update(Id id, const Fields &f) {
    check_writable();
    std::string name = checked_name(f.name);
    if (!valid_day(f.expires)) throw Error("到期日要寫成 2027-03-01 這樣");
    if (!exists(id)) throw Error("節點不存在");
    Transaction t(db_);
    Stmt(db_, "UPDATE node SET name=?, descr=?, icon=?, expires=?, modified=? WHERE id=?")
        .bind(name).bind(f.descr).bind(f.icon).bind(f.expires).bind(std::int64_t{std::time(nullptr)}).bind(id).run();
    set_tags(id, f.tags);
    drop_unused_icons();
    t.commit();
}

void Vault::keep_old_content(Id id) {
    Stmt(db_, "INSERT INTO history(node,kind,content,sz,written,replaced)"
              " SELECT id,kind,content,sz,written,? FROM node WHERE id=? AND kind<>''")
        .bind(std::int64_t{std::time(nullptr)}).bind(id).run();
}

void Vault::set_content(Id id, Kind kind, std::string_view data) {
    const TraceWipe after;
    check_writable();
    Node old = get(id);
    if (old.kind == kind && (kind == Kind::None || content(id) == data)) return;
    const Secret packed = pack(data);
    Transaction t(db_);
    keep_old_content(id);
    Stmt s(db_, "UPDATE node SET kind=?, content=?, sz=?, modified=?, written=? WHERE id=?");
    s.bind(std::string(kind_code(kind)));
    if (kind == Kind::None) s.null().bind(std::int64_t{0});
    else s.blob(packed.empty() ? data : packed.view()).bind(static_cast<std::int64_t>(data.size()));
    const std::int64_t now = std::time(nullptr);
    s.bind(now).bind(now).bind(id).run();
    t.commit();
}

void Vault::move(Id id, Id to) {
    check_writable();
    Node n = get(id);
    if (n.parent == to) return;
    auto way = path_to(to);
    for (auto &p : way)
        if (p.id == id) throw Error("不能把節點移進它自己的子孫");
    if (static_cast<int>(way.size()) + subtree_height(id) > kMaxDepth)
        throw Error("移過去之後會超過 16 層");
    Transaction t(db_);
    Stmt(db_, "UPDATE node SET parent=?, ord=(SELECT ifnull(max(ord),0)+1 FROM node WHERE parent IS ?) WHERE id=?")
        .parent(to).parent(to).bind(id).run();
    t.commit();
}

void Vault::shift(Id id, int delta) {
    check_writable();
    auto list = children(get(id).parent);
    auto at = std::find_if(list.begin(), list.end(), [&](const Node &n) { return n.id == id; }) - list.begin();
    // children() goes through an index. A damaged one may not know this node.
    if (at == static_cast<std::ptrdiff_t>(list.size())) throw Error("找不到節點的位置，庫可能已損壞");
    auto to = at + delta;
    if (delta == 0 || to < 0 || to >= static_cast<std::ptrdiff_t>(list.size())) return;
    std::swap(list[at], list[to]);
    Transaction t(db_);
    for (std::size_t i = 0; i < list.size(); ++i)
        Stmt(db_, "UPDATE node SET ord=? WHERE id=?").bind(static_cast<std::int64_t>(i + 1)).bind(list[i].id).run();
    t.commit();
}

void Vault::remove(Id id) {
    const TraceWipe after;
    check_writable();
    Transaction t(db_);
    Stmt(db_, "DELETE FROM node WHERE id=?").bind(id).run();
    drop_unused_icons();
    t.commit();
    compact();
}

void Vault::drop_unused_icons() {
    exec("DELETE FROM icon WHERE 'i:'||id NOT IN (SELECT icon FROM node)");
}

// secure_delete already zeroes freed bytes; this also gives the space back.
void Vault::compact() { exec("VACUUM"); }

// ---- history ----

std::vector<Version> Vault::history(Id id) const {
    Stmt s(db_, "SELECT id,kind,sz,written,replaced FROM history WHERE node=? ORDER BY id DESC");
    s.bind(id);
    std::vector<Version> out;
    while (s.step()) {
        auto k = kind_from(s.bytes(1));
        out.push_back({s.integer(0), k ? *k : Kind::File, s.integer(2), s.integer(3), s.integer(4)});
    }
    return out;
}

Secret Vault::version_content(Id v) const {
    const TraceWipe after;
    Stmt s(db_, "SELECT content, sz FROM history WHERE id=?");
    if (!s.bind(v).step()) throw Error("這個舊版本已不存在");
    return unpack(s.view(0), s.integer(1));
}

void Vault::restore(Id v) {
    const TraceWipe after;
    check_writable();
    Transaction t(db_);
    Stmt s(db_, "SELECT node FROM history WHERE id=?");
    if (!s.bind(v).step()) throw Error("這個舊版本已不存在");
    Id id = s.integer(0);
    keep_old_content(id);
    const std::int64_t now = std::time(nullptr);
    Stmt(db_, "UPDATE node SET (kind,content,sz)=(SELECT kind,content,sz FROM history WHERE id=?), modified=?, written=? WHERE id=?")
        .bind(v).bind(now).bind(now).bind(id).run();
    t.commit();
}

void Vault::purge_version(Id v) {
    const TraceWipe after;
    check_writable();
    Transaction t(db_);
    Stmt(db_, "DELETE FROM history WHERE id=?").bind(v).run();
    t.commit();
    compact();
}

// ---- settings ----

// Vaults made by 0.1 do not have the table; it appears with the first setting.
std::string Vault::setting(const std::string &name) const {
    if (!Stmt(db_, "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='setting'").step()) return {};
    Stmt s(db_, "SELECT value FROM setting WHERE name=?");
    return s.bind(name).step() ? s.bytes(0) : std::string();
}

void Vault::set_setting(const std::string &name, const std::string &value) {
    check_writable();
    Transaction t(db_);
    exec("CREATE TABLE IF NOT EXISTS setting(name TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID");
    Stmt(db_, "INSERT INTO setting VALUES(?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value").bind(name).bind(value).run();
    t.commit();
}

// ---- icons ----

std::string Vault::add_icon(const std::string &png) {
    check_writable();
    Transaction t(db_);
    Stmt(db_, "INSERT OR IGNORE INTO icon(png) VALUES(?)").blob(png).run();
    Stmt s(db_, "SELECT id FROM icon WHERE png=?");
    s.blob(png).step();
    std::string out = "i:" + std::to_string(s.integer(0));
    while (s.step()) {}
    t.commit();
    return out;
}

std::string Vault::icon_png(const std::string &icon) const {
    if (icon.rfind("i:", 0) != 0) return {};
    Stmt s(db_, "SELECT png FROM icon WHERE 'i:'||id=?");
    if (!s.bind(icon).step()) return {};
    std::string png = s.bytes(0);
    return drawable(png) ? png : std::string();
}

} // namespace npw
