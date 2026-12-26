// SPDX-License-Identifier: BSD-3-Clause
#include "vault.hpp"
#include "schema.hpp"
#include "sqlite.hpp"
#include "wiped_memory.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <ctime>
#include <set>

#include <fcntl.h>
#include <sys/file.h>
#include <sys/random.h>
#include <system_error>
#include <unistd.h>
#define ZLIB_CONST      // next_in points to const
#include <zlib.h>

namespace npw {
namespace {

void fill_random(void *p, std::size_t n) {
    auto *b = static_cast<unsigned char *>(p);
    while (n) {
        ssize_t got = getrandom(b, n, 0);
        if (got < 0) {
            if (errno == EINTR) continue;
            throw Error(Problem::NoRandom);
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
    if (raw.size() > kMaxContent) throw Error(Problem::ContentTooBig);
    Secret out(compressBound(raw.size()));
    z_stream z = zlib_stream(raw, out);
    if (deflateInit(&z, 9) != Z_OK) throw Error(Problem::NoMemory);
    const int end = deflate(&z, Z_FINISH);
    const std::size_t len = z.total_out;
    deflateEnd(&z);
    if (end != Z_STREAM_END) throw Error(Problem::NoMemory);
    if (len >= raw.size()) return {};
    out.resize(len);
    return out;
}

Secret unpack(std::string_view stored, std::int64_t size) {
    if (size < 0 || size > INT32_MAX) throw Error(Problem::DamagedContent);
    if (static_cast<std::int64_t>(stored.size()) == size) return Secret(stored);
    Secret out(static_cast<std::size_t>(size));
    Secret nothing(1);                                  // zlib refuses a null output
    z_stream z = zlib_stream(stored, size ? out : nothing);
    if (!size) z.avail_out = 0;
    if (inflateInit(&z) != Z_OK) throw Error(Problem::DamagedContent);
    const int end = inflate(&z, Z_FINISH);
    const bool whole = end == Z_STREAM_END && z.total_out == out.size();
    inflateEnd(&z);
    if (!whole) throw Error(Problem::DamagedContent);
    return out;
}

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
    if (n.empty()) throw Error(Problem::NameEmpty);
    if (n.size() > kMaxNameBytes) throw Error(Problem::NameTooLong);
    if (n.find_first_of(std::string("\n\r\0", 3)) != std::string::npos) throw Error(Problem::NameLineBreak);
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
    if (!kind) throw Error(Problem::UnknownKind, n.name);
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
    const auto open_file = [&](int flags) { lock_ = Fd(::open(path.c_str(), flags | O_CLOEXEC, S_IRUSR | S_IWUSR)); return lock_.open(); };
    const auto reason = [](int error) { return std::generic_category().message(error); };
    if (create) {
        if (!open_file(O_RDWR | O_CREAT | O_EXCL)) {
            if (errno == EEXIST) throw Error(Problem::FileExists);
            throw Error(Problem::CannotCreate, {}, 0, reason(errno));
        }
    } else {
        if (!open_file(O_RDWR) && (errno == EACCES || errno == EROFS || errno == EPERM)) read_only_ = open_file(O_RDONLY);
        if (!lock_.open()) throw Error(Problem::CannotOpen, {}, 0, reason(errno));
        constexpr std::string_view kMagic("SQLite format 3\0", 16);
        std::array<char, kMagic.size()> head{};
        if (pread(lock_.get(), head.data(), head.size(), 0) != std::ssize(head) || std::string_view(head.data(), head.size()) != kMagic)
            throw Error(Problem::NotVault);
    }
    // SQLite uses fcntl locks; flock is independent of them.
    if (flock(lock_.get(), LOCK_EX | LOCK_NB) != 0 && errno == EWOULDBLOCK) throw Error(Problem::AlreadyOpen);

    sqlite3 *db = nullptr;
    const int opened = sqlite3_open_v2(path.c_str(), &db, read_only_ ? SQLITE_OPEN_READONLY : SQLITE_OPEN_READWRITE, nullptr);
    db_.reset(db);                       // also after an error there is something to close
    if (!db) throw Error(Problem::NoMemory);
    if (opened != SQLITE_OK) throw Error(Problem::CannotOpen, {}, 0, sqlite3_errmsg(db));
    sqlite3_busy_timeout(db, 2000);
    sqlite3_db_config(db, SQLITE_DBCONFIG_DEFENSIVE, 1, nullptr);
    sqlite3_db_config(db, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0, nullptr);
    run_sql(db_.get(), "PRAGMA foreign_keys=ON; PRAGMA secure_delete=ON; PRAGMA temp_store=MEMORY;"
                 "PRAGMA synchronous=EXTRA; PRAGMA cell_size_check=ON;");

    if (create) {
        run_sql(db_.get(), "PRAGMA page_size=4096; PRAGMA journal_mode=DELETE;");
        Transaction t(db_.get());
        run_sql(db_.get(), kSchema);
        run_sql(db_.get(), ("PRAGMA application_id=" + std::to_string(kAppId)).c_str());
        run_sql(db_.get(), ("PRAGMA user_version=" + std::to_string(kSchemaVersion)).c_str());
        t.commit();
        return;
    }
    Stmt app(db_.get(), "PRAGMA application_id");
    app.step();
    if (app.integer(0) != kAppId) throw Error(Problem::OtherDatabase);
    Stmt ver(db_.get(), "PRAGMA user_version");
    ver.step();
    if (ver.integer(0) != kSchemaVersion) throw Error(Problem::OtherVersion, {}, ver.integer(0));
}

// Never refuses, unlike sqlite3_close: if a statement were still open, its end
// would close the connection.
void Vault::Close::operator()(sqlite3 *db) const noexcept { sqlite3_close_v2(db); }

std::optional<Error> Vault::check() const {
    const TraceWipe after;
    Stmt s(db_.get(), "PRAGMA integrity_check(5)");
    std::string out;
    while (s.step()) out += (out.empty() ? "" : "\n") + s.bytes(0);
    if (out != "ok") return Error(Problem::DamagedFile, {}, 0, out);
    if (Stmt(db_.get(), "PRAGMA foreign_key_check").step()) return Error(Problem::DamagedTree);
    // Decompress everything once: catches damage SQLite itself cannot see.
    Stmt n(db_.get(), "SELECT 0, name, content, sz FROM node WHERE kind<>'' UNION ALL"
                      " SELECT 1, node.name, history.content, history.sz FROM history JOIN node ON node.id=history.node");
    while (n.step()) {
        try { unpack(n.view(2), n.integer(3)); }
        catch (const Error &) { return Error(n.integer(0) ? Problem::DamagedOldVersion : Problem::DamagedContent, n.bytes(1)); }
    }
    return std::nullopt;
}

void Vault::check_writable() const {
    if (read_only_) throw Error(Problem::ReadOnly);
}

// ---- reading ----

std::vector<Node> Vault::query(const std::string &rest, const std::vector<std::string> &args) const {
    Stmt s(db_.get(), kNodeColumns + rest);
    for (auto &a : args) s.bind(a);
    std::vector<Node> out;
    while (s.step()) out.push_back(read_node(s));
    return out;
}

Node Vault::get(Id id) const {
    Stmt s(db_.get(), std::string(kNodeColumns) + "WHERE id=?");
    s.bind(id);
    if (!s.step()) throw Error(Problem::NoSuchNode);
    return read_node(s);
}

bool Vault::exists(Id id) const {
    Stmt s(db_.get(), "SELECT 1 FROM node WHERE id=?");
    return s.bind(id).step();
}

std::vector<Node> Vault::children(Id parent) const {
    Stmt s(db_.get(), std::string(kNodeColumns) + "WHERE parent IS ? ORDER BY ord, id");
    s.parent(parent);
    std::vector<Node> out;
    while (s.step()) out.push_back(read_node(s));
    return out;
}

std::vector<Node> Vault::all() const { return query("ORDER BY parent, ord, id", {}); }

std::vector<Node> Vault::path_to(Id id) const {
    std::vector<Node> out;
    for (Id at = id; at != kRoot;) {
        if (out.size() > static_cast<std::size_t>(kMaxDepth) * 4) throw Error(Problem::DamagedTree);
        out.push_back(get(at));
        at = out.back().parent;
    }
    std::reverse(out.begin(), out.end());
    return out;
}

int Vault::depth(Id id) const { return static_cast<int>(path_to(id).size()); }

int Vault::subtree_height(Id id) const {
    Stmt s(db_.get(), "WITH RECURSIVE t(id,d) AS (SELECT ?,1 UNION ALL SELECT n.id,d+1 FROM node n JOIN t ON n.parent=t.id"
                " WHERE d<100) SELECT max(d) FROM t");
    s.bind(id).step();
    return static_cast<int>(s.integer(0));
}

std::int64_t Vault::subtree_count(Id id) const {
    Stmt s(db_.get(), "WITH RECURSIVE t(id) AS (SELECT ? UNION SELECT n.id FROM node n JOIN t ON n.parent=t.id)"
                " SELECT count(*) FROM t");
    s.bind(id).step();
    return s.integer(0);
}

std::int64_t Vault::count() const {
    Stmt s(db_.get(), "SELECT count(*) FROM node");
    s.step();
    return s.integer(0);
}

Secret Vault::content(Id id) const {
    const TraceWipe after;
    Stmt s(db_.get(), "SELECT content, sz FROM node WHERE id=?");
    if (!s.bind(id).step()) throw Error(Problem::NoSuchNode);
    return unpack(s.view(0), s.integer(1));
}

std::vector<std::string> Vault::tags(Id id) const {
    Stmt s(db_.get(), "SELECT name FROM tag WHERE node=? ORDER BY name");
    s.bind(id);
    std::vector<std::string> out;
    while (s.step()) out.push_back(s.bytes(0));
    return out;
}

std::vector<std::string> Vault::all_tags() const {
    Stmt s(db_.get(), "SELECT name FROM tag GROUP BY name ORDER BY count(*) DESC, name");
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
    Stmt(db_.get(), "DELETE FROM tag WHERE node=?").bind(id).run();
    for (auto &t : std::set<std::string>(tags.begin(), tags.end()))
        Stmt(db_.get(), "INSERT INTO tag(node,name) VALUES(?,?)").bind(id).bind(t).run();
}

Id Vault::add(Id parent, const Fields &f, Kind kind, std::string_view data) {
    const TraceWipe after;
    check_writable();
    std::string name = checked_name(f.name);
    if (!valid_day(f.expires)) throw Error(Problem::BadDay);
    if (depth(parent) >= kMaxDepth) throw Error(Problem::TooDeep);
    std::string uuid(16, '\0');
    fill_random(uuid.data(), uuid.size());
    uuid[6] = static_cast<char>((uuid[6] & 0x0f) | 0x40);
    uuid[8] = static_cast<char>((uuid[8] & 0x3f) | 0x80);
    const std::int64_t now = std::time(nullptr);
    const Secret packed = pack(data);
    Transaction t(db_.get());
    Stmt s(db_.get(), "INSERT INTO node(uuid,parent,ord,name,kind,content,sz,descr,icon,expires,created,modified,written)"
                " VALUES(?,?,(SELECT ifnull(max(ord),0)+1 FROM node WHERE parent IS ?),?,?,?,?,?,?,?,?,?,?)");
    s.blob(uuid).parent(parent).parent(parent).bind(name).bind(std::string(kind_code(kind)));
    if (kind == Kind::None) s.null().bind(std::int64_t{0});
    else s.blob(packed.empty() ? data : packed.view()).bind(static_cast<std::int64_t>(data.size()));
    s.bind(f.descr).bind(f.icon).bind(f.expires).bind(now).bind(now).bind(now).run();
    Id id = sqlite3_last_insert_rowid(db_.get());
    set_tags(id, f.tags);
    t.commit();
    return id;
}

void Vault::update(Id id, const Fields &f) {
    check_writable();
    std::string name = checked_name(f.name);
    if (!valid_day(f.expires)) throw Error(Problem::BadDay);
    if (!exists(id)) throw Error(Problem::NoSuchNode);
    Transaction t(db_.get());
    Stmt(db_.get(), "UPDATE node SET name=?, descr=?, icon=?, expires=?, modified=? WHERE id=?")
        .bind(name).bind(f.descr).bind(f.icon).bind(f.expires).bind(std::int64_t{std::time(nullptr)}).bind(id).run();
    set_tags(id, f.tags);
    drop_unused_icons();
    t.commit();
}

void Vault::keep_old_content(Id id) {
    Stmt(db_.get(), "INSERT INTO history(node,kind,content,sz,written,replaced)"
              " SELECT id,kind,content,sz,written,? FROM node WHERE id=? AND kind<>''")
        .bind(std::int64_t{std::time(nullptr)}).bind(id).run();
}

void Vault::set_content(Id id, Kind kind, std::string_view data) {
    const TraceWipe after;
    check_writable();
    Node old = get(id);
    if (old.kind == kind && (kind == Kind::None || content(id) == data)) return;
    const Secret packed = pack(data);
    Transaction t(db_.get());
    keep_old_content(id);
    Stmt s(db_.get(), "UPDATE node SET kind=?, content=?, sz=?, modified=?, written=? WHERE id=?");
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
        if (p.id == id) throw Error(Problem::IntoItself);
    if (static_cast<int>(way.size()) + subtree_height(id) > kMaxDepth)
        throw Error(Problem::TooDeep);
    Transaction t(db_.get());
    Stmt(db_.get(), "UPDATE node SET parent=?, ord=(SELECT ifnull(max(ord),0)+1 FROM node WHERE parent IS ?) WHERE id=?")
        .parent(to).parent(to).bind(id).run();
    t.commit();
}

void Vault::shift(Id id, int delta) {
    check_writable();
    auto list = children(get(id).parent);
    auto at = std::find_if(list.begin(), list.end(), [&](const Node &n) { return n.id == id; }) - list.begin();
    auto to = at + delta;
    if (delta == 0 || to < 0 || to >= static_cast<std::ptrdiff_t>(list.size())) return;
    std::swap(list[at], list[to]);
    Transaction t(db_.get());
    for (std::size_t i = 0; i < list.size(); ++i)
        Stmt(db_.get(), "UPDATE node SET ord=? WHERE id=?").bind(static_cast<std::int64_t>(i + 1)).bind(list[i].id).run();
    t.commit();
}

void Vault::remove(Id id) {
    const TraceWipe after;
    check_writable();
    Transaction t(db_.get());
    Stmt(db_.get(), "DELETE FROM node WHERE id=?").bind(id).run();
    drop_unused_icons();
    t.commit();
    compact();
}

void Vault::drop_unused_icons() {
    run_sql(db_.get(), "DELETE FROM icon WHERE 'i:'||id NOT IN (SELECT icon FROM node)");
}

// secure_delete already zeroes freed bytes; this also gives the space back.
void Vault::compact() { run_sql(db_.get(), "VACUUM"); }

// ---- history ----

std::vector<Version> Vault::history(Id id) const {
    Stmt s(db_.get(), "SELECT id,kind,sz,written,replaced FROM history WHERE node=? ORDER BY id DESC");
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
    Stmt s(db_.get(), "SELECT content, sz FROM history WHERE id=?");
    if (!s.bind(v).step()) throw Error(Problem::NoSuchVersion);
    return unpack(s.view(0), s.integer(1));
}

void Vault::restore(Id v) {
    const TraceWipe after;
    check_writable();
    Transaction t(db_.get());
    Stmt s(db_.get(), "SELECT node FROM history WHERE id=?");
    if (!s.bind(v).step()) throw Error(Problem::NoSuchVersion);
    Id id = s.integer(0);
    keep_old_content(id);
    const std::int64_t now = std::time(nullptr);
    Stmt(db_.get(), "UPDATE node SET (kind,content,sz)=(SELECT kind,content,sz FROM history WHERE id=?), modified=?, written=? WHERE id=?")
        .bind(v).bind(now).bind(now).bind(id).run();
    t.commit();
}

void Vault::purge_version(Id v) {
    const TraceWipe after;
    check_writable();
    Transaction t(db_.get());
    Stmt(db_.get(), "DELETE FROM history WHERE id=?").bind(v).run();
    t.commit();
    compact();
}

// ---- settings ----

// Vaults made by 0.1 do not have the table; it appears with the first setting.
std::string Vault::setting(const std::string &name) const {
    if (!Stmt(db_.get(), "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='setting'").step()) return {};
    Stmt s(db_.get(), "SELECT value FROM setting WHERE name=?");
    return s.bind(name).step() ? s.bytes(0) : std::string();
}

void Vault::set_setting(const std::string &name, const std::string &value) {
    check_writable();
    Transaction t(db_.get());
    run_sql(db_.get(), "CREATE TABLE IF NOT EXISTS setting(name TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID");
    Stmt(db_.get(), "INSERT INTO setting VALUES(?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value").bind(name).bind(value).run();
    t.commit();
}

// ---- icons ----

std::string Vault::add_icon(const std::string &png) {
    check_writable();
    Transaction t(db_.get());
    Stmt(db_.get(), "INSERT OR IGNORE INTO icon(png) VALUES(?)").blob(png).run();
    Stmt s(db_.get(), "SELECT id FROM icon WHERE png=?");
    s.blob(png).step();
    std::string out = "i:" + std::to_string(s.integer(0));
    while (s.step()) {}
    t.commit();
    return out;
}

std::string Vault::icon_png(const std::string &icon) const {
    if (icon.rfind("i:", 0) != 0) return {};
    Stmt s(db_.get(), "SELECT png FROM icon WHERE 'i:'||id=?");
    return s.bind(icon).step() ? s.bytes(0) : std::string();
}

} // namespace npw
