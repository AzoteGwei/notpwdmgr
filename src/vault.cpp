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
#include <filesystem>
#include <map>
#include <set>

#include <fcntl.h>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>
#define ZLIB_CONST      // next_in points to const
#include <zlib.h>

namespace npw {
namespace {

// More than kMaxDepth, so that a vault somebody deepened by other means still opens.
constexpr int kMaxReadDepth = kMaxDepth * 4;

constexpr off_t kEncryptedPage = 4096;      // the default of SQLCipher 4

void fill_random(void *p, std::size_t n) {
    auto *b = static_cast<unsigned char *>(p);
    while (n) {
        const ssize_t got = getrandom(b, n, 0);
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
    if (static_cast<std::int64_t>(stored.size()) == size) return Secret(stored);
    // Before the memory is allocated: the size is only a claim of the file, and
    // deflate makes at most 1032 bytes out of one.
    constexpr std::uint64_t kMaxRatio = 1032;
    if (size < 0 || static_cast<std::uint64_t>(size) > std::min<std::uint64_t>(kMaxContent, stored.size() * kMaxRatio))
        throw Error(Problem::DamagedContent);
    Secret out(static_cast<std::size_t>(size));
    Secret nothing(1);                                  // zlib refuses a null output
    z_stream z = zlib_stream(stored, size ? out : nothing);
    if (!size) z.avail_out = 0;
    if (inflateInit(&z) != Z_OK) throw Error(Problem::NoMemory);
    const int end = inflate(&z, Z_FINISH);
    const bool whole = end == Z_STREAM_END && z.total_out == out.size();
    inflateEnd(&z);
    if (end == Z_MEM_ERROR) throw Error(Problem::NoMemory);
    if (!whole) throw Error(Problem::DamagedContent);
    return out;
}

// The schema in the file is program code by whoever wrote the file: a view or an
// expression in it can run forever, fill the memory or show data that is not
// there. So a vault has plain tables only, with the columns this program made.
// The texts are not compared, because 0.1 or the sqlite3 tool may have written
// them differently.
void check_schema(sqlite3 *db) {
    if (Stmt(db, "SELECT 1 FROM pragma_table_list t WHERE t.schema='main' AND (t.type='virtual' OR t.type='table' AND"
                 " (EXISTS(SELECT 1 FROM pragma_table_xinfo(t.name) WHERE hidden<>0) OR EXISTS(SELECT 1 FROM"
                 " pragma_index_list(t.name) i, pragma_index_xinfo(i.name) x WHERE i.partial OR x.cid=-2)))").step())
        throw Error(Problem::OtherSchema);

    sqlite3 *raw = nullptr;
    const int rc = sqlite3_open(":memory:", &raw);
    const std::unique_ptr<sqlite3, decltype(&sqlite3_close)> model(raw, sqlite3_close);
    if (rc != SQLITE_OK) throw Error(raw ? Problem::Database : Problem::NoMemory);
    run_sql(raw, kSchema);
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
            if (const auto it = have.find(name); it == have.end() || it->second.first != column.first) throw Error(Problem::OtherSchema);
        // INSERT computes the default of a column it does not know.
        for (const auto &[name, column] : have)
            if (!want.contains(name) && column.second) throw Error(Problem::OtherSchema);
    }
}

std::string hex(const std::string &b) {
    static const char *d = "0123456789abcdef";
    std::string s;
    for (const unsigned char c : b) { s += d[c >> 4]; s += d[c & 15]; }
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

constexpr const char *kNodeColumns =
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

// How many nodes hang on the root. The window draws the tree by recursion, so a
// tree that it cannot draw is an error: ids that occur twice (possible in a
// damaged file), the id that stands for the root, or no end in sight.
std::size_t count_in_tree(const std::vector<Node> &all) {
    std::set<Id> ids;
    std::map<Id, std::vector<Id>> kids;
    for (const Node &n : all) {
        if (n.id == kRoot || !ids.insert(n.id).second) throw Error(Problem::DamagedTree);
        kids[n.parent].push_back(n.id);
    }
    std::size_t count = 0;
    std::vector<Id> level{kRoot};
    for (int depth = 0; !level.empty(); ++depth) {
        if (depth > kMaxReadDepth) throw Error(Problem::DamagedTree);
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

// For a file: address.
std::string escaped(const std::string &path) {
    std::string out;
    for (const char c : path) {
        if (c == '%' || c == '?' || c == '#') out += "%" + hex(std::string(1, c));
        else out += c;
    }
    return out;
}

std::string like_pattern(const std::string &text) {
    std::string p = "%";
    for (const char c : text) { if (c == '%' || c == '_' || c == '\\') p += '\\'; p += c; }
    return p + "%";
}

} // namespace

// With an empty authority: a path that starts with two slashes would become one.
std::string file_address(const std::string &path) { return "file://" + escaped(std::filesystem::absolute(path).string()); }

const char *kind_code(Kind k) {
    switch (k) {
    case Kind::Password: return "password";
    case Kind::Memo: return "memo";
    case Kind::File: return "file";
    case Kind::Age: return "age";
    case Kind::Recipient: return "recipient";
    case Kind::Otp: return "otp";
    case Kind::Pgp: return "pgp";
    case Kind::Ssh: return "ssh";
    case Kind::None: break;
    }
    return "";
}

std::optional<Kind> kind_from(const std::string &s) {
    for (Kind k : {Kind::None, Kind::Password, Kind::Memo, Kind::File, Kind::Age, Kind::Recipient, Kind::Otp, Kind::Pgp, Kind::Ssh})
        if (s == kind_code(k)) return k;
    return std::nullopt;
}

bool valid_day(const std::string &s) {
    if (s.empty()) return true;
    if (s.size() != 10 || s[4] != '-' || s[7] != '-') return false;
    for (const int i : {0, 1, 2, 3, 5, 6, 8, 9})
        if (s[i] < '0' || s[i] > '9') return false;
    const int y = std::stoi(s.substr(0, 4)), m = std::stoi(s.substr(5, 2)), d = std::stoi(s.substr(8, 2));
    if (y < 1970 || m < 1 || m > 12 || d < 1) return false;
    static const std::array<int, 12> days{31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    const bool leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    return d <= days[m - 1] + (m == 2 && leap);
}

std::vector<std::string> split_tags(const std::string &text) {
    std::vector<std::string> out;
    std::string s = text;
    for (const char *sep : {"，", "、", ";", "；", "\n"})
        for (std::size_t p = s.find(sep); p != std::string::npos; p = s.find(sep, p)) s.replace(p, std::strlen(sep), ",");
    for (std::size_t a = 0; a <= s.size();) {
        auto b = std::min(s.find(',', a), s.size());
        const std::string t = trim(s.substr(a, b - a));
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

void Vault::connect(const std::string &address) {
    sqlite3 *db = nullptr;
    // Never READONLY: ATTACH would inherit it, and a read-only vault could not
    // be copied. SQLite notices by itself that it cannot write the file.
    const int opened = sqlite3_open_v2(address.c_str(), &db, SQLITE_OPEN_URI | SQLITE_OPEN_READWRITE, nullptr);
    db_.reset(db);                       // also after an error there is something to close
    if (!db) throw Error(Problem::NoMemory);
    if (opened != SQLITE_OK) throw Error(Problem::CannotOpen, {}, 0, sqlite3_errmsg(db));
}

void Vault::open_db(const std::string &path, bool create, std::string_view passphrase) {
    sqlite_uses_wiped_memory();
    path_ = path;
    const auto open_file = [&](int flags) { lock_ = Fd(::open(path.c_str(), flags | O_CLOEXEC, S_IRUSR | S_IWUSR)); return lock_.open(); };
    const auto reason = [](int error) { return std::generic_category().message(error); };
    bool wal = false;
    if (create) {
        if (!open_file(O_RDWR | O_CREAT | O_EXCL)) {
            if (errno == EEXIST) throw Error(Problem::FileExists);
            throw Error(Problem::CannotCreate, {}, 0, reason(errno));
        }
    } else {
        if (!open_file(O_RDWR) && (errno == EACCES || errno == EROFS || errno == EPERM)) read_only_ = open_file(O_RDONLY);
        if (!lock_.open()) throw Error(Problem::CannotOpen, {}, 0, reason(errno));
        constexpr std::string_view kMagic("SQLite format 3\0", 16);
        std::array<char, 100> head{};
        if (pread(lock_.get(), head.data(), head.size(), 0) != std::ssize(head)) throw Error(Problem::NotVault);
        if (std::string_view(head.data(), head.size()).starts_with(kMagic)) {
            // Not opened anyway: it may stand where an encrypted vault was.
            if (!passphrase.empty()) throw Error(Problem::NotEncrypted);
            wal = head[19] == 2;         // "file format read version", see sqlite.org/fileformat.html
        } else {
            // An encrypted file starts with 16 random bytes, and there is no
            // smaller one than a page.
            struct stat info{};
            if (fstat(lock_.get(), &info) != 0 || info.st_size < kEncryptedPage) throw Error(Problem::NotVault);
            if (passphrase.empty()) throw Error(Problem::NeedsPassphrase);
        }
    }
    // SQLite uses fcntl locks; flock is independent of them.
    if (flock(lock_.get(), LOCK_EX | LOCK_NB) != 0 && errno == EWOULDBLOCK) throw Error(Problem::AlreadyOpen);

    // A disc or another read-only copy cannot hold the shared memory that WAL
    // needs. SQLite reads it as an unchanging file, which would silently miss
    // whatever still waits in a journal beside it.
    // SQLite follows links, and the journal is beside the file itself.
    std::error_code none;
    const std::string real = std::filesystem::canonical(path, none).string();
    const bool journal = std::filesystem::file_size((none ? path : real) + "-wal", none) > 0 && !none;
    // With SQLCipher the header's WAL flag is encrypted too. Do not ignore
    // a nonempty sidecar or try to open it on a read-only volume.
    if (read_only_ && (wal || !passphrase.empty()) && journal) throw Error(Problem::UnfinishedChanges);
    const std::string address = file_address(path) + (read_only_ && wal ? "?immutable=1" : "");

    connect(address);
    sqlite3 *db = db_.get();
    sqlite3_busy_timeout(db, 2000);
    sqlite3_db_config(db, SQLITE_DBCONFIG_DEFENSIVE, 1, nullptr);
    sqlite3_db_config(db, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0, nullptr);
    // This program has no triggers or CHECKs and never reads the view "files".
    // Foreign keys do not depend on these.
    sqlite3_db_config(db, SQLITE_DBCONFIG_ENABLE_TRIGGER, 0, nullptr);
    sqlite3_db_config(db, SQLITE_DBCONFIG_ENABLE_VIEW, 0, nullptr);
    if (!passphrase.empty()) unlock(passphrase);      // before anything reads the file
    run_sql(db, "PRAGMA foreign_keys=ON; PRAGMA secure_delete=ON; PRAGMA temp_store=MEMORY;"
                "PRAGMA synchronous=EXTRA; PRAGMA cell_size_check=ON;"
                "PRAGMA ignore_check_constraints=ON;");

    if (create) {
        try {
            run_sql(db_.get(), "PRAGMA page_size=4096; PRAGMA journal_mode=DELETE;");
            Transaction t(db_.get());
            run_sql(db_.get(), kSchema);
            run_sql(db_.get(), ("PRAGMA application_id=" + std::to_string(kAppId)).c_str());
            run_sql(db_.get(), ("PRAGMA user_version=" + std::to_string(kSchemaVersion)).c_str());
            t.commit();
        } catch (...) {
            // Half a vault could neither be opened nor made again under this name.
            db_.reset();
            ::unlink(path_.c_str());
            throw;
        }
        return;
    }
    const auto pragma = [db](const char *sql) { Stmt q(db, sql); q.step(); return q.integer(0); };
    if (pragma("PRAGMA application_id") != kAppId) throw Error(Problem::OtherDatabase);
    if (const std::int64_t version = pragma("PRAGMA user_version"); version != kSchemaVersion) throw Error(Problem::OtherVersion, {}, version);
    check_schema(db);
    // Another tool may have switched to WAL, which keeps deleted content in a
    // second file. Only now: a file that is not a vault must stay as it is.
    if (!read_only_) run_sql(db, "PRAGMA journal_mode=DELETE");
    all();                          // refuse now what the window could not show later
}

// Never refuses, unlike sqlite3_close: if a statement were still open, its end
// would close the connection.
void Vault::Close::operator()(sqlite3 *db) const noexcept { sqlite3_close_v2(db); }

std::optional<Error> Vault::check() const {
    const TraceWipe after;
    if (encrypted_) {
        // Also covers unused pages, which the next check does not read.
        Stmt pages(db_.get(), "PRAGMA cipher_integrity_check");
        if (pages.step()) return Error(Problem::DamagedFile, {}, 0, pages.bytes(0));
    }
    Stmt s(db_.get(), "PRAGMA integrity_check(5)");
    std::string out;
    while (s.step()) out += (out.empty() ? "" : "\n") + s.bytes(0);
    if (out != "ok") return Error(Problem::DamagedFile, {}, 0, out);
    if (Stmt(db_.get(), "PRAGMA foreign_key_check").step()) return Error(Problem::DamagedTree);
    if (const auto nodes = all(); count_in_tree(nodes) != nodes.size()) return Error(Problem::DamagedTree);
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
    // Or SQLite would write to a file without a name, and put its journal beside
    // whatever has the name now.
    check_in_place();
    if (read_only_) throw Error(Problem::ReadOnly);
}

bool Vault::in_place() const {
    struct stat ours{}, there{};
    return fstat(lock_.get(), &ours) == 0 && stat(path_.c_str(), &there) == 0 && ours.st_dev == there.st_dev && ours.st_ino == there.st_ino;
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

std::vector<Node> Vault::all() const {
    auto out = query("ORDER BY parent, ord, id", {});
    count_in_tree(out);
    return out;
}

std::vector<Node> Vault::path_to(Id id) const {
    std::vector<Node> out;
    for (Id at = id; at != kRoot;) {
        if (out.size() > static_cast<std::size_t>(kMaxReadDepth)) throw Error(Problem::DamagedTree);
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

Secret Vault::stored_content(Id id) const {
    const TraceWipe after;
    Stmt s(db_.get(), "SELECT content FROM node WHERE id=?");
    if (!s.bind(id).step()) throw Error(Problem::NoSuchNode);
    const auto stored = s.view(0);
    if (stored.size() > kMaxContent) throw Error(Problem::ContentTooBig);
    return Secret(stored);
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
    const std::string p = like_pattern(trim(text));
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
    const std::string name = checked_name(f.name);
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
    const Id id = sqlite3_last_insert_rowid(db_.get());
    set_tags(id, f.tags);
    t.commit();
    return id;
}

void Vault::update(Id id, const Fields &f) {
    check_writable();
    const std::string name = checked_name(f.name);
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

void Vault::set_expires(Id id, const std::string &day) {
    check_writable();
    if (!valid_day(day)) throw Error(Problem::BadDay);
    if (!exists(id)) throw Error(Problem::NoSuchNode);
    Stmt(db_.get(), "UPDATE node SET expires=?, modified=? WHERE id=?").bind(day).bind(std::int64_t{std::time(nullptr)}).bind(id).run();
}

void Vault::set_content(Id id, Kind kind, std::string_view data, const std::optional<std::string> &expires) {
    const TraceWipe after;
    check_writable();
    if (expires && !valid_day(*expires)) throw Error(Problem::BadDay);
    Node old = get(id);
    const auto unchanged = [&] {
        if (old.kind != kind) return false;
        if (kind == Kind::None) return true;
        try { return content(id) == data; }
        catch (const Error &e) {
            if (e.problem != Problem::DamagedContent) throw;
            return false;                // so that good content can take its place
        }
    };
    if (unchanged()) {
        if (expires && *expires != old.expires) set_expires(id, *expires);
        return;
    }
    write_content(id, kind, data, true, expires);
}

void Vault::replace_content(Id id, std::string_view data) {
    const TraceWipe after;
    check_writable();
    write_content(id, get(id).kind, data, false, {});
}

void Vault::write_content(Id id, Kind kind, std::string_view data, bool keep_old, const std::optional<std::string> &expires) {
    const Secret packed = pack(data);
    Transaction t(db_.get());
    if (keep_old) keep_old_content(id);
    Stmt s(db_.get(), "UPDATE node SET kind=?, content=?, sz=?, modified=?, written=? WHERE id=?");
    s.bind(std::string(kind_code(kind)));
    if (kind == Kind::None) s.null().bind(std::int64_t{0});
    else s.blob(packed.empty() ? data : packed.view()).bind(static_cast<std::int64_t>(data.size()));
    const std::int64_t now = std::time(nullptr);
    s.bind(now).bind(now).bind(id).run();
    if (expires) set_expires(id, *expires);
    t.commit();
}

void Vault::move(Id id, Id to) {
    if (get(id).parent != to) place(id, to, kRoot);
}

void Vault::place(Id id, Id to, Id before) {
    check_writable();
    const Node n = get(id);
    if (n.parent != to) {
        const auto way = path_to(to);
        for (auto &p : way)
            if (p.id == id) throw Error(Problem::IntoItself);
        if (static_cast<int>(way.size()) + subtree_height(id) > kMaxDepth)
            throw Error(Problem::TooDeep);
    }
    if (before == id) return;
    std::vector<Id> list;
    for (const Node &c : children(to)) list.push_back(c.id);
    const std::vector<Id> old = list;
    std::erase(list, id);
    list.insert(before == kRoot ? list.end() : std::ranges::find(list, before), id);
    if (list == old) return;
    Transaction t(db_.get());
    for (std::size_t i = 0; i < list.size(); ++i)
        if (list[i] == id) Stmt(db_.get(), "UPDATE node SET parent=?, ord=? WHERE id=?").parent(to).bind(static_cast<std::int64_t>(i + 1)).bind(id).run();
        else Stmt(db_.get(), "UPDATE node SET ord=? WHERE id=?").bind(static_cast<std::int64_t>(i + 1)).bind(list[i]).run();
    t.commit();
}

void Vault::shift(Id id, int delta) {
    check_writable();
    auto list = children(get(id).parent);
    auto at = std::find_if(list.begin(), list.end(), [&](const Node &n) { return n.id == id; }) - list.begin();
    // children() goes through an index. A damaged one may not know this node.
    if (at == static_cast<std::ptrdiff_t>(list.size())) throw Error(Problem::DamagedTree);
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

// secure_delete already zeroes freed bytes; this also gives the space back. It
// needs room for a second copy. Without that the file only stays as large as it
// was: what the user asked for is done, and must not be reported as failed.
void Vault::compact() noexcept { sqlite3_exec(db_.get(), "VACUUM", nullptr, nullptr, nullptr); }

// ---- history ----

std::vector<Version> Vault::history(Id id) const {
    Stmt s(db_.get(), "SELECT id,kind,sz,written,replaced FROM history WHERE node=? ORDER BY id DESC");
    s.bind(id);
    std::vector<Version> out;
    while (s.step()) {
        auto k = kind_from(s.bytes(1));
        out.push_back({s.integer(0), k.value_or(Kind::File), s.integer(2), s.integer(3), s.integer(4), k.has_value()});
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
    Stmt s(db_.get(), "SELECT node,kind FROM history WHERE id=?");
    if (!s.bind(v).step()) throw Error(Problem::NoSuchVersion);
    const Id id = s.integer(0);
    // An unknown type in node would prevent the whole vault from reopening.
    if (!kind_from(s.bytes(1))) throw Error(Problem::UnknownKind, get(id).name);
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
    if (!s.bind(icon).step()) return {};
    const std::string png = s.bytes(0);
    return drawable(png) ? png : std::string();
}

} // namespace npw
