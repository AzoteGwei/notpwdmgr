// SPDX-License-Identifier: BSD-3-Clause
#include "icon_pack.hpp"
#include "icon_name.hpp"
#include "svg_check.hpp"

#include <algorithm>
#include <limits>
#include <memory>
#include <sqlite3.h>
#include <tuple>
#include <utility>
#define ZLIB_CONST      // zlib does not write to its input, and then says so
#include <zlib.h>

namespace npw {
namespace {

using std::string_view;

constexpr std::size_t kMaxPath = 512;
constexpr std::size_t kMaxLabel = 200;            // name, issuer and category
constexpr std::size_t kMaxIssuers = 64;
constexpr std::size_t kMaxGap = 16;               // the optional parts of what may follow a file's data
constexpr std::size_t kRatioFree = 64u << 10;     // smaller files are harmless at any ratio

// Little-endian numbers with a bounds check in one place.
class Bytes {
public:
    explicit Bytes(string_view s) : s_(s) {}
    std::uint32_t u16(std::size_t at) const { return byte(at) | byte(at + 1) << 8; }
    std::uint32_t u32(std::size_t at) const { return u16(at) | u16(at + 2) << 16; }
    string_view part(std::size_t at, std::size_t n) const {
        if (at > s_.size() || n > s_.size() - at) throw PackError(PackProblem::NotZip);
        return s_.substr(at, n);
    }

private:
    std::uint32_t byte(std::size_t at) const {
        if (at >= s_.size()) throw PackError(PackProblem::NotZip);
        return static_cast<unsigned char>(s_[at]);
    }
    string_view s_;
};

constexpr std::uint32_t kLocal = 0x04034b50, kCentral = 0x02014b50, kLocator64 = 0x07064b50;
constexpr std::size_t kLocalSize = 30, kCentralSize = 46, kEndSize = 22, kLocator64Size = 20;
constexpr std::uint32_t kAll16 = 0xffff, kAll32 = 0xffffffff;
constexpr std::uint32_t kStored = 0, kDeflated = 8;
constexpr std::uint32_t kEncrypted = 1u | 1u << 6 | 1u << 13, kDescriptor = 1u << 3;
constexpr std::uint32_t kKnownFlags = 1u << 1 | 1u << 2 | kDescriptor | 1u << 11;     // deflate level, descriptor, UTF-8

// The record at the very end. A comment could hold a second one; the last one
// counts, and read_directory() refuses it when the files do not fill the zip.
std::size_t find_end(string_view zip) {
    if (zip.size() < kEndSize) throw PackError(PackProblem::NotZip);
    const std::size_t from = zip.size() - std::min(zip.size(), kEndSize + kAll16);
    const std::size_t at = zip.rfind("PK\5\6");
    if (at == zip.npos || at < from || at + kEndSize > zip.size()) throw PackError(PackProblem::NotZip);
    if (at + kEndSize + Bytes(zip).u16(at + 20) != zip.size()) throw PackError(PackProblem::NotZip);
    return at;
}

void check_extra(string_view extra) {
    const Bytes b(extra);
    for (std::size_t at = 0; at < extra.size();) {
        if (extra.size() - at < 4) throw PackError(PackProblem::Damaged);
        if (b.u16(at) == 1) throw PackError(PackProblem::Zip64);
        at += 4 + b.u16(at + 2);
        if (at > extra.size()) throw PackError(PackProblem::Damaged);
    }
}

void check_name(string_view name) {
    const auto bad = [] { throw PackError(PackProblem::BadName); };
    if (name.empty() || name.size() > kMaxPath || name.front() == '/' || !clean_utf8(name, false)) bad();
    if (name.find('\\') != name.npos || name.substr(1, 1) == ":") bad();       // "C:"
    if (name.back() == '/') name.remove_suffix(1);
    while (true) {
        const std::size_t slash = name.find('/');
        const string_view part = name.substr(0, slash);
        if (part.empty() || part == "." || part == "..") bad();
        if (slash == name.npos) return;
        name.remove_prefix(slash + 1);
    }
}

// ---- pack.json ----

// SQLite's JSON functions on a database in memory: strict, limited in depth,
// and linked already.
class Json {
public:
    Json() {
        sqlite3 *db = nullptr;
        const int rc = sqlite3_open_v2(":memory:", &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_PRIVATECACHE, nullptr);
        db_.reset(db);
        if (rc != SQLITE_OK) throw PackError(PackProblem::BadPackJson);
    }
    sqlite3 *get() const { return db_.get(); }

private:
    struct Close { void operator()(sqlite3 *db) const { sqlite3_close(db); } };
    std::unique_ptr<sqlite3, Close> db_;
};

class Query {
public:
    Query(const Json &json, const char *sql) {
        sqlite3_stmt *s = nullptr;
        if (sqlite3_prepare_v2(json.get(), sql, -1, &s, nullptr) != SQLITE_OK) throw PackError(PackProblem::BadPackJson);
        s_.reset(s);
    }
    // The text must stay alive until the next call of start().
    void start(string_view text) {
        sqlite3_reset(s_.get());
        if (sqlite3_bind_text64(s_.get(), 1, text.data(), text.size(), SQLITE_STATIC, SQLITE_UTF8) != SQLITE_OK) throw PackError(PackProblem::BadPackJson);
    }
    bool step() {
        const int rc = sqlite3_step(s_.get());
        if (rc != SQLITE_ROW && rc != SQLITE_DONE) throw PackError(PackProblem::BadPackJson);
        return rc == SQLITE_ROW;
    }
    int integer(int column) const { return sqlite3_column_int(s_.get(), column); }
    std::string text(int column) const {
        if (sqlite3_column_type(s_.get(), column) != SQLITE_TEXT) return {};
        const auto *p = reinterpret_cast<const char *>(sqlite3_column_text(s_.get(), column));
        return p ? std::string(p, static_cast<std::size_t>(sqlite3_column_bytes(s_.get(), column))) : std::string();
    }

private:
    struct Finalize { void operator()(sqlite3_stmt *s) const { sqlite3_finalize(s); } };
    std::unique_ptr<sqlite3_stmt, Finalize> s_;
};

bool good_label(const std::string &s) { return !s.empty() && s.size() <= kMaxLabel && clean_utf8(s, false); }

} // namespace

const char *describe(PackProblem p) {
    switch (p) {
    case PackProblem::TooLarge: return "the icon pack or a file in it is too large";
    case PackProblem::TooManyEntries: return "the icon pack has too many files";
    case PackProblem::NotZip: return "not a zip file, or an incomplete one";
    case PackProblem::Zip64: return "zip64 is not supported";
    case PackProblem::Encrypted: return "the zip file is encrypted";
    case PackProblem::Unsupported: return "a kind of zip file that icon packs do not use";
    case PackProblem::BadName: return "a file in the zip has an unsafe name";
    case PackProblem::DuplicateName: return "two files in the zip have the same name";
    case PackProblem::Overlap: return "files in the zip overlap";
    case PackProblem::Damaged: return "the zip file is damaged";
    case PackProblem::SuspiciousRatio: return "a file in the zip unpacks to far more than its size";
    case PackProblem::NoPackJson: return "no pack.json: this is not an icon pack";
    case PackProblem::BadPackJson: return "pack.json cannot be read";
    case PackProblem::NoIcons: return "the icon pack has no usable icons";
    case PackProblem::BadSvg: return "this icon cannot be used";
    }
    return "unknown";
}

IconPack IconPack::open(std::string zip) {
    if (zip.size() > kMaxPack) throw PackError(PackProblem::TooLarge);
    IconPack p;
    p.zip_ = std::move(zip);
    p.read_directory();
    const auto json = std::ranges::lower_bound(p.files_, "pack.json", {}, &std::pair<std::string, File>::first);
    if (json == p.files_.end() || json->first != "pack.json") throw PackError(PackProblem::NoPackJson);
    if (json->second.size > kMaxPackJson) throw PackError(PackProblem::TooLarge);
    p.read_json(p.unpack(json->second));
    return p;
}

void IconPack::read_directory() {
    const string_view zip = zip_;
    const Bytes b(zip);
    const std::size_t end = find_end(zip);
    if (end >= kLocator64Size && b.u32(end - kLocator64Size) == kLocator64) throw PackError(PackProblem::Zip64);
    const std::size_t count = b.u16(end + 10), size = b.u32(end + 12), start = b.u32(end + 16);
    if (count == kAll16 || size == kAll32 || start == kAll32) throw PackError(PackProblem::Zip64);
    if (b.u16(end + 4) != 0 || b.u16(end + 6) != 0 || b.u16(end + 8) != count) throw PackError(PackProblem::Unsupported);
    if (count > kMaxPackEntries) throw PackError(PackProblem::TooManyEntries);
    // The directory ends where the last record begins; anything else means
    // bytes in front of the zip, and offsets that programs correct differently.
    if (start > end || size != end - start) throw PackError(PackProblem::NotZip);

    std::vector<std::pair<std::size_t, std::size_t>> used;       // from, to
    used.reserve(count);
    files_.reserve(count);
    std::uint64_t total = 0;
    std::size_t at = start;
    for (std::size_t i = 0; i < count; ++i) {
        if (end - at < kCentralSize || b.u32(at) != kCentral) throw PackError(PackProblem::Damaged);
        const std::uint32_t flags = b.u16(at + 8), method = b.u16(at + 10);
        File f;
        f.crc = b.u32(at + 16);
        f.packed = b.u32(at + 20);
        f.size = b.u32(at + 24);
        const std::size_t name_size = b.u16(at + 28), extra_size = b.u16(at + 30), comment_size = b.u16(at + 32);
        const std::uint32_t system = b.u16(at + 4) >> 8, mode = b.u32(at + 38) >> 16;
        const std::size_t local = b.u32(at + 42);
        const std::size_t whole = kCentralSize + name_size + extra_size + comment_size;
        if (whole > end - at) throw PackError(PackProblem::Damaged);
        const string_view name = b.part(at + kCentralSize, name_size);
        check_extra(b.part(at + kCentralSize + name_size, extra_size));
        if (flags & kEncrypted) throw PackError(PackProblem::Encrypted);
        if (f.packed == kAll32 || f.size == kAll32 || local == kAll32 || b.u16(at + 34) == kAll16) throw PackError(PackProblem::Zip64);
        if ((flags & ~kKnownFlags) || (method != kStored && method != kDeflated) || b.u16(at + 34) != 0) throw PackError(PackProblem::Unsupported);
        if (system == 3 && (mode & 0170000) == 0120000) throw PackError(PackProblem::Unsupported);      // a symbolic link
        check_name(name);
        f.deflated = method == kDeflated;
        if (!f.deflated && f.packed != f.size) throw PackError(PackProblem::Damaged);
        if (name.back() == '/' && f.size != 0) throw PackError(PackProblem::Damaged);
        if (f.size > kRatioFree && f.size / kMaxPackRatio >= f.packed) throw PackError(PackProblem::SuspiciousRatio);
        total += f.size;
        if (total > kMaxUnpacked) throw PackError(PackProblem::TooLarge);
        at += whole;

        // The header in front of the data has to tell the same story.
        if (local > start || start - local < kLocalSize || b.u32(local) != kLocal) throw PackError(PackProblem::Damaged);
        const std::size_t local_name = b.u16(local + 26), local_extra = b.u16(local + 28);
        f.data = local + kLocalSize + local_name + local_extra;
        if (f.data > start || f.packed > start - f.data) throw PackError(PackProblem::Damaged);
        if (b.u16(local + 6) != flags || b.u16(local + 8) != method || b.part(local + kLocalSize, local_name) != name) throw PackError(PackProblem::Damaged);
        check_extra(b.part(local + kLocalSize + local_name, local_extra));
        const bool later = flags & kDescriptor;        // sizes follow the data; the fields here may be zero
        const auto same = [&](std::size_t field, std::uint32_t value) {
            const std::uint32_t v = b.u32(local + field);
            return v == value || (later && v == 0);
        };
        if (!same(14, f.crc) || !same(18, f.packed) || !same(22, f.size)) throw PackError(PackProblem::Damaged);
        const std::size_t last = f.data + f.packed + (later ? 12 : 0);      // checksum and two sizes
        if (last > start) throw PackError(PackProblem::Damaged);
        used.emplace_back(local, last);
        files_.emplace_back(name, f);
    }
    if (at != end) throw PackError(PackProblem::Damaged);

    std::ranges::sort(used);
    std::size_t before = 0;
    for (const auto &[from, to] : used) {
        if (from < before) throw PackError(PackProblem::Overlap);
        // Bytes that belong to no file: another program may see another zip in here.
        if (from - before > (before == 0 ? 0 : kMaxGap)) throw PackError(PackProblem::Damaged);
        before = to;
    }
    if (start - before > kMaxGap) throw PackError(PackProblem::Damaged);
    std::ranges::sort(files_, {}, &std::pair<std::string, File>::first);
    if (std::ranges::adjacent_find(files_, {}, &std::pair<std::string, File>::first) != files_.end()) throw PackError(PackProblem::DuplicateName);
}

std::string IconPack::unpack(const File &f) const {
    const string_view packed = Bytes(zip_).part(f.data, f.packed);
    std::string out;
    if (f.deflated) {
        // One byte more than promised, to notice a stream that goes on.
        out.resize(std::size_t{f.size} + 1);
        z_stream z{};
        if (inflateInit2(&z, -MAX_WBITS) != Z_OK) throw PackError(PackProblem::Damaged);
        z.next_in = reinterpret_cast<const Bytef *>(packed.data());
        z.avail_in = static_cast<uInt>(packed.size());
        z.next_out = reinterpret_cast<Bytef *>(out.data());
        z.avail_out = static_cast<uInt>(out.size());
        const int rc = inflate(&z, Z_FINISH);
        const bool good = rc == Z_STREAM_END && z.avail_in == 0 && z.total_out == f.size;
        inflateEnd(&z);
        if (!good) throw PackError(PackProblem::Damaged);
        out.resize(f.size);
    } else {
        out = packed;
    }
    const uLong crc = crc32(0, reinterpret_cast<const Bytef *>(out.data()), static_cast<uInt>(out.size()));
    if (crc != f.crc) throw PackError(PackProblem::Damaged);
    return out;
}

void IconPack::read_json(const std::string &json) {
    // SQLite would stop at a zero byte and would let broken UTF-8 through.
    if (!clean_utf8(json, true)) throw PackError(PackProblem::BadPackJson);
    const Json db;
    Query valid(db, "SELECT json_valid(?1) AND json_type(?1)='object' AND ifnull(json_type(?1,'$.icons'),'')='array'");
    valid.start(json);
    if (!valid.step() || valid.integer(0) == 0) throw PackError(PackProblem::BadPackJson);
    Query title(db, "SELECT json_extract(?1,'$.name')");
    title.start(json);
    if (title.step()) name_ = title.text(0);
    if (!good_label(name_)) name_.clear();

    Query list(db, "SELECT value FROM json_each(?1,'$.icons')");
    Query fields(db, "SELECT json_extract(?1,'$.name'), json_extract(?1,'$.filename'), json_extract(?1,'$.category') WHERE json_type(?1)='object'");
    Query issuers(db, "SELECT value FROM json_each(?1,'$.issuer') WHERE type='text'");
    list.start(json);
    for (std::size_t n = 0; list.step(); ++n) {
        if (n == kMaxPackEntries) throw PackError(PackProblem::TooManyEntries);
        const std::string row = list.text(0);
        // A plain string or number in the list is not JSON text by itself.
        if (!row.starts_with('{')) { ++skipped_; continue; }
        fields.start(row);
        if (!fields.step()) { ++skipped_; continue; }
        PackIcon icon;
        icon.name = fields.text(0);
        icon.category = fields.text(2);
        const std::string path = fields.text(1);
        const auto file = std::ranges::lower_bound(files_, path, {}, &std::pair<std::string, File>::first);
        if (!good_label(icon.name) || !lower_ascii(path).ends_with(".svg") || file == files_.end() || file->first != path) {
            ++skipped_;
            continue;
        }
        if (!good_label(icon.category)) icon.category.clear();
        issuers.start(row);
        while (icon.issuers.size() < kMaxIssuers && issuers.step())
            if (std::string s = issuers.text(0); good_label(s)) icon.issuers.push_back(std::move(s));
        for (const std::string &s : icon.issuers) keys_.emplace_back(brand_key(s), icons_.size());
        keys_.emplace_back(brand_key(icon.name), icons_.size());
        icons_.push_back(std::move(icon));
        pictures_.push_back(file->second);
    }
    if (icons_.empty()) throw PackError(PackProblem::NoIcons);
    std::ranges::sort(keys_);
}

std::string IconPack::svg(std::size_t icon) const {
    const File &f = pictures_.at(icon);
    if (f.size > kMaxSvg) throw PackError(PackProblem::TooLarge);
    std::string out = unpack(f);
    if (check_svg(out) != SvgProblem::None) throw PackError(PackProblem::BadSvg);
    return out;
}

std::optional<std::size_t> IconPack::suggest(string_view name_or_issuer) const {
    // Variants of a logo share the issuer; the pack lists the main one first.
    const auto find = [this](const std::string &key) -> std::optional<std::size_t> {
        const auto it = std::ranges::lower_bound(keys_, std::pair(key, std::size_t{0}));
        if (key.empty() || it == keys_.end() || it->first != key) return std::nullopt;
        return it->second;
    };
    for (const BrandGuess &g : brand_guesses(name_or_issuer)) {
        // "1040.com" may itself be the issuer.
        if (!g.domain.empty())
            if (const auto i = find(brand_key(g.domain))) return i;
        if (!g.domain.empty() && (!g.common_domain || g.key.size() < 4)) continue;
        const auto i = find(g.key);
        // One or two characters mean anything, unless they are spelled the same.
        if (i && (g.key.size() > 2 || icons_[*i].name == g.text || std::ranges::find(icons_[*i].issuers, g.text) != icons_[*i].issuers.end())) return i;
    }
    return std::nullopt;
}

std::vector<std::size_t> IconPack::search(string_view text, std::size_t limit) const {
    const std::string wanted = brand_key(text);
    std::vector<std::tuple<int, std::size_t, std::size_t>> found;       // how good, length, position
    for (const auto &[key, icon] : keys_) {
        const std::size_t at = key.find(wanted);
        if (at != key.npos) found.emplace_back(key == wanted ? 0 : at == 0 ? 1 : 2, wanted.empty() ? 0 : key.size(), icon);
    }
    std::ranges::sort(found);
    std::vector<std::size_t> out;
    std::vector<bool> seen(icons_.size());
    for (const auto &[how, length, icon] : found) {
        if (out.size() == limit) break;
        if (!seen[icon]) out.push_back(icon);
        seen[icon] = true;
    }
    return out;
}

} // namespace npw
