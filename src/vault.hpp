// SPDX-License-Identifier: BSD-3-Clause
// The vault: one SQLite file holding one tree. No GUI code in here.
#pragma once
#include "fd.hpp"
#include "secret.hpp"
#include <atomic>
#include <cstdint>
#include <exception>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

struct sqlite3;

namespace npw {

using Id = std::int64_t;
constexpr Id kRoot = 0;              // parent of top-level nodes; not a row
constexpr int kMaxDepth = 16;
constexpr std::size_t kMaxNameBytes = 200;
constexpr std::size_t kMaxPassphrase = 4096;      // bytes
constexpr std::size_t kMaxContent = 500u << 20;

enum class Kind : std::uint8_t {
    None, Password, Memo, File,
    Age,                // one age identity as age-keygen writes it: the private key, the public one in a comment
    Recipient,          // somebody's public key as text: age, SSH or OpenPGP
    Otp,                // an otpauth:// address
    Pgp,                // an armored OpenPGP private key, and below it its revocation certificate
    Ssh,                // one OpenSSH private key as text, with or without a passphrase
};
const char *kind_code(Kind);         // as stored
std::optional<Kind> kind_from(const std::string &);

// What went wrong. The words for the user belong to the window code, see messages.cpp.
enum class Problem : std::uint8_t {
    // what the user typed or asked for
    NameEmpty,
    NameTooLong,
    NameLineBreak,
    BadDay,
    ContentTooBig,
    TooDeep,            // below kMaxDepth
    IntoItself,         // a node cannot move below itself
    NoSuchNode,
    NoSuchVersion,
    // the file
    FileExists,
    CannotCreate,       // detail
    CannotOpen,         // detail
    NotVault,           // neither SQLite nor something that could be encrypted
    NeedsPassphrase,    // an encrypted vault, or some other file: only a passphrase can tell
    WrongPassphrase,    // or not a vault, or its first page is damaged: all look the same
    BadPassphrase,      // empty, or longer than kMaxPassphrase
    NotEncrypted,       // a passphrase was given for a bare vault
    OtherDatabase,      // SQLite, but not ours
    OtherVersion,       // number: the version of its format
    OtherSchema,        // damaged, or changed by another program so that it could mislead ours
    UnfinishedChanges,  // read-only, with changes in a journal beside it that only a writer can apply
    AlreadyOpen,        // in another window
    FileGone,           // while it was open
    ReadOnly,
    // damage
    UnknownKind,        // name. Or made by a newer version
    DamagedContent,     // name, when it is known
    DamagedOldVersion,  // name of the node in whose history it is
    DamagedTree,        // nodes below themselves or below nothing, two nodes in one place
    DamagedFile,        // detail
    // the machine
    DiskFull,           // detail, and also for the next ones
    Disk,
    Busy,               // another program holds the file
    Database,           // anything else from SQLite
    NoRandom,
    NoMemory,
};

struct Error : std::exception {
    explicit Error(Problem p, std::string node = {}, std::int64_t n = 0, std::string d = {})
        : problem(p), name(std::move(node)), number(n), detail(std::move(d)) {}
    const char *what() const noexcept override { return "npw::Error"; }
    Problem problem;
    std::string name;                // the node it is about
    std::int64_t number;
    std::string detail;              // from the system or SQLite, in their language
};

struct Node {
    Id id = 0;
    Id parent = kRoot;
    std::string name;
    Kind kind = Kind::None;
    std::int64_t size = 0;           // content bytes before compression
    std::string descr;
    std::string icon;                // "" = by type, "e:<emoji>", "i:<icon id>"
    std::string expires;             // "" or YYYY-MM-DD
    std::int64_t created = 0, modified = 0, written = 0;
    std::string uuid;                // hex
    int children = 0;
};

struct Fields {                      // what the edit window changes in one go
    std::string name, descr, icon, expires;
    std::vector<std::string> tags;
};

struct Version {
    Id id = 0;
    Kind kind = Kind::None;
    std::int64_t size = 0, written = 0, replaced = 0;
    bool known_kind = true;   // Unknown types can still be saved as files.
};

class Vault {
public:
    static std::unique_ptr<Vault> create(const std::string &path);
    static std::unique_ptr<Vault> open(const std::string &path);
    // Encrypted vaults. Both take about as long as SQLCipher needs for the key,
    // a noticeable part of a second. Locking one means destroying the object.
    static std::unique_ptr<Vault> create(const std::string &path, std::string_view passphrase);
    static std::unique_ptr<Vault> open(const std::string &path, std::string_view passphrase);
    ~Vault() = default;
    Vault(const Vault &) = delete;
    Vault &operator=(const Vault &) = delete;
    Vault(Vault &&) = delete;
    Vault &operator=(Vault &&) = delete;

    const std::string &path() const { return path_; }
    bool read_only() const { return read_only_; }
    // False when the open file is no longer at path(): moved, deleted, replaced,
    // or on a volume that went away. Reading may still work. Writing throws.
    bool in_place() const;
    void check_in_place() const { if (!in_place()) throw Error(Problem::FileGone); }
    bool encrypted() const { return encrypted_; }
    void change_passphrase(std::string_view);
    // Whether that is the passphrase of this vault. As slow as opening it.
    bool passphrase_is(std::string_view) const;
    // Writes everything into a new file, reads it back and checks it. This vault
    // stays as it is; what becomes of its file is the user's decision.
    void save_encrypted_copy(const std::string &path, std::string_view passphrase) const;
    void save_bare_copy(const std::string &path) const;
    // From another thread: a running save_..._copy fails and leaves no file, at
    // the latest when it has checked the copy. Does nothing when none is running
    // yet, so a caller repeats it until that ends.
    void stop_saving() const noexcept;
    std::optional<Error> check() const;        // the first damage found; nothing when the file is sound

    Node get(Id) const;
    bool exists(Id) const;
    std::vector<Node> children(Id parent) const;
    std::vector<Node> all() const;              // siblings in order
    std::vector<Node> path_to(Id) const;      // top level first, node last
    int depth(Id) const;                       // top level = 1, root = 0
    int subtree_height(Id) const;              // leaf = 1
    std::int64_t subtree_count(Id) const;      // includes the node
    std::int64_t count() const;

    Id add(Id parent, const Fields &, Kind = Kind::None, std::string_view content = {});
    void update(Id, const Fields &);
    // With `expires` the date changes in the same step, so that a key and the
    // date in the tree cannot disagree.
    void set_content(Id, Kind, std::string_view content, const std::optional<std::string> &expires = {});
    void set_expires(Id, const std::string &day);
    // Without a version in the history, for content that counts: the kind stays,
    // and the old text must be worthless. See take_next_code().
    void replace_content(Id, std::string_view content);
    Secret content(Id) const;
    // Compare the stored bytes and Node::size before replacing damaged data.
    // Never interpret these bytes as the uncompressed content.
    Secret stored_content(Id) const;
    void move(Id, Id new_parent);
    void place(Id, Id parent, Id before);     // moves it there; kRoot: to the end
    void shift(Id, int delta);                 // reorder among siblings
    void remove(Id);

    std::vector<std::string> tags(Id) const;
    std::vector<std::string> all_tags() const;
    std::vector<Node> search(const std::string &text) const;
    std::vector<Node> with_tag(const std::string &tag) const;
    std::vector<Node> expiring_by(const std::string &day) const;

    std::vector<Version> history(Id) const;
    Secret version_content(Id version) const;
    void restore(Id version);
    void purge_version(Id version);

    // Display settings travel with the vault: Tails forgets everything else.
    std::string setting(const std::string &name) const;      // empty when not set
    void set_setting(const std::string &name, const std::string &value);

    std::string add_icon(const std::string &png);   // returns "i:<id>"
    std::string icon_png(const std::string &icon) const;

private:
    Vault() = default;
    void open_db(const std::string &path, bool create, std::string_view passphrase = {});   // empty: a bare vault
    void connect(const std::string &address);
    void unlock(std::string_view passphrase);
    void save_copy(const std::string &path, std::string_view passphrase) const;
    void check_writable() const;
    void keep_old_content(Id);
    void write_content(Id, Kind, std::string_view content, bool keep_old,
                       const std::optional<std::string> &expires);
    void drop_unused_icons();
    void compact() noexcept;
    void set_tags(Id, const std::vector<std::string> &);
    std::vector<Node> query(const std::string &where_order, const std::vector<std::string> &args) const;

    struct Close { void operator()(sqlite3 *) const noexcept; };
    // The order matters. SQLite uses fcntl locks, and closing any descriptor of
    // the file drops them. So lock_ has to outlive the connection: members are
    // destroyed from the last to the first.
    Fd lock_;
    std::unique_ptr<sqlite3, Close> db_;
    std::string path_;
    bool read_only_ = false;
    bool encrypted_ = false;
    mutable std::atomic<bool> stop_saving_ = false;
};

// "2026-12-26" is valid, "2026-02-30" is not. Empty is valid and means none.
bool valid_day(const std::string &);
std::vector<std::string> split_tags(const std::string &);
Secret random_password(int length, bool symbols);

} // namespace npw
