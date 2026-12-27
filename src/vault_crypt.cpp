// SPDX-License-Identifier: BSD-3-Clause
// Encrypted vaults: SQLCipher 4 files with its default settings and nothing of
// our own, so that the sqlcipher command opens them. SQLCipher derives the key
// with PBKDF2, wipes the passphrase after that, and masks the key while idle.
#include "schema.hpp"
#include "sqlite.hpp"
#include "wiped_memory.hpp"

#include <array>
#include <cerrno>
#include <filesystem>
#include <system_error>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace npw {
namespace {

std::string reason(int error) { return std::generic_category().message(error); }

void check_passphrase(std::string_view p) {
    // SQLCipher takes an empty one for "not encrypted".
    if (p.empty() || p.size() > kMaxPassphrase) throw Error(Problem::BadPassphrase);
}

// A file that did not exist before. It goes away again unless keep() is called.
class NewFile {
public:
    explicit NewFile(const std::string &path)
        : path_(path), fd_(::open(path.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, S_IRUSR | S_IWUSR)) {
        if (fd_.open()) return;
        if (errno == EEXIST) throw Error(Problem::FileExists);
        throw Error(Problem::CannotCreate, {}, 0, reason(errno));
    }
    ~NewFile() { if (!kept_) ::unlink(path_.c_str()); }
    NewFile(const NewFile &) = delete;
    NewFile &operator=(const NewFile &) = delete;
    NewFile(NewFile &&) = delete;
    NewFile &operator=(NewFile &&) = delete;

    // Contents and name reach the disk: the user may delete the original next.
    void sync() {
        if (::fsync(fd_.get()) != 0) throw Error(Problem::Disk, {}, 0, reason(errno));
        const auto folder = std::filesystem::absolute(path_).parent_path();
        const Fd dir(::open(folder.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
        // Some file systems cannot do this for a folder, and say so with EINVAL.
        if (!dir.open() || (::fsync(dir.get()) != 0 && errno != EINVAL)) throw Error(Problem::Disk, {}, 0, reason(errno));
        fd_.reset();
    }
    void keep() { kept_ = true; }

private:
    std::string path_;
    Fd fd_;
    bool kept_ = false;
};

// The new file as a second database of the connection, under the name "copy".
class Attached {
public:
    Attached(sqlite3 *db, const std::string &path, std::string_view passphrase) : db_(db) {
        // Bound, so the passphrase is in no SQL text. An empty key means no
        // encryption; without KEY, SQLCipher would use the key of this vault.
        Stmt s(db_, "ATTACH ? AS copy KEY ?");
        s.bind(file_address(path)).blob(passphrase).run();
    }
    ~Attached() {
        if (!sqlite3_get_autocommit(db_)) insist("ROLLBACK");
        insist("DETACH copy");
    }
    Attached(const Attached &) = delete;
    Attached &operator=(const Attached &) = delete;
    Attached(Attached &&) = delete;
    Attached &operator=(Attached &&) = delete;

private:
    // stop_saving() may come once more while this cleans up after the first one.
    void insist(const char *sql) noexcept { while (sqlite3_exec(db_, sql, nullptr, nullptr, nullptr) == SQLITE_INTERRUPT) {} }
    sqlite3 *db_;
};

std::vector<std::int64_t> row_counts(sqlite3 *db) {
    std::vector<std::int64_t> out;
    for (const char *table : {"sqlite_schema", "node", "tag", "history", "icon"}) {
        Stmt s(db, std::string("SELECT count(*) FROM ") + table);
        s.step();
        out.push_back(s.integer(0));
    }
    return out;
}

} // namespace

std::unique_ptr<Vault> Vault::create(const std::string &path, std::string_view passphrase) {
    const TraceWipe after;
    check_passphrase(passphrase);
    std::unique_ptr<Vault> v(new Vault);
    v->open_db(path, true, passphrase);
    return v;
}

std::unique_ptr<Vault> Vault::open(const std::string &path, std::string_view passphrase) {
    const TraceWipe after;
    check_passphrase(passphrase);
    std::unique_ptr<Vault> v(new Vault);
    v->open_db(path, false, passphrase);
    return v;
}

void Vault::unlock(std::string_view passphrase) {
    // Not PRAGMA key: that would leave the passphrase in SQL text.
    if (sqlite3_key_v2(db_.get(), "main", passphrase.data(), static_cast<int>(passphrase.size())) != SQLITE_OK) fail_sql(db_.get());
    encrypted_ = true;
    // The key is derived and tried with the first page that is read.
    sqlite3_stmt *s = nullptr;
    const int tried = sqlite3_prepare_v2(db_.get(), "SELECT count(*) FROM sqlite_schema", -1, &s, nullptr);
    sqlite3_finalize(s);
    if (tried == SQLITE_NOTADB) throw Error(Problem::WrongPassphrase);
    if (tried != SQLITE_OK) fail_sql(db_.get());
}

bool Vault::passphrase_is(std::string_view passphrase) const {
    const TraceWipe after;
    check_passphrase(passphrase);
    if (!encrypted_) throw Error(Problem::NotEncrypted);
    // A second connection. SQLite knows that both are in one process, so closing
    // it does not drop the locks of the first.
    Vault probe;
    probe.connect(file_address(path_));
    try { probe.unlock(passphrase); }
    catch (const Error &e) {
        if (e.problem == Problem::WrongPassphrase) return false;
        throw;
    }
    return true;
}

void Vault::stop_saving() const noexcept {
    stop_saving_ = true;             // SQLite forgets it between two statements
    sqlite3_interrupt(db_.get());
}

void Vault::change_passphrase(std::string_view passphrase) {
    const TraceWipe after;
    check_writable();
    check_passphrase(passphrase);
    if (!encrypted_) throw Error(Problem::NotEncrypted);
    // One transaction over every page. Stopped halfway, the journal brings the
    // old state back, and the old passphrase stays the right one.
    // It returns the error, but does not store it in the connection for fail_sql().
    const int rc = sqlite3_rekey_v2(db_.get(), "main", passphrase.data(), static_cast<int>(passphrase.size()));
    if (rc != SQLITE_OK) throw Error(problem_of(rc), {}, 0, sqlite3_errstr(rc));
}

void Vault::save_encrypted_copy(const std::string &path, std::string_view passphrase) const {
    check_passphrase(passphrase);
    save_copy(path, passphrase);
}

void Vault::save_bare_copy(const std::string &path) const { save_copy(path, {}); }

void Vault::save_copy(const std::string &path, std::string_view passphrase) const {
    const TraceWipe after;
    NewFile file(path);
    stop_saving_ = false;
    const auto go_on = [this] { if (stop_saving_) throw Error(Problem::Database, {}, 0, sqlite3_errstr(SQLITE_INTERRUPT)); };
    {
        const Attached copy(db_.get(), path, passphrase);
        run_sql(db_.get(), "PRAGMA copy.synchronous=EXTRA; PRAGMA copy.secure_delete=ON; BEGIN");
        Stmt(db_.get(), "SELECT sqlcipher_export('copy')").run();
        // Not part of what SQLCipher copies.
        run_sql(db_.get(), ("PRAGMA copy.user_version=" + std::to_string(kSchemaVersion)).c_str());
        run_sql(db_.get(), ("PRAGMA copy.application_id=" + std::to_string(kAppId)).c_str());
        run_sql(db_.get(), "COMMIT");
    }
    go_on();
    file.sync();
    // Read back from the file with nothing but the passphrase, as next time.
    const auto copy = passphrase.empty() ? open(path) : open(path, passphrase);
    if (auto damage = copy->check()) throw Error(*damage);
    if (row_counts(copy->db_.get()) != row_counts(db_.get())) throw Error(Problem::DamagedFile);
    go_on();
    file.keep();
}

} // namespace npw
