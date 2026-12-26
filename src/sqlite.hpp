// SPDX-License-Identifier: BSD-3-Clause
// SQLite for the vault's own code: statements and transactions that clean up
// after themselves and throw npw::Error. Not for the window code.
#pragma once
#include "vault.hpp"

#include <sqlite3.h>

namespace npw {

// Which kind of trouble an extended result code means.
inline Problem problem_of(int rc) {
    if (rc == SQLITE_READONLY_ROLLBACK) return Problem::UnfinishedChanges;
    switch (rc & 0xff) {                           // the rest is SQLite's finer distinction
    case SQLITE_FULL: return Problem::DiskFull;
    case SQLITE_BUSY:
    case SQLITE_LOCKED: return Problem::Busy;
    case SQLITE_READONLY: return Problem::ReadOnly;
    case SQLITE_CORRUPT:
    case SQLITE_NOTADB: return Problem::DamagedFile;
    case SQLITE_IOERR: return Problem::Disk;
    default: return Problem::Database;
    }
}

// Says what went wrong last, with SQLite's own words as detail.
[[noreturn]] inline void fail_sql(sqlite3 *db) {
    throw Error(problem_of(sqlite3_extended_errcode(db)), {}, 0, sqlite3_errmsg(db));
}

inline void run_sql(sqlite3 *db, const char *sql) {
    if (sqlite3_exec(db, sql, nullptr, nullptr, nullptr) != SQLITE_OK) fail_sql(db);
}

// For SQLite's URI file names, which are on in every connection, also for ATTACH.
std::string file_address(const std::string &path);

class Stmt {
public:
    Stmt(sqlite3 *db, const std::string &sql) : db_(db) {
        sqlite3_stmt *s = nullptr;
        if (sqlite3_prepare_v2(db, sql.c_str(), -1, &s, nullptr) != SQLITE_OK) fail_sql(db);
        st_.reset(s);
    }

    Stmt &bind(std::int64_t v) { return ok(sqlite3_bind_int64(st_.get(), ++n_, v)); }
    Stmt &bind(const std::string &v) {
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-cstyle-cast,performance-no-int-to-ptr): how SQLITE_TRANSIENT is defined
        return ok(sqlite3_bind_text64(st_.get(), ++n_, v.data(), v.size(), SQLITE_TRANSIENT, SQLITE_UTF8));
    }
    // SQLite reads the caller's memory instead of copying it, so the bytes must
    // outlive this statement: declare their owner first.
    Stmt &blob(std::string_view v) {
        // A null pointer would store NULL, not an empty blob.
        return ok(sqlite3_bind_blob64(st_.get(), ++n_, v.empty() ? "" : v.data(), v.size(), SQLITE_STATIC));
    }
    Stmt &blob(std::string &&) = delete;
    Stmt &blob(Secret &&) = delete;
    Stmt &null() { return ok(sqlite3_bind_null(st_.get(), ++n_)); }
    Stmt &parent(Id id) { return id == kRoot ? null() : bind(id); }

    bool step() {
        const int rc = sqlite3_step(st_.get());
        if (rc != SQLITE_ROW && rc != SQLITE_DONE) fail_sql(db_);
        return rc == SQLITE_ROW;
    }
    void run() { while (step()) {} }

    std::int64_t integer(int c) const { return sqlite3_column_int64(st_.get(), c); }
    std::string bytes(int c) const { return std::string(view(c)); }
    // SQLite's own memory, valid until the next step.
    std::string_view view(int c) const {
        const auto *p = static_cast<const char *>(sqlite3_column_blob(st_.get(), c));
        return p ? std::string_view(p, static_cast<std::size_t>(sqlite3_column_bytes(st_.get(), c))) : std::string_view();
    }

private:
    struct Finalize { void operator()(sqlite3_stmt *s) const noexcept { sqlite3_finalize(s); } };

    Stmt &ok(int rc) { if (rc != SQLITE_OK) fail_sql(db_); return *this; }
    sqlite3 *db_;
    std::unique_ptr<sqlite3_stmt, Finalize> st_;
    int n_ = 0;
};

// Rolls back unless commit() was reached.
class Transaction {
public:
    explicit Transaction(sqlite3 *db) : db_(db) { run_sql(db_, "BEGIN IMMEDIATE"); }
    ~Transaction() { if (!done_) sqlite3_exec(db_, "ROLLBACK", nullptr, nullptr, nullptr); }
    Transaction(const Transaction &) = delete;
    Transaction &operator=(const Transaction &) = delete;
    Transaction(Transaction &&) = delete;
    Transaction &operator=(Transaction &&) = delete;
    void commit() { run_sql(db_, "COMMIT"); done_ = true; }

private:
    sqlite3 *db_;
    bool done_ = false;
};

} // namespace npw
