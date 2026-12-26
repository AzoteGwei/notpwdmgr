// SPDX-License-Identifier: BSD-3-Clause
#include "wiped_memory.hpp"
#include "secret.hpp"

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <sqlite3.h>
#include <stdexcept>

namespace npw {
namespace {

// The size sits in front of the block. The header is as big as the strictest
// alignment, so the caller's part keeps the alignment malloc gave.
constexpr std::size_t kHeader = alignof(std::max_align_t);
static_assert(kHeader >= sizeof(std::size_t));

char *base_of(void *p) noexcept { return static_cast<char *>(p) - kHeader; }
void note_size(void *base, std::size_t n) noexcept { std::memcpy(base, &n, sizeof n); }

} // namespace

std::size_t wiped_size(const void *p) noexcept {
    std::size_t n = 0;
    if (p) std::memcpy(&n, static_cast<const char *>(p) - kHeader, sizeof n);
    return n;
}

void *wiped_alloc(std::size_t n) noexcept {
    if (n > SIZE_MAX - kHeader) return nullptr;
    auto *base = static_cast<char *>(std::malloc(n + kHeader));
    if (!base) return nullptr;
    note_size(base, n);
    return base + kHeader;
}

void wiped_free(void *p) noexcept {
    if (!p) return;
    secure_zero(p, wiped_size(p));
    std::free(base_of(p));
}

// Never the C library's realloc: it would free the old place with the data in it.
void *wiped_realloc(void *p, std::size_t n) noexcept {
    if (!p) return wiped_alloc(n);
    const std::size_t old = wiped_size(p);
    if (n <= old && n >= old / 2) {
        secure_zero(static_cast<char *>(p) + n, old - n);
        note_size(base_of(p), n);
        return p;
    }
    void *q = wiped_alloc(n);
    if (!q) return nullptr;
    std::memcpy(q, p, n < old ? n : old);
    wiped_free(p);
    return q;
}

void sqlite_uses_wiped_memory() {
    static const bool done = [] {
        static const sqlite3_mem_methods methods = {
            [](int n) { return wiped_alloc(static_cast<std::size_t>(n)); },
            wiped_free,
            [](void *p, int n) { return wiped_realloc(p, static_cast<std::size_t>(n)); },
            [](void *p) { return static_cast<int>(wiped_size(p)); },
            [](int n) { return (n + 7) & ~7; },      // SQLite asks for multiples of 8
            [](void *) { return SQLITE_OK; },
            [](void *) {},
            nullptr,
        };
        return sqlite3_config(SQLITE_CONFIG_MALLOC, &methods) == SQLITE_OK;
    }();
    if (!done) throw std::logic_error("SQLite was started before its allocator was set");
}

} // namespace npw
