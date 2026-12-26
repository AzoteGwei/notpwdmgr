// SPDX-License-Identifier: BSD-3-Clause
// Heap memory for C libraries that handle plaintext: SQLite and zlib. They take
// allocation functions, so they can be made to wipe whatever the allocator is.
#pragma once
#include <cstddef>

namespace npw {

// Each block knows its size, so these can wipe all of it.
void *wiped_alloc(std::size_t) noexcept;                  // null when out of memory
void *wiped_realloc(void *, std::size_t) noexcept;
void wiped_free(void *) noexcept;
std::size_t wiped_size(const void *) noexcept;

// Page cache, bound values, statement registers and sorters all hold content.
// Call it before anything else touches SQLite; later calls do nothing. Throws
// when SQLite is already running with another allocator.
void sqlite_uses_wiped_memory();

} // namespace npw
