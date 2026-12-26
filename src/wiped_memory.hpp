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

// Declare one first in a function that handles content through SQLite, zlib or
// another shared library. When it goes, it clears the stack below and the vector
// registers (x86-64). memcpy moves data through those registers and nobody else
// clears them; the first call of each function in a shared library saves them
// on the stack, so 32-byte pieces of content turn up there much later.
class TraceWipe {
public:
    TraceWipe() = default;
    ~TraceWipe();
    TraceWipe(const TraceWipe &) = delete;
    TraceWipe &operator=(const TraceWipe &) = delete;
    TraceWipe(TraceWipe &&) = delete;
    TraceWipe &operator=(TraceWipe &&) = delete;
};

} // namespace npw
