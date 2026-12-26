// SPDX-License-Identifier: BSD-3-Clause
// The C allocation functions for the whole process, on top of mimalloc. Every
// block is wiped before it goes back.
//
// This is a second layer, for copies that are not ours: GTK, Pango, GLib and
// wxWidgets free buffers that held what is on the screen, and nobody can wipe
// those by hand. Our own code must not rely on it. It holds secrets in
// npw::Secret and stays correct with -Dallocator=system; tests/test_wipe.cpp
// checks that.
//
// The executable defines these symbols, so the dynamic linker binds the calls
// from every shared library, libc included, to them. operator new and delete of
// libstdc++ call malloc, aligned_alloc and free, so they need no version here.
// Nothing in this file has a constructor or a lock: the first call comes long
// before main(). fork() is handled by mimalloc.
#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <malloc.h>
#include <mimalloc.h>
#include <stdlib.h>   // the prototypes with glibc's exception specifications
#include <string.h>

namespace {

// Usable size, not requested size: a caller may have used the rest too.
void wipe_and_free(void *p) noexcept {
    if (!p) return;
    const int saved = errno;            // free() must not change errno
    ::explicit_bzero(p, mi_usable_size(p));
    mi_free(p);
    errno = saved;
}

} // namespace

extern "C" {

void *malloc(std::size_t n) noexcept { return mi_malloc(n); }
void *calloc(std::size_t count, std::size_t n) noexcept { return mi_calloc(count, n); }
void free(void *p) noexcept { wipe_and_free(p); }

// Not mi_realloc: it frees the old block itself when the data moves.
// realloc(p, 0) returns an empty block, not a null pointer, because callers
// tend to read null as "failed, the old block is still mine".
void *realloc(void *p, std::size_t n) noexcept {
    if (!p) return mi_malloc(n);
    const std::size_t old = mi_usable_size(p);
    if (n <= old && n >= old / 2) {
        ::explicit_bzero(static_cast<char *>(p) + n, old - n);
        return p;
    }
    void *q = mi_malloc(n);
    if (!q) return nullptr;             // the old block stays valid
    std::memcpy(q, p, std::min(old, n));
    wipe_and_free(p);
    return q;
}

int posix_memalign(void **out, std::size_t alignment, std::size_t n) noexcept { return mi_posix_memalign(out, alignment, n); }
void *aligned_alloc(std::size_t alignment, std::size_t n) noexcept { return mi_aligned_alloc(alignment, n); }
void *memalign(std::size_t alignment, std::size_t n) noexcept { return mi_memalign(alignment, n); }
void *valloc(std::size_t n) noexcept { return mi_valloc(n); }
void *pvalloc(std::size_t n) noexcept { return mi_pvalloc(n); }
std::size_t malloc_usable_size(void *p) noexcept { return mi_usable_size(p); }

// C23. A newer C library has its own, which would free into its own heap.
void free_sized(void *p, std::size_t) noexcept { wipe_and_free(p); }
void free_aligned_sized(void *p, std::size_t, std::size_t) noexcept { wipe_and_free(p); }

} // extern "C"
