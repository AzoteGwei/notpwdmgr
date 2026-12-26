// SPDX-License-Identifier: BSD-3-Clause
#include "wiped_memory.hpp"
#include "secret.hpp"

#include <array>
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

// Written out in assembly because GCC's zero_call_used_regs skips 16 to 31.
#ifdef __x86_64__
[[gnu::noinline, gnu::target("avx512f")]] void clear_upper_registers() noexcept {
    asm volatile(".irp n,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31\n\t"
                 "vpxord %%zmm\\n, %%zmm\\n, %%zmm\\n\n\t.endr" ::: "xmm16", "xmm17", "xmm18", "xmm19", "xmm20", "xmm21",
                 "xmm22", "xmm23", "xmm24", "xmm25", "xmm26", "xmm27", "xmm28", "xmm29", "xmm30", "xmm31");
}
[[gnu::noinline, gnu::target("avx")]] void clear_lower_registers() noexcept {
    asm volatile("vzeroall" ::: "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10",
                 "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
}
#endif

[[gnu::noinline]] void overwrite_stack() noexcept {
    std::array<char, 1 << 16> below{};            // deeper than SQLite goes here
    secure_zero(below.data(), below.size());
}

} // namespace

TraceWipe::~TraceWipe() {
    overwrite_stack();
#ifdef __x86_64__
    if (__builtin_cpu_supports("avx512f")) clear_upper_registers();
    if (__builtin_cpu_supports("avx")) clear_lower_registers();
#endif
}

std::size_t wiped_size(const void *p) noexcept {
    std::size_t n = 0;
    if (p) std::memcpy(&n, static_cast<const char *>(p) - kHeader, sizeof n);
    return n;
}

void *wiped_alloc(std::size_t n) noexcept {
    if (n > SIZE_MAX - kHeader) return nullptr;
    auto *base = static_cast<char *>(std::malloc(n + kHeader));    // NOLINT(cppcoreguidelines-no-malloc): this is the allocator
    if (!base) return nullptr;
    note_size(base, n);
    return base + kHeader;
}

void wiped_free(void *p) noexcept {
    if (!p) return;
    secure_zero(p, wiped_size(p));
    std::free(base_of(p));      // NOLINT(cppcoreguidelines-no-malloc): this is the allocator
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
