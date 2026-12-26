// SPDX-License-Identifier: BSD-3-Clause
// The allocation functions the program is linked with: they must behave like
// the C library's, and with NPW_ALLOCATOR_WIPES also wipe what others free.
#include "scan_memory.hpp"
#include <atomic>
#include <cerrno>
#include <cstring>
#include <dlfcn.h>
#include <malloc.h>
#include <memory>
#include <new>
#include <sys/wait.h>
#include <thread>

namespace {
int failed = 0, passed = 0;
#define CHECK(x) do { if (x) ++passed; else { ++failed; std::cerr << "FAIL " << __LINE__ << ": " #x "\n"; } } while (0)

bool aligned(const void *p, std::size_t to) { return reinterpret_cast<std::uintptr_t>(p) % to == 0; }
// The compiler must not see through these.
void *volatile sink;
void *hide(void *p) { sink = p; return sink; }
std::size_t volatile huge = SIZE_MAX / 2;

void basics() {
    for (const std::size_t n : {0, 1, 8, 24, 100, 1000, 5000, 70000, 3000000}) {
        void *p = malloc(n);
        CHECK(p && aligned(p, n < 16 ? 8 : 16) && malloc_usable_size(p) >= n);
        std::memset(p, 0xa5, malloc_usable_size(p));       // all of it is ours
        free(p);
        auto *z = static_cast<unsigned char *>(calloc(n + 1, 3));
        bool zero = true;
        for (std::size_t i = 0; i < 3 * (n + 1); ++i) zero = zero && !z[i];
        CHECK(zero);
        free(z);
    }
    free(nullptr);
    CHECK(malloc_usable_size(nullptr) == 0);
    errno = 0; CHECK(!hide(malloc(huge * 2)) && errno == ENOMEM);
    errno = 0; CHECK(!hide(calloc(huge, 4)) && errno == ENOMEM);
    void *kept = malloc(100);
    std::strcpy(static_cast<char *>(kept), "kept");
    errno = 0; CHECK(!hide(realloc(hide(kept), huge * 2)) && errno == ENOMEM);
    CHECK(!std::strcmp(static_cast<char *>(kept), "kept"));
    errno = 77; free(kept); CHECK(errno == 77);
    kept = malloc(5000000); errno = 77; free(kept); CHECK(errno == 77);
}

void sizes_change() {
    auto *p = static_cast<unsigned char *>(realloc(nullptr, 1));
    p[0] = 1;
    std::size_t have = 1;
    bool same = true;
    for (const std::size_t want : {2, 30, 31, 200, 150, 149, 4000, 100000, 90000, 2000000, 5, 6, 4096}) {
        p = static_cast<unsigned char *>(realloc(p, want));
        for (std::size_t i = 0; i < std::min(have, want); ++i) same = same && p[i] == static_cast<unsigned char>(i * 7 + 1);
        for (std::size_t i = 0; i < want; ++i) p[i] = static_cast<unsigned char>(i * 7 + 1);
        have = want;
    }
    CHECK(same);
    free(p);
}

void alignments() {
    for (std::size_t a = 16; a <= 1u << 16; a *= 2) {
        void *p = nullptr;
        CHECK(posix_memalign(&p, a, 100) == 0 && aligned(p, a));
        std::memset(p, 1, malloc_usable_size(p));
        p = realloc(p, 10000);                             // may lose the alignment, not the data
        CHECK(static_cast<char *>(p)[99] == 1);
        free(p);
        p = aligned_alloc(a, a * 2); CHECK(aligned(p, a)); free(p);
        p = memalign(a, 33); CHECK(aligned(p, a)); free(p);
        const std::align_val_t al{a};
        p = ::operator new(777, al); CHECK(aligned(p, a)); ::operator delete(p, al);
    }
    void *p = &p;
    CHECK(posix_memalign(&p, 3, 100) == EINVAL && p == &p);
    p = valloc(10); CHECK(aligned(p, 4096)); free(p);
    p = pvalloc(10); CHECK(aligned(p, 4096) && malloc_usable_size(p) >= 4096); free(p);
}

// Blocks freed by another thread than the one that made them, and fork() while
// other threads allocate: the child may use malloc.
void threads() {
    std::vector<std::thread> all;
    std::atomic<bool> stop = false;
    for (int t = 0; t < 4; ++t)
        all.emplace_back([&stop] {
            while (!stop) {
                std::vector<std::unique_ptr<std::string>> v;
                for (std::size_t i = 0; i < 500; ++i) v.push_back(std::make_unique<std::string>(i * 13 % 5000, 'x'));
                std::thread([w = std::move(v)]() mutable { w.clear(); }).join();
            }
        });
    int good = 0;
    for (int i = 0; i < 50; ++i) {
        const pid_t child = fork();
        if (!child) {
            for (std::size_t k = 0; k < 1000; ++k) { sink = malloc(k * 7); free(sink); }
            _exit(0);
        }
        int status = 1;
        waitpid(child, &status, 0);
        good += status == 0;
    }
    stop = true;
    for (auto &t : all) t.join();
    CHECK(good == 50);
}

#ifdef NPW_ALLOCATOR_WIPES
// Copies made and freed by functions inside libc.so and libstdc++.so.
void others_are_wiped() {
    Dl_info in{};
    CHECK(dladdr(dlsym(RTLD_DEFAULT, "malloc"), &in) && !std::strstr(in.dli_fname, "libc.so"));
    std::vector<Needle> needles;
    for (std::size_t n : {40, 300, 5000, 200000}) {
        npw::Secret s = fresh_text(n);
        needles.emplace_back(s.view().substr(n - 17));
        s.data()[n - 1] = '\0';
        free(strdup(s.data()));
        { const std::string copy(s.data()); sink = const_cast<char *>(copy.data()); }
        char *grown = strdup(s.data());
        for (int i = 0; i < 6; ++i) grown = static_cast<char *>(realloc(grown, n << i));
        grown = static_cast<char *>(realloc(grown, 9));
        free(grown);
#ifdef NPW_REALLOC_WIPES
        // hardened_malloc wipes a block when it is freed, not what realloc cuts off.
        char *cut = strdup(s.data());
        cut = static_cast<char *>(realloc(cut, n * 3 / 4));
        sink = cut;                                         // still allocated while scanning
#endif
        s.data()[n - 1] = 'A';
    }
    const auto left = scan_own_memory(needles);
    for (long n : left) CHECK(n == 0);
}
#endif
} // namespace

int main() {
    basics();
    sizes_change();
    alignments();
    threads();
#ifdef NPW_ALLOCATOR_WIPES
    others_are_wiped();
#endif
    std::cout << passed << " passed, " << failed << " failed\n";
    return failed != 0;
}
