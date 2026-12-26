// SPDX-License-Identifier: BSD-3-Clause
// Counts how often some bytes occur in this process's own writable memory.
#pragma once
#include "../src/secret.hpp"
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <string>
#include <sys/mman.h>
#include <sys/random.h>
#include <unistd.h>
#include <vector>

// What to look for. Kept inverted, so that the needle never finds itself.
class Needle {
public:
    static constexpr std::size_t kLength = 16;
    // `width` 4 looks for the same text as UTF-32, the way wchar_t holds it.
    explicit Needle(std::string_view bytes, int width = 1) {
        if (bytes.size() < kLength) std::abort();
        for (std::size_t i = 0; i < kLength; ++i) {
            inverted_.push_back(static_cast<unsigned char>(~bytes[i]));
            for (int k = 1; k < width; ++k) inverted_.push_back(0xff);
        }
    }
    bool at(const unsigned char *p) const {
        for (std::size_t i = 0; i < inverted_.size(); ++i)
            if (static_cast<unsigned char>(~p[i]) != inverted_[i]) return false;
        return true;
    }
    std::size_t size() const { return inverted_.size(); }
    unsigned char first_inverted() const { return inverted_[0]; }
private:
    std::vector<unsigned char> inverted_;
};

// One count per needle. Copies that cross the edge of a mapping are missed.
inline std::vector<long> scan_own_memory(const std::vector<Needle> &needles) {
    constexpr std::size_t kWindow = 1 << 20, kOverlap = 256;
    static auto *const window = static_cast<unsigned char *>(
        mmap(nullptr, kWindow, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    const auto window_at = reinterpret_cast<std::uintptr_t>(window);
    struct Range { std::uintptr_t from, to; };
    std::vector<Range> ranges;
    {
        std::ifstream maps("/proc/self/maps");
        for (std::string line; std::getline(maps, line);) {
            unsigned long a = 0, b = 0;
            std::array<char, 5> mode{};
            if (std::sscanf(line.c_str(), "%lx-%lx %4s", &a, &b, mode.data()) != 3 || mode[0] != 'r' || mode[1] != 'w') continue;
#ifdef __SANITIZE_ADDRESS__
            if (b - a > 1ul << 36) continue;    // the sanitizer's shadow: terabytes, and never a copy of the data
#endif
            // The kernel may have merged the window with its neighbours.
            if (a <= window_at && window_at < b) {
                ranges.push_back({a, window_at});
                ranges.push_back({window_at + kWindow, b});
            } else ranges.push_back({a, b});
        }
    }
    // Allocators reserve address space by the gigabyte. Pages nobody has touched
    // hold nothing, so take only runs of pages that exist.
    const int pagemap = open("/proc/self/pagemap", O_RDONLY | O_CLOEXEC);
    const int mem = open("/proc/self/mem", O_RDONLY | O_CLOEXEC);
    if (mem < 0 || pagemap < 0) std::abort();
    const auto page = static_cast<std::uintptr_t>(sysconf(_SC_PAGESIZE));
    std::vector<Range> runs;
    std::vector<std::uint64_t> entry(1 << 16);
    for (const Range &r : ranges)
        for (std::uintptr_t at = r.from; at < r.to;) {
            const std::size_t want = std::min<std::size_t>(entry.size(), (r.to - at) / page);
            const ssize_t got = pread(pagemap, entry.data(), want * 8, static_cast<off_t>(at / page * 8));
            if (got <= 0) std::abort();
            for (std::size_t i = 0; i < static_cast<std::size_t>(got) / 8; ++i, at += page) {
                if (!(entry[i] >> 62)) continue;            // neither in memory nor swapped out
                if (!runs.empty() && runs.back().to == at) runs.back().to += page;
                else runs.push_back({at, at + page});
            }
        }
    std::vector<long> found(needles.size());
    // By first byte: comparing every needle everywhere takes minutes with a sanitizer.
    std::vector<std::vector<std::size_t>> starting(256);
    for (std::size_t k = 0; k < needles.size(); ++k) starting[needles[k].first_inverted()].push_back(k);
    for (const Range &r : runs)
        for (std::uintptr_t at = r.from; at < r.to;) {
            const std::size_t want = std::min<std::size_t>(kWindow, r.to - at);
            const ssize_t got = pread(mem, window, want, static_cast<off_t>(at));
            // A guard page can sit in the middle of a mapping, and a read stops
            // in front of it. The memory behind it still counts.
            if (got <= 0) { at += page; continue; }
            const auto n = static_cast<std::size_t>(got);
            const std::size_t step = n == kWindow && at + n < r.to ? kWindow - kOverlap : n;
            for (std::size_t i = 0; i < step; ++i)
                for (const std::size_t k : starting[static_cast<unsigned char>(~window[i])])
                    found[k] += i + needles[k].size() <= n && needles[k].at(window + i);
            at += step;
        }
    close(mem);
    close(pagemap);
    return found;
}

// Readable text that has never been in memory before.
inline npw::Secret fresh_text(std::size_t n) {
    npw::Secret s(n);
    if (getrandom(s.data(), n, 0) != static_cast<ssize_t>(n)) std::abort();
    for (std::size_t i = 0; i < n; ++i) s.data()[i] = static_cast<char>('A' + (s.data()[i] & 0x1f));
    return s;
}
