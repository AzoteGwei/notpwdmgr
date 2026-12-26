// SPDX-License-Identifier: BSD-3-Clause
// Memory for secrets. It is wiped explicitly by its owner, whatever allocator
// the program is linked with.
#pragma once
#include <cstddef>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#else
#include <string.h>   // explicit_bzero is not in <cstring>'s std namespace
#endif

namespace npw {

// A plain memset before free() is a dead store that the compiler may remove.
// These two calls are the platform's promise that it does not.
inline void secure_zero(void *p, std::size_t n) noexcept {
    if (!p || !n) return;
#ifdef _WIN32
    SecureZeroMemory(p, n);
#else
    ::explicit_bzero(p, n);
#endif
}

// Wipes a string that held a secret, including the unused part of its buffer
// and the small buffer inside the object.
inline void wipe(std::string &s) noexcept {
    s.resize(s.capacity());        // never allocates
    secure_zero(s.data(), s.size());
    s.clear();
}

template <class T> struct WipingAllocator {
    using value_type = T;
    WipingAllocator() = default;
    template <class U> explicit(false) WipingAllocator(const WipingAllocator<U> &) noexcept {}
    T *allocate(std::size_t n) { return std::allocator<T>().allocate(n); }
    void deallocate(T *p, std::size_t n) noexcept {
        secure_zero(p, n * sizeof(T));
        std::allocator<T>().deallocate(p, n);
    }
    template <class U> bool operator==(const WipingAllocator<U> &) const noexcept { return true; }
};

// Bytes that must not outlive their use. Not a std::string: a short string
// lives inside the object, where no allocator would wipe it. Copies have to be
// asked for with clone().
class Secret {
public:
    Secret() = default;
    explicit Secret(std::size_t n) : b_(n) {}
    explicit Secret(std::string_view s) : b_(s.begin(), s.end()) {}
    // Takes over what a C++ library returned, and wipes the original.
    // NOLINTNEXTLINE(cppcoreguidelines-rvalue-reference-param-not-moved): moving would leave the bytes of a short string behind
    static Secret take(std::string &&s) {
        const std::unique_ptr<std::string, decltype([](std::string *p) { wipe(*p); })> after(&s);
        return Secret(std::string_view(s));
    }
    ~Secret() = default;
    Secret(Secret &&) noexcept = default;
    Secret &operator=(Secret &&o) noexcept {
        if (this != &o) { clear(); b_.swap(o.b_); }
        return *this;
    }
    Secret(const Secret &) = delete;
    Secret &operator=(const Secret &) = delete;
    Secret clone() const { return Secret(view()); }

    char *data() noexcept { return b_.data(); }
    const char *data() const noexcept { return b_.data(); }
    std::size_t size() const noexcept { return b_.size(); }
    bool empty() const noexcept { return b_.empty(); }
    std::string_view view() const noexcept { return {b_.data(), b_.size()}; }

    void reserve(std::size_t n) { b_.reserve(n); }
    void append(std::string_view s) { b_.insert(b_.end(), s.begin(), s.end()); }
    void push_back(char c) { b_.push_back(c); }
    // Shrinking wipes the part that is cut off.
    void resize(std::size_t n) {
        if (n < b_.size()) secure_zero(b_.data() + n, b_.size() - n);
        b_.resize(n);
    }
    void clear() noexcept { resize_down(0); }

    friend bool operator==(const Secret &a, const Secret &b) noexcept { return a.view() == b.view(); }
    friend bool operator==(const Secret &a, std::string_view b) noexcept { return a.view() == b; }

private:
    void resize_down(std::size_t n) noexcept {
        secure_zero(b_.data() + n, b_.size() - n);
        b_.erase(b_.begin() + static_cast<std::ptrdiff_t>(n), b_.end());
    }
    std::vector<char, WipingAllocator<char>> b_;
};

} // namespace npw
