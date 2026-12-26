// SPDX-License-Identifier: BSD-3-Clause
// A file descriptor that closes itself.
#pragma once
#include <unistd.h>
#include <utility>

namespace npw {

class Fd {
public:
    explicit Fd(int fd = -1) noexcept : fd_(fd) {}
    ~Fd() { reset(); }
    Fd(Fd &&o) noexcept : fd_(std::exchange(o.fd_, -1)) {}
    Fd &operator=(Fd &&o) noexcept { if (this != &o) { reset(); fd_ = std::exchange(o.fd_, -1); } return *this; }
    Fd(const Fd &) = delete;
    Fd &operator=(const Fd &) = delete;
    int get() const noexcept { return fd_; }
    bool open() const noexcept { return fd_ >= 0; }
    // False when the system could not write what it had promised to write.
    bool reset() noexcept { return fd_ < 0 || ::close(std::exchange(fd_, -1)) == 0; }

private:
    int fd_;
};

} // namespace npw
