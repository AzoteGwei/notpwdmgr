// SPDX-License-Identifier: BSD-3-Clause
#include "save.hpp"
#include "fd.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <filesystem>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace npw {
namespace {

constexpr std::size_t kPiece = std::size_t{1} << 20;

// Every open vault holds this lock, see Vault::open_db(). A rename over it would
// take the file away from its window, with everything in it.
bool is_open_vault(const std::string &path) {
    const Fd fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK));
    return fd.open() && flock(fd.get(), LOCK_SH | LOCK_NB) != 0 && errno == EWOULDBLOCK;
}

} // namespace

std::error_code save_whole(const std::string &path, std::string_view data, const std::stop_token &stop) {
    // Through a symbolic link the user means the file behind it.
    std::error_code none;
    const std::string there = std::filesystem::canonical(path, none).string();
    const std::string &target = none ? path : there;
    if (is_open_vault(target)) return make_error_code(std::errc::text_file_busy);

    const std::string part = target + ".part";
    Fd fd(::open(part.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600));
    if (!fd.open()) return {errno, std::generic_category()};
    int error = 0;
    for (std::size_t at = 0; at < data.size() && !error;) {
        const ssize_t n = ::write(fd.get(), data.data() + at, std::min(kPiece, data.size() - at));
        if (n > 0) at += static_cast<std::size_t>(n);
        else if (n == 0 || errno != EINTR) error = n == 0 ? EIO : errno;
        if (stop.stop_requested()) error = ECANCELED;
    }
    if (!error && ::fsync(fd.get()) != 0 && errno != EINVAL) error = errno;
    if (!fd.reset() && !error) error = errno;        // a network file system may tell only now that it is full
    if (!error && std::rename(part.c_str(), target.c_str()) != 0) error = errno;
    if (error) ::unlink(part.c_str());
    return {error, std::generic_category()};
}

} // namespace npw
