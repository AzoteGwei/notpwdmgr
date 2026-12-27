// SPDX-License-Identifier: BSD-3-Clause
#include "guard.hpp"
#include "fd.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>

#include <cerrno>
#include <cstddef>
#include <iterator>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <unistd.h>

namespace fs = std::filesystem;
namespace npw {
namespace {

#if defined(__x86_64__)
constexpr unsigned kArch = AUDIT_ARCH_X86_64;
constexpr unsigned kForeignBit = 0x40000000;   // x32 calls
#elif defined(__aarch64__)
constexpr unsigned kArch = AUDIT_ARCH_AARCH64;
constexpr unsigned kForeignBit = 0x40000000;   // unused there, harmless
#else
#error "add this architecture's audit constant"
#endif

std::string first_line(const fs::path &p) {
    std::ifstream f(p);
    std::string s;
    std::getline(f, s);
    return s;
}

} // namespace

Location crypt_layer(const fs::path &sys, int level) {
    const std::string uuid = first_line(sys / "dm/uuid"), name = first_line(sys / "dm/name");
    if (name.rfind("veracrypt", 0) == 0) return {Medium::VeraCrypt, {}};
    if (uuid.rfind("CRYPT-TCRYPT", 0) == 0 || name.rfind("tcrypt", 0) == 0) return {Medium::VeraCrypt, {}};
    if (uuid.rfind("CRYPT-LUKS", 0) == 0) return {Medium::Luks, {}};
    if (uuid.rfind("CRYPT-", 0) == 0) return {Medium::OtherCrypt, {}};
    // A volume can lie on several disks. One that is not encrypted is enough to
    // give the file away.
    std::error_code ec;
    Location found{Medium::PlainDisk, {}};
    if (level < 8)
        for (auto &s : fs::directory_iterator(sys / "slaves", ec)) {
            found = crypt_layer(fs::canonical(s.path(), ec), level + 1);
            if (found.place() != Place::Encrypted) return found;
        }
    return found;
}

namespace {

std::string unescape(const std::string &s) {     // mountinfo writes a space as \040
    std::string o;
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && i + 3 < s.size()) { o += static_cast<char>(std::stoi(s.substr(i + 1, 3), nullptr, 8)); i += 3; }
        else o += s[i];
    }
    return o;
}

} // namespace

// New namespaces are refused too, and not only to be strict. New versions of
// gdk-pixbuf decode each picture in a program of their own (glycin), inside a
// sandbox made by bwrap. bwrap needs a netlink socket for its new network
// namespace. Without one it fails, GTK cannot load even its picture for "no
// picture", and aborts. When bwrap is told that it may not make a namespace,
// glycin knows what that means and starts its decoder without bwrap. The
// decoder still has no network, because it inherits this filter.
//
// clone3 passes its flags in memory, where a filter cannot look. It stays
// allowed: bwrap does not use it, and a new namespace opens no way out.
bool forbid_network() {
    const auto arg0 = static_cast<unsigned>(offsetof(seccomp_data, args[0]));    // the lower half: x86-64 and AArch64 are little-endian
    const unsigned deny = SECCOMP_RET_ERRNO | (EACCES & SECCOMP_RET_DATA);
    const unsigned no_permission = SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA);    // what the kernel says when namespaces are off
    const unsigned namespaces = CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS | CLONE_NEWCGROUP;
    auto code = std::to_array<sock_filter>({
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, kArch, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, deny),                       // 32-bit callers: nothing works
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, kForeignBit, 7, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_io_uring_setup, 6, 0),  // can open sockets by itself
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone, 6, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_unshare, 5, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_socket, 0, 2),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, arg0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_UNIX, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, deny),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, arg0),              // the flags of clone and unshare
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, namespaces, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, no_permission),
    });
    sock_fprog prog{static_cast<unsigned short>(code.size()), code.data()};
    return prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 && prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) == 0;
}

bool network_is_forbidden() {
    for (const int family : {AF_INET, AF_INET6, AF_PACKET, AF_BLUETOOTH, AF_VSOCK})
        for (const int type : {SOCK_STREAM, SOCK_DGRAM, SOCK_RAW}) {
            if (Fd(socket(family, type, 0)).open()) return false;
        }
    return Fd(socket(AF_UNIX, SOCK_STREAM, 0)).open();     // the display still needs this one
}

void forbid_core_dumps() {
    // Not 0: when the system pipes dumps to a program such as systemd-coredump or
    // apport, the kernel ignores the limit, except for the value 1. And 1 is too
    // small for a file. See core(5) and fs/coredump.c.
    const rlimit one{1, 1};
    if (setrlimit(RLIMIT_CORE, &one) == 0) return;
    // The system's own limit is 0 already and cannot be raised. This stops the
    // pipe too, but only for this program, not for those it starts.
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
}

std::vector<std::string> online_interfaces() {
    std::vector<std::string> out;
    std::error_code ec;
    for (auto &nic : fs::directory_iterator("/sys/class/net", ec)) {
        const std::string name = nic.path().filename(), state = first_line(nic.path() / "operstate");
        if (name != "lo" && (state == "up" || state == "unknown")) out.push_back(name);
    }
    std::sort(out.begin(), out.end());
    return out;
}

Place Location::place() const noexcept {
    switch (medium) {
    case Medium::VeraCrypt:
    case Medium::Luks:
    case Medium::OtherCrypt: return Place::Encrypted;
    case Medium::Memory: return Place::Memory;
    case Medium::PlainDisk: return Place::Plain;
    case Medium::FileSystem:
    case Medium::UnknownDisk:
    case Medium::NotFound: break;
    }
    return Place::Unknown;
}

Location locate(const std::string &path) {
    std::error_code ec;
    const std::string file = fs::canonical(path, ec).string();
    struct stat st{};
    if (ec || stat(file.c_str(), &st) != 0) return {};
    std::ifstream info("/proc/self/mountinfo");
    std::string line, best, type, source;
    while (std::getline(info, line)) {
        std::istringstream in(line);
        std::string skip, where, word;
        in >> skip >> skip >> skip >> skip >> where;
        where = unescape(where);
        const bool inside = where == "/" || file == where || file.rfind(where + "/", 0) == 0;
        if (!inside || where.size() < best.size()) continue;
        while (in >> word && word != "-") {}
        best = where;
        in >> type >> source;
        source = unescape(source);
    }
    if (type == "tmpfs" || type == "ramfs") return {Medium::Memory, type};
    if (type.rfind("fuse", 0) == 0 && source.find("ntfs") == std::string::npos && source.rfind("/dev/", 0) != 0)
        return {Medium::FileSystem, type};
    dev_t dev = st.st_dev;
    struct stat ds{};                                // btrfs reports an anonymous device
    if (source.rfind("/dev/", 0) == 0 && stat(source.c_str(), &ds) == 0 && S_ISBLK(ds.st_mode)) dev = ds.st_rdev;
    if (major(dev) == 0) return {Medium::FileSystem, type};
    const fs::path sys = fs::canonical("/sys/dev/block/" + std::to_string(major(dev)) + ":" + std::to_string(minor(dev)), ec);
    if (ec) return {Medium::UnknownDisk, type};
    return crypt_layer(sys);
}

} // namespace npw
