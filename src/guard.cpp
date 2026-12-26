// SPDX-License-Identifier: BSD-3-Clause
#include "guard.hpp"

#include <algorithm>
#include <climits>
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
#include <sys/prctl.h>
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

// Follows a block device down through LVM and partitions to its crypt layer.
Location crypt_layer(const fs::path &sys, int level = 0) {
    std::string uuid = first_line(sys / "dm/uuid"), name = first_line(sys / "dm/name");
    if (name.rfind("veracrypt", 0) == 0) return {Place::Encrypted, "在 VeraCrypt 卷內"};
    if (uuid.rfind("CRYPT-TCRYPT", 0) == 0 || name.rfind("tcrypt", 0) == 0) return {Place::Encrypted, "在 VeraCrypt 卷內"};
    if (uuid.rfind("CRYPT-LUKS", 0) == 0) return {Place::Encrypted, "在 LUKS 加密卷內"};
    if (uuid.rfind("CRYPT-", 0) == 0) return {Place::Encrypted, "在加密卷內"};
    std::error_code ec;
    if (level < 8)
        for (auto &s : fs::directory_iterator(sys / "slaves", ec)) {
            Location l = crypt_layer(fs::canonical(s.path(), ec), level + 1);
            if (l.place == Place::Encrypted) return l;
        }
    return {Place::Plain, "在未加密的磁盤上"};
}

std::string unescape(const std::string &s) {     // mountinfo writes a space as \040
    std::string o;
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && i + 3 < s.size()) { o += static_cast<char>(std::stoi(s.substr(i + 1, 3), nullptr, 8)); i += 3; }
        else o += s[i];
    }
    return o;
}

} // namespace

bool forbid_network() {
    const auto arg0 = static_cast<unsigned>(offsetof(seccomp_data, args[0]));
    const unsigned deny = SECCOMP_RET_ERRNO | (EACCES & SECCOMP_RET_DATA);
    sock_filter code[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, kArch, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, deny),                       // 32-bit callers: nothing works
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, kForeignBit, 5, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_io_uring_setup, 4, 0),  // can open sockets by itself
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_socket, 0, 2),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, arg0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_UNIX, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, deny),
    };
    sock_fprog prog{static_cast<unsigned short>(std::size(code)), code};
    return prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 && prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) == 0;
}

bool network_is_forbidden() {
    for (int family : {AF_INET, AF_INET6, AF_PACKET, AF_BLUETOOTH, AF_VSOCK})
        for (int type : {SOCK_STREAM, SOCK_DGRAM, SOCK_RAW}) {
            int fd = socket(family, type, 0);
            if (fd >= 0) { close(fd); return false; }
        }
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);     // the display still needs this one
    if (fd < 0) return false;
    close(fd);
    return true;
}

std::vector<std::string> online_interfaces() {
    std::vector<std::string> out;
    std::error_code ec;
    for (auto &nic : fs::directory_iterator("/sys/class/net", ec)) {
        std::string name = nic.path().filename(), state = first_line(nic.path() / "operstate");
        if (name != "lo" && (state == "up" || state == "unknown")) out.push_back(name);
    }
    std::sort(out.begin(), out.end());
    return out;
}

Location locate(const std::string &path) {
    char real[PATH_MAX];
    struct stat st;
    if (!realpath(path.c_str(), real) || stat(real, &st) != 0) return {Place::Unknown, "看不出文件所在位置"};
    std::ifstream info("/proc/self/mountinfo");
    std::string line, best, type, source;
    const std::string file = real;
    while (std::getline(info, line)) {
        std::istringstream in(line);
        std::string skip, where, word;
        in >> skip >> skip >> skip >> skip >> where;
        where = unescape(where);
        bool inside = where == "/" || file == where || file.rfind(where + "/", 0) == 0;
        if (!inside || where.size() < best.size()) continue;
        while (in >> word && word != "-") {}
        best = where;
        in >> type >> source;
        source = unescape(source);
    }
    if (type == "tmpfs" || type == "ramfs") return {Place::Memory, "在內存盤上，關機就會消失"};
    if (type.rfind("fuse", 0) == 0 && source.find("ntfs") == std::string::npos && source.rfind("/dev/", 0) != 0)
        return {Place::Unknown, "在 " + type + " 上，看不出是否加密"};
    dev_t dev = st.st_dev;
    struct stat ds;                                // btrfs reports an anonymous device
    if (source.rfind("/dev/", 0) == 0 && stat(source.c_str(), &ds) == 0 && S_ISBLK(ds.st_mode)) dev = ds.st_rdev;
    if (major(dev) == 0) return {Place::Unknown, "在 " + type + " 上，看不出是否加密"};
    std::error_code ec;
    fs::path sys = fs::canonical("/sys/dev/block/" + std::to_string(major(dev)) + ":" + std::to_string(minor(dev)), ec);
    if (ec) return {Place::Unknown, "看不出磁盤是否加密"};
    return crypt_layer(sys);
}

} // namespace npw
