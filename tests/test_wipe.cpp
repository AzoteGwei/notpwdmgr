// SPDX-License-Identifier: BSD-3-Clause
// After a vault is closed nothing that was in it is left in memory. With
// -Dallocator=system this shows that our own code wipes, whatever free() does.
#include "../src/vault.hpp"
#include "scan_memory.hpp"
#include <array>
#include <cstring>
#include <filesystem>
#include <malloc.h>
#include <set>
#include <sys/wait.h>
#include <zlib.h>
using namespace npw;

namespace {
int failed = 0, passed = 0;
void check(bool ok, const std::string &what) {
    if (ok) ++passed;
    else { ++failed; std::cerr << "FAIL " << what << "\n"; }
}
Fields named(const char *n) { Fields f; f.name = n; return f; }

struct Watched { const char *what; Needle needle; };

// The start of a freed block gets overwritten by the allocator's own links, so
// the needles are taken from further inside.
void watch(std::vector<Watched> &list, const char *what, std::string_view text, std::size_t at) {
    list.push_back({what, Needle(text.substr(at))});
    list.push_back({what, Needle(text.substr(at), 4)});
}

// The zlib form with every byte inverted, computed in another process so that
// the only copies here are the ones under test.
std::string inverted_zlib(std::string_view text) {
    std::array<int, 2> ends{};
    if (pipe(ends.data())) std::abort();
    const pid_t child = fork();
    if (!child) {
        std::string out(compressBound(text.size()), '\0');
        uLongf n = out.size();
        if (compress2(reinterpret_cast<Bytef *>(out.data()), &n, reinterpret_cast<const Bytef *>(text.data()), text.size(), 9) != Z_OK) _exit(1);
        for (char &c : out) c = static_cast<char>(~c);
        _exit(write(ends[1], out.data(), n) == static_cast<ssize_t>(n) ? 0 : 1);
    }
    close(ends[1]);
    std::string all;
    std::array<char, 4096> part{};
    for (ssize_t n = 0; (n = read(ends[0], part.data(), part.size())) > 0;) all.append(part.data(), static_cast<std::size_t>(n));
    close(ends[0]);
    int status = 1;
    waitpid(child, &status, 0);
    if (status || all.size() < 2 * Needle::kLength) std::abort();
    return all;
}

Needle compressed_piece(std::string_view text) {
    const std::string inverted = inverted_zlib(text);
    Secret plain(Needle::kLength);
    for (std::size_t i = 0; i < plain.size(); ++i) plain.data()[i] = static_cast<char>(~inverted[inverted.size() / 2 + i]);
    return Needle(plain.view());
}

// Any eight bytes in a row of the content or of its zlib form, on the stack.
// Must run first: the dynamic linker saves registers there only when a library
// function is called for the first time.
[[gnu::noinline]] void store_and_read(const std::string &file, std::set<std::uint64_t> &inverted) {
    const Secret text = fresh_text(3000);
    auto learn = [&](std::string_view s, std::uint64_t flip) {
        for (std::size_t i = 0; i + 8 <= s.size(); ++i) {
            std::uint64_t v = 0;
            std::memcpy(&v, s.data() + i, 8);
            inverted.insert(v ^ flip);
        }
    };
    learn(text.view(), ~std::uint64_t{0});
    learn(inverted_zlib(text.view()), 0);
    Vault::create(file)->add(kRoot, named("x"), Kind::Memo, text.view());
    auto v = Vault::open(file);
    // Not compared here: that would load it into registers after the vault cleared them.
    check(v->content(1).size() == text.size(), "content comes back");
}
void stack_is_clean(const std::string &file) {
    std::set<std::uint64_t> inverted;
    store_and_read(file, inverted);
    std::uintptr_t from = 0, to = 0;
    std::ifstream maps("/proc/self/maps");
    for (std::string line; std::getline(maps, line);)
        if (line.find("[stack]") != line.npos) std::sscanf(line.c_str(), "%lx-%lx", &from, &to);
    std::vector<unsigned char> stack(to - from);
    const int mem = open("/proc/self/mem", O_RDONLY | O_CLOEXEC);
    const bool ok = pread(mem, stack.data(), stack.size(), static_cast<off_t>(from)) == static_cast<ssize_t>(stack.size());
    close(mem);
    long hits = 0;
    for (std::size_t i = 0; i + 8 <= stack.size(); ++i) {
        std::uint64_t v = 0;
        std::memcpy(&v, stack.data() + i, 8);
        hits += static_cast<long>(inverted.count(~v));
    }
    check(ok && hits == 0, "stack: " + std::to_string(hits) + " pieces left");
}

void use_a_vault(const std::string &file, std::vector<Watched> &watched) {
    const Secret password = fresh_text(40), second = fresh_text(40);
    watch(watched, "password", password.view(), 16);
    watch(watched, "new password", second.view(), 16);

    // A memo that compresses well, with the interesting part in the middle.
    Secret memo;
    const Secret key = fresh_text(48);
    for (int i = 0; i < 300; ++i) memo.append("line of a memo that repeats, ");
    memo.append(key.view());
    for (int i = 0; i < 300; ++i) memo.append("and goes on in the same way, ");
    watch(watched, "memo", key.view(), 16);
    watched.push_back({"memo, compressed", compressed_piece(memo.view())});

    // Random bytes: zlib cannot shorten them, so they are stored as they are.
    Secret attachment(300000);
    for (std::size_t at = 0; at < attachment.size();) at += static_cast<std::size_t>(getrandom(attachment.data() + at, attachment.size() - at, 0));
    for (const std::size_t at : {std::size_t{64}, attachment.size() / 2, attachment.size() - 64})
        watched.push_back({"attachment", Needle(attachment.view().substr(at))});

    {
        auto v = Vault::create(file);
        const Id a = v->add(kRoot, named("a"), Kind::Password, password.view());
        const Id b = v->add(kRoot, named("b"), Kind::Memo, memo.view());
        const Id c = v->add(kRoot, named("c"), Kind::File, attachment.view());
        v->set_content(a, Kind::Password, second.view());
        v->set_content(a, Kind::Password, second.view());       // compared, not stored
        check(v->content(a) == second && v->content(b) == memo && v->content(c) == attachment, "content comes back");
        const auto old = v->history(a);
        check(old.size() == 1 && v->version_content(old[0].id) == password, "old version comes back");
        v->restore(old[0].id);
        v->set_content(b, Kind::Memo, second.view());
        const Secret made = random_password(40, true);
        watch(watched, "random password", made.view(), 16);
        v->set_content(c, Kind::Password, made.view());
        check(!v->check(), "vault is sound");
        v->purge_version(v->history(a)[0].id);
        v->remove(b);
    }
    auto v = Vault::open(file);                                  // everything again, from the disk
    for (const Node &n : v->all()) {
        check(!v->content(n.id).empty(), "content after opening again");
        for (const Version &h : v->history(n.id)) check(!v->version_content(h.id).empty(), "history after opening again");
    }
    // The scanner has to see what is there, or finding nothing means nothing.
    const auto alive = scan_own_memory({watched[0].needle, Needle(attachment.view().substr(64))});
    check(alive[0] > 0 && alive[1] > 0, "scanner finds living copies");
}

// Little happens after these, so a forgotten copy is not overwritten by luck.
void write_once(const std::string &file, std::vector<Watched> &watched) {
    const Secret key = fresh_text(48);
    Secret memo;
    for (int i = 0; i < 300; ++i) memo.append("line of a memo that repeats, ");
    memo.append(key.view());
    watch(watched, "memo written once", key.view(), 16);
    watched.push_back({"memo written once, compressed", compressed_piece(memo.view())});
    Vault::create(file)->add(kRoot, named("once"), Kind::Memo, memo.view());
}

void read_once(const std::string &file, std::vector<Watched> &watched) {
    {
        auto v = Vault::create(file);
        for (const std::size_t size : {33, 100, 700, 3000, 9000, 40000, 200000}) {
            const Secret text = fresh_text(size);
            watch(watched, "content read once", text.view(), size / 2);
            v->add(kRoot, named("n"), Kind::Memo, text.view());
        }
    }
    auto v = Vault::open(file);
    for (const Node &n : v->all()) check(v->content(n.id).size() == static_cast<std::size_t>(n.size), "size");
}

// Runs one of the above and counts what it leaves.
void nothing_left_after(void (*use)(const std::string &, std::vector<Watched> &), const std::string &file) {
    std::vector<Watched> watched;
    use(file, watched);
    std::vector<Needle> needles;
    for (const Watched &w : watched) needles.push_back(w.needle);
    const auto left = scan_own_memory(needles);
    for (std::size_t i = 0; i < watched.size(); ++i)
        check(left[i] == 0, std::string(watched[i].what) + " (" + std::to_string(needles[i].size()) + " bytes): " + std::to_string(left[i]) + " copies left");
}
} // namespace

int main() {
    // glibc gives large blocks back to the kernel, which would hide a copy
    // that was freed without wiping. Other allocators ignore this.
    mallopt(M_TRIM_THRESHOLD, 1 << 30);
    mallopt(M_MMAP_THRESHOLD, 32 << 20);
    std::string where = "/tmp/npwwipe.XXXXXX";
    const std::string dir = mkdtemp(where.data());
    stack_is_clean(dir + "/stack.npw");
    nothing_left_after(write_once, dir + "/once.npw");
    nothing_left_after(read_once, dir + "/read.npw");
    nothing_left_after(use_a_vault, dir + "/all.npw");
    std::filesystem::remove_all(dir);
    std::cout << passed << " passed, " << failed << " failed\n";
    return failed != 0;
}
