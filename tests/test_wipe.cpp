// SPDX-License-Identifier: BSD-3-Clause
// After a vault is closed nothing that was in it is left in memory. With
// -Dallocator=system this shows that our own code wipes, whatever free() does.
#include "../src/vault.hpp"
#include "scan_memory.hpp"
#include <filesystem>
#include <malloc.h>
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

// A piece of the zlib form, computed in another process so that the only
// copies here are the ones under test.
Needle compressed_piece(std::string_view text) {
    int ends[2];
    if (pipe(ends)) std::abort();
    const pid_t child = fork();
    if (!child) {
        std::string out(compressBound(text.size()), '\0');
        uLongf n = out.size();
        if (compress2(reinterpret_cast<Bytef *>(out.data()), &n, reinterpret_cast<const Bytef *>(text.data()), text.size(), 9) != Z_OK) _exit(1);
        for (char &c : out) c = static_cast<char>(~c);
        _exit(write(ends[1], out.data() + n / 2, Needle::kLength) == Needle::kLength ? 0 : 1);
    }
    char inverted[Needle::kLength];
    const bool ok = read(ends[0], inverted, sizeof inverted) == sizeof inverted;
    int status = 0;
    waitpid(child, &status, 0);
    close(ends[0]);
    close(ends[1]);
    if (!ok || status) std::abort();
    Secret plain(sizeof inverted);
    for (std::size_t i = 0; i < sizeof inverted; ++i) plain.data()[i] = static_cast<char>(~inverted[i]);
    return Needle(plain.view());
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
    for (std::size_t at : {std::size_t{64}, attachment.size() / 2, attachment.size() - 64})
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
        check(v->check().empty(), "vault is sound");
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
        for (std::size_t size : {33, 100, 700, 3000, 9000, 40000, 200000}) {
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
    char where[] = "/tmp/npwwipe.XXXXXX";
    const std::string dir = mkdtemp(where);
    nothing_left_after(write_once, dir + "/once.npw");
    nothing_left_after(read_once, dir + "/read.npw");
    nothing_left_after(use_a_vault, dir + "/all.npw");
    std::filesystem::remove_all(dir);
    std::cout << passed << " passed, " << failed << " failed\n";
    return failed != 0;
}
