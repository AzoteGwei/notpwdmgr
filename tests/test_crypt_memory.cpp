// SPDX-License-Identifier: BSD-3-Clause
// Locking an encrypted vault means closing it. After that, neither what was in
// it nor the passphrase nor any key derived from it is left in memory.
#include "../src/vault.hpp"
#include "scan_memory.hpp"
#include <array>
#include <filesystem>
#include <malloc.h>
#include <openssl/evp.h>
#include <sys/wait.h>
using namespace npw;

namespace {
int failed = 0, passed = 0;
void check(bool ok, const std::string &what) {
    if (ok) ++passed;
    else { ++failed; std::cerr << "FAIL " << what << "\n"; }
}
Fields named(const char *n) { Fields f; f.name = n; return f; }
struct Watched { std::string what; Needle needle; };

constexpr std::size_t kKey = 32;

// The page key and the HMAC key, as SQLCipher derives them, every byte inverted.
// In another process, so that the only copies here are the ones under test.
std::string inverted_keys(const std::string &file, std::string_view passphrase, Problem expected) {
    std::array<int, 2> ends{};
    if (pipe(ends.data())) std::abort();
    const pid_t child = fork();
    if (!child) {
        std::array<unsigned char, 16> salt{};
        std::ifstream(file, std::ios::binary).read(reinterpret_cast<char *>(salt.data()), salt.size());
        std::array<unsigned char, 2 * kKey> keys{};
        if (PKCS5_PBKDF2_HMAC(passphrase.data(), static_cast<int>(passphrase.size()), salt.data(), salt.size(), 256000, EVP_sha512(), kKey, keys.data()) != 1) _exit(1);
        for (auto &c : salt) c ^= 0x3a;
        if (PKCS5_PBKDF2_HMAC(reinterpret_cast<const char *>(keys.data()), kKey, salt.data(), salt.size(), 2, EVP_sha512(), kKey, keys.data() + kKey) != 1) _exit(1);
        // Looking for the wrong bytes would find nothing either: these keys open the file.
        for (auto &c : salt) c ^= 0x3a;
        std::string spec = "x'";
        const auto add_hex = [&spec](const auto &bytes) { for (const unsigned c : bytes) { spec += "0123456789abcdef"[c >> 4]; spec += "0123456789abcdef"[c & 15]; } };
        add_hex(keys);
        add_hex(salt);
        try { Vault::open(file, spec + "'"); } catch (const Error &e) { if (e.problem != expected) _exit(2); }
        for (auto &c : keys) c = static_cast<unsigned char>(~c);
        _exit(write(ends[1], keys.data(), keys.size()) == static_cast<ssize_t>(keys.size()) ? 0 : 1);
    }
    close(ends[1]);
    std::string out(2 * kKey, '\0');
    const bool ok = read(ends[0], out.data(), out.size()) == static_cast<ssize_t>(out.size());
    close(ends[0]);
    int status = 1;
    waitpid(child, &status, 0);
    if (!ok || status) std::abort();
    return out;
}

// A secret of an HMAC also exists XORed with its two pads.
void watch_hmac_secret(std::vector<Watched> &list, const std::string &what, std::string_view inverted) {
    for (const auto &[flip, form] : {std::pair{0xff, ""}, {0xff ^ 0x36, ", inner pad"}, {0xff ^ 0x5c, ", outer pad"}})
        for (std::size_t at = 0; at + Needle::kLength <= inverted.size(); at += Needle::kLength) {
            Secret s(Needle::kLength);
            for (std::size_t i = 0; i < s.size(); ++i) s.data()[i] = static_cast<char>(inverted[at + i] ^ flip);
            list.push_back({what + form, Needle(s.view())});
        }
}
void watch_passphrase(std::vector<Watched> &list, const std::string &what, std::string_view p) {
    std::string inverted(p);
    for (char &c : inverted) c = static_cast<char>(~c);
    watch_hmac_secret(list, what, inverted);
}
void watch_keys(std::vector<Watched> &list, const std::string &what, const std::string &file, std::string_view passphrase,
                Problem expected = Problem::AlreadyOpen) {
    const std::string keys = inverted_keys(file, passphrase, expected);
    watch_hmac_secret(list, what + " key", std::string_view(keys).substr(0, kKey));
    watch_hmac_secret(list, what + " HMAC key", std::string_view(keys).substr(kKey));
}
void watch_text(std::vector<Watched> &list, const char *what, std::string_view text, std::size_t at) {
    list.push_back({what, Needle(text.substr(at))});
}

using Use = void(const std::string &, std::vector<Watched> &);

void create_only(const std::string &file, std::vector<Watched> &watched) {
    const Secret pass = fresh_text(48);
    watch_passphrase(watched, "passphrase", pass.view());
    Vault::create(file, pass.view());
    watch_keys(watched, "vault", file, pass.view());
}

void read_once(const std::string &file, std::vector<Watched> &watched) {
    const Secret pass = fresh_text(48);
    watch_passphrase(watched, "passphrase", pass.view());
    {
        auto v = Vault::create(file, pass.view());
        for (const std::size_t size : {100, 3000, 40000, 200000}) {
            const Secret text = fresh_text(size);
            watch_text(watched, "content", text.view(), size / 2);
            v->add(kRoot, named("n"), Kind::Memo, text.view());
        }
    }
    watch_keys(watched, "vault", file, pass.view());
    auto v = Vault::open(file, pass.view());
    for (const Node &n : v->all()) check(v->content(n.id).size() == static_cast<std::size_t>(n.size), "size");
    // The scanner has to see what is there, or finding nothing means nothing.
    const std::vector<long> alive = scan_own_memory({watched[0].needle});
    check(alive[0] > 0, "scanner finds a living copy");
}

void wrong_passphrase(const std::string &file, std::vector<Watched> &watched) {
    const Secret pass = fresh_text(48), wrong = fresh_text(48);
    Vault::create(file, pass.view());
    watch_passphrase(watched, "wrong passphrase", wrong.view());
    watch_keys(watched, "wrong", file, wrong.view(), Problem::WrongPassphrase);
    try { Vault::open(file, wrong.view()); check(false, "wrong passphrase accepted"); }
    catch (const Error &e) { check(e.problem == Problem::WrongPassphrase, "wrong passphrase"); }
}

void change_and_convert(const std::string &file, std::vector<Watched> &watched) {
    const Secret first = fresh_text(48), second = fresh_text(48), third = fresh_text(48), text = fresh_text(5000);
    watch_passphrase(watched, "first passphrase", first.view());
    watch_passphrase(watched, "second passphrase", second.view());
    watch_passphrase(watched, "third passphrase", third.view());
    watch_text(watched, "content", text.view(), 2500);
    auto v = Vault::create(file, first.view());
    const Id id = v->add(kRoot, named("n"), Kind::Memo, text.view());
    v->remove(v->add(kRoot, named("gone")));          // VACUUM
    watch_keys(watched, "first", file, first.view());
    v->change_passphrase(second.view());
    watch_keys(watched, "second", file, second.view());
    v->save_encrypted_copy(file + ".locked", third.view());
    watch_keys(watched, "copy", file + ".locked", third.view());
    v->save_bare_copy(file + ".bare");
    check(Vault::open(file + ".bare")->content(id).size() == text.size(), "copy has the content");
}

void nothing_left_after(Use *use, const std::string &file) {
    std::vector<Watched> watched;
    use(file, watched);
    std::vector<Needle> needles;
    for (const Watched &w : watched) needles.push_back(w.needle);
    const auto left = scan_own_memory(needles);
    for (std::size_t i = 0; i < watched.size(); ++i) check(left[i] == 0, watched[i].what + ": " + std::to_string(left[i]) + " copies left");
}
} // namespace

int main() {
    // glibc gives large blocks back to the kernel, which would hide a copy
    // that was freed without wiping. Other allocators ignore this.
    mallopt(M_TRIM_THRESHOLD, 1 << 30);
    mallopt(M_MMAP_THRESHOLD, 32 << 20);
    std::string where = "/tmp/npwcrypt.XXXXXX";
    const std::string dir = mkdtemp(where.data());
    nothing_left_after(create_only, dir + "/create.npw");
    nothing_left_after(read_once, dir + "/read.npw");
    nothing_left_after(wrong_passphrase, dir + "/wrong.npw");
    nothing_left_after(change_and_convert, dir + "/change.npw");
    std::filesystem::remove_all(dir);
    std::cout << passed << " passed, " << failed << " failed\n";
    return failed != 0;
}
