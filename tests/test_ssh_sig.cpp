// SPDX-License-Identifier: BSD-3-Clause
#include "../src/guard.hpp"
#include "../src/pgp.hpp"
#include "../src/pipe.hpp"
#include "../src/ssh_sig.hpp"
#include "../src/wiped_memory.hpp"
#include "scan_memory.hpp"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <sstream>
#include <sys/resource.h>
#include <system_error>
#include <thread>

using namespace npw;
namespace fs = std::filesystem;

namespace {

int g_failed = 0, g_passed = 0;
#define CHECK(x) do { if (x) ++g_passed; else { ++g_failed; std::cerr << "FAIL " << __LINE__ << ": " #x "\n"; } } while (0)

bool problem(SshProblem want, const std::function<void()> &f, const std::vector<std::size_t> &which = {}) {
    try {
        f();
    } catch (const SshError &e) {
        if (e.problem != want) std::cerr << "  other problem: " << static_cast<int>(e.problem) << " " << e.detail << "\n";
        return e.problem == want && e.which == which;
    }
    return false;
}

std::string slurp(const fs::path &p) {
    const std::ifstream f(p, std::ios::binary);
    std::ostringstream s;
    s << f.rdbuf();
    return s.str();
}
void spit(const fs::path &p, std::string_view s) { std::ofstream(p, std::ios::binary).write(s.data(), static_cast<std::streamsize>(s.size())); }
bool sh(const std::string &command) { return std::system((command + " >/dev/null 2>&1").c_str()) == 0; }

// Made by OpenSSH 9.6 for this test; the private key was thrown away.
constexpr std::string_view kKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFxixLpuZ8HL5bniU9i10TlbyalF1ARq53lTd5TfstO+ x y";
constexpr std::string_view kSignature = R"(-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgXGLEum5nwcvlueJT2LXROVvJqU
XUBGrneVN3lN+y074AAAAEZmlsZQAAAAAAAAAGc2hhNTEyAAAAUwAAAAtzc2gtZWQyNTUx
OQAAAECiOD918NfeQ4D/GY0TyZ2ZR8GVNhySY4HWwlIO9dAx3xwZf593RZ0Lq244rLHpPo
+CU0HyhJtyfaH5Zdkkk4sO
-----END SSH SIGNATURE-----
)";

void test_text() {
    const auto k = parse_ssh_key("  " + std::string(kKey) + "\r\n");
    CHECK(k && k->type == "ssh-ed25519" && k->comment == "x y" && k->blob.size() == 51);
    const std::string key(kKey);
    CHECK(!parse_ssh_key("") && !parse_ssh_key("ssh-ed25519") && !parse_ssh_key("ssh-rsa" + key.substr(11)) && !parse_ssh_key(key.substr(0, 60)));
    CHECK(!parse_ssh_key(key + "\n" + key) && !parse_ssh_key("cert-authority " + key) && !parse_ssh_key("-----BEGIN OPENSSH PRIVATE KEY-----"));
    CHECK(is_ssh_signature(kSignature) && !is_ssh_signature("hello") && !is_ssh_signature(kSignature.substr(0, 200)) && !is_ssh_signature(kKey));
}

void test_verify(const SshSig &ssh, const fs::path &dir) {
    const std::string d = dir.string() + "/", data = "hello\n";
    SshVerified v = ssh.verify(data, kSignature, {kKey});
    CHECK(v.verdict == SshVerdict::Good && v.signer == 0u && v.name_space == "file");
    CHECK(ssh.fingerprint(kKey).starts_with("SHA256:") && ssh.fingerprint(kKey).size() == 50);

    std::vector<std::string> keys{std::string(kKey)};
    for (const std::string type : {"ed25519", "ecdsa", "rsa"}) {
        CHECK(sh("ssh-keygen -q -t " + type + " -N '' -C 'signer 0' -f " + d + type));
        keys.push_back(slurp(dir / (type + ".pub")));
    }
    const std::vector<std::string_view> all(keys.begin(), keys.end());
    const std::string big(5 << 20, 'x');
    std::size_t at = 1;
    for (const std::string type : {"ed25519", "ecdsa", "rsa"}) {
        spit(dir / "data", big);
        fs::remove(dir / "data.sig");
        CHECK(sh("ssh-keygen -Y sign -n 'my notes@example' -f " + d + type + " " + d + "data"));
        const std::string sig = slurp(dir / "data.sig");
        v = ssh.verify(big, sig, all);
        CHECK(v.verdict == SshVerdict::Good && v.signer == at && v.name_space == "my notes@example");
        v = ssh.verify(big, sig, {all[0]});
        CHECK(v.verdict == SshVerdict::UnknownSigner && !v.signer);
        CHECK(ssh.verify(big, sig, {}).verdict == SshVerdict::UnknownSigner);
        v = ssh.verify(big + "x", sig, all);
        CHECK(v.verdict == SshVerdict::Bad && v.signer == at);
        CHECK(ssh.verify(big + "x", sig, {}).verdict == SshVerdict::Bad);
        std::string changed = sig;
        char &c = changed[changed.size() - 60];                // in the signature itself, or in its frame
        c = c == 'A' ? 'B' : 'A';
        try { CHECK(ssh.verify(big, changed, all).verdict == SshVerdict::Bad); } catch (const SshError &e) { CHECK(e.problem == SshProblem::NotSignature); }
        ++at;
    }
    // Purposes that would look like "file", like nothing, or like another text.
    const std::vector<std::pair<std::string, std::string>> purposes{{"file\u200b", "file\\u{200b}"}, {"\u202eelif", "\\u{202e}elif"}, {"\xff\xc0\x80", "\\xff\\xc0\\x80"},
                                                                    {"file\\u{200b}", "file\\\\u{200b}"}, {"\u5099\u8a3b @x", "\u5099\u8a3b @x"}};
    for (const auto &[purpose, shown] : purposes) {
        const std::string private_key = slurp(dir / "ed25519"), sig = ssh.sign(data, private_key, purpose);
        v = ssh.verify(data, sig, all);
        CHECK(v.verdict == SshVerdict::Good && v.name_space == shown);
    }
    CHECK(problem(SshProblem::NotSignature, [&] { ssh.verify(data, "hello", {kKey}); }));
    CHECK(problem(SshProblem::BadKey, [&] { ssh.verify(data, kSignature, {kKey, "hello"}); }, {1}));
    CHECK(problem(SshProblem::ProgramMissing, [&] { SshSig("/nonexistent").verify(data, kSignature, {kKey}); }));
    CHECK(problem(SshProblem::Failed, [&] { SshSig("/bin/false").verify(data, kSignature, {kKey}); }));      // not a verdict
}

std::ptrdiff_t open_files() { return std::distance(fs::directory_iterator("/proc/self/fd"), fs::directory_iterator()); }

struct Keys {
    std::string name, text, line;
};
std::vector<Keys> make_keys(const fs::path &dir) {
    std::vector<Keys> all;
    for (const std::string how : {"ed25519", "rsa -b 2048", "ecdsa -b 256", "ecdsa -b 521", "ed25519 -N 'open sesame' -Z aes256-ctr", "ed25519 -N 'open sesame' -Z chacha20-poly1305@openssh.com"}) {
        const std::string name = "key" + std::to_string(all.size()), file = (dir / name).string();
        CHECK(sh("ssh-keygen -q -C 'me & you' -f " + file + (how.contains("-N") ? "" : " -N ''") + " -t " + how));
        all.push_back({name, slurp(file), slurp(file + ".pub")});
    }
    return all;
}

void test_private_keys(const std::vector<Keys> &keys, const fs::path &dir) {
    for (const Keys &k : keys) {
        const SshPrivateKey p = parse_ssh_private_key(k.text);
        const auto pub = parse_ssh_key(k.line);
        CHECK(pub && p.public_key.blob == pub->blob && p.public_key.type == pub->type && p.locked == (k.name > "key3"));
        CHECK(p.public_key.comment == (p.locked ? "" : "me & you") && (p.locked || p.public_key.line() + "\n" == k.line));
        std::string dos;
        for (const char c : "  \n" + k.text + "\n\n") dos += c == '\n' ? "\r\n" : std::string(1, c);
        CHECK(parse_ssh_private_key(dos).text.view() == k.text);
        for (std::size_t n = 0; n < k.text.size() - 2; n += 7) CHECK(problem(SshProblem::BadPrivateKey, [&] { parse_ssh_private_key(k.text.substr(0, n)); }));
        // The same with a proper end, so that the inside is looked at.
        const std::string end = "\n-----END OPENSSH PRIVATE KEY-----";
        for (std::size_t n = 40; n < k.text.size() - 40 && !p.locked; n += 13) {
            try { parse_ssh_private_key(k.text.substr(0, n) + end); CHECK(!"cut and accepted"); } catch (const SshError &) { ++g_passed; }
        }
    }
    for (const char *bad : {"", "hello", kKey.data()}) CHECK(problem(SshProblem::BadPrivateKey, [&] { parse_ssh_private_key(bad); }));
    CHECK(sh("cp " + (dir / "key1").string() + " " + (dir / "pem").string() + " && ssh-keygen -q -p -N '' -m PEM -f " + (dir / "pem").string()));
    CHECK(problem(SshProblem::UnsupportedKey, [&] { parse_ssh_private_key(slurp(dir / "pem")); }));
    CHECK(problem(SshProblem::UnsupportedKey, [&] { parse_ssh_private_key("PuTTY-User-Key-File-3: ssh-ed25519\n"); }));
    CHECK(problem(SshProblem::BadPrivateKey, [&] { parse_ssh_private_key("-----BEGIN OPENSSH PRIVATE KEY-----"); }));
    // Only the head of such a file, which is all that is looked at.
    const std::string sk = R"(-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAASgAAABpzay1zc2
gtZWQyNTUxOUBvcGVuc3NoLmNvbQAAACAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAARzc2g6AAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
-----END OPENSSH PRIVATE KEY-----)";
    CHECK(problem(SshProblem::HardwareKey, [&] { parse_ssh_private_key(sk); }));
}

void test_sign(const SshSig &ssh, const std::vector<Keys> &keys, const fs::path &dir) {
    const std::string big(3 << 20, 'x'), odd("a\0b\n\n", 5);
    const auto before = open_files();
    for (const Keys &k : keys) {
        const std::string pass = k.name > "key3" ? "open sesame" : "";
        for (const std::string &data : {std::string(), odd, big}) {
            const std::string sig = ssh.sign(data, k.text, "my notes@example", pass);
            const SshVerified v = ssh.verify(data, sig, {k.line});
            CHECK(v.verdict == SshVerdict::Good && v.name_space == "my notes@example" && ssh.verify(data + "x", sig, {k.line}).verdict == SshVerdict::Bad);
            // The command line agrees.
            spit(dir / "data", data);
            spit(dir / "sig", sig);
            spit(dir / "allowed", "me " + k.line);
            const std::string d = dir.string() + "/";
            CHECK(sh("ssh-keygen -Y verify -n 'my notes@example' -I me -f " + d + "allowed -s " + d + "sig < " + d + "data"));
            CHECK(!sh("ssh-keygen -Y verify -n file -I me -f " + d + "allowed -s " + d + "sig < " + d + "data"));
            const auto inside = decode_base64(sig.substr(29, sig.find("-----END") - 29), true);
            CHECK(inside && inside->view().contains("sha512") && (k.name != "key1" || inside->view().contains("rsa-sha2-512")));
        }
        if (pass.empty()) {
            CHECK(ssh.verify("x", ssh.sign("x", k.text, "file", "not needed"), {k.line}).verdict == SshVerdict::Good);
            continue;
        }
        CHECK(problem(SshProblem::LockedKey, [&] { ssh.sign("x", k.text, "file"); }));
        // Never may a part of a passphrase be taken for the data.
        for (const std::string &wrong : {std::string("open"), std::string("open sesame\nx"), std::string("open sesame\r"), std::string("open sesame\0", 12), std::string(2000, 'x')})
            CHECK(problem(SshProblem::WrongPassphrase, [&] { ssh.sign("open sesame\nx", k.text, "file", wrong); }));
    }
    const std::string &key = keys[0].text;
    for (const std::string &name : {std::string(), std::string("a\nb"), std::string(300, 'x')}) CHECK(problem(SshProblem::BadNamespace, [&] { ssh.sign("x", key, name); }));
    CHECK(ssh.verify("x", ssh.sign("x", key, "-f"), {keys[0].line}).name_space == "-f");
    std::string changed = key;
    char &c = changed[changed.size() / 2 + 40];                // in the secret part
    c = c == 'A' ? 'B' : 'A';
    try { ssh.sign("x", changed, "file"); CHECK(!"signed with a damaged key"); } catch (const SshError &e) { CHECK(e.problem == SshProblem::BadPrivateKey || e.problem == SshProblem::Failed); }
    CHECK(problem(SshProblem::ProgramMissing, [&] { SshSig("/nonexistent").sign("x", key, "file"); }));
    CHECK(problem(SshProblem::Failed, [&] { SshSig("/bin/true").sign("x", key, "file"); }));
    {
        std::stop_source stop;
        const std::string huge(200 << 20, 'x');
        const std::jthread soon([&] { std::this_thread::sleep_for(std::chrono::milliseconds{60}); stop.request_stop(); });
        CHECK(problem(SshProblem::Cancelled, [&] { ssh.sign(huge, key, "file", {}, stop.get_token()); }));
    }
    CHECK(open_files() == before);
}

// What a program can do with the file in memory. The programs are the system's.
void test_key_file(const std::string &key) {
    const auto sh_run = [&](const std::string &script, RunLimits limits = {}, const std::stop_token &stop = {}) {
        return run_with_ssh_key("/bin/sh", {"-c", script}, {.private_key = key, .passphrase_line = {}}, {"data"}, limits, stop);
    };
    const auto before = open_files();
    CHECK(input_path(1) == "/dev/fd/3");
    CHECK(sh_run("cat; cat /dev/fd/3; cat /dev/fd/3; cat /dev/fd/3").out.view() == "data" + key + key + key);
    CHECK(sh_run("stat -L -c '%a %u' /dev/fd/3").out.view() == "600 " + std::to_string(getuid()) + "\n");
    CHECK(sh_run("ls /proc/self/fd | wc -l").out.view() == "5\n");                // the usual three, the key, and what ls opens
    for (const char *change : {"echo x > /dev/fd/3", "echo x >> /dev/fd/3", "echo x 1<> /dev/fd/3", "/dev/fd/3", "truncate -s 1 /dev/fd/3"}) {
        const RunResult r = sh_run(std::string("(") + change + ") 2>/dev/null && echo changed; cat /dev/fd/3");
        CHECK(r.out.view() == key);
    }
    CHECK(run_with_ssh_key("/bin/cat", {}, {.private_key = key, .passphrase_line = "line\n"}, {"data"}).out.view() == "line\ndata");
    CHECK(sh_run("sleep 5", {.time = std::chrono::milliseconds{50}}).end == RunEnd::TimedOut);
    const std::stop_source stop;
    stop.request_stop();
    CHECK(sh_run("sleep 5", {}, stop.get_token()).end == RunEnd::Cancelled);
    CHECK(sh_run("kill -9 $$").end == RunEnd::Signalled);
    const auto refused = [](const std::function<void()> &f, std::errc want) {
        try { f(); } catch (const std::system_error &e) { return e.code() == want; }
        return false;
    };
    // Not for anything else.
    for (const char *other : {"", "secret", "-----BEGIN PGP PRIVATE KEY BLOCK-----\n"})
        CHECK(refused([&] { run_with_ssh_key("/bin/cat", {}, {.private_key = other, .passphrase_line = {}}, {"data"}); }, std::errc::invalid_argument));
    CHECK(refused([&] { run_with_ssh_key("/bin/cat", {}, {.private_key = key, .passphrase_line = "a\nb"}, {"data"}); }, std::errc::invalid_argument));
    CHECK(refused([&] { run_with_ssh_key("/nonexistent", {}, {.private_key = key, .passphrase_line = {}}, {"data"}); }, std::errc::no_such_file_or_directory));
    CHECK(open_files() == before);
}

void test_new_key(const SshSig &ssh, const Pgp &pgp, const fs::path &dir) {
    for (int i = 0; i < 3; ++i) {
        const Secret key = new_ssh_key(pgp, i == 0 ? "" : "me & \xc3\xa9");
        const SshPrivateKey p = parse_ssh_private_key(key.view());
        CHECK(p.public_key.type == "ssh-ed25519" && !p.locked && p.public_key.comment == (i == 0 ? "" : "me & \xc3\xa9") && p.text == key);
        CHECK(ssh.verify("x", ssh.sign("x", key.view(), "file"), {p.public_key.line()}).verdict == SshVerdict::Good);
        // ssh-keygen computes the public key from the secret, and writes the
        // whole key again.
        const fs::path file = dir / ("new" + std::to_string(i));
        spit(file, key.view());
        fs::permissions(file, fs::perms::owner_read | fs::perms::owner_write);
        CHECK(sh("test \"$(ssh-keygen -y -f " + file.string() + ")\" = \"" + p.public_key.line() + "\""));
        CHECK(sh("ssh-keygen -p -N '' -f " + file.string()) && parse_ssh_private_key(slurp(file)).public_key.line() == p.public_key.line());
    }
    CHECK(problem(SshProblem::BadComment, [&] { new_ssh_key(pgp, "a\nb"); }));
    CHECK(problem(SshProblem::BadComment, [&] { new_ssh_key(pgp, std::string(300, 'x')); }));
}

// Lines of the key that hold secrets, as text, and the secret itself.
std::vector<Needle> needles_of(const Secret &key) {
    const std::size_t end = key.view().find("\n-----END");
    const std::optional<Secret> blob = decode_base64(key.view().substr(36, end - 36), true);
    const std::size_t seed = blob->view().rfind(std::string_view("\0\0\0\x40", 4)) + 4;
    std::vector<Needle> all{Needle(key.view().substr(36 + 71 * 2 + 40)), Needle(blob->view().substr(seed)), Needle(blob->view().substr(seed + 16))};
    return all;
}
void test_memory(const SshSig &ssh, const Pgp &pgp, const std::string &locked) {
    const TraceWipe after;
    std::vector<Needle> needles;
    {
        const Secret key = new_ssh_key(pgp, "");
        needles = needles_of(key);
        const Secret data = fresh_text(5000), pass = fresh_text(40);
        needles.emplace_back(data.view());
        needles.emplace_back(data.view().substr(4000));
        needles.emplace_back(pass.view());
        CHECK(!ssh.sign(data.view(), key.view(), "file").empty());
        CHECK(problem(SshProblem::WrongPassphrase, [&] { ssh.sign(data.view(), locked, "file", pass.view()); }));
        std::stop_source stop;
        stop.request_stop();
        CHECK(problem(SshProblem::Cancelled, [&] { ssh.sign(data.view(), key.view(), "file", {}, stop.get_token()); }));
        CHECK(problem(SshProblem::ProgramMissing, [&] { SshSig("/nonexistent").sign(data.view(), key.view(), "file"); }));
        const std::vector<long> now = scan_own_memory(needles);
        CHECK(now[0] >= 1 && now[3] >= 1 && now[5] >= 1);                         // the search works
    }
    long left = 0;
    { const TraceWipe stack; }
    for (const long n : scan_own_memory(needles)) left += n;
    CHECK(left == 0);
    std::cout << "copies of keys, passphrase and data left in memory: " << left << "\n";
}

int round_trip(const SshSig &ssh, const Pgp &pgp, const fs::path &locked) {
    const Secret made = pgp.available() ? new_ssh_key(pgp, "marker.comment") : Secret(slurp(locked));
    if (pgp.available() && ssh.sign("marker.data", made.view(), "file").empty()) return 1;
    return ssh.sign("marker.data", slurp(locked), "file", "open sesame").empty();
}
void test_strace(const fs::path &dir, const std::vector<Keys> &keys) {
    if (!sh("command -v strace")) { std::cerr << "SKIP: no strace\n"; return; }
    const std::string log = (dir / "strace").string(), self = fs::read_symlink("/proc/self/exe").string();
    CHECK(sh("ASAN_OPTIONS=detect_leaks=0 strace -f -v -yy -s 100000 -o " + log + " " + self + " --round-trip " + (dir / "key4").string()));
    // Any line of Base64 from the locked key, and what every new key has.
    const std::string line = keys[4].text.substr(36 + 71, 70);
    std::ifstream in(log);
    int signs = 0, through_pipes = 0, memory_files = 0;
    for (std::string l; std::getline(in, l);) {
        const bool secret = l.contains("PRIVATE KEY") || l.contains(line) || l.contains("open sesame") || l.contains("marker.");
        if (l.contains("execve(")) { CHECK(!secret || l.contains("--round-trip")); signs += l.contains("\"sign\""); continue; }
        if (l.contains("memfd_create(")) { ++memory_files; CHECK(l.contains("MFD_CLOEXEC|MFD_ALLOW_SEALING")); }
        for (const char *call : {"mkdir", "rename", "link(", "linkat", "symlink", "creat(", "truncate(\"", "mknod"}) CHECK(!l.contains(std::string(" ") + call));
        if (l.contains(" open") && (l.contains("O_WRONLY") || l.contains("O_RDWR") || l.contains("O_CREAT"))) {
            const bool ok = l.contains("/dev/null") || l.contains("/dev/tty") || l.contains("\"/dev/fd/2\"");       // a pipe, for sq
            CHECK(ok);
            if (!ok) std::cerr << "  " << l.substr(0, 300) << "\n";
        }
        if (!secret) continue;
        // Reading the test's own key, pipes, and the file in memory.
        const bool reads_test_key = l.contains("read") && l.contains("/key4>");
        const bool ok = reads_test_key || l.contains("resumed>") || l.contains("<pipe:[") || (l.contains("read(") && l.contains("/memfd:"));
        CHECK(ok);
        if (!ok) std::cerr << "  " << l.substr(0, 300) << "\n";
        through_pipes += l.contains("<pipe:[");
    }
    CHECK(signs >= 1 && memory_files >= signs && through_pipes > 0);
    std::cout << "strace: " << signs << " signatures, " << memory_files << " files in memory, no other file was written\n";
}

} // namespace

int main(int argc, char **argv) try {
    const rlimit none{0, 0};
    setrlimit(RLIMIT_CORE, &none);
    if (!forbid_network() || !network_is_forbidden()) { std::cerr << "no network filter\n"; return 1; }
    const SshSig ssh;
    const Pgp pgp;
    if (argc > 2) return round_trip(ssh, pgp, argv[2]);
    test_text();
    if (ssh.available()) {
        std::array<char, 19> name{"/tmp/npwssh.XXXXXX"};
        const fs::path dir = mkdtemp(name.data());
        test_verify(ssh, dir);
        const std::vector<Keys> keys = make_keys(dir);
        if (pgp.available()) test_memory(ssh, pgp, keys[4].text);
        test_private_keys(keys, dir);
        test_key_file(keys[0].text);
        test_sign(ssh, keys, dir);
        if (pgp.available()) test_new_key(ssh, pgp, dir);
        else std::cerr << "SKIP: no sq\n";
        test_strace(dir, keys);
        fs::remove_all(dir);
    } else {
        std::cerr << "SKIP: no ssh-keygen\n";
    }
    std::cout << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed != 0;
} catch (const std::exception &e) {
    std::cerr << "FAIL: " << e.what() << "\n";
    return 1;
}
