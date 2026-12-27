// SPDX-License-Identifier: BSD-3-Clause
// Run without arguments for the regular test, with --large for 500 MB. The
// whole test runs under the network filter, as the real program does.
#include "../src/age.hpp"
#include "../src/guard.hpp"
#include "../src/pipe.hpp"

#include <array>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <sstream>
#include <sched.h>
#include <csignal>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <system_error>
#include <thread>
#include <unistd.h>

using namespace npw;
using namespace std::chrono_literals;
namespace fs = std::filesystem;

namespace {

constexpr int kSkipped = 77;                    // Meson's number for it
int g_failed = 0, g_passed = 0;
#define CHECK(x) do { if (x) ++g_passed; else { ++g_failed; std::cerr << "FAIL " << __LINE__ << ": " #x "\n"; } } while (0)

bool problem(AgeProblem want, const std::function<void()> &f, const std::vector<std::size_t> &which = {}) {
    try {
        f();
        std::cerr << "  no error\n";
    } catch (const AgeError &e) {
        if (e.problem == want && e.which == which) return true;
        std::cerr << "  other problem: " << static_cast<int>(e.problem) << " " << e.detail << "\n";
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

std::string sh(const std::string &command) {
    std::string out;
    FILE *p = popen((command + " 2>&1").c_str(), "r");
    std::array<char, 4096> b{};
    while (const std::size_t n = fread(b.data(), 1, b.size(), p)) out.append(b.data(), n);
    if (const int status = pclose(p)) out += "\n[status " + std::to_string(status) + "]";
    return out;
}

bool have(const char *program) { return !sh(std::string("command -v ") + program).contains("[status"); }

std::string noise(std::size_t size) {
    std::string s(size, '\0');
    std::uint32_t x = 2463534242;
    for (char &c : s) { x ^= x << 13; x ^= x >> 17; x ^= x << 5; c = static_cast<char>(x); }
    return s;
}

// Built when the program runs, so that no copy sits in the executable.
Secret marker() {
    Secret s;
    for (const char c : std::string_view("nbslfs.qmbjo.ufyu.")) s.push_back(static_cast<char>(c - 1));
    s.append(std::to_string(getpid()));
    return s;
}

// How often the needle, stored XOR 1, is in this process's writable memory.
[[maybe_unused]] int find_in_memory(const std::string &hidden) {
    const auto matches = [&](const char *p) {
        for (std::size_t i = 0; i < hidden.size(); ++i) if (static_cast<char>(p[i] ^ 1) != hidden[i]) return false;
        return true;
    };
    std::ifstream maps("/proc/self/maps");
    const int mem = open("/proc/self/mem", O_RDONLY | O_CLOEXEC);
    std::vector<std::pair<std::uintptr_t, std::uintptr_t>> areas;
    for (std::string line; std::getline(maps, line);) {
        unsigned long from = 0, to = 0;
        std::array<char, 8> mode{};
        if (sscanf(line.c_str(), "%lx-%lx %7s", &from, &to, mode.data()) == 3 && mode[0] == 'r' && mode[1] == 'w') areas.emplace_back(from, to);
    }
    static std::array<char, 1 << 20> block;
    const auto block_at = reinterpret_cast<std::uintptr_t>(block.data());
    int found = 0;
    for (const auto &[from, to] : areas)
        for (std::uintptr_t at = from; at < to; at += block.size() - hidden.size()) {
            if (at < block_at + block.size() && at + block.size() > block_at) continue;
            const ssize_t n = pread(mem, block.data(), std::min<std::size_t>(block.size(), to - at), static_cast<off_t>(at));
            for (ssize_t i = 0; i + static_cast<ssize_t>(hidden.size()) <= n; ++i) found += matches(block.data() + i);
            if (n < std::ssize(block)) break;
        }
    explicit_bzero(block.data(), block.size());
    close(mem);
    return found;
}
std::string hide(const Secret &s) { std::string o; for (const char c : s.view()) o += static_cast<char>(c ^ 1); return o; }

void test_pipe() {
    const auto system_error = [](const std::function<void()> &f) { try { f(); } catch (const std::system_error &e) { return e.code().value(); } return 0; };
    CHECK(system_error([] { run("/nonexistent/program", {}, {}); }) == ENOENT);
    CHECK(system_error([] { run("/etc/passwd", {}, {}); }) == EACCES);
    CHECK(system_error([] { run("cat", {}, {}); }) == EINVAL);              // PATH is not searched

    // Four megabytes each way through three pipes, far more than any pipe holds.
    const std::string a = noise(4 << 20), b = noise(3 << 20);
    RunResult r = run("/bin/cat", {input_path(1), input_path(0)}, {a, b});
    CHECK(r.end == RunEnd::Exited && r.status == 0 && r.out.view() == b + a && r.err.empty());
    r = run("/bin/sh", {"-c", "cat; cat <&3; echo oops >&2; exit 7"}, {a, b});
    CHECK(r.status == 7 && r.out.view() == a + b && r.err.view() == "oops\n");

    CHECK(run("/bin/cat", {}, {}).out.empty());                             // standard input is closed, not ours
    CHECK(run("/bin/true", {}, {a, b}).status == 0);                        // reads nothing: no SIGPIPE here
    CHECK(run("/bin/sh", {"-c", "kill -SEGV $$"}, {}).status == SIGSEGV);
    r = run("/bin/sh", {"-c", "head -c 300000 /dev/zero >&2; echo done"}, {}, {.err = 1000});
    CHECK(r.err.size() == 1000 && r.out.view() == "done\n");
    CHECK(run("/bin/cat", {}, {a}, {.out = 1000}).end == RunEnd::TooMuchOutput);
    CHECK(run("/bin/cat", {}, {a}, {.out = a.size()}).out.size() == a.size());

    // What the program gets to see.
    const int leak = open("/dev/null", O_RDONLY);                           // on purpose without O_CLOEXEC
    setenv("NPW_TEST_SECRET", "x", 1);
    signal(SIGUSR1, SIG_IGN);
    r = run("/bin/sh", {"-c", "ls /proc/self/fd | wc -l; tr '\\0' '\\n' </proc/self/environ | grep -c NPW; grep -E 'Seccomp:|NoNewPrivs|SigIgn|SigBlk' /proc/self/status; "
                              "ulimit -c; pwd; (exec </dev/tty) 2>/dev/null && echo tty"}, {a, "3"});
    // Docker starts programs with signals 32 and 33 ignored. They belong to
    // glibc, which lets nobody reset them; every other signal must be back.
    std::string seen(r.out.view());
    if (const auto at = seen.find("SigIgn:\t0000000180000000"); at != std::string::npos) seen.replace(at + 8, 16, 16, '0');
    CHECK(seen == "5\n0\nSigBlk:\t0000000000000000\nSigIgn:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\n0\n/\n");
    if (g_failed) std::cerr << r.out.view();
    signal(SIGUSR1, SIG_DFL);
    unsetenv("NPW_TEST_SECRET");
    close(leak);

    // Stopping it, while it runs and after it has closed its output.
    for (const char *script : {"exec sleep 60", "exec >&- 2>&-; exec sleep 60"}) {
        std::stop_source stop;
        const std::jthread later([&] { std::this_thread::sleep_for(150ms); stop.request_stop(); });
        const auto start = std::chrono::steady_clock::now();
        CHECK(run("/bin/sh", {"-c", script}, {a}, {}, stop.get_token()).end == RunEnd::Cancelled);
        CHECK(run("/bin/sh", {"-c", script}, {a}, {.time = 150ms}).end == RunEnd::TimedOut);
        CHECK(std::chrono::steady_clock::now() - start < 3s);
    }
    CHECK(slurp("/proc/self/task/" + std::to_string(getpid()) + "/children").empty());
}

void test_text() {
    const auto is = [](const char *s, RecipientType t) { return classify_recipient(s) == t; };
    // From the age documentation, and the same with one letter changed.
    CHECK(is("age1lvyvwawkr0mcnnnncaghunadrqkmuf9e6507x9y920xxpp866cnql7dp2z", RecipientType::X25519));
    CHECK(is("age1lvyvwawkr0mcnnnncaghunadrqkmuf9e6507x9y920xxpp866cnql7dp2q", RecipientType::Unknown));
    CHECK(is("age1lvyvwawkr0mcnnnncaghunadrqkmuf9e6507x9y920xxpp866cnql7dp2", RecipientType::Unknown));
    CHECK(is("age1yubikey1qwt50d05nh5vutpdzmlg5wn80xq5negm4uj9ghv0snvdd3yysf5yw3rhl3t", RecipientType::Unsupported));
    CHECK(is("sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t x", RecipientType::HardwareKey));
    CHECK(is("sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNh x", RecipientType::HardwareKey));
    CHECK(is("ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY= x", RecipientType::Unsupported));
    CHECK(is("ssh-ed25519 AAAAB3NzaC1yc2E", RecipientType::Unknown));
    CHECK(is("AGE-SECRET-KEY-1N9JEPW6DWJ0ZQUDX63F5A03GX8QUW7PXDE39N8UYF82VZ9PC8UFS3M7XA9", RecipientType::PrivateKey));
    CHECK(is("age1", RecipientType::Unknown) && is("age1pq1", RecipientType::Unknown) && is("", RecipientType::Unknown) && is("bob", RecipientType::Unknown));

    const std::string key = "AGE-SECRET-KEY-1N9JEPW6DWJ0ZQUDX63F5A03GX8QUW7PXDE39N8UYF82VZ9PC8UFS3M7XA9";
    auto ids = parse_identities("\r\n# created: now\r\n# public key: age1abc\r\n  " + key + " \r\n\n" + key);
    CHECK(ids.size() == 2 && ids[0].key.view() == key && ids[0].public_key == "age1abc" && ids[1].public_key.empty());
    std::string wrong = key; wrong[20] = 'Q';
    CHECK(problem(AgeProblem::BadIdentity, [&] { parse_identities(key + "\n" + wrong); }, {1}));
    CHECK(problem(AgeProblem::BadIdentity, [&] { parse_identities("AGE-PLUGIN-YUBIKEY-1QQPQYQQZ"); }, {0}));
    CHECK(problem(AgeProblem::BadIdentity, [&] { parse_identities("# only this\n"); }));

    const auto lines = parse_recipients("# team\n\nage1lvyvwawkr0mcnnnncaghunadrqkmuf9e6507x9y920xxpp866cnql7dp2z\r\n bob ");
    CHECK(lines.size() == 2 && lines[0].type == RecipientType::X25519 && lines[1].text == "bob" && !usable(lines[1].type));

    CHECK(age_format("age-encryption.org/v1\n") == AgeFormat::Binary && age_format("hello") == AgeFormat::None && age_format("") == AgeFormat::None);
    CHECK(age_format("\n \r\n-----BEGIN AGE ENCRYPTED FILE-----\n") == AgeFormat::Armor);
    CHECK(age_format("-----BEGIN PGP MESSAGE-----\n") == AgeFormat::None);
}

struct KeyPair { Secret file; std::string public_key; };
KeyPair new_key(const Age &age, AgeKeyType type) {
    KeyPair k{age.generate(type), {}};
    k.public_key = parse_identities(k.file.view()).front().public_key;
    return k;
}

void test_age(const Age &age, const std::string &folder, const fs::path &dir) {
    const KeyPair a = new_key(age, AgeKeyType::X25519), b = new_key(age, AgeKeyType::X25519), pq = new_key(age, AgeKeyType::Hybrid);
    CHECK(classify_recipient(a.public_key) == RecipientType::X25519 && classify_recipient(pq.public_key) == RecipientType::Hybrid);
    CHECK(a.file.view().contains("\n# public key: " + a.public_key + "\nAGE-SECRET-KEY-1") && pq.file.view().contains("\nAGE-SECRET-KEY-PQ-1"));
    CHECK(age.public_keys(a.file.view()) == std::vector{a.public_key} && age.public_keys(pq.file.view()) == std::vector{pq.public_key});

    // Pasted text: two keys, one with a comment that lies about its public key.
    std::string pasted = "# mine\n# public key: " + b.public_key + "\n";
    pasted += parse_identities(a.file.view())[0].key.view();
    pasted += "\n\n";
    pasted += parse_identities(pq.file.view())[0].key.view();
    const auto files = age.identity_files(pasted);
    CHECK(files.size() == 2 && files[0].view().starts_with("# mine\n# public key: " + a.public_key + "\nAGE-SECRET-KEY-1"));
    CHECK(files.size() == 2 && parse_identities(files[1].view())[0].public_key == pq.public_key);

    // There and back, at sizes around age's 64 KiB chunk.
    for (const std::size_t size : {0u, 1u, 65535u, 65536u, 65537u, 3000000u}) {
        const std::string plain = noise(size);
        for (const AgeFormat format : {AgeFormat::Binary, AgeFormat::Armor}) {
            const Secret sealed = age.encrypt(plain, {a.public_key, b.public_key}, format);
            CHECK(age_format(sealed.view()) == format);
            const AgeOpened o = age.decrypt(sealed.view(), {pq.file.view(), b.file.view()});
            CHECK(o.plain.view() == plain && o.identity == 1u && o.unusable.empty());
            CHECK(age.decrypt(sealed.view(), {a.file.view()}).identity == 0u);
        }
    }

    // Which of many keys fits. The first fitting one is reported.
    const Secret for_b = age.encrypt("for b", {b.public_key}, AgeFormat::Armor);
    const Secret for_pq = age.encrypt("for pq", {pq.public_key}, AgeFormat::Binary);
    std::vector<KeyPair> others;
    for (int i = 0; i < 6; ++i) others.push_back(new_key(age, i % 2 ? AgeKeyType::X25519 : AgeKeyType::Hybrid));
    for (std::size_t at = 0; at <= others.size(); ++at) {
        std::vector<std::string_view> list;
        for (const KeyPair &k : others) list.push_back(k.file.view());
        list.insert(list.begin() + static_cast<std::ptrdiff_t>(at), b.file.view());
        CHECK(age.decrypt(for_b.view(), list).identity == at);
        list[at] = pq.file.view();
        list.push_back("rubbish");
        const AgeOpened o = age.decrypt(for_pq.view(), list);
        CHECK(o.identity == at && o.plain.view() == "for pq" && o.unusable == std::vector<std::size_t>{7});
    }
    CHECK(problem(AgeProblem::WrongKey, [&] { age.decrypt(for_b.view(), {a.file.view(), pq.file.view()}); }));
    CHECK(problem(AgeProblem::WrongKey, [&] { age.decrypt(for_pq.view(), {a.file.view(), "rubbish"}); }, {1}));
    CHECK(problem(AgeProblem::BadIdentity, [&] { age.decrypt(for_b.view(), {"rubbish"}); }, {0}));
    CHECK(problem(AgeProblem::BadIdentity, [&] { age.decrypt(for_b.view(), {}); }));
    CHECK(problem(AgeProblem::NotAge, [&] { age.decrypt("just text", {a.file.view()}); }));

    // Recipients that cannot be used, and the mix that age refuses.
    const auto to = [&](const std::vector<std::string> &r) { return [&age, r] { age.encrypt("x", r, AgeFormat::Armor); }; };
    CHECK(problem(AgeProblem::MixedRecipients, to({pq.public_key, a.public_key, b.public_key}), {1, 2}));
    CHECK(problem(AgeProblem::HardwareKey, to({a.public_key, "sk-ssh-ed25519@openssh.com AAAAGnNr x"}), {1}));
    CHECK(problem(AgeProblem::UnsupportedKey, to({"age1yubikey1qwt50d05nh5vutpdzmlg5wn80xq5negm4uj9ghv0snvdd3yysf5yw3rhl3t"}), {0}));
    CHECK(problem(AgeProblem::PrivateKeyAsRecipient, to({std::string(parse_identities(a.file.view())[0].key.view())}), {0}));
    CHECK(problem(AgeProblem::BadRecipient, to({a.public_key, a.public_key + "\n" + b.public_key}), {1}));
    CHECK(problem(AgeProblem::BadRecipient, to({})));
    CHECK(problem(AgeProblem::BadRecipient, to({"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIbroken x"}), {0}));   // found by age, not by us

    // By the command line age. It also warns when a key is not post-quantum.
    const auto opened = [&](const std::string &tool, const std::string &key, const std::string &file) {
        const std::string d = dir.string() + "/";
        return sh("{ " + tool + "/age -d -i " + d + key + " " + d + file + " 2>/dev/null; }");
    };

    // SSH keys made by OpenSSH; decrypted with the command line.
    if (have("ssh-keygen")) {
        const std::string d = dir.string();
        sh("ssh-keygen -q -t ed25519 -N '' -C 'a b' -f " + d + "/ed; ssh-keygen -q -t rsa -b 2048 -N '' -f " + d + "/rsa; ssh-keygen -q -t rsa -b 1024 -N '' -f " + d + "/short");
        const auto pub = [&](const char *n) { std::string s = slurp(dir / (std::string(n) + ".pub")); s.pop_back(); return s; };
        CHECK(classify_recipient(pub("ed")) == RecipientType::SshEd25519 && classify_recipient(pub("rsa")) == RecipientType::SshRsa);
        spit(dir / "ssh.age", age.encrypt("to ssh", {pub("ed"), pub("rsa"), a.public_key}, AgeFormat::Binary).view());
        CHECK(opened(folder, "ed", "ssh.age") == "to ssh" && opened(folder, "rsa", "ssh.age") == "to ssh");
        // age only warns about this one and leaves it out.
        if (fs::exists(dir / "short.pub")) CHECK(problem(AgeProblem::BadRecipient, to({a.public_key, pub("short")})));
    } else {
        std::cerr << "SKIP: no ssh-keygen\n";
    }

    // Damage. Never any plain text, whatever came out before it was noticed.
    const std::string plain = noise(200000);
    const Secret good = age.encrypt(plain, {a.public_key}, AgeFormat::Binary);
    const Secret armored = age.encrypt(plain, {a.public_key}, AgeFormat::Armor);
    const std::size_t mac = good.view().find("\n--- ") + 5, body = good.view().find('\n', mac) + 1;
    const auto opens = [&](std::string s) { return [&age, &a, s = std::move(s)] { age.decrypt(s, {a.file.view()}); }; };
    const auto flipped = [](const Secret &s, std::size_t at) { std::string o(s.view()); o[at] = o[at] == 'A' ? 'B' : 'A'; return o; };
    CHECK(problem(AgeProblem::Damaged, opens(flipped(good, mac + 3))));
    CHECK(problem(AgeProblem::WrongKey, opens(flipped(good, good.view().find("X25519 ") + 10))));     // looks like someone else's key
    CHECK(problem(AgeProblem::Damaged, opens(flipped(good, 20))));                                    // the version number
    CHECK(problem(AgeProblem::Damaged, opens(flipped(good, body + 3))));                              // the nonce
    CHECK(problem(AgeProblem::Damaged, opens(flipped(good, body + 1000))));
    CHECK(problem(AgeProblem::Damaged, opens(flipped(good, good.size() - 1))));
    for (const std::size_t left : {std::size_t{22}, mac + 2, body, body + 10, body + 16, body + 1000, body + 16 + 65552, good.size() - 1})
        CHECK(problem(AgeProblem::Damaged, opens(std::string(good.view().substr(0, left)))));
    CHECK(problem(AgeProblem::Damaged, opens(std::string(good.view()) + "x")));
    CHECK(problem(AgeProblem::Damaged, opens(std::string(armored.view().substr(0, armored.size() / 2)))));
    CHECK(problem(AgeProblem::Damaged, opens(std::string(armored.view().substr(0, 100)))));
    CHECK(problem(AgeProblem::Damaged, opens(flipped(armored, armored.size() / 2))));
    CHECK(problem(AgeProblem::Damaged, opens(std::string(armored.view()) + "and more")));
    std::string dos;
    for (const char c : armored.view()) { if (c == '\n') dos += '\r'; dos += c; }
    CHECK(age.decrypt("\r\n" + dos + "\r\n \n", {b.file.view(), a.file.view()}).identity == 1u);                       // pasted from Windows
    CHECK(problem(AgeProblem::PassphraseNeeded, opens("age-encryption.org/v1\n-> scrypt bBjlhJVYZeE4aqUdmtRHfw 15\n"
        "ZV/AhotwSGqaPCU43cepl4WYUouAa17a3xpu4G2yi5k\n--- fgMiVLJHMlg9fW7CVG/hPS5EAU4Zeg19LyCP7SoH5nA\n0123456789abcdef0123456789abcdef")));

    // The same files through the command line, both ways.
    std::vector<std::string> tools{folder};
    if (const char *other = getenv("NPW_OTHER_AGE")) tools.emplace_back(other);      // a folder with another version
    for (const std::string &tool : tools)
        for (const KeyPair *k : {&a, &pq}) {
            const std::string d = dir.string();
            spit(dir / "key", k->file.view());
            spit(dir / "plain", plain);
            spit(dir / "sealed", age.encrypt(plain, {k->public_key}, AgeFormat::Armor).view());
            CHECK(opened(tool, "key", "sealed") == plain);
            const std::string made = sh(tool + "/age -r " + k->public_key + " -o " + d + "/sealed2 " + d + "/plain");
            CHECK(!made.contains("[status") && age.decrypt(slurp(dir / "sealed2"), {k->file.view()}).plain.view() == plain);
            CHECK(sh(tool + "/age-keygen -y " + d + "/key") == k->public_key + "\n");
        }

    // Stopped by the user, and killed from outside (such as by the kernel).
    const std::string big = noise(100 << 20);
    {
        std::stop_source stop;
        const std::jthread later([&] { std::this_thread::sleep_for(60ms); stop.request_stop(); });
        CHECK(problem(AgeProblem::Cancelled, [&] { age.encrypt(big, {a.public_key}, AgeFormat::Armor, stop.get_token()); }));
    }
    {
        const std::string children = "/proc/self/task/" + std::to_string(gettid()) + "/children";
        const std::jthread killer([&] {
            for (int i = 0; i < 2000; ++i) {
                if (const int pid = std::atoi(slurp(children).c_str()); pid > 0) { kill(pid, SIGKILL); return; }
                std::this_thread::sleep_for(1ms);
            }
        });
        CHECK(problem(AgeProblem::Killed, [&] { age.encrypt(big, {a.public_key}, AgeFormat::Armor); }));
    }
    {   // several at once, from worker threads
        std::vector<int> good(4);
        {
            std::vector<std::jthread> workers;
            for (int &ok : good)
                workers.emplace_back([&] {
                    for (int i = 0; i < 5; ++i) ok += age.decrypt(age.encrypt(plain, {b.public_key}, AgeFormat::Armor).view(), {a.file.view(), b.file.view()}).plain.view() == plain;
                });
        }
        CHECK(good == std::vector<int>(4, 5));
    }
    CHECK(problem(AgeProblem::ProgramMissing, [] { Age("/nonexistent").generate(AgeKeyType::X25519); }));
    CHECK(!Age("/nonexistent").available());
}

[[maybe_unused]] void test_memory(const Age &age) {
    const std::string hidden = hide(marker());
    std::string hidden_key;
    {
        Secret plain;
        for (int i = 0; i < 20000; ++i) plain.append(marker().view());
        const Secret key = age.generate(AgeKeyType::X25519), other = age.generate(AgeKeyType::X25519);
        std::vector<AgeIdentity> ids = parse_identities(key.view());
        hidden_key = hide(ids[0].key);
        const Secret sealed = age.encrypt(plain.view(), {ids[0].public_key}, AgeFormat::Armor);
        plain.clear();
        const AgeOpened o = age.decrypt(sealed.view(), {other.view(), key.view()});
        CHECK(o.identity == 1u && find_in_memory(hidden) >= 20000 && find_in_memory(hidden_key) >= 1);      // the search works
    }
    const int text = find_in_memory(hidden), key = find_in_memory(hidden_key);
    CHECK(text == 0 && key == 0);
    std::cout << "copies left in memory: plain text " << text << ", private key " << key << "\n";
}

// The part that strace watches.
int round_trip(const Age &age) {
    const Secret plain = marker();
    const Secret file = age.generate(AgeKeyType::Hybrid), other = age.generate(AgeKeyType::Hybrid);
    const std::string to = parse_identities(file.view())[0].public_key;
    const Secret sealed = age.encrypt(plain.view(), {to}, AgeFormat::Armor);
    age.identity_files(file.view());
    return age.decrypt(sealed.view(), {other.view(), file.view()}).plain == plain ? 0 : 1;
}

void test_strace(const fs::path &dir) {
    if (!have("strace")) { std::cerr << "SKIP: no strace\n"; return; }
    const std::string log = (dir / "strace").string(), self = fs::read_symlink("/proc/self/exe").string();
    // The leak checker cannot work under strace.
    const std::string out = sh("ASAN_OPTIONS=detect_leaks=0 strace -f -v -yy -s 100000 -o " + log + " " + self + " --round-trip");
    CHECK(out.empty());
    if (!out.empty()) std::cerr << out.substr(0, 2000) << "\n";
    std::ifstream in(log);
    const std::string text = "marker.plain.text.";
    int programs = 0, through_pipes = 0;
    for (std::string line; std::getline(in, line);) {
        const bool secret = line.contains(text) || line.contains("AGE-SECRET-KEY-PQ-1");
        if (line.contains("execve(")) {
            CHECK(!secret);
            if (line.contains("bundled-age")) { ++programs; CHECK(line.contains("], [], ") || line.contains("], [] ") || line.contains("], [])")); }   // empty environment
        }
        // Nobody opens a file for writing.
        if (line.contains("open") && !line.contains("/dev/null")) CHECK(!line.contains("O_WRONLY") && !line.contains("O_RDWR") && !line.contains("O_CREAT"));
        if (!secret) continue;
        const bool ok = (line.contains("read(") || line.contains("write(") || line.contains("resumed>")) && (line.contains("<pipe:[") || line.contains("resumed>"));
        CHECK(ok);
        if (!ok) std::cerr << "  " << line.substr(0, 300) << "\n";
        through_pipes += ok;
    }
    // Two new keys, encrypt, public key, decrypt, and one question about which key it was.
    CHECK(programs == 6 && through_pipes >= 10);
    std::cout << "strace: " << programs << " programs, " << through_pipes << " lines with a secret, all on pipes\n";
}

int large(const Age &age) {
    const KeyPair k = new_key(age, AgeKeyType::X25519), other = new_key(age, AgeKeyType::X25519);
    const auto peak = [] { rusage u{}; getrusage(RUSAGE_SELF, &u); return u.ru_maxrss / 1024; };
    // RUSAGE_CHILDREN would count this process's own memory, which the child
    // shares until execve. So the child is watched from outside.
    const std::string children = "/proc/self/task/" + std::to_string(gettid()) + "/children";
    const auto timed = [&](const char *what, const std::function<void()> &f) {
        const auto start = std::chrono::steady_clock::now();
        long in_age = 0;
        {
            const std::jthread watch([&](const std::stop_token &done) {
                for (; !done.stop_requested(); std::this_thread::sleep_for(2ms)) {
                    const std::string proc = "/proc/" + std::to_string(std::atoi(slurp(children).c_str()));
                    if (!slurp(proc + "/comm").starts_with("bundled-age")) continue;
                    const std::string status = slurp(proc + "/status");
                    if (const std::size_t at = status.find("VmHWM:"); at != status.npos) in_age = std::max(in_age, std::atol(status.c_str() + at + 6) / 1024);
                }
            });
            f();
        }
        const std::chrono::duration<double> took = std::chrono::steady_clock::now() - start;
        std::cout << what << ": " << took.count() << " s, peak so far " << peak() << " MB here, " << in_age << " MB in age\n";
    };
    const std::string plain = noise(kMaxAgePlain);
    std::cout << "plain text: " << plain.size() << " bytes, " << peak() << " MB here\n";
    for (const AgeFormat format : {AgeFormat::Binary, AgeFormat::Armor}) {
        std::cout << (format == AgeFormat::Armor ? "armored\n" : "binary\n");
        Secret sealed;
        timed("  encrypt", [&] { sealed = age.encrypt(plain, {k.public_key}, format); });
        AgeOpened o;
        timed("  decrypt", [&] { o = age.decrypt(sealed.view(), {other.file.view(), k.file.view()}); });
        CHECK(o.plain.view() == plain && o.identity == 1u);
        o = {};
        timed("  wrong key", [&] { CHECK(problem(AgeProblem::WrongKey, [&] { age.decrypt(sealed.view(), {other.file.view()}); })); });
        sealed.data()[sealed.size() - 100] ^= 1;
        timed("  damaged at the end", [&] { CHECK(problem(AgeProblem::Damaged, [&] { age.decrypt(sealed.view(), {k.file.view()}); })); });
    }
    CHECK(problem(AgeProblem::TooBig, [&] { age.encrypt(plain + "x", {k.public_key}, AgeFormat::Binary); }));
    std::cout << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed != 0;
}

} // namespace

int main(int argc, char **argv) {
    const rlimit none{0, 0};
    setrlimit(RLIMIT_CORE, &none);
    if (!forbid_network() || !network_is_forbidden()) { std::cerr << "no network filter\n"; return 1; }
    // The desktop's picture loader looks for this very answer, see forbid_network().
    errno = 0;
    CHECK(unshare(CLONE_NEWUSER) == -1 && errno == EPERM);
    errno = 0;
    CHECK(syscall(SYS_clone, SIGCHLD | CLONE_NEWNS | CLONE_NEWUSER | CLONE_NEWNET, nullptr, nullptr, nullptr, 0UL) == -1 && errno == EPERM);
    const Age age;
    const std::string mode = argc > 1 ? argv[1] : "";
    if (mode == "--round-trip") return round_trip(age);

    test_text();
    if (mode.empty()) test_pipe();
    if (!age.available()) {
        std::cerr << "no age programs: run tools/fetch_programs.py\n" << g_passed << " passed, " << g_failed << " failed\n";
        return g_failed ? 1 : kSkipped;
    }
    if (mode == "--large") return large(age);

    std::string name = "/tmp/npwage.XXXXXX";
    const fs::path dir = mkdtemp(name.data());
    // The command line version is called by its own name.
    const std::string folder = (dir / "bin").string(), here = fs::read_symlink("/proc/self/exe").parent_path().string();
    fs::create_directory(folder);
    fs::create_symlink(here + "/bundled-age", folder + "/age");
    fs::create_symlink(here + "/bundled-age-keygen", folder + "/age-keygen");
#ifndef __SANITIZE_ADDRESS__                   // its shadow memory is terabytes long
    test_memory(age);
#endif
    test_age(age, folder, dir);
    test_strace(dir);
    fs::remove_all(dir);
    std::cout << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed != 0;
}
