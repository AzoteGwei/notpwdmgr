// SPDX-License-Identifier: BSD-3-Clause
#include "../src/guard.hpp"
#include "../src/ssh_sig.hpp"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <sstream>

using namespace npw;
namespace fs = std::filesystem;

namespace {

int g_failed = 0, g_passed = 0;
#define CHECK(x) do { if (x) ++g_passed; else { ++g_failed; std::cerr << "FAIL " << __LINE__ << ": " #x "\n"; } } while (0)

bool problem(SshProblem want, const std::function<void()> &f, const std::vector<std::size_t> &which = {}) {
    try {
        f();
    } catch (const SshError &e) {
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
    CHECK(problem(SshProblem::NotSignature, [&] { ssh.verify(data, "hello", {kKey}); }));
    CHECK(problem(SshProblem::BadKey, [&] { ssh.verify(data, kSignature, {kKey, "hello"}); }, {1}));
    CHECK(problem(SshProblem::ProgramMissing, [&] { SshSig("/nonexistent").verify(data, kSignature, {kKey}); }));
    CHECK(problem(SshProblem::Failed, [&] { SshSig("/bin/false").verify(data, kSignature, {kKey}); }));      // not a verdict
}

} // namespace

int main() {
    if (!forbid_network() || !network_is_forbidden()) { std::cerr << "no network filter\n"; return 1; }
    test_text();
    const SshSig ssh;
    if (ssh.available()) {
        std::string name = "/tmp/npwssh.XXXXXX";
        const fs::path dir = mkdtemp(name.data());
        test_verify(ssh, dir);
        fs::remove_all(dir);
    } else {
        std::cerr << "SKIP: no ssh-keygen\n";
    }
    std::cout << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed != 0;
}
