// SPDX-License-Identifier: BSD-3-Clause
// Writes a vault full of made-up data, for screenshots and manual tests.
#include "vault.hpp"
#include <filesystem>
#include <iostream>
using namespace npw;

static Fields F(std::string name, std::string descr = "", std::string icon = "", std::vector<std::string> tags = {}, std::string expires = "") {
    Fields f;
    f.name = std::move(name); f.descr = std::move(descr); f.icon = std::move(icon); f.tags = std::move(tags); f.expires = std::move(expires);
    return f;
}

int main(int argc, char **argv) {
    if (argc != 2) { std::cerr << "usage: make_demo NEW.npw\n"; return 2; }
    std::filesystem::remove(argv[1]);
    auto v = Vault::create(argv[1]);
    const Id pgp = v->add(kRoot, F("PGP", "根密鑰，只在冷機使用", "e:🔑"));
    v->add(pgp, F("Alice 主鑰", "", "e:🔑", {"根密鑰"}), Kind::File, std::string(5400, 'x'));
    v->add(pgp, F("吊銷證書", "另有一份在保險箱", "e:🚫", {"根密鑰"}), Kind::File, std::string(900, 'y'));
    const Id accounts = v->add(kRoot, F("帳號", "", "e:🏠"));
    const Id ms = v->add(accounts, F("Microsoft", "個人帳號，用戶名 alice@example.org。\n恢復密鑰同時存了文字版和 PDF 原件。", "e:🪟", {"個人", "恢復密鑰"}, "2027-02-10"));
    const Id pw = v->add(ms, F("密碼"), Kind::Password, "old-one");
    v->set_content(pw, Kind::Password, "correct-horse&battery");
    v->add(ms, F("恢復密鑰"), Kind::Memo, "ABCDE-12345-FGHIJ-67890\nKLMNO-54321-PQRST-09876");
    v->add(ms, F("恢復密鑰.pdf"), Kind::File, std::string(86000, 'z'));
    const Id old = v->add(ms, F("舊裝置", "", "", {}, "2026-11-01"));
    v->add(old, F("筆電"), Kind::Memo, "序號 123");
    v->add(accounts, F("Google", "", "e:🔍", {"個人"}));
    const Id codes = v->add(kRoot, F("Codes", "", "e:⏱️"));       // the key of RFC 6238
    const std::string key = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    v->add(codes, F("GitHub"), Kind::Otp, "otpauth://totp/GitHub:alice@example.org?secret=" + key + "&digits=8");
    v->add(codes, F("Steam"), Kind::Otp, "otpauth://totp/Steam:alice?secret=" + key + "&encoder=steam");
    v->add(codes, F("Bank"), Kind::Otp, "otpauth://hotp/Bank:alice?secret=" + key + "&counter=1");
    const Id backup = v->add(kRoot, F("備份", "", "e:💾"));
    v->add(backup, F("日常密碼.kdbx"), Kind::File, std::string(1 << 20, 'k'));
    const Id people = v->add(kRoot, F("收件人", "", "e:👥"));
    v->add(people, F("Bob", "2026-12 當面核對過指紋", "e:👤", {"家人"}));
}
