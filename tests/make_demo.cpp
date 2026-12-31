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

// The demo in one language. The names of products and people are the same in all.
struct Words {
    std::string pgp_descr, alice, root_tag, revocation, revocation_descr, accounts, microsoft_descr, personal, recovery,
        password, old_device, laptop, serial, codes, backup, daily, recipients, bob_descr, family;
};

static Words words(const std::string &language) {
    if (language == "zh_TW")
        return {.pgp_descr = "主金鑰只在離線電腦上使用", .alice = "Alice 的主金鑰", .root_tag = "主金鑰", .revocation = "撤銷憑證", .revocation_descr = "另有一份在保險箱",
                .accounts = "帳號", .microsoft_descr = "個人帳號，使用者名稱為 alice@example.org。\n復原金鑰已儲存為文字，並保留原始 PDF。", .personal = "個人", .recovery = "復原金鑰",
                .password = "密碼", .old_device = "舊裝置", .laptop = "筆電", .serial = "序號 123", .codes = "驗證碼", .backup = "備份", .daily = "日常密碼",
                .recipients = "收件人", .bob_descr = "2026-12 當面核對過指紋", .family = "家人"};
    if (language == "zh_CN")
        return {.pgp_descr = "主密钥只在离线电脑上使用", .alice = "Alice 的主密钥", .root_tag = "主密钥", .revocation = "撤销证书", .revocation_descr = "另有一份在保险箱",
                .accounts = "账号", .microsoft_descr = "个人账号，用户名 alice@example.org。\n恢复密钥同时存了文字版和 PDF 原件。", .personal = "个人", .recovery = "恢复密钥",
                .password = "密码", .old_device = "旧设备", .laptop = "笔记本电脑", .serial = "序列号 123", .codes = "验证码", .backup = "备份", .daily = "日常密码",
                .recipients = "收件人", .bob_descr = "2026-12 当面核对过指纹", .family = "家人"};
    return {.pgp_descr = "Primary keys for use on the offline computer only", .alice = "Alice's primary key", .root_tag = "primary key", .revocation = "Revocation certificate",
            .revocation_descr = "Another copy is in the safe", .accounts = "Accounts",
            .microsoft_descr = "Personal account, user name alice@example.org.\nThe recovery key is stored as text and as the original PDF.", .personal = "personal",
            .recovery = "Recovery key", .password = "Password", .old_device = "Old devices", .laptop = "Laptop", .serial = "Serial number 123", .codes = "Codes",
            .backup = "Backup", .daily = "Everyday passwords", .recipients = "Recipients", .bob_descr = "Compared the fingerprint in person, 2026-12", .family = "family"};
}

int main(int argc, char **argv) {
    const std::string language = argc > 2 ? argv[2] : "en";
    if (argc < 2 || argc > 4 || (language != "en" && language != "zh_TW" && language != "zh_CN")) {
        std::cerr << "usage: make_demo NEW.npw [en|zh_TW|zh_CN [PASSPHRASE]]\n";
        return 2;
    }
    const Words w = words(language);
    std::filesystem::remove(argv[1]);
    auto v = argc == 4 ? Vault::create(argv[1], argv[3]) : Vault::create(argv[1]);
    v->set_setting("language", language);      // the program opens it in this language
    const Id pgp = v->add(kRoot, F("PGP", w.pgp_descr, "e:🔑"));
    v->add(pgp, F(w.alice, "", "e:🔑", {w.root_tag}), Kind::File, std::string(5400, 'x'));
    v->add(pgp, F(w.revocation, w.revocation_descr, "e:🚫", {w.root_tag}), Kind::File, std::string(900, 'y'));
    const Id accounts = v->add(kRoot, F(w.accounts, "", "e:🏠"));
    const Id ms = v->add(accounts, F("Microsoft", w.microsoft_descr, "e:🪟", {w.personal, w.recovery}, "2027-02-10"));
    const Id pw = v->add(ms, F(w.password), Kind::Password, "old-one");
    v->set_content(pw, Kind::Password, "correct-horse&battery");
    v->add(ms, F(w.recovery), Kind::Memo, "ABCDE-12345-FGHIJ-67890\nKLMNO-54321-PQRST-09876");
    v->add(ms, F(w.recovery + ".pdf"), Kind::File, std::string(86000, 'z'));
    const Id old = v->add(ms, F(w.old_device, "", "", {}, "2026-11-01"));
    v->add(old, F(w.laptop), Kind::Memo, w.serial);
    v->add(accounts, F("Google", "", "e:🔍", {w.personal}));
    const Id codes = v->add(kRoot, F(w.codes, "", "e:⏱️"));       // the key of RFC 6238
    const std::string key = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    v->add(codes, F("GitHub"), Kind::Otp, "otpauth://totp/GitHub:alice@example.org?secret=" + key + "&digits=8");
    v->add(codes, F("Steam"), Kind::Otp, "otpauth://totp/Steam:alice?secret=" + key + "&encoder=steam");
    v->add(codes, F("Bank"), Kind::Otp, "otpauth://hotp/Bank:alice?secret=" + key + "&counter=1");
    const Id backup = v->add(kRoot, F(w.backup, "", "e:💾"));
    v->add(backup, F(w.daily + ".kdbx"), Kind::File, std::string(1 << 20, 'k'));
    const Id people = v->add(kRoot, F(w.recipients, "", "e:👥"));
    v->add(people, F("Bob", w.bob_descr, "e:👤", {w.family}));
}
