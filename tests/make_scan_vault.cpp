// SPDX-License-Identifier: BSD-3-Clause
// For tools/scan_gui.sh: a vault whose content is in SECRETS, a file with four
// lines: password, first and second line of a memo, passphrase. The passphrase
// makes it an encrypted vault; "-" as the last argument leaves it bare.
#include "vault.hpp"
#include <fstream>
#include <iostream>
#include <string>
using namespace npw;

int main(int argc, char **argv) {
    if (argc != 3 && argc != 4) { std::cerr << "usage: make_scan_vault NEW.npw SECRETS [-]\n"; return 2; }
    std::ifstream f(argv[2]);
    std::string password, first, second, passphrase;
    std::getline(f, password);
    std::getline(f, first);
    std::getline(f, second);
    std::getline(f, passphrase);
    if (passphrase.empty()) { std::cerr << "SECRETS needs four lines\n"; return 2; }
    const auto v = argc == 4 ? Vault::create(argv[1]) : Vault::create(argv[1], passphrase);
    Fields x;
    x.name = "a";
    v->add(kRoot, x, Kind::Password, password);
    x.name = "b";
    v->add(kRoot, x, Kind::Memo, first + "\n" + second + "\nlast line\n");
}
