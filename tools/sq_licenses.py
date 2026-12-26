#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Write licenses/sq.txt from the sources that tools/build-sq.sh fetched.

Usage: DEPS=... tools/sq_licenses.py
"""
import html
import json
import os
import pathlib
import re
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEPS = pathlib.Path(os.environ["DEPS"]).resolve()
TARGET = "x86_64-unknown-linux-gnu"
FEATURES = ["--manifest-path", str(DEPS / "sq/Cargo.toml"), "--locked", "--offline", "--no-default-features", "--features", "crypto-openssl"]
RULE = "\n" + "=" * 79 + "\n"
NAMES = ("licen", "copying", "copyright", "notice", "unlicense")
HEAD = """\
sq {sq} (Sequoia PGP), https://gitlab.com/sequoia-pgp/sequoia-sq
A separate program; nothing of it is linked into notpwdmgr. It is under the
LGPL, version 2 or later. The notpwdmgr contributors CHANGED it, and the crate
sqz inside it, on 2026-12-26: tools/sq.patch in the source of notpwdmgr says how.

Its source is
  https://static.crates.io/crates/sequoia-sq/sequoia-sq-{sq}.crate
  https://github.com/openssl/openssl/releases/download/openssl-{openssl}/openssl-{openssl}.tar.gz
  and the crates below, https://static.crates.io/crates/NAME/NAME-VERSION.crate
"tools/build-sq.sh source" puts all of it, with the patch and the script that
builds it, into one archive. That archive belongs beside every release that
contains sq. You may change sq and put your own in place of it.

Inside the program:
  OpenSSL {openssl}, Apache-2.0
  the Rust standard library {rust}, MIT OR Apache-2.0
  libgcc_eh of GCC, GPL-3.0-or-later WITH GCC-exception-3.1
  SQLite, public domain
{crates}
The texts follow, each once. "OR" leaves the choice to you.
"""


def plain(page: str) -> str:
    text = html.unescape(re.sub(r"<[^>]+>", "", page))
    return "\n".join(line.strip() for line in text.splitlines() if line.strip())


def cargo(*args: str) -> str:
    env = os.environ | {"CARGO_HOME": str(DEPS / "cargo"), "PATH": f"{DEPS}/rust/bin:{os.environ['PATH']}"}
    return subprocess.run(["cargo", *args], env=env, check=True, capture_output=True, text=True).stdout


def version(name: str) -> str:
    text = (ROOT / "tools/build-sq.sh").read_text()
    return text.split(f"{name}=", 1)[1].split()[0]


def main() -> None:
    tree = cargo("tree", *FEATURES, "--target", TARGET, "-e", "normal,no-proc-macro", "--prefix", "none", "--format", "{p}")
    used = {tuple(line.split()[:2]) for line in tree.splitlines() if line}
    packages = json.loads(cargo("metadata", *FEATURES, "--format-version", "1", "--filter-platform", TARGET))["packages"]
    texts: dict[str, tuple[str, list[str]]] = {}
    lines = []

    def add(owner: str, text: str) -> None:
        text = "\n".join(line.rstrip() for line in text.splitlines()).strip()
        # The same words with other line ends are the same text.
        texts.setdefault(" ".join(text.split()), (text, []))[1].append(owner)

    add("sq", (DEPS / "sq/LICENSE.txt").read_text())
    for p in sorted(packages, key=lambda p: (p["name"], p["version"])):
        if (p["name"], "v" + p["version"]) not in used or p["name"] == "sequoia-sq":
            continue
        name = f"{p['name']} {p['version']}"
        lines.append(f"  {name}, {p['license'] or 'see below'}\n")
        folder = pathlib.Path(p["manifest_path"]).parent
        found = [f for f in sorted(folder.iterdir()) if f.is_file() and f.name.lower().startswith(NAMES)]
        for f in found:
            add(name, f.read_text(errors="replace"))
        if not found:
            add(name, f"No license text in the crate, which declares {p['license']}.\n" + "\n".join(p["authors"]))
    add("OpenSSL", (DEPS / "openssl/LICENSE.txt").read_text())
    rust = DEPS / "rust/share/doc/rust"
    for name in ("MIT", "Apache-2.0"):
        add(f"the Rust standard library, and crates that declare {name} without its text", (rust / f"licenses/{name}.txt").read_text())
    for name in ("GPL-3.0-or-later", "GCC-exception-3.1"):
        add("libgcc_eh", (rust / f"licenses/{name}.txt").read_text())
    # What the library is made of. The page is the only place with all of it.
    about, *others = (rust / "COPYRIGHT-library.html").read_text().split("<h3>")
    about = plain(about[about.index("<h1"):])
    for other in others:
        blocks = re.findall(r"<pre>(.*?)</pre>", other, flags=re.S)
        name = plain(other.split("</h3>", 1)[0]).lstrip("\N{PACKAGE} ")
        for block in blocks:
            add(f"{name} (Rust library)", html.unescape(block))
        if not blocks:
            add(f"{name} (Rust library)", plain(other.split("</h3>", 1)[1]))
    add("the Rust standard library", about)

    out = HEAD.format(sq=version("SQ"), openssl=version("OPENSSL"), rust=version("RUST"), crates="".join(lines))
    for text, owners in texts.values():
        out += f"{RULE}{', '.join(dict.fromkeys(owners))}:\n\n{text}\n"
    (ROOT / "licenses/sq.txt").write_text(out)
    print(len(lines), "crates,", len(texts), "texts,", len(out), "bytes")


if __name__ == "__main__":
    main()
