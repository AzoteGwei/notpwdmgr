#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Fill ./assets with the fonts and icons listed in tools/assets.lock.

Every download is checked against its SHA-256. The icons go into one SQLite
file, icons.db: icon(pack, name, svg), so that the program opens one file
instead of thousands. The output is the same bytes every time for the same
lock file and the same SQLite version.
"""
import hashlib
import pathlib
import sqlite3
import sys
import tarfile
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
CACHE, OUT = ROOT / "assets" / "cache", ROOT / "assets"


def fetch(name: str, sha256: str, url: str) -> pathlib.Path:
    path = CACHE / name
    if not path.exists():
        print("download", name)
        with urllib.request.urlopen(url, timeout=120) as r:
            path.write_bytes(r.read())
    got = hashlib.sha256(path.read_bytes()).hexdigest()
    if got != sha256:
        path.unlink()
        sys.exit(f"{name}: SHA-256 is {got}, expected {sha256}")
    return path


def svgs(archive: pathlib.Path, folder: str) -> dict[str, str]:
    out = {}
    with tarfile.open(archive) as tar:
        for m in tar:
            parts = m.name.split("/", 1)
            if m.isfile() and len(parts) == 2 and parts[1].startswith(folder) and m.name.endswith(".svg"):
                out[pathlib.PurePath(m.name).stem] = tar.extractfile(m).read().decode()
    if not out:
        sys.exit(f"{archive.name}: no icons in {folder}")
    return out


def main() -> None:
    CACHE.mkdir(parents=True, exist_ok=True)
    files = {}
    for line in (ROOT / "tools" / "assets.lock").read_text().splitlines():
        if line and not line.startswith("#"):
            name, sha256, url = line.split()
            files[name] = fetch(name, sha256, url)
            if name.endswith((".ttf", ".ttc")):
                (OUT / name).write_bytes(files[name].read_bytes())
    packs = {
        "twemoji": svgs(next(p for n, p in files.items() if n.startswith("twemoji-")), "assets/svg/"),
        "lucide": svgs(next(p for n, p in files.items() if n.startswith("lucide-")), "icons/"),
    }
    db = OUT / "icons.db"
    db.unlink(missing_ok=True)
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE icon(pack TEXT, name TEXT, svg TEXT NOT NULL, PRIMARY KEY(pack, name)) WITHOUT ROWID")
    for pack, icons in sorted(packs.items()):
        con.executemany("INSERT INTO icon VALUES(?,?,?)", ((pack, n, s) for n, s in sorted(icons.items())))
        print(pack, len(icons), "icons")
    con.commit()
    con.execute("VACUUM")
    con.close()


if __name__ == "__main__":
    main()
