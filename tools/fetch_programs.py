#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Fill ./programs with the programs listed in tools/programs.lock.

They are official binaries, checked against a SHA-256 and shipped unchanged.
Only the members named in WANTED leave the archive.
"""
import hashlib
import pathlib
import sys
import tarfile
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "programs"
CACHE = OUT / "cache"
WANTED = {"age-v": ["age/age", "age/age-keygen"]}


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


def main() -> None:
    CACHE.mkdir(parents=True, exist_ok=True)
    for line in (ROOT / "tools" / "programs.lock").read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        name, sha256, url = line.split()
        members = next(m for prefix, m in WANTED.items() if name.startswith(prefix))
        with tarfile.open(fetch(name, sha256, url)) as tar:
            for member in members:
                info = tar.getmember(member)
                if not info.isfile():
                    sys.exit(f"{name}: {member} is not a plain file")
                out = OUT / pathlib.PurePath(member).name
                out.unlink(missing_ok=True)
                out.write_bytes(tar.extractfile(info).read())
                out.chmod(0o755)
                print(out.relative_to(ROOT))


if __name__ == "__main__":
    main()
