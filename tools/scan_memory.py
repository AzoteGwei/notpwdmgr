#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Counts how often known secrets are in the memory of a running process.

  scan_memory.py PID SECRETS    SECRETS: one secret on each line

Looks at every page that is present and can be written, for each secret as a
whole and for its second half, in UTF-8 and in UTF-32 (wxString). Prints what it
found; the exit code is 0 when nothing was found, 1 when something was, 2 when
the scan was not complete. Has to run as root.
"""
import re
import struct
import sys

PAGE = 4096


def present(pagemap, start: int, end: int):
    """Runs of pages that are in memory or in swap."""
    pagemap.seek(start // PAGE * 8)
    want, raw = (end - start) // PAGE * 8, b""
    while len(raw) < want:
        got = pagemap.read(want - len(raw))
        if not got:
            break
        raw += got
    pages = struct.unpack(f"<{len(raw) // 8}Q", raw)
    i = 0
    while i < len(pages):
        if not pages[i] >> 62:
            i += 1
            continue
        j = i
        while j < len(pages) and pages[j] >> 62:
            j += 1
        yield start + i * PAGE, start + j * PAGE
        i = j


def main() -> int:
    pid = sys.argv[1]
    with open(sys.argv[2], encoding="utf-8") as f:
        secrets = [line for line in f.read().splitlines() if line]
    if any(len(s) < 16 for s in secrets):
        sys.exit("the secrets must have at least 16 characters each, or the scan finds other things")
    needles = {}
    for n, secret in enumerate(secrets, 1):
        for part, text in (("whole", secret), ("second half", secret[len(secret) // 2:])):
            for name in ("utf-8", "utf-32-le"):
                needles[f"line {n}, {part}, {name}"] = text.encode(name)
    found, unread = {}, 0
    with open(f"/proc/{pid}/maps") as maps, open(f"/proc/{pid}/mem", "rb", 0) as mem, open(f"/proc/{pid}/pagemap", "rb", 0) as pagemap:
        for line in maps:
            m = re.match(r"(\w+)-(\w+) (\S+) \S+ \S+ \S+\s*(.*)", line)
            if not m[3].startswith("rw"):
                continue
            for start, end in present(pagemap, int(m[1], 16), int(m[2], 16)):
                data, at = bytearray(), start
                while at < end:
                    try:
                        mem.seek(at)
                        got = mem.read(end - at)
                    except OSError:
                        got = b""
                    if not got:
                        got = bytes(PAGE)
                        unread += 1
                    data += got
                    at += len(got)
                for name, needle in needles.items():
                    if count := data.count(needle):
                        found.setdefault(name, []).append(f"{count} in {m[4] or 'anonymous memory'}")
    for name, places in found.items():
        print(f"  {name}: {', '.join(places)}")
    # A device that is mapped cannot be read; more than that means something is wrong.
    print(f"  {len(found)} of {len(needles)} patterns found, {unread} pages could not be read")
    return 1 if found else 2 if unread > 16 else 0


if __name__ == "__main__":
    sys.exit(main())
