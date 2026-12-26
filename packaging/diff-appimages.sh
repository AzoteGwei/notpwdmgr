#!/bin/bash
# diff-appimages.sh A B OUTPUT_FOLDER: writes what differs between two AppImages.
# Runs in the "diff" target of packaging/Containerfile. The files are only
# unpacked, never started. Exit status: 0 same, 1 different.
set -euo pipefail
a=$(realpath "$1") b=$(realpath "$2"); mkdir -p "$3"; out=$(realpath "$3")
cmp "$a" "$b" && exit 0
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
for side in a b; do
    # The squashfs image follows the runtime, an ELF file that ends with its
    # section header table.
    offset=$(LC_ALL=C readelf -h "${!side}" | awk '/Start of section headers/ {o = $5} /Size of section headers/ {s = $5}
        /Number of section headers/ {n = $5} END {print o + s * n}')
    head -c "$offset" "${!side}" > "$work/$side.runtime"
    unsquashfs -quiet -no-progress -o "$offset" -d "$work/$side" "${!side}"
    unsquashfs -o "$offset" -lln -UTC "${!side}" > "$work/$side.list"
    unsquashfs -o "$offset" -s "${!side}" > "$work/$side.superblock"
done
status=0
diffoscope --text "$out/diffoscope.txt" --html "$out/diffoscope.html" "$work/a" "$work/b" || status=$?
[ "$status" -le 1 ] || echo "diffoscope failed with status $status" >&2
for part in runtime superblock list; do
    diff -a -u "$work/a.$part" "$work/b.$part" > "$out/$part.diff" || true
done
head -c 20000 "$out/superblock.diff" "$out/list.diff" "$out/diffoscope.txt" 2>/dev/null || true
exit 1
