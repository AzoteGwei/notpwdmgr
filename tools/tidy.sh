#!/bin/bash
# clang-tidy over src/ and tests/. Any warning is an error; see .clang-tidy.
#   tools/tidy.sh                  everything (takes many minutes)
#   tools/tidy.sh vault gtk.cpp    only files whose path contains one of these words
#   BUILD=dir   Meson's folder, default build-tidy; made if missing
#   JOBS=n      default: one for each core
set -euo pipefail
cd "$(dirname "$0")/.."
build=${BUILD:-build-tidy}
[ -f "$build/compile_commands.json" ] ||
    CC=${CC:-gcc-14} CXX=${CXX:-g++-14} meson setup "$build" -Dallocator=system
ninja -C "$build" build.ninja > /dev/null      # else a stale list of files
# The sources include headers that the build makes, such as sqlite3.h.
mapfile -t made < <(ninja -C "$build" -t targets all | sed -n 's/^\(.*\.h\(pp\)\?\): CUSTOM_COMMAND.*/\1/p')
[ ${#made[@]} = 0 ] || ninja -C "$build" "${made[@]}" > /dev/null
# The first version that knows a check may bring new warnings, so prefer 18.
run=$(command -v run-clang-tidy-18 || command -v run-clang-tidy)
for word in "$@"; do      # a misspelled one would look like a file without warnings
    grep '^ *"file": ' "$build/compile_commands.json" | grep -E '/(src|tests)/' | grep -F -e "$word" > /dev/null ||
        { echo "no file in src/ or tests/ has \"$word\" in its path" >&2; exit 2; }
done
words=$(IFS='|'; echo "$*")
# Its output has a line for every file, and counts of warnings in system headers.
"$run" -quiet -j "${JOBS:-$(nproc)}" -p "$build" -warnings-as-errors='*' \
    "$PWD/(?=(src|tests)/).*(${words//./\\.}).*" 2> >(grep -v 'warnings\? .*generated\.$' >&2) | { grep -v '^clang-tidy' || true; }
