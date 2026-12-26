#!/bin/bash
# One check of ci.yml: test, sanitize or tidy. Runs in the "ci" target of
# packaging/Containerfile, or on any machine that has the same tools:
#   docker build --target ci -t npw-ci -f packaging/Containerfile packaging
#   docker run --rm -v "$PWD:/src:ro" npw-ci /src/packaging/ci.sh test
set -euo pipefail
cd "$(dirname "$0")/.."
export CC=${CC:-gcc-14} CXX=${CXX:-g++-14}
# The source may be read-only, and Meson unpacks subprojects into it.
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
tar c --exclude=./assets --exclude=./programs --exclude=./dist --exclude=./deps --exclude='./build*' --exclude=./.git . | tar x -C "$work"
cd "$work"
# Without these the tests of icons and age would only be skipped.
fetch() { python3 tools/fetch_assets.py; python3 tools/fetch_programs.py; }
case ${1:-} in
test)
    fetch
    meson setup build
    meson compile -C build
    meson test -C build --print-errorlogs
    ;;
sanitize)
    fetch
    meson setup build -Dallocator=system -Db_sanitize=address,undefined -Db_lundef=false
    meson compile -C build
    UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 meson test -C build --print-errorlogs
    ;;
tidy)
    # Strict: any warning that .clang-tidy leaves on is an error. To accept one,
    # turn it off there and write down why.
    meson setup build -Dallocator=system
    run-clang-tidy -quiet -p build -warnings-as-errors='*' "$work/(src|tests)/.*"
    ;;
*)
    echo "usage: $0 test|sanitize|tidy" >&2; exit 2
    ;;
esac
