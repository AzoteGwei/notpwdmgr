#!/bin/bash
# Use the "integration" target for integration and "ci" for the other checks.
# Also runs on any machine that has the same tools:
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
integration)
    # The interoperability and tracing cases are optional in developer builds.
    for tool in gpg gpg-agent gpgconf ssh-keygen strace; do
        command -v "$tool" || { echo "Integration requires $tool" >&2; exit 1; }
    done
    python3 tools/fetch_programs.py
    export DEPS="$work/deps" OUT="$work/programs"
    tools/build-sq.sh fetch
    tools/build-sq.sh
    # The notepad test invokes age by name as well as through the bundled path.
    export PATH="$OUT:$PATH"
    require_ok() {
        local dir=$1; shift
        # Meson treats exit 77 as success. Check each required result explicitly.
        python3 - "$dir/meson-logs/testlog.json" "$@" <<'PY'
import json, sys

with open(sys.argv[1]) as log:
    results = {t["name"].split(":")[-1]: t["result"] for t in map(json.loads, log)}
for name in sys.argv[2:]:
    if results.get(name) != "OK":
        sys.exit(f"Required integration test {name} ({sys.argv[1]}): {results.get(name, 'missing')}")
PY
    }
    meson setup build -Dprograms="$OUT"
    required=(age pgp keys ssh-sig notepad)
    meson test -C build --print-errorlogs "${required[@]}"
    require_ok build "${required[@]}"
    meson setup build-asan -Dallocator=system -Db_sanitize=address,undefined -Db_lundef=false -Dprograms="$OUT"
    meson compile -C build-asan
    UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 meson test -C build-asan --print-errorlogs "${required[@]}"
    require_ok build-asan "${required[@]}"
    ;;
sanitize)
    fetch
    meson setup build -Dallocator=system -Db_sanitize=address,undefined -Db_lundef=false
    meson compile -C build
    UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 meson test -C build --print-errorlogs
    ;;
tidy)
    tools/tidy.sh
    ;;
*)
    echo "usage: $0 test|sanitize|tidy|integration" >&2; exit 2
    ;;
esac
