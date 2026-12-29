#!/bin/bash
# Runs inside the container, in the root of the source; started by reproduce.sh.
#   fetch  downloads everything into the source tree and deps/, checked by hash
#   build  makes the AppImage from that; run it without a network
set -euo pipefail
umask 022
cd "$(dirname "$0")/.."
export DEPS="$PWD/deps" HOME="${TMPDIR:-/tmp}"
case ${1:-} in
fetch)
    tools/build-deps.sh --fetch-only
    tools/build-openssl.sh --fetch-only
    python3 tools/fetch_assets.py
    python3 tools/fetch_programs.py
    DEPS="$DEPS/sq" tools/build-sq.sh fetch
    meson subprojects download
    ;;
build)
    tools/build-deps.sh > deps/build.log 2>&1 || { tail -n 50 deps/build.log; exit 1; }
    tools/build-openssl.sh > deps/openssl.log 2>&1 || { tail -n 50 deps/openssl.log; exit 1; }
    DEPS="$DEPS/sq" tools/build-sq.sh > deps/sq.log 2>&1 || { tail -n 50 deps/sq.log; exit 1; }
    packaging/build-appimage.sh
    # The reference build and ordinary CI runs only need the binary.
    # Local reproduction and tagged releases also package the source.
    if [ "${NPW_APPIMAGE_ONLY:-0}" = 1 ]; then exit 0; fi
    OUT=dist DEPS="$DEPS/sq" tools/build-sq.sh source
    (cd dist && for f in sq-*-source.tar.xz; do sha256sum "$f" > "$f.sha256"; done)
    ;;
*)
    echo "usage: $0 fetch|build" >&2; exit 2
    ;;
esac
