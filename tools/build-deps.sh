#!/bin/bash
# Fills $DEPS with a static wxWidgets, appimagetool and the AppImage runtime.
# Every download is checked against the SHA-256 below.
#   --fetch-only  download and check, build nothing; a later run needs no network
#   NPW_MIRROR    base URL of a copy of these files, tried before the original
#                 addresses. The hash decides, so the mirror need not be trusted.
set -euo pipefail
umask 022
DEPS=$(realpath -m "${DEPS:?set DEPS to an empty folder}")
export CC=${CC:-gcc-14} CXX=${CXX:-g++-14} SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-1798243200} LC_ALL=C.UTF-8 TZ=UTC
mkdir -p "$DEPS"; cd "$DEPS"
get() {  # name sha256 url
    local url
    for url in "" ${NPW_MIRROR:+"${NPW_MIRROR%/}/$1"} "$3"; do  # "": what is already here
        if [ -n "$url" ]; then
            echo "get $url"
            curl -fsSL --retry 3 -o "$1.part" "$url" || continue
            mv "$1.part" "$1"
        fi
        [ -f "$1" ] || continue
        echo "$2  $1" | sha256sum -c - && return
        rm "$1"
    done
    echo "$1: no address gave a file with SHA-256 $2" >&2
    exit 1
}
get wx.tar.bz2 a62719bb5e1dcc41c1a6fc1eecd499c7ee8521f70402c7b1bb3342a1e16344e0 \
    https://github.com/wxWidgets/wxWidgets/releases/download/v3.2.12/wxWidgets-3.2.12.tar.bz2
# These two projects only publish a moving "continuous" release, so one day these
# addresses will serve other files and only NPW_MIRROR will work.
get appimagetool e8c1169c4af66c3184d7ee110713d4be04befe671fa358e2c1591ee840553b03 \
    https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-x86_64.AppImage
get runtime-x86_64 617aa77314d57c8b8e4fae9c3f0b35af7b30d5529cb69e98f64f92510ed98a46 \
    https://github.com/AppImage/type2-runtime/releases/download/continuous/runtime-x86_64
chmod +x appimagetool
[ "${1:-}" = --fetch-only ] && exit 0
[ -x wx/bin/wx-config ] && { echo "wx is already built"; exit 0; }
rm -rf wxsrc; mkdir wxsrc; tar xjf wx.tar.bz2 -C wxsrc --strip-components=1
mkdir wxsrc/b; cd wxsrc/b
flags="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIC -ffile-prefix-map=$DEPS=deps"
../configure --prefix="$DEPS/wx" --disable-shared --enable-unicode --with-gtk=3 --disable-debug --disable-debug_info \
    --enable-optimise --with-libpng=builtin --with-zlib=builtin --with-expat=builtin --with-regex=builtin \
    --with-libjpeg=no --with-libtiff=no --without-opengl --without-libnotify --without-libmspack --without-gtkprint \
    --without-gnomevfs --without-xtest --disable-uiactionsim --disable-secretstore --disable-sockets \
    --disable-protocols --disable-protocol --disable-url --disable-fs_inet --disable-webrequest --disable-mediactrl \
    --disable-webview --disable-stc --disable-ribbon --disable-propgrid --disable-aui --disable-xrc --disable-richtext \
    --disable-html --disable-printarch --disable-ipc --disable-joystick --disable-sound --disable-help \
    --without-subdirs --disable-tests CXXFLAGS="$flags" CFLAGS="${flags/-D_FORTIFY_SOURCE=3 /}"
# wx compiles its prefix in, as a place to look for translations and plug-ins.
# $DEPS there would change the result with the folder, and make the program load
# files from a path that only exists on the build machine.
sed -i 's|^#define wxINSTALL_PREFIX .*|#define wxINSTALL_PREFIX "/usr"|' lib/wx/include/*/wx/setup.h
grep -q '^#define wxINSTALL_PREFIX "/usr"$' lib/wx/include/*/wx/setup.h
make -j"$(nproc)"
make install
