#!/bin/bash
# Builds dist/notpwdmgr-<version>-x86_64.AppImage. Same inputs, same bytes.
# DEPS is the folder that tools/build-deps.sh and tools/build-openssl.sh filled.
# The C library and compiler of the build machine go into the result, so use
# packaging/reproduce.sh, which runs this in a pinned container, for a release.
set -euo pipefail
umask 022
export LC_ALL=C.UTF-8 TZ=UTC
cd "$(dirname "$0")/.."
DEPS=$(realpath "${DEPS:?set DEPS to the folder with wx, appimagetool and runtime-x86_64}")
export CC=${CC:-gcc-14} CXX=${CXX:-g++-14} SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-1798243200}
sha256sum -c - <<SUMS
e8c1169c4af66c3184d7ee110713d4be04befe671fa358e2c1591ee840553b03  $DEPS/appimagetool
617aa77314d57c8b8e4fae9c3f0b35af7b30d5529cb69e98f64f92510ed98a46  $DEPS/runtime-x86_64
SUMS
python3 tools/fetch_assets.py
python3 tools/fetch_programs.py
# Meson only warns about these, which is right for a build to try things out.
for program in age age-keygen sq; do
    [ -x "programs/$program" ] || { echo "programs/$program is missing; for sq run tools/build-sq.sh" >&2; exit 1; }
done
work=$(mktemp -d); chmod 755 "$work"; trap 'rm -rf "$work"' EXIT
mkdir -p "$work/build"
rel=$(realpath --relative-to="$work/build" "$PWD")
printf "[binaries]\nwx-config = '%s'\n" "$DEPS/wx/bin/wx-config" > "$work/native.ini"
map="-ffile-prefix-map=$PWD=. -ffile-prefix-map=$rel=. -ffile-prefix-map=$work=. -ffile-prefix-map=$DEPS=deps"
export PKG_CONFIG_PATH="$DEPS/openssl/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
signing=()
if [ -n "${NPW_SIGNING_IDENTITY:-}${NPW_SIGNING_ISSUER:-}" ]; then
    signing=("-Dsigning_identity=${NPW_SIGNING_IDENTITY:-}" "-Dsigning_issuer=${NPW_SIGNING_ISSUER:-}")
fi
CFLAGS="$map" CXXFLAGS="$map" meson setup "$work/build" . --prefix=/usr --native-file "$work/native.ini" -Dstatic_deps=true "${signing[@]}"
meson compile -C "$work/build"
meson test -C "$work/build" --print-errorlogs
app="$work/AppDir"
meson install -C "$work/build" --destdir "$app" --strip --skip-subprojects
if grep -qaF "$PWD/" "$app/usr/bin/notpwdmgr" || { [ "$rel" != . ] && grep -qaF "$rel/" "$app/usr/bin/notpwdmgr"; }; then
    echo "notpwdmgr contains the source path $PWD" >&2
    exit 1
fi
for program in age age-keygen sq; do cmp "programs/$program" "$app/usr/libexec/notpwdmgr/$program"; done
version=$("$app/usr/bin/notpwdmgr" --version | cut -d' ' -f2)
ln -s usr/bin/notpwdmgr "$app/AppRun"
# Not cp: it would copy the permissions of the checkout, which follow the umask.
install -m 644 packaging/notpwdmgr.desktop packaging/notpwdmgr.png "$app/"
mkdir -p dist
out="dist/notpwdmgr-$version-x86_64.AppImage"
ARCH=x86_64 "$DEPS/appimagetool" --appimage-extract-and-run --no-appstream --runtime-file "$DEPS/runtime-x86_64" "$app" "$out"
(cd dist && sha256sum "$(basename "$out")" | tee "$(basename "$out").sha256")
