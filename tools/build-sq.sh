#!/bin/bash
# Builds sq (Sequoia PGP) with OpenSSL 4 inside, and puts it into $OUT.
#
#   DEPS=~/npw-sq tools/build-sq.sh fetch     # needs the network
#   DEPS=~/npw-sq tools/build-sq.sh           # does not; 15 minutes with -j2
#   DEPS=~/npw-sq tools/build-sq.sh source    # everything but the compiler, for the release
#
# There is no official binary of sq that uses OpenSSL. The archives below are
# checked against a SHA-256; the crate of sq contains the Cargo.lock with the
# SHA-256 of every other crate. Needs a C compiler, perl, make, patch,
# capnproto and libclang (Debian: libclang1-18 libclang-common-18-dev). The last
# two only generate code, nothing of them is in sq.
#
# After changing a version: read the NEWS of sequoia-sq, run
# tests/test_pgp.cpp, which knows the words of sq's messages, and make
# licenses/sq.txt again with tools/sq_licenses.py.
set -euo pipefail
umask 022
ROOT=$(cd "$(dirname "$0")/.." && pwd)
DEPS=$(realpath -m "${DEPS:?set DEPS to an empty folder}")
OUT=$(realpath -m "${OUT:-$ROOT/programs}")
JOBS=${JOBS:-2}
SQ=1.5.1 SQZ=0.2.0 OPENSSL=4.1.1 RUST=1.100.1 TARGET=x86_64-unknown-linux-gnu
export CC=${CC:-gcc-14} CXX=${CXX:-g++-14} SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-1798243200} LC_ALL=C.UTF-8 TZ=UTC

mkdir -p "$DEPS"; cd "$DEPS"
export CARGO_HOME=$DEPS/cargo CARGO_TARGET_DIR=$DEPS/target PATH=$DEPS/rust/bin:$PATH
features=(--manifest-path "$DEPS/sq/Cargo.toml" --locked)

get() {  # name sha256 url
    [ -f "$1" ] || curl -fsSL --retry 3 -o "$1" "$3"
    echo "$2  $1" | sha256sum -c -
}
if [ "${1:-}" = fetch ]; then
    get sequoia-sq.crate 4595a9049928871805149af80f27311fa7c735e3dfe53c91f738e04cddf195f1 \
        "https://static.crates.io/crates/sequoia-sq/sequoia-sq-$SQ.crate"
    get sqz.crate eeec8b2ed5986dcf3527643c788cad9f37911ed18eba3a3843ca8d3f65b76a3d \
        "https://static.crates.io/crates/sqz/sqz-$SQZ.crate"
    get openssl.tar.gz cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62 \
        "https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL/openssl-$OPENSSL.tar.gz"
    get rust.tar.xz cf0d1dc00dbccc0bc63ec0bdb3da8bafe3e969cb3fbfa36dc5e6205467a50fea \
        "https://static.rust-lang.org/dist/rust-$RUST-$TARGET.tar.xz"
    rm -rf sq rust rustsrc; mkdir -p sq/sqz rustsrc
    tar xzf sequoia-sq.crate -C sq --strip-components=1
    # Inside sq, or the path of this folder would change what the compiler makes.
    tar xzf sqz.crate -C sq/sqz --strip-components=1
    patch -p1 --no-backup-if-mismatch <"$ROOT/tools/sq.patch"
    tar xJf rust.tar.xz -C rustsrc --strip-components=1
    rustsrc/install.sh --prefix="$DEPS/rust" --components=rustc,cargo,"rust-std-$TARGET" --disable-ldconfig >/dev/null
    rm -rf rustsrc
    cargo fetch "${features[@]}" --target "$TARGET"
    exit
fi
if [ "${1:-}" = source ]; then
    # The LGPL asks for this beside every copy of the program.
    mkdir -p "$OUT"
    tar cJf "$OUT/sq-$SQ-source.tar.xz" --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$SOURCE_DATE_EPOCH" --mode=go=rX,u+w \
        --transform="s,^,sq-$SQ-source/," sequoia-sq.crate sqz.crate openssl.tar.gz cargo/registry/cache cargo/registry/index -C "$ROOT" tools/build-sq.sh tools/sq.patch
    sha256sum "$OUT/sq-$SQ-source.tar.xz"
    exit
fi

# OpenSSL reads no configuration file and loads no module: everything it can do
# is inside. "no-module" also puts the old ciphers of the legacy provider in.
if [ ! -f openssl/lib/libcrypto.a ]; then
    rm -rf openssl opensslsrc; mkdir opensslsrc
    tar xzf openssl.tar.gz -C opensslsrc --strip-components=1
    (
        cd opensslsrc
        # These paths and flags end up in the library. None may name $DEPS.
        ./Configure linux-x86_64 --prefix=/nonexistent --libdir=lib --openssldir=/nonexistent \
            no-shared no-module no-apps no-tests no-docs no-autoload-config \
            -O2 -fPIC -fstack-protector-strong -D_FORTIFY_SOURCE=3
        make -j"$JOBS" build_libs
        make install_dev DESTDIR="$PWD/out"
        cp LICENSE.txt out/nonexistent/
        mv out/nonexistent "$DEPS/openssl"
    ) >openssl.log 2>&1 || { tail -40 openssl.log; exit 1; }
    rm -rf opensslsrc
fi

export OPENSSL_DIR=$DEPS/openssl OPENSSL_STATIC=1 OPENSSL_NO_VENDOR=1
export CFLAGS="-O2 -fPIC -fstack-protector-strong -ffile-prefix-map=$DEPS=/npw"

# The crate for SQLite brings its source, but sq asks for the one of the system.
mkdir -p sqlite
if [ ! -f sqlite/libsqlite3.a ]; then
    # shellcheck disable=SC2086
    "$CC" $CFLAGS -DSQLITE_OMIT_LOAD_EXTENSION -DSQLITE_THREADSAFE=1 -c cargo/registry/src/*/libsqlite3-sys-*/sqlite3/sqlite3.c -o sqlite/sqlite3.o
    ar rcsD sqlite/libsqlite3.a sqlite/sqlite3.o
fi
export SQLITE3_LIB_DIR=$DEPS/sqlite SQLITE3_STATIC=1 SQLITE3_NO_PKG_CONFIG=1

# Rust links with "cc", which the container does not have.
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=$CC
# Rust always asks for libgcc_s by name. Give it the static one instead.
mkdir -p gcc
echo 'GROUP ( -lgcc_eh -lgcc -lc )' >gcc/libgcc_s.so
export RUSTFLAGS="--remap-path-prefix=$DEPS=/npw -Cstrip=symbols -Clink-arg=-Wl,-z,relro,-z,now,--build-id=none -Clink-arg=-L$DEPS/gcc"
export CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_OPT_LEVEL=s
# Without the default features there is no network command, see sq.patch.
cargo build "${features[@]}" --release --target "$TARGET" --no-default-features --features crypto-openssl --bin sq -j"$JOBS"

mkdir -p "$OUT"
install -m 755 "$CARGO_TARGET_DIR/$TARGET/release/sq" "$OUT/sq"
"$OUT/sq" version 2>&1 | grep -F "OpenSSL $OPENSSL" || { echo "sq does not use OpenSSL $OPENSSL"; exit 1; }
if ldd "$OUT/sq" | grep -vE 'linux-vdso|lib(c|m)\.so|ld-linux'; then echo "sq needs more than glibc"; exit 1; fi
sha256sum "$OUT/sq"
