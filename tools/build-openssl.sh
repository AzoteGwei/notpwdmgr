#!/bin/bash
# Fills $DEPS/openssl with a static libcrypto, for builds that check their own
# signature (-Dsigning_identity, see DEVELOPMENT_SIGNING.md). Other builds do
# not need it. Same inputs, same bytes. The version is the current long-term
# support series; only what src/signature_verify.cpp uses is left in, and the
# parts that could load code, read a configuration or open a socket are out.
#   --fetch-only  download and check, build nothing; a later run needs no network
#   NPW_MIRROR    see tools/build-deps.sh
set -euo pipefail
umask 022
DEPS=$(realpath -m "${DEPS:?set DEPS to the folder that tools/build-deps.sh fills}")
export CC=${CC:-gcc-14} SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-1798243200} LC_ALL=C.UTF-8 TZ=UTC
version=3.5.10
sha256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
mkdir -p "$DEPS"; cd "$DEPS"
[ -f "openssl/built-$sha256" ] && { echo "openssl $version is already built"; exit 0; }
for url in "" ${NPW_MIRROR:+"${NPW_MIRROR%/}/openssl.tar.gz"} \
    "https://github.com/openssl/openssl/releases/download/openssl-$version/openssl-$version.tar.gz"; do
    if [ -n "$url" ]; then
        echo "get $url"
        curl -fsSL --retry 3 -o openssl.tar.gz.part "$url" || continue
        mv openssl.tar.gz.part openssl.tar.gz
    fi
    [ -f openssl.tar.gz ] || continue
    echo "$sha256  openssl.tar.gz" | sha256sum -c - && break
    rm openssl.tar.gz
done
[ -f openssl.tar.gz ] || { echo "openssl.tar.gz: no address gave a file with SHA-256 $sha256" >&2; exit 1; }
[ "${1:-}" = --fetch-only ] && exit 0
rm -rf opensslsrc openssl; mkdir -p opensslsrc/b openssl/lib/pkgconfig openssl/include
tar xzf openssl.tar.gz -C opensslsrc --strip-components=1
cd opensslsrc/b
cf=(); [ "$(uname -m)" = x86_64 ] && cf=(-fcf-protection=full)
# The library records its folders and the compiler's options, so no path of this
# machine may be in them, not even in -ffile-prefix-map. The sources are named
# by relative paths anyway.
../Configure "linux-$(uname -m)" --prefix=/usr --libdir=lib --openssldir=/nonexistent --release \
    no-shared no-module no-dso no-engine no-legacy no-autoload-config no-apps no-tests no-docs \
    no-sock no-dgram no-http no-ssl no-tls no-dtls no-quic no-ocsp no-cmp no-cms no-ct no-comp no-ui-console \
    no-deprecated no-thread-pool no-default-thread-pool no-ec2m no-ml-kem no-ml-dsa no-slh-dsa no-argon2 no-aria \
    no-bf no-blake2 no-camellia no-cast no-chacha no-cmac no-des no-dh no-dsa no-gost no-idea no-md4 no-mdc2 \
    no-ocb no-poly1305 no-psk no-rc2 no-rc4 no-rfc3779 no-rmd160 no-scrypt no-seed no-siphash no-siv no-sm2 \
    no-sm3 no-sm4 no-srp no-srtp no-whirlpool \
    -O2 -fPIC -ffunction-sections -fdata-sections -fstack-protector-strong -fstack-clash-protection "${cf[@]}" > configure.log
make -j"${JOBS:-$(nproc)}" build_generated libcrypto.a > make.log 2>&1 || { tail -30 make.log; exit 1; }
if grep -qaF "$DEPS/" libcrypto.a; then echo "libcrypto.a contains the path $DEPS" >&2; exit 1; fi
cp libcrypto.a "$DEPS/openssl/lib/"
cp -R ../include/openssl "$DEPS/openssl/include/"
cp include/openssl/*.h "$DEPS/openssl/include/openssl/"
cat > "$DEPS/openssl/lib/pkgconfig/libcrypto.pc" <<PC
prefix=\${pcfiledir}/../..
Name: OpenSSL-libcrypto
Description: OpenSSL cryptography library
Version: $version
Libs: -L\${prefix}/lib -lcrypto
Libs.private: -pthread
Cflags: -I\${prefix}/include
PC
touch "$DEPS/openssl/built-$sha256"
