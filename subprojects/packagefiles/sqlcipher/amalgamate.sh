#!/bin/sh
# Usage: amalgamate.sh <SQLCipher sources> <output folder> <C compiler...>
# Writes sqlite3.c, sqlite3.h and shell.c with the project's own makefile. That
# needs make and a C compiler, no Tcl: the sources bring a small interpreter.
# The hashes below show that the result does not depend on the machine.
# After an update: run it, look at what changed, then put in the new hashes.
set -eu
export LC_ALL=C TZ=UTC
source=$1 out=$2; shift 2
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
out=$(cd "$out" && pwd)
# Their makefile refuses paths with a space, so it gets a copy without any.
cp -R "$source" "$work/src"
mkdir "$work/build"; cd "$work/build"
unset CFLAGS CPPFLAGS LDFLAGS MAKEFLAGS MFLAGS MAKELEVEL
export CC="$*" CC_FOR_BUILD="$*"
{ "$work/src/configure" --disable-tcl && make sqlite3.c shell.c; } > log 2>&1 || { tail -30 log >&2; exit 1; }
sha256sum -c - >&2 <<SUMS || { echo "The amalgamation of SQLCipher is not the expected one." >&2; exit 1; }
0f8237c71c862d8d57fbc93cfda5e275d19b5f40730b01290737cd86a133d319  sqlite3.c
7112a45d5602ab2c4e2905b4ca64999fbc27a878a86b46d19251d078ad36eee6  sqlite3.h
40c836f6ab3cce92ff34adc3f0ebbf1c807df11a056c164d981f8a528b572aae  shell.c
SUMS
cp sqlite3.c sqlite3.h shell.c "$out/"
