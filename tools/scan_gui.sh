#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# Drives the real program, then looks for passwords, memos and passphrases that
# it left in its memory. Takes about a minute and has to run as root, because it
# reads another process's memory.
#
#   tools/scan_gui.sh [BINARY]        default: build/notpwdmgr, with -Dallocator=mimalloc
#
#   NPW_DISPLAY=:<number>   the virtual display, default :94
#   NPW_SCAN_DIR=<folder>   must not exist yet. Keeps screenshots, logs and the
#                           made-up secrets; else they are gone at the end
#
# A scan of what is on the screen has to find something: else the clicks went
# to the wrong place, and the zeros afterwards would mean nothing.
#
# Needs Xvfb, openbox, xdotool, ImageMagick and a C compiler. To scan another
# state, add a paragraph like the ones at the end.
set -euo pipefail
cd "$(dirname "$0")/.."
bin=$(realpath "${1:-build/notpwdmgr}")
build=$(dirname "$bin")
# GTK can prefer the desktop Wayland socket over the virtual display.
unset WAYLAND_DISPLAY
export GDK_BACKEND=x11
export DISPLAY=${NPW_DISPLAY:-:94} NO_AT_BRIDGE=1 LANG=C.UTF-8 GTK_IM_MODULE=gtk-im-context-simple
if [ -n "${NPW_SCAN_DIR:-}" ]; then mkdir "$NPW_SCAN_DIR"; dir=$(realpath "$NPW_SCAN_DIR"); else dir=$(mktemp -d); fi
mkdir "$dir/config" "$dir/home"
export XDG_CONFIG_HOME=$dir/config HOME=$dir/home NPW_CLOCK=$dir/clock
started=() bad=0
# shellcheck disable=SC2329
finish() {
    for p in "${started[@]}"; do kill "$p" 2>/dev/null || true; done
    [ -n "${NPW_SCAN_DIR:-}" ] || rm -rf "${dir:?}"
}
trap finish EXIT

ninja -C "$build" make_scan_vault >/dev/null
${CC:-cc} -shared -fPIC -O1 -o "$dir/boot_clock.so" tests/boot_clock.c
if ! xdotool getmouselocation >/dev/null 2>&1; then
    Xvfb "$DISPLAY" -screen 0 1300x860x24 >/dev/null 2>&1 & started+=($!); sleep 1
    openbox >/dev/null 2>&1 & started+=($!); sleep 1
fi

front() { xdotool windowmove "$(xdotool getactivewindow)" 0 0; sleep .5; }
key() { xdotool key "$@"; sleep .4; }
click() { xdotool mousemove "$1" "$2" click 1; sleep .6; }
shot() { import -window root "$dir/$name-$1.png"; }
ahead() { echo "$1" >"$dir/clock"; }          # seconds; 301 is a long pause
start() {   # NAME [-]     "-": a bare vault
    name=$1; shift
    # Letters only, so that every keyboard layout can type them.
    python3 -I - >"$dir/$name.secrets" <<'P'
import secrets, string
for n in (40, 44, 44, 24):
    print("".join(secrets.choice(string.ascii_letters) for _ in range(n)))
P
    ahead 0
    "$build/make_scan_vault" "$dir/$name.npw" "$dir/$name.secrets" "$@"
    LD_PRELOAD=$dir/boot_clock.so "$bin" "$dir/$name.npw" >"$dir/$name.log" 2>&1 & pid=$!; started+=("$pid")
    sleep 4; front
    if [ $# = 0 ]; then type_passphrase
    elif [ "$(xdotool getwindowname "$(xdotool getactivewindow)")" = notpwdmgr ]; then key Tab Return; fi     # the machine is online
    sleep 1.5; front
}
type_passphrase() { xdotool type --delay 20 "$(sed -n 4p "$dir/$name.secrets")"; key Return; sleep 1.5; }
scan() {    # found:N|nothing WHAT        N: this line of the secrets has to be there
    local want=$1 rc=0 out; shift
    out=$(python3 -I tools/scan_memory.py "$pid" "$dir/$name.secrets") || rc=$?
    printf '%s\n' "$name: $*" "$out"
    case $want$rc in
    found:?1) grep -q "line ${want#found:}, whole" <<<"$out" && return ;;
    nothing0) return ;;
    esac
    echo "  WRONG: expected $want"; bad=1
}
stop() { kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; }
# These depend on the layout and the language. "found" notices when they miss.
password() { click 60 105; click 1067 256; }
copy_password() { click 1133 256; }
memo_in_window() { click 60 130; key F2; sleep 1; }

start bare -
password; shot password; scan found:1 "password shown"
memo_in_window; shot memo; scan found:2 "memo in the edit window"
key Escape; key ctrl+w; sleep 1; shot closed
scan nothing "vault closed"
stop

start menu
password; shot password; scan found:1 "password shown"
key ctrl+l; sleep 1; shot locked
scan nothing "locked from the menu"
stop

start pause
password; copy_password; shot password; scan found:1 "password shown and copied"
memo_in_window; shot memo; scan found:2 "memo in the edit window"
ahead 301; sleep 2; shot locked
scan nothing "locked after a pause"
stop

exit $bad
