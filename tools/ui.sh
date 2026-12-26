#!/bin/bash
# Drives the real program on a virtual X display, with a demo vault in memory.
#   tools/ui.sh start [BINARY]      start it (default build/notpwdmgr) and pass the "online" warning
#   tools/ui.sh click X Y [BUTTON]  key NAME...   type TEXT   shot FILE.png   sql QUERY   stop
# Needs Xvfb, openbox, xdotool, ImageMagick, sqlite3. The window is moved to 0,0.
set -euo pipefail
cd "$(dirname "$0")/.."
export DISPLAY=${NPW_DISPLAY:-:93} NO_AT_BRIDGE=1 XDG_CONFIG_HOME=/tmp/npw-ui/config LANG=C.UTF-8
vault=/dev/shm/npw-ui.npw
front() { xdotool windowmove "$(xdotool getactivewindow)" 0 0; sleep .4; }
cmd=${1:?see the top of this file}; shift
case $cmd in
start)
    bin=$(realpath "${1:-build/notpwdmgr}"); mkdir -p /tmp/npw-ui; "$0" stop
    meson compile -C build make_demo >/dev/null; build/make_demo "$vault"
    if ! xdotool getmouselocation >/dev/null 2>&1; then
        setsid Xvfb "$DISPLAY" -screen 0 1300x860x24 >/dev/null 2>&1 & echo $! >/tmp/npw-ui/xvfb.pid; sleep 1
        setsid openbox >/dev/null 2>&1 & sleep 1
    fi
    setsid "$bin" "$vault" >/tmp/npw-ui/log 2>&1 & echo $! >/tmp/npw-ui/pid
    sleep 4; front; xdotool mousemove 315 115 click 1; sleep 1.5; front
    xdotool getwindowname "$(xdotool getactivewindow)" ;;
click) xdotool mousemove "$1" "$2" click "${3:-1}"; sleep .6 ;;
key) xdotool key "$@"; sleep .5 ;;
type) xdotool type --delay 15 "$1"; sleep .3 ;;
shot) import -window root "$1" ;;
sql) sqlite3 "$vault" "$1" ;;
stop) [ -f /tmp/npw-ui/pid ] && kill "$(cat /tmp/npw-ui/pid)" 2>/dev/null; rm -f /tmp/npw-ui/pid; true ;;
*) echo "unknown command $cmd" >&2; exit 2 ;;
esac
