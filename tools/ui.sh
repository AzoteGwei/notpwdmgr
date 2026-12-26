#!/bin/bash
# Drives the real program on a virtual X display, with a demo vault in memory.
#   tools/ui.sh start [BINARY [VAULT]]  start it (default build/notpwdmgr) and pass the "online" warning.
#                                       It opens a new demo vault, or a copy of VAULT.
#                                       NPW_LANG=zh_TW (or zh_CN) makes the demo in that language
#   tools/ui.sh click X Y [BUTTON]  key NAME...   type TEXT   shot FILE.png   sql QUERY   stop
#   tools/ui.sh quit                    stop, and the display as well
# Needs Xvfb, openbox, xdotool, ImageMagick, sqlite3. The window is moved to 0,0.
# Several can run at a time, each with its own NPW_DISPLAY=:<number>.
set -euo pipefail
cd "$(dirname "$0")/.."
export DISPLAY=${NPW_DISPLAY:-:93}
state=/tmp/npw-ui-${DISPLAY#:} vault=/dev/shm/npw-ui-${DISPLAY#:}.npw
export NO_AT_BRIDGE=1 XDG_CONFIG_HOME=$state/config LANG=C.UTF-8
front() { xdotool windowmove "$(xdotool getactivewindow)" 0 0; sleep .4; }
end() { [ -f "$state/$1.pid" ] && kill "$(cat "$state/$1.pid")" 2>/dev/null; rm -f "$state/$1.pid"; }
cmd=${1:?see the top of this file}; shift
case $cmd in
start)
    bin=$(realpath "${1:-build/notpwdmgr}"); mkdir -p "$XDG_CONFIG_HOME/gtk-3.0"; "$0" stop
    printf '[Settings]\ngtk-cursor-blink=false\n' >"$XDG_CONFIG_HOME/gtk-3.0/settings.ini"      # two shots of one state are equal
    if [ $# -gt 1 ]; then cp "$2" "$vault"
    else meson compile -C build make_demo >/dev/null; build/make_demo "$vault" "${NPW_LANG:-en}"; fi
    if ! xdotool getmouselocation >/dev/null 2>&1; then
        setsid Xvfb "$DISPLAY" -screen 0 1300x860x24 >/dev/null 2>&1 & echo $! >"$state/xvfb.pid"; sleep 1
        setsid openbox >/dev/null 2>&1 & echo $! >"$state/openbox.pid"; sleep 1
    fi
    setsid "$bin" --lang "${NPW_LANG:-en}" "$vault" >"$state/log" 2>&1 & echo $! >"$state/program.pid"
    sleep 4; front; xdotool key Tab space; sleep 1.5; front      # not by the mouse: the button moves with the language
    xdotool getwindowname "$(xdotool getactivewindow)" ;;
click) xdotool mousemove "$1" "$2" click "${3:-1}"; sleep .6 ;;
key) xdotool key "$@"; sleep .5 ;;
type) xdotool type --delay 15 "$1"; sleep .3 ;;
shot) import -window root "$1" ;;
sql) sqlite3 "$vault" "$1" ;;
stop) end program; true ;;
quit) end program; end openbox; end xvfb; true ;;
*) echo "unknown command $cmd" >&2; exit 2 ;;
esac
