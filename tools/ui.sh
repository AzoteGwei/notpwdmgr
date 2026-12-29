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
# GTK can prefer the desktop Wayland socket over the virtual display.
unset WAYLAND_DISPLAY
export GDK_BACKEND=x11
export DISPLAY=${NPW_DISPLAY:-:93}
state=/tmp/npw-ui-${DISPLAY#:} vault=/dev/shm/npw-ui-${DISPLAY#:}.npw
export NO_AT_BRIDGE=1 XDG_CONFIG_HOME=$state/config LANG=C.UTF-8
front() { xdotool windowmove "$(xdotool getactivewindow)" 0 0; sleep .4; }
# A number alone may belong to another program by now, for example after the
# machine was started again. Together with the start time it is unique until then.
begun() { [ -r "/proc/$1/stat" ] && sed 's/.*) //' "/proc/$1/stat" 2>/dev/null | cut -d' ' -f20; }
note() { echo "$2 $(begun "$2") $(cat /proc/sys/kernel/random/boot_id)" >"$state/$1.pid"; }
end() {
    local pid start boot
    if [ -f "$state/$1.pid" ]; then
        read -r pid start boot <"$state/$1.pid" || true
        if [ -n "$start" ] && [ "$(begun "$pid")" = "$start" ] && [ "$boot" = "$(cat /proc/sys/kernel/random/boot_id)" ]; then kill "$pid" 2>/dev/null || true; fi
    fi
    rm -f "$state/$1.pid"
}
cmd=${1:?see the top of this file}; shift
case $cmd in
start)
    bin=$(realpath "${1:-build/notpwdmgr}"); mkdir -p "$XDG_CONFIG_HOME/gtk-3.0"; "$0" stop
    printf '[Settings]\ngtk-cursor-blink=false\n' >"$XDG_CONFIG_HOME/gtk-3.0/settings.ini"      # two shots of one state are equal
    if [ $# -gt 1 ]; then cp "$2" "$vault"
    else meson compile -C build make_demo >/dev/null; build/make_demo "$vault" "${NPW_LANG:-en}"; fi
    if ! xdotool getmouselocation >/dev/null 2>&1; then
        setsid Xvfb "$DISPLAY" -screen 0 1300x860x24 >/dev/null 2>&1 & note xvfb $!; sleep 1
        setsid openbox >/dev/null 2>&1 & note openbox $!; sleep 1
    fi
    setsid "$bin" --lang "${NPW_LANG:-en}" "$vault" >"$state/log" 2>&1 & note program $!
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
