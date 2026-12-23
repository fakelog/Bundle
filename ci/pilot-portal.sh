#!/usr/bin/env bash
# Invoked only after pilot-host verified the release and the external portal-fixture pin.
set -euo pipefail
[[ $# == 2 && $(id -u) != 0 ]]
repo=$(cd "$(dirname "$0")/.." && pwd)
cli=$(realpath -- "$1")
file=$(realpath -- "$2")
d=$(mktemp -d)
cleanup(){
    # Never delete through a live portal mount. The private D-Bus session
    # normally unmounts it on exit. Report failure if it outlives the trial.
    for _ in {1..100}; do
        if ! mountpoint -q "$d/runtime/doc"; then
            rm -rf --one-file-system -- "$d"
            return
        fi
        sleep .05
    done
    return 1
}
trap cleanup EXIT
export HOME="$d/home" XDG_RUNTIME_DIR="$d/runtime" XDG_DATA_HOME="$d/data"
export XDG_CONFIG_HOME="$d/config" XDG_CACHE_HOME="$d/cache" XDG_STATE_HOME="$d/state"
export QT_QPA_PLATFORM=wayland WAYLAND_DISPLAY=wayland-bundle-pilot
export XDG_CURRENT_DESKTOP=KDE KDE_FULL_SESSION=true XDG_MENU_PREFIX=plasma-
export QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1 QT_ACCESSIBILITY=1 LIBGL_ALWAYS_SOFTWARE=1
export LC_ALL=C.UTF-8 LANGUAGE=en
unset DISPLAY DBUS_SESSION_BUS_ADDRESS
mkdir -m700 "$HOME" "$XDG_RUNTIME_DIR"
timeout --kill-after=5s 155s dbus-run-session -- bash -se -- "$repo" "$cli" "$file" <<'SESSION'
set -euo pipefail
repo=$1; cli=$2; file=$3
kwin_wayland --virtual --width 800 --height 600 --no-lockscreen --socket "$WAYLAND_DISPLAY" >"$HOME/kwin.log" 2>&1 &
kwin=$!
grant=
trap 'if [[ -n $grant ]]; then kill "$grant" 2>/dev/null || true; fi; kill "$kwin" 2>/dev/null || true; wait || true' EXIT
for _ in {1..300}; do
    if [[ -S $XDG_RUNTIME_DIR/$WAYLAND_DISPLAY ]] && wayland-info >"$HOME/wayland.log" 2>/dev/null; then
        break
    fi
    sleep .05
done
grep -q wl_output "$HOME/wayland.log"
"$cli" verify "$file"
"$cli" inspect --manifest "$file" | python3 -c '
import json,sys
m=json.load(sys.stdin)
sys.exit(0 if m.get("id")=="org.example.PilotPortal" and m.get("entrypoint")=="AppRun" else 1)'
hash=$("$cli" permissions "$file" | awk 'NR==1 {print $2}')
[[ $hash =~ ^[a-f0-9]{64}$ ]]
# Exercise the installed trusted path; the fixture remains data, not a host executable.
launch=("$cli" --internal-pinned-v1 "$hash" "$file")
"${launch[@]}" denied
printf '%s\n' bundle-local-pilot-document >"$HOME/pilot-selected.txt"
timeout 30 "$cli" grant "$file" documents &
grant=$!
python3 "$repo/tests/portal-ui.py" "$hash" "$HOME/pilot-selected.txt"
wait "$grant"; grant=
[[ $("${launch[@]}" allowed) == bundle-pilot-document-read ]]
"$cli" revoke "$file" documents
"${launch[@]}" denied
SESSION
trap - EXIT
cleanup
