#!/usr/bin/env bash
set -euo pipefail
[[ $(id -u) != 0 ]]
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
export HOME="$d" XDG_RUNTIME_DIR="$d/runtime" XDG_CONFIG_HOME="$d/config" XDG_DATA_HOME="$d/data" XDG_CACHE_HOME="$d/cache" XDG_STATE_HOME="$d/state"
mkdir -m700 "$XDG_RUNTIME_DIR"
export LIBGL_ALWAYS_SOFTWARE=1 QT_QPA_PLATFORM=wayland WAYLAND_DISPLAY=wayland-bundle
dbus-run-session -- bash -se <<'SESSION'
kwin_wayland --virtual --no-lockscreen --socket "$WAYLAND_DISPLAY" >"$HOME/kwin.log" 2>&1 &
pid=$!
trap 'kill "$pid" || true; wait "$pid" || true' EXIT
for i in {1..80}; do
    if [[ -S $XDG_RUNTIME_DIR/$WAYLAND_DISPLAY ]]; then break; fi
    sleep .05
done
tail -10 "$HOME/kwin.log"
wayland-info >"$HOME/protocols"
head -4 "$HOME/protocols"
bundle=$PWD/target/debug/bundle
mkdir "$HOME/gui"
c++ -fPIC -std=c++17 tests/gui/main.cpp -o "$HOME/gui/AppRun" $(pkg-config --cflags --libs Qt6Widgets)
file="$HOME/org.demo.bundle"
"$bundle" pack "$HOME/gui" -o "$file" wayland >/dev/null
"$bundle" grant "$file" wayland
"$bundle" run "$file"
"$file"
grep -c exposed "$HOME"/state/bundle/*/config/visible | grep -x 2
echo "GUI exposed twice"
"$bundle" revoke "$file" wayland
if "$bundle" run "$file"; then exit 1; fi
echo "Wayland revocation OK"
SESSION
