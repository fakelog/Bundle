#!/usr/bin/env bash
set -euo pipefail
[[ $(id -u) != 0 ]]
d=$(mktemp -d)
cleanup(){
    for i in {1..100}; do
        if ! mountpoint -q "$d/runtime/doc"; then break; fi
        sleep .05
    done
    if mountpoint -q "$d/runtime/doc"; then echo "portal mount busy"; return 1; fi
    rm -rf --one-file-system -- "$d"
}
trap cleanup EXIT
export HOME="$d" XDG_RUNTIME_DIR="$d/runtime" XDG_CONFIG_HOME="$d/config" XDG_DATA_HOME="$d/data" XDG_CACHE_HOME="$d/cache" XDG_STATE_HOME="$d/state"
mkdir -m700 "$XDG_RUNTIME_DIR"
export QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1 QT_ACCESSIBILITY=1
export LIBGL_ALWAYS_SOFTWARE=1 QT_QPA_PLATFORM=wayland WAYLAND_DISPLAY=wayland-bundle
export XDG_MENU_PREFIX=plasma- XDG_CURRENT_DESKTOP=KDE KDE_FULL_SESSION=true
dbus-run-session -- bash -se <<'SESSION'
kwin_wayland --virtual --width 800 --height 600 --no-lockscreen --socket "$WAYLAND_DISPLAY" >"$HOME/kwin.log" 2>&1 &
pid=$!
trap 'kill "$pid" || true; wait "$pid" || true' EXIT
for i in {1..600}; do
    if [[ -S $XDG_RUNTIME_DIR/$WAYLAND_DISPLAY ]]; then break; fi
    sleep .05
done
tail -10 "$HOME/kwin.log"
for i in {1..100}; do
    if wayland-info >"$HOME/protocols" && grep -q wl_output "$HOME/protocols"; then break; fi
    sleep .1
done
grep wl_output "$HOME/protocols"
head -4 "$HOME/protocols"
bundle=$PWD/target/${PROFILE:-debug}/bundle
mkdir "$HOME/gui"
c++ -fPIC -std=c++17 tests/gui/main.cpp -o "$HOME/gui/AppRun" $(pkg-config --cflags --libs Qt6Widgets)
file="$HOME/org.demo.bundle"
"$bundle" pack "$HOME/gui" -o "$file" wayland >/dev/null
"$bundle" grant "$file" wayland
"$bundle" inspect "$file"
"$bundle" verify "$file"
if [[ ${BENCH:-0} == 1 ]]; then
    python3 tests/measure.py "$bundle" "$file" GUI
    exit 0
fi
"$bundle" --internal-open-v1 "$file" || { tail -40 "$HOME/kwin.log"; exit 1; }
"$file" || { tail -40 "$HOME/kwin.log"; exit 1; }
grep -c exposed "$HOME"/state/bundle/*/config/visible | grep -x 2
echo "GUI exposed twice"
"$bundle" install "$file"
desktop=$(find "$XDG_DATA_HOME/applications" -name 'os-medusa-bundle-*.desktop')
desktop-file-validate "$desktop"
[[ -s $XDG_DATA_HOME/icons/hicolor/scalable/apps/os-medusa-bundle.svg ]]
grep -q '^Icon=os-medusa-bundle$' "$desktop"
grep -F '/pinned/' "$desktop" | grep -F '/org.demo"'
desktop-file-validate "$XDG_DATA_HOME/applications/os-medusa-bundle.desktop"
printf '# v2 git bundle\n' > "$HOME/git.bundle"
kmimetypefinder "$file" | grep -x application/vnd.bundle.package
kmimetypefinder "$HOME/git.bundle" | grep -x application/x-git-bundle
gio info -a standard::content-type "$file" | grep application/vnd.bundle.package
gio info -a standard::content-type "$HOME/git.bundle" | grep application/x-git-bundle
kbuildsycoca6 --noincremental
c++ -fPIC -std=c++17 tests/gui/menu.cpp -o "$HOME/menu" -I/usr/include/KF6/KService -I/usr/include/KF6/KCoreAddons -lKF6Service -lKF6CoreAddons $(pkg-config --cflags --libs Qt6Core)
"$HOME/menu" "$(basename "$desktop")"
echo "KDE menu entry visible"
export KDE_APPLICATIONS_AS_SCOPE=0 KDE_APPLICATIONS_AS_SERVICE=0
kstart --application "$(basename "$desktop" .desktop)"
for i in {1..600}; do
    if grep -c exposed "$HOME"/state/bundle/*/config/visible | grep -qx 3; then break; fi
    sleep .05
done
if ! grep -c exposed "$HOME"/state/bundle/*/config/visible | grep -qx 3; then tail -25 "$HOME/kwin.log"; ps -eo pid,ppid,stat,comm | tail -30; exit 1; fi
grep -c exposed "$HOME"/state/bundle/*/config/visible | grep -x 3
echo "KDE application launch OK"
"$bundle" uninstall "$file"
[[ ! -f "$desktop" && -f "$file" ]]
[[ ! -f $XDG_DATA_HOME/icons/hicolor/scalable/apps/os-medusa-bundle.svg ]]
[[ ! -f $XDG_DATA_HOME/mime/packages/os-medusa-bundle.xml ]]
[[ ! -f $XDG_DATA_HOME/applications/os-medusa-bundle.desktop ]]
if ! grep -c exposed "$HOME"/state/bundle/*/config/visible | grep -qx 3; then tail -25 "$HOME/kwin.log"; ps -eo pid,ppid,stat,comm | tail -30; exit 1; fi
grep -c exposed "$HOME"/state/bundle/*/config/visible | grep -x 3
echo "user data preserved"
"$bundle" revoke "$file" wayland
if "$file" >"$HOME/denied.log" 2>&1; then exit 1; fi
grep -c exposed "$HOME"/state/bundle/*/config/visible | grep -x 3
echo "Wayland revocation OK"
cat >"$HOME/required.toml" <<'TOML'
version = 1
id = "org.demo.Required"
entrypoint = "AppRun"
[permission.required]
wayland = true
[permission.optional]
network = true
notifications = true
TOML
required="$HOME/required.bundle"
"$bundle" pack "$HOME/gui" --manifest "$HOME/required.toml" -o "$required" >/dev/null
"$required" --bundle-grant-required
timeout 15 "$required"
"$bundle" permissions "$required" | grep -Fx 'wayland: true (required) [granted]'
"$bundle" permissions "$required" | grep -Fx 'network: false'
"$bundle" permissions "$required" | grep -Fx 'notifications: false'
echo "Standalone Wayland with explicit consent OK"
if [[ ${GPU_TEST:-0} == 1 ]]; then
    file="$HOME/org.window.bundle"
    "$bundle" pack "$HOME/gui" -o "$file" wayland --device=dri >/dev/null
    "$bundle" grant "$file" wayland
    "$file" software
    "$bundle" grant "$file" --device=dri
    "$file" gpu
    "$bundle" revoke "$file" --device=dri
    "$file" software
    echo "Wayland GPU grant and revocation OK"
fi
make -C gui PROFILE="${PROFILE:-debug}" all manager-test
bash tests/manager.sh "$bundle"
# Exercise shipped portal permissions without changing the proxy rules.
bash tests/documents.sh "$bundle"
echo 'NOT_RUN: retired experimental portal probe (different policy; not a shipped-policy gate)'
SESSION
