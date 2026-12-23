#!/usr/bin/env bash
# Private session, unchanged Qt kit fixture, exact tested CLI. No host desktop.
set -euo pipefail
[[ $# == 2 && $(id -u) != 0 ]]
cli=$1; file=$2
export QT_QPA_PLATFORM=wayland WAYLAND_DISPLAY=wayland-bundle-evidence
export XDG_MENU_PREFIX=plasma- XDG_CURRENT_DESKTOP=KDE KDE_FULL_SESSION=true
export KDE_APPLICATIONS_AS_SCOPE=0 KDE_APPLICATIONS_AS_SERVICE=0
timeout --kill-after=5s 65s dbus-run-session -- bash -se -- "$cli" "$file" <<'SESSION'
set -euo pipefail
cli=$1; file=$2
kwin_wayland --virtual --width 800 --height 600 --no-lockscreen --socket "$WAYLAND_DISPLAY" >"$HOME/evidence-kwin.log" 2>&1 &
kwin=$!
trap 'rc=$?; if ((rc)); then tail -30 "$HOME/evidence-kwin.log" >&2; fi; kill "$kwin" 2>/dev/null || true; wait "$kwin" 2>/dev/null || true' EXIT
for i in {1..300}; do
    if [[ -S $XDG_RUNTIME_DIR/$WAYLAND_DISPLAY ]] && wayland-info >"$HOME/evidence-wayland.log" 2>/dev/null; then
        break
    fi
    sleep .05
done
grep -q wl_output "$HOME/evidence-wayland.log"
"$cli" grant "$file" wayland
hash=$("$cli" permissions "$file" | awk 'NR == 1 {print $2}')
[[ $hash =~ ^[a-f0-9]{64}$ ]]
name=os-medusa-bundle-$hash
"$cli" install "$file"
desktop-file-validate "$XDG_DATA_HOME/applications/$name.desktop"
kbuildsycoca6 --noincremental
kstart --application "$name"
marker="$XDG_STATE_HOME/bundle/$hash/config/portability-exposed"
for i in {1..300}; do
    if [[ -f $marker ]] && grep -Fxq bundle-portability-qt-wayland-ok "$marker"; then
        break
    fi
    sleep .05
done
grep -Fxq bundle-portability-qt-wayland-ok "$marker"
"$cli" uninstall "$file"
[[ ! -e $XDG_DATA_HOME/applications/$name.desktop ]]
SESSION
