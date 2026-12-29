#!/usr/bin/env bash
# Real GIO sync + async -> private portal -> host portal -> offline recorder.
# See docs/open-uri.md. Never run on a non-disposable desktop.
set -euo pipefail
umask 077
repo=$(cd "$(dirname "$0")/.." && pwd)
stop() { echo "NOT_RUN: $*" >&2; exit 77; }
[[ ${BUNDLE_DISPOSABLE_VM:-0} == 1 && $(id -u) != 0 && -t 0 && -t 1 ]] || stop 'use a disposable graphical VM, ordinary interactive account'
qt=false
if [[ $# == 2 && $2 == --qt ]]; then qt=true
elif [[ $# != 1 ]]; then echo "Usage: tests/open-uri-vm.sh /absolute/path/to/bundle [--qt]" >&2; exit 2; fi
cli=$(realpath -- "$1")
[[ -x $cli && -x ${cli%/*}/bundle-runtime ]] || stop 'matched CLI and runtime required'
[[ $HOME == "$(getent passwd "$(id -u)" | cut -d: -f6)" && $HOME == /* && $HOME != / &&
   ${XDG_RUNTIME_DIR:-} == "/run/user/$(id -u)" && -S $XDG_RUNTIME_DIR/bus && -c /dev/fuse ]] || stop 'canonical HOME/session bus and usable FUSE required'
[[ -n ${WAYLAND_DISPLAY:-} || -n ${DISPLAY:-} ]] || stop 'graphical host session required'
default=$(xdg-mime query default x-scheme-handler/https)
[[ $default == org.example.BundleOpenURIRecorder.desktop ]] || stop 'install and select the offline HTTPS test handler in the guest (docs/open-uri.md)'
/usr/bin/python3 -I - <<'PY' || stop 'GIO HTTPS default is not the offline test handler'
import os, pwd
from gi.repository import Gio, GLib
app = Gio.AppInfo.get_default_for_uri_scheme("https")
assert app and app.get_id() == "org.example.BundleOpenURIRecorder.desktop"
assert app.get_executable() == os.path.join(pwd.getpwuid(os.getuid()).pw_dir, ".local/libexec/bundle-open-uri-recorder")
print("guest GLib", GLib.MAJOR_VERSION, GLib.MINOR_VERSION, GLib.MICRO_VERSION)
PY
cmp -s -- "$repo/tests/open-uri-host-recorder.py" "$HOME/.local/libexec/bundle-open-uri-recorder" || stop 'installed recorder does not match this checkout'
read -r -p 'Confirm VM NIC disconnected, disposable user, no browsers running, offline recorder selected. Type OFFLINE: ' answer
[[ $answer == OFFLINE ]] || stop 'guest not confirmed offline'
nonce=$(openssl rand -hex 16)
work="$HOME/BundleOpenURIAcceptance.$nonce"
mkdir -m700 -- "$work"
: >"$work/received"
# The real desktop portal resolves MIME in its own existing session; the
# synthetic package installation and its local permission store are private.
export XDG_STATE_HOME="$work/state" XDG_DATA_HOME="$work/data"
export XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache"
mkdir "$work/AppDir" "$XDG_STATE_HOME" "$XDG_DATA_HOME" "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME"
pid=
finish() {
    if [[ -n $pid ]]; then kill -TERM "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
    echo "Guest evidence retained in $work; discard the VM snapshot after inspection." >&2
}
trap finish EXIT
id="org.example.BundleOpenURIAcceptance.F$nonce"
install -m700 "$repo/tests/open-uri-gio-fixture.py" "$work/AppDir/AppRun"
if [[ $qt == true ]]; then
    [[ -n ${WAYLAND_DISPLAY:-} ]] || stop 'Qt fixture requires native Wayland'
    pkg-config --exists Qt6Gui Qt6Core || stop 'Qt6Gui/Qt6Core development files required for --qt'
    c++ -std=c++17 -fPIC -O2 "$repo/tests/open-uri-qt-fixture.cpp" -o "$work/AppDir/qt-fixture" $(pkg-config --cflags --libs Qt6Gui Qt6Core)
fi
cat >"$work/manifest.toml" <<TOML
version = 1
id = "$id"
entrypoint = "AppRun"
local_profile = "native-v1"
[permission.optional]
open-uri-https = true
TOML
if [[ $qt == true ]]; then
    printf '\n[permission.required]\nwayland = true\n' >>"$work/manifest.toml"
fi
cd "$work"
openssl genpkey -algorithm ED25519 -out key.pem
openssl pkey -in key.pem -pubout -out public.pem
"$cli" pack AppDir --manifest manifest.toml -o fixture.unsigned
file="$work/fixture.bundle"
"$cli" sign fixture.unsigned key.pem -o "$file"
"$cli" trust "$id" public.pem
"$cli" app install "$file"
"$cli" app shortcut "$id"
entry=$("$cli" app launcher-path "$id")
[[ -x $entry ]]
profile=$("$cli" app info "$id" --json | /usr/bin/python3 -I -c 'import json,sys;print(json.load(sys.stdin)["active"]["profile"])')
[[ $profile == "$XDG_STATE_HOME"/bundle/* ]]
if [[ $qt == true ]]; then "$cli" grant "$file" wayland; fi
"$cli" permissions --json "$file" | /usr/bin/python3 -I -c '
import json,sys
r=json.load(sys.stdin)
assert r["id"] == sys.argv[1]
p={row["name"]:(row["required"],row["granted"]) for row in r["permissions"]}
expected={"open-uri-https":(False,False)}
if sys.argv[2]=="true": expected["wayland"]=(True,True)
assert p==expected,r
' "$id" "$qt"
base="https://bundle-test.invalid/$nonce"
run() {
    timeout --kill-after=10s 180 "$entry" "$1" "$nonce" </dev/null >"$work/$1.log" 2>&1 || { cat "$work/$1.log" >&2; return 1; }
    grep -Fx "completed $1" "$work/$1.log"
}
observe() {
    local phase=$1 answer
    read -r -p "If Bundle's consent UI showed the verified app/build and the EXACT printed URL and you chose $2, type OBSERVED: " answer
    [[ $answer == OBSERVED ]] || { echo "FAIL: $phase disclosure/choice not confirmed" >&2; return 1; }
}
echo "Expected app: $id; SHA-256: ${profile##*/}"
echo "Ungranted launch: expect no prompt or handler invocation."
run ungranted
[[ ! -s received ]]
"$cli" grant "$file" open-uri-https
echo "DECLINE in the Bundle consent prompt: $base/async-decline"
run async-decline
observe async-decline DECLINE
[[ ! -s received ]]
host_handoff() {
    local phase=$1
    echo "ALLOW in the Bundle consent prompt: $base/$phase"
    # A toolkit boolean is not evidence of host dispatch. Keep the app alive
    # until a matching guest receipt exists for this invocation.
    timeout --kill-after=10s 180 "$entry" "$phase" "$nonce" </dev/null >"$phase.log" 2>&1 & pid=$!
    for ((i=0; i<1500; i++)); do
        grep -Fxq "$base/$phase" received && break
        if ! kill -0 "$pid" 2>/dev/null; then break; fi
        sleep 0.1
    done
    grep -Fx "$base/$phase" received || { cat "$phase.log" >&2; exit 1; }
    touch "$profile/data/sync-observed-$nonce"
    wait "$pid"; pid=
    grep -Fx "completed $phase" "$phase.log"
    rm -- "$profile/data/sync-observed-$nonce"
    observe "$phase" ALLOW
}
host_handoff sync-allow
echo "ALLOW in the Bundle consent prompt: $base/async-allow"
run async-allow
observe async-allow ALLOW
for ((i=0; i<100; i++)); do grep -Fxq "$base/async-allow" received && break; sleep 0.1; done
if [[ $qt == true ]]; then host_handoff qt-allow; fi
"$cli" revoke "$file" open-uri-https
run revoked
sleep 2
expected=("$base/sync-allow" "$base/async-allow")
if [[ $qt == true ]]; then expected+=("$base/qt-allow"); fi
printf '%s\n' "${expected[@]}" | cmp - received
"$cli" app remove "$id"
echo 'PASS: native GIO sync + async, exact host receipts, consent declined without dispatch, denied before grant and after revoke. No browser rendering, Electron or actual network tested.'
if [[ $qt == true ]]; then echo 'PASS: additional native Qt6 QDesktopServices handoff confirmed by guest recorder.'; else echo 'Qt6: NOT RUN'; fi
