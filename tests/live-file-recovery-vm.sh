#!/usr/bin/env bash
# Pinned, disposable guest. No injection into Bundle or the portal daemons.
set -euo pipefail
umask 077
repo=$(cd "$(dirname "$0")/.." && pwd)
skip() { printf 'NOT_RUN: %s\n' "$*" >&2; exit 77; }
[[ ${BUNDLE_DISPOSABLE_VM:-0} == 1 && $(id -u) != 0 && -t 0 && -t 1 ]] || skip 'interactive disposable VM and ordinary user required'
[[ $# == 1 && $1 == /* ]] || { echo 'Usage: tests/live-file-recovery-vm.sh /absolute/path/to/bundle' >&2; exit 2; }
cli=$(realpath -- "$1")
[[ -x $cli && -x ${cli%/*}/bundle-runtime ]] || skip 'matched CLI and runtime required'
[[ $(uname -m) == x86_64 && $HOME == "$(getent passwd "$(id -u)" | cut -d: -f6)" &&
    $HOME == /* && $HOME != / && ${XDG_RUNTIME_DIR:-} == "/run/user/$(id -u)" &&
    -S $XDG_RUNTIME_DIR/bus && -c /dev/fuse && -r /dev/fuse && -w /dev/fuse ]] || skip 'canonical Linux x86_64 account, D-Bus and FUSE required'
wl=${WAYLAND_DISPLAY:-}
[[ -n $wl ]] || skip 'logged-in Wayland session required'
[[ $wl == /* ]] || wl=$XDG_RUNTIME_DIR/$wl
[[ -S $wl ]] || skip 'Wayland socket unavailable'
/usr/bin/python3 -I - <<'PY' || skip 'GTK3, dbus-python and pidfd APIs required'
import dbus,gi,os,signal,struct
gi.require_version("Gtk","3.0")
from gi.repository import Gtk
assert callable(os.pidfd_open) and callable(signal.pidfd_send_signal) and struct.calcsize("@hhqqi4x")==32
fd=os.pidfd_open(os.getpid()); os.close(fd)
print("GTK",Gtk.get_major_version(),Gtk.get_minor_version(),Gtk.get_micro_version(),"dbus-python",dbus.version)
PY
"$cli" --version
sha256sum "$cli" "${cli%/*}/bundle-runtime"
work=$(mktemp -d "$HOME/BundleRecoveryAcceptance.XXXXXXXX")
trap 'echo "Disposable evidence retained at $work; discard this VM after reviewing it." >&2' EXIT
export XDG_STATE_HOME="$work/state" XDG_DATA_HOME="$work/data" XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache"
mkdir "$work/AppDir" "$work/Files" "$XDG_STATE_HOME" "$XDG_DATA_HOME" "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME"
guard=$(openssl rand -hex 24)
app="org.example.BundleCrash.F${guard:0:16}"
for f in shared.txt edit.txt neighbor.txt; do printf '%s:%s\n' "$guard" "$f" >"$work/Files/$f"; done
/usr/bin/python3 -I - "$work" "$guard" <<'PY'
import json,sys
from pathlib import Path
work=Path(sys.argv[1])
(work/"AppDir/fixture.json").write_text(json.dumps({"source":str(work/"Files"),"guard":sys.argv[2]}))
PY
install -m700 "$repo/tests/live-file-recovery-gtk.py" "$work/AppDir/AppRun"
cat >"$work/manifest.toml" <<TOML
version = 1
id = "$app"
entrypoint = "AppRun"
document_recipient = "profile-v2"
live_file_chooser = "files-v1"
[permission.required]
wayland = true
[permission.optional]
documents = true
documents-write = true
TOML
openssl genpkey -algorithm ED25519 -out "$work/key.pem"
openssl pkey -in "$work/key.pem" -pubout -out "$work/public.pem"
"$cli" pack "$work/AppDir" --manifest "$work/manifest.toml" -o "$work/unsigned"
package="$work/fixture.bundle"
"$cli" sign "$work/unsigned" "$work/key.pem" -o "$package"
# The synthetic signing key is not useful evidence or needed for recovery.
rm -- "$work/key.pem"
"$cli" trust "$app" "$work/public.pem"
"$cli" app install "$package"
"$cli" app shortcut "$app"
entry=$("$cli" app launcher-path "$app")
"$cli" grant "$package" wayland
digest=$("$cli" permissions --json "$package" | /usr/bin/python3 -I -c '
import sys,json
r=json.load(sys.stdin)
assert r["id"]==sys.argv[1] and r["live_file_chooser"]=="files-v1"
assert {p["name"]:(p["required"],p["granted"]) for p in r["permissions"]} == {"documents":(False,False),"documents-write":(False,False),"wayland":(True,True)}
print(r["sha256"])' "$app")
[[ $digest =~ ^[0-9a-f]{64}$ && -x $entry ]]
/usr/bin/python3 -I "$repo/tests/live-file-recovery-driver.py" "$cli" "$entry" "$app" "$digest" "$work"
"$cli" app remove "$app"
echo 'PASS: live read/write orphan-grant cleanup after verified supervisor crash, sandbox death, active peer preserved, stale/replayed review rejected. No claim about provider-restart or data rollback.'
