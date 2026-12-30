#!/usr/bin/env bash
# Opt-in actual Gtk.FileChooserNative files-v1; only on a disposable native guest.
set -euo pipefail
umask 077
repo=$(cd "$(dirname "$0")/.." && pwd)
stop() { echo "NOT_RUN: $*" >&2; exit 77; }
[[ ${BUNDLE_DISPOSABLE_VM:-0} == 1 && $(id -u) != 0 && -t 0 && -t 1 ]] || stop 'disposable graphical VM, ordinary interactive user'
atomic=false
if [[ $# == 2 && $2 == --atomic ]]; then atomic=true
elif [[ $# != 1 ]]; then echo 'Usage: tests/live-files-vm.sh /absolute/path/to/bundle [--atomic]' >&2; exit 2; fi
cli=$(realpath -- "$1")
[[ -x $cli && -x ${cli%/*}/bundle-runtime ]] || stop 'matched CLI/runtime'
home=$(getent passwd "$(id -u)" | cut -d: -f6)
[[ -n $home && $HOME == "$home" && $HOME == /* && $HOME != / && -d $HOME &&
    ${XDG_RUNTIME_DIR:-} == "/run/user/$(id -u)" && -S $XDG_RUNTIME_DIR/bus &&
    -n ${WAYLAND_DISPLAY:-} && -c /dev/fuse && -r /dev/fuse && -w /dev/fuse ]] || stop 'literal HOME, canonical graphical Wayland session and usable FUSE'
socket=$WAYLAND_DISPLAY
[[ $socket == /* ]] || socket="$XDG_RUNTIME_DIR/$socket"
[[ -S $socket ]] || stop 'Wayland socket unavailable'
/usr/bin/python3 -I - <<'PY' || stop 'missing Gtk3/PyGObject/dbus-python'
import dbus,gi
gi.require_version("Gtk","3.0")
from gi.repository import Gtk,GLib
print("host GTK",Gtk.get_major_version(),Gtk.get_minor_version(),Gtk.get_micro_version())
print("host GLib",GLib.MAJOR_VERSION,GLib.MINOR_VERSION,GLib.MICRO_VERSION)
print("host dbus-python",dbus.version)
PY
printf 'desktop=%q session=%q\n' "${XDG_CURRENT_DESKTOP:-unknown}" "${XDG_SESSION_TYPE:-unknown}"
"$cli" --version
sha256sum "$cli" "${cli%/*}/bundle-runtime"
if command -v pacman >/dev/null; then
    pacman -Q | grep -E '^(gtk3|glib2|python-gobject|python-dbus|xdg-desktop-portal([[:space:]]|-))' || true
elif command -v dpkg-query >/dev/null; then
    dpkg-query -W -f='${Package} ${Version}\n' | grep -E '^(libgtk-3-|libglib2.0-|gir1.2-gtk-3.0 |python3-(gi|dbus) |xdg-desktop-portal([[:space:]]|-))' || true
fi
if [[ $atomic == true ]]; then
    command -v c++ >/dev/null && pkg-config --exists Qt6Core || stop 'C++ compiler and Qt6Core development files required for --atomic'
    printf 'Qt6Core SDK %s; kernel %s\n' "$(pkg-config --modversion Qt6Core)" "$(uname -r)"
fi
work=$(mktemp -d "$HOME/BundleFilesAcceptance.XXXXXXXX")
passed=false
pid=
finish() {
    if [[ -n $pid ]]; then kill -TERM "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
    if [[ $passed == true ]]; then
        rm -rf --one-file-system -- "$work"
    else
        echo "NOT PASSED; retain $work. Do not claim remaining portal authority withdrawn." >&2
    fi
}
trap finish EXIT
export XDG_STATE_HOME="$work/state" XDG_DATA_HOME="$work/data"
export XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache"
mkdir "$work/AppDir" "$XDG_STATE_HOME" "$XDG_DATA_HOME" "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME"
inputs="$work/Files"; neighbor="$work/Unselected"
mkdir -- "$inputs" "$neighbor"
guard=$(openssl rand -hex 24)
for f in single.txt multi-a.txt multi-b.txt existing.txt filter-hidden.bin; do
    printf '%s:%s\n' "$guard" "$f" >"$inputs/$f"
done
printf '%s:neighbor\n' "$guard" >"$neighbor/neighbor.txt"
/usr/bin/python3 -I - "$work/AppDir/fixture.json" "$guard" "$inputs" "$neighbor" "$atomic" <<'PY'
import json,sys
from pathlib import Path
Path(sys.argv[1]).write_text(json.dumps(dict(guard=sys.argv[2], inputs=sys.argv[3], neighbor=sys.argv[4], atomic=sys.argv[5]=="true")))
PY
install -m700 "$repo/tests/live-files-gtk-fixture.py" "$work/AppDir/AppRun"
if [[ $atomic == true ]]; then
    # Qt belongs only to the synthetic editor, never to Bundle's runtime.
    c++ -std=c++17 -fPIC -O2 "$repo/tests/live-atomic-save-qt.cpp" -o "$work/AppDir/qt-atomic-save" $(pkg-config --cflags --libs Qt6Core)
    "$work/AppDir/qt-atomic-save" --version
fi
id="org.example.BundleFilesAcceptance.F${guard:0:16}"
cat >"$work/manifest.toml" <<TOML
version = 1
id = "$id"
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
"$cli" pack "$work/AppDir" --manifest "$work/manifest.toml" -o "$work/fixture.unsigned"
file="$work/fixture.bundle"
"$cli" sign "$work/fixture.unsigned" "$work/key.pem" -o "$file"
"$cli" trust "$id" "$work/public.pem"
"$cli" app install "$file"
"$cli" app shortcut "$id"
entry=$("$cli" app launcher-path "$id")
[[ -x $entry ]]
"$cli" grant "$file" wayland
permission_report() {
    "$cli" permissions --json "$file" | /usr/bin/python3 -I -c '
import json,sys
r=json.load(sys.stdin)
assert r["id"] == sys.argv[1] and r["live_file_chooser"]=="files-v1",r
p={row["name"]: (row["required"],row["granted"]) for row in r["permissions"]}
assert p == {"wayland":(True,True),"documents":(False,False),"documents-write":(False,False)},r
print(r["sha256"])
' "$id"
}
digest=$(permission_report)
[[ $digest =~ ^[0-9a-f]{64}$ ]]
control="$XDG_STATE_HOME/bundle/$digest/data"
log="$work/session.log"
portal_info() {
    /usr/bin/python3 -I - "$@" <<'PY'
import dbus,re,sys
bus=dbus.SessionBus()
name="org.freedesktop.portal.Documents"
action=sys.argv[1]
if action=="owner":
    print(bus.get_name_owner(name))
    sys.exit()
owner=sys.argv[2]
assert bus.get_name_owner(name)==owner,"Documents owner changed"
docs=dbus.Interface(bus.get_object(owner,"/org/freedesktop/portal/documents",introspect=False),name)
if action=="entry":
    doc,source,scope=sys.argv[3:]
    path,permissions=docs.Info(doc,timeout=10)
    assert bytes(path).rstrip(b"\0")==source.encode(),"not the exact synthetic source"
    assert len(permissions)==1,"unexpected additional recipient"
    recipient,rights=next(iter(permissions.items()))
    prefix="h2" if scope=="read" else "w2"
    assert re.fullmatch(r"io\.github\.fakelog\.Bundle\."+prefix+r"[0-9a-f]{64}",recipient),recipient
    assert sorted(rights)==(["read"] if scope=="read" else ["read","write"]),rights
    print(recipient)
elif action=="list":
    assert set(docs.List(sys.argv[3],timeout=10))==set(sys.argv[4:]),"unexpected entries"
else:
    raise AssertionError("invalid host observer operation")
assert bus.get_name_owner(name)==owner,"Documents owner changed"
PY
}
wait_line() {
    local pattern=$1
    for ((i=0;i<2050;i++)); do
        if grep -Eq "$pattern" "$log"; then return 0; fi
        if ! kill -0 "$pid" 2>/dev/null; then break; fi
        sleep .1
    done
    cat "$log" >&2
    echo "Expected fixture progress missing: $pattern" >&2
    return 1
}
observe_selection() {
    local answer
    read -r -p "If the trusted host chooser disclosed $1 with the Text files (*.txt) filter and you selected ONLY the printed test targets, type SELECTED: " answer
    [[ $answer == SELECTED ]] || { echo 'Selection disclosure not confirmed.' >&2; return 1; }
}
observe_cancel() {
    local answer
    read -r -p 'If you observed the system chooser and pressed Cancel, type CANCELLED: ' answer
    [[ $answer == CANCELLED ]] || { echo 'Cancellation not confirmed.' >&2; return 1; }
}
fresh() {
    timeout 30 "$entry" fresh </dev/null | grep -Fx 'fresh instance empty'
}
doc_id() {
    local phase=$1 file=$2
    awk -v p="$phase" -v f="$file" '$1=="selected" && $2==p && $3==f {print $4}' "$log"
}
check_entry() {
    local doc=$1 basename=$2 scope=$3
    [[ $doc =~ ^[A-Za-z0-9_.-]{1,255}$ && $doc != . && $doc != .. ]]
    portal_info entry "$owner" "$doc" "$inputs/$basename" "$scope"
}
fresh
owner=$(portal_info owner)
echo "Cancel the first GTK file chooser."
timeout --kill-after=20s 1800 "$entry" session </dev/null >"$log" 2>&1 & pid=$!
wait_line '^initial cancel$'
observe_cancel
grep -E '^sandbox (GTK|GLib) ' "$log"
[[ -d $control && ! -L $control ]]
printf '\nOpen ONLY: %s\n' "$inputs/single.txt"
touch "$control/read-single"
wait_line '^selected-complete single$'
single=$(doc_id single single.txt)
reader=$(check_entry "$single" single.txt read)
portal_info list "$owner" "$reader" "$single"
observe_selection "read-only access"
touch "$control/verify-single"
wait_line '^checked single$'
printf '\nOpen BOTH, selecting in the same file chooser:\n  %s\n  %s\n' "$inputs/multi-a.txt" "$inputs/multi-b.txt"
touch "$control/read-multi"
wait_line '^selected-complete multi$'
a=$(doc_id multi multi-a.txt); b=$(doc_id multi multi-b.txt)
[[ $single != "$a" && $single != "$b" && $a != "$b" ]]
[[ $(check_entry "$a" multi-a.txt read) == "$reader" ]]
[[ $(check_entry "$b" multi-b.txt read) == "$reader" ]]
portal_info list "$owner" "$reader" "$single" "$a" "$b"
observe_selection "read-only access"
touch "$control/verify-multi"
wait_line '^checked multi$'
printf '\nApprove saving ONLY to existing fixture %s (confirm overwrite if asked).\n' "$inputs/existing.txt"
touch "$control/save-existing"
wait_line '^selected-complete existing$'
existing=$(doc_id existing existing.txt)
writer=$(check_entry "$existing" existing.txt write)
[[ $writer != "$reader" ]]
portal_info list "$owner" "$writer" "$existing"
[[ $(cat "$inputs/existing.txt") == "$guard:existing.txt" ]]
observe_selection "permission to modify the original"
if [[ $atomic == true ]]; then
    /usr/bin/python3 -I - <<'PYBUS'
import dbus
bus = dbus.SessionBus()
names = sorted(str(n) for n in bus.list_names() if str(n).startswith("org.freedesktop.impl.portal.desktop."))
print("Portal backend bus names currently owned (not proof of routing):", ", ".join(names) or "none")
for name, interface, path in (
    ("org.freedesktop.portal.Desktop", "org.freedesktop.portal.FileChooser", "/org/freedesktop/portal/desktop"),
    ("org.freedesktop.portal.Documents", "org.freedesktop.portal.Documents", "/org/freedesktop/portal/documents"),
):
    owner = bus.get_name_owner(name)
    proxy = bus.get_object(owner, path, introspect=False)
    version = dbus.Interface(proxy, "org.freedesktop.DBus.Properties").Get(interface, "version", timeout=10)
    assert bus.get_name_owner(name) == owner
    print(interface, "version", int(version))
PYBUS
    # Hold the old inode across the actual Qt commit. Comparing only bytes
    # at the path would let an in-place overwrite appear to be atomic.
    exec {old_fd}<"$inputs/existing.txt"
    old_identity=$(stat -Lc '%d:%i' "/proc/$$/fd/$old_fd")
    same_inode_original() {
        [[ $(stat -Lc '%d:%i' "$inputs/existing.txt") == "$old_identity" ]] &&
            printf '%s:existing.txt\n' "$guard" | cmp - "$inputs/existing.txt"
    }
    neighbor_state() {
        stat -Lc '%d:%i:%f:%s:%y:%z' -- "$inputs/filter-hidden.bin" "$neighbor/neighbor.txt"
        sha256sum -- "$inputs/filter-hidden.bin" "$neighbor/neighbor.txt"
    }
    siblings_before=$(neighbor_state)
    names_before=$(find "$inputs" -maxdepth 1 -mindepth 1 -printf '%f\n' | LC_ALL=C sort)
fi
touch "$control/verify-existing"
if [[ $atomic == true ]]; then
    for phase in cancel commit; do
        wait_line "^atomic staged $phase$"
        same_inode_original
        [[ $(neighbor_state) == "$siblings_before" ]]
        portal_info list "$owner" "$writer" "$existing"
        touch "$control/finish-atomic-$phase"
        wait_line "^atomic verified $phase$"
        [[ $(neighbor_state) == "$siblings_before" ]]
        [[ $(find "$inputs" -maxdepth 1 -mindepth 1 -printf '%f\n' | LC_ALL=C sort) == "$names_before" ]]
        [[ $(check_entry "$existing" existing.txt write) == "$writer" ]]
        portal_info list "$owner" "$writer" "$existing"
        if [[ $phase == cancel ]]; then
            same_inode_original
            touch "$control/start-atomic-commit"
        else
            [[ $(stat -Lc '%d:%i' "$inputs/existing.txt") != "$old_identity" ]]
            printf '%s:existing.txt\n' "$guard" | cmp - "/proc/$$/fd/$old_fd"
            printf '%s:edited\n' "$guard" | cmp - "$inputs/existing.txt"
            exec {old_fd}<&-
        fi
    done
    grep -E '^Qt headers [^,]+, runtime ' "$log"
fi
wait_line '^checked existing$'
[[ $(cat "$inputs/existing.txt") == "$guard:edited" ]]
printf '\nSave ONLY to NEW name in the fixture: %s (do not choose an existing file).\n' "$inputs/reserved.txt"
touch "$control/save-new"
wait_line '^selected-complete new$'
new=$(doc_id new reserved.txt)
[[ $new != "$existing" ]]
[[ $(check_entry "$new" reserved.txt write) == "$writer" ]]
portal_info list "$owner" "$writer" "$existing" "$new"
[[ ! -e $inputs/reserved.txt && ! -L $inputs/reserved.txt ]]
observe_selection "writable reserved filename"
touch "$control/verify-new"
wait_line '^checked new$'
[[ $(cat "$inputs/reserved.txt") == "$guard:new" ]]
# Fresh simultaneous instance must not inherit either recipient's view.
fresh
echo 'Cancel the final GTK SaveFile chooser.'
touch "$control/save-cancel"
wait_line '^final cancel$'
observe_cancel
wait_line '^holding until stop$'
portal_info list "$owner" "$reader" "$single" "$a" "$b"
portal_info list "$owner" "$writer" "$existing" "$new"
[[ ! -e $inputs/cancelled.txt ]]
[[ $(permission_report) == "$digest" ]]
"$cli" instances --json "$file" | /usr/bin/python3 -I -c '
import json,sys
r=json.load(sys.stdin)
assert r["sha256"]==sys.argv[1] and r["verified"]==1 and r["unknown"]==0,r
' "$digest"
echo 'Stop the known, still-running disposable build via the exact digest; observe both temporary recipients become empty.'
"$cli" stop --sha256 "$digest" "$file" | tee "$work/stop.json"
/usr/bin/python3 -I -c 'import json,sys;r=json.load(sys.stdin); assert r["complete"] is True and r["observed_exit"]>=1,r' <"$work/stop.json"
wait "$pid" || true
pid=
portal_info list "$owner" "$reader"
portal_info list "$owner" "$writer"
for f in single.txt multi-a.txt multi-b.txt filter-hidden.bin; do
    [[ $(cat "$inputs/$f") == "$guard:$f" ]]
done
[[ $(cat "$inputs/existing.txt") == "$guard:edited" ]]
[[ $(cat "$inputs/reserved.txt") == "$guard:new" ]]
[[ $(cat "$neighbor/neighbor.txt") == "$guard:neighbor" ]]
[[ $(find "$neighbor" -mindepth 1 | wc -l) == 1 && $(find "$inputs" -mindepth 1 | wc -l) == 6 ]]
[[ $(permission_report) == "$digest" ]]
fresh
"$cli" app remove "$id"
passed=true
echo 'PASS: GTK3 native OpenFile single/multiple RO, SaveFile existing/new, cancellation, exact temporary host rights, isolation, whole-build stop/cleanup. No claim about individual live revoke or closing FDs by portal revocation.'
if [[ $atomic == true ]]; then
    echo 'PASS: Qt QSaveFile without direct-write fallback; cancel, staged original, inode replacement, prior FD and reopened same grant, unchanged siblings. Not a Qt chooser or power-loss test.'
else
    echo 'Qt atomic editor save: NOT_RUN (use --atomic).'
fi
