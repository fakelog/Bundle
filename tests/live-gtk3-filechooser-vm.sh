#!/usr/bin/env bash
# Real GTK3 toolkit compatibility, not the direct-protocol acceptance.
# Only run on a disposable, ordinary desktop Wayland account.
set -euo pipefail
umask 077
repo=$(cd "$(dirname "$0")/.." && pwd)
cli=$(realpath -- "${1:?usage: BUNDLE_DISPOSABLE_VM=1 tests/live-gtk3-filechooser-vm.sh /path/to/matched/bundle [--settings]}")
settings=false
if [[ $# == 2 && $2 == --settings ]]; then
    settings=true
elif [[ $# != 1 ]]; then
    echo 'Expected CLI path and optional --settings' >&2
    exit 2
fi
[[ -x $cli && -x ${cli%/*}/bundle-runtime ]]
[[ ${BUNDLE_DISPOSABLE_VM:-0} == 1 && $(id -u) != 0 && -t 0 && -t 1 ]] || {
    echo 'NOT_RUN: ordinary interactive user in a disposable Wayland target VM required.' >&2
    exit 77
}
home=$(getent passwd "$(id -u)" | cut -d: -f6)
[[ -n $home && $HOME == "$home" && $HOME == /* && $HOME != / && -d $HOME &&
    ${XDG_RUNTIME_DIR:-} == "/run/user/$(id -u)" && -n ${WAYLAND_DISPLAY:-} &&
    -c /dev/fuse && -r /dev/fuse && -w /dev/fuse ]] || {
    echo 'NOT_RUN: literal account HOME, canonical graphical Wayland session and usable FUSE required.' >&2
    exit 77
}
socket=$WAYLAND_DISPLAY
[[ $socket == /* ]] || socket="$XDG_RUNTIME_DIR/$socket"
[[ -S $socket ]] || { echo 'NOT_RUN: Wayland socket missing.' >&2; exit 77; }
# Record actual toolkit and system portal package versions. Installed
# backends are candidates, not evidence of which provider served a call.
/usr/bin/python3 -I - <<'PY' || { echo "NOT_RUN: missing GTK3/PyGObject/dbus-python system modules." >&2; exit 77; }
import dbus, gi
gi.require_version("Gtk", "3.0")
from gi.repository import GLib, Gtk
print("host GTK", ".".join(map(str, (Gtk.get_major_version(), Gtk.get_minor_version(), Gtk.get_micro_version()))))
print("host GLib", ".".join(map(str, (GLib.MAJOR_VERSION, GLib.MINOR_VERSION, GLib.MICRO_VERSION))))
print("host dbus-python", ".".join(map(str, dbus.version)))
PY
printf 'desktop=%q session=%q\n' "${XDG_CURRENT_DESKTOP:-unknown}" "${XDG_SESSION_TYPE:-unknown}"
"$cli" --version
sha256sum "$cli" "${cli%/*}/bundle-runtime"
if command -v pacman >/dev/null; then
    pacman -Q | grep -E '^(gtk3|glib2|python-gobject|python-dbus|xdg-desktop-portal([[:space:]]|-))' || true
elif command -v dpkg-query >/dev/null; then
    dpkg-query -W -f='${Package} ${Version}\n' | grep -E '^(libgtk-3-|libglib2.0-|gir1.2-gtk-3.0 |python3-(gi|dbus) |xdg-desktop-portal([[:space:]]|-))' || true
else
    echo 'Backend/toolkit package versions: unknown package manager; record target versions manually.'
fi
work=$(mktemp -d "$HOME/BundleGtk3Acceptance.XXXXXXXX")
passed=false
pid=
finish() {
    if [[ -n $pid ]]; then
        kill -TERM "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
    if [[ $passed == true ]]; then
        rm -rf --one-file-system -- "$work"
    else
        printf '\nNOT PASSED; preserved disposable fixture: %s\n' "$work" >&2
        printf 'Any surviving portal authority is not counted as withdrawn.\n' >&2
    fi
}
trap finish EXIT
export XDG_STATE_HOME="$work/state" XDG_DATA_HOME="$work/data"
export XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache"
mkdir "$work/AppDir" "$XDG_STATE_HOME" "$XDG_DATA_HOME" "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME"
guard=$(openssl rand -hex 24)
project="$work/GTK Project fixture"
neighbor="$work/Unselected neighbor"
mkdir "$project" "$neighbor"
printf '%s\n' "$guard" >"$project/fixture.guard"
printf 'original\n' >"$project/edit.txt"
printf 'rename marker\n' >"$project/rename-before.txt"
printf 'delete marker\n' >"$project/delete-me.txt"
printf '%s\n' "$guard:neighbor" >"$neighbor/secret.txt"
/usr/bin/python3 -I - "$work/AppDir/fixture.json" "$guard" "$project" "$neighbor" <<'PY'
import json, sys
from pathlib import Path
Path(sys.argv[1]).write_text(json.dumps(dict(zip(("guard", "project", "neighbor"), sys.argv[2:]))))
PY
install -m700 "$repo/tests/live-gtk3-filechooser-fixture.py" "$work/AppDir/AppRun"
id="org.example.BundleGtk3Acceptance.F${guard:0:16}"
cat >"$work/manifest.toml" <<TOML
version = 1
id = "$id"
entrypoint = "AppRun"
document_recipient = "profile-v2"
live_file_chooser = "directory-write-v1"

[permission.required]
wayland = true

[permission.optional]
document-folders-write = true
TOML
if [[ $settings == true ]]; then
    printf 'desktop-settings = true\n' >>"$work/manifest.toml"
fi
openssl genpkey -algorithm ED25519 -out "$work/key.pem"
openssl pkey -in "$work/key.pem" -pubout -out "$work/public.pem"
"$cli" pack "$work/AppDir" --manifest "$work/manifest.toml" -o "$work/gtk.unsigned"
file="$work/gtk.bundle"
"$cli" sign "$work/gtk.unsigned" "$work/key.pem" -o "$file"
"$cli" trust "$id" "$work/public.pem"
"$cli" app install "$file"
"$cli" app shortcut "$id"
entry=$("$cli" app launcher-path "$id")
[[ -x $entry ]]
# Mark the explicit test-only Wayland requirement in this isolated profile.
# There is no X11, network or unrestricted host session-bus grant.
"$cli" grant "$file" wayland
digest=$("$cli" permissions --json "$file" | /usr/bin/python3 -I -c '
import json,sys
r=json.load(sys.stdin)
assert r["id"] == sys.argv[1] and r["live_file_chooser"] == "directory-write-v1", r
rows={v["name"]:v for v in r["permissions"]}
assert rows["wayland"]["required"] is True and rows["wayland"]["granted"] is True, r
assert rows["document-folders-write"]["required"] is False and rows["document-folders-write"]["granted"] is False, r
if sys.argv[2] == "true":
    assert set(rows) == {"wayland","document-folders-write","desktop-settings"}, r
    assert rows["desktop-settings"]["required"] is False and rows["desktop-settings"]["granted"] is False, r
else:
    assert set(rows) == {"wayland","document-folders-write"}, r
print(r["sha256"])
' "$id" "$settings")
[[ $digest =~ ^[0-9a-f]{64}$ ]]
control="$XDG_STATE_HOME/bundle/$digest/data"
log="$work/gtk.log"

# Observe just the returned opaque ID of the synthetic project and the
# exact portal owner; no enumeration of unrelated user documents.
portal_info() {
    /usr/bin/python3 -I - "$@" <<'PY'
import dbus, re, sys
bus=dbus.SessionBus()
name="org.freedesktop.portal.Documents"
desktop="org.freedesktop.portal.Desktop"
action=sys.argv[1]
if action == "versions":
    docs_props=dbus.Interface(bus.get_object(name,"/org/freedesktop/portal/documents"), "org.freedesktop.DBus.Properties")
    desktop_props=dbus.Interface(bus.get_object(desktop,"/org/freedesktop/portal/desktop"), "org.freedesktop.DBus.Properties")
    print("host Documents version", docs_props.Get(name, "version", timeout=10))
    print("host FileChooser version", desktop_props.Get("org.freedesktop.portal.FileChooser", "version", timeout=10))
    # List only candidate portal backend service names, not other session services.
    print("active portal backend services", ", ".join(sorted(n for n in bus.list_names()
        if n.startswith("org.freedesktop.impl.portal.desktop."))) or "none observed")
    sys.exit()
if action == "owner":
    print(bus.get_name_owner(name))
    sys.exit()
owner=sys.argv[2]
assert bus.get_name_owner(name) == owner, "Documents Portal owner changed"
docs=dbus.Interface(bus.get_object(owner,"/org/freedesktop/portal/documents",introspect=False),name)
if action == "entry":
    doc_id, expected=sys.argv[3:]
    path, permissions=docs.Info(doc_id,timeout=10)
    assert bytes(path).rstrip(b"\0") == expected.encode(), "wrong synthetic fixture path"
    assert len(permissions) == 1, "unexpected extra recipient"
    recipient, rights=next(iter(permissions.items()))
    assert re.fullmatch(r"io\.github\.fakelog\.Bundle\.p2[0-9a-f]{64}",recipient),recipient
    assert sorted(rights) == ["read","write"], rights
    assert set(docs.List(recipient,timeout=10)) == {doc_id}
    print(recipient)
elif action == "absent":
    assert not docs.List(sys.argv[3],timeout=10), "temporary toolkit grant remained"
else:
    raise AssertionError("bad observer operation")
assert bus.get_name_owner(name) == owner, "Documents Portal owner changed"
PY
}
wait_line() {
    local pattern=$1
    for ((i=0; i<1850; ++i)); do
        if grep -Eq "$pattern" "$log"; then return 0; fi
        if ! kill -0 "$pid" 2>/dev/null; then break; fi
        sleep .1
    done
    cat "$log" >&2
    echo "Missing GTK fixture progress: $pattern" >&2
    return 1
}
observe_cancel() {
    local answer
    read -r -p 'If the actual system file chooser appeared and you pressed Cancel, type CANCELLED: ' answer
    [[ $answer == CANCELLED ]] || {
        echo 'Cancellation not confirmed; do not count this run as a pass.' >&2
        return 1
    }
}
fresh() {
    timeout 30 "$entry" empty </dev/null | grep -Fx 'gtk fresh instance empty'
}
assert_original() {
    [[ $(cat "$project/fixture.guard") == "$guard" &&
        $(cat "$project/edit.txt") == 'edited by Gtk' &&
        $(cat "$project/created.txt") == 'created by Gtk' &&
        $(cat "$project/rename-after.txt") == 'rename marker' &&
        ! -e $project/rename-before.txt && ! -e $project/delete-me.txt ]]
    [[ $(cat "$neighbor/secret.txt") == "$guard:neighbor" && $(find "$neighbor" -mindepth 1 | wc -l) == 1 ]]
}
fresh
owner=$(portal_info owner)
portal_info versions
session=session
if [[ $settings == true ]]; then
    # Separate opt-in target check: declaration alone is not consent.
    timeout 30 "$entry" settings-denied </dev/null | grep -Fx 'settings denied'
    "$cli" grant "$file" desktop-settings
    session=session-settings
fi
printf '\nUse the next native GTK window. In its first system folder chooser, press Cancel.\n'
timeout --kill-after=20s 750 "$entry" "$session" </dev/null >"$log" 2>&1 &
pid=$!
wait_line '^gtk initial cancel$'
observe_cancel
grep -E '^sandbox (GTK|GLib|GDK) ' "$log"
if [[ $settings == true ]]; then grep -Fx 'settings appearance read' "$log"; fi
[[ -d $control && ! -L $control ]]
printf '\nIn the NEXT native GTK folder chooser, select ONLY:\n  %s\n' "$project"
touch "$control/choose"
wait_line '^gtk-selected [A-Za-z0-9._-]+$'
doc=$(awk '/^gtk-selected / {print $2}' "$log")
[[ $doc =~ ^[A-Za-z0-9_.-]{1,255}$ ]]
recipient=$(portal_info entry "$owner" "$doc" "$project")
assert_original
portal_info versions
printf '\nThe same native GTK application will show another chooser. Press Cancel.\n'
touch "$control/cancel"
wait_line '^gtk final cancel$'
observe_cancel
[[ $(portal_info entry "$owner" "$doc" "$project") == "$recipient" ]]
touch "$control/finish"
wait "$pid"
pid=
grep -Fx 'gtk fixture passed' "$log"
portal_info absent "$owner" "$recipient"
assert_original
fresh
if [[ $settings == true ]]; then
    [[ $(grep -Fxc 'settings appearance read' "$log") == 2 ]]
    "$cli" revoke "$file" desktop-settings
    timeout 30 "$entry" settings-denied </dev/null | grep -Fx 'settings denied'
fi
"$cli" app remove "$id"
passed=true
echo 'PASS: actual GTK3 FileChooserNative Wayland folder picker, virtual selected URI, guarded original write/edit/rename/delete, cancellation and clean instance withdrawal.'
if [[ $settings == true ]]; then
    echo 'PASS: additional independent Settings permission, denied before grant and after revoke, typed appearance reads before and after chooser in same private-bus instance; no claim about other Settings keys or live signal delivery.'
fi
