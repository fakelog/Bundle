#!/usr/bin/env bash
# Standard raw-D-Bus SaveFiles in a real managed instance. Not a toolkit test.
set -euo pipefail
umask 077
repo=$(cd "$(dirname "$0")/.." && pwd)
skip() { echo "NOT_RUN: $*" >&2; exit 77; }
[[ ${BUNDLE_DISPOSABLE_VM:-0} == 1 && $(id -u) != 0 && -t 0 && -t 1 ]] || skip 'disposable graphical VM, ordinary interactive user'
[[ $# == 1 && $1 == /* ]] || { echo 'Usage: tests/live-save-files-vm.sh /absolute/path/to/bundle' >&2; exit 2; }
cli=$(realpath -- "$1")
[[ -x $cli && -x ${cli%/*}/bundle-runtime ]] || skip 'matched CLI/runtime'
account=$(getent passwd "$(id -u)" | cut -d: -f6)
[[ -n $account && $HOME == "$account" && $HOME == /* && $HOME != / && -d $HOME &&
   ${XDG_RUNTIME_DIR:-} == "/run/user/$(id -u)" && -S $XDG_RUNTIME_DIR/bus &&
   -n ${WAYLAND_DISPLAY:-} && -c /dev/fuse && -r /dev/fuse && -w /dev/fuse ]] || skip 'canonical graphical session and usable Documents FUSE required'
socket=$WAYLAND_DISPLAY
[[ $socket == /* ]] || socket="$XDG_RUNTIME_DIR/$socket"
[[ -S $socket ]] || skip 'Wayland socket unavailable'
/usr/bin/python3 -I -c 'import dbus; from dbus.mainloop.glib import DBusGMainLoop; from gi.repository import GLib; print("dbus-python",dbus.version,"GLib",GLib.MAJOR_VERSION,GLib.MINOR_VERSION,GLib.MICRO_VERSION)' || skip 'missing dbus-python or Python GI/GLib'
printf 'desktop=%q session=%q\n' "${XDG_CURRENT_DESKTOP:-unknown}" "${XDG_SESSION_TYPE:-unknown}"
"$cli" --version
sha256sum "$cli" "${cli%/*}/bundle-runtime"
if command -v pacman >/dev/null; then
    pacman -Q | grep -E '^xdg-desktop-portal([[:space:]]|-)' || true
elif command -v dpkg-query >/dev/null; then
    dpkg-query -W -f='${Package} ${Version}\n' 'xdg-desktop-portal*' || true
fi

work=$(mktemp -d "$HOME/BundleBatchAcceptance.XXXXXXXX")
passed=false
pid=
finish() {
    if [[ -n $pid ]]; then kill -TERM "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
    if [[ $passed == true ]]; then
        rm -rf --one-file-system -- "$work"
    else
        echo "NOT PASSED; retaining disposable test data at $work. Remaining rights not confirmed withdrawn." >&2
    fi
}
trap finish EXIT
export XDG_STATE_HOME="$work/state" XDG_DATA_HOME="$work/data"
export XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache"
folder="$work/BatchOutput"
mkdir -- "$work/AppDir" "$folder" "$XDG_STATE_HOME" "$XDG_DATA_HOME" "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME"
guard=$(openssl rand -hex 24)
printf '%s:occupied\n' "$guard" >"$folder/occupied.txt"
printf '%s:neighbor\n' "$guard" >"$folder/neighbor.txt"
/usr/bin/python3 -I - "$work/AppDir/fixture.json" "$folder" "$guard" <<'PY'
import json,sys
from pathlib import Path
Path(sys.argv[1]).write_text(json.dumps(dict(zip(("source", "guard"), sys.argv[2:]))))
PY
install -m700 "$repo/tests/live-save-files-fixture.py" "$work/AppDir/AppRun"
app="org.example.BundleBatch.F${guard:0:16}"
cat >"$work/manifest.toml" <<TOML
version = 1
id = "$app"
entrypoint = "AppRun"
document_recipient = "profile-v2"
live_file_chooser = "files-v1"
[permission.optional]
documents-write = true
TOML
openssl genpkey -algorithm ED25519 -out "$work/key.pem"
openssl pkey -in "$work/key.pem" -pubout -out "$work/public.pem"
"$cli" pack "$work/AppDir" --manifest "$work/manifest.toml" -o "$work/unsigned"
file="$work/fixture.bundle"
"$cli" sign "$work/unsigned" "$work/key.pem" -o "$file"
"$cli" trust "$app" "$work/public.pem"
"$cli" app install "$file"
"$cli" app shortcut "$app"
entry=$("$cli" app launcher-path "$app")
[[ -x $entry ]]
permission_state() {
    "$cli" permissions --json "$file" | /usr/bin/python3 -I -c '
import json,sys
r=json.load(sys.stdin)
assert r["id"]==sys.argv[1] and r["live_file_chooser"]=="files-v1",r
assert [(p["name"],p["required"],p["granted"]) for p in r["permissions"]]==[("documents-write", False, False)],r
print(r["sha256"])
' "$app"
}
digest=$(permission_state)
[[ $digest =~ ^[0-9a-f]{64}$ ]]
control="$XDG_STATE_HOME/bundle/$digest/data"
log="$work/app.log"
wait_line() {
    local i
    for ((i=0;i<3750;i++)); do
        if grep -Fxq "$1" "$log"; then return 0; fi
        if ! kill -0 "$pid" 2>/dev/null; then break; fi
        sleep .1
    done
    cat "$log" >&2
    echo "Expected fixture progress missing: $1" >&2; return 1
}
observe() {
    local answer
    read -r -p "If you observed $1, type $2: " answer
    [[ $answer == "$2" ]] || { echo 'Operator observation not confirmed.' >&2; return 1; }
}
# Never enumerate other recipients. This observer reads only the IDs returned
# to our synthetic app, and the exact writer obtained via authenticated Info.
portal() {
    /usr/bin/python3 -I - "$@" <<'PY'
import dbus,os,re,sys
name="org.freedesktop.portal.Documents"
bus=dbus.bus.BusConnection("unix:path="+os.environ["XDG_RUNTIME_DIR"]+"/bus")
owner=bus.get_name_owner(name)
if sys.argv[1]=="owner":
    print(owner); sys.exit()
assert sys.argv[2]==owner, "host Documents owner changed"
docs=dbus.Interface(bus.get_object(owner,"/org/freedesktop/portal/documents",introspect=False),name)
if sys.argv[1]=="entry":
    doc,path=sys.argv[3:]
    source,rights=docs.Info(doc,timeout=10)
    assert bytes(source)==os.fsencode(path)+b"\0" and len(rights)==1, "wrong host source or recipients"
    [(recipient,perms)]=rights.items()
    assert re.fullmatch(r"io\.github\.fakelog\.Bundle\.w2[0-9a-f]{64}",recipient)
    assert sorted(perms)==["read","write"]
    print(recipient)
elif sys.argv[1]=="list":
    assert set(docs.List(sys.argv[3],timeout=10))==set(sys.argv[4:]), "writer inventory changed"
else:
    raise AssertionError("bad host observer operation")
assert bus.get_name_owner(name)==owner
PY
}
fresh() { timeout 45 "$entry" fresh </dev/null | grep -Fx 'fresh instance empty'; }
fresh
owner=$(portal owner)
echo "Choose ONLY $folder in the system folder picker. Confirm ONLY the exact directory and the ordered names z-report.txt then a-totals.csv for this build in the separate system consent dialog."
echo "Expected signed build: $app / $digest"
timeout --kill-after=20s 2100 "$entry" session </dev/null >"$log" 2>&1 & pid=$!
wait_line 'ordered reservations ready'
[[ -d $control && ! -L $control ]]
d0=$(awk '$1=="reserved" && $2=="0" && $3=="z-report.txt" {print $4}' "$log")
d1=$(awk '$1=="reserved" && $2=="1" && $3=="a-totals.csv" {print $4}' "$log")
for id in "$d0" "$d1"; do [[ $id =~ ^[A-Za-z0-9_.-]{1,255}$ && $id != . && $id != .. ]]; done
[[ $d0 != "$d1" ]]
writer=$(portal entry "$owner" "$d0" "$folder/z-report.txt")
unchanged_rights() {
    [[ $(portal entry "$owner" "$d0" "$folder/z-report.txt") == "$writer" &&
       $(portal entry "$owner" "$d1" "$folder/a-totals.csv") == "$writer" ]]
    portal list "$owner" "$writer" "$d0" "$d1"
}
unchanged_rights
[[ ! -e $folder/z-report.txt && ! -L $folder/z-report.txt &&
   ! -e $folder/a-totals.csv && ! -L $folder/a-totals.csv ]]
observe 'the system chooser and separate trusted read/write disclosure for exactly the printed build, directory and names in that order' APPROVED
touch "$control/write-fixtures"
wait_line 'wrote exact fixtures'
check_files() {
    /usr/bin/python3 -I - "$folder" "$guard" <<'PY'
from pathlib import Path
import sys
root=Path(sys.argv[1])
expected={"z-report.txt":"0:z-report.txt","a-totals.csv":"1:a-totals.csv","occupied.txt":"occupied","neighbor.txt":"neighbor"}
assert {p.name for p in root.iterdir()}==set(expected)
for name,body in expected.items():
    p=root/name
    assert p.is_file() and not p.is_symlink() and p.read_bytes()==(sys.argv[2]+":"+body+"\n").encode()
PY
}
check_files
fresh
echo 'Cancel the next folder picker. No subsequent consent dialog should authorize a file.'
touch "$control/picker_cancel"
wait_line 'unchanged picker_cancel'
observe 'the system picker being cancelled and dismissed' CANCELLED
unchanged_rights; check_files
echo "Choose ONLY $folder, then DENY the separate confirmation for consent-cancel.txt."
touch "$control/consent_cancel"
wait_line 'unchanged consent_cancel'
observe 'the trusted second dialog for the indicated file being denied and dismissed' DENIED
unchanged_rights; check_files
echo "Choose ONLY $folder. Candidate names are never-created.txt and occupied.txt; occupied.txt already exists. This must not grant either name."
touch "$control/collision"
wait_line 'unchanged collision'
observe 'the stated folder being selected; no replacement, redirection or partial success' REJECTED
unchanged_rights; check_files

# Verify the individually revocable receipt of the first member, then prove
# that the other member survives in BOTH the host and same live client.
"$cli" documents live inventory --sha256 "$digest" "$file" --json >"$work/inventory.json"
pair=$(/usr/bin/python3 -I - "$work/inventory.json" "$digest" "$d0" "$d1" <<'PY'
import json,sys
r=json.load(open(sys.argv[1]))
assert r["sha256"]==sys.argv[2] and r["status"]=="ok" and r["unknown"]==0
rows=r["entries"]
assert len(rows)==2 and {e["document_id"] for e in rows}==set(sys.argv[3:])
assert len({e["instance"] for e in rows})==1 and len({e["grant"] for e in rows})==2
for e in rows:
    assert e["scope"]=="documents-write" and e["rights"]==["read","write"]
    index=sys.argv[3:].index(e["document_id"])
    assert bytes.fromhex(e["basename_utf8_hex"]).decode()==("z-report.txt","a-totals.csv")[index]
[e]=[e for e in rows if e["document_id"]==sys.argv[3]]
print(e["instance"],e["grant"])
PY
)
read -r instance grant <<<"$pair"
"$cli" documents live inspect --sha256 "$digest" "$file" "$instance" "$grant" --json >"$work/inspect.json"
token=$(/usr/bin/python3 -I - "$work/inspect.json" "$digest" "$instance" "$grant" "$d0" <<'PY'
import json,re,sys
r=json.load(open(sys.argv[1]))
assert (r["status"],r["sha256"],r["instance"],r["grant"])==("ok",*sys.argv[2:5])
e=r["entry"]
assert e["document_id"]==sys.argv[5] and bytes.fromhex(e["basename_utf8_hex"])==b"z-report.txt" and e["rights"]==["read","write"]
assert re.fullmatch(r"[0-9a-f]{32}",e["entry_state"])
print(e["entry_state"])
PY
)
observe "the reviewed synthetic entry z-report.txt (read/write, grant $grant); to revoke ONLY this one and leave a-totals.csv accessible" REVOKE
"$cli" documents live revoke --sha256 "$digest" --if-entry-state "$token" "$file" "$instance" "$grant" --json >"$work/revoke.json"
/usr/bin/python3 -I - "$work/revoke.json" "$digest" "$instance" "$grant" <<'PY'
import json,sys
r=json.load(open(sys.argv[1]))
assert (r["status"],r["sha256"],r["instance"],r["grant"])==("confirmed",*sys.argv[2:5])
assert all(r[k] is True for k in ("attempted","acknowledged","selected_absent"))
PY
portal list "$owner" "$writer" "$d1"
[[ $(portal entry "$owner" "$d1" "$folder/a-totals.csv") == "$writer" ]]
touch "$control/after-revoke"
wait_line 'other batch entry still usable'
check_files
touch "$control/exit"
wait "$pid"; pid=
grep -Fx 'orderly exit' "$log"
portal list "$owner" "$writer"
[[ $(permission_state) == "$digest" ]]
fresh
check_files
"$cli" app remove "$app"
passed=true
echo 'PASS: native raw-D-Bus SaveFiles, explicit two-stage consent, ordered writable files without a parent grant, collision and cancel without partial issuance, one live revoke with surviving sibling, and orderly cleanup. No toolkit, crash or transactional-write claim.'
