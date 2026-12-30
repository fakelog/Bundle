#!/usr/bin/env bash
# Disposable graphical guest: real host FileChooser, Documents FUSE, and CLI.
set -euo pipefail
umask 077
repo=$(cd "$(dirname "$0")/.." && pwd)
skip() { echo "NOT_RUN: $*" >&2; exit 77; }
[[ ${BUNDLE_DISPOSABLE_VM:-0} == 1 && $(id -u) != 0 && -t 0 && -t 1 ]] || skip 'disposable graphical VM, ordinary interactive user'
[[ $# == 1 ]] || { echo 'Usage: tests/live-file-revoke-vm.sh /absolute/path/to/bundle' >&2; exit 2; }
cli=$(realpath -- "$1")
[[ -x $cli && -x ${cli%/*}/bundle-runtime ]] || skip 'matched CLI/runtime'
account=$(getent passwd "$(id -u)" | cut -d: -f6)
[[ -n $account && $HOME == "$account" && $HOME == /* && $HOME != / && -d $HOME &&
    ${XDG_RUNTIME_DIR:-} == "/run/user/$(id -u)" && -S $XDG_RUNTIME_DIR/bus &&
    -n ${WAYLAND_DISPLAY:-} && -c /dev/fuse && -r /dev/fuse && -w /dev/fuse ]] || skip 'literal home, canonical Wayland and FUSE'
socket=$WAYLAND_DISPLAY
[[ $socket == /* ]] || socket="$XDG_RUNTIME_DIR/$socket"
[[ -S $socket ]] || skip 'Wayland socket unavailable'
/usr/bin/python3 -I - <<'PY' || skip 'missing Gtk3/PyGObject/dbus-python'
import dbus,gi
gi.require_version("Gtk","3.0")
from gi.repository import Gtk,GLib
print("host GTK",Gtk.get_major_version(),Gtk.get_minor_version(),Gtk.get_micro_version())
print("host GLib",GLib.MAJOR_VERSION,GLib.MINOR_VERSION,GLib.MICRO_VERSION)
print("dbus-python",dbus.version)
PY
printf 'desktop=%q session=%q\n' "${XDG_CURRENT_DESKTOP:-unknown}" "${XDG_SESSION_TYPE:-unknown}"
"$cli" --version
sha256sum "$cli" "${cli%/*}/bundle-runtime"
if command -v pacman >/dev/null; then
    pacman -Q | grep -E '^(gtk3|glib2|python-gobject|python-dbus|xdg-desktop-portal([[:space:]]|-))' || true
elif command -v dpkg-query >/dev/null; then
    dpkg-query -W -f='${Package} ${Version}\n' | grep -E '^(libgtk-3-|libglib2.0-|gir1.2-gtk-3.0 |python3-(gi|dbus) |xdg-desktop-portal([[:space:]]|-))' || true
fi
work=$(mktemp -d "$HOME/BundleLiveRevokeAcceptance.XXXXXXXX")
passed=false
pid_a=
pid_b=
finish() {
    if [[ -n $pid_a ]]; then kill -TERM "$pid_a" 2>/dev/null || true; wait "$pid_a" 2>/dev/null || true; fi
    if [[ -n $pid_b ]]; then kill -TERM "$pid_b" 2>/dev/null || true; wait "$pid_b" 2>/dev/null || true; fi
    if [[ $passed == true ]]; then
        rm -rf --one-file-system -- "$work"
    else
        echo "NOT PASSED; retained synthetic fixtures at $work. No claim about remaining portal rights." >&2
    fi
}
trap finish EXIT
export XDG_STATE_HOME="$work/state" XDG_DATA_HOME="$work/data"
export XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache"
inputs="$work/Files"; neighbor="$work/Unselected"
mkdir -p -- "$work/AppDir" "$inputs" "$neighbor" "$XDG_STATE_HOME" "$XDG_DATA_HOME" "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME"
guard=$(openssl rand -hex 24)
for name in shared.txt peer-read.txt write-one.txt write-two.txt; do
    printf '%s:%s\n' "$guard" "$name" >"$inputs/$name"
done
printf '%s:neighbor\n' "$guard" >"$neighbor/neighbor.txt"
/usr/bin/python3 -I - "$work/AppDir/fixture.json" "$guard" "$inputs" "$neighbor" <<'PY'
import json,sys
from pathlib import Path
Path(sys.argv[1]).write_text(json.dumps(dict(zip(("guard","inputs","neighbor"),sys.argv[2:]))))
PY
install -m700 "$repo/tests/live-file-revoke-gtk-fixture.py" "$work/AppDir/AppRun"
app="org.example.BundleLiveRevoke.F${guard:0:16}"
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
"$cli" pack "$work/AppDir" --manifest "$work/manifest.toml" -o "$work/fixture.unsigned"
file="$work/fixture.bundle"
"$cli" sign "$work/fixture.unsigned" "$work/key.pem" -o "$file"
"$cli" trust "$app" "$work/public.pem"
"$cli" app install "$file"
"$cli" app shortcut "$app"
entry=$("$cli" app launcher-path "$app")
[[ -x $entry ]]
"$cli" grant "$file" wayland
permission_report() {
    "$cli" permissions --json "$file" | /usr/bin/python3 -I -c '
import json,sys
r=json.load(sys.stdin)
assert r["id"]==sys.argv[1] and r["live_file_chooser"]=="files-v1",r
assert {row["name"]:(row["required"],row["granted"]) for row in r["permissions"]} == {"wayland":(True,True),"documents":(False,False),"documents-write":(False,False)},r
print(r["sha256"])
' "$app"
}
digest=$(permission_report)
[[ $digest =~ ^[0-9a-f]{64}$ ]]
control="$XDG_STATE_HOME/bundle/$digest/data"

# Passive host observation ONLY. Every actual revocation below uses the
# authenticated Bundle CLI, never a raw Documents mutation.
portal_info() {
    /usr/bin/python3 -I - "$@" <<'PY'
import dbus,re,sys
bus=dbus.SessionBus()
name="org.freedesktop.portal.Documents"
op=sys.argv[1]
if op=="owner":
    print(bus.get_name_owner(name)); sys.exit()
owner=sys.argv[2]
assert bus.get_name_owner(name)==owner,"Documents epoch changed"
docs=dbus.Interface(bus.get_object(owner,"/org/freedesktop/portal/documents",introspect=False),name)
if op=="entry":
    doc,source,scope=sys.argv[3:]
    path,permissions=docs.Info(doc,timeout=10)
    assert bytes(path)==source.encode()+b"\0","wrong selected fixture source"
    assert len(permissions)==1,"unexpected other recipient on fresh ID"
    recipient,rights=next(iter(permissions.items()))
    prefix="h2" if scope=="read" else "w2"
    assert re.fullmatch(r"io\.github\.fakelog\.Bundle\."+prefix+r"[0-9a-f]{64}",recipient),recipient
    assert sorted(rights)==(["read"] if scope=="read" else ["read","write"]),rights
    print(recipient)
elif op=="absent":
    doc,source,recipient=sys.argv[3:]
    path,permissions=docs.Info(doc,timeout=10)
    assert bytes(path)==source.encode()+b"\0" and recipient not in permissions,"revoked document's original path/recipient not confirmed"
elif op=="list":
    assert set(docs.List(sys.argv[3],timeout=10))==set(sys.argv[4:]),"wrong live recipient inventory"
else:
    raise AssertionError("invalid observer operation")
assert bus.get_name_owner(name)==owner,"Documents epoch changed"
PY
}

wait_line() {
    local role=$1 pattern=$2 log="$work/$1.log" pid
    if [[ $role == a ]]; then pid=$pid_a; else pid=$pid_b; fi
    for ((i=0;i<3250;i++)); do
        if grep -Eq "$pattern" "$log"; then return 0; fi
        if ! kill -0 "$pid" 2>/dev/null; then break; fi
        sleep .1
    done
    cat "$log" >&2
    echo "Expected $role progress missing: $pattern" >&2; return 1
}
doc_id() {
    awk -v step="$2" -v name="$3" '$1=="selected" && $2==step && $3==name {print $4}' "$work/$1.log"
}
check_entry() {
    local doc=$1 basename=$2 scope=$3
    [[ $doc =~ ^[A-Za-z0-9_.-]{1,255}$ && $doc != . && $doc != .. ]]
    portal_info entry "$owner" "$doc" "$inputs/$basename" "$scope"
}
selected() {
    local answer
    read -r -p "If you saw the trusted system permission disclosure ($1) and selected ONLY the printed fixture files, type SELECTED: " answer
    [[ $answer == SELECTED ]]
}
fresh() { timeout 45 "$entry" fresh </dev/null | grep -Fx 'fresh instance empty'; }
fresh
owner=$(portal_info owner)
echo 'Instance A: select BOTH read-only fixture files:'
printf '  %s\n  %s\n' "$inputs/shared.txt" "$inputs/peer-read.txt"
timeout --kill-after=20s 2400 "$entry" a </dev/null >"$work/a.log" 2>&1 & pid_a=$!
wait_line a '^selected-complete read$'
[[ -d $control && ! -L $control ]]
a_shared=$(doc_id a read shared.txt); a_peer=$(doc_id a read peer-read.txt)
[[ $a_shared != "$a_peer" ]]
a_reader=$(check_entry "$a_shared" shared.txt read)
[[ $(check_entry "$a_peer" peer-read.txt read) == "$a_reader" ]]
portal_info list "$owner" "$a_reader" "$a_shared" "$a_peer"
selected 'read-only file access'
echo "Instance A: now save ONLY to $inputs/write-one.txt (confirm overwrite if asked; fixture does not change data)."
touch "$control/a-verify-read"
wait_line a '^selected-complete write-one$'
a_write_one=$(doc_id a write-one write-one.txt)
a_writer=$(check_entry "$a_write_one" write-one.txt write)
[[ $a_writer != "$a_reader" ]]
portal_info list "$owner" "$a_writer" "$a_write_one"
selected 'write permission for one exact file'
echo "Instance A: now save ONLY to $inputs/write-two.txt."
touch "$control/a-verify-write-one"
wait_line a '^selected-complete write-two$'
a_write_two=$(doc_id a write-two write-two.txt)
[[ $a_write_two != "$a_write_one" && $(check_entry "$a_write_two" write-two.txt write) == "$a_writer" ]]
portal_info list "$owner" "$a_writer" "$a_write_one" "$a_write_two"
selected 'write permission for one independent file'
touch "$control/a-verify-write-two"
wait_line a '^holding before revoke$'
echo "Instance B: independently open the SAME file, $inputs/shared.txt."
timeout --kill-after=20s 2400 "$entry" b </dev/null >"$work/b.log" 2>&1 & pid_b=$!
wait_line b '^selected-complete read$'
b_shared=$(doc_id b read shared.txt)
b_reader=$(check_entry "$b_shared" shared.txt read)
[[ $b_shared != "$a_shared" && $b_reader != "$a_reader" && $b_reader != "$a_writer" ]]
portal_info list "$owner" "$b_reader" "$b_shared"
selected 'independent read-only access'
touch "$control/b-verify-read"
wait_line b '^independent grant ready$'

# Validate the flat, path-free live inventory and map opaque broker receipt
# tokens to the actual virtual document IDs observed by both fixture clients.
inventory() {
    local output=$1; shift
    "$cli" documents live inventory --sha256 "$digest" "$file" --json >"$output"
    /usr/bin/python3 -I - "$output" "$app" "$digest" "$work" "$@" <<'PY'
import json,re,sys
from pathlib import Path
out,app,digest,host=sys.argv[1:5]
expected=set(sys.argv[5:])
raw=Path(out).read_text()
r=json.loads(raw)
assert host not in raw and "io.github.fakelog.Bundle.h2" not in raw and "io.github.fakelog.Bundle.w2" not in raw,"host authority leaked in live inventory"
assert r["schema"]==1 and r["id"]==app and r["sha256"]==digest and r["status"]=="ok" and r["unknown"]==0,r
entries=r["entries"]
assert len(entries)==len(expected) and {e["document_id"] for e in entries}==expected,r
assert len({e["grant"] for e in entries})==len(entries)
for e in entries:
    assert e["instance"].startswith("lease-") and re.fullmatch(r"[0-9a-f]{32}",e["grant"]) and e["entry_state"] is None,e
    name=bytes.fromhex(e["basename_utf8_hex"]).decode()
    assert name in ("shared.txt","peer-read.txt","write-one.txt","write-two.txt"),e
    if name.startswith("write-"):
        assert e["scope"]=="documents-write" and e["rights"]==["read","write"],e
    else:
        assert e["scope"]=="documents" and e["rights"]==["read"],e
baseline=Path(host)/"inventory-before.json"
if Path(out)!=baseline and baseline.is_file():
    original={e["document_id"]:e for e in json.loads(baseline.read_text())["entries"]}
    assert all(original[e["document_id"]]==e for e in entries),"surviving instance/token/rights changed"
PY
}
inventory "$work/inventory-before.json" "$a_shared" "$a_peer" "$a_write_one" "$a_write_two" "$b_shared"
lookup() {
    /usr/bin/python3 -I - "$work/inventory-before.json" "$1" <<'PY'
import json,sys
entries=json.load(open(sys.argv[1]))["entries"]
[e]=[e for e in entries if e["document_id"]==sys.argv[2]]
print(e["instance"],e["grant"])
PY
}
read -r instance_a grant_shared <<<"$(lookup "$a_shared")"
read -r instance_peer grant_peer <<<"$(lookup "$a_peer")"
read -r instance_w1 grant_w1 <<<"$(lookup "$a_write_one")"
read -r instance_w2 grant_w2 <<<"$(lookup "$a_write_two")"
read -r instance_b grant_b <<<"$(lookup "$b_shared")"
[[ $instance_a == "$instance_peer" && $instance_a == "$instance_w1" && $instance_a == "$instance_w2" && $instance_a != "$instance_b" ]]
inspect() {
    local instance=$1 grant=$2 document=$3 output=$4
    "$cli" documents live inspect --sha256 "$digest" "$file" "$instance" "$grant" --json >"$output"
    /usr/bin/python3 -I - "$output" "$instance" "$grant" "$document" "$digest" <<'PY'
import json,re,sys
r=json.load(open(sys.argv[1]))
assert r["status"]=="ok" and r["instance"]==sys.argv[2] and r["grant"]==sys.argv[3] and r["sha256"]==sys.argv[5],r
e=r["entry"]
assert e["document_id"]==sys.argv[4] and e["instance"]==sys.argv[2] and e["grant"]==sys.argv[3],e
assert re.fullmatch(r"[0-9a-f]{32}",e["entry_state"]),e
print(e["entry_state"])
PY
}
revoke() {
    local expected=$1 instance=$2 grant=$3 state=$4 output=$5
    if "$cli" documents live revoke --sha256 "$digest" --if-entry-state "$state" "$file" "$instance" "$grant" --json >"$output"; then
        [[ $expected == confirmed ]]
    else
        [[ $expected == stale ]]
    fi
    /usr/bin/python3 -I - "$output" "$expected" "$instance" "$grant" "$digest" <<'PY'
import json,sys
r=json.load(open(sys.argv[1]))
assert r["status"]==sys.argv[2] and r["instance"]==sys.argv[3] and r["grant"]==sys.argv[4] and r["sha256"]==sys.argv[5],r
expected=(r["status"]=="confirmed")
assert all(r[k] is expected for k in ("attempted","acknowledged","selected_absent")),r
PY
}
all_initial_rights() {
    portal_info list "$owner" "$a_reader" "$a_shared" "$a_peer"
    portal_info list "$owner" "$a_writer" "$a_write_one" "$a_write_two"
    portal_info list "$owner" "$b_reader" "$b_shared"
    [[ $(check_entry "$a_shared" shared.txt read) == "$a_reader" &&
       $(check_entry "$a_peer" peer-read.txt read) == "$a_reader" &&
       $(check_entry "$a_write_one" write-one.txt write) == "$a_writer" &&
       $(check_entry "$a_write_two" write-two.txt write) == "$a_writer" &&
       $(check_entry "$b_shared" shared.txt read) == "$b_reader" ]]
}
old=$(inspect "$instance_a" "$grant_shared" "$a_shared" "$work/old-review.json")
token=$(inspect "$instance_a" "$grant_shared" "$a_shared" "$work/new-review.json")
[[ $old != "$token" ]]
revoke stale "$instance_a" "$grant_shared" "$old" "$work/stale.json"
revoke stale "$instance_b" "$grant_b" "$token" "$work/cross-instance.json"
all_initial_rights
touch "$control/a-check-stale"
wait_line a '^unchanged after stale$'
revoke confirmed "$instance_a" "$grant_shared" "$token" "$work/revoke-read.json"
portal_info absent "$owner" "$a_shared" "$inputs/shared.txt" "$a_reader"
portal_info list "$owner" "$a_reader" "$a_peer"
portal_info list "$owner" "$a_writer" "$a_write_one" "$a_write_two"
portal_info list "$owner" "$b_reader" "$b_shared"
[[ $(check_entry "$a_peer" peer-read.txt read) == "$a_reader" &&
   $(check_entry "$a_write_one" write-one.txt write) == "$a_writer" &&
   $(check_entry "$a_write_two" write-two.txt write) == "$a_writer" &&
   $(check_entry "$b_shared" shared.txt read) == "$b_reader" ]]
revoke stale "$instance_a" "$grant_shared" "$token" "$work/replay.json"
inventory "$work/inventory-after-read.json" "$a_peer" "$a_write_one" "$a_write_two" "$b_shared"
touch "$control/a-check-read-revoke" "$control/b-check-read-revoke"
wait_line a '^fresh-open-denied shared.txt$'
wait_line a '^alive after read revoke$'
wait_line b '^independent still usable$'
grep -E '^held-fd shared.txt ' "$work/a.log"
token_w=$(inspect "$instance_a" "$grant_w1" "$a_write_one" "$work/write-review.json")
revoke confirmed "$instance_a" "$grant_w1" "$token_w" "$work/revoke-write.json"
portal_info absent "$owner" "$a_write_one" "$inputs/write-one.txt" "$a_writer"
portal_info list "$owner" "$a_reader" "$a_peer"
portal_info list "$owner" "$a_writer" "$a_write_two"
portal_info list "$owner" "$b_reader" "$b_shared"
[[ $(check_entry "$a_write_two" write-two.txt write) == "$a_writer" &&
   $(check_entry "$a_peer" peer-read.txt read) == "$a_reader" &&
   $(check_entry "$b_shared" shared.txt read) == "$b_reader" ]]
inventory "$work/inventory-after-write.json" "$a_peer" "$a_write_two" "$b_shared"
touch "$control/a-check-write-revoke" "$control/b-check-write-revoke"
wait_line a '^fresh-open-denied write-one.txt$'
wait_line a '^alive after write revoke$'
wait_line b '^independent after write revoke$'
wait_line a '^holding until final stop$'
wait_line b '^holding until final stop$'
grep -E '^held-fd write-one.txt ' "$work/a.log"
"$cli" instances --json "$file" | /usr/bin/python3 -I -c '
import json,sys
r=json.load(sys.stdin); assert r["sha256"]==sys.argv[1] and r["verified"]==2 and r["unknown"]==0,r
' "$digest"
echo 'Both instances remained alive after selective revocations. Stop both through the separately authorized whole-build cleanup command.'
"$cli" stop --sha256 "$digest" "$file" | tee "$work/stop.json"
/usr/bin/python3 -I -c 'import json,sys;r=json.load(sys.stdin);assert r["complete"] is True and r["observed_exit"]>=2,r' <"$work/stop.json"
wait "$pid_a" || true; pid_a=
wait "$pid_b" || true; pid_b=
portal_info list "$owner" "$a_reader"
portal_info list "$owner" "$a_writer"
portal_info list "$owner" "$b_reader"
portal_info absent "$owner" "$a_peer" "$inputs/peer-read.txt" "$a_reader"
portal_info absent "$owner" "$a_write_two" "$inputs/write-two.txt" "$a_writer"
portal_info absent "$owner" "$b_shared" "$inputs/shared.txt" "$b_reader"
inventory "$work/inventory-after-stop.json"
for name in shared.txt peer-read.txt write-one.txt write-two.txt; do
    [[ $(cat "$inputs/$name") == "$guard:$name" ]]
done
[[ $(cat "$neighbor/neighbor.txt") == "$guard:neighbor" ]]
[[ $(find "$neighbor" -mindepth 1 | wc -l) == 1 && $(find "$inputs" -mindepth 1 | wc -l) == 4 ]]
[[ $(permission_report) == "$digest" ]]
fresh
"$cli" app remove "$app"
passed=true
echo 'PASS: real GTK and exact CLI selective read/write revocation, stale/replay/cross-instance refusal, unchanged peer grants, future opens denied, both clients remain alive, independent same-source grant survives, whole-build cleanup confirmed. Previously open FDs reported separately, no claim of closing them.'
