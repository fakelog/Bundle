#!/usr/bin/env bash
# Opt-in acceptance on a real disposable native graphical VM. Not headless CI.
# The fixture never writes another selection without its random guard.
set -euo pipefail
umask 077
repo=$(cd "$(dirname "$0")/.." && pwd)
cli=$(realpath -- "${1:?usage: BUNDLE_DISPOSABLE_VM=1 tests/live-filechooser-vm.sh /path/to/matched/bundle}")
[[ $# == 1 && -x $cli ]]
[[ ${BUNDLE_DISPOSABLE_VM:-0} == 1 && $(id -u) != 0 && -t 0 && -t 1 ]] || {
    echo 'NOT_RUN: use a disposable graphical VM and an ordinary interactive desktop user.' >&2
    exit 77
}
account_home=$(getent passwd "$(id -u)" | cut -d: -f6)
[[ -n $account_home && $HOME == "$account_home" && $HOME == /* && $HOME != / && -d $HOME &&
   ${XDG_RUNTIME_DIR:-} == "/run/user/$(id -u)" &&
   ( -n ${WAYLAND_DISPLAY:-} || -n ${DISPLAY:-} ) ]] || {
    echo 'NOT_RUN: literal account HOME and canonical graphical session required.' >&2
    exit 77
}
python3 -I -c 'import dbus; from dbus.mainloop.glib import DBusGMainLoop; from gi.repository import GLib' || {
    echo 'NOT_RUN: Python 3 requires dbus-python and PyGObject with GLib introspection.' >&2
    exit 77
}
work=$(mktemp -d "$HOME/BundleLiveChooserAcceptance.XXXXXXXX")
passed=false
pid=
finish() {
    if [[ -n $pid ]]; then
        # Ask our bounded test launcher to terminate and let its supervisor
        # tear down the instance; never force a successful cleanup claim.
        kill -TERM "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
    if [[ $passed == true ]]; then
        rm -rf --one-file-system -- "$work"
    else
        printf '\nNOT PASSED; preserved disposable fixture and logs: %s\n' "$work" >&2
        printf 'Any surviving portal authority is not counted as withdrawn. Review only this fixture in the disposable VM.\n' >&2
    fi
}
trap finish EXIT
export XDG_STATE_HOME="$work/state" XDG_DATA_HOME="$work/data"
export XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache"
mkdir "$work/AppDir" "$XDG_STATE_HOME" "$XDG_DATA_HOME" "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME"
guard=$(openssl rand -hex 24)
for label in A B; do
    project="$work/Project $label"
    mkdir "$project" "$project/nested"
    printf '%s:%s\n' "$guard" "$label" >"$project/fixture.guard"
    printf 'original\n' >"$project/edit.txt"
    printf 'rename marker\n' >"$project/rename-before.txt"
    printf 'delete marker\n' >"$project/delete-me.txt"
    printf 'nested marker\n' >"$project/nested/existing.txt"
    printf 'replace marker\n' >"$project/replace-target.txt"
done
neighbor="$work/Unselected neighbor"
mkdir "$neighbor"
printf 'neighbor:%s\n' "$guard" >"$neighbor/secret.txt"
python3 -I - "$work/AppDir/fixture.json" "$guard" "$work/Project A" "$work/Project B" "$neighbor" <<'PY'
import json, sys
from pathlib import Path
Path(sys.argv[1]).write_text(json.dumps({
    "guard": sys.argv[2], "originals": dict(zip(("A", "B", "neighbor"), sys.argv[3:]))
}))
PY
install -m 700 "$repo/tests/live-filechooser-fixture.py" "$work/AppDir/AppRun"
# Unique app ID + fresh key + profile; no previous state in the actual session.
id="org.example.BundleLiveAcceptance.F${guard:0:16}"
cat >"$work/manifest.toml" <<TOML
version = 1
id = "$id"
entrypoint = "AppRun"
document_recipient = "profile-v2"
live_file_chooser = "directory-write-v1"

[permission.optional]
document-folders-write = true
TOML
openssl genpkey -algorithm ED25519 -out "$work/key.pem"
openssl pkey -in "$work/key.pem" -pubout -out "$work/public.pem"
"$cli" pack "$work/AppDir" --manifest "$work/manifest.toml" -o "$work/live.unsigned"
file="$work/live.bundle"
"$cli" sign "$work/live.unsigned" "$work/key.pem" -o "$file"
"$cli" trust "$id" "$work/public.pem"
"$cli" app install "$file"
"$cli" app shortcut "$id"
entry=$("$cli" app launcher-path "$id")
[[ -x $entry ]]
digest=$("$cli" permissions --json "$file" | python3 -I -c '
import json,sys
r=json.load(sys.stdin)
assert r["id"] == sys.argv[1] and r["live_file_chooser"] == "directory-write-v1", r
rows=r["permissions"]
assert len(rows) == 1 and rows[0]["name"] == "document-folders-write" and rows[0]["required"] is False, r
assert rows[0]["granted"] is False, r
print(r["sha256"])
' "$id")
[[ $digest =~ ^[0-9a-f]{64}$ ]]
control="$XDG_STATE_HOME/bundle/$digest/data"
log="$work/session.log"

# Read-only host observer of just the specific disposable entries returned by
# the fixture. Do not enumerate unrelated user documents; an endpoint restart
# cannot masquerade as successful cleanup.
portal_info() {
    python3 -I - "$@" <<'PY'
import dbus, re, sys
from pathlib import Path
bus = dbus.SessionBus()
name = "org.freedesktop.portal.Documents"
if sys.argv[1] == "owner":
    print(bus.get_name_owner(name))
    sys.exit()
owner = sys.argv[2]
assert bus.get_name_owner(name) == owner, "Documents service owner changed"
docs = dbus.Interface(bus.get_object(owner, "/org/freedesktop/portal/documents", introspect=False), name)
if sys.argv[1] == "entry":
    doc_id, expected = sys.argv[3:]
    path, permissions = docs.Info(doc_id, timeout=10)
    assert bytes(path).rstrip(b"\0") == expected.encode(), "entry is not disposable project"
    # The fresh guard/key/path ought to yield exactly the ephemeral scope
    # created for this test. No claim about a general inventory is made.
    assert len(permissions) == 1, "unexpected second portal recipient"
    app, rights = next(iter(permissions.items()))
    assert re.fullmatch(r"io\.github\.fakelog\.Bundle\.p2[0-9a-f]{64}", app), app
    assert sorted(rights) == ["read", "write"], rights
    print(app)
elif sys.argv[1] == "list":
    app = sys.argv[3]
    assert set(docs.List(app, timeout=10)) == set(sys.argv[4:]), "recipient entries mismatch"
else:
    raise AssertionError("bad observer operation")
assert bus.get_name_owner(name) == owner, "Documents service owner changed"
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
    echo "Expected fixture progress missing: $pattern" >&2
    return 1
}
observe_cancel() {
    local observed
    read -r -p 'If the system chooser appeared and you pressed Cancel, type CANCELLED: ' observed
    [[ $observed == CANCELLED ]] || {
        echo 'Cancellation not confirmed; do not count this run as a pass.' >&2
        return 1
    }
}
fresh() {
    timeout 30 "$entry" empty </dev/null | grep -Fx 'fresh instance empty'
}
persisted_empty() {
    "$cli" documents workspaces inventory --sha256 "$digest" "$file" --json | python3 -I -c '
import json,sys
r=json.load(sys.stdin)
assert r["scope"] == "document-folders-write" and r["sha256"] == sys.argv[1], r
assert r["portal_status"] == "ok" and r["entries"] == [], r
assert r["local_enabled"] is False, r
' "$digest"
}
assert_original() {
    local label=$1 p="$work/Project $1"
    [[ $(cat "$p/fixture.guard") == "$guard:$label" && $(cat "$p/edit.txt") == edited ]]
    [[ $(cat "$p/created.txt") == created && $(cat "$p/rename-after.txt") == 'rename marker' ]]
    [[ ! -e $p/rename-before.txt && ! -e $p/delete-me.txt ]]
    [[ $(cat "$p/nested/existing.txt") == 'nested marker' && $(cat "$p/nested/generated.txt") == 'nested creation' ]]
    [[ $(cat "$p/new-directory/generated.txt") == 'directory creation' ]]
    [[ ! -e $p/replace-temp.txt && $(cat "$p/replace-target.txt") == 'atomic replacement' ]]
    [[ $(cat "$neighbor/secret.txt") == "neighbor:$guard" ]]
    [[ $(find "$neighbor" -mindepth 1 | wc -l) == 1 ]]
}
fresh
# Resolve the actual service owner after the first native launch has activated it.
owner=$(portal_info owner)
persisted_empty
printf '\nThe next launch should reject unsupported operations without any chooser, then show ONE chooser. Press Cancel.\n'
timeout --kill-after=20s 1200 "$entry" session </dev/null >"$log" 2>&1 &
pid=$!
wait_line '^unsupported calls rejected$'
wait_line '^initial cancel$'
observe_cancel
[[ -d $control && ! -L $control ]]
printf '\nSelect ONLY the first disposable project through the consent UI and system chooser:\n  %s\n' "$work/Project A"
touch "$control/select-A"
wait_line '^selected-A [A-Za-z0-9._-]+$'
docA=$(awk '/^selected-A / {print $2}' "$log")
[[ $docA =~ ^[A-Za-z0-9._-]{1,255}$ ]]
recipient=$(portal_info entry "$owner" "$docA" "$work/Project A")
portal_info list "$owner" "$recipient" "$docA"
assert_original A
# The first process is still waiting for our own fixture control file.
# Same-build second instance must not receive the first's granted directory.
fresh
printf '\nIn the SAME running application, select ONLY the second disposable project:\n  %s\n' "$work/Project B"
touch "$control/select-B"
wait_line '^selected-B [A-Za-z0-9._-]+$'
docB=$(awk '/^selected-B / {print $2}' "$log")
[[ $docB =~ ^[A-Za-z0-9._-]{1,255}$ && $docA != "$docB" ]]
[[ $(portal_info entry "$owner" "$docB" "$work/Project B") == "$recipient" ]]
portal_info list "$owner" "$recipient" "$docA" "$docB"
assert_original A
assert_original B
printf '\nA third request will show a chooser; press Cancel again.\n'
touch "$control/cancel-again"
wait_line '^final cancel$'
observe_cancel
portal_info list "$owner" "$recipient" "$docA" "$docB"
printf '\nThe next request is automatically closed by the application using Request.Close. Do not interact with any dialog.\n'
touch "$control/close-request"
wait_line '^request close$'
portal_info list "$owner" "$recipient" "$docA" "$docB"
touch "$control/finish"
wait "$pid"
pid=
grep -Fx 'live fixture passed' "$log"
# Same original endpoint and exact per-instance identity: a successful empty
# list confirms this orderly withdrawal, not crash/restart withdrawal.
portal_info list "$owner" "$recipient"
persisted_empty
fresh
assert_original A
assert_original B
"$cli" app remove "$id"
passed=true
echo 'PASS: live standard FileChooser/Request subset, permitted original edits in two choices, unsupported and canceled requests, clean instance isolation and orderly withdrawal.'
