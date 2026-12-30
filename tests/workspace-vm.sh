#!/usr/bin/env bash
# Interactive, opt-in test against a real native graphical target VM only.
# Deliberately NOT run from gui.sh (fake HOME and private bus do not qualify).
# The fixture can modify only the disposable project whose random guard matches.
set -euo pipefail
umask 077

cli=$(realpath -- "${1:?usage: tests/workspace-vm.sh /path/to/matched/bundle}")
[[ $# == 1 && -x $cli ]]
[[ $(id -u) != 0 && -t 0 && -t 1 ]] || {
    echo 'NOT_RUN: use an ordinary user in an interactive graphical target VM.' >&2
    exit 77
}
account_home=$(getent passwd "$(id -u)" | cut -d: -f6)
[[ -n $account_home && $HOME == "$account_home" && -d $HOME && $HOME == /* && $HOME != / &&
   ${XDG_RUNTIME_DIR:-} == "/run/user/$(id -u)" &&
   ( -n ${WAYLAND_DISPLAY:-} || -n ${DISPLAY:-} ) ]] || {
    echo 'NOT_RUN: missing literal account HOME or canonical graphical session.' >&2
    exit 77
}

# Match the real account home and session bus; isolate the managed store,
# trust state, desktop entry, and test profile from the VM user's other apps.
work=$(mktemp -d "$HOME/BundleWorkspaceAcceptance.XXXXXXXX")
passed=false
finish() {
    if [[ $passed == true ]]; then
        rm -rf --one-file-system -- "$work"
    else
        # Do not lose the signed package or profile if a partial portal grant
        # was recorded. An operator can inspect and revoke it in this profile.
        printf '\nNOT PASSED; preserved disposable fixture: %s\n' "$work" >&2
        printf 'Review using XDG_STATE_HOME=%q XDG_DATA_HOME=%q and the signed workspace.bundle in that directory.\n' \
            "$work/state" "$work/data" >&2
    fi
}
trap finish EXIT
export XDG_STATE_HOME="$work/state" XDG_DATA_HOME="$work/data"
export XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache"
mkdir "$work/AppDir" "$XDG_STATE_HOME" "$XDG_DATA_HOME" "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME"
project="$work/Project fixture"
neighbor="$work/Unselected neighbor"
mkdir "$project" "$project/nested" "$neighbor"
token=$(openssl rand -hex 24)
printf '%s\n' "$token" >"$project/fixture.guard"
printf 'original\n' >"$project/edit.txt"
printf 'replace marker\n' >"$project/replace-target.txt"
printf 'rename marker\n' >"$project/rename-before.txt"
printf 'delete marker\n' >"$project/delete-me.txt"
printf 'nested marker\n' >"$project/nested/existing.txt"
printf 'neighbor marker\n' >"$neighbor/secret.txt"
python3 -I - "$work/AppDir/fixture.json" "$token" "$project" "$neighbor" <<'PY'
import json, sys
from pathlib import Path
Path(sys.argv[1]).write_text(json.dumps(dict(zip(("token", "project", "neighbor"), sys.argv[2:]))))
PY
cat >"$work/AppDir/AppRun" <<'PY'
#!/usr/bin/python3 -I
import json
import os
from pathlib import Path
import sys

fixture = json.loads(Path('/app/fixture.json').read_text())
root = Path(os.environ['XDG_RUNTIME_DIR']) / 'bundle-workspace'
# These independent rights are declared but deliberately never granted.
for key in ('BUNDLE_DOCUMENTS', 'BUNDLE_DOCUMENT_FOLDERS', 'BUNDLE_WRITABLE_DOCUMENTS'):
    assert key not in os.environ, key
runtime = root.parent
for name in ('doc', 'bundle-folders', 'bundle-writable-documents'):
    assert not (runtime / name).exists(), name
# The original paths of our own disposable test objects should not be mounted.
assert not Path(fixture['project']).exists()
assert not Path(fixture['neighbor']).exists()
assert not (runtime / 'Unselected neighbor').exists()
if len(sys.argv) == 1:
    assert not root.exists(), 'ordinary launch unexpectedly mounts a project'
    print('workspace absent', flush=True)
    sys.exit(0)
assert sys.argv[1:] == [str(root)], sys.argv
# A tester might pick another directory. Never modify an arbitrary selection:
# require all random guard and known test contents before any write/delete.
assert root.is_dir() and not root.is_symlink()
for name in ('fixture.guard', 'edit.txt', 'replace-target.txt', 'rename-before.txt', 'delete-me.txt', 'nested/existing.txt'):
    assert (root / name).is_file() and not (root / name).is_symlink(), name
assert (root / 'nested').is_dir() and not (root / 'nested').is_symlink()
assert (root / 'fixture.guard').read_text() == fixture['token'] + '\n'
assert (root / 'edit.txt').read_text() == 'original\n'
assert (root / 'replace-target.txt').read_text() == 'replace marker\n'
assert (root / 'rename-before.txt').read_text() == 'rename marker\n'
assert (root / 'delete-me.txt').read_text() == 'delete marker\n'
assert (root / 'nested/existing.txt').read_text() == 'nested marker\n'
assert not (root / 'created.txt').exists()
assert not (root / 'rename-after.txt').exists()
assert not (root / 'nested/generated.txt').exists()
assert not (root / 'new-directory').exists()
assert not (root / 'replace-temp.txt').exists()
assert not (root / 'Unselected neighbor').exists()
(root / 'edit.txt').write_text('edited\n')
with (root / 'created.txt').open('x') as out:
    out.write('created\n')
(root / 'rename-before.txt').rename(root / 'rename-after.txt')
(root / 'delete-me.txt').unlink()
with (root / 'nested/generated.txt').open('x') as out:
    out.write('nested creation\n')
(root / 'new-directory').mkdir()
with (root / 'new-directory/generated.txt').open('x') as out:
    out.write('directory creation\n')
with (root / 'replace-temp.txt').open('x') as out:
    out.write('atomic replacement\n')
(root / 'replace-temp.txt').replace(root / 'replace-target.txt')
print('workspace edit/create/rename/delete OK', flush=True)
PY
chmod 700 "$work/AppDir/AppRun"
id=org.example.BundleWorkspaceAcceptance
cat >"$work/manifest.toml" <<'TOML'
version = 1
id = "org.example.BundleWorkspaceAcceptance"
entrypoint = "AppRun"
document_recipient = "profile-v2"
managed_launch_actions = "permission-workspace-v1"

[permission.optional]
documents = true
document-folders = true
documents-write = true
document-folders-write = true
TOML
openssl genpkey -algorithm ED25519 -out "$work/key.pem"
openssl pkey -in "$work/key.pem" -pubout -out "$work/public.pem"
"$cli" pack "$work/AppDir" --manifest "$work/manifest.toml" -o "$work/workspace.unsigned"
file="$work/workspace.bundle"
"$cli" sign "$work/workspace.unsigned" "$work/key.pem" -o "$file"
"$cli" trust "$id" "$work/public.pem"
"$cli" app install "$file"
"$cli" app shortcut "$id"
entry=$("$cli" app launcher-path "$id")
[[ -x $entry ]]
digest=$("$cli" permissions --json "$file" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["sha256"])')
[[ $digest =~ ^[0-9a-f]{64}$ ]]

# Present/absent means a successful exact observation, not an unavailable
# portal reported as empty. Other scopes must have neither grant nor mount.
inventory() {
    local scope=$1
    local -a prefix=(documents)
    case $scope in
        documents) ;;
        document-folders) prefix+=(folders) ;;
        documents-write) prefix+=(writable) ;;
        document-folders-write) prefix+=(workspaces) ;;
        *) return 1 ;;
    esac
    "$cli" "${prefix[@]}" inventory --sha256 "$digest" "$file" --json
}
assert_inventory() {
    local scope=$1 count=$2
    inventory "$scope" | python3 -I -c '
import json,sys
r=json.load(sys.stdin)
assert r["schema"] == 1 and r["operation"] == "document_inventory", r
assert r["sha256"] == sys.argv[1] and r["scope"] == sys.argv[2], r
assert r["portal_status"] == "ok" and isinstance(r["entries"], list), r
assert len(r["entries"]) == int(sys.argv[3]), r
if sys.argv[2] != "document-folders-write":
    assert r["local_enabled"] is False, r
if r["entries"]:
    e=r["entries"][0]
    assert bytes.fromhex(e["name_utf8_hex"]).decode() == "Project fixture", e
    print(e["document_id"])
' "$digest" "$scope" "$count"
}
assert_independent() {
    for scope in documents document-folders documents-write; do
        assert_inventory "$scope" 0
    done
}
ordinary() {
    timeout 30 "$entry" </dev/null | grep -Fx 'workspace absent'
}
cancelled() {
    local status=0 observed
    timeout 180 "$entry" --bundle-edit-folder </dev/null >"$work/cancelled.log" || status=$?
    if (( status == 0 || status >= 124 )); then
        printf 'Expected an explicit chooser cancellation; exit status was %s\n' "$status" >&2
        return 1
    fi
    [[ ! -s $work/cancelled.log ]]
    # A nonzero status and no payload output prove rejection, not that a
    # chooser appeared. In particular, a failed second picker could look
    # exactly like cancellation. Require an explicit operator observation.
    read -r -p 'If the system chooser appeared and you pressed its Cancel button, type CANCELLED: ' observed
    if [[ $observed != CANCELLED ]]; then
        echo 'Chooser cancellation not verified; do not count this as a pass.' >&2
        return 1
    fi
}

ordinary
assert_inventory document-folders-write 0
assert_independent
printf '\nIn the next system chooser, press Cancel. Do not select a directory.\n'
cancelled
assert_inventory document-folders-write 0
assert_independent
ordinary

printf '\nSelect ONLY this disposable project folder when the chooser opens:\n  %s\n' "$project"
timeout 180 "$entry" --bundle-edit-folder </dev/null | grep -Fx 'workspace edit/create/rename/delete OK'
# A successful exit alone proves nothing about modifying the original tree.
[[ $(cat "$project/edit.txt") == edited && $(cat "$project/created.txt") == created ]]
[[ ! -e $project/rename-before.txt && $(cat "$project/rename-after.txt") == 'rename marker' ]]
[[ ! -e $project/delete-me.txt && $(cat "$project/nested/generated.txt") == 'nested creation' ]]
[[ $(cat "$project/new-directory/generated.txt") == 'directory creation' ]]
[[ ! -e $project/replace-temp.txt && $(cat "$project/replace-target.txt") == 'atomic replacement' ]]
[[ $(cat "$project/nested/existing.txt") == 'nested marker' ]]
[[ $(cat "$project/fixture.guard") == "$token" && $(cat "$neighbor/secret.txt") == 'neighbor marker' ]]
selected=$(assert_inventory document-folders-write 1)
assert_independent
# A saved portal entry is retained for exact review/withdrawal, not an
# implicit project mount on ordinary launch or a bypass of the chooser.
ordinary
printf '\nThe project entry now exists, but the next request must still ask. Press Cancel again.\n'
cancelled
[[ $(assert_inventory document-folders-write 1) == "$selected" ]]
assert_independent
ordinary

token=$("$cli" documents workspaces inspect --sha256 "$digest" "$file" "$selected" --json | python3 -I -c '
import json,sys
r=json.load(sys.stdin)
assert r["status"] == "present" and r["scope"] == "document-folders-write", r
assert r["sha256"] == sys.argv[1] and r["entry"]["document_id"] == sys.argv[2], r
assert sorted(r["entry"]["rights"]) == ["read", "write"], r
print(r["entry"]["entry_state_sha256"])
' "$digest" "$selected")
[[ $token =~ ^[0-9a-f]{64}$ ]]
"$cli" documents workspaces revoke --sha256 "$digest" --if-entry-state "$token" "$file" "$selected" --json | python3 -I -c '
import json,sys
r=json.load(sys.stdin)
assert r["status"] == "confirmed" and r["selected_absent"] is True, r
assert r["scope"] == "document-folders-write" and r["document_id"] == sys.argv[2] and r["sha256"] == sys.argv[1], r
' "$digest" "$selected"
assert_inventory document-folders-write 0
assert_independent
ordinary
"$cli" app remove "$id"
passed=true
echo 'PASS: explicitly selected writable folder, original file changes, scope separation, operator-observed cancellations, exact revoke, no ordinary-launch grant.'
