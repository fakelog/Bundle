#!/usr/bin/env bash
# Real packages + publisher verification. No FUSE, Qt or entry execution required.
set -euo pipefail
umask 077
cli=$(realpath "${1:-target/debug/bundle}")
work=$(mktemp -d)
lease=
trap 'if [[ -n $lease ]]; then kill "$lease" 2>/dev/null || true; wait "$lease" 2>/dev/null || true; fi; rm -rf -- "$work"' EXIT
environment() {
    export HOME="$work/$1"
    mkdir -p "$HOME"
    export XDG_DATA_HOME="$HOME/data" XDG_STATE_HOME="$HOME/state"
    export XDG_CACHE_HOME="$HOME/cache" XDG_CONFIG_HOME="$HOME/config"
}
reject() {
    if "$@" >"$work/reject.log" 2>&1; then
        echo 'Unexpected success of a negative backup/recovery test' >&2
        exit 1
    fi
}
profile() {
    "$cli" app info "$id" --json |
        python3 -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]]["profile"])' "${1:-active}"
}
id=org.example.Recovery
app="$work/AppDir"
mkdir "$app"
cp /usr/bin/true "$app/AppRun"
openssl genpkey -algorithm ED25519 -out "$work/key.pem"
openssl pkey -in "$work/key.pem" -pubout -out "$work/pub.pem"
for rev in a b; do
    printf '%s\n' "$rev" >"$app/version"
    "$cli" pack "$app" "$id" AppRun "$work/$rev.unsigned" network
    "$cli" sign "$work/$rev.unsigned" "$work/key.pem" -o "$work/$rev.bundle"
done

environment source
# Neither report should create a state home, profile, publisher state or data home.
"$cli" permissions "$work/a.bundle" | grep -Fx 'network: false'
"$cli" permissions --json "$work/a.bundle" | python3 -c '
import json,sys
v=json.load(sys.stdin)
assert not v["installed"] and v["permissions"] == [{"name":"network","granted":False}]
'
[[ ! -e "$XDG_STATE_HOME" && ! -e "$XDG_DATA_HOME" ]]
"$cli" trust "$id" "$work/pub.pem"
"$cli" app install "$work/a.bundle"
a=$(profile)
"$cli" permissions "$work/a.bundle" | grep -Fx 'network: false'
[[ ! -e "$a" ]]
"$cli" grant "$work/a.bundle" network
mkdir -p "$a/data/sub" "$a/config" "$a/cache"
printf 'source diary\n' >"$a/data/sub/diary"
printf 'settings value\n' >"$a/config/preference"
printf 'transient\n' >"$a/cache/asset"
touch "$a/documents.lock"
"$cli" app update "$id" "$work/b.bundle"
[[ $(profile previous) == "$a" ]]
reject "$cli" app backup-data "$id" "$work/no-profile"
[[ ! -e "$work/no-profile" ]]
reject "$cli" app backup-data "$id" "$a/data/backup" --previous

# Existing runtime lease: lockf is a POSIX record lock (not flock).
python3 - "$a" "$work/leased" <<'PY' &
import fcntl, os, pathlib, signal, sys
fd=os.open(sys.argv[1], os.O_RDONLY|os.O_DIRECTORY)
fcntl.lockf(fd, fcntl.LOCK_SH, 1, 3)
pathlib.Path(sys.argv[2]).touch()
signal.pause()
PY
lease=$!
for _ in {1..200}; do
    [[ -f "$work/leased" ]] && break
    kill -0 "$lease"
    sleep .02
done
[[ -f "$work/leased" ]]
reject "$cli" app backup-data "$id" "$work/live" --previous
grep -F 'source application is running' "$work/reject.log"
[[ ! -e "$work/live" ]]
kill "$lease"
wait "$lease" 2>/dev/null || true
lease=

ln -s sub/diary "$a/data/link"
reject "$cli" app backup-data "$id" "$work/bad" --previous
[[ ! -e "$work/bad" ]]
rm "$a/data/link"
ln "$a/data/sub/diary" "$a/config/hard"
reject "$cli" app backup-data "$id" "$work/bad" --previous
rm "$a/config/hard"
mkfifo "$a/config/fifo"
reject "$cli" app backup-data "$id" "$work/bad" --previous
rm "$a/config/fifo"
backup="$work/backup"
"$cli" app backup-data "$id" "$backup" --previous
[[ $(stat -c %a "$backup") == 700 && $(stat -c %a "$backup/backup.json") == 600 ]]
[[ $(find "$backup" -mindepth 1 -maxdepth 1 -printf '%f\n' | sort | paste -sd,) == backup.json,config,data ]]
reject "$cli" app backup-data "$id" "$backup" --previous
cmp "$backup/data/sub/diary" "$a/data/sub/diary"
source_a="$a"

environment target
"$cli" trust "$id" "$work/pub.pem"
"$cli" app install "$work/b.bundle"
b=$(profile)
reject "$cli" app restore-data "$id" "$backup"
grep -F 'backup does not match' "$work/reject.log"
[[ ! -e "$b" ]]
"$cli" app remove "$id"
"$cli" app install "$work/a.bundle"
a=$(profile)
"$cli" permissions --json "$work/a.bundle" >/dev/null
[[ ! -e "$a" ]]
for change in schema digest id publisher; do
    cp -a "$backup" "$work/changed"
    python3 - "$work/changed/backup.json" "$change" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1]); d=json.loads(p.read_text())
k=sys.argv[2]
d[k]={"schema":2,"digest":"a"*64,"id":"org.example.Wrong","publisher":"b"*64}[k]
p.write_text(json.dumps(d))
PY
    reject "$cli" app restore-data "$id" "$work/changed"
    [[ ! -e "$a" ]]
    rm -rf "$work/changed"
done
"$cli" untrust "$id"
reject "$cli" app restore-data "$id" "$backup"
[[ ! -e "$a" ]]
"$cli" trust "$id" "$work/pub.pem"
ln -s "$backup" "$work/link-backup"
reject "$cli" app restore-data "$id" "$work/link-backup/"
[[ ! -e "$a" ]]
"$cli" app restore-data "$id" "$backup"
cmp "$backup/data/sub/diary" "$a/data/sub/diary"
cmp "$backup/config/preference" "$a/config/preference"
[[ ! -e "$a/network" && ! -e "$a/cache" && ! -e "$a/documents.lock" ]]
grep -Fx 'source diary' "$source_a/data/sub/diary"
[[ -f "$source_a/network" ]]
reject "$cli" app restore-data "$id" "$backup"
printf 'modified locally\n' >"$a/data/sub/diary"
reject "$cli" app restore-data "$id" "$backup"
grep -Fx 'modified locally' "$a/data/sub/diary"
"$cli" permissions "$work/a.bundle" | grep -Fx 'network: false'
mkdir "$a/network" # Not a valid marker: inspect must not silently mask corruption.
reject "$cli" permissions --json "$work/a.bundle"
grep -F 'invalid permission marker' "$work/reject.log"
rmdir "$a/network"
"$cli" app update "$id" "$work/b.bundle"
"$cli" permissions --json "$work/b.bundle" >/dev/null
[[ ! -e "$b" ]]
"$cli" app migrate-data "$id"
grep -Fx 'modified locally' "$b/data/sub/diary"

environment unsigned-source
"$cli" app install "$work/a.unsigned"
"$cli" grant "$work/a.unsigned" network
ua=$(profile)
mkdir "$ua/data"
printf 'unsigned notes\n' >"$ua/data/diary"
reject "$cli" app backup-data "$id" "$work/unsigned-backup"
"$cli" app backup-data "$id" "$work/unsigned-backup" --allow-unsigned
environment unsigned-target
"$cli" app install "$work/b.unsigned"
reject "$cli" app restore-data "$id" "$work/unsigned-backup" --allow-unsigned
"$cli" app remove "$id"
"$cli" app install "$work/a.unsigned"
reject "$cli" app restore-data "$id" "$work/unsigned-backup"
"$cli" app restore-data "$id" "$work/unsigned-backup" --allow-unsigned
grep -Fx 'unsigned notes' "$(profile)/data/diary"
echo 'PASS: real-package private backup/restore, exact revision, no clobber, no inherited rights'
