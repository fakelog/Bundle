#!/usr/bin/env bash
# End-to-end local publisher/update/profile lifecycle. Uses real EROFS images
# and ordinary CLI operations; requires mkfs.erofs/OpenSSL, not FUSE or Qt.
set -euo pipefail
umask 077
cli=$(realpath "${1:-target/debug/bundle}")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export XDG_DATA_HOME="$work/home/data" XDG_STATE_HOME="$work/home/state"
export XDG_CACHE_HOME="$work/home/cache" XDG_CONFIG_HOME="$work/home/config"
export HOME="$work/home"
mkdir -p "$HOME" "$work/AppDir"
cp /usr/bin/true "$work/AppDir/AppRun"
id=org.example.Transfer
openssl genpkey -algorithm ED25519 -out "$work/key.pem"
openssl pkey -in "$work/key.pem" -pubout -out "$work/pub.pem"
"$cli" trust "$id" "$work/pub.pem"
for version in a b; do
    printf '%s\n' "$version" >"$work/AppDir/build"
    "$cli" pack "$work/AppDir" "$id" AppRun "$work/$version.unsigned" network
    "$cli" sign "$work/$version.unsigned" "$work/key.pem" -o "$work/$version.bundle"
done
"$cli" app install "$work/a.bundle"
"$cli" grant "$work/a.bundle" network
info() { "$cli" app info "$id" --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["active"]["profile"])'; }
old=$(info)
mkdir -p "$old/data" "$old/config" "$old/cache"
printf 'old data\n' >"$old/data/diary"
printf 'settings\n' >"$old/config/user"
printf 'temporary\n' >"$old/cache/transient"
"$cli" app update "$id" "$work/b.bundle"
new=$(info)
[[ "$old" != "$new" && ! -e "$new" ]]
"$cli" app migrate-data "$id"
cmp "$old/data/diary" "$new/data/diary"
cmp "$old/config/user" "$new/config/user"
[[ ! -e "$new/network" && ! -e "$new/cache" && -f "$old/network" ]]
"$cli" permissions "$work/b.bundle" | grep -Fx 'network: false'
printf 'changed in B\n' >"$new/data/diary"
if "$cli" app migrate-data "$id"; then
    echo 'existing profile was accepted for overwrite' >&2
    exit 1
fi
grep -Fx 'changed in B' "$new/data/diary"
"$cli" app rollback "$id"
[[ $(info) == "$old" ]]
grep -Fx 'old data' "$old/data/diary"
"$cli" permissions "$work/a.bundle" | grep -Fx 'network: true'
"$cli" app remove "$id"
[[ -f "$old/data/diary" && -f "$new/data/diary" ]]
echo 'managed profile transfer: PASS'
