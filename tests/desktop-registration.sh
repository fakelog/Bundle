#!/usr/bin/env bash
# Rootless release gate. Needs mkfs.erofs and the XDG cache utilities; no FUSE,
# running desktop, portal, network or payload execution.
set -euo pipefail
cli=${BUNDLE_CLI:-"$PWD/target/${PROFILE:-debug}/bundle"}
cli=$(realpath "$cli")
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
export XDG_DATA_HOME="$d/data" XDG_STATE_HOME="$d/state" XDG_CACHE_HOME="$d/cache"
mkdir -p "$d/payload" "$d/failing-tools"
cp /usr/bin/true "$d/payload/AppRun"
file="$d/org.example.Desktop.bundle"
"$cli" pack "$d/payload" -o "$file" wayland
status() {
    "$cli" permissions --json "$1" | python3 -c 'import json,sys;print(json.load(sys.stdin)["desktop_status"])'
}
key=$("$cli" permissions --json "$file" | python3 -c 'import json,sys;print(json.load(sys.stdin)["sha256"])')
entry="$XDG_DATA_HOME/applications/os-medusa-bundle-$key.desktop"
[[ $(status "$file") == none ]]
"$cli" install "$file"
desktop-file-validate "$entry"
[[ $(status "$file") == this_path ]]
receipt="$XDG_DATA_HOME/bundle-desktop/receipts-v1/os-medusa-bundle-$key.json"
cp "$receipt" "$d/original-receipt"
printf 'broken JSON\n' > "$receipt"
"$cli" grant "$file" wayland
"$cli" permissions --json "$file" | python3 -c '
import json, sys
data = json.load(sys.stdin)
assert data["installed"] and data["desktop_status"] == "unknown"
assert any(row["name"] == "wayland" and row["granted"] for row in data["permissions"])
'
if "$cli" uninstall --digest "$key"; then
    echo 'a corrupt receipt allowed shortcut removal' >&2; exit 1
fi
[[ -f $entry ]]
"$cli" revoke "$file" wayland
cp "$d/original-receipt" "$receipt"
[[ $(status "$file") == this_path ]]
cp "$file" "$d/copy.bundle"
[[ $(status "$d/copy.bundle") == other_path ]]
mv "$file" "$d/moved.bundle"
"$cli" uninstall "$d/moved.bundle"
[[ ! -e $entry ]]
"$cli" install "$d/copy.bundle"
cp "$entry" "$d/original-entry"
echo '# user edit' >> "$entry"
[[ $(status "$d/copy.bundle") == modified ]]
if "$cli" uninstall --digest "$key"; then echo "modified entry was removed" >&2; exit 1; fi
grep -Fx '# user edit' "$entry"
cp "$d/original-entry" "$entry"
rm "$d/copy.bundle" "$d/moved.bundle"
# Losing access to the cache helper must not lose the receipt needed for retry.
printf '#!/bin/sh\nexit 1\n' > "$d/failing-tools/update-desktop-database"
chmod +x "$d/failing-tools/update-desktop-database"
if PATH="$d/failing-tools:$PATH" "$cli" uninstall --digest "$key"; then
    echo "cache failure reported as success" >&2; exit 1
fi
"$cli" uninstall --digest "$key"
"$cli" uninstall --digest "$key"
[[ ! -e $entry && ! -e $XDG_DATA_HOME/applications/os-medusa-bundle.desktop ]]
echo 'PASS: XDG registration, duplicate, rename, edits, cache retry, uninstall without source'

# The managed interface is intentionally separate: stable per-ID entry, no
# MIME handler by default, and cleanup does not depend on the original file.
a="$d/managed-a.bundle"
b="$d/managed-b.bundle"
id=org.example.ManagedDesktop
"$cli" pack "$d/payload" "$id" AppRun "$a"
echo next > "$d/payload/version"
"$cli" pack "$d/payload" "$id" AppRun "$b"
"$cli" app install "$a"
"$cli" app shortcut "$id"
managed=$(find "$XDG_DATA_HOME/applications" -name 'os-medusa-app-*.desktop' -type f)
[[ -n $managed && ! -e $XDG_DATA_HOME/applications/os-medusa-bundle.desktop ]]
desktop-file-validate "$managed"
app_entry=$("$cli" app launcher-path "$id")
[[ -x $app_entry ]]
grep -Fx "Exec=\"$app_entry\"" "$managed"
cp "$managed" "$d/managed-original"
rm "$a"
"$cli" app update "$id" "$b" --allow-unsigned
rm "$b"
cmp "$managed" "$d/managed-original"
"$cli" app rollback "$id"
cmp "$managed" "$d/managed-original"
echo '# keep my changes' >> "$managed"
if "$cli" app remove "$id"; then echo 'modified managed entry removed' >&2; exit 1; fi
"$cli" app info "$id" --json >/dev/null
grep -Fx '# keep my changes' "$managed"
cp "$d/managed-original" "$managed"
"$cli" app remove "$id"
[[ ! -e $managed && $("$cli" app list --json) == '[]' ]]
echo 'PASS: managed stable launcher, update, rollback, safe removal'
