#!/usr/bin/env bash
# Real, authored launch points; no GUI, payload execution, host installation or network.
# A deliberately ungranted required permission stops before mounting the package.
set -euo pipefail
cli=$(realpath "${1:?path to matched bundle CLI}")
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
unset DBUS_SESSION_BUS_ADDRESS DISPLAY WAYLAND_DISPLAY
export HOME="$tmp/home" XDG_STATE_HOME="$tmp/state" XDG_DATA_HOME="$tmp/data" XDG_CACHE_HOME="$tmp/cache"
mkdir -p "$HOME" "$tmp/app"
id=org.example.DirectEntry
cp /usr/bin/true "$tmp/app/AppRun"
cat >"$tmp/app.toml" <<'TOML'
version=1
id="org.example.DirectEntry"
entrypoint="AppRun"
permission.required.network=true
TOML
# No legacy launch command creates a registry/profile, even in a fresh HOME.
for verb in run run-pinned desktop-open; do
    if "$cli" "$verb" "$tmp/not-a-package" >"$tmp/log" 2>&1; then exit 1; fi
    grep -F 'obsolete launch command' "$tmp/log" >/dev/null
done
if "$cli" app run "$id" >"$tmp/log" 2>&1; then exit 1; fi
[[ ! -e "$XDG_STATE_HOME" && ! -e "$XDG_DATA_HOME" ]]
file="$tmp/Example's file.bundle"
"$cli" pack "$tmp/app" --manifest "$tmp/app.toml" -o "$file"
hex=$("$cli" permissions --json "$file" | python3 -c 'import json,sys;print(json.load(sys.stdin)["sha256"])')
denied() {
    if "$@" >"$tmp/log" 2>&1; then echo 'unexpected success' >&2; exit 1; fi
    grep -F 'required permission not granted: network' "$tmp/log" >/dev/null || { cat "$tmp/log" >&2; return 1; }
}
denied "$file" -- --bundle-grant-required
"$cli" install "$file"
"$cli" app install "$file"
"$cli" app shortcut "$id"
managed=$("$cli" app launcher-path "$id")
IFS= read -r -d '' exact < <("$cli" app launcher-path "$id" --null)
[[ "$exact" = "$managed" && -x "$managed" && ${managed##*/} = "$id" ]]
pinned=$(find "$XDG_DATA_HOME/bundle-desktop/launchers-v1" -type f -path "*/pinned/$hex/$id")
[[ -x "$pinned" && "$managed" != "$pinned" ]]
for entry in "$managed" "$pinned"; do
    denied "$entry" --bundle-grant-required
    denied "$entry" -- --bundle-grant-required
done
if XDG_DATA_HOME="$tmp/different-profile" "$managed" >"$tmp/log" 2>&1; then exit 1; fi
grep -F 'different XDG data directory' "$tmp/log" >/dev/null
[[ ! -e "$tmp/different-profile" ]]
"$cli" permissions "$file" | grep -Fx 'network: false (required) [pending]'
"$cli" app unshortcut "$id"
"$cli" uninstall "$file"
[[ ! -e "$managed" && ! -e "$pinned" ]]
echo 'PASS: portable and app-named entries, scope, argument forwarding, removal; no GUI or payload run.'
