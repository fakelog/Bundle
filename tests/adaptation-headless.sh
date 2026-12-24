#!/usr/bin/env bash
# Trusted synthetic package only. The embedded grant command is state-only.
# Nothing is mounted and no payload is launched by this check.
set -euo pipefail
unset DBUS_SESSION_BUS_ADDRESS WAYLAND_DISPLAY DISPLAY
cli=$(realpath "${1:?expected path to the matched bundle CLI}")
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
export HOME="$d/home" XDG_STATE_HOME="$d/state" XDG_DATA_HOME="$d/data" XDG_CACHE_HOME="$d/cache"
mkdir -m700 "$HOME" "$d/app"
cp /usr/bin/true "$d/app/AppRun"
cat >"$d/spec.toml" <<'TOML'
version=1
id="org.example.Adaptation"
entrypoint="AppRun"
permission.required.network=true
permission.optional.audio=true
TOML
file="$d/test.bundle"
"$cli" pack "$d/app" --manifest "$d/spec.toml" --filesystem erofs -o "$file"
"$cli" verify "$file"
"$cli" app install "$file"
denied() {
    if "$@" >"$d/out" 2>&1; then echo 'Unexpected launch' >&2; exit 1; fi
    grep -F 'required permission not granted: network' "$d/out" >/dev/null || { cat "$d/out" >&2; return 1; }
}
denied "$file"
denied "$cli" --internal-open-v1 "$file"
if "$cli" --internal-open-v1 "$file" --bundle-grant-required; then exit 1; fi
denied "$file" -- --bundle-grant-required
# Generated application entry must not interpret embedded-runtime controls.
"$cli" app shortcut org.example.Adaptation
entry=$("$cli" app launcher-path org.example.Adaptation)
denied "$entry" --bundle-grant-required
denied "$file" --bundle-grant-required extra
"$cli" permissions "$file" | grep -Fx 'network: false (required) [pending]'
"$file" --bundle-grant-required
"$cli" permissions "$file" | grep -Fx 'network: true (required) [granted]'
"$cli" permissions "$file" | grep -Fx 'audio: false'
"$cli" revoke "$file" network
denied "$file" --bundle-grant-required
denied "$file"
for fs in squashfs dwarfs; do
    if "$cli" pack "$d/app" --manifest "$d/spec.toml" --filesystem "$fs" \
        --reproducible --source-date-epoch 0 --mkfs-sha256 "$(printf '%064d' 0)" -o "$d/no" \
        >"$d/out" 2>&1; then exit 1; fi
    grep -F 'reproducible packing requires EROFS' "$d/out" >/dev/null
    [[ ! -e $d/no ]]
done
printf '%s\n' 'PASS: separate consent, managed launches do not grant, optional rights unchanged, explicit revocation retained, mixed backend reproducibility rejected; no payload launch.'
