#!/usr/bin/env bash
set -euo pipefail
[[ -S $XDG_RUNTIME_DIR/wayland-bundle && $XDG_RUNTIME_DIR == "$HOME/runtime" ]]
cli=$1
dir=$(mktemp -d "$HOME/first.XXXXXXXX")
trap 'rm -rf -- "$dir"' EXIT
export XDG_STATE_HOME="$dir/state"
mkdir "$dir/app"
cat >"$dir/app/AppRun" <<'APP'
#!/bin/bash
echo "started:${WAYLAND_DISPLAY:-none}"
APP
chmod +x "$dir/app/AppRun"
file="$dir/example.bundle"
pack() {
    "$cli" pack "$dir/app" -o "$file" wayland network >/dev/null
}
review() {
    local button=$1 status=$2
    shift 2
    timeout 25 "$file" "$@" >"$dir/result" &
    local child=$! code=0
    python3 tests/first-launch.py "$button"
    wait "$child" || code=$?
    [[ $code == "$status" ]]
}
pack
review Cancel 130
[[ ! -s $dir/result ]]
profiles=("$dir"/state/bundle/*)
[[ ! -e ${profiles[0]}/wayland && ! -e ${profiles[0]}/reviewed ]]
review OK 0
grep -x 'started:wayland-0' "$dir/result"
[[ -f ${profiles[0]}/wayland && ! -e ${profiles[0]}/network ]]
timeout 10 "$file" | cmp - "$dir/result"
review OK 0 --bundle-permissions
[[ ! -s $dir/result ]]
timeout 10 "$file" | grep -x 'started:none'
file="$dir/update.bundle"
touch "$dir/app/new"
pack
review Cancel 130
[[ ! -s $dir/result ]]
echo "First launch OK"
