#!/usr/bin/env bash
set -euo pipefail
[[ $(id -u) != 0 ]]
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
export XDG_STATE_HOME="$d/state"
bundle=$PWD/target/${PROFILE:-debug}/bundle
mkdir "$d/app"
file="$d/org.gpu.bundle"
cc tests/gpu.c -o "$d/app/AppRun" $(pkg-config --cflags --libs libdrm egl gl) -lvulkan
"$bundle" pack "$d/app" -o "$d/org.original.bundle" >/dev/null
if "$bundle" grant "$d/org.original.bundle" --device=dri; then exit 1; fi
"$bundle" pack "$d/app" -o "$file" --device=dri >/dev/null
"$file" denied
"$bundle" grant "$file" --device=dri
"$bundle" permissions "$file" | grep -x 'device=dri: true'
if [[ ${GPU_MISSING:-0} == 1 ]]; then
    if "$file" allowed >"$d/log" 2>&1; then exit 1; fi
    grep 'device=dri: no DRM render nodes available' "$d/log"
    cat >"$d/required.toml" <<'TOML'
version = 1
id = "org.example.RequiredGPU"
entrypoint = "AppRun"
permission.required.device.dri = true
TOML
    "$bundle" pack "$d/app" --manifest "$d/required.toml" -o "$d/required.bundle" >/dev/null
    if "$d/required.bundle" allowed >"$d/log" 2>&1; then exit 1; fi
    grep 'device=dri: no DRM render nodes available' "$d/log"
else
    hash=$("$bundle" inspect "$file" | sed -n 's/^sha256=//p')
    "$bundle" --internal-pinned-v1 "$hash" "$file" allowed
    "$file" allowed
fi
"$bundle" revoke "$file" --device=dri
"$file" denied
echo "GPU policy OK"
