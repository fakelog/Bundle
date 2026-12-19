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
if "$bundle" grant "$d/org.original.bundle" gpu; then exit 1; fi
"$bundle" pack "$d/app" -o "$file" gpu >/dev/null
"$bundle" run "$file" denied
"$bundle" grant "$file" gpu
"$bundle" permissions "$file" | grep -x 'gpu: true'
if [[ ${GPU_MISSING:-0} == 1 ]]; then
    if "$bundle" run "$file" allowed >"$d/log" 2>&1; then exit 1; fi
    grep 'gpu: /dev/dri/renderD128' "$d/log"
else
    "$bundle" run "$file" allowed
    "$file" allowed
fi
"$bundle" revoke "$file" gpu
"$file" denied
echo "GPU policy OK"
