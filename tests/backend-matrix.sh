#!/usr/bin/env bash
# Only use on a disposable test VM: the existing backend tests execute fixtures.
set -euo pipefail
case "${1-}:$#" in
    :0) strict=0 ;;
    --require-all:1) strict=1 ;;
    *) echo 'Usage: bash tests/backend-matrix.sh [--require-all]' >&2; exit 2 ;;
esac
failed=0
for backend in squashfs dwarfs; do
    case $backend in
        squashfs) tools=(mksquashfs squashfuse_ll) ;;
        dwarfs) tools=(mkdwarfs dwarfs) ;;
    esac
    missing=()
    for tool in "${tools[@]}"; do
        command -v "$tool" >/dev/null || missing+=("$tool")
    done
    [[ -c /dev/fuse && -r /dev/fuse && -w /dev/fuse ]] || missing+=('/dev/fuse')
    if (("${#missing[@]}")); then
        printf '%s\tNOT_RUN\tmissing: %s\n' "$backend" "${missing[*]}"
        if ((strict)); then failed=1; fi
    elif bash "tests/$backend.sh"; then
        printf '%s\tPASS\n' "$backend"
    else
        printf '%s\tFAIL\n' "$backend"
        failed=1
    fi
done
exit "$failed"
