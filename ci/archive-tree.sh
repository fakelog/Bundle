#!/usr/bin/env bash
# Archive a staging tree with deterministic metadata; not a claim that inputs
# (in particular the separately compiled Qt binary) are reproducible.
set -euo pipefail
[[ $# == 3 ]] || { echo "Usage: $0 STAGED_DIRECTORY OUTPUT.tar.gz SOURCE_DATE_EPOCH" >&2; exit 2; }
stage=$(realpath -- "$1")
out=$(realpath -m -- "$2")
epoch=$3
[[ -d $stage && $epoch =~ ^[0-9]+$ && $out != "$stage/"* ]] || exit 2
tmp=$(mktemp -- "$(dirname "$out")/.bundle-dist.XXXXXXXX")
trap 'rm -f -- "$tmp"' EXIT
LC_ALL=C tar --directory="$(dirname "$stage")" --sort=name --format=gnu \
    --mtime="@$epoch" --owner=0 --group=0 --numeric-owner --mode='u+rwX,go+rX,go-w' \
    -cf - -- "$(basename "$stage")" | gzip -n -9 > "$tmp"
chmod 0644 "$tmp"
mv -fT -- "$tmp" "$out"
