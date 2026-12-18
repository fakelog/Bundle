#!/usr/bin/env bash
# Opt-in VM acceptance test. Use a disk-backed working directory with 34 GiB free.
set -euo pipefail
[[ $(id -u) != 0 ]]
dir=$(mktemp -d "$PWD/large.XXXXXXXX")
trap 'rm -rf -- "$dir"' EXIT
mkdir "$dir/AppDir"
cp /usr/bin/true "$dir/AppDir/AppRun"
file="$dir/org.large.bundle"
bundle=target/debug/bundle
dd if=/dev/zero of="$dir/AppDir/data" bs=1M count=10240 status=none
# Limit virtual memory of each process, including mkfs.erofs.
ulimit -v 524288
"$bundle" pack "$dir/AppDir" -o "$file"
size=$(stat -c %s "$file")
echo "package bytes=$size"
(( size >= 10 * 1024 ** 3 ))
"$bundle" verify "$file"
"$bundle" check "$file"
XDG_STATE_HOME="$dir/state" "$bundle" run "$file"
# Flip one byte beyond the 32-bit boundary, leaving the footer intact.
flip_byte() {
    python3 - "$file" <<'PY'
import sys
with open(sys.argv[1], "r+b") as f:
    pos = 9 * 1024**3
    f.seek(pos)
    byte = f.read(1)[0]
    f.seek(pos)
    f.write(bytes([byte ^ 1]))
PY
}
flip_byte
if error=$("$bundle" verify "$file" 2>&1); then exit 1; fi
echo "$error"
[[ $error == *"SHA-256 mismatch"* ]]
flip_byte
truncate -s "$((size - 1))" "$file"
if "$bundle" verify "$file"; then exit 1; fi
echo "large package OK"
