#!/usr/bin/env bash
# Disposable VM only. Keep container checksums valid to reach the EROFS checks.
set -euo pipefail
[[ $(id -u) != 0 ]]
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
export XDG_STATE_HOME=$dir/state
cli=$PWD/target/${PROFILE:-debug}/bundle
mkdir "$dir/root"
printf '#!/bin/bash\necho ran > "$XDG_DATA_HOME/marker"\n' > "$dir/root/AppRun"
chmod +x "$dir/root/AppRun"
"$cli" pack "$dir/root" -o "$dir/org.test.bundle" network
"$cli" check "$dir/org.test.bundle"
python3 - "$dir" <<'PY'
import hashlib, pathlib, struct, sys
root = pathlib.Path(sys.argv[1])
data = (root / "org.test.bundle").read_bytes()
length, size = struct.unpack_from("<IQ", data, len(data)-48)
start = len(data)-64-length-size
sb = start + 1024
for name, offset, value in [
    ("magic", sb, bytes(4)),
    ("shift", sb+12, b"\xff"),
    ("blocks", sb+36, b"\xff"*4),
    ("metadata", sb+40, b"\xff"*4),
    ("devices", sb+80, struct.pack("<IHH", 8, 0, 1)),
    ("directory", sb+128, bytes(size-1152)),
]:
    bad = bytearray(data)
    bad[offset:offset+len(value)] = value
    bad[-32:] = hashlib.sha256(bad[:-32]).digest()
    (root / name).write_bytes(bad)
PY
for case in magic shift blocks metadata devices directory; do
    if [[ $case == directory ]]; then
        "$cli" verify "$dir/$case"
    elif "$cli" verify "$dir/$case"; then exit 1; fi
    for action in check --internal-open-v1; do
        if "$cli" "$action" "$dir/$case"; then exit 1; fi
    done
    [[ -z $(find "$dir" -name marker) ]]
done
"$cli" grant "$dir/org.test.bundle" network
"$dir/org.test.bundle"
[[ -n $(find "$dir" -name marker) ]]
echo 'damaged EROFS rejected and rootless launch OK'
