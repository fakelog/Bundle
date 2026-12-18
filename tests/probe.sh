#!/usr/bin/env bash
# Run in a disposable guest only. Uses a locally constructed image.
set -euo pipefail
[[ $(id -u) != 0 ]]
uname -rm
rustc -V
bwrap --version
fusermount3 --version
erofsfuse --version 2>&1 | tail -1 || true
dir=$(mktemp -d)
cleanup() {
    if mountpoint -q "$dir/mnt"; then
        fusermount3 -u "$dir/mnt" || return 1
    fi
    rm -rf -- "$dir"
}
trap cleanup EXIT
mkdir "$dir"/{root,mnt}
echo bundle > "$dir/root/check"
mkfs.erofs -T 0 "$dir/image" "$dir/root"
cp /usr/bin/true "$dir/test.bundle"
offset=$(stat -c%s "$dir/test.bundle")
cat "$dir/image" >> "$dir/test.bundle"
erofsfuse --offset="$offset" "$dir/test.bundle" "$dir/mnt"
cmp "$dir/root/check" "$dir/mnt/check"
echo "EROFS offset $offset OK"
fusermount3 -u "$dir/mnt"
# Diagnostic filter only. Deny getppid on Linux x86_64.
python3 - "$dir/filter" <<'PY'
import struct, sys
with open(sys.argv[1], 'wb') as out:
    for ins in [(32,0,0,0), (21,0,1,110), (6,0,0,0x50001), (6,0,0,0x7fff0000)]:
        out.write(struct.pack('HBBI', *ins))
PY
bwrap --unshare-all --die-with-parent --clearenv --ro-bind /usr /usr \
    --symlink usr/lib /lib64 --symlink usr/lib /lib --proc /proc --dev /dev \
    --seccomp 3 /usr/bin/python3 -c 'import os; assert os.getppid()==-1; print("bwrap + seccomp OK")' 3<"$dir/filter"
if XDG_RUNTIME_DIR="/run/user/$(id -u)" WAYLAND_DISPLAY="${WAYLAND_DISPLAY:-wayland-0}" wayland-info >/dev/null; then
    echo "Wayland OK"
else
    echo "Wayland unavailable"
fi
