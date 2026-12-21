#!/usr/bin/env bash
# Run only in a QEMU/KVM test guest; requires mksquashfs and squashfuse_ll.
set -euo pipefail
[[ $(id -u) != 0 ]]
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
export XDG_STATE_HOME="$d/state" XDG_DATA_HOME="$d/data"
cli=${BUNDLE_CLI:-"$PWD/target/${PROFILE:-debug}/bundle"}
mkdir -p "$d/root/bin"
cat > "$d/root/bin/example" <<'SH'
#!/usr/bin/sh
set -eu
[ "${BUNDLE_ROOT:-}" = /app ] || exit 10
[ "$1" = fixture-arg ] || exit 11
[ ! -e "$2" ] || exit 12
[ ! -e /dev/fuse ] || exit 13
/usr/bin/python3 -c 'import socket
try:
    socket.socket(socket.AF_INET, socket.SOCK_STREAM)
except PermissionError:
    pass
else:
    raise SystemExit("network unexpectedly allowed")'
echo squashfs-ok
SH
chmod +x "$d/root/bin/example"
printf '{"version":1,"id":"org.example.Squashfs","entrypoint":"bin/example"}' > "$d/manifest.json"
p=$d/example.bundle
"$cli" pack "$d/root" --manifest "$d/manifest.json" --filesystem squashfs -o "$p"
"$cli" inspect "$p" | grep -F ' x86_64 squashfs '
"$cli" verify "$p"
"$cli" check "$p"
touch "$d/host-marker"
"$cli" run "$p" fixture-arg "$d/host-marker" | grep -Fx squashfs-ok
"$p" fixture-arg "$d/host-marker" | grep -Fx squashfs-ok
cp "$p" "$d/damaged.bundle"
python3 - "$d/damaged.bundle" <<'PY'
from pathlib import Path
import sys
p=Path(sys.argv[1])
data=bytearray(p.read_bytes())
data[-1] ^= 1
p.write_bytes(data)
PY
if "$cli" check "$d/damaged.bundle" >"$d/damaged.log" 2>&1; then
    echo 'unexpectedly accepted damaged package' >&2; exit 1
fi
grep -F 'SHA-256 mismatch' "$d/damaged.log"
# Test teardown on owner death with the real driver mounted in the private
# helper namespace. The wrapper only holds the helper open after a safe mount.
mkdir "$d/tools"
marker=bundle-squashfs-check-$$
cat > "$d/tools/squashfuse_ll" <<'DRIVER'
#!/usr/bin/bash
set -eu
tail -n +8 /driver > /tmp/real-driver
chmod +x /tmp/real-driver
/tmp/real-driver "$@"
grep -q ' /app fuse.driver ro,' /proc/mounts
exec -a MARKER /usr/bin/sleep 25
DRIVER
sed -i "s/MARKER/$marker/" "$d/tools/squashfuse_ll"
cat "$(command -v squashfuse_ll)" >> "$d/tools/squashfuse_ll"
chmod +x "$d/tools/squashfuse_ll"
PATH="$d/tools:$PATH" "$cli" check "$p" &
owner=$!
child=
for i in {1..100}; do
    if child=$(pgrep -u "$UID" -f "^$marker 25$"); then break; fi
    sleep .04
done
if [[ -z $child ]]; then
    kill "$owner" 2>/dev/null || true
    wait "$owner" 2>/dev/null || true
    echo 'SquashFS cleanup probe did not mount' >&2; exit 1
fi
[[ $(readlink "/proc/$child/ns/mnt") != "$(readlink /proc/self/ns/mnt)" ]]
kill -KILL "$owner"
wait "$owner" || [[ $? == 137 ]]
for i in {1..100}; do
    if ! pgrep -u "$UID" -f "^$marker 25$" >/dev/null; then break; fi
    sleep .04
done
if pgrep -u "$UID" -f "^$marker 25$" >/dev/null; then
    echo "SquashFS private mount helper survived owner death" >&2; exit 1
fi
"$cli" check "$p"

openssl genpkey -algorithm Ed25519 -out "$d/private.pem"
openssl pkey -in "$d/private.pem" -pubout -out "$d/public.pem"
"$cli" sign "$p" "$d/private.pem" -o "$d/signed.bundle"
"$cli" trust org.example.Squashfs "$d/public.pem"
"$cli" verify "$d/signed.bundle" | grep -F 'trusted Ed25519 publisher'
"$cli" check "$d/signed.bundle"
echo 'SquashFS pack, verify, isolated read, direct launch and corruption rejection OK'
