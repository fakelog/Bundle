#!/usr/bin/env bash
# Run only in a QEMU/KVM test guest.
set -euo pipefail
[[ $(id -u) != 0 ]]
backend=${1:?expected squashfs or dwarfs}
case $backend in
    squashfs) driver=squashfuse_ll; mount_type=fuse.driver ;;
    dwarfs) driver=dwarfs; mount_type=fuse.dwarfs ;;
    *) echo "unknown backend $backend" >&2; exit 1 ;;
esac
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
echo fixture-ok
SH
chmod +x "$d/root/bin/example"
printf '{"version":1,"id":"org.example.Compressed","entrypoint":"bin/example"}' > "$d/manifest.json"
p=$d/example.bundle
"$cli" pack "$d/root" --manifest "$d/manifest.json" --filesystem "$backend" -o "$p"
"$cli" inspect "$p" | grep -F " x86_64 $backend "
"$cli" verify "$p"
"$cli" check "$p"
touch "$d/host-marker"
"$cli" run "$p" fixture-arg "$d/host-marker" | grep -Fx fixture-ok
"$p" fixture-arg "$d/host-marker" | grep -Fx fixture-ok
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
marker=bundle-compressed-check-$$
cat > "$d/tools/$driver" <<'DRIVER'
#!/usr/bin/bash
set -eu
tail -n +8 /driver > /tmp/real-driver
chmod +x /tmp/real-driver
/tmp/real-driver "$@"
grep -Fq ' /app MOUNT_TYPE ro,' /proc/mounts
exec -a MARKER /usr/bin/sleep 25
DRIVER
sed -i -e "s/MARKER/$marker/" -e "s/MOUNT_TYPE/$mount_type/" "$d/tools/$driver"
cat "$(command -v "$driver")" >> "$d/tools/$driver"
chmod +x "$d/tools/$driver"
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
    echo '$backend cleanup probe did not mount' >&2; exit 1
fi
[[ $(readlink "/proc/$child/ns/mnt") != "$(readlink /proc/self/ns/mnt)" ]]
kill -KILL "$owner"
wait "$owner" || [[ $? == 137 ]]
for i in {1..100}; do
    if ! pgrep -u "$UID" -f "^$marker 25$" >/dev/null; then break; fi
    sleep .04
done
if pgrep -u "$UID" -f "^$marker 25$" >/dev/null; then
    echo "$backend private mount helper survived owner death" >&2; exit 1
fi
"$cli" check "$p"

openssl genpkey -algorithm Ed25519 -out "$d/private.pem"
openssl pkey -in "$d/private.pem" -pubout -out "$d/public.pem"
"$cli" sign "$p" "$d/private.pem" -o "$d/signed.bundle"
"$cli" trust org.example.Compressed "$d/public.pem"
"$cli" verify "$d/signed.bundle" | grep -F 'trusted Ed25519 publisher'
"$cli" check "$d/signed.bundle"
echo "$backend pack, verify, isolated read, direct launch and corruption rejection OK"
