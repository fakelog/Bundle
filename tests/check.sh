#!/usr/bin/env bash
# VM only. Never execute the payload.
set -euo pipefail
[[ $(id -u) != 0 ]]
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
mkdir "$dir"/{root,tools}
entry='demo $HOME; exit 1'
cp /usr/bin/true "$dir/root/$entry"
file="$dir/test.bundle"
bundle=target/debug/bundle
"$bundle" pack "$dir/root" org.test "$entry" "$file"
"$bundle" check "$file" &
first=$!
"$bundle" check "$file" &
second=$!
wait "$first"
wait "$second"
echo "parallel checks OK"
mkdir "$dir/root/bin"
cp /usr/bin/true "$dir/root/bin/native"
ln -s bin "$dir/root/alias"
ln -s bin/native "$dir/root/link"
touch "$dir/root/empty"
chmod +x "$dir/root/empty"
for path in alias/native link empty; do
    invalid="$dir/${path##*/}.bundle"
    "$bundle" pack "$dir/root" org.test "$path" "$invalid" >/dev/null
    if "$bundle" check "$invalid"; then exit 1; fi
done
echo "symlinks and empty entry rejected"
# Delay return from the driver after a real mount in the namespace.
# This lets the test observe the namespace and kill its owner.
cat > "$dir/tools/erofsfuse" <<'DRIVER'
#!/bin/bash
[[ ! -e /home && ! -e /run/user && ! -e /etc/passwd ]] || exit 1
grep -Eq '^NoNewPrivs:[[:space:]]+1$' /proc/self/status || exit 1
grep -Eq '^Seccomp:[[:space:]]+2$' /proc/self/status || exit 1
[[ $(readlink /proc/self/ns/net) != "$(readlink /proc/1/ns/net)" ]] || exit 1
tail -n +11 /driver > /tmp/driver
chmod +x /tmp/driver
/tmp/driver "$@"
grep -q ' /app fuse.driver ro,' /proc/mounts || exit 1
exec -a bundle-test-wait /usr/bin/sleep 30
DRIVER
cat "$(command -v erofsfuse)" >> "$dir/tools/erofsfuse"
chmod +x "$dir/tools/erofsfuse"
PATH="$dir/tools:$PATH" "$bundle" check "$file" &
owner=$!
for i in {1..100}; do
    if child=$(pgrep -u "$UID" -f '^bundle-test-wait 30$'); then break; fi
    sleep .02
done
[[ -n "$child" ]]
namespace=$(readlink "/proc/$child/ns/mnt")
[[ "$namespace" != "$(readlink /proc/self/ns/mnt)" ]]
kill -KILL "$owner"
wait "$owner" || [[ $? == 137 ]]
for i in {1..100}; do
    if ! pgrep -u "$UID" -f '^bundle-test-wait 30$' >/dev/null; then break; fi
    sleep .02
done
if pgrep -u "$UID" -f '^bundle-test-wait 30$'; then exit 1; fi
python3 - "$namespace" <<'PYTEST'
import glob, os, sys, time
for _ in range(100):
    for name in glob.glob('/proc/[0-9]*/ns/mnt'):
        try:
            if os.readlink(name) == sys.argv[1]:
                break
        except (PermissionError, FileNotFoundError, ProcessLookupError):
            pass
    else:
        break
    time.sleep(.02)
else:
    raise SystemExit("private mount namespace still in use")
PYTEST
echo "parent death cleanup OK"
printf '#!/bin/bash\nexit 0\n' > "$dir/tools/erofsfuse"
if PATH="$dir/tools:$PATH" "$bundle" check "$file"; then exit 1; fi
echo "missing mount rejected"
"$bundle" check "$file"
