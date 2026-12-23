#!/usr/bin/env bash
set -euo pipefail
[[ $(id -u) != 0 ]]
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
export XDG_STATE_HOME="$dir/state"
mkdir "$dir/app"
cat > "$dir/app/AppRun" <<'PY'
#!/usr/bin/python3
import os, signal, sys
if sys.argv[1]=='crash':
    os.kill(os.getpid(),signal.SIGKILL)
if sys.argv[1]=='wait':
    signal.signal(signal.SIGTERM,lambda *args:sys.exit(41))
    print('ready',flush=True)
    signal.pause()
print('started')
PY
chmod +x "$dir/app/AppRun"
bundle=target/debug/bundle
file="$dir/demo.bundle"
"$bundle" pack "$dir/app" -o "$file" >/dev/null
"$file" wait >"$dir/result" &
owner=$!
"$file" wait >"$dir/second" &
second=$!
for i in {1..150}; do
    if grep -q ready "$dir/result" && grep -q ready "$dir/second"; then break; fi
    sleep .02
done
grep -q ready "$dir/result"
grep -q ready "$dir/second"
kill -TERM "$owner" "$second"
status=0
wait "$owner" || status=$?
[[ $status == 41 ]]
status=0
wait "$second" || status=$?
[[ $status == 41 ]]
echo "TERM delivered to both instances"
status=0
"$file" crash || status=$?
[[ $status == 137 ]]
"$file" normal | grep -x started
# A valid executable prefix that would create a marker if external run used it.
cat > "$dir/prefix.c" <<'C'
#include <stdio.h>
int main(void){return !fopen("side-effect", "w");}
C
cc "$dir/prefix.c" -o "$dir/prefix"
python3 - "$dir" <<'PY'
import hashlib,sys,pathlib,struct
d=pathlib.Path(sys.argv[1])
data=(d/'demo.bundle').read_bytes()
manifest,image=struct.unpack_from('<IQ',data,len(data)-48)
body=(d/'prefix').read_bytes()+data[-64-image-manifest:-32]
(d/'foreign.bundle').write_bytes(body+hashlib.sha256(body).digest())
PY
cli=$PWD/$bundle
foreign_key=$("$cli" inspect "$dir/foreign.bundle" | sed -n 's/^sha256=//p')
(cd "$dir"; "$cli" --internal-pinned-v1 "$foreign_key" "$dir/foreign.bundle" normal | grep -x started; [[ ! -e side-effect ]])
key=$("$cli" inspect "$file" | sed -n 's/^sha256=//p')
[[ ${#key} == 64 ]]
if "$cli" --internal-pinned-v1 "$key" "$dir/foreign.bundle"; then exit 1; fi
echo "crash recovery, pinned shortcut and foreign ELF OK"
