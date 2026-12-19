#!/usr/bin/env bash
# Inject kernel denials into the runtime process tree, never on the host.
set -euo pipefail
[[ $(id -u) != 0 ]]
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
export XDG_STATE_HOME="$dir/state"
mkdir "$dir/app"
printf '#!/bin/bash\ntouch "$XDG_DATA_HOME/started"\n' > "$dir/app/AppRun"
chmod +x "$dir/app/AppRun"
cli=$PWD/target/${PROFILE:-debug}/bundle
file=$dir/test.bundle
"$cli" pack "$dir/app" -o "$file" >/dev/null
for failure in namespace seccomp limits; do
    rc=0
    python3 - "$failure" "$cli" "$file" <<'PY' || rc=$?
import ctypes as c, os, sys
class Ins(c.Structure):
    _fields_=[('op',c.c_ushort),('yes',c.c_ubyte),('no',c.c_ubyte),('k',c.c_uint)]
class Program(c.Structure):
    _fields_=[('n',c.c_ushort),('filter',c.POINTER(Ins))]
deny=(6,0,0,0x50001)
ops=[(32,0,0,0)]
if sys.argv[1]=='namespace':
    ops.extend([(21,0,1,272),deny])
elif sys.argv[1]=='limits':
    # Deny setrlimit and prlimit64 changes, preserving getrlimit queries.
    ops.extend([(21,0,1,160),deny,(21,0,5,302),(32,0,0,32),(21,0,2,0),
                (32,0,0,36),(21,1,0,0),deny])
else:
    ops.extend([(21,0,1,317),deny,(21,0,3,157),(32,0,0,16),(21,0,1,22),deny])
ops.append((6,0,0,0x7fff0000))
buf=(Ins*len(ops))(*(Ins(*i) for i in ops))
lib=c.CDLL(None)
if lib.prctl(38,1,0,0,0) or lib.prctl(22,2,c.byref(Program(len(ops),buf)),0,0):
    sys.exit(99)
os.execv(sys.argv[2],[sys.argv[2],'run',sys.argv[3]])
PY
    [[ "$rc" != 0 && "$rc" != 99 ]]
    [[ -z "$(find "$dir" -name started)" ]]
    echo "$failure failure prevented launch"
done
"$cli" run "$file"
[[ -n "$(find "$dir" -name started)" ]]
