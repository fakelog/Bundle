#!/usr/bin/env bash
# VM acceptance check: the packaged application's argv must be byte-for-byte identical.
set -euo pipefail
cli=$(realpath "${1:-target/debug/bundle}")
temp=$(mktemp -d)
trap 'rm -rf -- "$temp"' EXIT
export XDG_STATE_HOME="$temp/state" XDG_DATA_HOME="$temp/data"
mkdir "$temp/AppDir"
cat > "$temp/print-args.c" <<'C'
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        size_t n = strlen(argv[i]) + 1;
        if (fwrite(argv[i], 1, n, stdout) != n) return 1;
    }
    return fflush(stdout) != 0;
}
C
cc "$temp/print-args.c" -o "$temp/AppDir/AppRun"
"$cli" pack "$temp/AppDir" -o "$temp/org.example.Argv.bundle"
python3 - "$cli" "$temp/org.example.Argv.bundle" <<'PY'
import os, subprocess, sys
cli, package = map(os.fsencode, sys.argv[1:])
args = [b'', b'-v', b'a b', b'--', bytes([255,254])]
expected = b''.join(a + b'\0' for a in args)
def check(prefix):
    got = subprocess.run([*prefix, *args], stdout=subprocess.PIPE, check=True).stdout
    if got != expected:
        raise SystemExit("different application argument bytes")

check([package, b'--'])
check([package])
app_id = b'org.example.Argv'
subprocess.run([cli, b'app', b'install', package], check=True, stdout=subprocess.DEVNULL)
os.unlink(package)
subprocess.run([cli, b'app', b'shortcut', app_id], check=True)
entry = subprocess.check_output([cli, b'app', b'launcher-path', app_id, b'--null'])
assert entry.endswith(b'\0') and entry.count(b'\0') == 1
check([entry[:-1]])
PY
