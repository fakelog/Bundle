#!/usr/bin/env bash
# Disposable VM only. Optional LEGACY_CLI points to the original 0.1.0 CLI.
set -euo pipefail
[[ $(id -u) != 0 ]]
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
export XDG_STATE_HOME=$d/state XDG_DATA_HOME=$d/data
cli=$PWD/target/${PROFILE:-debug}/bundle
mkdir -p "$d/root/sub" "$d/adapter/bin"
cat > "$d/root/sub/main" <<'PY'
#!/usr/bin/python3
import os, sys, socket
assert sys.argv[1:] == ['--demo', '$HOME; echo *', 'user argument']
assert os.environ['APP_TITLE'] == 'a $HOME; literal'
assert os.environ['BUNDLE_ROOT'] == '/app'
try:
    socket.socket(socket.AF_INET, socket.SOCK_STREAM).close()
except PermissionError:
    print('denied')
else:
    print('granted')
PY
chmod +x "$d/root/sub/main"
cat >"$d/spec.json" <<'JSON'
{"version":1,"id":"org.example.Native","entrypoint":"sub/main",
 "argv":["--demo","$HOME; echo *"],"environment":{"APP_TITLE":"a $HOME; literal"},
 "desktop":{"name":"Native Example","comment":"Example from a manifest"},
 "permissions":["network"]}
JSON
file=$d/demo.bundle
"$cli" pack "$d/root" --manifest "$d/spec.json" -o "$file"
"$cli" check "$file"
"$file" 'user argument' | grep -x denied
"$cli" grant "$file" network
"$file" 'user argument' | grep -x granted
"$cli" revoke "$file" network
"$file" 'user argument' | grep -x denied
"$cli" install "$file"
desktop=$(find "$d/data/applications" -name 'os-medusa-bundle-*.desktop')
desktop-file-validate "$desktop"
grep -Fx 'Name=Native Example (Bundle)' "$desktop"
grep -Fx 'Comment=Example from a manifest' "$desktop"
"$cli" uninstall "$file"
sed 's/"permissions":\["network"\]/"permission":{"required":{"network":true},"optional":{"audio":true}}/' \
    "$d/spec.json" >"$d/required.json"
auto=$d/required.bundle
"$cli" pack "$d/root" --manifest "$d/required.json" -o "$auto"
if "$cli" --internal-open-v1 "$auto"; then exit 1; fi
if "$auto" 'user argument'; then exit 1; fi
"$auto" --bundle-grant-required
"$auto" 'user argument' | grep -x granted
"$cli" permissions "$auto" | grep -Fx 'audio: false'
"$cli" permissions "$auto" | grep -Fx 'network: true (required) [granted]'
# 0.3.0 clients only remove the grant marker when revoking.
digest=$("$cli" permissions "$auto" | awk 'NR == 1 {print $2}')
unlink "$XDG_STATE_HOME/bundle/$digest/network"
if "$auto" 'user argument'; then exit 1; fi
"$cli" grant "$auto" network
"$cli" revoke "$auto" network
if "$auto" 'user argument'; then exit 1; fi
"$cli" grant "$auto" network
"$auto" 'user argument' | grep -x granted
echo 'Standalone required network and explicit revocation OK'
python3 - "$d" "$cli" <<'PY'
import hashlib, json, pathlib, struct, subprocess, sys
d = pathlib.Path(sys.argv[1])
cli = sys.argv[2]
spec = json.loads((d / 'spec.json').read_text())
source = (d / 'demo.bundle').read_bytes()
length, = struct.unpack_from('<I', source, len(source)-48)
for patch in [{'version':2}, {'version':0}, {'entrypoint':'../escape'},
              {'entrypoint':'/usr/bin/true'}, {'entrypoint':'a//b'},
              {'argv':['bad\x00arg']}, {'environment':{'LD_PRELOAD':'x'}},
              {'environment':{'HOME':'/tmp'}}, {'desktop':{'name':'X\nExec=bad'}},
              {'permissions':['arbitrary']}, {'entry':'legacy'}]:
    data = json.dumps(spec | patch).encode()
    (d / 'bad.json').write_bytes(data)
    trailer = bytearray(source[-64:-32])
    struct.pack_into('<I', trailer, 16, len(data))
    body = source[:-64-length] + data + trailer
    (d / 'bad.bundle').write_bytes(body + hashlib.sha256(body).digest())
    for args in [['pack', d/'root', '--manifest', d/'bad.json', '-o', d/'out'],
                 ['verify', d/'bad.bundle'], ['--internal-open-v1', d/'bad.bundle']]:
        proc = subprocess.run([cli,*args],capture_output=True,timeout=10)
        assert proc.returncode and proc.stderr and not (d/'out').exists(), patch
PY
app=$d/adapter
printf '#!/bin/sh\necho "adapter $1"\n' >"$app/bin/test"
chmod +x "$app/bin/test"
ln -s bin/test "$app/AppRun"
check_adapter() {
    local out=$d/org.$1.bundle
    "$cli" pack "$app" -o "$out"
    "$cli" inspect --manifest "$out" | grep -F "\"entrypoint\":\"$2\""
    [[ ! -e $d/executed ]]
    "$cli" check "$out"
    "$out" hello | grep -Fx "$3"
}
check_adapter Link bin/test 'adapter hello'
unlink "$app/AppRun"
cat >"$app/AppRun" <<'APP'
#!/bin/sh
exec "$APPDIR/bin/test" "$@"
APP
chmod +x "$app/AppRun"
check_adapter Simple bin/test 'adapter hello'
cat >"$app/AppRun" <<'APP'
#!/bin/bash
if [[ -n $HOST_MARKER ]]; then touch "$HOST_MARKER"; fi
echo "complex $1"
APP
export HOST_MARKER=$d/executed
check_adapter Complex AppRun 'complex hello'
[[ ! -e $d/executed ]]
if [[ -n ${LEGACY_CLI:-} ]]; then
    "$LEGACY_CLI" pack "$app" -o "$d/org.legacy.bundle" network
    "$cli" check "$d/org.legacy.bundle"
    legacy_key=$("$cli" inspect "$d/org.legacy.bundle" | sed -n 's/^sha256=//p')
    "$cli" --internal-pinned-v1 "$legacy_key" "$d/org.legacy.bundle" old | grep -Fx 'complex old'
    "$cli" inspect --manifest "$d/org.legacy.bundle" >"$d/migrate.json"
    "$cli" pack "$app" --manifest "$d/migrate.json" -o "$d/migrated.bundle"
    "$d/migrated.bundle" migrated | grep -Fx 'complex migrated'
    echo '0.1.0 migration OK'
fi
unlink "$app/AppRun"
ln -s ../root/sub/main "$app/AppRun"
if "$cli" pack "$app" -o "$d/org.escape.bundle"; then exit 1; fi
echo 'native manifest and AppDir import OK'

cat >"$d/devices.toml" <<'TOML'
version = 1
id = "org.example.Devices"
entrypoint = "sub/main"
[permission.required]
device.reader.paths = ["/dev/nonexistentBundleReader*"]
[permission.optional]
device.extra.paths = ["/dev/nonexistentBundleExtra*"]
TOML
devices=$d/devices.bundle
"$cli" pack "$d/root" --manifest "$d/devices.toml" -o "$devices"
if "$cli" grant "$devices" --device=other; then exit 1; fi
if "$cli" --internal-open-v1 "$devices" >"$d/log" 2>&1; then exit 1; fi
grep -F 'required permission not granted: device=reader' "$d/log"
if "$devices" >"$d/log" 2>&1; then exit 1; fi
grep -F "required permission not granted" "$d/log"
"$devices" --bundle-grant-required
if "$devices" >"$d/log" 2>&1; then exit 1; fi
grep -F 'required device unavailable: device=reader' "$d/log"
"$cli" revoke "$devices" --device=reader
if "$devices" >"$d/log" 2>&1; then exit 1; fi
grep -F 'required permission not granted: device=reader' "$d/log"
"$cli" grant "$devices" --device=reader
if "$devices" >"$d/log" 2>&1; then exit 1; fi
grep -F 'required device unavailable: device=reader' "$d/log"
cp /usr/bin/true "$d/root/demo"
sed -e '/^\[permission.required\]/,+1d' -e 's@sub/main@demo@' "$d/devices.toml" >"$d/optional.toml"
"$cli" pack "$d/root" --manifest "$d/optional.toml" -o "$d/optional.bundle"
"$cli" grant "$d/optional.bundle" --device=extra
"$d/optional.bundle"
echo "Required and optional devices OK"
