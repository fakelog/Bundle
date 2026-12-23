#!/usr/bin/env bash
set -euo pipefail
[[ $(id -u) != 0 ]]
cli=$PWD/target/${PROFILE:-debug}/bundle
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
cd "$d"
export XDG_STATE_HOME="$d/state" XDG_DATA_HOME="$d/data"
reject(){
    if "$@" >log 2>&1; then
        echo "unexpected success: $*" >&2
        exit 1
    fi
    cat log
}
file_digest(){
    python3 - "$1" <<'PY'
import hashlib, pathlib, sys
data = pathlib.Path(sys.argv[1]).read_bytes()
assert len(data) > 64 and data[-32:] == hashlib.sha256(data[:-32]).digest()
print(data[-32:].hex())
PY
}
check_json(){
    local file=$1 app_id=$2 digest=$3 desktop=$4 publisher=$5 allowed=$6 installed=$7 granted=$8
    "$cli" permissions --json "$file" >json
    python3 - "$app_id" "$digest" "$desktop" "$publisher" "$allowed" "$installed" "$granted" <<'PY'
import json, sys
app_id, digest, desktop, publisher, allowed, installed, granted = sys.argv[1:]
assert allowed in ('true', 'false') and installed in ('true', 'false') and granted in ('true', 'false')
with open('json', encoding='utf-8') as fh:
    actual = json.load(fh)
expected = {
    'id': app_id,
    'sha256': digest,
    'desktop_name': None if desktop == 'null' else desktop,
    'publisher_sha256': None if publisher == 'null' else publisher,
    'allowed': allowed == 'true',
    'installed': installed == 'true',
    'desktop_status': 'this_path' if installed == 'true' else 'none',
    'permissions': [{'name': 'network', 'granted': granted == 'true'}],
}
assert set(actual) == set(expected), actual
for key, value in expected.items():
    assert type(actual[key]) is type(value), (key, actual[key])
    assert actual[key] == value, (key, actual[key], value)
for item in actual['permissions']:
    assert set(item) == {'name', 'granted'} and isinstance(item['name'], str) and type(item['granted']) is bool, item
PY
}
for k in alice bob; do
    openssl genpkey -algorithm ED25519 -out "$k.key"
    openssl pkey -in "$k.key" -pubout -out "$k.pem"
done
fingerprint=$(openssl pkey -pubin -in alice.pem -outform DER | sha256sum | cut -d' ' -f1)
bob_fingerprint=$(openssl pkey -pubin -in bob.pem -outform DER | sha256sum | cut -d' ' -f1)
mkdir app
cat >app/AppRun <<'PY'
#!/usr/bin/python3
from pathlib import Path
import os, sys
data = Path(os.environ['XDG_DATA_HOME']) / 'owner'
if sys.argv[1] == 'write':
    data.write_text('alice')
else:
    assert not data.exists()
PY
chmod +x app/AppRun
id=org.demo.Reader
"$cli" pack app -o "$id.bundle" network
"$cli" verify "$id.bundle" | grep unsigned
check_json "$id.bundle" "$id" "$(file_digest "$id.bundle")" null null true false false
for k in alice bob; do
    "$cli" sign "$id.bundle" "$k.key" -o "$k.bundle"
    reject "$cli" verify "$k.bundle"
    grep 'untrusted publisher' log
done
check_json alice.bundle "$id" "$(file_digest alice.bundle)" null "$fingerprint" false false false
reject "$cli" sign alice.bundle bob.key -o nested.bundle
reject "$cli" trust ../invalid alice.pem
reject "$cli" --internal-pinned-v1 "$(file_digest alice.bundle)" "$d/alice.bundle" write
reject "$cli" grant alice.bundle network
reject "$cli" install alice.bundle
"$cli" trust org.other.Reader alice.pem
reject "$cli" verify alice.bundle
"$cli" trust "$id" alice.pem
reject "$cli" trust "$id" bob.pem
"$cli" inspect alice.bundle | grep -x "publisher-sha256=$fingerprint"
"$cli" verify alice.bundle | grep "$fingerprint"
"$cli" check alice.bundle
"$cli" grant alice.bundle network
"$cli" --internal-pinned-v1 "$(file_digest alice.bundle)" "$d/alice.bundle" write
./alice.bundle write
"$cli" install alice.bundle
check_json alice.bundle "$id" "$(file_digest alice.bundle)" null "$fingerprint" true true true
key=$("$cli" inspect alice.bundle | sed -n 's/^sha256=//p')
[[ $key == "$(file_digest alice.bundle)" ]]
check_json "$id.bundle" "$id" "$(file_digest "$id.bundle")" null null false false false
reject "$cli" verify "$id.bundle"
reject "$cli" --internal-pinned-v1 "$(file_digest "$id.bundle")" "$d/$id.bundle" fresh
reject "$cli" verify bob.bundle
reject "$cli" --internal-pinned-v1 "$(file_digest bob.bundle)" "$d/bob.bundle" fresh
openssl pkey -pubin -in alice.pem -outform DER -out alice.der
python3 - <<'PY'
import hashlib, pathlib, struct
p = pathlib.Path
data = p('alice.bundle').read_bytes()
assert data[-56:-54] == b'\x02\0'
assert hashlib.sha256(data[:-32]).digest() == data[-32:]
assert data[-172:-128] == p("alice.der").read_bytes()
p('message').write_bytes(b'OS-MEDUSA-BUNDLE-SIGNATURE-V2\0' +
                         hashlib.sha256(data[:-128] + data[-64:-32]).digest())
p('signature').write_bytes(data[-128:-64])
manifest_size, image_size = struct.unpack_from('<IQ', data, len(data) - 48)
image = len(data) - 172 - manifest_size - image_size
for name, pos in [('elf', 24), ('image', image + 1), ('manifest', data.rindex(b'org.demo.Reader')),
                  ('public', -129), ('sig', -65)]:
    changed = bytearray(data[:-32])
    changed[pos + 32 if pos < 0 else pos] ^= 1
    p(name).write_bytes(changed + hashlib.sha256(changed).digest())
PY
openssl pkeyutl -verify -pubin -inkey alice.pem -rawin -in message -sigfile signature
for case in elf image manifest public sig; do
    reject "$cli" inspect "$case"
    grep 'invalid publisher signature' log
    reject "$cli" --internal-pinned-v1 "$(file_digest "$case")" "$d/$case" fresh
done
echo updated >app/version
"$cli" pack app "$id" AppRun updated.bundle network
"$cli" sign updated.bundle alice.key -o next.bundle
"$cli" permissions next.bundle | grep -x 'network: false'
next_key=$(file_digest next.bundle)
"$cli" --internal-pinned-v1 "$(file_digest next.bundle)" "$d/next.bundle" fresh
stale=$key
reject "$cli" grant --sha256 "$stale" next.bundle network
reject "$cli" install --sha256 "$stale" next.bundle
check_json next.bundle "$id" "$next_key" null "$fingerprint" true false false
"$cli" grant --sha256 "$next_key" next.bundle network
check_json next.bundle "$id" "$next_key" null "$fingerprint" true false true
reject "$cli" revoke --sha256 "$stale" next.bundle network
"$cli" permissions next.bundle | grep -x 'network: true'
"$cli" install --sha256 "$next_key" next.bundle
reject "$cli" uninstall --sha256 "$stale" next.bundle
[[ -f $XDG_DATA_HOME/applications/os-medusa-bundle-$next_key.desktop ]]
"$cli" untrust "$id"
check_json next.bundle "$id" "$next_key" null "$fingerprint" false true true
for cmd in verify check --internal-open-v1 install; do
    reject "$cli" "$cmd" alice.bundle
    grep 'trust revoked' log
done
reject "$cli" --internal-pinned-v1 "$key" alice.bundle
reject ./alice.bundle write
reject "$cli" verify "$id.bundle"
reject "$cli" grant alice.bundle network
"$cli" revoke --sha256 "$next_key" next.bundle network
check_json next.bundle "$id" "$next_key" null "$fingerprint" false true false
reject "$cli" grant --sha256 "$next_key" next.bundle network
"$cli" permissions next.bundle | grep -x 'network: false'
"$cli" uninstall --sha256 "$next_key" next.bundle
reject "$cli" install --sha256 "$next_key" next.bundle
[[ ! -e $XDG_DATA_HOME/applications/os-medusa-bundle-$next_key.desktop ]]
[[ -f next.bundle ]]
"$cli" uninstall alice.bundle
[[ ! -e $XDG_DATA_HOME/applications/os-medusa-bundle-$key.desktop ]]
[[ -f alice.bundle ]]
"$cli" trust "$id" bob.pem
bob_key=$(file_digest bob.bundle)
check_json bob.bundle "$id" "$bob_key" null "$bob_fingerprint" true false false
reject "$cli" verify alice.bundle
"$cli" verify bob.bundle
"$cli" permissions bob.bundle | grep -x 'network: false'
"$cli" --internal-pinned-v1 "$(file_digest bob.bundle)" "$d/bob.bundle" fresh
"$cli" revoke alice.bundle network
check_json alice.bundle "$id" "$key" null "$fingerprint" false false false
reject "$cli" grant --sha256 "$key" alice.bundle network
"$cli" grant --sha256 "$bob_key" bob.bundle network
check_json bob.bundle "$id" "$bob_key" null "$bob_fingerprint" true false true
"$cli" revoke --sha256 "$bob_key" bob.bundle network
check_json bob.bundle "$id" "$bob_key" null "$bob_fingerprint" true false false
echo "publisher trust, revocation and isolation OK"
