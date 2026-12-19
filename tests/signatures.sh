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
for k in alice bob; do
    openssl genpkey -algorithm ED25519 -out "$k.key"
    openssl pkey -in "$k.key" -pubout -out "$k.pem"
done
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
for k in alice bob; do
    "$cli" sign "$id.bundle" "$k.key" -o "$k.bundle"
    reject "$cli" verify "$k.bundle"
    grep 'untrusted publisher' log
done
reject "$cli" sign alice.bundle bob.key -o nested.bundle
reject "$cli" trust ../invalid alice.pem
reject "$cli" run alice.bundle write
reject "$cli" grant alice.bundle network
reject "$cli" install alice.bundle
"$cli" trust org.other.Reader alice.pem
reject "$cli" verify alice.bundle
"$cli" trust "$id" alice.pem
reject "$cli" trust "$id" bob.pem
fingerprint=$(openssl pkey -pubin -in alice.pem -outform DER | sha256sum | cut -d' ' -f1)
"$cli" inspect alice.bundle | grep -x "publisher-sha256=$fingerprint"
"$cli" verify alice.bundle | grep "$fingerprint"
"$cli" check alice.bundle
"$cli" grant alice.bundle network
"$cli" run alice.bundle write
./alice.bundle write
"$cli" install alice.bundle
key=$("$cli" inspect alice.bundle | sed -n 's/^sha256=//p')
reject "$cli" verify "$id.bundle"
reject "$cli" run "$id.bundle" fresh
reject "$cli" verify bob.bundle
reject "$cli" run bob.bundle fresh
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
    reject "$cli" run "$case" fresh
done
echo updated >app/version
"$cli" pack app "$id" AppRun updated.bundle network
"$cli" sign updated.bundle alice.key -o next.bundle
"$cli" permissions next.bundle | grep -x 'network: false'
"$cli" run next.bundle fresh
"$cli" untrust "$id"
for cmd in verify check run install; do
    reject "$cli" "$cmd" alice.bundle
    grep 'trust revoked' log
done
reject "$cli" run-pinned "$key" alice.bundle
reject ./alice.bundle write
reject "$cli" verify "$id.bundle"
reject "$cli" grant alice.bundle network
"$cli" uninstall alice.bundle
"$cli" trust "$id" bob.pem
reject "$cli" verify alice.bundle
"$cli" verify bob.bundle
"$cli" permissions bob.bundle | grep -x 'network: false'
"$cli" run bob.bundle fresh
"$cli" revoke alice.bundle network
echo "publisher trust, revocation and isolation OK"
