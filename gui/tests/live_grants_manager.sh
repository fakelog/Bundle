#!/bin/sh
set -eu
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export HOME="$tmp/home" XDG_CACHE_HOME="$tmp/cache" XDG_RUNTIME_DIR="$tmp/runtime"
mkdir -m 700 "$HOME" "$XDG_CACHE_HOME" "$XDG_RUNTIME_DIR"
cp -- "$1" "$tmp/manager-test"
cat > "$tmp/bundle" <<'PY'
#!/usr/bin/env python3
from pathlib import Path
import json, os, sys

mode = os.environ["FIXTURE_MODE"]
args = sys.argv[1:]
here = Path(__file__).resolve().parent
path = "/fixture/editor.bundle"
app = "org.test.Editor"
digest = "a" * 64
lease1, lease2 = "lease-AbCdEf0123456789", "lease-XyZ0123456789abc"
grant, state = "b" * 32, "c" * 32
row = dict(instance=lease1, grant=grant, scope="documents-write",
           document_id="same-id", basename_utf8_hex=b"notes.txt".hex(),
           rights=["read", "write"], entry_state=None)
other = dict(row, instance=lease2, grant="d" * 32, scope="documents",
             rights=["read"], basename_utf8_hex=b"notes.txt".hex())
if args == ["permissions", "--json", path]:
    print(json.dumps(dict(id=app, sha256=digest, desktop_name=None,
        publisher_sha256="e"*64, allowed=True, installed=True,
        live_file_chooser="files-v1",
        permissions=[dict(name=k, granted=False, required=False) for k in ("documents","documents-write")])))
    sys.exit(0)
assert args[:2] == ["documents", "live"]
verb = args[2]
base = ["documents", "live", verb, "--sha256", digest]
identity = dict(schema=1, operation="live_file_"+verb, id=app, sha256=digest)
with (here/"calls").open("a") as f:
    f.write(verb+"\n")
code = 0
if args == [*base, path, "--json"] and verb == "inventory":
    report = dict(status="ok", unknown=0, entries=[other] if (here/"revoked").exists() else [row,other])
    if mode == "partial":
        report.update(status="unconfirmed", unknown=1)
        code = 1
    elif mode == "malformed":
        report["entries"].append(dict(row))  # duplicate instance+grant
    elif mode == "forged-name":
        report["entries"][0]["basename_utf8_hex"] = b"../../secret-path".hex()
    elif mode == "wrong-build":
        identity["sha256"] = "b" * 64
    elif mode == "wrong-rights":
        report["entries"][1]["rights"].append("write")
elif args == [*base, path, lease1, grant, "--json"] and verb == "inspect":
    report = dict(status="ok", instance=lease1, grant=grant, entry=dict(row, entry_state=state))
    if mode == "wrong-inspect":
        report["entry"]["instance"] = lease2
elif args == [*base, "--if-entry-state", state, path, lease1, grant, "--json"] and verb == "revoke":
    assert mode not in ("cancel", "wrong-inspect", "partial", "malformed")
    (here/"revoked").touch(exist_ok=False)
    report = dict(status="confirmed", instance=lease1, grant=grant,
                  attempted=True, acknowledged=True, selected_absent=True)
    if mode in ("stale","blocked"):
        report.update(status=mode, attempted=False, acknowledged=False, selected_absent=False)
        code = 1
    elif mode == "unconfirmed":
        report.update(status=mode, selected_absent=False)
        code = 1
    elif mode == "transport-unknown":
        report.update(status="unconfirmed", attempted=None, acknowledged=None, selected_absent=None)
        code = 1
    elif mode == "bad-receipt":
        report["attempted"] = False
    if mode != "ok":
        print("secret-path: impossible raw backend detail", file=sys.stderr)
else:
    sys.exit(1)
print(json.dumps(dict(**identity, **report)))
sys.exit(code)
PY
chmod 700 "$tmp/bundle"
for mode in ok cancel stale blocked unconfirmed partial malformed wrong-inspect bad-receipt transport-unknown forged-name wrong-build wrong-rights; do
    rm -f -- "$tmp/calls" "$tmp/revoked"
    FIXTURE_MODE="$mode" QT_QPA_PLATFORM=offscreen "$tmp/manager-test"
    case "$mode" in
        ok) printf 'inventory\ninspect\nrevoke\ninventory\n';;
        cancel|wrong-inspect) printf 'inventory\ninspect\n';;
        partial|malformed|forged-name|wrong-build|wrong-rights) printf 'inventory\n';;
        *) printf 'inventory\ninspect\nrevoke\n';;
    esac | cmp - "$tmp/calls"
done
