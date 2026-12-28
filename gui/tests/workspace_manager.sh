#!/bin/sh
# Run only a private CLI fixture: never replace the real installed bundle binary.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export HOME="$tmp/home" XDG_CACHE_HOME="$tmp/cache" XDG_RUNTIME_DIR="$tmp/runtime"
mkdir -m 700 "$HOME" "$XDG_CACHE_HOME" "$XDG_RUNTIME_DIR"
cp -- "$1" "$tmp/manager-test"
cat > "$tmp/bundle" <<'PY'
#!/usr/bin/env python3
import json
import os
from pathlib import Path
import sys

args = sys.argv[1:]
here = Path(__file__).resolve().parent
digest = "a" * 64
token = "c" * 64
app = "org.test.Project"
key = "document-folders-write"
file = "/fixture/project.bundle"
id_ = "work-01"
if args == ["permissions", "--json", file]:
    print(json.dumps(dict(id=app, sha256=digest, desktop_name=None,
        publisher_sha256="b" * 64, allowed=True, installed=True,
        permissions=[dict(name=k, granted=k != key or os.environ["SAVED"] == "yes", required=False) for k in
                     (key, "document-folders", "documents-write")])))
    sys.exit(0)
if args[:2] != ["documents", "workspaces"]:
    sys.exit(1)
verb = args[2]
pinned = [*args[:3], "--sha256", digest]
identity = dict(schema=1, id=app, sha256=digest, scope=key, operation="document_" + verb)
entry = dict(document_id=id_, name_utf8_hex="50726f6a656374")
if args == [*pinned, file, "--json"] and verb == "inventory":
    report = dict(entries=[] if (here/"done").exists() else [entry], portal_status="ok", local_enabled=True)
elif args == [*pinned, file, id_, "--json"] and verb == "inspect":
    report = dict(status="present", local_enabled=True, entry=dict(**entry, rights=["read", "write"], entry_state_sha256=token))
elif args == [*pinned, "--if-entry-state", token, file, id_, "--json"] and verb == "revoke":
    (here/"done").touch(exist_ok=False)
    report = dict(status="confirmed", document_id=id_, mutation_attempted=True,
        method_acknowledged=True, selected_absent=True)
else:
    sys.exit(1)
print(json.dumps(dict(**identity, **report)))
PY
chmod 700 "$tmp/bundle"
for saved in no yes; do
    SAVED="$saved" QT_QPA_PLATFORM=offscreen "$tmp/manager-test"
    test -f "$tmp/done"
    mv "$tmp/done" "$tmp/completed-$saved"
done
