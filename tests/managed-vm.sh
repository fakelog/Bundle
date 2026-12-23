#!/usr/bin/env bash
# Installation lifecycle gate for a real non-root Linux desktop test VM.
set -euo pipefail
cli=$(realpath "${1:?usage: tests/managed-vm.sh /path/to/bundle}")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export XDG_STATE_HOME="$work/state" XDG_DATA_HOME="$work/data"
mkdir "$work/payload"
cp /usr/bin/printf "$work/payload/print"
id=org.example.ManagedSmoke
for rev in A B; do
    cat > "$work/$rev.toml" <<MANIFEST
[application]
version=1
id="$id"
entrypoint="print"
argv=["$rev:%s"]
MANIFEST
    "$cli" pack "$work/payload" --manifest "$work/$rev.toml" -o "$work/$rev.bundle"
done
"$cli" app install "$work/A.bundle"
"$cli" app shortcut "$id"
entry=$("$cli" app launcher-path "$id")
[[ -x $entry ]]
rm "$work/A.bundle"
[[ $("$entry" hello) == A:hello ]]
"$cli" app update "$id" "$work/B.bundle" --allow-unsigned
rm "$work/B.bundle"
[[ $("$entry" hello) == B:hello ]]
"$cli" app rollback "$id"
[[ $("$entry" hello) == A:hello ]]
"$cli" app remove "$id"
[[ $("$cli" app list --json) == '[]' ]]
echo "PASS managed install, data-independent launch, update, rollback and remove"
