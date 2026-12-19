#!/usr/bin/env bash
set -euo pipefail
[[ -S $XDG_RUNTIME_DIR/wayland-bundle && $XDG_RUNTIME_DIR == "$HOME/runtime" ]]
cli=$1
dir=$(mktemp -d "$HOME/manager.XXXXXXXX")
trap 'rm -rf -- "$dir"' EXIT
cd "$dir"
export XDG_STATE_HOME="$dir/state" XDG_DATA_HOME="$dir/data"
mkdir app
cp /usr/bin/true app/notes
cat > manifest.json <<'JSON'
{
  "version": 1,
  "id": "org.example.Notes",
  "desktop": {"name": "Заметки"},
  "entrypoint": "notes",
  "permissions": ["wayland", "network", "notifications", "network", "documents"]
}
JSON
openssl genpkey -algorithm ED25519 -out editor.key
openssl pkey -in editor.key -pubout -out editor.pem
"$cli" trust org.example.Notes editor.pem >/dev/null
for build in original update; do
    echo "$build" >app/version
    "$cli" pack app --manifest manifest.json -o "$build.unsigned" >/dev/null
    "$cli" sign "$build.unsigned" editor.key -o "$build.bundle"
done
mv original.bundle 'Заметки 1.bundle'
publisher=$(openssl pkey -pubin -in editor.pem -outform DER | sha256sum | cut -d' ' -f1)
"${cli%/*}/manager-test" 'Заметки 1.bundle' "$publisher"
