#!/usr/bin/env bash
set -euo pipefail
cli=$(realpath -- "${1:?usage: manager.sh CLI [--offscreen]}")
if [[ ${2:-} == --offscreen ]]; then
    # The same widget->CLI contract, not evidence of working KDE/Wayland.
    dir=$(mktemp -d)
    export HOME="$dir/home" XDG_RUNTIME_DIR="$dir/runtime" QT_QPA_PLATFORM=offscreen
    export XDG_CACHE_HOME="$dir/cache" XDG_CONFIG_HOME="$dir/config"
    mkdir -m700 "$HOME" "$XDG_RUNTIME_DIR"
else
    [[ $# == 1 && -S $XDG_RUNTIME_DIR/wayland-bundle && $XDG_RUNTIME_DIR == "$HOME/runtime" ]]
    dir=$(mktemp -d "$HOME/manager.XXXXXXXX")
fi
trap 'rm -rf -- "$dir"' EXIT
cd "$dir"
export XDG_STATE_HOME="$dir/state" XDG_DATA_HOME="$dir/data"
mkdir app
cp /usr/bin/true app/notes
cat > manifest.toml <<'TOML'
[application]
version = 1
id = "org.example.Notes"
desktop.name = "Заметки"
entrypoint = "notes"
[permission.required]
device.serial.paths = ["/dev/ttyUSB*"]
[permission.optional]
audio = true
wayland = true
device.dri = true
network = true
notifications = true
documents = true
device.scanner = {subsystem="usb", vendor="046d", product="c534"}
TOML
openssl genpkey -algorithm ED25519 -out editor.key
openssl pkey -in editor.key -pubout -out editor.pem
"$cli" trust org.example.Notes editor.pem >/dev/null
for build in original update; do
    echo "$build" >app/version
    "$cli" pack app --manifest manifest.toml -o "$build.unsigned" >/dev/null
    "$cli" sign "$build.unsigned" editor.key -o "$build.bundle"
done
mv original.bundle 'Заметки 1.bundle'
publisher=$(openssl pkey -pubin -in editor.pem -outform DER | sha256sum | cut -d' ' -f1)
timeout --kill-after=10s 180s "${cli%/*}/manager-test" 'Заметки 1.bundle' "$publisher"
