#!/usr/bin/env bash
# No mount, user namespace, host desktop or network needed.
set -euo pipefail
bin=$(realpath "${1:?expected absolute binary directory}")
[[ $(id -u) != 0 ]]
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
export HOME="$d/home" XDG_RUNTIME_DIR="$d/runtime" XDG_STATE_HOME="$d/state"
export XDG_DATA_HOME="$d/data" XDG_CONFIG_HOME="$d/config" XDG_CACHE_HOME="$d/cache"
mkdir -m700 "$HOME" "$XDG_RUNTIME_DIR" "$d/AppDir"
install -m755 /usr/bin/true "$d/AppDir/AppRun"
test -x "$bin/bundle" && test -x "$bin/bundle-runtime"
"$bin/bundle" pack "$d/AppDir" -o "$d/org.example.Headless.bundle"
file="$d/org.example.Headless.bundle"
"$bin/bundle" verify "$file"
"$bin/bundle" permissions --json "$file" > "$d/initial.json"
python3 - "$d/initial.json" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    data = json.load(f)
assert data["id"] == "org.example.Headless" and data["installed"] is False
PY
"$bin/bundle" install "$file"
"$bin/bundle" permissions --json "$file" > "$d/installed.json"
python3 - "$d/installed.json" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    assert json.load(f)["installed"] is True
PY
entries=("$XDG_DATA_HOME"/applications/os-medusa-bundle-*.desktop)
[[ ${#entries[@]} == 1 && -f ${entries[0]} ]]
desktop-file-validate "${entries[0]}"
desktop-file-validate "$XDG_DATA_HOME/applications/os-medusa-bundle.desktop"
grep -Fx 'MimeType=application/vnd.bundle.package;' "$XDG_DATA_HOME/applications/os-medusa-bundle.desktop"
if grep -Fq 'application/x-os-medusa-bundle' "$XDG_DATA_HOME/mime/aliases" "$XDG_DATA_HOME/mime/types"; then
    echo "Legacy MIME must no longer be registered" >&2
    exit 1
fi
grep -Fx 'application/vnd.bundle.package' "$XDG_DATA_HOME/mime/types"
if command -v gio >/dev/null; then
    gio info -a standard::content-type "$file" | grep -Fx '  standard::content-type: application/vnd.bundle.package'
    # The ELF magic remains recognizable without the filename suffix.
    cp "$file" "$d/renamed-package"
    gio info -a standard::content-type "$d/renamed-package" | grep -Fx '  standard::content-type: application/vnd.bundle.package'
fi
"$bin/bundle" uninstall "$file"
[[ ! -e ${entries[0]} && -s $file ]]
QT_QPA_PLATFORM=offscreen "$bin/bundle-manager" --help >/dev/null
printf '%s\n' 'PASS: packaged CLI, JSON, XDG register/remove, Qt offscreen startup. No FUSE or graphical session tested.'
