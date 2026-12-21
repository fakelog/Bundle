#!/usr/bin/env bash
# Disposable QEMU/KVM guest only.
set -euo pipefail
[[ $(id -u) != 0 ]]
cli=${BUNDLE_CLI:-"$PWD/target/${PROFILE:-debug}/bundle"}
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
export XDG_DATA_HOME=$d/data XDG_STATE_HOME=$d/state
mkdir -p "$d/source/bin"
cp /usr/bin/true "$d/source/bin/demo"
printf '[Desktop Entry]\nName=Import Example\nComment=Converted fixture\nExec=not-imported\n' >"$d/source/demo.desktop"
make_image() {
    mksquashfs "$d/source" "$d/squashfs" -quiet -no-progress -noappend -processors 1
    python3 - "$d/squashfs" "$d/input.AppImage" <<'PY'
import pathlib, struct, sys
image = bytearray(192)
image[:11] = b'\x7fELF\x02\x01\x01\0AI\x02'
struct.pack_into('<HHI', image, 16, 3, 62, 1)
struct.pack_into('<Q', image, 40, 64)
struct.pack_into('<HHHHH', image, 52, 64, 0, 0, 64, 2)
struct.pack_into('<I', image, 132, 1)
pathlib.Path(sys.argv[2]).write_bytes(image + pathlib.Path(sys.argv[1]).read_bytes())
PY
}
reject() {
    if "$cli" import-appimage "$d/input.AppImage" org.example.Import -o "$d/rejected.bundle" >"$d/rejected.log" 2>&1; then
        echo 'unexpectedly accepted invalid AppImage' >&2
        exit 1
    fi
    [[ ! -e $d/rejected.bundle ]]
    grep -F "$1" "$d/rejected.log"
}
ln -s bin/demo "$d/source/AppRun"
make_image
"$cli" import-appimage "$d/input.AppImage" org.example.Import -o "$d/imported.bundle"
"$cli" verify "$d/imported.bundle"
"$cli" check "$d/imported.bundle"
"$cli" run "$d/imported.bundle"
"$cli" inspect --manifest "$d/imported.bundle" | python3 -c '
import json, sys
manifest = json.load(sys.stdin)
assert manifest["id"] == "org.example.Import"
assert manifest["entrypoint"] == "bin/demo"
assert manifest["desktop"] == {"name": "Import Example", "comment": "Converted fixture"}
assert not manifest.get("permissions") and not manifest.get("permission")
assert not manifest.get("environment") and not manifest.get("argv")
'
[[ ! -x $d/input.AppImage ]]
cp "$d/imported.bundle" "$d/original"
if "$cli" import-appimage "$d/input.AppImage" org.example.Import -o "$d/imported.bundle"; then
    exit 1
fi
cmp "$d/imported.bundle" "$d/original"
rm "$d/source/AppRun"
printf '#!/bin/sh\nexec "$APPDIR/bin/demo" "$@"\n' >"$d/source/AppRun"
chmod +x "$d/source/AppRun"
make_image
"$cli" import-appimage "$d/input.AppImage" org.example.Simple -o "$d/simple.bundle"
"$cli" inspect --manifest "$d/simple.bundle" | grep -F '"entrypoint":"bin/demo"'
rm "$d/source/AppRun"
cp /usr/bin/true "$d/source/AppRun"
make_image
"$cli" import-appimage "$d/input.AppImage" org.example.Elf -o "$d/elf.bundle"
"$cli" inspect --manifest "$d/elf.bundle" | grep -F '"entrypoint":"AppRun"'
"$cli" run "$d/elf.bundle"
printf '#!/bin/sh\nprintf "source must never run"\nexec "$APPDIR/bin/demo" "$@"\n' >"$d/source/AppRun"
make_image
reject 'manual adaptation'
cat > "$d/override.toml" <<'TOML'
version = 1
id = "org.example.Explicit"
entrypoint = "bin/demo"
argv = ["--declared"]
[environment]
APP_IMPORT_TEST = "explicit"
TOML
"$cli" import-appimage "$d/input.AppImage" --manifest "$d/override.toml" -o "$d/explicit.bundle"
"$cli" inspect --manifest "$d/explicit.bundle" | python3 -c '
import json, sys
m = json.load(sys.stdin)
assert m["entrypoint"] == "bin/demo" and m["argv"] == ["--declared"]
assert m["environment"] == {"APP_IMPORT_TEST": "explicit"}
assert "permissions" not in m and "permission" not in m
'
"$cli" run "$d/explicit.bundle"
sed -i 's@entrypoint = "bin/demo"@entrypoint = "AppRun"@' "$d/override.toml"
if "$cli" import-appimage "$d/input.AppImage" --manifest "$d/override.toml" -o "$d/invalid-explicit.bundle"; then
    exit 1
fi
[[ ! -e $d/invalid-explicit.bundle ]]
ln -s /bin/sh "$d/source/external"
make_image
reject 'archive symlink'
printf 'not an AppImage' >"$d/input.AppImage"
reject 'failed to fill whole buffer'
echo 'AppImage Type 2 import, no inherited permissions, and fail-closed cases OK'
