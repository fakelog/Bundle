#!/usr/bin/env bash
# Reuse publisher metadata in an AppDir and a conventional shared data tree.
set -euo pipefail
[[ $# -ge 1 && $# -le 2 ]] || { echo "usage: build.sh NEW_OUTPUT [PINNED_APPSTREAM_TOOL_ROOT]" >&2; exit 2; }
src=$(cd "$(dirname "$0")" && pwd)
mkdir -- "$1"
out=$(cd "$1" && pwd)
app="$out/AppDir"
id=org.example.BundleHello
cli=${BUNDLE_CLI:-bundle}
mkdir -p "$app"/usr/{bin,share/{applications,metainfo,icons/hicolor/128x128/apps}}
"${CC:-cc}" -std=c11 -Os -Wall -Wextra -Werror -static "$src/src/main.c" -o "$app/usr/bin/bundle-meta-hello"
install -m644 "$src/assets/$id.desktop" "$app/usr/share/applications/$id.desktop"
install -m644 "$src/assets/$id.metainfo.xml" "$app/usr/share/metainfo/$id.metainfo.xml"
install -m644 "$src/assets/$id.png" "$app/usr/share/icons/hicolor/128x128/apps/$id.png"
ln -s usr/bin/bundle-meta-hello "$app/AppRun"
ln -s "usr/share/applications/$id.desktop" "$app/$id.desktop"
ln -s "usr/share/icons/hicolor/128x128/apps/$id.png" "$app/$id.png"
ln -s "$id.png" "$app/.DirIcon"
options=()
if [[ $# == 2 ]]; then options=(--appstream-root "$2"); fi
"$cli" sdk metadata check "$app" --manifest "$src/bundle.toml" \
    --metainfo "$app/usr/share/metainfo/$id.metainfo.xml" \
    --desktop "$app/usr/share/applications/$id.desktop" "${options[@]}" --json \
    > "$out/$id.metadata-report.json"
"$cli" pack "$app" --manifest "$src/bundle.toml" -o "$out/$id.bundle"
"$cli" verify "$out/$id.bundle"
"$cli" inspect --manifest "$out/$id.bundle"
