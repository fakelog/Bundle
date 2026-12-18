#!/usr/bin/env bash
# Run in a Linux x86_64 test VM from the repository root.
set -euo pipefail
[[ $(id -u) != 0 ]]
cargo build --release --locked
version=$(target/release/bundle --version | cut -d' ' -f2)
name="bundle-$version-linux-x86_64"
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
mkdir -p "$stage/$name/docs" dist
install -m755 target/release/{bundle,bundle-runtime} "$stage/$name/"
install -m644 README.md "$stage/$name/"
install -m644 docs/format.md "$stage/$name/docs/"
tar -C "$stage" -czf "dist/$name.tar.gz" "$name"
(cd dist && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
"$stage/$name/bundle" doctor
mkdir "$stage/AppDir"
cp /usr/bin/true "$stage/AppDir/AppRun"
export XDG_STATE_HOME="$stage/state"
"$stage/$name/bundle" pack "$stage/AppDir" -o "$stage/demo.bundle"
"$stage/$name/bundle" verify "$stage/demo.bundle"
"$stage/$name/bundle" run "$stage/demo.bundle"
