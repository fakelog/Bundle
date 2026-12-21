#!/usr/bin/env bash
# Run in a Linux x86_64 test VM from the repository root.
set -euo pipefail
[[ $(id -u) != 0 ]]
target=x86_64-unknown-linux-musl
bin=target/$target/release
cargo build --release --locked --target "$target"
bash tests/static-elf.sh "$bin/bundle" "$bin/bundle-runtime"
version=$("$bin/bundle" --version | cut -d' ' -f2)
name="bundle-$version-linux-x86_64"
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
mkdir -p "$stage/$name/docs" dist
install -m755 "$bin"/{bundle,bundle-runtime} "$stage/$name/"
install -m644 README.md LICENSE "$stage/$name/"
install -m644 docs/format.md docs/erofs.md "$stage/$name/docs/"
"$stage/$name/bundle" doctor
mkdir "$stage/AppDir"
cp /usr/bin/true "$stage/AppDir/AppRun"
export XDG_STATE_HOME="$stage/state"
"$stage/$name/bundle" pack "$stage/AppDir" -o "$stage/demo.bundle"
"$stage/$name/bundle" verify "$stage/demo.bundle"
"$stage/$name/bundle" run "$stage/demo.bundle"
bash tests/static-elf.sh "$stage/demo.bundle"
# A fresh root has no dynamic loader or libraries. The embedded runtime
# must get through verification and stop at the missing external driver.
empty=(bwrap --unshare-all --die-with-parent --clearenv --proc /proc
       --dir /state --setenv XDG_STATE_HOME /state --setenv PATH /bin
       --ro-bind "$stage/demo.bundle" /demo.bundle)
"${empty[@]}" --ro-bind "$stage/$name/bundle" /bundle /bundle verify /demo.bundle
if error=$("${empty[@]}" /demo.bundle 2>&1); then exit 1; fi
echo "$error"
[[ $error == *"erofsfuse missing"* ]]
echo "embedded runtime started without system libraries"
"$stage/demo.bundle"
tar -C "$stage" -czf "dist/$name.tar.gz" "$name"
(cd dist && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")

# Optional desktop distribution keeps the CLI-only archive independent of Qt.
if [[ ${WITH_MANAGER:-0} == 1 ]]; then
    make -C gui PROFILE="$target/release" all
    desktop="bundle-desktop-$version-linux-x86_64"
    mv "$stage/$name" "$stage/$desktop"
    install -m755 "$bin/bundle-manager" "$stage/$desktop/"
    tar -C "$stage" -czf "dist/$desktop.tar.gz" "$desktop"
    (cd dist && sha256sum "$desktop.tar.gz" > "$desktop.tar.gz.sha256")
fi
