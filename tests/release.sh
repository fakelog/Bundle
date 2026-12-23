#!/usr/bin/env bash
# Run in a Linux x86_64 test VM from the repository root.
set -euo pipefail
[[ $(id -u) != 0 ]]
target=x86_64-unknown-linux-musl
bin=${CARGO_TARGET_DIR:-target}/$target/release
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
flags=()
if [[ ${WITH_MANAGER:-0} == 1 ]]; then flags+=(--desktop); fi
bash ci/build-release.sh --output "$stage/release" "${flags[@]}"
version=$("$bin/bundle" --version | cut -d' ' -f2)
name="bundle-$version-linux-x86_64"
cli="$stage/release/staged/$name/bundle"
"$cli" doctor
mkdir "$stage/AppDir"
cp /usr/bin/true "$stage/AppDir/AppRun"
export XDG_STATE_HOME="$stage/state"
"$cli" pack "$stage/AppDir" -o "$stage/demo.bundle"
"$cli" verify "$stage/demo.bundle"
"$cli" run "$stage/demo.bundle"
bash tests/static-elf.sh "$stage/demo.bundle"
# A fresh root has no dynamic loader or libraries. The embedded runtime
# must get through verification and stop at the missing external driver.
empty=(bwrap --unshare-all --die-with-parent --clearenv --proc /proc
       --dir /state --setenv XDG_STATE_HOME /state --setenv PATH /bin
       --ro-bind "$stage/demo.bundle" /demo.bundle)
"${empty[@]}" --ro-bind "$cli" /bundle /bundle verify /demo.bundle
if error=$("${empty[@]}" /demo.bundle 2>&1); then exit 1; fi
echo "$error"
[[ $error == *"erofsfuse missing"* ]]
echo "embedded runtime started without system libraries"
"$stage/demo.bundle"
# Require native end-to-end results for both optional formats against the
# staged distribution, not an unrelated debug build, before copying to dist.
BUNDLE_CLI="$cli" bash tests/backend-matrix.sh --require-all
# Publish to the existing test contract only after the runtime gates pass.
mkdir -p dist
cp -- "$stage/release/artifacts/"* dist/
