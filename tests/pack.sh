#!/usr/bin/env bash
set -euo pipefail
[[ $(id -u) != 0 ]]
dir=$(mktemp -d)
cleanup() {
    for m in "$dir"/mnt*; do
        if mountpoint -q "$m"; then fusermount3 -u "$m" || return 1; fi
    done
    rm -rf -- "$dir"
}
trap cleanup EXIT
mkdir "$dir"/{AppDir,mnt1,mnt2}
cp /usr/bin/true "$dir/AppDir/AppRun"
ln -s AppRun "$dir/AppDir/link"
file="$dir/demo package.bundle"
bundle=target/debug/bundle
"$bundle" doctor
"$bundle" pack "$dir/AppDir" org.demo AppRun "$file"
"$bundle" verify "$file"
"$bundle" check "$file"
info=$("$bundle" inspect "$file")
echo "$info"
offset=${info#*offset=}
runtime=target/debug/bundle-runtime
[[ ${offset%% *} == "$(stat -c%s "$runtime")" ]]
cmp -n "${offset%% *}" "$runtime" "$file"
"$bundle" pack "$dir/AppDir" -o "$dir/org.demo.bundle"
"$bundle" inspect "$dir/org.demo.bundle" | grep -F '"entry":"AppRun"'
# Only the locally built test fixture is executed.
chmod u+x "$file"
expect_denied() {
    if "$@" 2>"$dir/error"; then exit 1; fi
    grep -q "launch disabled" "$dir/error"
}
expect_denied "$bundle" run "$file"
expect_denied "$file"
echo "runtime prefix and launch refusal OK"
for m in "$dir"/mnt*; do
    erofsfuse --offset="${offset%% *}" "$file" "$m"
done
mv "$file" "$dir/original"
echo changed > "$file"
if "$bundle" verify "$file"; then exit 1; fi
for m in "$dir"/mnt*; do
    cmp "$dir/AppDir/AppRun" "$m/AppRun"
    [[ -x "$m/AppRun" && $(readlink "$m/link") == AppRun ]]
    fusermount3 -u "$m"
done
echo "pack OK"
