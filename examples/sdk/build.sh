#!/bin/sh
# Build a new AppDir and emit both its Bundle and CI dependency report.
set -eu
if [ "$#" -ne 2 ]; then
    echo 'usage: build.sh static|shared NEW_OUTPUT_DIR' >&2
    exit 2
fi
src=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
case "$1" in
    static) id=org.example.SdkStatic;;
    shared) id=org.example.SdkShared;;
    *) echo 'expected static or shared' >&2; exit 2;;
esac
kind=$1
mkdir -- "$2"
out=$(CDPATH='' cd -- "$2" && pwd)
app="$out/AppDir"
mkdir -- "$app"
if [ "$kind" = static ]; then
    "${CC:-cc}" -std=c11 -Wall -Wextra -Werror -Os -nostdlib -fno-stack-protector -no-pie \
        -static "$src/static.c" -o "$app/AppRun"
else
    mkdir -- "$app/bin" "$app/lib"
    "${CC:-cc}" -std=c11 -Wall -Wextra -Werror -shared -fPIC "$src/seed.c" \
        -Wl,-soname,libbundle-sdk-seed.so.1 -o "$app/lib/libbundle-sdk-seed.so.1"
    "${CC:-cc}" -std=c11 -Wall -Wextra -Werror -shared -fPIC "$src/answer.c" \
        -Wl,-soname,libbundle-sdk-answer.so.1 -Wl,-rpath,'$ORIGIN' \
        -L"$app/lib" -l:libbundle-sdk-seed.so.1 -o "$app/lib/libbundle-sdk-answer.so.1"
    "${CC:-cc}" -std=c11 -Wall -Wextra -Werror -DBUNDLE_SDK_SHARED "$src/main.c" \
        -Wl,-rpath,'$ORIGIN/../lib' -Wl,-rpath-link,"$app/lib" \
        -L"$app/lib" -l:libbundle-sdk-answer.so.1 -o "$app/bin/sdk-example"
fi
cli=${BUNDLE_CLI:-bundle}
"$cli" sdk inspect "$app" --manifest "$src/$kind.toml" --json > "$out/$id.dependencies.json"
python3 - "$out/$id.dependencies.json" <<'PYCODE'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as source:
    report = json.load(source)
if report.get("schema") != 1 or report.get("partial") is not False:
    raise SystemExit("Incomplete or unsupported SDK inventory; read the report before packaging")
PYCODE
"$cli" pack "$app" --manifest "$src/$kind.toml" -o "$out/$id.bundle"
"$cli" verify "$out/$id.bundle"
printf '%s\n' "$out/$id.bundle" "$out/$id.dependencies.json"
