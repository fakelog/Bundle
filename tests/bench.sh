#!/usr/bin/env bash
set -euo pipefail
[[ $(id -u) != 0 ]]
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
export XDG_STATE_HOME="$dir/state"
export PROFILE=x86_64-unknown-linux-musl/release BENCH=1
cli=$PWD/target/$PROFILE/bundle
"$cli" doctor
mkdir "$dir/app"
printf '#!/bin/bash\necho READY\n' > "$dir/app/AppRun"
chmod +x "$dir/app/AppRun"
"$cli" pack "$dir/app" -o "$dir/org.example.CLI.bundle" >/dev/null
"$cli" inspect "$dir/org.example.CLI.bundle"
"$cli" verify "$dir/org.example.CLI.bundle"
python3 tests/measure.py "$cli" "$dir/org.example.CLI.bundle" CLI
bash tests/gui.sh
