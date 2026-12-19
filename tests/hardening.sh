#!/usr/bin/env bash
# Run the same probe inside each sandbox profile, then mount the real fixture.
set -euo pipefail
[[ $(id -u) != 0 ]]
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
export XDG_STATE_HOME="$dir/state"
mkdir "$dir"/{root,tools}
cli=target/${PROFILE:-debug}/bundle
file="$dir/org.hardening.bundle"
cc -Wall -Wextra -Werror tests/hardening.c -o "$dir/root/AppRun"
"$cli" pack "$dir/root" -o "$file" network >/dev/null
"$cli" run "$file" application
(ulimit -Sn 64; ulimit -Hn 128; "$file" strict)
driver=$dir/tools/erofsfuse
cat > "$driver" <<EOF_DRIVER
#!/bin/bash
set -eu
tail -c $(stat -c%s "$dir/root/AppRun") /driver > /tmp/probe
tail -n +8 /driver > /tmp/driver
chmod +x /tmp/probe /tmp/driver
/tmp/probe driver
exec /tmp/driver "\$@"
EOF_DRIVER
cat "$(command -v erofsfuse)" "$dir/root/AppRun" >> "$driver"
chmod 755 "$driver"
PATH="$dir/tools:$PATH" "$cli" doctor | grep -Fx "erofsfuse: $driver"
PATH="$dir/tools:$PATH" "$cli" check "$file"
"$cli" grant "$file" network
PATH="$dir/tools:$PATH" "$cli" run "$file" network
echo 'driver filter and resource limits OK'
