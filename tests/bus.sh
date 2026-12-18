#!/usr/bin/env bash
set -euo pipefail
[[ $(id -u) != 0 ]]
dbus-run-session -- bash -se <<'SESSION'
set -uo pipefail
dir=$(mktemp -d)
export XDG_STATE_HOME="$dir/state"
dbus-test-tool echo --name=org.freedesktop.Notifications &
server=$!
trap 'kill "$server" || true; rm -rf -- "$dir"' EXIT
mkdir "$dir/app"
cat > "$dir/app/AppRun" <<'APP'
#!/bin/bash
set -eu
[[ ! -S /run/dbus/system_bus_socket ]]
if [[ $1 == closed ]]; then
    [[ -z ${DBUS_SESSION_BUS_ADDRESS:-} && ! -S $XDG_RUNTIME_DIR/bus ]]
    exit
fi
test "$DBUS_SESSION_BUS_ADDRESS" = unix:path=$XDG_RUNTIME_DIR/bus
call=(dbus-send --session --print-reply --reply-timeout=2000)
"${call[@]}" --dest=org.freedesktop.Notifications /org/freedesktop/Notifications org.freedesktop.Notifications.GetCapabilities
if "${call[@]}" --dest=org.freedesktop.Notifications /org/freedesktop/Notifications org.freedesktop.Notifications.Forbidden; then exit 1; fi
if "${call[@]}" --dest=org.freedesktop.portal.Desktop /org/freedesktop/portal/desktop org.freedesktop.DBus.Peer.Ping; then exit 1; fi
echo "filtered bus OK"
APP
chmod +x "$dir/app/AppRun"
cli=$PWD/target/debug/bundle
file=$dir/demo.bundle
"$cli" pack "$dir/app" -o "$file" notifications >/dev/null
"$cli" run "$file" closed
"$cli" grant "$file" notifications
"$cli" run "$file" filtered
ln -s /usr/bin/false "$dir/xdg-dbus-proxy"
if PATH="$dir:$PATH" "$cli" run "$file" filtered; then exit 1; fi
echo "proxy failure rejected"
"$cli" revoke "$file" notifications
"$cli" run "$file" closed
SESSION
