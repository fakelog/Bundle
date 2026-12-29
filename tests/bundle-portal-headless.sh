#!/usr/bin/env bash
# No desktop service or payload execution needed. Test a trusted host opener
# with deliberately unavailable canonical session/consent, never an actual user.
set -euo pipefail
bin=$(realpath "${1:?expected binary directory}")
[[ $(id -u) != 0 ]]
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
export HOME="$d/home" XDG_DATA_HOME="$d/data" XDG_STATE_HOME="$d/state"
export XDG_CONFIG_HOME="$d/config" XDG_CACHE_HOME="$d/cache" XDG_RUNTIME_DIR="$d/runtime"
export DBUS_SESSION_BUS_ADDRESS="unix:path=$d/runtime/bus"
unset WAYLAND_DISPLAY DISPLAY
mkdir -m700 "$HOME" "$XDG_RUNTIME_DIR" "$d/AppDir"
install -m755 /usr/bin/true "$d/AppDir/AppRun"
"$bin/bundle-portal" --version
mkfifo "$d/bad.bundle"
set +e
timeout 3s "$bin/bundle-portal" open "$d/bad.bundle" > "$d/err" 2>&1
status=$?
set -e
[[ $status == 1 ]]
grep -F 'expected a regular .bundle file' "$d/err"
"$bin/bundle" pack "$d/AppDir" -o "$d/org.example.PortalTest.bundle"
openssl genpkey -algorithm ED25519 -out "$d/key.pem"
"$bin/bundle" sign "$d/org.example.PortalTest.bundle" "$d/key.pem" -o "$d/signed.bundle"
chmod 644 "$d/signed.bundle"
set +e
timeout 15s "$bin/bundle-portal" open "$d/signed.bundle" > "$d/err" 2>&1
status=$?
set -e
[[ $status == 1 ]]
# This sandbox has deliberately set a noncanonical environment. The shared
# session-bus proof must reject it before contacting any consent service.
if ! grep -F 'Expected the canonical local per-user session-bus environment.' "$d/err"; then
    cat "$d/err" >&2
    exit 1
fi
[[ ! -e "$XDG_STATE_HOME/bundle/publishers/org.example.PortalTest" ]]
make -C packaging/bundle-portal BINARY="$bin/bundle-portal" DESTDIR="$d/stage" install
[[ -x "$d/stage/usr/bin/bundle-portal" ]]
grep -Fx 'Exec=/usr/bin/bundle-portal serve'     "$d/stage/usr/share/dbus-1/services/io.github.fakelog.Bundle.Portal.service"
# Host-only Registry identity. It must not be a second activation service,
# MIME handler or launcher for an untrusted application.
notif=io.github.fakelog.Bundle.Notifications
cmp "packaging/bundle-portal/$notif.desktop" "$d/stage/usr/share/applications/$notif.desktop"
grep -Fx 'DBusActivatable=false' "$d/stage/usr/share/applications/$notif.desktop"
grep -Fx 'Exec=/usr/bin/false' "$d/stage/usr/share/applications/$notif.desktop"
[[ ! -e "$d/stage/usr/share/dbus-1/services/$notif.service" ]]
echo 'PASS: non-executable signed input, fail-closed publisher consent, no FIFO hang, independent portal staging.'
