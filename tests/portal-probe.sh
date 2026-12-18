#!/usr/bin/env bash
# Invoked ONLY from the private dbus-run-session in gui.sh.
# Test an extra SetStatus rule without enabling portals in the shipped policy.
set -euo pipefail
[[ -S $XDG_RUNTIME_DIR/wayland-bundle && $XDG_RUNTIME_DIR == "$HOME/runtime" ]]
mkdir "$HOME/probe" "$HOME/probe-bin"
proxy=$(command -v xdg-dbus-proxy)
cat > "$HOME/probe-bin/xdg-dbus-proxy" <<'PROXY'
#!/bin/bash
exec "${0%/*}/real-proxy" "$@" --call=org.freedesktop.portal.Desktop=org.freedesktop.portal.Background.SetStatus@/org/freedesktop/portal/desktop
PROXY
ln -s "$proxy" "$HOME/probe-bin/real-proxy"
cat > "$HOME/probe/AppRun" <<'APP'
#!/usr/bin/python3
import dbus
try:
    dbus.SessionBus().call_blocking('org.freedesktop.portal.Desktop','/org/freedesktop/portal/desktop',
        'org.freedesktop.portal.Background','SetStatus','a{sv}',[{}],timeout=5)
except dbus.DBusException as exc:
    print('portal classification:',exc)
    assert exc.get_dbus_name() == 'org.freedesktop.portal.Error.NotAllowed'
else:
    raise SystemExit('unexpected portal access, review sandbox identity')
APP
chmod +x "$HOME/probe/AppRun" "$HOME/probe-bin/xdg-dbus-proxy"
for id in org.demo.First org.demo.Second; do
    file="$HOME/$id.bundle"
    "$1" pack "$HOME/probe" -o "$file" notifications >/dev/null
    "$1" grant "$file" notifications
    PATH="$HOME/probe-bin:$PATH" "$1" run "$file"
done
