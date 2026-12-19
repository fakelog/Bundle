"""Trusted launcher helper, embedded and executed with python3 -I."""
import os
from pathlib import Path
import secrets
import stat
import sys
import time
from urllib.parse import unquote_to_bytes, urlsplit

import dbus
from dbus.mainloop.glib import DBusGMainLoop
from gi.repository import GLib


def register(app):
    # A running portal may still have its previous desktop database cached.
    # Retry registration on fresh connections, never use an unregistered peer.
    for attempt in range(6):
        bus = dbus.SessionBus(private=True)
        desktop = bus.get_object('org.freedesktop.portal.Desktop',
                                 '/org/freedesktop/portal/desktop', introspect=False)
        try:
            desktop.Register(app, {}, signature='sa{sv}',
                             dbus_interface='org.freedesktop.host.portal.Registry')
            return bus, desktop
        except dbus.DBusException as exc:
            bus.close()
            if attempt == 5 or exc.get_dbus_name() != 'org.freedesktop.portal.Error.Failed':
                raise
            time.sleep(.1 * (attempt + 1))


def choose(app):
    # Registry must be the first call on this connection. Supply a temporary
    # non-launchable desktop identity, independent of the manifest's label.
    data = Path(os.environ.get('XDG_DATA_HOME') or Path.home() / '.local/share')
    if not data.is_absolute():
        raise ValueError('expected an absolute data directory')
    entry = data / 'applications' / (app + '.desktop')
    entry.parent.mkdir(parents=True, exist_ok=True)
    with entry.open('x') as f:
        f.write(f'[Desktop Entry]\nType=Application\nName=Bundle {app}\n'
                'NoDisplay=true\nExec=/usr/bin/false\n')
    try:
        bus, desktop = register(app)
    finally:
        entry.unlink()
    token = 'bundle_' + secrets.token_hex(16)
    caller = bus.get_unique_name()[1:].replace('.', '_')
    path = f'/org/freedesktop/portal/desktop/request/{caller}/{token}'
    loop = GLib.MainLoop()
    response = []

    def done(code, results):
        response.append((code, results))
        loop.quit()

    bus.add_signal_receiver(done, 'Response', 'org.freedesktop.portal.Request',
                            desktop.bus_name, path)
    handle = desktop.OpenFile('', 'Bundle ' + app, {'handle_token': token},
                              signature='ssa{sv}', dbus_interface='org.freedesktop.portal.FileChooser')
    if handle != path:
        raise ValueError('unexpected portal request handle')
    if not response:
        GLib.timeout_add_seconds(300, loop.quit)
        loop.run()
    if not response or response[0][0] != 0:
        raise SystemExit('file selection cancelled or failed')
    uri, = response[0][1]['uris']
    url = urlsplit(uri)
    if url.scheme != 'file' or url.netloc or url.query or url.fragment or not url.path.startswith('/'):
        raise ValueError('expected one local file')
    return unquote_to_bytes(url.path)


def main(operation, app):
    DBusGMainLoop(set_as_default=True)
    selected = choose(app) if operation in ('add', 'first') else None
    bus = dbus.SessionBus()
    docs = dbus.Interface(bus.get_object('org.freedesktop.portal.Documents',
                          '/org/freedesktop/portal/documents'), 'org.freedesktop.portal.Documents')
    if operation in ('first', 'revoke'):
        # A previous offline revocation may have cleared only the local marker.
        for document in docs.List(app):
            docs.RevokePermissions(document, app, ['read'])
    if operation == 'revoke':
        return
    mount = Path(os.environ['XDG_RUNTIME_DIR']) / 'doc'
    if not mount.is_absolute() or bytes(docs.GetMountPoint()) != os.fsencode(mount) + b'\0' or not mount.is_mount():
        raise ValueError('unexpected document portal mount')
    if selected is not None:
        fd = os.open(selected, os.O_PATH | os.O_NOFOLLOW)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError('expected a regular file')
            # Reuse existing exports, persist the read grant across sessions.
            # The portal rejects O_NOFOLLOW. Reopen the already pinned inode.
            export_fd = os.open(f"/proc/self/fd/{fd}", os.O_PATH)
            try:
                ids, _ = docs.AddFull([dbus.types.UnixFd(export_fd)], 3, app, ["read"])
            finally:
                os.close(export_fd)
            print('Document:', ids[0])
        finally:
            os.close(fd)
    if not (mount / 'by-app' / app).is_dir():
        raise ValueError('per-application document view unavailable')


if __name__ == '__main__':
    try:
        main(*sys.argv[1:])
    except (dbus.DBusException, OSError, ValueError, KeyError) as exc:
        raise SystemExit(f'Document portal: {exc}') from None
