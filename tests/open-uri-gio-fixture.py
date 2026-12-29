#!/usr/bin/python3 -I
"""Test-only payload. GIO owns marshalling, request paths and signals."""
import os
from pathlib import Path
import re
import sys
import time

mode, nonce = sys.argv[1:]
assert re.fullmatch(r"[a-f0-9]{32}", nonce)
if mode == "qt-allow":
    os.execv("/app/qt-fixture", ["/app/qt-fixture", mode, nonce])
assert mode in ("ungranted", "async-decline", "sync-allow", "async-allow", "revoked")
uri = f"https://bundle-test.invalid/{nonce}/{mode}"
runtime = Path(os.environ["XDG_RUNTIME_DIR"])
assert os.environ["DBUS_SESSION_BUS_ADDRESS"] == "unix:path=" + str(runtime / "bus")
assert os.environ.get("GIO_USE_PORTALS") == "1"
assert not (runtime / "bundle-live-doc").exists()
# Don't let the fixture accidentally exercise a distro browser installed
# inside the sandbox. This isolates the GIO portal fallback for this test.
os.environ["XDG_DATA_DIRS"] = "/app/no-local-handlers"
os.environ["XDG_CONFIG_DIRS"] = "/app/no-local-handlers"

from gi.repository import Gio, GLib

print("sandbox GLib", GLib.MAJOR_VERSION, GLib.MINOR_VERSION, GLib.MICRO_VERSION, flush=True)
assert Gio.AppInfo.get_default_for_uri_scheme("https") is None
if mode in ("ungranted", "revoked"):
    try:
        Gio.AppInfo.launch_default_for_uri(uri, None)
    except GLib.Error as error:
        assert Gio.DBusError.get_remote_error(error) == "org.freedesktop.portal.Error.NotAllowed", error
    else:
        raise AssertionError("ungranted call accepted")
elif mode == "sync-allow":
    # GIO's tokenless sync path returns after the initial request handle,
    # not after delivery. Keep its bus connection alive for the real decision.
    assert Gio.AppInfo.launch_default_for_uri(uri, None)
    print("sync request submitted", flush=True)
    marker = Path(os.environ["XDG_DATA_HOME"]) / ("sync-observed-" + nonce)
    deadline = time.monotonic() + 150
    while not marker.exists():
        if time.monotonic() >= deadline:
            raise AssertionError("host observer did not confirm exact URI")
        time.sleep(0.1)
else:
    loop, outcome = GLib.MainLoop(), []
    def finish(_source, result, *_data):
        try:
            outcome.append(Gio.AppInfo.launch_default_for_uri_finish(result))
        except GLib.Error as error:
            outcome.append(error)
        loop.quit()
    Gio.AppInfo.launch_default_for_uri_async(uri, None, None, finish, None)
    GLib.timeout_add_seconds(150, lambda: (loop.quit(), False)[1])
    loop.run()
    assert len(outcome) == 1, "no final callback"
    if mode == "async-allow":
        assert outcome[0] is True, outcome
    else:
        error = outcome[0]
        assert isinstance(error, GLib.Error) and error.matches(Gio.io_error_quark(), Gio.IOErrorEnum.CANCELLED), outcome
print("completed", mode, flush=True)
