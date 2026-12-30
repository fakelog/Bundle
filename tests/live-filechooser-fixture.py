#!/usr/bin/python3 -I
"""Payload for the disposable live FileChooser VM acceptance; no GUI on its own."""
import json
import os
from pathlib import Path
import re
import sys
import time
from urllib.parse import unquote, urlsplit

import dbus
from dbus.mainloop.glib import DBusGMainLoop
from gi.repository import GLib

DESKTOP = "org.freedesktop.portal.Desktop"
DESKTOP_PATH = "/org/freedesktop/portal/desktop"
CHOOSER = "org.freedesktop.portal.FileChooser"
REQUEST = "org.freedesktop.portal.Request"
ERRORS = {
    "org.freedesktop.DBus.Error.InvalidArgs",
    "org.freedesktop.DBus.Error.UnknownMethod",
    "org.freedesktop.portal.Error.NotAllowed",
}
fixture = json.loads(Path("/app/fixture.json").read_text())
runtime = Path(os.environ["XDG_RUNTIME_DIR"])
live = runtime / "bundle-live-doc"
control = Path(os.environ["XDG_DATA_HOME"])
assert os.environ["DBUS_SESSION_BUS_ADDRESS"] == "unix:path=" + str(runtime / "bus")
for key in ("BUNDLE_DOCUMENTS", "BUNDLE_DOCUMENT_FOLDERS", "BUNDLE_WRITABLE_DOCUMENTS"):
    assert key not in os.environ
for name in ("doc", "bundle-folders", "bundle-writable-documents", "bundle-workspace"):
    assert not (runtime / name).exists(), name
assert live.is_dir() and not live.is_symlink()
for path in fixture["originals"].values():
    assert not Path(path).exists(), "original host path visible"

DBusGMainLoop(set_as_default=True)
bus = dbus.SessionBus(private=True)
chooser = bus.get_object(DESKTOP, DESKTOP_PATH, introspect=False)

def emit(message):
    print(message, flush=True)

def wait_for(step):
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        if (control / step).is_file():
            return
        time.sleep(.1)
    raise AssertionError("test driver did not release " + step)

def check_roots(roots):
    # An initially empty per-instance view; no other selected roots or app
    # views may become visible before their own confirmed selection.
    assert set(live.iterdir()) == {path.parent for path in roots}
    for path in roots:
        assert list(path.parent.iterdir()) == [path], path.parent
        assert path.is_dir() and not path.is_symlink()
    assert not (live / "by-app").exists()
    for original in fixture["originals"].values():
        assert not Path(original).exists()

def options(token, **extra):
    return dbus.Dictionary({
        "directory": dbus.Boolean(True),
        "multiple": dbus.Boolean(False),
        "handle_token": dbus.String(token),
        **extra,
    }, signature="sv")

def rejected(method, opts):
    try:
        chooser.get_dbus_method(method, CHOOSER)("", "Fixture (must not open)", opts, timeout=10)
    except dbus.DBusException as exc:
        assert exc.get_dbus_name() in ERRORS, exc.get_dbus_name()
    else:
        raise AssertionError("unsupported request was admitted: " + method)

def request(token, close=False, **extra):
    sender = str(bus.get_unique_name()).removeprefix(":").replace(".", "_")
    expected = DESKTOP_PATH + "/request/" + sender + "/" + token
    loop = GLib.MainLoop()
    received = []
    expired = [False]
    def response(code, result):
        received.append((int(code), dict(result)))
        loop.quit()
    def timeout():
        expired[0] = True
        loop.quit()
        return False
    match = bus.add_signal_receiver(response, signal_name="Response",
        dbus_interface=REQUEST, path=expected)
    timer = None
    try:
        handle = chooser.get_dbus_method("OpenFile", CHOOSER)(
            "", "Bundle live folder acceptance", options(token, **extra), timeout=10)
        assert str(handle) == expected, (handle, expected)
        if close:
            bus.get_object(DESKTOP, expected, introspect=False).get_dbus_method(
                "Close", REQUEST)(timeout=10)
        # Response can arrive before the method return; the match was
        # installed first, with the standard sender/token request path.
        timer = GLib.timeout_add_seconds(5 if close else 165, timeout)
        if not received:
            loop.run()
        if close:
            assert expired[0] and not received, "Response emitted after closing request"
            return None
        assert not expired[0] and len(received) == 1, "missing or repeated Response"
        return received[0]
    finally:
        if timer is not None and not expired[0]:
            GLib.source_remove(timer)
        match.remove()

def cancelled(token):
    code, result = request(token)
    # Code 1 is ordinary cancellation; a host/transport error is never
    # positive evidence. The host operator also confirms pressing Cancel.
    assert code == 1, (code, result)
    assert not result.get("uris")

def selected(token, label):
    # Toolkit-shaped empty arrays are harmless. A path hint naming the
    # deliberately unselected neighbor must never become an export; the
    # operator explicitly picks the random-guarded Project A/B instead.
    code, result = request(token, modal=dbus.Boolean(True),
        filters=dbus.Array([], signature="(sa(us))"),
        current_folder=dbus.ByteArray(os.fsencode(fixture["originals"]["neighbor"]) + b"\0"))
    assert code == 0 and len(result.get("uris", [])) == 1, (code, result)
    uri = urlsplit(str(result["uris"][0]))
    assert uri.scheme == "file" and not uri.netloc and not uri.query and not uri.fragment
    path = Path(unquote(uri.path, errors="strict"))
    relative = path.relative_to(live)
    assert len(relative.parts) == 2 and relative.name == "Project " + label, path
    assert re.fullmatch(r"[A-Za-z0-9._-]{1,255}", relative.parts[0])
    assert relative.parts[0] not in (".", "..")
    assert path.is_dir() and not path.is_symlink()
    # Do not write into an arbitrary folder, even if an operator mistakenly
    # selects one. Check all unique fixtures and contents before first write.
    expected = {
        "fixture.guard": fixture["guard"] + ":" + label + "\n",
        "edit.txt": "original\n",
        "rename-before.txt": "rename marker\n",
        "delete-me.txt": "delete marker\n",
        "nested/existing.txt": "nested marker\n",
        "replace-target.txt": "replace marker\n",
    }
    assert (path / "nested").is_dir() and not (path / "nested").is_symlink()
    for name, value in expected.items():
        p = path / name
        assert p.is_file() and not p.is_symlink() and p.read_text() == value, name
    for name in ("created.txt", "rename-after.txt", "nested/generated.txt", "new-directory", "replace-temp.txt"):
        assert not (path / name).exists() and not (path / name).is_symlink(), name
    (path / "edit.txt").write_text("edited\n")
    (path / "created.txt").write_text("created\n")
    (path / "rename-before.txt").rename(path / "rename-after.txt")
    (path / "delete-me.txt").unlink()
    with (path / "nested/generated.txt").open("x") as out:
        out.write("nested creation\n")
    (path / "new-directory").mkdir()
    with (path / "new-directory/generated.txt").open("x") as out:
        out.write("directory creation\n")
    with (path / "replace-temp.txt").open("x") as out:
        out.write("atomic replacement\n")
    (path / "replace-temp.txt").replace(path / "replace-target.txt")
    emit("selected-" + label + " " + relative.parts[0])
    return path

check_roots([])
if sys.argv[1:] == ["empty"]:
    emit("fresh instance empty")
    sys.exit(0)
assert sys.argv[1:] == ["session"], sys.argv
# Known unsupported operations and options, not a generic host D-Bus exercise.
rejected("SaveFile", options("unsupported_save"))
rejected("SaveFiles", options("unsupported_saves"))
rejected("OpenFile", options("unsupported_file", directory=dbus.Boolean(False)))
rejected("OpenFile", options("unsupported_many", multiple=dbus.Boolean(True)))
rejected("OpenFile", options("malformed_hint",
    current_folder=dbus.ByteArray(os.fsencode(fixture["originals"]["A"]))))
check_roots([])
emit("unsupported calls rejected")
cancelled("initial_cancel")
check_roots([])
emit("initial cancel")
wait_for("select-A")
a = selected("pick_A", "A")
check_roots([a])
wait_for("select-B")
b = selected("pick_B", "B")
check_roots([a, b])
assert (a / "created.txt").read_text() == "created\n"
wait_for("cancel-again")
cancelled("final_cancel")
check_roots([a, b])
emit("final cancel")
wait_for("close-request")
request("closed_request", close=True)
check_roots([a, b])
emit("request close")
wait_for("finish")
emit("live fixture passed")
