#!/usr/bin/python3 -I
"""Synthetic SaveFiles client. Speaks the application-facing ABI directly."""
import errno
import json
import os
from pathlib import Path
import re
import sys
import time
from urllib.parse import unquote, urlsplit
from xml.etree import ElementTree

DESKTOP = "org.freedesktop.portal.Desktop"
OBJECT = "/org/freedesktop/portal/desktop"
CHOOSER = "org.freedesktop.portal.FileChooser"
REQUEST = "org.freedesktop.portal.Request"
# Intentionally not lexical order; observe exact order before writing anything.
NAMES = ("z-report.txt", "a-totals.csv")


def paths_for(uris, root):
    assert len(uris) == len(NAMES)
    paths = []
    for raw, expected in zip(uris, NAMES):
        uri = urlsplit(str(raw))
        assert uri.scheme == "file" and not (uri.netloc or uri.query or uri.fragment)
        decoded = unquote(uri.path, errors="strict")
        path = Path(decoded)
        assert str(path) == decoded and raw.startswith("file:///")
        assert path.parent.parent == root and path.name == expected
        assert re.fullmatch(r"[a-zA-Z0-9_.-]{1,255}", path.parent.name)
        assert path.parent.name not in (".", "..")
        paths.append(path)
    assert len({path.parent for path in paths}) == len(paths), "one document ID per target"
    return paths


def emit(message):
    print(message, flush=True)


def main():
    import dbus
    from dbus.mainloop.glib import DBusGMainLoop
    from gi.repository import GLib

    fixture = json.loads(Path("/app/fixture.json").read_text())
    runtime = Path(os.environ["XDG_RUNTIME_DIR"])
    root = runtime / "bundle-live-write"
    control = Path(os.environ["XDG_DATA_HOME"])
    assert os.environ["DBUS_SESSION_BUS_ADDRESS"] == "unix:path=" + str(runtime / "bus")
    assert root.is_dir() and not root.is_symlink() and not list(root.iterdir())
    for sibling in ("doc", "bundle-live-doc", "bundle-live-read", "bundle-folders",
                    "bundle-writable-documents", "bundle-workspace"):
        assert not (runtime / sibling).exists(), sibling
    assert not Path(fixture["source"]).exists()
    if sys.argv[1:] == ["fresh"]:
        emit("fresh instance empty")
        return
    assert sys.argv[1:] == ["session"]
    DBusGMainLoop(set_as_default=True)
    bus = dbus.SessionBus(private=True)
    owner = bus.get_name_owner(DESKTOP)
    obj = bus.get_object(DESKTOP, OBJECT, introspect=False)
    xml = obj.get_dbus_method("Introspect", "org.freedesktop.DBus.Introspectable")(timeout=10)
    node = ElementTree.fromstring(xml)
    [decl] = node.findall(f"./interface[@name='{CHOOSER}']/method[@name='SaveFiles']")
    assert [(a.get("type"), a.get("direction")) for a in decl.findall("arg")] == [
        ("s", "in"), ("s", "in"), ("a{sv}", "in"), ("o", "out")]
    method = obj.get_dbus_method("SaveFiles", CHOOSER)
    version = obj.get_dbus_method("Get", "org.freedesktop.DBus.Properties")(
        CHOOSER, "version", timeout=10)
    assert isinstance(version, dbus.UInt32) and int(version) == 3

    def wait_for(step):
        deadline = time.monotonic() + 390
        while time.monotonic() < deadline:
            if (control / step).is_file():
                return
            time.sleep(.1)
        raise AssertionError("host did not release " + step)

    def options(token, names):
        return dbus.Dictionary({
            "handle_token": dbus.String(token),
            "files": dbus.Array([dbus.ByteArray(n.encode() + b"\0") for n in names],
                                signature="ay"),
        }, signature="sv")

    def request(token, names, want):
        assert bus.get_name_owner(DESKTOP) == owner
        sender = str(bus.get_unique_name()).removeprefix(":").replace(".", "_")
        expected = f"{OBJECT}/request/{sender}/{token}"
        received = []
        loop = GLib.MainLoop()

        def response(code, result):
            received.append((code, result))
            loop.quit()

        expired = []

        def timeout():
            expired.append(True)
            loop.quit()
            return False

        match = bus.add_signal_receiver(response, signal_name="Response", dbus_interface=REQUEST,
                                        bus_name=owner, path=expected)
        timer = None
        try:
            handle = method("", "Untrusted fixture title", options(token, names), timeout=10)
            assert isinstance(handle, dbus.ObjectPath) and str(handle) == expected
            timer = GLib.timeout_add_seconds(365, timeout)
            if not received:
                loop.run()
            assert not expired and len(received) == 1, "missing or repeated Response"
            code, result = received[0]
            assert isinstance(code, dbus.UInt32) and int(code) == want, (code, result)
            assert isinstance(result, dbus.Dictionary) and str(result.signature) == "sv"
            assert bus.get_name_owner(DESKTOP) == owner
            if want == 0:
                assert set(result) == {"uris"}
                uris = result["uris"]
                assert isinstance(uris, dbus.Array) and str(uris.signature) == "s"
                return paths_for(uris, root)
            assert not result, (code, result)
            return []
        finally:
            if timer is not None and not expired:
                GLib.source_remove(timer)
            match.remove()

    def check_view(paths):
        assert set(root.iterdir()) == {p.parent for p in paths}, "unexpected writable records"
        for path in paths:
            assert path.parent.is_dir() and not path.parent.is_symlink() and not path.is_symlink()
            assert not (path.parent / "occupied.txt").exists()
        assert not Path(fixture["source"]).exists()

    # No prompt should be issued for an invalid request. UnknownMethod or a
    # dead/unavailable backend must never masquerade as positive ABI coverage.
    try:
        method("", "", options("dup", ("duplicate.txt", "duplicate.txt")), timeout=10)
    except dbus.DBusException as exc:
        assert exc.get_dbus_name() == "org.freedesktop.DBus.Error.InvalidArgs", exc
    else:
        raise AssertionError("duplicate names admitted")
    check_view([])
    paths = request("batch_ok", NAMES, 0)
    check_view(paths)
    for i, path in enumerate(paths):
        assert not path.exists()
        emit(f"reserved {i} {path.name} {path.parent.name}")
    emit("ordered reservations ready")
    # Only the host's independent Documents.Info/List review and a positive
    # operator observation may release this marker. Never write to a mistaken
    # real selection even if its proposed basenames happen to match.
    wait_for("write-fixtures")
    for i, path in enumerate(paths):
        with path.open("x") as out:
            out.write(fixture["guard"] + ":" + str(i) + ":" + path.name + "\n")
    emit("wrote exact fixtures")
    for phase, names, code in (
        ("picker_cancel", ("picker-cancel.txt",), 1),
        ("consent_cancel", ("consent-cancel.txt",), 1),
        ("collision", ("never-created.txt", "occupied.txt"), 2),
    ):
        wait_for(phase)
        request(phase, names, code)
        check_view(paths)
        emit("unchanged " + phase)
    wait_for("after-revoke")
    try:
        with paths[0].open("rb"):
            raise AssertionError("revoked entry still opens")
    except OSError as exc:
        assert exc.errno in (errno.EACCES, errno.EPERM, errno.ENOENT, errno.ESTALE), exc
    check_view(paths[1:])
    assert paths[1].read_text() == fixture["guard"] + ":1:" + NAMES[1] + "\n"
    emit("other batch entry still usable")
    wait_for("exit")
    emit("orderly exit")


if __name__ == "__main__":
    main()
