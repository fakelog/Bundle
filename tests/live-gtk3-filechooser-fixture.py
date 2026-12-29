#!/usr/bin/python3 -I
"""Opt-in native acceptance payload; uses the actual GTK3 FileChooserNative."""
import json
import os
from pathlib import Path
import re
import sys
import time
from urllib.parse import unquote, urlsplit

# This fixture explicitly grants a Wayland socket, never X11.
os.environ["GDK_BACKEND"] = "wayland"
import gi
gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, Gio, GLib, Gtk

fixture = json.loads(Path("/app/fixture.json").read_text())
runtime = Path(os.environ["XDG_RUNTIME_DIR"])
live = runtime / "bundle-live-doc"
control = Path(os.environ["XDG_DATA_HOME"])
assert os.environ.get("GTK_USE_PORTAL") == "1"
assert os.environ["DBUS_SESSION_BUS_ADDRESS"] == "unix:path=" + str(runtime / "bus")
assert live.is_dir() and not live.is_symlink()
assert not list(live.iterdir())
assert not (live / "by-app").exists()
for key in ("BUNDLE_DOCUMENTS", "BUNDLE_DOCUMENT_FOLDERS", "BUNDLE_WRITABLE_DOCUMENTS"):
    assert key not in os.environ
for name in ("doc", "bundle-folders", "bundle-writable-documents", "bundle-workspace"):
    assert not (runtime / name).exists()
for name in ("project", "neighbor"):
    assert not Path(fixture[name]).exists(), "original host path visible"

def emit(message):
    print(message, flush=True)

def settings_call(method, args, reply_type):
    """Use Gio's standard session-bus API, not the broker's internals."""
    bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
    return bus.call_sync("org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop",
        "org.freedesktop.portal.Settings", method, args, GLib.VariantType.new(reply_type),
        Gio.DBusCallFlags.NONE, 10_000, None)

APPEARANCE = "org.freedesktop.appearance"
KEY_TYPES = {
    "color-scheme": "u",
    "contrast": "u",
    "reduced-motion": "u",
    "accent-color": "(ddd)",
    "button-placement": "(asas)",
}

def settings_denied():
    try:
        settings_call("ReadAll", GLib.Variant("(as)", ([APPEARANCE],)), "(a{sa{sv}})")
    except GLib.Error as error:
        assert Gio.DBusError.get_remote_error(error) == "org.freedesktop.portal.Error.NotAllowed", error
    else:
        raise AssertionError("Settings read admitted without grant")
    emit("settings denied")

def settings_read():
    bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
    version = bus.call_sync("org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop",
        "org.freedesktop.DBus.Properties", "Get",
        GLib.Variant("(ss)", ("org.freedesktop.portal.Settings", "version")), GLib.VariantType.new("(v)"),
        Gio.DBusCallFlags.NONE, 10_000, None).get_child_value(0).get_variant()
    assert version.get_type_string() == "u" and version.unpack() == 2
    # Get the exact signature of each value before unboxing it; wildcard
    # reads in the private broker must contain only the allowlisted keys.
    table = settings_call("ReadAll", GLib.Variant("(as)", (["*"],)), "(a{sa{sv}})").get_child_value(0)
    namespaces = table.unpack()
    assert set(namespaces) == {APPEARANCE}, "No appearance data, or unexpected namespaces"
    entries = namespaces[APPEARANCE]
    assert entries and set(entries) <= KEY_TYPES.keys()
    for key, _ in entries.items():
        reply = settings_call("ReadOne", GLib.Variant("(ss)", (APPEARANCE, key)), "(v)")
        value = reply.get_child_value(0).get_variant()
        assert value.get_type_string() == KEY_TYPES[key], key
        decoded = value.unpack()
        if key in ("color-scheme", "contrast", "reduced-motion"):
            assert decoded in (0, 1, 2), key
        elif key == "accent-color":
            assert len(decoded) == 3 and all(0 <= x <= 1 for x in decoded)
        elif key == "button-placement":
            assert len(decoded) == 2
    key = sorted(entries)[0]
    deprecated = settings_call("Read", GLib.Variant("(ss)", (APPEARANCE, key)), "(v)")
    nested = deprecated.get_child_value(0).get_variant()
    assert nested.get_type_string() == "v" and nested.get_variant().get_type_string() == KEY_TYPES[key]
    emit("settings appearance read")

def wait_for(step):
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        if (control / step).is_file():
            return
        # Keep the actual toolkit responsive while waiting for our own
        # fixture coordinator, not an app-visible host control socket.
        while Gtk.events_pending():
            Gtk.main_iteration_do(False)
        time.sleep(.1)
    raise AssertionError("test driver did not release " + step)

def choose(window, should_accept):
    # Real toolkit API, no hand-built FileChooser.OpenFile or Request
    # signal code. Default labels allow the trusted host language/text.
    dialog = Gtk.FileChooserNative.new("Bundle GTK3 folder acceptance", window,
        Gtk.FileChooserAction.SELECT_FOLDER, None, None)
    dialog.set_modal(True)
    dialog.set_select_multiple(False)
    # Normal toolkit location hint, sandbox-only. This is never selection
    # authority; the host broker may ignore it.
    dialog.set_current_folder(os.environ["XDG_DATA_HOME"])
    try:
        response = dialog.run()
        if not should_accept:
            assert response == Gtk.ResponseType.CANCEL, response
            return None
        assert response == Gtk.ResponseType.ACCEPT, response
        selected = dialog.get_file()
        assert selected is not None and selected.is_native()
        uri = urlsplit(selected.get_uri())
        assert uri.scheme == "file" and not uri.netloc and not uri.query and not uri.fragment
        path = Path(unquote(uri.path, errors="strict"))
        assert selected.get_path() == str(path)
        return path
    finally:
        dialog.destroy()

def check_project(path):
    relative = path.relative_to(live)
    assert len(relative.parts) == 2 and relative.name == "GTK Project fixture", path
    assert re.fullmatch(r"[A-Za-z0-9_.-]{1,255}", relative.parts[0])
    assert relative.parts[0] not in (".", "..")
    assert path.is_dir() and not path.is_symlink()
    assert list(live.iterdir()) == [path.parent]
    assert list(path.parent.iterdir()) == [path]
    assert not Path(fixture["project"]).exists() and not Path(fixture["neighbor"]).exists()
    # Wrong chooser selection can never cause writes: confirm the dedicated
    # random guard and the known disposable file contents first.
    for name, content in {
        "fixture.guard": fixture["guard"] + "\n",
        "edit.txt": "original\n",
        "rename-before.txt": "rename marker\n",
        "delete-me.txt": "delete marker\n",
    }.items():
        p = path / name
        assert p.is_file() and not p.is_symlink() and p.read_text() == content, name
    for name in ("created.txt", "rename-after.txt"):
        assert not (path / name).exists() and not (path / name).is_symlink(), name
    (path / "edit.txt").write_text("edited by Gtk\n")
    with (path / "created.txt").open("x") as out:
        out.write("created by Gtk\n")
    (path / "rename-before.txt").rename(path / "rename-after.txt")
    (path / "delete-me.txt").unlink()
    emit("gtk-selected " + relative.parts[0])

def main():
    args = sys.argv[1:]
    if args == ["settings-denied"]:
        settings_denied()
        return
    if args == ["empty"]:
        emit("gtk fresh instance empty")
        return
    assert args in (["session"], ["session-settings"]), args
    if args == ["session-settings"]:
        settings_read()
    assert Gtk.init_check()[0], "GTK initialization failed"
    display = Gdk.Display.get_default()
    assert display is not None and display.__gtype__.name == "GdkWaylandDisplay"
    emit("sandbox GTK " + ".".join(map(str, (Gtk.get_major_version(), Gtk.get_minor_version(), Gtk.get_micro_version()))))
    emit("sandbox GLib " + ".".join(map(str, (GLib.MAJOR_VERSION, GLib.MINOR_VERSION, GLib.MICRO_VERSION))))
    emit("sandbox GDK Wayland")
    parent = Gtk.Window(title="Bundle GTK3 acceptance (disposable fixture)")
    parent.set_default_size(460, 120)
    parent.add(Gtk.Label(label="Use only the disposable project or press Cancel, as instructed in the terminal."))
    parent.show_all()
    try:
        choose(parent, False)
        assert not list(live.iterdir())
        emit("gtk initial cancel")
        wait_for("choose")
        path = choose(parent, True)
        check_project(path)
        if args == ["session-settings"]:
            settings_read()
        wait_for("cancel")
        choose(parent, False)
        assert list(live.iterdir()) == [path.parent]
        assert (path / "created.txt").read_text() == "created by Gtk\n"
        emit("gtk final cancel")
        wait_for("finish")
    finally:
        parent.destroy()
    emit("gtk fixture passed")

main()
