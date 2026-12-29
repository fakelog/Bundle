#!/usr/bin/python3 -I
"""Actual GTK3 sandbox client for the selective live-file VM scenario."""
import errno
import json
import os
from pathlib import Path
import re
import sys
import time
from urllib.parse import unquote, urlsplit

os.environ["GDK_BACKEND"] = "wayland"
import gi
gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, GLib, Gtk

fixture = json.loads(Path("/app/fixture.json").read_text())
runtime = Path(os.environ["XDG_RUNTIME_DIR"])
read_root = runtime / "bundle-live-read"
write_root = runtime / "bundle-live-write"
control = Path(os.environ["XDG_DATA_HOME"])
assert len(sys.argv) == 2 and sys.argv[1] in ("a", "b", "fresh")
role = sys.argv[1]
assert os.environ.get("GTK_USE_PORTAL") == "1"
assert os.environ["DBUS_SESSION_BUS_ADDRESS"] == "unix:path=" + str(runtime / "bus")
for root in (read_root, write_root):
    assert root.is_dir() and not root.is_symlink() and not list(root.iterdir())
for other in ("doc", "bundle-live-doc", "bundle-folders", "bundle-writable-documents", "bundle-workspace"):
    assert not (runtime / other).exists()
assert not Path(fixture["inputs"]).exists() and not Path(fixture["neighbor"]).exists()


def emit(message):
    print(message, flush=True)


def wait_for(step):
    deadline = time.monotonic() + 600
    while time.monotonic() < deadline:
        if (control / (role + "-" + step)).is_file():
            return
        while Gtk.events_pending():
            Gtk.main_iteration_do(False)
        time.sleep(.1)
    raise AssertionError("fixture timeout: " + step)


def chooser(parent, step, names, save=False):
    dialog = Gtk.FileChooserNative.new("Bundle selective revoke fixture", parent,
        Gtk.FileChooserAction.SAVE if save else Gtk.FileChooserAction.OPEN,
        None, None)
    dialog.set_modal(True)
    dialog.set_select_multiple(not save and len(names) > 1)
    if save:
        assert len(names) == 1
        dialog.set_current_name(names[0])
    try:
        assert dialog.run() == Gtk.ResponseType.ACCEPT
        root = write_root if save else read_root
        paths = {}
        for selected in dialog.get_files():
            assert selected.is_native()
            uri = urlsplit(selected.get_uri())
            assert uri.scheme == "file" and not uri.netloc and not uri.query and not uri.fragment
            path = Path(unquote(uri.path, errors="strict"))
            assert selected.get_path() == str(path)
            relative = path.relative_to(root)
            assert len(relative.parts) == 2 and relative.parts[0] not in (".", ".."), relative
            assert re.fullmatch(r"[A-Za-z0-9_.-]{1,255}", relative.parts[0])
            assert path.name in names and path.name not in paths and path.parent not in [p.parent for p in paths.values()]
            paths[path.name] = path
        assert set(paths) == set(names), "wrong synthetic selection"
        for name, path in paths.items():
            emit(f"selected {step} {name} {path.parent.name}")
        emit("selected-complete " + step)
        # Do not touch any returned authority until the host validates Info
        # and rights against precisely the artificial fixture source.
        wait_for("verify-" + step)
        return paths
    finally:
        dialog.destroy()


def opened(path, writable=False):
    assert not path.is_symlink() and not path.parent.is_symlink()
    assert not (path.parent / "neighbor.txt").exists()
    flags = os.O_NOFOLLOW | (os.O_RDWR if writable else os.O_RDONLY)
    fd = os.open(path, flags)
    try:
        assert os.pread(fd, 4096, 0) == (fixture["guard"] + ":" + path.name + "\n").encode()
        return fd
    except Exception:
        os.close(fd)
        raise


def available(path, writable=False):
    fd = opened(path, writable)
    os.close(fd)


def denied(path, writable=False):
    for mode in ([os.O_RDONLY, os.O_RDWR] if writable else [os.O_RDONLY]):
        try:
            fd = os.open(path, os.O_NOFOLLOW | mode)
        except OSError as error:
            assert error.errno in (errno.ENOENT, errno.EACCES, errno.EPERM, errno.ESTALE), error
        else:
            os.close(fd)  # never truncate or modify a test target
            raise AssertionError("a fresh open still succeeded after selective revoke")
    emit("fresh-open-denied " + path.name)


def observe_open_fd(fd, name):
    # XDG rights withdrawal cannot guarantee immediate closure of a previously
    # open file description. Capture exactly what this FUSE implementation does,
    # without asserting that either result is required for success.
    try:
        content = os.pread(fd, 4096, 0)
    except OSError as error:
        emit(f"held-fd {name} unavailable errno={error.errno}")
    else:
        expected = (fixture["guard"] + ":" + name + "\n").encode()
        if content == expected:
            emit(f"held-fd {name} still-readable")
        else:
            emit(f"held-fd {name} different-read-result")


def main():
    if role == "fresh":
        emit("fresh instance empty")
        return
    assert Gtk.init_check()[0], "GTK initialization failed"
    display = Gdk.Display.get_default()
    assert display is not None and display.__gtype__.name == "GdkWaylandDisplay"
    emit("sandbox GTK " + ".".join(map(str, (Gtk.get_major_version(), Gtk.get_minor_version(), Gtk.get_micro_version()))))
    emit("sandbox GLib " + ".".join(map(str, (GLib.MAJOR_VERSION, GLib.MINOR_VERSION, GLib.MICRO_VERSION))))
    parent = Gtk.Window(title="Bundle selective revoke test (" + role + ")")
    parent.add(Gtk.Label(label="Use ONLY the printed synthetic fixture files."))
    parent.set_default_size(420, 120)
    parent.show_all()
    held = []
    try:
        if role == "a":
            reads = chooser(parent, "read", ("shared.txt", "peer-read.txt"))
            a = reads["shared.txt"]
            b = reads["peer-read.txt"]
            wa = chooser(parent, "write-one", ("write-one.txt",), save=True)["write-one.txt"]
            wb = chooser(parent, "write-two", ("write-two.txt",), save=True)["write-two.txt"]
            ra = opened(a)
            held.append(ra)
            rw = opened(wa, writable=True)
            held.append(rw)
            available(b)
            available(wb, writable=True)
            emit("holding before revoke")
            wait_for("check-stale")
            # Invalid old/cross-instance review-token attempts must not change
            # actual file capability, even if the CLI returned an error.
            available(a)
            available(b)
            available(wa, writable=True)
            available(wb, writable=True)
            emit("unchanged after stale")
            wait_for("check-read-revoke")
            denied(a)
            available(b)
            available(wa, writable=True)
            available(wb, writable=True)
            observe_open_fd(ra, a.name)
            emit("alive after read revoke")
            wait_for("check-write-revoke")
            denied(wa, writable=True)
            available(b)
            available(wb, writable=True)
            observe_open_fd(rw, wa.name)
            emit("alive after write revoke")
        else:
            independent = chooser(parent, "read", ("shared.txt",))["shared.txt"]
            available(independent)
            emit("independent grant ready")
            wait_for("check-read-revoke")
            available(independent)
            emit("independent still usable")
            wait_for("check-write-revoke")
            available(independent)
            emit("independent after write revoke")
        # Remain alive through both selective revokes; only the final
        # whole-build stop is expected to terminate either supervisor.
        emit("holding until final stop")
        wait_for("unexpected-continuation")
        raise AssertionError("whole-build stop did not terminate this fixture")
    finally:
        for fd in held:
            os.close(fd)
        parent.destroy()


if __name__ == "__main__":
    main()
