#!/usr/bin/python3 -I
"""Synthetic GTK3 client; the host observes a kernel-owned lock to witness sandbox exit."""
import fcntl
import json
import os
from pathlib import Path
import re
import sys
import time

os.environ["GDK_BACKEND"] = "wayland"
import gi
gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gtk, Gdk

role, = sys.argv[1:]
assert role in ("victim", "peer", "fresh")
runtime = Path(os.environ["XDG_RUNTIME_DIR"])
roots = {False: runtime/"bundle-live-read", True: runtime/"bundle-live-write"}
control = Path(os.environ["XDG_DATA_HOME"])
config = json.loads(Path("/app/fixture.json").read_bytes())
assert os.environ.get("GTK_USE_PORTAL") == "1"
assert os.environ["DBUS_SESSION_BUS_ADDRESS"] == "unix:path=" + str(runtime/"bus")
assert all(r.is_dir() and not r.is_symlink() and not list(r.iterdir()) for r in roots.values())
assert not (runtime/"doc").exists() and not (runtime/"bundle-workspace").exists()
assert not Path(config["source"]).exists()
if role == "fresh":
    print("fresh-empty", flush=True)
    sys.exit(0)


def wait_for(phase):
    end = time.monotonic() + 450
    while time.monotonic() < end:
        if (control/(role+"-"+phase)).is_file():
            return
        while Gtk.events_pending():
            Gtk.main_iteration_do(False)
        time.sleep(.1)
    raise RuntimeError("timed out: " + phase)


def choose(parent, write):
    name = "edit.txt" if write else "shared.txt"
    action = Gtk.FileChooserAction.SAVE if write else Gtk.FileChooserAction.OPEN
    dialog = Gtk.FileChooserNative.new("Recovery fixture " + role, parent, action, None, None)
    dialog.set_modal(True)
    if write:
        dialog.set_current_name(name)
    try:
        assert dialog.run() == Gtk.ResponseType.ACCEPT
        [selected] = dialog.get_files()
        assert selected.is_native()
        path = Path(selected.get_path())
        assert path.parent.parent == roots[write] and path.name == name
        assert re.fullmatch(r"[A-Za-z0-9_.-]{1,255}", path.parent.name)
        assert path.parent.name not in (".", "..") and not path.is_symlink()
        print("selected", name, path.parent.name, flush=True)
        wait_for("verify-"+name)
        assert path.read_bytes() == (config["guard"]+":"+name+"\n").encode()
        assert not (path.parent/"neighbor.txt").exists()
        return path
    finally:
        dialog.destroy()


assert Gtk.init_check()[0] and Gdk.Display.get_default().__gtype__.name == "GdkWaylandDisplay"
# This exact, synthetic file holds a one-byte POSIX write lock only while
# this child lives. The host may poll the kernel owner's pidfd; it NEVER
# sends the sandbox process a signal, so supervisor death and child exit
# are genuinely independent observations.
probe = os.open(control/(role+"-sandbox"), os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
fcntl.lockf(probe, fcntl.LOCK_EX | fcntl.LOCK_NB, 1, 0)
window = Gtk.Window(title="Bundle crash recovery fixture: " + role)
window.add(Gtk.Label(label="Only select the printed synthetic files."))
window.show_all()
shared = choose(window, False)
if role == "victim":
    choose(window, True)
print("ready", flush=True)
wait_for("peer-check" if role == "peer" else "unexpected-after-crash")
assert role == "peer", "victim fixture unexpectedly released"
assert shared.read_bytes() == (config["guard"]+":shared.txt\n").encode()
print("peer-still-reads", flush=True)
wait_for("exit")
window.destroy()
print("peer-orderly-exit", flush=True)
