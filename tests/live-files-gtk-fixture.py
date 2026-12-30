#!/usr/bin/python3 -I
"""GTK3 FileChooserNative acceptance for files-v1, not a custom chooser."""
import json
import os
from pathlib import Path
import re
import subprocess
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
assert os.environ.get("GTK_USE_PORTAL") == "1"
assert os.environ["DBUS_SESSION_BUS_ADDRESS"] == "unix:path=" + str(runtime / "bus")
for root in (read_root, write_root):
    assert root.is_dir() and not root.is_symlink()
    assert not list(root.iterdir()), "unexpected old authority"
for root in ("doc", "bundle-live-doc", "bundle-folders", "bundle-writable-documents", "bundle-workspace"):
    assert not (runtime / root).exists()
assert not Path(fixture["inputs"]).exists() and not Path(fixture["neighbor"]).exists()

def emit(message):
    print(message, flush=True)

def wait_for(step):
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        if (control / step).is_file():
            return
        while Gtk.events_pending():
            Gtk.main_iteration_do(False)
        time.sleep(.1)
    raise AssertionError("test driver did not release " + step)

def choose(window, save=False, multiple=False, name=None, cancel=False):
    dialog = Gtk.FileChooserNative.new("Bundle native files test", window,
        Gtk.FileChooserAction.SAVE if save else Gtk.FileChooserAction.OPEN,
        None, None)
    dialog.set_modal(True)
    dialog.set_select_multiple(multiple)
    # A real nonempty GTK filter exercises the standard message encoding
    # and the host chooser's bounded filter forwarding.
    text_files = Gtk.FileFilter()
    text_files.set_name("Text files")
    text_files.add_pattern("*.txt")
    dialog.add_filter(text_files)
    dialog.set_filter(text_files)
    # Only a sandbox-local path hint, never a suggestion of host authority.
    dialog.set_current_folder(os.environ["XDG_DATA_HOME"])
    if name is not None:
        dialog.set_current_name(name)
    try:
        response = dialog.run()
        if cancel:
            assert response == Gtk.ResponseType.CANCEL, response
            return []
        assert response == Gtk.ResponseType.ACCEPT, response
        paths = []
        root = write_root if save else read_root
        for selected in dialog.get_files():
            assert selected.is_native()
            uri = urlsplit(selected.get_uri())
            assert uri.scheme == "file" and not uri.netloc and not uri.query and not uri.fragment
            path = Path(unquote(uri.path, errors="strict"))
            assert selected.get_path() == str(path)
            relative = path.relative_to(root)
            assert len(relative.parts) == 2 and relative.parts[0] not in (".", ".."), relative
            assert re.fullmatch(r"[A-Za-z0-9_.-]{1,255}", relative.parts[0])
            paths.append(path)
        assert len(paths) == len(set(paths))
        return paths
    finally:
        dialog.destroy()

def exact(paths, names, step):
    assert sorted(p.name for p in paths) == sorted(names), "wrong synthetic selection"
    # Driver checks genuine host portal Info and rights BEFORE authorizing
    # fixture access. A wrong directory with a matching basename cannot cause
    # an accidental edit or creation.
    for p in paths:
        emit(f"selected {step} {p.name} {p.parent.name}")
    emit("selected-complete " + step)
    wait_for("verify-" + step)
    for p in paths:
        assert not p.is_symlink() and not p.parent.is_symlink()
        assert not (p.parent / "neighbor.txt").exists()

def read_check(path):
    assert path.is_file()
    assert path.read_text() == fixture["guard"] + ":" + path.name + "\n"
    try:
        fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW)
    except PermissionError:
        return
    except OSError as error:
        # FUSE read-only bind can report EROFS instead of EACCES.
        import errno
        assert error.errno == errno.EROFS, error
        return
    else:
        os.close(fd)  # no truncation and no mutation on failure of test
        raise AssertionError("read-only document admitted writing")

def atomic_phase(path, phase):
    helper = "/app/qt-atomic-save"
    proc = subprocess.Popen([helper, phase, str(path), fixture["guard"]],
                            text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        assert proc.stdout.readline() == "STAGED\n", "QSaveFile staging failed"
        emit("atomic staged " + phase)
        wait_for("finish-atomic-" + phase)
        output, _ = proc.communicate("finish\n", timeout=30)
        assert proc.returncode == 0 and output == "VERIFIED " + phase + "\n", (proc.returncode, output)
        assert set(path.parent.iterdir()) == {path}, "unremoved temporary entry or extra access"
        emit("atomic verified " + phase)
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait()

def main():
    assert sys.argv[1:] in (["fresh"], ["session"])
    if sys.argv[1] == "fresh":
        emit("fresh instance empty")
        return
    assert Gtk.init_check()[0], "GTK initialization failed"
    display = Gdk.Display.get_default()
    assert display is not None and display.__gtype__.name == "GdkWaylandDisplay"
    emit("sandbox GTK " + ".".join(map(str, (Gtk.get_major_version(), Gtk.get_minor_version(), Gtk.get_micro_version()))))
    emit("sandbox GLib " + ".".join(map(str, (GLib.MAJOR_VERSION, GLib.MINOR_VERSION, GLib.MICRO_VERSION))))
    parent = Gtk.Window(title="Bundle files-v1 acceptance (disposable fixture)")
    parent.set_default_size(420, 120)
    parent.add(Gtk.Label(label="Use only the synthetic files or Cancel, as instructed."))
    parent.show_all()
    try:
        choose(parent, cancel=True)
        assert not list(read_root.iterdir()) and not list(write_root.iterdir())
        emit("initial cancel")
        wait_for("read-single")
        paths = choose(parent)
        exact(paths, ["single.txt"], "single")
        read_check(paths[0])
        assert list(read_root.iterdir()) == [paths[0].parent]
        assert not list(write_root.iterdir())
        emit("checked single")
        wait_for("read-multi")
        multi = choose(parent, multiple=True)
        exact(multi, ["multi-a.txt", "multi-b.txt"], "multi")
        for p in multi:
            read_check(p)
        assert set(read_root.iterdir()) == {paths[0].parent, *(p.parent for p in multi)}
        assert not list(write_root.iterdir())
        emit("checked multi")
        wait_for("save-existing")
        existing = choose(parent, save=True, name="existing.txt")
        exact(existing, ["existing.txt"], "existing")
        p = existing[0]
        assert p.is_file() and p.read_text() == fixture["guard"] + ":existing.txt\n"
        # Verified exact disposable original; edit without replacing anything
        # in the real parent folder outside the portal.
        if fixture["atomic"]:
            emit(subprocess.check_output(["/app/qt-atomic-save", "--version"], text=True).rstrip())
            atomic_phase(p, "cancel")
            wait_for("start-atomic-commit")
            atomic_phase(p, "commit")
            # A distinct toolkit independently reopens the very same grant.
            assert p.read_bytes() == (fixture["guard"] + ":edited\n").encode()
        else:
            p.write_text(fixture["guard"] + ":edited\n")
        assert list(write_root.iterdir()) == [p.parent]
        assert all("existing.txt" not in [q.name for q in d.iterdir()] for d in read_root.iterdir())
        emit("checked existing")
        wait_for("save-new")
        new = choose(parent, save=True, name="reserved.txt")
        exact(new, ["reserved.txt"], "new")
        pnew = new[0]
        assert not pnew.exists(), "SaveFile reserved name already created"
        with pnew.open("x") as output:
            output.write(fixture["guard"] + ":new\n")
        assert set(write_root.iterdir()) == {p.parent, pnew.parent}
        emit("checked new")
        wait_for("save-cancel")
        choose(parent, save=True, name="cancelled.txt", cancel=True)
        assert set(write_root.iterdir()) == {p.parent, pnew.parent}
        emit("final cancel")
        # Keep one already-open read FD and the app alive during verified
        # whole-build stop. Only app exit + exact portal cleanup are
        # asserted by the driver, not instantaneous FD revocation.
        with paths[0].open("r") as selected_fd:
            assert selected_fd.read() == fixture["guard"] + ":single.txt\n"
            emit("holding until stop")
            wait_for("unexpected-continuation")
        raise AssertionError("stop did not terminate the original instance")
    finally:
        parent.destroy()

main()
