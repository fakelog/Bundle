#!/usr/bin/python3 -I
"""Disposable-VM test only. SIGKILL only our verified direct victim child, by pidfd."""
import contextlib
import fcntl
import json
import os
from pathlib import Path
import re
import select
import signal
import stat
import struct
import subprocess
import sys
import time

RO, RW = "documents", "documents-write"
RIGHTS = {RO: ["read"], RW: ["read", "write"]}
FLOCK = struct.Struct("@hhqqi4x")  # Linux x86-64 struct flock, checked at preflight.


def kernel_owner(fd, start):
    raw = fcntl.fcntl(fd, fcntl.F_GETLK, FLOCK.pack(fcntl.F_WRLCK, os.SEEK_SET, start, 0, 0))
    typ, where, offset, length, pid = FLOCK.unpack(raw)
    assert typ == fcntl.F_WRLCK and where == os.SEEK_SET and offset >= start and length == 1 and pid > 1
    return pid


def pin_file(stack, path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    stack.callback(os.close, fd)
    st = os.fstat(fd)
    assert stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.getuid() and not st.st_mode & 0o077
    return fd


def pin_pid(stack, pid):
    fd = os.pidfd_open(pid)
    stack.callback(os.close, fd)
    return fd


def exited(pidfd, timeout=0):
    # A readable process descriptor means this exact process exited, not that
    # a PID vanished briefly or its parent launcher closed a log.
    return bool(select.select([pidfd], [], [], timeout)[0])


class Instance:
    def __init__(self, stack, ctx, role):
        self.ctx = ctx
        self.role = role
        self.log = ctx.work/(role+".log")
        destination = stack.enter_context(self.log.open("x"))
        self.p = subprocess.Popen([ctx.entry, role], stdin=subprocess.DEVNULL,
                                  stdout=destination, stderr=subprocess.STDOUT)
        ctx.children.append(self)
        self.pin = pin_pid(stack, self.p.pid)

    def identity(self):
        assert self.p.poll() is None and not exited(self.pin)
        base = Path("/proc")/str(self.p.pid)
        assert os.path.samefile(base/"exe", self.ctx.cli)
        args = (base/"cmdline").read_bytes().split(b"\0")
        expected = [self.ctx.cli, "--internal-managed-v1", os.environ["XDG_DATA_HOME"], self.ctx.app, self.role]
        assert args == [os.fsencode(a) for a in expected] + [b""], "unexpected managed supervisor"
        assert not exited(self.pin)

    def marker(self, phase):
        (self.ctx.control/(self.role+"-"+phase)).touch(exist_ok=False)

    def line(self, pattern):
        until = time.monotonic() + 380
        while time.monotonic() < until:
            rows = [re.fullmatch(pattern, l) for l in self.log.read_text(errors="replace").splitlines()]
            hits = [m for m in rows if m]
            if hits:
                assert len(hits) == 1
                return hits[0]
            if self.p.poll() is not None:
                break
            time.sleep(.1)
        raise RuntimeError(f"missing {self.role} checkpoint {pattern}; see disposable fixture log")

    def choose(self, scope, filename):
        target = self.ctx.folder/filename
        print(f"{self.role}: select ONLY {target} for {scope}.", flush=True)
        m = self.line(r"selected " + re.escape(filename) + r" ([A-Za-z0-9_.-]{1,255})")
        doc, = m.groups()
        assert doc not in (".", "..")
        grant = self.ctx.grant(doc, filename, scope)
        assert input("Type SELECTED if the real host chooser disclosed the stated access and you selected only that target: ") == "SELECTED"
        self.marker("verify-"+filename)
        return grant


class Context:
    def __init__(self, cli, entry, app, digest, work):
        import dbus
        self.cli, self.entry, self.app, self.digest, self.work = cli, entry, app, digest, work
        self.children = []
        self.package, self.folder = work/"fixture.bundle", work/"Files"
        self.profile = Path(os.environ["XDG_STATE_HOME"])/"bundle"/digest
        self.control = self.profile/"data"
        self.guard = json.loads((work/"AppDir/fixture.json").read_bytes())["guard"]
        self.name = "org.freedesktop.portal.Documents"
        self.bus = dbus.bus.BusConnection("unix:path="+os.environ["XDG_RUNTIME_DIR"]+"/bus")
        self.owner = self.bus.get_name_owner(self.name)
        self.docs = dbus.Interface(self.bus.get_object(self.owner, "/org/freedesktop/portal/documents", introspect=False), self.name)

    def stop_remaining(self):
        # One cooperative stop of only this random synthetic signed build
        # on failure/interruption, not another crash or a guessed PID. Keep
        # unresolved evidence even if the stop succeeds; never auto-clean
        # any recovery receipt. All successful runs already reaped both.
        alive = [c for c in self.children if c.p.poll() is None]
        if not alive:
            return
        try:
            run = subprocess.run([self.cli, "stop", "--sha256", self.digest, self.package],
                                 capture_output=True, timeout=60, check=True)
            report = json.loads(run.stdout)
            assert report["complete"] and report["observed_exit"] >= 1
            for child in alive:
                child.p.wait(timeout=10)
            print("Stopped remaining synthetic launch(es); no orphan cleanup inferred.", file=sys.stderr)
        except (OSError, ValueError, KeyError, AssertionError, subprocess.SubprocessError):
            print("Stop not confirmed. Retain evidence and discard disposable guest; do not claim withdrawal.", file=sys.stderr)

    def epoch(self):
        assert self.bus.get_name_owner(self.name) == self.owner, "Documents owner changed"

    def grant(self, doc, filename, scope, expected=None):
        self.epoch()
        path, all_rights = self.docs.Info(doc, timeout=10)
        assert bytes(path) == os.fsencode(self.folder/filename) + b"\0" and len(all_rights) == 1
        [(recipient, rights)] = all_rights.items()
        assert re.fullmatch(r"io\.github\.fakelog\.Bundle\." + ("h2" if scope == RO else "w2") + r"[0-9a-f]{64}", recipient)
        assert sorted(rights) == RIGHTS[scope] and (expected is None or expected == recipient)
        assert set(self.docs.List(recipient, timeout=10)) == {doc}
        self.epoch()
        return (doc, filename, scope, str(recipient))

    def removed(self, item):
        doc, filename, _, recipient = item
        self.epoch()
        path, all_rights = self.docs.Info(doc, timeout=10)
        assert bytes(path) == os.fsencode(self.folder/filename)+b"\0" and recipient not in all_rights
        assert not self.docs.List(recipient, timeout=10)
        self.epoch()

    def command(self, op, params=(), *, denied=False, state=None):
        cmd = [self.cli, "documents", "live", op, "--sha256", self.digest]
        if state is not None:
            cmd.extend(["--if-record-state", state])
        result = subprocess.run([*cmd, self.package, *params, "--json"], capture_output=True, timeout=100)
        if denied:
            assert result.returncode != 0, f"{op} unexpectedly succeeded"
            return None
        if result.returncode:
            raise RuntimeError(f"{op} failed: " + result.stderr.decode(errors="replace")[:800])
        r = json.loads(result.stdout)
        assert r["schema"] == 1 and r["sha256"] == self.digest
        return r

    def records(self, scopes, busy):
        r = self.command("recovery-list")
        assert r["busy"] == busy and r["unverified"] == 0
        rows = r["inactive"]
        assert len(rows) == len(scopes) and sorted(x["scope"] for x in rows) == sorted(scopes)
        assert all(x["unresolved_export"] is False for x in rows), "post-ACK crash expected, not an in-flight export"
        assert len({x["record"] for x in rows}) == len(rows)
        assert all(re.fullmatch(r"[0-9a-f]{32}", x["record"]) for x in rows)
        return {x["scope"]: x["record"] for x in rows}

    def contents(self):
        assert {p.name for p in self.folder.iterdir()} == {"shared.txt", "edit.txt", "neighbor.txt"}
        for p in self.folder.iterdir():
            assert not p.is_symlink() and p.read_bytes() == (self.guard+":"+p.name+"\n").encode()

    def fresh(self):
        r = subprocess.run([self.entry, "fresh"], capture_output=True, timeout=60)
        assert r.returncode == 0 and b"fresh-empty" in r.stdout.splitlines()

    def inspect(self, handle, item):
        doc, name, scope, _ = item
        r = self.command("recovery-inspect", [handle])
        assert (r["scope"], r["record"]) == (scope, handle) and r["unresolved_export"] is False
        assert r["entries"] == [{"document_id": doc, "basename_hex": name.encode().hex(), "rights": RIGHTS[scope]}]
        assert re.fullmatch(r"[0-9a-f]{64}", r["state"])
        return r["state"]


def run(ctx, stack):
    ctx.fresh()
    ctx.records([], 0)
    a = Instance(stack, ctx, "victim")
    a_read = a.choose(RO, "shared.txt")
    a_write = a.choose(RW, "edit.txt")
    a.line("ready")
    b = Instance(stack, ctx, "peer")
    b_read = b.choose(RO, "shared.txt")
    b.line("ready")
    all_items = [a_read, a_write, b_read]
    assert len({x[0] for x in all_items}) == 3 and len({x[3] for x in all_items}) == 3
    for item in all_items:
        ctx.grant(*item)
    ctx.records([], 4)
    ctx.contents()
    r = ctx.command("inventory")
    assert r["status"] == "ok" and r["unknown"] == 0 and len(r["entries"]) == 3 and r["id"] == ctx.app
    by_id = {e["document_id"]: e for e in r["entries"]}
    assert set(by_id) == {x[0] for x in all_items}
    a_inst = by_id[a_read[0]]["instance"]
    b_inst = by_id[b_read[0]]["instance"]
    assert a_inst == by_id[a_write[0]]["instance"] and a_inst != b_inst
    for inst, process in ((a_inst, a), (b_inst, b)):
        assert re.fullmatch("lease-[A-Za-z0-9]{16}", inst)
        process.lease = pin_file(stack, ctx.profile/".instances-v1"/inst)
        assert kernel_owner(process.lease, 3) == process.p.pid
        process.identity()
        witness = pin_file(stack, ctx.control/(process.role+"-sandbox"))
        sandbox_pid = kernel_owner(witness, 0)
        assert sandbox_pid not in (a.p.pid, b.p.pid, os.getpid())
        process.sandbox = pin_pid(stack, sandbox_pid)
        assert kernel_owner(witness, 0) == sandbox_pid and not exited(process.sandbox)

    assert input("Type CRASH to SIGKILL ONLY the verified synthetic victim supervisor; the independent peer is not signalled: ") == "CRASH"
    a.identity()
    assert kernel_owner(a.lease, 3) == a.p.pid and not exited(a.sandbox)
    signal.pidfd_send_signal(a.pin, signal.SIGKILL)
    assert a.p.wait(timeout=30) == -signal.SIGKILL and exited(a.pin)
    assert exited(a.sandbox, 30), "sandbox app did not exit after supervisor death"
    assert not exited(b.sandbox) and not exited(b.pin)
    print("confirmed separate victim supervisor and sandbox exits; peer alive", flush=True)

    records = ctx.records([RO, RW], 2)
    # Actual rights must still exist. An already-empty receipt does not
    # establish that this test withdrew any surviving orphan authority.
    for item in all_items:
        ctx.grant(*item)
    ctx.fresh()
    assert ctx.records([RO, RW], 2) == records
    items = {RO: a_read, RW: a_write}
    tokens = {s: ctx.inspect(records[s], item) for s, item in items.items()}
    assert tokens[RO] != tokens[RW]
    # A real review for another exact record is not authority for this one.
    ctx.command("recovery-cleanup", [records[RO]], denied=True, state=tokens[RW])
    assert ctx.records([RO, RW], 2) == records
    for item in all_items:
        ctx.grant(*item)
    for scope in (RO, RW):
        h, item = records[scope], items[scope]
        state = ctx.inspect(h, item)
        assert input(f"Type CLEAN to clear only the reviewed orphan {scope} for synthetic {item[1]} (record {h}): ") == "CLEAN"
        out = ctx.command("recovery-cleanup", [h], state=state)
        assert out["record"] == h and out["status"] == "confirmed_empty"
        ctx.removed(item)
        ctx.command("recovery-cleanup", [h], denied=True, state=state)
        expected = [RW] if scope == RO else []
        assert ctx.records(expected, 2) == {s: records[s] for s in expected}
        for s in expected:
            ctx.grant(*items[s])
        ctx.grant(*b_read)
        ctx.contents()
    b.marker("peer-check")
    b.line("peer-still-reads")
    b.identity()
    b.marker("exit")
    assert b.p.wait(timeout=60) == 0 and exited(b.sandbox, 10)
    ctx.removed(b_read)
    ctx.records([], 0)
    ctx.fresh()
    ctx.records([], 0)
    ctx.contents()


if __name__ == "__main__":
    cli, entry, app, digest, work = sys.argv[1:]
    assert os.environ.get("BUNDLE_DISPOSABLE_VM") == "1" and os.isatty(0) and os.isatty(1) and os.getuid() != 0
    assert Path(cli).is_absolute() and re.fullmatch(r"org\.example\.BundleCrash\.F[0-9a-f]{16}", app)
    assert re.fullmatch(r"[a-f0-9]{64}", digest) and Path(work).parent == Path.home()
    assert Path(work).name.startswith("BundleRecoveryAcceptance.") and Path(entry).name == app
    ctx = Context(cli, entry, app, digest, Path(work))
    with contextlib.ExitStack() as resources:
        try:
            run(ctx, resources)
        finally:
            ctx.stop_remaining()
