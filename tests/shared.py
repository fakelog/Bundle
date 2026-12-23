"""Run only as an unprivileged user in a disposable VM."""
import os
from pathlib import Path
import select
import shutil
import signal
import subprocess as sp
import tempfile
import time

cli = Path("target/debug/bundle").resolve()


def memory(path, field):
    for line in path.read_text().splitlines():
        if line.startswith(field + ":"):
            return int(line.split()[1])
    raise AssertionError(field)


def available():
    return memory(Path("/proc/meminfo"), "MemAvailable")


def shmem():
    return memory(Path("/proc/meminfo"), "Shmem")


def identity(fd):
    stat = fd.stat()
    return stat.st_dev, stat.st_ino


def snapshot(proc, size):
    found = set()
    for fd in Path(f"/proc/{proc.pid}/fd").iterdir():
        stat = fd.stat()
        if stat.st_nlink == 0 and stat.st_size == size:
            found.add(identity(fd))
    assert len(found) == 1, found
    return found.pop()


def ready(proc):
    assert select.select([proc.stdout], [], [], 15)[0], proc.pid
    assert proc.stdout.readline() == b"ready\n", proc.poll()


def released(inode):
    for fd in Path("/proc").glob("[0-9]*/fd/*"):
        try:
            if identity(fd) == inode:
                return False
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            continue
    return True


def exercise(root, mib):
    app = root / "app"
    app.mkdir()
    entry = app / "AppRun"
    entry.write_text('#!/bin/bash\necho ready\nexec /usr/bin/sleep 120\n')
    entry.chmod(0o755)
    with (app / "payload").open("wb") as data:
        data.truncate(mib << 20)
    file = root / "org.shared.bundle"
    alias = root / "copy.bundle"
    sp.run([cli, "pack", app, "-o", file], check=True, stdout=sp.DEVNULL)
    shutil.copyfile(file, alias)
    size = file.stat().st_size
    assert size >= mib << 20
    owners = []

    def start(*cmd):
        proc = sp.Popen(cmd, stdout=sp.PIPE)
        owners.append(proc)
        return proc

    try:
        free_before = available()
        before = shmem()
        first = start(cli, "--internal-open-v1", file)
        ready(first)
        free_one = available()
        one = shmem()
        inode = snapshot(first, size)
        second = start(file)
        third = start(cli, "--internal-open-v1", alias)
        ready(second)
        ready(third)
        free_three = available()
        three = shmem()
        pss = sum(memory(Path(f"/proc/{p.pid}/smaps_rollup"), "Pss") for p in owners)
        print(f"{mib} MiB: inode={inode}, Shmem KiB (0/1/3)={before}/{one}/{three}, "
              f"MemAvailable KiB={free_before}/{free_one}/{free_three}, "
              f"launcher PSS total={pss} KiB", flush=True)
        assert snapshot(second, size) == snapshot(third, size) == inode
        assert three - one < 8192
        if mib < 64:
            assert one - before >= (mib - 4) * 1024

        first.kill()
        assert first.wait(timeout=5) == -signal.SIGKILL
        replacement = start(cli, "--internal-open-v1", alias)
        ready(replacement)
        assert snapshot(replacement, size) == inode
        # A forged footer must not let damaged content join a running image.
        with alias.open("r+b") as damaged:
            damaged.seek(size // 2)
            damaged.write(b"x")
        bad = sp.run([cli, "--internal-open-v1", alias], timeout=5, capture_output=True)
        assert bad.returncode and b"SHA-256 mismatch" in bad.stderr
        # Replace the same pathname with another valid package with the same ID.
        alias.unlink()
        with (app / "payload").open("r+b") as payload:
            payload.write(b"new content")
        sp.run([cli, "pack", app, "org.shared", "AppRun", alias],
               check=True, stdout=sp.DEVNULL)
        changed = start(cli, "--internal-open-v1", alias)
        ready(changed)
        assert snapshot(changed, alias.stat().st_size) != inode
        assert snapshot(second, size) == inode
        for proc in owners[1:]:
            proc.kill()
            assert proc.wait(timeout=5) == -signal.SIGKILL
        for _ in range(150):
            if released(inode) and shmem() < before + 8192:
                break
            time.sleep(0.04)
        else:
            raise AssertionError("snapshot survived final SIGKILL")
        print(f"released after SIGKILL, Shmem={shmem()} KiB", flush=True)

        # Race three independent launches with no previous owner.
        batch = [start(cli, "--internal-open-v1", file) for _ in range(3)]
        for proc in batch:
            ready(proc)
        assert len({snapshot(p, size) for p in batch}) == 1
    finally:
        for proc in owners:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=5)
            proc.stdout.close()


assert os.getuid() != 0
for mib in (48, 96):
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as directory:
        root = Path(directory)
        os.environ["XDG_STATE_HOME"] = str(root / "state")
        exercise(root, mib)
print("shared snapshots OK")
