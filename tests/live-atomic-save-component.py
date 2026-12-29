#!/usr/bin/env python3
"""Check the real editor helper on an ordinary synthetic Linux filesystem (not XDG)."""
import os
from pathlib import Path
import secrets
import select
import shlex
import subprocess
import tempfile


def exercise(helper, target, guard, phase, command):
    before = (guard + ":existing.txt\n").encode()
    after = (guard + ":edited\n").encode()
    sibling = target.with_name("sibling.txt")
    sibling.write_bytes(b"unselected\n")
    sibling_stat = sibling.stat()
    target.write_bytes(before)
    with target.open("rb") as original, subprocess.Popen(
        [helper, phase, target, guard], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
    ) as proc:
        try:
            assert select.select([proc.stdout], [], [], 10)[0]
            assert proc.stdout.readline() == "STAGED\n"
            assert target.read_bytes() == before and os.path.samestat(target.stat(), os.fstat(original.fileno()))
            output, _ = proc.communicate(command, timeout=10)
            if command == "finish\n":
                assert proc.returncode == 0 and output == "VERIFIED " + phase + "\n"
            else:
                assert proc.returncode != 0 and not output
            replaced = phase == "commit" and command == "finish\n"
            assert target.read_bytes() == (after if replaced else before)
            assert original.read() == before
            assert os.path.samestat(target.stat(), os.fstat(original.fileno())) == (not replaced)
        finally:
            if proc.poll() is None:
                proc.kill()
    assert {p.name for p in target.parent.iterdir()} == {"existing.txt", "sibling.txt"}
    assert os.path.samestat(sibling.stat(), sibling_stat) and sibling.read_bytes() == b"unselected\n"


def main():
    source = Path(__file__).with_name("live-atomic-save-qt.cpp").resolve()
    flags = subprocess.check_output(["pkg-config", "--cflags", "--libs", "Qt6Core"], text=True)
    with tempfile.TemporaryDirectory(prefix="bundle-atomic-component-") as tmp:
        root = Path(tmp)
        helper = root / "helper"
        subprocess.run(["c++", "-std=c++17", "-O2", "-fPIC", "-Wall", "-Wextra", "-Werror",
                        str(source), "-o", str(helper), *shlex.split(flags)], check=True)
        subprocess.run([helper, "--version"], check=True)
        directory = root / "synthetic"
        directory.mkdir()
        target = directory / "existing.txt"
        guard = secrets.token_hex(24)
        for phase, command in (("cancel", "finish\n"), ("commit", "finish\n"), ("commit", ""), ("commit", "other\n")):
            exercise(helper, target, guard, phase, command)
        # Genuine precondition failure must not begin a write.
        assert subprocess.run([helper, "commit", target, "0" * 48], input="finish\n", text=True).returncode != 0
        assert target.read_bytes() == (guard + ":existing.txt\n").encode()
    print("PASS: local Qt QSaveFile component only (cancel, commit, EOF, wrong command, wrong guard).")
    print("Native XDG SaveFile, FUSE and host UI: NOT_RUN by this test.")


if __name__ == "__main__":
    main()
