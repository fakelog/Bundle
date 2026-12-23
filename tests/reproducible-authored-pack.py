#!/usr/bin/env python3
"""Exercise the optional authored pack profile with a provenance-pinned native tool pair.
Never mounts an image or executes the fixture payload; prints a JSON observation."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile

EPOCH = "1577836800"
MANIFEST = b'{"version":1,"id":"org.example.Repro","entrypoint":"bin/app","permissions":["network"]}\n'
FILES = {
    "bin/app": (b"not executed by this test\n", 0o751),
    "assets/z": (b"abc12345" * 1600, 0o640),
    "assets/a b": (b"small\0data\n", 0o600),
    "empty": (b"", 0o644),
}
DIRS = {"": 0o750, "assets": 0o755, "bin": 0o711}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def sha(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def invoke(argv, env, failure=None):
    proc = subprocess.run(argv, env=env, capture_output=True, timeout=60, check=False)
    if failure is None:
        require(proc.returncode == 0, f"{argv[:2]}: {proc.stderr!r}")
    else:
        require(proc.returncode != 0 and failure in proc.stderr, f"expected {failure!r}: {proc.stderr!r}")
    return proc.stdout


def create(root, reverse):
    rows = list(DIRS)[1:]
    root.mkdir()
    for name in (reversed(rows) if reverse else rows):
        (root / name).mkdir()
    rows = list(FILES)
    for name in (reversed(rows) if reverse else rows):
        data, mode = FILES[name]
        (root / name).write_bytes(data)
        (root / name).chmod(mode)
    for name, mode in DIRS.items():
        (root / name).chmod(mode)
    # Different future timestamps, and a timestamp earlier than the requested
    # epoch for every tree. The latter detects an unintended clamp policy.
    for pos, name in enumerate([*FILES, *DIRS]):
        sec = (1_200_000_000 if pos == 0 else 2_050_000_000) + int(reverse) * 12345
        os.utime(root / name, ns=(sec * 10**9, sec * 10**9 + 123456789))


def snapshot(root):
    state = {}
    for name in [*FILES, *DIRS]:
        p = root / name
        st = p.stat()
        state[name] = (st.st_mode, st.st_uid, st.st_gid, st.st_mtime_ns, sha(p) if name in FILES else None)
    return state


def run(cli, dump, mkfs_sha, dump_sha, work):
    mkfs = shutil.which("mkfs.erofs")
    require(mkfs and sha(mkfs) == mkfs_sha and sha(dump) == dump_sha, "tool pin mismatch")
    env = dict(os.environ, LC_ALL="C", TZ="UTC", HOME=str(work), XDG_CONFIG_HOME=str(work / "config"))
    clean = {"LC_ALL": "C", "TZ": "UTC"}
    version = " (erofs-utils) 1.8.6"
    for cmd, name in ((mkfs, "mkfs.erofs"), (dump, "dump.erofs")):
        require(invoke([cmd, "-V"], clean).splitlines()[0].decode() == name + version, f"wrong {name} version")
    manifest = work / "publisher.json"
    manifest.write_bytes(MANIFEST)
    first, second = work / "first", work / "second"
    create(first, False)
    create(second, True)
    before = [snapshot(first), snapshot(second)]

    def pack(root, out, *, env=env, pin=mkfs_sha, failure=None, epoch=EPOCH):
        invoke([cli, "pack", root, "--manifest", manifest, "--reproducible",
                "--source-date-epoch", epoch, "--mkfs-sha256", pin, "-o", out], env, failure)

    def sections(path):
        # CLI validates the package before returning its section boundaries.
        raw = path.read_bytes()
        lines = invoke([cli, "inspect", path], env).decode().splitlines()
        require(len(lines) == 3 and lines[1] == "unsigned", "not an unsigned package")
        bounds = re.fullmatch(r"v1 x86_64 erofs offset=(\d+) size=(\d+) (.+)", lines[2])
        require(bounds and json.loads(bounds[3]) == json.loads(MANIFEST), "changed container or manifest")
        start, length = map(int, bounds.group(1, 2))
        require(raw[:start] == cli.with_name("bundle-runtime").read_bytes(), "changed runtime prefix")
        return raw, raw[start:start + length]

    a, b = work / "one.bundle", work / "another.bundle"
    pack(first, a, env=dict(env, LC_ALL="C", TZ="UTC", SOURCE_DATE_EPOCH="2000000000"))
    pack(second, b, env=dict(env, LC_ALL="C.UTF-8", TZ="Asia/Tokyo", SOURCE_DATE_EPOCH="1"))
    raw, image = sections(a)
    other, other_image = sections(b)
    require(raw == other and image == other_image, "independent builds differ")
    require(before == [snapshot(first), snapshot(second)], "source contents, mode, IDs, or mtime changed")
    image_path = work / "embedded.erofs"
    image_path.write_bytes(image)
    sb = invoke([dump, "-s", image_path], clean)
    require(re.search(rb"Filesystem blocksize:\s+4096\b", sb) and
            re.search(rb"Filesystem UUID:\s+00000000-0000-0000-0000-000000000000\b", sb), "unexpected superblock")
    metadata = {}
    for name in [*FILES, *DIRS]:
        flag = "--path=/" + name
        st = (first / name).stat()
        info = invoke([dump, flag, image_path], clean).decode()
        ids = re.search(r"Uid: (\d+)\s+Gid: (\d+)\s+Access: (\d+)/", info)
        require(ids and (int(ids[1]), int(ids[2]), int(ids[3], 8)) ==
                (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)), f"wrong ids/mode for {name!r}")
        require("Timestamp: 2020-01-01 00:00:00.000000000" in info and "Xattr size: 0" in info, "wrong metadata")
        if name in FILES:
            require(invoke([dump, "--cat", flag, image_path], clean) == FILES[name][0], "wrong embedded bytes")
        metadata["/" + name] = {"uid": st.st_uid, "gid": st.st_gid, "mode": format(stat.S_IMODE(st.st_mode), "04o")}

    def control(kind, modify, restore):
        modified = work / (kind + ".bundle")
        modify()
        try:
            pack(first, modified)
            changed, changed_image = sections(modified)
            require(changed != raw and changed_image != image, f"{kind} change not represented")
            return {"package_sha256": digest(changed), "erofs_sha256": digest(changed_image)}
        finally:
            restore()

    f = first / "assets/a b"
    mode_control = control("mode", lambda: f.chmod(0o644), lambda: f.chmod(FILES["assets/a b"][1]))
    byte_control = control("byte", lambda: f.write_bytes(b"Small\0data\n"), lambda: f.write_bytes(FILES["assets/a b"][0]))
    rejected = []

    def refuse(reason, msg, create=None, cleanup=None, **kwargs):
        if create:
            create()
        try:
            # Test both the no-publication and no-clobber contracts.
            absent = work / "never-created.bundle"
            pack(first, absent, failure=msg, **kwargs)
            require(not absent.exists(), "partial destination published")
            pack(first, a, failure=msg, **kwargs)
            require(sha(a) == digest(raw), "existing package changed")
            rejected.append(reason)
        finally:
            if cleanup:
                cleanup()

    bad = first / "not-plain"
    refuse("wrong-pin", b"SHA-256 does not match", pin="0" * 64)
    unsupported_bin = work / "unsupported-tools"
    unsupported_bin.mkdir()
    # Ordinary system utility standing in for an incompatible tool; no fixture code is executed.
    unrelated = Path(shutil.which("true")).resolve(strict=True)
    (unsupported_bin / "mkfs.erofs").symlink_to(unrelated)
    refuse("unsupported-tool", b"requires pinned native", pin=sha(unrelated), env=dict(env, PATH=str(unsupported_bin)))
    refuse("symlink", b"regular files", lambda: bad.symlink_to("empty"), bad.unlink)
    refuse("hardlink", b"regular files", lambda: os.link(first / "empty", bad), bad.unlink)
    refuse("fifo", b"regular files", lambda: os.mkfifo(bad), bad.unlink)
    refuse("special-mode", b"special file attributes or mode", lambda: (first / "bin").chmod(0o1711),
           lambda: (first / "bin").chmod(0o711))
    refuse("xattr", b"extended attributes", lambda: os.setxattr(first, "user.bundle_test", b"test"),
           lambda: os.removexattr(first, "user.bundle_test"))
    # The valid path must not overwrite an existing destination either.
    proc = subprocess.run([cli, "pack", first, "--manifest", manifest, "-o", a, "--reproducible",
                           "--source-date-epoch", EPOCH, "--mkfs-sha256", mkfs_sha],
                          env=env, timeout=60, capture_output=True)
    require(proc.returncode != 0 and sha(a) == digest(raw), "valid rerun overwrote an existing package")
    return {"schema": 1, "profile": "authored-erofs-1.8.6", "scope": "same-host unsigned-v1; no mount or execution",
            "epoch": int(EPOCH), "mkfs_sha256": mkfs_sha, "dump_sha256": dump_sha, "cli_sha256": sha(cli),
            "runtime_sha256": sha(cli.with_name("bundle-runtime")), "manifest_sha256": sha(manifest),
            "full_bundle_sha256": digest(raw), "erofs_sha256": digest(image), "size": len(raw),
            "independent_builds": 2, "byte_for_byte_equal": True, "erofs_size": len(image),
            "inspected_entries": metadata, "ordinary_change_controls": {"mode": mode_control, "byte": byte_control},
            "refusals_without_publication_or_overwrite": rejected}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("--dump", required=True, type=Path)
    parser.add_argument("--mkfs-sha256", required=True)
    parser.add_argument("--dump-sha256", required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        print(json.dumps(run(args.cli.resolve(strict=True), args.dump.resolve(strict=True), args.mkfs_sha256,
                             args.dump_sha256, Path(directory)), indent=2, sort_keys=True))
