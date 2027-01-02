#!/usr/bin/env python3
"""Check native authored EROFS profiles using pinned tools; no mount or payload execution."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import re
import shutil
import stat
import struct
import subprocess
import tempfile

MANIFEST = {"version": 1, "id": "org.example.Compression", "entrypoint": "bin/app"}
EPOCH = 1700000000


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def invoke(args, env, error=None):
    result = subprocess.run(args, env=env, capture_output=True, timeout=90)
    if error is None:
        assert result.returncode == 0, result.stderr
    else:
        assert result.returncode != 0 and error in result.stderr, result.stderr
    return result.stdout


def create(root):
    root.mkdir(mode=0o700)
    (root / "bin").mkdir(mode=0o711)
    (root / "assets").mkdir(mode=0o750)
    app = root / "bin/app"
    app.write_bytes(b"not executed by this fixture\n")
    app.chmod(0o751)
    os.link(app, root / "bin/alias")
    (root / "bin/link").symlink_to("../assets/copy-0")
    # Repeated compressible blocks make both native compression and global
    # compressed-data deduplication observable, not just accepted flags.
    rng = random.Random(173)
    payload = b"".join(rng.randbytes(1024) * 4 for _ in range(256))
    for i in range(6):
        path = root / "assets" / f"copy-{i}"
        path.write_bytes(payload)
        path.chmod(0o640)
    unique = root / "assets/variant"
    unique.write_bytes(payload[:-4096] + rng.randbytes(4096))
    unique.chmod(0o600)
    os.setxattr(app, "user.bundle_profile_test", b"retained")
    for path in [*root.rglob("*"), root]:
        os.utime(path, (EPOCH, EPOCH), follow_symlinks=False)


def snapshot(root):
    rows = {}
    for path in [*sorted(root.rglob("*")), root]:
        info = path.lstat()
        entry = {
            "mode": info.st_mode, "uid": info.st_uid, "gid": info.st_gid,
            "mtime": info.st_mtime_ns,
        }
        if stat.S_ISLNK(info.st_mode):
            entry["target"] = os.readlink(path)
        elif stat.S_ISREG(info.st_mode):
            entry["size"] = info.st_size
            entry["sha256"] = sha(path)
            entry["xattrs"] = {name: os.getxattr(path, name).hex()
                               for name in sorted(os.listxattr(path))}
        rows[str(path.relative_to(root))] = entry
    assert (root / "bin/app").stat().st_ino == (root / "bin/alias").stat().st_ino
    return rows


def run(cli, mkfs, fsck, mkfs_sha, fsck_sha, work):
    assert sha(mkfs) == mkfs_sha and sha(fsck) == fsck_sha, "tool pin mismatch"
    assert mkfs.name == "mkfs.erofs" and fsck.name == "fsck.erofs"
    env = {
        "PATH": str(mkfs.parent) + ":/usr/bin:/bin", "HOME": str(work),
        "XDG_CONFIG_HOME": str(work / "config"), "XDG_STATE_HOME": str(work / "state"),
        "TMPDIR": str(work), "LC_ALL": "C", "TZ": "UTC",
    }
    assert Path(shutil.which("mkfs.erofs", path=env["PATH"])).resolve() == mkfs
    mkfs_version = invoke([mkfs, "-V"], env).splitlines()[0]
    assert mkfs_version in (
        b"mkfs.erofs (erofs-utils) 1.8.6",
        b"mkfs.erofs (erofs-utils) 1.8.6-g3689cbc2",
        b"mkfs.erofs (erofs-utils) 1.9.4",
    )
    assert invoke([fsck, "-V"], env).splitlines()[0] == mkfs_version.replace(
        b"mkfs.erofs", b"fsck.erofs", 1
    ), "mkfs/fsck version mismatch"
    manifest = work / "manifest.json"
    manifest.write_text(json.dumps(MANIFEST))
    source = work / "source"
    create(source)
    before = snapshot(source)
    sizes = {}
    features = {}
    outputs = {}
    for profile in ["plain", "lz4", "lz4-dedupe"]:
        out = work / (profile + ".bundle")
        options = [] if profile == "plain" else ["--erofs-profile", profile]
        invoke([cli, "pack", source, "--manifest", manifest, "-o", out, *options], env)
        raw = out.read_bytes()
        inspect = invoke([cli, "inspect", out], env).decode().splitlines()
        assert len(inspect) == 3 and inspect[1] == "unsigned"
        bounds = re.fullmatch(r"v1 x86_64 erofs offset=(\d+) size=(\d+) (.+)", inspect[2])
        assert bounds and json.loads(bounds[3]) == MANIFEST
        start, length = map(int, bounds.group(1, 2))
        assert raw[:start] == cli.with_name("bundle-runtime").read_bytes()
        image = raw[start:start + length]
        assert len(image) == length
        sizes[profile] = length
        features[profile] = struct.unpack_from("<I", image, 1024 + 80)[0]
        assert image[1024 + 12] == 12  # native 4096-byte blocks
        image_path = work / (profile + ".erofs")
        image_path.write_bytes(image)
        invoke([fsck, "--extract", image_path], env)
        extracted = work / (profile + "-extracted")
        extracted.mkdir(mode=0o700)
        invoke([fsck, "--extract=" + str(extracted), "--preserve-perms",
                "--preserve-owner", "--xattrs", image_path], env)
        assert snapshot(extracted) == before, f"metadata or content differs for {profile}"
        assert snapshot(source) == before, "source mutation"
        outputs[profile] = {"image_sha256": hashlib.sha256(image).hexdigest(),
                            "bundle_sha256": sha(out)}
    assert sizes["lz4-dedupe"] < sizes["lz4"] < sizes["plain"], sizes
    assert features["plain"] & 0x21 == 0
    assert features["lz4"] & 0x21 == 0x01
    assert features["lz4-dedupe"] & 0x21 == 0x21

    def refuse(options, expected, extra_env=env):
        out = work / "refused.bundle"
        invoke([cli, "pack", source, "--manifest", manifest, "-o", out, *options],
               extra_env, expected)
        assert not out.exists()

    refuse(["--erofs-profile", "lz4hc"], b"unsupported EROFS profile")
    refuse(["--erofs-profile", "lz4", "--filesystem", "squashfs"], b"requires EROFS")
    refuse(["--erofs-profile", "lz4", "--filesystem", "tree-v1"], b"requires EROFS")
    refuse(["--erofs-profile", "lz4", "--erofs-profile", "lz4-dedupe"], b"repeated")
    refuse(["--erofs-profile", "lz4", "--reproducible", "--source-date-epoch", "0",
            "--mkfs-sha256", mkfs_sha], b"without reproducible options")
    wrong = work / "wrong-tool"
    wrong.mkdir()
    (wrong / "mkfs.erofs").symlink_to(Path(shutil.which("true")).resolve(strict=True))
    refuse(["--erofs-profile", "lz4"], b"requires reviewed native", dict(env, PATH=str(wrong)))
    old = work / "legacy.bundle"
    proc = subprocess.run([cli, "pack", source, "-o", old, "--erofs-profile", "lz4"],
                          env=env, capture_output=True, timeout=30)
    assert proc.returncode != 0 and not old.exists()
    out = work / "lz4.bundle"
    proc = subprocess.run([cli, "pack", source, "--manifest", manifest, "-o", out,
                           "--erofs-profile", "lz4"], env=env, capture_output=True, timeout=90)
    assert proc.returncode != 0 and sha(out) == outputs["lz4"]["bundle_sha256"]
    return {"profiles": outputs, "image_bytes": sizes, "features": features,
            "content_and_metadata": "exact", "source_unchanged": True,
            "refusals_without_publication_or_overwrite": 8, "scope": "no mount or payload execution"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("--mkfs", required=True, type=Path)
    parser.add_argument("--fsck", required=True, type=Path)
    parser.add_argument("--mkfs-sha256", required=True)
    parser.add_argument("--fsck-sha256", required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        print(json.dumps(run(args.cli.resolve(strict=True), args.mkfs.resolve(strict=True),
                             args.fsck.resolve(strict=True), args.mkfs_sha256,
                             args.fsck_sha256, Path(directory)), indent=2, sort_keys=True))
