"""Authoring-only guard for the in-tree PortabilityQt image. Not an extractor CLI."""
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import shutil
import stat
import subprocess
import sys
import tempfile

QT_NAME = "org.example.PortabilityQt.bundle"
QT_MANIFEST = {"version": 1, "id": "org.example.PortabilityQt",
               "entrypoint": "AppRun", "permissions": ["wayland"]}
MAX_RUNTIME = 64 * 1024**2
MAX_IMAGE = 16 * 1024**2
MAX_ELF = 8 * 1024**2
FOOTER_SIZE = 64
MAX_MANIFEST = 65536
MAX_PACKAGE = MAX_RUNTIME + MAX_IMAGE + MAX_MANIFEST + FOOTER_SIZE
MAX_TOOL_OUTPUT = 131072
MAGIC = b"BUNDLE01\x01\x00\x3e\x00\x01\x00\x00\x00"


class FixtureError(ValueError):
    """Stable diagnostic with no private pathname."""


def ordinary(path, maximum):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    f = os.fdopen(fd, "rb")
    info = os.fstat(f.fileno())
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= maximum:
        f.close()
        raise FixtureError("unexpected_fixture_file")
    return f, info


def state(s):
    return s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_ctime_ns, s.st_mtime_ns


def pairs(items):
    d = {}
    for k, value in items:
        if k in d:
            raise FixtureError("unexpected_fixture_manifest")
        d[k] = value
    return d


def image_region(output, length, footer):
    if len(output) > MAX_TOOL_OUTPUT:
        raise FixtureError("unexpected_bundle_inspect")
    fields = re.fullmatch(
        rb"sha256=([0-9a-f]{64})\nunsigned\nv1 x86_64 erofs offset=([0-9]{1,10}) size=([0-9]{1,10}) (\{[^\n]+\})\n",
        output,
    )
    if fields is None or len(footer) != FOOTER_SIZE or footer[:16] != MAGIC or footer[28:32] != b"\0" * 4:
        raise FixtureError("unexpected_bundle_inspect")
    try:
        manifest = json.loads(fields[4], object_pairs_hook=pairs)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise FixtureError("unexpected_fixture_manifest") from None
    if manifest != QT_MANIFEST or type(manifest["version"]) is not int:
        raise FixtureError("unexpected_fixture_manifest")
    off, size = int(fields[2]), int(fields[3])
    manifest_len = int.from_bytes(footer[16:20], "little")
    expected_image_size = int.from_bytes(footer[20:28], "little")
    if (not 64 <= off <= MAX_RUNTIME or not 1152 <= size <= MAX_IMAGE or
            not 1 <= manifest_len <= MAX_MANIFEST or size != expected_image_size or
            off + size + manifest_len + FOOTER_SIZE != length or
            fields[1] != footer[32:].hex().encode("ascii")):
        raise FixtureError("unexpected_image_bounds")
    return off, size


def tool(args, where, output, code, limit=MAX_TOOL_OUTPUT, pass_fds=()):
    def limits():
        resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))

    with output.open("xb") as fd:
        try:
            p = subprocess.run(args, cwd=where, stdin=subprocess.DEVNULL, stdout=fd,
                               stderr=subprocess.DEVNULL, timeout=45, pass_fds=pass_fds,
                               preexec_fn=limits, umask=0o077)
        except (OSError, subprocess.TimeoutExpired):
            raise FixtureError(code) from None
    if p.returncode != 0 or output.stat().st_size > MAX_TOOL_OUTPUT:
        raise FixtureError(code)
    return output.read_bytes()


def copy_image(source, off, size, destination):
    source.seek(off)
    with destination.open("xb") as out:
        left = size
        while left:
            chunk = source.read(min(left, 1024**2))
            if not chunk:
                raise FixtureError("short_fixture_image")
            out.write(chunk)
            left -= len(chunk)
    with destination.open("rb") as f:
        f.seek(1024)
        if f.read(4) != b"\xe2\xe1\xf5\xe0":
            raise FixtureError("unexpected_fixture_image")


def expected_elf(directory):
    if not stat.S_ISDIR(directory.lstat().st_mode) or set(os.listdir(directory)) != {"AppRun"}:
        raise FixtureError("unexpected_fixture_layout")
    path = directory / "AppRun"
    f, info = ordinary(path, MAX_ELF)
    with f:
        if f.read(4) != b"\x7fELF" or info.st_size < 64:
            raise FixtureError("unexpected_fixture_elf")
        f.seek(0)
        digest = hashlib.file_digest(f, "sha256").hexdigest()
        if state(os.fstat(f.fileno())) != state(info):
            raise FixtureError("fixture_elf_changed")
    return digest


def inspect_first_party(cli, stage, work, fsck, scan):
    """Only called while authoring our single-file fixture in private staging."""
    compiled = work / "qt"
    before = expected_elf(compiled)
    package, st = ordinary(stage / QT_NAME, MAX_PACKAGE)
    with package, tempfile.TemporaryDirectory(prefix="privacy-qt-", dir=work) as tmp:
        scratch = Path(tmp)
        fd = package.fileno()
        output = tool([cli, "inspect", f"/proc/self/fd/{fd}"], scratch,
                      scratch / "inspect.out", "bundle_inspect_failed", pass_fds=(fd,))
        package.seek(-FOOTER_SIZE, os.SEEK_END)
        off, size = image_region(output, st.st_size, package.read(FOOTER_SIZE))
        image = scratch / "fixture.erofs"
        copy_image(package, off, size, image)
        if state(os.fstat(fd)) != state(st):
            raise FixtureError("fixture_package_changed")
        # The extractor only sees a bounded image generated by this build of
        # our own fixture. Never use it on pre-existing/third-party packages.
        inner = scratch / "extracted"
        tool([fsck, "--extract=" + str(inner), "--no-preserve", image], scratch,
             scratch / "extract.out", "fixture_extract_failed", limit=MAX_ELF)
        nested = expected_elf(inner)
        if nested != before or expected_elf(compiled) != before:
            raise FixtureError("fixture_payload_mismatch")
        result = scan(inner / "AppRun")
        if result["sha256"] != nested:
            raise FixtureError("fixture_payload_changed_after_scan")
        published = (stage / QT_NAME).lstat()
        if state(published) != state(st):
            raise FixtureError("fixture_package_changed")


def main():
    from build_path_privacy import PrivacyError, inspect_elf, qt_prefixes

    try:
        if len(sys.argv) != 5 or os.geteuid() == 0:
            raise FixtureError("build_only_unprivileged")
        cli, stage, work, checkout = (Path(v) for v in sys.argv[1:])
        if not all(p.is_absolute() for p in (cli, stage, work, checkout)):
            raise FixtureError("fixture_paths_not_absolute")
        for p in (stage, work):
            st = p.lstat()
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
                raise FixtureError("fixture_stage_not_private")
        fsck = shutil.which("fsck.erofs")
        if not fsck:
            raise FixtureError("fsck_erofs_missing")
        prefixes = qt_prefixes(checkout, work)
        inspect_first_party(cli, stage, work, Path(fsck).resolve(), lambda p: inspect_elf(p, prefixes))
    except PrivacyError as error:
        print(f"PortabilityQt build privacy: {error}", file=sys.stderr)
        return 1
    except FixtureError as error:
        print(f"PortabilityQt build privacy: {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError, subprocess.SubprocessError):
        print("PortabilityQt build privacy: fixture_read_failed", file=sys.stderr)
        return 1
    print("PortabilityQt nested ELF build privacy: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
