#!/usr/bin/env python3
"""Derive rootless host layouts from a pinned, independently verified release."""
import argparse
from contextlib import redirect_stdout
import ctypes
import gzip
import hashlib
import hmac
import json
import os
import platform
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace

from host_preflight import check, host, preflight
import host_package_artifact as fit
import release_evidence as evidence


HERE = Path(__file__).resolve().parent
DEBIAN = HERE.parent / "packaging/debian"
APP_FILES = frozenset({"bundle", "bundle-runtime"})
MAX_TEXT = 128 * 1024
ENTRY_NAMES = re.compile(r"os-medusa-(?:bundle(?:-[a-f0-9]{64})?|app-[a-f0-9]{64})\Z")
UNSAFE_EXEC = frozenset(('"', '\\', '$', chr(96), '%'))


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def emit(record, out=None):
    if out is None:
        print(json.dumps(record, sort_keys=True, indent=2))
    else:
        with out.open("x", encoding="utf-8") as f:
            json.dump(record, f, sort_keys=True, indent=2)
            f.write("\n")


def no_replace(source, destination):
    # Linux renameat2 prevents a concurrent writer from replacing even an
    # empty directory after our preliminary existence check.
    libc = ctypes.CDLL(None, use_errno=True)
    rename = libc.renameat2
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(-100, os.fsencode(source), -100, os.fsencode(destination), 1):
        raise OSError(ctypes.get_errno(), "cannot publish without overwriting an existing destination")


def new_output(selected):
    selected = Path(os.path.abspath(selected))
    require(selected.name not in ("", ".", ".."), "output must be a new directory")
    parent = selected.parent.resolve(strict=True)
    destination = parent / selected.name
    require(not os.path.lexists(destination), "output already exists; kept unchanged")
    return parent, destination


def load_pinned(args, work, *, include_lock=False):
    selected = evidence.descriptor_coordinates(args.commit, args.tree, evidence.TARGET, "cli")
    validator = evidence.sbom.validator(args.schema_dir) if args.schema_dir else None
    controls = SimpleNamespace(descriptor=args.descriptor, expected_sha256=args.expected_sha256,
                               require_production=False, check_archive=True)
    with evidence.Kit(args.release_root) as kit:
        with redirect_stdout(sys.stderr):
            evidence.verify(controls, kit, selected, validator)
        raw, pin = kit.metadata(args.descriptor)
        require(hmac.compare_digest(pin["sha256"], args.expected_sha256),
                "verified descriptor was replaced")
        descriptor = evidence.strict_json(raw)
        raw_build, build_file = kit.metadata(descriptor["build"])
        evidence.compare_record(build_file, descriptor["files"][descriptor["build"]])
        build = evidence.strict_json(raw_build)
        profile = build["profiles"]["cli"]
        archive = work / profile["archive_name"]
        want = descriptor["files"][descriptor["archive"]]
        # Rehash the copied archive. From here on, only this private copy is
        # used, not mutable source paths or a trust-on-first-use checksum.
        with kit.file(descriptor["archive"]) as (source, meta), archive.open("xb") as out:
            require(meta.st_size == want["size_bytes"], "verified archive size changed")
            hasher, count = hashlib.sha256(), 0
            while block := source.read(1024 * 1024):
                count += len(block)
                require(count <= want["size_bytes"], "verified archive grew during copy")
                hasher.update(block)
                out.write(block)
        evidence.compare_record({"sha256": hasher.hexdigest(), "size_bytes": count}, want)
    with evidence.Kit(work) as local:
        evidence.validate_archive(local, archive.name, profile)
    origin = {"schema": 1, "subject": selected, "descriptor_sha256": pin["sha256"],
              "archive_sha256": want["sha256"], "classification": descriptor["classification"],
              "version": build["version"], "source_date_epoch": build["source"]["source_date_epoch"]}
    if include_lock:
        origin["cargo_lock_sha256"] = build["lock_sha256"]
    return archive, profile, origin


def materialize(archive, profile, stage):
    """Never call extractall. Only validated regular members may be created."""
    stage.mkdir(mode=0o755)
    for rel in sorted(profile["stage"]["directories"]):
        path = stage.joinpath(*evidence.path_parts(rel))
        path.mkdir(mode=int(profile["stage"]["directories"][rel], 8), exist_ok=True)
    with gzip.GzipFile(filename=archive) as compressed, tarfile.open(
            fileobj=evidence.Bounded(compressed), mode="r|") as tar:
        copied = set()
        for member in tar:
            parts = evidence.path_parts(member.name.rstrip("/"))
            require(parts[0] == profile["name"], "wrong materialized release root")
            if member.isdir():
                continue
            rel = "/".join(parts[1:])
            expected = profile["stage"]["files"].get(rel)
            require(member.isreg() and expected is not None and rel not in copied,
                    "unexpected materialized release member")
            path = stage.joinpath(*parts[1:])
            with tar.extractfile(member) as source, path.open("xb") as f:
                shutil.copyfileobj(source, f, 1024 * 1024)
            require(path.stat().st_size == expected["size_bytes"] and sha(path) == expected["sha256"],
                    "materialized file digest or size mismatch")
            path.chmod(int(expected["mode"], 8))
            copied.add(rel)
        require(copied == set(profile["stage"]["files"]), "materialized release is incomplete")


def run(*args, env=None):
    result = subprocess.run(args, env=env, capture_output=True, timeout=180)
    if result.returncode:
        raise ValueError(f"{Path(args[0]).name} gate failed (exit {result.returncode})")
    return result.stdout.decode("utf-8").strip()


def fixed_times(root, epoch):
    for path in [*root.rglob("*"), root]:
        require(not path.is_symlink(), "unexpected link in Debian package stage")
        if path.is_dir():
            path.chmod(0o755)
        os.utime(path, (epoch, epoch), follow_symlinks=False)


def debian_version(source_version, commit):
    # Debian sorts "~" before an empty suffix. A SemVer hyphen would
    # incorrectly keep the prerelease installed ahead of its final release.
    upstream, separator, metadata = source_version.partition("+")
    version = upstream.replace("-", "~", 1) + separator + metadata + "+git" + commit[:12] + "-1"
    require(re.fullmatch(r"[0-9][A-Za-z0-9.+~-]{1,100}", version), "invalid Debian version")
    return version


def write_stage(stage, upstream, origin):
    control = stage / "DEBIAN"
    binary = stage / "usr/bin"
    private = stage / "usr/libexec/fakelog-bundle"
    docs = stage / "usr/share/doc/fakelog-bundle"
    for directory in (control, binary, private, docs):
        directory.mkdir(parents=True)
    version = debian_version(origin["version"], origin["subject"]["source"]["commit"])
    (control / "control").write_text((DEBIAN / "control.in").read_text().replace("@VERSION@", version))
    for name in APP_FILES:
        shutil.copyfile(upstream / name, private / name)
        (private / name).chmod(0o755)
    shutil.copyfile(DEBIAN / "fakelog-bundle", binary / "fakelog-bundle")
    (binary / "fakelog-bundle").chmod(0o755)
    shutil.copyfile(upstream / "LICENSE", docs / "copyright")
    emit(origin, docs / "release-origin.json")
    fixed_times(stage, origin["source_date_epoch"])
    return version


def deb_build(stage, package, source_epoch):
    env = dict(os.environ, SOURCE_DATE_EPOCH=str(source_epoch), LC_ALL="C", TZ="UTC")
    run("dpkg-deb", "--build", "--root-owner-group", "--uniform-compression", "-Zxz", "-z9",
        "--threads-max=1", stage, package, env=env)


def qualify(package, work, version, profile, origin):
    info = run("dpkg-deb", "--info", package)
    listing = run("dpkg-deb", "--contents", package)
    require(" Package: fakelog-bundle" in info and f" Version: {version}" in info and
            " Architecture: amd64" in info, "Debian metadata mismatch")
    require("./usr/bin/fakelog-bundle" in listing and "./usr/bin/bundle" not in listing,
            "unexpected Debian CLI path")
    extract = work / "extracted"
    control = work / "control-extracted"
    run("dpkg-deb", "--extract", package, extract)
    run("dpkg-deb", "--control", package, control)
    require({p.name for p in control.iterdir()} == {"control"}, "unexpected Debian maintainer hooks")
    relative = {"usr/bin/fakelog-bundle",
                "usr/libexec/fakelog-bundle/bundle", "usr/libexec/fakelog-bundle/bundle-runtime",
                "usr/share/doc/fakelog-bundle/copyright", "usr/share/doc/fakelog-bundle/release-origin.json"}
    require({p.relative_to(extract).as_posix() for p in extract.rglob("*") if p.is_file()} == relative
            and not any(p.is_symlink() for p in extract.rglob("*")), "unexpected Debian package content")
    private = extract / "usr/libexec/fakelog-bundle"
    cli = private / "bundle"
    for name in APP_FILES:
        require(stat.S_IMODE((private/name).stat().st_mode) == 0o755
                and sha(private/name) == profile["stage"]["files"][name]["sha256"],
                "Debian private CLI/runtime differs from the verified archive")
    shortcut = extract / "usr/bin/fakelog-bundle"
    require(stat.S_IMODE(shortcut.stat().st_mode) == 0o755 and
            shortcut.read_bytes() == (DEBIAN/"fakelog-bundle").read_bytes(),
            "Debian facade does not use the correct absolute private path")
    require(json.loads((extract/"usr/share/doc/fakelog-bundle/release-origin.json").read_text()) == origin,
            "Debian origin metadata differs")

    home = work / "synthetic-home"
    home.mkdir(mode=0o700)
    env = dict(os.environ, HOME=str(home), LC_ALL="C")
    for name in ("DATA", "STATE", "CACHE", "CONFIG"):
        env[f"XDG_{name}_HOME"] = str(home / name.lower())
    for name in ("DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"):
        env.pop(name, None)
    observed_version = run(cli, "--version", env=env)
    require(observed_version == f'bundle {origin["version"]}', "CLI version mismatch")
    passive = preflight(cli, env=env)
    require(passive["packaging_status"] == "PASS", "Debian pack prerequisites failed")
    appdir = work / "AppDir"
    appdir.mkdir()
    shutil.copyfile("/usr/bin/true", appdir/"AppRun")
    (appdir/"AppRun").chmod(0o755)
    fixture = work/"org.example.DebianHost.bundle"
    run(cli, "pack", appdir, "org.example.DebianHost", "AppRun", fixture, env=env)
    require("unsigned" in run(cli, "verify", fixture, env=env), "synthetic package verification failed")
    # No wrapper execution in the unpacked tree: its absolute target is the
    # installed private path, not whatever might be present on the host.
    release = platform.freedesktop_os_release()
    return {"cli_version": observed_version, "preflight": passive,
            "build_host_image": {"id": release["ID"], "version": release["VERSION_ID"],
                                 "debian_version_full": release.get("DEBIAN_VERSION_FULL")},
            "tools": {"dpkg-deb": run("dpkg-deb", "--version").splitlines()[0],
                      "mkfs.erofs": run("mkfs.erofs", "-V").splitlines()[0],
                      "openssl": run("/usr/bin/openssl", "version").splitlines()[0]},
            "gates": dict.fromkeys(("package_info", "package_contents", "extract", "exact_siblings",
                                    "deterministic_deb", "doctor_pack", "synthetic_pack_verify"), "PASS"),
            "not_run": dict.fromkeys(("system_install", "wrapper_execution", "runtime_fuse", "desktop"), "NOT_RUN"),
            "fixture_sha256": sha(fixture)}


def publish_layout(args):
    root = args.root.resolve(strict=True)
    require(root.is_dir() and os.geteuid() != 0, "an existing user-operated output root is required")
    with tempfile.TemporaryDirectory(prefix=".bundle-host-", dir=root) as tmp:
        work = Path(tmp)
        archive, profile, origin = load_pinned(args, work)
        label = f'{origin["version"]}-{args.commit[:12]}'
        dest = root/label
        require(not os.path.lexists(dest), "version already staged; old versions never overwritten")
        stage = work/"new-version"
        materialize(archive, profile, stage)
        emit(origin, stage/"release-origin.json")
        no_replace(stage, dest)
    emit({"schema": 1, "version_directory": label, "classification": origin["classification"],
          "archive_sha256": origin["archive_sha256"], "previous_versions": "retained"})


def publish_deb(args):
    which = host()
    require((which["id"], which["version"], which["architecture"], which["system"]) ==
            ("debian", "13", "x86_64", "Linux") and os.geteuid() != 0,
            "Debian 13 amd64 headless builder required")
    require(run("dpkg", "--print-architecture") == "amd64", "unexpected dpkg architecture")
    parent, dest = new_output(args.output)
    with tempfile.TemporaryDirectory(prefix=".bundle-deb-", dir=parent) as tmp:
        work = Path(tmp)
        archive, profile, origin = load_pinned(args, work)
        upstream = work/"upstream"
        materialize(archive, profile, upstream)
        output = work/"output"
        output.mkdir()
        stage_a, stage_b = work/"root-a", work/"root-b"
        version = write_stage(stage_a, upstream, origin)
        require(write_stage(stage_b, upstream, origin) == version, "Debian versions differ")
        package_name = f"fakelog-bundle_{version}_amd64.deb"
        package = output/package_name
        second = work/"second.deb"
        deb_build(stage_a, package, origin["source_date_epoch"])
        deb_build(stage_b, second, origin["source_date_epoch"])
        require(sha(package) == sha(second), "independent Debian staging produced different bytes")
        report = qualify(package, work, version, profile, origin)
        report.update({"schema": 1, "package": package_name, "sha256": sha(package),
                       "size_bytes": package.stat().st_size, "origin": origin,
                       "scope": "debian13-amd64-headless-local-rc"})
        emit(report, output/"host-package-report.json")
        emit(origin, output/"release-origin.json")
        no_replace(output, dest)
    emit({"schema": 1, "package": package_name, "sha256": report["sha256"], "scope": report["scope"]})


def xdg_data_home():
    selected = Path(os.environ.get("XDG_DATA_HOME", "."))
    if selected.is_absolute():
        return selected
    home = Path(os.environ.get("HOME", "."))
    require(home.is_absolute(), "absolute HOME or XDG_DATA_HOME is required")
    return home / ".local/share"


def text_regular(path):
    # Inspect one bounded file; do not follow a final link or open a device.
    fd = os.open(path, os.O_PATH | os.O_NOFOLLOW)
    try:
        meta = os.fstat(fd)
        require(stat.S_ISREG(meta.st_mode) and 0 <= meta.st_size <= MAX_TEXT,
                "unexpected or oversized XDG record")
        with open(f"/proc/self/fd/{fd}", "rb") as f:
            raw = f.read(MAX_TEXT + 1)
        require(len(raw) == meta.st_size, "XDG record changed while reading")
        return raw.decode("utf-8")
    finally:
        os.close(fd)


def targets(text):
    """Recognize the restricted quoting used for the real Bundle executable."""
    for line in text.splitlines():
        if not line.startswith(("Exec=", "TryExec=", "X-Bundle-Managed-CLI=")):
            continue
        value = line.split("=", 1)[1]
        if value.startswith('"'):
            match = re.fullmatch(r'"([^"]+)"(?:[ \t].*)?', value)
        else:
            match = re.match(r"([^ \t]+)(?:[ \t]|$)", value)
        token = match[1] if match else ""
        if not token or any(c in UNSAFE_EXEC for c in token) or not Path(token).is_absolute():
            yield None
        else:
            yield token


def launcher_references(old, data):
    require(old.is_absolute(), "supply the absolute old CLI path as seen by current_exe")
    original = old.resolve()
    results = {"desktop_references": 0, "receipt_references": 0,
               "pending_retarget_references": 0, "unresolved_records": 0}
    locations = ((data/"applications", ".desktop", "desktop_references"),
                 (data/"bundle-desktop/receipts-v1", ".json", "receipt_references"))
    count = 0
    pending_matches = set()
    backup_suffix = ".retarget-v1-backup"
    for directory, suffix, key in locations:
        if not directory.exists():
            if directory.is_symlink():
                results["unresolved_records"] += 1
            continue
        try:
            entries = sorted(directory.iterdir())
        except OSError:
            results["unresolved_records"] += 1
            continue
        for p in entries:
            backup_name = p.name.removeprefix(".").removesuffix(backup_suffix)
            backup = (suffix == ".desktop" and p.name == "." + backup_name + backup_suffix
                      and backup_name.startswith("os-medusa-app-")
                      and ENTRY_NAMES.fullmatch(backup_name) is not None)
            if p.suffix != suffix and not backup:
                continue
            count += 1
            require(count <= 10_000, "too many XDG records to check safely")
            pending_name = p.name.removesuffix(".retarget-v1.json")
            pending = suffix == ".json" and p.name.endswith(".retarget-v1.json") and (
                pending_name.startswith("os-medusa-app-") and ENTRY_NAMES.fullmatch(pending_name) is not None)
            known = ENTRY_NAMES.fullmatch(p.stem) is not None or pending or backup
            if suffix == ".json" and not known:
                continue
            try:
                text = text_regular(p)
                if suffix == ".json":
                    value = evidence.strict_json(text)
                    if pending:
                        require(isinstance(value, dict) and set(value) == {"version", "id", "old_entry", "new_entry"}
                                and type(value["version"]) is int and value["version"] == 1
                                and all(isinstance(value[k], str) for k in ("id", "old_entry", "new_entry")),
                                "unsupported Bundle shortcut refresh journal")
                        text = value["old_entry"] + "\n" + value["new_entry"]
                    else:
                        require(isinstance(value, dict) and value.get("version") == 1
                                and isinstance(value.get("entry"), str)
                                and (value.get("handler") is None or isinstance(value["handler"], str)),
                                "unsupported Bundle XDG receipt")
                        text = value["entry"] + "\n" + (value["handler"] or "")
                commands = list(targets(text))
                if any(token is not None and (token == str(old) or Path(token).resolve() == original)
                       for token in commands):
                    if pending or backup:
                        pending_matches.add(pending_name if pending else backup_name)
                    else:
                        results[key] += 1
                elif backup or (known and (not commands or None in commands)):
                    # A reserved backup is an incomplete operation even when
                    # its prior executable cannot be matched to this path.
                    results["unresolved_records"] += 1
            except (OSError, ValueError, TypeError, UnicodeError, RuntimeError):
                if known or suffix == ".desktop":
                    results["unresolved_records"] += 1
    # Executable app adapters are independently invocable, even if a menu
    # entry/receipt was manually removed. Inspect only this CLI's path-keyed
    # namespace, without following links. Never open or run adapter contents.
    results["app_executable_references"] = 0
    base = data / "bundle-desktop/launchers-v1"
    for cli in {old, original}:
        scope = base / hashlib.sha256(os.fsencode(cli)).hexdigest()
        try:
            blocked = False
            for directory in (base.parent, base, scope):
                try:
                    if not stat.S_ISDIR(directory.lstat().st_mode):
                        results["unresolved_records"] += 1
                        blocked = True
                        break
                except FileNotFoundError:
                    blocked = True
                    break
            if blocked:
                continue
            pending_dirs = [(scope, 0)]
            while pending_dirs:
                directory, depth = pending_dirs.pop()
                with os.scandir(directory) as children:
                    for entry in children:
                        count += 1
                        require(count <= 10_000, "too many XDG records to check safely")
                        if entry.is_dir(follow_symlinks=False) and depth < 2:
                            pending_dirs.append((Path(entry.path), depth + 1))
                        elif entry.is_file(follow_symlinks=False):
                            results["app_executable_references"] += 1
                        else:
                            results["unresolved_records"] += 1
        except OSError:
            results["unresolved_records"] += 1
    results["pending_retarget_references"] = len(pending_matches)
    return {"schema": 1, "scope": "current_user_xdg_data_home", **results,
            "status": "REVIEW_REQUIRED" if any(results.values()) else "NO_REFERENCE_FOUND",
            "deleted_or_retargeted": False}


def load_artifact_release(args, work):
    archive, profile, origin = load_pinned(args, work, include_lock=True)
    stage = work / "upstream"
    materialize(archive, profile, stage)
    tool = fit.sdk_tool(origin, profile)
    return stage / "bundle", tool


def artifact_preflight(args):
    require(sys.platform == "linux", "artifact preflight requires Linux")
    require(fit.app_id(args.expected_id) and all(fit.hex256(v) for v in (
        args.expected_bundle_sha256, args.expected_bundle_digest, args.expected_publisher, args.expected_sdk_sha256)),
        "explicit app ID and all whole SHA-256, Bundle digest and publisher pins are required")
    report = fit.pinned_report(args.sdk_report, args.expected_sdk_sha256)
    parent = fit.scratch_outside_xdg(Path(os.environ.get("TMPDIR") or "/tmp"))
    with tempfile.TemporaryDirectory(prefix="bundle-artifact-fit-", dir=parent) as tmp:
        work = Path(tmp)
        env = fit.process_env(work)
        package = work / "app.bundle"
        size = fit.snapshot_package(args.package, package, args.expected_bundle_sha256)
        cli, tool = load_artifact_release(args, work)
        artifact = fit.cli_identity(cli, package, run, env)
        require(artifact["app_id"] == args.expected_id, "verified Bundle app ID mismatch")
        fit.expected(args.expected_bundle_digest, artifact["bundle_digest"], "verified Bundle digest")
        fit.expected(args.expected_publisher, artifact["publisher_sha256"], "verified Bundle publisher")
        require(run(cli, "verify", package, env=env) ==
                f'OK (trusted Ed25519 publisher {artifact["publisher_sha256"]})',
                "verified Bundle publisher is not pinned in current trust")
        artifact.update(bundle_sha256=args.expected_bundle_sha256, size_bytes=size)
        entry, paths = fit.verify_bound(report, tool, artifact)
        passive = preflight(cli, env=env, loader=check("NOT_APPLICABLE", "use_artifact_entrypoint_loader"))
        status, checks = fit.evaluate(report["inventory"], report["dynamic_loading_observation"], entry, paths, passive)
    emit({"schema": 1, "scope": "debian13_amd64_artifact_preflight", "status": status, "host": passive["host"],
          "artifact": artifact, "tool": tool, "sdk_report_sha256": args.expected_sdk_sha256,
          "checks": checks, "sdk_evidence": "separately_pinned_not_part_of_bundle_signature",
          "payload_execution": "NOT_RUN", "mount": "NOT_RUN", "permissions": "NOT_CHECKED"})
    return 0 if status == "READY_FOR_SMOKE" else 2


def build_sdk_sample(args):
    require(sys.platform == "linux" and platform.machine() == "x86_64", "publisher sample requires Linux amd64")
    # This command builds checked-in, authored C sample sources; it does not
    # accept or execute a caller-provided AppDir, build script or artifact.
    parent, destination = new_output(args.output)
    fit.scratch_outside_xdg(parent)
    with tempfile.TemporaryDirectory(prefix=".bundle-sdk-publisher-", dir=parent) as tmp:
        work = Path(tmp)
        cli, tool = load_artifact_release(args, work)
        env = fit.process_env(work)
        home = work / "publisher"
        home.mkdir(mode=0o700)
        for name in ("DATA", "STATE", "CACHE", "CONFIG"):
            env[f"XDG_{name}_HOME"] = str(home / name.lower())
        env.update(HOME=str(home), BUNDLE_CLI=str(cli), CC="/usr/bin/cc")
        example = HERE.parent / "examples/sdk/build.sh"
        sample = work / "sample"
        kind = "org.example.SdkStatic" if args.kind == "static" else "org.example.SdkShared"
        run("/bin/sh", example, args.kind, sample, env=env)
        inventory_path = sample / (kind + ".dependencies.json")
        inventory = fit.pinned_report(inventory_path, sha(inventory_path))
        output = work / "output"
        output.mkdir(mode=0o700)
        package = output / "app.bundle"
        run(cli, "sign", sample / (kind + ".bundle"), args.sign_key, "-o", package, env=env)
        artifact = fit.cli_identity(cli, package, run, env)
        artifact.update(bundle_sha256=sha(package), size_bytes=package.stat().st_size)
        _, paths = fit.sdk_objects(inventory, artifact)
        report = {"schema": 1, "scope": fit.SCOPE, "artifact": artifact, "tool": tool, "inventory": inventory,
                  "dynamic_loading_observation": fit.dynamic_observation(sample / "AppDir", paths)}
        bound = output / "artifact-sdk.json"
        emit(report, bound)
        pin = sha(bound)
        no_replace(output, destination)
    emit({"schema": 1, "scope": "local_authored_sdk_sample", "artifact": artifact,
          "sdk_report_sha256": pin, "tool": tool, "trust_imported": False})


def release_options(p):
    p.add_argument("--release-root", type=Path, required=True)
    p.add_argument("--descriptor", default="release-evidence.json")
    p.add_argument("--schema-dir", type=Path)
    p.add_argument("--expected-sha256", required=True)
    p.add_argument("--commit", required=True)
    p.add_argument("--tree", required=True)


class HostArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        if self.prog.endswith(" preflight-bundle"):
            self.print_usage(sys.stderr)
            self.exit(1, f"{self.prog}: error: {message}\n")
        super().error(message)


def main():
    os.umask(0o022)
    parser = HostArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="operation", required=True)
    for mode in ("layout", "deb"):
        p = sub.add_parser(mode)
        release_options(p)
        p.add_argument("--root" if mode == "layout" else "--output", type=Path, required=True)
    p = sub.add_parser("preflight")
    p.add_argument("cli", type=Path)
    p.add_argument("--json", action="store_true", required=True)
    p = sub.add_parser("preflight-bundle")
    p.add_argument("package", type=Path)
    p.add_argument("--sdk-report", type=Path, required=True)
    for name in ("bundle-sha256", "sdk-sha256", "id", "bundle-digest", "publisher"):
        p.add_argument("--expected-" + name, required=True)
    p.add_argument("--json", action="store_true", required=True)
    release_options(p)
    p = sub.add_parser("build-sdk-sample")
    p.add_argument("kind", choices=("static", "shared"))
    p.add_argument("--sign-key", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    release_options(p)
    p = sub.add_parser("references")
    p.add_argument("old_cli", type=Path)
    p.add_argument("--json", action="store_true", required=True)
    args = parser.parse_args()
    try:
        if args.operation == "preflight":
            require(args.cli.is_absolute(), "preflight requires an absolute local CLI path")
            emit(preflight(args.cli))
        elif args.operation == "preflight-bundle":
            return artifact_preflight(args)
        elif args.operation == "build-sdk-sample":
            build_sdk_sample(args)
        elif args.operation == "references":
            result = launcher_references(args.old_cli, xdg_data_home())
            emit(result)
            return int(result["status"] != "NO_REFERENCE_FOUND")
        elif args.operation == "layout":
            publish_layout(args)
        else:
            publish_deb(args)
    except (OSError, ValueError, RuntimeError, KeyError, IndexError, TypeError, ImportError,
            RecursionError, tarfile.TarError, EOFError, subprocess.SubprocessError) as e:
        print(f"host package: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
