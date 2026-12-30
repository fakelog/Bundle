#!/usr/bin/env python3
"""Digest-pinned local release/fixture preflight and disposable VM pilot."""
import argparse
from contextlib import ExitStack, redirect_stdout
import hashlib
import io
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import zlib

import portability_evidence as portable
import release_evidence as release

SCOPES = ["release_archive_read", "static_verify", "static_mount", "static_execute",
          "bundled_verify", "bundled_mount", "bundled_execute",
          "qt_verify", "qt_mount", "qt_execute", "kde_wayland",
          "documents_portal", "gtk_gnome", "appimage_comparison", "flatpak_comparison"]
STATUSES = {"PASS", "FAIL", "NOT_RUN"}
MAIN = "cachyos"
SECONDARY = {"debian", "fedora", "arch", "ubuntu"}
HOST_TOOLS = ("erofsfuse", "fusermount3", "kwin_wayland", "wayland-info", "kstart",
              "kbuildsycoca6", "desktop-file-validate", "update-desktop-database",
              "update-mime-database", "dbus-run-session")
REPO = Path(__file__).resolve().parent.parent
PORTAL_ID = "org.example.PilotPortal"
PORTAL_NAME = PORTAL_ID + ".bundle"
VERSION = re.compile(r"[0-9][A-Za-z0-9_.+-]{0,63}\Z")
META = 128_000
# Retaining raw bytes forbids the free-form version renderings tolerated by the
# projection. Match known producer labels followed by a short version token.
RETAINED_VERSION = (r"[0-9]{1,8}(?:\.[0-9]{1,8}){1,4}"
                    r"(?:[-~]?(?:alpha|beta|pre|rc)[0-9]{1,4}"
                    r"|[-+~][0-9]{1,8}(?:\.(?:fc|deb)?[0-9]{1,8}){0,3})?")
RETAINED_PREFIX = {
    "bundle": r"bundle ",
    "bwrap": r"(?:bwrap|bubblewrap) ",
    "erofsfuse": r"erofsfuse (?:\(erofs-utils\) |version: )?",
    "fusermount3": r"fusermount3 (?:version: )?",
    "mkfs.erofs": r"mkfs\.erofs (?:\(erofs-utils\) |version: )?",
    "qt": "",
    "kwin_wayland": r"(?:kwin_wayland|kwin) ",
    "libc": r"glibc ",
}


class EvidenceError(ValueError):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def need(condition, code):
    if not condition:
        raise EvidenceError(code)


def bounded_record(kit, name, expected):
    need(release.valid_hex(expected), "invalid_independent_digest")
    observed = kit.record(name)
    need(observed["sha256"] == expected, "pinned_artifact_sha256_mismatch")
    return observed


def release_input(args):
    expected = release.descriptor_coordinates(args.git_commit, args.git_tree, release.TARGET, args.profile)
    try:
        with release.Kit(args.release_dir) as kit:
            raw, digest = kit.metadata(args.descriptor)
            need(digest["sha256"] == args.descriptor_sha256, "release_descriptor_sha256_mismatch")
            check = SimpleNamespace(
                descriptor=args.descriptor, expected_sha256=args.descriptor_sha256,
                require_production=False, check_archive=True)
            with redirect_stdout(io.StringIO()):
                release.verify(check, kit, expected, None)
            doc = release.strict_json(raw)
            content, info = kit.metadata(doc["build"])
            need(info == doc["files"][doc["build"]], "build_report_changed_after_verification")
            profile = release.strict_json(content)["profiles"][args.profile]
            return doc, profile, doc["archive"]
    except EvidenceError:
        raise
    except (OSError, ValueError, KeyError, IndexError, TypeError, EOFError,
            tarfile.TarError, zlib.error) as exc:
        raise EvidenceError("release_evidence_missing_invalid_or_mismatched") from exc


def fixture_input(args, expected, profile):
    try:
        with release.Kit(args.fixtures) as kit:
            raw, d = kit.metadata("fixture-manifest.json", META)
            need(d["sha256"] == args.fixture_manifest_sha256, "fixture_manifest_sha256_mismatch")
            doc = release.strict_json(raw)
            filenames = {portable.filename(k) for k in portable.FIXTURES}
            need(type(doc["schema"]) is int and doc["schema"] == 2
                 and set(doc) == {"schema", "source", "builder", "tools", "fixtures"},
                 "unknown_fixture_schema")
            need(doc["source"] == expected["source"], "fixture_source_mismatch")
            portable.check_host(doc["builder"], "builder")
            need(set(doc["fixtures"]) == filenames, "fixture_set_mismatch")
            need(doc["tools"] == {n: profile["elf"][n]["sha256"] for n in portable.TOOLS},
                 "fixture_cli_runtime_mismatch")
            for name, digest in doc["fixtures"].items():
                bounded_record(kit, name, digest)
            return doc
    except EvidenceError:
        raise
    except (OSError, ValueError, KeyError, IndexError, TypeError) as exc:
        raise EvidenceError("fixture_evidence_missing_or_invalid") from exc


def host():
    distro = platform.freedesktop_os_release()
    def allowed(value):
        return value if isinstance(value, str) and VERSION.fullmatch(value) else "unknown"
    value = distro.get("VERSION_ID") or distro.get("BUILD_ID")
    return {
        "id": distro["ID"] if re.fullmatch("[a-z0-9._-]{1,64}", distro["ID"]) else "unknown",
        "version": allowed(value), "kernel": allowed(platform.release()),
        "architecture": platform.machine() if platform.machine() in {"x86_64", "aarch64"} else "other",
        "system": platform.system() if platform.system() in {"Linux", "Darwin"} else "other",
    }


def local_fuse():
    try:
        return stat.S_ISCHR(os.stat("/dev/fuse").st_mode) and os.access("/dev/fuse", os.R_OK | os.W_OK)
    except OSError:
        return False


def cli_runnable_host(host, os_id, fuse, helpers, bwrap):
    supported = (host["system"] == "Linux" and host["architecture"] == "x86_64" and
                 host["id"] == os_id)
    return {"supported_host": supported, "fuse_device_accessible": fuse,
            "bwrap_available": bwrap, "helpers": helpers,
            "disposable_vm_required": True}


def debian_preflight(path, machine):
    # Explicitly selected B output; report is not a source of permission to run.
    try:
        with release.Kit(path.parent) as kit:
            doc = release.strict_json(kit.metadata(path.name, META)[0])
        need(type(doc.get("schema")) is int and doc["schema"] == 1
             and doc.get("profile") == "debian13-amd64-headless", "debian_preflight_schema_mismatch")
        actual = doc["host"]
        need({k: actual[k] for k in ("id", "architecture", "system", "kernel", "version")}
             == machine and actual["id"] == "debian" and actual["version"] == "13",
             "debian_preflight_host_mismatch")
        keys = {"host_profile", "doctor_pack", "fuse", "runtime_loader_layout", "runtime_doctor"}
        need(keys <= set(doc["checks"]), "debian_preflight_fields_missing")
        status = {k: doc["checks"][k]["status"] for k in keys}
        need(set(status.values()) <= {"PASS", "BLOCKED", "UNKNOWN", "OUT_OF_SCOPE"},
             "debian_preflight_status_mismatch")
        need(doc["packaging_status"] in {"PASS", "BLOCKED", "UNKNOWN"} and
             doc["runtime_status"] in {"BLOCKED", "READY_FOR_SMOKE", "UNKNOWN"},
             "debian_preflight_summary_mismatch")
        return {"profile": doc["profile"], "packaging_status": doc["packaging_status"],
                "runtime_status": doc["runtime_status"], "checks": status}
    except EvidenceError:
        raise
    except (ValueError, OSError, KeyError, TypeError) as exc:
        raise EvidenceError("debian_preflight_missing_or_invalid") from exc


def copy_pinned(kit, source, out, expected):
    digest = hashlib.sha256()
    with kit.file(source) as (data, info), out.open("xb") as dest:
        need(info.st_size <= release.FILE_LIMIT, "oversized_input")
        count = 0
        while chunk := data.read(1024 * 1024):
            count += len(chunk)
            need(count <= info.st_size, "input_changed_during_copy")
            digest.update(chunk)
            dest.write(chunk)
    need(count == info.st_size and digest.hexdigest() == expected, "input_changed_during_copy")


def stage_release_tools(args, work, descriptor, profile, archive):
    # Copy exactly the checked bytes into a private, new, short-lived directory.
    # Never use extractall, follow links, restore archived uid/mode, or execute a .bundle directly.
    output = work / "bin"
    output.mkdir(mode=0o700)
    local = work / "release.tar.gz"
    with release.Kit(args.release_dir) as kit:
        copy_pinned(kit, archive, local, descriptor["files"][archive]["sha256"])
    found = set()
    with tarfile.open(local, mode="r:gz") as tar:
        for member in tar:
            expected_root = PurePosixPath(member.name).parent.as_posix()
            name = PurePosixPath(member.name).name
            if expected_root != profile["name"] or name not in profile["elf"]:
                continue
            need(member.isfile() and name not in found, "invalid_release_elf_member")
            f = tar.extractfile(member)
            need(f is not None, "unreadable_release_elf_member")
            path = output / name
            with f, path.open("xb") as to:
                shutil.copyfileobj(f, to, length=1024 * 1024)
            need(path.stat().st_size == profile["elf"][name]["size_bytes"]
                 and portable.read_sha(path) == profile["elf"][name]["sha256"],
                 "release_elf_digest_mismatch")
            path.chmod(0o700)
            found.add(name)
    need(found == set(profile["elf"]), "release_elf_set_missing")
    return output / "bundle"


def stage_inputs(args, work, descriptor, profile, archive, fixtures):
    cli = stage_release_tools(args, work, descriptor, profile, archive)
    portable_dir = work / "fixtures"
    portable_dir.mkdir(mode=0o700)
    with release.Kit(args.fixtures) as kit:
        copy_pinned(kit, "fixture-manifest.json", portable_dir / "fixture-manifest.json",
                    args.fixture_manifest_sha256)
        for name, sha in fixtures["fixtures"].items():
            copy_pinned(kit, name, portable_dir / name, sha)
    if args.portal_package is not None:
        with release.Kit(args.portal_package.parent) as kit:
            copy_pinned(kit, args.portal_package.name, work / PORTAL_NAME, args.portal_sha256)
    return cli, portable_dir


def call(argv, *, env=None):
    try:
        return subprocess.run(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              check=False, timeout=540, env=env).returncode
    except (OSError, subprocess.SubprocessError):
        return 1


def retained_report(work, row):
    """Read the same bounded raw evidence that the projection will consume."""
    try:
        with release.Kit(work) as kit:
            raw, _ = kit.metadata("portability.json", META)
        observed = release.strict_json(raw.decode("utf-8"))
        portable.keys(observed, {"schema", "fixture_schema", "manifest_sha256", "source",
                                "runner", "mode", "host", "versions", "tools", "fixtures",
                                "checks", "desktop"}, "retained report")
        need(type(observed["schema"]) is int and observed["schema"] == 1
             and type(observed["fixture_schema"]) is int and observed["fixture_schema"] == 2,
             "portability_evidence_invalid")
        expected = row["subject"]["source"]
        for key in ("source", "runner"):
            portable.keys(observed[key], {"commit", "tree"}, "retained revision")
            need(observed[key] == expected, "portability_evidence_invalid")
        need(release.valid_hex(observed["manifest_sha256"])
             and observed["manifest_sha256"] == row["fixture_manifest_sha256"]
             and observed["mode"] == "desktop", "portability_evidence_invalid")
        portable.valid_hashes(observed["tools"], portable.TOOLS, "retained tools")
        names = {portable.filename(k) for k in portable.FIXTURES}
        portable.valid_hashes(observed["fixtures"], names, "retained fixtures")
        need(observed["tools"] == row["release_tools"]
             and observed["fixtures"] == row["fixtures"], "portability_evidence_invalid")

        machine = observed["host"]
        portable.check_host(machine, "retained host")
        need(VERSION.fullmatch(machine["kernel"]), "portability_evidence_invalid")
        version = machine["version"]
        if version in {"unversioned", "rolling", "unknown"}:
            # Existing host() uses 'unknown' when VERSION_ID/BUILD_ID is absent
            # or is a non-numeric known marker. Do not recycle arbitrary text.
            version = "unknown"
        else:
            need(VERSION.fullmatch(version), "portability_evidence_invalid")
        need(machine | {"version": version} == row["host"], "portability_evidence_invalid")

        versions = observed["versions"]
        portable.keys(versions, set(portable.VERSIONS), "retained versions")
        need(versions["bundle"] is not None, "portability_evidence_invalid")
        need(all(v is None or (isinstance(v, str) and
                 re.fullmatch(RETAINED_PREFIX[k] + RETAINED_VERSION, v))
                 for k, v in versions.items()), "portability_evidence_invalid")
        portable.keys(observed["checks"], names, "retained gates")
        need(observed["desktop"] in STATUSES, "portability_evidence_invalid")
        for stages in observed["checks"].values():
            portable.keys(stages, portable.GATES, "retained fixture gate")
            need(all(isinstance(v, str) and v in STATUSES for v in stages.values()),
                 "portability_evidence_invalid")
        return raw, observed
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
        raise EvidenceError("portability_evidence_invalid") from exc


def private_results_dir(path):
    # Anchor every path component with O_NOFOLLOW, not just the last component.
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        for part in path.parts[1:]:
            new = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = new
        meta = os.fstat(fd)
        need(meta.st_uid == os.geteuid() and stat.S_IMODE(meta.st_mode) == 0o700,
             "portability_evidence_output_invalid")
        return fd
    except BaseException:
        os.close(fd)
        raise


def xdg_roots():
    home = Path.home()
    personal = {
        "XDG_DATA_HOME": home / ".local/share",
        "XDG_STATE_HOME": home / ".local/state",
        "XDG_CONFIG_HOME": home / ".config",
        "XDG_CACHE_HOME": home / ".cache",
        "XDG_RUNTIME_DIR": Path("/run/user") / str(os.geteuid()),
    }
    for key, default in personal.items():
        yield default
        selected = Path(os.environ.get(key, ""))
        if selected.is_absolute():
            yield selected
    for key, default in (("XDG_DATA_DIRS", "/usr/local/share:/usr/share"),
                         ("XDG_CONFIG_DIRS", "/etc/xdg")):
        for value in os.environ.get(key, default).split(":"):
            p = Path(value)
            if p.is_absolute():
                yield p


def require_absent(name, fd):
    try:
        os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise EvidenceError("portability_evidence_output_exists")


class RetainedEvidence:
    def __init__(self, path, protected):
        self.path = path
        self.protected = protected
        self.fd = None
        self.raw = None

    def check_scope(self):
        # Also compare ancestor identities: lexical exclusion alone misses
        # a separately named path to a protected directory.
        parent = self.path.parent.resolve(strict=True)
        ancestors = {identity(p.stat()) for p in (parent, *parent.parents)}
        for root in self.protected:
            resolved = root.resolve()
            need(not parent.is_relative_to(resolved), "portability_evidence_output_invalid")
            try:
                actual = identity(resolved.stat())
            except FileNotFoundError:
                continue
            need(actual not in ancestors, "portability_evidence_output_invalid")

    def __enter__(self):
        try:
            need(self.path.is_absolute() and self.path.name and ".." not in self.path.parts,
                 "portability_evidence_output_invalid")
            self.fd = private_results_dir(self.path.parent)
            self.check_scope()
            require_absent(self.path.name, self.fd)
            return self
        except (ValueError, OSError, RuntimeError) as exc:
            if self.fd is not None:
                self.__exit__()
            if isinstance(exc, EvidenceError):
                raise
            raise EvidenceError("portability_evidence_output_invalid") from exc

    def __exit__(self, *exc):
        os.close(self.fd)
        self.fd = None

    def unchanged_parent(self):
        current = private_results_dir(self.path.parent)
        try:
            need(identity(os.fstat(current)) == identity(os.fstat(self.fd)),
                 "portability_evidence_output_invalid")
        finally:
            os.close(current)
        self.check_scope()

    def publish(self):
        need(self.raw is not None, "portability_evidence_invalid")
        temp = ".bundle-portability-" + secrets.token_hex(16)
        fd = self.fd
        linked = False
        created = False
        own = None
        try:
            self.unchanged_parent()
            require_absent(self.path.name, fd)
            with os.fdopen(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                   0o600, dir_fd=fd), "wb") as f:
                created = True
                own = identity(os.fstat(f.fileno()))
                os.fchmod(f.fileno(), 0o600)
                f.write(self.raw)
                f.flush()
                os.fsync(f.fileno())
                self.unchanged_parent()
                # Link the checked inode, not a subsequently replaced temp
                # pathname. The /proc source is our still-open descriptor.
                os.link(f"/proc/self/fd/{f.fileno()}", self.path.name, dst_dir_fd=fd,
                        follow_symlinks=True)
                linked = True
                self.unchanged_parent()
            self.unlink_ours(temp, own)
            created = False
            os.fsync(fd)
        except (OSError, ValueError, RuntimeError) as exc:
            if linked:
                # Never touch a preexisting or substituted destination.
                self.unlink_ours(self.path.name, own)
            if isinstance(exc, EvidenceError):
                raise
            if isinstance(exc, FileExistsError):
                raise EvidenceError("portability_evidence_output_exists") from exc
            raise EvidenceError("portability_evidence_publish_failed") from exc
        finally:
            if created:
                self.unlink_ours(temp, own)

    def unlink_ours(self, name, own):
        try:
            target = os.stat(name, dir_fd=self.fd, follow_symlinks=False)
            if identity(target) == own:
                os.unlink(name, dir_fd=self.fd)
        except FileNotFoundError:
            pass


def identity(info):
    return info.st_dev, info.st_ino


def collect_runtime(repo, args, work, row, cli, fixtures, retention=None):
    report_file = work / "portability.json"
    rc = call(["bash", repo / "ci/portability.sh", "check", cli, fixtures, "--desktop",
               "--manifest-sha256", args.fixture_manifest_sha256, "--evidence", report_file])
    if retention is None:
        need(report_file.is_file(), "runtime_attempt_produced_no_evidence")
        observed = release.strict_json(report_file.read_bytes())
    else:
        raw, observed = retained_report(work, row)
    need(observed["schema"] == 1 and observed["fixture_schema"] == 2
         and observed["source"] == row["subject"]["source"]
         and observed["runner"] == row["subject"]["source"]
         and observed["manifest_sha256"] == row["fixture_manifest_sha256"]
         and observed["fixtures"] == row["fixtures"]
         and observed["tools"] == row["release_tools"]
         and observed["host"]["id"] == row["host"]["id"]
         and observed["host"]["kernel"] == row["host"]["kernel"]
         and observed["mode"] == "desktop", "unbound_runtime_evidence")
    row["versions"] = filter_versions(observed["versions"])
    for kind in ("Static", "Bundled", "Qt"):
        for gate in ("verify", "mount", "execute"):
            v = observed["checks"][portable.filename(kind)][gate]
            need(v in STATUSES, "bad_runtime_gate_status")
            row["gates"][f"{kind.lower()}_{gate}"] = v
    need(observed["desktop"] in STATUSES, "bad_desktop_gate_status")
    row["gates"]["kde_wayland"] = observed["desktop"]
    if rc or not all(row["gates"][k] == "PASS" for k in (
            "static_verify", "static_mount", "static_execute", "bundled_verify",
            "bundled_mount", "bundled_execute", "qt_verify", "qt_mount", "qt_execute", "kde_wayland")):
        row["reason"] = "runtime_or_desktop_gate_failed"
        return "FAIL"
    if retention is not None:
        need(all(stages["inspect"] == "PASS" for stages in observed["checks"].values()),
             "portability_evidence_invalid")
    if args.portal_package is None:
        row["reason"] = "portal_fixture_not_supplied"
        return "NOT_RUN"
    port = call(["bash", repo / "ci/pilot-portal.sh", cli, work / PORTAL_NAME])
    row["gates"]["documents_portal"] = "FAIL" if port else "PASS"
    if port:
        row["reason"] = "documents_portal_gate_failed"
        return "FAIL"
    if retention is not None:
        need(release.valid_hex(args.portal_sha256), "portability_evidence_invalid")
        retention.raw = raw
    return "PASS"


def filter_versions(values):
    safe = {}
    for label in portable.VERSIONS:
        s = values.get(label)
        # Allow short product/version renderings, never paths or host/user fields.
        safe[label] = s if isinstance(s, str) and re.fullmatch(r"[A-Za-z0-9() ._+:-]{1,100}", s) else None
    return safe


def qualify(args):
    repo = args.repo.resolve()
    machine = host()
    os_id = args.secondary_os if args.role == "secondary" else MAIN
    need((args.role == "primary" and args.secondary_os is None) or
         (args.role == "secondary" and os_id in SECONDARY), "invalid_pilot_role")
    helpers = {tool: shutil.which(tool) is not None for tool in HOST_TOOLS}
    capabilities = cli_runnable_host(machine, os_id, local_fuse(), helpers, os.access("/usr/bin/bwrap", os.X_OK))
    capabilities["portal_accessibility"] = (
        any(os.access(p, os.X_OK) for p in ("/usr/lib/xdg-desktop-portal", "/usr/libexec/xdg-desktop-portal")) and
        any(os.access(p, os.X_OK) for p in ("/usr/lib/xdg-desktop-portal-kde", "/usr/libexec/xdg-desktop-portal-kde")) and
        shutil.which("python3") is not None and importlib.util.find_spec("gi") is not None)
    row = {"schema": 1, "protocol": "bundle-byo-pilot/v1", "role": args.role,
           "host": machine, "expected_os": os_id, "capabilities": capabilities, "versions": {},
           "subject": None, "release_classification": None, "release_descriptor_sha256": (
               args.descriptor_sha256 if release.valid_hex(args.descriptor_sha256) else None),
           "fixture_manifest_sha256": (
               args.fixture_manifest_sha256 if release.valid_hex(args.fixture_manifest_sha256) else None),
           "archive_sha256": None,
           "fixtures": {}, "release_tools": {}, "portal_sha256": (
               args.portal_sha256 if release.valid_hex(args.portal_sha256) else None), "gates": dict.fromkeys(SCOPES, "NOT_RUN"),
           "status": "NOT_RUN", "reason": "plan_read_only", "changed_host_configuration": False,
           "kernel_network_isolation_proven": False, "payloads_started": False}
    try:
        need((args.portal_sha256 is None) == (args.portal_package is None), "incomplete_portal_fixture_pin")
        need(release.valid_hex(args.descriptor_sha256)
             and release.valid_hex(args.fixture_manifest_sha256), "invalid_independent_digest")
        desc, prof, archive = release_input(args)
        row["subject"] = desc["subject"]
        row["release_classification"] = desc["classification"]
        row["archive_sha256"] = desc["files"][archive]["sha256"]
        row["gates"]["release_archive_read"] = "PASS"
        fx = fixture_input(args, desc["subject"], prof)
        row["fixtures"] = fx["fixtures"]
        row["release_tools"] = fx.get("tools", {})
        if args.portal_package is not None:
            with release.Kit(args.portal_package.parent) as kit:
                bounded_record(kit, args.portal_package.name, args.portal_sha256)
        if args.host_preflight is not None:
            row["host_distribution_preflight"] = debian_preflight(args.host_preflight, machine)
        reasons = []
        if not capabilities["supported_host"]:
            reasons.append("unsupported_host_for_role")
        if not capabilities["fuse_device_accessible"]:
            reasons.append("fuse_missing_or_inaccessible")
        if not capabilities["bwrap_available"] or not all(helpers.values()):
            reasons.append("required_tools_missing")
        if row.get("host_distribution_preflight", {}).get("runtime_status") == "BLOCKED":
            reasons.append("debian_distribution_runtime_blocked")
        if args.portal_package is not None and not capabilities["portal_accessibility"]:
            reasons.append("portal_tools_missing")
        if os.geteuid() == 0:
            reasons.append("requires_unprivileged_user")
        if reasons:
            return row | {"status": "BLOCKED", "reason": reasons[0], "blockers": reasons}
        if args.mode == "plan":
            return row
        if not args.ack_disposable_vm:
            return row | {"status": "BLOCKED", "reason": "disposable_vm_not_confirmed"}
        actual = portable.revisions(repo)
        if actual != desc["subject"]["source"] or subprocess.check_output(
                ["git", "-C", repo, "status", "--porcelain"]).strip():
            return row | {"status": "BLOCKED", "reason": "runner_requires_exact_clean_git_tree"}
        dest = getattr(args, "retain_portability_evidence", None)
        with ExitStack() as closing:
            with tempfile.TemporaryDirectory(prefix="bundle-pilot-") as temp:
                work = Path(temp)
                retention = None
                if dest is not None:
                    input_parents = tuple(p.parent for p in (args.portal_package, args.host_preflight)
                                          if p is not None)
                    retention = closing.enter_context(RetainedEvidence(
                        dest, (repo, REPO, args.release_dir, args.fixtures, work,
                               *input_parents, *xdg_roots()),
                    ))
                cli, fxdir = stage_inputs(args, work, desc, prof, archive, fx)
                row["payloads_started"] = None  # attempted only; per-application proof below
                runtime_args = (repo, args, work, row, cli, fxdir)
                row["status"] = (collect_runtime(*runtime_args) if retention is None else
                                 collect_runtime(*runtime_args, retention=retention))
                row["payloads_started"] = (None if not any(row["gates"][k] == "PASS" for k in (
                    "static_execute", "bundled_execute", "qt_execute")) else True)
            if row["status"] == "PASS":
                if retention is not None:
                    need(row["gates"]["release_archive_read"] == "PASS"
                         and row["gates"]["documents_portal"] == "PASS",
                         "portability_evidence_invalid")
                    retention.publish()
                row["reason"] = f"scoped_{args.role}_gates_pass"
            return row
    except EvidenceError as e:
        return row | {"status": "FAIL", "reason": e.code}
    except (ValueError, OSError, KeyError, IndexError, TypeError, subprocess.SubprocessError, tarfile.TarError) as exc:
        return row | {"status": "FAIL", "reason": "missing_or_invalid_" + (
            "runtime_report" if row["payloads_started"] is not False else "input")}


class RetainPath(argparse.Action):
    def __call__(self, parser, namespace, value, option_string=None):
        # Do not reproduce an operator path in argument diagnostics.
        if namespace.mode != "run":
            parser.error("--retain-portability-evidence requires run")
        if getattr(namespace, self.dest) is not None:
            parser.error("--retain-portability-evidence may only be supplied once")
        setattr(namespace, self.dest, value)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="mode", required=True)
    for action in ("plan", "run"):
        m = sub.add_parser(action)
        m.set_defaults(mode=action)  # The subparser action sees its own namespace.
        m.add_argument("--release-dir", required=True, type=Path)
        m.add_argument("--descriptor", default="release-evidence.json")
        m.add_argument("--descriptor-sha256", required=True)
        m.add_argument("--git-commit", required=True)
        m.add_argument("--git-tree", required=True)
        m.add_argument("--profile", choices=["cli", "desktop"], default="cli")
        m.add_argument("--fixtures", required=True, type=Path)
        m.add_argument("--fixture-manifest-sha256", required=True)
        m.add_argument("--repo", type=Path, default=REPO)
        m.add_argument("--role", choices=["primary", "secondary"], default="primary")
        m.add_argument("--secondary-os")
        m.add_argument("--host-preflight", type=Path)
        m.add_argument("--portal-package", type=Path)
        m.add_argument("--portal-sha256")
        if action == "run":
            m.add_argument("--ack-disposable-vm", action="store_true")
        m.add_argument("--retain-portability-evidence", type=Path, metavar="NEW_PATH",
                       action=RetainPath,
                       help=("save exact portability JSON only after all scoped gates pass"
                             if action == "run" else argparse.SUPPRESS))
    args = ap.parse_args()
    try:
        result = qualify(args)
        print(json.dumps(result, indent=2, sort_keys=True))
        return {"PASS": 0, "NOT_RUN": 0 if args.mode == "plan" else 2,
                "BLOCKED": 2, "FAIL": 1}[result["status"]]
    except EvidenceError as exc:
        print(json.dumps({"schema": 1, "status": "FAIL", "reason": exc.code}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
