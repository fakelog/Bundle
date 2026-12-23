#!/usr/bin/env python3
"""Prevent selected local build roots appearing in authored C++ release ELF."""
import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zlib

import release_build_evidence as build
import release_evidence as release

ALIASES = {"checkout": "/__bundle_build_source__", "stage": "/__bundle_build_stage__",
           "home": "/__bundle_build_home__", "qt_sdk": "/__bundle_qt_sdk__"}
BEFORE = b"\x00\t\r\n \"'=:;([{<>,"
AFTER = BEFORE + b"/)]}"
ELF_LENGTH = 20
BLOCK = 64 * 1024


class PrivacyError(ValueError):
    def __init__(self, code, hits=None):
        super().__init__(code)
        self.code = code
        self.hits = hits or {}


def need(ok, code):
    if not ok:
        raise PrivacyError(code)


@dataclass(frozen=True)
class Prefix:
    kind: str
    path: bytes


@dataclass(frozen=True)
class Qt:
    flags: tuple
    roots: tuple


def normalized(path):
    raw = os.fsencode(path)
    need(path.is_absolute() and ".." not in path.parts and len(raw) <= 4096
         and not any(b < 32 or b == 127 or b == ord("=") for b in raw),
         "invalid_absolute_path")
    return path


def directory(path, kind):
    path = normalized(path)
    try:
        real = normalized(path.resolve(strict=True))
        # Never map arbitrary top-level or system-wide roots. A named SDK such
        # as /opt/Qt/6.8.2 is distinct from stock /usr below.
        for p in (path, real):
            need(len(p.parts) > 2 and p.parts[1] not in {"proc", "sys", "dev", "etc"}
                 and p not in {Path("/usr/local"), Path("/usr/include"), Path("/usr/lib"),
                               Path("/usr/lib64"), Path("/usr/share"), Path("/var/tmp")}
                 and not any(p.is_relative_to(a) for a in map(Path, ALIASES.values())),
                 f"unsupported_{kind}_root")
        info = real.stat()
        need(stat.S_ISDIR(info.st_mode), f"invalid_{kind}_root")
        if kind == "stage":
            need(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
                 "stage_must_be_private")
        return real
    except OSError as exc:
        raise PrivacyError(f"invalid_{kind}_root") from exc


def build_prefixes(checkout, stage, home, sdk_roots=()):
    by_path = {}
    for kind, forms in (("checkout", (checkout,)), ("stage", (stage,)),
                        ("home", (home,)), ("qt_sdk", sdk_roots)):
        for given in forms:
            resolved = directory(given, kind)
            for p in (given, resolved):
                raw = os.fsencode(p)
                need(raw not in by_path or by_path[raw] == kind, "ambiguous_build_roots")
                by_path[raw] = kind
    return tuple(Prefix(k, p) for p, k in sorted(by_path.items(), key=lambda x: (len(x[0]), x[0])))


def compiler_maps(prefixes):
    # Match directory boundaries; GCC applies its last matching rule, so
    # nested names from longest/most specific prefixes must be last.
    return ["-ffile-prefix-map=" + os.fsdecode(p.path) + "/=" + ALIASES[p.kind] + "/"
            for p in prefixes]


def pkg_flags():
    try:
        output = subprocess.check_output(["pkg-config", "--cflags", "--libs", "Qt6Widgets"],
                                         stderr=subprocess.DEVNULL, timeout=20)
        need(len(output) <= 128_000, "qt_pkg_config_output_invalid")
        return tuple(shlex.split(os.fsdecode(output)))
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        raise PrivacyError("qt_pkg_config_unavailable") from exc


def include_directories(flags):
    args = iter(flags)
    for token in args:
        if token in {"-I", "-isystem"}:
            arg = next(args, None)
            need(arg is not None, "qt_pkg_config_output_invalid")
        elif token.startswith("-I"):
            arg = token[2:]
        elif token.startswith("-isystem"):
            arg = token[len("-isystem"):]
        else:
            continue
        yield normalized(Path(arg))


def qt():
    flags = pkg_flags()
    explicit = os.environ.get("BUNDLE_QT_SDK_ROOT")
    sysroot = os.environ.get("PKG_CONFIG_SYSROOT_DIR")
    roots = tuple(Path(p) for p in (explicit, sysroot if sysroot != "/" else None) if p)
    resolved = {directory(p, "qt_sdk") for p in roots}
    need(len(resolved) <= 1, "conflicting_qt_sdk_roots")

    for relative in (Path("QtCore/qglobal.h"), Path("QtWidgets/QWidget")):
        headers = set()
        for entry in include_directories(flags):
            for h in (entry / relative, entry / relative.name if entry.name == relative.parent.name else None):
                if h is not None and h.is_file():
                    target = h.resolve(strict=True)
                    if roots:
                        need(any(h.is_relative_to(r) for r in (*roots, *resolved))
                             and any(target.is_relative_to(r / "include") or
                                     target.is_relative_to(r / "usr/include") for r in resolved),
                             "qt_headers_outside_selected_sdk")
                    else:
                        need(h.is_relative_to("/usr/include") and target.is_relative_to("/usr/include"),
                             "dedicated_qt_sdk_root_required")
                    headers.add(target)
        need(len(headers) == 1, "qt_header_identity_missing_or_ambiguous")
    return Qt(flags, roots)


def qt_prefixes(checkout, stage):
    return build_prefixes(checkout, stage, Path(os.environ["HOME"]), qt().roots)


def scan_stream(source, prefixes, *, first=b"", chunk_size=BLOCK, limit=release.FILE_LIMIT):
    """Digest the entire same stream and count only boundary-delimited matches."""
    need(0 < chunk_size <= 1024 * 1024, "invalid_scan_chunk")
    hits = dict.fromkeys(sorted({p.kind for p in prefixes}), 0)
    expected = max((len(p.path) for p in prefixes), default=0)
    count, hashed = 0, hashlib.sha256()
    carry, first_start = b"", 0

    def measure(data, stop):
        for prefix in prefixes:
            pos = first_start
            while (i := data.find(prefix.path, pos)) != -1 and i < stop:
                end = i + len(prefix.path)
                if (i == 0 or data[i - 1] in BEFORE) and (end == len(data) or data[end] in AFTER):
                    hits[prefix.kind] += 1
                pos = i + 1

    chunk = first or source.read(min(chunk_size, limit + 1))
    while chunk:
        count += len(chunk)
        need(count <= limit, "elf_exceeds_scan_limit")
        hashed.update(chunk)
        data = carry + chunk
        stop = max(first_start, len(data) - expected)
        measure(data, stop)
        carry = data[max(0, stop - 1):]
        first_start = int(stop > 0)
        chunk = source.read(min(chunk_size, limit - count + 1))
    measure(carry, len(carry))
    if any(hits.values()):
        raise PrivacyError("known_build_prefix_in_elf", hits)
    return {"sha256": hashed.hexdigest(), "size_bytes": count, "hits": hits}


def check_header(header):
    need(len(header) == ELF_LENGTH and header[:7] == b"\x7fELF\x02\x01\x01" and
         header[18:20] == b"\x3e\0", "expected_linux_x86_64_elf")


def inspect_elf(binary, prefixes):
    with release.Kit(binary.parent) as container, container.file(binary.name) as (f, info):
        check_header(first := f.read(ELF_LENGTH))
        record = scan_stream(f, prefixes, first=first)
        need(record["size_bytes"] == info.st_size, "elf_changed_during_scan")
        return record


def checked_flags(flags):
    for i, token in enumerate(flags):
        need(not token.startswith(("@", "-ffile-prefix-map", "-fmacro-prefix-map", "-fdebug-prefix-map",
                                   "-fcanon-prefix-map", "-fno-canon-prefix-map")),
             "conflicting_cxx_prefix_flags")
        macro = (flags[i + 1] if i + 1 < len(flags) else "") if token == "-D" else token[2:]
        need(not (token.startswith("-D") and macro.split("=", 1)[0] in {"NDEBUG", "QT_NO_DEBUG"})
             and token not in {"-s", "--strip-all", "--strip-debug"}
             and not (token.startswith("-Wl,") and
                      {"-s", "--strip-all", "--strip-debug"} & set(token.split(","))),
             "cxx_flags_would_hide_build_diagnostics")
    return flags


def trusted_args(name):
    try:
        flags = shlex.split(os.environ.get(name, ""))
    except ValueError as exc:
        raise PrivacyError("invalid_cxx_flags") from exc
    return checked_flags(flags)


def selected_compiler():
    compiler = shutil.which(os.environ.get("CXX", "c++"))
    need(compiler is not None, "cxx_compiler_unavailable")
    # Pin argv[0] to the selection cwd without resolving a launcher symlink
    # or normalizing intervening "..". The compile cwd is the private stage.
    return str(Path(compiler).absolute())


def selected_compiler_record(compiler):
    """Record only the selected driver/launcher and a tightly parsed version."""
    version_argv = ["-dumpfullversion", "-dumpversion"]
    record = {"launcher_sha256": "UNKNOWN", "reported_version": "UNKNOWN",
              "version_argv": version_argv}
    try:
        path = Path(compiler).resolve(strict=True)
        with path.open("rb") as stream:
            info = os.fstat(stream.fileno())
            if stat.S_ISREG(info.st_mode) and 0 < info.st_size <= 128 * 1024**2:
                record["launcher_sha256"] = hashlib.file_digest(stream, "sha256").hexdigest()
    except OSError:
        pass

    def limit_stdout():
        resource.setrlimit(resource.RLIMIT_FSIZE, (256, 256))

    try:
        with tempfile.TemporaryFile() as stdout:
            result = subprocess.run([compiler, *version_argv], check=False, stdin=subprocess.DEVNULL,
                                    stdout=stdout, stderr=subprocess.DEVNULL, timeout=15,
                                    preexec_fn=limit_stdout)
            stdout.seek(0)
            observed = stdout.read(257).strip()
        if result.returncode == 0 and re.fullmatch(rb"[0-9]{1,4}(?:\.[0-9]{1,4}){0,3}", observed):
            record["reported_version"] = observed.decode("ascii")
    except (OSError, subprocess.SubprocessError):
        pass
    return record


def compile_qt(checkout, stage, output, sources, *, manager=False, record_compiler=False):
    selection = qt()
    prefixes = build_prefixes(checkout, stage, Path(os.environ["HOME"]), selection.roots)
    need(sources, "no_cpp_sources")
    checkout_real, stage_real = checkout.resolve(strict=True), stage.resolve(strict=True)
    for p in sources:
        p = normalized(p)
        need(p.is_file() and p.suffix == ".cpp"
             and any(p.is_relative_to(r) for r in (checkout, checkout_real, stage, stage_real))
             and any(p.resolve(strict=True).is_relative_to(r) for r in (checkout_real, stage_real)),
             "source_outside_build_roots")
    need(normalized(output).parent.resolve(strict=True).is_relative_to(stage_real)
         and not os.path.lexists(output), "expected_new_private_output")
    release.path_parts(output.name)
    flags = {n: trusted_args(n) for n in ("CPPFLAGS", "CXXFLAGS", "LDFLAGS", "LDLIBS")}
    checked_flags(selection.flags)
    compiler = selected_compiler()
    cwd = checkout / "gui" if manager else output.parent
    cmd = [compiler, *flags["CPPFLAGS"], *flags["CXXFLAGS"], *compiler_maps(prefixes),
           "-std=c++17", "-fPIC", *(("-I.", "-I..") if manager else ()), *sources,
           *flags["LDFLAGS"], "-o", output, *selection.flags, *flags["LDLIBS"]]
    done = False
    try:
        subprocess.run(cmd, check=True, cwd=cwd, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=240)
        record = inspect_elf(output, prefixes)
        if record_compiler:
            record["compiler"] = selected_compiler_record(compiler)
        done = True
        return prefixes, record
    except subprocess.SubprocessError as exc:
        raise PrivacyError("private_qt_compile_failed") from exc
    finally:
        # Only clean this compiler's previously absent file in our private stage.
        if not done and output.is_file() and not output.is_symlink():
            output.unlink()


def archived_manager(stage, name, prefixes, expected):
    inv = build.stage_inventory(stage / "staged" / name)
    elf = {p: inv["files"][p] for p in build.BINARIES["desktop"]}
    need(all(elf["bundle-manager"][k] == expected[k] for k in ("sha256", "size_bytes")),
         "staged_manager_differs_from_private_build")

    def inspect(source, first):
        # validate_archive binds the exact 20-byte ELF prefix and streamed member
        # to the inventory; scanning and hashing below consume the same bytes.
        observed = scan_stream(source, prefixes, first=first)
        need(all(observed[k] == expected[k] for k in ("sha256", "size_bytes")),
             "archived_manager_differs_from_private_build")
        return {k: observed[k] for k in ("sha256", "size_bytes")}

    with release.Kit(stage) as kit:
        release.validate_archive(kit, f"artifacts/{name}.tar.gz",
                                 {"name": name, "stage": inv, "elf": elf},
                                 manager_inspector=inspect)


def manager_sources(checkout):
    try:
        stdout = subprocess.check_output(["make", "--no-print-directory", "-s", "-C",
                                          checkout / "gui", "bundle-release-sources"],
                                         stderr=subprocess.DEVNULL, timeout=30)
    except subprocess.SubprocessError as exc:
        raise PrivacyError("manager_source_list_unavailable") from exc
    names = stdout.decode("ascii").splitlines()
    need(0 < len(names) <= 64 and len(set(names)) == len(names) and
         all(re.fullmatch(r"[a-zA-Z0-9_-]+\.cpp", s) for s in names), "invalid_manager_source_list")
    return [checkout / "gui" / n for n in names]


def desktop_archive(checkout, stage, name, epoch):
    need(re.fullmatch(r"bundle-desktop-[0-9][A-Za-z0-9.+-]{0,63}-linux-x86_64", name)
         and re.fullmatch(r"[0-9]{1,20}", epoch), "invalid_desktop_archive_coordinates")
    directory(stage, "stage")
    dest = stage / "staged" / name
    archive = stage / "artifacts" / (name + ".tar.gz")
    need(dest.is_dir() and not dest.is_symlink() and not os.path.lexists(dest / "bundle-manager")
         and not os.path.lexists(archive), "expected_new_desktop_archive")
    with tempfile.TemporaryDirectory(prefix=".manager-", dir=stage) as work:
        binary = Path(work) / "bundle-manager"
        prefixes, report = compile_qt(checkout, stage, binary, manager_sources(checkout), manager=True)
        with binary.open("rb") as f, (dest / "bundle-manager").open("xb") as out:
            shutil.copyfileobj(f, out)
            os.fchmod(out.fileno(), 0o755)
        try:
            subprocess.run(["bash", checkout / "ci/archive-tree.sh", dest, archive, epoch],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=240)
        except subprocess.SubprocessError as exc:
            raise PrivacyError("desktop_archive_build_failed") from exc
        archived_manager(stage, name, prefixes, report)
        return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    cmds = p.add_subparsers(dest="command", required=True)
    for command in ("compile-qt", "desktop-archive"):
        m = cmds.add_parser(command)
        m.add_argument("--checkout", type=Path, required=True)
        m.add_argument("--stage", type=Path, required=True)
        if command == "compile-qt":
            m.add_argument("--output", type=Path, required=True)
            m.add_argument("--record-compiler", action="store_true")
            m.add_argument("sources", nargs="+", type=Path)
        else:
            m.add_argument("--name", required=True)
            m.add_argument("--epoch", required=True)
    a = p.parse_args()
    try:
        record = (compile_qt(a.checkout, a.stage, a.output, a.sources,
                             record_compiler=a.record_compiler)[1] if a.command == "compile-qt"
                  else desktop_archive(a.checkout, a.stage, a.name, a.epoch))
        output = {"scope": "known_local_build_roots_only", "status": "PASS",
                  "prefix_counts": record["hits"]}
        if "compiler" in record:
            output["compiler"] = record["compiler"]
        print(json.dumps(output, sort_keys=True))
        return 0
    except PrivacyError as exc:
        print(json.dumps({"status": "FAIL", "reason": exc.code, "prefix_counts": exc.hits},
                          sort_keys=True), file=sys.stderr)
    except (OSError, ValueError, TypeError, RuntimeError, KeyError, EOFError,
            subprocess.SubprocessError, tarfile.TarError, zlib.error):
        print('{"status":"FAIL","reason":"private_build_input_or_archive_unreadable"}', file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
