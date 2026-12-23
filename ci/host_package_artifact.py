"""Passive, bounded evaluation of separately pinned publisher SDK evidence."""
from contextlib import contextmanager
import hashlib
import hmac
import os
from pathlib import Path
import posixpath
import re
import resource
import stat
import subprocess

from host_preflight import check
from release_evidence import strict_json

SCOPE = "separately_pinned_publisher_sdk_evidence"
ABI = ("ELF64", "Advanced Micro Devices X86-64", "little endian")
REPORT_MAX = 16 << 20
READER_MAX = 1 << 20
LOADER = "ld-linux-x86-64.so.2"
LIBS = frozenset(("libc.so.6", "libm.so.6", "libpthread.so.0", "libdl.so.2", "librt.so.1",
                  "libresolv.so.2", "libutil.so.1", "libgcc_s.so.1", "libstdc++.so.6", LOADER))
VERSION = re.compile(r"(?:GLIBC|GLIBCXX|CXXABI)_[A-Za-z0-9_.]+\Z")


def need(test, message):
    if not test:
        raise ValueError(message)


def hex256(value):
    return isinstance(value, str) and re.fullmatch("[a-f0-9]{64}", value) is not None


def app_id(value):
    return isinstance(value, str) and len(value) <= 255 and re.fullmatch(
        r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*", value) is not None


def expected(want, got, field):
    need(hex256(want) and hex256(got) and hmac.compare_digest(want, got), field + " mismatch")


@contextmanager
def regular(path, limit):
    # Check type before opening for I/O so device or FIFO paths aren't read.
    fd = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        meta = os.fstat(fd)
        need(stat.S_ISREG(meta.st_mode) and 0 < meta.st_size <= limit,
             "expected a bounded, nonempty regular file (not a link)")
        with open(f"/proc/self/fd/{fd}", "rb") as source:
            yield source, meta.st_size
    finally:
        os.close(fd)


def pinned_report(path, pin):
    with regular(path, REPORT_MAX) as (f, size):
        body = f.read(REPORT_MAX + 1)
    need(len(body) == size, "SDK report changed while reading")
    expected(pin, hashlib.sha256(body).hexdigest(), "whole SDK report SHA-256")
    return strict_json(body)


def snapshot_package(path, out, pin):
    with regular(path, 4 << 30) as (source, size), out.open("xb") as dest:
        count, whole = 0, hashlib.sha256()
        while block := source.read(1 << 20):
            count += len(block)
            need(count <= size, "artifact grew while reading")
            dest.write(block)
            whole.update(block)
    need(count == size, "artifact shrank while reading")
    expected(pin, whole.hexdigest(), "whole Bundle SHA-256")
    return size


def scratch_outside_xdg(path):
    candidate = path.resolve(strict=True)
    home = Path(os.environ.get("HOME") or str(Path.home()))
    defaults = [home / name for name in (".local/share", ".local/state", ".cache", ".config")]
    defaults.append(Path("/run/user") / str(os.getuid()))
    overrides = [Path(value) for name in ("DATA_HOME", "STATE_HOME", "CACHE_HOME", "CONFIG_HOME", "RUNTIME_DIR")
                 if (value := os.environ.get("XDG_" + name)) and Path(value).is_absolute()]
    ancestors = set()
    for directory in (candidate, *candidate.parents):
        meta = directory.stat()
        ancestors.add((meta.st_dev, meta.st_ino))
    for root in defaults + overrides:
        resolved = root.resolve()
        need(not candidate.is_relative_to(resolved), "scratch or output must be outside XDG roots")
        if resolved.exists():
            meta = resolved.stat()
            need((meta.st_dev, meta.st_ino) not in ancestors, "scratch or output must be outside XDG roots")
    return candidate


def process_env(scratch):
    env = dict(os.environ, LC_ALL="C", TMPDIR=str(scratch))
    for name in tuple(env):
        if name.startswith(("LD_", "BASH_FUNC_")) or name in ("BASH_ENV", "ENV"):
            env.pop(name)
    return env


def cli_identity(cli, package, run, env):
    # inspect checks the full package and signature, verify checks current pin.
    lines = run(cli, "inspect", package, env=env).splitlines()
    need(len(lines) == 3 and lines[0].startswith("sha256=")
         and lines[1].startswith("publisher-sha256="), "a verified signed Bundle is required")
    digest = lines[0].removeprefix("sha256=")
    publisher = lines[1].removeprefix("publisher-sha256=")
    details = re.fullmatch(r"v2 x86_64 erofs offset=[0-9]+ size=[0-9]+ (\{.*\})", lines[2])
    need(details is not None and hex256(digest) and hex256(publisher), "unsupported Bundle identity")
    manifest = strict_json(details[1])
    need(app_id(manifest.get("id")) and isinstance(manifest.get("entrypoint"), str),
         "invalid verified Bundle manifest")
    return {"app_id": manifest["id"], "bundle_digest": digest,
            "publisher_sha256": publisher, "entrypoint": manifest["entrypoint"]}


def sdk_tool(origin, profile):
    return {"source": origin["subject"]["source"], "cargo_lock_sha256": origin["cargo_lock_sha256"],
            "target": origin["subject"]["target"], "release_descriptor_sha256": origin["descriptor_sha256"],
            "cli_sha256": profile["stage"]["files"]["bundle"]["sha256"],
            "runtime_sha256": profile["stage"]["files"]["bundle-runtime"]["sha256"]}


def relative(path):
    need(isinstance(path, dict) and set(path) in ({"display"}, {"display", "unix_hex"}),
         "invalid SDK path record")
    value = path["display"]
    need(isinstance(value, str) and len(value) <= 4096 and "\0" not in value
         and all(p not in ("", ".", "..") for p in value.split("/")), "invalid SDK relative path")
    if "unix_hex" in path:
        raw = path["unix_hex"]
        need(isinstance(raw, str) and re.fullmatch(r"(?:[0-9a-f]{2}){1,4096}", raw)
             and all(p not in (b"", b".", b"..") and b"\0" not in p for p in bytes.fromhex(raw).split(b"/")),
             "invalid SDK raw path")
    return tuple(sorted(path.items()))


def sdk_objects(inv, artifact):
    need(isinstance(inv, dict) and type(inv.get("schema")) is int and inv["schema"] == 1
         and inv.get("scope") == "static_inventory_not_loader_resolution" and inv.get("app_id") == artifact["app_id"]
         and inv.get("temporary_id") is False and inv.get("app_id_source") in ("manifest", "explicit")
         and type(inv.get("partial")) is bool, "SDK inventory identity or schema mismatch")
    ent, objects = inv.get("entrypoint"), inv.get("objects")
    need(isinstance(ent, dict) and ent.get("declared") == artifact["entrypoint"]
         and ent.get("kind") in ("elf", "script", "other", "unknown"), "SDK entrypoint identity mismatch")
    entry_path = relative(ent["resolved"])
    need(isinstance(objects, list) and len(objects) <= 128, "SDK object count exceeds limit")
    paths = {}
    for item in objects:
        need(isinstance(item, dict) and item.get("kind") == "elf", "invalid SDK object")
        ident = relative(item["path"])
        need(ident not in paths, "duplicate SDK object")
        paths[ident] = item
        need(all(isinstance(item.get(k), str) and 0 < len(item[k]) <= 200 for k in
                 ("class", "architecture", "byte_order", "elf_type"))
             and (item["interpreter"] is None or isinstance(item["interpreter"], str))
             and type(item.get("version_requirements_complete")) is bool, "invalid ABI metadata")
        for key in ("runpath", "rpath"):
            values = item[key]
            need(values is None or isinstance(values, list) and len(values) <= 256
                 and all(isinstance(v, dict) and v.get("kind") in
                         ("origin_relative", "outside_appdir", "absolute", "empty", "unsupported")
                         for v in values), "invalid SDK search metadata")
        deps, needed, versions = (item[k] for k in ("dependencies", "needed", "version_requirements"))
        need(all(isinstance(v, list) and len(v) <= 256 for v in (deps, needed, versions)),
             "invalid SDK dependencies")
        need(all(isinstance(d, dict) and d.get("status") in ("unknown", "host_candidate", "bundled_candidate")
                 and isinstance(d.get("name"), str) and type(d.get("candidate_count")) is int
                 and 0 <= d["candidate_count"] <= 128 and isinstance(d.get("candidates"), list)
                 and len(d["candidates"]) == min(d["candidate_count"], 8) for d in deps)
             and [d["name"] for d in deps] == needed, "inconsistent SDK dependencies")
        for dep in deps:
            for candidate in dep["candidates"]:
                relative(candidate)
        need(all(isinstance(v, dict) and isinstance(v.get("library"), str) and isinstance(v.get("name"), str)
                 and VERSION.fullmatch(v["name"]) for v in versions), "invalid SDK ABI version requirements")
    entry = paths.get(entry_path)
    need(inv["partial"] or ent["kind"] != "elf" or entry is not None, "SDK ELF entrypoint missing")
    return entry if ent["kind"] == "elf" else None, paths


def verify_bound(report, tool, artifact):
    need(isinstance(report, dict)
         and set(report) == {"schema", "scope", "tool", "artifact", "inventory", "dynamic_loading_observation"}
         and type(report["schema"]) is int and report["schema"] == 1 and report["scope"] == SCOPE,
         "unsupported bound SDK report")
    need(report["tool"] == tool, "bound SDK tool/source/lock identity mismatch")
    need(report["artifact"] == artifact, "bound SDK artifact identity mismatch")
    need(report["dynamic_loading_observation"] in ("observed", "not_observed_static_scan", "unknown"),
         "invalid dynamic loading observation")
    return sdk_objects(report["inventory"], artifact)


def limits():
    for item, cap in ((resource.RLIMIT_FSIZE, READER_MAX), (resource.RLIMIT_CORE, 0),
                      (resource.RLIMIT_CPU, 2), (resource.RLIMIT_AS, 256 << 20)):
        resource.setrlimit(item, (cap, cap))


def elf_output(path, flag):
    with regular(path, 64 << 20) as (f, _), os.fdopen(os.memfd_create("bundle-fit-stdout", os.MFD_CLOEXEC), "w+b") as out, \
            os.fdopen(os.memfd_create("bundle-fit-stderr", os.MFD_CLOEXEC), "w+b") as err:
        p = subprocess.run(["/usr/bin/readelf", "--wide", flag, "/proc/self/fd/0"], stdin=f, stdout=out, stderr=err,
                           env={"LC_ALL": "C"}, cwd="/", preexec_fn=limits, timeout=4)
        out.seek(0)
        data = out.read(READER_MAX)
        need(p.returncode == 0 and len(data) < READER_MAX and os.fstat(err.fileno()).st_size == 0,
             "bounded readelf check incomplete")
        return data.decode("utf-8")


def dynamic_observation(appdir, paths):
    unknown = not paths
    for path in paths:
        record = dict(path)
        if "unix_hex" in record:
            unknown = True
            continue
        try:
            output = elf_output(appdir / record["display"], "--symbols")
            unknown |= "Symbol table " not in output
            if re.search(r"^\s*\d+:\s+[0-9a-fA-F]+\s+\d+\s+\S+\s+\S+\s+\S+\s+\S+\s+"
                         r"(?:dlopen|dlmopen|dlsym|dlvsym)(?:@|\s|$)", output, re.M):
                return "observed"
        except (OSError, ValueError, subprocess.SubprocessError):
            unknown = True
    return "unknown" if unknown else "not_observed_static_scan"


def meets_abi(item):
    return (item["class"], item["architecture"], item["byte_order"]) == ABI


def projected_elf(path, host_root=Path("/")):
    # /lib and /lib64 are synthetic aliases in the current inner runtime.
    # Apply them also after encountering a link; don't call host realpath.
    pieces = path.lstrip("/").split("/")
    for _ in range(12):
        if pieces[:1] in (["lib"], ["lib64"]):
            pieces[:1] = ["usr", "lib"]
        need(len(pieces) > 2 and pieces[:2] == ["usr", "lib"] and all(p not in ("", ".", "..") for p in pieces),
             "outside the supported inner library projection")
        for i in range(3, len(pieces) + 1):
            point = host_root.joinpath(*pieces[:i])
            if stat.S_ISLNK(point.lstat().st_mode):
                target = os.readlink(point)
                base = target if target.startswith("/") else "/" + "/".join(pieces[:i-1]) + "/" + target
                pieces = posixpath.normpath(base + "/" + "/".join(pieces[i:])).strip("/").split("/")
                break
        else:
            with regular(point, 64 << 20) as (f, _):
                hdr = f.read(64)
                need(len(hdr) == 64 and hdr[:7] == b"\x7fELF\x02\x01\x01" and hdr[18:20] == b"\x3e\x00",
                     "unrecognized projected ELF ABI")
            return point
    raise ValueError("inner symlink traversal limit")


def loader(entry, host_root=Path("/")):
    if entry is None:
        return check("UNKNOWN", "no_supported_host_or_elf_entrypoint")
    interp = entry["interpreter"]
    if entry["elf_type"] not in ("EXEC", "DYN"):
        return check("UNKNOWN", "elf_entrypoint_executable_type_unconfirmed")
    if interp is None and not entry["needed"] and entry["elf_type"] == "EXEC":
        return check("NOT_APPLICABLE", "no_interpreter_or_direct_dynamic_dependencies")
    if interp not in {f"{prefix}/{LOADER}" for prefix in ("/lib64", "/lib", "/usr/lib", "/usr/lib/x86_64-linux-gnu")}:
        return check("UNKNOWN", "unsupported_or_unconfirmed_interpreter")
    try:
        projected_elf(interp, host_root)
        return check("PASS", "projected_glibc_loader_present_and_abi_matches")
    except (FileNotFoundError, NotADirectoryError):
        return check("BLOCKED", "projected_lib64_loader_missing" if interp.startswith("/lib64/")
                     else "projected_glibc_loader_missing")
    except (OSError, ValueError):
        return check("UNKNOWN", "projected_loader_unreadable_or_abi_unrecognized")


def definitions(path):
    active, found = False, set()
    for line in elf_output(path, "--version-info").splitlines():
        if re.match(r"Version .* section ", line):
            active = line.startswith("Version definition section ")
        if active and (m := re.search(r"\bName: (\S+)", line)) and VERSION.fullmatch(m[1]):
            found.add(m[1])
    need(found, "no recognized version definitions in projected host ELF")
    return found


def dependencies(paths):
    cached, unknown = {}, set()
    for item in paths.values():
        if not item["version_requirements_complete"]:
            unknown.add("incomplete_elf_version_requirements")
        if any(s["kind"] != "origin_relative" for k in ("runpath", "rpath") for s in (item[k] or [])):
            unknown.add("unsupported_library_search_segments")
        wanted = {}
        for version in item["version_requirements"]:
            wanted.setdefault(version["library"], set()).add(version["name"])
        for dep in item["dependencies"]:
            name = dep["name"]
            requested = wanted.pop(name, set())
            if dep["status"] == "bundled_candidate":
                choice = dep["candidates"]
                candidate = paths.get(relative(choice[0])) if len(choice) == 1 else None
                if candidate is None or candidate["elf_type"] != "DYN" or not meets_abi(candidate):
                    unknown.add("bundled_candidate_not_confirmed")
                if requested:
                    unknown.add("bundled_version_definitions_not_in_sdk")
            elif dep["status"] != "host_candidate" or name not in LIBS:
                unknown.add("unknown_or_unsupported_library")
            else:
                if name not in cached:
                    try:
                        cached[name] = definitions(projected_elf(f"/usr/lib/x86_64-linux-gnu/{name}"))
                    except (OSError, ValueError, subprocess.SubprocessError):
                        cached[name] = None
                if cached[name] is None:
                    unknown.add("projected_multiarch_library_abi_unconfirmed")
                elif not requested <= cached[name]:
                    return check("BLOCKED", "known_projected_library_lacks_required_abi_versions")
        if wanted:
            unknown.add("unmapped_library_version_requirements")
    if unknown:
        return {**check("UNKNOWN", "dependency_resolution_not_confirmed"), "details": sorted(unknown)}
    return check("PASS", "direct_static_sdk_candidates_and_known_host_abi_checked")


def evaluate(inv, dynamic, entry, paths, passive):
    in_scope = passive["checks"]["host_profile"]["status"] == "PASS"
    checks = {key: passive["checks"][key] for key in ("host_profile", "fuse", "runtime_doctor")}
    checks["architecture"] = (check("UNKNOWN", "host_or_entrypoint_abi_not_confirmed")
        if not in_scope or entry is None else
        check("BLOCKED", "entrypoint_elf_class_architecture_or_byte_order_mismatch") if not meets_abi(entry) else
        check("UNKNOWN", "additional_object_abi_unconfirmed") if any(not meets_abi(o) for o in paths.values()) else
        check("PASS", "entrypoint_and_inventory_linux_amd64_elf64_little_endian"))
    abi_ok = checks["architecture"]["status"] == "PASS"
    checks["runtime_loader_layout"] = loader(entry if abi_ok else None)
    checks["dependencies"] = (dependencies(paths) if abi_ok and not inv["partial"] else
                              check("UNKNOWN", "sdk_inventory_or_abi_incomplete"))
    if inv["partial"]:
        scope = check("UNKNOWN", "partial_sdk_inventory")
    elif inv["entrypoint"]["kind"] != "elf":
        scope = check("UNKNOWN", "script_or_other_entrypoint_not_statically_qualified")
    elif dynamic == "observed":
        scope = check("UNKNOWN", "dynamic_loading_symbols_observed")
    elif dynamic != "not_observed_static_scan":
        scope = check("UNKNOWN", "incomplete_dynamic_loading_symbol_observation")
    else:
        scope = check("PASS", "static_check_no_named_dynamic_loading_symbols_observed")
    checks["sdk_scope"] = scope
    states = {r["status"] for r in checks.values()}
    status = ("BLOCKED" if "BLOCKED" in states else "READY_FOR_SMOKE"
              if states <= {"PASS", "NOT_APPLICABLE"} else "UNKNOWN")
    return status, checks
