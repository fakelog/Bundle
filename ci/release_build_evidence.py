#!/usr/bin/env python3
"""Path-free framework-independent inventory for a staged Bundle build."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys

TARGET = "x86_64-unknown-linux-musl"
SOURCE_KEYS = {"commit", "tree", "source_date_epoch"}
BINARIES = {"cli": {"bundle", "bundle-runtime"},
            "desktop": {"bundle", "bundle-runtime", "bundle-manager"}}
GIT_ID = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})\Z")
SHA256 = re.compile(r"[a-f0-9]{64}\Z")


def need(condition, why):
    if not condition:
        raise ValueError(why)


def output(argv):
    return subprocess.check_output(argv, text=True).strip()


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def source(repo):
    git = ["git", "-C", str(repo)]
    result = {"commit": output([*git, "rev-parse", "HEAD"]),
              "tree": output([*git, "rev-parse", "HEAD^{tree}"]),
              "source_date_epoch": int(os.environ.get("SOURCE_DATE_EPOCH")
                                       or output([*git, "show", "-s", "--format=%ct", "HEAD"]))}
    validate_source(result)
    return result


def validate_source(obj):
    need(isinstance(obj, dict) and set(obj) == SOURCE_KEYS
         and all(isinstance(obj[k], str) and GIT_ID.fullmatch(obj[k]) for k in ("commit", "tree"))
         and type(obj["source_date_epoch"]) is int and obj["source_date_epoch"] >= 0,
         "invalid source descriptor")


def file_record(path):
    st = path.lstat()
    need(stat.S_ISREG(st.st_mode), "expected a regular nonsymlink build output")
    return {"sha256": digest(path), "size_bytes": st.st_size,
            "mode": f"{stat.S_IMODE(st.st_mode):04o}"}


def stage_inventory(path):
    need(path.is_dir() and not path.is_symlink(), "missing stage tree")
    members, dirs = {}, {}
    for p in sorted(path.rglob("*")):
        name = p.relative_to(path).as_posix()
        st = p.lstat()
        if stat.S_ISDIR(st.st_mode):
            dirs[name] = f"{stat.S_IMODE(st.st_mode):04o}"
        else:
            members[name] = file_record(p)
    return {"directories": dirs, "files": members}


def tool_record(name, *flags, tokenize=True):
    location = shutil.which(name)
    need(location is not None, f"missing required compiler/tool: {Path(name).name}")
    tool = Path(location).resolve()
    ver = output([str(tool), *flags])
    return {"sha256": digest(tool), "version": ver.splitlines()[0] if tokenize else ver}


def record_toolchain(desktop):
    rustc = os.environ.get("RUSTC", "rustc")
    cargo = os.environ.get("BUNDLE_BUILD_CARGO", "cargo")
    cc = os.environ.get("BUNDLE_BUILD_CC", "cc")
    result = {
        "target": TARGET,
        "rustc": tool_record(rustc, "-vV", tokenize=False),
        "cargo": tool_record(cargo, "-V"),
        "cc": tool_record(cc, "--version"),
        "ld_bfd": tool_record(output([cc, "-print-prog-name=ld.bfd"]), "--version"),
        "assembler": tool_record(output([cc, "-print-prog-name=as"]), "--version"),
        "ar": tool_record(output([cc, "-print-prog-name=ar"]), "--version"),
        "tar": tool_record("tar", "--version"),
        "gzip": tool_record("gzip", "--version"),
        "readelf": tool_record("readelf", "--version"),
    }
    if desktop:
        result["qt"] = {"version": output(["pkg-config", "--modversion", "Qt6Widgets"]),
                        "cxx": tool_record(os.environ.get("CXX", "c++"), "--version"),
                        "pkg_config": tool_record("pkg-config", "--version")}
    return result


def profile_name(kind, version):
    need(kind in BINARIES and isinstance(version, str)
         and re.fullmatch(r"[0-9][A-Za-z0-9.+-]{0,63}", version), "unknown profile or version")
    prefix = "bundle" if kind == "cli" else "bundle-desktop"
    return f"{prefix}-{version}-linux-x86_64"


def profile(root, name, kind):
    stage = stage_inventory(root / "staged" / name)
    need(BINARIES[kind].issubset(stage["files"]), f"{kind} stage lacks expected ELF")
    if kind == "cli":
        need("bundle-manager" not in stage["files"], "Qt manager in CLI-only stage")
    archive = root / "artifacts" / (name + ".tar.gz")
    content = file_record(archive)
    sidecar = archive.with_name(archive.name + ".sha256")
    need(sidecar.is_file() and not sidecar.is_symlink()
         and sidecar.read_text() == f"{content['sha256']}  {archive.name}\n",
         "archive sidecar does not match bytes")
    return {
        "name": name, "archive_name": archive.name, "archive": content, "stage": stage,
        "elf": {p: stage["files"][p] for p in sorted(BINARIES[kind])},
    }


def collect(repo, root, version, desktop):
    kinds = ["cli", "desktop"] if desktop else ["cli"]
    return {"schema": 1, "source": source(repo), "version": version,
            "lock_sha256": digest(repo / "Cargo.lock"),
            "toolchain": record_toolchain(desktop),
            "profiles": {k: profile(root, profile_name(k, version), k) for k in kinds}}


def read_json(path):
    def pairs(pairs):
        obj = {}
        for k, v in pairs:
            need(k not in obj, f"duplicate evidence key: {k}")
            obj[k] = v
        return obj
    need(path.is_file() and not path.is_symlink() and path.stat().st_size <= 8_000_000,
         "missing, symlinked or excessive evidence")
    return json.loads(path.read_bytes(), object_pairs_hook=pairs)


def write_json(path, doc):
    with path.open("x", encoding="utf-8") as f:
        json.dump(doc, f, sort_keys=True, indent=2)
        f.write("\n")


def validate_build(root, expected, kinds):
    doc = read_json(root / "build.json")
    keys = {"schema", "source", "version", "lock_sha256", "toolchain", "profiles"}
    need(isinstance(doc, dict) and set(doc) == keys
         and type(doc["schema"]) is int and doc["schema"] == 1, "unsupported build schema")
    validate_source(doc["source"])
    need(doc["source"] == expected, "wrong source commit, tree or epoch")
    digest = doc["lock_sha256"]
    need(isinstance(digest, str) and SHA256.fullmatch(digest), "bad lock SHA-256")
    need(doc["toolchain"].get("target") == TARGET and set(doc["profiles"]) == set(kinds),
         "wrong target or build profiles")
    if "desktop" in kinds:
        need("qt" in doc["toolchain"], "desktop report lacks Qt build inputs")
    expected_names = {profile_name(k, doc["version"]) for k in kinds}
    for parent in ("artifacts", "staged"):
        rootdir = root / parent
        need(rootdir.is_dir() and not rootdir.is_symlink(), f"unexpected {parent} directory")
        expected_files = expected_names if parent == "staged" else {
            name + ext for name in expected_names for ext in (".tar.gz", ".tar.gz.sha256")}
        need({p.name for p in rootdir.iterdir()} == expected_files,
             f"unexpected {parent} membership")
    for kind in kinds:
        name = profile_name(kind, doc["version"])
        need(doc["profiles"][kind] == profile(root, name, kind),
             f"{kind} stage/ELF/archive hashes do not match files")
    return doc


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("version")
    parser.add_argument("--desktop", action="store_true")
    args = parser.parse_args()
    doc = collect(args.repo, args.output, args.version, args.desktop)
    write_json(args.output / "build.json", doc)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, subprocess.SubprocessError) as exc:
        sys.exit(f"release build evidence: {exc}")
