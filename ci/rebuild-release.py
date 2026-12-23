#!/usr/bin/env python3
"""Independently rebuild two clean copies with identical pinned source and inputs."""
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
import tempfile
import tomllib

import release_build_evidence as report

BASE_GIT_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0"}
RUNS = ("build-a", "build-b")
PINNED_RUST = "1.100.1"


class NotRun(Exception):
    """A named build input unavailable before a meaningful compile."""


def git(repo, *args):
    return subprocess.check_output(
        ["git", "-C", str(repo), "-c", "core.hooksPath=/dev/null", *map(str, args)],
        env=BASE_GIT_ENV, text=True).strip()


def source_identity(repo, commit, tree, epoch):
    report.need(report.GIT_ID.fullmatch(commit) and report.GIT_ID.fullmatch(tree),
                "supply full expected commit and tree object IDs")
    try:
        actual = git(repo, "rev-parse", "--verify", f"{commit}^{{tree}}")
        when = int(git(repo, "show", "-s", "--format=%ct", commit))
    except subprocess.CalledProcessError as exc:
        raise ValueError("expected source commit is not available locally") from exc
    report.need(actual == tree, "expected commit does not have the pinned source tree")
    if epoch is None:
        epoch = when
    identity = {"commit": commit, "tree": tree, "source_date_epoch": epoch}
    report.validate_source(identity)
    return identity


def digest_records(items):
    return hashlib.sha256(json.dumps(items, sort_keys=True, separators=(",", ":"))
                          .encode("utf-8")).hexdigest()


def lock_crates(lock):
    result = {}
    for item in tomllib.loads(lock.read_text(encoding="utf-8"))["package"]:
        if "source" not in item:
            continue
        report.need(item["source"] == "registry+https://github.com/rust-lang/crates.io-index",
                    "locked-cache protocol only supports the normal crates.io registry")
        name, ver, sha = (item.get(key) for key in ("name", "version", "checksum"))
        report.need(isinstance(name, str) and bool(re.fullmatch(r"[A-Za-z0-9_-]+", name))
                    and isinstance(ver, str) and bool(re.fullmatch(r"[A-Za-z0-9.+-]+", ver))
                    and isinstance(sha, str) and bool(report.SHA256.fullmatch(sha)),
                    "invalid locked Cargo dependency")
        filename = f"{name}-{ver}.crate"
        report.need(filename not in result, "duplicate locked Cargo archive")
        result[filename] = sha
    report.need(result, "expected locked dependency archives")
    return result


def regular_tree(source):
    report.need(source.is_dir() and not source.is_symlink(), "missing registry index")
    found = {}
    for p in sorted(source.rglob("*")):
        mode = p.lstat().st_mode
        if stat.S_ISREG(mode):
            found[p.relative_to(source).as_posix()] = report.digest(p)
        else:
            report.need(stat.S_ISDIR(mode), "unexpected special file in registry index")
    return found


def cache_snapshot(supply, lock, dest):
    archives = lock_crates(lock)
    cache = supply / "registry/cache"
    index = supply / "registry/index"
    candidates = sorted(p for p in cache.glob("index.crates.io-*")
                        if p.is_dir() and not p.is_symlink())
    if len(candidates) != 1:
        raise NotRun("requires one populated crates.io sparse registry cache")
    key = candidates[0].name
    index_dir = index / key
    if not (index_dir / ".cache").is_dir() or not (index_dir / "config.json").is_file():
        raise NotRun("sparse index metadata missing")
    source_index_hash = digest_records(regular_tree(index_dir))
    shutil.copytree(index_dir, dest / "registry/index" / key)
    if digest_records(regular_tree(dest / "registry/index" / key)) != source_index_hash:
        raise ValueError("sparse registry cache changed during capture")
    target = dest / "registry/cache" / key
    target.mkdir(parents=True)
    for name, check in sorted(archives.items()):
        src = candidates[0] / name
        if not src.exists():
            raise NotRun(f"missing cache archive: {name}")
        # Verify the copied bytes against the independent source Cargo.lock.
        # Pre-extracted src/ and external Cargo config are deliberately excluded.
        report.need(src.is_file() and not src.is_symlink(), f"invalid cache archive: {name}")
        path = shutil.copyfile(src, target / name)
        report.need(report.digest(Path(path)) == check, f"locked dependency checksum mismatch: {name}")
    return {"lock_sha256": report.digest(lock), "registry": "crates.io/sparse",
            "archive_count": len(archives), "archives_sha256": digest_records(archives),
            "sparse_index_sha256": source_index_hash,
            "physical_network_isolation_verified": False}


def direct_tool(name):
    p = shutil.which(name)
    if p is None:
        raise NotRun(f"missing installed tool: {Path(name).name}")
    if name in {"rustc", "cargo"} and shutil.which("rustup"):
        found = subprocess.run(["rustup", "which", name], capture_output=True, text=True)
        if found.returncode == 0:
            p = found.stdout.strip()
    return str(Path(p).resolve())


def toolset(desktop):
    result = {"RUSTC": direct_tool("rustc"), "BUNDLE_BUILD_CARGO": direct_tool("cargo"),
              "BUNDLE_BUILD_CC": direct_tool("cc")}
    version = report.output([result["RUSTC"], "-V"])
    cargo_version = report.output([result["BUNDLE_BUILD_CARGO"], "-V"])
    if not version.startswith(f"rustc {PINNED_RUST} ") or not cargo_version.startswith(f"cargo {PINNED_RUST} "):
        raise NotRun(f"requires installed Rust and Cargo {PINNED_RUST}")
    target_dir = Path(report.output([result["RUSTC"], "--target", report.TARGET, "--print", "target-libdir"]))
    if not list(target_dir.glob("libstd-*.rlib")):
        raise NotRun("installed rust-std for musl x86_64 is missing")
    for tool in ("ar", "readelf", "tar", "gzip", "git", "bash", "python3"):
        direct_tool(tool)
    if desktop:
        result["CXX"] = direct_tool("c++")
        direct_tool("pkg-config")
        if subprocess.run(["pkg-config", "--exists", "Qt6Widgets"]).returncode:
            raise NotRun("optional Qt6Widgets development inputs missing")
        for key in ("PKG_CONFIG_PATH", "PKG_CONFIG_SYSROOT_DIR", "PKG_CONFIG_LIBDIR",
                    "BUNDLE_QT_SDK_ROOT"):
            if key in os.environ:
                result[key] = os.environ[key]
    return result


def checkout(repo, path, expected):
    path.mkdir()
    git(path, "init", "--quiet")
    # Local absolute path only, no network remote or linked build tree.
    git(path, "fetch", "--no-tags", "--depth=1", str(repo), expected["commit"])
    git(path, "checkout", "--quiet", "--detach", expected["commit"])
    report.need(git(path, "rev-parse", "HEAD^{tree}") == expected["tree"]
                and not git(path, "status", "--porcelain"),
                "independent source checkout has wrong tree or untracked files")


def build_once(src, state, output, identity, fixed_tools, snapshot, desktop):
    state.mkdir()
    paths = {k: state / d for k, d in (("HOME", "home"), ("TMPDIR", "tmp"),
                                       ("CARGO_TARGET_DIR", "target"), ("CARGO_HOME", "cargo"))}
    for key, p in paths.items():
        if key == "CARGO_HOME":
            shutil.copytree(snapshot, p)
        else:
            p.mkdir()
    flags = [f"--remap-path-prefix={src}=/build/source",
             f"--remap-path-prefix={paths['CARGO_HOME']}=/build/cargo",
             f"--remap-path-prefix={paths['CARGO_TARGET_DIR']}=/build/target",
             f"--remap-path-prefix={paths['TMPDIR']}=/build/tmp",
             f"--remap-path-prefix={paths['HOME']}=/build/home", "-Clink-arg=-fuse-ld=bfd"]
    env = BASE_GIT_ENV | {k: str(v) for k, v in paths.items()} | fixed_tools | {
        "CARGO_ENCODED_RUSTFLAGS": "\x1f".join(flags), "CARGO_INCREMENTAL": "0",
        "CARGO_NET_OFFLINE": "true", "CARGO_REGISTRIES_CRATES_IO_PROTOCOL": "sparse",
        "RUSTC_WRAPPER": "", "RUSTC_WORKSPACE_WRAPPER": "",
        "SOURCE_DATE_EPOCH": str(identity["source_date_epoch"]), "TZ": "UTC",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    if desktop:
        if not (src / "ci/build_path_privacy.py").is_file():
            # Continue to rebuild older exact source trees with their original
            # C++ source mapping. New desktop builds own their scoped mappings.
            from shlex import quote
            env["CXXFLAGS"] = quote(f"-ffile-prefix-map={src}=/build/source")
        env["LDFLAGS"] = "-fuse-ld=bfd"
    args = ["bash", src / "ci/build-release.sh", "--offline", "--output", output]
    if desktop:
        args += ["--desktop"]
    # Keep raw compiler diagnostics private; report only bounded status and
    # scrub checkout/target/cache paths from the progress output.
    with tempfile.TemporaryFile() as log:
        p = subprocess.run(args, cwd=src, env=env, stdout=log, stderr=log, timeout=1200)
        if p.returncode:
            end = log.tell()
            log.seek(max(0, end-2500))
            msg = log.read().decode("utf-8", errors="replace")
            for path in [src, state, output, *paths.values()]:
                msg = msg.replace(str(path), "[isolated-build]")
            print(msg, file=sys.stderr)
            raise ValueError(f"{output.name} compilation or packaging failed (exit {p.returncode})")
    kinds = ["cli", "desktop"] if desktop else ["cli"]
    result = report.validate_build(output, identity, kinds)
    for profile_info in result["profiles"].values():
        dst = output / "staged" / profile_info["name"]
        for filename in profile_info["elf"]:
            content = (dst / filename).read_bytes()
            report.need(all(os.fsencode(path) not in content for path in [src, state, *paths.values()]),
                        "private isolated build path survived ELF remap")
    return result


def comparison(a, b):
    result = {"toolchain": "PASS" if a["toolchain"] == b["toolchain"] else "FAIL",
              "lock": "PASS" if a["lock_sha256"] == b["lock_sha256"] else "FAIL", "profiles": {}}
    report.need(set(a["profiles"]) == set(b["profiles"]), "different requested profiles")
    for k in a["profiles"]:
        p, q = a["profiles"][k], b["profiles"][k]
        report.need(set(p["elf"]) == set(q["elf"]), "different ELF names")
        result["profiles"][k] = {
            "elf": {f: "PASS" if p["elf"][f] == q["elf"][f] else "FAIL" for f in p["elf"]},
            "staged_tree": "PASS" if p["stage"] == q["stage"] else "FAIL",
            "archive": "PASS" if p["archive"] == q["archive"] else "FAIL",
        }
    return result


def passed(c):
    return c["toolchain"] == c["lock"] == "PASS" and all(
        x["archive"] == x["staged_tree"] == "PASS" and set(x["elf"].values()) == {"PASS"}
        for x in c["profiles"].values())


def run(args):
    repo, dest = args.repo.resolve(), args.output.resolve()
    report.need(dest.parent.is_dir() and not dest.exists() and not dest.is_symlink(),
                "use a new evidence directory")
    expected = source_identity(repo, args.git_commit, args.git_tree, args.source_date_epoch)
    kinds = ["cli", "desktop"] if args.desktop else ["cli"]
    dest.mkdir(mode=0o700)
    value = {"schema": 1, "source": expected, "profiles_requested": kinds,
             "status": "NOT_RUN", "comparison": None,
             "runs": {name: "NOT_RUN" for name in RUNS}, "cache": None,
             "design": {"target": report.TARGET, "packages": "cargo --locked --offline",
                        "fresh_target_each_run": True, "separate_source_paths": True,
                        "separate_cargo_home": True, "separate_staging": True,
                        "incremental": False, "native_runtime_qualification": "NOT_RUN"}}
    try:
        tools = toolset(args.desktop)
        with tempfile.TemporaryDirectory(prefix="bundle-independent-build-") as temp:
            work = Path(temp)
            first, second = work / "A/source", work / "second-longer-source-location/project"
            for path in (first, second):
                path.parent.mkdir()
                checkout(repo, path, expected)
            snapshot = work / "verified-cache"
            value["cache"] = cache_snapshot(args.cargo_cache, first / "Cargo.lock", snapshot)
            reports = []
            for source, state, name in zip((first, second), (work / "state-a", work / "state-b"),
                                           RUNS, strict=True):
                value["runs"][name] = "FAIL"
                reports.append(build_once(source, state, dest / name, expected, tools, snapshot, args.desktop))
                value["runs"][name] = "PASS"
            value["comparison"] = comparison(*reports)
            value["status"] = "PASS" if passed(value["comparison"]) else "FAIL"
    except NotRun as exc:
        value["reason"] = str(exc)
    except (ValueError, KeyError, OSError, subprocess.SubprocessError) as exc:
        value["status"] = "FAIL"
        value["reason"] = str(exc) if isinstance(exc, ValueError) else type(exc).__name__
    report.write_json(dest / "rebuild.json", value)
    print(value["status"])
    return {"PASS": 0, "FAIL": 1, "NOT_RUN": 2}[value["status"]]


def verify(args):
    dest = args.output.resolve()
    value = report.read_json(dest / "rebuild.json")
    report.need(type(value["schema"]) is int and value["schema"] == 1 and value["status"] == "PASS",
                "rebuild evidence missing, failed, NOT_RUN or unknown schema")
    expected = source_identity(args.repo.resolve(), args.git_commit, args.git_tree, args.source_date_epoch)
    report.need(value["source"] == expected and value["runs"] == dict.fromkeys(RUNS, "PASS"),
                "mismatched source or incomplete pair")
    kinds = ["cli", "desktop"] if args.desktop else ["cli"]
    report.need(value["profiles_requested"] == kinds, "wrong profiles")
    report.need({p.name for p in dest.iterdir()} == {*RUNS, "rebuild.json"},
                "unexpected materialized proof files")
    a, b = (report.validate_build(dest / name, expected, kinds) for name in RUNS)
    actual = comparison(a, b)
    report.need(passed(actual) and actual == value["comparison"]
                and a["lock_sha256"] == value["cache"]["lock_sha256"],
                "failed independent file comparison or misleading recorded comparison")
    print("PASS: pinned source and two exact ELF/stage/archive inventories match")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    run_parser = actions.add_parser("run")
    verify_parser = actions.add_parser("verify")
    for p in (run_parser, verify_parser):
        p.add_argument("--repo", type=Path, default=Path("."))
        p.add_argument("--git-commit", required=True)
        p.add_argument("--git-tree", required=True)
        p.add_argument("--source-date-epoch", type=int)
        p.add_argument("--output", type=Path, required=True)
        p.add_argument("--desktop", action="store_true")
    run_parser.add_argument("--cargo-cache", type=Path, required=True,
                            help="Populated locked Cargo HOME; builds never use it directly")
    args = parser.parse_args()
    return run(args) if args.action == "run" else verify(args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, KeyError, OSError, subprocess.SubprocessError) as exc:
        sys.exit(f"rebuild evidence: {exc}")
