#!/usr/bin/env python3
"""Compare one pinned, publisher-owned recipe with stock --show-manifest output.

The only Flatpak Builder mode this test uses is manifest display. Never pass it
external recipes. See docs/migrate-from-flatpak.md for evidence boundaries.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import stat
import subprocess
import tempfile

EXAMPLE = Path(__file__).resolve().parent.parent / "examples/metadata-app"
RECIPE_SHA = "13ff6f7be4a1cdba1cf1b6f19b669c7eb56e20e1580418321ed3cafe78857373"
C_SHA = "0a6be4a542c92a816203dfd60d14ac3820efc8f62e42751ed9dcf12cec6d3265"
APP = "org.example.BundleHello"
ENTRY = "usr/bin/bundle-meta-hello"


def check(ok, message):
    if not ok:
        raise ValueError(message)


def digest(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def snapshot(root):
    result = {}
    for p in sorted(root.rglob("*")):
        s = p.lstat()
        value = (digest(p) if stat.S_ISREG(s.st_mode) else
                 os.readlink(p) if stat.S_ISLNK(s.st_mode) else None)
        result[str(p.relative_to(root))] = (s.st_mode, s.st_ino, s.st_mtime_ns, value)
    return result


def pairs(fields):
    out = {}
    for k, v in fields:
        check(k not in out, "duplicate JSON key")
        out[k] = v
    return out


def parse(raw):
    check(0 < len(raw) <= 262144, "JSON size out of bounds")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs)


def direct(obj):
    ids = [obj[k] for k in ("id", "app-id") if k in obj]
    check(len(ids) == 1, "ambiguous/missing recipe ID")
    return [ids[0], *[obj[k] for k in ("runtime", "runtime-version", "sdk", "command", "finish-args")]]


def stable(plan):
    check("finish_args_not_transferred" in plan["review"], "permission-review flag missing")
    return {k: plan[k] for k in ("schema", "scope", "status", "app_id", "runtime", "runtime_version",
                                 "sdk", "command_declared", "modules", "finish_arg_categories",
                                 "requested_permissions", "prepared", "source_execution", "output_written")}


def perform(work, bundle, builder, loader, libdir):
    home = work / "home"
    cwd = work / "cwd"
    gitbin = work / "bin"
    scratch = work / "scratch"
    for p in (home, cwd, gitbin, scratch, home / "run"):
        p.mkdir(mode=0o700)
    # Only the trusted host git is on the stock program's search path. Builder
    # can query git config even in display mode; no author commands belong here.
    (gitbin / "git").symlink_to("/usr/bin/git")
    env = {"HOME": str(home), "TMPDIR": str(scratch), "LC_ALL": "C", "PATH": str(gitbin),
           "XDG_RUNTIME_DIR": str(home / "run"), "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CEILING_DIRECTORIES": str(work)}
    for var in ("DATA", "STATE", "CONFIG", "CACHE"):
        env["XDG_" + var + "_HOME"] = str(home / var.lower())
    # Ask Git, rather than guessing from a path named ".git" (some cloud
    # workspace mounts expose an empty marker). Fail closed on other errors.
    query_env = dict(env, GIT_DISCOVERY_ACROSS_FILESYSTEM="1")
    del query_env["GIT_CEILING_DIRECTORIES"]
    probe = subprocess.run(["/usr/bin/git", "rev-parse", "--is-inside-work-tree"], cwd=cwd,
                           env=query_env, stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
    check(probe.returncode == 128 and probe.stderr.startswith(b"fatal: not a git repository"),
          "requires a temporary directory outside all Git repositories")
    source = work / "recipe"
    source.mkdir()
    # Copy only the fixed, tracked fixture; never accept manifests as CLI args.
    raw = source / "flatpak.json"
    shutil.copyfile(EXAMPLE / raw.name, raw)
    check(digest(raw) == RECIPE_SHA, "authored recipe changed: review includes, URLs and commands before repinning")
    original = parse(raw.read_bytes())
    for item in original["modules"][0]["sources"]:
        rel = Path(item["path"])
        check(item["type"] == "file" and not rel.is_absolute() and ".." not in rel.parts, "unexpected source")
        (source / rel).parent.mkdir(exist_ok=True)
        shutil.copyfile(EXAMPLE / rel, source / rel)
    selected = source / "bundle.toml"
    shutil.copyfile(EXAMPLE / selected.name, selected)
    check(digest(source / "src/main.c") == C_SHA, "review publisher C fixture before recompiling")

    # Separate publisher preparation; never interpret command strings from JSON.
    appdir = work / "AppDir"
    executable = appdir / ENTRY
    executable.parent.mkdir(parents=True)
    subprocess.run(["/usr/bin/cc", "-std=c11", "-Os", "-static", source / "src/main.c", "-o", executable],
                   cwd=cwd, env=dict(env, PATH="/usr/bin:/bin"), stdin=subprocess.DEVNULL, check=True, timeout=45)
    roots = (source, appdir)
    before = [snapshot(p) for p in roots]
    sentinel = cwd / "unchanged"
    sentinel.write_bytes(b"publisher source-only test\n")
    control = snapshot(cwd)
    registry = home / "data/bundle-store"
    registry.mkdir(mode=0o700, parents=True)
    (registry / "registry.json").write_bytes(b'{"version":1,"apps":{}}\n')
    (registry / "registry.json").chmod(0o600)
    registry_before = snapshot(registry)

    def limit_output():
        resource.setrlimit(resource.RLIMIT_FSIZE, (262144, 262144))

    def invoke(label, command):
        cmd = [str(x) for x in command]
        out = work / (label + ".out")
        err = work / (label + ".err")
        with out.open("xb") as fo, err.open("xb") as fe:
            p = subprocess.run(cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=fo, stderr=fe,
                               timeout=30, preexec_fn=limit_output)
        check(p.returncode == 0, f"{label} failed ({p.returncode}): {err.read_bytes()[:400]!r}")
        return out.read_bytes()

    prefix = [loader, "--inhibit-cache", "--library-path", libdir] if loader else []
    norm = invoke("stock_show_manifest", [*prefix, builder, "--show-manifest", raw])
    fields = direct(original)
    check(direct(parse(norm)) == fields == [APP, "org.freedesktop.Platform", "24.08", "org.freedesktop.Sdk",
                                            "bundle-meta-hello", ["--socket=wayland", "--share=network"]],
          "stock changes identity, runtime/SDK, command or finish-args")
    canonical = work / "stock.json"
    canonical.write_bytes(norm)
    home_before_plans = snapshot(home)
    plans = []
    for label, recipe in (("original_plan", raw), ("canonical_plan", canonical)):
        plans.append(stable(parse(invoke(label, [bundle, "sdk", "migrate", "flatpak", "plan", recipe,
                                                 "--appdir", appdir, "--bundle-manifest", selected, "--json"]))))
    want = {"schema": 1, "scope": "flatpak_builder_source_plan_only", "status": "PREPARED_APPDIR_VALIDATED",
            "app_id": APP, "runtime": fields[1], "runtime_version": fields[2], "sdk": fields[3],
            "command_declared": True, "modules": {"inline_modules": 1, "module_references": 0,
            "inline_sources": 4, "source_references": 0, "source_kinds": {"file": 4}},
            "finish_arg_categories": {"network": 1, "socket": 1}, "requested_permissions": [],
            "prepared": {"declared_entrypoint": ENTRY, "resolved": {"display": ENTRY},
                         "scope": "explicit_id_manifest_and_executable_entrypoint_only"},
            "source_execution": "NOT_RUN", "output_written": False}
    check(plans[0] == plans[1] == want, "plans differ from expected public meaning")
    check([snapshot(p) for p in roots] == before and snapshot(registry) == registry_before and
          snapshot(home) == home_before_plans and snapshot(cwd).get("unchanged") == control["unchanged"],
          "source, payload, registry, plan HOME or control file changed")
    return {"status": "PASS", "scope": "one_authored_flatpak_builder_display_and_bundle_plan",
            "recipe_sha256": digest(raw), "canonical_sha256": digest(canonical),
            "builder_sha256": digest(builder), "bundle_cli_sha256": digest(bundle),
            "recipe_identity_command_and_finish_args_match": True, "shared_plan": want,
            "network_and_exec_trace": "NOT_RUN",
            "source_appdir_registry_unchanged": True, "not_run": ["flatpak_build_or_install",
            "sdk_or_runtime_resolution", "stock_appimagetool", "artifact_or_app_execution",
            "desktop_portals", "network_isolation_qualification", "comparative_performance"]}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("bundle", type=Path)
    ap.add_argument("--builder", type=Path, help="trusted, separately provisioned Flatpak Builder")
    ap.add_argument("--loader", type=Path, help="optional matching, privately extracted native ELF loader")
    ap.add_argument("--libdir", type=Path, help="matching verified native library directory")
    args = ap.parse_args()
    if (args.loader is None) != (args.libdir is None):
        ap.error("--loader and --libdir must be supplied together")
    if os.geteuid() == 0 or os.uname().sysname != "Linux" or os.uname().machine != "x86_64":
        ap.error("requires unprivileged Linux x86-64")
    builder = args.builder or shutil.which("flatpak-builder", path="/usr/bin:/bin")
    if builder is None:
        print(json.dumps({"status": "NOT_RUN", "reason": "stock_flatpak_builder_missing"}))
        return 77
    with tempfile.TemporaryDirectory(prefix="bundle-stock-manifest-") as d:
        result = perform(Path(d).resolve(), args.bundle.resolve(strict=True), Path(builder).resolve(strict=True),
                         args.loader.resolve(strict=True) if args.loader else None,
                         args.libdir.resolve(strict=True) if args.libdir else None)
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
