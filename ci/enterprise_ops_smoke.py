#!/usr/bin/env python3
"""Operator gate: three self-built signed bundles, isolated XDG, no app execution."""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile


def require(ok, why):
    if not ok:
        raise RuntimeError(why)


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def call(cmd, fail=False):
    r = subprocess.run(cmd, capture_output=True, timeout=120)
    if fail:
        require(r.returncode != 0, "unexpected success: " + " ".join(map(str, cmd[1:])))
    elif r.returncode:
        raise RuntimeError(f"command exit {r.returncode}: {r.stderr.decode(errors='replace')[-1600:]}")
    return r


def snapshot(home):
    # Ignore atime (reads may legitimately update it), track directory and file
    # mtimes and modes to detect more than just persistent content changes.
    result = {}
    for path in sorted(home.rglob("*")):
        st = path.lstat()
        result[str(path.relative_to(home))] = (
            st.st_mode, st.st_ino, st.st_mtime_ns,
            sha(path) if stat.S_ISREG(st.st_mode) else None,
        )
    return result


def replacement_count(registry, fn):
    """Count kernel rename notifications for this directory entry on Linux."""
    libc = ctypes.CDLL(None, use_errno=True)
    libc.inotify_init1.argtypes = [ctypes.c_int]
    libc.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
    fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
    if fd < 0:
        raise OSError(ctypes.get_errno(), "inotify_init1")
    try:
        moved_into, overflow = 0x00000080, 0x00004000
        require(libc.inotify_add_watch(fd, os.fsencode(registry.parent), moved_into) >= 0,
                "inotify_add_watch")
        fn()
        count = 0
        while True:
            try:
                data = os.read(fd, 131072)
            except BlockingIOError:
                break
            offset = 0
            while offset < len(data):
                _, mask, _, length = struct.unpack_from("iIII", data, offset)
                offset += 16
                name = data[offset:offset+length].split(b"\x00", 1)[0]
                offset += length
                require(not mask & overflow, "inotify evidence lost (overflow)")
                if mask & moved_into and name == os.fsencode(registry.name):
                    count += 1
        return count
    finally:
        os.close(fd)


def trial(cli, work, evidence):
    home = work / "home"
    home.mkdir(mode=0o700)
    for name in ("DATA", "STATE", "CACHE", "CONFIG", "RUNTIME"):
        os.environ[f"XDG_{name}_{'DIR' if name == 'RUNTIME' else 'HOME'}"] = str(home / name.lower())
    os.environ["HOME"] = str(home)
    os.environ.pop("DBUS_SESSION_BUS_ADDRESS", None)
    os.environ.pop("WAYLAND_DISPLAY", None)
    os.environ.pop("DISPLAY", None)
    registry = home / "data/bundle-store/registry.json"

    def run(*args, fail=False):
        return call([cli, *args], fail=fail)

    def json_out(*args):
        return json.loads(run(*args).stdout)

    def inventory():
        info = json_out("ops", "inventory", "--verify", "--json")
        require(info["schema"] == 1 and info["scope"] == "user", "inventory is not user scoped")
        return info

    def active_map(inventory):
        return {a["id"]: a["active"]["digest"] for a in inventory["apps"]}

    def seal(path, value):
        path.write_text(json.dumps(value, sort_keys=True) + "\n", encoding="utf-8")

    before_read = snapshot(home)
    empty = inventory()
    require(not empty["apps"] and snapshot(home) == before_read, "inventory wrote XDG")
    evidence["gates"]["inventory_no_writes"] = "PASS"

    key, pub = work / "issuer.pem", work / "issuer.pub.pem"
    call(["openssl", "genpkey", "-algorithm", "ED25519", "-out", key])
    call(["openssl", "pkey", "-in", key, "-pubout", "-out", pub])
    names = [f"org.example.Enterprise{index}" for index in range(1, 4)]
    for name in names:
        run("trust", name, pub)
    dirs = {version: work / version for version in ("A", "B")}
    groups = {version: [] for version in dirs}
    artifact = {}
    for version, directory in dirs.items():
        directory.mkdir()
        root = work / "AppDir"
        root.mkdir(exist_ok=True)
        shutil.copyfile("/usr/bin/true", root / "AppRun")
        (root / "AppRun").chmod(0o755)
        for name in names:
            (root / "tag").write_text(f"{name} {version}\n", encoding="utf-8")
            unsigned, signed = work / f"{name}-{version}.tmp", work / f"{name}-{version}.bundle"
            run("pack", root, name, "AppRun", unsigned)
            run("sign", unsigned, key, "-o", signed)
            observed = json_out("permissions", "--json", signed)
            run("verify", signed)
            digest, publisher = observed["sha256"], observed["publisher_sha256"]
            target = directory / f"{digest}.bundle"
            signed.rename(target)
            groups[version].append({"id": name, "digest": digest, "publisher": publisher})
            artifact[(version, name)] = sha(target)
        seal(directory / "kit.json", {"schema": 1, "apps": groups[version]})

    policy = work / "policy.json"
    seal(policy, {"schema": 1, "require_signed": True, "apps": [
        {"id": a["id"], "digests": sorted([a["digest"], b["digest"]]),
         "publishers": [a["publisher"]], "allowed_scopes": []}
        for a, b in zip(groups["A"], groups["B"], strict=True)
    ]})

    def ops(action, directory, plan=None, fail=False):
        args = ["ops", "deploy", action, directory, "--policy", policy]
        args.extend(["--json"] if plan is None else ["--plan", plan])
        return run(*args, fail=fail)

    def plan(version, label, actions):
        path = work / f"{label}.plan.json"
        before = snapshot(home)
        raw = ops("plan", dirs[version]).stdout
        data = json.loads(raw)
        require(data["schema"] == 1 and data.get("scope", "user") == "user",
                "plan returned invalid scope or schema")
        require({a["id"] for a in data["actions"]} == set(names)
                and len(data["actions"]) == len(names)
                and {a["action"] for a in data["actions"]} == actions,
                "plan did not cover all three applications with expected actions")
        require(snapshot(home) == before, "plan wrote to XDG")
        path.write_bytes(raw)
        return path

    p = plan("A", "install", {"install"})
    evidence["gates"]["plan_no_writes"] = "PASS"
    evidence["before"] = inventory()
    ops("apply", dirs["A"], p)
    first = inventory()
    ids = {v: {a["id"]: a["digest"] for a in apps} for v, apps in groups.items()}
    require(active_map(first) == ids["A"], "incorrect installation state")
    p = plan("B", "initial-update", {"update"})
    registry_before = registry.read_bytes()
    last = dirs["B"] / f'{groups["B"][-1]["digest"]}.bundle'
    held = work / "held.bundle"
    last.rename(held)
    ops("apply", dirs["B"], p, fail=True)
    require(registry.read_bytes() == registry_before and inventory() == first,
            "incomplete kit changed registry")
    held.rename(last)
    evidence["gates"]["incomplete_no_activation"] = "PASS"

    # An intervening single-app update makes the retained plan stale.
    first_b = dirs["B"] / f'{groups["B"][0]["digest"]}.bundle'
    run("app", "update", names[0], first_b)
    stale_baseline = inventory()
    stale_bytes = registry.read_bytes()
    ops("apply", dirs["B"], p, fail=True)
    require(registry.read_bytes() == stale_bytes and inventory() == stale_baseline,
            "stale kit changed registry")
    evidence["gates"]["stale_no_activation"] = "PASS"
    run("app", "rollback", names[0])
    p = plan("B", "fresh-update", {"update"})
    evidence["gates"]["read_only_plan_with_existing_registry"] = "PASS"

    writes = replacement_count(registry, lambda: ops("apply", dirs["B"], p))
    require(writes == 1, f"expected one final registry replacement, observed {writes}")
    after = inventory()
    require(active_map(after) == ids["B"], "incorrect applied revision set")
    verify_policy = json_out("ops", "policy", "check", "--policy", policy, "--verify", "--json")
    require(verify_policy["status"] == "pass" and verify_policy["scope"] == "user",
            "policy did not accept the applied revision set")
    evidence["after"] = after
    evidence["gates"]["single_registry_activation"] = "PASS"
    evidence["registry_replacements_apply"] = writes
    for version, observed in [("B", after)]:
        for app in observed["apps"]:
            installed = Path(os.fsdecode(run("app", "path", app["id"]).stdout.rstrip(b"\n")))
            require(sha(installed) == artifact[(version, app["id"])],
                    "installed bytes differ from the approved portable fixture")
            require(sha(dirs[version] / f'{ids[version][app["id"]]}.bundle') ==
                    artifact[(version, app["id"])], "portable fixture changed")
    evidence["portable_installed_sha256"] = {
        app_id: artifact[("B", app_id)] for app_id in names
    }
    evidence["gates"]["same_portable_installed_bytes"] = "PASS"
    writes = replacement_count(registry, lambda: ops("rollback", dirs["B"], p))
    final = inventory()
    require(writes == 1 and active_map(final) == ids["A"], "incorrect atomic rollback")
    evidence["rollback"] = final
    evidence["registry_replacements_rollback"] = writes
    evidence["gates"]["single_registry_rollback"] = "PASS"
    evidence["gates"]["operator_qualification"] = "PASS"


def main():
    cli, output = map(lambda a: Path(a).resolve(), sys.argv[1:])
    report = {"schema": 1, "scope": "user", "profile": "enterprise-operator",
              "network": {"harness_downloads": False, "kernel_isolation_verified": False},
              "operations": "local pack, sign, inspect, approval, deploy and rollback; no app execution",
              "gates": dict.fromkeys(("inventory_no_writes", "plan_no_writes",
                  "read_only_plan_with_existing_registry", "incomplete_no_activation",
                  "stale_no_activation", "single_registry_activation",
                  "same_portable_installed_bytes", "single_registry_rollback",
                  "operator_qualification"), "NOT_RUN")}
    with output.open("x", encoding="utf-8") as f:
        try:
            with tempfile.TemporaryDirectory(prefix="bundle-ops-fixtures-") as tmp:
                trial(cli, Path(tmp), report)
        except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError) as e:
            report["error"] = str(e)
            report["gates"]["operator_qualification"] = "FAIL"
        json.dump(report, f, sort_keys=True, indent=2)
        f.write("\n")
    print(f'{report["gates"]["operator_qualification"]}: {output}')
    return 0 if report["gates"]["operator_qualification"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
