#!/usr/bin/env python3
"""Run and aggregate Bundle enterprise comparison v1 from local operator fixtures."""
import argparse
from collections import defaultdict
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import selectors
import shutil
import stat
import statistics
import subprocess
import sys
import tempfile
import time

PROTOCOL = "bundle-enterprise-benchmark/v2"
STATUS = {"PASS", "FAIL", "NOT_RUN", "N/A"}
SHA256 = re.compile(r"[a-f0-9]{64}\Z")
ID = re.compile(r"[A-Za-z][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+){2,}\Z")
SAFE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,119}\Z")
MAX_SECONDS = 300
TARGET_SAMPLES = 30


class RunFailure(Exception):
    pass


class NotRun(Exception):
    pass


def need(condition, message):
    if not condition:
        raise ValueError(message)


def full_sha(value):
    return isinstance(value, str) and bool(SHA256.fullmatch(value))


def valid_marker(value):
    return isinstance(value, str) and 0 < len(value) <= 200 and value.isprintable()


def load(path):
    def distinct(pairs):
        out = {}
        for key, value in pairs:
            need(key not in out, f"duplicate JSON key {key}")
            out[key] = value
        return out
    with Path(path).open(encoding="utf-8") as f:
        return json.load(f, object_pairs_hook=distinct)


def write_new(path, row):
    with path.open("x", encoding="utf-8") as f:
        json.dump(row, f, indent=2, sort_keys=True)
        f.write("\n")


def sha_file(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def artifact(path):
    """Canonical media inventory, not a signature or authentication protocol."""
    if path.is_file() and not path.is_symlink():
        return {"sha256": sha_file(path), "bytes": path.stat().st_size}
    need(path.is_dir() and not path.is_symlink(), f"not a regular artifact: {path.name}")
    entries, size = [], 0
    for node in sorted(path.rglob("*")):
        info = node.lstat()
        name = str(node.relative_to(path))
        if stat.S_ISDIR(info.st_mode):
            entries.append([name, "dir", stat.S_IMODE(info.st_mode)])
        elif stat.S_ISREG(info.st_mode):
            size += info.st_size
            entries.append([name, "file", stat.S_IMODE(info.st_mode), info.st_size, sha_file(node)])
        elif stat.S_ISLNK(info.st_mode):
            target = os.readlink(node)
            need(not os.path.isabs(target) and (node.parent / target).resolve().is_relative_to(path.resolve()),
                 f"artifact symlink escapes media: {name}")
            size += len(os.fsencode(target))
            entries.append([name, "symlink", target])
        else:
            raise ValueError(f"unsupported special artifact member: {name}")
    data = json.dumps(entries, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    return {"sha256": hashlib.sha256(data).hexdigest(), "bytes": size}


def pinned(entry):
    need(isinstance(entry, dict) and set(entry) == {"path", "sha256"}
         and full_sha(entry["sha256"]), "expect pinned artifact with path and SHA-256")
    path = Path(entry["path"])
    if not path.exists():
        raise NotRun(f"local fixture missing: {path.name}")
    current = artifact(path)
    need(current["sha256"] == entry["sha256"], f"pinned artifact mismatch: {path.name}")
    return path.resolve(), current


def blocks(path):
    """Allocated bytes of the trial's per-user tree; hardlinks counted once."""
    seen, n = set(), 0
    for node in [path, *path.rglob("*")]:
        item = node.lstat()
        key = (item.st_dev, item.st_ino)
        if key not in seen:
            n += item.st_blocks * 512
            seen.add(key)
    return n


def milliseconds(t):
    return round((time.monotonic() - t) * 1000, 3)


def command(argv, env, input_bytes=None):
    start = time.monotonic()
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        p = subprocess.run(argv, input=input_bytes, stdout=stdout, stderr=stderr,
                           timeout=MAX_SECONDS, env=env)
        if p.returncode:
            stderr.seek(0)
            text = stderr.read(600).decode("utf-8", errors="replace").strip()
            # Execution happens only for operator's local synthetic fixtures.
            raise RunFailure(f"{Path(argv[0]).name}: exit {p.returncode}; {text}")
        stdout.seek(0)
        output = stdout.read(4_000_001)
        if len(output) > 4_000_000:
            raise RunFailure("output exceeds harness limit")
        return milliseconds(start), output


def useful(argv, marker, env):
    """Measure the first *complete exact* marker line and require a clean exit."""
    need(valid_marker(marker), "invalid expected output marker")
    target = marker.encode("utf-8")
    start = time.monotonic()
    total, buf, first = 0, b"", None
    with subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          env=env, start_new_session=True) as p, selectors.DefaultSelector() as sel:
        sel.register(p.stdout, selectors.EVENT_READ)
        try:
            while True:
                remaining = MAX_SECONDS - (time.monotonic() - start)
                if remaining <= 0 or not sel.select(remaining):
                    raise RunFailure("timed out waiting for useful output or process exit")
                chunk = os.read(p.stdout.fileno(), 8192)
                if not chunk:
                    break
                total += len(chunk)
                if total > 1_000_000:
                    raise RunFailure("fixture stdout exceeds harness limit")
                parts = (buf + chunk).split(b"\n")
                buf = parts.pop()
                if first is None and target in parts:
                    first = milliseconds(start)
            result = p.wait(timeout=max(0.1, MAX_SECONDS - (time.monotonic() - start)))
            if result != 0 or first is None:
                raise RunFailure(f"fixture exit {result}; first marker {'absent' if first is None else 'seen'}")
            return first
        finally:
            if p.poll() is None:
                # The process group was created here for exactly this benchmark run.
                import signal
                os.killpg(p.pid, signal.SIGKILL)
                p.wait()


def isolated_env(home):
    env = dict(os.environ)
    for variable in ("WAYLAND_DISPLAY", "DISPLAY", "DBUS_SESSION_BUS_ADDRESS",
                     "FLATPAK_USER_DIR", "FLATPAK_SYSTEM_DIR", "FLATPAK_CONFIG_DIR",
                     "APPIMAGE_EXTRACT_AND_RUN", "APPIMAGE_NOFUSE"):
        env.pop(variable, None)
    env["HOME"] = str(home)
    env["XDG_RUNTIME_DIR"] = str(home / "run")
    (home / "run").mkdir(mode=0o700, parents=True, exist_ok=True)
    for typ in ("DATA", "STATE", "CACHE", "CONFIG"):
        env[f"XDG_{typ}_HOME"] = str(home / typ.lower())
    env["LC_ALL"] = "C.UTF-8"
    return env


def version(argv, env):
    try:
        out = command(argv, env)[1].decode(errors="replace")
        return (out.splitlines() or [None])[0]
    except (OSError, RunFailure, subprocess.SubprocessError):
        return None


def host(env):
    distro = platform.freedesktop_os_release()
    return {"os": distro["ID"], "version": distro.get("VERSION_ID", "unversioned"),
            "kernel": platform.release(), "architecture": platform.machine(),
            "libc": version(["getconf", "GNU_LIBC_VERSION"], env)}


def proof_states(cli, env):
    payload = json.loads(command([cli, "ops", "inventory", "--verify", "--json"], env)[1])
    need(payload["schema"] == 1 and payload["scope"] == "user", "invalid CLI inventory")
    return {row["id"]: row["active"]["digest"] for row in payload["apps"]}


def phases():
    return {"measurements": {}, "errors": [], "prerequisites": {},
            "artifacts": {}, "versions": {}}


def interface_bytes(row):
    interface = row["prerequisites"].get("network_interface")
    if interface is None:
        return None
    need(isinstance(interface, str) and SAFE.fullmatch(interface) and len(interface) < 16,
         "invalid interface name")
    folder = Path("/sys/class/net") / interface / "statistics"
    try:
        return [int((folder / f"{kind}_bytes").read_text()) for kind in ("rx", "tx")]
    except (OSError, ValueError) as exc:
        raise NotRun("requested interface counters unavailable") from exc


def traffic_delta(before, after):
    if before is None or after is None:
        return None
    deltas = [a - b for b, a in zip(before, after, strict=True)]
    need(all(d >= 0 for d in deltas), "interface counters reset mid-trial")
    return {"rx": deltas[0], "tx": deltas[1]}


def phase(row, name, media_bytes, home, fn, get_output=None):
    before = blocks(home)
    network_before = interface_bytes(row)
    start = time.monotonic()
    fn()
    wall_ms = milliseconds(start)
    after = blocks(home)
    record = {"dur_ms": wall_ms, "disk_before_bytes": before, "disk_after_bytes": after,
              "media_bytes": media_bytes,
              "network_transfer_bytes": traffic_delta(network_before, interface_bytes(row)),
              "first_useful_ms": None}
    row["measurements"][name] = record
    if get_output is not None:
        record["first_useful_ms"] = get_output()


def portable(spec, row, home, env):
    engine = spec["engine"]
    if engine == "flatpak":
        row["status"] = "N/A"
        row["reason"] = "Flatpak has no ordinary direct-from-file launch"
        return
    path, value = pinned(spec["artifact"])
    row["artifacts"]["portable"] = value
    if engine == "appimage":
        need(path.suffix == ".AppImage" and os.access(path, os.X_OK),
             "provide executable operator-built .AppImage; normal native launch only")
        need(valid_marker(spec.get("engine_version")), "provide AppImage toolkit version")
        row["versions"]["engine"] = spec["engine_version"]
        run = [path]
    else:
        cli = Path(spec["tool"]).resolve()
        if not cli.is_file():
            raise NotRun("trusted Bundle CLI unavailable")
        runtime = cli.with_name("bundle-runtime")
        if not runtime.is_file():
            raise NotRun("trusted sibling Bundle runtime unavailable")
        row["artifacts"]["cli"] = artifact(cli)
        row["artifacts"]["runtime"] = artifact(runtime)
        row["versions"]["engine"] = version([cli, "--version"], env)
        row["verify_before_launch_ms"] = command([cli, "verify", path], env)[0]
        # This portable trial executes the embedded prefix, not an installed dispatcher.
        with runtime.open("rb") as approved, path.open("rb") as package:
            while chunk := approved.read(1 << 20):
                need(package.read(len(chunk)) == chunk, "embedded runtime differs from approved build")
        need(os.access(path, os.X_OK), "operator-built Bundle fixture must be executable")
        run = [path]
    start = time.monotonic()
    before = blocks(home)
    network_before = interface_bytes(row)
    first = useful(run, spec["stdout"], env)
    row["measurements"]["launch"] = {
        "dur_ms": milliseconds(start), "disk_before_bytes": before,
        "disk_after_bytes": blocks(home), "media_bytes": value["bytes"],
        "network_transfer_bytes": traffic_delta(network_before, interface_bytes(row)),
        "first_useful_ms": [first],
    }
    need(artifact(path) == value, "portable artifact changed during trial")


def bundle_offline(spec, row, home, env, media, sizes, apps):
    cli = Path(spec["tool"]).resolve()
    if not cli.is_file() or not cli.with_name("bundle-runtime").is_file():
        raise NotRun("trusted Bundle CLI/runtime missing")
    row["versions"]["engine"] = version([cli, "--version"], env)
    row["artifacts"]["cli"] = artifact(cli)
    row["artifacts"]["runtime"] = artifact(cli.with_name("bundle-runtime"))
    policy, row["artifacts"]["policy"] = pinned(spec["policy"])
    if not spec.get("publisher_keys"):
        raise NotRun("missing pre-approved local publisher key inputs")
    for app in apps:
        source, ref = pinned(spec["publisher_keys"][app["id"]])
        row["artifacts"]["key:" + app["id"]] = ref
        command([cli, "trust", app["id"], source], env)

    deploy = [cli, "ops", "deploy"]

    def apply(label):
        _, plan = command([*deploy, "plan", media[label], "--policy", policy, "--json"], env)
        plan_path = home.parent / f"approved-{label}.json"
        # Do not use a supplied executable/script. Only a read-only JSON plan.
        # The operator explicitly authorized this local fixture kit for the trial.
        plan_path.write_bytes(plan)
        command([*deploy, "apply", media[label], "--policy", policy, "--plan", plan_path], env)
        return plan_path

    app_entries = {}

    def install_a():
        apply("A")
        for app in apps:
            app_id = app["id"]
            command([cli, "app", "shortcut", app_id], env)
            raw = command([cli, "app", "launcher-path", app_id, "--null"], env)[1]
            need(raw.count(b"\0") == 1 and raw.endswith(b"\0"), "bad managed entry path")
            app_entries[app_id] = os.fsdecode(raw[:-1])

    def confirm(label, field):
        expected = {item["id"]: item[field] for item in apps}
        need(proof_states(cli, env) == expected, f"{label}: wrong registry content")
        return [useful([app_entries[app["id"]]], app["stdout_" + field], env)
                for app in apps]

    phase(row, "install", sizes["A"], home,
          install_a, lambda: confirm("install", "a"))
    approved = []
    phase(row, "update", sizes["B"], home, lambda: approved.append(apply("B")),
          lambda: confirm("update", "b"))
    phase(row, "rollback", sizes["B"], home,
          lambda: command([*deploy, "rollback", media["B"], "--policy", policy,
                           "--plan", approved[0]], env),
          lambda: confirm("rollback", "a"))


def flatpak_offline(spec, row, home, env, media, sizes, apps):
    flatpak = shutil.which(spec.get("tool", "flatpak"))
    if not flatpak:
        raise NotRun("Flatpak executable not installed")
    row["artifacts"]["cli"] = artifact(Path(flatpak).resolve())
    row["versions"]["engine"] = version([flatpak, "--version"], env)
    remote = spec["remote"]
    need(SAFE.fullmatch(remote), "invalid preconfigured Flatpak remote")
    fp = [flatpak, "--user"]
    configured = command([*fp, "remotes", "--columns=name"], env)[1].decode().splitlines()
    need(remote in (r.strip() for r in configured), "seed lacks operator-pinned user remote")
    for medium in media.values():
        need((medium / ".ostree/repo/config").is_file(), "expected create-usb output .ostree/repo")
    refs = [a["id"] for a in apps]

    def confirm(field):
        for entry in apps:
            out = command([*fp, "info", "--show-commit", entry["id"]], env)[1].decode().strip()
            need(out == entry[field], "Flatpak selected an unexpected commit")
        return [useful([*fp, "run", app["id"]], app["stdout_" + field], env) for app in apps]

    phase(row, "install", sizes["A"], home,
          lambda: command([*fp, "install", "--noninteractive", "-y",
                           f"--sideload-repo={media['A'] / '.ostree/repo'}", remote, *refs], env),
          lambda: confirm("a"))
    phase(row, "update", sizes["B"], home,
          lambda: command([*fp, "update", "--noninteractive", "-y",
                           f"--sideload-repo={media['B'] / '.ostree/repo'}", *refs], env),
          lambda: confirm("b"))

    def rollback():
        # Flatpak update --commit operates per ref, unlike Bundle's batch path.
        # Allow only objects already in the local repo; if they were pruned
        # this run fails and docs describe a separate media-retention variant.
        for app in apps:
            command([*fp, "update", "--noninteractive", "-y", "--no-pull",
                     "--commit=" + app["a"], app["id"]], env)
    phase(row, "rollback", 0, home, rollback, lambda: confirm("a"))


def offline(spec, row, home, env):
    if spec["engine"] == "appimage":
        row["status"] = "N/A"
        row["reason"] = "AppImage base format has no comparable managed three-app transaction"
        return
    if spec.get("offline_control") != "operator-disconnected-vm":
        raise NotRun("operator must document external VM network isolation before offline trial")
    row["prerequisites"]["offline_control"] = spec["offline_control"]
    row["prerequisites"]["kernel_isolation_measured"] = False
    apps = spec["apps"]
    need(len(apps) == 3 and len({a["id"] for a in apps}) == 3, "need exactly three distinct apps")
    for app in apps:
        need(ID.fullmatch(app["id"]) and full_sha(app["a"]) and full_sha(app["b"])
             and app["a"] != app["b"], "invalid app reference or selected revision")
    media, sizes = {}, {}
    for label in ("A", "B"):
        media[label], ref = pinned(spec["media_" + label])
        row["artifacts"]["media_" + label] = ref
        sizes[label] = ref["bytes"]
    fn = bundle_offline if spec["engine"] == "bundle" else flatpak_offline
    fn(spec, row, home, env, media, sizes, apps)
    for label, directory in media.items():
        need(artifact(directory) == row["artifacts"]["media_" + label],
             "fixture media changed during trial")


def measure(spec, output):
    need(type(spec.get("schema")) is int and spec["schema"] == 1, "unknown spec schema")
    need(spec.get("local_reviewed_test_fixtures") is True, "local approved fixtures required")
    scenario, engine = spec["scenario"], spec["engine"]
    need(scenario in {"portable", "offline-three"} and engine in {"bundle", "flatpak", "appimage"},
         "unknown comparison scenario or engine")
    need(spec["temperature"] in {"cold", "warm"} and SAFE.fullmatch(spec["sample_id"])
         and full_sha(spec["workload_sha256"]) and full_sha(spec["host_baseline_sha256"]),
         "invalid trial identity")
    row = phases() | {k: spec[k] for k in ("scenario", "engine", "temperature", "sample_id",
                                           "workload_sha256", "host_baseline_sha256")}
    row["protocol"] = PROTOCOL
    row["status"] = "PASS"
    row["host"] = host(dict(os.environ))
    row["prerequisites"]["operator_reset_declared"] = spec.get("independent_reset") is True
    row["prerequisites"]["declared"] = spec.get("declared_prerequisites", [])
    row["prerequisites"]["network_interface"] = spec.get("network_interface")
    with tempfile.TemporaryDirectory(prefix="enterprise-bench-") as temp:
        home = Path(temp) / "home"
        try:
            seed = spec.get("seed")
            if seed:
                src, desc = pinned(seed)
                need(src.is_dir(), "seed must be a prepared local VM trial home")
                # GNU cp -a preserves Flatpak hardlinks; copy not timed.
                subprocess.run(["cp", "-a", "--", src, home], check=True)
                row["artifacts"]["seed"] = desc
            env = isolated_env(home)
            row["versions"].update({name: version(argv, env) for name, argv in {
                "bubblewrap": ["bwrap", "--version"], "fuse": ["fusermount3", "--version"],
                "erofs": ["erofsfuse", "--version"], "qt": ["pkg-config", "--modversion", "Qt6Widgets"],
            }.items()})
            if scenario == "portable":
                portable(spec, row, home, env)
            else:
                offline(spec, row, home, env)
        except NotRun as exc:
            row["status"] = "NOT_RUN"
            row["reason"] = str(exc)
        except (OSError, ValueError, RunFailure, KeyError, subprocess.SubprocessError) as exc:
            row["status"] = "FAIL"
            row["errors"].append(str(exc))
    write_new(output, row)
    return 1 if row["status"] == "FAIL" else 0


def summarize(rows):
    groups = defaultdict(list)
    for row in rows:
        need(row["protocol"] == PROTOCOL and row["status"] in STATUS, "unknown evidence schema/status")
        need(row["scenario"] in {"portable", "offline-three"} and row["engine"] in
             {"bundle", "flatpak", "appimage"} and row["temperature"] in {"cold", "warm"}
             and SAFE.fullmatch(row["sample_id"]), "invalid raw trial identity")
        if row["status"] == "PASS":
            wanted = {"launch"} if row["scenario"] == "portable" else {"install", "update", "rollback"}
            need(set(row["measurements"]) == wanted, "PASS row missing mandatory result")
            for phase in row["measurements"].values():
                markers = phase.get("first_useful_ms")
                need(isinstance(markers, list) and
                     len(markers) == (1 if row["scenario"] == "portable" else 3),
                     "PASS row missing application marker duration")
                need(all(type(v) in (int, float) and math.isfinite(v) and v >= 0
                         for v in [*markers, phase.get("dur_ms")]),
                     "invalid duration in PASS row")
        need(isinstance(row.get("host"), dict), "missing benchmark host")
        need(full_sha(row["workload_sha256"]) and full_sha(row["host_baseline_sha256"]),
             "invalid raw evidence identity")
        key = json.dumps({k: row[k] for k in ("scenario", "engine", "temperature", "host",
                    "host_baseline_sha256", "workload_sha256", "versions", "artifacts")},
                         sort_keys=True, separators=(",", ":"))
        groups[key].append(row)
    result = []
    for identity, group in sorted(groups.items()):
        ids = {r["sample_id"] for r in group}
        need(len(ids) == len(group), "duplicate sample ID within identical trial group")
        statuses = {label: sum(r["status"] == label for r in group) for label in sorted(STATUS)}
        qualified = [r for r in group if r["status"] == "PASS"
                     and r["prerequisites"]["operator_reset_declared"] is True]
        aggregates = {}
        if len(qualified) >= TARGET_SAMPLES:
            phases_present = set.intersection(*(set(r["measurements"]) for r in qualified))
            for phase_name in sorted(phases_present):
                records = [r["measurements"][phase_name] for r in qualified]
                peak_line = lambda m: max(m["first_useful_ms"]) if m["first_useful_ms"] else None
                values = {"duration_ms": [m["dur_ms"] for m in records],
                          "all_app_markers_ms": [peak_line(m) for m in records]}
                aggregates[phase_name] = {}
                for name, raw in values.items():
                    if any(v is None for v in raw):
                        aggregates[phase_name][name] = None
                        continue
                    need(all(type(v) in (int, float) and math.isfinite(v) and v >= 0 for v in raw),
                         "invalid numeric measurement")
                    ordered = sorted(raw)
                    aggregates[phase_name][name] = {"p50": statistics.median(ordered),
                        "p95": ordered[math.ceil(.95 * len(ordered)) - 1]}
        result.append({"identity": json.loads(identity), "statuses": statuses,
            "independent_successes": len(qualified), "minimum": TARGET_SAMPLES,
            "statistics_status": "PASS" if aggregates else "NOT_RUN",
            "statistics": aggregates})
    return {"protocol": PROTOCOL, "groups": result}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    run = sub.add_parser("measure")
    run.add_argument("spec"); run.add_argument("output", type=Path)
    agg = sub.add_parser("summarize")
    agg.add_argument("reports", nargs="+")
    dig = sub.add_parser("digest")
    dig.add_argument("artifact", type=Path)
    args = ap.parse_args()
    if args.cmd == "measure":
        need(not args.output.exists() and not args.output.is_symlink(), "report already exists")
        return measure(load(args.spec), args.output)
    if args.cmd == "summarize":
        print(json.dumps(summarize([load(path) for path in args.reports]), indent=2, sort_keys=True))
    else:
        print(json.dumps(artifact(args.artifact), sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, KeyError) as exc:
        sys.exit(f"enterprise benchmark: {exc}")
