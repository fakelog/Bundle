#!/usr/bin/env python3
"""Build a fixture inventory, check identical bytes on a host, or validate proof offline."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import re
import subprocess
import sys

FIXTURES = {
    "Static": ("AppRun", "bundle-portability-static-ok"),
    "Qt": ("AppRun", "bundle-portability-qt-ok"),
    "Bundled": ("bin/app", "bundle-portability-shared-library-ok"),
}
TOOLS = {"bundle", "bundle-runtime"}
GATES = {"inspect", "verify", "mount", "execute"}
STATES = {"PASS", "FAIL", "NOT_RUN"}
VERSIONS = {
    "bundle": ("--version",),
    "bwrap": ("--version",),
    "erofsfuse": ("--version",),
    "fusermount3": ("--version",),
    "mkfs.erofs": ("-V",),
    "qt": ("pkg-config", "--modversion", "Qt6Widgets"),
    "kwin_wayland": ("--version",),
    "libc": ("getconf", "GNU_LIBC_VERSION"),
}
FULL_GIT = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})\Z")
SHA256 = re.compile(r"[a-f0-9]{64}\Z")
OS_ID = re.compile(r"[a-z0-9._-]{1,64}\Z")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def keys(value, expected, name):
    require(isinstance(value, dict) and set(value) == expected, f"invalid {name} fields")


def valid_text(value, *, limit=512):
    return isinstance(value, str) and 0 < len(value) <= limit and value.isprintable()


def parse_json(raw):
    def unique(items):
        value = {}
        for key, item in items:
            require(key not in value, f"duplicate JSON key: {key}")
            value[key] = item
        return value

    return json.loads(raw, object_pairs_hook=unique)


def filename(kind):
    return "org.example.Portability" + kind + ".bundle"


def read_sha(path):
    require(path.is_file() and not path.is_symlink(), f"expected regular file: {path.name}")
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def write_json(path, value):
    with path.open("x", encoding="utf-8") as f:
        json.dump(value, f, indent=2, sort_keys=True, ensure_ascii=True)
        f.write("\n")


def distribution():
    os_release = platform.freedesktop_os_release()
    return {
        "id": os_release["ID"],
        "version": os_release.get("VERSION_ID") or os_release.get("BUILD_ID") or "unversioned",
        "kernel": platform.release(),
        "architecture": platform.machine(),
        "system": platform.system(),
    }


def cmd_text(argv, *, timeout=12):
    try:
        out = subprocess.run(argv, capture_output=True, check=True, timeout=timeout)
        return out.stdout.decode("utf-8", errors="replace").strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def revisions(repo):
    def rev(name):
        value = subprocess.check_output(["git", "-C", repo, "rev-parse", name], text=True)
        value = value.strip()
        require(FULL_GIT.fullmatch(value), f"invalid Git revision {name}")
        return value

    return {"commit": rev("HEAD"), "tree": rev("HEAD^{tree}")}


def tool_hashes(cli):
    return {name: read_sha(cli.parent / name) for name in sorted(TOOLS)}


def package_hashes(root, kinds):
    return {filename(kind): read_sha(root / filename(kind)) for kind in kinds}


def manifest_record(path, cli, repo):
    # Tool hashes and Git revision are recorded independently. This does not
    # establish provenance unless the caller actually built the toolchain from this tree.
    status = subprocess.check_output(["git", "-C", repo, "status", "--porcelain"])
    require(not status.strip(), "build must use a clean fixture-source Git checkout")
    write_json(path / "fixture-manifest.json", {
        "schema": 2,
        "source": revisions(repo),
        "builder": distribution(),
        "tools": tool_hashes(cli),
        "fixtures": package_hashes(path, FIXTURES),
    })


def valid_hashes(value, expected, name):
    keys(value, expected, name)
    require(all(isinstance(h, str) and SHA256.fullmatch(h) for h in value.values()),
            f"invalid {name} SHA-256")


def check_host(value, name):
    keys(value, {"id", "version", "kernel", "architecture", "system"}, name)
    require(isinstance(value["id"], str) and OS_ID.fullmatch(value["id"]),
            f"invalid {name} OS ID")
    require(value["architecture"] == "x86_64" and value["system"] == "Linux",
            f"invalid {name} platform")
    require(valid_text(value["version"]) and valid_text(value["kernel"]),
            f"invalid {name} version/kernel")


def load_v2(path):
    require(path.stat().st_size > 0 and path.stat().st_size < 128000, "invalid manifest size")
    manifest = parse_json(path.read_bytes())
    keys(manifest, {"schema", "source", "builder", "tools", "fixtures"}, "fixture manifest")
    require(type(manifest["schema"]) is int and manifest["schema"] == 2,
            "unknown fixture manifest schema")
    keys(manifest["source"], {"commit", "tree"}, "source revision")
    require(all(isinstance(v, str) and FULL_GIT.fullmatch(v) for v in manifest["source"].values()),
            "invalid fixture manifest revision")
    check_host(manifest["builder"], "builder")
    valid_hashes(manifest["tools"], TOOLS, "tools")
    valid_hashes(manifest["fixtures"], {filename(k) for k in FIXTURES}, "fixtures")
    return manifest


def legacy_checksums(path, expected):
    # Original fixture kit had no manifest.json, only coreutils checksum files.
    # Never resolve a filename from such a file until it matches our fixed allowlist.
    require(path.is_file() and path.stat().st_size < 64000, f"invalid size for {path.name}")
    sums = {}
    for line in path.read_text(encoding="ascii").splitlines():
        match = re.fullmatch(r"([a-f0-9]{64}) [ *](?:\./)?([a-zA-Z0-9._-]+)", line)
        require(match is not None, f"invalid line in {path.name}")
        sha, name = match.groups()
        require(name in expected and name not in sums, f"unexpected or repeated {name}")
        sums[name] = sha
    keys(sums, expected, path.name)
    return sums


def kit(path, cli, expected_manifest):
    tool = tool_hashes(cli)
    ref = path / "fixture-manifest.json"
    if ref.exists() or ref.is_symlink():
        sha = read_sha(ref)
        require(expected_manifest is None or expected_manifest == sha,
                "fixture manifest differs from its independently recorded SHA-256")
        entry = load_v2(ref)
        payload = package_hashes(path, FIXTURES)
        require(payload == entry["fixtures"], "fixture SHA-256 mismatch")
        require(tool == entry["tools"], "CLI/runtime SHA-256 mismatch")
        return 2, sha, entry["source"], payload, tool

    require(expected_manifest is None, "missing expected v2 fixture manifest")
    payload = package_hashes(path, ("Static", "Qt"))
    metadata = {"builder.txt", "dynamic-needed.txt", "tool-hashes.txt"}
    sums = legacy_checksums(path / "SHA256SUMS", set(payload) | metadata)
    require(sums == (payload | {name: read_sha(path / name) for name in metadata}),
            "legacy fixture SHA-256 mismatch")
    require(legacy_checksums(path / "tool-hashes.txt", TOOLS) == tool,
            "legacy CLI/runtime SHA-256 mismatch")
    return 1, None, None, payload, tool


def run_gate(name, argv, validate=None):
    try:
        result = subprocess.run(argv, capture_output=True, check=False, timeout=90)
        if result.returncode:
            output = result.stderr.decode(errors="replace").strip()
            print(f"{name}: FAIL ({result.returncode})\n{output[-1500:]}", file=sys.stderr)
            return "FAIL"
        if validate is not None:
            validate(result.stdout)
        print(f"{name}: PASS")
        return "PASS"
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        print(f"{name}: FAIL ({e})", file=sys.stderr)
        return "FAIL"


def fixture_metadata(data, kind, entrypoint):
    info = parse_json(data)
    require(isinstance(info, dict), "inspect did not return a manifest")
    require(info.get("entrypoint") == entrypoint, "wrong entrypoint in manifest")
    require(info.get("id") == filename(kind).removesuffix(".bundle"), "wrong ID in manifest")


def fixture_output(data, expected):
    require(data == (expected + "\n").encode("ascii"), "unexpected fixture stdout")


def host_versions(cli):
    result = {}
    for label, flags in VERSIONS.items():
        if label == "bundle":
            out = cmd_text([str(cli), *flags])
        else:
            out = cmd_text([label, *flags] if flags[0].startswith("-") else list(flags))
        # erofsfuse availability/version flags are not uniform across releases.
        result[label] = next((s for s in out.splitlines() if valid_text(s)), None)
    return result


def check(cli, path, report, mode, expected_manifest, repo):
    version, fingerprint, source, payload, tool_hash = kit(path, cli, expected_manifest)
    evidence = {
        "schema": 1, "fixture_schema": version, "manifest_sha256": fingerprint,
        "source": source, "runner": revisions(repo), "mode": mode, "host": distribution(),
        "versions": host_versions(cli), "tools": tool_hash, "fixtures": payload,
        "checks": {name: {gate: "NOT_RUN" for gate in sorted(GATES)} for name in payload},
        "desktop": "NOT_RUN",
    }
    if source is not None:
        require(evidence["runner"] == source, "check must use the fixture-source Git revision")
        require(not subprocess.check_output(["git", "-C", repo, "status", "--porcelain"]).strip(),
                "check must use a clean fixture-source Git checkout")
    # 'x' prevents overwriting an earlier run. Keep separate reports outside
    # the distributed kit. The check itself never calls pack or writes fixtures.
    require(not report.exists() and not report.is_symlink(), "report file already exists")
    require(not report.resolve().is_relative_to(path.resolve()), "report must be outside fixture kit")
    for kind, (entrypoint, expected) in FIXTURES.items():
        name = filename(kind)
        if name not in payload:
            continue
        bundle = path / name
        stages = evidence["checks"][name]
        stages["verify"] = run_gate(f"{kind}/verify", [cli, "verify", bundle])
        stages["inspect"] = run_gate(f"{kind}/inspect", [cli, "inspect", "--manifest", bundle],
                                     lambda data: fixture_metadata(data, kind, entrypoint))
        if mode != "headless" and stages["verify"] == stages["inspect"] == "PASS":
            stages["mount"] = run_gate(f"{kind}/mount", [cli, "check", bundle])
            if stages["mount"] == "PASS":
                stages["execute"] = run_gate(f"{kind}/execute", [cli, "--internal-open-v1", bundle],
                                              lambda data: fixture_output(data, expected))
    if mode == "desktop":
        require(version == 2, "legacy fixtures did not include a Wayland window probe")
        if all(s["execute"] == "PASS" for s in evidence["checks"].values()):
            evidence["desktop"] = run_gate(
                "desktop/KDE Wayland",
                ["bash", repo / "ci/portability/desktop.sh", cli, path / filename("Qt")],
            )
    # Confirm nothing changed mid-run; any missing/mismatched kits are hard failures.
    require(kit(path, cli, expected_manifest) == (version, fingerprint, source, payload, tool_hash),
            "fixture or CLI changed during the run")
    write_json(report, evidence)
    required = {"verify", "inspect"} if mode == "headless" else GATES
    passed = all(s[gate] == "PASS" for s in evidence["checks"].values() for gate in required)
    if mode == "desktop":
        passed = passed and evidence["desktop"] == "PASS"
    print(f"evidence: {report}; desktop={evidence['desktop']}; mode={mode}")
    return 0 if passed else 1


def validate_evidence(manifest, fingerprint, reports, expected_source, expected_os):
    require(manifest["source"] == expected_source, "unexpected fixture Git commit/tree")
    require(len(expected_os) >= 2 and len(set(expected_os)) == len(expected_os)
            and all(OS_ID.fullmatch(osid) for osid in expected_os),
            "require two or more distinct expected OS IDs")
    seen = set()
    for report in reports:
        keys(report, {"schema", "fixture_schema", "manifest_sha256", "source", "runner",
                     "mode", "host", "versions", "tools", "fixtures", "checks", "desktop"},
             "evidence")
        require(type(report["schema"]) is int and report["schema"] == 1,
                "unsupported evidence schema")
        require(type(report["fixture_schema"]) is int and report["fixture_schema"] == 2,
                "evidence requires v2 fixtures with explicit Git provenance")
        require(report["manifest_sha256"] == fingerprint, "wrong manifest SHA-256")
        require(report["source"] == expected_source and report["runner"] == expected_source,
                "wrong evidence Git commit/tree")
        require(report["tools"] == manifest["tools"], "wrong CLI/runtime checksums")
        require(report["fixtures"] == manifest["fixtures"], "wrong fixture set or checksums")
        check_host(report["host"], "evidence host")
        osid = report["host"]["id"]
        require(osid in expected_os and osid not in seen, f"unexpected or duplicate OS: {osid}")
        seen.add(osid)
        keys(report["versions"], set(VERSIONS), "versions")
        require(all(value is None or valid_text(value) for value in report["versions"].values()),
                "invalid key tool version")
        require(valid_text(report["versions"]["bundle"]), "missing CLI version")
        keys(report["checks"], set(manifest["fixtures"]), "fixture gates")
        require(report["mode"] == "desktop", "acceptance requires the desktop gate on every OS")
        require(report["desktop"] == "PASS", f"{osid}: desktop gate not PASS")
        for name, stages in report["checks"].items():
            keys(stages, GATES, "fixture gate")
            for gate, status in stages.items():
                require(isinstance(status, str) and status in STATES, "unrecognized gate state")
                require(status == "PASS", f"{osid}/{name}/{gate}: gate not PASS")
    require(seen == set(expected_os), "missing evidence for an expected OS")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    m = sub.add_parser("manifest")
    c = sub.add_parser("check")
    for cmd in (m, c):
        cmd.add_argument("directory", type=Path)
        cmd.add_argument("cli", type=Path)
        cmd.add_argument("repo", type=Path)
    c.add_argument("report", type=Path)
    c.add_argument("--mode", choices=["headless", "runtime", "desktop"], default="runtime")
    c.add_argument("--manifest-sha256")
    val = sub.add_parser("validate")
    val.add_argument("--manifest", required=True, type=Path)
    val.add_argument("--manifest-sha256", required=True)
    val.add_argument("--git-commit", required=True)
    val.add_argument("--git-tree", required=True)
    val.add_argument("--os", action="append", required=True)
    val.add_argument("evidence", nargs="+", type=Path)
    args = parser.parse_args()
    if args.action == "manifest":
        manifest_record(args.directory, args.cli, args.repo)
    elif args.action == "check":
        require(args.manifest_sha256 is None or SHA256.fullmatch(args.manifest_sha256),
                "invalid manifest SHA-256")
        return check(args.cli, args.directory, args.report, args.mode, args.manifest_sha256, args.repo)
    else:
        fingerprint = read_sha(args.manifest)
        require(fingerprint == args.manifest_sha256, "unexpected manifest SHA-256")
        manifest = load_v2(args.manifest)
        reports = []
        for path in args.evidence:
            require(path.stat().st_size < 128000, "evidence file too large")
            reports.append(parse_json(path.read_bytes()))
        validate_evidence(manifest, fingerprint, reports,
                          {"commit": args.git_commit, "tree": args.git_tree}, args.os)
        print("PASS: exact fixture/CLI hashes and source; independent OS IDs; all required gates")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        sys.exit(f"portability evidence: {exc}")
