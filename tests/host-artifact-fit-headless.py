#!/usr/bin/env python3
"""Real private Debian/amd64 publisher/recipient smoke, without mounting or running apps."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent.parent
HOST = HERE / "ci/host-package.sh"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def command(*args, env, codes=(0,)):
    p = subprocess.run(args, env=env, capture_output=True, timeout=120)
    if p.returncode not in codes:
        raise AssertionError((p.returncode, p.stderr.decode(), p.stdout.decode()))
    return p


def keypair(work, name, env):
    priv, pub = work / (name + ".pem"), work / (name + ".pub")
    command("/usr/bin/openssl", "genpkey", "-algorithm", "Ed25519", "-out", priv, env=env)
    command("/usr/bin/openssl", "pkey", "-in", priv, "-pubout", "-out", pub, env=env)
    return priv, pub


def xdg(root):
    return tuple((p.relative_to(root).as_posix(), p.stat().st_mode, digest(p) if p.is_file() else None)
                 for p in sorted(root.rglob("*")))


def flags(sample, result, release, **changes):
    art = result["artifact"]
    inputs = {"sdk-report": sample / "artifact-sdk.json", "expected-sdk-sha256": result["sdk_report_sha256"],
              "expected-bundle-sha256": art["bundle_sha256"], "expected-id": art["app_id"],
              "expected-bundle-digest": art["bundle_digest"], "expected-publisher": art["publisher_sha256"]}
    inputs.update(changes)
    return HOST, "preflight-bundle", sample / "app.bundle", *(
        token for item, value in inputs.items() for token in ("--" + item, value)), *release, "--json"


def exercise(args, work):
    release = ("--release-root", args.release_root, "--descriptor", args.descriptor,
               "--expected-sha256", args.expected_sha256, "--commit", args.commit, "--tree", args.tree)
    home = work / "home"
    home.mkdir()
    env = dict(os.environ, HOME=str(home), TMPDIR=str(work), LC_ALL="C",
               **{f"XDG_{name}_HOME": str(home / name.lower()) for name in ("DATA", "STATE", "CONFIG", "CACHE")})
    env.pop("XDG_RUNTIME_DIR", None)
    priv, pub = keypair(work, "publisher", env)
    other, _ = keypair(work, "second-publisher", env)
    layout = work / "layout"
    layout.mkdir()
    placement = json.loads(command(HOST, "layout", "--root", layout, *release, env=env).stdout)
    cli = layout / placement["version_directory"] / "bundle"

    def sample_build(kind, destination, key=priv):
        return json.loads(command(HOST, "build-sdk-sample", kind, "--sign-key", key,
                                  "--output", destination, *release, env=env).stdout)

    results = {}
    for mode in ("static", "shared"):
        sample = work / mode
        result = sample_build(mode, sample)
        bound = sample / "artifact-sdk.json"
        assert result["sdk_report_sha256"] == digest(bound)
        assert result["artifact"]["bundle_sha256"] == digest(sample / "app.bundle")
        assert result["artifact"]["bundle_sha256"] != result["artifact"]["bundle_digest"]
        art = result["artifact"]
        # The authoring and failure paths must not bootstrap trust.
        before = xdg(home)
        assert not command(*flags(sample, result, release), env=env, codes=(1,)).stdout
        assert xdg(home) == before
        command(cli, "trust", art["app_id"], pub, env=env)
        before = xdg(home)
        verdict = command(*flags(sample, result, release), env=env, codes=(0, 2))
        data = json.loads(verdict.stdout)
        assert data["artifact"] == art and data["sdk_report_sha256"] == digest(bound)
        assert data["tool"] == result["tool"] and data["tool"]["source"] == {"commit": args.commit, "tree": args.tree}
        assert data["checks"]["architecture"]["status"] == "PASS"
        assert data["checks"]["dependencies"]["status"] == "PASS"
        assert data["checks"]["sdk_scope"]["status"] == "PASS"
        assert data["payload_execution"] == data["mount"] == "NOT_RUN"
        assert (verdict.returncode == 0) == (data["status"] == "READY_FOR_SMOKE")
        assert str(work) not in verdict.stdout.decode() and xdg(home) == before
        if mode == "static":
            assert data["checks"]["runtime_loader_layout"]["status"] == "NOT_APPLICABLE"
        results[mode] = data

    sample = work / "static"
    result = {"artifact": results["static"]["artifact"], "sdk_report_sha256": results["static"]["sdk_report_sha256"]}
    before = xdg(home)
    for flag in ("expected-bundle-sha256", "expected-bundle-digest", "expected-sdk-sha256", "expected-publisher"):
        assert not command(*flags(sample, result, release, **{flag: "a"*64}), env=env, codes=(1,)).stdout
    assert not command(*flags(sample, result, release, **{"expected-id": "org.example.Wrong"}),
                       env=env, codes=(1,)).stdout

    wrong_release = list(release)
    wrong_release[wrong_release.index("--expected-sha256") + 1] = "a"*64
    assert not command(*flags(sample, result, wrong_release), env=env, codes=(1,)).stdout
    changed = work / "changed-artifact"
    changed.mkdir()
    (changed / "app.bundle").write_bytes((sample / "app.bundle").read_bytes() + b"\n")
    assert not command(*flags(changed, result, release, **{"sdk-report": sample / "artifact-sdk.json"}),
                       env=env, codes=(1,)).stdout

    other_out = work / "other-same-id"
    other_report = sample_build("static", other_out, other)
    assert other_report["artifact"]["app_id"] == result["artifact"]["app_id"]
    assert other_report["artifact"]["bundle_sha256"] != result["artifact"]["bundle_sha256"]
    assert not command(*flags(sample, result, release, **{"sdk-report": other_out / "artifact-sdk.json",
                       "expected-sdk-sha256": other_report["sdk_report_sha256"]}), env=env, codes=(1,)).stdout

    report = sample / "artifact-sdk.json"
    alternative = work / "alternative.json"
    loaded = json.loads(report.read_text())
    alternative.write_text(json.dumps(loaded, separators=(",", ":")) + "\n")
    assert not command(*flags(sample, result, release, **{"sdk-report": alternative}), env=env, codes=(1,)).stdout

    def alternate(record, code):
        alternative.write_text(json.dumps(record) + "\n")
        return command(*flags(sample, result, release, **{"sdk-report": alternative,
                       "expected-sdk-sha256": digest(alternative)}), env=env, codes=(code,))

    for identity in ("cli_sha256", "runtime_sha256", "cargo_lock_sha256", "release_descriptor_sha256", "target"):
        copy = json.loads(report.read_text())
        copy["tool"][identity] = "a"*64
        assert not alternate(copy, 1).stdout
    copy = json.loads(report.read_text())
    copy["tool"]["source"]["tree"] = "a"*40
    assert not alternate(copy, 1).stdout

    for choice in ("partial", "dynamic", "arch", "script", "unresolved"):
        copy = json.loads(report.read_text())
        elf = copy["inventory"]["objects"][0]
        mapping = {
            "partial": ("sdk_scope", "UNKNOWN"),
            "dynamic": ("sdk_scope", "UNKNOWN"),
            "script": ("sdk_scope", "UNKNOWN"),
            "arch": ("architecture", "BLOCKED"),
            "unresolved": ("dependencies", "UNKNOWN"),
        }
        if choice == "partial":
            copy["inventory"]["partial"] = True
        elif choice == "dynamic":
            copy["dynamic_loading_observation"] = "observed"
        elif choice == "script":
            copy["inventory"]["entrypoint"]["kind"] = "script"
        elif choice == "arch":
            elf["class"] = "ELF32"
        else:
            elf["needed"] = ["libunspecified.so"]
            elf["dependencies"] = [{"name": "libunspecified.so", "status": "unknown",
                                    "candidate_count": 0, "candidates": []}]
        row, status = mapping[choice]
        assert json.loads(alternate(copy, 2).stdout)["checks"][row]["status"] == status

    symlink = work / "report-link"
    symlink.symlink_to(report)
    assert not command(*flags(sample, result, release, **{"sdk-report": symlink}), env=env, codes=(1,)).stdout
    fifo = work / "report-pipe"
    os.mkfifo(fifo)
    assert not command(*flags(sample, result, release, **{"sdk-report": fifo}), env=env, codes=(1,)).stdout
    secret = home / "state"
    protected_env = dict(env, TMPDIR=str(secret))
    assert not command(*flags(sample, result, release), env=protected_env, codes=(1,)).stdout
    assert xdg(home) == before

    # Assert the two distinct failures on real Debian systems exhibiting this
    # exact layout, but do not call fixtures without the layout "qualified".
    checks = results["shared"]["checks"]
    if Path("/lib64/ld-linux-x86-64.so.2").is_file() and not Path("/usr/lib/ld-linux-x86-64.so.2").exists():
        assert checks["runtime_loader_layout"]["reason"] == "projected_lib64_loader_missing"
    if not Path("/dev/fuse").exists():
        assert all(r["checks"]["fuse"]["status"] == "BLOCKED" for r in results.values())
    return {"schema": 1, "status": "PASS", "scope": "same_host_private_xdg_no_payload_execution",
            "checks": {"signed_samples": "PASS", "exact_bindings_and_current_publisher_pin": "PASS",
                       "conservative_partial_arch_script_loader_and_libraries": "PASS",
                       "no_xdg_changes_or_path_disclosure": "PASS"}, "reports": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release-root", type=Path, required=True)
    parser.add_argument("--descriptor", default="release-evidence.json")
    parser.add_argument("--expected-sha256", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--tree", required=True)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="bundle-fit-drill-") as path:
        report = exercise(args, Path(path))
    if args.report:
        with args.report.open("x") as file:
            json.dump(report, file, indent=2, sort_keys=True)
            file.write("\n")
    summary = {name: {k: doc["checks"][k]["status"] for k in ("fuse", "runtime_loader_layout", "sdk_scope")}
               for name, doc in report["reports"].items()}
    print(json.dumps({"status": report["status"], "scope": report["scope"], "observed": summary}, sort_keys=True))


if __name__ == "__main__":
    main()
