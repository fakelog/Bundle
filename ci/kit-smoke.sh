#!/usr/bin/env bash
# Real EROFS/sign/build/inspect/plan/apply on synthetic data, no app launch.
set -euo pipefail
umask 077
[[ $# == 1 && $(id -u) != 0 ]] || { echo "usage (unprivileged): $0 /path/to/bundle" >&2; exit 2; }
cli=$(realpath -- "$1")
python3 - "$cli" <<'PY'
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

binary = sys.argv[1]
ids = ("org.example.KitAlpha", "org.example.KitBeta")
def require(ok, why):
    if not ok:
        raise SystemExit(why)

with tempfile.TemporaryDirectory(prefix="bundle-kit-smoke-") as name:
    work = Path(name)

    def run(side, *args):
        user = work / side
        env = {**os.environ, "HOME": str(user), "XDG_DATA_HOME": str(user / "data"),
               "XDG_STATE_HOME": str(user / "state")}
        completed = subprocess.run([binary, *args], cwd=work, env=env,
                                   check=True, stdout=subprocess.PIPE)
        return completed.stdout

    def digest(path):
        with path.open("rb") as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()

    def pins(side):
        base = work / side / "state/bundle/publishers"
        return {p.name: digest(p) for p in base.iterdir() if p.is_file()}

    def key(*args):
        subprocess.run(["/usr/bin/openssl", *args], cwd=work, check=True)

    key("genpkey", "-algorithm", "ED25519", "-out", "fixture-private.pem")
    key("pkey", "-in", "fixture-private.pem", "-pubout", "-out", "fixture-public.pem")
    signed = ("initial file name.bundle", "other edition.data")
    rules = []
    for i, (app_id, output) in enumerate(zip(ids, signed, strict=True)):
        payload = work / f"payload-{i}"
        payload.mkdir()
        (payload / "AppRun").write_text(f"#!/bin/sh\nprintf 'fixture {i} never launched\\n'\n")
        (payload / "AppRun").chmod(0o700)
        run("builder", "pack", str(payload), app_id, "AppRun", f"unsigned-{i}")
        run("builder", "sign", f"unsigned-{i}", "fixture-private.pem", "-o", output)
        lines = run("builder", "inspect", output).decode().splitlines()
        internal = lines[0].removeprefix("sha256=")
        fingerprint = lines[1].removeprefix("publisher-sha256=")
        require(len(internal) == len(fingerprint) == 64, "unexpected signed fixture")
        rules.append({"id": app_id, "digests": [internal], "publishers": [fingerprint],
                      "allowed_scopes": []})
        # Test-only preparation using independently provisioned signer material.
        for side in ("builder", "target"):
            run(side, "trust", app_id, "fixture-public.pem")

    (work / "policy.json").write_text(json.dumps({"schema": 1, "require_signed": True,
                                               "apps": rules}) + "\n")
    pin_snapshot = {side: pins(side) for side in ("builder", "target")}
    first = run("builder", "ops", "kit", "build", "out", "--policy", "policy.json", "--", *signed)
    reversed_args = run("builder", "ops", "kit", "build", "out-reordered", "--policy",
                        "policy.json", "--", *reversed(signed))
    require(first == reversed_args and (work / "out/kit.json").read_bytes() ==
            (work / "out-reordered/kit.json").read_bytes(), "kit input order changed deterministic report or manifest")
    info = json.loads(first)
    inspected = run("target", "ops", "kit", "inspect", "out", "--policy", "policy.json", "--json")
    require(first == inspected, "inspected kit report differs from builder")
    require(not (work / "target/data").exists(), "read-only inspect created target store")
    plan = run("target", "ops", "deploy", "plan", "out", "--policy", "policy.json", "--json")
    (work / "reviewed-local-plan.json").write_bytes(plan)  # accepted only in this disposable fixture
    require(not (work / "target/data").exists(), "plan created target store")
    run("target", "ops", "deploy", "apply", "out", "--policy", "policy.json",
        "--plan", "reviewed-local-plan.json")
    require(pin_snapshot == {side: pins(side) for side in ("builder", "target")}, "kit or deploy modified publisher pins")
    require(not (work / "builder/data").exists(), "kit build modified source store")

    results = []
    for i, row in enumerate(info["apps"]):
        installed = Path(run("target", "app", "path", ids[i]).decode().rstrip("\n"))
        require(row["id"] == ids[i] and row["file_sha256"] != row["digest"] and
                row["file_sha256"] == digest(work / signed[i]) ==
                digest(work / "out" / row["file"]) == digest(installed),
                "source, copied and installed package bytes differ")
        results.append({"id": row["id"], "bytes": row["package_bytes"],
                        "file_sha256": row["file_sha256"]})
    print(json.dumps({"schema": 1, "gate": "offline-kit-build", "status": "PASS",
                      "facts": {"manual_kit_json_changes": 0, "build_steps_per_kit": 1,
                                "app_launch": "NOT_RUN", "deterministic_order": "PASS",
                                "byte_identity": "PASS", "read_only_inspect": "PASS"},
                      "kit_sha256": info["kit_sha256"], "packages": results}, sort_keys=True))
PY
