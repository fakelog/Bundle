#!/usr/bin/env python3
"""Signed EROFS prepare/catalog/apply, using no application execution."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile

SPEC = importlib.util.spec_from_file_location("catalog_headless", Path(__file__).with_name("catalog-headless.py"))
catalog_test = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(catalog_test)
A, B = catalog_test.A, catalog_test.B
require, digest, snapshot = catalog_test.require, catalog_test.digest, catalog_test.shape


def exercise(cli, prior, work):
    f = catalog_test.Test(cli, work)
    f.prepare()
    policy = f.policy
    selection = f.selection("choices.json", [("pilot", [(A, "A2"), (B, "B1")]),
                                             ("stable", [(A, "A1"), (B, "B1")])])
    catalog = work / "catalog source bytes"
    manifest = f.build(catalog, selection, "A1", "A2", "B1")["manifest_sha256"]

    def command(channel, destination, sha=manifest, policy_path=policy):
        return ("ops", "catalog", "prepare", catalog, "--channel", channel,
                "--expected-manifest-sha256", sha, "--policy", policy_path, destination)

    def prep(channel, destination, **kwargs):
        raw = f.cmd(*command(channel, destination), **kwargs)
        review = json.loads(raw)
        require((destination / "review.json").read_bytes() == raw, "stdout differs from review bytes")
        require(review["schema"] == 1 and review["scope"] == "local_deployment_preparation"
                and review["catalog_manifest_sha256"] == manifest and review["channel"] == channel
                and review["kit_sha256"] == digest(destination / "kit/kit.json")
                and review["policy_sha256"] == digest(policy)
                and review["plan_sha256"] == digest(destination / "plan.json"), "review hash or subject mismatch")
        return review

    def apply(destination, expected, *, plan=None, **kwargs):
        return f.cmd("ops", "deploy", "apply", destination / "kit", "--policy", policy,
                      "--plan", plan or destination / "plan.json",
                      "--expected-plan-sha256", expected, **kwargs)

    before, source_before = snapshot(f.home), snapshot(catalog)
    bad = work / "must-not-exist"
    f.cmd(*command("missing", bad), failure=b"unknown catalog channel")
    f.cmd(*command("stable", bad, "0" * 64), failure=b"independently expected")
    f.cmd(*command("stable", catalog / "out"), failure=b"overlap a resolved input")
    inner = f.home / "state" / "existing"
    inner.mkdir()
    alias = work / "alias"
    alias.symlink_to(inner.parent, target_is_directory=True)
    guarded = snapshot(f.home)
    for tmp in (inner, catalog):
        refused = subprocess.run([cli,*command("stable",bad)], env={**f.env,"TMPDIR":str(tmp)},
                                 capture_output=True,timeout=120)
        require(refused.returncode==1 and not bad.exists(),
                "verification scratch inside XDG or inputs was accepted")
    f.cmd(*command("stable", alias / "existing" / "out"), failure=b"outside resolved XDG")
    require(snapshot(f.home) == guarded and not bad.exists() and snapshot(catalog) == source_before,
            "preflight changed source or protected XDG")
    inner.rmdir()
    # Directory mtime changes above are synthetic setup, not operations records.
    before = snapshot(f.home)

    stable = work / "prepared-stable"
    review = prep("stable", stable)
    require([r["action"] for r in review["apps"]]==["install","install"],"fresh plan isn't two installs")
    require(snapshot(f.home)==before and snapshot(catalog)==source_before,"prepare changed recipient or catalog")
    require(f.cmd("ops","deploy","plan",stable/"kit","--policy",policy,"--json") ==
            (stable/"plan.json").read_bytes(),"prepare changed plan-v1 ABI bytes")
    require(f.cmd("ops","kit","inspect",stable/"kit","--policy",policy,"--json"),"prepared kit not accepted")

    second = work / "prepared stable ordinary copy"
    require(prep("stable",second) == review and (second/"review.json").read_bytes()==(stable/"review.json").read_bytes(),
            "prepare produced nondeterministic public metadata")
    busy=work/"occupied-race"
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures=[pool.submit(subprocess.run,[cli,*command("stable",busy)],env=f.env,
                            capture_output=True,timeout=120) for _ in range(2)]
    statuses=sorted(run.result().returncode for run in futures)
    require(statuses==[0,1] and (busy/"review.json").read_bytes()==(stable/"review.json").read_bytes(),
            "concurrent publication clobbered output or lost canonical bytes")
    require(not any(p.name.startswith(".bundle-envelope-") for p in work.iterdir()),"incomplete stage leaked")

    approved=stable/"plan.json"
    alternate=work/"valid-alternate-plan.json"
    alternate.write_text(json.dumps(json.loads(approved.read_bytes()),separators=(",",":"))+"\n")
    apply(stable,review["plan_sha256"],plan=alternate,failure=b"approved plan SHA-256 differs")
    apply(stable,"0"*64,failure=b"approved plan SHA-256 differs")
    require(snapshot(f.home)==before,"raw hash denial modified XDG")
    raw_policy=policy.read_bytes()
    policy.write_bytes(raw_policy+b" ")
    try:
        apply(stable,review["plan_sha256"],failure=b"plan no longer matches")
        require(snapshot(f.home)==before,"changed policy caused activation")
    finally:
        policy.write_bytes(raw_policy)

    if prior is not None:
        legacy_home=work/"prior-home"
        env={**f.env,"HOME":str(legacy_home),
             **{f"XDG_{d.upper()}_HOME":str(legacy_home/d) for d in ("data","state","config","cache")}}
        for app in (A,B):
            subprocess.run([prior,"trust",app,f.pub],env=env,check=True,capture_output=True,timeout=120)
        got=subprocess.run([prior,"ops","deploy","plan",stable/"kit","--policy",policy,"--json"],env=env,
                           check=True,capture_output=True,timeout=120)
        require(got.stdout==approved.read_bytes(),"old local plan-v1 or KIT schema changed")
        subprocess.run([prior,"ops","deploy","apply",stable/"kit","--policy",policy,"--plan",alternate],
                       env=env,check=True,capture_output=True,timeout=120)
        require((legacy_home/"data/bundle-store/registry.json").is_file(),
                "old CLI did not apply the semantic-equivalent legacy plan")

    apply(stable,review["plan_sha256"])
    steady=snapshot(f.home)
    require(b"already applied" in apply(stable,review["plan_sha256"]) and snapshot(f.home)==steady,
            "confirmed apply replay mutated state")
    pilot=work/"prepared-pilot"
    pilot_review=prep("pilot",pilot)
    require([r["action"] for r in pilot_review["apps"]]==["update","noop"]
            and pilot_review["apps"][0]["rollback"]=="eligible"
            and snapshot(f.home)==steady,"staged cohort did not plan an eligible update read-only")
    f.cmd("app","remove",B)
    changed=snapshot(f.home)
    apply(pilot,pilot_review["plan_sha256"],failure=b"stale")
    require(snapshot(f.home)==changed,"stale plan changed XDG")
    reselection=work/"fresh-pilot"
    fresh=prep("pilot",reselection)
    require([r["action"] for r in fresh["apps"]]==["update","install"] and snapshot(f.home)==changed,
            "new snapshot did not reflect recipient’s current state")
    # The published envelope is self-contained; no catalog or package source
    # paths are referenced by either newly approved plan or its kit.
    catalog.rename(work/"removed-source")
    apply(reselection,fresh["plan_sha256"])
    for row,label in zip(fresh["apps"],("A2","B1"),strict=True):
        installed=f.installed_path(row["id"])
        require(digest(installed)==row["file_sha256"]==digest(f.artifacts[label][0])
                and digest(reselection/"kit"/(row["digest"]+".bundle"))==row["file_sha256"],
                "prepared and installed bytes differ")
    return {"schema":1,"status":"PASS","scope":"same_host_private_xdg_headless",
            "stable_actions":[r["action"] for r in review["apps"]],
            "pilot_actions":[r["action"] for r in pilot_review["apps"]],
            "wrong_channel_pin_state_policy_hash_no_write":"PASS","independent_of_removed_catalog":"PASS",
            "deterministic":"PASS","simultaneous_no_replace":"PASS",
            "legacy_kit_and_plan": "PASS" if prior is not None else "NOT_RUN",
            "application_launch":"NOT_RUN"}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli",type=Path)
    parser.add_argument("--prior-cli",type=Path)
    parser.add_argument("--report",type=Path)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="bundle-catalog-prepare-") as path:
        result=exercise(args.cli.resolve(),args.prior_cli.resolve() if args.prior_cli else None,Path(path))
    line=json.dumps(result,sort_keys=True)+"\n"
    if args.report:
        with args.report.open("x",encoding="utf-8") as f:
            f.write(line)
    print(line,end="")


if __name__=="__main__":
    main()
