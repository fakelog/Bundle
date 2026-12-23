#!/usr/bin/env python3
"""Exercise explicit, reviewed garbage collection on real signed packages in disposable XDG trees."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

lab = runpy.run_path(str(Path(__file__).with_name("retention-headless.py")))
Fixture, A, B = lab["Fixture"], lab["A"], lab["B"]
sha, snapshot, require = lab["sha"], lab["snapshot"], lab["require"]


def plan(f, dest, *, env=None):
    dest.write_bytes(f.command("app", "gc", "--dry-run", "--json", env=env))
    return json.loads(dest.read_bytes())


def apply(f, path, expect="APPLIED", *, env=None, pin=None, message=None):
    result = subprocess.run(
        [f.cli, "app", "gc", "--apply-plan", path, "--expected-plan-sha256", pin or sha(path)],
        env=env or f.env, capture_output=True, timeout=120)
    if message is not None:
        require(result.returncode > 0 and not result.stdout and message in result.stderr,
                "expected input refusal: " + result.stderr.decode(errors="replace"))
        return None
    require(result.returncode == (0 if expect == "APPLIED" else 1),
            f"unexpected status rc={result.returncode!r} {result.stderr.decode(errors='replace')}")
    answer = json.loads(result.stdout)
    require(answer["status"] == expect, f"expected {expect}, got {answer}")
    return answer


def orphan(f, store, variant):
    # A detached verified object is a normal outcome of a stopped staging
    # operation. Place a separate real signed fixture in the synthetic store.
    payload = f.root/"AppDir"
    (payload/"marker").write_text(variant, encoding="utf-8")
    unsigned, signed = f.root/f"{variant}.unsigned", f.root/f"{variant}.signed"
    f.command("pack", payload, B, "AppRun", unsigned, "network")
    f.command("sign", unsigned, f.root/"synthetic.key", "-o", signed)
    digest = f.result("permissions", "--json", signed)["sha256"]
    destination = store/digest
    shutil.copyfile(signed, destination)
    destination.chmod(0o400)
    return destination


def update(f, revision):
    current_kit = f.root/(revision+"-kit")
    if not current_kit.exists():
        f.command("ops", "kit", "build", current_kit, "--policy", f.policy, "--", f.files[revision][0])
    p = f.plan(current_kit, "deploy-" + revision + ".json")
    f.apply(current_kit, p)


def exercise(cli, root):
    f = Fixture(cli, root)
    gates = []
    empty_env = f.environment(root/"empty-home")
    empty_plan = root/"empty-plan.json"
    empty = plan(f, empty_plan, env=empty_env)
    require(empty["status"]=="REVIEW_REQUIRED" and not empty["scope"] and not empty["candidates"]
            and not snapshot(root/"empty-home"), "dry run creates an absent store")
    require(not apply(f, empty_plan, env=empty_env)["removed"]
            and not snapshot(root/"empty-home"), "empty apply creates an absent store")
    gates.append("absent_xdg_read_only_even_after_approved_empty_plan")

    f.prepare()
    selection = f.select("retained.json", [f.row("A1"), f.row("B1")])
    media = root/"detached-media"
    receipt = f.result(*f.export_args(media, selection))
    original_file = f.a1_path
    original_hash = sha(original_file)
    media_file = media/"kit"/receipt["apps"][0]["file"]
    require(sha(media_file)==original_hash and media_file.stat().st_ino != original_file.stat().st_ino,
            "retained package was not independent")
    update(f, "A2")
    update(f, "A3")
    require(original_file.exists(), "offline update unexpectedly collected a historic object")
    f.profile(A, "A3")
    store = original_file.parent
    # Unrecognised file, stale temp, damaged digest-name, symbolic link,
    # special file and multi-link known object may never enter this plan.
    fake = store/("a"*64)
    fake.write_bytes(b"synthetic unverified file"*10)
    fake.chmod(0o400)
    symlink = store/("b"*64)
    symlink.symlink_to(f.files["A1"][0])
    fifo = store/("c"*64)
    os.mkfifo(fifo, 0o600)
    link = store/("d"*64)
    os.link(f.b1_path, link)
    incoming, unknown = store/".incoming-synthetic", store/"operator-notes"
    incoming.write_text("keep", encoding="utf-8")
    unknown.write_text("keep", encoding="utf-8")
    # Registry staging lives outside the object directory and is never considered.
    registry_temp = f.registry.parent/".registry-synthetic"
    registry_temp.write_text("keep", encoding="utf-8")
    other_orphan = orphan(f, store, "synthetic-unattached-B2")
    planned = root/"gc-review.json"
    before = snapshot(f.home)
    observed = plan(f, planned)
    copy = root/"gc-review-duplicate.json"
    require(plan(f,copy)==observed and planned.read_bytes()==copy.read_bytes(),
            "dry run is not deterministic")
    expected = sorted([original_file.name, other_orphan.name])
    require(observed["status"]=="REVIEW_REQUIRED" and observed["registry_sha256"]==sha(f.registry)
            and [c["digest"] for c in observed["candidates"]]==expected
            and observed["logical_bytes"]==sum(p.stat().st_size for p in (original_file,other_orphan))
            and observed["excluded"]=={"registered":3,"unknown_name":2,"not_private_regular":3,"not_verified":1}
            and snapshot(f.home)==before, "GC review includes protected entries or writes")
    require({c["digest"]: c["file_sha256"] for c in observed["candidates"]}
            == {p.name: sha(p) for p in (original_file, other_orphan)}, "planned bytes differ")
    gates.append("deterministic_zero_store_writes_verified_exact_candidates_and_logical_bytes")

    # Ambiguous hand-merged metadata must fail read-only review before any
    # candidates are displayed. Do not invoke the collector on these fixtures.
    original_registry = f.registry.read_bytes()
    document = json.loads(original_registry)
    title = json.dumps(A)
    row = json.dumps(document["apps"][A])
    legit = json.dumps(document["apps"])
    duplicate = ('{"version":1,"apps":' + legit[:-1] + "," + title + ":" + row + "}")
    top_level = '{"version":1,"apps":' + legit + ',"apps":{}}'
    try:
        for raw, message in ((duplicate + "}", b"duplicate application ID"),
                             (top_level, b"duplicate field")):
            f.registry.write_text(raw, encoding="utf-8")
            expected_state = snapshot(f.home)
            refused = subprocess.run([f.cli,"app","gc","--dry-run","--json"],
                                     env=f.env,capture_output=True,timeout=90)
            require(refused.returncode > 0 and not refused.stdout and message in refused.stderr
                    and snapshot(f.home) == expected_state,
                    "ambiguous synthetic registry did not fail read-only review")
    finally:
        f.registry.write_bytes(original_registry)
    before = snapshot(f.home)
    gates.append("duplicate_registry_keys_fail_read_only_without_disclosing_candidates")

    apply(f, planned, pin="0"*64, message=b"expected raw SHA-256")
    reformat = root/"reformatted.json"
    reformat.write_bytes(planned.read_bytes()+b"\n")
    apply(f, reformat, message=b"exact canonical review JSON")
    require(snapshot(f.home)==before, "bad review input altered XDG")
    gates.append("wrong_raw_pin_and_reformatted_canonical_json_refused")

    # The review also binds exact raw registry bytes, not a loosely
    # equivalent parsed state. Hold the same exclusive store directory
    # flock as lifecycle commands while changing this disposable registry.
    previous_registry = f.registry.read_bytes()
    fd = os.open(f.registry.parent, os.O_RDONLY|os.O_DIRECTORY)
    child = None
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        child = subprocess.Popen(
            [f.cli, "app", "gc", "--apply-plan", planned, "--expected-plan-sha256", sha(planned)],
            env=f.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            child.wait(timeout=0.5)
            raise RuntimeError("approved collector bypassed the exclusive local store lock")
        except subprocess.TimeoutExpired:
            require(original_file.exists() and other_orphan.exists(),"exclusive store lock did not protect objects")
        f.registry.write_bytes(previous_registry + b"\n")
    finally:
        os.close(fd)
    if child is not None:
        stdout, stderr = child.communicate(timeout=120)
        require(child.returncode==1 and not stderr and json.loads(stdout)["status"]=="STALE"
                and original_file.exists() and other_orphan.exists(),
                "raw registry changed under competing lock but stale collection removed a candidate")
    f.registry.write_bytes(previous_registry)
    gates.append("exclusive_store_flock_then_exact_registry_bytes_rechecked")

    relocated = apply(f, planned, expect="STALE", env=empty_env)
    require(relocated["remaining"] is None and not relocated["removed"]
            and not snapshot(root/"empty-home"), "plan accepted at a different store")
    reviewed = f.plan(media/"kit","during-gc-review.json")
    f.apply(media/"kit", reviewed)
    require(f.path(A)==original_file, "candidate did not become active in fixture")
    changed = apply(f, planned, expect="STALE")
    require(changed["reason"]=="store_or_registry_changed" and not changed["removed"]
            and original_file.exists() and other_orphan.exists(),
            "stale registry deleted any candidate")
    gates.append("a_previously_orphaned_digest_became_reachable_plan_stale_for_entire_set")

    update(f, "A2")
    update(f, "A3")
    observed = plan(f, planned)
    keep_candidate = store/observed["candidates"][0]["digest"]
    changed_candidate = store/observed["candidates"][1]["digest"]
    old_file = root/"old-inode"
    changed_candidate.rename(old_file)
    shutil.copyfile(old_file, changed_candidate)
    changed_candidate.chmod(0o400)
    require(sha(old_file)==sha(changed_candidate) and old_file.stat().st_ino!=changed_candidate.stat().st_ino,
            "fixture did not replace a file with equal bytes but a new identity")
    stale = apply(f, planned, expect="STALE")
    require(not stale["removed"] and keep_candidate.exists() and changed_candidate.exists(),
            "apply deleted earlier candidate before validating later file")
    gates.append("same_bytes_new_inode_stales_all_before_first_unlink")

    observed = plan(f, planned)
    untouched = orphan(f, store, "synthetic-unplanned-B3")
    footprint_before = snapshot(f.home/"state")
    registry_before = f.registry.read_bytes()
    protected = (fake, symlink, fifo, link, incoming, unknown, registry_temp, untouched)
    protected_before = {p: p.lstat().st_ino for p in protected}
    result = apply(f, planned)
    require(result["removed"]==expected and result["remaining"]==[] and result["durability"]=="synced"
            and result["removed_logical_bytes"]==observed["logical_bytes"]
            and all(not (store/name).exists() for name in expected)
            and all(p.lstat().st_ino==inode for p,inode in protected_before.items())
            and f.registry.read_bytes()==registry_before and snapshot(f.home/"state")==footprint_before,
            "explicit apply removed unplanned/protected files or changed registration or profiles")
    require(all((store/f.files[v][1]).exists() for v in ("A2","A3","B1"))
            and sha(media_file)==original_hash, "apply removed active/previous or detached bytes")
    again = apply(f, planned, expect="STALE")
    require(not again["removed"] and untouched.exists(), "plan replay performed more deletions")
    gates.append("approved_unlinks_only_replay_safe_unknown_legacy_temps_and_new_orphan_kept")

    recovery = f.plan(media/"kit", "current-recovery.json")
    actions=json.loads(recovery.read_bytes())["actions"]
    require([a["action"] for a in actions]==["update","noop"]
            and actions[0]["before"]["active"]["digest"]==f.files["A3"][1]
            and actions[0]["after"]["active"]["digest"]==f.files["A1"][1], "plan not fresh C to A plus noop")
    f.apply(media/"kit", recovery)
    require(sha(f.path(A))==sha(media_file)==original_hash
            and f.path(B)==f.b1_path and snapshot(f.home/"state")==footprint_before,
            "fresh media recovery wrong bytes or changed local profile state")
    gates.append("detached_exact_bytes_restore_c_to_a_without_profile_or_grant_changes")

    # Legacy semantics intentionally still apply, and only in this disposable lab.
    legacy = f.command("app", "gc")
    require(legacy.startswith(b"removed ") and legacy.endswith(b" unreferenced package files\n")
            and not incoming.exists() and not registry_temp.exists() and unknown.exists(),
            "legacy GC behavior or output changed")
    gates.append("legacy_gc_compatible_and_separate_from_explicit_reviewed_mode")
    return {"schema":1,"status":"PASS","synthetic":True,"scope":"local_headless_no_payload_execution",
            "cli_sha256":sha(cli),"reviewed_candidates":len(expected),
            "approved_removed_logical_bytes":result["removed_logical_bytes"],"passed_gates":gates}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="bundle-verified-gc-") as tmp:
        report = exercise(args.cli.resolve(strict=True), Path(tmp))
    if args.report:
        with args.report.open("x", encoding="utf-8") as target:
            json.dump(report, target, sort_keys=True, indent=2)
            target.write("\n")
    print(json.dumps(report,sort_keys=True))


if __name__=="__main__":
    main()
