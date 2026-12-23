#!/usr/bin/env python3
"""Identity and validation of offline operations drill evidence, not an attestation."""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys

PROFILE = "bundle-operations-headless-v1"
APPS = ("org.example.DrillA", "org.example.DrillB")
ROLES = ("previous", "candidate")
STAGES = (
    "previous_install_inventory_backup",
    "candidate_offline_plan_and_apply",
    "reject_incomplete_and_stale",
    "rollback_verified",
    "same_revision_recovery",
    "previous_cli_compatibility",
)
UNEXERCISED = ("fuse_execution", "wayland_gui", "physical_hardware", "power_loss", "platform_outage")
TOOLS = ("openssl", "mkfs.erofs", "python3")
HASH = re.compile(r"[a-f0-9]{64}\Z")
GIT = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})\Z")
LABEL = re.compile(r"[a-zA-Z0-9 ._(),+:-]{1,160}\Z")
CODE = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")
MAX_BYTES = 128 * 1024


def require(ok, code):
    if not ok:
        raise ValueError(code)


def shape(value, keys):
    return isinstance(value, dict) and set(value) == set(keys)


def read_json(path):
    def unique(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate_json_field")
            result[key] = value
        return result

    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        meta = os.fstat(f.fileno())
        require(stat.S_ISREG(meta.st_mode) and 0 < meta.st_size <= MAX_BYTES, "invalid_evidence_file")
        raw = f.read(MAX_BYTES + 1)
        require(len(raw) == meta.st_size, "evidence_size_changed")
    return json.loads(raw, object_pairs_hook=unique)


def write_json(path, record):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(record, f, sort_keys=True, indent=2)
        f.write("\n")


def now():
    return dt.datetime.now(dt.timezone.utc)


def stamp(when=None):
    return (when or now()).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_stamp(value):
    require(isinstance(value, str) and TIME.fullmatch(value), "invalid_timestamp")
    return dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)


def digest(path):
    require(path.is_file() and not path.is_symlink(), "artifact_not_regular")
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def version(executable, *args):
    proc = subprocess.run([executable, *args], capture_output=True, timeout=15, check=True)
    first = (proc.stdout or proc.stderr).decode("utf-8").splitlines()[0].strip()
    require(LABEL.fullmatch(first), "unsupported_version_output")
    return first


def source(repo):
    env = dict(os.environ, GIT_OPTIONAL_LOCKS="0")
    def git(*args):
        return subprocess.check_output(["git", "-C", repo, *args], text=True, env=env, timeout=15).strip()
    require(not git("status", "--porcelain", "--untracked-files=normal"), "dirty_source_checkout")
    result = {"commit": git("rev-parse", "--verify", "HEAD"), "tree": git("rev-parse", "--verify", "HEAD^{tree}")}
    require(all(GIT.fullmatch(v) for v in result.values()), "invalid_source_identity")
    return result


def release(cli, repo):
    cli = Path(cli).resolve(strict=True)
    return {"source": source(repo), "cli_version": version(cli, "--version"),
            "artifacts": {"bundle": digest(cli), "bundle-runtime": digest(cli.with_name("bundle-runtime"))}}


def identity(old_cli, old_repo, new_cli, new_repo):
    os_release = platform.freedesktop_os_release()
    host = {"os_id": os_release["ID"], "os_version": os_release.get("VERSION_ID") or os_release.get("BUILD_ID") or "unversioned",
            "kernel": platform.release(), "architecture": platform.machine(), "system": platform.system()}
    paths = {"openssl": Path("/usr/bin/openssl"), "python3": Path(sys.executable).resolve(strict=True)}
    mkfs = shutil.which("mkfs.erofs")
    require(mkfs is not None, "missing_mkfs_erofs")
    paths["mkfs.erofs"] = Path(mkfs).resolve(strict=True)
    flags = {"openssl": "version", "mkfs.erofs": "-V", "python3": "--version"}
    tools = {name: {"version": version(path, flags[name]), "sha256": digest(path.resolve(strict=True))}
             for name, path in paths.items()}
    value = {"profile": PROFILE, "host": host, "tools": tools,
             "releases": {"previous": release(old_cli, old_repo), "candidate": release(new_cli, new_repo)}}
    valid_identity(value)
    return value


def labels(values):
    return all(isinstance(v, str) and LABEL.fullmatch(v) for v in values)


def hashes(values, pattern=HASH):
    return all(isinstance(v, str) and pattern.fullmatch(v) for v in values)


def valid_identity(value):
    require(shape(value, ("profile", "host", "tools", "releases")) and value["profile"] == PROFILE, "invalid_profile")
    host = value["host"]
    require(shape(host, ("os_id", "os_version", "kernel", "architecture", "system")) and labels(host.values())
            and host["architecture"] == "x86_64" and host["system"] == "Linux", "invalid_host_identity")
    require(shape(value["tools"], TOOLS) and all(shape(t, ("version", "sha256")) and labels((t["version"],))
            and hashes((t["sha256"],)) for t in value["tools"].values()), "invalid_tool_identity")
    releases = value["releases"]
    require(shape(releases, ROLES), "invalid_release_identity")
    for entry in releases.values():
        require(shape(entry, ("source", "cli_version", "artifacts")) and labels((entry["cli_version"],))
                and shape(entry["source"], ("commit", "tree")) and hashes(entry["source"].values(), GIT)
                and shape(entry["artifacts"], ("bundle", "bundle-runtime"))
                and hashes(entry["artifacts"].values()), "invalid_release_identity")
    require(releases["previous"]["source"]["commit"] != releases["candidate"]["source"]["commit"]
            and releases["previous"]["artifacts"]["bundle"] != releases["candidate"]["artifacts"]["bundle"],
            "expected_distinct_source_and_cli")


def valid_report(report):
    require(shape(report, ("schema", "identity", "started_at", "finished_at", "stages", "not_run",
                          "fixtures_sha256", "legacy", "measurements", "failure"))
            and type(report["schema"]) is int and report["schema"] == 1, "invalid_report_shape")
    valid_identity(report["identity"])
    start, end = parse_stamp(report["started_at"]), parse_stamp(report["finished_at"])
    require(start <= end, "invalid_report_interval")
    require(shape(report["stages"], STAGES) and all(v in ("PASS", "FAIL", "NOT_RUN")
            for v in report["stages"].values()), "invalid_stage_evidence")
    require(report["not_run"] == dict.fromkeys(UNEXERCISED, "NOT_RUN"), "invalid_out_of_scope_evidence")
    require(isinstance(report["fixtures_sha256"], dict)
            and set(report["fixtures_sha256"]) <= set(ROLES)
            and all(shape(v, APPS) and hashes(v.values()) for v in report["fixtures_sha256"].values()),
            "invalid_fixture_identity")
    legacy = report["legacy"]
    require(isinstance(legacy, dict) and set(legacy) <= {"after_apply", "after_rollback"}
            and all(v in ("verified_read", "safe_refusal_unsupported_registry") for v in legacy.values()),
            "invalid_previous_cli_evidence")
    m = report["measurements"]
    require(shape(m, ("stage_ms", "backup_regular_file_bytes")) and isinstance(m["stage_ms"], dict)
            and set(m["stage_ms"]) <= set(STAGES)
            and all(type(v) is int and 0 <= v <= 24 * 3600 * 1000 for v in m["stage_ms"].values())
            and (m["backup_regular_file_bytes"] is None or
                 type(m["backup_regular_file_bytes"]) is int and 0 < m["backup_regular_file_bytes"] < 1 << 40),
            "invalid_measurements")
    failure = report["failure"]
    require(failure is None or shape(failure, ("stage", "code")) and failure["stage"] in STAGES
            and isinstance(failure["code"], str) and CODE.fullmatch(failure["code"])
            and report["stages"][failure["stage"]] == "FAIL", "invalid_failure_evidence")
    return end


def classify(expected, report_path, max_hours, at=None):
    valid_identity(expected)
    try:
        report = read_json(report_path)
    except FileNotFoundError:
        return "missing", "no_report"
    except (OSError, ValueError, UnicodeError):
        return "failed", "unreadable_or_malformed_report"
    try:
        end = valid_report(report)
    except (OSError, ValueError, TypeError, KeyError):
        return "failed", "malformed_report"
    if report["identity"] != expected:
        return "mismatch", "profile_host_release_or_tools_differ"
    here = at or now()
    if end > here + dt.timedelta(minutes=5):
        return "failed", "report_time_in_future"
    if here - end > dt.timedelta(hours=max_hours):
        return "stale", "report_expired"
    if report["failure"] is not None or any(v != "PASS" for v in report["stages"].values()):
        return "failed", "required_stage_not_passed"
    if (not shape(report["fixtures_sha256"], ROLES) or
            not shape(report["measurements"]["stage_ms"], STAGES) or
            report["measurements"]["backup_regular_file_bytes"] is None or
            not shape(report["legacy"], ("after_apply", "after_rollback"))):
        return "failed", "required_record_missing"
    return "pass", "all_required_stages_passed"



ADOPTION_PROFILE = "bundle-operations-catalog-adoption-v1"
ADOPTION_STAGES = ("prepare_verified_tools", "prepare_signed_fixtures", "prepare_catalog_transfer",
                   "reject_bad_selections", "apply_stable", "apply_pilot", "rollback_to_stable",
                   "exercise_standalone_baseline")
ADOPTION_UNEXERCISED = ("system_install", "deb_wrapper_execution", "payload_execution",
                        "fuse", "wayland", "network_isolation", "flatpak", "appimage")
ADOPTION_VARIANTS = {"a-stable": "org.example.AdoptionA", "a-pilot": "org.example.AdoptionA",
                     "b-shared": "org.example.AdoptionB"}


WORKFLOW_STAGES = ("compare_prepared_workflow", "verify_detached_retention")
WORKFLOW_REFUSALS = ("wrong_manifest_sha256", "output_under_xdg", "existing_output",
                     "wrong_plan_sha256", "missing_plan", "stale_state")
RETENTION_CHECKS = ("export_no_xdg_writes", "independent_object_after_gc", "wrong_slot_rejected",
                    "existing_output_rejected", "denied_export_and_restore_rejected",
                    "revoked_export_and_restore_rejected", "explicit_pinned_recovery",
                    "local_grants_preserved_not_transferred", "profiles_preserved_not_transferred")
WORKFLOW_STEPS = {
    lane: [f"{channel}:{verb}" for channel in ("stable", "pilot") for verb in verbs]
          + ["rollback:deploy_rollback"]
    for lane, verbs in {
        "legacy": ("catalog_materialize", "kit_inspect", "deploy_plan", "deploy_apply"),
        "prepared": ("catalog_prepare", "deploy_apply"),
    }.items()
}


def valid_prepared_workflow(report):
    record = report["prepared_workflow"]
    require(shape(record, ("steps", "installed", "refusals", "rc7_compatibility",
                           "plan_sha256", "retention"))
            and record["steps"] == WORKFLOW_STEPS
            and record["installed"] == dict.fromkeys(("legacy", "prepared"), report["installed"])
            and record["refusals"] == dict.fromkeys(WORKFLOW_REFUSALS, "PASS")
            and record["rc7_compatibility"] == dict.fromkeys(("stable", "pilot"), "PASS")
            and shape(record["plan_sha256"], ("stable", "pilot"))
            and hashes(record["plan_sha256"].values()) and len(set(record["plan_sha256"].values())) == 2,
            "prepared_workflow_missing_or_inconsistent")
    old = report["fixtures"]["a-stable"]
    retained = record["retention"]
    require(shape(retained, ("exported_sha256", "restored_original_sha256", "restored_fresh_sha256",
                             "receipt_sha256", "kit_sha256", "retained_bytes", "checks"))
            and retained["checks"] == dict.fromkeys(RETENTION_CHECKS, "PASS")
            and all(retained[key] == old["sha256"] for key in (
                "exported_sha256", "restored_original_sha256", "restored_fresh_sha256"))
            and hashes((retained["receipt_sha256"], retained["kit_sha256"]))
            and type(retained["retained_bytes"]) is int and retained["retained_bytes"] == old["size_bytes"],
            "retention_workflow_missing_or_inconsistent")


def adoption_file(record):
    return (shape(record, ("sha256", "size_bytes")) and hashes((record["sha256"],))
            and type(record["size_bytes"]) is int and record["size_bytes"] > 0)


def valid_adoption(doc):
    fields = ("schema", "profile", "status", "started_at", "finished_at", "host", "stages", "not_run",
              "releases", "fixtures", "catalog_manifest_sha256", "channel_identity",
              "installed", "kit_sha256", "refusals", "registry_replacements",
              "profiles_and_grants", "measurements", "failure")
    require(isinstance(doc, dict), "unsupported_adoption_evidence")
    extended = "prepared_workflow" in doc
    required_stages = ADOPTION_STAGES + (WORKFLOW_STAGES if extended else ())
    require(shape(doc, fields + (("prepared_workflow",) if extended else ()))
            and type(doc["schema"]) is int and doc["schema"] == 1
            and doc["profile"] == ADOPTION_PROFILE, "unsupported_adoption_evidence")
    host = doc["host"]
    require(shape(host, ("os_id", "os_version", "architecture", "system", "kernel"))
            and host["os_id"] == "debian" and host["os_version"] == "13"
            and host["architecture"] == "x86_64" and host["system"] == "Linux"
            and labels(host.values()), "invalid_adoption_host")
    require(parse_stamp(doc["started_at"]) <= parse_stamp(doc["finished_at"])
            and shape(doc["stages"], required_stages)
            and set(doc["stages"].values()) <= {"PASS", "FAIL", "NOT_RUN"}
            and doc["not_run"] == dict.fromkeys(ADOPTION_UNEXERCISED, "NOT_RUN"),
            "invalid_adoption_scope_or_stages")
    if doc["status"] == "FAIL":
        issue = doc["failure"]
        require(shape(issue, ("stage", "code")) and issue["stage"] in required_stages
                and CODE.fullmatch(issue["code"]) and doc["stages"][issue["stage"]] == "FAIL",
                "invalid_adoption_failure")
        return
    require(doc["status"] == "PASS" and doc["failure"] is None
            and doc["stages"] == dict.fromkeys(required_stages, "PASS"), "adoption_incomplete")
    releases = doc["releases"]
    require(shape(releases, ("tar_author", "deb_recipient", "standalone_baseline_tar")),
            "invalid_adoption_release_roles")
    for n in ("tar_author", "standalone_baseline_tar"):
        v = releases[n]
        require(shape(v, ("subject", "descriptor_sha256", "archive", "version", "elf_sha256"))
                and labels((v["version"],))
                and shape(v["subject"], ("source", "target", "profile"))
                and v["subject"]["target"] == "x86_64-unknown-linux-musl" and v["subject"]["profile"] == "cli"
                and shape(v["subject"]["source"], ("commit", "tree"))
                and hashes(v["subject"]["source"].values(), GIT)
                and hashes((v["descriptor_sha256"],)) and adoption_file(v["archive"])
                and shape(v["elf_sha256"], ("bundle", "bundle-runtime")) and hashes(v["elf_sha256"].values()),
                "invalid_adoption_release_coordinate")
    deb = releases["deb_recipient"]
    require(shape(deb, ("package", "host_report_sha256", "preflight_sha256", "elf_sha256"))
            and adoption_file(deb["package"]) and hashes((deb["host_report_sha256"], deb["preflight_sha256"]))
            and deb["elf_sha256"] == releases["tar_author"]["elf_sha256"]
            and releases["tar_author"]["subject"]["source"]["commit"] !=
            releases["standalone_baseline_tar"]["subject"]["source"]["commit"]
            and releases["tar_author"]["elf_sha256"]["bundle"] !=
            releases["standalone_baseline_tar"]["elf_sha256"]["bundle"], "cross_format_tool_identity_mismatch")
    fixtures = doc["fixtures"]
    require(shape(fixtures, ADOPTION_VARIANTS) and all(
        shape(f, ("id", "bundle_digest", "publisher", "sha256", "size_bytes"))
        and f["id"] == ADOPTION_VARIANTS[k] and hashes((f["bundle_digest"], f["publisher"], f["sha256"]))
        and type(f["size_bytes"]) is int and f["size_bytes"] > 0 for k, f in fixtures.items()),
        "bad_adoption_fixture_identity")
    require(len({v["bundle_digest"] for v in fixtures.values()}) == 3
            and len({v["sha256"] for v in fixtures.values()}) == 3, "adoption_fixtures_not_distinct")
    channels = {"stable": ("a-stable", "b-shared"), "pilot": ("a-pilot", "b-shared")}
    require(doc["channel_identity"] == [
        {"name": channel, "apps": [{"id": fixtures[k]["id"], "digest": fixtures[k]["bundle_digest"]}
                                    for k in channels[channel]]} for channel in sorted(channels)]
        and doc["installed"] == {
            stage: {fixtures[k]["id"]: fixtures[k]["sha256"]
                    for k in channels["stable" if stage == "rollback" else stage]}
            for stage in ("stable", "pilot", "rollback")}, "adoption_channel_or_installed_bytes_differ")
    require(hashes((doc["catalog_manifest_sha256"],)) and shape(doc["kit_sha256"], channels)
            and hashes(doc["kit_sha256"].values()) and
            doc["refusals"] == dict.fromkeys(("wrong_channel", "wrong_manifest_sha256", "wrong_object_digest",
                                              "revoked_publisher"), "PASS")
            and doc["registry_replacements"] == {"pilot": 1, "rollback": 1}
            and doc["profiles_and_grants"] == "PASS", "required_adoption_results_missing")
    m = doc["measurements"]
    require(shape(m, ("stage_ms", "operator_commands", "media_size_bytes"))
            and shape(m["stage_ms"], required_stages)
            and all(type(v) is int and 0 <= v <= 24*3600*1000 for v in m["stage_ms"].values())
            and m["operator_commands"] == {"catalog_author": 1, "catalog_recipient": 9,
                                           "standalone_author": 2, "standalone_recipient": 7},
            "invalid_adoption_measurements")
    s = m["media_size_bytes"]
    unique = sum(f["size_bytes"] for f in fixtures.values())
    shared = fixtures["b-shared"]["size_bytes"]
    require(shape(s, ("catalog_payloads", "catalog_with_manifest", "standalone_kit_payloads",
                      "standalone_kits_with_manifests", "one_shared_object"))
            and all(type(n) is int and n > 0 for n in s.values())
            and s["catalog_payloads"] == unique and s["one_shared_object"] == shared
            and s["standalone_kit_payloads"] == unique + shared
            and s["catalog_with_manifest"] > unique
            and s["standalone_kits_with_manifests"] > unique + shared, "adoption_media_bytes_inconsistent")


    if extended:
        valid_prepared_workflow(doc)


def adoption_check(doc, commit, tree, descriptor, deb, baseline_commit, baseline_tree, baseline_descriptor,
                   *, require_prepared=False):
    valid_adoption(doc)
    require(not require_prepared or "prepared_workflow" in doc, "prepared_workflow_required")
    require(doc["status"] == "PASS", "adoption_required_stages_not_passed")
    here = now()
    require(here-dt.timedelta(hours=168) <= parse_stamp(doc["finished_at"])
            <= here+dt.timedelta(minutes=5), "adoption_stale_or_future")
    r = doc["releases"]
    require(r["tar_author"]["subject"]["source"] == {"commit": commit, "tree": tree}
            and r["tar_author"]["descriptor_sha256"] == descriptor
            and r["deb_recipient"]["package"]["sha256"] == deb
            and r["standalone_baseline_tar"]["subject"]["source"] == {"commit": baseline_commit, "tree": baseline_tree}
            and r["standalone_baseline_tar"]["descriptor_sha256"] == baseline_descriptor,
            "adoption_external_release_or_deb_pin_mismatch")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_subparsers(dest="mode", required=True)
    create = mode.add_parser("expected", help="record independently selected local artifact and host identity")
    for name in ("old_cli", "old_source", "new_cli", "new_source", "output"):
        create.add_argument(name, type=Path)
    check = mode.add_parser("check", help="validate a local drill report")
    check.add_argument("expected", type=Path)
    check.add_argument("report", type=Path)
    check.add_argument("--max-age-hours", type=int, default=168)
    adoption = mode.add_parser("adoption-check", help="validate an exact cross-format local drill")
    adoption.add_argument("report", type=Path)
    adoption.add_argument("--require-prepared-workflow", action="store_true")
    for flag in ("commit", "tree", "descriptor-sha256", "deb-sha256", "baseline-commit", "baseline-tree",
                 "baseline-descriptor-sha256"):
        adoption.add_argument("--" + flag, required=True)
    args = parser.parse_args()
    try:
        if args.mode == "adoption-check":
            adoption_check(read_json(args.report), args.commit, args.tree, args.descriptor_sha256, args.deb_sha256,
                           args.baseline_commit, args.baseline_tree, args.baseline_descriptor_sha256,
                           require_prepared=args.require_prepared_workflow)
            print(json.dumps({"status":"pass","reason":"exact_local_adoption_stages_passed"},sort_keys=True))
            return 0
        if args.mode == "expected":
            selected = identity(args.old_cli, args.old_source, args.new_cli, args.new_source)
            write_json(args.output, selected)
            return 0
        require(1 <= args.max_age_hours <= 8760, "invalid_max_age")
        status, reason = classify(read_json(args.expected), args.report, args.max_age_hours)
    except (ValueError, UnicodeError, IndexError, OSError, subprocess.SubprocessError, KeyError, TypeError):
        status, reason = "failed", "invalid_expected_identity_or_input"
    print(json.dumps({"status": status, "reason": reason}, sort_keys=True))
    return 0 if status == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
