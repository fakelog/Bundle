#!/usr/bin/env python3
"""Offline local admission: materialize only a complete, externally pinned release scope."""
import argparse
from contextlib import redirect_stdout
import datetime as dt
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import zlib

from host_package import debian_version, no_replace
import operations_evidence as ops
import pilot_host as pilot
import portability_evidence as portable
import release_evidence as evidence

PROFILE = {"headless-pilot": "cli", "desktop-production": "desktop"}
DEBIAN = Path(__file__).resolve().parent.parent / "packaging/debian"
WRAPPER = DEBIAN / "fakelog-bundle"
REQUIRED_HEADLESS = {"headless", "reproducibility", "enterprise-operator"}
PROOF_HEADLESS = {"deb", "host_package", "host_preflight", "operations_expected", "operations_drill",
                  "fixture_manifest", "portability_report"}
PROOF_DESKTOP = {"operations_expected", "operations_drill", "fixture_manifest", "portal_fixture"}
DEB_GATES = {"package_info", "package_contents", "extract", "exact_siblings", "deterministic_deb",
             "doctor_pack", "synthetic_pack_verify"}
MAX_MATRIX = 16
HOST_WORD = re.compile(r"[a-zA-Z0-9._+-]{1,64}\Z")
MATCH_ABI = re.compile(r"glibc [0-9]{1,4}(?:\.[0-9]{1,4}){1,3}\Z")
NOW_MAX_HOURS = 168
NODE = "usr/libexec/fakelog-bundle/"
ORIGIN = "usr/share/doc/fakelog-bundle/release-origin.json"
LICENSE = "usr/share/doc/fakelog-bundle/copyright"


class Rejected(ValueError):
    def __init__(self, code, status="FAIL"):
        self.code = code
        self.status = status
        super().__init__(code)


def need(ok, code, status="FAIL"):
    if not ok:
        raise Rejected(code, status)


def shape(obj, fields, code):
    need(isinstance(obj, dict) and set(obj) == set(fields), code)


def sha_equal(value, other):
    return evidence.valid_hex(value) and value == other


def approved_record(kit, ref, *, json_limit=None):
    shape(ref, {"path", "sha256"}, "invalid_approved_reference")
    need(evidence.valid_hex(ref["sha256"]), "invalid_out_of_band_sha256")
    try:
        if json_limit is None:
            raw, record = None, kit.record(ref["path"])
        else:
            raw, record = kit.metadata(ref["path"], json_limit)
    except (OSError, ValueError) as exc:
        raise Rejected("pinned_proof_missing_or_unreadable") from exc
    need(sha_equal(ref["sha256"], record["sha256"]), "pinned_proof_hash_mismatch")
    return raw, record


def approved_json(kit, ref):
    raw, proven = approved_record(kit, ref, json_limit=evidence.JSON_LIMIT)
    return evidence.strict_json(raw), proven


def copy_exact(kit, path, output, record):
    with kit.file(path) as (source, info), output.open("xb") as target:
        need(info.st_size == record["size_bytes"], "input_changed_during_copy")
        size, h = 0, hashlib.sha256()
        while data := source.read(1024 * 1024):
            size += len(data)
            need(size <= info.st_size, "input_changed_during_copy")
            h.update(data)
            target.write(data)
    need(size == info.st_size and h.hexdigest() == record["sha256"], "input_changed_during_copy")


def decide_request(args, proof):
    doc, record = approved_json(proof, {"path": args.request, "sha256": args.expected_request_sha256})
    shape(doc, {"schema", "scope", "subject", "release_descriptor", "trial_descriptor", "proofs", "matrix"},
          "invalid_admission_request")
    need(type(doc["schema"]) is int and doc["schema"] == 1 and doc["scope"] == args.scope,
         "wrong_admission_profile_or_schema")
    selected = evidence.descriptor_coordinates(args.commit, args.tree, args.target, PROFILE[args.scope])
    need(doc["subject"] == selected, "wrong_admission_source_target_or_profile")
    shape(doc["proofs"], PROOF_HEADLESS if args.scope == "headless-pilot" else PROOF_DESKTOP,
          "wrong_fixed_proof_set")
    shape(doc["release_descriptor"], {"path", "sha256"}, "invalid_release_descriptor_reference")
    need(doc["release_descriptor"]["sha256"] == args.expected_descriptor_sha256,
         "wrong_release_descriptor_pin")
    need(isinstance(doc["matrix"], list), "invalid_support_matrix")
    if args.scope == "headless-pilot":
        need(not doc["matrix"] and doc["trial_descriptor"] is None,
             "headless_profile_cannot_advertise_desktop_matrix")
    else:
        need(2 <= len(doc["matrix"]) <= MAX_MATRIX, "production_requires_explicit_multi_os_matrix")
        shape(doc["trial_descriptor"], {"path", "sha256"}, "missing_independently_pinned_trial_descriptor")
    return doc, record, selected


def verify_descriptor(args, kit, pinned, selected):
    try:
        desc, record = approved_json(kit, pinned)
        validator = evidence.sbom.validator(args.schema_dir)
        controls = SimpleNamespace(descriptor=pinned["path"], expected_sha256=record["sha256"],
                                   require_production=False, check_archive=True)
        with redirect_stdout(io.StringIO()):
            evidence.verify(controls, kit, selected, validator)
        raw, observed = kit.metadata(desc["build"])
        need(observed == desc["files"][desc["build"]], "build_record_changed")
        build = evidence.strict_json(raw)
        raw, observed = kit.metadata(desc["qualification"])
        need(observed == desc["files"][desc["qualification"]], "qualification_changed")
        qualification = evidence.strict_json(raw)
    except Rejected:
        raise
    except (ValueError, OSError, TypeError, KeyError, IndexError, ImportError, EOFError,
            tarfile.TarError, zlib.error) as exc:
        raise Rejected("release_descriptor_archive_sbom_or_proof_invalid") from exc
    return desc, build, qualification, record


def verify_release(args, kit, request, selected):
    desc, build, qualification, record = verify_descriptor(args, kit, request["release_descriptor"], selected)
    required = (REQUIRED_HEADLESS if args.scope == "headless-pilot" else
                evidence.required_gates(selected["profile"]))
    for gate in sorted(required):
        need(desc["gate_states"][gate] == "PASS", f"required_release_gate_{gate}_not_pass",
             "BLOCKED")
    if args.scope == "desktop-production":
        need(desc["classification"] == "production", "production_classification_missing", "BLOCKED")
    return desc, build, qualification, record


def verify_drill(kit, refs, selected, elf):
    expected, expected_record = approved_json(kit, refs["operations_expected"])
    doc, record = approved_json(kit, refs["operations_drill"])
    try:
        ops.valid_identity(expected)
        finished = ops.valid_report(doc)
    except (ValueError, KeyError, TypeError) as exc:
        raise Rejected("operations_drill_schema_invalid") from exc
    need(doc["identity"] == expected, "operations_drill_identity_mismatch")
    candidate = expected["releases"]["candidate"]
    need(candidate["source"] == selected["source"] and
         candidate["artifacts"] == {n: elf[n]["sha256"] for n in portable.TOOLS},
         "operations_drill_uses_different_release_bytes")
    here = ops.now()
    need(here - dt.timedelta(hours=NOW_MAX_HOURS) <= finished <= here + dt.timedelta(minutes=5),
         "operations_drill_expired_or_future", "BLOCKED")
    need(doc["failure"] is None and doc["stages"] == dict.fromkeys(ops.STAGES, "PASS")
         and set(doc["fixtures_sha256"]) == set(ops.ROLES)
         and set(doc["legacy"]) == {"after_apply", "after_rollback"}
         and set(doc["measurements"]["stage_ms"]) == set(ops.STAGES)
         and doc["measurements"]["backup_regular_file_bytes"] is not None,
         "operations_drill_incomplete", "BLOCKED")
    return expected_record, record


def verify_fixtures(kit, ref, selected, elf):
    doc, record = approved_json(kit, ref)
    shape(doc, {"schema", "source", "builder", "tools", "fixtures"}, "invalid_fixture_manifest")
    need(type(doc["schema"]) is int and doc["schema"] == 2, "wrong_fixture_schema")
    need(doc["source"] == selected["source"] and
         doc["tools"] == {n: elf[n]["sha256"] for n in portable.TOOLS}, "wrong_fixture_source_or_elf")
    keys = {portable.filename(k) for k in portable.FIXTURES}
    shape(doc["fixtures"], keys, "wrong_fixture_set")
    parent = PurePosixPath(ref["path"]).parent
    for name, pin in doc["fixtures"].items():
        approved_record(kit, {"path": (parent / name).as_posix(), "sha256": pin})
    return doc, record


def portability_check(doc, fx, fxsum, mode, *, abi=None, row=None, approved_host_version=None):
    need(isinstance(doc, dict) and type(doc.get("schema")) is int and doc["schema"] == 1
         and type(doc["fixture_schema"]) is int and doc["fixture_schema"] == 2
         and doc["source"] == doc["runner"] == fx["source"]
         and doc["manifest_sha256"] == fxsum and doc["mode"] == mode
         and doc["tools"] == fx["tools"] and doc["fixtures"] == fx["fixtures"],
         "portability_report_wrong_identity")
    shape(doc["checks"], fx["fixtures"].keys(), "portability_gates_incomplete")
    for stages in doc["checks"].values():
        shape(stages, portable.GATES, "portability_gates_incomplete")
        required = ({"inspect": "PASS", "verify": "PASS", "mount": "NOT_RUN", "execute": "NOT_RUN"}
                    if mode == "headless" else dict.fromkeys(portable.GATES, "PASS"))
        need(stages == required, "portability_required_stage_not_passed", "BLOCKED")
    if mode == "headless":
        need(doc["desktop"] == "NOT_RUN" and doc["host"]["id"] == "debian"
             and doc["host"]["version"] == "13" and doc["host"]["architecture"] == "x86_64"
             and doc["host"]["system"] == "Linux",
             "headless_report_scope_mismatch")
    else:
        need(doc["desktop"] == "PASS", "wayland_desktop_not_passed", "BLOCKED")
        need(doc["versions"]["libc"] == abi, "portability_abi_mismatch")
        host = doc["host"]
        expected_version = host["version"] if pilot.VERSION.fullmatch(host["version"]) else "unknown"
        need(host["version"] == approved_host_version
             and row["host"] == host | {"version": expected_version}, "pilot_and_portability_host_differ")


def read_deb_tar(path, section):
    with subprocess.Popen(["dpkg-deb", f"--{section}-tarfile", path],
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
        try:
            with tarfile.open(fileobj=evidence.Bounded(proc.stdout), mode="r|") as tar:
                files, dirs = {}, set()
                for j, m in enumerate(tar):
                    need(j < 32, "too_many_debian_archive_members")
                    name = m.name.removeprefix("./").rstrip("/")
                    if name == ".":
                        name = ""
                    if name:
                        evidence.path_parts(name)
                    if m.isdir():
                        need(name not in dirs and name not in files, "duplicate_debian_member")
                        dirs.add(name)
                        continue
                    need(m.isreg() and bool(name) and name not in files and name not in dirs,
                         "unexpected_debian_link_special_or_duplicate")
                    # All bytes are read, never extracted or executed.
                    with tar.extractfile(m) as source:
                        if name == ORIGIN or section == "ctrl":
                            need(m.size <= 128_000, "debian_metadata_oversized")
                            raw = source.read(128_001)
                            r = {"sha256": hashlib.sha256(raw).hexdigest(), "size_bytes": len(raw)}
                        else:
                            raw = None
                            r = evidence.digest_file(source)
                    files[name] = (r, raw, m.mode)
            # Read the remaining tar padding so dpkg-deb can terminate cleanly.
            need(len(proc.stdout.read(65537)) <= 65536, "debian_archive_trailing_excess")
            need(proc.wait(timeout=60) == 0, "debian_archive_reader_failed")
            return files, dirs
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def verify_deb_control(raw, version):
    # The approved profile has one exact first-party control template. As well
    # as identity, it fixes declared dependencies and avoids ambiguous fields.
    expected = (DEBIAN / "control.in").read_bytes().replace(b"@VERSION@", version.encode("ascii"))
    need(raw == expected, "debian_control_scope_mismatch")


def verify_deb(kit, proofs, work, selected, descriptor, build, archive, profile):
    deb_ref = proofs["deb"]
    _, record = approved_record(kit, deb_ref)
    doc, doc_record = approved_json(kit, proofs["host_package"])
    pre, pre_record = approved_json(kit, proofs["host_preflight"])
    shape(doc, {"schema", "package", "sha256", "size_bytes", "origin", "scope",
                "cli_version", "preflight", "build_host_image", "tools", "gates",
                "not_run", "fixture_sha256"}, "host_package_report_shape_invalid")
    version = debian_version(build["version"], selected["source"]["commit"])
    name = f"fakelog-bundle_{version}_amd64.deb"
    origin = {"schema": 1, "subject": selected, "descriptor_sha256": descriptor,
              "archive_sha256": archive, "classification": "rc", "version": build["version"],
              "source_date_epoch": build["source"]["source_date_epoch"]}
    need(type(doc["schema"]) is int and doc["schema"] == 1
         and doc["package"] == name and doc["sha256"] == record["sha256"]
         and type(doc["size_bytes"]) is int and doc["size_bytes"] == record["size_bytes"]
         and doc["origin"] == origin and evidence.valid_hex(doc["fixture_sha256"]),
         "debian_origin_archive_or_package_mismatch")
    need(doc["scope"] == "debian13-amd64-headless-local-rc" and
         doc["gates"] == dict.fromkeys(DEB_GATES, "PASS") and
         doc["not_run"] == dict.fromkeys(("system_install", "wrapper_execution", "runtime_fuse", "desktop"),
                                        "NOT_RUN"),
         "debian_headless_scope_or_required_gate_missing", "BLOCKED")
    for h in (doc["preflight"], pre):
        need(h["schema"] == 1 and h["profile"] == "debian13-amd64-headless"
             and h["host"]["id"] == "debian" and h["host"]["version"] == "13"
             and h["host"]["system"] == "Linux" and h["host"]["architecture"] == "x86_64",
             "debian_preflight_scope_wrong")
        need(h["packaging_status"] == "PASS" and h["checks"]["doctor_pack"]["status"] == "PASS"
             and h["runtime_status"] in {"BLOCKED", "UNKNOWN", "READY_FOR_SMOKE"},
             "debian_preflight_package_not_ready", "BLOCKED")
    need(pre["host"] == doc["preflight"]["host"], "debian_preflight_host_mismatch")
    need(shutil.which("dpkg-deb") is not None, "dpkg_deb_reader_unavailable", "BLOCKED")
    path = work / name
    copy_exact(kit, deb_ref["path"], path, record)
    payload, payload_dirs = read_deb_tar(path, "fsys")
    control, _ = read_deb_tar(path, "ctrl")
    names = {f"{NODE}bundle", f"{NODE}bundle-runtime", "usr/bin/fakelog-bundle", ORIGIN, LICENSE}
    expected_dirs = {"", *(p.as_posix() for n in names for p in PurePosixPath(n).parents
                           if p.as_posix() != ".")}
    need(set(payload) == names and payload_dirs == expected_dirs and set(control) == {"control"},
         "debian_members_or_hooks_mismatch")
    verify_deb_control(control["control"][1], version)
    for n in portable.TOOLS:
        compared, _, mode = payload[NODE + n]
        need(mode == 0o755 and compared == {
            k: profile["elf"][n][k] for k in ("sha256", "size_bytes")},
            "debian_embedded_elf_mismatch")
    expected_wrapper = WRAPPER.read_bytes()
    need(payload["usr/bin/fakelog-bundle"][0] == {
        "sha256": hashlib.sha256(expected_wrapper).hexdigest(), "size_bytes": len(expected_wrapper)}
         and payload["usr/bin/fakelog-bundle"][2] == 0o755
         and release_origin(payload[ORIGIN][1]) == origin, "debian_wrapper_or_origin_mismatch")
    need(payload[LICENSE][0] == {k: profile["stage"]["files"]["LICENSE"][k] for k in
                               ("sha256", "size_bytes")}, "debian_license_differs_from_archive")
    return path, record, doc_record, pre_record


def release_origin(raw):
    return evidence.strict_json(raw)


def bind_gate_observations(release_kit, qualification, descriptor, name, wanted):
    records = []
    for path in qualification["gates"][name]["proofs"]:
        raw, current = release_kit.metadata(path)
        need(current == descriptor["files"][path], "independent_gate_record_changed")
        doc = evidence.strict_json(raw)
        records += [(r["sha256"], r["size_bytes"]) for r in doc["observations"]]
    need(all((r["sha256"], r["size_bytes"]) in records for r in wanted),
         f"{name}_does_not_reference_actual_matrix_proofs")


def verify_matrix(kit, release_kit, request, descriptor, trial_descriptor_hash, qualification,
                  selected, fx, fxsum, archive, portal):
    observed_ids = set()
    observed_hosts = set()
    used = set()
    result = []
    for node in request["matrix"]:
        shape(node, {"os_id", "os_version", "architecture", "abi", "desktop", "role",
                     "pilot", "portability"}, "malformed_support_matrix_entry")
        need(node["role"] in {"primary", "secondary"} and node["architecture"] == "x86_64"
             and node["desktop"] == "kde-wayland" and isinstance(node["abi"], str)
             and MATCH_ABI.fullmatch(node["abi"]) and isinstance(node["os_version"], str)
             and HOST_WORD.fullmatch(node["os_version"]), "unsupported_advertised_matrix_entry")
        need((node["os_id"] == "cachyos" and node["role"] == "primary") or
             (node["os_id"] in pilot.SECONDARY and node["role"] == "secondary"),
             "approved_matrix_role_mismatch")
        combination = tuple(node[k] for k in ("os_id", "os_version", "architecture", "abi", "desktop"))
        need(combination not in observed_ids, "duplicate_advertised_matrix_entry")
        observed_ids.add(combination)
        observed_hosts.add(node["os_id"])
        trial, pin = approved_json(kit, node["pilot"])
        port, pin_port = approved_json(kit, node["portability"])
        need(pin["sha256"] not in used and pin_port["sha256"] not in used,
             "matrix_reuses_one_observation")
        used.update((pin["sha256"], pin_port["sha256"]))
        need(type(trial["schema"]) is int and trial["schema"] == 1
             and trial["protocol"] == "bundle-byo-pilot/v1"
             and trial["subject"] == selected and trial["role"] == node["role"]
             and trial["release_classification"] == "rc"
             and trial["expected_os"] == node["os_id"]
             and trial["release_descriptor_sha256"] == trial_descriptor_hash
             and trial["archive_sha256"] == archive
             and trial["fixture_manifest_sha256"] == fxsum and trial["fixtures"] == fx["fixtures"]
             and trial["portal_sha256"] == portal["sha256"] and trial["release_tools"] == fx["tools"],
             "desktop_pilot_wrong_artifact_or_role")
        host = trial["host"]
        display_version = node["os_version"] if pilot.VERSION.fullmatch(node["os_version"]) else "unknown"
        need(host["id"] == node["os_id"] and host["version"] == display_version
             and host["architecture"] == node["architecture"] and host["system"] == "Linux"
             and trial["versions"]["libc"] == node["abi"], "pilot_abi_os_mismatch")
        required = set(pilot.SCOPES) - {"gtk_gnome", "appimage_comparison", "flatpak_comparison"}
        need(trial["status"] == "PASS" and trial["payloads_started"] is True and
             all(trial["gates"].get(k) == "PASS" for k in required),
             "matrix_runtime_desktop_or_portal_not_passed", "BLOCKED")
        portability_check(port, fx, fxsum, "desktop", abi=node["abi"], row=trial,
                          approved_host_version=node["os_version"])
        expected_gate = "target-vm" if node["role"] == "primary" else "independent-distro"
        bind_gate_observations(release_kit, qualification, descriptor, expected_gate, (pin, pin_port))
        bind_gate_observations(release_kit, qualification, descriptor, "qt-desktop", (pin,))
        result.append({k: node[k] for k in ("os_id", "os_version", "architecture", "abi", "desktop", "role")} |
                      {"pilot_sha256": pin["sha256"], "portability_sha256": pin_port["sha256"]})
    need("cachyos" in observed_hosts and len(observed_hosts) >= 2,
         "production_requires_cachyos_and_independent_os")
    return result


def materialize(stage, release_kit, request, descriptor, descriptor_record,
                summary, package, trial=None):
    stage.mkdir(mode=0o755)
    release_dir = stage / "release"
    release_dir.mkdir(mode=0o755)
    descriptor_path = request["release_descriptor"]["path"]
    members = descriptor["files"].copy()
    need(descriptor_path not in members, "descriptor_self_reference")
    members[descriptor_path] = descriptor_record
    if trial is not None:
        trial_doc, trial_record = trial
        trial_path = request["trial_descriptor"]["path"]
        entries = trial_doc["files"] | {trial_path: trial_record}
        need(all(path not in members or members[path] == rec for path, rec in entries.items()),
             "trial_and_production_evidence_path_collision")
        members.update(entries)
    for rel, record in sorted(members.items()):
        path = release_dir.joinpath(*evidence.path_parts(rel))
        path.parent.mkdir(parents=True, exist_ok=True)
        copy_exact(release_kit, rel, path, record)
    if package is not None:
        name = package.name
        expected = summary["host_package"]["artifact"]
        with evidence.Kit(package.parent) as local:
            copy_exact(local, name, stage / name, expected)
    with (stage / "admission.json").open("x", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, sort_keys=True)
        f.write("\n")


def evaluate(args):
    need(os.geteuid() != 0, "requires_unprivileged_operator", "BLOCKED")
    if args.operation == "admit":
        need(args.output_root is not None, "admit_requires_existing_output_root")
        need(args.output_root.is_dir() and not args.output_root.is_symlink(), "invalid_output_root")
        # The actual directory must be this immutable policy label.
        parent = args.output_root.resolve(strict=True)
        label = parent / args.scope
        need(not os.path.lexists(label), "admission_destination_already_exists")
    else:
        need(args.output_root is None, "check_cannot_create_an_output")
        parent = None
    with evidence.Kit(args.proof_root) as proof, evidence.Kit(args.release_root) as release_kit:
        request, request_record, selected = decide_request(args, proof)
        desc, build, qual, descriptor_record = verify_release(args, release_kit, request, selected)
        refs = request["proofs"]
        profile = build["profiles"][selected["profile"]]
        tar_hash = desc["files"][desc["archive"]]["sha256"]
        expect_ops, drill = verify_drill(proof, refs, selected, profile["elf"])
        fx, fxsum = verify_fixtures(proof, refs["fixture_manifest"], selected, profile["elf"])
        summary = {
            "schema": 1, "gate": "bundle-release-admission/v1", "scope": args.scope,
            "subject": selected, "descriptor_sha256": descriptor_record["sha256"],
            "request_sha256": request_record["sha256"], "archive_sha256": tar_hash,
            "release_classification": desc["classification"], "elf": fx["tools"],
            "fixture_manifest_sha256": fxsum["sha256"], "fixtures": fx["fixtures"],
            "operations": {"expected_sha256": expect_ops["sha256"],
                           "report_sha256": drill["sha256"], "status": "PASS"},
            "release_gates": desc["gate_states"], "host_package": None, "support_matrix": [],
        }
        with tempfile.TemporaryDirectory(prefix=".bundle-admission-", dir=parent) as temp:
            work = Path(temp)
            deb = None
            trial_bundle = None
            if args.scope == "headless-pilot":
                need(desc["classification"] == "rc", "headless_pilot_requires_rc_descriptor")
                portability, checked = approved_json(proof, refs["portability_report"])
                portability_check(portability, fx, fxsum["sha256"], "headless")
                deb, rec, package_proof, read_probe = verify_deb(
                    proof, refs, work, selected, descriptor_record["sha256"], build, tar_hash, profile)
                summary["host_package"] = {"artifact": rec, "name": deb.name,
                    "report_sha256": package_proof["sha256"], "preflight_sha256": read_probe["sha256"],
                    "portability_report_sha256": checked["sha256"], "scope": "debian13-amd64-headless",
                    "runtime": "NOT_RUN", "desktop": "NOT_RUN", "system_install": "NOT_RUN"}
                summary["admitted_capabilities"] = "user_scope_headless_packaging_and_offline_recovery_only"
            else:
                trial, trial_build, _, trial_pin = verify_descriptor(
                    args, release_kit, request["trial_descriptor"], selected)
                need(trial["classification"] == "rc" and trial["archive"] == desc["archive"]
                     and trial["files"][trial["archive"]] == desc["files"][desc["archive"]]
                     and trial_build == build and trial_pin != descriptor_record,
                     "trial_descriptor_does_not_bind_same_candidate_bytes")
                trial_bundle = trial, trial_pin
                _, portal = approved_record(proof, refs["portal_fixture"])
                summary["trial_descriptor_sha256"] = trial_pin["sha256"]
                summary["portal_fixture_sha256"] = portal["sha256"]
                summary["support_matrix"] = verify_matrix(
                    proof, release_kit, request, desc, trial_pin["sha256"], qual,
                    selected, fx, fxsum["sha256"], tar_hash, portal)
                summary["admitted_capabilities"] = "only_explicit_os_abi_kde_wayland_matrix"
            if args.operation == "admit":
                summary["status"] = "ADMITTED"
                pending = work / "pending"
                materialize(pending, release_kit, request, desc, descriptor_record, summary, deb, trial_bundle)
                no_replace(pending, label)
            else:
                summary["status"] = "ELIGIBLE"
    return summary


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("operation", choices=("check", "admit"))
    ap.add_argument("--scope", choices=tuple(PROFILE), required=True)
    ap.add_argument("--release-root", type=Path, required=True)
    ap.add_argument("--proof-root", type=Path, required=True)
    ap.add_argument("--request", default="admission-request.json",
                    help="safe relative path under --proof-root")
    ap.add_argument("--expected-request-sha256", required=True)
    ap.add_argument("--expected-descriptor-sha256", required=True)
    ap.add_argument("--commit", required=True)
    ap.add_argument("--tree", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--schema-dir", type=Path, required=True,
                    help="local approved official CycloneDX schema files")
    ap.add_argument("--output-root", type=Path)
    args = ap.parse_args()
    try:
        row = evaluate(args)
        status = 0
    except Rejected as exc:
        row = {"schema": 1, "gate": "bundle-release-admission/v1", "scope": args.scope,
               "status": exc.status, "reason": exc.code}
        status = 2 if exc.status == "BLOCKED" else 1
    except (OSError, ValueError, IndexError, TypeError, ImportError, KeyError, EOFError, RecursionError,
            tarfile.TarError, zlib.error, subprocess.SubprocessError):
        row = {"schema": 1, "gate": "bundle-release-admission/v1", "scope": args.scope,
               "status": "FAIL", "reason": "missing_malformed_or_concurrent_input"}
        status = 1
    print(json.dumps(row, indent=2, sort_keys=True))
    return status


if __name__ == "__main__":
    sys.exit(main())
