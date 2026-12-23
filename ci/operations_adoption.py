#!/usr/bin/env python3
"""Verified tar producer → unpacked exact Debian CLI, inside the operations drill."""
import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import time

from enterprise_ops_smoke import replacement_count, snapshot
from host_package import materialize
from operations_drill import InvariantFailure, environment, json_file, require, run
from operations_evidence import (ADOPTION_PROFILE, ADOPTION_UNEXERCISED, ADOPTION_STAGES,
                                 WORKFLOW_STAGES, digest, stamp, valid_adoption, version, write_json)
from operations_workflow import WorkflowChecks
import release_evidence as release
import release_gate as gate

A, B = "org.example.AdoptionA", "org.example.AdoptionB"
APPS = (A, B)
CHANNELS = {"stable": ("a-stable", "b-shared"), "pilot": ("a-pilot", "b-shared")}
APP = {"a-stable": A, "a-pilot": A, "b-shared": B}


def record(path):
    return {"sha256": digest(path), "size_bytes": path.stat().st_size}


def approved_release(args, root, pin, commit, tree, work):
    selected = release.descriptor_coordinates(commit, tree, release.TARGET, "cli")
    with release.Kit(root) as kit:
        descriptor, build, _, descriptor_record = gate.verify_descriptor(
            args, kit, {"path": "release-evidence.json", "sha256": pin}, selected)
        profile = build["profiles"]["cli"]
        archive = work / "approved-release.tar.gz"
        r = descriptor["files"][descriptor["archive"]]
        gate.copy_exact(kit, descriptor["archive"], archive, r)
    dest = work / "release"
    materialize(archive, profile, dest)
    require(all(digest(dest / n) == profile["elf"][n]["sha256"]
                for n in ("bundle", "bundle-runtime")), "tar_elf_content_mismatch")
    meta = {"subject": selected, "descriptor_sha256": descriptor_record["sha256"],
            "archive": r, "version": version(dest / "bundle", "--version"),
            "elf_sha256": {n: profile["elf"][n]["sha256"]
                                         for n in ("bundle", "bundle-runtime")}}
    return dest / "bundle", meta, build, profile


def debian_cli(args, candidate, build, profile, work):
    proofs = {"deb": {"path": args.deb, "sha256": args.deb_sha256},
              "host_package": {"path": args.host_report, "sha256": args.host_report_sha256},
              "host_preflight": {"path": args.preflight, "sha256": args.preflight_sha256}}
    with release.Kit(args.host_root) as kit:
        deb, deb_record, host_report, preflight = gate.verify_deb(
            kit, proofs, work, candidate["subject"], candidate["descriptor_sha256"],
            build, candidate["archive"]["sha256"], profile)
    dest = work / "unpacked"
    # The gate just validated exact bounded .deb members and no hooks. Extraction
    # of our verified private copy does not run package scripts or install it.
    run(["dpkg-deb", "--extract", deb, dest], dict(os.environ))
    cli = dest / "usr/libexec/fakelog-bundle/bundle"
    require(all(digest(cli.parent / n) == expected for n, expected in candidate["elf_sha256"].items()),
            "debian_private_elf_content_mismatch")
    require(record(deb) == deb_record, "debian_package_changed_after_verification")
    require(version(cli, "--version") == candidate["version"], "debian_cli_version_mismatch")
    return cli, {"package": deb_record, "host_report_sha256": host_report["sha256"],
                 "preflight_sha256": preflight["sha256"], "elf_sha256": candidate["elf_sha256"]}


class Adoption:
    def __init__(self, args, work, report):
        self.args, self.work, self.report = args, work, report
        self.author_env = environment(work / "author-home")
        self.recipient_env = environment(work / "recipient-home")
        self.baseline_author_env = environment(work / "baseline-author-home")
        self.baseline_recipient_env = environment(work / "baseline-recipient-home")
        self.denied_env = environment(work / "revoked-test-home")
        self.registry = work / "recipient-home/data/bundle-store/registry.json"
        self.author = self.consumer = self.baseline = None
        self.pub, self.policy = work / "independent-publisher.pub", work / "policy.json"
        self.catalog, self.cart = work / "author-catalog", work / "offline-recipient-media"
        self.packages = {}
        self.count = report["measurements"]["operator_commands"]
        self.kits = {}
        self.plans = {}
        self.baseline_kits = {}
        self.workflow = WorkflowChecks(self) if args.prepared_workflow else None

    def cmd(self, executable, env, *args, failed=None, counted=None):
        if counted:
            self.count[counted] += 1
        return run([executable, *args], env, failed=failed).stdout

    def js(self, executable, env, *args, counted=None):
        return json.loads(self.cmd(executable, env, *args, counted=counted))

    def prepare_verified_tools(self):
        args = self.args
        td, bd, dd = (self.work / n for n in ("current-tar", "legacy-tar", "current-debian"))
        for p in (td, bd, dd):
            p.mkdir()
        self.author, exact, build, profile = approved_release(
            args, args.release_root, args.descriptor_sha256, args.commit, args.tree, td)
        self.baseline, prior, _, _ = approved_release(
            args, args.baseline_release_root, args.baseline_descriptor_sha256,
            args.baseline_commit, args.baseline_tree, bd)
        require(prior["subject"]["source"]["commit"] != exact["subject"]["source"]["commit"]
                and prior["elf_sha256"]["bundle"] != exact["elf_sha256"]["bundle"],
                "comparison_requires_distinct_approved_release")
        self.consumer, distro = debian_cli(args, exact, build, profile, dd)
        self.report["releases"] = {"tar_author": exact, "deb_recipient": distro,
                                   "standalone_baseline_tar": prior}

    def prepare_signed_fixtures(self):
        key = self.work / "synthetic-private-key.pem"
        run(["/usr/bin/openssl", "genpkey", "-algorithm", "ED25519", "-out", key], self.author_env)
        run(["/usr/bin/openssl", "pkey", "-in", key, "-pubout", "-out", self.pub], self.author_env)
        for tool, env in ((self.author, self.author_env), (self.consumer, self.recipient_env),
                          (self.consumer, self.denied_env), (self.baseline, self.baseline_author_env),
                          (self.baseline, self.baseline_recipient_env)):
            for app in APPS:
                # Authorized, local fixture initialization. Never from a kit/catalog.
                self.cmd(tool, env, "trust", app, self.pub)
        if self.workflow:
            self.workflow.initialize_trust(APPS)
        self.pins = {role: self.pin_state(env) for role, env in (
            ("author", self.author_env), ("recipient", self.recipient_env),
            ("baseline_author", self.baseline_author_env), ("baseline_recipient", self.baseline_recipient_env))}
        payload = self.work / "fixture-AppDir"
        payload.mkdir()
        (payload / "AppRun").write_text("#!/bin/sh\nprintf 'authored test fixture; never launched\\n'\n")
        (payload / "AppRun").chmod(0o755)
        for label, app in APP.items():
            prefix = self.work / label
            unsigned, signed = prefix.with_suffix(".unsigned"), prefix.with_suffix(".bundle")
            (payload / "marker").write_text(label + "\n", encoding="utf-8")
            self.cmd(self.author, self.author_env, "pack", payload, app, "AppRun", unsigned, "network")
            self.cmd(self.author, self.author_env, "sign", unsigned, key, "-o", signed)
            self.cmd(self.author, self.author_env, "verify", signed)
            info = self.js(self.author, self.author_env, "permissions", "--json", signed)
            require(info["id"] == app and info["publisher_sha256"] is not None,
                    "synthetic_fixture_identity_invalid")
            self.packages[label] = {"path": signed, "id": app,
                                    "bundle_digest": info["sha256"], "publisher": info["publisher_sha256"],
                                    "size_bytes": signed.stat().st_size, "sha256": digest(signed)}
        json_file(self.policy, {"schema": 1, "require_signed": True, "apps": [
            {"id": app, "digests": sorted(p["bundle_digest"] for p in self.packages.values()
                                          if p["id"] == app),
             "publishers": sorted({p["publisher"] for p in self.packages.values() if p["id"] == app}),
             "allowed_scopes": ["network"]} for app in APPS
        ]})
        self.report["fixtures"] = {
            name: {k: p[k] for k in ("id", "bundle_digest", "publisher", "sha256", "size_bytes")}
            for name, p in self.packages.items()
        }

    @staticmethod
    def pin_state(env):
        root = Path(env["XDG_STATE_HOME"]) / "bundle/publishers"
        return snapshot(root)

    def obj(self, label, catalog):
        return catalog / "objects" / (self.packages[label]["bundle_digest"] + ".bundle")

    def kit_object(self, label, kit):
        return kit / (self.packages[label]["bundle_digest"] + ".bundle")

    def prepare_catalog_transfer(self):
        selection = self.work / "authorized-selection.json"
        selection_value = {"schema": 1, "channels": [
            {"name": channel, "apps": [
                {"id": self.packages[label]["id"], "digest": self.packages[label]["bundle_digest"]}
                for label in CHANNELS[channel]
            ]} for channel in sorted(CHANNELS)
        ]}
        json_file(selection, selection_value)
        built = self.js(self.author, self.author_env, "ops", "catalog", "build", self.catalog,
                        "--policy", self.policy, "--selection", selection, "--",
                        *(p["path"] for p in self.packages.values()), counted="catalog_author")
        # The simulation records the expected manifest from the authorized
        # producer before transfer, not from the recipient's provided catalog.
        self.pin = built["manifest_sha256"]
        require(digest(self.catalog / "catalog.json") == self.pin, "producer_catalog_pin_differs")
        self.report["catalog_manifest_sha256"] = self.pin
        self.report["channel_identity"] = selection_value["channels"]
        shutil.copytree(self.catalog, self.cart)
        require(digest(self.cart / "catalog.json") == self.pin and
                tuple(sorted(x.name for x in self.cart.iterdir())) == ("catalog.json", "objects"),
                "offline_media_manifest_or_membership_differs")
        for name, fixture in self.packages.items():
            require(digest(fixture["path"]) == digest(self.obj(name, self.catalog))
                    == digest(self.obj(name, self.cart)) == fixture["sha256"],
                    "source_catalog_or_offline_media_bytes_differ")
        require(len(list((self.cart / "objects").iterdir())) == 3 and
                {x.name for x in (self.cart / "objects").iterdir()} ==
                {self.obj(name, self.cart).name for name in self.packages},
                "offline_media_has_wrong_distinct_objects")
        self.pristine_cart = snapshot(self.cart)

    def materialize(self, cart, channel, out, pin, env, *, failed=None, counted=None):
        return self.cmd(self.consumer, env, "ops", "catalog", "materialize", cart,
                        "--channel", channel, "--expected-manifest-sha256", pin,
                        "--policy", self.policy, out, failed=failed, counted=counted)

    def reject_bad_selections(self):
        rejected = self.work / "must-not-exist"
        before = snapshot(Path(self.recipient_env["HOME"]))
        self.materialize(self.cart, "unknown", rejected, self.pin, self.recipient_env,
                         failed=b"unknown catalog channel")
        require(not rejected.exists(), "wrong_channel_created_kit")
        self.materialize(self.cart, "stable", rejected, "0" * 64, self.recipient_env,
                         failed=b"independently expected")
        require(not rejected.exists(), "wrong_manifest_pin_created_kit")
        # Replace a file only in a quarantined copy of the catalog, with
        # another genuine signed fixture. No kit is ever manually edited.
        altered = self.work / "rejected-only-media"
        shutil.copytree(self.cart, altered)
        wrong_object = self.obj("a-stable", altered)
        wrong_object.rename(self.work / "held-copy-only")
        shutil.copyfile(self.packages["a-pilot"]["path"], wrong_object)
        self.materialize(altered, "stable", rejected, self.pin, self.recipient_env,
                         failed=b"differs from")
        require(not rejected.exists() and snapshot(Path(self.recipient_env["HOME"])) == before,
                "wrong_catalog_object_activated_or_changed_state")
        self.cmd(self.consumer, self.denied_env, "untrust", A)
        before = snapshot(Path(self.denied_env["HOME"]))
        self.materialize(self.cart, "stable", rejected, self.pin, self.denied_env, failed=b"revoked")
        require(not rejected.exists() and snapshot(Path(self.denied_env["HOME"])) == before
                and snapshot(self.cart) == self.pristine_cart,
                "revoked_publisher_attempt_activated_or_changed_state")
        self.report["refusals"] = dict.fromkeys(("wrong_channel", "wrong_manifest_sha256",
                                                "wrong_object_digest", "revoked_publisher"), "PASS")

    def inspect(self, tool, env, channel, path, counted):
        doc = self.js(tool, env, "ops", "kit", "inspect", path, "--policy", self.policy, "--json",
                      counted=counted)
        require(doc["schema"] == 1 and doc["scope"] == "user" and len(doc["apps"]) == len(APPS),
                "deploy_kit_inspect_wrong_scope_or_set")
        for name, observed in zip(CHANNELS[channel], doc["apps"], strict=True):
            p = self.packages[name]
            require(observed["id"] == p["id"] and observed["file_sha256"] == p["sha256"]
                    and observed["digest"] == p["bundle_digest"]
                    and digest(self.obj(name, self.cart)) == digest(self.kit_object(name, path)) == p["sha256"],
                    "verified_catalog_or_kit_bytes_differ")
        return digest(path / "kit.json")

    def plan(self, tool, env, kit, channel, path, counted):
        before, kit_before = snapshot(Path(env["HOME"])), snapshot(kit)
        raw = self.cmd(tool, env, "ops", "deploy", "plan", kit, "--policy", self.policy, "--json",
                       counted=counted)
        doc = json.loads(raw)
        actions = ["install", "install"] if channel == "stable" else ["update", "noop"]
        require(doc["schema"] == 1 and [a["id"] for a in doc["actions"]] == list(APPS)
                and [a["action"] for a in doc["actions"]] == actions and
                snapshot(Path(env["HOME"])) == before and snapshot(kit) == kit_before,
                "offline_plan_wrong_set_or_state_changed")
        path.write_bytes(raw)
        return path

    def action(self, tool, env, verb, kit, path, counted):
        self.cmd(tool, env, "ops", "deploy", verb, kit, "--policy", self.policy,
                 "--plan", path, counted=counted)

    def installed(self, tool, env, channel):
        audit = self.js(tool, env, "ops", "inventory", "--verify", "--json")
        require(audit["schema"] == 1 and audit["scope"] == "user" and len(audit["apps"]) == len(APPS),
                "archive_consumer_inventory_wrong_scope_or_set")
        verified = {}
        for label, observed in zip(CHANNELS[channel], audit["apps"], strict=True):
            row = self.packages[label]
            require(observed["id"] == row["id"] and observed["active"]["digest"] == row["bundle_digest"]
                    and observed["active"]["integrity"] == "ok" and observed["active"]["trust"] == "trusted",
                    "installed_revision_or_trust_differs")
            raw = self.cmd(tool, env, "app", "path", row["id"], "--null")
            require(raw.endswith(b"\0") and raw.count(b"\0") == 1, "installed_object_path_invalid")
            verified[row["id"]] = digest(Path(os.fsdecode(raw[:-1])))
            require(verified[row["id"]] == row["sha256"], "installed_object_bytes_differ")
        return verified

    def profile(self, app):
        return Path(self.js(self.consumer, self.recipient_env, "app", "info", app, "--json")["active"]["profile"])

    def permission(self, label):
        info = self.js(self.consumer, self.recipient_env, "permissions", "--json",
                       self.kit_object(label, self.kits["stable" if label == "a-stable" else "pilot"]))
        require(len(info["permissions"]) == 1 and info["permissions"][0]["name"] == "network",
                "fixture_permission_mismatch")
        return info["permissions"][0]["granted"]

    def apply_stable(self):
        before = snapshot(Path(self.recipient_env["HOME"]))
        kit = self.kits["stable"] = self.work / "stable-recipient-kit"
        self.materialize(self.cart, "stable", kit, self.pin, self.recipient_env, counted="catalog_recipient")
        sha = self.inspect(self.consumer, self.recipient_env, "stable", kit, "catalog_recipient")
        self.plans["stable"] = self.plan(self.consumer, self.recipient_env, kit, "stable",
                                         self.work / "approved-stable-plan.json", "catalog_recipient")
        require(snapshot(Path(self.recipient_env["HOME"])) == before, "materialize_inspect_or_plan_mutated_xdg")
        self.action(self.consumer, self.recipient_env, "apply", kit, self.plans["stable"], "catalog_recipient")
        self.report["installed"]["stable"] = self.installed(self.consumer, self.recipient_env, "stable")
        self.report["kit_sha256"]["stable"] = sha
        self.cmd(self.consumer, self.recipient_env, "grant", self.kit_object("a-stable", kit), "network")
        self.original = self.profile(A)
        for name in ("data", "config", "cache"):
            (self.original / name).mkdir()
            (self.original / name / "marker").write_text(name, encoding="utf-8")
        self.unchanged = self.profile(B)
        self.unchanged.mkdir(exist_ok=True)
        (self.unchanged / "same-app-marker").write_text("untouched", encoding="utf-8")
        self.original_profiles = snapshot(self.original), snapshot(self.unchanged)

    def apply_pilot(self):
        before = snapshot(Path(self.recipient_env["HOME"]))
        kit = self.kits["pilot"] = self.work / "pilot-recipient-kit"
        self.materialize(self.cart, "pilot", kit, self.pin, self.recipient_env, counted="catalog_recipient")
        sha = self.inspect(self.consumer, self.recipient_env, "pilot", kit, "catalog_recipient")
        plan = self.plans["pilot"] = self.plan(self.consumer, self.recipient_env, kit, "pilot",
                                                self.work / "approved-pilot-plan.json", "catalog_recipient")
        require(snapshot(Path(self.recipient_env["HOME"])) == before, "materialize_inspect_or_plan_mutated_xdg")
        count = replacement_count(self.registry, lambda: self.action(
            self.consumer, self.recipient_env, "apply", kit, plan, "catalog_recipient"))
        require(count == 1, "pilot_not_single_registry_activation")
        self.report["installed"]["pilot"] = self.installed(self.consumer, self.recipient_env, "pilot")
        self.report["kit_sha256"]["pilot"] = sha
        require(self.permission("a-pilot") is False and not self.profile(A).exists()
                and self.original_profiles == (snapshot(self.original), snapshot(self.unchanged)),
                "pilot_inherited_grant_or_changed_existing_profile")
        self.report["registry_replacements"]["pilot"] = count

    def rollback_to_stable(self):
        count = replacement_count(self.registry, lambda: self.action(
            self.consumer, self.recipient_env, "rollback", self.kits["pilot"], self.plans["pilot"],
            "catalog_recipient"))
        require(count == 1, "rollback_not_single_registry_activation")
        self.report["installed"]["rollback"] = self.installed(self.consumer, self.recipient_env, "stable")
        require(self.report["installed"]["rollback"] == self.report["installed"]["stable"]
                and self.permission("a-stable") is True and self.profile(A) == self.original
                and self.original_profiles == (snapshot(self.original), snapshot(self.unchanged)),
                "rollback_lost_profile_grant_or_exact_object")
        self.report["registry_replacements"]["rollback"] = count
        require(self.pins["author"] == self.pin_state(self.author_env)
                and self.pins["recipient"] == self.pin_state(self.recipient_env)
                and snapshot(self.cart) == self.pristine_cart, "main_roles_changed_pins_or_media")
        self.report["profiles_and_grants"] = "PASS"

    def exercise_standalone_baseline(self):
        root = self.work / "standalone-rc-baseline"
        root.mkdir()
        plans = {}
        for channel, labels in CHANNELS.items():
            dest = self.baseline_kits[channel] = root / (channel + "-kit")
            self.cmd(self.baseline, self.baseline_author_env, "ops", "kit", "build", dest,
                     "--policy", self.policy, "--", *(self.packages[n]["path"] for n in labels),
                     counted="standalone_author")
            require(self.report["kit_sha256"][channel] == self.inspect(
                self.baseline, self.baseline_recipient_env, channel, dest, "standalone_recipient"),
                "standalone_kit_manifest_differed_from_catalog_materialization")
            plans[channel] = self.plan(self.baseline, self.baseline_recipient_env, dest, channel,
                                       self.work / (channel + "-baseline-plan.json"),
                                       "standalone_recipient")
            self.action(self.baseline, self.baseline_recipient_env, "apply", dest, plans[channel],
                        "standalone_recipient")
            require(self.installed(self.baseline, self.baseline_recipient_env, channel) ==
                    self.report["installed"][channel], "baseline_different_installed_payload")
        self.action(self.baseline, self.baseline_recipient_env, "rollback", self.baseline_kits["pilot"],
                    plans["pilot"], "standalone_recipient")
        require(self.installed(self.baseline, self.baseline_recipient_env, "stable") ==
                self.report["installed"]["stable"], "baseline_rollback_object_differed")
        require(self.pins["baseline_author"] == self.pin_state(self.baseline_author_env)
                and self.pins["baseline_recipient"] == self.pin_state(self.baseline_recipient_env),
                "baseline_roles_pin_state_changed")
        unique = sum(self.obj(label, self.cart).stat().st_size for label in self.packages)
        duplicate = sum(self.kit_object(label, self.baseline_kits[channel]).stat().st_size
                        for channel, labels in CHANNELS.items() for label in labels)
        shared = self.packages["b-shared"]["size_bytes"]
        require(duplicate == unique + shared and self.count ==
                {"catalog_author": 1, "catalog_recipient": 9,
                 "standalone_author": 2, "standalone_recipient": 7},
                "measurements_do_not_match_counted_scenario")
        self.report["measurements"]["media_size_bytes"] = {
            "catalog_payloads": unique, "catalog_with_manifest": unique + (self.cart / "catalog.json").stat().st_size,
            "standalone_kit_payloads": duplicate,
            "standalone_kits_with_manifests": duplicate + sum(
                (k / "kit.json").stat().st_size for k in self.baseline_kits.values()),
            "one_shared_object": shared,
        }

    def execute(self):
        stages = ADOPTION_STAGES + (WORKFLOW_STAGES if self.workflow else ())
        for stage in stages:
            start = time.monotonic_ns()
            try:
                target = self.workflow if stage in WORKFLOW_STAGES else self
                getattr(target, stage)()
            except (OSError, ValueError, RuntimeError, TypeError, KeyError, IndexError,
                    subprocess.SubprocessError) as err:
                self.report["failure"] = {"stage": stage, "code": (
                    str(err) if isinstance(err, InvariantFailure) else "operation_evidence_or_io_invalid")}
                self.report["stages"][stage] = "FAIL"
                return False
            finally:
                self.report["measurements"]["stage_ms"][stage] = (time.monotonic_ns() - start) // 1_000_000
            self.report["stages"][stage] = "PASS"
        return True


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for k in ("release-root", "baseline-release-root", "host-root", "schema-dir", "output"):
        ap.add_argument("--" + k, type=Path, required=True)
    for k in ("descriptor-sha256", "commit", "tree", "baseline-descriptor-sha256",
              "baseline-commit", "baseline-tree", "deb", "deb-sha256", "host-report-sha256",
              "preflight-sha256"):
        ap.add_argument("--" + k, required=True)
    ap.add_argument("--prepared-workflow", action="store_true",
                    help="also qualify the pinned prepare flow and detached retention against an approved RC7 baseline")
    ap.add_argument("--host-report", default="host-package-report.json")
    ap.add_argument("--preflight", default="preflight.json")
    args = ap.parse_args()
    require(not os.path.lexists(args.output), "report_already_exists")
    release_image = platform.freedesktop_os_release()
    require(os.geteuid() != 0 and os.uname().sysname == "Linux" and os.uname().machine == "x86_64"
            and release_image.get("ID") == "debian" and release_image.get("VERSION_ID") == "13",
            "unprivileged_debian13_x86_64_required")
    host = {"os_id": "debian", "os_version": "13", "kernel": platform.release(),
            "architecture": "x86_64", "system": "Linux"}
    report = {"schema": 1, "profile": ADOPTION_PROFILE, "status": "NOT_RUN", "started_at": stamp(),
              "host": host,
              "finished_at": None, "stages": dict.fromkeys(ADOPTION_STAGES, "NOT_RUN"),
              "not_run": dict.fromkeys(ADOPTION_UNEXERCISED, "NOT_RUN"), "releases": {},
              "fixtures": {}, "catalog_manifest_sha256": None, "channel_identity": [],
              "installed": {}, "kit_sha256": {}, "refusals": {}, "registry_replacements": {},
              "profiles_and_grants": "NOT_RUN",
              "measurements":{"stage_ms": {}, "operator_commands": dict.fromkeys(
                  ("catalog_author", "catalog_recipient", "standalone_author", "standalone_recipient"), 0),
                  "media_size_bytes": None}, "failure": None}
    if args.prepared_workflow:
        report["stages"].update(dict.fromkeys(WORKFLOW_STAGES, "NOT_RUN"))
        report["prepared_workflow"] = {}
    with tempfile.TemporaryDirectory(prefix="bundle-catalog-offline-drill-") as directory:
        ok = Adoption(args, Path(directory), report).execute()
    report["finished_at"] = stamp()
    report["status"] = "PASS" if ok else "FAIL"
    valid_adoption(report)
    write_json(args.output, report)
    print("PASS: offline catalog adoption drill" if ok else "FAIL: " + report["failure"]["stage"])
    return 0 if ok else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError):
        sys.exit("FAIL: unable to record an exact local operations result")
