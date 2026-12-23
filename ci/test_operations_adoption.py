"""Evidence-profile regression tests; these synthetic documents are not lab results."""
from copy import deepcopy
import datetime as dt
import unittest

import operations_evidence as ops


class OperationsAdoption(unittest.TestCase):
    def setUp(self):
        def tool(commit, desc, elf):
            return {"subject": {"source": {"commit": commit*40, "tree": "e"*40},
                                "target": "x86_64-unknown-linux-musl", "profile": "cli"},
                    "descriptor_sha256": desc*64, "archive": {"sha256": "7"*64, "size_bytes": 10},
                    "version": "bundle 0.3.0",
                    "elf_sha256": {"bundle": elf*64, "bundle-runtime": "8"*64}}

        def fixture(label, digit):
            return {"id": ops.ADOPTION_VARIANTS[label], "bundle_digest": str(digit)*64,
                    "publisher": "f"*64, "sha256": str(digit+3)*64, "size_bytes": 10}

        variants = {"a-stable": fixture("a-stable", 1), "a-pilot": fixture("a-pilot", 2),
                    "b-shared": fixture("b-shared", 3)}
        author = tool("a", "1", "3")
        roles = {"tar_author": author, "standalone_baseline_tar": tool("b", "2", "4"),
                 "deb_recipient": {"package": {"sha256": "9"*64, "size_bytes": 11},
                                   "host_report_sha256": "5"*64, "preflight_sha256": "6"*64,
                                   "elf_sha256": author["elf_sha256"].copy()}}
        labels = {"stable": ("a-stable", "b-shared"), "pilot": ("a-pilot", "b-shared")}
        active = {c: {variants[k]["id"]: variants[k]["sha256"] for k in v} for c, v in labels.items()}
        self.report = {"schema": 1, "profile": ops.ADOPTION_PROFILE, "status": "PASS",
            "host": {"os_id": "debian", "os_version": "13", "architecture": "x86_64",
                     "kernel": "6.18", "system": "Linux"},
            "started_at": ops.stamp(), "finished_at": ops.stamp(),
            "stages": dict.fromkeys(ops.ADOPTION_STAGES, "PASS"),
            "not_run": dict.fromkeys(ops.ADOPTION_UNEXERCISED, "NOT_RUN"),
            "releases": roles, "fixtures": variants, "catalog_manifest_sha256": "a"*64,
            "channel_identity": [{"name": channel, "apps": [{"id": variants[k]["id"],
                                 "digest": variants[k]["bundle_digest"]} for k in labels[channel]]}
                                 for channel in sorted(labels)],
            "installed": active | {"rollback": active["stable"].copy()},
            "kit_sha256": {"stable": "b"*64, "pilot": "c"*64},
            "refusals": dict.fromkeys(("wrong_channel", "wrong_manifest_sha256", "wrong_object_digest",
                                      "revoked_publisher"), "PASS"),
            "registry_replacements": {"pilot": 1, "rollback": 1}, "profiles_and_grants": "PASS",
            "measurements": {"stage_ms": dict.fromkeys(ops.ADOPTION_STAGES, 1),
                "operator_commands": {"catalog_author": 1, "catalog_recipient": 9,
                                      "standalone_author": 2, "standalone_recipient": 7},
                "media_size_bytes": {"catalog_payloads": 30, "catalog_with_manifest": 40,
                    "standalone_kit_payloads": 40, "standalone_kits_with_manifests": 50,
                    "one_shared_object": 10}}, "failure": None}

    def check(self, record=None):
        ops.adoption_check(record or self.report, "a"*40, "e"*40, "1"*64, "9"*64, "b"*40, "e"*40, "2"*64)

    def prepared_report(self):
        report = deepcopy(self.report)
        report["stages"].update(dict.fromkeys(ops.WORKFLOW_STAGES, "PASS"))
        report["measurements"]["stage_ms"].update(dict.fromkeys(ops.WORKFLOW_STAGES, 2))
        old = report["fixtures"]["a-stable"]
        report["prepared_workflow"] = {
            "steps": deepcopy(ops.WORKFLOW_STEPS),
            "installed": {role: deepcopy(report["installed"]) for role in ("legacy", "prepared")},
            "refusals": dict.fromkeys(ops.WORKFLOW_REFUSALS, "PASS"),
            "rc7_compatibility": dict.fromkeys(("stable", "pilot"), "PASS"),
            "plan_sha256": {"stable": "4"*64, "pilot": "5"*64},
            "retention": {"exported_sha256": old["sha256"],
                          "restored_original_sha256": old["sha256"], "restored_fresh_sha256": old["sha256"],
                          "receipt_sha256": "6"*64, "kit_sha256": "7"*64,
                          "retained_bytes": old["size_bytes"], "checks": dict.fromkeys(ops.RETENTION_CHECKS, "PASS")},
        }
        return report

    def test_workflow_is_optional_for_old_report_but_explicitly_requirable(self):
        pins = ("a"*40, "e"*40, "1"*64, "9"*64, "b"*40, "e"*40, "2"*64)
        self.check()  # Exact legacy profile still validates.
        with self.assertRaisesRegex(ValueError, "prepared_workflow_required"):
            ops.adoption_check(self.report, *pins, require_prepared=True)
        ops.adoption_check(self.prepared_report(), *pins, require_prepared=True)

    def test_order_equality_and_retention_control_results_are_required(self):
        for mutation in (
            lambda r: r["steps"]["prepared"].reverse(),
            lambda r: r["steps"]["legacy"].pop(),
            lambda r: r["installed"]["prepared"]["stable"].clear(),
            lambda r: r["refusals"].update(stale_state="NOT_RUN"),
            lambda r: r["rc7_compatibility"].pop("pilot"),
            lambda r: r["plan_sha256"].update(stable=r["plan_sha256"]["pilot"]),
            lambda r: r["retention"].update(restored_fresh_sha256="a"*64),
            lambda r: r["retention"].update(retained_bytes=100),
            lambda r: r["retention"]["checks"].update(revoked_export_and_restore_rejected="NOT_RUN"),
        ):
            record = self.prepared_report()
            mutation(record["prepared_workflow"])
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.check(record)

    def test_workflow_stage_required_with_extension(self):
        record = self.prepared_report()
        record["stages"]["verify_detached_retention"] = "NOT_RUN"
        with self.assertRaisesRegex(ValueError, "adoption_incomplete"):
            self.check(record)

    def test_bind_same_release_elf_and_matching_debian_pin(self):
        self.check()
        with self.assertRaisesRegex(ValueError, "pin_mismatch"):
            ops.adoption_check(self.report, "a"*40, "e"*40, "1"*64, "0"*64, "b"*40, "e"*40, "2"*64)
        wrong = deepcopy(self.report)
        wrong["releases"]["deb_recipient"]["elf_sha256"]["bundle"] = "d"*64
        with self.assertRaisesRegex(ValueError, "tool_identity_mismatch"):
            self.check(wrong)

    def test_requires_the_exact_git_tree_of_both_releases(self):
        for role in ("tar_author", "standalone_baseline_tar"):
            wrong = deepcopy(self.report)
            wrong["releases"][role]["subject"]["source"]["tree"] = "f"*40
            with self.subTest(role=role), self.assertRaisesRegex(ValueError, "pin_mismatch"):
                self.check(wrong)

    def test_never_overclaims_unmeasured_dimensions(self):
        for gate in ops.ADOPTION_UNEXERCISED:
            wrong = deepcopy(self.report)
            wrong["not_run"][gate] = "PASS"
            with self.subTest(gate=gate), self.assertRaisesRegex(ValueError, "scope_or_stages"):
                self.check(wrong)

    def test_rejects_missing_and_mutated_semantic_proofs(self):
        for fn in (
            lambda j: j["stages"].pop("exercise_standalone_baseline"),
            lambda j: j["installed"]["rollback"].update({"org.example.AdoptionA": "e"*64}),
            lambda j: j["measurements"]["media_size_bytes"].update(standalone_kit_payloads=10),
            lambda j: j["measurements"]["operator_commands"].update(catalog_recipient=0),
            lambda j: j["refusals"].pop("revoked_publisher"),
            lambda j: j["registry_replacements"].update(pilot=2),
        ):
            wrong = deepcopy(self.report)
            fn(wrong)
            with self.assertRaises(ValueError):
                self.check(wrong)

    def test_expired_or_incomplete_report_cannot_pass(self):
        stale = deepcopy(self.report)
        when = ops.stamp(ops.now() - dt.timedelta(days=8))
        stale["started_at"] = stale["finished_at"] = when
        with self.assertRaisesRegex(ValueError, "stale_or_future"):
            self.check(stale)
        partial = deepcopy(self.report)
        partial["stages"]["apply_pilot"] = "NOT_RUN"
        with self.assertRaisesRegex(ValueError, "adoption_incomplete"):
            self.check(partial)
