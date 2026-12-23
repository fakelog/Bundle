"""Scope and atomic materialization tests; fake reports never count as release proof."""
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import release_evidence as evidence
import release_gate as gate


class ReleaseAdmission(unittest.TestCase):
    def setUp(self):
        self.source = {"commit": "a"*40, "tree": "b"*40}
        self.selected = {"source": self.source, "target": evidence.TARGET, "profile": "desktop"}
        self.elf = dict.fromkeys(("bundle", "bundle-runtime"), "a"*64)
        self.fixtures = {gate.portable.filename(n): "b"*64 for n in gate.portable.FIXTURES}
        self.fx = {"source": self.source, "tools": self.elf, "fixtures": self.fixtures}
        self.fpin = "d"*64
        self.approved_host = {"id": "cachyos", "version": "rolling", "system": "Linux",
                              "architecture": "x86_64", "kernel": "6.18.64"}

    def test_not_run_or_offscreen_is_not_physical_desktop_proof(self):
        row = {"host": self.approved_host | {"version": "unknown"}}
        baseline = {
            "schema": 1, "fixture_schema": 2, "mode": "desktop",
            "source": self.source, "runner": self.source,
            "manifest_sha256": self.fpin, "tools": self.elf, "fixtures": self.fixtures,
            "checks": {f: dict.fromkeys(gate.portable.GATES, "PASS") for f in self.fixtures},
            "desktop": "PASS", "versions": {"libc": "glibc 2.41"}, "host": self.approved_host,
        }
        gate.portability_check(baseline, self.fx, self.fpin, "desktop",
                               abi="glibc 2.41", row=row, approved_host_version="rolling")
        item = next(iter(self.fixtures))
        for key in ("mount", "execute"):
            changed = baseline | {"checks": dict(baseline["checks"])}
            changed["checks"][item] = baseline["checks"][item] | {key: "NOT_RUN"}
            with self.subTest(key=key), self.assertRaisesRegex(gate.Rejected, "stage_not_passed"):
                gate.portability_check(changed, self.fx, self.fpin, "desktop",
                                       abi="glibc 2.41", row=row, approved_host_version="rolling")
        for mutant, message in (({"desktop": "NOT_RUN"}, "wayland_desktop_not_passed"),
                                ({"mode": "headless"}, "wrong_identity"),
                                ({"versions": {"libc": "glibc 2.40"}}, "abi_mismatch"),
                                ({"runner": {"commit":"z"*40, "tree":"b"*40}}, "wrong_identity"),
                                ({"fixtures": {}}, "wrong_identity")):
            with self.subTest(message=message), self.assertRaisesRegex(gate.Rejected, message):
                gate.portability_check(baseline | mutant, self.fx, self.fpin, "desktop",
                                       abi="glibc 2.41", row=row, approved_host_version="rolling")

    def test_nonobject_portability_proof_has_structured_failure(self):
        for raw in (b"[]", b"null", b"true"):
            with self.subTest(raw=raw), self.assertRaisesRegex(gate.Rejected, "wrong_identity") as caught:
                gate.portability_check(evidence.strict_json(raw), self.fx, self.fpin, "headless")
            self.assertEqual(caught.exception.status, "FAIL")

    def test_debian_control_is_exact_including_headless_dependencies(self):
        version = "0.3.0+gitf1babd02e77d-1"
        required = b"Depends: openssl, erofs-utils"
        control = (gate.DEBIAN / "control.in").read_bytes().replace(b"@VERSION@", version.encode())
        self.assertIn(required, control)
        gate.verify_deb_control(control, version)
        for replacement in (b"", b"Depends: openssl", required + b"\nDepends: erofs-utils"):
            with self.subTest(replacement=replacement), self.assertRaisesRegex(
                    gate.Rejected, "debian_control_scope_mismatch"):
                gate.verify_deb_control(control.replace(required, replacement), version)

    def test_not_run_descriptor_or_missing_proof_cannot_create_production(self):
        with TemporaryDirectory() as d:
            root = Path(d)
            with ExitStack() as st:
                st.enter_context(patch.object(gate.os, "geteuid", return_value=1000))
                st.enter_context(patch.object(gate, "decide_request", return_value=({}, {}, self.selected)))
                st.enter_context(patch.object(gate, "verify_release",
                    side_effect=gate.Rejected("independent-distro_not_pass", "BLOCKED")))
                materialize = st.enter_context(patch.object(gate, "materialize"))
                with self.assertRaisesRegex(gate.Rejected, "independent-distro_not_pass"):
                    gate.evaluate(SimpleNamespace(operation="admit", scope="desktop-production",
                        output_root=root, proof_root=root, release_root=root))
                materialize.assert_not_called()
                self.assertFalse(list(root.iterdir()))

    def test_anchored_wrong_digest_missing_and_symlink_rejected(self):
        with TemporaryDirectory() as d:
            root = Path(d)
            p = root / "proof.json"
            p.write_bytes(b"{}")
            pin = hashlib.sha256(p.read_bytes()).hexdigest()
            with evidence.Kit(root) as k:
                self.assertEqual(gate.approved_json(k, {"path": "proof.json", "sha256": pin})[0], {})
                with self.assertRaisesRegex(gate.Rejected, "hash_mismatch"):
                    gate.approved_json(k, {"path": "proof.json", "sha256": "0"*64})
                with self.assertRaisesRegex(gate.Rejected, "missing_or_unreadable"):
                    gate.approved_json(k, {"path": "unavailable.json", "sha256": pin})
                (root / "forbidden.json").symlink_to(p)
                with self.assertRaisesRegex(gate.Rejected, "missing_or_unreadable"):
                    gate.approved_json(k, {"path": "forbidden.json", "sha256": pin})

    def test_failure_before_rename_preserves_existing_label(self):
        with TemporaryDirectory() as d:
            root = Path(d)
            label = root / "headless-pilot"
            label.mkdir()
            (label / "admission.json").write_text("prior verified release")
            stage = root / "private-stage"
            stage.mkdir()
            (stage / "admission.json").write_text("new")
            with self.assertRaises(OSError):
                gate.no_replace(stage, label)
            self.assertEqual((label/"admission.json").read_text(), "prior verified release")
            self.assertEqual((stage/"admission.json").read_text(), "new")

    def test_copy_hashing_does_not_trust_same_name_or_size(self):
        with TemporaryDirectory() as d:
            root = Path(d)
            (root / "input.tar.gz").write_bytes(b"new")
            prior = {"sha256": hashlib.sha256(b"old").hexdigest(), "size_bytes": 3}
            with evidence.Kit(root) as k, self.assertRaisesRegex(gate.Rejected, "changed_during_copy"):
                gate.copy_exact(k, "input.tar.gz", root / "staged-copy", prior)

    def test_descriptor_refusing_to_claim_production_has_no_upgrade_switch(self):
        args = SimpleNamespace(scope="desktop-production")
        good = dict.fromkeys(evidence.required_gates("desktop"), "PASS")
        with patch.object(gate, "verify_descriptor",
                          return_value=({"gate_states":good, "classification":"rc"}, {}, {}, {})):
            with self.assertRaisesRegex(gate.Rejected, "production_classification_missing"):
                gate.verify_release(args, None, {"release_descriptor":{}}, self.selected)
        with patch.object(gate, "verify_descriptor",
                          return_value=({"gate_states":good | {"target-vm":"NOT_RUN"},
                                         "classification":"production"}, {}, {}, {})):
            with self.assertRaisesRegex(gate.Rejected, "target-vm_not_pass"):
                gate.verify_release(args, None, {"release_descriptor":{}}, self.selected)

    def test_matrix_proof_must_be_observation_named_under_existing_gate(self):
        with TemporaryDirectory() as d:
            root = Path(d)
            node = root / "gate.json"
            actual = b"one observation"
            rec = {"sha256": hashlib.sha256(actual).hexdigest(), "size_bytes": len(actual)}
            node.write_text(json.dumps({"observations": [{"path":"one.json", **rec}]}))
            qual = {"gates":{"target-vm":{"proofs":["gate.json"]}}}
            with evidence.Kit(root) as k:
                desc = {"files": {"gate.json":k.record("gate.json")}}
                gate.bind_gate_observations(k, qual, desc, "target-vm", (rec,))
                with self.assertRaisesRegex(gate.Rejected, "matrix_proofs"):
                    gate.bind_gate_observations(k, qual, desc, "target-vm",
                                                (rec | {"sha256": "0"*64},))
