"""Pilot fail-closed/read-only contract. No mocked result qualifies as VM evidence."""
import hashlib
from contextlib import ExitStack
import json
import os
import stat
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import pilot_host as pilot


class PilotHost(unittest.TestCase):
    def setUp(self):
        self.machine = {"id": "cachyos", "version": "rolling", "architecture": "x86_64",
                        "kernel": "6.18.64", "system": "Linux"}
        self.source = {"commit": "c" * 40, "tree": "d" * 40}
        self.subject = {"source": self.source, "profile": "cli",
                        "target": pilot.release.TARGET}
        self.bundle_sha = {"bundle": "1" * 64, "bundle-runtime": "2" * 64}
        self.profile = {"elf": {n: {"sha256": d} for n, d in self.bundle_sha.items()}}
        self.archive = "artifacts/bundle-0.3.0-linux-x86_64.tar.gz"
        self.descriptor = {"subject": self.subject,
                           "files": {self.archive: {"sha256": "3" * 64}}, "classification": "rc"}
        self.fixtures = {"fixtures": {
            pilot.portable.filename(k): "4" * 64 for k in pilot.portable.FIXTURES}}
        self.args = SimpleNamespace(mode="plan", repo=Path("."), role="primary",
                                    secondary_os=None, descriptor_sha256="5" * 64,
                                    fixture_manifest_sha256="6" * 64,
                                    portal_package=None, portal_sha256=None,
                                    host_preflight=None, ack_disposable_vm=False)

    def simulated(self, *, machine=None, fuse=True, helper="/usr/bin/test", portal=True):
        with (patch.object(pilot, "host", return_value=machine or self.machine),
              patch.object(pilot, "local_fuse", return_value=fuse),
              patch.object(pilot.shutil, "which", return_value=helper),
              patch.object(pilot.os, "access", return_value=True),
              patch.object(pilot.os, "geteuid", return_value=1000),
              patch.object(pilot.importlib.util, "find_spec", return_value=object() if portal else None),
              patch.object(pilot, "release_input", return_value=(self.descriptor, self.profile,
                                                                 self.archive)),
              patch.object(pilot, "fixture_input", return_value=self.fixtures),
              patch.object(pilot, "stage_inputs") as stage,
              patch.object(pilot, "collect_runtime") as run):
            proof = pilot.qualify(self.args)
            stage.assert_not_called()
            run.assert_not_called()
            return proof

    def test_supported_plan_reads_and_never_claims_execution(self):
        result = self.simulated()
        self.assertEqual(result["status"], "NOT_RUN")
        self.assertEqual(result["gates"]["release_archive_read"], "PASS")
        self.assertFalse(result["payloads_started"])
        self.assertTrue(all(v == "NOT_RUN" for k, v in result["gates"].items()
                            if k != "release_archive_read"))

    def test_unsupported_os_or_fuse_or_helpers_are_blocked(self):
        for machine, fuse, helper, reason in (
            (self.machine | {"id": "debian"}, True, "/usr/bin/test", "unsupported_host_for_role"),
            (self.machine, False, "/usr/bin/test", "fuse_missing_or_inaccessible"),
            (self.machine, True, None, "required_tools_missing"),
        ):
            with self.subTest(reason=reason):
                result = self.simulated(machine=machine, fuse=fuse, helper=helper)
                self.assertEqual(result["status"], "BLOCKED")
                self.assertIn(reason, result["blockers"])
                self.assertEqual(result["gates"]["kde_wayland"], "NOT_RUN")
                self.assertFalse(result["payloads_started"])

    def test_selected_portal_scope_blocks_plan_and_run_before_any_payload(self):
        with TemporaryDirectory() as tmp:
            package = Path(tmp) / "portal.bundle"
            package.write_bytes(b"ordinary test fixture")
            self.args.portal_package = package
            self.args.portal_sha256 = hashlib.sha256(package.read_bytes()).hexdigest()
            for mode in ("plan", "run"):
                with self.subTest(mode=mode):
                    self.args.mode = mode
                    self.args.ack_disposable_vm = mode == "run"
                    row = self.simulated(portal=False)
                    self.assertEqual(row["status"], "BLOCKED")
                    self.assertIn("portal_tools_missing", row["blockers"])
                    self.assertFalse(row["payloads_started"])
                    self.assertEqual(row["gates"]["release_archive_read"], "PASS")
                    self.assertTrue(all(v == "NOT_RUN" for k, v in row["gates"].items()
                                        if k != "release_archive_read"))

    def test_run_needs_explicit_disposable_vm_confirmation(self):
        self.args.mode = "run"
        result = self.simulated()
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["reason"], "disposable_vm_not_confirmed")

    def make_fixtures(self, path, *, edit=lambda d: None, pin_override=None):
        doc = {"schema": 2, "source": self.source, "builder": self.machine,
               "tools": self.bundle_sha.copy(), "fixtures": {}}
        for kind in pilot.portable.FIXTURES:
            name = pilot.portable.filename(kind)
            raw = kind.encode()
            (path / name).write_bytes(raw)
            doc["fixtures"][name] = hashlib.sha256(raw).hexdigest()
        edit(doc)
        raw = json.dumps(doc).encode()
        (path / "fixture-manifest.json").write_bytes(raw)
        args = SimpleNamespace(fixtures=path, fixture_manifest_sha256=pin_override or
                               hashlib.sha256(raw).hexdigest())
        return args

    def test_fixture_kit_binds_manifest_file_set_source_and_members(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp)
            args = self.make_fixtures(path)
            pilot.fixture_input(args, self.subject, self.profile)
            real = path / pilot.portable.filename("Bundled")
            real.write_bytes(b"changed bytes")
            with self.assertRaisesRegex(pilot.EvidenceError, "pinned_artifact_sha256_mismatch"):
                pilot.fixture_input(args, self.subject, self.profile)
            real.unlink()
            with self.assertRaisesRegex(pilot.EvidenceError, "fixture_evidence_missing_or_invalid"):
                pilot.fixture_input(args, self.subject, self.profile)
            args = self.make_fixtures(path, pin_override="a" * 64)
            with self.assertRaisesRegex(pilot.EvidenceError, "fixture_manifest_sha256_mismatch"):
                pilot.fixture_input(args, self.subject, self.profile)
            args = self.make_fixtures(path, edit=lambda d: d.update(source={"commit": "z" * 40}))
            with self.assertRaisesRegex(pilot.EvidenceError, "fixture_source_mismatch"):
                pilot.fixture_input(args, self.subject, self.profile)
            args = self.make_fixtures(path, edit=lambda d: d["tools"].update(bundle="a" * 64))
            with self.assertRaisesRegex(pilot.EvidenceError, "fixture_cli_runtime_mismatch"):
                pilot.fixture_input(args, self.subject, self.profile)

    def test_release_descriptor_wrong_or_missing_pin_before_archive_or_runner(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp)
            args = SimpleNamespace(git_commit=self.source["commit"], git_tree=self.source["tree"],
                                   profile="cli", release_dir=path, descriptor="release-evidence.json",
                                   descriptor_sha256="1" * 64)
            with patch.object(pilot.release, "verify") as use_archive:
                with self.assertRaisesRegex(pilot.EvidenceError, "release_evidence_missing"):
                    pilot.release_input(args)
                (path / args.descriptor).write_bytes(b"{}")
                with self.assertRaisesRegex(pilot.EvidenceError, "release_descriptor_sha256_mismatch"):
                    pilot.release_input(args)
                use_archive.assert_not_called()

    def test_debian_preflight_filters_host_observation_not_runtime_permission(self):
        machine = self.machine | {"id": "debian", "version": "13"}
        fake = {"schema": 1, "profile": "debian13-amd64-headless", "host": machine,
                "runtime_status": "BLOCKED", "packaging_status": "PASS",
                "checks": {key: {"status": "BLOCKED", "reason": "/private/path"}
                           for key in ("host_profile", "doctor_pack", "fuse",
                                       "runtime_loader_layout", "runtime_doctor")}}
        with TemporaryDirectory() as tmp:
            p = Path(tmp) / "preflight.json"
            p.write_text(json.dumps(fake))
            result = pilot.debian_preflight(p, machine)
            self.assertEqual(result["runtime_status"], "BLOCKED")
            self.assertNotIn("/private", json.dumps(result))
            with self.assertRaisesRegex(pilot.EvidenceError, "host_mismatch"):
                pilot.debian_preflight(p, self.machine)

    def retention_args(self, path):
        for kind in ("release", "fixtures", "results"):
            (path / kind).mkdir(mode=0o700)
        self.args.release_dir = path / "release"
        self.args.fixtures = path / "fixtures"
        self.args.repo = self.args.release_dir
        self.args.mode = "run"
        self.args.ack_disposable_vm = True
        self.args.retain_portability_evidence = path / "results" / "observed.json"
        self.args.portal_package = self.args.fixtures / "portal.bundle"
        self.args.portal_package.write_bytes(b"synthetic pre-pinned fixture; never launched")
        self.args.portal_sha256 = hashlib.sha256(self.args.portal_package.read_bytes()).hexdigest()
        return self.args.retain_portability_evidence

    def sample_report(self):
        versions = dict.fromkeys(pilot.portable.VERSIONS)
        versions.update({"bundle": "bundle 0.3.0", "bwrap": "bwrap 0.11.0",
                         "fusermount3": "fusermount3 version: 3.17.1",
                         "kwin_wayland": "kwin_wayland 6.4.2",
                         "mkfs.erofs": "mkfs.erofs (erofs-utils) 1.8.6", "qt": "6.8.2",
                         "libc": "glibc 2.41"})
        return {"schema": 1, "fixture_schema": 2, "manifest_sha256": self.args.fixture_manifest_sha256,
                "source": self.source.copy(), "runner": self.source.copy(), "mode": "desktop",
                "host": self.machine | {"version": "rolling"}, "versions": versions,
                "tools": self.bundle_sha.copy(), "fixtures": self.fixtures["fixtures"].copy(),
                "checks": {name: dict.fromkeys(pilot.portable.GATES, "PASS")
                           for name in self.fixtures["fixtures"]}, "desktop": "PASS"}

    @staticmethod
    def raw_report(doc):
        return json.dumps(doc, sort_keys=False, indent=3).encode("ascii") + b"  \n\n"

    def retained_run(self, raw, *, rc=0, portal_rc=0, during_portal=None, fuse=True):
        # All gates in this helper are synthetic. Never run a child, payload,
        # compositor, FUSE, or portal; exercise the real report reader/writer.
        calls = []
        metadata = []
        actual_kit_metadata = pilot.release.Kit.metadata
        real_uid = os.geteuid()
        real_private = pilot.private_results_dir

        def private_as_real_owner(path):
            with patch.object(pilot.os, "geteuid", return_value=real_uid):
                return real_private(path)

        def read_once(kit, name, *args):
            metadata.append(name)
            return actual_kit_metadata(kit, name, *args)

        def gated(argv, **_kw):
            calls.append(Path(argv[1]).name)
            if calls[-1] == "portability.sh":
                report = argv[-1]
                self.assertEqual(argv[-2], "--evidence")
                if raw == "symlink":
                    report.symlink_to(self.args.portal_package)
                elif raw is not None:
                    report.write_bytes(raw)
                return rc
            self.assertEqual(calls[-1], "pilot-portal.sh")
            if during_portal is not None:
                during_portal(Path(argv[-1]).parent / "portability.json")
            return portal_rc

        machine = self.machine | {"version": "unknown"}
        with ExitStack() as stack:
            for obj, key, val in (
                (pilot, "host", machine), (pilot, "local_fuse", fuse),
                (pilot.shutil, "which", "/usr/bin/test"), (pilot.os, "access", True),
                (pilot.os, "geteuid", real_uid or 1000),
                (pilot.importlib.util, "find_spec", object()),
                (pilot, "release_input", (self.descriptor, self.profile, self.archive)),
                (pilot, "fixture_input", self.fixtures | {"tools": self.bundle_sha}),
                (pilot.portable, "revisions", self.source),
                (pilot.subprocess, "check_output", b""),
            ):
                stack.enter_context(patch.object(obj, key, return_value=val))
            stack.enter_context(patch.object(pilot, "private_results_dir", side_effect=private_as_real_owner))
            stack.enter_context(patch.object(pilot.release.Kit, "metadata", read_once))
            stack.enter_context(patch.object(pilot, "call", side_effect=gated))
            stack.enter_context(patch.object(pilot, "stage_inputs", return_value=(Path("cli"), Path("fixture-dir"))))
            row = pilot.qualify(self.args)
        self.assertNotIn(str(self.args.release_dir.parent), json.dumps(row))
        return row, calls, metadata

    def test_synthetic_full_pass_retains_same_buffer_exactly_once(self):
        with TemporaryDirectory() as tmp:
            out = self.retention_args(Path(tmp))
            raw = self.raw_report(self.sample_report())
            initial, calls, reads = self.retained_run(raw)
            self.assertEqual((initial["status"], calls, reads),
                             ("PASS", ["portability.sh", "pilot-portal.sh"], ["portability.json"]))
            # Removing the temporary producer report at the Portal gate makes
            # any second file read impossible. The stored bytes must match.
            out.unlink()
            actual, calls, reads = self.retained_run(raw, during_portal=lambda path: path.unlink())
            self.assertEqual(actual, initial)
            self.assertEqual(calls, ["portability.sh", "pilot-portal.sh"])
            self.assertEqual(reads, ["portability.json"])
            self.assertEqual(out.read_bytes(), raw)
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
            self.assertEqual(list(out.parent.iterdir()), [out])
            self.args.retain_portability_evidence = None
            original, calls, reads = self.retained_run(raw)
            self.assertEqual(original, actual)
            self.assertEqual(calls, ["portability.sh", "pilot-portal.sh"])
            self.assertEqual(reads, [])

    def test_synthetic_unbound_or_sensitive_raw_report_is_not_copied(self):
        with TemporaryDirectory() as tmp:
            out = self.retention_args(Path(tmp))
            for label, edit in (
                ("extra", lambda d: d.update(private="/home/name/secret")),
                ("version", lambda d: d["versions"].update(qt="secret 6.8.2")),
                ("private version suffix", lambda d: d["versions"].update(qt="6.8.2-user-directory")),
                ("private version path", lambda d: d["versions"].update(kwin_wayland="kwin_wayland /home/person")),
                ("version key", lambda d: d["versions"].update(extra=None)),
                ("host path", lambda d: d["host"].update(version="private-person")),
                ("kernel", lambda d: d["host"].update(kernel="6.0.0")),
                ("arch", lambda d: d["host"].update(architecture="aarch64")),
                ("distro", lambda d: d["host"].update(id="debian")),
                ("fixture schema", lambda d: d.update(fixture_schema=2.0)),
                ("pin", lambda d: d.update(manifest_sha256="b" * 64)),
                ("runner", lambda d: d["runner"].update(commit="0" * 40)),
                ("tool", lambda d: d["tools"].update(bundle="0" * 64)),
                ("fixture", lambda d: d["fixtures"].update({next(iter(d["fixtures"])): "c" * 64})),
                ("unexpected stage data", lambda d: next(iter(d["checks"].values())).update(stdout="private")),
                ("bad gate", lambda d: next(iter(d["checks"].values())).update(execute="UNKNOWN")),
                ("inspect failed", lambda d: next(iter(d["checks"].values())).update(inspect="FAIL")),
            ):
                with self.subTest(label=label):
                    doc = self.sample_report()
                    edit(doc)
                    row, calls, reads = self.retained_run(self.raw_report(doc))
                    self.assertEqual((row["status"], row["reason"]), ("FAIL", "portability_evidence_invalid"))
                    self.assertEqual(calls, ["portability.sh"])
                    self.assertEqual(reads, ["portability.json"])
                    self.assertEqual(list(out.parent.iterdir()), [])
                    self.assertNotIn("private", json.dumps(row))
            raw = self.raw_report(self.sample_report())
            for invalid in (None, "symlink", b"{", b"[" * 1400, b" " * (pilot.META + 1),
                            raw.replace(b'"schema": 1', b'"schema": 1,"schema":1'),
                            raw.replace(b'"verify": "PASS"', b'"verify": "PASS","verify": "PASS"'),
                            raw.decode("ascii").encode("utf-16")):
                with self.subTest(raw_type=type(invalid)):
                    row, calls, reads = self.retained_run(invalid)
                    self.assertEqual((row["status"], row["reason"]), ("FAIL", "portability_evidence_invalid"))
                    self.assertEqual(calls, ["portability.sh"])
                    self.assertEqual(reads, ["portability.json"])
                    self.assertEqual(list(out.parent.iterdir()), [])

    def test_no_proof_for_blockers_partial_gates_or_missing_portal(self):
        with TemporaryDirectory() as tmp:
            out = self.retention_args(Path(tmp))
            raw = self.raw_report(self.sample_report())
            for opts, reason, count in (
                ({"fuse":False}, "fuse_missing_or_inaccessible", 0),
                ({"rc":1}, "runtime_or_desktop_gate_failed", 1),
                ({"portal_rc":1}, "documents_portal_gate_failed", 2),
            ):
                row, calls, _ = self.retained_run(raw, **opts)
                self.assertEqual(row["reason"], reason)
                self.assertEqual(len(calls), count)
                self.assertFalse(out.exists())
            self.args.ack_disposable_vm = False
            row, calls, _ = self.retained_run(raw)
            self.assertEqual((row["status"], row["reason"]), ("BLOCKED", "disposable_vm_not_confirmed"))
            self.assertEqual(calls, [])
            self.args.ack_disposable_vm = True
            self.args.portal_package = self.args.portal_sha256 = None
            row, calls, _ = self.retained_run(raw)
            self.assertEqual((row["status"], row["reason"]), ("NOT_RUN", "portal_fixture_not_supplied"))
            self.assertEqual(calls, ["portability.sh"])
            self.assertEqual(list(out.parent.iterdir()), [])

    def test_retention_refuses_collisions_racing_output_and_unapproved_parent(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = self.retention_args(root)
            raw = self.raw_report(self.sample_report())
            out.write_bytes(b"keep this exact result")
            row, calls, _ = self.retained_run(raw)
            self.assertEqual(row["reason"], "portability_evidence_output_exists")
            self.assertEqual(calls, [])
            self.assertEqual(out.read_bytes(), b"keep this exact result")
            out.unlink()
            out.symlink_to(root / "missing")
            row, calls, _ = self.retained_run(raw)
            self.assertEqual(row["reason"], "portability_evidence_output_exists")
            self.assertEqual(calls, [])
            self.assertTrue(out.is_symlink())
            out.unlink()

            def race(_):
                out.write_bytes(b"keep this racing result")

            row, calls, _ = self.retained_run(raw, during_portal=race)
            self.assertEqual(row["reason"], "portability_evidence_output_exists")
            self.assertEqual(calls, ["portability.sh", "pilot-portal.sh"])
            self.assertEqual(out.read_bytes(), b"keep this racing result")
            out.unlink()
            alias = root / "alias"
            alias.symlink_to(out.parent, target_is_directory=True)
            for unsafe in (Path("relative.json"), self.args.fixtures / "bad.json",
                           self.args.release_dir / "bad.json", pilot.REPO / "bad.json",
                           alias / out.name, root / "alias" / ".." / "new.json"):
                with self.subTest(path=unsafe):
                    self.args.retain_portability_evidence = unsafe
                    row, calls, _ = self.retained_run(raw)
                    self.assertEqual(row["reason"], "portability_evidence_output_invalid")
                    self.assertEqual(calls, [])
            self.args.retain_portability_evidence = out
            with patch.dict(os.environ, {"XDG_STATE_HOME": str(out.parent)}):
                row, calls, _ = self.retained_run(raw)
                self.assertEqual(row["reason"], "portability_evidence_output_invalid")
                self.assertEqual(calls, [])
            out.parent.chmod(0o755)
            row, calls, _ = self.retained_run(raw)
            self.assertEqual(row["reason"], "portability_evidence_output_invalid")
            self.assertEqual(calls, [])
            self.assertEqual(list(out.parent.iterdir()), [])

    def test_retention_refuses_separately_chosen_input_parents(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = self.retention_args(root)
            raw = self.raw_report(self.sample_report())
            portal = root / "external-portal"
            portal.mkdir(mode=0o700)
            pinned = portal / "pinned.bundle"
            pinned.write_bytes(self.args.portal_package.read_bytes())
            self.args.portal_package = pinned
            preflight = root / "external-preflight"
            preflight.mkdir(mode=0o700)
            probe = preflight / "approved-host.json"
            probe.write_bytes(b"proof")
            self.args.host_preflight = probe
            for directory in (portal, preflight):
                for parent in (directory, directory / "nested"):
                    parent.mkdir(mode=0o700, exist_ok=True)
                    with self.subTest(parent=parent.name):
                        destination = parent / "report.json"
                        self.args.retain_portability_evidence = destination
                        with patch.object(pilot, "debian_preflight", return_value={}):
                            row, calls, reads = self.retained_run(raw)
                        self.assertEqual((row["status"], row["reason"]),
                                         ("FAIL", "portability_evidence_output_invalid"))
                        self.assertEqual((calls, reads), ([], []))
                        self.assertFalse(destination.exists())
            self.args.retain_portability_evidence = out
            with patch.object(pilot, "debian_preflight", return_value={}):
                row, _, _ = self.retained_run(raw)
            self.assertEqual(row["status"], "PASS")
            self.assertEqual(out.read_bytes(), raw)

    def test_parent_substitution_or_publication_failure_leaves_no_result(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = self.retention_args(root)
            moved = root / "old-results"
            raw = self.raw_report(self.sample_report())

            def swap(_):
                out.parent.rename(moved)
                out.parent.mkdir(mode=0o700)

            row, calls, _ = self.retained_run(raw, during_portal=swap)
            self.assertEqual(row["reason"], "portability_evidence_output_invalid")
            self.assertEqual(calls, ["portability.sh", "pilot-portal.sh"])
            self.assertEqual(list(out.parent.iterdir()), [])
            self.assertEqual(list(moved.iterdir()), [])
            real_link = os.link

            def racing_link(*args, **kwargs):
                out.write_bytes(b"created at publication")
                return real_link(*args, **kwargs)

            with patch.object(pilot.os, "link", side_effect=racing_link):
                row, calls, _ = self.retained_run(raw)
            self.assertEqual(row["reason"], "portability_evidence_output_exists")
            self.assertEqual(calls, ["portability.sh", "pilot-portal.sh"])
            self.assertEqual(out.read_bytes(), b"created at publication")
            self.assertEqual(list(out.parent.iterdir()), [out])
            out.unlink()
            # Fail after the no-clobber link, during fsync of the results dir.
            real_fsync = os.fsync

            def fsync(fd):
                if stat.S_ISDIR(os.fstat(fd).st_mode):
                    raise OSError("private filesystem details")
                real_fsync(fd)

            with patch.object(pilot.os, "fsync", side_effect=fsync):
                row, calls, _ = self.retained_run(raw)
            self.assertEqual(row["reason"], "portability_evidence_publish_failed")
            self.assertEqual(calls, ["portability.sh", "pilot-portal.sh"])
            self.assertEqual(list(out.parent.iterdir()), [])

    def test_plan_does_not_accept_retain_flag(self):
        result = subprocess.run(["bash", pilot.REPO / "ci/pilot-host.sh", "plan",
                                 "--release-dir", "/none", "--descriptor-sha256", "none",
                                 "--git-commit", "none", "--git-tree", "none", "--fixtures", "/none",
                                 "--fixture-manifest-sha256", "none",
                                 "--retain-portability-evidence", "/none/report.json"],
                                capture_output=True, check=False)
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"--retain-portability-evidence requires run", result.stderr)
        self.assertNotIn(b"/none/report.json", result.stderr)
        self.assertEqual(result.stdout, b"")
        duplicate = subprocess.run(["bash", pilot.REPO / "ci/pilot-host.sh", "run",
                                    "--release-dir", "/none", "--descriptor-sha256", "none",
                                    "--git-commit", "none", "--git-tree", "none", "--fixtures", "/none",
                                    "--fixture-manifest-sha256", "none",
                                    "--retain-portability-evidence", "/none/first.json",
                                    "--retain-portability-evidence", "/none/second.json"],
                                   capture_output=True, check=False)
        self.assertEqual(duplicate.returncode, 2)
        self.assertIn(b"--retain-portability-evidence may only be supplied once", duplicate.stderr)
        self.assertNotIn(b"/none/", duplicate.stderr)
        self.assertEqual(duplicate.stdout, b"")

    def test_report_versions_not_private_paths(self):
        versions = pilot.filter_versions({"bundle": "bundle 0.3.0", "kwin_wayland": "tool at /home/p/private",
                                          "user_path": "/home/p/private"})
        self.assertEqual(versions["bundle"], "bundle 0.3.0")
        self.assertIsNone(versions["kwin_wayland"])
        self.assertNotIn("user_path", versions)
