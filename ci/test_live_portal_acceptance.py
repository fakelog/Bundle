"""Qualification runner plumbing only: no test below exercises real portal or QSaveFile."""
from contextlib import ExitStack
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import live_portal_acceptance as live
import test_release_evidence as evidence


class LivePortalAcceptance(unittest.TestCase):
    def fixture(self):
        kit = evidence.Fixture()
        kit.setUp()
        self.addCleanup(kit.doCleanups)
        return kit, kit.make()

    def cli(self, kit, pin, *args):
        cmd = [sys.executable, "-B", live.__file__, *args, "--release-dir", kit.root,
               "--descriptor-sha256", pin, "--git-commit", evidence.COMMIT,
               "--git-tree", evidence.TREE, "--profile", "cli", "--os", "cachyos"]
        run = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
                             stdin=subprocess.DEVNULL)
        record = json.loads(run.stdout)
        self.assertNotIn(str(kit.root), run.stdout.decode())
        return run.returncode, record

    def test_actual_cli_valid_data_but_no_native_execution(self):
        kit, pin = self.fixture()
        for mode in ["plan", "run"]:
            rc, row = self.cli(kit, pin, mode, "--gate", "live_selective_revoke")
            self.assertEqual(rc, 2)
            self.assertEqual(row["status"], "BLOCKED")
            self.assertIn("runner_requires_exact_clean_git_tree", row["blockers"])
            if mode == "run":
                self.assertIn("disposable_vm_not_confirmed", row["blockers"])
                self.assertIn("operator_terminal_required", row["blockers"])
            self.assertEqual(row["descriptor_sha256"], pin)
            self.assertEqual(row["selected"], ["live_selective_revoke"])
            self.assertEqual(set(row["release_tools"]), {"bundle", "bundle-runtime"})
            self.assertEqual(row["attempted"], [])
            self.assertEqual(set(row["gates"].values()), {"NOT_RUN"})
            self.assertFalse(row["all_listed_gates_passed"])

    def test_changed_archive_rejected_before_any_run(self):
        kit, pin = self.fixture()
        kit.archive.write_bytes(kit.archive.read_bytes() + b"changed")
        rc, row = self.cli(kit, pin, "run", "--ack-disposable-vm")
        self.assertEqual(rc, 1)
        self.assertEqual(row["status"], "FAIL")
        self.assertFalse(row["attempted"])

    def test_wrong_pin_rejected_and_repeated_selection_not_duplicated(self):
        kit, pin = self.fixture()
        rc, row = self.cli(kit, "a" * 64, "plan")
        self.assertEqual((rc, row["reason"]), (1, "release_descriptor_sha256_mismatch"))
        rc, row = self.cli(kit, pin, "run", "--gate", "live_atomic_save", "--gate", "live_atomic_save")
        self.assertEqual((rc, row["reason"]), (1, "duplicate_gate"))
        self.assertFalse(row["attempted"])

    def test_real_staged_elf_bytes_without_execution(self):
        kit, pin = self.fixture()
        a = SimpleNamespace(release_dir=kit.root, descriptor="release-evidence.json",
                            git_commit=evidence.COMMIT, git_tree=evidence.TREE,
                            profile="cli", descriptor_sha256=pin)
        desc, prof, archive = live.pilot.release_input(a)
        with tempfile.TemporaryDirectory() as tmp:
            cli = live.pilot.stage_release_tools(a, Path(tmp), desc, prof, archive)
            self.assertEqual(cli.read_bytes(), evidence.ELF_DATA)
            self.assertEqual(cli.with_name("bundle-runtime").read_bytes(), evidence.ELF_DATA)
            self.assertEqual(set(p.name for p in cli.parent.iterdir()), {"bundle", "bundle-runtime"})

    def test_staged_fixture_comes_from_pinned_tree_not_working_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            subprocess.run(["git", "init", "-q", repo], check=True)
            tests = repo / "tests"
            tests.mkdir()
            script = tests / "live-test-vm.sh"
            script.write_bytes(b"# tracked synthetic fixture, never executed\n")
            subprocess.run(["git", "-C", repo, "add", "tests"], check=True)
            subprocess.run(["git", "-C", repo, "-c", "user.name=T", "-c", "user.email=t@example.invalid",
                            "commit", "-qm", "fixture"], check=True)
            commit = subprocess.check_output(["git", "-C", repo, "rev-parse", "HEAD"], text=True).strip()
            original = script.read_bytes()
            subprocess.run(["git", "-C", repo, "update-index", "--assume-unchanged", "--",
                            "tests/live-test-vm.sh"], check=True)
            script.write_bytes(b"changed synthetic bytes")
            (tests / "live-untracked-vm.sh").write_bytes(b"untracked")
            runner = live.stage_fixtures(repo, commit, Path(tmp))
            self.assertEqual((runner / "tests" / script.name).read_bytes(), original)
            self.assertFalse((runner / "tests/live-untracked-vm.sh").exists())

    def simulated(self, selected, return_codes, *, after_first_dirty=False, missing=()):
        """Controlled control-flow only. Dummy scripts are never executed."""
        row = {"subject": {"source": {}}, "attempted": [], "gates": dict.fromkeys(live.GATES, "NOT_RUN"),
               "all_listed_gates_passed": False}
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            repo = Path(tmp)
            (repo / "tests").mkdir()
            for gate, (name, _) in live.GATES.items():
                if gate not in missing:
                    (repo / "tests" / name).touch()
            stack.enter_context(patch.object(live, "REPO", repo))
            clean = stack.enter_context(patch.object(live, "clean_source", return_value=True))
            if after_first_dirty:
                clean.side_effect = [True, False]
            calls = stack.enter_context(patch.object(live, "invoke_gate", side_effect=return_codes))
            live.execute_gates(row, selected, repo / "not-executed", repo)
            for (args, _), name in zip(calls.call_args_list, row["attempted"], strict=True):
                self.assertEqual(args[0].name, live.GATES[name][0])
                self.assertEqual(args[2], live.GATES[name][1])
        return row

    def test_partial_pass_never_covers_a_different_method_or_all_gates(self):
        row = self.simulated(["live_files_gtk3", "live_atomic_save"], [0, 0])
        self.assertEqual(row["status"], "PASS")
        self.assertFalse(row["all_listed_gates_passed"])
        self.assertEqual(row["gates"]["live_selective_revoke"], "NOT_RUN")
        self.assertEqual(row["gates"]["live_crash_recovery"], "NOT_RUN")
        self.assertEqual(row["gates"]["live_atomic_save"], "PASS")

    def test_refusal_or_exit_failure_does_not_erase_an_earlier_result(self):
        for rc, expected, gate_state in [(77, "BLOCKED", "NOT_RUN"), (1, "FAIL", "FAIL")]:
            with self.subTest(rc=rc):
                gates = ["live_files_gtk3", "live_selective_revoke", "live_atomic_save"]
                row = self.simulated(gates, [0, rc])
                self.assertEqual(row["attempted"], gates[:2])
                self.assertEqual(row["status"], expected)
                self.assertEqual([row["gates"][g] for g in gates], ["PASS", gate_state, "NOT_RUN"])

    def test_missing_or_dirty_runner_cannot_pass(self):
        row = self.simulated(["live_batch_save"], [], missing=("live_batch_save",))
        self.assertEqual((row["status"], row["attempted"]), ("BLOCKED", []))
        row = self.simulated(["live_batch_save"], [0], after_first_dirty=True)
        self.assertEqual((row["status"], row["gates"]["live_batch_save"]), ("FAIL", "FAIL"))

    def test_guest_ack_and_tty_gate_even_with_eligible_pins(self):
        kit, pin = self.fixture()
        args = SimpleNamespace(mode="run", os="cachyos", gate=None, ack_disposable_vm=False,
                               git_commit=evidence.COMMIT, git_tree=evidence.TREE,
                               profile="cli", release_dir=kit.root, descriptor="release-evidence.json",
                               descriptor_sha256=pin)
        with (patch.object(live, "guest_blockers", side_effect=lambda *_: []),
              patch.object(live, "clean_source", return_value=True),
              patch.object(live, "real_terminal", return_value=False),
              patch.object(live.pilot, "stage_release_tools") as stage):
            row = live.qualify(args)
            self.assertEqual(row["blockers"], ["disposable_vm_not_confirmed", "operator_terminal_required"])
            stage.assert_not_called()
            args.ack_disposable_vm = True
            self.assertEqual(live.qualify(args)["blockers"], ["operator_terminal_required"])
            args.mode = "plan"
            self.assertEqual(live.qualify(args)["status"], "NOT_RUN")
            stage.assert_not_called()


if __name__ == "__main__":
    unittest.main()
