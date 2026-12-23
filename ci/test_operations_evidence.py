import copy
import datetime as dt
from pathlib import Path
import tempfile
import unittest

import operations_evidence as op


class Monitor(unittest.TestCase):
    at = dt.datetime(2026, 4, 2, 10, 0, tzinfo=dt.timezone.utc)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "report"
        self.expected = {
            "profile": op.PROFILE,
            "host": {"architecture": "x86_64", "system": "Linux",
                     "os_id": "debian", "os_version": "13", "kernel": "6.18.64"},
            "tools": {tool: {"version": "1.0", "sha256": "f"*64} for tool in op.TOOLS},
            "releases": {
                name: {"source": {"commit": pattern*40, "tree": "a"*40},
                       "cli_version": "bundle 0.3.0",
                       "artifacts": {"bundle": pattern*64, "bundle-runtime": "d"*64}}
                for name, pattern in zip(op.ROLES, ["b", "c"], strict=True)
            },
        }

    def sample(self):
        return {
            "schema": 1, "identity": copy.deepcopy(self.expected),
            "started_at": op.stamp(self.at - dt.timedelta(minutes=1)),
            "finished_at": op.stamp(self.at),
            "stages": dict.fromkeys(op.STAGES, "PASS"),
            "not_run": dict.fromkeys(op.UNEXERCISED, "NOT_RUN"),
            "fixtures_sha256": {role: dict.fromkeys(op.APPS, "e"*64) for role in op.ROLES},
            "legacy": {"after_apply": "verified_read", "after_rollback": "safe_refusal_unsupported_registry"},
            "measurements": {"stage_ms": dict.fromkeys(op.STAGES, 250), "backup_regular_file_bytes": 243},
            "failure": None,
        }

    def check(self, record=None, *, expected=None, at=None):
        if record is not None:
            op.write_json(self.path, record)
        return op.classify(expected or self.expected, self.path, 24, at or self.at)

    def test_pass_and_no_report(self):
        self.assertEqual(self.check()[0], "missing")
        self.assertFalse(self.path.exists())
        self.assertEqual(self.check(self.sample())[0], "pass")
        self.assertEqual(self.path.stat().st_mode & 0o077, 0)

    def test_wrong_binary_or_host_is_mismatch(self):
        record = self.sample()
        record["identity"]["releases"]["candidate"]["artifacts"]["bundle"] = "e"*64
        self.assertEqual(self.check(record)[0], "mismatch")

    def test_wrong_kernel_is_mismatch(self):
        record = self.sample()
        record["identity"]["host"]["kernel"] = "6.18.65"
        self.assertEqual(self.check(record)[0], "mismatch")

    def test_stale_and_future(self):
        self.assertEqual(self.check(self.sample(), at=self.at+dt.timedelta(hours=25))[0], "stale")
        self.assertEqual(self.check(at=self.at-dt.timedelta(minutes=6))[0], "failed")

    def test_not_run_required_is_not_pass(self):
        record = self.sample()
        record["stages"][op.STAGES[-1]] = "NOT_RUN"
        self.assertEqual(self.check(record), ("failed", "required_stage_not_passed"))

    def test_failed_stage(self):
        record = self.sample()
        record["stages"][op.STAGES[0]] = "FAIL"
        record["failure"] = {"stage": op.STAGES[0], "code": "local_command_failed"}
        self.assertEqual(self.check(record)[0], "failed")

    def test_missing_secondary_fields_are_not_pass(self):
        record = self.sample()
        del record["fixtures_sha256"]["previous"]
        self.assertEqual(self.check(record), ("failed", "required_record_missing"))

    def test_no_clobber_and_forbidden_symlink(self):
        op.write_json(self.path, self.sample())
        value = self.path.read_bytes()
        with self.assertRaises(FileExistsError):
            op.write_json(self.path, {})
        self.assertEqual(self.path.read_bytes(), value)
        actual = self.path.with_name("actual")
        self.path.rename(actual)
        self.path.symlink_to(actual)
        self.assertEqual(self.check()[0], "failed")

    def test_reject_duplicate_keys_and_invalid_stage_assertion(self):
        self.path.write_text('{"schema":1,"schema":1}', encoding="utf-8")
        self.assertEqual(self.check(), ("failed", "unreadable_or_malformed_report"))
        self.path.unlink()
        record = self.sample()
        record["not_run"]["physical_hardware"] = "PASS"
        self.assertEqual(self.check(record), ("failed", "malformed_report"))

    def test_same_binary_not_an_upgrade(self):
        value = copy.deepcopy(self.expected)
        value["releases"]["previous"]["artifacts"]["bundle"] = value["releases"]["candidate"]["artifacts"]["bundle"]
        with self.assertRaisesRegex(ValueError, "expected_distinct"):
            op.valid_identity(value)


if __name__ == "__main__":
    unittest.main()
