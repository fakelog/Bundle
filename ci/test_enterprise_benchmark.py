"""Synthetic tests for benchmark semantics, never real comparison evidence."""
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

import enterprise_benchmark as bench


class EnterpriseBenchmark(unittest.TestCase):
    def row(self, index, engine="bundle", status="PASS", reset=True):
        return {
            "protocol": bench.PROTOCOL, "scenario": "portable", "engine": engine,
            "status": status, "sample_id": f"trial-{index}", "temperature": "cold",
            "host_baseline_sha256": "1" * 64, "workload_sha256": "2" * 64,
            "host": {"os": "test", "architecture": "x86_64"},
            "versions": {"engine": "synthetic"},
            "artifacts": {"portable": {"sha256": "3" * 64, "bytes": 10}},
            "prerequisites": {"operator_reset_declared": reset},
            "measurements": {"launch": {"dur_ms": index, "first_useful_ms": [index / 2]}},
        }

    def test_at_least_30_successful_independent_results(self):
        few = [self.row(i) for i in range(1, 30)]
        g = bench.summarize(few + [self.row(70, status="FAIL"), self.row(80, reset=False)])["groups"][0]
        self.assertEqual(g["statistics_status"], "NOT_RUN")
        self.assertEqual(g["independent_successes"], 29)
        self.assertEqual(g["statuses"]["FAIL"], 1)
        g = bench.summarize(few + [self.row(30)])["groups"][0]
        self.assertEqual(g["statistics"]["launch"]["duration_ms"], {"p50": 15.5, "p95": 29})
        self.assertEqual(g["statistics"]["launch"]["all_app_markers_ms"], {"p50": 7.75, "p95": 14.5})

    def test_separates_versions_media_method_and_temperature(self):
        views = [self.row(1), self.row(1) | {"temperature": "warm"},
                 self.row(1) | {"versions": {"engine": "test v2"}},
                 self.row(1) | {"artifacts": {"portable": {"sha256": "a" * 64, "bytes": 20}}},
                 self.row(1, engine="flatpak", status="N/A"),
                 self.row(2, engine="flatpak", status="NOT_RUN")]
        results = bench.summarize(views)["groups"]
        self.assertEqual(len(results), 5)
        flatpak = next(g for g in results if g["identity"]["engine"] == "flatpak")
        self.assertEqual(flatpak["statuses"]["N/A"], 1)
        self.assertEqual(flatpak["statuses"]["NOT_RUN"], 1)
        self.assertNotIn("launch", flatpak["statistics"])

    def test_rejects_duplicate_or_missing_required_result(self):
        row = self.row(1)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            bench.summarize([row, row])
        with self.assertRaisesRegex(ValueError, "missing mandatory"):
            bench.summarize([row | {"measurements": {}}])
        with self.assertRaisesRegex(ValueError, "invalid duration"):
            bench.summarize([row | {"measurements": {"launch": {"dur_ms": 5, "first_useful_ms": [-1]}}}])
        with self.assertRaisesRegex(ValueError, "unknown evidence"):
            bench.summarize([row | {"status": "??? v3"}])

    def test_exact_stdout_marker_and_exit(self):
        get = lambda source: bench.useful([sys.executable, "-c", source], "test-marker", os.environ)
        self.assertGreaterEqual(get("print('output'); print('test-marker')"), 0)
        with self.assertRaisesRegex(bench.RunFailure, "absent"):
            get("print('test-marker-but-not-really')")
        with self.assertRaisesRegex(bench.RunFailure, "exit 1"):
            get("print('test-marker', flush=True); raise SystemExit(1)")

    def test_hashes_local_media_and_rejects_escaped_links(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "media"
            root.mkdir()
            (root / "fixture").write_text("a")
            (root / "near").symlink_to("fixture")
            before = bench.artifact(root)
            (root / "fixture").write_text("b")
            self.assertNotEqual(before["sha256"], bench.artifact(root)["sha256"])
            (root / "escape").symlink_to("../elsewhere")
            with self.assertRaisesRegex(ValueError, "escapes"):
                bench.artifact(root)

    def test_comparative_na_and_not_run_are_real_distinct_rows(self):
        common = {"schema": 1, "local_reviewed_test_fixtures": True,
                  "scenario": "portable", "engine": "flatpak", "temperature": "cold",
                  "host_baseline_sha256": "1" * 64, "workload_sha256": "2" * 64,
                  "sample_id": "fixture-1"}
        with TemporaryDirectory() as tmp:
            output = Path(tmp) / "na.json"
            self.assertEqual(bench.measure(common, output), 0)
            self.assertEqual(json.loads(output.read_text())["status"], "N/A")
            output = Path(tmp) / "nr.json"
            spec = common | {"engine": "appimage", "artifact": {"sha256": "1" * 64,
                                                               "path": str(Path(tmp) / "missing")}}
            self.assertEqual(bench.measure(spec, output), 0)
            self.assertEqual(json.loads(output.read_text())["status"], "NOT_RUN")
