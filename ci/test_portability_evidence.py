"""Offline acceptance regression tests. Fixtures and host evidence here are synthetic."""
from copy import deepcopy
from pathlib import Path
import tempfile
import unittest

import portability_evidence as pe


class PortabilityEvidence(unittest.TestCase):
    def setUp(self):
        self.source = {"commit": "8" * 40, "tree": "9" * 40}
        self.fingerprint = "6" * 64
        self.tools = {"bundle": "a" * 64, "bundle-runtime": "b" * 64}
        self.payload = {pe.filename(k): "c" * 64 for k in pe.FIXTURES}
        self.targets = ["cachyos", "debian"]
        self.host = {"id": "cachyos", "version": "test", "kernel": "test",
                     "architecture": "x86_64", "system": "Linux"}
        self.manifest = {"schema": 2, "builder": self.host, "source": self.source,
                         "tools": self.tools, "fixtures": self.payload}
        self.reports = [
            {"schema": 1, "fixture_schema": 2, "manifest_sha256": self.fingerprint,
             "source": deepcopy(self.source), "runner": deepcopy(self.source),
             "host": self.host | {"id": system}, "mode": "desktop",
             "versions": dict.fromkeys(pe.VERSIONS) | {"bundle": "bundle test"},
             "tools": self.tools.copy(), "fixtures": self.payload.copy(),
             "checks": {file: dict.fromkeys(pe.GATES, "PASS") for file in self.payload},
             "desktop": "PASS"}
            for system in self.targets
        ]

    def validate(self):
        pe.validate_evidence(self.manifest, self.fingerprint, self.reports, self.source,
                             self.targets)

    def test_distinct_pass(self):
        self.validate()

    def test_rejects_bad_reports(self):
        fixture = next(iter(self.payload))
        for name, mutate in {
            "evidence schema": lambda r: r.update(schema=9),
            "evidence bool schema": lambda r: r.update(schema=True),
            "fixture schema": lambda r: r.update(fixture_schema=1),
            "manifest SHA": lambda r: r.update(manifest_sha256="0" * 64),
            "Git revision": lambda r: r["runner"].update(commit="0" * 40),
            "Git tree": lambda r: r["source"].update(tree="0" * 40),
            "duplicate OS": lambda r: r["host"].update(id="cachyos", version="different"),
            "unexpected OS": lambda r: r["host"].update(id="fedora"),
            "wrong arch": lambda r: r["host"].update(architecture="aarch64"),
            "CLI SHA": lambda r: r["tools"].update(bundle="0" * 64),
            "runtime SHA": lambda r: r["tools"].update({"bundle-runtime": "0" * 64}),
            "fixture SHA": lambda r: r["fixtures"].update({fixture: "0" * 64}),
            "missing fixture": lambda r: r["fixtures"].pop(fixture),
            "missing gate": lambda r: r["checks"][fixture].pop("execute"),
            "FAIL required gate": lambda r: r["checks"][fixture].update(mount="FAIL"),
            "NOT_RUN required gate": lambda r: r["checks"][fixture].update(verify="NOT_RUN"),
            "wrong gate state": lambda r: r["checks"][fixture].update(inspect="missing"),
            "desktop NOT_RUN": lambda r: r.update(desktop="NOT_RUN"),
            "headless": lambda r: r.update(mode="headless"),
        }.items():
            with self.subTest(name=name):
                original = self.reports[1]
                self.reports[1] = deepcopy(original)
                mutate(self.reports[1])
                with self.assertRaises(ValueError):
                    self.validate()
                self.reports[1] = original

    def test_requires_all_requested_hosts(self):
        self.reports.pop()
        with self.assertRaises(ValueError):
            self.validate()

    def test_strict_json_rejects_duplicate_fields(self):
        with self.assertRaises(ValueError):
            pe.parse_json('{"schema":1,"schema":2}')

    def test_loads_unchanged_legacy_kit_without_fabricating_git_identity(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            cli = root / "bin/bundle"
            cli.parent.mkdir()
            cli.write_bytes(b"example-cli")
            cli.with_name("bundle-runtime").write_bytes(b"example-runtime")
            for name in ["builder.txt", "dynamic-needed.txt"] + [pe.filename(k) for k in ("Static", "Qt")]:
                (root / name).write_bytes(name.encode("ascii"))
            hashes = pe.tool_hashes(cli)
            (root / "tool-hashes.txt").write_text(
                "".join(f"{value}  {name}\n" for name, value in hashes.items()), encoding="ascii")
            members = ["builder.txt", "dynamic-needed.txt", "tool-hashes.txt"] + [
                pe.filename(k) for k in ("Static", "Qt")]
            checksums = root / "SHA256SUMS"
            lines = "".join(f"{pe.read_sha(root / name)}  ./{name}\n" for name in members)
            checksums.write_text(lines, encoding="ascii")
            version, manifest, source, payload, tools = pe.kit(root, cli, None)
            self.assertEqual(version, 1)
            self.assertIsNone(manifest)
            self.assertIsNone(source)
            self.assertEqual(len(payload), 2)
            self.assertEqual(tools, hashes)
            with self.assertRaises(ValueError):
                pe.kit(root, cli, "0" * 64)
            checksums.write_text(lines.replace("./builder.txt", "../outside"), encoding="ascii")
            with self.assertRaises(ValueError):
                pe.kit(root, cli, None)

    def test_unknown_manifest_cannot_fall_back_to_legacy(self):
        with tempfile.TemporaryDirectory() as d:
            m = Path(d) / "fixture-manifest.json"
            pe.write_json(m, self.manifest | {"schema": 8})
            with self.assertRaisesRegex(ValueError, "unknown"):
                pe.load_v2(m)
