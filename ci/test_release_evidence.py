"""Exercise the release evidence CLI with small, non-executable data fixtures."""
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

import release_evidence as r
import sbom

RUNNER = Path(__file__).with_name("release_evidence.py").resolve()
COMMIT = "1" * 40
TREE = "2" * 40
TARGET = r.TARGET
PROFILE = "cli"
ARCHIVE_ROOT = "bundle-0.3.0-linux-x86_64"
ARCHIVE_NAME = f"{ARCHIVE_ROOT}.tar.gz"
ELF_DATA = b"\x7fELF\x02\x01\x01" + b"\0" * 11 + b"\x3e\0" + b"\0" * 44


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.subject = r.descriptor_coordinates(COMMIT, TREE, TARGET, PROFILE)
        self.archive = self.root / "artifacts" / ARCHIVE_NAME
        self.archive.parent.mkdir()
        self.archive_bytes(ELF_DATA)
        self.write_build()
        self.write_sbom()
        self.cli("qualification-template", "--output", str(self.root / "qualification.json"))

    def cli(self, command, *args, success=True, commit=COMMIT, tree=TREE, target=TARGET, profile=PROFILE):
        result = subprocess.run(
            [sys.executable, RUNNER, command, "--root", self.root, "--commit", commit, "--tree", tree,
             "--target", target, "--profile", profile, *args], capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
        return result

    def write(self, rel, document):
        (self.root / rel).write_bytes(sbom.canonical(document))

    def read(self, rel):
        return json.loads((self.root / rel).read_bytes())

    def archive_bytes(self, elf):
        with tarfile.open(self.archive, "w:gz") as out:
            directory = tarfile.TarInfo(ARCHIVE_ROOT)
            directory.type = tarfile.DIRTYPE
            directory.mode = 0o755
            out.addfile(directory)
            for name in sorted(r.BINARIES[PROFILE]):
                f = tarfile.TarInfo(f"{ARCHIVE_ROOT}/{name}")
                f.mode = 0o755
                f.size = len(elf)
                out.addfile(f, io.BytesIO(elf))

    def write_build(self, declared=ELF_DATA):
        archive_data = self.archive.read_bytes()
        arch = {"sha256": sbom.sha(archive_data), "size_bytes": len(archive_data), "mode": "0644"}
        elf = {n: {"sha256": sbom.sha(declared), "size_bytes": len(declared), "mode": "0755"}
               for n in r.BINARIES[PROFILE]}
        self.write("build.json", {
            "schema": 1, "source": {"commit": COMMIT, "tree": TREE, "source_date_epoch": 12},
            "version": "0.3.0", "lock_sha256": "a" * 64, "toolchain": {"target": TARGET},
            "profiles": {PROFILE: {"name": ARCHIVE_ROOT, "archive_name": ARCHIVE_NAME, "archive": arch,
                                   "stage": {"directories": {}, "files": elf}, "elf": elf}},
        })
        (self.archive.parent / f"{ARCHIVE_NAME}.sha256").write_text(f"{arch['sha256']}  {ARCHIVE_NAME}\n")

    def write_sbom(self):
        (self.root / "sbom").mkdir()
        items = []
        for crate in ("bundle-cli", "bundle-runtime"):
            name = crate + ".cdx.json"
            doc = {"bomFormat": sbom.FORMAT, "specVersion": sbom.SCHEMA_VERSION, "version": 1,
                   "metadata": {"component": {"name": crate, "type": "application"},
                                "properties": [{"name": "cdx:rustc:sbom:target:triple", "value": TARGET}]}}
            data = sbom.canonical(doc)
            (self.root / "sbom" / name).write_bytes(data)
            items.append({"crate": crate, "file": name, "size": len(data), "sha256": sbom.sha(data)})
        self.write("sbom/index.json", {
            "schema": 1, "format": sbom.FORMAT, "spec_version": sbom.SCHEMA_VERSION,
            "scope": sbom.SCOPE, "excluded": list(sbom.EXCLUSIONS), "lock_sha256": "a" * 64,
            "source": self.subject["source"], "target": TARGET,
            "generator": {"name": "cargo-cyclonedx", "version": sbom.PIN, "sha256": sbom.GENERATOR_SHA256},
            "schema_validation": {"status": "PASS", "tag": sbom.SCHEMA_TAG, "files": sbom.SCHEMAS},
            "source_date_epoch": 12, "source_timestamp": "1970-01-01T00:00:12+00:00", "documents": items,
        })

    def make(self, path="release-evidence.json", *args, success=True):
        p = self.root / path
        out = self.cli("make", "--output", str(p), *args, success=success)
        if success:
            checksum = hashlib.sha256(p.read_bytes()).hexdigest()
            self.assertIn(checksum, out.stdout)
            return checksum
        self.assertFalse(p.exists(), out.stdout)
        return out

    def verify(self, expected, *args, success=True, **opts):
        return self.cli("verify", "--expected-sha256", expected, *args, success=success, **opts)

    def test_deterministic_complete_rc_verify_optional_archive(self):
        digest = self.make()
        self.assertEqual(digest, self.make("repeat.json"))
        self.assertEqual({x for x in self.read("release-evidence.json")["gate_states"].values()}, {"NOT_RUN"})
        out = self.verify(digest, "--check-archive")
        self.assertIn("publisher provenance is NOT established", out.stdout)
        self.verify(digest, "--require-production", success=False)
        self.verify(digest, "--descriptor", "repeat.json")
        self.verify(digest, commit="3" * 40, success=False)
        self.verify(digest, tree="4" * 40, success=False)
        self.verify(digest, profile="desktop", success=False)
        self.verify(digest, target="aarch64-unknown-linux-musl", success=False)
        self.verify("0" * 64, success=False)
        self.cli("verify", success=False)  # out-of-band digest always required

    def test_corrupted_or_missing_archive_sbom_and_descriptor_reread(self):
        digest = self.make()
        raw = self.archive.read_bytes()
        self.archive.write_bytes(raw + b"harmless fixture change")
        self.verify(digest, success=False)
        self.archive.write_bytes(raw)
        doc = self.root / "sbom/bundle-cli.cdx.json"
        doc.unlink()
        self.verify(digest, success=False)
        data = self.root / "release-evidence.json"
        data.write_bytes(data.read_bytes() + b" ")
        self.verify(digest, success=False)

    def test_rc_and_production_gate_shape_and_record_binding(self):
        qualification = self.read("qualification.json")
        out = self.make("production.json", "--classification", "production", success=False)
        self.assertIn("every gate PASS", out.stderr)
        self.write("missing.json", {**qualification, "gates": {"headless": {"status": "NOT_RUN", "proofs": []}}})
        self.make("missing-release.json", "--qualification", "missing.json", success=False)
        (self.root / "log.txt").write_text("bounded, harmless test fixture\n")
        qualification["gates"]["headless"] = {"status": "PASS", "proofs": ["log.txt"]}
        self.write("qualification.json", qualification)
        self.make("not-a-record.json", success=False)
        self.cli("gate-record", "--output", str(self.root / "headless.json"),
                 "--gate", "headless", "--status", "PASS", "--observation", "log.txt")
        qualification["gates"]["headless"]["proofs"] = ["headless.json"]
        self.write("qualification.json", qualification)
        digest = self.make()
        self.verify(digest, "--check-archive")
        (self.root / "log.txt").write_text("ordinary fixture changed\n")
        self.verify(digest, success=False)

    def test_exact_archive_members_even_when_full_archive_digest_agrees(self):
        fixture = b"normal data, not an ELF".ljust(64, b"\0")
        self.archive_bytes(fixture)
        self.write_build(declared=fixture)
        self.cli("qualification-template", "--output", str(self.root / "changed.json"))
        result = self.make("rejected.json", "--qualification", "changed.json", success=False)
        self.assertIn("ELF release executable", result.stderr)

    def test_symlink_is_not_accepted_and_qualification_cannot_cross_root(self):
        digest = self.make()
        original = self.root / "build.json"
        real = self.root / "elsewhere"
        original.rename(real)
        original.symlink_to(real)
        self.verify(digest, success=False)
        original.unlink()
        real.rename(original)
        self.make("rejected.json", "--qualification", "../qualification.json", success=False)

    def test_reproducibility_requires_each_inventory_to_equal_the_selected_profile(self):
        reports = ("build-a/build.json", "build-b/build.json")
        for name in reports:
            (self.root / name).parent.mkdir()
        expected = self.read("build.json")
        summary = {
            "schema": 1, "status": "PASS", "source": expected["source"],
            "cache": {"lock_sha256": expected["lock_sha256"]},
            "runs": {"build-a": "PASS", "build-b": "PASS"},
            "design": {"target": TARGET, **dict.fromkeys((
                "fresh_target_each_run", "separate_source_paths",
                "separate_cargo_home", "separate_staging"), True)},
            "comparison": {"toolchain": "PASS", "lock": "PASS",
                           "profiles": {PROFILE: {"archive": "PASS", "staged_tree": "PASS",
                                                  "elf": dict.fromkeys(r.BINARIES[PROFILE], "PASS")}}},
        }
        self.write("rebuild.json", summary)
        evidence = tuple(arg for name in (*reports, "rebuild.json")
                         for arg in ("--observation", name))

        def paired(replace):
            for name in reports:
                copy = self.read("build.json")
                replace(copy)
                self.write(name, copy)

        def mint(name, success):
            return self.cli("gate-record", "--output", str(self.root / name),
                            "--gate", "reproducibility", "--status", "PASS", *evidence,
                            success=success)

        paired(lambda copy: None)
        mint("valid.json", True)
        variants = (
            (lambda copy: copy["profiles"][PROFILE]["elf"]["bundle"].update(sha256="b" * 64),
             "stage or ELF inventory"),
            (lambda copy: copy["profiles"][PROFILE]["stage"]["directories"].update(docs="0755"),
             "stage or ELF inventory"),
            (lambda copy: copy.update(lock_sha256="c" * 64), "build inputs differ"),
            (lambda copy: copy["toolchain"].update(rustc="different"), "build inputs differ"),
        )
        for index, (replace, detail) in enumerate(variants):
            paired(replace)
            self.assertIn(detail, mint(f"failed-{index}.json", False).stderr)
        paired(lambda copy: None)
        summary["cache"]["lock_sha256"] = "d" * 64
        self.write("rebuild.json", summary)
        self.assertIn("dependency lock differs", mint("failed-summary.json", False).stderr)

    def test_reproducibility_cannot_pass_with_single_build_observation(self):
        self.cli("gate-record", "--output", str(self.root / "repro.json"),
                 "--gate", "reproducibility", "--status", "PASS",
                 "--observation", "build.json", success=False)


if __name__ == "__main__":
    unittest.main()
