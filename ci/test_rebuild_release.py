"""Synthetic evidence/cache tests, not substitutes for real independent rebuilds."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import release_build_evidence as report

SPEC = spec_from_file_location("rebuild_release", Path(__file__).with_name("rebuild-release.py"))
rebuild = module_from_spec(SPEC)
SPEC.loader.exec_module(rebuild)


class RebuildRelease(unittest.TestCase):
    def setUp(self):
        self.source = {"commit": "a"*40, "tree": "b"*40, "source_date_epoch": 1700000000}

    def staged(self, root):
        name = report.profile_name("cli", "0.3.0")
        stage = root / "staged" / name
        stage.mkdir(parents=True)
        payload = {"bundle": b"fixture-1", "bundle-runtime": b"fixture-2", "README.md": b"docs"}
        for p, data in payload.items():
            (stage / p).write_bytes(data)
        archives = root / "artifacts"
        archives.mkdir()
        archive = archives / (name + ".tar.gz")
        archive.write_bytes(b"synthetic archive; hash verification test only")
        archive.with_name(archive.name + ".sha256").write_text(
            f"{report.digest(archive)}  {archive.name}\n", encoding="ascii")
        build = {"schema": 1, "source": self.source, "version": "0.3.0", "lock_sha256": "c"*64,
                 "toolchain": {"target": report.TARGET, "compiler": "test"},
                 "profiles": {"cli": report.profile(root, name, "cli")}}
        report.write_json(root / "build.json", build)
        return build, stage, archive

    def test_individually_rechecks_stage_and_archive_evidence(self):
        with TemporaryDirectory() as d:
            root = Path(d)
            build, stage, archive = self.staged(root)
            self.assertEqual(report.validate_build(root, self.source, ["cli"]), build)
            wrong = self.source | {"tree": "e"*40}
            with self.assertRaisesRegex(ValueError, "wrong source"):
                report.validate_build(root, wrong, ["cli"])
            before = (stage / "bundle-runtime").read_bytes()
            (stage / "bundle-runtime").write_bytes(b"other byte sequence")
            with self.assertRaisesRegex(ValueError, "hashes"):
                report.validate_build(root, self.source, ["cli"])
            (stage / "bundle-runtime").write_bytes(before)
            archive.unlink()
            with self.assertRaisesRegex(ValueError, "membership"):
                report.validate_build(root, self.source, ["cli"])

    def test_comparison_does_not_let_one_matching_archive_hide_elf_mismatch(self):
        with TemporaryDirectory() as d:
            build, _, _ = self.staged(Path(d))
            self.assertTrue(rebuild.passed(rebuild.comparison(build, deepcopy(build))))
            other = deepcopy(build)
            other["profiles"]["cli"]["elf"]["bundle-runtime"]["sha256"] = "f"*64
            diff = rebuild.comparison(build, other)
            self.assertEqual(diff["profiles"]["cli"]["archive"], "PASS")
            self.assertEqual(diff["profiles"]["cli"]["elf"]["bundle-runtime"], "FAIL")
            self.assertFalse(rebuild.passed(diff))

    def test_cache_checks_missing_and_mismatch_then_uses_archives_only(self):
        with TemporaryDirectory() as d:
            root = Path(d)
            lock = root / "Cargo.lock"
            path = root / "supply"
            cache = path / "registry/cache/index.crates.io-test"
            cache.mkdir(parents=True)
            index = path / "registry/index/index.crates.io-test"
            (index / ".cache").mkdir(parents=True)
            (index / "config.json").write_text("{}")
            (index / ".cache" / "entry").write_bytes(b"synthetic index")
            content = b"synthetic locked archive"
            crate = "test-0.1.0.crate"
            expected = rebuild.hashlib.sha256(content).hexdigest()
            lock.write_text('[[package]]\nname="test"\nversion="0.1.0"\n'
                            'source="registry+https://github.com/rust-lang/crates.io-index"\n'
                            f'checksum="{expected}"\n')
            with self.assertRaisesRegex(rebuild.NotRun, "missing cache archive"):
                rebuild.cache_snapshot(path, lock, root / "missing")
            (cache / crate).write_bytes(b"not matching Cargo.lock")
            with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                rebuild.cache_snapshot(path, lock, root / "corrupt")
            (cache / crate).write_bytes(content)
            (path / "config.toml").write_bytes(b"must not copy config into builders")
            (path / "registry/src").mkdir()
            (cache / "unrelated-0.1.0.crate").write_bytes(b"not in Cargo.lock")
            out = root / "data"
            summary = rebuild.cache_snapshot(path, lock, out)
            self.assertEqual(summary["archive_count"], 1)
            self.assertEqual(summary["lock_sha256"], report.digest(lock))
            self.assertFalse(summary["physical_network_isolation_verified"])
            self.assertFalse((out / "config.toml").exists())
            self.assertFalse((out / "registry/src").exists())
            self.assertEqual(list(out.rglob("*.crate"))[0].read_bytes(), content)
            self.assertEqual(len(list(out.rglob("*.crate"))), 1)

    def test_no_git_or_custom_registry_inputs_in_v1_cache(self):
        with TemporaryDirectory() as d:
            lock = Path(d) / "Cargo.lock"
            lock.write_text('[[package]]\nname="test"\nversion="0.1.0"\nsource="git+https://example.invalid"\n')
            with self.assertRaisesRegex(ValueError, "crates.io"):
                rebuild.lock_crates(lock)
