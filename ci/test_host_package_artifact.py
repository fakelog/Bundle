from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import host_package_artifact as fit
from host_preflight import check


class ArtifactFitTests(unittest.TestCase):
    def entry(self, interpreter=None):
        return {"architecture": fit.ABI[1], "class": fit.ABI[0], "byte_order": fit.ABI[2],
                "elf_type": "EXEC", "interpreter": interpreter, "needed": [],
                "version_requirements": [], "version_requirements_complete": True,
                "dependencies": [], "rpath": None, "runpath": None}

    def test_ready_is_only_a_status_for_passive_scope(self):
        passive = {"checks": dict.fromkeys(("host_profile", "fuse", "runtime_doctor"), check("PASS", "fixture"))}
        inv = {"partial": False, "entrypoint": {"kind": "elf"}}
        entry = self.entry()
        evaluate = lambda mode: fit.evaluate(inv, mode, entry, {"app": entry}, passive)
        self.assertEqual(evaluate("not_observed_static_scan")[0], "READY_FOR_SMOKE")
        self.assertEqual(evaluate("observed")[0], "UNKNOWN")
        self.assertEqual(evaluate("unknown")[0], "UNKNOWN")
        self.assertEqual(evaluate("not_observed_static_scan")[1]["runtime_loader_layout"]["status"], "NOT_APPLICABLE")
        passive["checks"]["fuse"] = check("BLOCKED", "fixture")
        self.assertEqual(evaluate("not_observed_static_scan")[0], "BLOCKED")

    def test_projected_loader_does_not_follow_host_lib64(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            old = root / "lib64"
            old.mkdir()
            (old / fit.LOADER).touch()
            (root / "usr/lib").mkdir(parents=True)
            entry = self.entry(f"/lib64/{fit.LOADER}")
            self.assertEqual(fit.loader(entry, root), check("BLOCKED", "projected_lib64_loader_missing"))
            (root / "usr/lib" / fit.LOADER).symlink_to(f"/lib64/{fit.LOADER}")
            self.assertEqual(fit.loader(entry, root)["status"], "UNKNOWN")
            self.assertEqual(fit.loader(self.entry("/app/loader"), root)["status"], "UNKNOWN")

    def test_missing_required_named_version_is_a_separate_abi_block(self):
        entry = self.entry()
        entry["needed"] = ["libc.so.6"]
        entry["version_requirements"] = [{"library": "libc.so.6", "name": "GLIBC_2.200"}]
        entry["dependencies"] = [{"name": "libc.so.6", "status": "host_candidate"}]
        with patch.object(fit, "projected_elf"), patch.object(fit, "definitions", return_value={"GLIBC_2.34"}):
            self.assertEqual(fit.dependencies({"entrypoint": entry}),
                             check("BLOCKED", "known_projected_library_lacks_required_abi_versions"))


if __name__ == "__main__":
    unittest.main()
