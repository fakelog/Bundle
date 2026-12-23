"""Local regression of a complete, reproducible binary-patch handoff."""
import subprocess
import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile

import patchset


class PatchHandoff(unittest.TestCase):
    def test_handoff_from_a_clean_base(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            repo = root / "repo"
            patchset.git(root, "init", "-q", repo)
            (repo / "sample").write_bytes(b"base\n")
            patchset.git(repo, "add", "sample")
            patchset.git(repo, "commit", "-qm", "base")
            base = patchset.oid(repo, "HEAD", "commit")
            (repo / "sample").write_bytes(b"sample\x00binary payload\n")
            patchset.git(repo, "commit", "-qam", "include binary sample")
            (repo / "notes").write_text("current\n", encoding="utf-8")
            patchset.git(repo, "add", "notes")
            patchset.git(repo, "commit", "-qm", "include notes")
            head = patchset.oid(repo, "HEAD", "commit")
            tree = patchset.oid(repo, "HEAD", "tree")
            reports = root / "reports"
            reports.mkdir()
            for name in patchset.REPORTS:
                (reports / name).write_text("test fixture\n", encoding="utf-8")
            archive = root / "patches.zip"
            second = root / "repeat.zip"
            for dest in (archive, second):
                patchset.make(repo, base, head, reports, dest, True)
            self.assertEqual(archive.read_bytes(), second.read_bytes())
            patchset.verify(repo, archive, base, tree, head)
            with ZipFile(archive) as z:
                self.assertEqual(z.read("series").splitlines(),
                                 [b"patches/0001.patch", b"patches/0002.patch"])
            with self.assertRaises(FileExistsError):
                patchset.make(repo, base, head, reports, archive, True)
            with self.assertRaises(ValueError):
                patchset.verify(repo, archive, base, "0" * len(tree), None)
            with self.assertRaises(subprocess.CalledProcessError):
                patchset.make(repo, head, base, reports, root / "bad.zip", False)


if __name__ == "__main__":
    unittest.main()
