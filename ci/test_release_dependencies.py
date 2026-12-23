"""Parser and rejection tests; authored descriptions below are not release evidence."""
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import release_dependencies as deps

HEADER = """ELF Header:
  Class:                             ELF64
  Data:                              2's complement, little endian
  Type:                              DYN (Position-Independent Executable file)
  Machine:                           Advanced Micro Devices X86-64
  Number of program headers:         3"""
PROGRAMS = """Elf file type is DYN
Program Headers:
  Type           Offset   VirtAddr           PhysAddr           FileSiz  MemSiz   Flg Align
  LOAD           0x00 0x00 0x00 0x10 0x10 R E 0x1
  DYNAMIC        0x00 0x00 0x00 0x10 0x10 RW  0x1
  INTERP         0x00 0x00 0x00 0x10 0x10 R   0x1
      [Requesting program interpreter: /example/not-an-input]
 Section to Segment mapping:
  Segment Sections..."""

def table(*rows):
    return "\n".join([f"Dynamic section at offset 0x200 contains {len(rows)+1} entries:",
                      "  Tag        Type                         Name/Value", *rows, " 0x0 (NULL) 0x0"])


NEEDS = """Version needs section '.gnu.version_r' contains 1 entry:
 Addr: 0x0100  Offset: 0x0100  Link: 7 (.dynstr)
  0x0000: Version: 1  File: libc.so.6  Cnt: 2
  0x0010:   Name: EXAMPLE_1  Flags: none  Version: 3
  0x0020:   Name: GLIBC_2.2.5  Flags: none  Version: 2"""
SYMBOLS = """Version symbols section '.gnu.version' contains 2 entries:
 Addr: 0x0100  Offset: 0x0100  Link: 7 (.dynsym)
  000:   0 (*local*)       2 (GLIBC_2.2.5)
"""


class DependencyReport(unittest.TestCase):
    def test_fixed_machine_and_counts(self):
        self.assertEqual(deps.header(HEADER), ("ET_DYN", 3))
        self.assertEqual(deps.programs(PROGRAMS, 3), (True, True))
        for doc in (HEADER.replace("X86-64", "ARM"), HEADER + "\n  Class: ELF32",
                    HEADER.replace("ELF Header:", "unknown"), HEADER.replace("DYN (", "REL (")):
            with self.subTest(doc=doc), self.assertRaises(ValueError):
                deps.header(doc)
        for doc, count in ((PROGRAMS, 2), (PROGRAMS.replace("INTERP ", "DYNAMIC "), 3),
                           (PROGRAMS.replace(" Align", " WRONG"), 3),
                           (PROGRAMS.replace("[Requesting", "[UNKNOWN"), 3)):
            with self.subTest(doc=doc), self.assertRaises(ValueError):
                deps.programs(doc, count)

    def test_normalized_needed_and_paths_not_disclosed(self):
        report = deps.dynamic(table("0x1 (NEEDED) Shared library: [libz.so.1]",
                                    "0x1 (NEEDED) Shared library: [liba.so]",
                                    "0xf (RPATH) Library rpath: [/example/internal]",
                                    "0x1d (RUNPATH) Library runpath: [$ORIGIN]",
                                    "0x6ffffffb (FLAGS_1) Flags: NOW PIE",
                                    "0x6ffffffe (VERNEED) 0x100",
                                    "0x6fffffff (VERNEEDNUM) 1"), True)
        self.assertEqual(report, (["liba.so", "libz.so.1"], True, True, True, True))

    def test_ambiguous_dynamic_rows_refused(self):
        for rows in (["0x1 (NEEDED) Shared library: [/foo/bar]"], ["0x1 (STRTAB) 23"],
                     ["0x99 (NEEDED) Shared library: [name]"], ["0x0 (NULL) 0x0"],
                     ["0xf (RPATH) Library rpath: [/x]"] * 2, ["0x1 (NEEDED) Shared library: [z]"] * 2,
                     ["0x6fffffff (VERNEEDNUM) 2"], ["0x7fffffff (FILTER) Filter library: [libx.so]"]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                deps.dynamic(table(*rows), True)
        with self.assertRaises(ValueError):
            deps.dynamic(table(), False)

    def test_glibc_only_observed_requirements(self):
        self.assertTrue(deps.glibc_requirement(SYMBOLS + "\n" + NEEDS, True))
        self.assertFalse(deps.glibc_requirement(SYMBOLS + "\n" + NEEDS.replace("GLIBC_", "OTHER_"), True))
        self.assertFalse(deps.glibc_requirement("No version information found in this file.", False))
        for doc, decl in ((NEEDS, False), (NEEDS.replace("Cnt: 2", "Cnt: 3"), True),
                          ("No version information found in this file.", True), ("unknown", True),
                          (SYMBOLS + "\n" + NEEDS.replace("needs section", "definition section"), True)):
            with self.subTest(doc=doc), self.assertRaises(ValueError):
                deps.glibc_requirement(doc, decl)

    def test_exact_deb_template_not_general_dependency_solver(self):
        raw = (deps.gate.DEBIAN / "control.in").read_bytes().replace(b"@VERSION@", b"1")
        self.assertEqual(deps.deb_fields(raw, "1")["direct_depends"], ["openssl", "erofs-utils"])
        with self.assertRaises(ValueError):
            deps.deb_fields(raw.replace(b"Depends:", b"Recommends:"), "1")

    def test_staging_never_executes_and_rejects_duplicate_or_renamed_rows(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            profile = {"name": "cli", "elf": {n: {"size_bytes": 4} for n in deps.TOOLS}}
            for i, names in enumerate(([*deps.TOOLS], ["bundle", "other"], ["bundle", "bundle"])):
                work = root / str(i)
                work.mkdir()
                archive = work / "test.tar.gz"
                with tarfile.open(archive, "w:gz") as t:
                    for n in names:
                        info = tarfile.TarInfo("cli/" + n)
                        info.mode, info.size = 0o755, 4
                        t.addfile(info, io.BytesIO(b"data"))
                if i:
                    with self.assertRaises(ValueError):
                        deps.stage_tools(archive, profile, work)
                else:
                    deps.stage_tools(archive, profile, work)
                    for name in names:
                        self.assertEqual((work / name).stat().st_mode & 0o111, 0)

    def test_before_after_hash_required(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "bundle"
            path.write_bytes(b"data")
            record = deps.file_record(path)
            def inspect(opt, file, work):
                if opt == "-V":
                    path.write_bytes(b"fake")
                return {"-h": HEADER, "-l": PROGRAMS, "-d": table(),
                        "-V": "No version information found in this file."}[opt]
            with patch.object(deps, "run_readelf", side_effect=inspect):
                with self.assertRaisesRegex(ValueError, "after inspection"):
                    deps.observe(path, record, path.parent)
                with self.assertRaisesRegex(ValueError, "before inspection"):
                    deps.observe(path, record, path.parent)

    def test_output_atomically_fresh(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "result.json"
            deps.publish(path, b"one")
            with self.assertRaises(FileExistsError):
                deps.publish(path, b"two")
            self.assertEqual(path.read_bytes(), b"one")
            self.assertEqual(list(path.parent.iterdir()), [path])


if __name__ == "__main__":
    unittest.main()
