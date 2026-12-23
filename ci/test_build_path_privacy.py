"""Closed-prefix checks on our own build artifacts; never execute an ELF."""
import contextlib
import hashlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import build_path_privacy as privacy
import release_evidence as release


def elf(data):
    prefix = bytearray(64)
    prefix[:7] = b"\x7fELF\x02\x01\x01"
    prefix[18] = 0x3e
    return bytes(prefix) + data


class BuildPathPrivacy(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.home = self.root / "build home"
        self.checkout = self.home / "source tree"
        self.stage = self.root / "stage tree"
        self.sdk = self.root / "Qt SDK"
        for p in (self.home, self.checkout, self.stage, self.sdk):
            p.mkdir(mode=0o700)

    def prefixes(self, checkout=None, stage=None):
        return privacy.build_prefixes(checkout or self.checkout, stage or self.stage,
                                      self.home, (self.sdk,))

    def probe(self):
        source = self.checkout / "probe.cpp"
        include = self.sdk / "include"
        (include / "QtCore").mkdir(parents=True)
        (include / "QtWidgets").mkdir()
        (include / "QtCore" / "qglobal.h").write_text(
            "inline const char *qt_header_file() { return __FILE__; }\n")
        (include / "QtWidgets" / "QWidget").write_text("// own temporary synthetic SDK\n")
        source.write_text('#include <cstdio>\n#include <QtCore/qglobal.h>\n'
                          'int main() { std::puts(__FILE__); std::puts(qt_header_file()); }\n')
        return source, include

    def test_selected_compiler_record_is_path_free_and_unknown_when_unrecognized(self):
        driver = self.root / "custom compiler"
        driver.write_text("#!/bin/sh\nprintf '14.2.0\\n'\n")
        driver.chmod(0o700)
        observed = privacy.selected_compiler_record(str(driver))
        self.assertEqual(observed, {
            "launcher_sha256": hashlib.sha256(driver.read_bytes()).hexdigest(),
            "reported_version": "14.2.0",
            "version_argv": ["-dumpfullversion", "-dumpversion"],
        })
        driver.write_text("#!/bin/sh\nprintf '%s\\n' \"$0\"\n")
        unsupported = privacy.selected_compiler_record(str(driver))
        self.assertEqual(unsupported["reported_version"], "UNKNOWN")
        self.assertEqual(unsupported["launcher_sha256"], hashlib.sha256(driver.read_bytes()).hexdigest())
        self.assertNotIn(str(self.root), str(unsupported))

    def test_selected_relative_driver_is_anchored_without_resolving_symlink_name(self):
        real = self.root / "actual-driver"
        real.write_text("#!/bin/sh\nprintf '14.2.0\\n'\n")
        real.chmod(0o700)
        link = self.root / "driver"
        link.symlink_to(real.name)
        with contextlib.chdir(self.root), patch.dict(os.environ, {"CXX": "./driver"}):
            picked = privacy.selected_compiler()
        self.assertEqual(picked, str(link))
        with contextlib.chdir(self.stage):
            observed = privacy.selected_compiler_record(picked)
        self.assertEqual(observed["launcher_sha256"], hashlib.sha256(real.read_bytes()).hexdigest())
        self.assertEqual(observed["reported_version"], "14.2.0")
        self.assertNotIn(str(self.root), str(observed))

    def test_stream_exact_boundary_aliases_neighbor_system_and_chunks(self):
        alias = self.root / "checkout alias"
        alias.symlink_to(self.checkout)
        pairs = self.prefixes(checkout=alias)
        self.assertEqual({p.path for p in pairs if p.kind == "checkout"},
                         {os.fsencode(alias), os.fsencode(self.checkout)})
        ok = b"\0".join((os.fsencode(alias) + b"-neighbor/file",
                         os.fsencode(self.home) + b"sibling/file",
                         b"/some-alternate-root" + os.fsencode(self.checkout) + b"/file.cpp",
                         b"/usr/include/x86_64-linux-gnu/qt6/QtCore/qglobal.h"))
        for size in (1, 2, 3, 7, len(ok), 65536):
            with self.subTest(chunk_size=size):
                out = privacy.scan_stream(io.BytesIO(ok), pairs, chunk_size=size)
                self.assertEqual(out["sha256"], hashlib.sha256(ok).hexdigest())
                self.assertEqual(out["size_bytes"], len(ok))
                self.assertEqual(out["hits"], dict.fromkeys(privacy.ALIASES, 0))
                bad = ok + b"\0path: " + os.fsencode(alias) + b"/a.cpp\0" + os.fsencode(alias)
                with self.assertRaisesRegex(privacy.PrivacyError, "known_build_prefix_in_elf") as e:
                    privacy.scan_stream(io.BytesIO(bad[20:]), pairs, first=bad[:20], chunk_size=size)
                self.assertEqual(e.exception.hits["checkout"], 2)
                self.assertNotIn(str(self.root), str(e.exception))
        with self.assertRaisesRegex(privacy.PrivacyError, "elf_exceeds_scan_limit"):
            privacy.scan_stream(io.BytesIO(ok), pairs, limit=5)

    def test_scope_validation_never_creates_output(self):
        alias = self.root / "checkout alias"
        alias.symlink_to(self.checkout)
        pairs = self.prefixes(checkout=alias)
        self.assertTrue(all(m.startswith("-ffile-prefix-map=") and "/=/" in m and m.endswith("/")
                            for m in privacy.compiler_maps(pairs)))
        with self.assertRaisesRegex(privacy.PrivacyError, "ambiguous_build_roots"):
            privacy.build_prefixes(self.checkout, self.stage, alias)
        for unsafe in (Path("/"), Path("/usr"), Path("/usr/include"), Path("relative"),
                       self.root / "bad=root", self.root / "nothing"):
            with self.subTest(given=unsafe), self.assertRaises(privacy.PrivacyError):
                privacy.build_prefixes(self.checkout, self.stage, self.home, (unsafe,))
        self.stage.chmod(0o755)
        with self.assertRaisesRegex(privacy.PrivacyError, "stage_must_be_private"):
            self.prefixes()
        self.assertEqual(list(self.stage.iterdir()), [])

    def test_dedicated_sdk_has_real_unambiguous_headers_not_arbitrary_pkg_path(self):
        _, include = self.probe()
        alias = self.root / "SDK alias"
        alias.symlink_to(self.sdk)
        cflags = (f"-I{include}", "-lQt6Widgets")
        with patch.object(privacy, "pkg_flags", return_value=cflags):
            with patch.dict(os.environ, {"BUNDLE_QT_SDK_ROOT": str(alias),
                                         "PKG_CONFIG_SYSROOT_DIR": str(self.sdk)}):
                self.assertEqual(privacy.qt().roots, (alias, self.sdk))
            with patch.dict(os.environ, {"BUNDLE_QT_SDK_ROOT": "",
                                         "PKG_CONFIG_SYSROOT_DIR": str(self.sdk),
                                         "PKG_CONFIG_PATH": "/not/inferred/at/all"}):
                self.assertEqual(privacy.qt().roots, (self.sdk,))
            with patch.dict(os.environ, {"BUNDLE_QT_SDK_ROOT": str(self.root),
                                         "PKG_CONFIG_SYSROOT_DIR": ""}):
                with self.assertRaisesRegex(privacy.PrivacyError, "qt_headers_outside_selected_sdk"):
                    privacy.qt()
            with patch.dict(os.environ, {"BUNDLE_QT_SDK_ROOT": str(self.home),
                                         "PKG_CONFIG_SYSROOT_DIR": str(self.sdk)}):
                with self.assertRaisesRegex(privacy.PrivacyError, "conflicting_qt_sdk_roots"):
                    privacy.qt()
            with patch.dict(os.environ, {"BUNDLE_QT_SDK_ROOT": "", "PKG_CONFIG_SYSROOT_DIR": "/",
                                         "PKG_CONFIG_PATH": str(self.sdk)}):
                with self.assertRaisesRegex(privacy.PrivacyError, "dedicated_qt_sdk_root_required"):
                    privacy.qt()

    @unittest.skipUnless(shutil.which("c++"), "native C++ compiler not available")
    def test_real_cpp_negative_and_two_mapped_path_builds(self):
        source, include = self.probe()
        local = self.stage / "out"
        local.mkdir()
        raw = local / "unmapped"
        subprocess.run(["c++", f"-I{include}", source, "-o", raw], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        with self.assertRaisesRegex(privacy.PrivacyError, "known_build_prefix_in_elf") as e:
            privacy.inspect_elf(raw, self.prefixes())
        self.assertGreaterEqual(e.exception.hits["checkout"], 1)
        self.assertGreaterEqual(e.exception.hits["qt_sdk"], 1)

        alias = self.root / "source lexical alias"
        alias.symlink_to(self.checkout)
        stage_alias = self.root / "stage lexical alias"
        stage_alias.symlink_to(self.stage)
        other_home = self.root / "alternative home"
        other_home.mkdir(mode=0o700)
        other = other_home / "different checkout"
        shutil.copytree(self.checkout, other)
        out = local / "first"
        other_output = local / "other"
        sdk_alias = self.root / "SDK lexical alias"
        sdk_alias.symlink_to(self.sdk)
        alias_options = privacy.Qt((f"-I{sdk_alias / 'include'}",), (sdk_alias,))
        real_options = privacy.Qt((f"-I{include}",), (self.sdk,))
        clean_flags = {k: "" for k in ("CPPFLAGS", "CXXFLAGS", "LDFLAGS", "LDLIBS")}
        with (patch.object(privacy, "qt", return_value=alias_options),
              patch.dict(os.environ, clean_flags | {"HOME": str(self.home), "CXX": "c++"})):
            _, first = privacy.compile_qt(alias, stage_alias, stage_alias / "out" / "first",
                                          [alias / source.name])
        with patch.object(privacy, "qt", return_value=real_options):
            with patch.dict(os.environ, clean_flags | {"HOME": str(other_home), "CXX": "c++"}):
                _, second = privacy.compile_qt(other, self.stage, other_output, [other / source.name])
            self.assertEqual(first, second)
            self.assertEqual(out.read_bytes(), other_output.read_bytes())
            for tag in ("checkout", "qt_sdk"):
                self.assertIn(privacy.ALIASES[tag].encode(), out.read_bytes())

            refused = local / "refused"
            with patch.dict(os.environ, clean_flags | {"HOME": str(self.home), "CXX": "c++",
                                                        "CXXFLAGS": "-DNDEBUG"}):
                with self.assertRaisesRegex(privacy.PrivacyError, "cxx_flags_would_hide"):
                    privacy.compile_qt(self.checkout, self.stage, refused, [source])
            self.assertFalse(refused.exists())
            with patch.dict(os.environ, clean_flags | {"HOME": str(self.home), "CXX": "c++"}):
                with self.assertRaisesRegex(privacy.PrivacyError, "expected_new_private_output"):
                    privacy.compile_qt(self.checkout, self.stage, out, [source])
            self.assertEqual(out.read_bytes(), other_output.read_bytes())
            self.assertFalse(refused.exists())

    def test_exact_nested_archive_no_extract_and_binds_built_manager_digest(self):
        name = "bundle-desktop-0.3.0-linux-x86_64"
        directory = self.stage / "staged" / name
        directory.mkdir(parents=True)
        archive = self.stage / "artifacts" / (name + ".tar.gz")
        archive.parent.mkdir()
        binary = directory / "bundle-manager"
        original = elf(b"\0" + privacy.ALIASES["qt_sdk"].encode() + b"/include/qglobal.h\0")
        binary.write_bytes(original)
        for ign in ("bundle", "bundle-runtime"):
            (directory / ign).write_bytes(elf(b"not_manager"))
        for f in directory.iterdir():
            f.chmod(0o755)
        compiled = privacy.inspect_elf(binary, self.prefixes())

        def compress():
            script = Path(privacy.__file__).resolve().with_name("archive-tree.sh")
            subprocess.run(["bash", script, directory, archive, "1"], check=True, capture_output=True)

        compress()
        privacy.archived_manager(self.stage, name, self.prefixes(), compiled)
        binary.write_bytes(original[:-1] + b"X")
        compress()
        with self.assertRaisesRegex(privacy.PrivacyError, "staged_manager_differs"):
            privacy.archived_manager(self.stage, name, self.prefixes(), compiled)
        binary.write_bytes(original)
        with self.assertRaisesRegex(privacy.PrivacyError, "archived_manager_differs"):
            privacy.archived_manager(self.stage, name, self.prefixes(), compiled)
        leaked = elf(b"\0" + os.fsencode(self.sdk) + b"/include/qglobal.h\0")
        binary.write_bytes(leaked)
        compress()
        with release.Kit(self.stage) as kit:
            inv = privacy.build.stage_inventory(directory)
            profile = {"name": name, "stage": inv,
                       "elf": {p: inv["files"][p] for p in ("bundle", "bundle-runtime", "bundle-manager")}}
            # Legacy structural verification remains unchanged absent the callback.
            release.validate_archive(kit, f"artifacts/{name}.tar.gz", profile)
        with self.assertRaisesRegex(privacy.PrivacyError, "known_build_prefix_in_elf"):
            privacy.archived_manager(self.stage, name, self.prefixes(), privacy.build.file_record(binary))
