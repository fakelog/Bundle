"""Regression tests for the PortabilityQt authoring-only nested-file guard."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import portability_qt_privacy as gate


def fake_inspection(manifest=None, offset=4096, size=4096):
    obj = gate.QT_MANIFEST if manifest is None else manifest
    encoded = json.dumps(obj, separators=(",", ":")).encode() if not isinstance(obj, bytes) else obj
    footer = (gate.MAGIC + len(encoded).to_bytes(4, "little") + size.to_bytes(8, "little") +
              b"\0" * 4 + b"\xde" * 32)
    output = (b"sha256=" + b"de" * 32 + b"\nunsigned\nv1 x86_64 erofs " +
              f"offset={offset} size={size} ".encode() + encoded + b"\n")
    return output, offset + size + len(encoded) + gate.FOOTER_SIZE, footer


class TestFixturePrivacy(unittest.TestCase):
    def test_narrow_inspection_schema_and_actual_bounds(self):
        output, size, footer = fake_inspection()
        self.assertEqual(gate.image_region(output, size, footer), (4096, 4096))
        for text, end, tail in (
            fake_inspection(manifest=dict(gate.QT_MANIFEST, id="org.example.Other")),
            fake_inspection(manifest=dict(gate.QT_MANIFEST, entrypoint="sub/AppRun")),
            fake_inspection(manifest=dict(gate.QT_MANIFEST, version=True)),
            fake_inspection(manifest=dict(gate.QT_MANIFEST, extra="/home/fake/case")),
            fake_inspection(manifest=b'{"version":1,"version":2}'),
            fake_inspection(size=gate.MAX_IMAGE + 1),
            fake_inspection(offset=32),
            (output.replace(b"unsigned", b"publisher-sha256=00"), size, footer),
            (output.replace(b"erofs", b"other"), size, footer),
            (output, size - 1, footer),
            (output, size, footer[:-1]),
            (output, size, footer[:-1] + b"\xff"),
            (output, size, footer[:20] + (4095).to_bytes(8, "little") + footer[28:]),
        ):
            with self.subTest(expect_failure=text[:128]):
                with self.assertRaises(gate.FixtureError):
                    gate.image_region(text, end, tail)

    def test_refuse_linked_or_nonregular_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            regular = root / "ordinary"
            regular.write_bytes(b"file")
            link = root / "link"
            link.symlink_to(regular)
            with self.assertRaises(OSError):
                gate.ordinary(link, 4096)
            os.mkfifo(root / "fifo")
            with self.assertRaisesRegex(gate.FixtureError, "unexpected_fixture_file"):
                gate.ordinary(root / "fifo", 4096)
            with self.assertRaisesRegex(gate.FixtureError, "unexpected_fixture_file"):
                gate.ordinary(regular, 3)
            os.link(regular, root / "hardlink")
            with self.assertRaisesRegex(gate.FixtureError, "unexpected_fixture_file"):
                gate.ordinary(regular, 4096)

    def test_nested_clean_leak_mismatch_symlink_and_bad_layout(self):
        from build_path_privacy import PrivacyError, inspect_elf

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work, stage = root / "work", root / "stage"
            work.mkdir(mode=0o700)
            stage.mkdir()
            compiled = work / "qt"
            compiled.mkdir()
            package = stage / gate.QT_NAME
            text, length, footer = fake_inspection()
            envelope = bytearray(length)
            envelope[-64:] = footer
            envelope[4096 + 1024:4096 + 1028] = b"\xe2\xe1\xf5\xe0"
            package.write_bytes(envelope)
            real_elf = Path("/usr/bin/true").read_bytes()

            def scan(p):
                self.assertEqual(p.name, "AppRun")
                self.assertNotEqual(p.parent, compiled)
                return inspect_elf(p, prefixes)

            from build_path_privacy import build_prefixes
            qt = root / "qt-dedicated"
            checkout = root / "checkout"
            home = root / "home"
            qt.mkdir()
            checkout.mkdir()
            home.mkdir(mode=0o700)
            prefixes = build_prefixes(checkout, work, home, (qt,))
            cases = (
                (b"/usr/lib/x86_64-linux-gnu/qt6/real.h\0" + os.fsencode(qt) + b"-neighbor/header.h\0",
                 "copy", None),
                (os.fsencode(qt) + b"/include/example.h\0", "copy", PrivacyError),
                (os.fsencode(checkout) + b"/fixture.cpp\0", "copy", PrivacyError),
                (b"clean\0", "mismatch", gate.FixtureError),
                (b"clean\0", "symlink", OSError),
                (b"clean\0", "extra", gate.FixtureError),
            )
            for sentinel, action, error in cases:
                with self.subTest(action=action, expected=error):
                    content = real_elf + sentinel
                    (compiled / "AppRun").write_bytes(content)

                    def fake_tool(argv, where, output, code, **kwargs):
                        if code == "bundle_inspect_failed":
                            self.assertIn("/proc/self/fd/", argv[-1])
                            self.assertTrue(kwargs["pass_fds"])
                            return text
                        self.assertEqual(argv[2], "--no-preserve")
                        dest = Path(argv[1].split("=", 1)[1])
                        self.assertFalse(dest.exists())
                        self.assertEqual(Path(argv[-1]).stat().st_size, 4096)
                        dest.mkdir()
                        member = dest / "AppRun"
                        if action == "symlink":
                            member.symlink_to(compiled / "AppRun")
                        else:
                            member.write_bytes(content + (b"bad" if action == "mismatch" else b""))
                        if action == "extra":
                            (dest / "not-AppRun").write_bytes(b"extra")
                        return b""

                    with patch.object(gate, "tool", side_effect=fake_tool):
                        if error is None:
                            gate.inspect_first_party("/not-executed/bundle", stage, work, "/not-executed/fsck", scan)
                        else:
                            with self.assertRaises(error) as exc:
                                gate.inspect_first_party("/not-executed/bundle", stage, work, "/not-executed/fsck", scan)
                            if error is PrivacyError:
                                self.assertNotIn(str(root), str(exc.exception))
                    self.assertEqual(hashlib.sha256(package.read_bytes()).digest(), hashlib.sha256(envelope).digest())
                    self.assertFalse(any(work.glob("privacy-qt-*")))

    @unittest.skipIf(os.geteuid() == 0, "fixture entry point is rootless")
    def test_build_does_not_replace_existing_kit(self):
        repo = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # The CLI's basename must be bundle and its runtime a sibling.
            for name in ("bundle", "bundle-runtime"):
                (root / name).write_text("#!/bin/sh\nexit 127\n")
                (root / name).chmod(0o700)
            existing = root / "keep"
            existing.mkdir()
            sentinel = existing / "unchanged"
            sentinel.write_bytes(b"old kit")
            # A copied tracked script in a minimal clean git repo tests the
            # publish gate even when the developer checkout itself is dirty.
            test_src = root / "checkout"
            (test_src / "ci").mkdir(parents=True)
            script = test_src / "ci/portability.sh"
            script.write_bytes((repo / "ci/portability.sh").read_bytes())
            env = dict(os.environ, HOME=str(root), GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1")
            for command in (["git", "init", "-q"], ["git", "add", "ci/portability.sh"],
                            ["git", "-c", "user.name=Unit", "-c", "user.email=unit@localhost",
                             "commit", "--quiet", "--no-verify", "-m", "fixture"]):
                subprocess.run(command, cwd=test_src, check=True, env=env, timeout=10)
            r = subprocess.run(["bash", script, "build", root / "bundle", existing], cwd=test_src,
                               env=env, capture_output=True, timeout=10)
            self.assertEqual(r.returncode, 2)
            self.assertIn(b"Fixture directory already exists", r.stderr)
            self.assertEqual(sentinel.read_bytes(), b"old kit")
            self.assertEqual([p.name for p in existing.iterdir()], ["unchanged"])


if __name__ == "__main__":
    unittest.main()
