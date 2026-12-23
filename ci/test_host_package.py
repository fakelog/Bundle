from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import host_package as package
import host_preflight as hp


HOST = {"id": "debian", "version": "13", "system": "Linux", "architecture": "x86_64", "kernel": "6.18.64"}


class HostTests(unittest.TestCase):
    def test_release_version_maps_to_reversible_debian_coordinates(self):
        commit = "abcd" * 10
        self.assertEqual(package.debian_version("0.3.0", commit), "0.3.0+gitabcdabcdabcd-1")
        version = package.debian_version("0.4.0-rc1", commit)
        self.assertEqual(version, "0.4.0~rc1+gitabcdabcdabcd-1")
        name = f"fakelog-bundle_{version}_amd64.deb"
        self.assertEqual(package.evidence.path_parts("proof/" + name), ["proof", name])

    def test_fuse_and_lib64_independent_from_pack(self):
        with patch.object(hp, "doctor", side_effect=[(True, {}), (False, {"fuse": "missing"})]):
            found = hp.preflight("/local/cli", host_info=HOST,
                                 loader=hp.check("BLOCKED", "projected_lib64_loader_missing"))
        self.assertEqual(found["packaging_status"], "PASS")
        self.assertEqual(found["runtime_status"], "BLOCKED")
        self.assertEqual(found["checks"]["fuse"]["status"], "BLOCKED")
        self.assertEqual(found["checks"]["runtime_loader_layout"]["reason"], "projected_lib64_loader_missing")

    def test_never_says_runtime_pass(self):
        with patch.object(hp, "doctor", side_effect=[(True, {}), (True, {"fuse": "ok"})]):
            found = hp.preflight("/local/cli", host_info=HOST, loader=hp.check("PASS", "fixture"))
        self.assertEqual(found["runtime_status"], "READY_FOR_SMOKE")

    def test_non_debian_host_not_marked_supported(self):
        with patch.object(hp, "doctor", side_effect=[(True, {}), (True, {"fuse": "ok"})]):
            found = hp.preflight("/local/cli", host_info=dict(HOST, id="ubuntu"),
                                 loader=hp.check("PASS", "fixture"))
        self.assertEqual(found["runtime_status"], "UNKNOWN")
        self.assertEqual(found["packaging_status"], "BLOCKED")
        self.assertEqual(found["checks"]["host_profile"]["status"], "OUT_OF_SCOPE")

    def test_loader_probe_recognizes_current_projection_without_mounts(self):
        with tempfile.TemporaryDirectory() as temp:
            d = Path(temp)
            original = d / "lib64/ld-linux-x86-64.so.2"
            original.parent.mkdir()
            original.touch()
            self.assertEqual(hp.probe_loader(HOST, path=lambda p: d / p.strip("/")),
                             hp.check("BLOCKED", "projected_lib64_loader_missing"))

    def test_retirement_does_not_disrupt_current_launcher_or_receipt(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            apps = root / "applications"
            ledger = root / "bundle-desktop/receipts-v1"
            apps.mkdir()
            ledger.mkdir(parents=True)
            old, new = root / "old version/bundle", root / "new version/bundle"
            for cli in (old, new):
                cli.parent.mkdir()
                cli.touch()
            name = "os-medusa-app-" + "a" * 64
            entry = apps / (name + ".desktop")
            text = f'[Desktop Entry]\nExec="{old}" app run org.example.Reader\n'
            entry.write_text(text)
            package.emit({"version": 1, "phase": "ready", "entry": text, "handler": None, "package": None},
                         ledger / (name + ".json"))
            before = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
            observed = package.launcher_references(old, root)
            self.assertEqual(observed["status"], "REVIEW_REQUIRED")
            self.assertEqual(observed["desktop_references"], 1)
            self.assertEqual(observed["receipt_references"], 1)
            self.assertEqual(package.launcher_references(new, root)["status"], "NO_REFERENCE_FOUND")
            self.assertEqual(before, {p: p.read_bytes() for p in root.rglob("*") if p.is_file()})

    def test_app_adapter_still_references_cli_even_when_menu_and_receipt_removed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            old = root / "old cli"
            digest = package.hashlib.sha256(package.os.fsencode(old)).hexdigest()
            adapter = root / "bundle-desktop/launchers-v1" / digest / "managed/org.example.Reader"
            adapter.parent.mkdir(parents=True)
            adapter.write_text("not executed")
            report = package.launcher_references(old, root)
            self.assertEqual(report["app_executable_references"], 1)
            self.assertEqual(report["status"], "REVIEW_REQUIRED")
            self.assertEqual(package.launcher_references(root / "other cli", root)["status"], "NO_REFERENCE_FOUND")

    def test_unreadable_bundle_reference_is_not_silently_clear(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            apps = root / "applications"
            apps.mkdir()
            (apps / "os-medusa-bundle.desktop").symlink_to(apps / "missing")
            report = package.launcher_references(root / "old/bundle", root)
            self.assertEqual(report["status"], "REVIEW_REQUIRED")
            self.assertEqual(report["unresolved_records"], 1)

    def test_pending_journal_keeps_old_cli_visible_after_new_receipt(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            ledger = root / "bundle-desktop/receipts-v1"
            ledger.mkdir(parents=True)
            old = root / "older bundle"
            new = root / "new bundle"
            name = "os-medusa-app-" + "a"*64
            previous = f'[Desktop Entry]\nExec="{old}" app run org.example.Sample\n'
            updated = f'[Desktop Entry]\nExec="{new}" app run org.example.Sample\n'
            package.emit({"version":1,"entry":updated,"handler":None}, ledger/(name+".json"))
            package.emit({"version":1,"id":"org.example.Sample","old_entry":previous,"new_entry":updated},
                         ledger/(name+".retarget-v1.json"))
            report=package.launcher_references(old,root)
            self.assertEqual(report["status"],"REVIEW_REQUIRED")
            self.assertEqual(report["receipt_references"],0)
            self.assertEqual(report["pending_retarget_references"],1)
            self.assertNotIn(str(old),str(report))

    def test_orphaned_reserved_backup_keeps_old_reference_visible(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            apps = root / "applications"
            ledger = root / "bundle-desktop/receipts-v1"
            apps.mkdir()
            ledger.mkdir(parents=True)
            old, new = root / "older bundle", root / "new bundle"
            name = "os-medusa-app-" + "a"*64
            previous = f'[Desktop Entry]\nExec="{old}" app run org.example.Sample\n'
            updated = f'[Desktop Entry]\nExec="{new}" app run org.example.Sample\n'
            (apps/(name+".desktop")).write_text(updated)
            package.emit({"version":1,"entry":updated,"handler":None}, ledger/(name+".json"))
            backup = apps/("."+name+".retarget-v1-backup")
            backup.write_text(previous)
            (apps/".unrelated.retarget-v1-backup").write_text(previous)
            first = package.launcher_references(old,root)
            self.assertEqual((first["status"], first["pending_retarget_references"]),
                             ("REVIEW_REQUIRED", 1))
            self.assertEqual((first["desktop_references"], first["receipt_references"]), (0, 0))
            package.emit({"version":1,"id":"org.example.Sample","old_entry":previous,"new_entry":updated},
                         ledger/(name+".retarget-v1.json"))
            self.assertEqual(package.launcher_references(old,root)["pending_retarget_references"], 1)
            self.assertEqual(backup.read_text(), previous)
            (ledger/(name+".retarget-v1.json")).unlink()
            backup.write_text("unresolved reserved backup")
            last = package.launcher_references(old,root)
            self.assertEqual((last["status"],last["unresolved_records"]), ("REVIEW_REQUIRED", 1))
            backup.unlink()
            self.assertEqual(package.launcher_references(old,root)["status"], "NO_REFERENCE_FOUND")

    def test_publish_never_overwrites_even_empty_output_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            src, dest = root / "staged", root / "existing"
            src.mkdir()
            dest.mkdir()
            inode = dest.stat().st_ino
            with self.assertRaises(OSError):
                package.no_replace(src, dest)
            self.assertEqual(dest.stat().st_ino, inode)
            self.assertTrue(src.is_dir())


if __name__ == "__main__":
    unittest.main()
