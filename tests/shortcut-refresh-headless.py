#!/usr/bin/env python3
"""Exercise managed CLI-path upgrades with separate actual Bundle binaries."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

A = "org.example.RefreshA"
B = "org.example.RefreshB"


def insist(condition, message):
    if not condition:
        raise RuntimeError(message)


def sha(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def name(app):
    return "os-medusa-app-" + hashlib.sha256(app.encode()).hexdigest()


class Test:
    def __init__(self, old, new, temp):
        self.root = temp
        self.repo = Path(__file__).resolve().parent.parent
        self.old = self.pair(old, "Verified Old CLI")
        self.new = self.pair(new, "Verified New CLI")
        insist(sha(self.old) != sha(self.new), "need different old and new built CLIs")
        home = temp/"home"
        home.mkdir(mode=0o700)
        self.data = home/"data"
        self.state = home/"state"
        self.env = dict(os.environ, HOME=str(home), XDG_DATA_HOME=str(self.data), XDG_STATE_HOME=str(self.state), LC_ALL="C")
        for key in ("DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"):
            self.env.pop(key, None)

    def pair(self, executable, label):
        dest = self.root/label
        dest.mkdir()
        for name in ("bundle","bundle-runtime"):
            shutil.copy2(executable.parent/name, dest/name)
        return dest/"bundle"

    def cmd(self, *args, error=None, env=None):
        observed = subprocess.run(args, env=env or self.env, capture_output=True, timeout=90)
        if error is not None:
            insist(observed.returncode > 0 and error in observed.stderr, "expected explicit lifecycle refusal")
        else:
            insist(observed.returncode == 0, observed.stderr.decode(errors="replace"))
        return observed.stdout

    def paths(self, app):
        entry = self.data/"applications"/(name(app)+".desktop")
        receipt = self.data/"bundle-desktop/receipts-v1"/(name(app)+".json")
        journal = receipt.with_name(name(app)+".retarget-v1.json")
        backup = entry.with_name("."+name(app)+".retarget-v1-backup")
        return entry,receipt,journal,backup

    def references(self, binary):
        out = subprocess.run([self.repo/"ci/host-package.sh","references",binary,"--json"],
                             env=self.env,capture_output=True,check=False,timeout=60)
        insist(out.returncode in (0,1),"retirement query failed to produce a status")
        return json.loads(out.stdout)

    def wrapper(self, app):
        cli_key = hashlib.sha256(os.fsencode(self.new)).hexdigest()
        return self.data/"bundle-desktop"/"launchers-v1"/cli_key/"managed"/app

    def new_exec_lines(self, app):
        return f'Exec="{self.wrapper(app)}"\nX-Bundle-Managed-CLI="{self.new}"\n'

    def write_journal(self, app, entry, location):
        old_entry = entry.read_text()
        old_line = f'Exec="{self.old}" app run {app}\n'
        new_line = self.new_exec_lines(app)
        insist(old_entry.count(old_line)==1,"fixture was not old managed format")
        record = {"version":1,"id":app,"old_entry":old_entry,"new_entry":old_entry.replace(old_line,new_line)}
        location.write_text(json.dumps(record),encoding="utf-8")
        return record

    def state_snapshot(self):
        return {p.relative_to(self.state):sha(p) for p in self.state.rglob("*") if p.is_file()}

    def prepare(self):
        payload = self.root/"AppDir"
        payload.mkdir()
        shutil.copyfile("/usr/bin/true",payload/"AppRun")
        (payload/"AppRun").chmod(0o755)
        for app in (A,B):
            package = self.root/(app+".bundle")
            self.cmd(self.old,"pack",payload,app,"AppRun",package,"network")
            self.cmd(self.old,"app","install",package)
            self.cmd(self.old,"app","shortcut",app)
            self.cmd("desktop-file-validate",self.paths(app)[0])
            insist(f'Exec="{self.old}" app run {app}' in self.paths(app)[0].read_text(),"old CLI did not author launcher")
        self.cmd(self.old,"grant",self.root/(A+".bundle"),"network")
        self.cmd(self.old,"install",self.root/(A+".bundle"))

    def verify(self):
        self.prepare()
        old_cli_sha,new_cli_sha=sha(self.old),sha(self.new)
        state=self.state_snapshot()
        entry,receipt,journal,backup=self.paths(A)
        other,other_receipt,other_journal,other_backup=self.paths(B)
        other_bytes,other_receipt_bytes=other.read_bytes(),other_receipt.read_bytes()
        legacy=list((self.data/"applications").glob("os-medusa-bundle*.desktop"))
        legacy_bytes={p:p.read_bytes() for p in legacy}
        insist(len(legacy)==2 and self.references(self.old)["desktop_references"]==4,"unexpected old launcher references")

        # Headless helper failure after the entry changed is not a claim
        # that the old launcher is still active.
        failbin=self.root/"unavailable-helper"
        failbin.mkdir()
        helper=failbin/"update-desktop-database"
        helper.write_text("#!/bin/sh\nexit 23\n")
        helper.chmod(0o755)
        self.cmd(self.new,"app","shortcut-refresh",A,error=b"new shortcut entry is in place; desktop cache refresh pending",
                 env=dict(self.env,PATH=str(failbin)+":"+self.env["PATH"]))
        insist(journal.is_file() and backup.is_file() and self.new_exec_lines(A) in entry.read_text(),
               "failed cache refresh did not leave resumable evidence")
        insist(self.references(self.old)["pending_retarget_references"]==1,"journal old CLI retirement unreported")
        self.cmd(self.new,"app","unshortcut",A,error=b"refresh is pending")
        self.cmd(self.new,"app","shortcut",A,error=b"refresh is pending")
        self.cmd(self.new,"app","shortcut-refresh",A)
        self.cmd("desktop-file-validate",entry)
        insist(not journal.exists() and not backup.exists() and
               json.loads(receipt.read_text())["entry"]==entry.read_text(),"retry did not cleanly finish")
        insist(self.cmd(self.new,"app","launcher-path",A,"--null")==os.fsencode(self.wrapper(A))+b"\0",
               "launcher-path did not report the exact app executable")
        insist(self.references(self.new)["app_executable_references"]==1,
               "new standalone executable not counted as a CLI reference")
        stable=entry.stat().st_ino,receipt.stat().st_ino
        insist(b"already points" in self.cmd(self.new,"app","shortcut-refresh",A),"idempotent retry not reported")
        insist((entry.stat().st_ino,receipt.stat().st_ino)==stable,"idempotent refresh rewrote files")
        insist(other_bytes==other.read_bytes() and other_receipt_bytes==other_receipt.read_bytes(),"other app changed")
        insist({p:p.read_bytes() for p in legacy}==legacy_bytes,"legacy files changed")

        other.write_bytes(other_bytes+b"# user keeps this line\n")
        edited=other.read_bytes()
        self.cmd(self.new,"app","shortcut-refresh",B,error=b"missing, modified or has an ambiguous backup")
        insist(other.read_bytes()==edited and other_receipt.read_bytes()==other_receipt_bytes
               and not other_journal.exists(),"modified file was overwritten")
        # Matching manual edits to both receipt and launcher are not provenance.
        forged=json.loads(other_receipt_bytes)
        forged["entry"]=edited.decode()
        other_receipt.write_text(json.dumps(forged))
        self.cmd(self.new,"app","shortcut-refresh",B,error=b"unrecognized managed shortcut receipt")
        self.cmd(self.new,"app","unshortcut",B,error=b"unrecognized managed shortcut receipt")
        insist(other.read_bytes()==edited,"tampered receipt authorized deletion")
        other.write_bytes(other_bytes)
        other_receipt.write_bytes(other_receipt_bytes)

        other_backup.write_text("foreign backup slot")
        self.cmd(self.new,"app","shortcut-refresh",B,error=b"ambiguous backup")
        insist(other_backup.read_text()=="foreign backup slot" and other.read_bytes()==other_bytes,
               "unexpected backup slot clobbered")
        other_backup.unlink()
        # Controlled durable checkpoint: claim succeeded, the new entry has
        # not been published yet. This is not a power-failure simulation.
        record=self.write_journal(B,other,other_journal)
        other.rename(other_backup)
        insist(not other.exists() and self.references(self.old)["pending_retarget_references"]==1,
               "partial-state old-reference visibility failed")
        self.cmd(self.new,"app","shortcut-refresh",B)
        self.cmd("desktop-file-validate",other)
        insist(other.read_text()==record["new_entry"] and not other_backup.exists() and not other_journal.exists(),
               "claimed-entry checkpoint failed to resume")
        insist(self.state_snapshot()==state and sha(self.old)==old_cli_sha and sha(self.new)==new_cli_sha,
               "retarget changed profile/trust or removed installed CLI")
        insist({p:p.read_bytes() for p in legacy}==legacy_bytes and self.references(self.old)["receipt_references"]==1,
               "legacy references should still require separate review")
        return {"schema":1,"status":"PASS","scope":"two_distinct_local_cli_headless",
                "old_cli_sha256":old_cli_sha,"new_cli_sha256":new_cli_sha,
                "stages":["old_reference_detected","cache_failure_distinguished","retry_completed",
                          "one_managed_entry_only","user_edits_and_tampered_receipt_preserved","no_clobber",
                          "claimed_entry_checkpoint_resumed","profiles_and_legacy_unchanged"],
                "not_run":["live_desktop_session","mount","application_launch","power_failure"]}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("old_cli",type=Path)
    parser.add_argument("new_cli",type=Path)
    parser.add_argument("--report",type=Path)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="bundle-shortcut-drill-") as temp:
        record=Test(args.old_cli.resolve(strict=True),args.new_cli.resolve(strict=True),Path(temp)).verify()
    if args.report:
        with args.report.open("x",encoding="utf8") as f:json.dump(record,f,indent=2,sort_keys=True);f.write("\n")
    print(json.dumps(record,sort_keys=True))


if __name__=="__main__":
    main()
