#!/usr/bin/env python3
"""Run the pinned, interactive live file portal fixtures in a disposable KDE Wayland guest."""
import argparse
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys
import tarfile
import tempfile

import pilot_host as pilot


# Fixed scripts, options and order: no generic command execution or implicit fallbacks.
# Different client protocols and direct vs atomic saves are separate observations.
GATES = {
    "workspace_launch": ("workspace-vm.sh", ()),
    "live_directory_dbus": ("live-filechooser-vm.sh", ()),
    "live_directory_gtk3": ("live-gtk3-filechooser-vm.sh", ()),
    "live_directory_settings": ("live-gtk3-filechooser-vm.sh", ("--settings",)),
    "live_files_gtk3": ("live-files-vm.sh", ()),
    "live_selective_revoke": ("live-file-revoke-vm.sh", ()),
    "live_atomic_save": ("live-files-vm.sh", ("--atomic",)),
    "live_batch_save": ("live-save-files-vm.sh", ()),
    "live_crash_recovery": ("live-file-recovery-vm.sh", ()),
}
REPO = Path(__file__).resolve().parent.parent


def guest_blockers(machine, expected_os):
    """No host actions: presence is only a prerequisite, never evidence of a successful mount."""
    bad = []
    uid = os.getuid()
    if uid == 0 or uid != os.geteuid():
        bad.append("ordinary_account_required")
    if (machine["system"], machine["architecture"], machine["id"]) != ("Linux", "x86_64", expected_os):
        bad.append("unexpected_guest")
    if not pilot.local_fuse():
        bad.append("fuse_unavailable")
    if os.environ.get("HOME") != pwd.getpwuid(uid).pw_dir:
        bad.append("literal_home_required")
    runtime = Path("/run/user") / str(uid)
    env = os.environ
    canonical_bus = f"unix:path={runtime}/bus"
    wayland = Path(env.get("WAYLAND_DISPLAY", ""))
    display = runtime / wayland
    if (env.get("XDG_RUNTIME_DIR") != str(runtime) or not (runtime / "bus").is_socket()
            or env.get("DBUS_SESSION_BUS_ADDRESS", canonical_bus) != canonical_bus):
        bad.append("canonical_session_bus_required")
    if ("KDE" not in env.get("XDG_CURRENT_DESKTOP", "").upper().split(":")
            or env.get("XDG_SESSION_TYPE") != "wayland" or not display.is_socket()
            or display.parent != runtime):
        bad.append("logged_in_kde_wayland_required")
    return bad


def clean_source(source):
    return (pilot.portable.revisions(REPO) == source and not subprocess.check_output(
        ["git", "-C", REPO, "status", "--porcelain", "--untracked-files=all"]).strip())


def real_terminal():
    # Stdout is reserved for path-free JSON; child stdout/stderr share the operator's TTY.
    return (os.isatty(0) and os.isatty(2)
            and os.fstat(0).st_rdev == os.fstat(2).st_rdev)


def stage_fixtures(repo, commit, work):
    # git status can hide working-tree files (e.g. assume-unchanged or ignore
    # rules). The executable fixture bytes come from the pinned Git objects,
    # not even from an apparently clean working tree. Only first-party live
    # test sources are materialized into a fresh private directory.
    dest = work / "runner" / "tests"
    dest.mkdir(parents=True, mode=0o700)
    git = ["git", "--no-replace-objects", "-C", repo]
    listing = subprocess.check_output([*git, "ls-tree", "-l", "-z", f"{commit}:tests"])
    for item in listing.split(b"\0"):
        if not item:
            continue
        meta, rawname = item.split(b"\t", 1)
        if not re.fullmatch(rb"(?:workspace-vm\.sh|live-[a-zA-Z0-9-]{1,80}\.(?:sh|py|cpp))", rawname):
            continue
        mode, kind, blob, amount = meta.split()
        pilot.need(mode in (b"100644", b"100755") and kind == b"blob" and
                   amount.isdigit() and int(amount) <= 1024 * 1024, "invalid_tracked_fixture")
        data = subprocess.check_output([*git, "cat-file", "blob", blob.decode("ascii")])
        pilot.need(len(data) == int(amount), "invalid_tracked_fixture")
        with (dest / rawname.decode("ascii")).open("xb") as f:
            f.write(data)
            os.fchmod(f.fileno(), 0o700 if mode == b"100755" else 0o600)
    return dest.parent


def invoke_gate(script, cli, opts):
    return subprocess.run(
        ["/bin/bash", script, cli, *opts], cwd=script.parent.parent,
        stdout=sys.stderr, env=os.environ | {"BUNDLE_DISPOSABLE_VM": "1"},
        check=False,
    ).returncode


def execute_gates(row, selected, cli, runner):
    for gate in selected:
        name, opts = GATES[gate]
        script = runner / "tests" / name
        # Only an existing regular fixture in the pinned clean checkout qualifies.
        if not script.is_file() or not stat.S_ISREG(script.lstat().st_mode):
            row.update(status="BLOCKED", reason="fixture_unavailable", stopped_at=gate)
            return
        if not clean_source(row["subject"]["source"]):
            row.update(status="BLOCKED", reason="runner_requires_exact_clean_git_tree", stopped_at=gate)
            return
        print(f"Bundle: {gate}", file=sys.stderr, flush=True)
        row["attempted"].append(gate)
        try:
            rc = invoke_gate(script, cli, opts)
        except (KeyboardInterrupt, OSError):
            rc = 1
        if rc == 77:
            row.update(status="BLOCKED", reason="fixture_reported_not_run", stopped_at=gate)
            return
        if rc != 0 or not clean_source(row["subject"]["source"]):
            row["gates"][gate] = "FAIL"
            row.update(status="FAIL", reason="fixture_failed_or_source_changed", stopped_at=gate)
            return
        row["gates"][gate] = "PASS"
    row.update(status="PASS", reason="selected_file_portal_checks_passed",
               all_listed_gates_passed=all(value == "PASS" for value in row["gates"].values()))


def qualify(args):
    selected = args.gate or list(GATES)
    machine = pilot.host()
    row = {"schema": 1, "protocol": "bundle/live-file-portal-v1", "mode": args.mode,
           "selected": selected, "attempted": [], "all_listed_gates_passed": False,
           "gates": dict.fromkeys(GATES, "NOT_RUN"),
           "host": machine, "expected_os": args.os, "subject": None, "descriptor_sha256": None,
           "archive_sha256": None, "release_tools": {}, "status": "NOT_RUN", "reason": "plan_only"}
    try:
        pilot.need(len(set(selected)) == len(selected), "duplicate_gate")
        pilot.need(pilot.release.valid_hex(args.descriptor_sha256), "invalid_descriptor_digest")
        desc, profile, archive = pilot.release_input(args)
        row.update(subject=desc["subject"], descriptor_sha256=args.descriptor_sha256,
                   archive_sha256=desc["files"][archive]["sha256"],
                   release_tools={n: profile["elf"][n]["sha256"] for n in ("bundle", "bundle-runtime")})
        problems = guest_blockers(machine, args.os)
        if not clean_source(desc["subject"]["source"]):
            problems.append("runner_requires_exact_clean_git_tree")
        if args.mode == "run":
            if not args.ack_disposable_vm:
                problems.append("disposable_vm_not_confirmed")
            if not real_terminal():
                problems.append("operator_terminal_required")
        if problems:
            return row | {"status": "BLOCKED", "reason": problems[0], "blockers": problems}
        if args.mode == "run":
            with tempfile.TemporaryDirectory(prefix="bundle-file-portal-") as d:
                cli = pilot.stage_release_tools(args, Path(d), desc, profile, archive)
                runner = stage_fixtures(REPO, desc["subject"]["source"]["commit"], Path(d))
                execute_gates(row, selected, cli, runner)
        return row
    except pilot.EvidenceError as exc:
        return row | {"status": "FAIL", "reason": exc.code}
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, tarfile.TarError, EOFError):
        return row | {"status": "FAIL", "reason": "invalid_release_or_runner_input"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    for op in ("plan", "run"):
        p = sub.add_parser(op)
        p.add_argument("--release-dir", type=Path, required=True)
        p.add_argument("--descriptor", default="release-evidence.json")
        p.add_argument("--descriptor-sha256", required=True)
        p.add_argument("--git-commit", required=True)
        p.add_argument("--git-tree", required=True)
        p.add_argument("--profile", choices=["cli", "desktop"], required=True)
        p.add_argument("--os", choices=sorted({pilot.MAIN} | pilot.SECONDARY), required=True)
        p.add_argument("--gate", action="append", choices=list(GATES))
        if op == "run":
            p.add_argument("--ack-disposable-vm", action="store_true")
    args = parser.parse_args()
    row = qualify(args)
    print(json.dumps(row, indent=2, sort_keys=True))
    return {"PASS": 0, "FAIL": 1, "BLOCKED": 2, "NOT_RUN": 0}[row["status"]]


if __name__ == "__main__":
    sys.exit(main())
