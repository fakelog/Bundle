#!/usr/bin/env python3
"""Check a real unsigned author package's two generated shortcuts. Never launch it."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

ID = "org.example.BundleHello"
EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "metadata-app"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def invoke(args, env, cwd):
    proc = subprocess.run(args, env=env, cwd=cwd, capture_output=True, timeout=90, check=False)
    require(proc.returncode == 0, f"{args[:2]}: {proc.stderr.decode(errors='replace')}")
    return proc.stdout


def snapshot(root):
    return {str(p.relative_to(root)): p.read_bytes() if p.is_file() else None
            for p in root.rglob("*")}


def run(cli, validators, work):
    # Do not fall back to a real session, user home, or user desktop.
    private = work / "session"
    env = {k: os.environ[k] for k in ("PATH", "LD_LIBRARY_PATH") if k in os.environ}
    for k in ("HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME",
              "XDG_CACHE_HOME", "XDG_RUNTIME_DIR", "TMPDIR"):
        directory = private / k
        directory.mkdir(mode=0o700, parents=True)
        env[k] = str(directory)
    env.update(BUNDLE_CLI=str(cli), LC_ALL="C", TZ="UTC")

    def bundle(*args):
        return invoke([cli, *args], env, work)

    out = work / "metadata example"
    invoke(["bash", EXAMPLE / "build.sh", out, validators], env, work)
    package = out / f"{ID}.bundle"
    app = out / "AppDir"
    original = json.loads((out / f"{ID}.metadata-report.json").read_bytes())
    before = snapshot(private)
    checked = json.loads(bundle("sdk", "metadata", "check", app,
                                "--manifest", EXAMPLE / "bundle.toml",
                                "--desktop", app / f"usr/share/applications/{ID}.desktop",
                                "--metainfo", app / f"usr/share/metainfo/{ID}.metainfo.xml",
                                "--appstream-root", validators, "--launch-review", "--json"))
    require(snapshot(private) == before, "metadata check changed the user's isolated state")
    review = checked.pop("launch_review")
    require(checked == original and checked["status"] == "PASS", "base validation changed or failed")
    require(review == {"status": "NEEDS_AUTHOR_REVIEW", "terminal": True,
                       "reason": "terminal_requested_but_bundle_shortcut_does_not_open_terminal"},
            "expected terminal advisory for exact authored metadata")

    require(b"unsigned" in bundle("verify", package), "expected unsigned authored package")
    key = json.loads(bundle("permissions", "--json", package))["sha256"]
    require(re.fullmatch("[0-9a-f]{64}", key), "invalid Bundle key")
    bundle("install", package)
    bundle("app", "install", package)
    bundle("app", "shortcut", ID)
    entries = Path(env["XDG_DATA_HOME"]) / "applications"

    def inspect(name, expected_exec, expected_icon):
        path = entries / name
        require(path.is_file() and not path.is_symlink(), "missing generated shortcut")
        lines = path.read_text(encoding="utf-8").splitlines()
        for field, expected in [("Exec", expected_exec), ("Terminal", "false"), ("Icon", expected_icon)]:
            require([line for line in lines if line.startswith(field + "=")] == [field + "=" + expected],
                    "unexpected shortcut field: " + field)
        require(not any(line.startswith(("TryExec=", "Actions=", "[Desktop Action ")) for line in lines),
                "unexpected extra launch entry")

    root = Path(env["XDG_DATA_HOME"]) / "bundle-desktop/launchers-v1" / hashlib.sha256(os.fsencode(cli)).hexdigest()
    pinned = root / "pinned" / key / ID
    managed_raw = bundle("app", "launcher-path", ID, "--null")
    require(managed_raw.count(b"\0") == 1 and managed_raw.endswith(b"\0"), "invalid launcher path")
    managed = Path(os.fsdecode(managed_raw[:-1]))
    for exe in (pinned, managed):
        require(exe.is_file() and not exe.is_symlink() and os.access(exe, os.X_OK), "missing executable entry")
    inspect(f"os-medusa-bundle-{key}.desktop", f'"{pinned}"', "os-medusa-bundle")
    id_hash = hashlib.sha256(ID.encode("ascii")).hexdigest()
    inspect(f"os-medusa-app-{id_hash}.desktop", f'"{managed}"', "application-x-executable")
    return {"scope": "authored_unsigned_package_shortcut_registration_only",
            "app_id": ID, "metadata": checked["status"], "review": review,
            "desktop_file_validate": checked["desktop_file_validate"]["status"],
            "appstreamcli": checked["appstreamcli"]["status"], "review_changed_session": False,
            "portable_pinned_command_and_terminal_false": True,
            "managed_id_command_and_terminal_false": True, "payload_executed": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--appstream-root", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="bundle-launch-review-") as temp:
        print(json.dumps(run(args.cli.resolve(strict=True), args.appstream_root.resolve(strict=True),
                             Path(temp).resolve()), sort_keys=True))
