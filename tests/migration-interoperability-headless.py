#!/usr/bin/env python3
"""One authored fixture: read-only migration plans and real EROFS, no app execution."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import time
import tomllib

TOP = Path(__file__).resolve().parent.parent
EXAMPLE = TOP / "examples/metadata-app"
APP_ID = "org.example.BundleHello"
ENTRY = "usr/bin/bundle-meta-hello"


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def snapshot(root):
    """Track all regular bytes and symlink targets, ignoring atime from reads."""
    result = {}
    for p in sorted(root.rglob("*")):
        m = p.lstat()
        value = (digest(p) if stat.S_ISREG(m.st_mode) else
                 os.readlink(p) if stat.S_ISLNK(m.st_mode) else None)
        result[p.relative_to(root).as_posix()] = (m.st_mode, m.st_ino, m.st_mtime_ns, value)
    return result


def fixture(work, execute):
    source = work / "source"
    shutil.copytree(EXAMPLE, source)
    # Compile repo-owned C once using the locally provisioned compiler, not
    # any of the input manifest's build commands. Its payload is never run.
    appdir = work / "AppDir"
    binary = appdir / ENTRY
    binary.parent.mkdir(parents=True)
    execute("author_fixture", "/usr/bin/cc", "-std=c11", "-Os", "-Wall", "-Wextra", "-Werror",
            "-static", source / "src/main.c", "-o", binary)
    assets = {
        "desktop": ("applications", ".desktop"),
        "metainfo": ("metainfo", ".metainfo.xml"),
        "icon": ("icons/hicolor/128x128/apps", ".png"),
    }
    chosen = {}
    for role, (directory, suffix) in assets.items():
        dest = appdir / "usr/share" / directory / (APP_ID + suffix)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source / "assets" / dest.name, dest)
        chosen[role] = dest
        if role != "metainfo":
            (appdir / dest.name).symlink_to(dest.relative_to(appdir))
    (appdir / ".DirIcon").symlink_to(APP_ID + ".png")
    (appdir / "AppRun").symlink_to(ENTRY)

    # A deliberately non-executable synthetic ELF marker. No file system image
    # is appended and no stock AppImage publisher/loader is being simulated.
    raw = bytearray(binary.read_bytes())
    assert raw[:4] == b"\x7fELF"
    raw[8:11] = b"AI\x02"
    marker = work / "synthetic-appimage-marker.data"
    marker.write_bytes(raw)
    marker.chmod(0o600)

    shell = work / "AppDir-manual-review"
    shutil.copytree(appdir, shell, symlinks=True)
    (shell / "AppRun").unlink()
    (shell / "AppRun").write_text(
        '#!/bin/sh\nprintf "AppRun was started\\n" > "$BUNDLE_TEST_APPRUN_SENTINEL"\n',
        encoding="utf-8")
    (shell / "AppRun").chmod(0o700)
    manifest = source / "flatpak.json"
    spec = json.loads(manifest.read_text())
    # The source recipe is data. The spelling is deliberately valid shell so
    # an accidental execution would leave an observable *local test* marker.
    spec["modules"][0]["build-commands"].append(
        'printf "builder command ran\\n" > "$BUNDLE_TEST_FLATPAK_SENTINEL"')
    manifest.write_text(json.dumps(spec, indent=2) + "\n", encoding="utf-8")
    return source, appdir, shell, marker, manifest, chosen


def perform(cli, appstream_root, work):
    home, scratch = work / "xdg-test", work / "scratch"
    for directory in (home, scratch, home / "run"):
        directory.mkdir(mode=0o700)
    env = dict(os.environ, HOME=str(home), TMPDIR=str(scratch), LC_ALL="C",
               XDG_RUNTIME_DIR=str(home / "run"),
               BUNDLE_TEST_APPRUN_SENTINEL=str(work / "apprun-ran"),
               BUNDLE_TEST_FLATPAK_SENTINEL=str(work / "flatpak-builder-ran"))
    for name in ("DATA", "STATE", "CONFIG", "CACHE"):
        env[f"XDG_{name}_HOME"] = str(home / name.lower())
    for name in ("DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS"):
        env.pop(name, None)
    author_ms = {}
    operations = {}

    def execute(label, *args, codes=(0,), route=None):
        start = time.monotonic_ns()
        proc = subprocess.run(args, env=env, cwd=work, capture_output=True, timeout=120)
        if proc.returncode not in codes:
            raise RuntimeError(f"{label}: unexpected exit {proc.returncode}: "
                               f"{proc.stderr.decode(errors='replace')[-1200:]}")
        if route is not None:
            operations.setdefault(route, []).append(label)
        author_ms[label if route is None else f"{route}.{label}"] = (time.monotonic_ns() - start) // 1_000_000
        return proc.stdout

    source, appdir, shell, marker, recipe, assets = fixture(work, execute)
    selected_manifest = source / "bundle.toml"
    selection = tomllib.loads(selected_manifest.read_text())
    assert selection["id"] == APP_ID and selection["entrypoint"] == ENTRY
    before = [snapshot(d) for d in (source, appdir, shell, home)]
    pin = digest(marker)
    marked = json.loads(execute("inspect_synthetic_marker", cli, "sdk", "migrate", "appimage", "inspect",
                                marker, "--expected-sha256", pin, "--json", route="appimage"))
    assert marked["status"] == "MARKER_ONLY" and marked["classification"] == "type2_elf_marker"
    assert marked["whole_file_sha256"] == pin
    assert all(marked[name] == "NOT_RUN" for name in ("image_filesystem", "payload_abi", "source_execution"))
    plan_a = json.loads(execute("plan_prepared_appdir", cli, "sdk", "migrate", "appimage", "plan",
                                "--appdir", appdir, "--id", APP_ID, "--json", route="appimage"))
    assert plan_a["status"] == "READY_FOR_EXPLICIT_PACK" and plan_a["app_id"] == APP_ID
    entry = plan_a["entrypoint"]
    assert entry["kind"] == "elf" and entry["resolved"] == {"display": ENTRY}
    assert plan_a["requested_permissions"] == []
    assert plan_a["source_execution"] == "NOT_RUN" and plan_a["output_written"] is False
    assert plan_a["sdk_abi"] == "NOT_RUN"  # required ABI inventory is a separate step

    refusal = json.loads(execute("complex_apprun_review_only", cli, "sdk", "migrate", "appimage", "plan",
                                 "--appdir", shell, "--id", APP_ID, "--json"))
    assert refusal["status"] == "NEEDS_AUTHOR_REVIEW"

    old = json.loads(execute("read_inline_manifest", cli, "sdk", "migrate", "flatpak", "plan", recipe,
                             "--json", route="flatpak"))
    plan_b = json.loads(execute("plan_prepared_appdir", cli, "sdk", "migrate", "flatpak", "plan", recipe,
                                "--appdir", appdir, "--bundle-manifest", selected_manifest,
                                "--json", route="flatpak"))
    assert old["status"] == "PLAN_ONLY" and plan_b["status"] == "PREPARED_APPDIR_VALIDATED"
    assert old["app_id"] == plan_b["app_id"] == APP_ID
    for plan in (old, plan_b):
        assert plan["finish_arg_categories"] == {"network": 1, "socket": 1}
        assert plan["requested_permissions"] == [] and "finish_args_not_transferred" in plan["review"]
        assert plan["source_execution"] == "NOT_RUN" and plan["output_written"] is False
    assert [snapshot(d) for d in (source, appdir, shell, home)] == before

    manifests, metadata, packages = {}, {}, {}
    for route in ("appimage", "flatpak"):
        options = ["--appstream-root", appstream_root] if appstream_root else []
        m = json.loads(execute("check_shared_metadata", cli, "sdk", "metadata", "check", appdir,
                               "--manifest", selected_manifest, "--desktop", assets["desktop"],
                               "--metainfo", assets["metainfo"], *options, "--json", codes=(0, 2), route=route))
        assert m["scope"] == "local_metadata_only" and m["app_id"] == APP_ID and not m["problems"]
        assert m["desktop_sha256"] == digest(assets["desktop"])
        assert m["metainfo_sha256"] == digest(assets["metainfo"])
        assert m["desktop_file_validate"]["status"] == "PASS"
        assert m["appstreamcli"]["status"] in ("PASS", "NOT_RUN")
        assert (m["status"] == "PASS") == (m["appstreamcli"]["status"] == "PASS")
        if appstream_root:
            assert m["appstreamcli"]["status"] == "PASS"
        metadata[route] = m

        inventory = json.loads(execute("inspect_shared_sdk", cli, "sdk", "inspect", appdir,
                                       "--manifest", selected_manifest, "--json", route=route))
        assert inventory["app_id"] == APP_ID and inventory["partial"] is False
        assert inventory["entrypoint"]["resolved"] == {"display": ENTRY} and inventory["entrypoint"]["kind"] == "elf"

        package = work / (route + ".bundle")
        execute("pack_erofs", cli, "pack", appdir, "--manifest", selected_manifest, "-o", package, route=route)
        execute("verify_erofs", cli, "verify", package, route=route)
        manifests[route] = json.loads(execute("inspect_manifest", cli, "inspect", "--manifest", package, route=route))
        text = execute("inspect_erofs", cli, "inspect", package, route=route).decode()
        observed = re.search(r"^v[0-9]+ x86_64 erofs offset=([0-9]+) size=([0-9]+) .+$", text, re.M)
        assert observed
        offset, size = map(int, observed.groups())
        assert size >= 1152 and offset + size <= package.stat().st_size
        with package.open("rb") as f:
            f.seek(offset + 1024)
            assert f.read(4) == b"\xe2\xe1\xf5\xe0"
        packages[route] = {"sha256": digest(package), "size_bytes": package.stat().st_size}

    assert manifests["appimage"] == manifests["flatpak"] == selection
    assert all(k not in selection for k in ("permissions", "permission", "environment", "argv"))
    assert metadata["appimage"] == metadata["flatpak"]
    assert [snapshot(d) for d in (source, appdir, shell, home)] == before
    assert not any(os.path.lexists(env[k]) for k in
                   ("BUNDLE_TEST_APPRUN_SENTINEL", "BUNDLE_TEST_FLATPAK_SENTINEL"))
    assert digest(marker) == pin
    return {
        "schema": 1,
        "status": "PASS",
        "scope": "authored_source_metadata_and_erofs_only",
        "inputs": {"app_id": APP_ID, "entrypoint": ENTRY, "synthetic_marker_sha256": pin,
                   "bundle_cli_sha256": digest(cli),
                   "bundle_runtime_sha256": digest(cli.with_name("bundle-runtime")),
                   "bundle_manifest_sha256": digest(selected_manifest),
                   "flatpak_recipe_sha256": digest(recipe),
                   "shared_files": {name: digest(p) for name, p in assets.items()}},
        "observations": {"prepared_source_routes": "PASS", "erofs_pack_verify_each_route": "PASS",
                         "shell_sentinels_untouched": "PASS", "no_automatic_permissions": "PASS",
                         "xdg_unchanged": "PASS", "desktop_file_validate": "PASS",
                         "appstreamcli": metadata["appimage"]["appstreamcli"]["status"]},
        "source_steps": operations, "local_step_ms": author_ms, "verified_packages": packages,
        "not_run": ["stock_appimagetool", "stock_flatpak_builder", "source_artifact_mount",
                    "app_execution", "desktop_session", "network_isolation", "comparative_performance", "publisher_signature"],
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("cli", type=Path)
    p.add_argument("--appstream-root", type=Path)
    p.add_argument("--report", type=Path)
    args = p.parse_args()
    if not __debug__:
        p.error("the evidence smoke cannot run with Python assertions disabled")
    if os.geteuid() == 0 or os.uname().machine != "x86_64" or os.uname().sysname != "Linux":
        p.error("requires non-root Linux x86_64")
    cli = args.cli.resolve(strict=True)
    if not cli.is_file() or not os.access(cli, os.X_OK) or not cli.with_name("bundle-runtime").is_file():
        p.error("requires the executable Bundle CLI beside bundle-runtime from the same workspace build")
    tool_root = args.appstream_root.resolve(strict=True) if args.appstream_root else None
    with tempfile.TemporaryDirectory(prefix="bundle-authored-migration-") as directory:
        result = perform(cli, tool_root, Path(directory))
    report = json.dumps(result, sort_keys=True)
    if args.report:
        with args.report.open("x", encoding="utf-8") as f:
            f.write(report + "\n")
    print(report)


if __name__ == "__main__":
    main()
