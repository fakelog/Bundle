"""Host fit for release qualification, derived from the existing CLI doctor."""
import json
from pathlib import Path
import platform
import subprocess

PROFILE = "debian13-amd64-headless"


def check(status, reason):
    return {"status": status, "reason": reason}


def host():
    release = platform.freedesktop_os_release()
    return {"id": release.get("ID", "unknown"), "version": release.get("VERSION_ID", "unknown"),
            "architecture": platform.machine(), "kernel": platform.release(), "system": platform.system()}


def doctor(cli, profile, env=None):
    """Require stable existing JSON (including expected nonzero for BLOCKED)."""
    try:
        run = subprocess.run([cli, "doctor", "--for", profile, "--json"], env=env,
                             capture_output=True, timeout=30, check=False)
        data = json.loads(run.stdout)
        if (not isinstance(data, dict) or type(data.get("schema")) is not int or data["schema"] != 1
                or data.get("profile") != profile
                or type(data.get("prerequisites_ok")) is not bool):
            return None
        rows = data["checks"]
        observed = {}
        for row in rows:
            name, status = row["id"], row["status"]
            if name in observed or status not in ("ok", "missing", "unsupported", "unknown"):
                return None
            observed[name] = status
        if (data["prerequisites_ok"] and run.returncode == 0 or
                not data["prerequisites_ok"] and run.returncode > 0):
            return data["prerequisites_ok"], observed
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        pass
    return None


def result_of_doctor(report):
    if report is None:
        return check("UNKNOWN", "doctor_report_unavailable")
    return check("PASS", "doctor_prerequisites_ok") if report[0] else check("BLOCKED", "doctor_prerequisites_missing")


def probe_loader(host_info, *, path=Path):
    """Check known absolute glibc interpreter under the current projection."""
    if host_info["system"] != "Linux" or host_info["architecture"] != "x86_64":
        return check("OUT_OF_SCOPE", "not_linux_x86_64_abi")
    # Bundle's existing inner /lib64 link targets usr/lib. On Debian the
    # host's /lib64 interpreter can be present while the projected one isn't.
    a = path("/lib64/ld-linux-x86-64.so.2")
    b = path("/usr/lib/ld-linux-x86-64.so.2")
    try:
        if a.is_file() and not b.is_file():
            return check("BLOCKED", "projected_lib64_loader_missing")
        if a.is_file() and b.is_file() and b.resolve().is_relative_to("/usr/lib"):
            return check("PASS", "projected_glibc_loader_present")
    except (OSError, RuntimeError):
        return check("UNKNOWN", "loader_layout_unreadable")
    return check("UNKNOWN", "declared_glibc_interpreter_not_confirmed")


def preflight(cli, *, env=None, host_info=None, loader=None):
    h = host() if host_info is None else host_info
    in_scope = (h["id"], h["version"], h["system"], h["architecture"]) == ("debian", "13", "Linux", "x86_64")
    pack, runtime = doctor(cli, "pack", env), doctor(cli, "run", env)
    # /dev/fuse is opened by the normal passive doctor; nothing is mounted.
    fuse = None if runtime is None else runtime[1].get("fuse")
    checks = {
        "host_profile": check("PASS", "debian_13_amd64")
            if in_scope else check("OUT_OF_SCOPE", "different_distribution_or_architecture"),
        "doctor_pack": result_of_doctor(pack),
        "fuse": check("PASS", "doctor_opened_fuse") if fuse == "ok" else
            check("BLOCKED", "doctor_fuse_missing_or_unavailable") if fuse in ("missing", "unsupported") else
            check("UNKNOWN", "doctor_fuse_unconfirmed"),
        "runtime_loader_layout": probe_loader(h) if loader is None else loader,
        "runtime_doctor": result_of_doctor(runtime),
    }
    runtime_checks = [checks[k]["status"] for k in ("runtime_loader_layout", "runtime_doctor", "fuse")]
    runtime_state = ("BLOCKED" if "BLOCKED" in runtime_checks else
                     "READY_FOR_SMOKE" if all(s == "PASS" for s in runtime_checks) else "UNKNOWN")
    return {"schema": 1, "profile": PROFILE, "host": h, "checks": checks,
            "packaging_status": checks["doctor_pack"]["status"] if in_scope else "BLOCKED",
            "runtime_status": runtime_state if in_scope else "UNKNOWN"}
