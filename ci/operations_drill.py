#!/usr/bin/env python3
"""Cross-version operations drill using fresh synthetic data; no payload is executed."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from enterprise_ops_smoke import replacement_count, snapshot
from operations_evidence import APPS, ROLES, STAGES, UNEXERCISED, digest, identity, stamp, write_json


class InvariantFailure(ValueError):
    pass


def require(condition, code):
    if not condition:
        raise InvariantFailure(code)


def environment(home):
    home.mkdir(mode=0o700)
    env = dict(os.environ, HOME=str(home), LC_ALL="C")
    for name in ("DATA", "STATE", "CACHE", "CONFIG", "RUNTIME"):
        env[f"XDG_{name}_{'DIR' if name == 'RUNTIME' else 'HOME'}"] = str(home / name.lower())
    for variable in ("DBUS_SESSION_BUS_ADDRESS", "DISPLAY", "WAYLAND_DISPLAY", "BUNDLE_TEST_HOLD_SOURCE_PROFILE"):
        env.pop(variable, None)
    return env


def run(command, env, *, failed=None, compatibility=False):
    process = subprocess.run(command, env=env, capture_output=True, timeout=120)
    if failed is not None:
        require(process.returncode > 0 and failed in process.stderr, "wrong_or_missing_expected_refusal")
    elif process.returncode != 0 and not compatibility:
        # Raw diagnostics and command paths are local and deliberately not retained.
        raise InvariantFailure("local_command_failed")
    return process


def js(cli, env, *args):
    return json.loads(run([cli, *args], env).stdout)


def json_file(path, value):
    path.write_text(json.dumps(value, sort_keys=True) + "\n", encoding="utf-8")


class Drill:
    def __init__(self, previous, candidate, work, report):
        self.ol = previous
        self.nl = candidate
        self.work = work
        self.report = report
        self.home = work / "test-home"
        self.env = environment(self.home)
        self.registry = self.home / "data/bundle-store/registry.json"
        self.pub = work / "operator.pub.pem"
        self.policy = work / "policy.json"
        self.kits = {role: work / role for role in ROLES}
        self.apps = {}

    def cli(self, tool, *args, failed=None):
        return run([tool, *args], self.env, failed=failed)

    def kit_file(self, role, app):
        return self.kits[role] / f'{self.apps[role][app]["digest"]}.bundle'

    def active(self, cli=None, env=None):
        cli = cli or self.nl
        env = env or self.env
        report = js(cli, env, "app", "audit", "--json")
        require(report["schema"] == 1, "unexpected_audit_schema")
        require(all(a["active"]["integrity"] == "ok" and a["active"]["trust"] == "trusted"
                    for a in report["apps"]), "audit_requires_verified_and_trusted_active")
        return {r["id"]: r["active"]["digest"] for r in report["apps"]}

    def want(self, role):
        return {app: row["digest"] for app, row in self.apps[role].items()}

    def profile(self, cli, app, env=None):
        info = js(cli, env or self.env, "app", "info", app, "--json")
        return Path(info["active"]["profile"])

    def permissions(self, cli, bundle, env=None):
        data = js(cli, env or self.env, "permissions", "--json", bundle)
        require(len(data["permissions"]) == 1 and data["permissions"][0]["name"] == "network",
                "fixture_permissions_differ")
        return data["permissions"][0]["granted"]

    def fixtures(self):
        key = self.work / "operator.pem"
        run(["/usr/bin/openssl", "genpkey", "-algorithm", "ED25519", "-out", key], self.env)
        run(["/usr/bin/openssl", "pkey", "-in", key, "-pubout", "-out", self.pub], self.env)
        appdir = self.work / "AppDir"
        appdir.mkdir()
        shutil.copyfile("/usr/bin/true", appdir / "AppRun")
        (appdir / "AppRun").chmod(0o755)
        for app in APPS:
            self.cli(self.ol, "trust", app, self.pub)
        for role, cli in (("previous", self.ol), ("candidate", self.nl)):
            kit = self.kits[role]
            kit.mkdir()
            rows = {}
            sums = {}
            for app in APPS:
                raw = self.work / f"{role}-{app}.unsigned"
                signed = self.work / f"{role}-{app}.signed"
                (appdir / "note").write_text(f"controlled synthetic fixture {role} {app}\n", encoding="utf-8")
                self.cli(cli, "pack", appdir, app, "AppRun", raw, "network")
                self.cli(cli, "sign", raw, key, "-o", signed)
                self.cli(cli, "verify", signed)
                observed = js(cli, self.env, "permissions", "--json", signed)
                require(observed["id"] == app, "package_identity_differ")
                named = kit / f'{observed["sha256"]}.bundle'
                signed.rename(named)
                rows[app] = {"id": app, "digest": observed["sha256"], "publisher": observed["publisher_sha256"]}
                sums[app] = digest(named)
            self.apps[role] = rows
            self.report["fixtures_sha256"][role] = sums
            json_file(kit / "kit.json", {"schema": 1, "apps": list(rows.values())})
        json_file(self.policy, {"schema": 1, "require_signed": True, "apps": [
            {"id": app, "digests": [self.apps[role][app]["digest"] for role in ROLES],
             "publishers": [self.apps["previous"][app]["publisher"]], "allowed_scopes": ["network"]}
            for app in APPS]})

    def previous_install_inventory_backup(self):
        self.fixtures()
        for app in APPS:
            self.cli(self.ol, "app", "install", self.kit_file("previous", app))
        require(self.active(self.ol) == self.want("previous"), "previous_cli_active_set_differs")
        before = snapshot(self.home)
        observed = js(self.nl, self.env, "ops", "inventory", "--json", "--verify")
        require(observed["scope"] == "user" and
                {row["id"]: row["active"]["digest"] for row in observed["apps"]} == self.want("previous")
                and snapshot(self.home) == before, "candidate_inventory_changed_previous_state")
        self.cli(self.ol, "grant", self.kit_file("previous", APPS[0]), "network")
        old = self.profile(self.ol, APPS[0])
        for name in ("data", "config", "cache"):
            (old / name).mkdir()
            (old / name / "note").write_text(f"synthetic-{name}\n", encoding="utf-8")
        self.backup = self.work / "transfer-backup"
        self.cli(self.ol, "app", "backup-data", APPS[0], self.backup)
        require({p.name for p in self.backup.iterdir()} == {"backup.json", "data", "config"}
                and self.backup.stat().st_mode & 0o777 == 0o700, "backup_not_private_or_has_unapproved_fields")
        self.report["measurements"]["backup_regular_file_bytes"] = sum(
            p.stat().st_size for p in self.backup.rglob("*") if p.is_file()
        )

    def plan(self, filename):
        candidate = self.kits["candidate"]
        home_before, kit_before = snapshot(self.home), snapshot(candidate)
        raw = self.cli(self.nl, "ops", "deploy", "plan", candidate, "--policy", self.policy, "--json").stdout
        report = json.loads(raw)
        rows = report["actions"]
        require(report["schema"] == 1 and [a["id"] for a in rows] == list(APPS)
                and all(a["action"] == "update" and a["rollback"] == "eligible" for a in rows),
                "wrong_plan_or_rollback_policy")
        require(home_before == snapshot(self.home) and kit_before == snapshot(candidate),
                "plan_changed_persistent_state")
        path = self.work / filename
        path.write_bytes(raw)
        return path

    def action(self, verb, plan, failed=None):
        self.cli(self.nl, "ops", "deploy", verb, self.kits["candidate"],
                 "--policy", self.policy, "--plan", plan, failed=failed)

    def reject_incomplete_and_stale(self):
        plan = self.plan("initial-plan.json")
        raw = self.registry.read_bytes()
        missing = self.kit_file("candidate", APPS[-1])
        held = self.work / "held-package"
        missing.rename(held)
        try:
            self.action("apply", plan, failed=b"No such file")
            require(self.registry.read_bytes() == raw and self.active() == self.want("previous"),
                    "incomplete_kit_changed_activation")
        finally:
            held.rename(missing)
        self.cli(self.nl, "app", "update", APPS[0], self.kit_file("candidate", APPS[0]))
        intervening = self.active()
        raw = self.registry.read_bytes()
        self.action("apply", plan, failed=b"stale deployment plan")
        require(self.registry.read_bytes() == raw and self.active() == intervening, "stale_plan_changed_activation")
        self.cli(self.nl, "app", "rollback", APPS[0])
        require(self.active() == self.want("previous"), "controlled_transition_not_reset")

    def old_compatibility(self, stage, role):
        home_before = snapshot(self.home)
        result = run([self.ol, "app", "audit", "--json"], self.env, compatibility=True)
        if result.returncode == 0:
            # Do not run the ordinary legacy list/permission mutations as a probe.
            audit = json.loads(result.stdout)
            require(audit["schema"] == 1 and
                    {a["id"]: a["active"]["digest"] for a in audit["apps"]} == self.want(role) and
                    all(a["active"]["integrity"] == "ok" and a["active"]["trust"] == "trusted"
                        for a in audit["apps"]), "legacy_observed_incorrect_state")
            status = "verified_read"
        else:
            require(result.returncode > 0 and b"unsupported app registry version" in result.stderr
                    and not result.stdout, "legacy_failed_without_documented_refusal")
            status = "safe_refusal_unsupported_registry"
        require(snapshot(self.home) == home_before, "legacy_read_mutated_state")
        self.report["legacy"][stage] = status

    def candidate_offline_plan_and_apply(self):
        self.approved = self.plan("approved-plan.json")
        old_profile = self.profile(self.ol, APPS[0])
        before = snapshot(old_profile)
        count = replacement_count(self.registry, lambda: self.action("apply", self.approved))
        require(count == 1 and self.active() == self.want("candidate"), "apply_not_atomic_revision_set")
        policy = js(self.nl, self.env, "ops", "policy", "check", "--policy", self.policy, "--verify", "--json")
        require(policy["status"] == "pass", "candidate_policy_failed")
        for app in APPS:
            exact = self.cli(self.nl, "app", "path", app, "--null").stdout
            require(exact.endswith(b"\0") and exact.count(b"\0") == 1, "invalid_installed_path_response")
            installed = Path(os.fsdecode(exact[:-1]))
            package = self.kit_file("candidate", app)
            require(digest(installed) == self.report["fixtures_sha256"]["candidate"][app] == digest(package),
                    "approved_payload_bytes_differ")
            require(not self.permissions(self.nl, package), "revision_inherited_grants")
        require(snapshot(old_profile) == before and not self.profile(self.nl, APPS[0]).exists(),
                "apply_changed_or_created_profile")
        applied = self.registry.read_bytes()
        self.action("apply", self.approved)
        require(self.registry.read_bytes() == applied, "repeated_apply_changed_history")
        self.old_compatibility("after_apply", "candidate")

    def rollback_verified(self):
        count = replacement_count(self.registry, lambda: self.action("rollback", self.approved))
        require(count == 1 and self.active() == self.want("previous"), "rollback_not_atomic_revision_set")
        journal = json.loads(self.registry.read_bytes())
        require(all(journal["apps"][app]["previous"]["digest"] == self.want("candidate")[app] for app in APPS),
                "rollback_history_missing_candidate")
        previous = self.kit_file("previous", APPS[0])
        require(self.permissions(self.nl, previous), "rollback_lost_existing_grant")
        require((self.profile(self.nl, APPS[0]) / "data/note").read_bytes() == b"synthetic-data\n",
                "rollback_lost_original_profile")

    def same_revision_recovery(self):
        recovered = self.work / "recovery-home"
        env = environment(recovered)
        app = APPS[0]
        old = self.kit_file("previous", app)
        for args in (("trust", app, self.pub), ("app", "install", old)):
            run([self.nl, *args], env)
        profile = self.profile(self.nl, app, env)
        require(not self.permissions(self.nl, old, env) and not profile.exists(),
                "read_only_permission_check_created_profile")
        run([self.nl, "app", "restore-data", app, self.backup], env)
        require({p.name for p in profile.iterdir()} == {"data", "config"}
                and all((profile / name / "note").read_bytes() == (self.backup / name / "note").read_bytes()
                        for name in ("data", "config")), "restored_data_or_scope_differs")
        require(not self.permissions(self.nl, old, env)
                and self.active(self.nl, env) == {app: self.want("previous")[app]}, "recovery_revision_or_grants_differ")

    def previous_cli_compatibility(self):
        require("after_apply" in self.report["legacy"], "missing_old_cli_apply_observation")
        self.old_compatibility("after_rollback", "previous")

    def execute(self):
        for stage in (STAGES[0], STAGES[2], STAGES[1], *STAGES[3:]):
            start = time.monotonic_ns()
            try:
                getattr(self, stage)()
            except (OSError, RuntimeError, ValueError, TypeError, KeyError, IndexError, subprocess.SubprocessError) as err:
                # Only fixed programmer-created labels can enter the record.
                allowed = str(err) if isinstance(err, InvariantFailure) else "operation_invariant_or_local_io"
                self.report["failure"] = {"stage": stage, "code": allowed}
                self.report["stages"][stage] = "FAIL"
                return False
            finally:
                self.report["measurements"]["stage_ms"][stage] = (time.monotonic_ns() - start) // 1_000_000
            self.report["stages"][stage] = "PASS"
        return True


def main():
    old, old_repo, new, new_repo = [Path(p).resolve() for p in sys.argv[1:5]]
    output = Path(os.path.abspath(sys.argv[5]))
    try:
        require(not output.exists(), "report_already_exists")
        parameters = identity(old, old_repo, new, new_repo)
    except (OSError, RuntimeError, ValueError, KeyError, IndexError, subprocess.SubprocessError):
        print("FAIL: invalid distinct tools/source or report already exists", file=sys.stderr)
        return 1
    report = {"schema": 1, "identity": parameters, "started_at": stamp(), "finished_at": None,
              "stages": dict.fromkeys(STAGES, "NOT_RUN"), "not_run": dict.fromkeys(UNEXERCISED, "NOT_RUN"),
              "fixtures_sha256": {}, "legacy": {},
              "measurements": {"stage_ms": {}, "backup_regular_file_bytes": None}, "failure": None}
    with tempfile.TemporaryDirectory(prefix="bundle-headless-drill-") as directory:
        ok = Drill(old, new, Path(directory), report).execute()
    report["finished_at"] = stamp()
    try:
        write_json(output, report)
    except OSError:
        print("FAIL: report could not be written without replacement", file=sys.stderr)
        return 1
    print("PASS: operations drill" if ok else "FAIL: " + report["failure"]["stage"])
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
