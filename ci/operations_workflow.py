"""Prepared-catalog and detached-retention checks within the adoption drill."""
import json
import os
from pathlib import Path
import shutil

from enterprise_ops_smoke import replacement_count, snapshot
from operations_drill import environment, json_file, require, run
from operations_evidence import RETENTION_CHECKS, digest


class WorkflowChecks:
    def __init__(self, adoption):
        self.a = adoption
        self.work = adoption.work
        self.legacy = environment(self.work / "comparison-legacy")
        self.current = environment(self.work / "comparison-prepared")
        self.retention = environment(self.work / "retention-original")
        self.fresh = environment(self.work / "retention-fresh")
        self.revoked = environment(self.work / "retention-revoked")
        self.report = adoption.report["prepared_workflow"]

    def initialize_trust(self, apps):
        a = self.a
        for tool, env, ids in ((a.baseline, self.legacy, apps), (a.consumer, self.current, apps),
                               (a.consumer, self.retention, apps[:1]), (a.consumer, self.fresh, apps[:1]),
                               (a.consumer, self.revoked, apps[:1])):
            for app in ids:
                a.cmd(tool, env, "trust", app, a.pub)

    @staticmethod
    def home(env):
        return Path(env["HOME"])

    @staticmethod
    def registry(env):
        return Path(env["XDG_DATA_HOME"]) / "bundle-store/registry.json"

    def rejected(self, env, *args, reason=None, absent=None, untouched=None):
        before = snapshot(self.home(env))
        proof = snapshot(untouched) if untouched else None
        output = absent if absent is not None else untouched
        parent = output.parent if output is not None else self.work
        parent_names = sorted(os.listdir(parent)) if parent.is_dir() else None
        r = run([self.a.consumer, *args], env, compatibility=True)
        require(r.returncode > 0 and (reason is None or reason in r.stderr)
                and snapshot(self.home(env)) == before
                and (absent is None or not os.path.lexists(absent))
                and (untouched is None or snapshot(untouched) == proof)
                and (sorted(os.listdir(parent)) if parent.is_dir() else None) == parent_names,
                "refusal_missing_or_persisted_changes")

    def prepare_args(self, channel, out, pin=None):
        return ("ops", "catalog", "prepare", self.a.cart, "--channel", channel,
                "--expected-manifest-sha256", pin or self.a.pin, "--policy", self.a.policy, out)

    @staticmethod
    def deploy_args(action, kit, policy, plan, pin=None):
        result = ("ops", "deploy", action, kit, "--policy", policy, "--plan", plan)
        return result if pin is None else (*result, "--expected-plan-sha256", pin)

    @staticmethod
    def measured(trace, channel, tool, env, *args):
        result = run([tool, *args], env)
        # Keep only a fixed operation/channel identifier, never raw paths/logs.
        trace.append(f"{channel}:{args[1]}_{args[2]}")
        return result.stdout

    @staticmethod
    def read_plan(path):
        return json.loads(path.read_bytes())

    def verify_preparation(self, channel, out, raw, legacy_plan):
        a = self.a
        kit, plan, review = out / "kit", out / "plan.json", out / "review.json"
        require({p.name for p in out.iterdir()} == {"kit", "plan.json", "review.json"}
                and raw == review.read_bytes(), "prepared_directory_or_review_changed")
        reviewed = json.loads(raw)
        require(reviewed == {"schema": 1, "scope": "local_deployment_preparation",
                            "channel": channel, "catalog_manifest_sha256": a.pin,
                            "policy_sha256": digest(a.policy), "kit_sha256": digest(kit / "kit.json"),
                            "plan_sha256": digest(plan), "apps": reviewed["apps"]},
                "prepared_review_binding_invalid")
        before = snapshot(self.home(self.current)), snapshot(out)
        # The RC7 CLI consumes these *newly prepared* children. Such checks are
        # independent diagnostics, not additional calls required of the RC8 operator.
        require(a.inspect(a.baseline, self.current, channel, kit, None) ==
                a.report["kit_sha256"][channel], "rc7_cannot_inspect_prepared_kit")
        replay = a.plan(a.baseline, self.current, kit, channel,
                        self.work / (channel + "-legacy-replay.json"), None)
        require(self.read_plan(replay) == self.read_plan(plan) == legacy_plan
                and before == (snapshot(self.home(self.current)), snapshot(out)),
                "prepared_plan_differs_from_rc7_or_changed_xdg")
        selected = ("a-stable" if channel == "stable" else "a-pilot", "b-shared")
        rows = [{**{k: action[k] for k in ("id", "action", "rollback")},
                 "digest": fixture["bundle_digest"], "publisher": fixture["publisher"],
                 "file_sha256": fixture["sha256"], "package_bytes": fixture["size_bytes"]}
                for action, fixture in zip(legacy_plan["actions"],
                                           (a.packages[label] for label in selected), strict=True)]
        require(reviewed["apps"] == rows, "prepared_review_application_set_differs")
        return kit, plan, reviewed["plan_sha256"]

    def compare_prepared_workflow(self):
        a = self.a
        steps = self.report["steps"] = {"legacy": [], "prepared": []}
        compat = self.report["rc7_compatibility"] = {}
        pins = self.report["plan_sha256"] = {}
        refusals = self.report["refusals"] = {}
        installed = self.report["installed"] = {"legacy": {}, "prepared": {}}
        before_pins = [a.pin_state(env) for env in (self.legacy, self.current)]
        for channel in ("stable", "pilot"):
            legacy_trace, new_trace = steps["legacy"], steps["prepared"]
            legacy_kit, legacy_path = (self.work / f"comparison-old-{channel}{suffix}"
                                       for suffix in ("-kit", "-plan.json"))
            old_home = snapshot(self.home(self.legacy))
            self.measured(legacy_trace, channel, a.baseline, self.legacy, "ops", "catalog",
                          "materialize", a.cart, "--channel", channel, "--expected-manifest-sha256",
                          a.pin, "--policy", a.policy, legacy_kit)
            legacy_inspect = json.loads(self.measured(
                legacy_trace, channel, a.baseline, self.legacy, "ops", "kit", "inspect",
                legacy_kit, "--policy", a.policy, "--json"))
            require(legacy_inspect["kit_sha256"] == a.report["kit_sha256"][channel],
                    "legacy_kit_changed")
            raw = self.measured(legacy_trace, channel, a.baseline, self.legacy, "ops", "deploy", "plan",
                                legacy_kit, "--policy", a.policy, "--json")
            legacy_path.write_bytes(raw)
            require(snapshot(self.home(self.legacy)) == old_home, "legacy_preparation_persisted_xdg")
            self.measured(legacy_trace, channel, a.baseline, self.legacy,
                          *self.deploy_args("apply", legacy_kit, a.policy, legacy_path))
            installed["legacy"][channel] = a.installed(a.baseline, self.legacy, channel)
            out = self.work / ("prepared-" + channel)
            new_home = snapshot(self.home(self.current))
            if channel == "stable":
                self.rejected(self.current, *self.prepare_args(channel, out, "0" * 64),
                              absent=out)
                inside = Path(self.current["XDG_STATE_HOME"]) / "prohibited-review"
                self.rejected(self.current, *self.prepare_args(channel, inside), absent=inside)
                refusals.update(wrong_manifest_sha256="PASS", output_under_xdg="PASS")
            raw = self.measured(new_trace, channel, a.consumer, self.current,
                                *self.prepare_args(channel, out))
            kit, plan, pin = self.verify_preparation(channel, out, raw, json.loads(legacy_path.read_bytes()))
            pins[channel] = pin
            compat[channel] = "PASS"
            self.rejected(self.current, *self.prepare_args(channel, out), untouched=out)
            apply = self.deploy_args("apply", kit, a.policy, plan, pin)
            self.rejected(self.current, *self.deploy_args("apply", kit, a.policy, plan, "0" * 64),
                          untouched=out)
            self.rejected(self.current, *self.deploy_args("apply", kit, a.policy,
                                                        self.work / "missing-plan.json", pin),
                          untouched=out)
            require(snapshot(self.home(self.current)) == new_home,
                    "prepared_workflow_persisted_xdg_before_apply")
            refusals.update(existing_output="PASS", wrong_plan_sha256="PASS", missing_plan="PASS")
            commit = lambda: self.measured(new_trace, channel, a.consumer, self.current, *apply)
            if channel == "pilot":
                # Change an actual precondition through the supported CLI, in
                # a private copy of the prepared recipient's XDG (not the
                # measured scenario's store). The valid hash still must fail.
                stale = environment(self.work / "comparison-stale-refusal")
                shutil.copytree(self.home(self.current), self.home(stale), dirs_exist_ok=True)
                shared_id = a.packages["b-shared"]["id"]
                a.cmd(a.consumer, stale, "app", "remove", shared_id)
                self.rejected(stale, *apply, reason=b"stale", untouched=out)
                require(replacement_count(self.registry(self.current), commit) == 1,
                        "prepared_pilot_not_one_registry_activation")
                refusals["stale_state"] = "PASS"
            else:
                commit()
            installed["prepared"][channel] = a.installed(a.consumer, self.current, channel)
        self.measured(legacy_trace, "rollback", a.baseline, self.legacy,
                      *self.deploy_args("rollback", legacy_kit, a.policy, legacy_path))
        installed["legacy"]["rollback"] = a.installed(a.baseline, self.legacy, "stable")
        require(digest(plan) == pin, "previously_approved_pilot_plan_changed")
        require(replacement_count(self.registry(self.current), lambda: self.measured(
                    new_trace, "rollback", a.consumer, self.current,
                    *self.deploy_args("rollback", kit, a.policy, plan))) == 1,
                "prepared_rollback_not_one_registry_activation")
        installed["prepared"]["rollback"] = a.installed(a.consumer, self.current, "stable")
        require(installed["legacy"] == installed["prepared"] == a.report["installed"],
                "measured_workflows_produced_different_objects")
        require(snapshot(a.cart) == a.pristine_cart
                and before_pins == [a.pin_state(env) for env in (self.legacy, self.current)],
                "compared_workflow_changed_catalog_or_publisher_pins")

    def active(self, env, app):
        a = self.a
        data = a.js(a.consumer, env, "ops", "inventory", "--verify", "--json")
        require(data["scope"] == "user" and len(data["apps"]) == 1
                and data["apps"][0]["id"] == app, "retention_inventory_scope_or_apps_differ")
        active = data["apps"][0]["active"]
        require(active["integrity"] == "ok" and active["trust"] == "trusted",
                "retention_active_is_not_verified")
        raw = a.cmd(a.consumer, env, "app", "path", app, "--null")
        require(raw.endswith(b"\0") and raw.count(b"\0") == 1, "retention_object_path_invalid")
        path = Path(os.fsdecode(raw[:-1]))
        return active["digest"], digest(path), path

    def profile(self, env, app):
        a = self.a
        return Path(a.js(a.consumer, env, "app", "info", app, "--json")["active"]["profile"])

    def grant(self, env, pkg):
        a = self.a
        permissions = a.js(a.consumer, env, "permissions", "--json", pkg)["permissions"]
        require(len(permissions) == 1 and permissions[0]["name"] == "network",
                "retention_permissions_fixture_invalid")
        return permissions[0]["granted"]

    def verify_detached_retention(self):
        a = self.a
        old, second = a.packages["a-stable"], a.packages["a-pilot"]
        app, env = old["id"], self.retention
        # A third signed revision of the same app comes from the same authorized
        # lab key; it is not part of either measured stable/pilot workload.
        payload = self.work / "fixture-AppDir"
        (payload / "marker").write_text("a-third-revision\n", encoding="utf-8")
        unsigned, third = self.work / "a-third.unsigned", self.work / "a-third.bundle"
        a.cmd(a.author, a.author_env, "pack", payload, app, "AppRun", unsigned, "network")
        a.cmd(a.author, a.author_env, "sign", unsigned, self.work / "synthetic-private-key.pem",
              "-o", third)
        info = a.js(a.author, a.author_env, "permissions", "--json", third)
        third_id, third_sha = info["sha256"], digest(third)
        require(info["id"] == app and info["publisher_sha256"] == old["publisher"]
                and third_id not in (old["bundle_digest"], second["bundle_digest"]),
                "retention_third_revision_identity_invalid")
        policy, denied = self.work / "retention-policy.json", self.work / "retention-denied.json"
        policy_record = {"schema": 1, "require_signed": True, "apps": [
            {"id": app, "digests": sorted([old["bundle_digest"], second["bundle_digest"], third_id]),
             "publishers": [old["publisher"]], "allowed_scopes": ["network"]}]}
        json_file(policy, policy_record)
        policy_record["apps"][0]["digests"].remove(old["bundle_digest"])
        json_file(denied, policy_record)

        def app_cmd(target_env, *args):
            return a.cmd(a.consumer, target_env, "app", *args)

        app_cmd(env, "install", old["path"])
        require(self.active(env, app)[:2] == (old["bundle_digest"], old["sha256"]),
                "retention_revision_a_invalid")
        a.cmd(a.consumer, env, "grant", old["path"], "network")
        original = self.profile(env, app)
        require(original.is_dir(), "retention_grant_did_not_create_profile")
        (original / "private-marker").write_text("do not transfer\n", encoding="utf-8")
        original_profile = snapshot(original)
        app_cmd(env, "update", app, second["path"], "--from", old["bundle_digest"])
        active_b = self.active(env, app)
        require(active_b[:2] == (second["bundle_digest"], second["sha256"]),
                "retention_revision_b_invalid")
        old_object = active_b[2].with_name(old["bundle_digest"])
        selection = self.work / "approved-retention-selection.json"
        selected = {"id": app, "slot": "previous", "digest": old["bundle_digest"],
                    "publisher": old["publisher"]}
        json_file(selection, {"schema": 1, "apps": [selected]})
        out = self.work / "retained-for-operator"

        def export_args(directory, current_policy, selected_path=selection):
            return ("ops", "kit", "export-installed", directory, "--policy", current_policy,
                    "--selection", selected_path)

        self.rejected(env, *export_args(out, denied), reason=b"policy", absent=out)
        wrong = self.work / "wrong-retention-selection.json"
        json_file(wrong, {"schema": 1, "apps": [dict(selected, slot="active")]})
        self.rejected(env, *export_args(out, policy, wrong), reason=b"slot", absent=out)
        before = snapshot(self.home(env))
        raw = a.cmd(a.consumer, env, *export_args(out, policy))
        kit = out / "kit"
        retained = kit / (old["bundle_digest"] + ".bundle")
        receipt = out / "retention.json"
        kit_sha = digest(kit / "kit.json")
        receipt_sha = digest(receipt)
        require(raw == receipt.read_bytes()
                and {p.name for p in out.iterdir()} == {"kit", "retention.json"}
                and {p.name for p in kit.iterdir()} == {"kit.json", retained.name}
                and json.loads(raw) == {"schema": 1, "scope": "installed_packages_only",
                    "selection_sha256": digest(selection), "policy_sha256": digest(policy),
                    "kit_sha256": kit_sha, "apps": [{**selected, "file": retained.name,
                        "package_bytes": old["size_bytes"], "file_sha256": old["sha256"]}]}
                and digest(retained) == digest(old_object) == old["sha256"]
                and not retained.samefile(old_object)
                and snapshot(self.home(env)) == before,
                "retention_copied_other_data_or_changed_active_state")
        self.rejected(env, *export_args(out, policy), untouched=out)
        exported = snapshot(out)
        app_cmd(env, "update", app, third, "--from", second["bundle_digest"])
        app_cmd(env, "gc")
        require(self.active(env, app)[:2] == (third_id, third_sha) and not old_object.exists()
                and snapshot(out) == exported and snapshot(original) == original_profile,
                "detached_revision_not_preserved_after_real_gc")
        for target_env in (self.fresh, self.revoked):
            app_cmd(target_env, "install", third)

        def plan_args(current_policy):
            return ("ops", "deploy", "plan", kit, "--policy", current_policy, "--json")

        self.rejected(env, *plan_args(denied), reason=b"policy", untouched=out)
        a.cmd(a.consumer, self.revoked, "untrust", app)
        self.rejected(self.revoked, *plan_args(policy), reason=b"revoked", untouched=out)
        revoked = self.work / "revoked-retention-selection.json"
        json_file(revoked, {"schema": 1, "apps": [dict(selected, slot="active", digest=third_id)]})
        never = self.work / "revoked-out"
        self.rejected(self.revoked, *export_args(never, policy, revoked), reason=b"revoked", absent=never)

        for role, target_env in (("original", env), ("fresh", self.fresh)):
            before = snapshot(self.home(target_env))
            audit = a.js(a.baseline, target_env, "ops", "kit", "inspect",
                         kit, "--policy", policy, "--json")
            plan_raw = a.cmd(a.consumer, target_env, *plan_args(policy))
            data = json.loads(plan_raw)
            actions = data["actions"]
            require(audit["kit_sha256"] == kit_sha and data["kit_sha256"] == kit_sha
                    and len(actions) == 1 and actions[0]["id"] == app and actions[0]["action"] == "update"
                    and actions[0]["before"]["active"]["digest"] == third_id
                    and actions[0]["after"]["active"]["digest"] == old["bundle_digest"]
                    and snapshot(self.home(target_env)) == before,
                    "retention_plan_changed_xdg_or_did_not_target_c_to_a")
            plan = self.work / ("retained-approved-" + role + ".json")
            plan.write_bytes(plan_raw)
            apply = self.deploy_args("apply", kit, policy, plan, digest(plan))
            self.rejected(target_env, *self.deploy_args("apply", kit, denied, plan, digest(plan)),
                          reason=b"policy", untouched=out)
            require(replacement_count(self.registry(target_env),
                                      lambda: a.cmd(a.consumer, target_env, *apply)) == 1
                    and self.active(target_env, app)[:2] == (old["bundle_digest"], old["sha256"]),
                    "retention_explicit_approved_recovery_failed")
        require(self.profile(env, app) == original and snapshot(original) == original_profile
                and self.grant(env, retained) is True and self.grant(self.fresh, retained) is False
                and not self.profile(self.fresh, app).exists()
                and snapshot(out) == exported,
                "retention_replicated_grants_or_profiles")
        self.report["retention"] = {
            "exported_sha256": digest(retained), "restored_original_sha256": self.active(env, app)[1],
            "restored_fresh_sha256": self.active(self.fresh, app)[1],
            "receipt_sha256": receipt_sha, "kit_sha256": kit_sha, "retained_bytes": retained.stat().st_size,
            "checks": dict.fromkeys(RETENTION_CHECKS, "PASS")}
