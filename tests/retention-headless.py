#!/usr/bin/env python3
"""Exercise signed installed-package retention with real local CLIs; no payload runs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import tempfile
import time

A, B = "org.example.RetentionA", "org.example.RetentionB"


def require(ok, detail):
    if not ok:
        raise RuntimeError(detail)


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def write(path, value):
    path.write_text(json.dumps(value, sort_keys=True), encoding="utf-8")
    return path


def snapshot(root):
    out = {}
    for path in sorted(root.rglob("*")):
        m = path.lstat()
        out[path.relative_to(root)] = (
            m.st_mode, m.st_ino, m.st_mtime_ns,
            sha(path) if stat.S_ISREG(m.st_mode) else None,
        )
    return out


class Fixture:
    def __init__(self, cli, root):
        self.cli, self.root = cli, root
        self.home = root / "home"
        self.env = self.environment(self.home)
        self.files = {}
        self.gates = []

    @staticmethod
    def environment(home):
        home.mkdir(mode=0o700)
        tmp = home.parent / ("tmp-" + home.name)
        tmp.mkdir(mode=0o700)
        env = dict(os.environ, HOME=str(home), TMPDIR=str(tmp), LC_ALL="C")
        for name in ("DATA", "STATE", "CONFIG", "CACHE", "RUNTIME"):
            env[f"XDG_{name}_HOME" if name != "RUNTIME" else "XDG_RUNTIME_DIR"] = str(home / name.lower())
        return env

    def command(self, *args, failure=None, env=None):
        result = subprocess.run(
            [self.cli, *args], env=env or self.env, capture_output=True, timeout=120)
        if failure is not None:
            require(result.returncode > 0 and failure in result.stderr and not result.stdout,
                    "missing expected refusal: " + result.stderr.decode(errors="replace"))
        else:
            require(result.returncode == 0, result.stderr.decode(errors="replace"))
        return result.stdout

    def result(self, *args, env=None):
        return json.loads(self.command(*args, env=env))

    def gate(self, label):
        self.gates.append(label)

    def prepare(self):
        key, self.pub = self.root / "synthetic.key", self.root / "synthetic.pub"
        subprocess.run(["/usr/bin/openssl", "genpkey", "-algorithm", "ED25519", "-out", key], check=True)
        subprocess.run(["/usr/bin/openssl", "pkey", "-in", key, "-pubout", "-out", self.pub], check=True)
        for app in (A, B):
            self.command("trust", app, self.pub)
        payload = self.root / "AppDir"
        payload.mkdir()
        shutil.copyfile("/usr/bin/true", payload / "AppRun")
        (payload / "AppRun").chmod(0o755)
        for name, app in (("A1", A), ("A2", A), ("A3", A), ("B1", B)):
            # No payload execution. The first package has a larger bundle to
            # ensure the fault test can stop a staging process before commit.
            with (payload / "marker").open("wb") as f:
                f.write(name.encode("ascii"))
                if name == "A1":
                    f.write(hashlib.shake_256(b"installed-retention-test").digest(8 << 20))
            raw, signed = self.root / (name + ".raw"), self.root / (name + ".signed")
            self.command("pack", payload, app, "AppRun", raw, "network")
            self.command("sign", raw, key, "-o", signed)
            p = self.result("permissions", "--json", signed)
            self.files[name] = (signed, p["sha256"], p["publisher_sha256"], app)
        self.policy = self.policy_file("policy.json", ("A1", "A2", "A3"))
        self.deny_a1 = self.policy_file("current-denies-earliest.json", ("A2", "A3"))
        self.command("app", "install", self.files["A1"][0])
        self.command("app", "install", self.files["B1"][0])
        self.a1_path, self.b1_path = self.path(A), self.path(B)
        store = self.a1_path.parent.parent
        self.registry = store / "registry.json"
        self.profile(A, "A1")
        self.profile(B, "B1")

    def policy_file(self, name, variants):
        return write(self.root / name, {"schema": 1, "require_signed": True, "apps": [
            {"id": app, "digests": [self.files[v][1] for v in revisions],
             "publishers": [self.files[revisions[0]][2]], "allowed_scopes": ["network"]}
            for app, revisions in ((A, variants), (B, ("B1",)))]})

    def row(self, name, slot="active"):
        _, digest, publisher, app = self.files[name]
        return {"id": app, "slot": slot, "digest": digest, "publisher": publisher}

    def profile(self, app, version):
        self.command("grant", self.path(app), "network")
        base = self.home / "state" / "bundle" / self.files[version][1]
        for kind in ("data", "config", "cache"):
            (base / kind).mkdir(mode=0o700)
            (base / kind / "synthetic").write_text(version + kind, encoding="utf-8")
        return base

    def path(self, app, env=None):
        raw = self.command("app", "path", app, "--null", env=env)
        require(raw.endswith(b"\0") and raw.count(b"\0") == 1, "unexpected installed path response")
        return Path(os.fsdecode(raw[:-1]))

    def select(self, name, rows):
        return write(self.root / name, {"schema": 1, "apps": rows})

    def export_args(self, out, selection, policy=None):
        return ("ops", "kit", "export-installed", out, "--policy", policy or self.policy,
                "--selection", selection)

    def plan(self, kit, name, policy=None, *, env=None):
        path = self.root / name
        path.write_bytes(self.command("ops", "deploy", "plan", kit, "--policy", policy or self.policy,
                                      "--json", env=env))
        return path

    def apply(self, kit, plan, *, policy=None, env=None):
        self.command("ops", "deploy", "apply", kit, "--policy", policy or self.policy,
                     "--plan", plan, env=env)

    def interrupt_staging(self, out, selection, concurrent, *, refusal):
        child = subprocess.Popen([self.cli, *self.export_args(out, selection)], env=self.env,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        stopped = False
        try:
            until = time.monotonic() + 35
            while time.monotonic() < until and child.poll() is None:
                stages = list(self.root.glob(".bundle-envelope-*"))
                if any((stage / "kit").is_dir() for stage in stages):
                    child.send_signal(signal.SIGSTOP)
                    _, status = os.waitpid(child.pid, os.WUNTRACED)
                    require(os.WIFSTOPPED(status), "retention did not enter stopped staging checkpoint")
                    stopped = True
                    require(all(not (stage / "retention.json").exists() for stage in stages),
                            "missed staging checkpoint before commit")
                    break
                time.sleep(0.002)
            require(stopped, "could not observe a staging checkpoint")
            concurrent()
            child.send_signal(signal.SIGCONT)
            stopped = False
            stdout, stderr = child.communicate(timeout=120)
            refusals = refusal if isinstance(refusal, tuple) else (refusal,)
            require(child.returncode > 0 and any(r in stderr for r in refusals) and not stdout,
                    "staged export did not reject concurrent change: " + stderr.decode(errors="replace"))
        finally:
            if stopped:
                child.send_signal(signal.SIGCONT)
            if child.poll() is None:
                child.kill()
                child.communicate(timeout=20)

    def exercise(self):
        self.prepare()
        a1, b1 = self.row("A1"), self.row("B1")
        good = self.select("selection.json", [a1, b1])
        retained = self.root / "retained-original"
        kit = retained / "kit"
        before = snapshot(self.home)
        raw = self.command(*self.export_args(retained, good))
        receipt = json.loads(raw)
        require(raw == (retained / "retention.json").read_bytes(), "receipt bytes differ from published evidence")
        require(receipt["policy_sha256"] == sha(self.policy) and receipt["selection_sha256"] == sha(good)
                and receipt["kit_sha256"] == sha(kit / "kit.json"), "receipt identities differ")
        repeated = self.root / "retained-repeated"
        require(self.command(*self.export_args(repeated, good)) == raw, "retention is not deterministic")
        require(snapshot(self.home) == before, "export modified logical XDG/store/profile state")
        require(set(p.name for p in retained.iterdir()) == {"kit", "retention.json"}
                and set(p.name for p in kit.iterdir()) == {"kit.json", *(r["file"] for r in receipt["apps"])},
                "retention exported extra files")
        for row, selected, name, installed in zip(receipt["apps"], (a1, b1), ("A1", "B1"),
                                                   (self.a1_path, self.b1_path), strict=True):
            expected = {key: row[key] for key in selected}
            saved = kit / row["file"]
            require(expected == selected and sha(saved) == sha(installed) == sha(self.files[name][0])
                    == row["file_sha256"], "package bytes or receipt identity differ")
            require(saved.stat().st_ino != installed.stat().st_ino and saved.stat().st_nlink == 1
                    and saved.stat().st_size == row["package_bytes"] and stat.S_IMODE(saved.stat().st_mode) == 0o400,
                    "stored package was linked rather than independently retained")
        require(all(stat.S_IMODE(p.stat().st_mode) == mode for p, mode in (
            (retained, 0o700), (kit, 0o700), (retained/"retention.json", 0o400), (kit/"kit.json", 0o400))),
            "retention modes are not private")
        require(self.result("ops", "kit", "inspect", kit, "--policy", self.policy, "--json")["kit_sha256"]
                == receipt["kit_sha256"], "output is not an existing verified deploy kit")
        self.gate("independent_deterministic_byte_exact_kit_and_receipt")

        bad = self.root / "must-not-exist"
        for i, (rows, reason) in enumerate((
            ([self.row("A1", "previous")], b"slot differs"),
            ([{**a1, "publisher": "0"*64}], b"slot differs"),
            ([{**a1, "digest": "0"*64}], b"slot differs"),
            ([a1, a1], b"unique sorted"),
            ([b1, a1], b"unique sorted"),
            ([{**a1, "slot": "*"}], b"retention selection field"),
            ([{**a1, "extra": "path"}], b"retention selection field"),
        )):
            self.command(*self.export_args(bad, self.select(f"bad-{i}.json", rows)), failure=reason)
        duplicate = self.root / "duplicate-field.json"
        duplicate.write_text(good.read_text().replace('"schema": 1', '"schema": 1, "schema": 1'), encoding="utf-8")
        self.command(*self.export_args(bad, duplicate), failure=b"retention selection field")
        self.command(*self.export_args(bad, good, self.deny_a1), failure=b"policy rejects")
        self.command(*self.export_args(retained, good), failure=b"output already exists")
        unqualified = self.root / "selection-link.json"
        unqualified.symlink_to(good)
        self.command(*self.export_args(bad, unqualified), failure=b"regular local JSON")
        self.command(*self.export_args(bad, good), failure=b"outside resolved XDG",
                     env=dict(self.env, TMPDIR=str(self.home/"state")))
        alias = self.root / "alias"
        alias.symlink_to(self.home)
        self.command(*self.export_args(alias/"data"/"bundle-store"/"disallowed", good), failure=b"outside resolved XDG")
        require(not (self.home / "data" / "bundle-store" / "disallowed").exists()
                and not bad.exists() and snapshot(self.home) == before,
                "refusal changed or published state")
        self.gate("bad_selection_wrong_slot_identity_policy_xdg_alias_and_no_overwrite_refused")

        self.command("untrust", A)
        self.command(*self.export_args(bad, good), failure=b"revoked")
        self.command("trust", A, self.pub)
        self.gate("revoked_publisher_refused")
        # A1 remains reachable as previous, so the initial selected FD remains
        # readable but the final active-slot recheck must refuse this export.
        self.interrupt_staging(
            bad, good, lambda: self.command("app", "update", A, self.files["A2"][0]),
            refusal=b"selected installed slot differs")
        require(not bad.exists(), "stale-install export published")
        self.gate("concurrent_active_slot_rotation_refused_with_original_still_reachable")

        old = self.select("previous.json", [self.row("A1", "previous"), b1])
        prev_receipt = self.result(*self.export_args(self.root/"retained-previous", old))
        require(prev_receipt["apps"][0]["slot"] == "previous", "previous slot provenance missing")
        raw_selection = old.read_bytes()
        self.interrupt_staging(bad, old, lambda: old.write_bytes(raw_selection+b"\n"),
                               refusal=b"selection bytes changed")
        old.write_bytes(raw_selection)
        self.gate("previous_slot_export_and_concurrent_selection_bytes_refused")

        def race_policy():
            self.policy.write_bytes(self.policy.read_bytes()+b"\n")

        original_policy = self.policy.read_bytes()
        self.interrupt_staging(bad, old, race_policy, refusal=b"policy changed")
        self.policy.write_bytes(original_policy)
        self.gate("concurrent_exact_policy_bytes_change_refused")

        def occupation():
            bad.mkdir(mode=0o700)
            (bad/"owned").write_text("do not clobber", encoding="utf-8")

        self.interrupt_staging(bad, old, occupation, refusal=b"File exists")
        require([p.name for p in bad.iterdir()]==["owned"]
                and (bad/"owned").read_text(encoding="utf-8")=="do not clobber",
                "concurrent destination was overwritten")
        shutil.rmtree(bad)
        self.gate("concurrent_destination_refused_no_replace")

        def rotate_and_collect():
            self.command("app", "update", A, self.files["A3"][0])
            self.command("app", "gc")

        self.interrupt_staging(
            bad, old, rotate_and_collect,
            refusal=(b"kit input changed", b"source changed", b"slot differs"),
        )
        self.profile(A, "A3")
        require(not bad.exists(), "stale export published after GC")
        require(not self.a1_path.exists() and sha(kit/receipt["apps"][0]["file"])==receipt["apps"][0]["file_sha256"],
                "GC did not drop the old store object or disturbed the separate media")
        self.command(*self.export_args(bad, old), failure=b"slot differs")
        registry_c = self.registry.read_bytes()
        self.command("ops", "deploy", "plan", kit, "--policy", self.deny_a1, "--json", failure=b"policy rejects")
        self.command("untrust", A)
        self.command("ops", "deploy", "plan", kit, "--policy", self.policy, "--json", failure=b"revoked")
        self.command("trust", A, self.pub)
        require(self.registry.read_bytes()==registry_c, "denied recovery changed activation")
        self.gate("gc_drops_old_installed_bytes_media_survives_policy_and_revocation_gate_recovery")

        state = snapshot(self.home/"state")
        plan = self.plan(kit, "reviewed-recovery-plan.json")
        actions = json.loads(plan.read_bytes())["actions"]
        require([a["action"] for a in actions] == ["update", "noop"]
                and actions[0]["before"]["active"]["digest"] == self.files["A3"][1]
                and actions[0]["after"]["active"]["digest"] == self.files["A1"][1]
                and self.registry.read_bytes()==registry_c, "recovery plan is not C→A plus B no-op")
        self.apply(kit, plan)
        require(sha(self.path(A)) == sha(self.files["A1"][0]) == sha(kit / receipt["apps"][0]["file"])
                and self.path(B) == self.b1_path and snapshot(self.home/"state")==state,
                "fresh apply changed unrelated profiles/grants or installed wrong bytes")
        self.gate("fresh_explicit_plan_c_to_a_plus_noop_b_preserves_profiles_and_grants")

        new_home = self.root/"new-home"
        new_env = self.environment(new_home)
        self.command(*self.export_args(bad, good), failure=b"no installed application registry", env=new_env)
        require(not snapshot(new_home) and not bad.exists(), "empty store was created by retention")
        for app in (A, B):
            self.command("trust", app, self.pub, env=new_env)
        new_before = snapshot(new_home/"state")
        self.apply(kit, self.plan(kit, "second-host-plan.json", env=new_env), env=new_env)
        require(sha(self.path(A, new_env)) == sha(self.files["A1"][0])
                and snapshot(new_home/"state")==new_before
                and not (new_home/"state"/"bundle"/self.files["A1"][1]).exists(),
                "new XDG installation imported a profile or granted permissions")
        require(not list(self.root.glob(".bundle-envelope-*")), "refusals left private staged copies")
        self.gate("separate_xdg_same_package_bytes_no_profile_or_grants_imported")
        return {
            "schema": 1, "status": "PASS", "synthetic": True, "cli_sha256": sha(self.cli),
            "scope": "local_headless_no_payload_execution", "passed_gates": self.gates,
            "regular_package_bytes": sum(row["package_bytes"] for row in receipt["apps"]),
            "retention_json_bytes": len(raw), "kit_json_bytes": (kit/"kit.json").stat().st_size,
        }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("cli", type=Path)
    p.add_argument("--report", type=Path)
    args = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="bundle-installed-retention-") as directory:
        report = Fixture(args.cli.resolve(strict=True), Path(directory)).exercise()
    if args.report:
        with args.report.open("x", encoding="utf-8") as f:
            json.dump(report, f, sort_keys=True, indent=2)
            f.write("\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
