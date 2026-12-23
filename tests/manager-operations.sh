#!/usr/bin/env bash
# Qt widget -> fixed sibling cli contract. All writes outside the widget are
# fixture construction in a private temporary directory. Never run a payload.
set -euo pipefail
umask 077
[[ $# -ge 1 && $# -le 2 && $(id -u) != 0 ]] || { echo 'Usage: manager-operations.sh CLI [GUI-BIN-DIR] (unprivileged)' >&2; exit 2; }
cli=$(realpath -- "$1")
bin=$(realpath -- "${2:-${cli%/*}}")
python3 - "$cli" "$bin" <<'PY'
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess as sp
import sys
import tempfile

cli = Path(sys.argv[1])
build = Path(sys.argv[2])
def ck(ok, message):
    if not ok:
        raise SystemExit(message)

with tempfile.TemporaryDirectory(prefix="bundle-operator-") as tmp:
    w = Path(tmp)
    me = w/"disposable-home"
    me.mkdir()
    env = {**os.environ, "HOME": str(me), "XDG_DATA_HOME": str(me/"data"),
           "XDG_STATE_HOME": str(me/"state"), "XDG_CACHE_HOME": str(me/"cache"),
           "XDG_CONFIG_HOME": str(me/"config"), "XDG_RUNTIME_DIR": str(me/"runtime"),
           "QT_QPA_PLATFORM":"offscreen"}
    Path(env["XDG_RUNTIME_DIR"]).mkdir(mode=0o700)
    def run(*argv, check=True, config=env):
        return sp.run([str(arg) for arg in argv], cwd=w, env=config, check=check, stdout=sp.PIPE, timeout=90)
    def cmd(*args):
        return run(cli, *args).stdout
    for name in ("synthetic", "real", "missing"):
        (w/name).mkdir()
        shutil.copy2(build/"operations-test", w/name/"operations-test")
    shutil.copy2(build/"operations-test", w/"synthetic/bundle")
    for name in ("bundle","bundle-runtime"):
        shutil.copy2(cli.parent/name, w/"real"/name)
    def filehash(f):
        with f.open("rb") as data:
            return hashlib.file_digest(data,"sha256").hexdigest()
    for name in ("bundle","bundle-runtime"):
        ck(filehash(w/"real"/name) == filehash(cli.parent/name), "CLI pair did not match")
    print("Offscreen CLI pair:", filehash(w/"real/bundle"), filehash(w/"real/bundle-runtime"), flush=True)
    scratch=w/"verifier-scratch"; scratch.mkdir(mode=0o700)
    env["TMPDIR"]=str(scratch)
    run(w/"synthetic/operations-test", "synthetic", config={**env,"OPS_TEST_TMP_PARENT":str(scratch)})
    # A working clone named 'bundle' on PATH and in cwd must not be used if
    # the manager's fixed sibling is missing.
    with_path = {**env, "PATH": str(w/"synthetic") + os.pathsep + env.get("PATH","")}
    shutil.copy2(w/"synthetic/bundle", w/"bundle")
    run(w/"missing/operations-test", "missing-cli", config=with_path)
    manager=build/"bundle-manager"
    ck(b"--operations" in run(manager,"--help").stdout,"flag absent")
    ck(run(manager,"--operations","not-a-package",check=False).returncode==2,"operator accepted FILE")
    run(w/"real/operations-test","warmup")  # Qt font caches are not application data.

    appid = "org.example.Operator"
    payload = w/"payload"; payload.mkdir()
    # Non-script, inert fixture; the test never invokes the entry point.
    (payload/"Notes").write_bytes(b"fixture, not a program\n")
    (payload/"Notes").chmod(0o700)
    run("/usr/bin/openssl","genpkey","-algorithm","ED25519","-out","fixture.key")
    run("/usr/bin/openssl","pkey","-in","fixture.key","-pubout","-out","fixture.pem")
    cmd("trust",appid,"fixture.pem")
    digests=[]; pub=None
    for i in (1,2):
        (payload/"version").write_text(str(i))
        cmd("pack",payload,appid,"Notes",f"unsigned-{i}")
        cmd("sign",f"unsigned-{i}","fixture.key","-o",f"signed-{i}")
        rows=cmd("inspect",f"signed-{i}").decode().splitlines()
        digests.append(rows[0].removeprefix("sha256="))
        pub=rows[1].removeprefix("publisher-sha256=")
    policy=w/"Политика 1.json"
    policy.write_text(json.dumps({"schema":1,"require_signed":True,
                        "apps":[{"id":appid,"digests":sorted(digests),"publishers":[pub],"allowed_scopes":[]}]})+"\n")
    kits=[w/f"Комплект {i}" for i in (1,2)]
    for i,k in enumerate(kits,1):
        cmd("ops","kit","build",k,"--policy",policy,"--",f"signed-{i}")
        (k/"review.json").write_text("not authoritative\n")
    def snapshot():
        # Entire disposable HOME/XDG plus both kits & selected policy, contents,
        # mode, mtime incl directories. No atime assertions for read operations.
        def stamp(p):
            s=p.lstat()
            if stat.S_ISREG(s.st_mode): content=filehash(p)
            elif stat.S_ISLNK(s.st_mode): content=os.readlink(p)
            else: content=None
            return s.st_mode,s.st_mtime_ns,content
        return {str(p.relative_to(w)):stamp(p) for root in (me,policy,*kits)
                for p in (root,*sorted(root.rglob("*")))}
    def phase(index, registry, action):
        kit=kits[index]
        plan = (cmd("ops","deploy","plan",kit,"--policy",policy,"--json") if action!="none" else b"")
        ck(not plan or (plan.endswith(b"\n") and json.loads(plan)["actions"][0]["action"]==action),
           "unexpected reference plan")
        before=snapshot()
        run(w/"real/operations-test","real",kit,policy,hashlib.sha256(plan).hexdigest(),registry,action,appid)
        ck(snapshot()==before, "widget modified fixture, inputs or XDG")
        ck(not any(scratch.iterdir()), "verifier scratch remained after phase")
        return plan
    for i,registry,action in ((0,"absent","install"),(1,"one","update")):
        plan = phase(i,registry,action)
        # Fixture construction only: create both revision slots for the next
        # read-only phase. No apply/rollback command in the GUI or widget test.
        f=w/"fixture-plan.json"; f.write_bytes(plan)
        cmd("ops","deploy","apply",kits[i],"--policy",policy,"--plan",f,"--expected-plan-sha256",hashlib.sha256(plan).hexdigest())
    phase(1,"two","noop")
    objects=list((me/"data").rglob(digests[0]))
    ck(len(objects)==1, "expected previous fixture object")
    objects[0].unlink()  # error-state fixture only
    phase(1,"missing","none")
    regs=list((me/"data").rglob("registry.json"))
    ck(len(regs)==1,"expected disposable registry")
    regs[0].write_bytes(b"invalid fixture\n")
    phase(1,"broken","none")
    print("PASS: real absent/install, unchecked/verified, update, two-slot/noop, missing revision, invalid registry; exact SHA/mismatch and 5 immutable HOME/XDG + input snapshots. Synthetic wire/process gates passed; no app launch.")
PY
