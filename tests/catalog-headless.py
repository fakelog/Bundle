#!/usr/bin/env python3
"""Synthetic real-package exercise for the disconnected catalog. No payload is run."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile

A, B = "org.example.CatalogA", "org.example.CatalogB"


def require(ok, detail):
    if not ok:
        raise RuntimeError(detail)


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def shape(home):
    out = {}
    for path in sorted(home.rglob("*")):
        m = path.lstat()
        out[path.relative_to(home)] = (m.st_mode, m.st_ino, m.st_mtime_ns, digest(path) if stat.S_ISREG(m.st_mode) else None)
    return out


class Test:
    def __init__(self, cli, work):
        self.cli = cli
        self.w = work
        self.home = work/"home"
        self.home.mkdir(mode=0o700)
        self.env = dict(os.environ, HOME=str(self.home), LC_ALL="C")
        for name in ("DATA", "STATE", "CONFIG", "CACHE"):
            self.env[f"XDG_{name}_HOME"] = str(self.home/name.lower())
        self.env.pop("XDG_RUNTIME_DIR", None)
        self.pub = work/"publisher.pem"
        self.policy = work/"policy.json"
        self.artifacts = {}

    def cmd(self, *args, failure=None):
        r = subprocess.run([self.cli,*args], env=self.env, capture_output=True, timeout=120)
        if failure is not None:
            require(r.returncode > 0 and failure in r.stderr and not r.stdout,
                    "missing expected catalog refusal")
        else:
            require(r.returncode == 0, r.stderr.decode(errors="replace"))
        return r.stdout

    def result(self, *args):
        return json.loads(self.cmd(*args))

    @staticmethod
    def write(path, value):
        path.write_text(json.dumps(value), encoding="utf-8")

    def prepare(self):
        key = self.w/"key.pem"
        subprocess.run(["/usr/bin/openssl","genpkey","-algorithm","ED25519","-out",key], check=True)
        subprocess.run(["/usr/bin/openssl","pkey","-in",key,"-pubout","-out",self.pub], check=True)
        for app in (A, B):
            self.cmd("trust",app,self.pub)
        payload = self.w/"AppDir"
        payload.mkdir()
        shutil.copyfile("/usr/bin/true",payload/"AppRun")
        (payload/"AppRun").chmod(0o755)
        for variant, app in (("A1",A),("A2",A),("B1",B)):
            (payload/"build-marker").write_text(variant, encoding="utf-8")
            raw = self.w/(variant+".unsigned")
            signed = self.w/(variant+".signed")
            self.cmd("pack",payload,app,"AppRun",raw)
            self.cmd("sign",raw,key,"-o",signed)
            self.cmd("verify",signed)
            observed = self.result("permissions","--json",signed)
            require(observed["id"] == app, "wrong synthetic package identity")
            self.artifacts[variant] = (signed,observed["sha256"],observed["publisher_sha256"])
        self.write(self.policy,{"schema":1,"require_signed":True,"apps":[
            {"id":app,"digests":[self.artifacts[v][1] for v in variants],
             "publishers":[self.artifacts[variants[0]][2]],"allowed_scopes":[]}
            for app, variants in ((A,["A1","A2"]),(B,["B1"]))]})

    def selection(self,name,channels):
        p = self.w/name
        rows = [{"name":c,"apps":[{"id":id,"digest":self.artifacts[v][1]} for id,v in items]}
                for c,items in channels]
        self.write(p,{"schema":1,"channels":rows})
        return p

    def build(self,out,selection,*variants):
        return self.result("ops","catalog","build",out,"--policy",self.policy,
                           "--selection",selection,"--",*(self.artifacts[v][0] for v in variants))

    def materialize(self,catalog,out,channel,pin,*,failure=None,policy=None):
        return self.cmd("ops","catalog","materialize",catalog,"--channel",channel,
                        "--expected-manifest-sha256",pin,"--policy",policy or self.policy,out,
                        failure=failure)

    def plan(self,kit,name):
        path = self.w/name
        path.write_bytes(self.cmd("ops","deploy","plan",kit,"--policy",self.policy,"--json"))
        return path

    def current(self,app):
        return self.result("app","info",app,"--json")["active"]["digest"]

    def installed_path(self,app):
        response = self.cmd("app","path",app,"--null")
        require(response.endswith(b"\0") and response.count(b"\0")==1,"invalid installed path response")
        return Path(os.fsdecode(response[:-1]))

    def exercise(self):
        self.prepare()
        pristine = shape(self.home)
        selection = self.selection("selection.json",[("stable",[(A,"A1"),(B,"B1")]),
                                                     ("testing",[(A,"A2"),(B,"B1")])])
        catalog = self.w/"catalog"
        built = self.build(catalog,selection,"A1","A2","B1")
        reversed_input=self.w/"reversed-input"
        self.build(reversed_input,selection,"B1","A2","A1")
        manifest=catalog/"catalog.json"
        pin=built["manifest_sha256"]
        require(digest(manifest)==pin and manifest.read_bytes()==(reversed_input/"catalog.json").read_bytes(),
                "manifest stability or exact digest differs")
        observed=self.result("ops","catalog","list",catalog,"--json")
        require(observed["scope"]=="manifest_only" and observed["manifest_sha256"]==pin
                and len(observed["objects"])==3,"inventory does not describe the exact catalog")
        files=list((catalog/"objects").glob("*"))
        require(len(files)==3 and len({p.stat().st_ino for p in files})==3, "shared digest was copied more than once")
        for source,bundle_key,_ in self.artifacts.values():
            require(digest(source)==digest(catalog/"objects"/(bundle_key+".bundle")), "catalog object bytes differ")

        selection2=self.selection("selection2.json",[("preview",[(B,"B1")]),("stable",[(A,"A2")]),
                                                     ("testing",[(A,"A2"),(B,"B1")])])
        newer=self.w/"catalog2"
        self.build(newer,selection2,"B1","A2")
        difference=self.result("ops","catalog","diff",catalog,newer,"--json")
        require([d["channel"] for d in difference["added"]]==["preview"] and
                [d["id"] for d in difference["changed"]]==[A] and
                [d["id"] for d in difference["removed"]]==[B],"catalog diff did not explain channel changes")
        require(difference["scope"]=="manifest_only" and shape(self.home)==pristine, "catalog writes registry or trust state")

        bad=self.w/"must-not-exist"
        self.materialize(catalog,bad,"stable","0"*64,failure=b"independently expected")
        self.materialize(catalog,bad,"unknown",pin,failure=b"unknown catalog channel")
        deny=json.loads(self.policy.read_text())
        deny["apps"][0]["digests"].remove(self.artifacts["A1"][1])
        policy_bad=self.w/"deny.json"
        self.write(policy_bad,deny)
        self.materialize(catalog,bad,"stable",pin,failure=b"policy rejects",policy=policy_bad)
        # Replace a quarantined synthetic object with another complete signed
        # fixture, then restore it. No package or crafted payload is executed.
        target=catalog/"objects"/(self.artifacts["A1"][1]+".bundle")
        held=self.w/"held"
        target.rename(held)
        try:
            shutil.copyfile(self.artifacts["A2"][0],target)
            self.materialize(catalog,bad,"stable",pin,failure=b"differs from")
        finally:
            target.unlink()
            held.rename(target)
        self.cmd("untrust",A)
        self.materialize(catalog,bad,"stable",pin,failure=b"revoked")
        self.cmd("trust",A,self.pub)
        duplicate=self.selection("duplicate.json",[("stable",[(A,"A1"),(A,"A1")])])
        self.cmd("ops","catalog","build",bad,"--policy",self.policy,"--selection",duplicate,
                 "--",self.artifacts["A1"][0],failure=b"unique sorted")
        self.cmd("ops","catalog","build",bad,"--policy",self.policy,"--selection",selection,
                 "--",self.artifacts["A1"][0],self.artifacts["A2"][0],self.artifacts["A1"][0],
                 failure=b"duplicate catalog input")
        require(not bad.exists(),"refused catalog operation published output")

        # Extra distribution/audit notes are not package inputs and must not
        # be copied into either deploy-compatible kit.
        (catalog/"offline-note.json").write_text('{"scope":"synthetic evidence only"}',encoding="utf-8")
        before=shape(self.home)
        old,new=(self.w/"stable-kit",self.w/"testing-kit")
        self.materialize(catalog,old,"stable",pin)
        self.materialize(catalog,new,"testing",pin)
        for kit in (old,new):
            require(sorted(p.suffix for p in kit.iterdir())==[".bundle",".bundle",".json"]
                    and not (kit/"offline-note.json").exists(),"sidecars were promoted into a kit")
        self.materialize(catalog,old,"stable",pin,failure=b"output already exists")
        first=self.plan(old,"initial-plan.json")
        require(shape(self.home)==before and not (self.home/"data").exists(),
                "materializing or planning changed XDG")
        duplicate_bytes=0
        for kit,names in ((old,["A1","B1"]),(new,["A2","B1"])):
            independent=self.w/(kit.name+"-standalone")
            self.cmd("ops","kit","build",independent,"--policy",self.policy,"--",*(self.artifacts[v][0] for v in names))
            require((kit/"kit.json").read_bytes()==(independent/"kit.json").read_bytes(), "materialized kit schema changed")
            for v in names:
                source,key,_=self.artifacts[v]
                produced=kit/(key+".bundle")
                reference=independent/(key+".bundle")
                require(digest(produced)==digest(source)==digest(reference),"materialized package bytes differ")
                duplicate_bytes+=reference.stat().st_size

        require(shape(self.home)==before,"standalone kit preparation touched XDG before apply")
        self.cmd("ops","deploy","apply",old,"--policy",self.policy,"--plan",first)
        require(self.current(A)==self.artifacts["A1"][1] and self.current(B)==self.artifacts["B1"][1],"wrong initial active set")
        require(digest(self.installed_path(A))==digest(self.artifacts["A1"][0]),"initial installation bytes differ")
        second=self.plan(new,"update-plan.json")
        plan=json.loads(second.read_bytes())
        require([x["action"] for x in plan["actions"]]==["update","noop"],"unexpected upgrade plan")
        self.cmd("ops","deploy","apply",new,"--policy",self.policy,"--plan",second)
        require(digest(self.installed_path(A))==digest(self.artifacts["A2"][0]) and
                digest(self.installed_path(B))==digest(self.artifacts["B1"][0]),"updated installation bytes differ")
        self.cmd("ops","deploy","rollback",new,"--policy",self.policy,"--plan",second)
        require(self.current(A)==self.artifacts["A1"][1] and self.current(B)==self.artifacts["B1"][1],"rollback selected wrong revisions")
        catalog_bytes=sum(p.stat().st_size for p in files)
        shared=self.artifacts["B1"][0].stat().st_size
        require(catalog_bytes==built["distinct_object_bytes"] and duplicate_bytes==built["logical_channel_object_bytes"]
                and duplicate_bytes-catalog_bytes==shared,"dedup accounting differs from actual regular file sizes")
        return {"schema":1,"synthetic":True,"status":"PASS","cli_sha256":digest(self.cli),"catalog_manifest_sha256":pin,
                "operation_counts":{"real_signed_revisions":3,"channels":2,"catalog_objects":3,"separate_kit_objects":4,
                                    "validated_code_paths": ["build","list","diff","materialize","plan","apply","rollback"]},
                "regular_object_bytes":{"catalog":catalog_bytes,"two_independent_rc5_kits":duplicate_bytes,"one_shared_object":shared},
                "scope":"local_headless_no_payload_execute"}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("cli",type=Path)
    p.add_argument("--report",type=Path)
    args=p.parse_args()
    with tempfile.TemporaryDirectory(prefix="bundle-synthetic-catalog-") as tmp:
        evidence=Test(args.cli.resolve(strict=True),Path(tmp)).exercise()
    if args.report:
        with args.report.open("x",encoding="utf-8") as f:
            json.dump(evidence,f,sort_keys=True,indent=2)
            f.write("\n")
    print(json.dumps(evidence,sort_keys=True))


if __name__ == "__main__":
    main()
