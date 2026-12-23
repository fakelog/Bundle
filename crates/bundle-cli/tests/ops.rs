//! Real CLI, private XDG state, format fixtures, no application execution.
use bundle_core::{Manifest, Permission};
use bundle_fs_erofs::Erofs;
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Command, Output},
};

const ID: &str = "org.example.Enterprise";
struct Case(tempfile::TempDir);
impl Case {
    fn new() -> Self {
        Self(tempfile::tempdir().unwrap())
    }
    fn path(&self, p: &str) -> PathBuf {
        self.0.path().join(p)
    }
    fn call(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_bundle"))
            .args(args)
            .current_dir(self.0.path())
            .env("HOME", self.path("private-home-name"))
            .env("XDG_DATA_HOME", self.path("data"))
            .env("XDG_STATE_HOME", self.path("state"))
            .env("OPS_SENTINEL", "OPS_SENTINEL_SECRET_VALUE")
            .output()
            .unwrap()
    }
    fn ok(&self, args: &[&str]) -> Output {
        let o = self.call(args);
        assert!(o.status.success(), "{args:?}: {:?}", o);
        o
    }
    fn decode(&self, o: &Output, code: i32) -> Value {
        assert_eq!(o.status.code(), Some(code), "{o:?}");
        for stream in [&o.stdout, &o.stderr] {
            let data = String::from_utf8_lossy(stream);
            assert!(!data.contains(&*self.0.path().to_string_lossy()), "{data}");
            assert!(!data.contains("private-home-name") && !data.contains("OPS_SENTINEL"));
        }
        serde_json::from_slice(&o.stdout).unwrap()
    }
    fn inventory(&self, verify: bool, code: i32) -> Value {
        let f = if verify {
            &["ops", "inventory", "--json", "--verify"][..]
        } else {
            &["ops", "inventory", "--json"]
        };
        self.decode(&self.call(f), code)
    }
    fn policy(&self, input: Value) {
        fs::write(
            self.path("policy.json"),
            serde_json::to_vec(&input).unwrap(),
        )
        .unwrap();
    }
    fn check(&self, verify: bool, code: i32) -> Value {
        let f = if verify {
            &[
                "ops",
                "policy",
                "check",
                "--policy",
                "policy.json",
                "--verify",
                "--json",
            ][..]
        } else {
            &[
                "ops",
                "policy",
                "check",
                "--policy",
                "policy.json",
                "--json",
            ]
        };
        self.decode(&self.call(f), code)
    }
    fn fixture(&self, file: &str, id: &str, permissions: Vec<Permission>, custom: bool) {
        let mut image = [0; 4096];
        image[1024..1028].copy_from_slice(&0xe0f5e1e2u32.to_le_bytes());
        image[1036] = 12;
        image[1060] = 1;
        let mut loader = [0; 64];
        loader[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        loader[18] = 62;
        let mut m = Manifest::new(id.into(), "AppRun".into(), permissions);
        if custom {
            m.permission=Some(serde_json::from_value(json!({"optional":{"device":{"a-device-label":{"paths":["/dev/private-marker"]}}}})).unwrap());
        }
        m.argv.push(file.into());
        m.environment.insert(
            "APP_SECRET".into(),
            "BUNDLE_MANIFEST_NOT_FOR_REPORTS".into(),
        );
        m.desktop = Some(bundle_core::Desktop {
            name: "A user desktop comment".into(),
            comment: None,
        });
        let mut output = fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(self.path(file))
            .unwrap();
        bundle_format::assemble(&mut output, &mut &loader[..], &mut &image[..], &m, &Erofs)
            .unwrap();
    }
    fn object(&self, digest: &str) -> PathBuf {
        self.path("data/bundle-store/objects").join(digest)
    }
    fn sign_and_admit(&self) {
        let openssl = |args: &[&str]| {
            let o = Command::new("/usr/bin/openssl")
                .current_dir(self.0.path())
                .args(args)
                .output()
                .unwrap();
            assert!(o.status.success(), "{o:?}");
        };
        openssl(&["genpkey", "-algorithm", "ED25519", "-out", "private.pem"]);
        openssl(&[
            "pkey",
            "-in",
            "private.pem",
            "-pubout",
            "-out",
            "public.pem",
        ]);
        self.ok(&["sign", "a", "private.pem", "-o", "signed"]);
        self.ok(&["trust", ID, "public.pem"]);
        self.ok(&["app", "install", "signed"]);
    }
}
fn rule(id: &str, digest: &str, publisher: Option<&str>, scopes: &[&str]) -> Value {
    json!({"id":id,"digests":[digest],"publishers":publisher.into_iter().collect::<Vec<_>>(),"allowed_scopes":scopes})
}
fn policy(signed: bool, app: Value) -> Value {
    json!({"schema":1,"require_signed":signed,"apps":[app]})
}

#[test]
fn absent_inventory_and_policy_are_side_effect_free_even_with_verify() {
    let t = Case::new();
    for verify in [false, true] {
        let r = t.inventory(verify, 0);
        assert_eq!(
            r,
            json!({"schema":1,"scope":"user","registry":"absent","apps":[],"verified":verify})
        );
        t.policy(json!({"schema":1,"require_signed":true,"apps":[]}));
        let r = t.check(verify, 0);
        assert_eq!(r["status"], "pass");
        assert!(!t.path("data").exists());
        assert!(!t.path("state").exists());
        assert!(!t.path("private-home-name").exists());
    }
}
#[test]
fn coherent_revisions_no_paths_and_corrupt_state_is_explicit() {
    let t = Case::new();
    t.fixture("a", ID, vec![], false);
    t.fixture("b", ID, vec![Permission::Wayland], false);
    t.ok(&["app", "install", "a"]);
    t.ok(&["app", "update", ID, "b", "--allow-unsigned"]);
    let cheap = t.inventory(false, 0);
    let app = &cheap["apps"][0];
    assert_eq!(app["active"]["integrity"], "unchecked");
    assert_eq!(app["active"]["trust"], "unchecked");
    assert!(app["active"]["requested_scopes"].is_null());
    let active = app["active"]["digest"].as_str().unwrap();
    let previous = app["previous"]["digest"].as_str().unwrap();
    let report = t.ok(&["ops", "inventory", "--json", "--verify"]);
    let observed = t.decode(&report, 0);
    let run = &observed["apps"][0]["active"];
    assert_eq!(run["digest"], active);
    assert_eq!(run["integrity"], "ok");
    assert_eq!(run["trust"], "unsigned_allowed");
    assert_eq!(run["requested_scopes"], json!(["wayland"]));
    let text = String::from_utf8_lossy(&report.stdout);
    assert!(
        !text.contains("BUNDLE_MANIFEST_NOT_FOR_REPORTS")
            && !text.contains("A user desktop comment")
    );
    assert_eq!(
        report.stdout,
        t.ok(&["ops", "inventory", "--json", "--verify"]).stdout
    );
    assert!(!t.path("state").exists());
    fs::remove_file(t.object(previous)).unwrap();
    fs::remove_file(t.object(active)).unwrap();
    fs::write(t.object(active), b"this file is not a Bundle").unwrap();
    let damaged = t.inventory(true, 0);
    assert_eq!(damaged["apps"][0]["active"]["integrity"], "invalid");
    assert_eq!(damaged["apps"][0]["previous"]["integrity"], "missing");
    assert_eq!(damaged["apps"][0]["active"]["trust"], "unchecked");
    t.policy(policy(false, rule(ID, active, None, &["wayland"])));
    let check = t.check(true, 1);
    assert_eq!(check["status"], "error");
    assert_eq!(check["errors"][0]["code"], "object_invalid");
    assert_eq!(check["errors"][1]["code"], "object_missing");
    fs::write(t.path("data/bundle-store/registry.json"), b"damaged").unwrap();
    let broken = t.inventory(true, 1);
    assert_eq!(broken["registry"], "invalid");
    assert_eq!(broken["apps"], json!([]));
    assert_eq!(t.check(true, 1)["errors"][0]["code"], "registry_invalid");
}
#[test]
fn verified_crypto_and_local_trust_states_are_separate() {
    let t = Case::new();
    t.fixture("a", ID, vec![], false);
    t.sign_and_admit();
    let r = t.inventory(true, 0);
    let build = &r["apps"][0]["active"];
    let digest = build["digest"].as_str().unwrap();
    let fingerprint = build["publisher_fingerprint"].as_str().unwrap();
    assert_eq!(fingerprint.len(), 64);
    assert_eq!(build["integrity"], "ok");
    assert_eq!(build["trust"], "trusted");
    t.policy(policy(true, rule(ID, digest, Some(fingerprint), &[])));
    assert_eq!(t.check(true, 0)["status"], "pass");
    fs::remove_file(t.path(&format!("state/bundle/publishers/{ID}"))).unwrap();
    let no_pin = t.inventory(true, 0);
    assert_eq!(no_pin["apps"][0]["active"]["trust"], "untrusted");
    assert_eq!(no_pin["apps"][0]["active"]["integrity"], "ok");
    assert_eq!(
        t.check(true, 2)["violations"][0]["code"],
        "local_publisher_not_trusted"
    );
    t.ok(&["trust", ID, "public.pem"]);
    t.ok(&["untrust", ID]);
    let revoked = t.inventory(true, 0);
    assert_eq!(revoked["apps"][0]["active"]["trust"], "revoked");
    assert_eq!(revoked["apps"][0]["active"]["integrity"], "ok");
    assert!(!t.path(&format!("state/bundle/{digest}")).exists());
    assert_eq!(
        fs::metadata(t.object(digest)).unwrap().permissions().mode() & 0o777,
        0o400
    );
}
#[test]
fn bounded_policy_denies_unlisted_digest_scope_and_custom_hardware() {
    let t = Case::new();
    t.fixture("a", ID, vec![Permission::Network], false);
    t.ok(&["app", "install", "a"]);
    let first = t.inventory(false, 0);
    let h = first["apps"][0]["active"]["digest"].as_str().unwrap();
    let bad = "a".repeat(64);
    t.policy(policy(false, rule(ID, h, None, &["network"])));
    assert_eq!(t.check(false, 3)["status"], "incomplete");
    assert_eq!(t.check(true, 0)["status"], "pass");
    t.policy(policy(false, rule(ID, h, None, &[])));
    let report = t.check(true, 2);
    assert_eq!(report["violations"][0]["code"], "requested_scope_forbidden");
    assert_eq!(report["violations"][0]["scope"], "network");
    t.policy(policy(false, rule("org.example.Other", h, None, &[])));
    assert_eq!(
        t.check(true, 2)["violations"][0]["code"],
        "app_not_admitted"
    );
    t.policy(policy(false, rule(ID, &bad, None, &[])));
    assert_eq!(
        t.check(false, 2)["violations"][0]["code"],
        "digest_not_admitted"
    );
    t.policy(policy(true, rule(ID, h, Some(&bad), &["network"])));
    assert_eq!(
        t.check(true, 2)["violations"][0]["code"],
        "signature_required"
    );
    t.fixture("custom", ID, vec![], true);
    t.ok(&["app", "update", ID, "custom", "--allow-unsigned"]);
    let second = t.inventory(true, 0);
    let h2 = second["apps"][0]["active"]["digest"].as_str().unwrap();
    let mut r = rule(ID, h2, None, &["network"]);
    r["digests"] = json!([h, h2]);
    t.policy(policy(false, r));
    let report = t.check(true, 2);
    let row = &report["violations"][0];
    assert_eq!(row["revision"], "active");
    assert_eq!(row["code"], "custom_device_not_admitted");
    assert_eq!(row["scope"], "device=custom");
    let text = serde_json::to_string(&second).unwrap();
    assert!(!text.contains("private-marker") && !text.contains("a-device-label"));
}
#[test]
fn policy_uses_strict_named_bounded_json() {
    let t = Case::new();
    for raw in [
        br#"{"schema":2,"require_signed":true,"apps":[]}"#.as_slice(),
        br#"{"schema":1,"schema":1,"require_signed":true,"apps":[]}"#,
        br#"{"schema":1,"require_signed":true,"apps":[],"private_field_name":true}"#,
        br#"[1,true,[]]"#,
        br#"{"schema":1,"require_signed":true,"apps":[["org.example.A",[],[],[]]]}"#,
        br#"{"schema":1,"require_signed":false,"apps":[{"id":"org.example.A","digests":[],"publishers":[],"allowed_scopes":[]}]}"#,
    ] {
        fs::write(t.path("policy.json"),raw).unwrap();
        assert_eq!(t.check(true,1)["errors"][0]["code"],"policy_invalid");
    }
    let mut r = rule(ID, &"a".repeat(64), None, &["device=other"]);
    t.policy(policy(false, r.clone()));
    assert_eq!(t.check(false, 1)["status"], "error");
    r["allowed_scopes"] = json!(["network"]);
    t.policy(json!({"schema":1,"require_signed":false,"apps":[r.clone(),r]}));
    assert_eq!(t.check(false, 1)["status"], "error");
    fs::write(t.path("policy.json"), vec![b' '; 262145]).unwrap();
    assert_eq!(t.check(true, 1)["errors"][0]["code"], "policy_invalid");
    assert!(!t.path("data").exists() && !t.path("state").exists());
}
