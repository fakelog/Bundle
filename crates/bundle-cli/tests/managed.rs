//! No external filesystem drivers: assemble small *format* fixtures and
//! exercise the installed CLI, not the mounted application. See managed-vm.sh.
use bundle_core::Manifest;
use bundle_fs_erofs::Erofs;
use serde_json::Value;
use std::{
    ffi::{OsStr, OsString},
    fs,
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};
use tempfile::TempDir;
const ID: &str = "org.example.Managed";
struct Case(TempDir);
impl Case {
    fn new() -> Self {
        Self(tempfile::tempdir().unwrap())
    }
    fn path(&self, p: &str) -> PathBuf {
        self.0.path().join(p)
    }
    fn cmd(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_bundle"));
        cmd.current_dir(self.0.path())
            .env("HOME", self.0.path())
            .env("XDG_DATA_HOME", self.path("xdg-data"))
            .env("XDG_STATE_HOME", self.path("xdg-state"));
        cmd
    }
    fn call(&self, args: &[&str]) -> Output {
        self.cmd().args(args).output().unwrap()
    }
    fn ok(&self, args: &[&str]) -> String {
        let o = self.call(args);
        assert!(
            o.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8(o.stdout).unwrap()
    }
    fn fail(&self, args: &[&str]) -> String {
        let o = self.call(args);
        assert!(!o.status.success(), "{args:?}");
        String::from_utf8(o.stderr).unwrap()
    }
    fn report(&self) -> Value {
        serde_json::from_str(&self.ok(&["app", "info", ID, "--json"])).unwrap()
    }
    fn make(&self, name: &str, id: &str, rev: &str) {
        let mut manifest = Manifest::new(id.into(), "AppRun".into(), vec![]);
        manifest.argv.push(rev.into());
        self.make_manifest(name, &manifest);
    }
    fn make_manifest(&self, name: &str, manifest: &Manifest) {
        let mut image = [0; 4096];
        image[1024..1028].copy_from_slice(&0xe0f5e1e2u32.to_le_bytes());
        image[1036] = 12;
        image[1060] = 1;
        let mut elf = [0; 64];
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[18] = 62;
        let mut output = fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(self.path(name))
            .unwrap();
        bundle_format::assemble(
            &mut output,
            &mut &elf[..],
            &mut &image[..],
            manifest,
            &Erofs,
        )
        .unwrap();
    }
}
#[test]
fn workspace_managed_entry_requires_interactive_selection_not_a_host_path() {
    let t = Case::new();
    let manifest: Manifest = serde_json::from_value(serde_json::json!({
        "version":1, "id":ID, "entrypoint":"AppRun",
        "managed_launch_actions":"permission-workspace-v1", "document_recipient":"profile-v2",
        "permission":{"optional":{"document-folders-write":true}},
    }))
    .unwrap();
    t.make_manifest("ide.bundle", &manifest);
    t.ok(&["app", "install", "ide.bundle"]);
    t.ok(&["app", "shortcut", ID]);
    let entry = t.ok(&["app", "launcher-path", ID]);
    let entry = Path::new(entry.trim_end());
    for (switch, diagnostic) in [
        (
            "--bundle-edit-folder=/tmp",
            "use exactly --bundle-edit-folder",
        ),
        ("--bundle-edit-folder", "non-root graphical session"),
    ] {
        let out = Command::new(entry)
            .arg(switch)
            .current_dir(t.0.path())
            .env("HOME", t.0.path())
            .env("XDG_DATA_HOME", t.path("xdg-data"))
            .env("XDG_STATE_HOME", t.path("xdg-state"))
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .env_remove("XDG_SESSION_TYPE")
            .stdin(Stdio::piped())
            .output()
            .unwrap();
        assert!(!out.status.success(), "{switch}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(diagnostic),
            "{:?}",
            out.stderr
        );
    }
}

#[test]
fn live_file_chooser_requires_signed_graphical_managed_launch_before_portal_setup() {
    let t = Case::new();
    let manifest: Manifest = serde_json::from_value(serde_json::json!({
        "version":1, "id":ID, "entrypoint":"AppRun",
        "live_file_chooser":"directory-write-v1", "document_recipient":"profile-v2",
        "permission":{"optional":{"document-folders-write":true}},
    }))
    .unwrap();
    t.make_manifest("ide.bundle", &manifest);
    // A direct desktop open is not the ordinary managed launcher. This
    // checks the actual runtime path, not a synthetic parser alone.
    assert!(
        t.fail(&["--internal-open-v1", "ide.bundle"])
            .contains("live FileChooser requires the ordinary installed managed launcher")
    );
    t.ok(&["app", "install", "ide.bundle"]);
    t.ok(&["app", "shortcut", ID]);
    let entry = t.ok(&["app", "launcher-path", ID]);
    let entry = Path::new(entry.trim_end());
    let failed_launch = |expected: &str| {
        let out = Command::new(entry)
            .current_dir(t.0.path())
            .env("HOME", t.0.path())
            .env("XDG_DATA_HOME", t.path("xdg-data"))
            .env("XDG_STATE_HOME", t.path("xdg-state"))
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .env_remove("XDG_SESSION_TYPE")
            .stdin(Stdio::piped())
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(expected),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let profile = t.report()["active"]["profile"].as_str().unwrap().to_owned();
        assert!(
            !Path::new(&profile).exists(),
            "refused launcher created digest profile"
        );
    };
    failed_launch("live FileChooser requires a signed, locally trusted publisher");
    // Trust grants no live project; even a signed revision must pass the
    // managed launch eligibility checks before any portal setup.
    // Remove the temporary unsigned fixture before pinning a publisher; the
    // registry correctly refuses to transition through an unsigned revision
    // after that ID requires a signature.
    t.ok(&["app", "remove", ID]);
    for args in [
        vec!["genpkey", "-algorithm", "ED25519", "-out", "key.pem"],
        vec!["pkey", "-in", "key.pem", "-pubout", "-out", "pub.pem"],
    ] {
        assert!(
            Command::new("/usr/bin/openssl")
                .current_dir(t.0.path())
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    }
    t.ok(&["sign", "ide.bundle", "key.pem", "-o", "signed.bundle"]);
    t.ok(&["trust", ID, "pub.pem"]);
    t.ok(&["app", "install", "signed.bundle"]);
    t.ok(&["app", "shortcut", ID]);
    assert_eq!(
        t.ok(&["app", "launcher-path", ID]).trim_end(),
        entry.to_str().unwrap()
    );
    failed_launch(
        "live FileChooser requires eligible inherited stdin and a non-root graphical session",
    );
}

#[test]
fn live_file_chooser_explain_does_not_claim_direct_or_pinned_support() {
    let t = Case::new();
    let mut manifest: Manifest = serde_json::from_value(serde_json::json!({
        "version":1, "id":ID, "entrypoint":"AppRun",
        "live_file_chooser":"directory-write-v1", "document_recipient":"profile-v2",
        "permission":{"optional":{"document-folders-write":true}},
    }))
    .unwrap();
    let explain = |name| {
        serde_json::from_str::<Value>(&t.ok(&["permissions", "explain", name, "--json"])).unwrap()
    };
    t.make_manifest("live.bundle", &manifest);
    let report = explain("live.bundle");
    for route in ["direct", "pinned"] {
        let path = &report["entry_paths"][route];
        assert_eq!(path["status"], "blocked", "{report}");
        let blockers = path["blockers"].as_array().unwrap();
        assert!(blockers.contains(&Value::from("live_file_chooser_managed_launch_required")));
        assert!(blockers.contains(&Value::from("live_file_chooser_signed_publisher_required")));
        assert!(path["consent"].is_null());
    }
    assert!(
        report["runtime_unchecked"]
            .as_array()
            .unwrap()
            .contains(&Value::from(
                "managed_live_file_chooser_transport_and_response"
            ))
    );
    // Omission of the opt-in must keep the previous diagnostic contract.
    manifest.live_file_chooser = None;
    t.make_manifest("ordinary.bundle", &manifest);
    let ordinary = explain("ordinary.bundle");
    for route in ["direct", "pinned"] {
        assert!(
            !ordinary["entry_paths"][route]["blockers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|value| value
                    .as_str()
                    .is_some_and(|s| s.starts_with("live_file_chooser_")))
        );
    }
    assert!(
        !ordinary["runtime_unchecked"]
            .as_array()
            .unwrap()
            .contains(&Value::from(
                "managed_live_file_chooser_transport_and_response"
            ))
    );
}

#[test]
fn live_file_chooser_settings_declaration_is_not_saved_permission_or_runtime_evidence() {
    let t = Case::new();
    let manifest: Manifest = serde_json::from_value(serde_json::json!({
        "version":1, "id":ID, "entrypoint":"AppRun",
        "live_file_chooser":"directory-write-v1", "document_recipient":"profile-v2",
        "permission":{"optional":{"document-folders-write":true,"desktop-settings":true}},
    }))
    .unwrap();
    t.make_manifest("live-settings.bundle", &manifest);
    // A static explanation may observe absent permissions, or report
    // unknown on filesystems which cannot authenticate a native profile.
    // Neither a declaration nor an unreadable observation grants access.
    let report: Value =
        serde_json::from_str(&t.ok(&["permissions", "explain", "live-settings.bundle", "--json"]))
            .unwrap();
    let settings = report["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["scope"] == "desktop-settings")
        .unwrap();
    assert_eq!(settings["required_declared"], false);
    assert_ne!(settings["granted"], true);
    if settings["decision"] == "not_granted" {
        assert_eq!(settings["granted"], false);
        assert_eq!(settings["effect"], "not_exposed");
    } else {
        assert!(matches!(
            settings["decision"].as_str(),
            Some("state_error" | "unchecked")
        ));
        assert!(settings["granted"].is_null());
    }
    assert!(
        !t.path("xdg-state").exists(),
        "passive report provisioned state"
    );
}

#[test]
fn lifecycle_survives_missing_source_preserves_profiles_and_rollback() {
    let t = Case::new();
    t.make("a", ID, "first");
    t.make("b", ID, "second");
    t.make("c", ID, "third");
    t.ok(&["app", "install", "a"]);
    let a = t.report()["active"].clone();
    assert!(t.report()["previous"].is_null());
    // Identical bytes are idempotent and installed bytes outlive the source.
    let original = PathBuf::from(t.ok(&["app", "path", ID]).trim_end());
    let bytes = fs::read(&original).unwrap();
    t.ok(&["app", "install", "a"]);
    fs::remove_file(t.path("a")).unwrap();
    assert_eq!(bytes, fs::read(&original).unwrap());
    let profile = Path::new(a["profile"].as_str().unwrap()).join("data");
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&profile)
        .unwrap();
    fs::write(profile.join("settings"), b"keep").unwrap();
    t.fail(&["app", "update", ID, "b"]);
    fs::write(t.path("bad"), b"not an application").unwrap();
    t.fail(&["app", "update", ID, "bad", "--allow-unsigned"]);
    t.make("other", "org.example.Other", "first");
    t.fail(&["app", "update", ID, "other", "--allow-unsigned"]);
    assert_eq!(a, t.report()["active"]);
    t.ok(&["app", "update", ID, "b", "--allow-unsigned"]);
    let b = t.report()["active"].clone();
    assert_ne!(a, b);
    assert_eq!(a, t.report()["previous"]);
    assert!(
        !Path::new(b["profile"].as_str().unwrap())
            .join("data/settings")
            .exists()
    );
    t.ok(&["app", "rollback", ID]);
    assert_eq!(a, t.report()["active"]);
    assert_eq!(fs::read(profile.join("settings")).unwrap(), b"keep");
    t.ok(&["app", "rollback", ID]);
    assert_eq!(b, t.report()["active"]);
    t.ok(&["app", "update", ID, "c", "--allow-unsigned"]);
    assert!(
        !original.exists(),
        "unreferenced object should be collected"
    );
    t.ok(&["app", "remove", ID]);
    assert_eq!(t.ok(&["app", "list", "--json"]).trim(), "[]");
    assert_eq!(fs::read(profile.join("settings")).unwrap(), b"keep");
}
#[test]
fn concurrent_compare_and_swap_only_allows_one_update() {
    let t = Case::new();
    for n in ["a", "b", "c"] {
        t.make(n, ID, n);
    }
    t.ok(&["app", "install", "a"]);
    let old = t.report()["active"]["digest"].as_str().unwrap().to_owned();
    let children: Vec<_> = ["b", "c"]
        .into_iter()
        .map(|f| {
            t.cmd()
                .args(["app", "update", ID, f, "--allow-unsigned", "--from", &old])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    let outs: Vec<_> = children
        .into_iter()
        .map(|c| c.wait_with_output().unwrap())
        .collect();
    assert_eq!(outs.iter().filter(|o| o.status.success()).count(), 1);
    assert_eq!(
        outs.iter()
            .filter(|o| String::from_utf8_lossy(&o.stderr).contains("active version changed"))
            .count(),
        1
    );
    assert_eq!(t.report()["previous"]["digest"], old);
}
#[test]
fn native_source_and_non_utf8_data_home() {
    let t = Case::new();
    t.make("a", ID, "first");
    let file = OsString::from_vec(b"file-\xff.bundle".to_vec());
    let home = t.0.path().join(OsStr::from_bytes(b"data-\xfe"));
    fs::rename(t.path("a"), t.0.path().join(&file)).unwrap();
    assert!(
        t.cmd()
            .env("XDG_DATA_HOME", &home)
            .args(["app", "install"])
            .arg(&file)
            .output()
            .unwrap()
            .status
            .success()
    );
    let out = t
        .cmd()
        .env("XDG_DATA_HOME", &home)
        .args(["app", "path", ID, "--null"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let bytes = out.stdout.strip_suffix(&[0]).unwrap();
    assert!(Path::new(OsStr::from_bytes(bytes)).is_file());
}
#[test]
fn corrupt_registry_is_not_overwritten_and_absent_objects_are_not_run() {
    let t = Case::new();
    t.make("a", ID, "first");
    t.ok(&["app", "install", "a"]);
    let path = PathBuf::from(t.ok(&["app", "path", ID]).trim_end());
    fs::remove_file(path).unwrap();
    t.fail(&["app", "run", ID]);
    let registry = t.path("xdg-data/bundle-store/registry.json");
    fs::write(&registry, b"broken").unwrap();
    t.fail(&["app", "install", "a"]);
    assert_eq!(fs::read(registry).unwrap(), b"broken");
}
#[test]
fn garbage_collection_keeps_active_and_unknown_files() {
    let t = Case::new();
    t.make("a", ID, "first");
    t.ok(&["app", "install", "a"]);
    let a = PathBuf::from(t.ok(&["app", "path", ID]).trim_end());
    let objects = a.parent().unwrap();
    fs::write(objects.join("note"), b"unmanaged").unwrap();
    let orphan = objects.join("0".repeat(64));
    fs::write(&orphan, b"orphan").unwrap();
    t.ok(&["app", "gc"]);
    assert!(a.is_file());
    assert!(objects.join("note").is_file());
    assert!(!orphan.exists());
}

#[test]
fn failed_write_does_not_activate_new_build() {
    use std::os::unix::process::CommandExt;
    let t = Case::new();
    t.make("a", ID, "a");
    t.make("b", ID, "b");
    t.ok(&["app", "install", "a"]);
    let old = t.report();
    let mut cmd = t.cmd();
    // Limit only this test child to force a normal ENOSPC-like write error.
    // SAFETY: these libc calls are async-signal-safe and affect only the child.
    unsafe {
        cmd.pre_exec(|| {
            if libc::signal(libc::SIGXFSZ, libc::SIG_IGN) == libc::SIG_ERR {
                return Err(std::io::Error::last_os_error());
            }
            let lim = libc::rlimit {
                rlim_cur: 1024,
                rlim_max: 1024,
            };
            if libc::setrlimit(libc::RLIMIT_FSIZE, &lim) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = cmd
        .args(["app", "update", ID, "b", "--allow-unsigned"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(old, t.report());
    t.ok(&["app", "update", ID, "b", "--allow-unsigned"]);
}

// Exercise the existing OpenSSL/Bundle public signing and trust interfaces;
// no host keys, services, FUSE or GUI are involved.
#[test]
fn signed_revisions_require_existing_publisher_policy_on_each_transition() {
    let t = Case::new();
    for (pubname, key) in [("alice.pem", "alice.key"), ("bob.pem", "bob.key")] {
        for args in [
            vec!["genpkey", "-algorithm", "ED25519", "-out", key],
            vec!["pkey", "-in", key, "-pubout", "-out", pubname],
        ] {
            let o = Command::new("/usr/bin/openssl")
                .current_dir(t.0.path())
                .args(args)
                .output()
                .unwrap();
            assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        }
    }
    for (name, rev, key) in [
        ("a", "A", "alice.key"),
        ("b", "B", "alice.key"),
        ("other", "B", "bob.key"),
    ] {
        let raw = format!("{name}.unsigned");
        t.make(&raw, ID, rev);
        t.ok(&["sign", &raw, key, "-o", name]);
    }
    t.fail(&["app", "install", "a"]);
    t.ok(&["trust", ID, "alice.pem"]);
    t.ok(&["app", "install", "a"]);
    let a = t.report()["active"].clone();
    assert!(a["publisher"].is_string());
    t.fail(&["app", "update", ID, "other", "--allow-unsigned"]);
    assert_eq!(t.report()["active"], a);
    t.ok(&["app", "update", ID, "b"]);
    let b = t.report()["active"].clone();
    assert_ne!(a, b);
    t.ok(&["untrust", ID]);
    t.fail(&["app", "rollback", ID]);
    t.fail(&["app", "run", ID]);
    assert_eq!(t.report()["active"], b);
    t.ok(&["trust", ID, "alice.pem"]);
    t.ok(&["app", "rollback", ID]);
    assert_eq!(t.report()["active"], a);
}

#[test]
fn read_only_audit_separates_backup_integrity_from_trust() {
    let t = Case::new();
    let audit = || serde_json::from_str::<Value>(&t.ok(&["app", "audit", "--json"])).unwrap();
    assert_eq!(audit(), serde_json::json!({"schema":1,"apps":[]}));
    assert!(!t.path("xdg-data").exists() && !t.path("xdg-state").exists());
    t.make("a", ID, "a");
    t.make("b", ID, "b");
    t.ok(&["app", "install", "a"]);
    let old = PathBuf::from(t.ok(&["app", "path", ID]).trim_end());
    t.ok(&["app", "update", ID, "b", "--allow-unsigned"]);
    let active = PathBuf::from(t.ok(&["app", "path", ID]).trim_end());
    let state = audit();
    assert_eq!(state["apps"][0]["previous"]["trust"], "unsigned_allowed");
    assert_eq!(state["apps"][0]["active"]["integrity"], "ok");
    assert!(!t.path("xdg-state").exists());
    fs::rename(&old, t.path("holding")).unwrap();
    fs::remove_file(&active).unwrap();
    fs::write(&active, b"not a package").unwrap();
    let state = audit();
    assert_eq!(state["apps"][0]["previous"]["integrity"], "missing");
    assert_eq!(
        state["apps"][0]["active"]["integrity"],
        "verification_failed"
    );
    assert_eq!(state["apps"][0]["active"]["trust"], "not_checked");
    assert_eq!(fs::read(active).unwrap(), b"not a package");
}

#[test]
fn audit_reports_revocation_separately_from_verified_bytes() {
    let t = Case::new();
    t.make("a", ID, "a");
    for args in [
        vec!["genpkey", "-algorithm", "ED25519", "-out", "key.pem"],
        vec!["pkey", "-in", "key.pem", "-pubout", "-out", "pub.pem"],
    ] {
        assert!(
            Command::new("/usr/bin/openssl")
                .current_dir(t.0.path())
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    }
    t.ok(&["sign", "a", "key.pem", "-o", "signed"]);
    t.ok(&["trust", ID, "pub.pem"]);
    t.ok(&["app", "install", "signed"]);
    let audit = || serde_json::from_str::<Value>(&t.ok(&["app", "audit", "--json"])).unwrap();
    assert_eq!(audit()["apps"][0]["active"]["trust"], "trusted");
    t.ok(&["untrust", ID]);
    let report = audit();
    assert_eq!(report["apps"][0]["active"]["integrity"], "ok");
    assert_eq!(report["apps"][0]["active"]["trust"], "revoked");
    assert!(!Path::new(t.report()["active"]["profile"].as_str().unwrap()).exists());
}

#[test]
fn open_uri_https_passive_explain_and_refused_routes_create_no_grant() {
    let t = Case::new();
    let m: Manifest = serde_json::from_value(serde_json::json!({
        "version":1, "id":ID, "entrypoint":"AppRun","local_profile":"native-v1",
        "permission":{"optional":{"open-uri-https":true}}
    }))
    .unwrap();
    t.make_manifest("links.bundle", &m);
    let report: Value =
        serde_json::from_str(&t.ok(&["permissions", "explain", "links.bundle", "--json"])).unwrap();
    for route in ["direct", "pinned"] {
        let path = &report["entry_paths"][route];
        assert_eq!(path["status"], "blocked");
        let blockers = path["blockers"].as_array().unwrap();
        for code in [
            "open_uri_managed_launch_required",
            "open_uri_signed_publisher_required",
        ] {
            assert!(blockers.contains(&Value::from(code)), "{report}");
        }
    }
    let row = report["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["scope"] == "open-uri-https")
        .unwrap();
    assert_eq!(row["required_declared"], false);
    assert_ne!(row["granted"], true);
    assert!(
        t.fail(&["--internal-open-v1", "links.bundle"])
            .contains("ordinary installed managed launcher")
    );
    let denied = t.fail(&["grant", "links.bundle", "open-uri-https"]);
    assert!(
        denied.contains("signed, locally trusted publisher")
            || denied.contains("target non-root user"),
        "{denied}"
    );
    assert!(
        !t.path("xdg-state").exists(),
        "refused/inspect routes provisioned state"
    );
}

#[test]
fn live_files_v1_refuses_persistent_document_commands() {
    let t = Case::new();
    let m: Manifest = serde_json::from_value(serde_json::json!({
        "version":1, "id":ID, "entrypoint":"AppRun",
        "document_recipient":"profile-v2","live_file_chooser":"files-v1",
        "permission":{"optional":{"documents":true,"documents-write":true}}
    }))
    .unwrap();
    t.make_manifest("editor.bundle", &m);
    let report: Value =
        serde_json::from_str(&t.ok(&["permissions", "explain", "editor.bundle", "--json"]))
            .unwrap();
    let rows = report["permissions"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    for row in rows {
        assert_eq!(row["required_declared"], false);
        // This fixture's temporary HOME is not the canonical native account
        // root; an unavailable local observation is not a saved grant.
        assert_ne!(row["granted"], true);
    }
    let digest = report["sha256"].as_str().unwrap();
    for args in [
        vec![
            "documents",
            "inventory",
            "--sha256",
            digest,
            "editor.bundle",
            "--json",
        ],
        vec![
            "documents",
            "writable",
            "inventory",
            "--sha256",
            digest,
            "editor.bundle",
            "--json",
        ],
        vec!["grant", "editor.bundle", "documents"],
        vec!["grant", "editor.bundle", "documents-write"],
        vec!["revoke", "editor.bundle", "documents"],
        vec!["revoke", "editor.bundle", "documents-write"],
        vec!["documents", "choose", "editor.bundle"],
        vec!["documents", "choose-many", "editor.bundle"],
        vec!["documents", "list", "editor.bundle"],
        vec!["documents", "path", "editor.bundle", "abcd"],
        vec!["documents", "revoke", "editor.bundle", "abcd"],
        vec!["documents", "writable", "list", "editor.bundle"],
        vec!["documents", "writable", "reserve", "editor.bundle"],
        vec!["documents", "writable", "path", "editor.bundle", "abcd"],
        vec!["documents", "writable", "revoke", "editor.bundle", "abcd"],
    ] {
        let denied = t.fail(&args);
        assert!(
            denied.contains("files-v1")
                || (args.get(1) == Some(&"choose-many")
                    && denied.contains("could not verify the package")),
            "{args:?}: {denied}"
        );
    }
    for scope in ["--documents", "--documents-write"] {
        assert!(
            t.fail(&["revoke", "editor.bundle", scope])
                .contains("unknown permission")
        );
        assert!(
            t.fail(&["grant", "editor.bundle", scope])
                .contains("unknown permission")
        );
    }
    assert!(
        !t.path("xdg-state").exists(),
        "refused routes provisioned state"
    );
}

#[test]
fn live_file_review_requires_exact_signed_files_build_before_profile() {
    let t = Case::new();
    let m: Manifest = serde_json::from_value(serde_json::json!({
        "version":1, "id":ID, "entrypoint":"AppRun",
        "document_recipient":"profile-v2","live_file_chooser":"files-v1",
        "permission":{"optional":{"documents":true}}
    }))
    .unwrap();
    t.make_manifest("editor.bundle", &m);
    let package =
        bundle_runtime::verify(&mut fs::File::open(t.path("editor.bundle")).unwrap()).unwrap();
    let digest = package.key();
    let grant = "b".repeat(32);
    let review = "c".repeat(32);
    let instance = "lease-AbCdEf0123456789";
    for args in [
        vec![
            "documents",
            "live",
            "inventory",
            "--sha256",
            &digest,
            "editor.bundle",
            "--json",
        ],
        vec![
            "documents",
            "live",
            "inspect",
            "--sha256",
            &digest,
            "editor.bundle",
            instance,
            &grant,
            "--json",
        ],
        vec![
            "documents",
            "live",
            "revoke",
            "--sha256",
            &digest,
            "--if-entry-state",
            &review,
            "editor.bundle",
            instance,
            &grant,
            "--json",
        ],
    ] {
        let reason = t.fail(&args);
        assert!(
            reason.contains("exact signed files-v1 build") || reason.contains("non-root owner"),
            "{args:?}: {reason}"
        );
    }
    let reason = t.fail(&[
        "documents",
        "live",
        "revoke",
        "--sha256",
        &digest,
        "editor.bundle",
        instance,
        &grant,
        "--json",
    ]);
    assert!(reason.contains("--if-entry-state"), "{reason}");
    assert!(
        !t.path("xdg-state").exists(),
        "refused live review modified profile"
    );
}

#[test]
fn portal_notifications_explain_and_direct_launch_do_not_acquire_authority() {
    let t = Case::new();
    let manifest = serde_json::from_value(serde_json::json!({
        "version":1, "id":ID, "entrypoint":"AppRun","local_profile":"native-v1",
        "permission":{"optional":{"portal-notifications":true}}
    }))
    .unwrap();
    t.make_manifest("notify.bundle", &manifest);
    let report: Value =
        serde_json::from_str(&t.ok(&["permissions", "explain", "notify.bundle", "--json"]))
            .unwrap();
    for key in ["pinned", "direct"] {
        assert_eq!(report["entry_paths"][key]["status"], "blocked");
        let reasons = report["entry_paths"][key]["blockers"].as_array().unwrap();
        for code in [
            "portal_notifications_managed_launch_required",
            "portal_notifications_signed_publisher_required",
        ] {
            assert!(reasons.contains(&Value::from(code)), "{report}");
        }
    }
    assert_eq!(report["permissions"].as_array().unwrap().len(), 1);
    assert_eq!(report["permissions"][0]["scope"], "portal-notifications");
    assert_ne!(report["permissions"][0]["granted"], true);
    assert!(
        t.fail(&["--internal-open-v1", "notify.bundle"])
            .contains("ordinary installed managed launcher")
    );
    let denied = t.fail(&["grant", "notify.bundle", "portal-notifications"]);
    assert!(
        denied.contains("signed, locally trusted publisher")
            || denied.contains("target non-root user"),
        "{denied}"
    );
    assert!(!t.path("xdg-state").exists());
}

#[test]
fn shared_network_file_chooser_network_pregrant_stops_before_profile_creation() {
    let t = Case::new();
    let manifest: Manifest = serde_json::from_value(serde_json::json!({
        "version":1, "id":ID, "entrypoint":"AppRun",
        "live_file_chooser":"directory-write-shared-network-v1",
        "document_recipient":"profile-v2",
        "permission":{"required":{"network":true,"wayland":true},
                      "optional":{"document-folders-write":true}}
    }))
    .unwrap();
    t.make_manifest("shared.bundle", &manifest);
    let inspected = t.ok(&["inspect", "shared.bundle"]);
    let digest = inspected
        .lines()
        .find_map(|line| line.strip_prefix("sha256="))
        .unwrap();
    assert!(
        t.fail(&["grant", "--sha256", digest, "shared.bundle", "network"])
            .contains("interactive network consent")
    );
    assert!(!t.path("xdg-state").exists(), "pregrant created a profile");
    assert!(
        t.fail(&[
            "grant",
            "--sha256",
            &"0".repeat(64),
            "shared.bundle",
            "network"
        ])
        .contains("does not match expected digest")
    );
    assert!(
        !t.path("xdg-state").exists(),
        "stale grant created a profile"
    );
}

#[test]
fn shared_network_bulk_plan_is_blocked_without_affecting_ordinary_network() {
    use sha2::{Digest, Sha256};
    let t = Case::new();
    let shared: Manifest = serde_json::from_value(serde_json::json!({
        "version":1, "id":ID, "entrypoint":"AppRun",
        "live_file_chooser":"directory-write-shared-network-v1",
        "document_recipient":"profile-v2",
        "permission":{"required":{"network":true,"wayland":true},
                      "optional":{"document-folders-write":true}}
    }))
    .unwrap();
    let ordinary: Manifest = serde_json::from_value(serde_json::json!({
        "version":1, "id":ID, "entrypoint":"AppRun",
        "permission":{"required":{"network":true,"wayland":true}}
    }))
    .unwrap();
    t.make_manifest("shared", &shared);
    t.make_manifest("ordinary", &ordinary);
    for args in [
        vec!["genpkey", "-algorithm", "ED25519", "-out", "fixture.key"],
        vec![
            "pkey",
            "-in",
            "fixture.key",
            "-pubout",
            "-out",
            "fixture.pem",
        ],
    ] {
        assert!(
            Command::new("/usr/bin/openssl")
                .current_dir(t.0.path())
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    }
    t.ok(&["sign", "shared", "fixture.key", "-o", "shared-signed"]);
    t.ok(&["sign", "ordinary", "fixture.key", "-o", "ordinary-signed"]);
    t.ok(&["trust", ID, "fixture.pem"]);
    let inspect = |name| {
        let info = t.ok(&["inspect", name]);
        let digest = info
            .lines()
            .find_map(|l| l.strip_prefix("sha256="))
            .unwrap()
            .to_owned();
        let pubkey = info
            .lines()
            .find_map(|l| l.strip_prefix("publisher-sha256="))
            .unwrap()
            .to_owned();
        (digest, pubkey)
    };
    let (shared_digest, publisher) = inspect("shared-signed");
    let (ordinary_digest, ordinary_publisher) = inspect("ordinary-signed");
    assert_eq!(ordinary_publisher, publisher);
    fs::write(
        t.path("policy.json"),
        serde_json::to_vec(&serde_json::json!({
            "schema":1,"require_signed":true,
            "apps":[{"id":ID,"digests":[shared_digest,ordinary_digest],"publishers":[publisher],
                     "allowed_scopes":["network","wayland","document-folders-write"]}]
        }))
        .unwrap(),
    )
    .unwrap();
    let plan = |file| {
        t.call(&[
            "ops",
            "permissions",
            "plan",
            file,
            "--policy",
            "policy.json",
            "--json",
        ])
    };
    let old = plan("ordinary-signed");
    assert!(old.status.success(), "{old:?}");
    let old: Value = serde_json::from_slice(&old.stdout).unwrap();
    assert_eq!(old["status"], "eligible");
    let blocked = plan("shared-signed");
    assert!(!blocked.status.success(), "{blocked:?}");
    if blocked.status.code() == Some(2) {
        let report: Value = serde_json::from_slice(&blocked.stdout).unwrap();
        assert_eq!(report["status"], "blocked");
        assert!(
            report["blockers"]
                .as_array()
                .unwrap()
                .contains(&Value::from("interactive_network_consent_required"))
        );
        assert!(
            report["required"]
                .as_array()
                .unwrap()
                .iter()
                .all(|row| row["action"] == "blocked")
        );
        fs::write(t.path("plan.json"), &blocked.stdout).unwrap();
        let expected = format!("{:x}", Sha256::digest(&blocked.stdout));
        let apply = t.call(&[
            "ops",
            "permissions",
            "grant",
            "shared-signed",
            "--policy",
            "policy.json",
            "--plan",
            "plan.json",
            "--expected-plan-sha256",
            &expected,
        ]);
        assert_eq!(apply.status.code(), Some(2), "{apply:?}");
        assert_eq!(apply.stdout, blocked.stdout);
    } else {
        // The disposable test HOME need not be an authenticated account
        // route. Refusal at that earlier boundary is safe and cannot be
        // represented as an observed plan; the pure blocker test covers it.
        let diagnostic = String::from_utf8_lossy(&blocked.stderr);
        assert!(diagnostic.contains("system preapproval requires verified canonical account state")
            || diagnostic.contains("system preapproval requires the literal account HOME and default XDG_STATE_HOME"),"{blocked:?}");
        assert!(blocked.stdout.is_empty());
    }
    for digest in [shared_digest, ordinary_digest] {
        assert!(
            !t.path(&format!("xdg-state/bundle/{digest}")).exists(),
            "plan provisioned a profile"
        );
    }
}
