use serde_json::Value;
use std::{ffi::OsStr, fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

fn check(cli: &Path, path: &Path, profile: &str) -> (bool, Value) {
    let o = Command::new(cli)
        .args(["doctor", "--json", "--for", profile])
        .env("PATH", path)
        .output()
        .unwrap();
    (
        o.status.success(),
        serde_json::from_slice(&o.stdout).unwrap(),
    )
}
fn tool(p: &Path) {
    fs::write(p, b"#!/bin/sh\nexit 93\n").unwrap();
    fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
}
fn ids(j: &Value) -> Vec<&str> {
    j["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["id"].as_str().unwrap())
        .collect()
}
#[test]
fn profiles_do_not_gate_each_other() {
    let dir = tempfile::tempdir().unwrap();
    let tools = dir.path().join("bin");
    fs::create_dir(&tools).unwrap();
    let cli = dir.path().join("bundle");
    fs::copy(OsStr::new(env!("CARGO_BIN_EXE_bundle")), &cli).unwrap();
    let (ok, result) = check(&cli, &tools, "pack");
    assert!(!ok);
    assert_eq!(result["prerequisites_ok"], false);
    assert_eq!(ids(&result), ["mkfs.erofs", "bundle-runtime"]);
    tool(&tools.join("mkfs.erofs"));
    fs::write(
        dir.path().join("bundle-runtime"),
        b"test unread payload stub",
    )
    .unwrap();
    assert!(check(&cli, &tools, "pack").0);
    let (ok, result) = check(&cli, &tools, "desktop");
    assert!(!ok);
    assert!(!ids(&result).contains(&"fuse"));
    tool(&tools.join("update-mime-database"));
    tool(&tools.join("update-desktop-database"));
    assert!(check(&cli, &tools, "desktop").0);
    let (_, run) = check(&cli, &tools, "run");
    assert!(!ids(&run).contains(&"mkfs.erofs"));
    let row = run["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == "sandbox-run")
        .unwrap();
    assert_eq!(row["status"], "unknown");
    assert_eq!(row["required"], false);
}
#[test]
fn rejects_ambiguous_and_invalid_profile_options() {
    for args in [
        &["doctor", "--for", "ftp"][..],
        &["doctor", "--json", "--json"],
        &["doctor", "--for", "run", "--for", "pack"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_bundle"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn non_utf8_paths_in_reports_are_only_for_display() {
    use std::{ffi::OsString, os::unix::ffi::OsStringExt};
    let t = tempfile::tempdir().unwrap();
    let tools = t.path().join(OsString::from_vec(vec![b'b', 0xfe]));
    fs::create_dir(&tools).unwrap();
    tool(&tools.join("mkfs.erofs"));
    let (_, report) = check(Path::new(env!("CARGO_BIN_EXE_bundle")), &tools, "pack");
    assert_eq!(report["checks"][0]["id"], "mkfs.erofs");
    assert_eq!(report["checks"][0]["status"], "ok");
    assert_eq!(report["checks"][0]["path_is_utf8"], false);
}
