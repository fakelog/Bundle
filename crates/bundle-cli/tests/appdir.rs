use serde_json::Value;
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
    process::{Command, Output},
};

fn fixture() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let entry = dir.path().join("AppRun");
    fs::write(&entry, b"#!/bin/sh\ntouch \"$PWD/ran-during-lint\"\n").unwrap();
    fs::set_permissions(&entry, fs::Permissions::from_mode(0o755)).unwrap();
    dir
}
fn lint(p: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bundle"))
        .current_dir(p)
        .env("PATH", "/no-tools-for-lint")
        .args(["lint", ".", "--id", "org.example.Reader"])
        .output()
        .unwrap()
}
#[test]
fn reads_only_display_metadata_and_never_executes_appdir() {
    let dir = fixture();
    let root = dir.path();
    let initial = lint(root);
    assert!(initial.status.success());
    let v: Value = serde_json::from_slice(&initial.stdout).unwrap();
    assert_eq!(v["id"], "org.example.Reader");
    assert!(v.get("desktop").is_none());
    fs::create_dir(root.join("metadata")).unwrap();
    fs::write(root.join("metadata/reader.desktop"),"[Desktop Entry]\nName[ru]=Читалка\nType=Application\nName=Reader\\sPro\nComment=Read books\nExec=/bin/false\nActions=Edit;\n[Desktop Action Edit]\nName=Unrelated\nExec=/other\n").unwrap();
    symlink("metadata/reader.desktop", root.join("Reader.desktop")).unwrap();
    let result = lint(root);
    assert!(result.status.success(), "{:?}", result.stderr);
    let v: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(v["entrypoint"], "AppRun");
    assert_eq!(v["desktop"]["name"], "Reader Pro");
    assert_eq!(v["desktop"]["comment"], "Read books");
    assert!(!root.join("ran-during-lint").exists());
    assert!(!String::from_utf8(result.stdout).unwrap().contains("Exec"));
    fs::write(root.join("two.desktop"), "irrelevant").unwrap();
    let r = lint(root);
    assert!(!r.status.success());
    assert!(String::from_utf8(r.stderr).unwrap().contains("--manifest"));
}
#[test]
fn lint_checks_the_resolved_simple_launcher_target() {
    let dir = fixture();
    fs::write(
        dir.path().join("AppRun"),
        "#!/bin/sh\nexec \"$APPDIR/not-present\" \"$@\"\n",
    )
    .unwrap();
    assert!(!lint(dir.path()).status.success());
}
#[test]
fn rejects_ambiguous_groups_and_invalid_manifest_labels() {
    let dir = fixture();
    let desktop = dir.path().join("a.desktop");
    for content in [
        "[Desktop Entry]\nType=Application\nName=A\nName=B",
        "[Desktop Entry]\nType=Link\nName=A",
        "[Desktop Entry]\nType=Application\nName=multi\\nline",
        "[Desktop Entry]\nType=Application\nName=A\n[Desktop Entry]\nName=B",
    ] {
        fs::write(&desktop, content).unwrap();
        assert!(!lint(dir.path()).status.success());
    }
}
