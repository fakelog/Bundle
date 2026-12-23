use serde_json::Value;
use std::{
    ffi::OsString,
    fs,
    os::unix::{
        ffi::OsStringExt,
        fs::{PermissionsExt, symlink},
    },
    path::{Path, PathBuf},
    process::{Command, Output},
};

fn invoke(root: &Path, flags: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bundle"))
        .current_dir(root)
        .args(["sdk", "inspect"])
        .arg(root)
        .args(flags)
        .arg("--json")
        .output()
        .unwrap()
}
fn report(o: &Output) -> Value {
    assert!(
        o.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    serde_json::from_slice(&o.stdout).unwrap()
}
fn cc(args: &[&str], dir: &Path) {
    let o = Command::new("cc")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&o.stderr)
    );
}
fn executable(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}
fn object<'a>(j: &'a Value, path: &str) -> &'a Value {
    j["objects"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["path"]["display"] == path)
        .unwrap()
}
fn dep<'a>(elf: &'a Value, name: &str) -> &'a Value {
    elf["dependencies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == name)
        .unwrap()
}

#[test]
fn static_binary_and_manifest_or_preview_id() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path();
    fs::write(p.join("main.c"), "int main(void) {return 0;}").unwrap();
    cc(&["-static", "main.c", "-o", "AppRun"], p);
    let r = report(&invoke(p, &[]));
    assert_eq!(r["schema"], 1);
    assert_eq!(r["temporary_id"], true);
    assert_eq!(r["entrypoint"]["kind"], "elf");
    let elf = object(&r, "AppRun");
    assert_eq!(elf["class"], "ELF64");
    assert!(elf["interpreter"].is_null());
    assert_eq!(elf["needed"], serde_json::json!([]));
    fs::rename(p.join("AppRun"), p.join("renamed")).unwrap();
    let m = p.join("manifest.toml");
    fs::write(
        &m,
        "version=1\nid='org.example.Static'\nentrypoint='renamed'\n",
    )
    .unwrap();
    let r = report(&invoke(p, &["--manifest", m.to_str().unwrap()]));
    assert_eq!(r["temporary_id"], false);
    assert_eq!(r["entrypoint"]["resolved"]["display"], "renamed");
}

fn shared(dir: &Path) {
    for sub in ["bin", "lib", "alt"] {
        fs::create_dir(dir.join(sub)).unwrap();
    }
    fs::write(dir.join("main.c"),"#include <stdio.h>\nextern int top(void); int main(void){return printf(\"%d\\n\",top()) < 0;}").unwrap();
    fs::write(
        dir.join("top.c"),
        "extern int bottom(void);int top(void){return bottom()+1;}",
    )
    .unwrap();
    fs::write(dir.join("bottom.c"), "int bottom(void){return 41;}").unwrap();
    cc(
        &[
            "-shared",
            "-fPIC",
            "bottom.c",
            "-Wl,-soname,libbe-sdk-bottom.so",
            "-o",
            "lib/libbe-sdk-bottom.so",
        ],
        dir,
    );
    cc(
        &[
            "-shared",
            "-fPIC",
            "top.c",
            "-Wl,-soname,libbe-sdk-top.so",
            "-Wl,-rpath,$ORIGIN",
            "-Llib",
            "-l:libbe-sdk-bottom.so",
            "-o",
            "lib/libbe-sdk-top.so",
        ],
        dir,
    );
    cc(
        &[
            "main.c",
            "-Wl,-rpath,$ORIGIN/../lib:$ORIGIN/../alt:/home/a-private/location::$LIB",
            "-Wl,-rpath-link,lib",
            "-Llib",
            "-l:libbe-sdk-top.so",
            "-o",
            "bin/native",
        ],
        dir,
    );
    symlink("bin/native", dir.join("AppRun")).unwrap();
}

#[test]
fn inventories_nested_bundled_dependency_and_unverified_host_abi() {
    let t = tempfile::tempdir().unwrap();
    shared(t.path());
    let a = invoke(t.path(), &["--id", "org.example.Shared"]);
    let b = invoke(t.path(), &["--id", "org.example.Shared"]);
    assert_eq!(a.stdout, b.stdout, "report must be repeatable");
    assert!(!String::from_utf8_lossy(&a.stdout).contains("/home/a-private"));
    assert!(!String::from_utf8_lossy(&a.stdout).contains(&*t.path().to_string_lossy()));
    let j = report(&a);
    assert_eq!(j["partial"], false);
    let app = object(&j, "bin/native");
    assert_eq!(dep(app, "libbe-sdk-top.so")["status"], "bundled_candidate");
    assert_eq!(dep(app, "libc.so.6")["status"], "host_candidate");
    assert!(
        app["interpreter"]
            .as_str()
            .unwrap()
            .ends_with("ld-linux-x86-64.so.2")
    );
    let versions = app["version_requirements"].as_array().unwrap();
    assert!(
        versions
            .iter()
            .any(|v| v["library"] == "libc.so.6"
                && v["name"].as_str().unwrap().starts_with("GLIBC_"))
    );
    assert!(["absolute", "empty", "unsupported"].iter().all(|kind| {
        app["runpath"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["kind"] == *kind)
    }));
    assert_eq!(
        dep(object(&j, "lib/libbe-sdk-top.so"), "libbe-sdk-bottom.so")["status"],
        "bundled_candidate"
    );
    fs::copy(
        t.path().join("lib/libbe-sdk-top.so"),
        t.path().join("alt/libbe-sdk-top.so"),
    )
    .unwrap();
    let j = report(&invoke(t.path(), &[]));
    assert_eq!(
        dep(object(&j, "bin/native"), "libbe-sdk-top.so")["reason"],
        "ambiguous_reachable_candidates"
    );
    fs::remove_file(t.path().join("alt/libbe-sdk-top.so")).unwrap();
    fs::rename(
        t.path().join("lib/libbe-sdk-top.so"),
        t.path().join("alt/incorrect-name.so"),
    )
    .unwrap();
    let j = report(&invoke(t.path(), &[]));
    assert_eq!(
        dep(object(&j, "bin/native"), "libbe-sdk-top.so")["reason"],
        "not_reachable_in_supported_search_paths"
    );
    fs::remove_file(t.path().join("alt/incorrect-name.so")).unwrap();
    let j = report(&invoke(t.path(), &[]));
    assert_eq!(
        dep(object(&j, "bin/native"), "libbe-sdk-top.so")["reason"],
        "no_bundled_candidate_found"
    );
}

#[test]
fn scripts_are_never_run_and_unreadable_elf_and_depth_mark_partial() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path();
    executable(&p.join("AppRun"), b"#!/bin/sh\ntouch sentinel\n");
    fs::write(p.join("bad-elf"), b"\x7fELF\x02\x01\x01").unwrap();
    let deep = (0..16).fold(PathBuf::from(p), |s, _| s.join("deep"));
    fs::create_dir_all(&deep).unwrap();
    let j = report(&invoke(p, &[]));
    assert!(!p.join("sentinel").exists());
    assert_eq!(j["entrypoint"]["kind"], "script");
    assert_eq!(j["entrypoint"]["shebang_interpreter"], "/bin/sh");
    assert_eq!(j["partial"], true);
    assert!(
        ["depth_limit", "elf_unreadable_or_reader_limit"]
            .iter()
            .all(|code| j["notices"]
                .as_array()
                .unwrap()
                .iter()
                .any(|n| n["code"] == *code))
    );
}

#[test]
fn scanner_limits_large_elf_and_preserves_non_utf8_path_bytes() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path();
    fs::write(p.join("main.c"), "int main(void) {return 0;}").unwrap();
    cc(&["-static", "main.c", "-o", "AppRun"], p);
    let raw = OsString::from_vec(b"f\xff".to_vec());
    fs::copy(p.join("AppRun"), p.join(raw)).unwrap();
    let large = p.join("large");
    fs::write(&large, b"\x7fELF").unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(large)
        .unwrap()
        .set_len(65 * 1024 * 1024)
        .unwrap();
    let j = report(&invoke(p, &[]));
    assert_eq!(j["partial"], true);
    assert!(
        j["objects"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["path"]["unix_hex"] == "66ff")
    );
    assert!(
        j["notices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["code"] == "elf_size_limit")
    );
}
