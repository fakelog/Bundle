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

fn live_directory_manifest() -> Value {
    serde_json::json!({
        "version": 1,
        "id": "org.example.Ide",
        "entrypoint": "AppRun",
        "document_recipient": "profile-v2",
        "live_file_chooser": "directory-write-v1",
        "permission": {"optional": {"document-folders-write": true}}
    })
}

#[test]
fn live_file_chooser_mode_requires_exact_grouped_authority_and_private_bus_contract() {
    use bundle_core::{Manifest, Permission};
    use serde_json::json;
    fn valid(value: Value) -> bool {
        serde_json::from_value::<Manifest>(value).is_ok_and(|m| m.validate().is_ok())
    }
    let m: Manifest = serde_json::from_value(live_directory_manifest()).unwrap();
    m.validate().unwrap();
    assert!(m.live_file_chooser_directory_write_v1());
    assert_eq!(
        m.builtins().collect::<Vec<_>>(),
        [Permission::DocumentFoldersWrite]
    );
    assert!(!m.required(Permission::DocumentFoldersWrite));
    for invalid in [
        json!(null),
        json!(true),
        json!(1),
        json!("directory-read-v1"),
        json!({"DirectoryWriteV1":null}),
    ] {
        let mut m = live_directory_manifest();
        m["live_file_chooser"] = invalid;
        assert!(!valid(m));
    }
    let mut m = live_directory_manifest();
    m.as_object_mut().unwrap().remove("document_recipient");
    assert!(!valid(m));
    let mut m = live_directory_manifest();
    m["local_profile"] = json!("native-v1");
    assert!(!valid(m));
    let mut m = live_directory_manifest();
    m["permission"] = json!({"required":{"document-folders-write":true}});
    assert!(!valid(m));
    let mut m = live_directory_manifest();
    m["permission"] = json!({"optional":{"document-folders":true}});
    assert!(!valid(m));
    let mut m = live_directory_manifest();
    m["permission"] = json!({"optional":{"documents-write":true}});
    assert!(!valid(m));
    for scope in [
        "documents",
        "document-folders",
        "documents-write",
        "notifications",
        "network",
        "x11",
    ] {
        for group in ["required", "optional"] {
            let mut m = live_directory_manifest();
            if group == "required" {
                m["permission"]["required"] = json!({(scope):true});
            } else {
                m["permission"]["optional"][scope] = json!(true);
            }
            assert!(!valid(m), "{group}.{scope}");
        }
    }
    let mut m = live_directory_manifest();
    m["managed_launch_actions"] = json!("permission-workspace-v1");
    assert!(!valid(m));
    // Other, nonconflicting display/resource permissions remain declarable.
    let mut m = live_directory_manifest();
    m["permission"]["required"] = json!({"wayland":true});
    m["permission"]["optional"]["audio"] = json!(true);
    assert!(valid(m));
}

fn shared_network_directory_manifest() -> Value {
    let mut value = live_directory_manifest();
    value["live_file_chooser"] = serde_json::json!("directory-write-shared-network-v1");
    value["permission"]["required"] = serde_json::json!({"network":true});
    value
}

#[test]
fn live_directory_shared_network_is_an_explicit_required_permission_mode() {
    use bundle_core::{LiveFileChooser, Manifest, Permission};
    use serde_json::json;
    let base = shared_network_directory_manifest();
    let parse = |value: Value| serde_json::from_value::<Manifest>(value).unwrap();
    let valid = |value: Value| {
        serde_json::from_value::<Manifest>(value).is_ok_and(|m| m.validate().is_ok())
    };
    let m = parse(base.clone());
    m.validate().unwrap();
    assert_eq!(
        m.live_file_chooser,
        Some(LiveFileChooser::DirectoryWriteSharedNetworkV1)
    );
    assert!(m.live_file_chooser_directory_write_v1());
    assert!(m.live_file_chooser_shared_network_v1());
    assert!(m.private_portal_enabled() && m.document_recipient_profile_v2());
    assert!(!m.live_file_chooser_files_v1());
    assert!(m.required(Permission::Network));
    assert!(!m.required(Permission::DocumentFoldersWrite));
    assert_eq!(
        serde_json::to_value(&m).unwrap()["live_file_chooser"],
        "directory-write-shared-network-v1"
    );
    assert_eq!(
        m.builtins().collect::<Vec<_>>(),
        [Permission::Network, Permission::DocumentFoldersWrite]
    );

    let mut old = base.clone();
    old["live_file_chooser"] = json!("directory-write-v1");
    assert!(!valid(old));
    let isolated = parse(live_directory_manifest());
    isolated.validate().unwrap();
    assert!(isolated.live_file_chooser_directory_write_v1());
    assert!(!isolated.live_file_chooser_shared_network_v1());

    let mut absent = base.clone();
    absent["permission"]
        .as_object_mut()
        .unwrap()
        .remove("required");
    assert!(!valid(absent.clone()));
    absent["permission"]["optional"]["network"] = json!(true);
    assert!(!valid(absent));
    let mut disabled = base.clone();
    disabled["permission"]["required"]["network"] = json!(false);
    assert!(!valid(disabled));
    let mut duplicate = base.clone();
    duplicate["permission"]["optional"]["network"] = json!(true);
    assert!(!valid(duplicate));
    let mut legacy = base.clone();
    legacy["permissions"] = json!(["network"]);
    assert!(!valid(legacy));
    let mut no_profile = base.clone();
    no_profile
        .as_object_mut()
        .unwrap()
        .remove("document_recipient");
    assert!(!valid(no_profile));
    let mut wrong_profile = base.clone();
    wrong_profile["local_profile"] = json!("native-v1");
    assert!(!valid(wrong_profile));
    let mut no_folder = base.clone();
    no_folder["permission"]["optional"] = json!({});
    assert!(!valid(no_folder));
    let mut required_folder = base.clone();
    required_folder["permission"]["optional"] = json!({});
    required_folder["permission"]["required"]["document-folders-write"] = json!(true);
    assert!(!valid(required_folder));

    for scope in [
        "documents",
        "document-folders",
        "documents-write",
        "notifications",
        "x11",
        "portal-notifications",
        "desktop-settings",
        "open-uri-https",
    ] {
        for group in ["required", "optional"] {
            let mut mixed = base.clone();
            mixed["permission"][group][scope] = json!(true);
            assert!(!valid(mixed), "{group}.{scope}");
        }
    }
    let mut managed = base.clone();
    managed["managed_launch_actions"] = json!("permission-workspace-v1");
    assert!(!valid(managed));
    let mut display = base;
    display["permission"]["required"]["wayland"] = json!(true);
    display["permission"]["required"]["device"] = json!({"dri":true});
    display["permission"]["optional"]["audio"] = json!(true);
    assert!(valid(display));
}

#[test]
fn live_file_chooser_settings_are_optional_separate_and_do_not_widen_other_scopes() {
    use bundle_core::{Manifest, Permission};
    use serde_json::json;
    let mut value = live_directory_manifest();
    value["permission"]["optional"]["desktop-settings"] = json!(true);
    let manifest: Manifest = serde_json::from_value(value.clone()).unwrap();
    manifest.validate().unwrap();
    assert!(manifest.live_file_chooser_directory_write_v1());
    assert_eq!(
        manifest.builtins().collect::<Vec<_>>(),
        [
            Permission::DocumentFoldersWrite,
            Permission::DesktopSettings,
        ]
    );
    assert!(!manifest.required(Permission::DesktopSettings));
    assert!(!manifest.required(Permission::DocumentFoldersWrite));
    // Additional opt-in does not make conflicting declarations legal.
    let mut mixed = value.clone();
    mixed["permission"]["optional"]["notifications"] = json!(true);
    let mixed: Manifest = serde_json::from_value(mixed).unwrap();
    assert!(mixed.validate().is_err());
    let mut required = live_directory_manifest();
    required["permission"]["required"] = json!({"desktop-settings":true});
    let required: Manifest = serde_json::from_value(required).unwrap();
    assert!(required.validate().is_err());
    // Omit the live mode and workspace declaration: existing Settings-only
    // manifests continue to use their own normal session bus policy.
    value.as_object_mut().unwrap().remove("live_file_chooser");
    value.as_object_mut().unwrap().remove("document_recipient");
    value["permission"]["optional"] = json!({"desktop-settings":true});
    let ordinary: Manifest = serde_json::from_value(value).unwrap();
    ordinary.validate().unwrap();
    assert!(!ordinary.live_file_chooser_directory_write_v1());
    assert_eq!(
        ordinary.builtins().collect::<Vec<_>>(),
        [Permission::DesktopSettings]
    );
    assert!(
        serde_json::to_value(ordinary)
            .unwrap()
            .get("live_file_chooser")
            .is_none()
    );
}

#[test]
fn live_file_chooser_sdk_reports_only_the_opted_in_declaration() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path();
    // Use a real ELF without packaging or executing it.
    fs::copy(env!("CARGO_BIN_EXE_bundle"), p.join("AppRun")).unwrap();
    fs::set_permissions(p.join("AppRun"), fs::Permissions::from_mode(0o755)).unwrap();
    let manifest = p.join("manifest.json");
    let m = live_directory_manifest();
    fs::write(&manifest, serde_json::to_vec(&m).unwrap()).unwrap();
    let args = ["--manifest", manifest.to_str().unwrap()];
    let r = report(&invoke(p, &args));
    assert_eq!(r["live_file_chooser"], "directory-write-v1");
    fs::write(
        &manifest,
        serde_json::to_vec(&shared_network_directory_manifest()).unwrap(),
    )
    .unwrap();
    let r = report(&invoke(p, &args));
    assert_eq!(r["live_file_chooser"], "directory-write-shared-network-v1");
    let plain = Command::new(env!("CARGO_BIN_EXE_bundle"))
        .current_dir(p)
        .args(["sdk", "inspect"])
        .arg(p)
        .args(args)
        .output()
        .unwrap();
    assert!(plain.status.success());
    assert!(String::from_utf8_lossy(&plain.stdout).contains(
        "live_file_chooser: directory-write-shared-network-v1 (declared; runtime not checked)"
    ));
    let mut old = m;
    old.as_object_mut().unwrap().remove("live_file_chooser");
    old["managed_launch_actions"] = serde_json::json!("permission-workspace-v1");
    fs::write(&manifest, serde_json::to_vec(&old).unwrap()).unwrap();
    let r = report(&invoke(p, &args));
    assert!(r.get("live_file_chooser").is_none());
    let parsed: bundle_core::Manifest = serde_json::from_value(old).unwrap();
    parsed.validate().unwrap();
    assert!(!parsed.live_file_chooser_directory_write_v1());
    assert!(
        serde_json::to_value(parsed)
            .unwrap()
            .get("live_file_chooser")
            .is_none()
    );
}

#[test]
fn open_uri_https_scope_is_optional_native_and_independent() {
    use bundle_core::{Manifest, Permission};
    use serde_json::json;
    fn valid(v: &Value) -> bool {
        serde_json::from_value::<Manifest>(v.clone()).is_ok_and(|m| m.validate().is_ok())
    }
    let ordinary = json!({
        "version":1, "id":"org.example.Links","entrypoint":"AppRun",
        "local_profile":"native-v1",
        "permission":{"optional":{"open-uri-https":true}}
    });
    let m: Manifest = serde_json::from_value(ordinary.clone()).unwrap();
    m.validate().unwrap();
    assert!(m.open_uri_https());
    assert_eq!(m.builtins().collect::<Vec<_>>(), [Permission::OpenUriHttps]);
    assert!(m.profile_contract().documents_disabled());
    assert!(!m.live_file_chooser_directory_write_v1());
    assert!(!m.required(Permission::OpenUriHttps));
    assert!(!Permission::OpenUriHttps.supports_optional_launch_request());
    assert_eq!(
        Permission::parse("open-uri-https").unwrap(),
        Permission::OpenUriHttps
    );
    let mut mixed = live_directory_manifest();
    mixed["permission"]["optional"]["open-uri-https"] = json!(true);
    mixed["permission"]["optional"]["desktop-settings"] = json!(true);
    assert!(valid(&mixed));
    for base in [&ordinary, &mixed] {
        for scope in [
            "network",
            "notifications",
            "x11",
            "documents",
            "documents-write",
            "document-folders",
        ] {
            let mut v = base.clone();
            v["permission"]["optional"][scope] = json!(true);
            assert!(!valid(&v), "{scope}");
        }
        let mut v = base.clone();
        v["permission"]["optional"]["audio"] = json!(true);
        v["managed_launch_actions"] = json!("permission-v1");
        assert!(!valid(&v));
        let mut v = base.clone();
        v["permission"]["optional"]
            .as_object_mut()
            .unwrap()
            .remove("open-uri-https");
        v["permission"]["required"] = json!({"open-uri-https":true});
        assert!(!valid(&v));
    }
    let mut legacy = ordinary.clone();
    legacy.as_object_mut().unwrap().remove("local_profile");
    assert!(!valid(&legacy));
    legacy.as_object_mut().unwrap().remove("permission");
    legacy["permissions"] = json!(["open-uri-https"]);
    assert!(!valid(&legacy));
    for val in [json!(1), json!("true"), json!(null)] {
        let mut malformed = ordinary.clone();
        malformed["permission"]["optional"]["open-uri-https"] = val;
        assert!(!valid(&malformed));
    }
}

#[test]
fn open_uri_https_sdk_reports_declaration_only_for_opt_in() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path();
    executable(&p.join("AppRun"), b"#!/bin/sh\nexit 0\n");
    let manifest = p.join("manifest.json");
    let mut m = serde_json::json!({
        "version":1,"entrypoint":"AppRun","id":"org.example.Links","local_profile":"native-v1",
        "permission":{"optional":{"open-uri-https":true}}
    });
    let args = ["--manifest", manifest.to_str().unwrap()];
    fs::write(&manifest, serde_json::to_vec(&m).unwrap()).unwrap();
    let scoped = report(&invoke(p, &args));
    assert_eq!(scoped["open_uri_https_declared"], true);
    assert!(scoped.get("live_file_chooser").is_none());
    m["permission"]["optional"]["open-uri-https"] = false.into();
    fs::write(&manifest, serde_json::to_vec(&m).unwrap()).unwrap();
    assert!(
        report(&invoke(p, &args))
            .get("open_uri_https_declared")
            .is_none()
    );
}

#[test]
fn live_files_v1_independent_optional_scopes_and_no_workspace() {
    use bundle_core::{Manifest, Permission};
    use serde_json::json;
    let base = json!({
        "version":1, "id":"org.example.Editor","entrypoint":"AppRun",
        "document_recipient":"profile-v2","live_file_chooser":"files-v1",
        "permission":{"optional":{}}
    });
    let valid = |value: Value| {
        serde_json::from_value::<Manifest>(value).is_ok_and(|m| m.validate().is_ok())
    };
    assert!(!valid(base.clone()));
    for scope in ["documents", "documents-write"] {
        let mut v = base.clone();
        v["permission"]["optional"][scope] = json!(true);
        let m: Manifest = serde_json::from_value(v.clone()).unwrap();
        m.validate().unwrap();
        assert!(m.live_file_chooser_enabled());
        assert!(m.live_file_chooser_files_v1());
        assert!(!m.live_file_chooser_directory_write_v1());
        assert_eq!(
            m.builtins().collect::<Vec<_>>(),
            [Permission::parse(scope).unwrap()]
        );
        let mut required = base.clone();
        required["permission"]["required"] = json!({(scope): true});
        assert!(!valid(required));
        let mut old = v.clone();
        old.as_object_mut().unwrap().remove("document_recipient");
        assert!(!valid(old));
        let mut mixed = v.clone();
        mixed["permission"]["optional"]["open-uri-https"] = json!(true);
        mixed["permission"]["optional"]["desktop-settings"] = json!(true);
        assert!(valid(mixed));
        for forbidden in [
            "document-folders",
            "document-folders-write",
            "network",
            "notifications",
            "x11",
        ] {
            let mut bad = v.clone();
            bad["permission"]["optional"][forbidden] = json!(true);
            assert!(!valid(bad), "{forbidden}");
        }
        v["permission"]["optional"]["audio"] = json!(true);
        v["managed_launch_actions"] = json!("permission-v1");
        assert!(!valid(v));
    }
    let mut both = base.clone();
    both["permission"]["optional"] = json!({"documents":true,"documents-write":true});
    assert!(valid(both.clone()));
    let t = tempfile::tempdir().unwrap();
    let p = t.path();
    executable(&p.join("AppRun"), b"#!/bin/sh\nexit 0\n");
    let manifest = p.join("manifest.json");
    fs::write(&manifest, serde_json::to_vec(&both).unwrap()).unwrap();
    assert_eq!(
        report(&invoke(p, &["--manifest", manifest.to_str().unwrap()]))["live_file_chooser"],
        "files-v1"
    );
}

#[test]
fn portal_notifications_requires_private_profile_and_independent_saved_scope() {
    use bundle_core::{Manifest, Permission};
    use serde_json::json;

    let standalone = json!({
        "version": 1, "id":"org.example.Notices","entrypoint":"AppRun",
        "local_profile":"native-v1",
        "permission":{"optional":{"portal-notifications":true}}
    });
    let parse = |v: &Value| {
        serde_json::from_value::<Manifest>(v.clone())
            .ok()
            .filter(|m| m.validate().is_ok())
    };
    let m = parse(&standalone).unwrap();
    assert!(m.private_portal_enabled() && m.portal_notifications());
    assert!(!m.open_uri_https() && !m.live_file_chooser_enabled());
    assert_eq!(
        m.builtins().collect::<Vec<_>>(),
        [Permission::PortalNotifications]
    );
    assert_eq!(
        Permission::parse("portal-notifications").unwrap(),
        Permission::PortalNotifications
    );
    assert!(!Permission::PortalNotifications.supports_optional_launch_request());

    let mut live = live_directory_manifest();
    live["permission"]["optional"]["portal-notifications"] = json!(true);
    for base in [&standalone, &live] {
        let mut mixed = base.clone();
        for scope in ["open-uri-https", "desktop-settings"] {
            mixed["permission"]["optional"][scope] = json!(true);
        }
        assert!(parse(&mixed).is_some());
        for incompatible in ["notifications", "x11", "network"] {
            let mut bad = base.clone();
            bad["permission"]["optional"][incompatible] = json!(true);
            assert!(parse(&bad).is_none(), "{incompatible}");
        }
    }
    let mut required = standalone.clone();
    required["permission"] = json!({"required":{"portal-notifications":true}});
    assert!(parse(&required).is_none());
    let mut invalid = standalone.clone();
    invalid.as_object_mut().unwrap().remove("local_profile");
    assert!(parse(&invalid).is_none());
    invalid.as_object_mut().unwrap().remove("permission");
    invalid["permissions"] = json!(["portal-notifications"]);
    assert!(parse(&invalid).is_none());
    invalid["permissions"] = json!(["notifications"]);
    let legacy = parse(&invalid).unwrap();
    assert!(!legacy.private_portal_enabled());
    assert_eq!(
        legacy.builtins().collect::<Vec<_>>(),
        [Permission::Notifications]
    );

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    executable(&root.join("AppRun"), b"#!/bin/sh\nexit 0\n");
    let path = root.join("manifest.json");
    let args = ["--manifest", path.to_str().unwrap()];
    for (value, declared) in [(&standalone, true), (&invalid, false)] {
        fs::write(&path, serde_json::to_vec(value).unwrap()).unwrap();
        assert_eq!(
            report(&invoke(root, &args)).get("portal_notifications_declared"),
            declared.then_some(&Value::Bool(true))
        );
    }
}
