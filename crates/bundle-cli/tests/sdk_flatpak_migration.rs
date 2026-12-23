use serde_json::{Value, json};
use std::{
    ffi::{OsStr, OsString},
    fs,
    os::unix::{
        ffi::OsStringExt,
        fs::{PermissionsExt, symlink},
    },
    path::{Path, PathBuf},
    process::{Command, Output},
};
use tempfile::TempDir;

const ID: &str = "org.example.FlatpakPlan";
struct Fixture {
    root: TempDir,
    recipe: PathBuf,
    appdir: PathBuf,
    selected: PathBuf,
}
impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let recipe = root.path().join("recipe.json");
        let appdir = root.path().join("appdir");
        fs::create_dir_all(appdir.join("usr/bin")).unwrap();
        let dest = appdir.join("usr/bin/chosen");
        fs::write(&dest, b"#!/bin/sh\ntouch fixture-should-not-run\n").unwrap();
        fs::set_permissions(dest, fs::Permissions::from_mode(0o700)).unwrap();
        let selected = root.path().join("bundle.toml");
        let f = Self {
            root,
            recipe,
            appdir,
            selected,
        };
        f.manifest(ID, "usr/bin/chosen");
        f.source(json!({"id":ID}));
        f
    }
    fn source(&self, v: Value) {
        fs::write(&self.recipe, serde_json::to_vec(&v).unwrap()).unwrap();
    }
    fn manifest(&self, id: &str, entry: &str) {
        fs::write(
            &self.selected,
            format!("version = 1\nid = {id:?}\nentrypoint = {entry:?}\n"),
        )
        .unwrap();
    }
    fn run(&self, recipe: &Path, extra: &[&OsStr]) -> Output {
        let xdg = self.root.path().join("xdg-not-used");
        Command::new(env!("CARGO_BIN_EXE_bundle"))
            .current_dir(self.root.path())
            .env("HOME", &xdg)
            .env("XDG_CACHE_HOME", &xdg)
            .env("XDG_STATE_HOME", &xdg)
            .env("XDG_DATA_HOME", &xdg)
            .env("XDG_CONFIG_HOME", &xdg)
            .env("XDG_RUNTIME_DIR", &xdg)
            .args(["sdk", "migrate", "flatpak", "plan"])
            .arg(recipe)
            .arg("--json")
            .args(extra)
            .output()
            .unwrap()
    }
    fn paired(&self) -> Output {
        self.run(
            &self.recipe,
            &[
                "--bundle-manifest".as_ref(),
                self.selected.as_os_str(),
                "--appdir".as_ref(),
                self.appdir.as_os_str(),
            ],
        )
    }
    fn check_untouched(&self) {
        assert!(!self.root.path().join("fixture-should-not-run").exists());
        assert!(!self.root.path().join("xdg-not-used").exists());
    }
}
fn ok(o: Output) -> Value {
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    serde_json::from_slice(&o.stdout).unwrap()
}
fn err(o: Output) {
    assert!(!o.status.success());
    assert!(o.stdout.is_empty());
}
#[test]
fn inline_and_external_sources_are_inventory_not_commands_or_grants() {
    let f = Fixture::new();
    f.source(json!({"id":ID,"runtime":"org.freedesktop.Platform","runtime-version":"24.08",
        "sdk":"org.freedesktop.Sdk","command":"touch fixture-should-not-run",
        "base":"org.example.Base","base-version":"v1","sdk-extensions":["org.example.Extra"],
        "add-build-extensions":{"org.example.Extra":{}},"x-local":"author secret",
        "modules":["does-not-exist.json",{"name":"ours","build-commands":["touch fixture-should-not-run"],
        "modules":[{"name":"child","sources":["not-read.json",{"type":"inline","contents":"author secret"}]}],
        "sources":[{"type":"git","url":"https://example.invalid/source"},
                   {"type":"file","path":"a-private-local-path"},{"type":"new-source"}]}],
        "finish-args":["--filesystem=/private/example","--nofilesystem=/private/other","--share=network",
        "--talk-name=org.example.Secret","--device=dri","--socket=wayland","--socket=session-bus","--new=secret"]}));
    let p = ok(f.run(&f.recipe, &[]));
    assert_eq!(p["schema"], 1);
    assert_eq!(p["status"], "PLAN_ONLY");
    assert_eq!(p["runtime_version"], "24.08");
    assert_eq!(p["source_execution"], "NOT_RUN");
    assert_eq!(p["output_written"], false);
    assert_eq!(p["requested_permissions"], json!([]));
    assert_eq!(
        p["finish_arg_categories"],
        json!({"bus":2,"device":1,"filesystem":2,"network":1,"other":1,"socket":1})
    );
    assert_eq!(
        p["modules"],
        json!({"inline_modules":2,"module_references":1,"inline_sources":4,
        "source_references":1,"source_kinds":{"git":1,"file":1,"inline":1,"unknown":1}})
    );
    let r = p["review"].as_array().unwrap();
    for expected in [
        "base_and_extensions_not_provided",
        "extension_semantics_not_translated",
        "external_module_references_not_read",
        "external_source_references_not_read",
        "other_manifest_fields_not_translated",
        "module_build_or_other_fields_not_translated",
    ] {
        assert!(r.contains(&json!(expected)));
    }
    for private in [
        "example.invalid",
        "a-private-local-path",
        "/private/",
        "fixture-should-not-run",
        "author secret",
        "org.example.Secret",
    ] {
        assert!(!p.to_string().contains(private));
    }
    f.check_untouched();
}
#[test]
fn explicit_selection_is_static_and_independent_of_foreign_command() {
    let f = Fixture::new();
    f.source(json!({"app-id":ID,"command":"other-program","finish-args":["--share=network"]}));
    let b = fs::read(&f.selected).unwrap();
    let p = ok(f.paired());
    assert_eq!(p["id_field"], "app-id");
    assert_eq!(p["app_id"], ID);
    assert_eq!(p["status"], "PREPARED_APPDIR_VALIDATED");
    assert_eq!(p["prepared"]["declared_entrypoint"], "usr/bin/chosen");
    assert_eq!(p["prepared"]["resolved"]["display"], "usr/bin/chosen");
    assert_eq!(p["requested_permissions"], json!([]));
    assert_eq!(b, fs::read(&f.selected).unwrap());
    f.check_untouched();
}
#[test]
fn invalid_pair_arguments_or_inputs_never_report_prepared() {
    let f = Fixture::new();
    err(f.run(&f.recipe, &["--appdir".as_ref(), f.appdir.as_os_str()]));
    err(f.run(
        &f.recipe,
        &["--bundle-manifest".as_ref(), f.selected.as_os_str()],
    ));
    err(f.run(&f.recipe, &["--json".as_ref()]));
    err(f.run(&f.recipe, &["--unknown".as_ref()]));
    f.manifest("org.example.Other", "usr/bin/chosen");
    err(f.paired());
    f.manifest(ID, "not-present");
    err(f.paired());
    f.manifest(ID, "../chosen");
    err(f.paired());
    f.manifest(ID, "usr/bin/chosen");
    fs::set_permissions(
        f.appdir.join("usr/bin/chosen"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    err(f.paired());
    f.check_untouched();
}
#[test]
fn duplicate_fields_at_any_depth_or_invalid_json_are_rejected() {
    let f = Fixture::new();
    for bad in [
        r#"{"id":"org.example.One","id":"org.example.Two"}"#,
        r#"{"id":"org.example.One","app-id":"org.example.One"}"#,
        r#"{"id":"org.example.One","unknown":[{"x":false,"\u0078":true}]}"#,
        r#"{"id":"org.example.One"} {}"#,
        r#"{"id":"org.example.One",}"#,
        r#"{"id":"org.example.One","modules":{}}"#,
        r#"{"id":"org.example.One","finish-args":[null]}"#,
        r#"{"id":"org.example.One","modules":[7]}"#,
        r#"{"id":"org.example.One","modules":[{"sources":[false]}]}"#,
        r#"{"id":"org.example.One","command":17}"#,
        r#"{"id":"bad/id"}"#,
        r#"{}"#,
    ] {
        fs::write(&f.recipe, bad).unwrap();
        err(f.run(&f.recipe, &[]));
    }
}
#[test]
fn bounded_inputs_and_review_only_formats() {
    let f = Fixture::new();
    for bad in [
        format!(
            "{{\"id\":\"{ID}\",\"x\":{}0{}}}",
            "[".repeat(34),
            "]".repeat(34)
        ),
        format!("{{\"id\":\"{ID}\",\"x\":[{}0]}}", "0,".repeat(16384)),
        format!("{{\"id\":\"{ID}\",\"x\":\"{}\"}}", "a".repeat(8193)),
        format!(
            "{{\"id\":\"{ID}\",\"modules\":[{}\"ref\"]}}",
            "\"ref\",".repeat(512)
        ),
        format!(
            "{{\"id\":\"{ID}\",\"modules\":[{{\"sources\":[{}\"ref\"]}}]}}",
            "\"ref\",".repeat(2048)
        ),
    ] {
        fs::write(&f.recipe, bad).unwrap();
        err(f.run(&f.recipe, &[]));
    }
    let mut bytes = format!("{{\"id\":\"{ID}\"}}").into_bytes();
    bytes.resize(256 * 1024, b' ');
    fs::write(&f.recipe, &bytes).unwrap();
    assert_eq!(ok(f.run(&f.recipe, &[]))["status"], "PLAN_ONLY");
    bytes.push(b' ');
    fs::write(&f.recipe, &bytes).unwrap();
    err(f.run(&f.recipe, &[]));
    for n in [
        "recipe.yaml",
        "recipe.yml",
        "payload.flatpak",
        "package.flatpakref",
    ] {
        let p = f.root.path().join(n);
        fs::write(&p, b"id: org.example.Other").unwrap();
        err(f.run(&p, &[]));
    }
}
#[test]
fn ordinary_explicit_input_files_and_byte_paths() {
    let mut f = Fixture::new();
    let new_name = |suffix: &[u8]| OsString::from_vec([b"author-\xff".as_slice(), suffix].concat());
    for (old, suffix) in [
        (&mut f.recipe, b".json".as_slice()),
        (&mut f.appdir, b"-appdir"),
        (&mut f.selected, b".toml"),
    ] {
        let new = f.root.path().join(new_name(suffix));
        fs::rename(&*old, &new).unwrap();
        *old = new;
    }
    assert_eq!(ok(f.paired())["status"], "PREPARED_APPDIR_VALIDATED");
    let link = f.root.path().join("recipe.json");
    symlink(&f.recipe, &link).unwrap();
    err(f.run(&link, &[]));
    let link = f.root.path().join("bundle.toml");
    symlink(&f.selected, &link).unwrap();
    err(f.run(
        &f.recipe,
        &[
            "--appdir".as_ref(),
            f.appdir.as_os_str(),
            "--bundle-manifest".as_ref(),
            link.as_os_str(),
        ],
    ));
    let dir = f.root.path().join("directory.json");
    fs::create_dir(dir.as_path()).unwrap();
    err(f.run(&dir, &[]));
    f.check_untouched();
}
