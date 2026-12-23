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

const ID: &str = "org.example.BundleHello";
const DESKTOP: &str =
    include_str!("../../../examples/metadata-app/assets/org.example.BundleHello.desktop");
const META: &str =
    include_str!("../../../examples/metadata-app/assets/org.example.BundleHello.metainfo.xml");
const MANIFEST: &str = include_str!("../../../examples/metadata-app/bundle.toml");

struct Lab {
    _temp: tempfile::TempDir,
    root: PathBuf,
    app: PathBuf,
    xml: PathBuf,
    desktop: PathBuf,
    manifest: PathBuf,
    validators: PathBuf,
}
impl Lab {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp
            .path()
            .join(OsString::from_vec(b"-unusual name \xff".to_vec()));
        let app = root.join("App Dir");
        let entry = app.join("usr/bin/bundle-meta-hello");
        fs::create_dir_all(entry.parent().unwrap()).unwrap();
        fs::write(&entry, b"#!/bin/sh\ntouch APP_EXECUTED\n").unwrap();
        fs::set_permissions(&entry, fs::Permissions::from_mode(0o755)).unwrap();
        symlink("usr/bin/bundle-meta-hello", app.join("AppRun")).unwrap();
        let xml = root.join(format!("{ID}.metainfo.xml"));
        let desktop = root.join(format!("{ID}.desktop"));
        let manifest = root.join("manifest file.toml");
        let validators = root.join("absent-validator");
        fs::write(&xml, META).unwrap();
        fs::write(&desktop, DESKTOP).unwrap();
        fs::write(&manifest, MANIFEST).unwrap();
        Self {
            _temp: temp,
            root,
            app,
            xml,
            desktop,
            manifest,
            validators,
        }
    }
    fn check(&self) -> Output {
        self.run(&self.desktop, &self.xml, &self.validators, false)
    }
    fn run(&self, desktop: &Path, xml: &Path, tools: &Path, auto: bool) -> Output {
        self.command(desktop, xml, tools, auto)
            .arg("--json")
            .output()
            .unwrap()
    }
    fn review(&self) -> Output {
        self.command(&self.desktop, &self.xml, &self.validators, false)
            .args(["--launch-review", "--json"])
            .output()
            .unwrap()
    }
    fn command(&self, desktop: &Path, xml: &Path, tools: &Path, auto: bool) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_bundle"));
        let private = self.root.join("xdg");
        for key in [
            "HOME",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_CACHE_HOME",
            "XDG_STATE_HOME",
            "XDG_RUNTIME_DIR",
        ] {
            c.env(key, private.join(key));
        }
        c.current_dir(&self.root)
            .args(["sdk", "metadata", "check"])
            .arg(&self.app);
        if auto {
            c.args(["--id", ID]);
        } else {
            c.arg("--manifest").arg(&self.manifest);
        }
        c.arg("--metainfo")
            .arg(xml)
            .arg("--desktop")
            .arg(desktop)
            .arg("--appstream-root")
            .arg(tools);
        c
    }
    fn bad(&self, problem: &str) {
        let o = self.check();
        assert_eq!(o.status.code(), Some(1), "{o:?}");
        let j = json(&o);
        assert!(
            j["problems"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p == problem),
            "{j}"
        );
        assert_eq!(j["appstreamcli"]["status"], "NOT_RUN");
    }
}

fn json(o: &Output) -> Value {
    serde_json::from_slice(&o.stdout).expect("expected JSON report")
}

#[test]
fn deterministic_unicode_locales_and_no_paths_in_report() {
    let l = Lab::new();
    let o = l.check();
    assert_eq!(o.status.code(), Some(2), "{o:?}");
    assert_eq!(o.stdout, l.check().stdout);
    let j = json(&o);
    assert_eq!(j["status"], "PARTIAL");
    assert_eq!(j["appstreamcli"]["status"], "NOT_RUN");
    assert_eq!(j["expected_desktop"], format!("{ID}.desktop"));
    assert_eq!(j["metainfo_sha256"].as_str().unwrap().len(), 64);
    assert_eq!(j["desktop_sha256"].as_str().unwrap().len(), 64);
    assert_eq!(j["problems"], serde_json::json!([]));
    assert_eq!(
        j["compared_locales"],
        serde_json::json!([
            "name:default",
            "name:fr-fr",
            "summary:default",
            "summary:fr-fr"
        ])
    );
    assert!(!String::from_utf8_lossy(&o.stdout).contains("-unusual name"));
    assert!(!l.root.join("APP_EXECUTED").exists());
    assert_eq!(
        l.run(&l.desktop, &l.xml, &l.validators, true).status.code(),
        Some(2)
    );
}

#[test]
fn wrong_ids_types_launchable_and_basename_are_rejected() {
    let l = Lab::new();
    for (body, code) in [
        (
            META.replace(&format!("<id>{ID}</id>"), "<id>org.example.Other</id>"),
            "component_id_mismatch",
        ),
        (
            META.replace("desktop-application", "console-application"),
            "not_desktop_application_metainfo",
        ),
        (
            META.replace(
                &format!(">{ID}.desktop</launchable>"),
                ">org.example.Other.desktop</launchable>",
            ),
            "desktop_launchable_mismatch",
        ),
        (
            META.replace(
                "</component>",
                &format!("<launchable type=\"desktop-id\">{ID}.desktop</launchable></component>"),
            ),
            "duplicate_or_localized_desktop_launchable",
        ),
        (
            META.replace("</component>", "<id>org.example.Other</id></component>"),
            "duplicate_or_localized_component_id",
        ),
        (
            META.replace("<summary>Print a greeting to the terminal</summary>", ""),
            "missing_default_metainfo_name_or_summary",
        ),
    ] {
        fs::write(&l.xml, body).unwrap();
        l.bad(code);
    }
    fs::write(&l.xml, META).unwrap();
    let wrong = l.root.join("other.desktop");
    fs::copy(&l.desktop, &wrong).unwrap();
    let out = l.run(&wrong, &l.xml, &l.validators, false);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(json(&out)["problems"][0], "desktop_basename_mismatch");
}

#[test]
fn conflicting_and_duplicate_localizations_fail_but_missing_are_listed() {
    let l = Lab::new();
    fs::write(
        &l.desktop,
        DESKTOP.replace("Bonjour Bundle", "Un autre nom"),
    )
    .unwrap();
    l.bad("desktop_name_mismatch");
    fs::write(
        &l.desktop,
        DESKTOP.replace(
            "Name[fr_FR]=Bonjour Bundle",
            "Name[fr_FR]=Bonjour Bundle\nName[fr-FR]=Un autre nom",
        ),
    )
    .unwrap();
    l.bad("duplicate_localized_field");
    fs::write(
        &l.desktop,
        DESKTOP.replace(
            "Comment=Print a greeting to the terminal",
            "Comment=Different summary",
        ),
    )
    .unwrap();
    l.bad("desktop_comment_mismatch");
    fs::write(
        &l.desktop,
        DESKTOP.replace("Name[fr_FR]=Bonjour Bundle\n", ""),
    )
    .unwrap();
    let j = json(&l.check());
    assert_eq!(j["status"], "PARTIAL");
    assert_eq!(j["localization_gaps"][0], "name:fr-fr:desktop_missing");
}

#[test]
fn malformed_dtd_url_processing_instruction_and_unbounded_files_fail_without_external_validation() {
    let l = Lab::new();
    for (input, code) in [
        (
            "<component><name>broken".to_owned(),
            "invalid_or_unsupported_metainfo_xml",
        ),
        (
            format!(
                "<!DOCTYPE component SYSTEM \"http://127.0.0.1:9/not-used\">{}",
                META.lines().skip(1).collect::<Vec<_>>().join("\n")
            ),
            "invalid_or_unsupported_metainfo_xml",
        ),
        (
            META.replace(
                "<component",
                "<?xml-stylesheet href=\"http://127.0.0.1:9/not-used\"?>\n<component",
            ),
            "metainfo_processing_instruction_not_allowed",
        ),
        (
            META.replace(
                "</component>",
                &format!("{}</component>", "<k/>".repeat(5000)),
            ),
            "invalid_or_unsupported_metainfo_xml",
        ),
    ] {
        fs::write(&l.xml, input).unwrap();
        l.bad(code);
    }
    fs::write(&l.xml, vec![b' '; 257 << 10]).unwrap();
    l.bad("invalid_metainfo_file");
    fs::remove_file(&l.xml).unwrap();
    let outside = l.root.join("other.xml");
    fs::write(&outside, META).unwrap();
    symlink(outside, &l.xml).unwrap();
    l.bad("invalid_metainfo_file");
}

#[test]
fn app_and_desktop_commands_and_unpinned_validator_are_never_executed() {
    let l = Lab::new();
    fs::create_dir(&l.validators).unwrap();
    let decoy = l.validators.join("appstreamcli");
    let marker = l.root.join("validator-was-executed");
    // Absolute marker only for the synthetic test; no actual command runs.
    fs::write(&decoy, format!("#!/bin/sh\ntouch '{}'\n", marker.display())).unwrap();
    fs::set_permissions(&decoy, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(
        &l.desktop,
        DESKTOP.replace("Exec=bundle-meta-hello", "Exec=./AppRun\nTryExec=./AppRun"),
    )
    .unwrap();
    let o = l.check();
    let j = json(&o);
    assert!(
        j["appstreamcli"]["status"] == "NOT_RUN" && j["problems"] == serde_json::json!([]),
        "{j}"
    );
    assert!(!marker.exists());
    assert!(!l.root.join("APP_EXECUTED").exists());
}

#[test]
fn authored_console_review_is_advisory_only_and_does_not_touch_app_or_xdg() {
    let l = Lab::new();
    let before = l.check();
    let o = l.review();
    let mut reviewed = json(&o);
    assert_eq!(
        reviewed
            .as_object_mut()
            .unwrap()
            .remove("launch_review")
            .unwrap(),
        serde_json::json!({
            "status": "NEEDS_AUTHOR_REVIEW",
            "terminal": true,
            "reason": "terminal_requested_but_bundle_shortcut_does_not_open_terminal"
        })
    );
    assert_eq!(o.status.code(), before.status.code());
    assert_eq!(o.stderr, before.stderr);
    assert_eq!(reviewed, json(&before)); // legacy report has no extra field
    assert_eq!(o.stdout, l.review().stdout);
    assert!(!String::from_utf8_lossy(&o.stdout).contains("-unusual name"));
    assert_eq!(fs::read(&l.desktop).unwrap(), DESKTOP.as_bytes());
    assert_eq!(fs::read(&l.xml).unwrap(), META.as_bytes());
    assert_eq!(fs::read(&l.manifest).unwrap(), MANIFEST.as_bytes());
    assert!(!l.root.join("APP_EXECUTED").exists());
    assert!(!l.root.join("xdg").exists());
}

#[test]
fn review_distinguishes_false_missing_and_ignores_other_groups() {
    let l = Lab::new();
    for (field, terminal, reason) in [
        ("Terminal=false", Some(false), "terminal_explicitly_false"),
        ("", None, "terminal_key_absent"),
    ] {
        let base = DESKTOP.replace("Terminal=true", field);
        // A Terminal key in an unrelated extension group is not a request.
        fs::write(&l.desktop, format!("{base}\n[X-Example]\nTerminal=true\n")).unwrap();
        let j = json(&l.review());
        assert_eq!(
            j["launch_review"],
            serde_json::json!({
                "status": "NO_TERMINAL_REQUEST", "terminal": terminal, "reason": reason
            })
        );
        assert!(j["problems"].as_array().unwrap().is_empty());
    }
}

#[test]
fn opt_in_refuses_invalid_duplicate_and_localized_terminal_without_echoing_values() {
    let l = Lab::new();
    for (field, reason) in [
        ("Terminal=True", "invalid_desktop_terminal_boolean"),
        ("Terminal=1", "invalid_desktop_terminal_boolean"),
        ("Terminal=", "invalid_desktop_terminal_boolean"),
        ("Terminal=false#comment", "invalid_desktop_terminal_boolean"),
        (
            "Terminal=false\nTerminal=false",
            "duplicate_desktop_terminal",
        ),
        (
            "Terminal=false\nTerminal = true",
            "duplicate_desktop_terminal",
        ),
        ("Terminal[fr]=true", "localized_desktop_terminal"),
    ] {
        fs::write(&l.desktop, DESKTOP.replace("Terminal=true", field)).unwrap();
        let o = l.review();
        assert_eq!(o.status.code(), Some(1));
        let j = json(&o);
        assert_eq!(j["problems"], serde_json::json!([reason]));
        assert_eq!(j["launch_review"]["status"], "NOT_EVALUATED");
        assert!(j["launch_review"]["terminal"].is_null());
        assert_eq!(j["desktop_file_validate"]["status"], "NOT_RUN");
        assert_eq!(j["appstreamcli"]["status"], "NOT_RUN");
        assert!(o.stderr.is_empty());
        // A legacy invocation still delegates these unexamined values to
        // external validators, which can legitimately reject them.
        let legacy = json(&l.check());
        assert!(legacy.as_object().unwrap().get("launch_review").is_none());
        assert!(legacy["problems"].as_array().unwrap().is_empty());
    }
}

#[test]
fn console_warning_cannot_promote_invalid_metadata() {
    let l = Lab::new();
    fs::write(&l.desktop, DESKTOP.replace("Bonjour Bundle", "Different")).unwrap();
    let o = l.review();
    assert_eq!(o.status.code(), Some(1));
    let j = json(&o);
    assert_eq!(j["status"], "FAIL");
    assert_eq!(j["problems"], serde_json::json!(["desktop_name_mismatch"]));
    assert_eq!(j["launch_review"]["status"], "NOT_EVALUATED");
}

#[test]
fn human_advice_and_duplicate_option_have_clear_output_boundaries() {
    let l = Lab::new();
    let mut cmd = l.command(&l.desktop, &l.xml, &l.validators, false);
    let human = cmd.arg("--launch-review").output().unwrap();
    assert_eq!(human.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&human.stdout).contains("Bundle shortcuts do not open one"));
    let bad = cmd.arg("--launch-review").arg("--json").output().unwrap();
    assert_eq!(bad.status.code(), Some(1));
    assert!(bad.stdout.is_empty());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("--launch-review"));
    assert!(!String::from_utf8_lossy(&bad.stderr).contains("-unusual name"));
}

#[test]
fn console_warning_does_not_override_a_validator_rejection() {
    let l = Lab::new();
    fs::write(
        &l.desktop,
        DESKTOP.replace("Categories=Utility;", "Hidden=not-a-boolean"),
    )
    .unwrap();
    let legacy = l.check();
    let reviewed = l.review();
    assert_eq!(reviewed.status.code(), legacy.status.code());
    let j = json(&reviewed);
    assert_eq!(j["launch_review"]["status"], "NEEDS_AUTHOR_REVIEW");
    assert_eq!(
        j["desktop_file_validate"],
        json(&legacy)["desktop_file_validate"]
    );
    if j["desktop_file_validate"]["status"] != "NOT_RUN" {
        assert_eq!(j["desktop_file_validate"]["status"], "FAIL");
        assert_eq!(j["status"], "FAIL");
    }
}
