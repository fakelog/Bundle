//! Narrow service authoring and unprivileged administrative-gate CLI integration.
//! No payload execution, installation, service manager, permissions state,
//! or host changes.
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Output},
};

fn run(args: &[&Path]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bundle"))
        .args(args)
        .output()
        .unwrap()
}

fn okay(args: &[&Path]) -> Output {
    let out = run(args);
    assert!(
        out.status.success(),
        "CLI {:?}: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

// Structurally valid static entry fixture, never executed.
fn entry() -> Vec<u8> {
    let mut bytes = vec![0; 128];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    bytes[16..18].copy_from_slice(&2u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[24..32].copy_from_slice(&0x400078u64.to_le_bytes());
    bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
    bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
    bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&1u16.to_le_bytes());
    bytes[64..68].copy_from_slice(&1u32.to_le_bytes());
    bytes[68..72].copy_from_slice(&5u32.to_le_bytes());
    bytes[80..88].copy_from_slice(&0x400000u64.to_le_bytes());
    bytes[96..104].copy_from_slice(&128u64.to_le_bytes());
    bytes[104..112].copy_from_slice(&128u64.to_le_bytes());
    bytes[112..120].copy_from_slice(&4096u64.to_le_bytes());
    bytes
}

#[test]
fn service_cli_pack_sign_verify_are_data_only() {
    // The service authoring lane is explicitly non-root.
    bundle_format::service::require_author().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    for name in bundle_format::service::RESERVED_DIRECTORIES
        .iter()
        .copied()
        .chain(
            bundle_format::service::REQUIRED_BASE_DIRECTORIES
                .iter()
                .copied(),
        )
    {
        fs::create_dir_all(root.join(name)).unwrap();
    }
    let program = root.join("bin/worker");
    fs::write(&program, entry()).unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
    let manifest = dir.path().join("manifest.json");
    fs::write(&manifest, r#"{"version":1,"profile":"service","id":"org.example.worker","entrypoint":"bin/worker","resources":{"network":"none","cpu_quota_percent":50,"memory_max_bytes":16777216,"tasks_max":12}}"#).unwrap();
    let unsigned = dir.path().join("unsigned.bundle");
    let signed = dir.path().join("signed.bundle");
    let key = dir.path().join("key.pem");
    assert!(
        Command::new("/usr/bin/openssl")
            .env_clear()
            .args(["genpkey", "-algorithm", "ED25519", "-out"])
            .arg(&key)
            .status()
            .unwrap()
            .success()
    );

    let p = Path::new;
    let pack = [
        p("service"),
        p("pack"),
        &root,
        p("--manifest"),
        &manifest,
        p("-o"),
        &unsigned,
    ];
    okay(&pack);
    let artifact = fs::read(&unsigned).unwrap();
    assert_eq!(&artifact[..64], &bundle_format::service::PREFIX);
    assert_eq!(
        fs::metadata(&unsigned).unwrap().permissions().mode() & 0o7777,
        0o600
    );
    assert!(!run(&pack).status.success());
    assert_eq!(fs::read(&unsigned).unwrap(), artifact);
    let verified = okay(&[p("service"), p("verify"), &unsigned, p("--json")]);
    let info: serde_json::Value = serde_json::from_slice(&verified.stdout).unwrap();
    assert_eq!(info["signed"], false);
    assert!(info["publisher_sha256"].is_null());
    assert_eq!(info["manifest"]["id"], "org.example.worker");
    // Ordinary desktop verifier/parser must reject both artifact forms.
    assert!(!run(&[p("verify"), &unsigned]).status.success());
    assert!(
        !run(&[p("inspect"), p("--manifest"), &unsigned])
            .status
            .success()
    );

    let alias = dir.path().join("alias.bundle");
    std::os::unix::fs::symlink(&unsigned, &alias).unwrap();
    assert!(!run(&[p("service"), p("verify"), &alias]).status.success());
    // This apparent regular procfs input is disallowed during O_PATH
    // metadata qualification, before the service data reopen.
    assert!(
        !run(&[p("service"), p("verify"), p("/proc/version")])
            .status
            .success()
    );

    let sign = [
        p("service"),
        p("sign"),
        &unsigned,
        p("--key"),
        &key,
        p("-o"),
        &signed,
    ];
    okay(&sign);
    assert_eq!(
        fs::metadata(&signed).unwrap().permissions().mode() & 0o7777,
        0o600
    );
    let verified = okay(&[p("service"), p("verify"), &signed, p("--json")]);
    let info: serde_json::Value = serde_json::from_slice(&verified.stdout).unwrap();
    assert_eq!(info["signed"], true);
    assert_eq!(info["publisher_sha256"].as_str().unwrap().len(), 64);
    assert_eq!(info["manifest"]["id"], "org.example.worker");
    assert!(!run(&sign).status.success());
    assert!(!run(&[p("verify"), &signed]).status.success());
    assert!(!run(&[p("service"), p("start"), &signed]).status.success());

    // Administrative access is rejected before even looking up an untrusted
    // file, for both an existing signed package and an absent path.
    let absent = dir.path().join("absent.bundle");
    let d = p(info["sha256"].as_str().unwrap());
    let publisher = p(info["publisher_sha256"].as_str().unwrap());
    let expected = "0".repeat(64);
    for path in [&signed, &absent] {
        let plan = run(&[p("service"), p("plan"), path, p("--json")]);
        assert!(!plan.status.success());
        assert!(String::from_utf8_lossy(&plan.stderr).contains("root UID/GID"));
        let install = run(&[
            p("service"),
            p("install"),
            path,
            p("--expected-digest"),
            d,
            p("--expected-publisher"),
            publisher,
            p("--expected-plan-sha256"),
            p(&expected),
            p("--confirm"),
            p("--json"),
        ]);
        assert_eq!(install.status.code(), Some(1));
        let receipt: serde_json::Value = serde_json::from_slice(&install.stdout).unwrap();
        assert_eq!(receipt["status"], "blocked");
        assert_eq!(receipt["phase"], "preflight");
        assert_eq!(receipt["activation"], false);
        assert!(receipt["detail"].as_str().unwrap().contains("root UID/GID"));
        assert!(receipt.get("record_durable").is_none());
    }
    let missing_confirmation = run(&[
        p("service"),
        p("install"),
        &signed,
        p("--expected-digest"),
        d,
        p("--expected-publisher"),
        publisher,
        p("--expected-plan-sha256"),
        p(&expected),
        p("--json"),
    ]);
    assert!(!missing_confirmation.status.success());
    assert!(missing_confirmation.stdout.is_empty());

    // Definition commands authenticate root before any actual store/guard
    // or manager work. This fixture is deliberately ordinary non-root.
    let id = p("org.example.worker");
    let activate_plan = run(&[p("service"), p("activate-plan"), id, p("--json")]);
    assert!(!activate_plan.status.success());
    assert!(String::from_utf8_lossy(&activate_plan.stderr).contains("root UID/GID"));
    let activate = run(&[
        p("service"),
        p("activate"),
        id,
        p("--expected-digest"),
        d,
        p("--expected-publisher"),
        publisher,
        p("--expected-plan-sha256"),
        p(&expected),
        p("--confirm"),
        p("--json"),
    ]);
    assert_eq!(activate.status.code(), Some(1));
    let definition: serde_json::Value = serde_json::from_slice(&activate.stdout).unwrap();
    assert_eq!(definition["status"], "blocked");
    assert_eq!(definition["phase"], "preflight");
    assert_eq!(definition["pending_durability"], "not_attempted");
    assert_eq!(definition["record_durability"], "not_attempted");
    assert_eq!(definition["unit_durability"], "not_attempted");
    for key in [
        "manager_reference_attempted",
        "start_requested",
        "enable_requested",
        "reload_requested",
        "boot_authorized",
    ] {
        assert_eq!(definition[key], false);
    }
    let invalid = run(&[
        p("service"),
        p("activate-plan"),
        p("../foreign"),
        p("--json"),
    ]);
    assert!(!invalid.status.success());
    assert!(invalid.stdout.is_empty());
    let unconfirmed = run(&[
        p("service"),
        p("activate"),
        id,
        p("--expected-digest"),
        d,
        p("--expected-publisher"),
        publisher,
        p("--expected-plan-sha256"),
        p(&expected),
        p("--json"),
    ]);
    assert!(!unconfirmed.status.success());
    assert!(unconfirmed.stdout.is_empty());
    for command in [
        "start-plan",
        "restart-plan",
        "enable-boot-plan",
        "deactivate-plan",
        "rollback-plan",
        "remove-plan",
    ] {
        let plan = run(&[p("service"), p(command), id, p("--json")]);
        assert!(!plan.status.success());
        assert!(String::from_utf8_lossy(&plan.stderr).contains("root UID/GID"));
    }
    // Revision plans authenticate root before any actual source/registry/
    // manager work; no corresponding writer grammar is introduced.
    for path in [&signed, &absent] {
        for json in [false, true] {
            let mut args = vec![p("service"), p("update-plan"), id, path];
            if json {
                args.push(p("--json"));
            }
            let plan = run(&args);
            assert!(!plan.status.success());
            assert!(plan.stdout.is_empty());
            assert!(String::from_utf8_lossy(&plan.stderr).contains("root UID/GID"));
        }
    }
    for args in [
        vec![p("service"), p("update-plan"), id],
        vec![p("service"), p("update-plan"), id, p("--json")],
        vec![p("service"), p("update-plan"), &signed, p("--json")],
        vec![p("service"), p("update-plan"), id, &signed, p("--confirm")],
        vec![p("service"), p("update-plan"), p("../foreign"), &signed],
        vec![p("service"), p("rollback-plan"), id, p("--confirm")],
        vec![p("service"), p("remove-plan"), id, p("--confirm")],
        vec![
            p("service"),
            p("update"),
            id,
            &signed,
            p("--expected-plan-sha256"),
            p(&expected),
            p("--confirm"),
        ],
        vec![
            p("service"),
            p("rollback"),
            id,
            p("--expected-plan-sha256"),
            p(&expected),
            p("--confirm"),
        ],
        vec![
            p("service"),
            p("remove"),
            id,
            p("--expected-plan-sha256"),
            p(&expected),
            p("--confirm"),
        ],
    ] {
        let out = run(&args);
        assert!(!out.status.success() && out.stdout.is_empty());
    }
    // Boot planning alone is read-only, and incomplete writer grammar
    // cannot be interpreted as an explicit approval.
    for args in [
        vec![
            p("service"),
            p("enable-boot-plan"),
            id,
            p("--confirm"),
            p("--json"),
        ],
        vec![
            p("service"),
            p("enable-boot-plan"),
            p("../foreign"),
            p("--json"),
        ],
        vec![
            p("service"),
            p("enable-boot"),
            id,
            p("--expected-boot-plan-sha256"),
            p(&expected),
            p("--confirm"),
            p("--json"),
        ],
        vec![
            p("service"),
            p("disable-boot"),
            id,
            p("--expected-boot-plan-sha256"),
            p(&expected),
            p("--confirm"),
            p("--json"),
        ],
    ] {
        let out = run(&args);
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
    }
    for (op, historical) in [("enable-boot", false), ("disable-boot", true)] {
        let mut args = vec![
            p("service"),
            p(op),
            id,
            p("--expected-digest"),
            d,
            p("--expected-publisher"),
            publisher,
        ];
        if historical {
            args.extend([p("--expected-activation-plan-sha256"), p(&expected)]);
        }
        args.extend([
            p("--expected-boot-plan-sha256"),
            p(&expected),
            p("--confirm"),
            p("--json"),
        ]);
        let out = run(&args);
        assert_eq!(out.status.code(), Some(1));
        let receipt: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(receipt["status"], "blocked");
        assert_eq!(receipt["phase"], "preflight");
        for key in [
            "pending_durability",
            "record_durability",
            "retirement_durability",
            "link_durability",
            "pending_clear",
        ] {
            assert_eq!(receipt[key], "not_attempted");
        }
        assert!(receipt.get("boot_authorized").is_none());
        assert!(receipt.get("configured_boot").is_none());
        assert_eq!(receipt["start_requested"], false);
        assert_eq!(receipt["job_attempted"], false);
        assert_eq!(receipt["reload_requested"], false);
        args.remove(args.len() - 2);
        let unconfirmed = run(&args);
        assert!(!unconfirmed.status.success());
        assert!(unconfirmed.stdout.is_empty());
    }
    // Historical definition removal is explicitly root-only and needs
    // its fresh distinct R, not a stale activation/boot/start approval.
    let mut remove = vec![
        p("service"),
        p("deactivate"),
        id,
        p("--expected-digest"),
        d,
        p("--expected-publisher"),
        publisher,
        p("--expected-deactivation-plan-sha256"),
        p(&expected),
        p("--confirm"),
        p("--json"),
    ];
    let out = run(&remove);
    assert_eq!(out.status.code(), Some(1));
    let receipt: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(receipt["status"], "blocked");
    assert_eq!(receipt["phase"], "preflight");
    for key in [
        "pending_durability",
        "pending_clear",
        "unit_removal_durability",
        "record_removal_durability",
    ] {
        assert_eq!(receipt[key], "not_attempted");
    }
    for key in [
        "job_attempted",
        "start_requested",
        "stop_requested",
        "reload_requested",
        "installed_revision_changed",
        "data_or_config_changed",
    ] {
        assert_eq!(receipt[key], false);
    }
    remove[7] = p("--expected-activation-plan-sha256");
    let wrong_hash = run(&remove);
    assert!(!wrong_hash.status.success() && wrong_hash.stdout.is_empty());
    remove[7] = p("--expected-deactivation-plan-sha256");
    remove.remove(remove.len() - 2);
    let unconfirmed = run(&remove);
    assert!(!unconfirmed.status.success() && unconfirmed.stdout.is_empty());
    let status = run(&[p("service"), p("status"), id, p("--json")]);
    assert_eq!(status.status.code(), Some(1));
    let state: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(state["status"], "blocked");
    assert_eq!(state["pending"], "unverified");
    assert_eq!(state["main_process_identity_observed"], false);
    for (operation, hash_flag) in [
        ("start", "--expected-plan-sha256"),
        ("restart", "--expected-plan-sha256"),
        ("stop", "--expected-activation-plan-sha256"),
    ] {
        let out = run(&[
            p("service"),
            p(operation),
            id,
            p("--expected-digest"),
            d,
            p("--expected-publisher"),
            publisher,
            p(hash_flag),
            p(&expected),
            p("--confirm"),
            p("--json"),
        ]);
        assert_eq!(out.status.code(), Some(1));
        let receipt: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(receipt["status"], "blocked");
        assert_eq!(receipt["phase"], "preflight");
        assert_eq!(receipt["pending_durability"], "not_attempted");
        for key in [
            "manager_reference_attempted",
            "job_attempted",
            "job_done_reported",
            "readiness_claimed",
            "boot_authorized",
        ] {
            assert_eq!(receipt[key], false);
        }
        let unconfirmed = run(&[
            p("service"),
            p(operation),
            id,
            p("--expected-digest"),
            d,
            p("--expected-publisher"),
            publisher,
            p(hash_flag),
            p(&expected),
            p("--json"),
        ]);
        assert!(!unconfirmed.status.success());
        assert!(unconfirmed.stdout.is_empty());
    }
    let wrong_stop_hash = run(&[
        p("service"),
        p("stop"),
        id,
        p("--expected-digest"),
        d,
        p("--expected-publisher"),
        publisher,
        p("--expected-plan-sha256"),
        p(&expected),
        p("--confirm"),
        p("--json"),
    ]);
    assert!(!wrong_stop_hash.status.success());
    assert!(wrong_stop_hash.stdout.is_empty());
    let wrong_restart_hash = run(&[
        p("service"),
        p("restart"),
        id,
        p("--expected-digest"),
        d,
        p("--expected-publisher"),
        publisher,
        p("--expected-activation-plan-sha256"),
        p(&expected),
        p("--confirm"),
        p("--json"),
    ]);
    assert!(!wrong_restart_hash.status.success());
    assert!(wrong_restart_hash.stdout.is_empty());
    for incomplete_or_absent_cmd in ["start", "stop", "enable", "reload", "restart"] {
        assert!(
            !run(&[p("service"), p(incomplete_or_absent_cmd), id])
                .status
                .success()
        );
    }
}
