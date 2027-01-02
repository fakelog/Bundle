//! Actual embedded ELF entrypoint with inert format fixtures. No payload,
//! network, sandbox, publisher dialog, or real session is ever started.
use bundle_core::Manifest;
use bundle_fs_erofs::Erofs;
use std::{
    ffi::OsStr,
    fs::{self, File, OpenOptions},
    io::{Seek, SeekFrom, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

fn package(dir: &Path, mode: &str, name: &str) -> PathBuf {
    let permission = if mode == "directory-write-shared-network-v1" {
        serde_json::json!({"required":{"network":true},"optional":{"document-folders-write":true}})
    } else {
        serde_json::json!({"optional":{"document-folders-write":true}})
    };
    let manifest: Manifest = serde_json::from_value(serde_json::json!({
        "version":1, "id":"org.example.EmbeddedDirect", "entrypoint":"AppRun",
        "document_recipient":"profile-v2", "live_file_chooser":mode,
        "permission":permission,
    }))
    .unwrap();
    let mut image = [0; 4096];
    image[1024..1028].copy_from_slice(&0xe0f5e1e2u32.to_le_bytes());
    image[1036] = 12;
    image[1060] = 1;
    let path = dir.join(name);
    let mut output = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    bundle_format::assemble(
        &mut output,
        &mut File::open(env!("CARGO_BIN_EXE_bundle-runtime")).unwrap(),
        &mut &image[..],
        &manifest,
        &Erofs,
    )
    .unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    path
}

fn sign(dir: &Path, source: &Path, name: &str) -> PathBuf {
    let key = dir.join("key.pem");
    if !key.exists() {
        assert!(
            Command::new("/usr/bin/openssl")
                .env_clear()
                .args(["genpkey", "-algorithm", "ED25519", "-out"])
                .arg(&key)
                .status()
                .unwrap()
                .success()
        );
    }
    let path = dir.join(name);
    bundle_runtime::sign(&mut File::open(source).unwrap(), &key, &path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    path
}

#[test]
fn embedded_plain_launch_is_distinct_from_generic_args_and_other_modes() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let unsigned = package(dir, "directory-write-shared-network-v1", "unsigned.bundle");
    let signed = sign(dir, &unsigned, "signed.bundle");
    let old = package(dir, "directory-write-v1", "old.bundle");
    let call = |path: &Path, args: &[&OsStr], claimed_display: bool| {
        let mut command = Command::new(path);
        command
            .env_clear()
            .env("HOME", dir)
            .env("XDG_DATA_HOME", dir.join("data"))
            .env("XDG_CONFIG_HOME", dir.join("config"))
            .env("XDG_STATE_HOME", dir.join("state"))
            .env("XDG_RUNTIME_DIR", dir.join("runtime"))
            .env("TMPDIR", dir)
            .current_dir(dir)
            .args(args)
            .stdin(Stdio::piped());
        if claimed_display {
            command.env("WAYLAND_DISPLAY", "never-a-real-display");
        }
        let out = command.output().unwrap();
        assert!(!out.status.success());
        for p in ["data", "config", "state", "runtime"] {
            assert!(!dir.join(p).exists(), "refused execution created {p}");
        }
        String::from_utf8(out.stderr).unwrap()
    };
    let error = call(&unsigned, &[], false);
    assert!(
        error.contains("signed, locally trusted publisher"),
        "{error}"
    );
    for display in [false, true] {
        let error = call(&signed, &[], display);
        assert!(error.contains("eligible inherited stdin"), "{error}");
    }
    for args in [
        vec![OsStr::new("--")],
        vec![OsStr::new("--workspace"), OsStr::new("project")],
    ] {
        let error = call(&signed, &args, false);
        assert!(error.contains("installed managed launcher"), "{error}");
    }
    let error = call(&old, &[], false);
    assert!(error.contains("installed managed launcher"), "{error}");
    let error = call(
        &old,
        &[OsStr::new("--workspace"), OsStr::new("project")],
        false,
    );
    assert!(error.contains("installed managed launcher"), "{error}");

    // Change only the inert appended image, not the executed ELF instructions.
    // The exact signed package must fail verification rather than enroll.
    let tampered = dir.join("tampered.bundle");
    fs::copy(&signed, &tampered).unwrap();
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&tampered)
        .unwrap();
    let verified = bundle_runtime::verify(&mut file).unwrap();
    file.seek(SeekFrom::Start(verified.offset + 2048)).unwrap();
    file.write_all(&[1]).unwrap();
    drop(file);
    let error = call(&tampered, &[], false);
    assert!(error.contains("SHA-256 mismatch"), "{error}");
}
