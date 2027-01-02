//! Actual host entrypoint, inert format fixtures. No application executes,
//! no real session bus, display, portal, publisher policy or profile is used.
use bundle_core::Manifest;
use bundle_fs_erofs::Erofs;
use std::{
    fs::{File, OpenOptions},
    path::Path,
    process::{Command, Stdio},
};

fn fixture(dir: &Path) {
    let manifest: Manifest = serde_json::from_value(serde_json::json!({
        "version": 1,
        "id": "org.example.Portable",
        "entrypoint": "AppRun",
        "document_recipient": "profile-v2",
        "live_file_chooser": "directory-write-shared-network-v1",
        "permission": {"required": {"network": true}, "optional": {"document-folders-write": true}}
    }))
    .unwrap();
    let mut image = [0; 4096];
    image[1024..1028].copy_from_slice(&0xe0f5e1e2u32.to_le_bytes());
    image[1036] = 12;
    image[1060] = 1;
    let mut elf = [0; 64];
    elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    elf[18] = 62;
    let unsigned = dir.join("unsigned.bundle");
    let mut file = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&unsigned)
        .unwrap();
    bundle_format::assemble(&mut file, &mut &elf[..], &mut &image[..], &manifest, &Erofs).unwrap();
    let key = dir.join("key.pem");
    assert!(
        Command::new("/usr/bin/openssl")
            .env_clear()
            .args(["genpkey", "-algorithm", "ED25519", "-out"])
            .arg(&key)
            .status()
            .unwrap()
            .success()
    );
    bundle_runtime::sign(
        &mut File::open(unsigned).unwrap(),
        &key,
        &dir.join("signed.bundle"),
    )
    .unwrap();
}

#[test]
fn portable_mime_open_rejects_unsigned_and_ineligible_before_permission_state() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    fixture(dir);
    let call = |name, claimed_display| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_bundle-portal"));
        command
            .env_clear()
            .env("HOME", dir)
            .env("XDG_DATA_HOME", dir.join("data"))
            .env("XDG_CONFIG_HOME", dir.join("config"))
            .env("XDG_STATE_HOME", dir.join("state"))
            .env("XDG_RUNTIME_DIR", dir.join("runtime"))
            .env("TMPDIR", dir)
            .current_dir(dir)
            .args(["open", name])
            .stdin(Stdio::piped());
        if claimed_display {
            command.env("WAYLAND_DISPLAY", "never-a-real-display");
        }
        let out = command.output().unwrap();
        assert!(!out.status.success());
        for p in ["data", "config", "state", "runtime"] {
            assert!(!dir.join(p).exists(), "refused open created {p}");
        }
        String::from_utf8(out.stderr).unwrap()
    };
    // SAFETY: credentials query has no preconditions.
    if unsafe { libc::getuid() == 0 || libc::getuid() != libc::geteuid() } {
        assert!(call("signed.bundle", true).contains("local non-root user"));
        return;
    }
    assert!(call("unsigned.bundle", false).contains("signed, locally trusted publisher"));
    assert!(call("signed.bundle", false).contains("eligible inherited stdin"));
    assert!(call("signed.bundle", true).contains("eligible inherited stdin"));
}
