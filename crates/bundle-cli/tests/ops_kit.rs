//! Headless CLI fixtures. EROFS packaging is additionally exercised by ci/kit-smoke.sh.
use bundle_core::Manifest;
use bundle_fs_erofs::Erofs;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    ffi::OsStr,
    fs::{self, OpenOptions},
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

const ALPHA: &str = "org.example.Alpha";
const OMEGA: &str = "org.example.Omega";
const FIRST: &str = "totally arbitrary build name";
const SECOND: &str = "unrelated.payload";

struct Lab(tempfile::TempDir);
impl Lab {
    fn path(&self, p: &str) -> PathBuf {
        self.0.path().join(p)
    }
    fn cmd(&self, side: &str) -> Command {
        let home = self.path(side);
        let mut c = Command::new(env!("CARGO_BIN_EXE_bundle"));
        c.current_dir(self.0.path())
            .env("HOME", &home)
            .env("XDG_DATA_HOME", home.join("data"))
            .env("XDG_STATE_HOME", home.join("state"));
        c
    }
    fn call(&self, side: &str, args: &[&str]) -> Output {
        self.cmd(side).args(args).output().unwrap()
    }
    fn ok(&self, side: &str, args: &[&str]) -> Vec<u8> {
        let o = self.call(side, args);
        assert!(
            o.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        o.stdout
    }
    fn error(&self, side: &str, args: &[&str], contains: &str) {
        let o = self.call(side, args);
        assert!(!o.status.success(), "{args:?}: {o:?}");
        assert!(
            String::from_utf8_lossy(&o.stderr).contains(contains),
            "{args:?}: {o:?}"
        );
    }
    fn openssl(&self, args: &[&str]) {
        let o = Command::new("/usr/bin/openssl")
            .current_dir(self.0.path())
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success(), "{o:?}");
    }
    fn signing_key(&self, private: &str, public: &str) {
        self.openssl(&["genpkey", "-algorithm", "ED25519", "-out", private]);
        self.openssl(&["pkey", "-in", private, "-pubout", "-out", public]);
    }
    fn unsigned(&self, path: &str, id: &str, tag: &str) {
        let mut img = [0; 4096];
        img[1024..1028].copy_from_slice(&0xe0f5e1e2u32.to_le_bytes());
        img[1036] = 12;
        img[1060] = 1;
        let mut loader = [0; 64];
        loader[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        loader[18] = 62;
        let mut m = Manifest::new(id.into(), "AppRun".into(), vec![]);
        m.argv.push(tag.into());
        let mut f = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(self.path(path))
            .unwrap();
        bundle_format::assemble(&mut f, &mut &loader[..], &mut &img[..], &m, &Erofs).unwrap();
    }
    fn signed(&self, path: &str, id: &str, tag: &str) -> Value {
        let source = format!("{path}.unsigned");
        self.unsigned(&source, id, tag);
        self.ok("prepare", &["sign", &source, "private.pem", "-o", path]);
        let out = self.ok("prepare", &["inspect", path]);
        let text = String::from_utf8(out).unwrap();
        let mut text = text.lines();
        json!({"id":id,"digests":[text.next().unwrap().strip_prefix("sha256=").unwrap()],
               "publishers":[text.next().unwrap().strip_prefix("publisher-sha256=").unwrap()],
               "allowed_scopes":[]})
    }
    fn new() -> Self {
        let lab = Self(tempfile::tempdir().unwrap());
        lab.signing_key("private.pem", "public.pem");
        let a = lab.signed(FIRST, ALPHA, "first");
        let b = lab.signed(SECOND, OMEGA, "second");
        lab.policy("policy.json", vec![a, b]);
        lab.pin("builder", "public.pem");
        lab
    }
    fn pin(&self, side: &str, key: &str) {
        for id in [ALPHA, OMEGA] {
            self.ok(side, &["trust", id, key]);
        }
    }
    fn policy(&self, name: &str, apps: Vec<Value>) {
        fs::write(
            self.path(name),
            serde_json::to_vec(&json!({"schema":1,"require_signed":true,"apps":apps})).unwrap(),
        )
        .unwrap();
    }
}

#[test]
fn canonical_kit_and_match_through_separate_target_deploy() {
    let lab = Lab::new();
    let first = lab.ok(
        "builder",
        &[
            "ops",
            "kit",
            "build",
            "one",
            "--policy",
            "policy.json",
            "--",
            FIRST,
            SECOND,
        ],
    );
    let second = lab.ok(
        "builder",
        &[
            "ops",
            "kit",
            "build",
            "two",
            "--policy",
            "policy.json",
            "--",
            SECOND,
            FIRST,
        ],
    );
    assert_eq!(first, second);
    assert!(!lab.path("builder/data").exists());
    let manifest = fs::read(lab.path("one/kit.json")).unwrap();
    assert_eq!(manifest, fs::read(lab.path("two/kit.json")).unwrap());
    assert!(!String::from_utf8_lossy(&manifest).contains(FIRST));
    let inspect = lab.ok(
        "builder",
        &[
            "ops",
            "kit",
            "inspect",
            "one",
            "--policy",
            "policy.json",
            "--json",
        ],
    );
    assert_eq!(first, inspect);
    let info: Value = serde_json::from_slice(&inspect).unwrap();
    assert_eq!(
        info["kit_sha256"],
        format!("{:x}", Sha256::digest(&manifest))
    );
    assert_eq!(info["apps"][0]["id"], ALPHA);
    assert_eq!(info["apps"][1]["id"], OMEGA);
    for (package, name) in info["apps"].as_array().unwrap().iter().zip([FIRST, SECOND]) {
        let bytes = fs::read(lab.path(name)).unwrap();
        let packed = fs::read(lab.path("one").join(package["file"].as_str().unwrap())).unwrap();
        assert_eq!(bytes, packed);
        assert_eq!(
            package["file_sha256"],
            format!("{:x}", Sha256::digest(&packed))
        );
        assert_ne!(package["file_sha256"], package["digest"]);
        assert_eq!(package["package_bytes"], packed.len());
    }
    lab.pin("target", "public.pem");
    assert_eq!(
        first,
        lab.ok(
            "target",
            &[
                "ops",
                "kit",
                "inspect",
                "one",
                "--policy",
                "policy.json",
                "--json"
            ]
        )
    );
    assert!(!lab.path("target/data").exists());
    let plan = lab.ok(
        "target",
        &[
            "ops",
            "deploy",
            "plan",
            "one",
            "--policy",
            "policy.json",
            "--json",
        ],
    );
    assert!(!lab.path("target/data").exists());
    fs::write(lab.path("accepted.json"), plan).unwrap();
    lab.ok(
        "target",
        &[
            "ops",
            "deploy",
            "apply",
            "one",
            "--policy",
            "policy.json",
            "--plan",
            "accepted.json",
        ],
    );
    for (id, name) in [(ALPHA, FIRST), (OMEGA, SECOND)] {
        let out = String::from_utf8(lab.ok("target", &["app", "path", id])).unwrap();
        assert_eq!(
            fs::read(out.trim_end()).unwrap(),
            fs::read(lab.path(name)).unwrap()
        );
    }
    assert!(!lab.path("builder/data").exists());
}

#[test]
fn denied_inputs_do_not_publish_or_change_trust() {
    let lab = Lab::new();
    lab.signed("different build", ALPHA, "changed alpha");
    lab.unsigned("unsigned-package", ALPHA, "unsigned");
    symlink(FIRST, lab.path("a-symlink")).unwrap();
    fs::create_dir(lab.path("a-directory")).unwrap();
    let size = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(lab.path("oversized"))
        .unwrap();
    size.set_len((4 << 30) + 1).unwrap();
    use std::os::unix::ffi::OsStrExt;
    let fifo = std::ffi::CString::new(lab.path("named pipe").as_os_str().as_bytes()).unwrap();
    // SAFETY: fixture path is fresh, valid and NUL-terminated.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    for (paths, reason) in [
        (vec![FIRST, FIRST], "duplicate"),
        (vec!["unsigned-package"], "signed, pinned"),
        (vec!["a-symlink"], "regular"),
        (vec!["a-directory"], "regular"),
        (vec!["named pipe"], "regular"),
        (vec!["oversized"], "size"),
        (vec!["different build"], "policy rejects"),
        (vec!["https://example.org/app.bundle"], "local file"),
    ] {
        let mut args = vec![
            "ops",
            "kit",
            "build",
            "rejection",
            "--policy",
            "policy.json",
            "--",
        ];
        args.extend(paths);
        lab.error("builder", &args, reason);
        assert!(!lab.path("rejection").exists());
    }
    let shared = lab.path("shared");
    fs::create_dir(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
    lab.error(
        "builder",
        &[
            "ops",
            "kit",
            "build",
            "shared/rejection",
            "--policy",
            "policy.json",
            "--",
            FIRST,
        ],
        "parent must be user-owned",
    );
    assert!(!shared.join("rejection").exists());
    let mut p: Value = serde_json::from_slice(&fs::read(lab.path("policy.json")).unwrap()).unwrap();
    let mut rules = p["apps"].as_array_mut().unwrap().clone();
    let next = lab.signed("next alpha", ALPHA, "second alpha");
    rules[0]["digests"]
        .as_array_mut()
        .unwrap()
        .push(next["digests"][0].clone());
    lab.policy("wide.json", rules);
    lab.error(
        "builder",
        &[
            "ops",
            "kit",
            "build",
            "rejection",
            "--policy",
            "wide.json",
            "--",
            FIRST,
            "next alpha",
        ],
        "duplicate",
    );
    lab.error(
        "unprovisioned",
        &[
            "ops",
            "kit",
            "build",
            "rejection",
            "--policy",
            "policy.json",
            "--",
            FIRST,
        ],
        "untrusted",
    );
    assert!(!lab.path("unprovisioned").exists());
    lab.signing_key("unrelated.pem", "unrelated-public.pem");
    lab.pin("other-trust", "unrelated-public.pem");
    lab.error(
        "other-trust",
        &[
            "ops",
            "kit",
            "build",
            "rejection",
            "--policy",
            "policy.json",
            "--",
            FIRST,
        ],
        "untrusted",
    );
    assert!(!lab.path("other-trust/data").exists());
    assert!(!lab.path("builder/data").exists());
    let leaked = fs::read_dir(lab.0.path()).unwrap().any(|x| {
        x.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".bundle-kit-")
    });
    assert!(!leaked);
}

#[test]
fn output_no_replace_and_inspection_never_approves_another_host() {
    let lab = Lab::new();
    let args = [
        "ops",
        "kit",
        "build",
        "kit",
        "--policy",
        "policy.json",
        "--",
        FIRST,
        SECOND,
    ];
    let mut a = lab.cmd("builder");
    let mut b = lab.cmd("builder");
    let a = a
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let b = b
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let outs = [a.wait_with_output().unwrap(), b.wait_with_output().unwrap()];
    assert_eq!(
        outs.iter().filter(|o| o.status.success()).count(),
        1,
        "{outs:?}"
    );
    let bytes = fs::read(lab.path("kit/kit.json")).unwrap();
    lab.error("builder", &args, "already exists");
    assert_eq!(bytes, fs::read(lab.path("kit/kit.json")).unwrap());
    symlink(OsStr::new("nonexistent"), lab.path("out-link")).unwrap();
    lab.error(
        "builder",
        &[
            "ops",
            "kit",
            "build",
            "out-link",
            "--policy",
            "policy.json",
            "--",
            FIRST,
        ],
        "already exists",
    );
    let inspect = [
        "ops",
        "kit",
        "inspect",
        "kit",
        "--policy",
        "policy.json",
        "--json",
    ];
    lab.error("unprovisioned", &inspect, "untrusted");
    assert!(!lab.path("unprovisioned").exists());
    let info: Value = serde_json::from_slice(&lab.ok("builder", &inspect)).unwrap();
    let part = lab
        .path("kit")
        .join(info["apps"][0]["file"].as_str().unwrap());
    fs::remove_file(&part).unwrap();
    fs::write(
        &part,
        b"an interrupted copy is not a package and must be rejected",
    )
    .unwrap();
    let result = lab.call("builder", &inspect);
    assert!(!result.status.success());
    assert!(!Path::new(&lab.path("builder/data")).exists());
}
