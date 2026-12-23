//! The offline workflow checks real Ed25519 packages through Bundle's public
//! CLI. Small EROFS-format fixtures aren't mounted and can't execute.
use bundle_core::{Manifest, Permission};
use bundle_fs_erofs::Erofs;
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::{fs::PermissionsExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

const A: &str = "org.example.A";
const B: &str = "org.example.B";
const C: &str = "org.example.C";
struct Case(tempfile::TempDir);
struct Rev {
    id: &'static str,
    digest: String,
    publisher: String,
    path: PathBuf,
}

impl Case {
    fn new() -> Self {
        Self(tempfile::tempdir().unwrap())
    }
    fn path(&self, p: &str) -> PathBuf {
        self.0.path().join(p)
    }
    fn cmd(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_bundle"));
        command
            .current_dir(self.0.path())
            .env("HOME", self.0.path())
            .env("XDG_DATA_HOME", self.path("data"))
            .env("XDG_STATE_HOME", self.path("state"))
            .env("XDG_CACHE_HOME", self.path("cache"))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("PATH", "")
            .env_remove("XDG_RUNTIME_DIR");
        command
    }
    fn ok(&self, args: &[&str]) -> String {
        let out = self.cmd().args(args).output().unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }
    fn fail(&self, args: &[&str]) -> String {
        let out = self.cmd().args(args).output().unwrap();
        assert!(!out.status.success(), "unexpected success {args:?}");
        assert!(
            out.stdout.is_empty(),
            "failed command must not publish a result"
        );
        String::from_utf8(out.stderr).unwrap()
    }
    fn ensure_key(&self, key: &str) {
        let pem = format!("{key}.pem");
        let public = format!("{key}.pub");
        if self.path(&pem).exists() {
            return;
        }
        for args in [
            vec!["genpkey", "-algorithm", "ED25519", "-out", &pem],
            vec!["pkey", "-in", &pem, "-pubout", "-out", &public],
        ] {
            assert!(
                Command::new("/usr/bin/openssl")
                    .current_dir(self.0.path())
                    .args(args)
                    .status()
                    .unwrap()
                    .success()
            );
        }
    }
    fn trust(&self, id: &str, key: &str) {
        self.ensure_key(key);
        self.ok(&["trust", id, &format!("{key}.pub")]);
    }
    fn make(&self, id: &'static str, name: &str, key: &str, blocks: u32) -> Rev {
        self.ensure_key(key);
        let raw = format!("{name}.unsigned");
        let signed = format!("{name}.bundle");
        let mut image = vec![0; 4096 * blocks as usize];
        image[1024..1028].copy_from_slice(&0xe0f5e1e2u32.to_le_bytes());
        image[1036] = 12;
        image[1060..1064].copy_from_slice(&blocks.to_le_bytes());
        let mut elf = [0; 64];
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[18] = 62;
        let mut manifest = Manifest::new(id.into(), "AppRun".into(), vec![Permission::Network]);
        manifest.argv.push(name.into());
        let mut f = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(self.path(&raw))
            .unwrap();
        bundle_format::assemble(&mut f, &mut &elf[..], &mut &image[..], &manifest, &Erofs).unwrap();
        self.ok(&["sign", &raw, &format!("{key}.pem"), "-o", &signed]);
        let signed = self.path(&signed);
        let package = bundle_runtime::verify(&mut fs::File::open(&signed).unwrap()).unwrap();
        let digest = package.key();
        let publisher = package
            .publisher
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        Rev {
            id,
            digest,
            publisher,
            path: signed,
        }
    }
    fn kit(&self, name: &str, revs: &[&Rev]) {
        let kit = self.path(name);
        fs::create_dir(&kit).unwrap();
        let apps: Vec<_> = revs
            .iter()
            .map(|r| {
                fs::copy(&r.path, kit.join(format!("{}.bundle", r.digest))).unwrap();
                json!({"id":r.id,"digest":r.digest,"publisher":r.publisher})
            })
            .collect();
        fs::write(
            kit.join("kit.json"),
            serde_json::to_vec(&json!({"schema":1,"apps":apps})).unwrap(),
        )
        .unwrap();
    }
    fn policy(&self, apps: &[&[&Rev]]) {
        let rows: Vec<_> = apps
            .iter()
            .map(|revs| {
                json!({"id":revs[0].id,
            "digests":revs.iter().map(|r|r.digest.as_str()).collect::<Vec<_>>(),
            "publishers":[revs[0].publisher],"allowed_scopes":["network"]})
            })
            .collect();
        fs::write(
            self.path("policy.json"),
            serde_json::to_vec(&json!({"schema":1,"require_signed":true,"apps":rows})).unwrap(),
        )
        .unwrap();
    }
    fn plan(&self, kit: &str, name: &str) -> Value {
        let out = self.ok(&[
            "ops",
            "deploy",
            "plan",
            kit,
            "--policy",
            "policy.json",
            "--json",
        ]);
        fs::write(self.path(name), &out).unwrap();
        serde_json::from_str(&out).unwrap()
    }
    fn op(&self, verb: &str, kit: &str, plan: &str) -> String {
        self.ok(&[
            "ops",
            "deploy",
            verb,
            kit,
            "--policy",
            "policy.json",
            "--plan",
            plan,
        ])
    }
    fn refuse(&self, verb: &str, kit: &str, plan: &str) -> String {
        self.fail(&[
            "ops",
            "deploy",
            verb,
            kit,
            "--policy",
            "policy.json",
            "--plan",
            plan,
        ])
    }
    fn active(&self, id: &str) -> String {
        let value: Value = serde_json::from_str(&self.ok(&["app", "info", id, "--json"])).unwrap();
        value["active"]["digest"].as_str().unwrap().into()
    }
    fn app_install(&self, r: &Rev) {
        self.ok(&["app", "install", r.path.to_str().unwrap()]);
    }
    fn registry(&self) -> Vec<u8> {
        fs::read(self.path("data/bundle-store/registry.json")).unwrap()
    }
}

fn state_files(root: &Path) -> Vec<(PathBuf, u32, Vec<u8>)> {
    fn list(root: &Path, dir: &Path, out: &mut Vec<(PathBuf, u32, Vec<u8>)>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let metadata = path.symlink_metadata().unwrap();
            out.push((
                path.strip_prefix(root).unwrap().into(),
                metadata.permissions().mode(),
                if metadata.is_file() {
                    fs::read(&path).unwrap()
                } else {
                    vec![]
                },
            ));
            if metadata.is_dir() {
                list(root, &path, out);
            }
        }
    }
    let mut out = vec![];
    list(root, root, &mut out);
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

#[test]
fn strict_plan_is_offline_and_writes_no_persistent_state() {
    let t = Case::new();
    let a = t.make(A, "aaa", "a", 1);
    let b = t.make(B, "bbb", "b", 1);
    t.kit("kit", &[&a, &b]);
    t.policy(&[&[&a], &[&b]]);
    t.fail(&[
        "ops",
        "deploy",
        "plan",
        "kit",
        "--policy",
        "policy.json",
        "--json",
    ]);
    assert!(!t.path("data").exists() && !t.path("state").exists());
    t.trust(A, "a");
    t.trust(B, "b");
    let pins = state_files(&t.path("state"));
    let kit = state_files(&t.path("kit"));
    let plan = t.plan("kit", "approval");
    assert_eq!(plan["actions"][0]["action"], "install");
    assert_eq!(plan["actions"][1]["after"]["active"]["digest"], b.digest);
    assert!(!t.path("data").exists() && !t.path("cache").exists() && !t.path("config").exists());
    assert_eq!(pins, state_files(&t.path("state")));
    assert_eq!(kit, state_files(&t.path("kit")));
    t.kit("unsorted", &[&b, &a]);
    assert!(
        t.fail(&[
            "ops",
            "deploy",
            "plan",
            "unsorted",
            "--policy",
            "policy.json",
            "--json"
        ])
        .contains("sorted")
    );
    t.op("apply", "kit", "approval");
    let saved = t.registry();
    assert!(t.op("apply", "kit", "approval").contains("already applied"));
    assert_eq!(saved, t.registry());
    assert_eq!(t.active(A), a.digest);
    assert_eq!(t.active(B), b.digest);
    let now = t.plan("kit", "noop");
    assert_eq!(now["actions"][0]["action"], "noop");
}

#[test]
fn updates_and_rollback_retain_new_install_and_profiles() {
    let t = Case::new();
    let a = t.make(A, "a1", "a", 1);
    let b = t.make(B, "b1", "b", 1);
    let aa = t.make(A, "a2", "a", 1);
    let bb = t.make(B, "b2", "b", 1);
    let cc = t.make(C, "c", "c", 1);
    t.trust(A, "a");
    t.trust(B, "b");
    t.trust(C, "c");
    t.app_install(&a);
    t.app_install(&b);
    t.ok(&["grant", a.path.to_str().unwrap(), "network"]);
    let old_profile = t.path("state/bundle").join(&a.digest);
    fs::create_dir(old_profile.join("data")).unwrap();
    fs::write(old_profile.join("data/readme"), "preserve").unwrap();
    let state = state_files(&t.path("state"));
    t.kit("kit", &[&aa, &bb, &cc]);
    t.policy(&[&[&a, &aa], &[&b, &bb], &[&cc]]);
    let p = t.plan("kit", "p");
    assert_eq!(
        p["actions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["action"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["update", "update", "install"]
    );
    let initial = t.registry();
    t.ok(&["untrust", B]);
    t.refuse("apply", "kit", "p");
    assert_eq!(initial, t.registry());
    t.trust(B, "b");
    let policy = fs::read(t.path("policy.json")).unwrap();
    let mut changed = policy.clone();
    changed.push(b'\n');
    fs::write(t.path("policy.json"), changed).unwrap();
    assert!(
        t.refuse("apply", "kit", "p")
            .contains("plan no longer matches")
    );
    assert_eq!(initial, t.registry());
    fs::write(t.path("policy.json"), policy).unwrap();
    let pb = t.path("kit").join(format!("{}.bundle", bb.digest));
    let saved = fs::read(&pb).unwrap();
    fs::write(&pb, b"incomplete file").unwrap();
    t.refuse("apply", "kit", "p");
    assert_eq!(initial, t.registry());
    fs::write(pb, saved).unwrap();
    t.op("apply", "kit", "p");
    assert_eq!(t.active(A), aa.digest);
    assert_eq!(t.active(B), bb.digest);
    assert_eq!(t.active(C), cc.digest);
    assert_eq!(state, state_files(&t.path("state")));
    let applied = t.registry();
    t.ok(&["untrust", B]);
    t.refuse("rollback", "kit", "p");
    assert_eq!(applied, t.registry());
    t.trust(B, "b");
    assert!(t.op("rollback", "kit", "p").contains(C));
    assert_eq!(t.active(A), a.digest);
    assert_eq!(t.active(B), b.digest);
    assert_eq!(t.active(C), cc.digest);
    t.op("rollback", "kit", "p");
    assert_eq!(
        fs::read_to_string(old_profile.join("data/readme")).unwrap(),
        "preserve"
    );
    assert!(old_profile.join("network").is_file());
    assert!(!t.path("state/bundle").join(&aa.digest).exists());
}

#[test]
fn write_error_before_activation_leaves_all_app_entries_intact() {
    let t = Case::new();
    let a = t.make(A, "a1", "a", 1);
    let b = t.make(B, "b1", "b", 1);
    let aa = t.make(A, "a2", "a", 1);
    let bb = t.make(B, "b2", "b", 32);
    t.trust(A, "a");
    t.trust(B, "b");
    t.app_install(&a);
    t.app_install(&b);
    t.kit("kit", &[&aa, &bb]);
    t.policy(&[&[&a, &aa], &[&b, &bb]]);
    t.plan("kit", "p");
    let before = t.registry();
    let mut command = t.cmd();
    // Trigger an ordinary failed write in the second staging file, not in
    // the first or in the verifier's small temporary inputs.
    // SAFETY: signal and setrlimit are async-signal-safe; affect only the child.
    unsafe {
        command.pre_exec(|| {
            if libc::signal(libc::SIGXFSZ, libc::SIG_IGN) == libc::SIG_ERR
                || libc::setrlimit(
                    libc::RLIMIT_FSIZE,
                    &libc::rlimit {
                        rlim_cur: 16384,
                        rlim_max: 16384,
                    },
                ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let result = command
        .args([
            "ops",
            "deploy",
            "apply",
            "kit",
            "--policy",
            "policy.json",
            "--plan",
            "p",
        ])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert_eq!(t.registry(), before);
    assert!(
        t.path("data/bundle-store/objects")
            .join(&aa.digest)
            .is_file(),
        "first stage was written before failure"
    );
    assert!(
        !t.path("data/bundle-store/objects")
            .join(&bb.digest)
            .exists()
    );
    t.op("apply", "kit", "p");
    assert_eq!(t.active(A), aa.digest);
    assert_eq!(t.active(B), bb.digest);
}

#[test]
fn concurrent_different_plans_are_serialized_and_lose_as_one_batch() {
    let t = Case::new();
    let a = t.make(A, "a1", "a", 1);
    let b = t.make(B, "b1", "b", 1);
    let aa = t.make(A, "a2", "a", 1);
    let bb = t.make(B, "b2", "b", 1);
    let aaa = t.make(A, "a3", "a", 1);
    let bbb = t.make(B, "b3", "b", 1);
    t.trust(A, "a");
    t.trust(B, "b");
    t.app_install(&a);
    t.app_install(&b);
    t.kit("ab", &[&aa, &bb]);
    t.kit("cd", &[&aaa, &bbb]);
    t.policy(&[&[&a, &aa, &aaa], &[&b, &bb, &bbb]]);
    t.plan("ab", "p1");
    t.plan("cd", "p2");
    let children: Vec<_> = [("ab", "p1"), ("cd", "p2")]
        .into_iter()
        .map(|(kit, plan)| {
            t.cmd()
                .args([
                    "ops",
                    "deploy",
                    "apply",
                    kit,
                    "--policy",
                    "policy.json",
                    "--plan",
                    plan,
                ])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    let results: Vec<Output> = children
        .into_iter()
        .map(|child| child.wait_with_output().unwrap())
        .collect();
    assert_eq!(results.iter().filter(|o| o.status.success()).count(), 1);
    assert!(
        results
            .iter()
            .any(|o| String::from_utf8_lossy(&o.stderr).contains("stale deployment plan"))
    );
    let current = [t.active(A), t.active(B)];
    if results[0].status.success() {
        assert_eq!(current, [aa.digest, bb.digest]);
        t.refuse("rollback", "cd", "p2");
    } else {
        assert_eq!(current, [aaa.digest, bbb.digest]);
        t.refuse("rollback", "ab", "p1");
    }
}

#[test]
fn malformed_registry_never_silently_collapses_duplicate_ids() {
    let t = Case::new();
    let a = t.make(A, "a1", "a", 1);
    t.trust(A, "a");
    t.app_install(&a);
    t.kit("kit", &[&a]);
    t.policy(&[&[&a]]);
    let before: Value = serde_json::from_slice(&t.registry()).unwrap();
    let entry = serde_json::to_string(&before["apps"][A]).unwrap();
    let corrupt = format!(r#"{{"version":1,"apps":{{"{A}":{entry},"{A}":{entry}}}}}"#);
    let path = t.path("data/bundle-store/registry.json");
    fs::write(&path, &corrupt).unwrap();
    assert!(
        t.fail(&[
            "ops",
            "deploy",
            "plan",
            "kit",
            "--policy",
            "policy.json",
            "--json"
        ])
        .contains("duplicate application ID")
    );
    assert_eq!(fs::read_to_string(path).unwrap(), corrupt);
}

#[test]
fn blocked_rollback_is_disclosed_without_blocking_retirement_of_old_build() {
    let t = Case::new();
    let a = t.make(A, "old", "a", 1);
    let b = t.make(B, "other-old", "b", 1);
    let next = t.make(A, "new", "a", 1);
    let other = t.make(B, "other-new", "b", 1);
    t.trust(A, "a");
    t.trust(B, "b");
    t.app_install(&a);
    t.app_install(&b);
    t.kit("kit", &[&next, &other]);
    t.policy(&[&[&next], &[&b, &other]]);
    let p = t.plan("kit", "approval");
    assert_eq!(p["actions"][0]["rollback"], "policy_denied");
    assert_eq!(p["actions"][1]["rollback"], "eligible");

    let mut edited = p.clone();
    edited["actions"][0]["rollback"] = "eligible".into();
    fs::write(t.path("edited"), serde_json::to_vec(&edited).unwrap()).unwrap();
    assert!(
        t.refuse("apply", "kit", "edited")
            .contains("status differs")
    );
    let out = t
        .cmd()
        .args([
            "ops",
            "deploy",
            "apply",
            "kit",
            "--policy",
            "policy.json",
            "--plan",
            "approval",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{:?}", out.stderr);
    assert!(String::from_utf8_lossy(&out.stderr).contains("policy disallows deployment rollback"));
    let applied = t.registry();
    assert_eq!(t.active(A), next.digest);
    assert_eq!(t.active(B), other.digest);
    assert!(
        t.refuse("rollback", "kit", "approval")
            .contains("policy rejects")
    );
    assert_eq!(t.registry(), applied);
}

#[test]
fn rollback_equal_to_original_pair_is_documented_no_change_on_repeat() {
    let t = Case::new();
    let old = t.make(A, "first", "a", 1);
    let previous = t.make(A, "second", "a", 1);
    t.trust(A, "a");
    t.app_install(&previous);
    t.ok(&["app", "update", A, old.path.to_str().unwrap()]);
    let original = t.registry();
    t.kit("kit", &[&previous]);
    t.policy(&[&[&old, &previous]]);
    t.plan("kit", "approval");
    assert!(t.op("rollback", "kit", "approval").contains("not applied"));
    assert_eq!(t.registry(), original);
    t.op("apply", "kit", "approval");
    assert_ne!(t.registry(), original);
    assert!(
        t.op("rollback", "kit", "approval")
            .contains("rollback complete")
    );
    assert_eq!(t.registry(), original);
    assert!(
        t.op("rollback", "kit", "approval")
            .contains("registry pairs are identical")
    );
    assert_eq!(t.registry(), original);
}

#[test]
fn rollback_pin_is_listed_by_both_help_commands() {
    let case = Case::new();
    let expected = concat!(
        "bundle ops deploy rollback KIT --policy POLICY --plan PLAN ",
        "[--expected-plan-sha256 SHA]"
    );
    for args in [&["ops", "--help"][..], &["ops", "deploy", "--help"][..]] {
        let help = case.ok(args);
        assert!(
            help.lines().any(|line| line == expected),
            "{args:?}: {help}"
        );
    }
}

#[test]
fn rollback_checks_approved_raw_bytes_before_touching_store() {
    use sha2::{Digest, Sha256};
    use std::{
        thread,
        time::{Duration, Instant},
    };

    let t = Case::new();
    let old = t.make(A, "stable", "a", 1);
    let next = t.make(A, "pilot", "a", 1);
    let witness = t.make(B, "stays-put", "b", 1);
    t.trust(A, "a");
    t.trust(B, "b");
    t.policy(&[&[&old, &next], &[&witness]]);
    t.kit("stable", &[&old, &witness]);
    t.kit("pilot", &[&next, &witness]);

    t.plan("stable", "stable.json");
    t.op("apply", "stable", "stable.json");
    t.ok(&["grant", old.path.to_str().unwrap(), "network"]);
    let profile = t.path("state/bundle").join(&old.digest);
    fs::create_dir(profile.join("data")).unwrap();
    fs::write(profile.join("data/user-fixture"), "preserved").unwrap();
    let profile_state = state_files(&t.path("state"));
    assert_eq!(t.active(A), old.digest);
    assert_eq!(t.active(B), witness.digest);

    let plan = t.plan("pilot", "approved.json");
    assert_eq!(plan["actions"][0]["action"], "update");
    assert_eq!(plan["actions"][1]["action"], "noop");
    let approved_path = t.path("approved.json");
    let approved_bytes = fs::read(&approved_path).unwrap();
    // Capture the independently approved bytes before changing any file.
    let approved_sha = format!("{:x}", Sha256::digest(&approved_bytes));
    let args = [
        "ops",
        "deploy",
        "rollback",
        "pilot",
        "--policy",
        "policy.json",
        "--plan",
        "approved.json",
        "--expected-plan-sha256",
    ];
    fn pinned<'a>(args: &[&'a str], sha: &'a str) -> Vec<&'a str> {
        [args, &[sha]].concat()
    }

    t.op("apply", "pilot", "approved.json");
    assert_eq!(t.active(A), next.digest);
    assert_eq!(t.active(B), witness.digest);
    let pilot_registry = t.registry();
    let pilot_store = state_files(&t.path("data/bundle-store"));
    let mut changed = approved_bytes.clone();
    changed.extend_from_slice(b" \n");
    assert_eq!(serde_json::from_slice::<Value>(&changed).unwrap(), plan);
    fs::write(&approved_path, &changed).unwrap();

    // A wrong pin must abort without even waiting for the Store lock. This
    // is stronger than checking unchanged bytes after a Store was opened.
    let store_lock = fs::File::open(t.path("data/bundle-store")).unwrap();
    store_lock.lock().unwrap();
    let mut child = t
        .cmd()
        .args(pinned(&args, &approved_sha))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= until {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("wrong rollback pin waited for the Store lock");
        }
        thread::sleep(Duration::from_millis(10));
    }
    let mismatch = child.wait_with_output().unwrap();
    drop(store_lock);
    assert!(!mismatch.status.success());
    assert!(mismatch.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&mismatch.stderr).contains("differs from the supplied plan bytes")
    );
    assert!(
        t.fail(&pinned(&args, &"0".repeat(64)))
            .contains("differs from the supplied plan bytes")
    );
    assert!(
        t.fail(&pinned(&args, "not-a-digest"))
            .contains("lowercase raw plan SHA-256")
    );
    assert!(
        t.fail(&pinned(&args, &"A".repeat(64)))
            .contains("lowercase raw plan SHA-256")
    );
    assert!(t.fail(&args).contains("--expected-plan-sha256"));
    assert_eq!(t.registry(), pilot_registry);
    assert_eq!(state_files(&t.path("data/bundle-store")), pilot_store);
    assert_eq!(state_files(&t.path("state")), profile_state);
    assert!(!t.path("config").exists());
    assert!(!t.path("cache").exists());

    fs::write(&approved_path, &approved_bytes).unwrap();
    // Parse/policy validation still runs after the successful exact-byte check.
    let policy_path = t.path("policy.json");
    let policy_bytes = fs::read(&policy_path).unwrap();
    let mut changed_policy = policy_bytes.clone();
    changed_policy.push(b'\n');
    fs::write(&policy_path, changed_policy).unwrap();
    assert!(
        t.fail(&pinned(&args, &approved_sha))
            .contains("plan no longer matches")
    );
    assert_eq!(t.registry(), pilot_registry);
    assert_eq!(state_files(&t.path("data/bundle-store")), pilot_store);
    fs::write(&policy_path, &policy_bytes).unwrap();

    assert!(
        t.ok(&pinned(&args, &approved_sha))
            .contains("rollback complete")
    );
    assert_eq!(t.active(A), old.digest);
    assert_eq!(t.active(B), witness.digest);
    let rolled_back = t.registry();
    let rolled_store = state_files(&t.path("data/bundle-store"));
    assert!(
        t.ok(&pinned(&args, &approved_sha))
            .contains("already rolled back")
    );
    assert_eq!(t.registry(), rolled_back);
    assert_eq!(state_files(&t.path("data/bundle-store")), rolled_store);
    assert_eq!(state_files(&t.path("state")), profile_state);
    assert!(!t.path("state/bundle").join(&next.digest).exists());
    assert!(profile.join("network").is_file());
    assert_eq!(fs::read(&approved_path).unwrap(), approved_bytes);
}
