use super::*;
use std::os::unix::fs::symlink;
use tempfile::{TempDir, tempdir};

struct Fixture {
    _tmp: TempDir,
    db: Desktop,
    source: PathBuf,
    m: Manifest,
    key: String,
}
impl Fixture {
    fn new() -> Self {
        let tmp = tempdir().unwrap();
        let source = tmp.path().join("original package.bundle");
        fs::write(&source, "fixture for desktop metadata only").unwrap();
        let db = Desktop {
            root: tmp.path().join("data"),
            exe: "/opt/Bundle Tool/bundle".into(),
            sync_cache: |root, _| {
                if root.join("fail-refresh").exists() {
                    Err("unavailable cache helper".into())
                } else {
                    Ok(())
                }
            },
        };
        Self {
            _tmp: tmp,
            db,
            source,
            m: Manifest::new("org.example.Note".into(), "run".into(), vec![]),
            key: "a".repeat(64),
        }
    }
    fn ident(&self) -> Identity<'_> {
        Identity::Legacy(&self.key)
    }
    fn install(&self) -> Result<()> {
        self.db.install(
            self.ident(),
            self.db.legacy(&self.source, &self.m, &self.key)?,
        )
    }
    fn entry(&self) -> PathBuf {
        self.db.entry(&self.ident().name().unwrap())
    }
    fn receipt(&self) -> PathBuf {
        self.db.receipt_path(&self.ident().name().unwrap())
    }
}
#[test]
fn renamed_and_deleted_package_can_be_unregistered() {
    let f = Fixture::new();
    f.install().unwrap();
    f.install().unwrap();
    assert_eq!(f.db.status(&f.key, &f.source).unwrap(), "this_path");
    let renamed = f.source.with_file_name("renamed");
    fs::rename(&f.source, &renamed).unwrap();
    assert_eq!(f.db.status(&f.key, &renamed).unwrap(), "other_path");
    fs::remove_file(renamed).unwrap();
    f.db.uninstall(f.ident(), None).unwrap();
    assert!(!f.entry().exists() && !f.receipt().exists());
    assert!(!f.db.entry("os-medusa-bundle").exists());
    f.db.uninstall(f.ident(), None).unwrap();
}
#[test]
fn identical_second_copy_never_implicitly_retargets_a_shortcut() {
    let f = Fixture::new();
    f.install().unwrap();
    let second = f.source.with_file_name("copy");
    fs::copy(&f.source, &second).unwrap();
    assert_eq!(f.db.status(&f.key, &second).unwrap(), "other_path");
    let other = f.db.legacy(&second, &f.m, &f.key).unwrap();
    assert!(f.db.install(f.ident(), other).is_err());
    assert_eq!(f.db.status(&f.key, &f.source).unwrap(), "this_path");
}
#[test]
fn user_edits_are_preserved_and_can_be_resolved() {
    let f = Fixture::new();
    f.install().unwrap();
    let original = fs::read(f.entry()).unwrap();
    fs::write(f.entry(), "user content").unwrap();
    assert_eq!(f.db.status(&f.key, &f.source).unwrap(), "modified");
    assert!(f.db.uninstall(f.ident(), None).is_err());
    assert!(f.install().is_err());
    assert_eq!(fs::read_to_string(f.entry()).unwrap(), "user content");
    fs::write(f.entry(), original).unwrap();
    f.db.uninstall(f.ident(), None).unwrap();
}
#[test]
fn no_receipt_requires_original_unmodified_entry() {
    let f = Fixture::new();
    f.install().unwrap();
    fs::remove_file(f.receipt()).unwrap(); // v0.3 installation
    assert_eq!(f.db.status(&f.key, &f.source).unwrap(), "legacy_untracked");
    assert!(f.db.uninstall(f.ident(), None).is_err());
    let second = f.source.with_file_name("copy");
    fs::copy(&f.source, &second).unwrap();
    assert!(
        f.db.uninstall(f.ident(), Some(f.db.legacy(&second, &f.m, &f.key).unwrap()))
            .is_err()
    );
    assert!(f.entry().exists());
    f.db.uninstall(
        f.ident(),
        Some(f.db.legacy(&f.source, &f.m, &f.key).unwrap()),
    )
    .unwrap();
    assert!(!f.entry().exists());
}
#[test]
fn failed_cache_refresh_is_retryable_on_both_paths() {
    let f = Fixture::new();
    fs::create_dir(&f.db.root).unwrap();
    let fail = f.db.root.join("fail-refresh");
    fs::write(&fail, "").unwrap();
    assert!(f.install().is_err());
    assert_eq!(f.db.status(&f.key, &f.source).unwrap(), "pending_install");
    fs::remove_file(&fail).unwrap();
    f.install().unwrap();
    fs::write(&fail, "").unwrap();
    assert!(f.db.uninstall(f.ident(), None).is_err());
    assert_eq!(f.db.status(&f.key, &f.source).unwrap(), "pending_remove");
    fs::remove_file(&fail).unwrap();
    f.db.uninstall(f.ident(), None).unwrap();
    assert_eq!(f.db.status(&f.key, &f.source).unwrap(), "none");
}
#[test]
fn shared_mime_stays_until_last_legacy_entry() {
    let f = Fixture::new();
    f.install().unwrap();
    let key = "b".repeat(64);
    f.db.install(
        Identity::Legacy(&key),
        f.db.legacy(&f.source, &f.m, &key).unwrap(),
    )
    .unwrap();
    f.db.uninstall(f.ident(), None).unwrap();
    assert!(f.db.entry("os-medusa-bundle").exists());
    f.db.uninstall(Identity::Legacy(&key), None).unwrap();
    assert!(!f.db.entry("os-medusa-bundle").exists());
}
#[test]
fn managed_is_opt_in_and_targets_id_not_source() {
    let f = Fixture::new();
    let id = "a".repeat(255);
    let ident = || Identity::Managed(&id);
    let entry = f.db.entry(&ident().name().unwrap());
    f.db.uninstall(ident(), None).unwrap();
    assert!(!f.db.root.exists());
    f.db.install(ident(), f.db.managed(&id).unwrap()).unwrap();
    assert!(!f.db.entry("os-medusa-bundle").exists());
    assert!(
        fs::read_to_string(&entry)
            .unwrap()
            .contains(&format!("Exec=\"/opt/Bundle Tool/bundle\" app run {id}\n"))
    );
    fs::remove_file(&f.source).unwrap();
    f.db.uninstall(ident(), None).unwrap();
    assert!(!entry.exists());
}
#[test]
fn ignores_unrelated_entries_but_never_removes_a_replacement_symlink() {
    let f = Fixture::new();
    f.install().unwrap();
    fs::remove_file(f.entry()).unwrap();
    symlink(&f.source, f.entry()).unwrap();
    assert_eq!(f.db.status(&f.key, &f.source).unwrap(), "modified");
    assert!(f.db.uninstall(f.ident(), None).is_err());
    assert!(f.source.is_file() && f.entry().is_symlink());
}
