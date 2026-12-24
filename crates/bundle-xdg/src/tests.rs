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
    let mut current = f.db.legacy(&f.source, &f.m, &f.key).unwrap();
    assert!(f.db.uninstall(f.ident(), Some(current)).is_err());
    current = f.db.legacy(&f.source, &f.m, &f.key).unwrap();
    current.entry = f.db.legacy_pinned_text(&f.key, &current).unwrap();
    fs::write(f.entry(), &current.entry).unwrap();
    f.db.uninstall(f.ident(), Some(current)).unwrap();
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
    let app = launcher::managed(&f.db.root, &f.db.exe, &id).unwrap();
    assert!(
        fs::read_to_string(&entry)
            .unwrap()
            .contains(&format!("Exec={}\n", quote(&app.path).unwrap()))
    );
    assert!(app.path.is_file());
    assert_eq!(app.path.file_name(), Some(std::ffi::OsStr::new(&id)));
    fs::remove_file(&f.source).unwrap();
    f.db.uninstall(ident(), None).unwrap();
    assert!(!entry.exists() && !app.path.exists());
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
#[test]
fn legacy_handler_uses_private_mime_protocol_for_exactly_one_package() {
    let f = Fixture::new();
    f.install().unwrap();
    let handler = fs::read_to_string(f.db.entry("os-medusa-bundle")).unwrap();
    assert_eq!(
        handler,
        "[Desktop Entry]\nType=Application\nName=Bundle\nExec=\"/opt/Bundle Tool/bundle\" --internal-open-v1 %f\nIcon=os-medusa-bundle\nNoDisplay=true\nMimeType=application/vnd.bundle.package;\n"
    );
}

#[test]
fn old_generated_handler_is_replaced_without_clobbering_user_edits() {
    let f = Fixture::new();
    f.install().unwrap();
    let handler_path = f.db.entry("os-medusa-bundle");
    let name = f.ident().name().unwrap();
    let old = "[Desktop Entry]\nType=Application\nName=Bundle\nExec=\"/opt/Bundle Tool/bundle\" run %f\nIcon=os-medusa-bundle\nNoDisplay=true\nMimeType=application/x-os-medusa-bundle;\n";
    let new = "[Desktop Entry]\nType=Application\nName=Bundle\nExec=\"/opt/Bundle Tool/bundle\" --internal-open-v1 %f\nIcon=os-medusa-bundle\nNoDisplay=true\nMimeType=application/vnd.bundle.package;\n";
    let downgrade = || {
        let mut rec = f.db.get(&name, true).unwrap().unwrap();
        rec.handler = Some(old.to_owned());
        f.db.save(&name, &rec).unwrap();
        fs::write(&handler_path, old).unwrap();
    };
    downgrade();
    f.install().unwrap();
    assert_eq!(fs::read_to_string(&handler_path).unwrap(), new);
    assert_eq!(
        f.db.get(&name, true).unwrap().unwrap().handler,
        Some(new.to_owned())
    );
    downgrade();
    fs::write(&handler_path, "user content").unwrap();
    assert!(f.install().is_err());
    assert_eq!(fs::read_to_string(&handler_path).unwrap(), "user content");
}

#[test]
fn old_receipt_uninstall_removes_legacy_handler_but_preserves_edits() {
    let f = Fixture::new();
    f.install().unwrap();
    let old = "[Desktop Entry]\nType=Application\nName=Bundle\nExec=\"/opt/Bundle Tool/bundle\" run %f\nIcon=os-medusa-bundle\nNoDisplay=true\nMimeType=application/x-os-medusa-bundle;\n";
    let handler_path = f.db.entry("os-medusa-bundle");
    let name = f.ident().name().unwrap();
    let mut rec = f.db.get(&name, true).unwrap().unwrap();
    rec.handler = Some(old.to_owned());
    f.db.save(&name, &rec).unwrap();
    fs::write(&handler_path, old).unwrap();
    f.db.uninstall(f.ident(), None).unwrap();
    assert!(!handler_path.exists());
    assert!(
        !f.db
            .root
            .join("mime/packages/os-medusa-bundle.xml")
            .exists()
    );

    let g = Fixture::new();
    g.install().unwrap();
    let name = g.ident().name().unwrap();
    let handler_path = g.db.entry("os-medusa-bundle");
    let mut rec = g.db.get(&name, true).unwrap().unwrap();
    rec.handler = Some(old.to_owned());
    g.db.save(&name, &rec).unwrap();
    fs::write(&handler_path, "user content").unwrap();
    assert!(g.db.uninstall(g.ident(), None).is_err());
    assert_eq!(fs::read_to_string(&handler_path).unwrap(), "user content");
}

#[test]
fn pinned_reinstall_migrates_only_receipted_old_entries_and_handler() {
    for old_command in ["run", "desktop-open"] {
        let f = Fixture::new();
        let name = f.ident().name().unwrap();
        let old_handler = handler_entry(&quote(&f.db.exe).unwrap(), old_command)
            .replace(HANDLER_SUFFIX, LEGACY_HANDLER_SUFFIX);
        let entry = format!(
            "[Desktop Entry]\nType=Application\nName={} (Bundle)\nExec={} run-pinned {} {}\nIcon=os-medusa-bundle\nTerminal=false\nCategories=Utility;\n",
            f.m.id,
            quote(&f.db.exe).unwrap(),
            f.key,
            quote(&f.source).unwrap()
        );
        let prev = Receipt {
            version: 1,
            phase: Phase::Ready,
            entry: entry.clone(),
            handler: Some(old_handler.clone()),
            package: Some(f.source.to_str().unwrap().into()),
        };
        {
            let _lock = f.db.lock().unwrap();
            f.db.save(&name, &prev).unwrap();
        }
        ensure(&f.entry(), &entry).unwrap();
        ensure(&f.db.entry("os-medusa-bundle"), &old_handler).unwrap();
        f.install().unwrap();
        let rec = f.db.get(&name, true).unwrap().unwrap();
        let app = f.db.executable(&f.ident(), &rec).unwrap().unwrap();
        assert!(app.present().unwrap());
        assert!(
            rec.entry
                .contains(&format!("Exec={}\n", quote(&app.path).unwrap()))
        );
        assert!(
            fs::read_to_string(f.entry())
                .unwrap()
                .contains("X-Bundle-Application-ID=")
        );
        assert!(
            fs::read_to_string(f.db.entry("os-medusa-bundle"))
                .unwrap()
                .contains("--internal-open-v1 %f")
        );
        fs::write(&app.path, "custom").unwrap();
        assert!(f.db.uninstall(f.ident(), None).is_err());
        assert_eq!(fs::read(&app.path).unwrap(), b"custom");
        assert!(f.entry().is_file());
    }
}

#[test]
fn pinned_application_entry_forwards_exact_opaque_args() {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let mut f = Fixture::new();
    f.db.exe = f._tmp.path().join("trusted app's CLI");
    fs::write(&f.db.exe, "#!/bin/sh\nprintf '%s\\0' \"$@\"\n").unwrap();
    fs::set_permissions(&f.db.exe, fs::Permissions::from_mode(0o755)).unwrap();
    f.install().unwrap();
    let rec = f.db.get(&f.ident().name().unwrap(), true).unwrap().unwrap();
    let app = f.db.executable(&f.ident(), &rec).unwrap().unwrap();
    let opaque = std::ffi::OsString::from_vec(vec![0xff, 0x61]);
    let run = Command::new(&app.path)
        .args([
            std::ffi::OsStr::new("--"),
            std::ffi::OsStr::new("arg with spaces"),
            opaque.as_os_str(),
        ])
        .output()
        .unwrap();
    assert!(run.status.success());
    let fields: Vec<_> = run.stdout.split(|b| *b == 0).collect();
    assert_eq!(
        fields,
        vec![
            b"--internal-pinned-v1".as_slice(),
            f.key.as_bytes(),
            f.source.as_os_str().as_bytes(),
            b"--",
            b"arg with spaces",
            opaque.as_bytes(),
            b""
        ]
    );
    f.db.uninstall(f.ident(), None).unwrap();
    assert!(!app.path.exists());
}

// Simulate the assets and receipt written by the version before the MIME rename.
fn restore_legacy_mime(f: &Fixture) {
    let name = f.ident().name().unwrap();
    let mut rec = f.db.get(&name, true).unwrap().unwrap();
    let old = rec
        .handler
        .as_deref()
        .unwrap()
        .replace(HANDLER_SUFFIX, LEGACY_HANDLER_SUFFIX);
    fs::write(f.db.mime_path(), LEGACY_MIME).unwrap();
    fs::write(f.db.entry("os-medusa-bundle"), &old).unwrap();
    rec.handler = Some(old);
    f.db.save(&name, &rec).unwrap();
}

#[test]
fn old_mime_and_handler_migrate_with_same_shortcut_identity() {
    let f = Fixture::new();
    f.install().unwrap();
    let entry = fs::read(f.entry()).unwrap();
    restore_legacy_mime(&f);
    f.install().unwrap();
    assert_eq!(fs::read_to_string(f.db.mime_path()).unwrap(), MIME);
    assert!(!MIME.contains("application/x-os-medusa-bundle"));
    assert!(!MIME.contains("<alias "));
    assert!(MIME.contains("<comment>Bundle application package</comment>"));
    assert_eq!(fs::read(f.entry()).unwrap(), entry);
    let rec = f.db.get(&f.ident().name().unwrap(), true).unwrap().unwrap();
    assert!(rec.handler.unwrap().ends_with(HANDLER_SUFFIX));
    f.install().unwrap();
    f.db.uninstall(f.ident(), None).unwrap();
    assert!(!f.db.mime_path().exists());
}

#[test]
fn new_registration_upgrades_shared_mime_and_old_receipt_uninstalls_last() {
    let f = Fixture::new();
    f.install().unwrap();
    restore_legacy_mime(&f);
    let other = "b".repeat(64);
    f.db.install(
        Identity::Legacy(&other),
        f.db.legacy(&f.source, &f.m, &other).unwrap(),
    )
    .unwrap();
    assert_eq!(fs::read_to_string(f.db.mime_path()).unwrap(), MIME);
    f.db.uninstall(Identity::Legacy(&other), None).unwrap();
    assert!(f.db.mime_path().exists());
    f.db.uninstall(f.ident(), None).unwrap();
    assert!(!f.db.mime_path().exists());
    assert!(!f.db.entry("os-medusa-bundle").exists());
}

#[test]
fn legacy_mime_uninstalls_without_prior_upgrade() {
    let f = Fixture::new();
    f.install().unwrap();
    restore_legacy_mime(&f);
    f.db.uninstall(f.ident(), None).unwrap();
    assert!(!f.db.mime_path().exists());
    assert!(!f.db.entry("os-medusa-bundle").exists());
}

#[test]
fn modified_legacy_mime_is_never_replaced_or_removed() {
    let f = Fixture::new();
    f.install().unwrap();
    restore_legacy_mime(&f);
    let edited = format!("{LEGACY_MIME}<!-- user edit -->");
    fs::write(f.db.mime_path(), &edited).unwrap();
    let handler = fs::read(f.db.entry("os-medusa-bundle")).unwrap();
    assert!(f.install().is_err());
    assert_eq!(fs::read_to_string(f.db.mime_path()).unwrap(), edited);
    assert_eq!(fs::read(f.db.entry("os-medusa-bundle")).unwrap(), handler);
    assert!(f.db.uninstall(f.ident(), None).is_err());
    assert_eq!(fs::read_to_string(f.db.mime_path()).unwrap(), edited);
}

#[test]
fn interrupted_mime_migration_is_retryable_without_losing_user_edits() {
    for new_exists in [false, true] {
        let f = Fixture::new();
        f.install().unwrap();
        restore_legacy_mime(&f);
        let path = f.db.mime_path();
        let backup = migration_backup(&path).unwrap();
        fs::rename(&path, &backup).unwrap();
        if new_exists {
            fs::write(&path, MIME).unwrap();
        }
        f.install().unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), MIME);
        assert!(!backup.exists());
        f.db.uninstall(f.ident(), None).unwrap();
    }
    let f = Fixture::new();
    f.install().unwrap();
    restore_legacy_mime(&f);
    let path = f.db.mime_path();
    let backup = migration_backup(&path).unwrap();
    fs::rename(&path, &backup).unwrap();
    fs::write(&path, "user content").unwrap();
    assert!(f.install().is_err());
    assert_eq!(fs::read_to_string(&path).unwrap(), "user content");
    assert_eq!(fs::read_to_string(&backup).unwrap(), LEGACY_MIME);
}

#[test]
fn last_uninstall_cleans_only_owned_interrupted_xml_migration() {
    let f = Fixture::new();
    f.install().unwrap();
    restore_legacy_mime(&f);
    let path = f.db.mime_path();
    let backup = migration_backup(&path).unwrap();
    fs::rename(&path, &backup).unwrap();
    f.db.uninstall(f.ident(), None).unwrap();
    assert!(!path.exists() && !backup.exists());

    let f = Fixture::new();
    f.install().unwrap();
    let backup = migration_backup(&f.db.mime_path()).unwrap();
    fs::write(&backup, "user content").unwrap();
    assert!(f.db.uninstall(f.ident(), None).is_err());
    assert_eq!(fs::read_to_string(&backup).unwrap(), "user content");
}

#[test]
fn handler_accepts_only_exact_known_templates() {
    let cli = "\"/opt/Bundle Tool/bundle\"";
    for command in ["run", "desktop-open", "--internal-open-v1"] {
        let old = handler_entry(cli, command).replace(HANDLER_SUFFIX, LEGACY_HANDLER_SUFFIX);
        assert_eq!(
            handler_cli(&old),
            Some(Path::new("/opt/Bundle Tool/bundle"))
        );
    }
    let current = handler_entry(cli, "--internal-open-v1");
    assert_eq!(
        handler_cli(&current),
        Some(Path::new("/opt/Bundle Tool/bundle"))
    );
    assert!(handler_cli(&handler_entry(cli, "run")).is_none());
    assert!(handler_cli(&current.replace("%f", "%F")).is_none());
    assert!(handler_cli(&current.replace("NoDisplay=true", "NoDisplay=false")).is_none());
}

#[test]
fn transitional_alias_is_removed_on_upgrade_or_uninstall() {
    for upgrade in [false, true] {
        let f = Fixture::new();
        f.install().unwrap();
        fs::write(f.db.mime_path(), TRANSITIONAL_MIME).unwrap();
        if upgrade {
            f.install().unwrap();
            assert_eq!(fs::read_to_string(f.db.mime_path()).unwrap(), MIME);
        }
        f.db.uninstall(f.ident(), None).unwrap();
        assert!(!f.db.mime_path().exists());
    }
}

#[test]
fn transitional_alias_backup_is_recovered_on_upgrade() {
    let f = Fixture::new();
    f.install().unwrap();
    let path = f.db.mime_path();
    let backup = migration_backup(&path).unwrap();
    fs::write(&path, TRANSITIONAL_MIME).unwrap();
    fs::rename(&path, &backup).unwrap();
    f.install().unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), MIME);
    assert!(!backup.exists());
}
