use super::*;
use bundle_format::service::{REQUIRED_BASE_DIRECTORIES, RESERVED_DIRECTORIES};
use bundle_fs::tree;
use std::{
    collections::BTreeMap,
    fs,
    io::{Cursor, Seek, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};
use tempfile::TempDir;

// Structurally valid fixture only. These bytes are never executed.
fn elf() -> Vec<u8> {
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

fn image(entry: Vec<u8>, executable: bool, omit: Option<&str>, extra: Option<&str>) -> Vec<u8> {
    let mut files = BTreeMap::new();
    for dir in RESERVED_DIRECTORIES
        .iter()
        .copied()
        .chain(REQUIRED_BASE_DIRECTORIES.iter().copied())
        .chain(["var", "var/lib", "etc"])
    {
        if Some(dir) != omit {
            files.insert(dir, None);
        }
    }
    files.insert("bin/worker", Some((entry, executable)));
    if let Some(extra) = extra {
        files.insert(extra, Some((vec![1, 2, 3], false)));
    }
    let records: Vec<_> = files
        .iter()
        .map(|(path, file)| tree::RecordSpec {
            path: (*path).into(),
            kind: match file {
                None => tree::RecordKind::Directory,
                Some((data, executable)) => tree::RecordKind::File {
                    executable: *executable,
                    len: data.len() as u64,
                    digest: Sha256::digest(data).into(),
                },
            },
        })
        .collect();
    let (_, mut bytes) = tree::encode_index(&records).unwrap();
    for (data, _) in files.into_values().flatten() {
        bytes.extend(data);
    }
    bytes
}

fn file(bytes: &[u8]) -> File {
    let mut output = tempfile::tempfile().unwrap();
    output
        .set_permissions(fs::Permissions::from_mode(0o600))
        .unwrap();
    output.write_all(bytes).unwrap();
    output.rewind().unwrap();
    output
}

const ID: &str = "org.example.worker";
fn store() -> (TempDir, PersonalStore) {
    let home = tempfile::tempdir().unwrap();
    let uid = unsafe { libc::getuid() };
    let store = PersonalStore {
        uid,
        home: Dir(File::open(home.path()).unwrap()),
    };
    (home, store)
}
fn key(temp: &TempDir, name: &str) -> PathBuf {
    let path = temp.path().join(name);
    assert!(
        Command::new("/usr/bin/openssl")
            .env_clear()
            .args(["genpkey", "-algorithm", "ED25519", "-out"])
            .arg(&path)
            .status()
            .unwrap()
            .success()
    );
    path
}
fn candidate(
    temp: &TempDir,
    name: &str,
    cpu: u32,
    key: Option<&Path>,
) -> (VerifiedServiceSnapshot, Option<PathBuf>) {
    let json = format!(
        r#"{{"version":1,"profile":"service","id":"{ID}","entrypoint":"bin/worker","resources":{{"network":"none","cpu_quota_percent":{cpu},"memory_max_bytes":16777216,"tasks_max":16}}}}"#
    );
    let manifest = service::native_manifest(json.as_bytes()).unwrap();
    let mut artifact = file(&[]);
    service::assemble(
        &mut artifact,
        &mut Cursor::new(image(elf(), true, None, None)),
        &manifest,
    )
    .unwrap();
    if let Some(key) = key {
        let path = temp.path().join(name);
        service::sign(&mut artifact, key, &path).unwrap();
        (
            bundle_deploy::verify_service_candidate(&path).unwrap(),
            Some(path),
        )
    } else {
        (service::verify(&mut artifact).unwrap(), None)
    }
}
#[test]
fn reviewed_install_update_rollback_and_remove_are_data_only() {
    let (home, store) = store();
    let temp = tempfile::tempdir().unwrap();
    let signer = key(&temp, "signer.pem");
    let other = key(&temp, "other.pem");
    let (unsigned, _) = candidate(&temp, "unsigned", 50, None);
    assert!(store.plan_install(&unsigned).is_err());
    let (a, path) = candidate(&temp, "a.bundle", 50, Some(&signer));
    let plan = store.plan_install(&a).unwrap();
    assert_eq!(plan.operation, Operation::Install);
    assert!(!home.path().join(".local").exists());
    assert!(store.apply_install(&a, &"0".repeat(64)).is_err());
    assert!(!home.path().join(".local").exists());
    fs::write(path.unwrap(), b"changed source after verifying").unwrap();
    let first = store.apply_install(&a, &plan.hash().unwrap()).unwrap();
    assert_eq!(first.current, Some(RevisionId::from_service(&a).unwrap()));
    assert_eq!(store.list().unwrap(), vec![first.clone()]);
    assert!(store.apply_install(&a, &plan.hash().unwrap()).is_err());
    let (foreign, _) = candidate(&temp, "foreign.bundle", 60, Some(&other));
    assert!(store.plan_install(&foreign).is_err());
    let (b, _) = candidate(&temp, "b.bundle", 60, Some(&signer));
    let next = store.plan_install(&b).unwrap();
    assert_eq!(next.operation, Operation::Update);
    assert!(store.apply_install(&b, &plan.hash().unwrap()).is_err());
    let updated = store.apply_install(&b, &next.hash().unwrap()).unwrap();
    assert_eq!(updated.previous, first.current);
    let rollback = store.plan_rollback(ID).unwrap();
    let restored = store.apply_rollback(ID, &rollback.hash().unwrap()).unwrap();
    assert_eq!(restored.current, first.current);
    assert_eq!(restored.previous, updated.current);
    assert!(store.apply_rollback(ID, &rollback.hash().unwrap()).is_err());
    let remove = store.plan_remove(ID).unwrap();
    let removed = store.apply_remove(ID, &remove.hash().unwrap()).unwrap();
    assert!(removed.current.is_none());
    assert_eq!(removed.history, updated.history);
    assert!(store.list().unwrap().is_empty());
    assert_eq!(store.info(ID).unwrap(), Some(removed));
    assert!(store.apply_remove(ID, &remove.hash().unwrap()).is_err());
    assert!(store.plan_install(&foreign).is_err());
}
#[test]
fn reviewed_start_is_read_only_and_bound_to_selection_generation() {
    let (home, store) = store();
    let temp = tempfile::tempdir().unwrap();
    let signer = key(&temp, "signer.pem");
    assert!(store.plan_start(ID).is_err());
    assert!(!home.path().join(".local").exists());
    let (a, _) = candidate(&temp, "a.bundle", 50, Some(&signer));
    let (b, b_path) = candidate(&temp, "b.bundle", 60, Some(&signer));
    let install = store.plan_install(&a).unwrap();
    let first = store.apply_install(&a, &install.hash().unwrap()).unwrap();
    let dir = home
        .path()
        .join(".local/state/bundle/personal-services-v1")
        .join(ID);
    let before = fs::read(dir.join(RECORD)).unwrap();
    let names = || fs::read_dir(&dir).unwrap().count();
    let count = names();
    let preview_a = store.plan_start(ID).unwrap();
    assert_eq!(preview_a.revision, first.current.clone().unwrap());
    assert_eq!(preview_a.generation, first.generation);
    assert_eq!(preview_a.entrypoint, "bin/worker");
    assert_eq!(preview_a.resources, a.package().manifest().resources);
    assert_eq!(
        preview_a.hash().unwrap(),
        store.plan_start(ID).unwrap().hash().unwrap()
    );
    assert_eq!(before, fs::read(dir.join(RECORD)).unwrap());
    assert_eq!(count, names());

    let object = dir.join(LockedService::object_name(&preview_a.revision));
    let held = dir.join("held.bundle");
    fs::rename(&object, &held).unwrap();
    assert!(store.plan_start(ID).is_err());
    fs::write(&object, b"corrupt").unwrap();
    fs::set_permissions(&object, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(store.plan_start(ID).is_err());
    fs::copy(b_path.unwrap(), &object).unwrap();
    fs::set_permissions(&object, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(store.plan_start(ID).is_err());
    fs::rename(&held, &object).unwrap();
    assert_eq!(
        preview_a.hash().unwrap(),
        store.plan_start(ID).unwrap().hash().unwrap()
    );

    let update = store.plan_install(&b).unwrap();
    store.apply_install(&b, &update.hash().unwrap()).unwrap();
    let preview_b = store.plan_start(ID).unwrap();
    assert_ne!(preview_a.revision, preview_b.revision);
    let rollback = store.plan_rollback(ID).unwrap();
    store.apply_rollback(ID, &rollback.hash().unwrap()).unwrap();
    let preview_a_again = store.plan_start(ID).unwrap();
    assert_eq!(preview_a.revision, preview_a_again.revision);
    assert_ne!(preview_a.hash().unwrap(), preview_a_again.hash().unwrap());
    let remove = store.plan_remove(ID).unwrap();
    store.apply_remove(ID, &remove.hash().unwrap()).unwrap();
    assert!(store.plan_start(ID).is_err());
}
#[test]
fn private_records_and_lock_have_fail_closed_boundaries() {
    use std::os::unix::fs::symlink;
    let (home, store) = store();
    let temp = tempfile::tempdir().unwrap();
    let signer = key(&temp, "signer.pem");
    let (a, _) = candidate(&temp, "a.bundle", 50, Some(&signer));
    let plan = store.plan_install(&a).unwrap();
    store.apply_install(&a, &plan.hash().unwrap()).unwrap();
    let lock = store.lookup(ID, false).unwrap().unwrap();
    let inherited = lock.dir.0.0.try_clone().unwrap();
    assert!(store.lookup(ID, false).is_err());
    drop(lock);
    let next = store.lookup(ID, false).unwrap().unwrap();
    drop(inherited);
    assert!(store.lookup(ID, false).is_err());
    drop(next);
    let dir = home
        .path()
        .join(".local/state/bundle/personal-services-v1")
        .join(ID);
    let saved = dir.join("saved.json");
    fs::rename(dir.join(RECORD), &saved).unwrap();
    symlink(&saved, dir.join(RECORD)).unwrap();
    assert!(store.info(ID).is_err());
    assert!(store.plan_remove(ID).is_err());
}
#[test]
fn root_and_mismatched_account_rejected() {
    assert!(account([0, 0, 0], [1, 1, 1]).is_err());
    assert!(account([1000, 1001, 1000], [1000; 3]).is_err());
    assert!(account([1000; 3], [0; 3]).is_err());
}
