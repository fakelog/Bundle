use bundle_core::service::{MAX_MEMORY_BYTES, MIN_MEMORY_BYTES, Manifest};
use bundle_format::service::{self, PREFIX, REQUIRED_BASE_DIRECTORIES, RESERVED_DIRECTORIES};
use bundle_fs::{FilesystemBackend, tree};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{Cursor, Read, Seek, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
    process::Command,
};

const JSON: &str = r#"{"version":1,"profile":"service","id":"org.example.worker","entrypoint":"bin/worker","resources":{"network":"none","cpu_quota_percent":50,"memory_max_bytes":16777216,"tasks_max":12}}"#;

fn manifest() -> Manifest {
    service::native_manifest(JSON.as_bytes()).unwrap()
}

#[test]
fn strict_named_schema_and_resource_limits() {
    let parsed = manifest();
    assert_eq!(parsed.resources.memory_max_bytes, MIN_MEMORY_BYTES);
    assert_eq!(serde_json::to_vec(&parsed).unwrap(), JSON.as_bytes());
    for invalid in [
        JSON.replace("\"service\"", "\"desktop\""),
        JSON.replace("\"service\"", r#"{"service":null}"#),
        JSON.replace("\"version\":1", "\"version\":2"),
        JSON.replace("\"version\":1", "\"version\":1,\"version\":1"),
        JSON.replace("\"profile\":\"service\",", ""),
        JSON.replace("org.example.worker", "org.Example"),
        JSON.replace("org.example.worker", "org..worker"),
        JSON.replace("bin/worker", "../worker"),
        JSON.replace("bin/worker", "/bin/worker"),
        JSON.replace("bin/worker", "bin//worker"),
        JSON.replace("bin/worker", "bin/worker%"),
        JSON.replace("bin/worker", "bin/worker$"),
        JSON.replace("bin/worker", "bin/my worker"),
        JSON.replace("bin/worker", "bin/работа"),
        JSON.replace("\"resources\":", "\"argv\":[],\"resources\":"),
        JSON.replace("\"resources\":", "\"permissions\":[],\"resources\":"),
        JSON.replace("\"resources\":", "\"environment\":{},\"resources\":"),
        JSON.replace("\"resources\":", "\"desktop\":null,\"resources\":"),
        JSON.replace("\"resources\":", "\"hooks\":{},\"resources\":"),
        JSON.replace("\"network\":\"none\"", "\"network\":\"host\""),
        JSON.replace("\"network\":\"none\"", r#""network":{"none":null}"#),
        JSON.replace("\"network\":\"none\"", "\"network\":null"),
        JSON.replace("\"network\":\"none\"", "\"network\":\"none\",\"network\":\"none\""),
        JSON.replace("\"network\":\"none\",", ""),
        JSON.replace("\"tasks_max\":12", "\"tasks_max\":12,\"devices\":[]"),
        JSON.replace("\"tasks_max\":12", "\"tasks_max\":0"),
        JSON.replace("\"tasks_max\":12", "\"tasks_max\":1025"),
        JSON.replace("\"cpu_quota_percent\":50", "\"cpu_quota_percent\":0"),
        JSON.replace("\"cpu_quota_percent\":50", "\"cpu_quota_percent\":1001"),
        JSON.replace("\"cpu_quota_percent\":50", "\"cpu_quota_percent\":50.0"),
        JSON.replace("\"memory_max_bytes\":16777216", "\"memory_max_bytes\":16777215"),
        JSON.replace("\"memory_max_bytes\":16777216", &format!("\"memory_max_bytes\":{}", MAX_MEMORY_BYTES + 1)),
        JSON.replace(r#"{"network":"none","cpu_quota_percent":50,"memory_max_bytes":16777216,"tasks_max":12}"#, r#"["none",50,16777216,12]"#),
        r#"[1,"service","org.example","bin/worker",{"network":"none","cpu_quota_percent":50,"memory_max_bytes":16777216,"tasks_max":12}]"#.to_owned(),
    ] {
        assert!(service::native_manifest(invalid.as_bytes()).is_err(), "{invalid}");
    }
    let mut bound = parsed;
    bound.resources.memory_max_bytes = MAX_MEMORY_BYTES;
    bound.resources.cpu_quota_percent = 1000;
    bound.resources.tasks_max = 1024;
    bound.validate().unwrap();
    let bytes = serde_json::to_vec(&bound).unwrap();
    assert_eq!(service::native_manifest(&bytes).unwrap(), bound);
    assert!(bundle_format::native_manifest(JSON.as_bytes()).is_err());
}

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

fn assemble(image: Vec<u8>) -> bundle_core::Result<File> {
    let mut output = file(&[]);
    service::assemble(&mut output, &mut Cursor::new(image), &manifest())?;
    Ok(output)
}

fn bytes(mut f: File) -> Vec<u8> {
    f.rewind().unwrap();
    let mut data = Vec::new();
    f.read_to_end(&mut data).unwrap();
    data
}
fn fixture() -> Vec<u8> {
    bytes(assemble(image(elf(), true, None, None)).unwrap())
}
fn checksum(data: &mut [u8]) {
    let pos = data.len() - 32;
    let digest = Sha256::digest(&data[..pos]);
    data[pos..].copy_from_slice(&digest);
}

#[test]
fn exact_snapshot_retains_immutable_artifact_and_file_data() {
    let artifact = fixture();
    assert_eq!(&artifact[..64], &PREFIX);
    let mut original = file(&artifact);
    let checked = service::verify(&mut original).unwrap();
    let pacote = checked.package();
    assert_eq!(pacote.manifest(), &manifest());
    assert_eq!(pacote.offset(), 64);
    assert_eq!(pacote.publisher(), None);
    assert!(checked.require_signed().is_err());
    assert_eq!(pacote.manifest_bytes(), JSON.as_bytes());
    assert_eq!(checked.len(), artifact.len() as u64);
    original.rewind().unwrap();
    original.write_all(&[0]).unwrap();
    assert!(service::verify(&mut original).is_err());
    let mut copied = Vec::new();
    checked.copy_bundle(&mut copied).unwrap();
    assert_eq!(copied, artifact);
    copied.clear();
    checked.copy_file("bin/worker", &mut copied).unwrap();
    assert_eq!(copied, elf());
    assert!(checked.copy_file("dev", &mut Vec::new()).is_err());
    assert!(checked.copy_file("../worker", &mut Vec::new()).is_err());
}

#[test]
fn framing_corruption_truncation_and_hash_tamper_fail_closed() {
    let data = fixture();
    let base = data.len() - 64;
    for index in [
        0,
        8,
        63,
        base + 8,
        base + 12,
        base + 14,
        base + 16,
        base + 20,
        base + 28,
    ] {
        let mut bad = data.clone();
        bad[index] ^= 1;
        checksum(&mut bad);
        assert!(service::verify(&mut file(&bad)).is_err(), "{index}");
    }
    for length in [0, 64, data.len() - 1] {
        assert!(service::verify(&mut file(&data[..length])).is_err());
    }
    let mut bad = data.clone();
    bad[100] ^= 1;
    assert!(service::verify(&mut file(&bad)).is_err());
    let mut trailing = data.clone();
    trailing.push(0);
    assert!(service::verify(&mut file(&trailing)).is_err());
    let mut oversize = file(&[]);
    oversize.set_len(service::MAX_PACKAGE_BYTES + 1).unwrap();
    assert!(service::verify(&mut oversize).is_err());
}

#[test]
fn wire_manifest_must_be_canonical_even_with_valid_outer_checksum() {
    let data = fixture();
    let footer_start = data.len() - 64;
    let mut footer: [u8; 64] = data[footer_start..].try_into().unwrap();
    let old_len = u32::from_le_bytes(footer[16..20].try_into().unwrap()) as usize;
    for noncanonical in [
        format!(" {JSON} "),
        JSON.replace(
            r#""version":1,"profile":"service""#,
            r#""profile":"service","version":1"#,
        ),
        JSON.replace("org.example.worker", r#"org.\u0065xample.worker"#),
    ] {
        assert_ne!(noncanonical, JSON);
        assert_eq!(
            service::native_manifest(noncanonical.as_bytes()).unwrap(),
            manifest()
        );
        let mut altered = data[..footer_start - old_len].to_vec();
        altered.extend_from_slice(noncanonical.as_bytes());
        footer[16..20].copy_from_slice(&(noncanonical.len() as u32).to_le_bytes());
        altered.extend_from_slice(&footer);
        checksum(&mut altered);
        assert!(service::verify(&mut file(&altered)).is_err());
    }
}

#[test]
fn plain_guard_elf_uses_the_same_bounded_static_contract() {
    let bytes = elf();
    service::check_static_service_guard(&file(&bytes), bytes.len() as u64).unwrap();
    assert!(service::check_static_service_guard(&file(&bytes), 63).is_err());
    assert!(service::check_static_service_guard(&file(&bytes), 64).is_err());
    for (offset, value) in [
        (16, 3u16.to_le_bytes().to_vec()),
        (64, 2u32.to_le_bytes().to_vec()),
        (64, 3u32.to_le_bytes().to_vec()),
    ] {
        let mut bad = bytes.clone();
        bad[offset..offset + value.len()].copy_from_slice(&value);
        assert!(service::check_static_service_guard(&file(&bad), bad.len() as u64).is_err());
    }
    let oversize = file(&[]);
    oversize
        .set_len(service::MAX_SERVICE_GUARD_BYTES + 1)
        .unwrap();
    assert!(
        service::check_static_service_guard(&oversize, service::MAX_SERVICE_GUARD_BYTES + 1)
            .is_err()
    );
}

#[test]
fn exact_static_entry_and_reserved_mount_directories() {
    assert!(assemble(image(elf(), false, None, None)).is_err());
    assert!(assemble(image(elf(), true, Some("dev"), None)).is_err());
    assert!(assemble(image(elf(), true, None, Some("dev/hidden"))).is_err());
    for missing in ["usr", "lib", "sbin", "lib64"] {
        assert!(
            assemble(image(elf(), true, Some(missing), None)).is_err(),
            "{missing}"
        );
    }
    // A non-directory base path is forbidden too, even without descendants.
    assert!(assemble(image(elf(), true, Some("lib"), Some("lib"))).is_err());
    // Required base dirs, unlike mount placeholders, may contain data.
    assemble(image(elf(), true, None, Some("usr/data"))).unwrap();
    for (offset, bytes) in [
        (16, 3u16.to_le_bytes().to_vec()),        // ET_DYN
        (64, 3u32.to_le_bytes().to_vec()),        // PT_INTERP
        (64, 2u32.to_le_bytes().to_vec()),        // PT_DYNAMIC
        (68, 4u32.to_le_bytes().to_vec()),        // non-executable PT_LOAD
        (24, 0x400080u64.to_le_bytes().to_vec()), // entry after file-backed segment
        (56, 129u16.to_le_bytes().to_vec()),      // excessive program headers
        (96, 129u64.to_le_bytes().to_vec()),      // filesz beyond range and memsz
        (32, u64::MAX.to_le_bytes().to_vec()),    // table geometry overflow
    ] {
        let mut payload = elf();
        payload[offset..offset + bytes.len()].copy_from_slice(&bytes);
        assert!(
            assemble(image(payload, true, None, None)).is_err(),
            "{offset}"
        );
    }
    // Corrupt the actual canonical index path to a same-length traversal.
    let mut bad_index = image(elf(), true, None, None);
    let pos = bad_index
        .windows(b"bin/worker".len())
        .position(|w| w == b"bin/worker")
        .unwrap();
    bad_index[pos..pos + b"bin/worker".len()].copy_from_slice(b"../x/abcde");
    assert!(assemble(bad_index).is_err());
}

struct TestTree;
impl FilesystemBackend for TestTree {
    fn id(&self) -> u16 {
        tree::ID
    }
    fn name(&self) -> &'static str {
        tree::NAME
    }
    fn pack(&self, _: &Path, _: &Path) -> bundle_core::Result<()> {
        unreachable!()
    }
    fn check_image(&self, input: &mut dyn Read, size: u64) -> bundle_core::Result<()> {
        tree::check_image(input, size)?;
        Ok(())
    }
}

#[test]
fn desktop_and_service_formats_do_not_cross_authority() {
    let data = fixture();
    assert!(bundle_format::verify_memory_signature(&mut Cursor::new(&data), &[&TestTree]).is_err());
    assert!(bundle_format::verify(&mut Cursor::new(&data), &[&TestTree]).is_err());
    let mut desktop = Cursor::new(Vec::new());
    bundle_format::assemble(
        &mut desktop,
        &mut Cursor::new(elf()),
        &mut Cursor::new(image(elf(), true, None, None)),
        &bundle_core::Manifest::new("org.example.Desktop".into(), "bin/worker".into(), vec![]),
        &TestTree,
    )
    .unwrap();
    bundle_format::verify_memory_signature(&mut desktop, &[&TestTree]).unwrap();
    assert!(service::verify(&mut file(&desktop.into_inner())).is_err());
}

#[test]
fn sign_and_verify_exact_tree_and_reject_signature_tamper() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("key.pem");
    let public = dir.path().join("pub.pem");
    let signed = dir.path().join("service.bundle");
    assert!(
        Command::new("/usr/bin/openssl")
            .env_clear()
            .args(["genpkey", "-algorithm", "ED25519", "-out"])
            .arg(&key)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("/usr/bin/openssl")
            .env_clear()
            .args(["pkey", "-in"])
            .arg(&key)
            .args(["-pubout", "-out"])
            .arg(&public)
            .status()
            .unwrap()
            .success()
    );
    let artifact = fixture();
    service::sign(&mut file(&artifact), &key, &signed).unwrap();
    let verified = service::verify(&mut File::open(&signed).unwrap()).unwrap();
    assert_eq!(
        verified.require_signed().unwrap(),
        &bundle_format::publisher(&public).unwrap()
    );
    assert_eq!(verified.package().manifest(), &manifest());
    assert_eq!(
        verified.package().plan(),
        service::verify(&mut file(&artifact))
            .unwrap()
            .package()
            .plan()
    );
    assert_eq!(
        fs::metadata(&signed).unwrap().permissions().mode() & 0o7777,
        0o600
    );
    let mut copied = Vec::new();
    verified.copy_bundle(&mut copied).unwrap();
    assert_eq!(copied, fs::read(&signed).unwrap());
    assert!(service::sign(&mut file(&artifact), &key, &signed).is_err());
    assert_eq!(fs::read(&signed).unwrap(), copied);
    // Parent aliases and unsafe shared writable output directories must
    // fail before publishing, not redirect this author's signed package.
    let real = dir.path().join("real");
    let alias = dir.path().join("alias");
    fs::create_dir(&real).unwrap();
    std::os::unix::fs::symlink(&real, &alias).unwrap();
    assert!(service::sign(&mut file(&artifact), &key, &alias.join("redirected")).is_err());
    assert!(!real.join("redirected").exists());
    let shared = dir.path().join("shared");
    fs::create_dir(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(service::sign(&mut file(&artifact), &key, &shared.join("unprotected")).is_err());
    assert!(!shared.join("unprotected").exists());
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o700)).unwrap();
    let occupied = dir.path().join("occupied");
    std::os::unix::fs::symlink(&signed, &occupied).unwrap();
    assert!(service::sign(&mut file(&artifact), &key, &occupied).is_err());
    assert_eq!(fs::read(&signed).unwrap(), copied);
    assert!(service::sign(&mut file(&copied), &key, &dir.path().join("again")).is_err());
    let sig_start = copied.len() - 64 - 64;
    copied[sig_start] ^= 1;
    checksum(&mut copied);
    assert!(service::verify(&mut file(&copied)).is_err());
    // The unchanged desktop sign API still signs and verifies an ordinary
    // tree-v1 package with the same publisher and its original prefix.
    let mut desktop = Cursor::new(Vec::new());
    bundle_format::assemble(
        &mut desktop,
        &mut Cursor::new(elf()),
        &mut Cursor::new(image(elf(), true, None, None)),
        &bundle_core::Manifest::new("org.example.Desktop".into(), "bin/worker".into(), vec![]),
        &TestTree,
    )
    .unwrap();
    let app = dir.path().join("desktop.bundle");
    bundle_format::sign(&mut file(&desktop.into_inner()), &key, &app, &[&TestTree]).unwrap();
    let checked =
        bundle_format::verify_memory_signature(&mut File::open(&app).unwrap(), &[&TestTree])
            .unwrap();
    assert_eq!(
        checked.publisher,
        Some(bundle_format::publisher(&public).unwrap())
    );
    assert_eq!(
        fs::metadata(&app).unwrap().permissions().mode() & 0o7777,
        0o700
    );
    assert!(service::verify(&mut File::open(&app).unwrap()).is_err());
}
