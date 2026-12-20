use bundle_core::Manifest;
use bundle_format::assemble;
use bundle_fs_erofs::Erofs;
fn verify(
    file: &mut (impl std::io::Read + std::io::Seek),
) -> bundle_core::Result<bundle_format::Package> {
    bundle_format::verify(file, &[&Erofs])
}
use sha2::{Digest, Sha256};
use std::io::Cursor;

fn fixture() -> Vec<u8> {
    let mut elf = [0; 64];
    elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    elf[18] = 62;
    let mut image = [0; 4096];
    image[1024..1028].copy_from_slice(&0xe0f5e1e2u32.to_le_bytes());
    image[1036] = 12;
    image[1060] = 1;
    let mut out = Cursor::new(Vec::new());
    assemble(
        &mut out,
        &mut &elf[..],
        &mut &image[..],
        &Manifest::new("org.demo".into(), "bin/run".into(), vec![]),
        &Erofs,
    )
    .unwrap();
    out.into_inner()
}

#[test]
fn boundaries() {
    let data = fixture();
    let pkg = verify(&mut Cursor::new(&data)).unwrap();
    assert_eq!((pkg.offset, pkg.size), (64, 4096));
    for i in 0..data.len() {
        assert!(verify(&mut Cursor::new(&data[..i])).is_err());
    }
    for i in [8, 10, 12, 14, 16, 20, 28] {
        let mut bad = data.clone();
        let start = bad.len() - 64 + i;
        bad[start..start + 8].fill(255);
        let n = bad.len() - 32;
        let sum = Sha256::digest(&bad[..n]);
        bad[n..].copy_from_slice(&sum);
        assert!(verify(&mut Cursor::new(bad)).is_err());
    }
}

#[test]
fn paths() {
    for entry in [
        "",
        "/bin/run",
        "../run",
        "bin/./run",
        "a//b",
        "run/",
        "a\0b",
        "a/../b",
    ] {
        assert!(
            Manifest::new("org.demo".into(), entry.into(), vec![])
                .validate()
                .is_err()
        );
    }
}

#[test]
fn mutations() {
    let mut data = fixture();
    let mut seed = 42u32;
    for _ in 0..4096 {
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        let pos = seed as usize % data.len();
        data[pos] ^= 1;
        assert!(verify(&mut Cursor::new(&data)).is_err());
        data[pos] ^= 1;
    }
}

#[test]
fn selects_backend_and_limits_its_reader() {
    struct TestFs;
    impl bundle_fs::FilesystemBackend for TestFs {
        fn id(&self) -> u16 {
            42
        }
        fn name(&self) -> &'static str {
            "test"
        }
        fn pack(&self, _: &std::path::Path, _: &std::path::Path) -> bundle_core::Result<()> {
            unreachable!()
        }
        fn check_image(
            &self,
            reader: &mut dyn std::io::Read,
            size: u64,
        ) -> bundle_core::Result<()> {
            let mut image = Vec::new();
            reader.read_to_end(&mut image)?;
            assert_eq!(image.len() as u64, size);
            assert_eq!(image, b"test image");
            Ok(())
        }
    }
    let mut out = Cursor::new(Vec::new());
    assemble(
        &mut out,
        &mut &fixture()[..64],
        &mut &b"test image"[..],
        &Manifest::new("org.test".into(), "AppRun".into(), vec![]),
        &TestFs,
    )
    .unwrap();
    assert!(verify(&mut out).is_err());
    let p = bundle_format::verify(&mut out, &[&Erofs, &TestFs]).unwrap();
    assert_eq!(p.filesystem, "test");
}

#[test]
fn rejects_oversized_manifest_before_writing() {
    let mut out = Cursor::new(Vec::new());
    let result = assemble(
        &mut out,
        &mut &fixture()[..64],
        &mut &fixture()[64..4160],
        &Manifest::new(
            "org.test".into(),
            "AppRun".into(),
            vec![bundle_core::Permission::Network; 7000],
        ),
        &Erofs,
    );
    assert!(result.is_err());
    assert!(out.into_inner().is_empty());
}

#[test]
fn legacy_shape_is_upgraded_without_accepting_version_downgrades() {
    for (json, valid) in [
        (r#"{"id":"org.demo","entry":"bin/run"}"#, true),
        (r#"["org.demo","bin/run",[]]"#, false),
        (r#"{"id":"org.demo","entry":"bin/run","version":1}"#, false),
        (r#"{"id":"org.demo","entry":"bin/run","argv":[]}"#, false),
        (r#"{"id":"org.demo","entrypoint":"bin/run"}"#, false),
    ] {
        let mut data = fixture();
        let mut footer = data.split_off(data.len() - 64);
        data.truncate(64 + 4096);
        data.extend_from_slice(json.as_bytes());
        footer[16..20].copy_from_slice(&(json.len() as u32).to_le_bytes());
        data.extend_from_slice(&footer[..32]);
        data.extend_from_slice(&Sha256::digest(&data));
        let package = verify(&mut Cursor::new(data));
        assert_eq!(package.is_ok(), valid, "{json}");
        if let Ok(p) = package {
            assert_eq!(p.manifest.version, 1);
            assert_eq!(p.manifest.entrypoint, "bin/run");
            assert!(p.manifest.permissions.is_empty());
        }
    }
}

#[test]
fn dri_permission_names() {
    use bundle_core::Permission;
    let dri = Permission::parse("--device=dri").unwrap();
    assert_eq!(dri.name(), "device=dri");
    assert_eq!(Permission::parse(dri.name()).unwrap(), dri);
    let json = br#"{"version":1,"id":"org.demo","entrypoint":"run","permissions":["device=dri"]}"#;
    let manifest = bundle_format::native_manifest(json).unwrap();
    assert_eq!(manifest.permissions, [dri]);
    assert_eq!(
        serde_json::to_value(manifest).unwrap()["permissions"][0],
        "device=dri"
    );
    for name in [
        "gpu",
        "device=all",
        "--device=all",
        "--device=/dev/sda",
        "--device=",
        "device=dri2",
    ] {
        assert!(Permission::parse(name).is_err());
        assert!(serde_json::from_value::<Permission>(name.into()).is_err());
    }
}
