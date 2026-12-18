use bundle::{Manifest, assemble, verify};
use sha2::{Digest, Sha256};
use std::io::Cursor;

fn fixture() -> Vec<u8> {
    let mut elf = [0; 64];
    elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    elf[18] = 62;
    let mut image = [0; 1028];
    image[1024..].copy_from_slice(&0xe0f5e1e2u32.to_le_bytes());
    let mut out = Cursor::new(Vec::new());
    assemble(
        &mut out,
        &mut &elf[..],
        &mut &image[..],
        &Manifest {
            id: "org.demo".into(),
            entry: "bin/run".into(),
        },
    )
    .unwrap();
    out.into_inner()
}

#[test]
fn boundaries() {
    let data = fixture();
    let pkg = verify(&mut Cursor::new(&data)).unwrap();
    assert_eq!((pkg.offset, pkg.size), (64, 1028));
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
            Manifest {
                id: "org.demo".into(),
                entry: entry.into()
            }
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
