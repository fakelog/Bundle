//! Ed25519 via OpenSSL 3. All untrusted key bytes must match the fixed
//! RFC 8410 SubjectPublicKeyInfo encoding before invoking the verifier.
use super::{Digest, Package, Result, SIGNED, Sha256};
use std::{
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
    process::Command,
};

const PREFIX: &[u8; 12] = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";
pub(super) const SIZE: u64 = 44 + 64;
const DOMAIN: &[u8] = b"OS-MEDUSA-BUNDLE-SIGNATURE-V2\0";

fn openssl(tool: &str) -> Command {
    let mut command = Command::new("/usr/bin/openssl");
    command.env_clear().arg(tool);
    command
}

fn fingerprint(key: &[u8]) -> Result<[u8; 32]> {
    if key.len() != 44 || !key.starts_with(PREFIX) {
        return Err("expected an Ed25519 public key".into());
    }
    Ok(Sha256::digest(key).into())
}

fn public_key(path: &Path, public: bool) -> Result<Vec<u8>> {
    let mut cmd = openssl("pkey");
    if public {
        cmd.arg("-pubin");
    }
    let output = cmd
        .arg("-in")
        .arg(path.canonicalize()?)
        .args(["-pubout", "-outform", "DER"])
        .output()?;
    if !output.status.success() {
        return Err("cannot read publisher key".into());
    }
    fingerprint(&output.stdout)?;
    Ok(output.stdout)
}

pub fn publisher(path: &Path) -> Result<[u8; 32]> {
    fingerprint(&public_key(path, true)?)
}

fn message(hash: &Sha256, footer: &[u8]) -> Vec<u8> {
    let digest = hash.clone().chain_update(footer).finalize();
    [DOMAIN, digest.as_slice()].concat()
}

pub(super) fn verify(
    hash: &Sha256,
    footer: &[u8],
    key: &[u8],
    signature: &[u8],
) -> Result<[u8; 32]> {
    let id = fingerprint(key)?;
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    fs::write(tmp.path().join("key"), key)?;
    fs::write(tmp.path().join("signature"), signature)?;
    fs::write(tmp.path().join("message"), message(hash, footer))?;
    let output = openssl("pkeyutl")
        .current_dir(tmp.path())
        .args([
            "-verify",
            "-rawin",
            "-pubin",
            "-keyform",
            "DER",
            "-inkey",
            "key",
            "-sigfile",
            "signature",
            "-in",
            "message",
        ])
        .output()?;
    if !output.status.success() {
        return Err("invalid publisher signature".into());
    }
    Ok(id)
}

// The caller supplied a private copy of a verified v1 package.
pub(super) fn sign(file: &mut File, package: &Package, private: &Path) -> Result<()> {
    if package.publisher.is_some() {
        return Err("package is already signed".into());
    }
    let key = public_key(private, false)?;
    let mut footer = [0; 32];
    let end = file.seek(SeekFrom::End(-64))?;
    file.read_exact(&mut footer)?;
    footer[..12].copy_from_slice(SIGNED);
    let mut hash = super::prefix_hash(file, end)?;
    hash.update(&key);
    let mut input = tempfile::NamedTempFile::new()?;
    input.write_all(&message(&hash, &footer))?;
    let output = openssl("pkeyutl")
        .args(["-sign", "-rawin", "-inkey"])
        .arg(private.canonicalize()?)
        .arg("-in")
        .arg(input.path())
        .output()?;
    if !output.status.success() || output.stdout.len() != 64 {
        return Err("Ed25519 signing failed".into());
    }
    file.seek(SeekFrom::Start(end))?;
    file.write_all(&key)?;
    file.write_all(&output.stdout)?;
    file.write_all(&footer)?;
    hash.update(&output.stdout);
    hash.update(footer);
    file.write_all(&hash.finalize())?;
    Ok(())
}
