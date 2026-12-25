//! Ed25519 via OpenSSL 3. All untrusted key bytes must match the fixed
//! RFC 8410 SubjectPublicKeyInfo encoding before invoking the verifier.
use super::{Digest, HEADER, Package, Result, SIGNED, Sha256};
use bundle_fs::tree;
use std::{
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::{MetadataExt, PermissionsExt},
            process::CommandExt,
        },
    },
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

// All inputs to this transport are public verification data with fixed small
// bounds. Neither package bytes nor private signing keys are inherited by the
// child through these descriptors. Keep CLOEXEC in the parent at all times.
fn sealed_public_input(bytes: &[u8]) -> io::Result<File> {
    const SEALS: libc::c_int =
        libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    // SAFETY: a fixed NUL-terminated name and defined flags; success returns
    // a fresh anonymous memory-file descriptor owned by this caller.
    let fd = unsafe {
        libc::memfd_create(
            c"bundle-public-signature-input".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: ownership was just returned by memfd_create.
    let mut file = unsafe { File::from_raw_fd(fd) };
    if fd <= libc::STDERR_FILENO {
        // Command::output configures fd 0, 1 and 2 in the child. Move any
        // inputs allocated there above that range, with CLOEXEC atomically.
        // SAFETY: file owns fd; this command takes an integer minimum FD.
        let high = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, libc::STDERR_FILENO + 1) };
        if high < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful F_DUPFD_CLOEXEC returns a new owned FD; assigning
        // drops the original descriptor without affecting the duplicate.
        file = unsafe { File::from_raw_fd(high) };
    }
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.write_all(bytes)?;
    file.rewind()?;
    let fd = file.as_raw_fd();
    // SAFETY: file owns fd; F_ADD_SEALS takes this integer bitmask.
    if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, SEALS) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: these commands only inspect the live descriptor/inode.
    let applied = unsafe { libc::fcntl(fd, libc::F_GET_SEALS) };
    if applied < 0 {
        return Err(io::Error::last_os_error());
    }
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if applied & SEALS != SEALS || flags & libc::FD_CLOEXEC == 0 {
        return Err(io::Error::other(
            "verification memory input is not sealed/private",
        ));
    }
    // Verify exact content *after* sealing, not just before. Opening the
    // procfs descriptor link must also identify this very inode.
    let meta = file.metadata()?;
    let proc_meta = fs::metadata(format!("/proc/self/fd/{fd}"))?;
    if (meta.dev(), meta.ino()) != (proc_meta.dev(), proc_meta.ino())
        || meta.len() != bytes.len() as u64
    {
        return Err(io::Error::other(
            "verification memory input identity changed",
        ));
    }
    let mut actual = vec![0; bytes.len()];
    file.read_exact(&mut actual)?;
    if actual != bytes {
        return Err(io::Error::other(
            "verification memory input content changed",
        ));
    }
    file.rewind()?;
    Ok(file)
}

pub(super) fn verify_memory(
    hash: &Sha256,
    footer: &[u8],
    key: &[u8],
    signature: &[u8],
) -> Result<[u8; 32]> {
    let id = fingerprint(key)?;
    // verify_using supplies the fixed-format 64-byte Ed25519 signature.
    let key_file = sealed_public_input(key)?;
    let signature_file = sealed_public_input(signature)?;
    let message_file = sealed_public_input(&message(hash, footer))?;
    let fds = [
        key_file.as_raw_fd(),
        signature_file.as_raw_fd(),
        message_file.as_raw_fd(),
    ];
    let [key_path, signature_path, message_path] = fds.map(|fd| format!("/proc/self/fd/{fd}"));
    let mut command = openssl("pkeyutl");
    command
        .current_dir("/")
        .args(["-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey"])
        .arg(key_path)
        .arg("-sigfile")
        .arg(signature_path)
        .arg("-in")
        .arg(message_path);
    // SAFETY: after fork, before exec, only async-signal-safe fcntl calls
    // and raw OS-error capture run here. All descriptors remain owned by
    // the parent until Command::output returns. Clear CLOEXEC exclusively in
    // the verifier child, never exposing these FDs to unrelated parent execs.
    unsafe {
        command.pre_exec(move || {
            for fd in fds {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let output = command.output()?;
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
    let hash = super::prefix_hash(file, end)?;
    finish_signing(file, private, end, &key, footer, hash).map(|_| ())
}

/// Sign the exact verified unsigned tree, not a different stage observation.
/// Trigger on the fully verified format even if a mutable source evaded the
/// cheap footer preflight. The previous checksum binds the same actual
/// prefix bytes whose hash will be extended for the Ed25519 signature.
pub(super) fn sign_tree(
    file: &mut File,
    package: &Package,
    private: &Path,
    sampled_footer: Option<&[u8; 64]>,
) -> Result<([u8; 32], [u8; 32])> {
    if package.publisher.is_some() {
        return Err("package is already signed".into());
    }
    if package.filesystem != tree::NAME {
        return Err("expected verified unsigned tree-v1 package".into());
    }
    sign_checked_tree(
        file,
        package.digest,
        package.offset,
        package.size,
        private,
        sampled_footer,
    )
}

// Both the desktop tree signer and the separate service tree signer
// supply a previously verified exact unsigned checksum and geometry.
// The common append/signature-domain operation is byte-for-byte unchanged.
pub(super) fn sign_checked_tree(
    file: &mut File,
    expected_digest: [u8; 32],
    expected_offset: u64,
    expected_size: u64,
    private: &Path,
    sampled_footer: Option<&[u8; 64]>,
) -> Result<([u8; 32], [u8; 32])> {
    let end = file.seek(SeekFrom::End(-64))?;
    let mut original = [0; 64];
    file.read_exact(&mut original)?;
    if &original[..12] != HEADER
        || u16::from_le_bytes(original[12..14].try_into()?) != tree::ID
        || original[14..16] != [0; 2]
        || original[28..32] != [0; 4]
        || &original[32..] != expected_digest.as_slice()
        || sampled_footer.is_some_and(|sample| sample != &original)
    {
        return Err("unsigned tree-v1 signing footer differs from verified package".into());
    }
    let len = u32::from_le_bytes(original[16..20].try_into()?);
    let size = u64::from_le_bytes(original[20..28].try_into()?);
    let (_, offset) = super::section_geometry(end, false, len, size)?;
    tree::check_layout(
        offset,
        size,
        end.checked_add(64)
            .ok_or("tree-v1 signing layout overflow")?,
    )?;
    if offset != expected_offset || size != expected_size {
        return Err("tree-v1 signing section layout differs from verified package".into());
    }

    // One actual re-read of the bounded unsigned prefix. Check its original
    // digest using the exact unsigned footer before changing its magic or
    // obtaining a signature. Reuse that hash, never hash a second prefix.
    let hash = super::prefix_hash(file, end)?;
    let actual_unsigned: [u8; 32] = hash.clone().chain_update(&original[..32]).finalize().into();
    if actual_unsigned != expected_digest {
        return Err("unsigned tree-v1 signing contents differ from verified package".into());
    }
    let key = public_key(private, false)?;
    let publisher = fingerprint(&key)?;
    let mut footer: [u8; 32] = original[..32].try_into()?;
    footer[..12].copy_from_slice(SIGNED);
    let digest = finish_signing(file, private, end, &key, footer, hash)?;
    Ok((digest, publisher))
}

// Shared existing signature-domain and append operation. Legacy signing
// retains its original key/seek/hash order; only the tree caller adds an
// exact unsigned checksum witness and requires the returned signed digest.
fn finish_signing(
    file: &mut File,
    private: &Path,
    end: u64,
    key: &[u8],
    footer: [u8; 32],
    mut hash: Sha256,
) -> Result<[u8; 32]> {
    hash.update(key);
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
    file.write_all(key)?;
    file.write_all(&output.stdout)?;
    file.write_all(&footer)?;
    hash.update(&output.stdout);
    hash.update(footer);
    let digest: [u8; 32] = hash.finalize().into();
    file.write_all(&digest)?;
    Ok(digest)
}
