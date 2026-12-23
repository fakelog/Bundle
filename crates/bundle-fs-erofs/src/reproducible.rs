//! A narrow profile for a stable, publisher-owned Linux staging tree.
//! No changes to the generic backend, source metadata, or container format.
use crate::{Erofs, pack_tool};
use bundle_core::Result;
use rustix::fs::{self, AtFlags, CWD, FileType, StatxAttributes, StatxFlags};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io,
    os::{fd::AsRawFd, unix::process::CommandExt},
    path::Path,
    process::Command,
};

fn required() -> StatxFlags {
    StatxFlags::MNT_ID | StatxFlags::TYPE | StatxFlags::MODE | StatxFlags::NLINK
}

fn check_mount(
    mask: u32,
    current: u64,
    root: Option<u64>,
) -> std::result::Result<(), &'static str> {
    if mask & required().bits() != required().bits() {
        return Err("incomplete metadata or mount ID");
    }
    // Device IDs alone do not distinguish bind mounts of the same filesystem.
    if root.is_some_and(|id| id != current) {
        return Err("nested mount unsupported");
    }
    Ok(())
}

fn classify(st: &fs::Statx, root_mount: Option<u64>, p: &Path) -> Result<FileType> {
    check_mount(st.stx_mask, st.stx_mnt_id, root_mount).map_err(|e| format!("{e}: {p:?}"))?;
    if !(st.stx_attributes - StatxAttributes::MOUNT_ROOT).is_empty() || st.stx_mode & 0o7000 != 0 {
        return Err(format!("special file attributes or mode unsupported: {p:?}").into());
    }
    let kind = FileType::from_raw_mode(st.stx_mode.into());
    if kind == FileType::Directory
        || (kind == FileType::RegularFile && st.stx_nlink == 1 && root_mount.is_some())
    {
        return Ok(kind);
    }
    Err(format!("expected ordinary directories and single-link regular files: {p:?}").into())
}

fn check_source(root: &Path) -> Result<()> {
    let mut pending = vec![root.to_owned()];
    let mut mount = None;
    while let Some(path) = pending.pop() {
        let p = &path;
        let st = fs::statx(
            CWD,
            p,
            AtFlags::SYMLINK_NOFOLLOW | AtFlags::NO_AUTOMOUNT,
            required(),
        )
        .map_err(|e| format!("cannot inspect authored path {p:?}: {e}"))?;
        let kind = classify(&st, mount, p)?;
        mount.get_or_insert(st.stx_mnt_id);
        if fs::llistxattr_query(p)
            .map_err(|e| format!("cannot list extended attributes on {p:?}: {e}"))?
            != 0
        {
            return Err(format!("extended attributes (including ACLs) unsupported: {p:?}").into());
        }
        if kind == FileType::Directory {
            for entry in std::fs::read_dir(p)? {
                pending.push(entry?.path());
            }
        }
    }
    Ok(())
}

impl Erofs {
    /// Build the authored profile into a fresh file in a caller-private output directory.
    /// The caller supplies a trusted executable digest and an immutable, fully visible input.
    pub fn pack_reproducible(
        source: &Path,
        output: &Path,
        epoch: u32,
        expected_mkfs: &str,
    ) -> Result<()> {
        let mut file = File::open(pack_tool()?)?;
        let mut digest = Sha256::new();
        io::copy(&mut file, &mut digest)?;
        if !format!("{:x}", digest.finalize()).eq_ignore_ascii_case(expected_mkfs) {
            return Err("mkfs.erofs SHA-256 does not match expected tool; nothing packed".into());
        }
        // Use the exact open executable even if a PATH entry is replaced. No caller
        // environment (including SOURCE_DATE_EPOCH, locale, TZ or loader overrides).
        let fd_path = format!("/proc/self/fd/{}", file.as_raw_fd());
        let command = || {
            let mut cmd = Command::new(&fd_path);
            cmd.arg0("mkfs.erofs")
                .env_clear()
                .env("LC_ALL", "C")
                .env("TZ", "UTC");
            cmd
        };
        let version = command().arg("-V").output()?;
        if !version.status.success()
            || version.stdout.split(|&b| b == b'\n').next()
                != Some(&b"mkfs.erofs (erofs-utils) 1.8.6"[..])
        {
            return Err(
                "authored reproducible profile requires pinned native mkfs.erofs 1.8.6".into(),
            );
        }
        let help = command().arg("--help").output()?;
        let help_text = String::from_utf8_lossy(&help.stdout);
        if !help.status.success()
            || !["-b#", "-T#", "--all-time", "-UX", "--workers=#"]
                .iter()
                .all(|flag| {
                    help_text
                        .lines()
                        .any(|line| line.split_ascii_whitespace().next() == Some(flag))
                })
        {
            return Err("pinned mkfs.erofs lacks required authored profile flags".into());
        }
        check_source(source)?;
        // The CLI only calls this in its private disposable staging directory.
        File::create_new(output)?;
        let status = command()
            .args([
                "-b",
                "4096",
                "-T",
                &epoch.to_string(),
                "--all-time",
                "-U",
                "clear",
                "--workers=1",
            ])
            .arg(output)
            .arg(source)
            .status()?;
        if !status.success() {
            return Err(format!("reproducible mkfs.erofs failed ({status}); no fallback").into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_identity_and_unknown_metadata_fail_closed() {
        // Synthetic same-device mount identities; no privileged mount test.
        let mask = required().bits();
        assert!(check_mount(mask, 101, None).is_ok());
        assert!(check_mount(mask, 101, Some(101)).is_ok());
        assert_eq!(
            check_mount(mask, 101, Some(102)),
            Err("nested mount unsupported")
        );
        assert_eq!(
            check_mount(mask & !StatxFlags::MNT_ID.bits(), 101, None),
            Err("incomplete metadata or mount ID")
        );
    }
}
