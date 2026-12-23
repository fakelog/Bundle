//! App-specific executable adapters. Never derive an output path from receipt text.
//! Fixed POSIX script, no PATH lookup/eval, opaque app arguments forwarded by "$@".
use super::{Result, read_text, remove_owned};
use bundle_core::validate_id;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{ErrorKind, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

pub(super) struct AppEntry {
    pub(super) path: PathBuf,
    pub(super) text: String,
    root: PathBuf,
}
fn lit(x: &str) -> String {
    format!("'{}'", x.replace('\'', "'\"'\"'"))
}
fn base(root: &Path, cli: &Path) -> Result<PathBuf> {
    if !root.is_absolute() || !cli.is_absolute() {
        return Err("launcher requires absolute data and CLI paths".into());
    }
    super::quote(cli)?;
    Ok(root
        .join("bundle-desktop/launchers-v1")
        .join(format!("{:x}", Sha256::digest(cli.as_os_str().as_bytes()))))
}
fn entry(root: &Path, path: PathBuf, cli: &Path, argv: &[&str]) -> Result<AppEntry> {
    super::quote(&path)?;
    let mut text = format!(
        "#!/bin/sh\nexec {}",
        lit(cli.to_str().ok_or("CLI path must be UTF-8")?)
    );
    for arg in argv {
        text.push(' ');
        text.push_str(&lit(arg));
    }
    text.push_str(" \"$@\"\n");
    Ok(AppEntry {
        path,
        text,
        root: root.to_owned(),
    })
}
pub(super) fn managed(root: &Path, cli: &Path, id: &str) -> Result<AppEntry> {
    validate_id(id)?;
    entry(
        root,
        base(root, cli)?.join("managed").join(id),
        cli,
        &[
            "--internal-managed-v1",
            root.to_str().ok_or("XDG data path must be UTF-8")?,
            id,
        ],
    )
}
pub(super) fn pinned(
    root: &Path,
    cli: &Path,
    id: &str,
    key: &str,
    source: &Path,
) -> Result<AppEntry> {
    validate_id(id)?;
    if key.len() != 64
        || !key
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        || !source.is_absolute()
    {
        return Err("invalid pinned application identity".into());
    }
    super::quote(source)?;
    entry(
        root,
        base(root, cli)?.join("pinned").join(key).join(id),
        cli,
        &[
            "--internal-pinned-v1",
            key,
            source.to_str().ok_or("package path must be UTF-8")?,
        ],
    )
}
impl AppEntry {
    fn dirs(&self, create: bool) -> Result<()> {
        let parent = self.path.parent().ok_or("missing executable directory")?;
        let mut p = self.root.clone();
        // A normal XDG_DATA_HOME may not exist during first registration.
        if create && !p.try_exists()? {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&p)?;
        }
        let dirs = std::iter::once(None).chain(
            parent
                .strip_prefix(&p)?
                .components()
                .map(Some)
                .collect::<Vec<_>>(),
        );
        for c in dirs {
            if let Some(c) = c {
                p.push(c);
            }
            let meta = match fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(e) if e.kind() == ErrorKind::NotFound && !create => return Ok(()),
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    match fs::DirBuilder::new().mode(0o700).create(&p) {
                        Ok(()) => File::open(p.parent().ok_or("missing parent")?)?.sync_all()?,
                        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
                        Err(e) => return Err(e.into()),
                    }
                    fs::symlink_metadata(&p)?
                }
                Err(e) => return Err(e.into()),
            };
            if !meta.is_dir()
                || meta.uid() != unsafe { libc::geteuid() }
                || meta.mode() & 0o022 != 0
            {
                return Err(format!(
                    "unsafe application launcher directory {}; nothing replaced",
                    p.display()
                )
                .into());
            }
        }
        Ok(())
    }
    pub(super) fn present(&self) -> Result<bool> {
        self.dirs(false)?;
        let Some(data) = read_text(&self.path)? else {
            return Ok(false);
        };
        let m = self.path.symlink_metadata()?;
        if data != self.text.as_bytes()
            || !m.is_file()
            || m.uid() != unsafe { libc::geteuid() }
            || m.mode() & 0o7777 != 0o755
        {
            return Err(format!(
                "modified application executable left in place: {}",
                self.path.display()
            )
            .into());
        }
        Ok(true)
    }
    pub(super) fn check(&self) -> Result<()> {
        self.present().map(|_| ())
    }
    pub(super) fn ensure(&self) -> Result<()> {
        self.dirs(true)?;
        if self.present()? {
            return Ok(());
        }
        let dir = self.path.parent().ok_or("missing parent")?;
        let mut f = tempfile::NamedTempFile::new_in(dir)?;
        f.write_all(self.text.as_bytes())?;
        f.as_file()
            .set_permissions(fs::Permissions::from_mode(0o755))?;
        f.as_file().sync_all()?;
        f.persist_noclobber(&self.path)?;
        File::open(dir)?.sync_all()?;
        Ok(())
    }
    pub(super) fn remove(&self) -> Result<()> {
        self.check()?;
        remove_owned(&self.path, &self.text)
    }
}
