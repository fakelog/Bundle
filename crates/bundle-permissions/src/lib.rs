//! Only per-content grants are persisted. The package never chooses a host path.
use bundle_core::{Permission, Result};
use std::{
    env, fs,
    io::ErrorKind,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

pub struct Policy {
    base: PathBuf,
    requested: Vec<Permission>,
    portal_id: String,
}

fn private_dir(dir: &Path) -> Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e.into()),
        _ => {}
    }
    let meta = dir.symlink_metadata()?;
    // SAFETY: geteuid has no arguments and no preconditions.
    if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
        return Err(format!("expected private directory: {}", dir.display()).into());
    }
    Ok(())
}

fn digest_key(digest: &[u8; 32]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

impl Policy {
    pub fn profile_dir(digest: &[u8; 32]) -> Result<PathBuf> {
        let root = env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| {
                env::var_os("HOME")
                    .map(PathBuf::from)
                    .filter(|p| p.is_absolute())
                    .map(|p| p.join(".local/state"))
            })
            .ok_or("missing home directory")?;
        fs::create_dir_all(&root)?;
        let parent = root.canonicalize()?.join("bundle");
        private_dir(&parent)?;
        let base = parent.join(digest_key(digest));
        private_dir(&base)?;
        Ok(base)
    }

    pub fn open(digest: &[u8; 32], requested: &[Permission]) -> Result<Self> {
        Ok(Self {
            base: Self::profile_dir(digest)?,
            requested: requested.to_vec(),
            portal_id: format!("os.medusa.Bundle.h{}", digest_key(digest)),
        })
    }

    pub fn directory(&self, name: Directory) -> Result<PathBuf> {
        let path = self.base.join(match name {
            Directory::Data => "data",
            Directory::Cache => "cache",
            Directory::Config => "config",
        });
        private_dir(&path)?;
        Ok(path)
    }

    pub fn allows(&self, p: Permission) -> Result<bool> {
        if !self.requested.contains(&p) {
            return Ok(false);
        }
        match self.base.join(p.name()).symlink_metadata() {
            Ok(m) => Ok(m.is_file() && m.len() == 0),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    fn portal(&self, operation: &str) -> Result<()> {
        let status = std::process::Command::new("/usr/bin/python3")
            .args([
                "-I",
                "-c",
                include_str!("documents.py"),
                operation,
                &self.portal_id,
            ])
            .status()?;
        if !status.success() {
            return Err(format!("document portal {operation} failed ({status})").into());
        }
        Ok(())
    }

    pub fn documents(&self) -> Result<Option<PathBuf>> {
        if !self.allows(Permission::Documents)? {
            return Ok(None);
        }
        self.portal("mount")?;
        let runtime = env::var_os("XDG_RUNTIME_DIR").ok_or("missing XDG_RUNTIME_DIR")?;
        Ok(Some(
            PathBuf::from(runtime)
                .join("doc/by-app")
                .join(&self.portal_id),
        ))
    }

    pub fn set(&self, p: Permission, grant: bool) -> Result<()> {
        if p != Permission::Documents {
            return self.set_marker(p, grant);
        }
        if !self.requested.contains(&p) {
            return Err("permission not requested".into());
        }
        let lock = fs::File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(self.base.join("documents.lock"))?;
        lock.try_lock()?;
        if grant {
            self.portal(if self.allows(p)? { "add" } else { "first" })?;
            self.set_marker(p, true)
        } else {
            self.set_marker(p, false)?;
            self.portal("revoke")
        }
    }

    fn set_marker(&self, p: Permission, grant: bool) -> Result<()> {
        let marker = self.base.join(p.name());
        if grant {
            if !self.requested.contains(&p) {
                return Err("permission not requested".into());
            }
            if !self.allows(p)? {
                fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(marker)?;
            }
        } else if let Err(e) = fs::remove_file(marker)
            && e.kind() != ErrorKind::NotFound
        {
            return Err(e.into());
        }
        Ok(())
    }
}

pub enum Directory {
    Data,
    Cache,
    Config,
}
