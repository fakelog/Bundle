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
        let key: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        let base = parent.join(key);
        private_dir(&base)?;
        Ok(base)
    }

    pub fn open(digest: &[u8; 32], requested: &[Permission]) -> Result<Self> {
        Ok(Self {
            base: Self::profile_dir(digest)?,
            requested: requested.to_vec(),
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

    pub fn set(&self, p: Permission, grant: bool) -> Result<()> {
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
