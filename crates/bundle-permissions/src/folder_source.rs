//! Host-side authority for one explicit directory selection. Never send a
//! host path to the application or reopen it as a sandbox mount source.
use crate::{
    Policy, account_home_path, bus,
    documents::writable::selected::{
        HostSourceWitness,
        copy_source::media::{LocalHomeProof, live_mountinfo},
    },
    managed_data_home,
    protected_paths::{
        Inode, Protection, absolute_dir_guarded, check_spelling_guarded, check_spelling_protected,
        components, inode, mount_guarded, pin_child_guarded, reopen_guarded, reopen_protected,
    },
    system_profile::{DirStamp, User},
};
use bundle_core::Result;
use std::{
    ffi::{OsStr, OsString},
    fmt,
    fs::{self, File},
    io::{self, Read},
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::{Path, PathBuf},
};

pub(crate) struct FolderSource {
    home: PathBuf,
    root: File,
    chain: Vec<(OsString, File)>, // strictly below root, excluding selected leaf
    leaf: OsString,
    selected: PathBuf,
    export: File, // O_PATH, *without* O_NOFOLLOW; see open()
    protected: [Protection; 2],
    leased: Option<Inode>,
    protected_inode: Option<Inode>,
    host: Option<HostSourceWitness>,
    state_root: Option<PathBuf>,
    ctx: bus::Context,
    local: Option<LocalHomeProof>,
    store_path: PathBuf,
}

impl fmt::Debug for FolderSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // File's Debug can expose /proc/self/fd's host spelling too.
        f.debug_struct("FolderSource").finish_non_exhaustive()
    }
}

fn euid() -> libc::uid_t {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

fn fd_name(file: &File) -> PathBuf {
    format!("/proc/self/fd/{}", file.as_raw_fd()).into()
}

fn accessible(file: &File) -> Result<()> {
    let m = file.metadata()?;
    let uid = euid();
    if uid == 0 || !m.is_dir() || m.uid() != uid || m.mode() & 0o022 != 0 || m.nlink() == 0 {
        return Err("select an owned, linked directory not writable by group or others".into());
    }
    // SAFETY: AT_EMPTY_PATH checks the exact live inode. Do not enumerate it.
    if unsafe {
        libc::syscall(
            libc::SYS_faccessat2,
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::R_OK | libc::X_OK,
            libc::AT_EACCESS | libc::AT_EMPTY_PATH,
        )
    } != 0
    {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

fn same(
    current: &File,
    pinned: &File,
    exact: &Path,
    leased: Option<Inode>,
    ctx: bus::Context,
    host: Option<&HostSourceWitness>,
) -> Result<()> {
    if let Some(protected) = leased {
        if let Some(host) = host {
            if ctx != bus::Context::profile_v2_host() || host.protected_inode() != protected {
                return Err("invalid host folder context".into());
            }
            check_spelling_protected(pinned, &host.proc()?, protected, exact)?;
        } else {
            if ctx.lease_inode() != Some(protected) {
                return Err("missing actual folder lease".into());
            }
            check_spelling_guarded(pinned, ctx, exact)?;
        }
    }
    if inode(current)? != inode(pinned)?
        || mount_guarded(current, leased)? != mount_guarded(pinned, leased)?
        || (leased.is_none() && fs::read_link(fd_name(pinned))?.as_os_str() != exact.as_os_str())
    {
        return Err("selected directory identity or spelling changed".into());
    }
    accessible(current)?;
    if leased.is_some() {
        let user = User::read()?;
        let a = DirStamp::read_profile_route(current)?.require(user.uid, false, None)?;
        if DirStamp::read_profile_route(pinned)? != a {
            return Err("selected native directory changed".into());
        }
    }
    Ok(())
}

// Linux mountinfo escapes space, tab, LF and backslash as octal. Compare
// pathname components, not byte prefixes. Never look inside the directory.
fn mountpoint(field: &[u8]) -> Result<PathBuf> {
    if !field.starts_with(b"/") {
        return Err("invalid mountpoint metadata".into());
    }
    let mut raw = Vec::with_capacity(field.len());
    let mut rest = field;
    while let Some((&c, next)) = rest.split_first() {
        rest = next;
        if c != b'\\' {
            raw.push(c);
        } else {
            let (escape, next) = rest
                .split_at_checked(3)
                .ok_or("invalid mountpoint escape")?;
            raw.push(match escape {
                b"040" => b' ',
                b"011" => b'\t',
                b"012" => b'\n',
                b"134" => b'\\',
                _ => return Err("invalid mountpoint escape".into()),
            });
            rest = next;
        }
    }
    Ok(Path::new(OsStr::from_bytes(&raw)).to_owned())
}

fn no_nested_mounts(selected: &Path, leased: Option<Inode>) -> Result<()> {
    // Fail closed on an oversized namespace or incomplete snapshot. This is
    // point-in-time metadata, not a promise about future nested mounts or links.
    const LIMIT: u64 = 4 * 1024 * 1024;
    let bytes = if let Some(lease) = leased {
        live_mountinfo(User::read()?, lease, LIMIT as usize)?
    } else {
        let mut bytes = Vec::new();
        File::open("/proc/self/mountinfo")?
            .take(LIMIT + 1)
            .read_to_end(&mut bytes)?;
        bytes
    };
    if bytes.len() as u64 > LIMIT || !bytes.ends_with(b"\n") {
        return Err("mount topology is unavailable or too large to verify".into());
    }
    for line in bytes[..bytes.len() - 1].split(|b| *b == b'\n') {
        let field = line
            .split(|b| *b == b' ')
            .nth(4)
            .ok_or("incomplete mountinfo")?;
        if mountpoint(field)?.starts_with(selected) {
            return Err("choose a folder without a mounted filesystem at or beneath it".into());
        }
    }
    Ok(())
}

impl FolderSource {
    pub(crate) fn open(
        path: &Path,
        leased: Option<Inode>,
        state_root: Option<PathBuf>,
        ctx: bus::Context,
        host: Option<HostSourceWitness>,
    ) -> Result<Self> {
        let uid = euid();
        if uid == 0 {
            return Err("folder selection is not available to root".into());
        }
        // Distinguish the exact host negative inode from a live runtime
        // lease. A host receipt can never select a leased path.
        if leased != ctx.lease_inode() {
            return Err("inconsistent folder source context".into());
        }
        let protected_inode = match (
            ctx.is_profile_v2(),
            leased,
            host.as_ref(),
            state_root.as_ref(),
        ) {
            (true, Some(lease), None, Some(_)) => Some(lease),
            (true, None, Some(host), Some(root)) if ctx == bus::Context::profile_v2_host() => {
                host.check(root, ctx)?;
                Some(host.protected_inode())
            }
            (false, None, None, None) => None,
            _ => {
                return Err("folder selection requires the captured native profile context".into());
            }
        };
        let excluded_state = match &state_root {
            Some(root) => root.clone(),
            None => Policy::state_home()?.join("bundle"),
        };
        let store_path = managed_data_home()?.join("bundle-store");
        let early = if protected_inode.is_some() {
            let protected = [
                Protection::resolve_guarded(&excluded_state, protected_inode)?,
                Protection::resolve_guarded(&store_path, protected_inode)?,
            ];
            if let Some(host) = &host {
                host.check_protected_root(&protected[0])?;
            }
            for proof in &protected {
                let (anchor, _, missing) = proof.literal_witness();
                let projected = missing.iter().fold(anchor.to_owned(), |p, n| p.join(n));
                if path.starts_with(&projected) || projected.starts_with(path) {
                    return Err("selected folder overlaps protected Bundle tree".into());
                }
            }
            Some(protected)
        } else {
            None
        };
        let local = if let Some(protected) = protected_inode {
            Some(LocalHomeProof::open(User::read()?, protected)?)
        } else {
            None
        };
        let home = if let Some(local) = &local {
            local.path().to_owned()
        } else {
            account_home_path(uid)?
        };
        let raw = path.as_os_str().as_bytes();
        if raw.len() > 4096 {
            return Err("folder path too long".into());
        }
        let rel = raw
            .strip_prefix(home.as_os_str().as_bytes())
            .and_then(|b| b.strip_prefix(b"/"))
            .ok_or("choose a visible subdirectory of your account home")?;
        let mut names = components(rel, true)?;
        for name in &names {
            crate::documents::writable::safe_basename(Path::new(name))?;
        }
        let leaf = names.pop().ok_or("cannot select the entire home")?;
        let root = absolute_dir_guarded(&home, protected_inode)?;
        accessible(&root)?;
        if protected_inode.is_some() {
            DirStamp::read_profile_route(&root)?.require(uid, false, None)?;
        }
        if let Some(local) = &local {
            local.check_home(&root)?;
        }
        let mut chain: Vec<(OsString, File)> = Vec::with_capacity(names.len());
        for name in names {
            let parent = chain.last().map_or(&root, |(_, f)| f);
            let pin = pin_child_guarded(parent, &name, protected_inode, true)?;
            accessible(&pin)?;
            if protected_inode.is_some() {
                DirStamp::read_profile_route(&pin)?.require(uid, false, None)?;
            }
            chain.push((name, pin));
        }
        let parent = chain.last().map_or(&root, |(_, f)| f);
        let leaf_pin = pin_child_guarded(parent, &leaf, protected_inode, true)?;
        accessible(&leaf_pin)?;
        if protected_inode.is_some() {
            DirStamp::read_profile_route(&leaf_pin)?.require(uid, false, None)?;
        }
        if let Some(protected) = &early {
            for proof in protected {
                proof.still_current()?;
                proof.excludes(&root, &chain, parent, &leaf, path, Some(&leaf_pin))?;
            }
        }
        // Documents.AddFull rejects descriptors carrying O_NOFOLLOW. Reopen
        // the *pin*, never the chooser pathname, then compare both identities.
        let export = if let Some(protected) = protected_inode {
            if let Some(host) = &host {
                reopen_protected(
                    &leaf_pin,
                    &host.proc()?,
                    protected,
                    Some(path),
                    libc::O_PATH | libc::O_DIRECTORY,
                    libc::S_IFDIR,
                )?
            } else {
                reopen_guarded(
                    &leaf_pin,
                    ctx,
                    Some(path),
                    libc::O_PATH | libc::O_DIRECTORY,
                    libc::S_IFDIR,
                )?
            }
        } else {
            File::options()
                .read(true)
                .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
                .open(fd_name(&leaf_pin))?
        };
        same(
            &export,
            &leaf_pin,
            path,
            protected_inode,
            ctx,
            host.as_ref(),
        )?;
        let protected = match early {
            Some(p) => p,
            None => [
                Protection::resolve_guarded(&excluded_state, protected_inode)?,
                Protection::resolve_guarded(&store_path, protected_inode)?,
            ],
        };
        if let Some(host) = &host {
            host.check_protected_root(&protected[0])?;
        }
        let source = Self {
            home,
            root,
            chain,
            leaf,
            export,
            selected: path.to_owned(),
            protected,
            leased,
            protected_inode,
            host,
            state_root,
            ctx,
            local,
            store_path,
        };
        source.recheck()?;
        Ok(source)
    }

    pub(crate) fn host_witness(&self) -> Option<HostSourceWitness> {
        self.host.clone()
    }
    pub(crate) fn protected_inode(&self) -> Option<Inode> {
        self.protected_inode
    }
    pub(crate) fn context(&self) -> bus::Context {
        self.ctx
    }
    pub(crate) fn leased(&self) -> Option<Inode> {
        self.leased
    }

    pub(crate) fn state_root(&self) -> Option<PathBuf> {
        self.state_root.clone()
    }

    pub(crate) fn file(&self) -> &File {
        &self.export
    }

    pub(crate) fn path(&self) -> &Path {
        &self.selected
    }

    pub(crate) fn recheck(&self) -> Result<()> {
        if let Some(host) = &self.host {
            host.check(
                self.state_root.as_ref().ok_or("missing host root")?,
                self.ctx,
            )?;
            host.check_protected_root(&self.protected[0])?;
        }
        if let Some(local) = &self.local {
            local.check()?;
            if local.path() != self.home
                || managed_data_home()?.join("bundle-store") != self.store_path
            {
                return Err("folder account or protected store changed".into());
            }
        }
        let now = absolute_dir_guarded(&self.home, self.protected_inode)?;
        if let Some(local) = &self.local {
            local.check_home(&now)?;
            local.check_home(&self.root)?;
        }
        same(
            &now,
            &self.root,
            &self.home,
            self.protected_inode,
            self.ctx,
            self.host.as_ref(),
        )?;
        let mut path = self.home.clone();
        let mut parent = &self.root;
        for (name, expected) in &self.chain {
            path.push(name);
            same(
                &pin_child_guarded(parent, name, self.protected_inode, true)?,
                expected,
                &path,
                self.protected_inode,
                self.ctx,
                self.host.as_ref(),
            )?;
            parent = expected;
        }
        for p in &self.protected {
            p.still_current()?;
            p.excludes(
                &self.root,
                &self.chain,
                parent,
                &self.leaf,
                &self.selected,
                Some(&self.export),
            )?;
        }
        no_nested_mounts(&self.selected, self.protected_inode)?;
        same(
            &pin_child_guarded(parent, &self.leaf, self.protected_inode, true)?,
            &self.export,
            &self.selected,
            self.protected_inode,
            self.ctx,
            self.host.as_ref(),
        )?;
        if let Some(host) = &self.host {
            host.check(
                self.state_root.as_ref().ok_or("missing host root")?,
                self.ctx,
            )?;
            host.check_protected_root(&self.protected[0])?;
        }
        Ok(())
    }
}
