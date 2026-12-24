//! Pinned lexical symlink resolution. Existing launch capture remains the
//! same v1 proof; strict state-home resolution is a separate private mode.
use crate::system_profile::{
    DirStamp, FileStamp, Identity, User, read_link, route_directory_at, route_symlink_at,
};
use bundle_core::Result;
use std::{
    collections::VecDeque,
    ffi::{CString, OsStr},
    fs::File,
    io,
    os::{fd::AsRawFd, unix::ffi::OsStrExt},
    path::{Component, Path, PathBuf},
};

const CHANGED: &str = "launch authority changed; reopen the application";

// Capture the current management spelling and canonical runtime spelling
// outside publisher. Bounded literal symlink expansion deliberately uses
// O_PATH and native held parents, not canonicalize or raw traversal under
// the global guard. Final checks are exact edges and pinned identities.
#[derive(Clone, PartialEq, Eq)]
pub(super) enum Part {
    Root,
    Up,
    Name(CString),
}
pub(super) fn components(path: &Path) -> Result<Vec<Part>> {
    if path.as_os_str().as_bytes().len() > 4096 {
        return Err("launch state route too long".into());
    }
    let mut names = Vec::new();
    for part in path.components() {
        match part {
            Component::RootDir => names.push(Part::Root),
            Component::ParentDir => names.push(Part::Up),
            Component::CurDir => {}
            Component::Normal(name) if name.as_bytes().len() <= 255 => {
                names.push(Part::Name(CString::new(name.as_bytes())?))
            }
            _ => return Err("unsupported launch state route".into()),
        }
    }
    if names.len() > 128 {
        return Err("launch state route too deep".into());
    }
    Ok(names)
}

enum Edge {
    Directory {
        parent: usize,
        name: CString,
        child: usize,
    },
    Symlink {
        parent: usize,
        name: CString,
        pin: File,
        stamp: FileStamp,
        target: Vec<u8>,
    },
}

pub(super) struct Route {
    spelling: Vec<Part>,
    dirs: Vec<(File, DirStamp)>,
    edges: Vec<Edge>,
    endpoint: usize,
    // Present only in the strict new state-route mode. Raw resolved path
    // bytes are not a new authority, just a stable logical name derived
    // from the pinned, rechecked route.
    resolved: Option<PathBuf>,
    configured: Option<PathBuf>,
    user: Option<User>,
}

impl Route {
    pub(super) fn capture(
        path: &Path,
        parent: &File,
        parent_mark: DirStamp,
        leased: Identity,
    ) -> Result<Self> {
        let route = Self::walk(path, Some(leased), None)?;
        route.validate(path, parent, parent_mark)?;
        Ok(route)
    }

    /// Inspect an existing actual state home, not a hypothetical path. The
    /// endpoint may itself be a symlink in this mode (never the bundle leaf).
    /// A leased caller passes the existing original profile inode identity.
    pub(super) fn open_existing(path: &Path, user: User, leased: Option<Identity>) -> Result<Self> {
        if User::read()? != user {
            return Err(CHANGED.into());
        }
        let route = Self::walk(path, leased, Some(user))?;
        route.validate_existing()?;
        Ok(route)
    }

    fn walk(path: &Path, leased: Option<Identity>, user: Option<User>) -> Result<Self> {
        let spelling = components(path)?;
        if !matches!(spelling.first(), Some(Part::Root))
            || (user.is_none()
                && !matches!(spelling.last(), Some(Part::Name(name)) if name.as_c_str() == c"bundle"))
        {
            return Err(CHANGED.into());
        }
        let mut todo = VecDeque::from(spelling.clone());
        let root = route_directory_at(libc::AT_FDCWD, c"/", leased)?;
        let root_mark = DirStamp::read_launch(&root)?;
        if let Some(user) = user {
            DirStamp::read_profile_route(&root)?.require_route_ancestor(user.uid)?;
        }
        let mut dirs = vec![(root, root_mark)];
        let mut stack = vec![0usize];
        // Only the strict new mode consumes this parallel stack. A popped
        // branch remains in dirs/edges for final authority checks.
        let mut names = Vec::<CString>::new();
        let mut edges = Vec::new();
        let mut steps = 0;
        let mut links = 0;
        while let Some(part) = todo.pop_front() {
            steps += 1;
            if steps > 256 || todo.len() > 256 {
                return Err("launch state route too complex".into());
            }
            let current = *stack.last().ok_or(CHANGED)?;
            match part {
                Part::Root => {
                    stack.truncate(1);
                    names.clear();
                }
                Part::Up => {
                    if stack.len() > 1 {
                        stack.pop();
                        names.pop();
                    }
                }
                Part::Name(name) => {
                    let (dir, mark) = &dirs[current];
                    if let Some(user) = user
                        && DirStamp::read_profile_route(dir)?.require_route_ancestor(user.uid)?
                            != *mark
                    {
                        return Err(CHANGED.into());
                    }
                    let named = DirStamp::at(dir, &name)?.ok_or(CHANGED)?;
                    if leased.is_some_and(|leased| named.id.same_inode(leased)) {
                        return Err(CHANGED.into());
                    }
                    match named.id.kind {
                        libc::S_IFDIR => {
                            let pin = route_directory_at(dir.as_raw_fd(), &name, leased)?;
                            if let Some(user) = user {
                                DirStamp::read_profile_route(&pin)?
                                    .require_route_ancestor(user.uid)?;
                            }
                            if DirStamp::read_launch(&pin)? != named
                                || DirStamp::at(dir, &name)? != Some(named)
                            {
                                return Err(CHANGED.into());
                            }
                            let child = dirs.len();
                            if user.is_some() {
                                names.push(name.clone());
                            }
                            dirs.push((pin, named));
                            edges.push(Edge::Directory {
                                parent: current,
                                name,
                                child,
                            });
                            stack.push(child);
                        }
                        libc::S_IFLNK => {
                            // Policy::root creates/checks the literal private
                            // bundle child with nofollow metadata. HOME/XDG
                            // ancestors may be symlinks, that final child may not.
                            if user.is_none() && todo.is_empty() {
                                return Err(
                                    "launch state bundle directory must not be a symlink".into()
                                );
                            }
                            links += 1;
                            if links > 40 {
                                return Err("too many symlinks in launch state route".into());
                            }
                            let before = FileStamp::at(dir, &name)?.ok_or(CHANGED)?;
                            if before.id != named.id
                                || leased.is_some_and(|leased| before.id.same_inode(leased))
                                || user
                                    .is_some_and(|user| before.uid != 0 && before.uid != user.uid)
                            {
                                return Err(CHANGED.into());
                            }
                            let pin = route_symlink_at(dir.as_raw_fd(), &name, leased)?;
                            if FileStamp::read(&pin)? != before
                                || FileStamp::at(dir, &name)? != Some(before)
                            {
                                return Err(CHANGED.into());
                            }
                            // Genuine native ordinary symlinks only. Proc
                            // magic links are not lexical path components.
                            let mut fs = std::mem::MaybeUninit::<libc::statfs>::uninit();
                            // SAFETY: live descriptor and writable statfs struct.
                            if unsafe { libc::fstatfs(pin.as_raw_fd(), fs.as_mut_ptr()) } != 0 {
                                return Err(io::Error::last_os_error().into());
                            }
                            // SAFETY: successful statfs initialized the result.
                            if unsafe { fs.assume_init() }.f_type as libc::c_long
                                == libc::PROC_SUPER_MAGIC as libc::c_long
                            {
                                return Err("proc magic links cannot name launch state".into());
                            }
                            let target = read_link(&pin)?;
                            let expanded = components(Path::new(OsStr::from_bytes(&target)))?;
                            for child in expanded.into_iter().rev() {
                                todo.push_front(child);
                            }
                            if FileStamp::read(&pin)? != before
                                || FileStamp::at(dir, &name)? != Some(before)
                            {
                                return Err(CHANGED.into());
                            }
                            edges.push(Edge::Symlink {
                                parent: current,
                                name,
                                pin,
                                stamp: before,
                                target,
                            });
                        }
                        _ => return Err("unsupported launch state route component".into()),
                    }
                }
            }
        }
        let endpoint = *stack.last().ok_or(CHANGED)?;
        let resolved = if let Some(user) = user {
            if names.len() + 1 != stack.len() {
                return Err(CHANGED.into());
            }
            dirs[endpoint].1.require(user.uid, false, None)?;
            let mut real = PathBuf::from("/");
            for name in names {
                real.push(OsStr::from_bytes(name.as_bytes()));
            }
            // Also reserve room for the literal bundle child in the
            // resulting logical name. Never hash a guessed/unbounded path.
            components(&real.join("bundle"))?;
            Some(real)
        } else {
            None
        };
        Ok(Self {
            spelling,
            dirs,
            edges,
            endpoint,
            resolved,
            configured: user.map(|_| path.to_owned()),
            user,
        })
    }

    pub(super) fn validate(&self, path: &Path, parent: &File, parent_mark: DirStamp) -> Result<()> {
        if components(path)? != self.spelling
            || DirStamp::read_launch(parent)? != parent_mark
            || self.dirs[self.endpoint].1 != parent_mark
        {
            return Err(CHANGED.into());
        }
        self.validate_edges()
    }

    pub(super) fn resolved_state(&self) -> Result<&Path> {
        self.resolved.as_deref().ok_or_else(|| CHANGED.into())
    }

    pub(super) fn configured_state(&self) -> Result<&Path> {
        self.configured.as_deref().ok_or_else(|| CHANGED.into())
    }

    // When this route was captured before the snapshot lease, prove that
    // none of its retained pins (including discarded lexical branches)
    // denotes the eventual leased inode. Called before publishing a lease,
    // so an error can safely close the entire route.
    pub(super) fn require_disjoint(&self, leased: Identity) -> Result<()> {
        for (dir, _) in &self.dirs {
            if Identity::read(dir)?.same_inode(leased) {
                return Err(CHANGED.into());
            }
        }
        for edge in &self.edges {
            if let Edge::Symlink { pin, .. } = edge
                && Identity::read(pin)?.same_inode(leased)
            {
                return Err(CHANGED.into());
            }
        }
        Ok(())
    }

    pub(super) fn endpoint(&self) -> (&File, DirStamp) {
        let (file, stamp) = &self.dirs[self.endpoint];
        (file, *stamp)
    }

    /// No fresh directory opens, canonicalize, environment reads, or proc
    /// walk. Recheck every pinned directory and literal edge, even on a
    /// branch popped by '..' or an absolute symlink.
    pub(super) fn validate_existing(&self) -> Result<()> {
        let user = self.user.ok_or(CHANGED)?;
        if User::read()? != user {
            return Err(CHANGED.into());
        }
        self.endpoint().1.require(user.uid, false, None)?;
        self.validate_edges()
    }

    fn validate_edges(&self) -> Result<()> {
        let (root, mark) = &self.dirs[0];
        if DirStamp::at(root, c"/")? != Some(*mark) {
            return Err(CHANGED.into());
        }
        for (dir, stamp) in &self.dirs {
            if DirStamp::read_launch(dir)? != *stamp {
                return Err(CHANGED.into());
            }
            if let Some(user) = self.user
                && DirStamp::read_profile_route(dir)?.require_route_ancestor(user.uid)? != *stamp
            {
                return Err(CHANGED.into());
            }
        }
        for edge in &self.edges {
            match edge {
                Edge::Directory {
                    parent,
                    name,
                    child,
                } => {
                    if DirStamp::at(&self.dirs[*parent].0, name)? != Some(self.dirs[*child].1) {
                        return Err(CHANGED.into());
                    }
                }
                Edge::Symlink {
                    parent,
                    name,
                    pin,
                    stamp,
                    target,
                } => {
                    if FileStamp::at(&self.dirs[*parent].0, name)? != Some(*stamp)
                        || FileStamp::read(pin)? != *stamp
                        || read_link(pin)? != *target
                    {
                        return Err(CHANGED.into());
                    }
                }
            }
        }
        Ok(())
    }
}
