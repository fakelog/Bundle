//! Local systemd-v257 definition lookup evidence and exact permit-gated
//! persistent boot-link transitions. The enclosing transaction must supply
//! actual authenticated Manager observations, original exclusive Store and
//! exact record/fence authority. No arbitrary unit creation, replacement,
//! adoption, manager mutation or unrelated unit contents are admitted.
use super::{
    Witness,
    boot::{DisableBootLinkPermit, EnableBootLinkPermit},
    deactivation::DeactivateUnitPermit,
    definition_files::{HistoricalFile, PublishedFile},
    native::{self, Admin, CHANGED, HistoricalUnitDirectory, Identity, Stamp},
    policy::valid_sha,
};
use crate::service::manager_transport::{
    BootCutObserved, DeactivationCutObserved, Manager, UnitPaths,
};
use bundle_core::Result;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{CStr, CString},
    fs::File,
    io,
    mem::MaybeUninit,
    os::fd::AsRawFd,
};

const DOMAIN: &[u8] = b"Bundle.ServiceLocalUnitAbsence.v1\0";
const HISTORICAL_DOMAIN: &[u8] = b"Bundle.ServiceLocalHistoricalUnit.v1\0";
const ENABLED_DOMAIN: &[u8] = b"Bundle.ServiceLocalHistoricalEnabledUnit.v1\0";
const BOOT_ABSENT_DOMAIN: &[u8] = b"Bundle.ServiceHistoricalBootAbsent.v1\0";
const DEACTIVATION_UNIT_DOMAIN: &[u8] = b"Bundle.ServiceHistoricalUnitRemoval.v1\0";
const CONFLICT: &str =
    "service unit lookup is not provably absent; inspect administrator definitions";
const UNSUPPORTED: &str = "unsupported service manager UnitPath or local lookup topology";
const CAPACITY: &str = "service unit lookup metadata inventory exceeds bounds";
const TARGET_PARENT: &str = "/etc/systemd/system";
const BOOT_WANTS: &str = "multi-user.target.wants";
const VENDOR: &str = "/usr/lib/systemd/system";
const VENDOR_ALIAS: &str = "/lib/systemd/system";
// systemd v257 src/libsystemd/sd-path/path-lookup.c, standard system manager
// search order, INCLUDING absent directories and extension/attached paths.
const STANDARD: [&str; 12] = [
    "/etc/systemd/system.control",
    "/run/systemd/system.control",
    "/run/systemd/transient",
    "/run/systemd/generator.early",
    TARGET_PARENT,
    "/etc/systemd/system.attached",
    "/run/systemd/system",
    "/run/systemd/system.attached",
    "/run/systemd/generator",
    "/usr/local/lib/systemd/system",
    VENDOR,
    "/run/systemd/generator.late",
];
const MAX_ENTRIES: usize = 16_384;
const MAX_CHILDREN: usize = 4_096;
const MAX_PER_DIR: usize = 4_096;
const MAX_LINK_BYTES: usize = 4_095;
// At most 13 fixed paths each with <=4 components. Reserve also temporary
// O_PATH/readable pins, /dev mask proof and enumeration descriptors.
const FD_RESERVE: usize = 128;
const UNIT_TYPES: [&str; 11] = [
    "service",
    "socket",
    "target",
    "device",
    "mount",
    "automount",
    "swap",
    "timer",
    "path",
    "slice",
    "scope",
];
const DEP_SUFFIXES: [&str; 3] = [".wants", ".requires", ".upholds"];

fn qualified_paths(paths: &[String]) -> Result<bool> {
    if !matches!(paths.len(), 12 | 13) {
        return Err(UNSUPPORTED.into());
    }
    let plain = paths.iter().map(String::as_str).collect::<Vec<_>>();
    if plain == STANDARD {
        return Ok(false);
    }
    if plain.len() != STANDARD.len() + 1 {
        return Err(UNSUPPORTED.into());
    }
    // The only additional spelling is the systemd build's split-/usr
    // compatibility vendor path, immediately adjacent to the vendor path.
    for index in [10, 11] {
        let mut expected = STANDARD.to_vec();
        expected.insert(index, VENDOR_ALIAS);
        if plain == expected {
            return Ok(true);
        }
    }
    Err(UNSUPPORTED.into())
}

fn flags(file: &File) -> Result<u64> {
    let mut raw = MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: live descriptor and writable statvfs output.
    if unsafe { libc::fstatvfs(file.as_raw_fd(), raw.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(unsafe { raw.assume_init() }.f_flag as u64)
}

#[derive(Clone, Copy)]
struct Owner {
    uid: u32,
    gid: u32,
}
impl Owner {
    const ROOT: Self = Self { uid: 0, gid: 0 };
}
#[derive(Clone, Copy)]
struct DirMark {
    stamp: Stamp,
    flags: u64,
}
impl DirMark {
    fn capture(file: &File, owner: Owner) -> Result<Self> {
        native::native(file)?;
        let stamp = Stamp::fd(file)?.dir(owner.uid, Some(owner.gid), None, None)?;
        native::no_acl(file, true)?;
        let result = Self {
            stamp,
            flags: flags(file)?,
        };
        result.current(file, owner)?;
        Ok(result)
    }
    fn current(self, file: &File, owner: Owner) -> Result<()> {
        native::native(file)?;
        let current = Stamp::fd(file)?.dir(owner.uid, Some(owner.gid), None, None)?;
        if !self.stamp.dir_authority(current) || self.flags != flags(file)? {
            return Err(CHANGED.into());
        }
        native::no_acl(file, true)?;
        if !self.stamp.dir_authority(Stamp::fd(file)?) || self.flags != flags(file)? {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    fn witness(self, h: &mut Witness) {
        h.dir(self.stamp);
        h.u64(self.flags);
    }
}
struct DirPin {
    leaf: CString,
    file: File,
    mark: DirMark,
}
impl DirPin {
    fn open(parent: &File, leaf: CString, owner: Owner, same_mount: bool) -> Result<Self> {
        let (file, stamp) =
            native::child_dir(parent, &leaf, owner.uid, Some(owner.gid), None, same_mount)?;
        let mark = DirMark::capture(&file, owner)?;
        if !stamp.dir_authority(mark.stamp) {
            return Err(CHANGED.into());
        }
        let result = Self { leaf, file, mark };
        result.current(parent, owner)?;
        Ok(result)
    }
    fn current(&self, parent: &File, owner: Owner) -> Result<()> {
        self.mark.current(&self.file, owner)?;
        self.mark
            .stamp
            .check_dir_named(parent, &self.leaf, &self.file)
    }
}

/// The original held native route, ending either at an actual directory or
/// at the nearest actual protected parent of the first missing component.
/// None of the remaining missing suffix is traversed or created.
struct LookupRoute {
    path: &'static str,
    dirs: Vec<DirPin>,
    missing: Vec<CString>,
}
impl LookupRoute {
    fn open(root: &File, path: &'static str, owner: Owner) -> Result<Self> {
        let components = path.strip_prefix('/').ok_or(UNSUPPORTED)?.split('/');
        let mut result = Self {
            path,
            dirs: Vec::new(),
            missing: Vec::new(),
        };
        for component in components {
            let leaf = native::name(component)?;
            if !result.missing.is_empty() || Stamp::at(result.end(root), &leaf)?.is_none() {
                result.missing.push(leaf);
            } else {
                let next = DirPin::open(result.end(root), leaf, owner, false)?;
                result.dirs.push(next);
            }
        }
        result.current(root, owner)?;
        Ok(result)
    }
    fn end<'a>(&'a self, root: &'a File) -> &'a File {
        self.dirs.last().map_or(root, |p| &p.file)
    }
    fn present(&self) -> Option<&DirPin> {
        if self.missing.is_empty() {
            self.dirs.last()
        } else {
            None
        }
    }
    fn current(&self, root: &File, owner: Owner) -> Result<()> {
        let mut parent = root;
        for dir in &self.dirs {
            dir.current(parent, owner)?;
            parent = &dir.file;
        }
        if let Some(leaf) = self.missing.first() {
            native::ensure_absent(parent, leaf)?;
        }
        Ok(())
    }
    fn witness(&self, h: &mut Witness) {
        h.field(self.path.as_bytes());
        h.u64(self.dirs.len() as u64);
        for dir in &self.dirs {
            h.field(dir.leaf.as_bytes());
            dir.mark.witness(h);
        }
        h.u64(self.missing.len() as u64);
        for leaf in &self.missing {
            h.field(leaf.as_bytes());
        }
    }
}

fn read_link(file: &File) -> Result<String> {
    let mut bytes = [0u8; MAX_LINK_BYTES + 1];
    // SAFETY: O_PATH pin to a symlink, empty readlinkat path, bounded output.
    let n = unsafe {
        libc::readlinkat(
            file.as_raw_fd(),
            c"".as_ptr(),
            bytes.as_mut_ptr().cast(),
            bytes.len(),
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let n = usize::try_from(n)?;
    if n == 0 || n > MAX_LINK_BYTES {
        return Err(UNSUPPORTED.into());
    }
    let raw = &bytes[..n];
    if raw.iter().any(|b| !b.is_ascii_graphic()) {
        return Err(UNSUPPORTED.into());
    }
    Ok(std::str::from_utf8(raw)?.to_owned())
}
struct LinkPin {
    file: File,
    leaf: CString,
    stamp: Stamp,
    target: String,
}
impl LinkPin {
    fn open(parent: &File, leaf: CString, owner: Owner) -> Result<Self> {
        let (file, stamp) = native::pin(parent, &leaf, true)?;
        if stamp.id.kind != libc::S_IFLNK
            || stamp.uid != owner.uid
            || stamp.gid != owner.gid
            || stamp.links != 1
            || stamp.bytes > MAX_LINK_BYTES as u64
        {
            return Err(UNSUPPORTED.into());
        }
        let target = read_link(&file)?;
        let result = Self {
            file,
            leaf,
            stamp,
            target,
        };
        result.current(parent)?;
        Ok(result)
    }
    fn current(&self, parent: &File) -> Result<()> {
        self.stamp.check_named(parent, &self.leaf, &self.file)?;
        if read_link(&self.file)? != self.target {
            return Err(CHANGED.into());
        }
        self.stamp.check_named(parent, &self.leaf, &self.file)
    }
}

/// The only permitted own persistent boot edge in an enabled historical
/// lookup. The original unit parent, exact original historical unit file,
/// protected native wants directory and no-follow symlink are retained;
/// neither relative/normalized link text nor a replacement may qualify.
struct BootLinkPin {
    parent: Identity,
    unit_authority: [u8; 32],
    wants: DirPin,
    link: LinkPin,
}
impl BootLinkPin {
    fn capture(parent: &File, owner: Owner, unit: &str, owned: &HistoricalFile) -> Result<Self> {
        let parent_id = Stamp::fd(parent)?.id;
        let leaf = native::name(unit)?;
        owned.current_unit_at(parent, &leaf)?;
        let wants = DirPin::open(parent, native::name(BOOT_WANTS)?, owner, true)?;
        let link = LinkPin::open(&wants.file, leaf, owner)?;
        let expected = format!("{TARGET_PARENT}/{unit}");
        if link.target != expected || link.stamp.bytes != expected.len() as u64 {
            return Err(CONFLICT.into());
        }
        let pin = Self {
            parent: parent_id,
            unit_authority: owned.authority_sha256(),
            wants,
            link,
        };
        pin.current(parent, owner, unit, owned)?;
        Ok(pin)
    }
    fn edge(&self) -> BootEdge<'_> {
        BootEdge {
            parent: self.parent,
            unit_authority: self.unit_authority,
            wants: &self.wants,
            link: &self.link,
        }
    }
    fn current(
        &self,
        parent: &File,
        owner: Owner,
        unit: &str,
        owned: &HistoricalFile,
    ) -> Result<()> {
        self.edge().current(parent, owner, unit, owned)
    }
    fn witness(&self, h: &mut Witness) {
        h.field(BOOT_WANTS.as_bytes());
        h.u64(self.parent.mount);
        h.u64(u64::from(self.parent.dev.0));
        h.u64(u64::from(self.parent.dev.1));
        h.u64(self.parent.ino);
        h.u64(u64::from(self.parent.kind));
        h.field(&self.unit_authority);
        self.wants.mark.witness(h);
        h.field(self.link.leaf.as_bytes());
        h.file(self.link.stamp);
        h.field(self.link.target.as_bytes());
    }
}

/// Private borrowed view of the exact held link evidence, either the
/// original historical pin or a newly created typed successor. Neither
/// a raw path nor an unverified name can construct a scan exception.
#[derive(Clone, Copy)]
struct BootEdge<'a> {
    parent: Identity,
    unit_authority: [u8; 32],
    wants: &'a DirPin,
    link: &'a LinkPin,
}
impl BootEdge<'_> {
    fn current(
        &self,
        parent: &File,
        owner: Owner,
        unit: &str,
        owned: &HistoricalFile,
    ) -> Result<()> {
        let leaf = native::name(unit)?;
        if Stamp::fd(parent)?.id != self.parent
            || self.unit_authority != owned.authority_sha256()
            || self.wants.leaf.as_bytes() != BOOT_WANTS.as_bytes()
            || self.link.leaf != leaf
            || self.link.target != format!("{TARGET_PARENT}/{unit}")
            || self.wants.mark.stamp.id.mount != self.parent.mount
            || self.link.stamp.id.mount != self.wants.mark.stamp.id.mount
        {
            return Err(CHANGED.into());
        }
        owned.current_unit_at(parent, &leaf)?;
        self.wants.current(parent, owner)?;
        self.link.current(&self.wants.file)?;
        self.wants.current(parent, owner)?;
        owned.current_unit_at(parent, &leaf)
    }
}

/// The original pre-existing writable native persistent boot-link parent
/// and its exact own absent leaf. No mkdir, link creation or lookup through
/// a symlink. The related directory marks intentionally ignore unrelated
/// directory times, but never accept a replacement identity or flags.
struct BootAbsentSlot {
    parent: DirMark,
    wants: DirPin,
    leaf: CString,
    unit_authority: [u8; 32],
}
impl BootAbsentSlot {
    fn capture(parent: &File, owner: Owner, unit: &str, owned: &HistoricalFile) -> Result<Self> {
        let parent_mark = DirMark::capture(parent, owner)?;
        let leaf = native::name(unit)?;
        owned.current_unit_at(parent, &leaf)?;
        let wants = DirPin::open(parent, native::name(BOOT_WANTS)?, owner, true)?;
        let slot = Self {
            parent: parent_mark,
            wants,
            leaf,
            unit_authority: owned.authority_sha256(),
        };
        slot.current(parent, owner, owned)?;
        Ok(slot)
    }
    fn require_writable_same_mount(&self) -> Result<()> {
        if self.parent.flags & libc::ST_RDONLY as u64 != 0
            || self.wants.mark.flags & libc::ST_RDONLY as u64 != 0
            || self.parent.flags != self.wants.mark.flags
            || self.parent.stamp.id.mount != self.wants.mark.stamp.id.mount
        {
            return Err("service boot link requires writable same-mount native backing".into());
        }
        Ok(())
    }
    fn current(&self, parent: &File, owner: Owner, owned: &HistoricalFile) -> Result<()> {
        self.require_writable_same_mount()?;
        if self.unit_authority != owned.authority_sha256()
            || self.wants.leaf.as_bytes() != BOOT_WANTS.as_bytes()
        {
            return Err(CHANGED.into());
        }
        self.parent.current(parent, owner)?;
        owned.current_unit_at(parent, &self.leaf)?;
        self.wants.current(parent, owner)?;
        // Only actual nofollow statx ENOENT qualifies, not a dangling
        // symlink or a differently typed object at the exact own leaf.
        native::ensure_absent(&self.wants.file, &self.leaf)?;
        self.wants.current(parent, owner)?;
        owned.current_unit_at(parent, &self.leaf)?;
        self.parent.current(parent, owner)?;
        native::ensure_absent(&self.wants.file, &self.leaf)
    }
    fn check_disabled_search(&self, search: &LocalSearch, paths: &[String]) -> Result<()> {
        if search.boot_link.is_some()
            || search.historical_unit != Some(self.unit_authority)
            || search.unit.as_bytes() != self.leaf.as_bytes()
            || search.unit_parent != self.parent.stamp.id
            || search.ordered_paths.as_slice() != paths
            || search.witness() != search.sha256
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }
    fn witness(&self, search: &LocalSearch) -> [u8; 32] {
        let mut h = Witness::with_domain(BOOT_ABSENT_DOMAIN);
        h.field(&search.sha256);
        h.field(TARGET_PARENT.as_bytes());
        h.field(BOOT_WANTS.as_bytes());
        h.field(self.leaf.as_bytes());
        let mut target = TARGET_PARENT.as_bytes().to_vec();
        target.push(b'/');
        target.extend_from_slice(self.leaf.as_bytes());
        h.field(&target);
        self.parent.witness(&mut h);
        self.wants.mark.witness(&mut h);
        h.field(&self.unit_authority);
        h.field(b"exact-own-boot-link-absent");
        h.finish_bytes()
    }
}

/// A mask is not trusted merely because its link text names /dev/null.
/// Qualify actual protected /dev and actual kernel null char 1:3, never
/// open device contents. This narrow host requirement is only applied if
/// a recognized unrelated mask actually occurs in the inventory.
struct MaskPin {
    dev: DirPin,
    file: File,
    stamp: Stamp,
}
fn null_device(file: &File, owner: Owner) -> Result<()> {
    let stamp = Stamp::fd(file)?;
    let mut raw = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: original live O_PATH device pin; metadata only.
    if unsafe { libc::fstat(file.as_raw_fd(), raw.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let r = unsafe { raw.assume_init() };
    if stamp.id.kind != libc::S_IFCHR
        || stamp.uid != owner.uid
        || stamp.gid != owner.gid
        || stamp.links != 1
        || libc::major(r.st_rdev) != 1
        || libc::minor(r.st_rdev) != 3
    {
        return Err(UNSUPPORTED.into());
    }
    Ok(())
}
fn tmpfs(file: &File) -> Result<()> {
    let mut raw = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: live held directory descriptor, writable output.
    if unsafe { libc::fstatfs(file.as_raw_fd(), raw.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    if unsafe { raw.assume_init() }.f_type as u64 != libc::TMPFS_MAGIC as u64 {
        return Err(UNSUPPORTED.into());
    }
    Ok(())
}
impl MaskPin {
    fn open(root: &File, owner: Owner) -> Result<Self> {
        let dev = DirPin::open(root, native::name("dev")?, owner, false)?;
        tmpfs(&dev.file)?;
        let (file, stamp) = native::pin(&dev.file, c"null", true)?;
        null_device(&file, owner)?;
        let result = Self { dev, file, stamp };
        result.current(root, owner)?;
        Ok(result)
    }
    fn current(&self, root: &File, owner: Owner) -> Result<()> {
        self.dev.current(root, owner)?;
        tmpfs(&self.dev.file)?;
        self.stamp
            .check_named(&self.dev.file, c"null", &self.file)?;
        null_device(&self.file, owner)?;
        self.stamp.check_named(&self.dev.file, c"null", &self.file)
    }
}

fn unit_name(name: &str) -> bool {
    // Conservative superset of unit name grammar; not a parser/admission
    // for arbitrary units. Every v257 recognized type is included.
    name.rsplit_once('.')
        .is_some_and(|(base, kind)| !base.is_empty() && UNIT_TYPES.contains(&kind))
}
fn dependency_dir(name: &str) -> bool {
    DEP_SUFFIXES.iter().any(|suffix| name.ends_with(suffix))
}

/// Lexically resolve only a relative *leading* .. run from the actual
/// qualified physical directory. Internal a/../b is ambiguous if a is a
/// symlink: reject instead of trusting a lexical reduction. Absolute and
/// relative targets need not be opened; every qualified path is scanned.
fn normalized_target(parent: &str, target: &str) -> Result<String> {
    if target.is_empty()
        || target.ends_with('/')
        || target.len() > MAX_LINK_BYTES
        || target.bytes().any(|b| !b.is_ascii_graphic())
    {
        return Err(UNSUPPORTED.into());
    }
    let absolute = target.starts_with('/');
    let mut parts = if absolute {
        Vec::new()
    } else {
        parent
            .trim_start_matches('/')
            .split('/')
            .collect::<Vec<_>>()
    };
    let mut ordinary = absolute;
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." if !ordinary => {
                parts.pop().ok_or(UNSUPPORTED)?;
            }
            ".." => return Err(UNSUPPORTED.into()),
            _ => {
                native::name(part)?;
                if parts.len() >= 128 {
                    return Err(UNSUPPORTED.into());
                }
                ordinary = true;
                parts.push(part);
            }
        }
    }
    let result = format!("/{}", parts.join("/"));
    if result.len() > MAX_LINK_BYTES {
        return Err(UNSUPPORTED.into());
    }
    Ok(result)
}

struct ScanBudget {
    entries: usize,
    children: usize,
}
impl ScanBudget {
    fn entries(&mut self, n: usize) -> Result<()> {
        self.entries = self
            .entries
            .checked_add(n)
            .filter(|n| *n <= MAX_ENTRIES)
            .ok_or(CAPACITY)?;
        Ok(())
    }
    fn child(&mut self) -> Result<()> {
        self.children = self
            .children
            .checked_add(1)
            .filter(|n| *n <= MAX_CHILDREN)
            .ok_or(CAPACITY)?;
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum OwnedSlot<'a> {
    Published(&'a PublishedFile),
    Historical(&'a HistoricalFile),
}
impl OwnedSlot<'_> {
    fn current_unit_at(self, parent: &File, leaf: &CStr) -> Result<()> {
        match self {
            Self::Published(unit) => unit.current_unit_at(parent, leaf),
            Self::Historical(unit) => unit.current_unit_at(parent, leaf),
        }
    }
}
struct LocalSearch {
    root: DirMark,
    owner: Owner,
    ordered_paths: Vec<String>,
    // Each canonical path walked once; only the known /lib symlink shares
    // the actual VENDOR route and is separately pinned. No arbitrary alias.
    routes: Vec<LookupRoute>,
    alias: Option<LinkPin>,
    unit: String,
    applicable: Vec<CString>,
    unit_parent: Identity,
    historical_unit: Option<[u8; 32]>,
    boot_link: Option<BootLinkPin>,
    sha256: [u8; 32],
}
impl LocalSearch {
    fn prepare(
        root: &File,
        owner: Owner,
        paths: &[String],
        token: &str,
        unit_parent: Identity,
    ) -> Result<Self> {
        Self::prepare_origin(root, owner, paths, token, unit_parent, None)
    }
    fn prepare_origin(
        root: &File,
        owner: Owner,
        paths: &[String],
        token: &str,
        unit_parent: Identity,
        historical: Option<&HistoricalFile>,
    ) -> Result<Self> {
        Self::prepare_origin_with_boot(root, owner, paths, token, unit_parent, historical, None)
    }
    fn prepare_origin_with_boot(
        root: &File,
        owner: Owner,
        paths: &[String],
        token: &str,
        unit_parent: Identity,
        historical: Option<&HistoricalFile>,
        boot_link: Option<BootLinkPin>,
    ) -> Result<Self> {
        if let Some(boot) = &boot_link {
            let owned = historical.ok_or(CHANGED)?;
            if boot.parent != unit_parent || boot.unit_authority != owned.authority_sha256() {
                return Err(CHANGED.into());
            }
        }
        let has_alias = qualified_paths(paths)?;
        if !valid_sha(token) {
            return Err("invalid service definition identity token".into());
        }
        let unit = format!("bundle-service-{token}.service");
        let mut applicable = vec![native::name(&unit)?];
        for base in [
            unit.as_str(),
            "bundle-service-.service",
            "bundle-.service",
            "service",
        ] {
            for suffix in [".d", ".wants", ".requires", ".upholds"] {
                applicable.push(native::name(&format!("{base}{suffix}"))?);
            }
        }
        let root_mark = DirMark::capture(root, owner)?;
        // Some merged-/usr distributions retain /lib in otherwise
        // standard unit symlink targets even when the authenticated
        // UnitPath itself contains only /usr/lib. Prove the *actual*
        // original protected alias without following it; the canonical
        // vendor route below authenticates every real target component.
        let alias = match Stamp::at(root, c"lib")? {
            Some(s) if s.id.kind == libc::S_IFLNK && s.uid == owner.uid && s.gid == owner.gid => {
                let pin = LinkPin::open(root, native::name("lib")?, owner)?;
                if matches!(pin.target.as_str(), "usr/lib" | "/usr/lib") {
                    Some(pin)
                } else {
                    None
                }
            }
            _ => None,
        };
        if has_alias && alias.is_none() {
            return Err(UNSUPPORTED.into());
        }
        let mut routes = Vec::new();
        let mut identities = BTreeSet::new();
        for path in STANDARD {
            let route = LookupRoute::open(root, path, owner)?;
            if let Some(dir) = route.present() {
                let id = dir.mark.stamp.id;
                // A different lexical lookup route must not resolve to the
                // same backing inode, with or without a nested bind mount.
                if !identities.insert((id.dev, id.ino)) {
                    return Err(UNSUPPORTED.into());
                }
                if path == TARGET_PARENT && id != unit_parent {
                    return Err(CHANGED.into());
                }
            } else if path == TARGET_PARENT || path == VENDOR {
                return Err(UNSUPPORTED.into());
            }
            routes.push(route);
        }
        let mut result = Self {
            root: root_mark,
            owner,
            ordered_paths: paths.to_vec(),
            routes,
            alias,
            unit,
            applicable,
            unit_parent,
            historical_unit: historical.map(HistoricalFile::authority_sha256),
            boot_link,
            sha256: [0; 32],
        };
        result.sha256 = result.witness();
        result.current_slot_kind(
            root,
            paths,
            unit_parent,
            historical.map(OwnedSlot::Historical),
        )?;
        Ok(result)
    }
    fn routes_current(&self, root: &File) -> Result<()> {
        self.root.current(root, self.owner)?;
        if let Some(alias) = &self.alias {
            alias.current(root)?;
        }
        for route in &self.routes {
            route.current(root, self.owner)?;
        }
        if self
            .routes
            .iter()
            .find(|r| r.path == TARGET_PARENT)
            .and_then(LookupRoute::present)
            .is_none_or(|p| p.mark.stamp.id != self.unit_parent)
        {
            return Err(CHANGED.into());
        }
        self.root.current(root, self.owner)
    }
    fn witness(&self) -> [u8; 32] {
        let mut h = Witness::with_domain(if self.boot_link.is_some() {
            ENABLED_DOMAIN
        } else if self.historical_unit.is_some() {
            HISTORICAL_DOMAIN
        } else {
            DOMAIN
        });
        self.root.witness(&mut h);
        h.field(self.unit.as_bytes());
        if let Some(alias) = &self.alias {
            h.field(b"protected-usrmerge-alias");
            h.file(alias.stamp);
            h.field(alias.target.as_bytes());
            h.field(VENDOR.as_bytes());
        } else {
            h.field(b"no-qualified-usrmerge-alias");
        }
        h.u64(self.ordered_paths.len() as u64);
        for path in &self.ordered_paths {
            h.field(path.as_bytes());
            let physical = if path == VENDOR_ALIAS {
                VENDOR
            } else {
                path.as_str()
            };
            self.routes
                .iter()
                .find(|r| r.path == physical)
                .expect("validated path")
                .witness(&mut h);
        }
        if let Some(owned) = self.historical_unit {
            h.field(b"applicable-local-leaves-absent-except-exact-historical-unit");
            h.field(&owned);
        } else {
            // Frozen C3 absence witness, byte-exact domain and fields.
            h.field(b"applicable-local-leaves-absent");
        }
        for leaf in &self.applicable {
            h.field(leaf.as_bytes());
        }
        if let Some(boot) = &self.boot_link {
            h.field(b"bounded-local-incoming-alias-and-reverse-dependency-absent-except-exact-boot-link");
            boot.witness(&mut h);
        } else {
            // Frozen disabled historical and C3 framing.
            h.field(b"bounded-local-incoming-alias-and-reverse-dependency-absent");
        }
        h.finish_bytes()
    }
    /// The original negative proof may transition only to the exact owned
    /// published unit in the actual original /etc/systemd/system directory.
    /// All other same-name locations and applicable leaves remain absent;
    /// there is no caller-controlled skip or present-name shortcut.
    fn slots_here(
        &self,
        route: &LookupRoute,
        dir: &File,
        owned: Option<OwnedSlot<'_>>,
    ) -> Result<()> {
        for leaf in &self.applicable {
            if let Some(unit) = owned
                .filter(|_| route.path == TARGET_PARENT && leaf.as_bytes() == self.unit.as_bytes())
            {
                if Stamp::fd(dir)?.id != self.unit_parent {
                    return Err(CHANGED.into());
                }
                unit.current_unit_at(dir, leaf)?;
            } else if Stamp::at(dir, leaf)?.is_some() {
                return Err(CONFLICT.into());
            }
        }
        Ok(())
    }
    fn check_link(
        &self,
        parent: &File,
        name: &CStr,
        stamp: Stamp,
        physical_path: &str,
        root: &File,
        mask: &mut Option<MaskPin>,
    ) -> Result<()> {
        let link = LinkPin::open(parent, name.to_owned(), self.owner)?;
        if link.stamp != stamp {
            return Err(CHANGED.into());
        }
        let target = normalized_target(physical_path, &link.target)?;
        self.check_target(&target, root, mask)?;
        // systemd v257 unit_file_resolve_symlink uses the lexical lookup
        // directory for relative paths. When both vendor spellings occur
        // in actual UnitPath, qualify *both* results even though they
        // share the same already-held physical directory. A leading ..
        // run must not escape the shorter /lib spelling.
        if physical_path == VENDOR
            && !link.target.starts_with('/')
            && self.ordered_paths.iter().any(|p| p == VENDOR_ALIAS)
        {
            let alias_target = normalized_target(VENDOR_ALIAS, &link.target)?;
            self.check_target(&alias_target, root, mask)?;
        }
        link.current(parent)
    }
    fn check_target(&self, target: &str, root: &File, mask: &mut Option<MaskPin>) -> Result<()> {
        let (target_parent, basename) = target.rsplit_once('/').ok_or(UNSUPPORTED)?;
        // Block direct target basename even if its path or link type is
        // otherwise unsupported. Every last edge of a qualified chain is
        // visited by this complete metadata walk.
        if basename == self.unit {
            return Err(CONFLICT.into());
        }
        if target == "/dev/null" {
            if mask.is_none() {
                *mask = Some(MaskPin::open(root, self.owner)?);
            }
        } else if !unit_name(basename)
            || (!self.ordered_paths.iter().any(|p| p == target_parent)
                && !(target_parent == VENDOR_ALIAS && self.alias.is_some()))
        {
            return Err(UNSUPPORTED.into());
        }
        Ok(())
    }
    fn regular_metadata(&self, stamp: Stamp, parent: &File) -> Result<()> {
        // No read/open of unrelated regular unit contents. The observed
        // name is not a symlink or a foreign nested mount; unprotected or
        // special unit-like objects are outside this supported topology.
        if stamp.id.kind != libc::S_IFREG
            || stamp.uid != self.owner.uid
            || stamp.gid != self.owner.gid
            || stamp.mode & 0o7022 != 0
            || stamp.id.mount != Stamp::fd(parent)?.id.mount
        {
            return Err(UNSUPPORTED.into());
        }
        Ok(())
    }
    fn scan_dependencies(
        &self,
        parent: &File,
        leaf: CString,
        stamp: Stamp,
        budget: &mut ScanBudget,
    ) -> Result<Stamp> {
        budget.child()?;
        // v257 load-dropin.c uses the literal dependency entry basename,
        // not the symlink target. No unresolved directory symlink or
        // submount is followed, and no unrelated nested name/target or
        // unit contents is enumerated. The exact leaf and held directory
        // epoch are all that this reverse-edge check needs.
        let dir = DirPin::open(parent, leaf, self.owner, true)?;
        if Stamp::fd(&dir.file)? != stamp {
            return Err(CHANGED.into());
        }
        let target = native::name(&self.unit)?;
        if Stamp::at(&dir.file, &target)?.is_some() {
            return Err(CONFLICT.into());
        }
        dir.current(parent, self.owner)?;
        stamp.check_named(parent, &dir.leaf, &dir.file)?;
        if Stamp::at(&dir.file, &target)?.is_some() {
            return Err(CONFLICT.into());
        }
        stamp.check_named(parent, &dir.leaf, &dir.file)?;
        Ok(stamp)
    }
    #[cfg(test)]
    fn current_boot(&self, owned: Option<OwnedSlot<'_>>) -> Result<()> {
        self.current_boot_edge(owned, self.boot_link.as_ref().map(BootLinkPin::edge))
    }
    fn current_boot_edge(
        &self,
        owned: Option<OwnedSlot<'_>>,
        edge: Option<BootEdge<'_>>,
    ) -> Result<()> {
        if let Some(boot) = edge {
            let Some(OwnedSlot::Historical(unit)) = owned else {
                return Err(CHANGED.into());
            };
            let parent = self
                .routes
                .iter()
                .find(|r| r.path == TARGET_PARENT)
                .and_then(LookupRoute::present)
                .ok_or(CHANGED)?;
            boot.current(&parent.file, self.owner, &self.unit, unit)?;
        }
        Ok(())
    }
    fn scan(&self, root: &File, owned: Option<OwnedSlot<'_>>) -> Result<()> {
        self.scan_with_boot(root, owned, self.boot_link.as_ref().map(BootLinkPin::edge))
    }
    // Private shared scanner. Normal history supplies its exact original
    // edge; only typed Created/Removed proof methods call this with a
    // transition edge, bracketing each scan with original native custody.
    fn scan_with_boot(
        &self,
        root: &File,
        owned: Option<OwnedSlot<'_>>,
        edge: Option<BootEdge<'_>>,
    ) -> Result<()> {
        self.routes_current(root)?;
        self.current_boot_edge(owned, edge)?;
        let mut budget = ScanBudget {
            entries: 0,
            children: 0,
        };
        let mut mask = None;
        let mut seen_boot = false;
        // Keep exact lookup directory epochs and every inspected reverse
        // directory epoch until the complete metadata scan finishes. The
        // stable approval hash does not contain unrelated unit inventories
        // or mtimes: a fresh scan is mandatory on each cutover recheck.
        let mut epochs = Vec::new();
        let mut descendants = BTreeMap::new();
        for (index, route) in self.routes.iter().enumerate() {
            let Some(dir) = route.present() else {
                continue;
            };
            let before = Stamp::fd(&dir.file)?;
            self.slots_here(route, &dir.file, owned)?;
            let entries = native::names(&dir.file, MAX_PER_DIR)?;
            budget.entries(entries.len())?;
            for entry in entries {
                let dep = dependency_dir(&entry);
                if !dep && !unit_name(&entry) && !entry.ends_with(".d") {
                    continue;
                }
                let leaf = native::name(&entry)?;
                let stamp = Stamp::at(&dir.file, &leaf)?.ok_or(CHANGED)?;
                if dep {
                    let epoch = if let Some(boot) =
                        edge.filter(|_| route.path == TARGET_PARENT && entry == BOOT_WANTS)
                    {
                        // Only this exact typed historical boot pin admits
                        // one literal dependency leaf. Never follow a link,
                        // excuse another directory or skip a missing edge.
                        let Some(OwnedSlot::Historical(unit)) = owned else {
                            return Err(CHANGED.into());
                        };
                        if seen_boot || Stamp::fd(&dir.file)?.id != self.unit_parent {
                            return Err(CHANGED.into());
                        }
                        budget.child()?;
                        stamp.check_named(&dir.file, &leaf, &boot.wants.file)?;
                        boot.current(&dir.file, self.owner, &self.unit, unit)?;
                        stamp.check_named(&dir.file, &leaf, &boot.wants.file)?;
                        seen_boot = true;
                        stamp
                    } else {
                        self.scan_dependencies(&dir.file, leaf.clone(), stamp, &mut budget)?
                    };
                    descendants.insert((index, leaf), epoch);
                } else if entry.ends_with(".d") {
                    // Unrelated drop-ins are NOT read. Reject unsupported
                    // non-directory aliases instead of assuming a topology.
                    budget.child()?;
                    let child = DirPin::open(&dir.file, leaf.clone(), self.owner, true)?;
                    stamp.check_named(&dir.file, &leaf, &child.file)?;
                    descendants.insert((index, leaf), stamp);
                } else if stamp.id.kind == libc::S_IFLNK {
                    self.check_link(&dir.file, &leaf, stamp, route.path, root, &mut mask)?;
                } else {
                    self.regular_metadata(stamp, &dir.file)?;
                }
            }
            self.slots_here(route, &dir.file, owned)?;
            if Stamp::fd(&dir.file)? != before {
                return Err(CHANGED.into());
            }
            epochs.push((index, before));
        }
        self.routes_current(root)?;
        for ((index, leaf), epoch) in descendants {
            let dir = self.routes[index].present().ok_or(CHANGED)?;
            if Stamp::at(&dir.file, &leaf)? != Some(epoch) {
                return Err(CHANGED.into());
            }
        }
        for (index, epoch) in epochs {
            let dir = self.routes[index].present().ok_or(CHANGED)?;
            if Stamp::fd(&dir.file)? != epoch {
                return Err(CHANGED.into());
            }
            self.slots_here(&self.routes[index], &dir.file, owned)?;
        }
        if edge.is_some() && !seen_boot {
            return Err(CHANGED.into());
        }
        self.current_boot_edge(owned, edge)?;
        if let Some(mask) = mask {
            mask.current(root, self.owner)?;
        }
        self.routes_current(root)
    }
    fn current(&self, root: &File, paths: &[String], unit_parent: Identity) -> Result<()> {
        self.current_slot(root, paths, unit_parent, None)
    }
    fn current_slot(
        &self,
        root: &File,
        paths: &[String],
        unit_parent: Identity,
        owned: Option<&PublishedFile>,
    ) -> Result<()> {
        self.current_slot_kind(root, paths, unit_parent, owned.map(OwnedSlot::Published))
    }
    fn current_slot_kind(
        &self,
        root: &File,
        paths: &[String],
        unit_parent: Identity,
        owned: Option<OwnedSlot<'_>>,
    ) -> Result<()> {
        // The historical lane was captured with an actual existing unit;
        // it cannot adopt a published successor of a negative proof, or
        // become absent. C3 negative and owned-successor witnesses remain
        // separate and byte-identical to e169.
        match (self.historical_unit, owned) {
            (Some(h), Some(OwnedSlot::Historical(unit))) if unit.authority_sha256() == h => {}
            (None, None | Some(OwnedSlot::Published(_))) => {}
            _ => return Err(CHANGED.into()),
        }
        if paths != self.ordered_paths
            || unit_parent != self.unit_parent
            || self.witness() != self.sha256
        {
            return Err(CHANGED.into());
        }
        // Two complete bounded metadata passes (no manager or file write)
        // narrow the observation window; root admin remains trusted and
        // may later alter local definitions. No absolute future claim.
        self.scan(root, owned)?;
        self.scan(root, owned)
    }
}

/// Local component only. Kept dormant until the composite layer admits only
/// opaque authenticated Manager UnitPaths and UnitKey (not caller strings).
/// All actual root/route descriptors remain held through revalidation, and
/// LocalDefinitionTargets' original unit parent identity must agree.
/// `current` requires freshly authenticated path order/identity at cutover.
pub(super) struct NegativeUnitEvidence<'a> {
    admin: &'a Admin,
    local: LocalSearch,
}
impl<'a> NegativeUnitEvidence<'a> {
    pub(super) fn capture(
        admin: &'a Admin,
        paths: &[String],
        token: &str,
        unit_parent: Identity,
    ) -> Result<Self> {
        admin.fd_headroom(FD_RESERVE)?;
        let local =
            LocalSearch::prepare(admin.root_anchor()?, Owner::ROOT, paths, token, unit_parent)?;
        admin.check()?;
        Ok(Self { admin, local })
    }
    pub(super) fn sha256(&self) -> &[u8; 32] {
        &self.local.sha256
    }
    pub(super) fn current(
        &self,
        paths: &[String],
        token: &str,
        unit_parent: Identity,
    ) -> Result<()> {
        if !valid_sha(token) || self.local.unit != format!("bundle-service-{token}.service") {
            return Err(CHANGED.into());
        }
        self.local
            .current(self.admin.root_anchor()?, paths, unit_parent)?;
        self.admin.check()
    }
    /// Passive revision-plan short custody only: retain the exact
    /// original negative route identities and alias under the actual
    /// original Admin. This does not rescan any target/dependency leaf
    /// or replace a complete native negative observation.
    pub(super) fn current_routes(
        &self,
        paths: &[String],
        token: &str,
        unit_parent: Identity,
    ) -> Result<()> {
        if !valid_sha(token)
            || self.local.unit != format!("bundle-service-{token}.service")
            || self.local.historical_unit.is_some()
            || self.local.boot_link.is_some()
            || self.local.ordered_paths.as_slice() != paths
            || self.local.unit_parent != unit_parent
            || self.local.witness() != self.local.sha256
        {
            return Err(CHANGED.into());
        }
        self.local.routes_current(self.admin.root_anchor()?)?;
        self.admin.check()
    }
    pub(super) fn current_owned(
        &self,
        paths: &[String],
        token: &str,
        unit_parent: Identity,
        unit: &PublishedFile,
    ) -> Result<()> {
        if !valid_sha(token) || self.local.unit != format!("bundle-service-{token}.service") {
            return Err(CHANGED.into());
        }
        self.local
            .current_slot(self.admin.root_anchor()?, paths, unit_parent, Some(unit))?;
        self.admin.check()
    }
}

/// Actual pre-existing historical unit lookup proof. Does not synthesize
/// C3 initial absence or admit a raw owned basename. The original native
/// HistoricalFile remains necessary at every exact check.
#[allow(dead_code)]
pub(super) struct HistoricalUnitEvidence<'a> {
    admin: &'a Admin,
    local: LocalSearch,
}
#[allow(dead_code)]
impl<'a> HistoricalUnitEvidence<'a> {
    pub(super) fn capture(
        admin: &'a Admin,
        paths: &[String],
        token: &str,
        unit_parent: Identity,
        unit: &HistoricalFile,
    ) -> Result<Self> {
        admin.fd_headroom(FD_RESERVE)?;
        let local = LocalSearch::prepare_origin(
            admin.root_anchor()?,
            Owner::ROOT,
            paths,
            token,
            unit_parent,
            Some(unit),
        )?;
        admin.check()?;
        Ok(Self { admin, local })
    }
    /// Enabled historical evidence is selected only by the future caller's
    /// exact canonical BootGrant, never discovered/adopted from filesystem
    /// link presence. Original native UnitDirectory and unit are mandatory.
    pub(super) fn capture_enabled(
        admin: &'a Admin,
        paths: &[String],
        token: &str,
        units: &HistoricalUnitDirectory,
        unit: &HistoricalFile,
    ) -> Result<Self> {
        admin.fd_headroom(FD_RESERVE + 2)?;
        units.current(admin)?;
        if !valid_sha(token) {
            return Err(CHANGED.into());
        }
        let unit_parent = Stamp::fd(units.end())?.id;
        let boot = BootLinkPin::capture(
            units.end(),
            Owner::ROOT,
            &format!("bundle-service-{token}.service"),
            unit,
        )?;
        let local = LocalSearch::prepare_origin_with_boot(
            admin.root_anchor()?,
            Owner::ROOT,
            paths,
            token,
            unit_parent,
            Some(unit),
            Some(boot),
        )?;
        units.current(admin)?;
        admin.check()?;
        Ok(Self { admin, local })
    }
    pub(super) fn sha256(&self) -> &[u8; 32] {
        &self.local.sha256
    }
    /// Final short historical custody after a full current UnitPath scan.
    /// Only enabled history has a boot edge to reprove; disabled history
    /// performs no additional native I/O. No new scan or link adoption.
    pub(super) fn current_link_custody(
        &self,
        units: &HistoricalUnitDirectory,
        unit: &HistoricalFile,
    ) -> Result<()> {
        let Some(boot) = &self.local.boot_link else {
            return Ok(());
        };
        units.current(self.admin)?;
        if Stamp::fd(units.end())?.id != self.local.unit_parent {
            return Err(CHANGED.into());
        }
        boot.current(units.end(), Owner::ROOT, &self.local.unit, unit)?;
        units.current(self.admin)?;
        self.admin.check()
    }
    /// Compare fresh authenticated search order to this original held proof
    /// without repeating the bounded native directory inventory.
    pub(super) fn matches_paths(&self, paths: &[String]) -> bool {
        paths == self.local.ordered_paths
    }
    pub(super) fn current(
        &self,
        paths: &[String],
        token: &str,
        unit_parent: Identity,
        unit: &HistoricalFile,
    ) -> Result<()> {
        if !valid_sha(token) || self.local.unit != format!("bundle-service-{token}.service") {
            return Err(CHANGED.into());
        }
        self.local.current_slot_kind(
            self.admin.root_anchor()?,
            paths,
            unit_parent,
            Some(OwnedSlot::Historical(unit)),
        )?;
        self.admin.check()
    }
}

/// Exact original disabled historical slot and native parent. The full
/// historical lookup stays held separately. No generic absent slot or
/// writable directory capability is constructed here.
struct DeactivationUnitSlot {
    parent: DirMark,
    leaf: CString,
    unit_authority: [u8; 32],
}
impl DeactivationUnitSlot {
    fn capture(
        parent: &File,
        owner: Owner,
        local: &LocalSearch,
        unit: &HistoricalFile,
        paths: &[String],
    ) -> Result<Self> {
        let slot = Self {
            parent: DirMark::capture(parent, owner)?,
            leaf: native::name(&local.unit)?,
            unit_authority: unit.authority_sha256(),
        };
        slot.current_named(parent, owner, local, unit, paths)?;
        Ok(slot)
    }
    fn current_parent(
        &self,
        parent: &File,
        owner: Owner,
        local: &LocalSearch,
        unit: &HistoricalFile,
        paths: &[String],
    ) -> Result<()> {
        if local.boot_link.is_some()
            || local.historical_unit != Some(self.unit_authority)
            || unit.authority_sha256() != self.unit_authority
            || unit.leaf() != self.leaf.as_c_str()
            || self.leaf.as_bytes() != local.unit.as_bytes()
            || self.parent.stamp.id != local.unit_parent
            || self.parent.flags & libc::ST_RDONLY as u64 != 0
            || local.ordered_paths.as_slice() != paths
            || local.witness() != local.sha256
        {
            return Err(CHANGED.into());
        }
        self.parent.current(parent, owner)
    }
    fn current_named(
        &self,
        parent: &File,
        owner: Owner,
        local: &LocalSearch,
        unit: &HistoricalFile,
        paths: &[String],
    ) -> Result<()> {
        self.current_parent(parent, owner, local, unit, paths)?;
        unit.current_unit_at(parent, &self.leaf)?;
        self.current_parent(parent, owner, local, unit, paths)
    }
    fn current_unlinked(
        &self,
        parent: &File,
        owner: Owner,
        local: &LocalSearch,
        unit: &HistoricalFile,
        paths: &[String],
        after: Stamp,
    ) -> Result<()> {
        self.current_parent(parent, owner, local, unit, paths)?;
        unit.current_unlinked_unit_at(parent, &self.leaf, after)?;
        self.current_parent(parent, owner, local, unit, paths)?;
        unit.current_unlinked_unit_at(parent, &self.leaf, after)
    }
    fn witness(&self, local: &LocalSearch) -> [u8; 32] {
        let mut h = Witness::with_domain(DEACTIVATION_UNIT_DOMAIN);
        h.field(&local.sha256);
        self.parent.witness(&mut h);
        h.field(self.leaf.as_bytes());
        h.field(&self.unit_authority);
        h.finish_bytes()
    }
}

/// Original disabled historical unit qualified for an explicit definition
/// reduction. Borrow the exact original native directory, old file and
/// complete lookup evidence. This pin alone gives no mutation authority.
pub(super) struct DeactivationUnitPin<'admin, 'held> {
    search: &'held HistoricalUnitEvidence<'admin>,
    units: &'held HistoricalUnitDirectory,
    unit: &'held HistoricalFile,
    slot: DeactivationUnitSlot,
    sha256: [u8; 32],
}
impl<'admin, 'held> DeactivationUnitPin<'admin, 'held> {
    pub(super) fn capture(
        search: &'held HistoricalUnitEvidence<'admin>,
        units: &'held HistoricalUnitDirectory,
        unit: &'held HistoricalFile,
        paths: &UnitPaths,
    ) -> Result<Self> {
        let admin = search.admin;
        admin.fd_headroom(FD_RESERVE)?;
        units.current(admin)?;
        if units.flags() & libc::ST_RDONLY as u64 != 0 {
            return Err("service deactivation requires writable native unit backing".into());
        }
        let slot = DeactivationUnitSlot::capture(
            units.end(),
            Owner::ROOT,
            &search.local,
            unit,
            paths.paths(),
        )?;
        let sha256 = slot.witness(&search.local);
        let pin = Self {
            search,
            units,
            unit,
            slot,
            sha256,
        };
        pin.current(paths)?;
        Ok(pin)
    }
    pub(super) fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }
    // Also valid after our own exact unlink; this proves only the same
    // original parent/lookup authority, not the old named file.
    fn current_parent(&self, paths: &UnitPaths) -> Result<()> {
        let admin = self.search.admin;
        self.units.current(admin)?;
        if self.units.flags() != self.slot.parent.flags
            || self.slot.witness(&self.search.local) != self.sha256
        {
            return Err(CHANGED.into());
        }
        self.slot.current_parent(
            self.units.end(),
            Owner::ROOT,
            &self.search.local,
            self.unit,
            paths.paths(),
        )?;
        self.units.current(admin)?;
        admin.check()
    }
    /// Short exact original parent and still named old file. Use together
    /// with the coordinator's original full search and actual manager cut.
    pub(super) fn current_custody(&self, paths: &UnitPaths) -> Result<()> {
        self.current_parent(paths)?;
        self.slot.current_named(
            self.units.end(),
            Owner::ROOT,
            &self.search.local,
            self.unit,
            paths.paths(),
        )?;
        self.current_parent(paths)
    }
    pub(super) fn current(&self, paths: &UnitPaths) -> Result<()> {
        self.current_custody(paths)?;
        self.search.local.current_slot_kind(
            self.search.admin.root_anchor()?,
            paths.paths(),
            self.slot.parent.stamp.id,
            Some(OwnedSlot::Historical(self.unit)),
        )?;
        self.current_custody(paths)
    }
    /// Exactly one old canonical unit removal, after the concrete sealed
    /// same original historical pair, durable marker and exclusive Store,
    /// and one latest authenticated same-session UnitUnlink cut.
    pub(super) fn remove_unit<'pin>(
        &'pin self,
        permit: &DeactivateUnitPermit<'_, '_>,
        manager: &mut Manager,
        cut: &DeactivationCutObserved,
        progress: &mut UnitRemovalProgress,
    ) -> Result<RemovedHistoricalUnit<'admin, 'held, 'pin>> {
        if *progress != UnitRemovalProgress::Untouched {
            return Err(CHANGED.into());
        }
        permit.current_remove(self, cut.paths())?;
        self.current_custody(cut.paths())?;
        let pending_sha256 = permit.require_adjacent_remove(manager, cut, self)?;
        // No further fallible work between the consumed actual live cut
        // and this attempted exact unlink. No retry, adoption or rollback.
        *progress = UnitRemovalProgress::Attempted;
        if unsafe { libc::unlinkat(self.units.end().as_raw_fd(), self.slot.leaf.as_ptr(), 0) } != 0
        {
            return Err(io::Error::last_os_error().into());
        }
        // Keep the actual original file descriptor. Role-specific proof
        // requires single link -> zero, only ctime changing, unchanged
        // native file bytes/ACL/capability state and literal name absence.
        let after = self
            .unit
            .unlinked_unit_stamp(self.units.end(), &self.slot.leaf)?;
        let removed = RemovedHistoricalUnit {
            original: self,
            after,
            pending_sha256,
        };
        removed.current_custody(cut.paths())?;
        self.units.sync_deactivation_ancestors(self.search.admin)?;
        removed.current_custody(cut.paths())?;
        *progress = UnitRemovalProgress::Durable;
        // Finish actual local durability/strict scan even after deadline.
        // Only coordinator can authorize another operation/clear the fence.
        removed.current_search(cut.paths())?;
        Ok(removed)
    }
}

/// Local durability observation, never permission to remove any file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum UnitRemovalProgress {
    Untouched,
    Attempted,
    Durable,
}
impl UnitRemovalProgress {
    pub(super) fn durability(self) -> &'static str {
        match self {
            Self::Untouched => "not_attempted",
            Self::Attempted => "unknown",
            Self::Durable => "confirmed",
        }
    }
}

/// Actual removed original historical unit, never a newly captured
/// absence proof. Original old retained inode + exact pending nonce and
/// its actual original UnitPath remain mandatory at every transition.
pub(super) struct RemovedHistoricalUnit<'admin, 'held, 'pin> {
    original: &'pin DeactivationUnitPin<'admin, 'held>,
    after: Stamp,
    pending_sha256: [u8; 32],
}
impl<'admin, 'held, 'pin> RemovedHistoricalUnit<'admin, 'held, 'pin> {
    pub(super) fn original(&self) -> &'pin DeactivationUnitPin<'admin, 'held> {
        self.original
    }
    pub(super) fn pending_sha256(&self) -> &[u8; 32] {
        &self.pending_sha256
    }
    pub(super) fn current_custody(&self, paths: &UnitPaths) -> Result<()> {
        let p = self.original;
        p.current_parent(paths)?;
        p.slot.current_unlinked(
            p.units.end(),
            Owner::ROOT,
            &p.search.local,
            p.unit,
            paths.paths(),
            self.after,
        )?;
        p.current_parent(paths)
    }
    pub(super) fn current_search(&self, paths: &UnitPaths) -> Result<()> {
        self.current_custody(paths)?;
        let p = self.original;
        for _ in 0..2 {
            // Sole typed removal transition. The old historical search
            // cannot otherwise become absent via current_slot_kind(None).
            // All applicable leaves, aliases, reverse dependency edges
            // and boot edges must now be absent on these original routes.
            p.search
                .local
                .scan_with_boot(p.search.admin.root_anchor()?, None, None)?;
            self.current_custody(paths)?;
        }
        Ok(())
    }
}

/// Disabled historical boot absence under the original native search,
/// exact owned unit and original protected parent. This is passive local
/// evidence only; no enablement grant or mutation API. The future writer
/// must separately prove exact current admission, manager, fence and
/// durable transition. All original pins remain borrowed/held.
#[allow(dead_code)]
pub(super) struct BootAbsentPin<'admin, 'held> {
    search: &'held HistoricalUnitEvidence<'admin>,
    units: &'held HistoricalUnitDirectory,
    unit: &'held HistoricalFile,
    slot: BootAbsentSlot,
    sha256: [u8; 32],
}
#[allow(dead_code)]
impl<'admin, 'held> BootAbsentPin<'admin, 'held> {
    pub(super) fn capture(
        search: &'held HistoricalUnitEvidence<'admin>,
        units: &'held HistoricalUnitDirectory,
        unit: &'held HistoricalFile,
        paths: &UnitPaths,
    ) -> Result<Self> {
        let admin = search.admin;
        admin.fd_headroom(FD_RESERVE + 1)?;
        units.current(admin)?;
        let parent = Stamp::fd(units.end())?.id;
        if search.local.boot_link.is_some()
            || search.local.historical_unit != Some(unit.authority_sha256())
            || search.local.unit_parent != parent
            || units.flags() & libc::ST_RDONLY as u64 != 0
        {
            return Err(CHANGED.into());
        }
        // Start from the exact original disabled search and actual unit,
        // not merely the absent link in an unqualified directory.
        search.local.current_slot_kind(
            admin.root_anchor()?,
            paths.paths(),
            parent,
            Some(OwnedSlot::Historical(unit)),
        )?;
        units.current(admin)?;
        let slot = BootAbsentSlot::capture(units.end(), Owner::ROOT, &search.local.unit, unit)?;
        let sha256 = slot.witness(&search.local);
        let pin = Self {
            search,
            units,
            unit,
            slot,
            sha256,
        };
        pin.current(paths)?;
        Ok(pin)
    }
    pub(super) fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }
    /// Short recheck only after an actual complete search at the relevant
    /// cut. Same protected original directory, unit, absent own leaf and
    /// fresh exact ordered UnitPaths. No duplicate complete inventory.
    pub(super) fn current_custody(&self, paths: &UnitPaths) -> Result<()> {
        let admin = self.search.admin;
        self.units.current(admin)?;
        if Stamp::fd(self.units.end())?.id != self.slot.parent.stamp.id
            || self.units.flags() != self.slot.parent.flags
        {
            return Err(CHANGED.into());
        }
        self.slot
            .check_disabled_search(&self.search.local, paths.paths())?;
        self.slot
            .current(self.units.end(), Owner::ROOT, self.unit)?;
        self.units.current(admin)?;
        if self.slot.witness(&self.search.local) != self.sha256 {
            return Err(CHANGED.into());
        }
        admin.check()
    }
    /// Reprove the full original bounded disabled UnitPath search between
    /// actual current original protected boot parent/absence/owned unit
    /// checks on this same pin. No inode replacement adoption.
    pub(super) fn current(&self, paths: &UnitPaths) -> Result<()> {
        self.current_custody(paths)?;
        self.search.local.current_slot_kind(
            self.search.admin.root_anchor()?,
            paths.paths(),
            self.slot.parent.stamp.id,
            Some(OwnedSlot::Historical(self.unit)),
        )?;
        self.current_custody(paths)
    }
}

/// Actual link durability observation only, never write authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum BootLinkProgress {
    Untouched,
    Attempted,
    Durable,
}
impl BootLinkProgress {
    pub(super) fn durability(self) -> &'static str {
        match self {
            Self::Untouched => "not_attempted",
            Self::Attempted => "unknown",
            Self::Durable => "confirmed",
        }
    }
}

/// Original enabled historical edge qualified for a possible reduction.
/// No link is reopened or adopted: the exact original HistoricalUnitEvidence
/// owns its BootLinkPin, already selected by the canonical grant.
pub(super) struct BootPresentPin<'admin, 'held> {
    search: &'held HistoricalUnitEvidence<'admin>,
    units: &'held HistoricalUnitDirectory,
    unit: &'held HistoricalFile,
    boot: &'held BootLinkPin,
}
impl<'admin, 'held> BootPresentPin<'admin, 'held> {
    pub(super) fn capture(
        search: &'held HistoricalUnitEvidence<'admin>,
        units: &'held HistoricalUnitDirectory,
        unit: &'held HistoricalFile,
        paths: &UnitPaths,
    ) -> Result<Self> {
        search.admin.fd_headroom(FD_RESERVE)?;
        let boot = search.local.boot_link.as_ref().ok_or(CHANGED)?;
        let pin = Self {
            search,
            units,
            unit,
            boot,
        };
        pin.current(paths)?;
        Ok(pin)
    }
    pub(super) fn sha256(&self) -> &[u8; 32] {
        self.search.sha256()
    }
    // Same original enabled search, protected actual writable unit/wants
    // route and held exact owned unit, WITHOUT claiming that the old link
    // is still named. Used also only by the typed removed successor.
    fn current_parent(&self, paths: &UnitPaths) -> Result<()> {
        let admin = self.search.admin;
        let local = &self.search.local;
        self.units.current(admin)?;
        if !local
            .boot_link
            .as_ref()
            .is_some_and(|actual| std::ptr::eq(actual, self.boot))
            || local.historical_unit != Some(self.unit.authority_sha256())
            || self.boot.unit_authority != self.unit.authority_sha256()
            || local.unit.as_bytes() != self.boot.link.leaf.as_bytes()
            || local.unit_parent != self.boot.parent
            || Stamp::fd(self.units.end())?.id != self.boot.parent
            || self.units.flags() & libc::ST_RDONLY as u64 != 0
            || self.boot.wants.mark.flags != self.units.flags()
            || self.boot.wants.mark.stamp.id.mount != self.boot.parent.mount
            || local.ordered_paths.as_slice() != paths.paths()
            || local.witness() != local.sha256
        {
            return Err(CHANGED.into());
        }
        self.unit
            .current_unit_at(self.units.end(), &self.boot.link.leaf)?;
        self.boot.wants.current(self.units.end(), Owner::ROOT)?;
        self.unit
            .current_unit_at(self.units.end(), &self.boot.link.leaf)?;
        self.units.current(admin)?;
        admin.check()
    }
    pub(super) fn current_custody(&self, paths: &UnitPaths) -> Result<()> {
        self.current_parent(paths)?;
        self.boot.current(
            self.units.end(),
            Owner::ROOT,
            &self.search.local.unit,
            self.unit,
        )?;
        self.current_parent(paths)
    }
    pub(super) fn current(&self, paths: &UnitPaths) -> Result<()> {
        self.current_custody(paths)?;
        self.search.local.current_slot_kind(
            self.search.admin.root_anchor()?,
            paths.paths(),
            self.boot.parent,
            Some(OwnedSlot::Historical(self.unit)),
        )?;
        self.current_custody(paths)
    }

    /// One exact old-link removal after the concrete original historical
    /// enablement record and same durable marker/phase have been proved.
    /// Nothing opens a fresh lookup name in place of the original pin.
    pub(super) fn remove_link<'pin>(
        &'pin self,
        permit: &DisableBootLinkPermit<'_, '_>,
        manager: &mut Manager,
        cut: &BootCutObserved,
        progress: &mut BootLinkProgress,
    ) -> Result<RemovedBootLink<'admin, 'held, 'pin>> {
        if *progress != BootLinkProgress::Untouched {
            return Err(CHANGED.into());
        }
        permit.current_remove(self, cut.paths())?;
        self.current_custody(cut.paths())?;
        let pending_sha256 = permit.require_adjacent_remove(manager, cut, self)?;
        // Actual exclusive original marker/record and same-session live
        // cut consumed by permit. Only the exact old literal leaf. Never
        // retry an error, remove another object, or roll back.
        *progress = BootLinkProgress::Attempted;
        if unsafe {
            libc::unlinkat(
                self.boot.wants.file.as_raw_fd(),
                self.boot.link.leaf.as_ptr(),
                0,
            )
        } != 0
        {
            return Err(io::Error::last_os_error().into());
        }
        let after = Stamp::fd(&self.boot.link.file)?;
        let removed = RemovedBootLink {
            original: self,
            after,
            pending_sha256,
        };
        removed.current_custody(cut.paths())?;
        self.boot.wants.file.sync_all()?;
        self.units.sync_boot_ancestors(self.search.admin)?;
        removed.current_custody(cut.paths())?;
        *progress = BootLinkProgress::Durable;
        // Local durability/proof completion after an attempt is allowed
        // even if the manager deadline has since elapsed. No extra bus
        // call or mutation here; the enclosing transaction still needs
        // exact final manager reconciliation before marker clearance.
        removed.current_search(cut.paths())?;
        Ok(removed)
    }
}

impl<'admin, 'held> BootAbsentPin<'admin, 'held> {
    /// One exact persistent symlink publication, gated by the concrete
    /// committed grant successor (old record stage already retired) and
    /// same original durable marker/phase. symlinkat never replaces.
    pub(super) fn create_link<'pin>(
        &'pin self,
        permit: &EnableBootLinkPermit<'_, '_>,
        manager: &mut Manager,
        cut: &BootCutObserved,
        progress: &mut BootLinkProgress,
    ) -> Result<CreatedBootLink<'admin, 'held, 'pin>> {
        if *progress != BootLinkProgress::Untouched {
            return Err(CHANGED.into());
        }
        // Only the already-derived own canonical absolute target and
        // exact literal own leaf. Build before the adjacent live gate.
        let target = CString::new(format!("{TARGET_PARENT}/{}", self.search.local.unit))?;
        permit.current_create(self, cut.paths())?;
        self.current_custody(cut.paths())?;
        let pending_sha256 = permit.require_adjacent_create(manager, cut, self)?;
        *progress = BootLinkProgress::Attempted;
        if unsafe {
            libc::symlinkat(
                target.as_ptr(),
                self.slot.wants.file.as_raw_fd(),
                self.slot.leaf.as_ptr(),
            )
        } != 0
        {
            // Includes EEXIST and EINTR. Never adopt something observed
            // after a failed/uncertain syscall or retry the publication.
            return Err(io::Error::last_os_error().into());
        }
        // Only immediately after actual successful symlinkat: keep the
        // exact native same-mount nofollow readback, root0:0/nlink1 and
        // literal bytes. The original held directory is never reopened.
        let link = LinkPin::open(&self.slot.wants.file, self.slot.leaf.clone(), Owner::ROOT)?;
        if link.target.as_bytes() != target.as_bytes()
            || link.stamp.bytes != target.as_bytes().len() as u64
        {
            return Err(CHANGED.into());
        }
        let created = CreatedBootLink {
            original: self,
            link,
            pending_sha256,
        };
        created.current_custody(cut.paths())?;
        self.slot.wants.file.sync_all()?;
        self.units.sync_boot_ancestors(self.search.admin)?;
        created.current_custody(cut.paths())?;
        *progress = BootLinkProgress::Durable;
        created.current_search(cut.paths())?;
        Ok(created)
    }
}

/// Actual newly published link, tied to the original disabled search and
/// retained original pre-existing wants parent, plus the particular
/// durable pending nonce. No public constructor or adopted successor.
pub(super) struct CreatedBootLink<'admin, 'held, 'pin> {
    original: &'pin BootAbsentPin<'admin, 'held>,
    link: LinkPin,
    pending_sha256: [u8; 32],
}
impl<'admin, 'held, 'pin> CreatedBootLink<'admin, 'held, 'pin> {
    pub(super) fn original(&self) -> &'pin BootAbsentPin<'admin, 'held> {
        self.original
    }
    pub(super) fn pending_sha256(&self) -> &[u8; 32] {
        &self.pending_sha256
    }
    fn edge(&self) -> BootEdge<'_> {
        BootEdge {
            parent: self.original.slot.parent.stamp.id,
            unit_authority: self.original.slot.unit_authority,
            wants: &self.original.slot.wants,
            link: &self.link,
        }
    }
    pub(super) fn current_custody(&self, paths: &UnitPaths) -> Result<()> {
        let original = self.original;
        let admin = original.search.admin;
        original.units.current(admin)?;
        if Stamp::fd(original.units.end())?.id != original.slot.parent.stamp.id
            || original.units.flags() != original.slot.parent.flags
        {
            return Err(CHANGED.into());
        }
        original
            .slot
            .check_disabled_search(&original.search.local, paths.paths())?;
        original.slot.require_writable_same_mount()?;
        original
            .slot
            .parent
            .current(original.units.end(), Owner::ROOT)?;
        self.edge().current(
            original.units.end(),
            Owner::ROOT,
            &original.search.local.unit,
            original.unit,
        )?;
        original
            .slot
            .parent
            .current(original.units.end(), Owner::ROOT)?;
        original.units.current(admin)?;
        if original.slot.witness(&original.search.local) != original.sha256 {
            return Err(CHANGED.into());
        }
        admin.check()
    }
    pub(super) fn current_search(&self, paths: &UnitPaths) -> Result<()> {
        self.current_custody(paths)?;
        let original = self.original;
        let local = &original.search.local;
        let admin = original.search.admin;
        for _ in 0..2 {
            // Sole exception is this actual new readback edge under the
            // exact originally held protected parent. All other aliases,
            // reverse dependency leaves/drop-ins remain forbidden.
            local.scan_with_boot(
                admin.root_anchor()?,
                Some(OwnedSlot::Historical(original.unit)),
                Some(self.edge()),
            )?;
            self.current_custody(paths)?;
        }
        Ok(())
    }
}

fn unlinked_boot_stamp(before: Stamp, after: Stamp) -> bool {
    before.id.kind == libc::S_IFLNK
        && before.links == 1
        && (Stamp {
            links: 0,
            changed: after.changed,
            ..before
        }) == after
}

fn current_unlinked_boot_link(link: &LinkPin, wants: &File, after: Stamp) -> Result<()> {
    if !unlinked_boot_stamp(link.stamp, after)
        || Stamp::fd(&link.file)? != after
        || read_link(&link.file)? != link.target
    {
        return Err(CHANGED.into());
    }
    native::ensure_absent(wants, &link.leaf)?;
    if Stamp::fd(&link.file)? != after {
        return Err(CHANGED.into());
    }
    Ok(())
}

/// Actual original unlinked symlink, not merely an absent pathname.
/// The old O_PATH descriptor is still held by the original BootLinkPin.
pub(super) struct RemovedBootLink<'admin, 'held, 'pin> {
    original: &'pin BootPresentPin<'admin, 'held>,
    after: Stamp,
    pending_sha256: [u8; 32],
}
impl<'admin, 'held, 'pin> RemovedBootLink<'admin, 'held, 'pin> {
    pub(super) fn original(&self) -> &'pin BootPresentPin<'admin, 'held> {
        self.original
    }
    pub(super) fn pending_sha256(&self) -> &[u8; 32] {
        &self.pending_sha256
    }
    fn current_unlinked(&self) -> Result<()> {
        current_unlinked_boot_link(
            &self.original.boot.link,
            &self.original.boot.wants.file,
            self.after,
        )
    }
    pub(super) fn current_custody(&self, paths: &UnitPaths) -> Result<()> {
        self.original.current_parent(paths)?;
        self.current_unlinked()?;
        self.original.current_parent(paths)?;
        self.current_unlinked()
    }
    pub(super) fn current_search(&self, paths: &UnitPaths) -> Result<()> {
        self.current_custody(paths)?;
        let original = self.original;
        let admin = original.search.admin;
        for _ in 0..2 {
            // Once the original retained link is proved unlinked, use
            // the same original enabled search roots with NO exception.
            // The complete native lookup must now be strictly absent of
            // every own incoming/reverse edge, not a fresh adoption.
            original.search.local.scan_with_boot(
                admin.root_anchor()?,
                Some(OwnedSlot::Historical(original.unit)),
                None,
            )?;
            self.current_custody(paths)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };

    fn paths() -> Vec<String> {
        STANDARD.iter().map(|p| (*p).to_owned()).collect()
    }
    fn token() -> String {
        "a".repeat(64)
    }
    fn unit() -> String {
        format!("bundle-service-{}.service", token())
    }
    struct Fixture {
        tmp: tempfile::TempDir,
        root: File,
        owner: Owner,
        parent: Identity,
    }
    impl Fixture {
        fn make() -> Result<Self> {
            // Test-only synthetic private root. Never call Admin::current_root
            // or inspect actual host unit lookup paths in these pure tests.
            let tmp = tempfile::tempdir()?;
            for p in [TARGET_PARENT, VENDOR] {
                fs::create_dir_all(tmp.path().join(p.trim_start_matches('/')))?;
            }
            let root = File::open(tmp.path())?;
            let mark = Stamp::fd(&root)?;
            let owner = Owner {
                uid: mark.uid,
                gid: mark.gid,
            };
            let parent = Stamp::fd(&File::open(
                tmp.path().join(TARGET_PARENT.trim_start_matches('/')),
            )?)?
            .id;
            Ok(Self {
                tmp,
                root,
                owner,
                parent,
            })
        }
        fn path(&self, rel: &str) -> std::path::PathBuf {
            self.tmp.path().join(rel.trim_start_matches('/'))
        }
        fn prepare(&self, paths: &[String]) -> Result<LocalSearch> {
            LocalSearch::prepare(&self.root, self.owner, paths, &token(), self.parent)
        }
    }
    fn historical_file(f: &Fixture) -> Result<(File, HistoricalFile)> {
        use super::super::definition_targets::FileRole;
        let name = unit();
        let path = f.path(&format!("{TARGET_PARENT}/{name}"));
        let parent = File::open(f.path(TARGET_PARENT))?;
        fs::write(&path, b"historical unit bytes")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        let owned = HistoricalFile::test_file(
            &parent,
            FileRole::UnitDefinition,
            native::name(&name)?,
            File::open(&path)?,
            b"historical unit bytes",
        )?;
        Ok((parent, owned))
    }
    fn enabled_fixture(f: &Fixture, parent: &File, owned: &HistoricalFile) -> Result<LocalSearch> {
        let boot = BootLinkPin::capture(parent, f.owner, &unit(), owned)?;
        LocalSearch::prepare_origin_with_boot(
            &f.root,
            f.owner,
            &paths(),
            &token(),
            f.parent,
            Some(owned),
            Some(boot),
        )
    }
    #[test]
    fn deactivation_slot_requires_exact_original_disabled_native_history() -> Result<()> {
        let f = Fixture::make()?;
        let paths = paths();
        let negative = f.prepare(&paths)?;
        let (parent, owned) = historical_file(&f)?;
        let disabled = LocalSearch::prepare_origin(
            &f.root,
            f.owner,
            &paths,
            &token(),
            f.parent,
            Some(&owned),
        )?;
        let slot = DeactivationUnitSlot::capture(&parent, f.owner, &disabled, &owned, &paths)?;
        let witness = slot.witness(&disabled);
        assert!(
            DeactivationUnitSlot::capture(&parent, f.owner, &negative, &owned, &paths).is_err()
        );
        let mut other_paths = paths.clone();
        other_paths.swap(0, 1);
        assert!(
            slot.current_named(&parent, f.owner, &disabled, &owned, &other_paths)
                .is_err()
        );
        let vendor = File::open(f.path(VENDOR))?;
        assert!(
            slot.current_named(&vendor, f.owner, &disabled, &owned, &paths)
                .is_err()
        );
        let wants = f.path(&format!("{TARGET_PARENT}/{BOOT_WANTS}"));
        fs::create_dir(&wants)?;
        symlink(format!("{TARGET_PARENT}/{}", unit()), wants.join(unit()))?;
        let enabled = enabled_fixture(&f, &parent, &owned)?;
        assert!(DeactivationUnitSlot::capture(&parent, f.owner, &enabled, &owned, &paths).is_err());
        fs::remove_file(wants.join(unit()))?;
        slot.current_named(&parent, f.owner, &disabled, &owned, &paths)?;
        assert_eq!(witness, slot.witness(&disabled));
        // Identical data at a new inode must not be adopted by the old pin.
        fs::rename(
            f.path(&format!("{TARGET_PARENT}/{}", unit())),
            f.path(&format!("{TARGET_PARENT}/old-unit")),
        )?;
        let (_, replacement) = historical_file(&f)?;
        assert!(
            slot.current_named(&parent, f.owner, &disabled, &replacement, &paths)
                .is_err()
        );
        assert!(
            slot.current_named(&parent, f.owner, &disabled, &owned, &paths)
                .is_err()
        );
        Ok(())
    }
    #[test]
    fn deactivation_retained_unlinked_unit_requires_strict_original_lookup() -> Result<()> {
        let f = Fixture::make()?;
        let paths = paths();
        let (parent, owned) = historical_file(&f)?;
        let disabled = LocalSearch::prepare_origin(
            &f.root,
            f.owner,
            &paths,
            &token(),
            f.parent,
            Some(&owned),
        )?;
        let slot = DeactivationUnitSlot::capture(&parent, f.owner, &disabled, &owned, &paths)?;
        assert!(owned.unlinked_unit_stamp(&parent, &slot.leaf).is_err());
        let named = f.path(&format!("{TARGET_PARENT}/{}", unit()));
        // This is a synthetic isolated fixture, NOT the production writer.
        fs::remove_file(&named)?;
        let after = owned.unlinked_unit_stamp(&parent, &slot.leaf)?;
        slot.current_unlinked(&parent, f.owner, &disabled, &owned, &paths, after)?;
        assert!(
            slot.current_named(&parent, f.owner, &disabled, &owned, &paths)
                .is_err()
        );
        assert!(
            disabled
                .current_slot_kind(&f.root, &paths, f.parent, None)
                .is_err()
        );
        let scan = || disabled.scan_with_boot(&f.root, None, None);
        scan()?;
        scan()?;
        // The exact same original complete lookup, not a fresh negative
        // capture, must reject all foreign same-name/reverse edges.
        let foreign = f.path(&format!("{VENDOR}/{}", unit()));
        fs::write(&foreign, b"historical unit bytes")?;
        assert!(scan().is_err());
        fs::remove_file(foreign)?;
        let wants = f.path(&format!("{TARGET_PARENT}/other.target.wants"));
        fs::create_dir(&wants)?;
        let reverse = wants.join(unit());
        symlink(format!("{TARGET_PARENT}/{}", unit()), &reverse)?;
        assert!(scan().is_err());
        fs::remove_file(reverse)?;
        fs::write(&named, b"historical unit bytes")?;
        fs::set_permissions(&named, fs::Permissions::from_mode(0o644))?;
        assert!(
            slot.current_unlinked(&parent, f.owner, &disabled, &owned, &paths, after)
                .is_err()
        );
        assert!(scan().is_err());
        fs::remove_file(named)?;
        slot.current_unlinked(&parent, f.owner, &disabled, &owned, &paths, after)?;
        scan()?;
        fs::rename(f.path(TARGET_PARENT), f.path("/etc/systemd/old-system"))?;
        fs::create_dir(f.path(TARGET_PARENT))?;
        assert!(scan().is_err());
        Ok(())
    }

    #[test]
    fn deactivation_never_treats_unlinked_name_with_remaining_inode_link_as_removed() -> Result<()>
    {
        let f = Fixture::make()?;
        let paths = paths();
        let (parent, owned) = historical_file(&f)?;
        let disabled = LocalSearch::prepare_origin(
            &f.root,
            f.owner,
            &paths,
            &token(),
            f.parent,
            Some(&owned),
        )?;
        let slot = DeactivationUnitSlot::capture(&parent, f.owner, &disabled, &owned, &paths)?;
        let named = f.path(&format!("{TARGET_PARENT}/{}", unit()));
        let other = f.path(&format!("{TARGET_PARENT}/other-hardlink"));
        fs::hard_link(&named, &other)?;
        assert!(
            slot.current_named(&parent, f.owner, &disabled, &owned, &paths)
                .is_err()
        );
        fs::remove_file(&named)?;
        // Name absence alone is insufficient: the originally held inode
        // still has a link and its original stamp has changed.
        assert!(owned.unlinked_unit_stamp(&parent, &slot.leaf).is_err());
        assert!(
            disabled
                .current_slot_kind(&f.root, &paths, f.parent, None)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn boot_absence_requires_preexisting_protected_wants_and_actual_nofollow_absence() -> Result<()>
    {
        let f = Fixture::make()?;
        let (parent, owned) = historical_file(&f)?;
        let wants = f.path(&format!("{TARGET_PARENT}/{BOOT_WANTS}"));
        let capture = || BootAbsentSlot::capture(&parent, f.owner, &unit(), &owned);
        assert!(capture().is_err());
        assert!(!wants.exists());
        let alternate = f.path(&format!("{TARGET_PARENT}/alternate"));
        fs::create_dir(&alternate)?;
        symlink(&alternate, &wants)?;
        assert!(capture().is_err());
        fs::remove_file(&wants)?;
        fs::rename(&alternate, &wants)?;
        let leaf = wants.join(unit());
        fs::set_permissions(&wants, fs::Permissions::from_mode(0o777))?;
        assert!(capture().is_err());
        fs::set_permissions(&wants, fs::Permissions::from_mode(0o755))?;
        let slot = capture()?;
        slot.current(&parent, f.owner, &owned)?;
        // A dangling symlink also occupies the exact leaf. Never follow
        // or treat it as absence of its target.
        symlink("/nonexistent/foreign.service", &leaf)?;
        assert!(capture().is_err());
        assert!(slot.current(&parent, f.owner, &owned).is_err());
        fs::remove_file(&leaf)?;
        fs::write(&leaf, b"foreign")?;
        assert!(capture().is_err());
        assert!(slot.current(&parent, f.owner, &owned).is_err());
        fs::remove_file(&leaf)?;
        fs::create_dir(&leaf)?;
        assert!(capture().is_err());
        assert!(slot.current(&parent, f.owner, &owned).is_err());
        fs::remove_dir(&leaf)?;
        slot.current(&parent, f.owner, &owned)?;
        Ok(())
    }

    #[test]
    fn boot_absent_slot_binds_exact_original_parent_flags_and_stable_disabled_search() -> Result<()>
    {
        let f = Fixture::make()?;
        let (parent, owned) = historical_file(&f)?;
        let wants = f.path(&format!("{TARGET_PARENT}/{BOOT_WANTS}"));
        fs::create_dir(&wants)?;
        let paths = paths();
        let search = LocalSearch::prepare_origin(
            &f.root,
            f.owner,
            &paths,
            &token(),
            f.parent,
            Some(&owned),
        )?;
        let slot = BootAbsentSlot::capture(&parent, f.owner, &unit(), &owned)?;
        let sha256 = slot.witness(&search);
        slot.check_disabled_search(&search, &paths)?;
        slot.current(&parent, f.owner, &owned)?;
        let mut wrong_paths = paths.clone();
        wrong_paths.swap(0, 1);
        assert!(slot.check_disabled_search(&search, &wrong_paths).is_err());
        // No mount mutation in synthetic fixtures. Test the checked
        // read-only / mismatched mount facts directly as pure values.
        let mut wrong = BootAbsentSlot::capture(&parent, f.owner, &unit(), &owned)?;
        wrong.parent.flags |= libc::ST_RDONLY as u64;
        assert!(wrong.require_writable_same_mount().is_err());
        let mut wrong = BootAbsentSlot::capture(&parent, f.owner, &unit(), &owned)?;
        wrong.wants.mark.flags |= libc::ST_RDONLY as u64;
        assert!(wrong.require_writable_same_mount().is_err());
        let mut wrong = BootAbsentSlot::capture(&parent, f.owner, &unit(), &owned)?;
        wrong.wants.mark.stamp.id.mount ^= 1;
        assert!(wrong.require_writable_same_mount().is_err());
        // Unrelated directory timestamps are not stable plan authority.
        let unrelated = wants.join("other.service");
        symlink("/some/other.service", &unrelated)?;
        slot.current(&parent, f.owner, &owned)?;
        search.current_slot_kind(
            &f.root,
            &paths,
            f.parent,
            Some(OwnedSlot::Historical(&owned)),
        )?;
        assert_eq!(sha256, slot.witness(&search));
        assert_eq!(
            sha256,
            BootAbsentSlot::capture(&parent, f.owner, &unit(), &owned)?.witness(&search)
        );
        fs::remove_file(unrelated)?;
        // Replacement of the original wants directory changes authority,
        // even when the exact own leaf remains absent in the new one.
        fs::rename(&wants, f.path(&format!("{TARGET_PARENT}/old-wants")))?;
        fs::create_dir(&wants)?;
        assert!(slot.current(&parent, f.owner, &owned).is_err());
        let fresh = BootAbsentSlot::capture(&parent, f.owner, &unit(), &owned)?;
        assert_ne!(sha256, fresh.witness(&search));
        Ok(())
    }

    #[test]
    fn boot_absent_short_proof_never_substitutes_for_full_disabled_search() -> Result<()> {
        let f = Fixture::make()?;
        let wants = f.path(&format!("{TARGET_PARENT}/{BOOT_WANTS}"));
        let foreign = f.path(&format!("{TARGET_PARENT}/other.target.wants"));
        for dir in [&wants, &foreign] {
            fs::create_dir(dir)?;
        }
        let paths = paths();
        let c3 = f.prepare(&paths)?;
        let (parent, owned) = historical_file(&f)?;
        let disabled = LocalSearch::prepare_origin(
            &f.root,
            f.owner,
            &paths,
            &token(),
            f.parent,
            Some(&owned),
        )?;
        let slot = BootAbsentSlot::capture(&parent, f.owner, &unit(), &owned)?;
        assert!(slot.check_disabled_search(&c3, &paths).is_err());
        slot.check_disabled_search(&disabled, &paths)?;
        // Own exact boot leaf is still absent, but an alternate reverse
        // dependency conflicts with the full disabled search.
        let edge = foreign.join(unit());
        let target = format!("{TARGET_PARENT}/{}", unit());
        symlink(&target, &edge)?;
        slot.current(&parent, f.owner, &owned)?;
        assert!(
            disabled
                .current_slot_kind(
                    &f.root,
                    &paths,
                    f.parent,
                    Some(OwnedSlot::Historical(&owned))
                )
                .is_err()
        );
        fs::remove_file(edge)?;
        disabled.current_slot_kind(
            &f.root,
            &paths,
            f.parent,
            Some(OwnedSlot::Historical(&owned)),
        )?;
        symlink(target, wants.join(unit()))?;
        let enabled = enabled_fixture(&f, &parent, &owned)?;
        assert!(slot.check_disabled_search(&enabled, &paths).is_err());
        assert!(slot.current(&parent, f.owner, &owned).is_err());
        fs::remove_file(wants.join(unit()))?;
        // Even identical unit bytes at a replacement inode cannot
        // authorize the old pinned absence proof.
        fs::rename(
            f.path(&format!("{TARGET_PARENT}/{}", unit())),
            f.path(&format!("{TARGET_PARENT}/old-unit")),
        )?;
        let (_, replacement) = historical_file(&f)?;
        assert!(slot.current(&parent, f.owner, &replacement).is_err());
        let replacement_search = LocalSearch::prepare_origin(
            &f.root,
            f.owner,
            &paths,
            &token(),
            f.parent,
            Some(&replacement),
        )?;
        assert!(
            slot.check_disabled_search(&replacement_search, &paths)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn boot_created_edge_uses_only_original_native_lookup_and_exact_held_link() -> Result<()> {
        let f = Fixture::make()?;
        let (parent, owned) = historical_file(&f)?;
        let wants = f.path(&format!("{TARGET_PARENT}/{BOOT_WANTS}"));
        let foreign = f.path(&format!("{TARGET_PARENT}/other.target.wants"));
        for dir in [&wants, &foreign] {
            fs::create_dir(dir)?;
        }
        let paths = paths();
        let disabled = LocalSearch::prepare_origin(
            &f.root,
            f.owner,
            &paths,
            &token(),
            f.parent,
            Some(&owned),
        )?;
        let slot = BootAbsentSlot::capture(&parent, f.owner, &unit(), &owned)?;
        let target = format!("{TARGET_PARENT}/{}", unit());
        let leaf = wants.join(unit());
        // Test-only isolated fixture publication; no fake BootLinkPermit,
        // manager, Admin, or invocation of the production writer.
        symlink(&target, &leaf)?;
        let link = LinkPin::open(&slot.wants.file, slot.leaf.clone(), f.owner)?;
        let edge = BootEdge {
            parent: slot.parent.stamp.id,
            unit_authority: slot.unit_authority,
            wants: &slot.wants,
            link: &link,
        };
        let scan =
            || disabled.scan_with_boot(&f.root, Some(OwnedSlot::Historical(&owned)), Some(edge));
        assert!(slot.current(&parent, f.owner, &owned).is_err());
        assert!(
            disabled
                .current_slot_kind(
                    &f.root,
                    &paths,
                    f.parent,
                    Some(OwnedSlot::Historical(&owned))
                )
                .is_err()
        );
        scan()?;
        scan()?;
        let reverse = foreign.join(unit());
        symlink(&target, &reverse)?;
        assert!(scan().is_err());
        fs::remove_file(reverse)?;
        scan()?;
        fs::remove_file(&leaf)?;
        assert!(scan().is_err());
        symlink(target, leaf)?;
        // Even the same exact target at a new inode is not the created
        // held link; the old O_PATH descriptor remains live.
        assert!(scan().is_err());
        Ok(())
    }

    #[test]
    fn boot_removed_edge_retains_actual_old_nlink_zero_and_requires_strict_absent_lookup()
    -> Result<()> {
        let f = Fixture::make()?;
        let (parent, owned) = historical_file(&f)?;
        let wants = f.path(&format!("{TARGET_PARENT}/{BOOT_WANTS}"));
        let foreign = f.path(&format!("{TARGET_PARENT}/other.target.wants"));
        for dir in [&wants, &foreign] {
            fs::create_dir(dir)?;
        }
        let target = format!("{TARGET_PARENT}/{}", unit());
        let leaf = wants.join(unit());
        symlink(&target, &leaf)?;
        let enabled = enabled_fixture(&f, &parent, &owned)?;
        let old = enabled.boot_link.as_ref().ok_or(CHANGED)?;
        assert!(!unlinked_boot_stamp(old.link.stamp, old.link.stamp));
        assert!(current_unlinked_boot_link(&old.link, &old.wants.file, old.link.stamp).is_err());
        // Test-only synthetic unlink, not actual production write.
        fs::remove_file(&leaf)?;
        let after = Stamp::fd(&old.link.file)?;
        assert!(unlinked_boot_stamp(old.link.stamp, after));
        current_unlinked_boot_link(&old.link, &old.wants.file, after)?;
        let changed = Stamp {
            mode: after.mode ^ 1,
            ..after
        };
        assert!(!unlinked_boot_stamp(old.link.stamp, changed));
        let changed = Stamp {
            bytes: after.bytes + 1,
            ..after
        };
        assert!(!unlinked_boot_stamp(old.link.stamp, changed));
        let changed = Stamp { links: 1, ..after };
        assert!(!unlinked_boot_stamp(old.link.stamp, changed));
        let mut changed = after;
        changed.id.ino ^= 1;
        assert!(!unlinked_boot_stamp(old.link.stamp, changed));
        assert!(
            enabled
                .current_slot_kind(
                    &f.root,
                    &paths(),
                    f.parent,
                    Some(OwnedSlot::Historical(&owned))
                )
                .is_err()
        );
        let scan = || enabled.scan_with_boot(&f.root, Some(OwnedSlot::Historical(&owned)), None);
        current_unlinked_boot_link(&old.link, &old.wants.file, after)?;
        scan()?;
        scan()?;
        let reverse = foreign.join(unit());
        symlink(&target, &reverse)?;
        assert!(scan().is_err());
        fs::remove_file(reverse)?;
        scan()?;
        symlink(&target, &leaf)?;
        assert!(current_unlinked_boot_link(&old.link, &old.wants.file, after).is_err());
        assert!(scan().is_err());
        fs::remove_file(&leaf)?;
        fs::rename(&wants, f.path(&format!("{TARGET_PARENT}/old-wants")))?;
        fs::create_dir(&wants)?;
        // The old retained directory must still be named at its original
        // route; absence in a replacement directory is not proof.
        assert!(old.wants.current(&parent, f.owner).is_err());
        Ok(())
    }

    #[test]
    fn exact_boot_link_only_enabled_historical_and_disabled_hash_unchanged() -> Result<()> {
        let f = Fixture::make()?;
        let (parent, owned) = historical_file(&f)?;
        let wants = f.path(&format!("{TARGET_PARENT}/{BOOT_WANTS}"));
        fs::create_dir(&wants)?;
        let leaf = wants.join(unit());
        let disabled = || {
            LocalSearch::prepare_origin(
                &f.root,
                f.owner,
                &paths(),
                &token(),
                f.parent,
                Some(&owned),
            )
        };
        let before = disabled()?;
        assert!(enabled_fixture(&f, &parent, &owned).is_err());
        let target = format!("{TARGET_PARENT}/{}", unit());
        for bad in [
            format!("../{}", unit()),
            format!("/run/systemd/system/{}", unit()),
            format!("{TARGET_PARENT}/./{}", unit()),
            format!("{TARGET_PARENT}/other.service"),
        ] {
            symlink(bad, &leaf)?;
            assert!(enabled_fixture(&f, &parent, &owned).is_err());
            assert!(disabled().is_err());
            fs::remove_file(&leaf)?;
        }
        symlink(&target, &leaf)?;
        let enabled = enabled_fixture(&f, &parent, &owned)?;
        assert_ne!(enabled.sha256, before.sha256);
        enabled.current_boot(Some(OwnedSlot::Historical(&owned)))?;
        before.current_boot(None)?;
        assert!(disabled().is_err());
        assert!(
            before
                .current_slot_kind(
                    &f.root,
                    &paths(),
                    f.parent,
                    Some(OwnedSlot::Historical(&owned))
                )
                .is_err()
        );
        enabled.current_slot_kind(
            &f.root,
            &paths(),
            f.parent,
            Some(OwnedSlot::Historical(&owned)),
        )?;
        assert!(
            enabled
                .current_slot_kind(&f.root, &paths(), f.parent, None)
                .is_err()
        );
        // Current original hash does not adopt a missing or re-created link.
        fs::remove_file(&leaf)?;
        assert!(
            enabled
                .current_boot(Some(OwnedSlot::Historical(&owned)))
                .is_err()
        );
        assert!(
            enabled
                .current_slot_kind(
                    &f.root,
                    &paths(),
                    f.parent,
                    Some(OwnedSlot::Historical(&owned))
                )
                .is_err()
        );
        assert_eq!(disabled()?.sha256, before.sha256);
        symlink(target, &leaf)?;
        assert!(
            enabled
                .current_boot(Some(OwnedSlot::Historical(&owned)))
                .is_err()
        );
        assert!(
            enabled
                .current_slot_kind(
                    &f.root,
                    &paths(),
                    f.parent,
                    Some(OwnedSlot::Historical(&owned))
                )
                .is_err()
        );
        Ok(())
    }
    #[test]
    fn enabled_lookup_still_rejects_foreign_reverse_runtime_alias_and_dropins() -> Result<()> {
        let f = Fixture::make()?;
        let (parent, owned) = historical_file(&f)?;
        let target = format!("{TARGET_PARENT}/{}", unit());
        let wants = f.path(&format!("{TARGET_PARENT}/{BOOT_WANTS}"));
        let other = f.path(&format!("{TARGET_PARENT}/other.target.wants"));
        let runtime = f.path(&format!("/run/systemd/system/{BOOT_WANTS}"));
        for dir in [&wants, &other, &runtime] {
            fs::create_dir_all(dir)?;
        }
        symlink(&target, wants.join(unit()))?;
        let enabled = enabled_fixture(&f, &parent, &owned)?;
        let current = || {
            enabled.current_slot_kind(
                &f.root,
                &paths(),
                f.parent,
                Some(OwnedSlot::Historical(&owned)),
            )
        };
        current()?;
        for alternate in [
            other.join(unit()),
            runtime.join(unit()),
            f.path(&format!("{VENDOR}/incoming.service")),
        ] {
            symlink(&target, &alternate)?;
            assert!(current().is_err());
            assert!(enabled_fixture(&f, &parent, &owned).is_err());
            fs::remove_file(alternate)?;
            current()?;
        }
        let dropin = f.path(&format!("{TARGET_PARENT}/{}.d", unit()));
        fs::create_dir(&dropin)?;
        assert!(current().is_err());
        fs::remove_dir(dropin)?;
        current()?;
        Ok(())
    }
    #[test]
    fn boot_link_requires_protected_actual_original_parent_and_nlink_one() -> Result<()> {
        let f = Fixture::make()?;
        let (parent, owned) = historical_file(&f)?;
        let target = format!("{TARGET_PARENT}/{}", unit());
        let wants = f.path(&format!("{TARGET_PARENT}/{BOOT_WANTS}"));
        let alternative = f.path(&format!("{TARGET_PARENT}/alternate"));
        fs::create_dir(&alternative)?;
        symlink(&target, alternative.join(unit()))?;
        symlink(&alternative, &wants)?;
        assert!(enabled_fixture(&f, &parent, &owned).is_err());
        fs::remove_file(&wants)?;
        fs::rename(&alternative, &wants)?;
        let enabled = enabled_fixture(&f, &parent, &owned)?;
        let current = || {
            enabled.current_slot_kind(
                &f.root,
                &paths(),
                f.parent,
                Some(OwnedSlot::Historical(&owned)),
            )
        };
        current()?;
        fs::set_permissions(&wants, fs::Permissions::from_mode(0o777))?;
        assert!(current().is_err());
        assert!(enabled_fixture(&f, &parent, &owned).is_err());
        fs::set_permissions(&wants, fs::Permissions::from_mode(0o755))?;
        let alias = wants.join("other.service");
        fs::hard_link(wants.join(unit()), &alias)?;
        assert!(current().is_err());
        assert!(enabled_fixture(&f, &parent, &owned).is_err());
        fs::remove_file(alias)?;
        // A fresh current observation after removal can qualify the
        // current state; never infer a transient unobserved change solely
        // from timestamp granularity. The replacement below must fail.
        let fresh = enabled_fixture(&f, &parent, &owned)?;
        fs::rename(&wants, &alternative)?;
        fs::create_dir(&wants)?;
        symlink(target, wants.join(unit()))?;
        assert!(
            fresh
                .current_slot_kind(
                    &f.root,
                    &paths(),
                    f.parent,
                    Some(OwnedSlot::Historical(&owned))
                )
                .is_err()
        );
        Ok(())
    }
    #[test]
    fn v257_order_and_optional_vendor_alias_only() {
        let p = paths();
        assert!(!qualified_paths(&p).unwrap());
        for index in [10, 11] {
            let mut with = p.clone();
            with.insert(index, VENDOR_ALIAS.to_owned());
            assert!(qualified_paths(&with).unwrap());
        }
        for index in [0, 9, 12] {
            let mut wrong = p.clone();
            wrong.insert(index, VENDOR_ALIAS.to_owned());
            assert!(qualified_paths(&wrong).is_err());
        }
        let mut wrong = p.clone();
        wrong.swap(0, 1);
        assert!(qualified_paths(&wrong).is_err());
        let mut wrong = p.clone();
        wrong.remove(1);
        assert!(qualified_paths(&wrong).is_err());
        let mut wrong = p;
        wrong[10] = "/usr//lib/systemd/system".to_owned();
        assert!(qualified_paths(&wrong).is_err());
    }
    #[test]
    fn held_missing_suffix_and_actual_local_parent_must_agree() -> Result<()> {
        let f = Fixture::make()?;
        let p = paths();
        let evidence = f.prepare(&p)?;
        // Unrelated protected unit contents do not enter stable hash or get
        // read. Re-scans still qualify their actual metadata.
        fs::write(
            f.path("/usr/lib/systemd/system/unrelated.service"),
            b"arbitrary\x00invalid\xfftext",
        )?;
        fs::set_permissions(
            f.path("/usr/lib/systemd/system/unrelated.service"),
            fs::Permissions::from_mode(0o400),
        )?;
        evidence.current(&f.root, &p, f.parent)?;
        assert_eq!(f.prepare(&p)?.sha256, evidence.sha256);
        let mut changed_parent = f.parent;
        changed_parent.ino ^= 1;
        assert!(LocalSearch::prepare(&f.root, f.owner, &p, &token(), changed_parent).is_err());
        fs::create_dir_all(f.path("/run/systemd/generator"))?;
        assert!(evidence.current(&f.root, &p, f.parent).is_err());
        assert_ne!(f.prepare(&p)?.sha256, evidence.sha256);
        Ok(())
    }
    #[test]
    fn only_exact_owned_successor_at_original_unit_parent_is_admitted() -> Result<()> {
        let f = Fixture::make()?;
        let paths = paths();
        let evidence = f.prepare(&paths)?;
        let leaf = unit();
        let path = f.path(&format!("{TARGET_PARENT}/{leaf}"));
        let parent = File::open(f.path(TARGET_PARENT))?;
        fs::write(&path, b"owned unit bytes")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        let owned = PublishedFile::test_unit(
            &parent,
            native::name(&leaf)?,
            File::open(&path)?,
            b"owned unit bytes",
        )?;
        evidence.current_slot(&f.root, &paths, f.parent, Some(&owned))?;
        assert!(evidence.current(&f.root, &paths, f.parent).is_err());
        let foreign = f.path(&format!("{VENDOR}/{leaf}"));
        fs::write(&foreign, b"owned unit bytes")?;
        assert!(
            evidence
                .current_slot(&f.root, &paths, f.parent, Some(&owned))
                .is_err()
        );
        fs::remove_file(&foreign)?;
        let incoming = f.path(&format!("{VENDOR}/incoming.service"));
        symlink(format!("{TARGET_PARENT}/{leaf}"), &incoming)?;
        assert!(
            evidence
                .current_slot(&f.root, &paths, f.parent, Some(&owned))
                .is_err()
        );
        fs::remove_file(&incoming)?;
        fs::write(&path, b"changed contents")?;
        assert!(
            evidence
                .current_slot(&f.root, &paths, f.parent, Some(&owned))
                .is_err()
        );
        Ok(())
    }
    #[test]
    fn historical_slot_starts_present_and_never_adopts_negative_or_replacement() -> Result<()> {
        use super::super::definition_targets::FileRole;
        let f = Fixture::make()?;
        let paths = paths();
        let negative = f.prepare(&paths)?;
        let leaf = unit();
        let path = f.path(&format!("{TARGET_PARENT}/{leaf}"));
        let parent = File::open(f.path(TARGET_PARENT))?;
        fs::write(&path, b"historical unit bytes")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        let owned = HistoricalFile::test_file(
            &parent,
            FileRole::UnitDefinition,
            native::name(&leaf)?,
            File::open(&path)?,
            b"historical unit bytes",
        )?;
        let historical = LocalSearch::prepare_origin(
            &f.root,
            f.owner,
            &paths,
            &token(),
            f.parent,
            Some(&owned),
        )?;
        assert_ne!(historical.sha256, negative.sha256);
        historical.current_slot_kind(
            &f.root,
            &paths,
            f.parent,
            Some(OwnedSlot::Historical(&owned)),
        )?;
        assert!(historical.current(&f.root, &paths, f.parent).is_err());
        assert!(
            negative
                .current_slot_kind(
                    &f.root,
                    &paths,
                    f.parent,
                    Some(OwnedSlot::Historical(&owned))
                )
                .is_err()
        );
        let foreign = f.path(&format!("{VENDOR}/{leaf}"));
        fs::write(&foreign, b"historical unit bytes")?;
        assert!(
            historical
                .current_slot_kind(
                    &f.root,
                    &paths,
                    f.parent,
                    Some(OwnedSlot::Historical(&owned))
                )
                .is_err()
        );
        fs::remove_file(foreign)?;
        // Actual original file pin cannot be switched to a freshly opened
        // byte-identical replacement at the same historical name.
        fs::rename(&path, f.path(&format!("{TARGET_PARENT}/old")))?;
        fs::write(&path, b"historical unit bytes")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        let replacement = HistoricalFile::test_file(
            &parent,
            FileRole::UnitDefinition,
            native::name(&leaf)?,
            File::open(&path)?,
            b"historical unit bytes",
        )?;
        assert!(
            historical
                .current_slot_kind(
                    &f.root,
                    &paths,
                    f.parent,
                    Some(OwnedSlot::Historical(&owned))
                )
                .is_err()
        );
        assert!(
            historical
                .current_slot_kind(
                    &f.root,
                    &paths,
                    f.parent,
                    Some(OwnedSlot::Historical(&replacement))
                )
                .is_err()
        );
        Ok(())
    }
    #[test]
    fn exact_leaf_and_all_applicable_prefix_type_directories_block() -> Result<()> {
        let f = Fixture::make()?;
        let p = paths();
        let u = unit();
        let candidate = f.path(&format!("{VENDOR}/{u}"));
        symlink("/dev/null", &candidate)?; // exact target blocked without opening /dev
        assert!(f.prepare(&p).is_err());
        fs::remove_file(candidate)?;
        for base in [
            u.as_str(),
            "bundle-service-.service",
            "bundle-.service",
            "service",
        ] {
            for suffix in [".d", ".wants", ".requires", ".upholds"] {
                let candidate = f.path(&format!("{VENDOR}/{base}{suffix}"));
                fs::create_dir(&candidate)?;
                assert!(f.prepare(&p).is_err(), "{base}{suffix}");
                fs::remove_dir(candidate)?;
            }
        }
        f.prepare(&p)?;
        Ok(())
    }
    #[test]
    fn incoming_alias_graph_and_external_chain_fail_closed() -> Result<()> {
        let f = Fixture::make()?;
        let p = paths();
        let a = f.path("/usr/lib/systemd/system/other.service");
        let b = f.path("/usr/lib/systemd/system/next.service");
        symlink("next.service", &a)?;
        fs::write(&b, b"not read")?;
        f.prepare(&p)?;
        fs::remove_file(&b)?;
        symlink(unit(), &b)?;
        assert!(f.prepare(&p).is_err());
        fs::remove_file(&b)?;
        symlink("/some/external/otherwise.service", &b)?;
        assert!(f.prepare(&p).is_err());
        fs::remove_file(&b)?;
        symlink("path/../next.service", &b)?;
        assert!(f.prepare(&p).is_err());
        Ok(())
    }
    #[test]
    fn reverse_dependency_literal_not_unrelated_link_target() -> Result<()> {
        let f = Fixture::make()?;
        let p = paths();
        let dir = f.path("/etc/systemd/system/multi-user.target.wants");
        fs::create_dir(&dir)?;
        let leaf = dir.join(unit());
        symlink("/different.service", &leaf)?;
        assert!(f.prepare(&p).is_err());
        fs::remove_file(leaf)?;
        symlink(format!("../{}", unit()), dir.join("other.service"))?;
        // v257 records other.service, even though its link text names T;
        // an unrelated reverse entry is not an incoming unit alias.
        f.prepare(&p)?;
        fs::remove_file(dir.join("other.service"))?;
        symlink(
            format!("{VENDOR}/unrelated.service"),
            dir.join("other.service"),
        )?;
        f.prepare(&p)?;
        fs::remove_file(dir.join("other.service"))?;
        fs::remove_dir(&dir)?;
        symlink("/unknown/dir", &dir)?;
        assert!(f.prepare(&p).is_err());
        Ok(())
    }
    #[test]
    fn only_exact_usrmerge_alias_and_original_protected_route() -> Result<()> {
        let f = Fixture::make()?;
        let mut p = paths();
        p.insert(11, VENDOR_ALIAS.to_owned());
        assert!(f.prepare(&p).is_err());
        symlink("usr/lib", f.path("/lib"))?;
        symlink(
            "/lib/systemd/system/unrelated.service",
            f.path("/etc/systemd/system/alias.service"),
        )?;
        f.prepare(&paths())?;
        let relative = f.path("/usr/lib/systemd/system/lexical.service");
        symlink(
            "../../../../etc/systemd/system/unrelated.service",
            &relative,
        )?;
        // Canonical vendor spelling stays inside the qualified search
        // path; systemd may resolve the shorter /lib spelling differently.
        f.prepare(&paths())?;
        assert!(f.prepare(&p).is_err());
        fs::remove_file(relative)?;
        let e = f.prepare(&p)?;
        let named = f.path("/usr/lib/systemd/system");
        fs::rename(&named, f.path("/usr/lib/systemd/old"))?;
        fs::create_dir(&named)?;
        assert!(e.current(&f.root, &p, f.parent).is_err());
        fs::remove_file(f.path("/lib"))?;
        symlink("etc", f.path("/lib"))?;
        assert!(f.prepare(&p).is_err());
        Ok(())
    }
    #[test]
    fn strict_path_and_actual_dir_metadata_no_symlink_follow() -> Result<()> {
        assert_eq!(
            normalized_target("/etc/systemd/system/x.wants", "../a.service")?,
            "/etc/systemd/system/a.service"
        );
        assert_eq!(
            normalized_target("/etc/systemd/system", "./a.service")?,
            "/etc/systemd/system/a.service"
        );
        for bad in [
            "",
            "../../../../x.service",
            "a/../x.service",
            "/a/../x.service",
            "a.service/",
            "a\nb.service",
        ] {
            assert!(normalized_target("/etc/systemd/system", bad).is_err());
        }
        let f = Fixture::make()?;
        let p = paths();
        let e = f.prepare(&p)?;
        fs::set_permissions(f.path(VENDOR), fs::Permissions::from_mode(0o777))?;
        assert!(e.current(&f.root, &p, f.parent).is_err());
        fs::set_permissions(f.path(VENDOR), fs::Permissions::from_mode(0o755))?;
        symlink("/arbitrary", f.path("/run"))?;
        assert!(f.prepare(&p).is_err());
        Ok(())
    }
    #[test]
    fn global_inventory_and_child_caps_are_fail_closed() {
        let mut b = ScanBudget {
            entries: MAX_ENTRIES - 1,
            children: MAX_CHILDREN - 1,
        };
        b.entries(1).unwrap();
        b.child().unwrap();
        assert!(b.entries(1).is_err());
        assert!(b.child().is_err());
    }
}
