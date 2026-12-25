//! Narrow merged-/usr host ABI layout. Preserve only confirmed standard
//! root aliases and one optional protected real /usr/lib64 (or its exact
//! alias to /usr/lib). Common directories keep the existing mount footprint;
//! no inferred aliases, arbitrary paths, loader/cache or host config mounts.
use crate::{bwrap, mount};
use bundle_core::Result;
use std::{
    collections::BTreeSet,
    ffi::CStr,
    fmt,
    fs::File,
    io::{self, Read},
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::fs::MetadataExt,
    },
    process::Command,
};

const MAX_WITNESS: usize = 2048;
const MAX_MOUNTINFO: u64 = 8 * 1024 * 1024;
const MAX_MOUNTS: usize = 8192;
const PIN: i32 = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
const PROC: libc::c_long = libc::PROC_SUPER_MAGIC as libc::c_long;
const EXT: libc::c_long = 0x0000ef53;
const BTRFS: libc::c_long = 0x9123683e_u32 as libc::c_long;
const XFS: libc::c_long = 0x58465342;
const F2FS: libc::c_long = 0xf2f52010_u32 as libc::c_long;
const TMPFS: libc::c_long = 0x01021994;

#[derive(Debug)]
pub(super) struct AbiLayoutError {
    kind: &'static str,
    detail: &'static str,
}
type Check<T> = std::result::Result<T, AbiLayoutError>;
impl AbiLayoutError {
    pub(super) fn kind(&self) -> &'static str {
        self.kind
    }
    fn missing(detail: &'static str) -> Self {
        Self {
            kind: "missing",
            detail,
        }
    }
    fn unsupported(detail: &'static str) -> Self {
        Self {
            kind: "unsupported",
            detail,
        }
    }
    fn unknown(detail: &'static str) -> Self {
        Self {
            kind: "unknown",
            detail,
        }
    }
}
impl fmt::Display for AbiLayoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "host ABI layout: {}", self.detail)
    }
}
impl std::error::Error for AbiLayoutError {}
impl From<io::Error> for AbiLayoutError {
    fn from(_: io::Error) -> Self {
        Self::unknown("cannot authenticate fixed ABI layout metadata")
    }
}
fn changed() -> AbiLayoutError {
    AbiLayoutError::unknown("fixed ABI layout changed during observation")
}
fn bad_witness() -> AbiLayoutError {
    AbiLayoutError::unknown("invalid staged ABI layout witness")
}
fn bad_topology() -> AbiLayoutError {
    AbiLayoutError::unknown("invalid genuine mountinfo proof for real /usr/lib64")
}

fn opened(fd: libc::c_long) -> io::Result<File> {
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the opening syscall returned a new owned CLOEXEC descriptor.
    let file = unsafe { File::from_raw_fd(fd as RawFd) };
    if file.as_raw_fd() >= 3 {
        Ok(file)
    } else {
        bwrap::dup_setup(&file)
    }
}
fn open_at(parent: RawFd, name: &CStr, flags: i32) -> io::Result<File> {
    // SAFETY: live dirfd (or AT_FDCWD), terminated fixed component and no create flags.
    opened(unsafe { libc::openat(parent, name.as_ptr(), flags | libc::O_CLOEXEC) }.into())
}
fn open_constrained(parent: &File, name: &CStr, flags: i32, resolve: u64) -> io::Result<File> {
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC) as u64;
    how.resolve = resolve;
    // SAFETY: zeroed unused ABI fields, live descriptor and terminated fixed path.
    opened(unsafe {
        libc::syscall(
            libc::SYS_openat2,
            parent.as_raw_fd(),
            name.as_ptr(),
            &how as *const libc::open_how,
            std::mem::size_of_val(&how),
        )
    })
}
fn link_text(file: &File, limit: usize) -> Check<Vec<u8>> {
    let mut bytes = vec![0; limit];
    // SAFETY: Linux empty path selects the held O_PATH|NOFOLLOW symlink itself.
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
    if n == 0 || n as usize >= limit {
        return Err(AbiLayoutError::unsupported(
            "unexpected fixed ABI symlink target",
        ));
    }
    bytes.truncate(n as usize);
    Ok(bytes)
}

// All ordinary host/staged directory observations are descriptor metadata.
// No statx/mountinfo dependency is introduced for the common aliases.
#[derive(Clone, Copy, Eq, PartialEq)]
struct Stamp {
    dev: u64,
    ino: u64,
    len: u64,
    links: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    mt: i64,
    mt_ns: i64,
    ct: i64,
    ct_ns: i64,
}
impl Stamp {
    fn read(file: &File) -> io::Result<Self> {
        let m = file.metadata()?;
        Ok(Self {
            dev: m.dev(),
            ino: m.ino(),
            len: m.len(),
            links: m.nlink(),
            mode: m.mode(),
            uid: m.uid(),
            gid: m.gid(),
            mt: m.mtime(),
            mt_ns: m.mtime_nsec(),
            ct: m.ctime(),
            ct_ns: m.ctime_nsec(),
        })
    }
    #[allow(clippy::unnecessary_cast)] // stat field widths differ across Linux ABIs.
    fn at(parent: &File, name: &CStr) -> Check<Option<Self>> {
        let mut raw = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: one fixed nofollow leaf below the retained parent. This
        // preclassifies the optional extra dir without opening its data or
        // requesting mount topology for an ordinary alias/absence.
        if unsafe {
            libc::fstatat(
                parent.as_raw_fd(),
                name.as_ptr(),
                raw.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT,
            )
        } != 0
        {
            let error = io::Error::last_os_error();
            return if error.kind() == io::ErrorKind::NotFound {
                Ok(None)
            } else {
                Err(error.into())
            };
        }
        let raw = unsafe { raw.assume_init() };
        Ok(Some(Self {
            dev: raw.st_dev as u64,
            ino: raw.st_ino as u64,
            len: raw.st_size as u64,
            links: raw.st_nlink as u64,
            mode: raw.st_mode as u32,
            uid: raw.st_uid,
            gid: raw.st_gid,
            mt: raw.st_mtime as i64,
            mt_ns: raw.st_mtime_nsec as i64,
            ct: raw.st_ctime as i64,
            ct_ns: raw.st_ctime_nsec as i64,
        }))
    }
    fn directory(self) -> bool {
        self.mode & libc::S_IFMT == libc::S_IFDIR && self.mode & 0o022 == 0
    }
    fn host_dir(self) -> bool {
        self.directory() && self.uid == 0
    }
    fn symlink(self) -> bool {
        self.mode & libc::S_IFMT == libc::S_IFLNK
    }
    fn host_link(self) -> bool {
        self.symlink() && self.uid == 0
    }
    fn same_inode(self, other: Self) -> bool {
        self.dev == other.dev && self.ino == other.ino
    }
    fn mapped_matches(self, mut actual: Self) -> bool {
        // Outer user namespace may map host root/group to overflow IDs.
        // The inode, type/mode, timestamps and all other metadata must match.
        actual.uid = self.uid;
        actual.gid = self.gid;
        actual == self
    }
    fn encode(self) -> String {
        format!(
            "{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}",
            self.dev,
            self.ino,
            self.len,
            self.links,
            self.mode,
            self.uid,
            self.gid,
            self.mt,
            self.mt_ns,
            self.ct,
            self.ct_ns
        )
    }
    fn decode(raw: &str) -> Check<Self> {
        if raw.len() > 256 {
            return Err(bad_witness());
        }
        let mut fields = raw.split(':');
        let mut field = || fields.next().ok_or_else(bad_witness);
        let value = Self {
            dev: field()?.parse().map_err(|_| bad_witness())?,
            ino: field()?.parse().map_err(|_| bad_witness())?,
            len: field()?.parse().map_err(|_| bad_witness())?,
            links: field()?.parse().map_err(|_| bad_witness())?,
            mode: field()?.parse().map_err(|_| bad_witness())?,
            uid: field()?.parse().map_err(|_| bad_witness())?,
            gid: field()?.parse().map_err(|_| bad_witness())?,
            mt: field()?.parse().map_err(|_| bad_witness())?,
            mt_ns: field()?.parse().map_err(|_| bad_witness())?,
            ct: field()?.parse().map_err(|_| bad_witness())?,
            ct_ns: field()?.parse().map_err(|_| bad_witness())?,
        };
        if fields.next().is_some()
            || value.encode() != raw
            || value.mode & !0o177777 != 0
            || !(0..1_000_000_000).contains(&value.mt_ns)
            || !(0..1_000_000_000).contains(&value.ct_ns)
        {
            return Err(bad_witness());
        }
        Ok(value)
    }
    fn decode_dir(raw: &str) -> Check<Self> {
        let value = Self::decode(raw)?;
        if !value.host_dir() {
            return Err(bad_witness());
        }
        Ok(value)
    }
    fn decode_link(raw: &str) -> Check<Self> {
        let value = Self::decode(raw)?;
        if !value.host_link() {
            return Err(bad_witness());
        }
        Ok(value)
    }
}

struct Pin {
    file: File,
    stamp: Stamp,
}
impl Pin {
    fn from_file(file: File) -> Check<Self> {
        Ok(Self {
            stamp: Stamp::read(&file)?,
            file,
        })
    }
    fn root() -> Check<Self> {
        Self::from_file(open_at(libc::AT_FDCWD, c"/", PIN)?)
    }
    fn required(parent: &Pin, name: &CStr) -> Check<Self> {
        Self::optional(parent, name)?
            .ok_or_else(|| AbiLayoutError::missing("required real /usr ABI directory is absent"))
    }
    fn optional(parent: &Pin, name: &CStr) -> Check<Option<Self>> {
        match open_at(parent.file.as_raw_fd(), name, PIN) {
            Ok(file) => Ok(Some(Self::from_file(file)?)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                // Only genuine twice ENOENT qualifies as absence. O_PATH
                // NOFOLLOW pins a dangling last symlink, not an absence.
                match open_at(parent.file.as_raw_fd(), name, PIN) {
                    Err(again) if again.kind() == io::ErrorKind::NotFound => Ok(None),
                    Ok(_) => Err(changed()),
                    Err(error) => Err(error.into()),
                }
            }
            Err(error) => Err(error.into()),
        }
    }
    fn check_fd(&self) -> Check<()> {
        if Stamp::read(&self.file)? != self.stamp {
            return Err(changed());
        }
        Ok(())
    }
    fn check_root(&self) -> Check<()> {
        self.check_fd()?;
        if Self::root()?.stamp != self.stamp {
            return Err(changed());
        }
        Ok(())
    }
    fn check(&self, parent: &Pin, name: &CStr) -> Check<()> {
        self.check_fd()?;
        if Self::optional(parent, name)?.is_none_or(|pin| pin.stamp != self.stamp) {
            return Err(changed());
        }
        Ok(())
    }
    fn host_directory(&self) -> Check<()> {
        if !self.stamp.host_dir() {
            return Err(AbiLayoutError::unsupported(
                "expected real protected root-owned ABI directories",
            ));
        }
        Ok(())
    }
    fn staged_directory(&self, expected: Stamp) -> Check<()> {
        if !self.stamp.directory() || !expected.host_dir() || !expected.mapped_matches(self.stamp) {
            return Err(bad_witness());
        }
        Ok(())
    }
}
fn absent(parent: &Pin, name: &CStr) -> Check<()> {
    if Pin::optional(parent, name)?.is_some() {
        return Err(changed());
    }
    Ok(())
}
// These paths are fixed literals composed solely of validated aliases. The
// IN_ROOT resolution also handles an exact absolute /usr/lib64 symlink in
// the private outer root, never magic links or an arbitrary caller path.
fn resolved(root: &Pin, name: &CStr, expected: &Pin) -> Check<()> {
    let file = open_constrained(
        &root.file,
        name,
        libc::O_PATH | libc::O_DIRECTORY,
        libc::RESOLVE_IN_ROOT | libc::RESOLVE_NO_MAGICLINKS,
    )?;
    if Stamp::read(&file)? != expected.stamp {
        return Err(changed());
    }
    expected.check_fd()
}
fn ro_bind_pin(command: &mut Command, pin: &Pin, target: &'static str) -> Result<()> {
    pin.check_fd()?;
    let setup = bwrap::dup_setup(&pin.file)?;
    command
        .arg("--ro-bind-fd")
        .arg(setup.as_raw_fd().to_string())
        .arg(target);
    mount::inherit(command, setup);
    Ok(())
}

struct Common {
    root: Pin,
    usr: Pin,
    bin: Pin,
    lib: Pin,
    share: Pin,
}
impl Common {
    fn read(expected: Option<&Witness>) -> Check<Self> {
        let root = Pin::root()?;
        if expected.is_some() {
            if !root.stamp.directory() {
                return Err(bad_witness());
            }
        } else {
            root.host_directory()?;
        }
        let usr = Pin::required(&root, c"usr")?;
        if let Some(witness) = expected {
            usr.staged_directory(witness.usr)?;
        } else {
            usr.host_directory()?;
        }
        // Do not descend beneath an unverified /usr or root object.
        let bin = Pin::required(&usr, c"bin")?;
        let lib = Pin::required(&usr, c"lib")?;
        let share = Pin::required(&usr, c"share")?;
        if let Some(witness) = expected {
            bin.staged_directory(witness.bin)?;
            lib.staged_directory(witness.lib)?;
            share.staged_directory(witness.share)?;
        } else {
            for pin in [&bin, &lib, &share] {
                pin.host_directory()?;
            }
        }
        let common = Self {
            root,
            usr,
            bin,
            lib,
            share,
        };
        common.check()?;
        Ok(common)
    }
    fn read_host() -> Check<Self> {
        Self::read(None)
    }
    fn read_staged(witness: &Witness) -> Check<Self> {
        Self::read(Some(witness))
    }
    fn check(&self) -> Check<()> {
        self.root.check_root()?;
        self.usr.check(&self.root, c"usr")?;
        self.bin.check(&self.usr, c"bin")?;
        self.lib.check(&self.usr, c"lib")?;
        self.share.check(&self.usr, c"share")?;
        self.usr.check(&self.root, c"usr")?;
        self.root.check_root()
    }
    fn independent_extra(&self, extra: &Pin) -> Check<()> {
        if [&self.root, &self.usr, &self.bin, &self.lib, &self.share]
            .iter()
            .any(|pin| pin.stamp.same_inode(extra.stamp))
        {
            return Err(AbiLayoutError::unsupported(
                "/usr/lib64 is not a distinct real ABI directory",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Target {
    Bin,
    Lib,
    Lib64,
}
impl Target {
    fn code(self) -> &'static str {
        match self {
            Self::Bin => "bin",
            Self::Lib => "lib",
            Self::Lib64 => "lib64",
        }
    }
    fn path(self) -> &'static str {
        match self {
            Self::Bin => "usr/bin",
            Self::Lib => "usr/lib",
            Self::Lib64 => "usr/lib64",
        }
    }
    fn absolute(self) -> &'static str {
        match self {
            Self::Bin => "/usr/bin",
            Self::Lib => "/usr/lib",
            Self::Lib64 => "/usr/lib64",
        }
    }
    fn decode(raw: &str) -> Check<Option<Self>> {
        match raw {
            "none" => Ok(None),
            "bin" => Ok(Some(Self::Bin)),
            "lib" => Ok(Some(Self::Lib)),
            "lib64" => Ok(Some(Self::Lib64)),
            _ => Err(bad_witness()),
        }
    }
    fn host_text(raw: &[u8]) -> Check<(Self, bool)> {
        for target in [Self::Bin, Self::Lib, Self::Lib64] {
            if raw == target.path().as_bytes() {
                return Ok((target, false));
            }
            if raw == target.absolute().as_bytes() {
                return Ok((target, true));
            }
        }
        Err(AbiLayoutError::unsupported(
            "unsupported root ABI alias; expected an exact merged-/usr link",
        ))
    }
}
fn allowed_root(index: usize, target: Option<Target>) -> bool {
    matches!(
        (index, target),
        (_, None)
            | (0, Some(Target::Bin))
            | (1, Some(Target::Lib))
            | (2, Some(Target::Lib | Target::Lib64))
    )
}
const ROOT_NAMES: [&CStr; 3] = [c"bin", c"lib", c"lib64"];
const ROOT_PATHS: [&str; 3] = ["/bin", "/lib", "/lib64"];
struct RootAlias {
    pin: Option<Pin>,
    target: Option<Target>,
    absolute: bool,
}
impl RootAlias {
    fn host(root: &Pin, index: usize) -> Check<Self> {
        match Pin::optional(root, ROOT_NAMES[index])? {
            None => Ok(Self {
                pin: None,
                target: None,
                absolute: false,
            }),
            Some(pin) => {
                if !pin.stamp.host_link() {
                    return Err(AbiLayoutError::unsupported(
                        "expected merged-/usr root ABI aliases, not legacy real directories",
                    ));
                }
                let (target, absolute) = Target::host_text(&link_text(&pin.file, 64)?)?;
                if !allowed_root(index, Some(target)) {
                    return Err(AbiLayoutError::unsupported(
                        "unsupported root ABI alias target",
                    ));
                }
                Ok(Self {
                    pin: Some(pin),
                    target: Some(target),
                    absolute,
                })
            }
        }
    }
    fn staged(root: &Pin, index: usize, target: Option<Target>) -> Check<Self> {
        if !allowed_root(index, target) {
            return Err(bad_witness());
        }
        let pin = Pin::optional(root, ROOT_NAMES[index])?;
        match (&pin, target) {
            (None, None) => {}
            (Some(pin), Some(target))
                if pin.stamp.symlink() && link_text(&pin.file, 64)? == target.path().as_bytes() => {
            }
            _ => return Err(bad_witness()),
        }
        Ok(Self {
            pin,
            target,
            absolute: false,
        })
    }
    fn check(
        &self,
        common: &Common,
        extra: &Lib64,
        index: usize,
        resolve_alias: bool,
    ) -> Check<()> {
        match (&self.pin, self.target) {
            (None, None) => absent(&common.root, ROOT_NAMES[index]),
            (Some(pin), Some(target)) => {
                pin.check(&common.root, ROOT_NAMES[index])?;
                let raw = if self.absolute {
                    target.absolute()
                } else {
                    target.path()
                };
                if link_text(&pin.file, 64)? != raw.as_bytes() {
                    return Err(changed());
                }
                let expected = match target {
                    Target::Bin => &common.bin,
                    Target::Lib => &common.lib,
                    Target::Lib64 => extra
                        .resolved(common)
                        .ok_or_else(|| AbiLayoutError::unsupported("dangling /lib64 ABI alias"))?,
                };
                if resolve_alias {
                    resolved(&common.root, ROOT_NAMES[index], expected)?;
                } else {
                    expected.check_fd()?;
                }
                if link_text(&pin.file, 64)? != raw.as_bytes() {
                    return Err(changed());
                }
                pin.check(&common.root, ROOT_NAMES[index])
            }
            _ => Err(bad_witness()),
        }
    }
    fn append(&self, command: &mut Command, index: usize) {
        if let Some(target) = self.target {
            command.args(["--symlink", target.path(), ROOT_PATHS[index]]);
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum LibAlias {
    Relative,
    Absolute,
}
impl LibAlias {
    fn raw(self) -> &'static str {
        match self {
            Self::Relative => "lib",
            Self::Absolute => "/usr/lib",
        }
    }
    fn code(self) -> &'static str {
        match self {
            Self::Relative => "rel",
            Self::Absolute => "abs",
        }
    }
    fn read(raw: &[u8]) -> Check<Self> {
        match raw {
            b"lib" => Ok(Self::Relative),
            b"/usr/lib" => Ok(Self::Absolute),
            _ => Err(AbiLayoutError::unsupported(
                "unsupported /usr/lib64 ABI symlink target",
            )),
        }
    }
}
#[derive(Clone, Copy)]
enum LibWitness {
    Absent,
    Alias(LibAlias, Stamp),
    Directory(Stamp),
}
impl LibWitness {
    fn encode(self) -> String {
        match self {
            Self::Absent => "none".to_owned(),
            Self::Alias(alias, stamp) => format!("{}:{}", alias.code(), stamp.encode()),
            Self::Directory(stamp) => format!("dir:{}", stamp.encode()),
        }
    }
    fn decode(raw: &str) -> Check<Self> {
        if raw == "none" {
            return Ok(Self::Absent);
        }
        let (kind, stamp) = raw.split_once(':').ok_or_else(bad_witness)?;
        match kind {
            "rel" => Ok(Self::Alias(LibAlias::Relative, Stamp::decode_link(stamp)?)),
            "abs" => Ok(Self::Alias(LibAlias::Absolute, Stamp::decode_link(stamp)?)),
            "dir" => Ok(Self::Directory(Stamp::decode_dir(stamp)?)),
            _ => Err(bad_witness()),
        }
    }
}
struct Witness {
    usr: Stamp,
    bin: Stamp,
    lib: Stamp,
    share: Stamp,
    roots: [Option<Target>; 3],
    extra: LibWitness,
}
impl Witness {
    fn encode(&self) -> String {
        format!(
            "abi-layout/v1;{};{};{};{};{};{};{};{}",
            self.usr.encode(),
            self.bin.encode(),
            self.lib.encode(),
            self.share.encode(),
            self.roots[0].map_or("none", Target::code),
            self.roots[1].map_or("none", Target::code),
            self.roots[2].map_or("none", Target::code),
            self.extra.encode()
        )
    }
    fn decode(raw: &str) -> Check<Self> {
        if raw.len() > MAX_WITNESS || !raw.is_ascii() {
            return Err(bad_witness());
        }
        let mut fields = raw.split(';');
        if fields.next() != Some("abi-layout/v1") {
            return Err(bad_witness());
        }
        let mut field = || fields.next().ok_or_else(bad_witness);
        let value = Self {
            usr: Stamp::decode_dir(field()?)?,
            bin: Stamp::decode_dir(field()?)?,
            lib: Stamp::decode_dir(field()?)?,
            share: Stamp::decode_dir(field()?)?,
            roots: [
                Target::decode(field()?)?,
                Target::decode(field()?)?,
                Target::decode(field()?)?,
            ],
            extra: LibWitness::decode(field()?)?,
        };
        if fields.next().is_some()
            || value.encode() != raw
            || !value
                .roots
                .iter()
                .enumerate()
                .all(|(i, target)| allowed_root(i, *target))
            || (value.roots[2] == Some(Target::Lib64) && matches!(value.extra, LibWitness::Absent))
        {
            return Err(bad_witness());
        }
        Ok(value)
    }
}

// Conditional native extra-directory topology support. Statx/mountinfo are
// intentionally not invoked for the common merged-/usr alias-only layout.
#[derive(Clone, Copy, Eq, PartialEq)]
struct MountId {
    dev: u64,
    ino: u64,
    mount: u64,
    kind: u32,
}
impl MountId {
    fn read(file: &File) -> Check<Self> {
        let mut raw = MaybeUninit::<libc::statx>::zeroed();
        let mask = libc::STATX_MNT_ID | libc::STATX_INO | libc::STATX_TYPE;
        // SAFETY: metadata-only statx of the actual retained FD.
        if unsafe {
            libc::statx(
                file.as_raw_fd(),
                c"".as_ptr(),
                libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
                mask,
                raw.as_mut_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error().into());
        }
        let raw = unsafe { raw.assume_init() };
        if raw.stx_mask & mask != mask {
            return Err(AbiLayoutError::unknown(
                "kernel mount identity unavailable for real /usr/lib64",
            ));
        }
        Ok(Self {
            dev: libc::makedev(raw.stx_dev_major, raw.stx_dev_minor),
            ino: raw.stx_ino,
            mount: raw.stx_mnt_id,
            kind: u32::from(raw.stx_mode) & libc::S_IFMT,
        })
    }
}
fn fs_kind(file: &File) -> Check<libc::c_long> {
    let mut raw = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: successful fstatfs initializes the supplied struct.
    if unsafe { libc::fstatfs(file.as_raw_fd(), raw.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(unsafe { raw.assume_init() }.f_type as libc::c_long)
}
fn require_proc(file: &File, mount: Option<u64>, kind: u32) -> Check<MountId> {
    let id = MountId::read(file)?;
    if id.kind != kind || mount.is_some_and(|m| m != id.mount) || fs_kind(file)? != PROC {
        return Err(AbiLayoutError::unknown(
            "cannot authenticate procfs mountinfo for real /usr/lib64",
        ));
    }
    Ok(id)
}
fn decimal(raw: &[u8]) -> Check<u64> {
    if raw.is_empty()
        || raw.len() > 20
        || (raw.len() > 1 && raw[0] == b'0')
        || !raw.iter().all(u8::is_ascii_digit)
    {
        return Err(AbiLayoutError::unknown("invalid mountinfo identity"));
    }
    std::str::from_utf8(raw)
        .map_err(|_| bad_topology())?
        .parse()
        .map_err(|_| bad_topology())
}
fn proc_number(raw: &[u8]) -> Check<std::ffi::CString> {
    if !(1..=i32::MAX as u64).contains(&decimal(raw)?) {
        return Err(bad_topology());
    }
    std::ffi::CString::new(raw).map_err(|_| bad_topology())
}
fn mountinfo(root: &Pin) -> Check<Vec<u8>> {
    current_task_mountinfo(root).map_err(|error| {
        if error.kind() == "missing" {
            AbiLayoutError::unknown("current-task procfs mountinfo unavailable for real /usr/lib64")
        } else {
            error
        }
    })
}
fn current_task_mountinfo(root: &Pin) -> Check<Vec<u8>> {
    root.check_root()?;
    let proc = Pin::required(root, c"proc")
        .map_err(|_| AbiLayoutError::unknown("genuine procfs unavailable for real /usr/lib64"))?;
    let proc_id = require_proc(&proc.file, None, libc::S_IFDIR)?;
    let mount = Some(proc_id.mount);
    let self_link = Pin::required(&proc, c"self")?;
    let thread_link = Pin::required(&proc, c"thread-self")?;
    let self_id = require_proc(&self_link.file, mount, libc::S_IFLNK)?;
    let thread_link_id = require_proc(&thread_link.file, mount, libc::S_IFLNK)?;
    let number = link_text(&self_link.file, 64)?;
    let pid = proc_number(&number)?;
    // The genuine kernel thread-self is this invoking task, including if
    // procfs presents an outer PID namespace. Never use the process leader's
    // mountinfo to authorize a different thread's mount namespace.
    let thread_raw = link_text(&thread_link.file, 64)?;
    let prefix = [pid.to_bytes(), b"/task/"].concat();
    let tid = proc_number(
        thread_raw
            .strip_prefix(prefix.as_slice())
            .ok_or_else(bad_topology)?,
    )?;
    let process = Pin::required(&proc, &pid)?;
    let tasks = Pin::required(&process, c"task")?;
    let thread = Pin::required(&tasks, &tid)?;
    let process_id = require_proc(&process.file, mount, libc::S_IFDIR)?;
    let tasks_id = require_proc(&tasks.file, mount, libc::S_IFDIR)?;
    let thread_id = require_proc(&thread.file, mount, libc::S_IFDIR)?;
    let actual = open_at(
        proc.file.as_raw_fd(),
        c"self",
        libc::O_PATH | libc::O_DIRECTORY,
    )?;
    let current_thread = open_at(
        proc.file.as_raw_fd(),
        c"thread-self",
        libc::O_PATH | libc::O_DIRECTORY,
    )?;
    if require_proc(&actual, mount, libc::S_IFDIR)? != process_id
        || require_proc(&current_thread, mount, libc::S_IFDIR)? != thread_id
    {
        return Err(changed());
    }
    // Classify the genuine current task's regular procfs file before data
    // open; the constrained literal child cannot cross a mount/follow a link.
    let observed = Pin::required(&thread, c"mountinfo")?;
    let observed_id = require_proc(&observed.file, mount, libc::S_IFREG)?;
    let file = open_constrained(
        &thread.file,
        c"mountinfo",
        libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW,
        libc::RESOLVE_BENEATH
            | libc::RESOLVE_NO_XDEV
            | libc::RESOLVE_NO_SYMLINKS
            | libc::RESOLVE_NO_MAGICLINKS,
    )?;
    if require_proc(&file, mount, libc::S_IFREG)? != observed_id {
        return Err(changed());
    }
    let mut bytes = Vec::new();
    (&file).take(MAX_MOUNTINFO + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_MOUNTINFO || bytes.is_empty() || !bytes.ends_with(b"\n") {
        return Err(bad_topology());
    }
    // Authenticate both links and the numeric task chain again, using the
    // stable procfs mount/type/inode identities (not incidental dir times).
    let again = Pin::required(&proc, c"self")?;
    let thread_again = Pin::required(&proc, c"thread-self")?;
    let latest = Pin::required(&thread, c"mountinfo")?;
    let fresh_proc = Pin::required(root, c"proc")?;
    let fresh_process = Pin::required(&proc, &pid)?;
    let fresh_tasks = Pin::required(&process, c"task")?;
    let fresh_thread = Pin::required(&tasks, &tid)?;
    let fresh_self = open_at(
        proc.file.as_raw_fd(),
        c"self",
        libc::O_PATH | libc::O_DIRECTORY,
    )?;
    let fresh_current_thread = open_at(
        proc.file.as_raw_fd(),
        c"thread-self",
        libc::O_PATH | libc::O_DIRECTORY,
    )?;
    if require_proc(&again.file, mount, libc::S_IFLNK)? != self_id
        || link_text(&again.file, 64)? != number
        || link_text(&self_link.file, 64)? != number
        || require_proc(&thread_again.file, mount, libc::S_IFLNK)? != thread_link_id
        || link_text(&thread_again.file, 64)? != thread_raw
        || link_text(&thread_link.file, 64)? != thread_raw
        || require_proc(&latest.file, mount, libc::S_IFREG)? != observed_id
        || require_proc(&file, mount, libc::S_IFREG)? != observed_id
        || require_proc(&actual, mount, libc::S_IFDIR)? != process_id
        || require_proc(&current_thread, mount, libc::S_IFDIR)? != thread_id
        || require_proc(&fresh_proc.file, None, libc::S_IFDIR)? != proc_id
        || require_proc(&fresh_process.file, mount, libc::S_IFDIR)? != process_id
        || require_proc(&fresh_tasks.file, mount, libc::S_IFDIR)? != tasks_id
        || require_proc(&fresh_thread.file, mount, libc::S_IFDIR)? != thread_id
        || require_proc(&fresh_self, mount, libc::S_IFDIR)? != process_id
        || require_proc(&fresh_current_thread, mount, libc::S_IFDIR)? != thread_id
    {
        return Err(changed());
    }
    root.check_root()?;
    Ok(bytes)
}

fn decoded_path(raw: &[u8]) -> Check<Vec<u8>> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\\' {
            out.push(match raw.get(i..i + 4).ok_or_else(bad_topology)? {
                b"\\040" => b' ',
                b"\\011" => b'\t',
                b"\\012" => b'\n',
                b"\\134" => b'\\',
                _ => return Err(bad_topology()),
            });
            i += 4;
        } else {
            if raw[i] < b' ' {
                return Err(bad_topology());
            }
            out.push(raw[i]);
            i += 1;
        }
    }
    if out.len() > 4096
        || !out.starts_with(b"/")
        || (out != b"/"
            && out[1..]
                .split(|b| *b == b'/')
                .any(|p| p.is_empty() || p == b"." || p == b".." || p.len() > 255))
    {
        return Err(bad_topology());
    }
    Ok(out)
}
fn mount_dev(raw: &[u8]) -> Check<u64> {
    let mut fields = raw.split(|b| *b == b':');
    let major: u32 = decimal(fields.next().ok_or_else(bad_topology)?)?
        .try_into()
        .map_err(|_| bad_topology())?;
    let minor: u32 = decimal(fields.next().ok_or_else(bad_topology)?)?
        .try_into()
        .map_err(|_| bad_topology())?;
    if fields.next().is_some() {
        return Err(bad_topology());
    }
    let dev = libc::makedev(major, minor);
    if libc::major(dev) != major || libc::minor(dev) != minor {
        return Err(bad_topology());
    }
    Ok(dev)
}
fn native_type(kind: &[u8], magic: libc::c_long) -> bool {
    matches!(
        (kind, magic),
        (b"ext2" | b"ext3" | b"ext4", EXT)
            | (b"btrfs", BTRFS)
            | (b"xfs", XFS)
            | (b"f2fs", F2FS)
            | (b"tmpfs", TMPFS)
    )
}
#[derive(Eq, PartialEq)]
struct ExtraMount {
    root: MountId,
    usr: MountId,
    extra: MountId,
    row: Vec<u8>,
}
impl ExtraMount {
    fn read(common: &Common, extra: &Pin, staged: bool, before_pin: Option<&[u8]>) -> Check<Self> {
        common.check()?;
        extra.check(&common.usr, c"lib64")?;
        common.independent_extra(extra)?;
        let magic = fs_kind(&extra.file)?;
        if !matches!(magic, EXT | BTRFS | XFS | F2FS | TMPFS) {
            return Err(AbiLayoutError::unsupported(
                "real /usr/lib64 requires a supported native filesystem",
            ));
        }
        // On initial selection the first topology was obtained before the
        // actual extra directory pin. Every later full recheck also brackets
        // the actual held/name and mount ID proof with exact row observations.
        let prior = match before_pin {
            Some(bytes) => std::borrow::Cow::Borrowed(bytes),
            None => std::borrow::Cow::Owned(mountinfo(&common.root)?),
        };
        let root = MountId::read(&common.root.file)?;
        let usr = MountId::read(&common.usr.file)?;
        let actual = MountId::read(&extra.file)?;
        if actual.dev != extra.stamp.dev
            || actual.ino != extra.stamp.ino
            || actual.kind != libc::S_IFDIR
        {
            return Err(changed());
        }
        // A separately mounted real lib64 could be a bind of an entire
        // native filesystem rooted elsewhere (even with mountinfo root '/').
        // This narrow feature adds only an actual child on the already
        // observed /usr mount; never a new filesystem or bind-mount root.
        if actual.mount != usr.mount {
            return Err(AbiLayoutError::unsupported(
                "real /usr/lib64 must be on the same mount as /usr",
            ));
        }
        let row = Self::row(&prior, root, usr, actual, magic, staged)?;
        common.check()?;
        extra.check(&common.usr, c"lib64")?;
        let current = mountinfo(&common.root)?;
        if Self::row(&current, root, usr, actual, magic, staged)? != row {
            return Err(changed());
        }
        common.check()?;
        extra.check(&common.usr, c"lib64")?;
        if MountId::read(&common.root.file)? != root
            || MountId::read(&common.usr.file)? != usr
            || MountId::read(&extra.file)? != actual
            || fs_kind(&extra.file)? != magic
        {
            return Err(changed());
        }
        Ok(Self {
            root,
            usr,
            extra: actual,
            row,
        })
    }
    fn row(
        bytes: &[u8],
        root: MountId,
        usr: MountId,
        actual: MountId,
        magic: libc::c_long,
        staged: bool,
    ) -> Check<Vec<u8>> {
        if bytes.is_empty() || bytes.len() as u64 > MAX_MOUNTINFO || !bytes.ends_with(b"\n") {
            return Err(bad_topology());
        }
        if actual.mount != usr.mount {
            return Err(AbiLayoutError::unsupported(
                "real /usr/lib64 must be on the same mount as /usr",
            ));
        }
        let mut ids = BTreeSet::new();
        let mut selected = None;
        let mut counts = [0usize; 2];
        for line in bytes[..bytes.len() - 1].split(|b| *b == b'\n') {
            if line.is_empty() || line.len() > 64 * 1024 || ids.len() >= MAX_MOUNTS {
                return Err(bad_topology());
            }
            let f: Vec<_> = line.split(|b| *b == b' ').collect();
            if f.len() < 10 || f.len() > 512 || f.iter().any(|p| p.is_empty()) {
                return Err(bad_topology());
            }
            // The separator is the first '-' in the optional-field region.
            // A later mount source may itself be '-' on a valid unrelated row.
            let dash = f[6..]
                .iter()
                .position(|p| *p == b"-")
                .ok_or_else(bad_topology)?
                + 6;
            if dash + 4 != f.len() {
                return Err(bad_topology());
            }
            let id = decimal(f[0])?;
            let parent = decimal(f[1])?;
            if id == 0 || parent == 0 || !ids.insert(id) {
                return Err(bad_topology());
            }
            let dev = mount_dev(f[2])?;
            let _ = decoded_path(f[3])?;
            let target = decoded_path(f[4])?;
            if target == b"/usr/lib64" || target.starts_with(b"/usr/lib64/") {
                return Err(AbiLayoutError::unsupported(
                    "separate or nested mounts at real /usr/lib64 are unsupported",
                ));
            }
            for (i, (path, expected)) in [
                (b"/".as_slice(), root.mount),
                (b"/usr".as_slice(), usr.mount),
            ]
            .into_iter()
            .enumerate()
            {
                if target == path {
                    counts[i] += 1;
                    if counts[i] != 1 || id != expected {
                        return Err(AbiLayoutError::unsupported("shadowed ABI mount path"));
                    }
                }
            }
            if id != actual.mount {
                continue;
            }
            // Mount ID binds this actual FD to the selected mountinfo row.
            // Btrfs inode st_dev may identify a subvolume rather than the
            // superblock device in mountinfo. Preserve both exact witnesses
            // without claiming those separate device numbers must agree.
            if selected.is_some()
                || (magic != BTRFS && dev != actual.dev)
                || !native_type(f[dash + 1], magic)
            {
                return Err(changed());
            }
            let expected_target: &[u8] = if usr.mount == root.mount {
                b"/"
            } else {
                b"/usr"
            };
            if target != expected_target {
                return Err(changed());
            }
            if staged {
                let ro_count = f[5]
                    .split(|b| *b == b',')
                    .filter(|opt| *opt == b"ro")
                    .count();
                if ro_count != 1 || f[5].split(|b| *b == b',').any(|opt| opt == b"rw") {
                    return Err(AbiLayoutError::unknown(
                        "staged real /usr/lib64 is not read-only",
                    ));
                }
            }
            selected = Some(line.to_vec());
        }
        let row = selected.ok_or_else(|| {
            AbiLayoutError::unknown("missing exact real /usr/lib64 mountinfo record")
        })?;
        if counts[0] != 1 || counts[1] != (if usr.mount == root.mount { 0 } else { 1 }) {
            return Err(AbiLayoutError::unknown(
                "incomplete fixed ABI mount ancestry",
            ));
        }
        Ok(row)
    }
}

enum Lib64 {
    Absent,
    Alias(Pin, LibAlias),
    Directory(Pin, ExtraMount),
}
impl Lib64 {
    fn classified(common: &Common) -> Check<(Option<Pin>, Option<Vec<u8>>)> {
        let before = Stamp::at(&common.usr.file, c"lib64")?;
        let topology = if before.is_some_and(Stamp::directory) {
            Some(mountinfo(&common.root)?)
        } else {
            None
        };
        let pin = Pin::optional(&common.usr, c"lib64")?;
        if pin.as_ref().map(|pin| pin.stamp) != before {
            return Err(changed());
        }
        Ok((pin, topology))
    }
    fn read_host(common: &Common) -> Check<Self> {
        let (pin, topology) = Self::classified(common)?;
        match pin {
            None => Ok(Self::Absent),
            Some(pin) if pin.stamp.host_link() => {
                let alias = LibAlias::read(&link_text(&pin.file, 64)?)?;
                Ok(Self::Alias(pin, alias))
            }
            Some(pin) => {
                pin.host_directory()?;
                let topology = ExtraMount::read(
                    common,
                    &pin,
                    false,
                    Some(topology.as_deref().ok_or_else(changed)?),
                )?;
                Ok(Self::Directory(pin, topology))
            }
        }
    }
    fn read_staged(common: &Common, expected: LibWitness) -> Check<Self> {
        let (pin, topology) = Self::classified(common)?;
        match (pin, expected) {
            (None, LibWitness::Absent) => Ok(Self::Absent),
            (Some(pin), LibWitness::Alias(alias, stamp)) => {
                if !pin.stamp.symlink()
                    || !stamp.mapped_matches(pin.stamp)
                    || link_text(&pin.file, 64)? != alias.raw().as_bytes()
                {
                    return Err(bad_witness());
                }
                Ok(Self::Alias(pin, alias))
            }
            (Some(pin), LibWitness::Directory(stamp)) => {
                pin.staged_directory(stamp)?;
                let topology = ExtraMount::read(
                    common,
                    &pin,
                    true,
                    Some(topology.as_deref().ok_or_else(changed)?),
                )?;
                Ok(Self::Directory(pin, topology))
            }
            _ => Err(bad_witness()),
        }
    }
    fn check_metadata(&self, common: &Common) -> Check<()> {
        match self {
            Self::Absent => absent(&common.usr, c"lib64"),
            Self::Alias(pin, alias) => {
                pin.check(&common.usr, c"lib64")?;
                if link_text(&pin.file, 64)? != alias.raw().as_bytes() {
                    return Err(changed());
                }
                common.lib.check_fd()?;
                if link_text(&pin.file, 64)? != alias.raw().as_bytes() {
                    return Err(changed());
                }
                pin.check(&common.usr, c"lib64")
            }
            Self::Directory(pin, _) => {
                pin.check(&common.usr, c"lib64")?;
                common.independent_extra(pin)
            }
        }
    }
    fn check_full(&self, common: &Common, staged: bool) -> Check<()> {
        match self {
            Self::Alias(_, _) => resolved(&common.root, c"usr/lib64", &common.lib)?,
            Self::Directory(pin, expected) => {
                if ExtraMount::read(common, pin, staged, None)? != *expected {
                    return Err(changed());
                }
            }
            Self::Absent => {}
        }
        Ok(())
    }
    fn resolved<'a>(&'a self, common: &'a Common) -> Option<&'a Pin> {
        match self {
            Self::Absent => None,
            Self::Alias(_, _) => Some(&common.lib),
            Self::Directory(pin, _) => Some(pin),
        }
    }
    fn witness(&self) -> LibWitness {
        match self {
            Self::Absent => LibWitness::Absent,
            Self::Alias(pin, kind) => LibWitness::Alias(*kind, pin.stamp),
            Self::Directory(pin, _) => LibWitness::Directory(pin.stamp),
        }
    }
    fn category(&self) -> &'static str {
        match self {
            Self::Absent => "usr_lib64_absent",
            Self::Alias(_, _) => "usr_lib64_alias",
            Self::Directory(_, _) => "usr_lib64_directory",
        }
    }
}
struct Layout {
    common: Common,
    roots: [RootAlias; 3],
    extra: Lib64,
}
impl Layout {
    fn check_metadata(&self) -> Check<()> {
        self.common.check()?;
        self.extra.check_metadata(&self.common)?;
        for (i, alias) in self.roots.iter().enumerate() {
            alias.check(&self.common, &self.extra, i, false)?;
        }
        self.extra.check_metadata(&self.common)?;
        self.common.check()
    }
    fn check_full(&self, staged: bool) -> Check<()> {
        self.check_metadata()?;
        self.extra.check_full(&self.common, staged)?;
        for (i, alias) in self.roots.iter().enumerate() {
            alias.check(&self.common, &self.extra, i, true)?;
        }
        self.check_metadata()
    }
}

pub(super) struct HostAbiLayout(Layout);
impl HostAbiLayout {
    pub(super) fn open() -> Check<Self> {
        let common = Common::read_host()?;
        let extra = Lib64::read_host(&common)?;
        let roots = [
            RootAlias::host(&common.root, 0)?,
            RootAlias::host(&common.root, 1)?,
            RootAlias::host(&common.root, 2)?,
        ];
        let layout = Layout {
            common,
            roots,
            extra,
        };
        layout.check_full(false)?;
        Ok(Self(layout))
    }
    pub(super) fn encode(&self) -> String {
        let common = &self.0.common;
        Witness {
            usr: common.usr.stamp,
            bin: common.bin.stamp,
            lib: common.lib.stamp,
            share: common.share.stamp,
            roots: [
                self.0.roots[0].target,
                self.0.roots[1].target,
                self.0.roots[2].target,
            ],
            extra: self.0.extra.witness(),
        }
        .encode()
    }
    pub(super) fn category(&self) -> &'static str {
        self.0.extra.category()
    }
    pub(super) fn recheck(&self) -> Result<()> {
        Ok(self.0.check_full(false)?)
    }
    pub(super) fn recheck_metadata(&self) -> Result<()> {
        Ok(self.0.check_metadata()?)
    }
    pub(super) fn outer(&self, command: &mut Command) -> Result<()> {
        self.recheck_metadata()?;
        // The whole original, previously mounted /usr footprint is kept
        // read-only for the host driver. Its lib64 alias/dir is already real;
        // never try to synthesize a path beneath that read-only host mount.
        ro_bind_pin(command, &self.0.common.usr, "/usr")?;
        for (i, alias) in self.0.roots.iter().enumerate() {
            alias.append(command, i);
        }
        Ok(())
    }
}

pub(super) struct StagedAbiLayout(Layout);
impl StagedAbiLayout {
    pub(super) fn open(raw: &str) -> Result<Self> {
        let witness = Witness::decode(raw)?;
        let common = Common::read_staged(&witness)?;
        let extra = Lib64::read_staged(&common, witness.extra)?;
        let roots = [
            RootAlias::staged(&common.root, 0, witness.roots[0])?,
            RootAlias::staged(&common.root, 1, witness.roots[1])?,
            RootAlias::staged(&common.root, 2, witness.roots[2])?,
        ];
        let layout = Layout {
            common,
            roots,
            extra,
        };
        layout.check_full(true)?;
        Ok(Self(layout))
    }
    pub(super) fn recheck(&self) -> Result<()> {
        Ok(self.0.check_full(true)?)
    }
    /// Only inside the freshly execed staged helper, after its descriptor
    /// boundary. Reuse the already authenticated actual task procfs/root
    /// witness rather than trust a textual /proc/self/mountinfo path.
    pub(super) fn mountinfo(&self) -> Result<Vec<u8>> {
        Ok(current_task_mountinfo(&self.0.common.root)?)
    }

    pub(super) fn inner(&self, command: &mut Command) -> Result<()> {
        self.recheck()?;
        let common = &self.0.common;
        for (pin, target) in [
            (&common.bin, "/usr/bin"),
            (&common.lib, "/usr/lib"),
            (&common.share, "/usr/share"),
        ] {
            ro_bind_pin(command, pin, target)?;
        }
        if let Lib64::Directory(pin, _) = &self.0.extra {
            ro_bind_pin(command, pin, "/usr/lib64")?;
        }
        // The inner root and its /usr parent are fresh. Create only the
        // exact alias after all real directory mounts, then root aliases.
        if let Lib64::Alias(_, _) = &self.0.extra {
            command.args(["--symlink", "lib", "/usr/lib64"]);
        }
        for (i, alias) in self.0.roots.iter().enumerate() {
            alias.append(command, i);
        }
        Ok(())
    }
}

pub(super) fn passive_status() -> (&'static str, String) {
    match HostAbiLayout::open() {
        Ok(layout) => {
            let route = layout.0.roots[2].target.map_or("absent", Target::path);
            (
                "ok",
                format!(
                    "Merged-/usr metadata verified ({}; root /lib64: {}).",
                    layout.category(),
                    route
                ),
            )
        }
        Err(error) => (error.kind(), error.to_string()),
    }
}
