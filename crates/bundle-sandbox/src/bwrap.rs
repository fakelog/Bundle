//! Qualify the host's fixed Bubblewrap executable, not a command found on PATH.
//! The package manager and the host root (including its dynamic loader) are trusted.
use bundle_core::Result;
use std::{
    error::Error,
    ffi::{CStr, CString, OsStr},
    fmt,
    fs::File,
    io::{self, Read},
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
            process::CommandExt,
        },
    },
    process::{Child, Command, ExitStatus, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

const VERSION_FLOOR: [u64; 3] = [0, 12, 0];
const OPTIONS: [&str; 7] = [
    "--argv0",
    "--disable-userns",
    "--seccomp",
    "--perms",
    "--ro-bind-fd",
    "--bind-fd",
    "--ro-bind-data",
];
const TREE_OPTIONS: [&str; 3] = ["--size", "--file", "--remount-ro"];
const PATH_FLAGS: i32 = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;

#[derive(Debug)]
pub struct BwrapError {
    kind: &'static str,
    detail: String,
}

type Check<T> = std::result::Result<T, BwrapError>;

impl BwrapError {
    pub fn kind(&self) -> &'static str {
        self.kind
    }

    fn unknown(detail: impl Into<String>) -> Self {
        Self {
            kind: "unknown",
            detail: detail.into(),
        }
    }

    fn unsupported(detail: impl Into<String>) -> Self {
        Self {
            kind: "unsupported",
            detail: detail.into(),
        }
    }
}

impl fmt::Display for BwrapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", crate::BWRAP, self.detail)
    }
}

impl Error for BwrapError {}

impl From<io::Error> for BwrapError {
    fn from(e: io::Error) -> Self {
        Self::unknown(e.to_string())
    }
}

pub(super) fn dup_setup(file: &File) -> io::Result<File> {
    // SAFETY: borrow a live fd; the returned CLOEXEC fd is independent.
    let fd = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn above_stdio(file: File) -> io::Result<File> {
    if file.as_raw_fd() < 3 {
        dup_setup(&file)
    } else {
        Ok(file)
    }
}

fn component(parent: RawFd, name: &CStr) -> Check<File> {
    // Each child is one literal component. O_PATH|O_NOFOLLOW pins even a
    // symlink as a symlink; the type check then rejects it (including magic links).
    let fd = unsafe { libc::openat(parent, name.as_ptr(), PATH_FLAGS) };
    if fd < 0 {
        let e = io::Error::last_os_error();
        return Err(if e.kind() == io::ErrorKind::NotFound {
            BwrapError {
                kind: "missing",
                detail: "fixed system path does not exist".into(),
            }
        } else {
            BwrapError::from(e)
        });
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn trusted_dir(file: &File) -> Check<()> {
    let m = file.metadata()?;
    if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
        return Err(BwrapError::unsupported(
            "expected real, root-owned /, /usr and /usr/bin not writable by group or others",
        ));
    }
    Ok(())
}

fn proc_path(file: &File) -> String {
    format!("/proc/self/fd/{}", file.as_raw_fd())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BwrapIdentity {
    dev: u64,
    ino: u64,
    len: u64,
    mode: u32,
    mt: i64,
    mt_ns: i64,
    ct: i64,
    ct_ns: i64,
    uid: u32,
}

impl BwrapIdentity {
    // Also called between fork and exec: only async-signal-safe fstat, no allocations.
    #[allow(clippy::unnecessary_cast)] // stat field widths differ between Linux ABIs.
    fn get(file: &File) -> io::Result<Self> {
        let mut s = MaybeUninit::<libc::stat>::uninit();
        if unsafe { libc::fstat(file.as_raw_fd(), s.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let s = unsafe { s.assume_init() };
        Ok(Self {
            dev: s.st_dev as u64,
            ino: s.st_ino as u64,
            len: s.st_size as u64,
            mode: s.st_mode as u32,
            mt: s.st_mtime as i64,
            mt_ns: s.st_mtime_nsec as i64,
            ct: s.st_ctime as i64,
            ct_ns: s.st_ctime_nsec as i64,
            uid: s.st_uid,
        })
    }

    pub(crate) fn encode(&self) -> String {
        format!(
            "{}:{}:{}:{}:{}:{}:{}:{}:{}",
            self.dev,
            self.ino,
            self.len,
            self.mode,
            self.mt,
            self.mt_ns,
            self.ct,
            self.ct_ns,
            self.uid
        )
    }

    pub(crate) fn decode(raw: &str) -> Result<Self> {
        let bad = "invalid mount helper Bubblewrap identity";
        if raw.len() > 192 {
            return Err(bad.into());
        }
        let mut fields = raw.split(':');
        let mut field = || fields.next().ok_or(bad);
        let id = Self {
            dev: field()?.parse()?,
            ino: field()?.parse()?,
            len: field()?.parse()?,
            mode: field()?.parse()?,
            mt: field()?.parse()?,
            mt_ns: field()?.parse()?,
            ct: field()?.parse()?,
            ct_ns: field()?.parse()?,
            uid: field()?.parse()?,
        };
        if fields.next().is_some()
            || id.uid != 0
            || !id.safe_file_mode()
            || !(0..1_000_000_000).contains(&id.mt_ns)
            || !(0..1_000_000_000).contains(&id.ct_ns)
            || id.encode() != raw
        {
            return Err(bad.into());
        }
        Ok(id)
    }

    fn safe_file_mode(&self) -> bool {
        self.mode & libc::S_IFMT == libc::S_IFREG
            && self.mode & 0o6022 == 0
            && self.mode & 0o111 != 0
    }

    fn check(self, file: &File, mapped: bool) -> io::Result<()> {
        let mut actual = Self::get(file)?;
        if mapped {
            // The outer user namespace maps the caller, not necessarily host root.
            actual.uid = self.uid;
        }
        if actual != self {
            return Err(io::Error::from_raw_os_error(libc::ESTALE));
        }
        Ok(())
    }
}

struct Pin {
    file: Arc<File>,
    id: BwrapIdentity,
    mapped: bool,
}

impl Pin {
    fn check(&self) -> io::Result<()> {
        self.id.check(&self.file, self.mapped)
    }

    fn command(&self) -> io::Result<Command> {
        self.check()?;
        let mut cmd = Command::new(proc_path(&self.file));
        cmd.env_clear();
        let file = Arc::clone(&self.file);
        let id = self.id;
        let mapped = self.mapped;
        // Keep the same CLOEXEC pin alive through spawn even if Command outlives
        // its caller. Linux resolves the executable fd path before closing it.
        // SAFETY: only fstat and allocation-free comparisons in the child.
        unsafe {
            cmd.pre_exec(move || id.check(&file, mapped));
        }
        Ok(cmd)
    }
}

// execvp (used internally by std Command on GNU/Linux) can retry a malformed
// executable through /bin/sh on ENOEXEC. The system sandbox must have no such
// interpreter fallback. Prepare storage and pointers in the parent, before fork.
struct ExecArgs {
    words: Vec<CString>,
    pointers: Vec<*const libc::c_char>,
}
// SAFETY: the pointers target only our own CString buffers or null. Both
// vectors are completely initialized before sharing and never mutated again;
// moving this private holder does not move the buffers themselves.
unsafe impl Send for ExecArgs {}
unsafe impl Sync for ExecArgs {}

impl ExecArgs {
    fn new(cmd: &Command) -> io::Result<Self> {
        let words = std::iter::once(cmd.get_program())
            .chain(cmd.get_args())
            .map(|word| CString::new(word.as_bytes()))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let pointers = words
            .iter()
            .map(|s| s.as_ptr())
            .chain(std::iter::once(std::ptr::null()))
            .collect();
        Ok(Self { words, pointers })
    }

    // Called in the child: the only system operation is async-signal-safe execve.
    fn exec(&self, c_locale: bool) -> io::Result<()> {
        let envp = [
            if c_locale {
                c"LC_ALL=C".as_ptr()
            } else {
                std::ptr::null()
            },
            std::ptr::null(),
        ];
        unsafe {
            libc::execve(
                self.words[0].as_ptr(),
                self.pointers.as_ptr(),
                envp.as_ptr(),
            );
        }
        Err(io::Error::last_os_error())
    }
}

/// Last setup hook on an env-cleared command returned by Pin::command.
/// Preserve argv bytes exactly. Only the probe may explicitly set LC_ALL=C;
/// no ambient environment is ever passed through, even in the child callback.
pub(super) fn seal_exec(cmd: &mut Command) -> io::Result<()> {
    let bad = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid pinned Bubblewrap command",
        )
    };
    let fd = cmd
        .get_program()
        .to_str()
        .and_then(|s| s.strip_prefix("/proc/self/fd/"))
        .and_then(|s| s.parse::<i32>().ok())
        .filter(|fd| *fd >= 3)
        .ok_or_else(bad)?;
    if cmd.get_program() != OsStr::new(&format!("/proc/self/fd/{fd}")) {
        return Err(bad());
    }
    let mut c_locale = false;
    for (k, v) in cmd.get_envs() {
        if k != OsStr::new("LC_ALL") || v != Some(OsStr::new("C")) {
            return Err(bad());
        }
        c_locale = true;
    }
    let args = ExecArgs::new(cmd)?;
    // SAFETY: no allocations, locks or environment lookup in the child. Never
    // returns Ok: execve replaces the process or reports its errno to spawn.
    unsafe {
        cmd.pre_exec(move || args.exec(c_locale));
    }
    Ok(())
}

fn open_host() -> Check<(Pin, File)> {
    // This permits a separate /usr mount but never a user-provided executable path.
    let mut dir = component(libc::AT_FDCWD, c"/")?;
    trusted_dir(&dir)?;
    for name in [c"usr", c"bin"] {
        dir = component(dir.as_raw_fd(), name)?;
        trusted_dir(&dir)?;
    }
    let file = above_stdio(component(dir.as_raw_fd(), c"bwrap")?)?;
    let id = BwrapIdentity::get(&file)?;
    if id.uid != 0 || !id.safe_file_mode() {
        return Err(BwrapError::unsupported(
            "expected a root-owned regular executable without set-id bits or group/other write access",
        ));
    }

    // Use the effective caller's credentials including ACLs and noexec mounts.
    // AT_EMPTY_PATH performs the check on the exact O_PATH descriptor.
    if unsafe {
        libc::syscall(
            libc::SYS_faccessat2,
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::X_OK,
            libc::AT_EMPTY_PATH | libc::AT_EACCESS,
        )
    } != 0
    {
        let e = io::Error::last_os_error();
        return Err(if e.raw_os_error() == Some(libc::EACCES) {
            BwrapError::unsupported(format!("not executable by this caller: {e}"))
        } else {
            BwrapError::unknown(format!("cannot confirm effective execute access: {e}"))
        });
    }
    // fgetxattr cannot use an O_PATH fd. Reopen the already pinned regular file,
    // never the named installation path, and compare identities either side.
    let read = File::open(proc_path(&file))?;
    id.check(&read, false)?;
    let n = unsafe {
        libc::fgetxattr(
            read.as_raw_fd(),
            c"security.capability".as_ptr(),
            std::ptr::null_mut(),
            0,
        )
    };
    if n >= 0 {
        return Err(BwrapError::unsupported(
            "file capabilities are not supported",
        ));
    }
    let e = io::Error::last_os_error();
    if !matches!(e.raw_os_error(), Some(libc::ENODATA) | Some(libc::ENOTSUP)) {
        return Err(BwrapError::unknown(format!(
            "cannot inspect file capabilities: {e}"
        )));
    }
    id.check(&file, false)?;
    Ok((
        Pin {
            file: Arc::new(file),
            id,
            mapped: false,
        },
        read,
    ))
}

/// Metadata only. Does not read executable bytes or run any version/feature probes.
pub fn passive_bwrap_metadata() -> Check<()> {
    open_host().map(|_| ())
}

// The actual sandbox filter supports only Linux x86_64. Reject scripts,
// foreign-machine ELF files and malformed headers before the first probe.
// This is a format check, not a hash allowlist or a substitute for host trust.
fn elf_header(mut file: File) -> Check<()> {
    let mut h = [0u8; 64];
    let invalid = || BwrapError::unsupported("expected a native x86_64 executable ELF header");
    if !cfg!(all(target_arch = "x86_64", target_pointer_width = "64")) {
        return Err(BwrapError::unsupported("unsupported sandbox host ABI"));
    }
    match file.read_exact(&mut h) {
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Err(invalid()),
        other => other?,
    }
    let word = |n: usize| u16::from_le_bytes([h[n], h[n + 1]]);
    if h[..4] != *b"\x7fELF"
        || h[4] != 2 // ELFCLASS64
        || h[5] != 1 // ELFDATA2LSB
        || h[6] != 1
        || !matches!(word(16), 2 | 3)
        || word(18) != 62 // EM_X86_64
        || h[20..24] != 1u32.to_le_bytes()
        || usize::from(word(52)) != h.len()
    {
        return Err(invalid());
    }
    Ok(())
}

pub struct CheckedBwrap {
    pin: Pin,
    version: String,
    tree: bool,
}

impl CheckedBwrap {
    pub fn qualify() -> Check<Self> {
        Self::qualify_for(false)
    }

    /// Tree staging needs three additional setup operations on the same
    /// qualified/pinned Bubblewrap; never impose them on legacy FUSE.
    pub fn qualify_tree() -> Check<Self> {
        Self::qualify_for(true)
    }

    fn qualify_for(tree: bool) -> Check<Self> {
        let (pin, read) = open_host()?;
        elf_header(read)?;
        let version = parse_version(&probe(&pin, "--version", 256)?)?;
        pin.check()?;
        let help = probe(&pin, "--help", 64 * 1024)
            .map_err(|e| BwrapError::unknown(format!("version {version}: {}", e.detail)))?;
        let help = std::str::from_utf8(&help).map_err(|_| {
            BwrapError::unknown(format!("version {version}: malformed help output"))
        })?;
        let missing = missing_option(help).or_else(|| {
            if tree {
                TREE_OPTIONS.into_iter().find(|needed| {
                    !help
                        .lines()
                        .any(|line| line.split_ascii_whitespace().next() == Some(*needed))
                })
            } else {
                None
            }
        });
        if let Some(flag) = missing {
            return Err(BwrapError::unsupported(format!(
                "version {version} does not advertise {flag}"
            )));
        }
        pin.check()?;
        Ok(Self { pin, version, tree })
    }

    pub(super) fn require_tree(&self) -> Result<()> {
        if !self.tree {
            return Err("Bubblewrap was not qualified for tree-v1 setup".into());
        }
        self.recheck()
    }

    pub fn version(&self) -> &str {
        &self.version
    }
    pub(crate) fn command(&self) -> Result<Command> {
        Ok(self.pin.command()?)
    }
    pub(crate) fn mount_source(&self) -> Result<File> {
        self.pin.check()?;
        Ok(dup_setup(&self.pin.file)?)
    }
    pub(crate) fn identity(&self) -> &BwrapIdentity {
        &self.pin.id
    }
    pub(crate) fn recheck(&self) -> Result<()> {
        Ok(self.pin.check()?)
    }
}

pub(crate) struct HelperBwrap(Pin);

impl HelperBwrap {
    pub(crate) fn open(id: &BwrapIdentity) -> Result<Self> {
        let file = above_stdio(
            File::options()
                .read(true)
                .custom_flags(PATH_FLAGS)
                .open(crate::mount::STAGED_BWRAP)?,
        )?;
        if !BwrapIdentity::get(&file)?.safe_file_mode() {
            return Err("staged Bubblewrap is not an unprivileged regular executable".into());
        }
        id.check(&file, true)?;
        Ok(Self(Pin {
            file: Arc::new(file),
            id: *id,
            mapped: true,
        }))
    }

    pub(crate) fn command(&self) -> Result<Command> {
        Ok(self.0.command()?)
    }
}

fn parse_version(raw: &[u8]) -> Check<String> {
    let bad = || BwrapError::unknown("expected a canonical stable 'bubblewrap X.Y.Z' version line");
    let s = std::str::from_utf8(raw)
        .ok()
        .and_then(|s| s.strip_prefix("bubblewrap "))
        .and_then(|s| s.strip_suffix('\n'))
        .ok_or_else(bad)?;
    let mut parts = s.split('.');
    let mut numbers = [0u64; 3];
    for n in &mut numbers {
        let part = parts.next().ok_or_else(bad)?;
        if part.is_empty()
            || !part.bytes().all(|b| b.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
        {
            return Err(bad());
        }
        *n = part.parse().map_err(|_| bad())?;
    }
    if parts.next().is_some() {
        return Err(bad());
    }
    if numbers < VERSION_FLOOR {
        return Err(BwrapError::unsupported(format!(
            "found {s}; stable Bubblewrap 0.12.0 or later is required"
        )));
    }
    Ok(s.to_owned())
}

fn missing_option(help: &str) -> Option<&'static str> {
    OPTIONS.into_iter().find(|needed| {
        !help
            .lines()
            .any(|line| line.split_ascii_whitespace().next() == Some(*needed))
    })
}

fn waitable_children() -> io::Result<()> {
    // The CLI and runtime are the sole waiter for these directly spawned
    // children. An inherited auto-reaping disposition breaks that guarantee.
    let mut action = MaybeUninit::<libc::sigaction>::uninit();
    if unsafe { libc::sigaction(libc::SIGCHLD, std::ptr::null(), action.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let action = unsafe { action.assume_init() };
    if action.sa_sigaction != libc::SIG_DFL || action.sa_flags & libc::SA_NOCLDWAIT != 0 {
        return Err(io::Error::other(
            "cannot safely wait for Bubblewrap probes with this SIGCHLD disposition",
        ));
    }
    Ok(())
}

fn probe(pin: &Pin, arg: &'static str, limit: usize) -> Check<Vec<u8>> {
    waitable_children()?;
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut cmd = pin.command()?;
    cmd.arg(arg)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // Do not hand otherwise-inheritable desktop/launcher fds to a probe.
    // SAFETY: only direct Linux syscalls in the child; neither closes the exec pin.
    unsafe {
        cmd.pre_exec(|| {
            if libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) != 0
                || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    seal_exec(&mut cmd)?;
    let mut child = cmd
        .spawn()
        .map_err(|e| BwrapError::unknown(format!("cannot run {arg}: {e}")))?;
    let mut waitable = true;
    let result = read_probe(&mut child, deadline, limit, &mut waitable);
    if result.is_err() && waitable {
        // Child owns the exact probe (try_wait caches a reaped status); do not
        // signal a PID from a pathname, pidfile, or untrusted output.
        let _ = child.kill();
        let _ = child.wait();
    }
    result.map_err(|e| BwrapError::unknown(format!("{arg} probe failed: {e}")))
}

fn read_probe(
    child: &mut Child,
    deadline: Instant,
    limit: usize,
    waitable: &mut bool,
) -> io::Result<Vec<u8>> {
    let mut out = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing probe pipe"))?;
    let fd = out.as_raw_fd();
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags == -1 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1 {
        return Err(io::Error::last_os_error());
    }
    let mut bytes = Vec::new();
    let mut buf = [0u8; 4096];
    let mut status: Option<ExitStatus> = None;
    let mut eof = false;
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "3 second deadline exceeded",
            ));
        }
        if status.is_none() {
            match child.try_wait() {
                Ok(Some(s)) => {
                    *waitable = false;
                    status = Some(s);
                }
                Ok(None) => (),
                Err(e) if e.raw_os_error() == Some(libc::ECHILD) => {
                    *waitable = false;
                    return Err(e);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        if let Some(s) = status {
            if !s.success() {
                return Err(io::Error::other(format!("exited {s}")));
            }
            if eof {
                return Ok(bytes);
            }
        }
        if !eof {
            match out.read(&mut buf) {
                Ok(0) => {
                    eof = true;
                    continue;
                }
                Ok(n) => {
                    if n > limit - bytes.len() {
                        return Err(io::Error::other("output exceeded byte limit"));
                    }
                    bytes.extend_from_slice(&buf[..n]);
                    continue;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                Err(e) => return Err(e),
            }
        }
        std::thread::sleep(
            deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(5)),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::missing_option;
    // Former doctor's flag check; exercise the same parser used by launch.
    #[test]
    fn feature_names_must_be_whole_options() {
        let help = " --seccomp X\n --argv0 V\n --disable-userns\n --perms VAL\n --bind-fd FD DEST\n --ro-bind-fd FD DEST\n --ro-bind-data FD DEST\n";
        assert_eq!(missing_option(help), None);
        assert_eq!(
            missing_option(&help.replace("--argv0 V", "--argv0-extra V --argv0")),
            Some("--argv0")
        );
    }
}
