//! Check and launch the same system-provided binary, never a PATH override.
use bundle_core::Result;
pub use bundle_permissions::session_bus::PROXY_PATH;
use bundle_permissions::session_bus::{LeaseExclusion, ProxyExecutableProof};
use std::{
    ffi::{CString, OsStr},
    fs::File,
    io::{self, Read},
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{ffi::OsStrExt, net::UnixStream, process::CommandExt},
    },
    path::Path,
    process::{Child, Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

const REQUIRED: &str = "xdg-dbus-proxy 0.1.9 or newer required for filtered session bus";
const CHANGED: &str = "the checked system D-Bus proxy executable changed";

/// Child status must remain waitable by the sole owning supervisor. Do not
/// adopt a SIGCHLD auto-reaping disposition or signal a PID after ECHILD.
pub(super) fn waitable_children() -> io::Result<()> {
    let mut action = MaybeUninit::<libc::sigaction>::uninit();
    if unsafe { libc::sigaction(libc::SIGCHLD, std::ptr::null(), action.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let action = unsafe { action.assume_init() };
    if action.sa_sigaction != libc::SIG_DFL || action.sa_flags & libc::SA_NOCLDWAIT != 0 {
        return Err(io::Error::other(
            "cannot safely wait for a session-bus proxy child",
        ));
    }
    Ok(())
}

/// One signal to a confirmed, directly owned waitable child, then only
/// bounded nonblocking status observations. A stuck kernel task may remain;
/// in that case the caller must not claim exit or clean up its names.
pub(super) fn stop_owned_child(child: &mut Child) -> bool {
    match child.try_wait() {
        Ok(Some(_)) => return true,
        Ok(None) if waitable_children().is_ok() => {}
        _ => return false,
    }
    // Even if the one termination request fails, no second PID signal.
    let _ = child.kill();
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            _ => return false,
        }
    }
}

pub(super) fn setup_stream(stream: UnixStream) -> Result<UnixStream> {
    if stream.as_raw_fd() >= 3 {
        return Ok(stream);
    }
    // SAFETY: live socketpair FD, independent close-on-exec duplicate.
    let fd = unsafe { libc::fcntl(stream.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(UnixStream::from(unsafe { OwnedFd::from_raw_fd(fd) }))
}

// fstat on the same held O_PATH FD also works between fork and exec; no
// allocations, environment lookup or name-based open in the child.
#[derive(Clone, Copy, Eq, PartialEq)]
struct ExecWitness {
    dev: u64,
    ino: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    links: u64,
    size: i64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}
impl ExecWitness {
    #[allow(clippy::unnecessary_cast)]
    fn read(file: &File) -> io::Result<Self> {
        let mut buf = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: live descriptor and writable stat output buffer.
        if unsafe { libc::fstat(file.as_raw_fd(), buf.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let s = unsafe { buf.assume_init() };
        Ok(Self {
            dev: s.st_dev as u64,
            ino: s.st_ino as u64,
            mode: s.st_mode as u32,
            uid: s.st_uid,
            gid: s.st_gid,
            links: s.st_nlink as u64,
            size: s.st_size as i64,
            mtime: (s.st_mtime as i64, s.st_mtime_nsec as i64),
            ctime: (s.st_ctime as i64, s.st_ctime_nsec as i64),
        })
    }
    fn recheck(self, file: &File) -> io::Result<()> {
        if Self::read(file)? != self {
            return Err(io::Error::from_raw_os_error(libc::ESTALE));
        }
        Ok(())
    }
}

// The final child hook always performs execveat or returns its error. This
// avoids the shell fallback of execvp, never relies on the child PATH/proc
// pathname, and cannot execute a replacement installed after qualification.
struct ExecArgs {
    _words: Vec<CString>,
    pointers: Vec<*const libc::c_char>,
}
// SAFETY: these private pointers target only our CString buffers or null;
// construction completes before sharing, and the buffers never change.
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
            .map(|word| word.as_ptr())
            .chain(std::iter::once(std::ptr::null()))
            .collect();
        Ok(Self {
            _words: words,
            pointers,
        })
    }
    fn exec(&self, file: &File, witness: ExecWitness) -> io::Result<()> {
        witness.recheck(file)?;
        // The package-managed proxy needs no privilege transition. Empty
        // env is explicit, including no LD_* or caller address variables.
        let env = [std::ptr::null::<libc::c_char>()];
        // SAFETY: pinned executable fd, fixed empty path, preallocated NUL
        // argv and env vectors. Successful exec never returns.
        unsafe {
            // The pinned exec FD stays live until exec but no unexpected
            // inherited launcher descriptor survives into the host proxy.
            if libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) != 0
                || libc::prctl(
                    libc::PR_SET_NO_NEW_PRIVS,
                    1 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            libc::syscall(
                libc::SYS_execveat,
                file.as_raw_fd(),
                c"".as_ptr(),
                self.pointers.as_ptr(),
                env.as_ptr(),
                libc::AT_EMPTY_PATH,
            );
        }
        Err(io::Error::last_os_error())
    }
}

pub(super) struct ProxyBinary {
    proof: ProxyExecutableProof,
    witness: ExecWitness,
}

impl ProxyBinary {
    /// Metadata-only candidate, including executable DAC and file caps.
    pub(super) fn open() -> Result<Self> {
        Self::open_with_exclusion(None)
    }
    fn open_with_exclusion(exclusion: Option<LeaseExclusion>) -> Result<Self> {
        let proof = ProxyExecutableProof::open_with_exclusion(exclusion)?;
        let witness = ExecWitness::read(proof.file())?;
        let binary = Self { proof, witness };
        binary.recheck_metadata()?;
        Ok(binary)
    }

    pub(super) fn recheck(&self) -> Result<()> {
        self.proof.recheck()?;
        self.witness.recheck(self.proof.file())?;
        Ok(())
    }

    pub(super) fn recheck_metadata(&self) -> Result<()> {
        self.proof.recheck_metadata()?;
        self.witness
            .recheck(self.proof.file())
            .map_err(|_| CHANGED.into())
    }

    pub(super) fn command(&self) -> Result<Command> {
        self.recheck_metadata()?;
        let mut cmd = Command::new(PROXY_PATH);
        cmd.env_clear().current_dir("/");
        Ok(cmd)
    }

    /// Call last, after every argument and stdio redirection has been set.
    /// Keep the exact pin alive until the child has replaced itself.
    pub(super) fn seal_command(&self, cmd: &mut Command) -> Result<()> {
        if cmd.get_program() != OsStr::new(PROXY_PATH)
            || cmd.get_envs().next().is_some()
            || cmd.get_current_dir() != Some(Path::new("/"))
        {
            return Err("invalid pinned proxy command".into());
        }
        self.recheck()?;
        waitable_children()?;
        let args = ExecArgs::new(cmd)?;
        let file = Arc::clone(self.proof.file());
        let witness = self.witness;
        // SAFETY: the pre-exec callback uses only fstat, close_range, prctl,
        // execveat and errno; backing storage was allocated in the parent.
        unsafe {
            cmd.pre_exec(move || args.exec(&file, witness));
        }
        Ok(())
    }

    pub(super) fn null_stdio(&self) -> Result<Stdio> {
        self.proof.null_stdio()
    }

    fn version(&self) -> Result<String> {
        // A version line is short. Do not wait indefinitely for EOF, trust
        // unlimited output, inherit the terminal, or invoke a shell.
        let (rx, tx) = UnixStream::pair()?;
        let rx = setup_stream(rx)?;
        let tx = setup_stream(tx)?;
        rx.set_nonblocking(true)?;
        let mut cmd = self.command()?;
        cmd.arg("--version")
            .stdin(self.null_stdio()?)
            .stderr(self.null_stdio()?)
            .stdout(OwnedFd::from(tx));
        self.seal_command(&mut cmd)?;
        waitable_children()?;
        let mut child = cmd.spawn()?;
        drop(cmd);
        let deadline = Instant::now() + Duration::from_secs(3);
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break s,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Ok(None) => {
                    let exited = stop_owned_child(&mut child);
                    let message = if exited {
                        "proxy version probe timed out"
                    } else {
                        "proxy version probe timed out; child exit unconfirmed"
                    };
                    return Err(message.into());
                }
                // The owner may no longer be able to wait (e.g. ECHILD).
                // Never issue a signal on that ambiguous process identity.
                Err(e) => return Err(e.into()),
            }
        };
        if !status.success() {
            return Err(format!("proxy version probe exited {status}").into());
        }
        let mut buf = Vec::new();
        rx.take(257).read_to_end(&mut buf)?;
        if buf.len() > 256 {
            return Err("oversized proxy version response".into());
        }
        let version = std::str::from_utf8(&buf)?
            .strip_prefix("xdg-dbus-proxy ")
            .and_then(|s| s.strip_suffix('\n'))
            .ok_or("unrecognized proxy version")?;
        let mut components = version.split('.');
        let mut numbers = [0u32; 3];
        for n in &mut numbers {
            let c = components.next().ok_or("incomplete proxy version")?;
            if c.is_empty()
                || !c.bytes().all(|b| b.is_ascii_digit())
                || (c.len() > 1 && c.starts_with('0'))
            {
                return Err("noncanonical proxy version".into());
            }
            *n = c.parse()?;
        }
        if components.next().is_some() {
            return Err("unrecognized proxy version".into());
        }
        if numbers < [0, 1, 9] {
            return Err(format!("found {version}").into());
        }
        Ok(version.to_owned())
    }

    pub(super) fn checked() -> Result<(Self, String)> {
        Self::checked_with_exclusion(None)
    }
    pub(super) fn checked_with_exclusion(
        exclusion: Option<LeaseExclusion>,
    ) -> Result<(Self, String)> {
        let try_check = || -> Result<_> {
            let binary = Self::open_with_exclusion(exclusion)?;
            let version = binary.version()?;
            // Startup must use this exact executable, not a second lookup
            // after the independently bounded version check.
            binary.recheck()?;
            Ok((binary, version))
        };
        try_check().map_err(|e| format!("{REQUIRED} at {PROXY_PATH}: {e}").into())
    }
}

pub fn proxy_version() -> Result<String> {
    ProxyBinary::checked().map(|(_, version)| version)
}
