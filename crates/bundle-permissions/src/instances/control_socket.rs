//! Host-only instance control socket. The lease identifies the endpoint;
//! there are no socket names, recipients or host paths in requests.
use super::{Peer, SupervisorLease, check_dir, check_file, lease_name, uid};
use crate::live_control::{ControlEndpoint, ControlReply, ControlRequest, MAX_FRAME};
use bundle_core::Result;
use std::{
    ffi::{CString, OsStr, OsString},
    fs::{self, File, Metadata, Permissions},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{FileTypeExt, MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const DIR: &str = ".live-controls-v1";
const REQUEST_LIMIT: usize = 1024;
const IO_LIMIT: Duration = Duration::from_secs(3);
const RESPONSE_LIMIT: Duration = Duration::from_secs(80);

#[derive(Debug, Eq, PartialEq)]
struct Stamp {
    dev: u64,
    ino: u64,
    uid: u32,
    mode: u32,
    links: u64,
}
impl From<Metadata> for Stamp {
    fn from(m: Metadata) -> Self {
        Self {
            dev: m.dev(),
            ino: m.ino(),
            uid: m.uid(),
            mode: m.mode(),
            links: m.nlink(),
        }
    }
}

fn socket_stamp(m: Metadata) -> Result<Stamp> {
    if !m.file_type().is_socket()
        || m.uid() != uid()
        || m.mode() & 0o7777 != 0o600
        || m.nlink() != 1
    {
        return Err("invalid private live control socket".into());
    }
    Ok(m.into())
}

// A child must be reached without mount/symlink aliases. In a supervisor,
// opening then closing an aliased profile inode could release its POSIX
// snapshot lease, so do not use an unconstrained openat here.
pub(super) fn protected_child(dir: &File, leaf: &OsStr, flags: i32) -> Result<File> {
    let name = CString::new(leaf.as_bytes())?;
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_XDEV;
    let raw = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir.as_raw_fd(),
            name.as_ptr(),
            &how,
            std::mem::size_of::<libc::open_how>(),
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(unsafe { File::from_raw_fd(raw as i32) })
}

fn control_dir(profile: &File, create: bool) -> Result<File> {
    check_dir(profile)?;
    if uid() == 0 {
        return Err("live control requires non-root user".into());
    }
    if create {
        // SAFETY: fixed NUL-terminated name and live pinned profile fd.
        if unsafe { libc::mkdirat(profile.as_raw_fd(), c".live-controls-v1".as_ptr(), 0o700) } != 0
        {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::AlreadyExists {
                return Err(error.into());
            }
        }
    }
    let dir = protected_child(
        profile,
        OsStr::new(DIR),
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
    )?;
    check_dir(&dir)?;
    Ok(dir)
}

fn dir_current(profile: &File, held: &File) -> Result<()> {
    check_dir(profile)?;
    let a = fs::symlink_metadata(proc_path(profile, OsStr::new(DIR))?)?;
    if !a.is_dir() {
        return Err("live control directory changed".into());
    }
    let b = held.metadata()?;
    check_dir(held)?;
    // Directory size/link count may legitimately change with new instances.
    if (a.dev(), a.ino(), a.uid(), a.mode()) != (b.dev(), b.ino(), b.uid(), b.mode()) {
        return Err("live control directory changed".into());
    }
    Ok(())
}

fn leaf(name: &OsStr) -> Result<OsString> {
    if !lease_name(name) {
        return Err("invalid supervisor lease name".into());
    }
    let mut leaf = name.to_owned();
    leaf.push(".sock");
    Ok(leaf)
}

fn proc_path(dir: &File, leaf: &OsStr) -> Result<PathBuf> {
    // The short path is relative to the actual held directory, not a
    // possibly long profile path or any caller-supplied filesystem address.
    let directory = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
    let m = fs::metadata(&directory)?;
    let pin = dir.metadata()?;
    if (m.dev(), m.ino()) != (pin.dev(), pin.ino()) {
        return Err("live control procfd alias changed".into());
    }
    let mut fs_type = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the fixed NUL-terminated path and output pointer are valid.
    if unsafe { libc::statfs(c"/proc/self/fd".as_ptr(), fs_type.as_mut_ptr()) } != 0
        || unsafe { fs_type.assume_init() }.f_type as libc::c_long != libc::PROC_SUPER_MAGIC
    {
        return Err("live control requires genuine procfs".into());
    }
    Ok(directory.join(leaf))
}

fn require_cloexec(fd: &impl AsRawFd) -> Result<()> {
    // SAFETY: F_GETFD is a nonmutating query on a live fd.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
    if flags < 0 || flags & libc::FD_CLOEXEC == 0 {
        return Err("live control descriptor not close-on-exec".into());
    }
    Ok(())
}

fn credentials(stream: &UnixStream) -> Result<libc::ucred> {
    let mut cred = std::mem::MaybeUninit::<libc::ucred>::uninit();
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: initialized output is used only on success with exact length.
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            cred.as_mut_ptr().cast(),
            &mut len,
        )
    } != 0
        || len as usize != std::mem::size_of::<libc::ucred>()
    {
        return Err("could not verify live control peer credentials".into());
    }
    let cred = unsafe { cred.assume_init() };
    if cred.uid != uid() || cred.pid <= 1 {
        return Err("unexpected live control peer".into());
    }
    Ok(cred)
}

fn poll(stream: &UnixStream, event: i16, deadline: Instant) -> io::Result<()> {
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "live control deadline"))?;
        let ms = remaining.as_millis().max(1).min(i32::MAX as u128) as i32;
        let mut p = libc::pollfd {
            fd: stream.as_raw_fd(),
            events: event,
            revents: 0,
        };
        // SAFETY: valid live descriptor and one initialized pollfd.
        let n = unsafe { libc::poll(&mut p, 1, ms) };
        if n > 0 && p.revents & (event | libc::POLLHUP) != 0 {
            return Ok(());
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "live control deadline",
            ));
        }
        if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(io::Error::other("live control transport unavailable"));
    }
}

fn read_exact(mut stream: &UnixStream, mut buf: &mut [u8], deadline: Instant) -> Result<()> {
    while !buf.is_empty() {
        poll(stream, libc::POLLIN, deadline)?;
        match stream.read(buf) {
            Ok(0) => return Err("incomplete live control frame".into()),
            Ok(n) => buf = &mut buf[n..],
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn write_all(mut stream: &UnixStream, mut buf: &[u8], deadline: Instant) -> Result<()> {
    while !buf.is_empty() {
        poll(stream, libc::POLLOUT, deadline)?;
        match stream.write(buf) {
            Ok(0) => return Err("incomplete live control send".into()),
            Ok(n) => buf = &buf[n..],
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn recv_frame(mut stream: &UnixStream, limit: usize, deadline: Instant) -> Result<Vec<u8>> {
    let mut header = [0u8; 4];
    read_exact(stream, &mut header, deadline)?;
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 || len > limit {
        return Err("invalid live control frame length".into());
    }
    let mut data = vec![0u8; len];
    read_exact(stream, &mut data, deadline)?;
    // One request only. The sender must close its write half, not queue a
    // second request or leave an ambiguous trailing frame.
    let mut trailing = [0u8; 1];
    loop {
        poll(stream, libc::POLLIN, deadline)?;
        match stream.read(&mut trailing) {
            Ok(0) => return Ok(data),
            Ok(_) => return Err("trailing live control data".into()),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) => {}
            Err(e) => return Err(e.into()),
        }
    }
}

fn send_frame(stream: &UnixStream, data: &[u8], limit: usize, deadline: Instant) -> Result<()> {
    if data.is_empty() || data.len() > limit {
        return Err("invalid live control send length".into());
    }
    let header = u32::try_from(data.len())?.to_be_bytes();
    write_all(stream, &header, deadline)?;
    write_all(stream, data, deadline)?;
    stream.shutdown(std::net::Shutdown::Write)?;
    Ok(())
}

fn connect_now(path: &Path) -> Result<UnixStream> {
    let bytes = path.as_os_str().as_bytes();
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.is_empty() || bytes.len() >= address.sun_path.len() || bytes.contains(&0) {
        return Err("invalid live control endpoint length".into());
    }
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dst, src) in address.sun_path.iter_mut().zip(bytes) {
        *dst = *src as libc::c_char;
    }
    // A full accept backlog must never block a CLI or become a retry loop.
    let raw = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let stream = unsafe { UnixStream::from_raw_fd(raw) };
    let len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;
    if unsafe {
        libc::connect(
            raw,
            (&address as *const libc::sockaddr_un).cast(),
            len as libc::socklen_t,
        )
    } != 0
    {
        return Err(io::Error::last_os_error().into());
    }
    require_cloexec(&stream)?;
    Ok(stream)
}

struct LeaseWitness {
    directory: File,
    name: OsString,
    stamp: Stamp,
}
impl LeaseWitness {
    fn current(&self, profile: &File) -> Result<()> {
        let held = self.directory.metadata()?;
        let now = fs::symlink_metadata(proc_path(profile, OsStr::new(super::DIR))?)?;
        check_dir(&self.directory)?;
        if !now.is_dir()
            || (now.dev(), now.ino(), now.uid(), now.mode())
                != (held.dev(), held.ino(), held.uid(), held.mode())
        {
            return Err("live supervisor lease directory changed".into());
        }
        let now = fs::symlink_metadata(proc_path(&self.directory, &self.name)?)?;
        if !now.is_file() || now.len() != 0 || Stamp::from(now) != self.stamp {
            return Err("live supervisor lease name changed".into());
        }
        Ok(())
    }
}

struct NamedSocket {
    profile: Option<Arc<File>>,
    lease_witness: Option<LeaseWitness>,
    directory: File,
    leaf: OsString,
    path: PathBuf,
    pin: File,
    stamp: Stamp,
}
impl NamedSocket {
    fn pin(
        profile: &File,
        held_profile: Option<Arc<File>>,
        directory: File,
        leaf: OsString,
    ) -> Result<Self> {
        let path = proc_path(&directory, &leaf)?;
        let pin = protected_child(&directory, &leaf, libc::O_PATH | libc::O_NOFOLLOW)?;
        let stamp = socket_stamp(pin.metadata()?)?;
        let result = Self {
            profile: held_profile,
            lease_witness: None,
            directory,
            leaf,
            path,
            pin,
            stamp,
        };
        result.current(profile)?;
        Ok(result)
    }

    fn current(&self, profile: &File) -> Result<()> {
        dir_current(profile, &self.directory)?;
        if proc_path(&self.directory, &self.leaf)? != self.path
            || socket_stamp(self.pin.metadata()?)? != self.stamp
            || socket_stamp(fs::symlink_metadata(&self.path)?)? != self.stamp
        {
            return Err("live control socket changed".into());
        }
        Ok(())
    }
    fn server_current(&self) -> Result<()> {
        let profile = self
            .profile
            .as_deref()
            .ok_or("missing held profile authority")?;
        self.current(profile)?;
        self.lease_witness
            .as_ref()
            .ok_or("missing lease name witness")?
            .current(profile)
    }
}

/// A live control endpoint is bound to the exact lease created by the
/// current supervisor; it is never named by an app or an external command.
pub struct LiveControlServer {
    socket: Arc<NamedSocket>,
    endpoint: ControlEndpoint,
    stop: Arc<AtomicBool>,
    alive: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl SupervisorLease {
    pub fn live_control(
        &self,
        profile: Arc<File>,
        endpoint: ControlEndpoint,
    ) -> Result<LiveControlServer> {
        let name = self
            .file
            .path()
            .file_name()
            .ok_or("missing actual supervisor lease name")?;
        // Do not open or close another lease fd here: POSIX process locks
        // belong to the inode and can disappear on a close.
        let m = check_file(self.file.as_file())?;
        let stamp = Stamp::from(m);
        let lease_path = proc_path(&self._dir, name)?;
        let observed = fs::symlink_metadata(&lease_path)?;
        if Stamp::from(observed) != stamp {
            return Err("registered live lease changed".into());
        }
        let lease_directory =
            super::open_live_dir(&profile)?.ok_or("missing actual live lease directory")?;
        let a = lease_directory.metadata()?;
        let b = self._dir.metadata()?;
        if (a.dev(), a.ino(), a.uid(), a.mode()) != (b.dev(), b.ino(), b.uid(), b.mode()) {
            return Err("live supervisor lease directory differs".into());
        }
        let lease_witness = LeaseWitness {
            directory: lease_directory,
            name: name.to_owned(),
            stamp,
        };
        lease_witness.current(&profile)?;
        let dir = control_dir(&profile, true)?;
        let leaf = leaf(name)?;
        let path = proc_path(&dir, &leaf)?;
        let listener = UnixListener::bind(&path)?;
        // Never unlink an unknown socket. Before the endpoint is active,
        // set the mode through its own pinned inode, not a pathname alias.
        let pin = protected_child(&dir, &leaf, libc::O_PATH | libc::O_NOFOLLOW)?;
        let original = pin.metadata()?;
        if !original.file_type().is_socket() || original.uid() != uid() || original.nlink() != 1 {
            return Err("unexpected newly bound live control socket".into());
        }
        fs::set_permissions(
            format!("/proc/self/fd/{}", pin.as_raw_fd()),
            Permissions::from_mode(0o600),
        )?;
        let mut socket = NamedSocket::pin(&profile, Some(Arc::clone(&profile)), dir, leaf)?;
        socket.lease_witness = Some(lease_witness);
        socket.server_current()?;
        let socket = Arc::new(socket);
        if socket.stamp.dev != original.dev() || socket.stamp.ino != original.ino() {
            return Err("new live control socket replaced".into());
        }
        require_cloexec(&listener)?;
        listener.set_nonblocking(true)?;
        let mut server = LiveControlServer {
            socket,
            endpoint,
            stop: Arc::new(AtomicBool::new(false)),
            alive: Arc::new(AtomicBool::new(false)),
            worker: None,
        };
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let socket = server.socket.clone();
        let endpoint = server.endpoint.clone();
        let stop = server.stop.clone();
        let alive = server.alive.clone();
        server.worker = Some(
            thread::Builder::new()
                .name("bundle-live-review".into())
                .spawn(move || {
                    struct Liveness(Arc<AtomicBool>, ControlEndpoint);
                    impl Drop for Liveness {
                        fn drop(&mut self) {
                            self.1.deactivate();
                            self.0.store(false, Ordering::Release);
                        }
                    }
                    let _liveness = Liveness(alive.clone(), endpoint.clone());
                    alive.store(true, Ordering::Release);
                    let _ = ready_tx.send(());
                    let mut checked = Instant::now();
                    while !stop.load(Ordering::Acquire) {
                        if checked.elapsed() >= Duration::from_millis(500) {
                            if socket.server_current().is_err() {
                                return;
                            }
                            checked = Instant::now();
                        }
                        match listener.accept() {
                            Ok((stream, _)) => {
                                if socket.server_current().is_err() {
                                    return;
                                }
                                // An unauthenticated, malformed or abandoned local
                                // connection is not itself a service-wide failure.
                                let _ = serve_one(stream, &socket, &endpoint);
                            }
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                thread::sleep(Duration::from_millis(25))
                            }
                            Err(_) => return,
                        }
                    }
                })?,
        );
        ready_rx.recv_timeout(IO_LIMIT)?;
        server.check()?;
        server.endpoint.activate()?;
        Ok(server)
    }
}

impl LiveControlServer {
    /// Atomics only: do not let the runtime's child wait loop block on
    /// user requests, filesystem metadata or Documents Portal.
    pub fn check(&self) -> Result<()> {
        if !self.alive.load(Ordering::Acquire) {
            return Err("live review transport no longer serving".into());
        }
        Ok(())
    }
}

impl Drop for LiveControlServer {
    fn drop(&mut self) {
        self.endpoint.deactivate();
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        // Only remove the exact socket created by this supervisor.
        if self
            .socket
            .profile
            .as_deref()
            .is_some_and(|profile| self.socket.current(profile).is_ok())
            && let Ok(name) = CString::new(self.socket.leaf.as_bytes())
        {
            // SAFETY: fixed checked leaf and pinned directory.
            unsafe {
                libc::unlinkat(self.socket.directory.as_raw_fd(), name.as_ptr(), 0);
            }
        }
    }
}

fn serve_one(stream: UnixStream, socket: &NamedSocket, endpoint: &ControlEndpoint) -> Result<()> {
    require_cloexec(&stream)?;
    stream.set_nonblocking(true)?;
    let cred = credentials(&stream)?;
    let peer = Peer::open(cred.pid)?;
    let request = serde_json::from_slice::<ControlRequest>(&recv_frame(
        &stream,
        REQUEST_LIMIT,
        Instant::now() + IO_LIMIT,
    )?)?;
    request.validate()?;
    peer.validate()?;
    if credentials(&stream)?.pid != cred.pid {
        return Err("live review client changed".into());
    }
    socket.server_current()?;
    // Only a fully authenticated host request enters the typed mailbox.
    let reply = endpoint.exchange(request.clone())?;
    reply.validate_for(&request)?;
    peer.validate()?;
    socket.server_current()?;
    send_frame(
        &stream,
        &serde_json::to_vec(&reply)?,
        MAX_FRAME,
        Instant::now() + IO_LIMIT,
    )
}

/// Connect to the name derived from the actual verified Candidate lease.
/// The caller rechecks the Candidate before sending and after confirmation.
/// No reconnect/retry is performed after a possible mutation.
pub fn exchange_live(
    profile: &File,
    lease: &OsStr,
    pid: i32,
    request: &ControlRequest,
    recheck: impl Fn() -> Result<()>,
) -> Result<ControlReply> {
    request.validate()?;
    recheck()?;
    let socket = NamedSocket::pin(profile, None, control_dir(profile, false)?, leaf(lease)?)?;
    let stream = connect_now(&socket.path)?;
    if credentials(&stream)?.pid != pid {
        return Err("live review endpoint is not the verified supervisor".into());
    }
    socket.current(profile)?;
    recheck()?;
    send_frame(
        &stream,
        &serde_json::to_vec(request)?,
        REQUEST_LIMIT,
        Instant::now() + IO_LIMIT,
    )?;
    let reply = serde_json::from_slice::<ControlReply>(&recv_frame(
        &stream,
        MAX_FRAME,
        Instant::now() + RESPONSE_LIMIT,
    )?)?;
    reply.validate_for(request)?;
    if credentials(&stream)?.pid != pid {
        return Err("live review endpoint changed".into());
    }
    socket.current(profile)?;
    recheck()?;
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn control_name_is_only_derived_from_valid_lease() {
        assert_eq!(
            leaf(OsStr::new("lease-Abc4567890123456")).unwrap(),
            "lease-Abc4567890123456.sock"
        );
        for bad in [
            "../lease-Abc4567890123456",
            "lease-small",
            "lease-Abc4567890123456.sock",
            "lease-0123/56789012345",
        ] {
            assert!(leaf(OsStr::new(bad)).is_err());
        }
    }
    #[test]
    fn held_profile_lock_survives_arc_and_disjoint_control_pins() {
        const PATH_ENV: &str = "BUNDLE_CONTROL_LOCK_TEST_PATH";
        const PID_ENV: &str = "BUNDLE_CONTROL_LOCK_TEST_PID";
        let mut lock: libc::flock = unsafe { std::mem::zeroed() };
        lock.l_whence = libc::SEEK_SET as _;
        lock.l_start = 3;
        lock.l_len = 1;
        if let Some(path) = std::env::var_os(PATH_ENV) {
            // Independent process: F_GETLK must observe the supervisor's
            // live read record even after control directory pins are closed.
            let file = File::open(path).unwrap();
            lock.l_type = libc::F_WRLCK as _;
            assert_eq!(
                unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETLK, &mut lock) },
                0
            );
            assert_eq!(i32::from(lock.l_type), libc::F_RDLCK);
            assert_eq!(
                lock.l_pid,
                std::env::var(PID_ENV).unwrap().parse::<i32>().unwrap()
            );
            eprintln!("independent profile lease observed");
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        fs::set_permissions(tmp.path(), Permissions::from_mode(0o700)).unwrap();
        let profile = Arc::new(File::open(tmp.path()).unwrap());
        lock.l_type = libc::F_RDLCK as _;
        assert_eq!(
            unsafe { libc::fcntl(profile.as_raw_fd(), libc::F_SETLK, &mut lock) },
            0
        );
        fs::create_dir(tmp.path().join(DIR)).unwrap();
        let held = Arc::clone(&profile);
        let child =
            protected_child(&held, OsStr::new(DIR), libc::O_DIRECTORY | libc::O_RDONLY).unwrap();
        assert_ne!(
            child.metadata().unwrap().ino(),
            profile.metadata().unwrap().ino()
        );
        drop(child);
        drop(held);
        let output=std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact","instances::control_socket::tests::held_profile_lock_survives_arc_and_disjoint_control_pins","--nocapture"])
            .env(PATH_ENV,tmp.path())
            .env(PID_ENV,unsafe{libc::getpid()}.to_string())
            .output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("independent profile lease observed")
        );
    }

    #[test]
    fn lease_name_witness_rejects_missing_or_substituted_inode() {
        let tmp = tempfile::tempdir().unwrap();
        fs::set_permissions(tmp.path(), Permissions::from_mode(0o700)).unwrap();
        let profile = File::open(tmp.path()).unwrap();
        let dir_path = tmp.path().join(super::super::DIR);
        fs::create_dir(&dir_path).unwrap();
        fs::set_permissions(&dir_path, Permissions::from_mode(0o700)).unwrap();
        let dir = protected_child(
            &profile,
            OsStr::new(super::super::DIR),
            libc::O_DIRECTORY | libc::O_RDONLY,
        )
        .unwrap();
        let name = OsString::from("lease-Abc4567890123456");
        let path = dir_path.join(&name);
        let file = File::create(&path).unwrap();
        file.set_permissions(Permissions::from_mode(0o600)).unwrap();
        let witness = LeaseWitness {
            directory: dir,
            name,
            stamp: Stamp::from(check_file(&file).unwrap()),
        };
        witness.current(&profile).unwrap();
        fs::rename(&path, dir_path.join("old")).unwrap();
        assert!(witness.current(&profile).is_err());
        let replacement = File::create(&path).unwrap();
        replacement
            .set_permissions(Permissions::from_mode(0o600))
            .unwrap();
        assert!(witness.current(&profile).is_err());
    }

    #[test]
    fn frame_roundtrip_limits_and_trailing_data() {
        let (a, b) = match UnixStream::pair() {
            Ok(pair) => pair,
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                eprintln!("NOT RUN: local AF_UNIX socketpair unavailable");
                return;
            }
            Err(error) => panic!("socketpair: {error}"),
        };
        a.set_nonblocking(true).unwrap();
        b.set_nonblocking(true).unwrap();
        send_frame(&a, b"{}", REQUEST_LIMIT, Instant::now() + IO_LIMIT).unwrap();
        assert_eq!(
            recv_frame(&b, REQUEST_LIMIT, Instant::now() + IO_LIMIT).unwrap(),
            b"{}"
        );
        let (mut a, b) = UnixStream::pair().unwrap();
        a.write_all(b"\0\0\0\x02{}x").unwrap();
        a.shutdown(std::net::Shutdown::Write).unwrap();
        b.set_nonblocking(true).unwrap();
        assert!(recv_frame(&b, REQUEST_LIMIT, Instant::now() + IO_LIMIT).is_err());
        let (mut a, b) = UnixStream::pair().unwrap();
        a.write_all(&u32::MAX.to_be_bytes()).unwrap();
        a.shutdown(std::net::Shutdown::Write).unwrap();
        b.set_nonblocking(true).unwrap();
        assert!(recv_frame(&b, REQUEST_LIMIT, Instant::now() + IO_LIMIT).is_err());
    }
}
