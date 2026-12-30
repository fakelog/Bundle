//! An isolated message bus, not a proxy. No host services, activation dirs,
//! inherited environment, host bus address, or arbitrary executable path.
use crate::session_bus::{
    LeaseExclusion, PRIVATE_BUS_PATH, ProxyExecutableProof, ProxyOutputDir, ProxyOutputSocket,
    SessionBusProof,
};
use bundle_core::Result;
use std::{
    ffi::CString,
    fs::File,
    io::{self, Seek, SeekFrom, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{net::UnixStream, process::CommandExt},
    },
    process::{Child, Command},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

fn config(path: &str) -> Result<String> {
    if !path.starts_with("/run/user/")
        || !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_.-".contains(&b))
    {
        return Err("invalid private bus endpoint".into());
    }
    // This bus has no includes, service directories or activation helper.
    // Calls can only reach the private daemon or peers in this instance.
    Ok(format!(
        r#"<busconfig>
<type>session</type>
<listen>unix:path={path}</listen>
<auth>EXTERNAL</auth>
<policy context="default">
  <allow user="*"/>
  <allow own="org.freedesktop.portal.Desktop"/>
  <allow send_destination="*"/>
  <allow receive_sender="*"/>
</policy>
<limit name="max_message_size">65536</limit>
<limit name="max_incoming_bytes">262144</limit>
<limit name="max_outgoing_bytes">262144</limit>
<limit name="max_message_unix_fds">0</limit>
<limit name="max_completed_connections">16</limit>
<limit name="max_incomplete_connections">8</limit>
<limit name="max_connections_per_user">16</limit>
</busconfig>"#
    ))
}

fn sealed_config(contents: &str) -> Result<File> {
    let raw = unsafe {
        libc::memfd_create(
            c"bundle-private-bus-config".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let mut file = unsafe { File::from_raw_fd(raw) };
    if raw < 3 {
        let fd = unsafe { libc::fcntl(raw, libc::F_DUPFD_CLOEXEC, 3) };
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        file = unsafe { File::from_raw_fd(fd) };
    }
    file.write_all(contents.as_bytes())?;
    file.seek(SeekFrom::Start(0))?;
    if unsafe {
        libc::fcntl(
            file.as_raw_fd(),
            libc::F_ADD_SEALS,
            libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL,
        )
    } < 0
    {
        return Err(io::Error::last_os_error().into());
    }
    Ok(file)
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct ExecutableStamp {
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
impl ExecutableStamp {
    #[allow(clippy::unnecessary_cast)]
    fn read(f: &File) -> io::Result<Self> {
        let mut s = std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe { libc::fstat(f.as_raw_fd(), s.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let s = unsafe { s.assume_init() };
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
}

fn waitable() -> Result<()> {
    let mut s = std::mem::MaybeUninit::<libc::sigaction>::uninit();
    if unsafe { libc::sigaction(libc::SIGCHLD, std::ptr::null(), s.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let s = unsafe { s.assume_init() };
    if s.sa_sigaction != libc::SIG_DFL || s.sa_flags & libc::SA_NOCLDWAIT != 0 {
        return Err("private bus child must remain waitable".into());
    }
    Ok(())
}

fn stop(child: &mut Child) -> bool {
    match child.try_wait() {
        Ok(Some(_)) => return true,
        Ok(None) if waitable().is_ok() => (),
        _ => return false,
    }
    let _ = child.kill();
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            _ => return false,
        }
    }
}

pub(super) struct PrivateBus {
    child: Mutex<Child>,
    binary: ProxyExecutableProof,
    upstream: SessionBusProof,
    output: ProxyOutputDir,
    socket: Option<ProxyOutputSocket>,
}
impl PrivateBus {
    pub(super) fn start(exclusion: LeaseExclusion) -> Result<Self> {
        waitable()?;
        let upstream = SessionBusProof::open_with_exclusion(Some(exclusion))?;
        let binary = ProxyExecutableProof::open_private_bus(exclusion)?;
        let output = upstream.allocate_proxy_output()?;
        let prepared = (|| -> Result<_> {
            let config = sealed_config(&config(output.socket_path())?)?;
            let fd = config.as_raw_fd();
            let arg = CString::new(format!("--config-file=/proc/self/fd/{fd}"))?;
            let stamp = ExecutableStamp::read(binary.file())?;
            let executable = Arc::clone(binary.file());
            let parent = unsafe { libc::getpid() };
            let mut cmd = Command::new(PRIVATE_BUS_PATH);
            cmd.env_clear()
                .current_dir("/")
                .args(["--nofork", "--nopidfile"])
                .arg(arg.to_str()?)
                .stdin(binary.null_stdio()?)
                .stdout(binary.null_stdio()?)
                .stderr(binary.null_stdio()?);
            // All preparation is complete. Only the sealed config survives,
            // and the pinned root-owned executable is invoked by descriptor.
            unsafe {
                cmd.pre_exec(move || {
                    if ExecutableStamp::read(&executable)? != stamp {
                        return Err(io::Error::from_raw_os_error(libc::ESTALE));
                    }
                    if libc::prctl(
                        libc::PR_SET_PDEATHSIG,
                        libc::SIGKILL as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                    ) != 0
                        || libc::getppid() != parent
                    {
                        return Err(io::Error::from_raw_os_error(libc::ECHILD));
                    }
                    if libc::prctl(
                        libc::PR_SET_NO_NEW_PRIVS,
                        1 as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                    ) != 0
                        || libc::syscall(
                            libc::SYS_close_range,
                            3u32,
                            u32::MAX,
                            libc::CLOSE_RANGE_CLOEXEC,
                        ) != 0
                        || libc::fcntl(config.as_raw_fd(), libc::F_SETFD, 0) != 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                    let argv = [
                        c"/usr/bin/dbus-daemon".as_ptr(),
                        c"--nofork".as_ptr(),
                        c"--nopidfile".as_ptr(),
                        arg.as_ptr(),
                        std::ptr::null(),
                    ];
                    let env: [*const libc::c_char; 1] = [std::ptr::null()];
                    libc::syscall(
                        libc::SYS_execveat,
                        executable.as_raw_fd(),
                        c"".as_ptr(),
                        argv.as_ptr(),
                        env.as_ptr(),
                        libc::AT_EMPTY_PATH,
                    );
                    Err(io::Error::last_os_error())
                });
            }
            upstream.recheck()?;
            binary.recheck()?;
            output.recheck_empty(&upstream)?;
            waitable()?;
            Ok(cmd)
        })();
        let mut cmd = match prepared {
            Ok(cmd) => cmd,
            Err(e) => {
                output.cleanup_after_exit(&upstream, None);
                return Err(e);
            }
        };
        // On ambiguous spawn failure do not delete the private output name.
        let child = cmd.spawn()?;
        drop(cmd);
        let mut bus = Self {
            child: Mutex::new(child),
            binary,
            upstream,
            output,
            socket: None,
        };
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            bus.alive()?;
            if let Ok(socket) = bus.output.pin_socket(&bus.upstream) {
                bus.socket = Some(socket);
                break;
            }
            if Instant::now() >= deadline {
                return Err("private bus did not become ready".into());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        bus.recheck()?;
        Ok(bus)
    }
    fn alive(&self) -> Result<u32> {
        waitable()?;
        let mut child = self.child.lock().map_err(|_| "private bus unavailable")?;
        if child.try_wait()?.is_some() {
            return Err("private bus exited".into());
        }
        Ok(child.id())
    }
    pub(super) fn socket(&self) -> &File {
        self.socket.as_ref().expect("ready private bus").socket()
    }
    pub(super) fn recheck_metadata(&self) -> Result<()> {
        self.alive()?;
        self.binary.recheck_metadata()?;
        self.upstream.recheck_metadata()?;
        self.output.recheck_socket(
            &self.upstream,
            self.socket.as_ref().ok_or("missing private bus socket")?,
        )?;
        Ok(())
    }
    pub(super) fn recheck(&self) -> Result<()> {
        self.binary.recheck()?;
        self.upstream.recheck()?;
        self.recheck_metadata()
    }
    pub(super) fn connect(&self) -> Result<UnixStream> {
        self.recheck_metadata()?;
        let child = self.alive()?;
        let stream = UnixStream::connect(self.output.socket_path())?;
        let mut cred = std::mem::MaybeUninit::<libc::ucred>::uninit();
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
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
            return Err("private bus peer unavailable".into());
        }
        let cred = unsafe { cred.assume_init() };
        if cred.pid <= 0 || cred.pid as u32 != child || cred.uid != unsafe { libc::geteuid() } {
            return Err("private bus peer changed".into());
        }
        self.recheck_metadata()?;
        stream.set_nonblocking(true)?;
        Ok(stream)
    }
}
impl Drop for PrivateBus {
    fn drop(&mut self) {
        if self.child.get_mut().is_ok_and(stop) {
            self.output
                .cleanup_after_exit(&self.upstream, self.socket.as_ref());
        } else {
            eprintln!("private FileChooser bus shutdown not confirmed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn configuration_no_host_activation_or_includes() {
        let c = config("/run/user/1000/.bundle-123/bus").unwrap();
        for absent in [
            "<include",
            "<includedir",
            "standard_session_servicedirs",
            "servicedir",
            "servicehelper",
        ] {
            assert!(!c.contains(absent));
        }
        assert!(config("/run/user/1000/</listen>").is_err());
        assert!(config("/tmp/bus").is_err());
    }
}
