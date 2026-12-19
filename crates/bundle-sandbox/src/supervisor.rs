//! The CLI and ELF runtime are single-threaded owners of one bwrap process.
use bundle_core::Result;
use std::{
    fs, io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    process::{Child, ExitStatus},
    sync::atomic::{AtomicI32, Ordering},
    time::{Duration, Instant},
};

static PENDING: AtomicI32 = AtomicI32::new(0);
extern "C" fn record(signal: i32) {
    PENDING.store(signal, Ordering::Relaxed);
}

pub struct Signals(Vec<(i32, libc::sighandler_t)>);

impl Signals {
    pub fn install() -> io::Result<Self> {
        let mut handlers = Self(Vec::new());
        for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGQUIT] {
            // SAFETY: record has the C signal ABI and only performs an atomic store.
            let old = unsafe { libc::signal(signal, record as *const () as libc::sighandler_t) };
            if old == libc::SIG_ERR {
                return Err(io::Error::last_os_error());
            }
            handlers.0.push((signal, old));
        }
        Ok(handlers)
    }

    pub fn wait(
        &self,
        child: &mut Child,
        mut audio: Option<&mut super::audio::Audio>,
    ) -> Result<ExitStatus> {
        let mut deadline = None;
        loop {
            if let Some(status) = child.try_wait()? {
                return Ok(status);
            }
            if let Some(audio) = &mut audio
                && let Err(e) = audio.service()
            {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e.into());
            }
            let signal = PENDING.swap(0, Ordering::Relaxed);
            if signal != 0 {
                if deadline.is_some() || !forward(child.id(), signal) {
                    let _ = child.kill();
                    return Ok(child.wait()?);
                }
                deadline = Some(Instant::now() + Duration::from_secs(5));
            }
            if deadline.is_some_and(|d| Instant::now() >= d) {
                let _ = child.kill();
                return Ok(child.wait()?);
            }
            std::thread::sleep(Duration::from_millis(40));
        }
    }
}

impl Drop for Signals {
    fn drop(&mut self) {
        for &(sig, old) in &self.0 {
            // SAFETY: restore the handlers returned by signal() above.
            unsafe {
                libc::signal(sig, old);
            }
        }
    }
}

// bwrap is PID 1 in each private PID namespace. Its direct child (PID 2)
// is the command. Match both namespace levels, not a process name. Acquire
// pidfds before checking parentage so a recycled PID can never be signalled.
fn forward(root: u32, signal: i32) -> bool {
    let mut pending = vec![root];
    for _ in 0..128 {
        let Some(parent) = pending.pop() else { break };
        let Ok(children) = fs::read_to_string(format!("/proc/{parent}/task/{parent}/children"))
        else {
            continue;
        };
        for pid in children
            .split_whitespace()
            .filter_map(|s| s.parse::<u32>().ok())
        {
            // SAFETY: pidfd_open takes a numeric pid and zero flags.
            let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
            if raw < 0 {
                continue;
            }
            let fd = unsafe { OwnedFd::from_raw_fd(raw as i32) };
            let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) else {
                continue;
            };
            let field = |key: &str| {
                status
                    .lines()
                    .find_map(|s| s.strip_prefix(key))
                    .unwrap_or("")
                    .trim()
            };
            if field("PPid:") != parent.to_string() {
                continue;
            }
            let ids = field("NSpid:").split_whitespace().collect::<Vec<_>>();
            if ids.len() >= 3 && ids.last() == Some(&"2") {
                // SAFETY: live pidfd and null siginfo use standard signal semantics.
                return unsafe {
                    libc::syscall(
                        libc::SYS_pidfd_send_signal,
                        fd.as_raw_fd(),
                        signal,
                        std::ptr::null::<libc::siginfo_t>(),
                        0,
                    ) == 0
                };
            }
            pending.push(pid);
        }
    }
    false
}
