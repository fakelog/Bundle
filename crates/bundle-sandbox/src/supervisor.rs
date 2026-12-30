//! The CLI and ELF runtime have one owning supervisor for one bwrap process.
//! Optional in-process services report health; only this owner waits/reaps.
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
        mut control: Option<bundle_permissions::instances::SupervisorLease>,
        control_required: bool,
        check_in_process_service: impl Fn() -> Result<()>,
    ) -> Result<ExitStatus> {
        if control_required && control.is_none() {
            return Err("required instance lease unavailable".into());
        }
        let mut deadline = None;
        let mut cooperative_deadline = None;
        let child_pidfd = if control.is_some() {
            match own_child_pidfd(child) {
                Ok(fd) => Some(fd),
                Err(error) => {
                    if control_required {
                        return Err("required instance control unavailable".into());
                    }
                    eprintln!("instance control unavailable: {error}");
                    control = None;
                    None
                }
            }
        } else {
            None
        };
        loop {
            // An opt-in live portal may fail independently of the app.
            // Its in-process health witness is only an atomic observation,
            // never a potentially blocking bus or filesystem request here.
            if let Err(error) = check_in_process_service() {
                stop_owned_child(child)?;
                return Err(error);
            }
            if let Some(status) = child.try_wait()? {
                return Ok(status);
            }
            let signal = PENDING.swap(0, Ordering::Relaxed);
            // Preserve the existing external signal path. A cooperative
            // request never enters this descendant-searching path.
            if signal != 0 {
                if deadline.is_some()
                    || cooperative_deadline.is_some()
                    || !forward(child.id(), signal)
                {
                    let _ = child.kill();
                    return Ok(child.wait()?);
                }
                deadline = Some(Instant::now() + Duration::from_secs(5));
            }
            if deadline.is_some_and(|d| Instant::now() >= d) {
                let _ = child.kill();
                return Ok(child.wait()?);
            }

            if let Some(fd) = child_pidfd.as_ref() {
                if deadline.is_none()
                    && cooperative_deadline.is_none()
                    && let Some(lease) = control.as_ref()
                {
                    match lease.stop_requested() {
                        Ok(true) => match signal_owned_child(fd, libc::SIGTERM) {
                            Ok(()) => {
                                cooperative_deadline =
                                    Some(Instant::now() + Duration::from_secs(5));
                            }
                            Err(error) => {
                                if control_required {
                                    return Err("required instance control unavailable".into());
                                }
                                eprintln!("instance control unavailable: {error}");
                                control = None;
                            }
                        },
                        Ok(false) => {}
                        Err(error) => {
                            if control_required {
                                return Err("required instance control unavailable".into());
                            }
                            eprintln!("instance control unavailable: {error}");
                            control = None;
                        }
                    }
                }
                if cooperative_deadline.is_some_and(|d| Instant::now() >= d) {
                    // Only the original Child's pinned pidfd. Never search
                    // /proc descendants or fall back to a numeric PID.
                    match signal_owned_child(fd, libc::SIGKILL) {
                        Ok(()) => return Ok(child.wait()?),
                        Err(error) => {
                            if control_required {
                                return Err("required instance control unavailable".into());
                            }
                            eprintln!("instance control unavailable: {error}");
                            control = None;
                            cooperative_deadline = None;
                        }
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(40));
        }
    }
}

/// This direct waitable child has exactly one owner/waiter. A terminal
/// service failure must not leave its mounted per-instance authority live.
pub(super) fn stop_owned_child(child: &mut Child) -> Result<()> {
    if child.try_wait()?.is_some() {
        return Ok(());
    }
    if let Err(error) = child.kill() {
        // A regular exit racing the signal is fine if actually reaped.
        if child.try_wait()?.is_some() {
            return Ok(());
        }
        return Err(format!("live FileChooser instance termination not confirmed: {error}").into());
    }
    child.wait()?;
    Ok(())
}

/// This is our direct, unreaped spawn child, not a PID taken from a record,
/// process listing or descendant traversal. Check SIGCHLD disposition to
/// ensure automatic reaping (and therefore PID recycling) cannot occur.
/// The single-threaded supervisor is its only waiter.
fn own_child_pidfd(child: &Child) -> io::Result<OwnedFd> {
    let mut action = std::mem::MaybeUninit::<libc::sigaction>::uninit();
    // SAFETY: query only; sigaction initializes the supplied result on success.
    if unsafe { libc::sigaction(libc::SIGCHLD, std::ptr::null(), action.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let action = unsafe { action.assume_init() };
    if action.sa_sigaction != libc::SIG_DFL || action.sa_flags & libc::SA_NOCLDWAIT != 0 {
        return Err(io::Error::other("cannot pin an auto-reaped child"));
    }
    // SAFETY: this Child has not been waited on; only this supervisor reaps
    // it. An exited child retains its PID until wait/try_wait reaps it.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id(), 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw as i32) })
}

fn signal_owned_child(fd: &OwnedFd, signal: i32) -> io::Result<()> {
    // SAFETY: the pidfd identifies our original Child and null siginfo is
    // the standard pidfd_send_signal form.
    if unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd.as_raw_fd(),
            signal,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    } == 0
    {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ESRCH) {
        // Child already exited; wait/try_wait still observes its status.
        Ok(())
    } else {
        Err(err)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_live_service_failure_stops_the_owned_child() {
        let mut child = std::process::Command::new("/usr/bin/sleep")
            .arg("60")
            .spawn()
            .unwrap();
        // No global signal handler changes in a parallel unit test.
        let signals = Signals(Vec::new());
        let error = signals
            .wait(
                &mut child,
                None,
                false,
                || Err("service health lost".into()),
            )
            .unwrap_err();
        assert_eq!(error.to_string(), "service health lost");
        assert!(!child.try_wait().unwrap().unwrap().success());
    }
}
