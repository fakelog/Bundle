//! Trusted, one-shot service admission guard for the fixed systemd unit.
//! Not a daemon, a package hook, a CLI run command, or a whole-tree
//! verification substitute. No launch integration is supplied here.
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
compile_error!("bundle-service-guard requires Linux x86-64");

mod args;
mod entry;
mod filter;
mod mounts;
mod native;
mod procfs;
mod resources;

use args::Args;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Fault {
    Arguments,
    Descriptors,
    Identity,
    Proc,
    Native,
    Mounts,
    Cgroup,
    Network,
    Filter,
    Artifact,
    Timeout,
    Exec,
}
type Result<T> = std::result::Result<T, Fault>;
impl Fault {
    fn label(self) -> &'static str {
        match self {
            Self::Arguments => "invalid manager arguments",
            Self::Descriptors => "unexpected inherited descriptors",
            Self::Identity => "unqualified service identity or prefilter",
            Self::Proc => "unverified procfs authority",
            Self::Native => "unverified native descriptor",
            Self::Mounts => "unqualified mount topology",
            Self::Cgroup => "unqualified resource limits",
            Self::Network => "inherited isolation probe refused",
            Self::Filter => "guard isolation filter failed",
            Self::Artifact => "verified executable identity changed or invalid",
            Self::Timeout => "guard deadline expired",
            Self::Exec => "exact payload execution failed",
        }
    }
}

// Unit start timeout is 30 s. A guard-only terminating alarm prevents a
// stuck ordinary interruptible operation; monotonic checks bind the whole
// validation. This cannot override a kernel uninterruptible I/O stall.
struct Deadline {
    start: Instant,
}
impl Deadline {
    fn arm() -> Result<Self> {
        let mut set = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
        // SAFETY: local writable signal mask; SIGALRM is guard-only and
        // default termination is fail-closed. No handler or child process.
        if unsafe { libc::sigemptyset(set.as_mut_ptr()) } != 0 {
            return Err(Fault::Timeout);
        }
        let mut set = unsafe { set.assume_init() };
        if unsafe { libc::sigaddset(&mut set, libc::SIGALRM) } != 0
            || unsafe { libc::signal(libc::SIGALRM, libc::SIG_DFL) } == libc::SIG_ERR
            || unsafe { libc::sigprocmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut()) } != 0
        {
            return Err(Fault::Timeout);
        }
        unsafe { libc::alarm(25) };
        Ok(Self {
            start: Instant::now(),
        })
    }
    fn check(&self) -> Result<()> {
        if self.start.elapsed() >= Duration::from_secs(25) {
            Err(Fault::Timeout)
        } else {
            Ok(())
        }
    }
}

fn admit() -> Result<()> {
    let deadline = Deadline::arm()?;
    let args = Args::parse(std::env::args_os())?;
    procfs::initial_descriptors()?;
    let root = native::root()?;
    let proc = procfs::Proc::open(&root)?;
    proc.credentials(&args)?;
    deadline.check()?;
    let qualified = mounts::qualify(&root, &proc, &args)?;
    resources::prove(&proc, &qualified.cgroup, &args)?;
    // Verify the already present systemd filter rather than allowing our
    // additional narrower BPF layer to hide an unqualified inherited setup.
    filter::probe()?;
    entry::self_guard(&root, &proc, &args, qualified.guard_mount, &deadline)?;
    let entry = entry::Entry::open(&root, &args, qualified.root_mount, &deadline)?;
    deadline.check()?;
    filter::install()?;
    filter::probe()?;
    proc.credentials(&args)?;
    resources::prove(&proc, &qualified.cgroup, &args)?;
    qualified.current(&root, &proc)?;
    proc.final_descriptors()?;
    deadline.check()?;
    // Every owned auxiliary descriptor is CLOEXEC. The final entry is
    // the exact originally verified RO descriptor, not a reopened path.
    entry.exec(&args, &deadline)
}

fn main() {
    if let Err(error) = admit() {
        eprintln!("bundle-service-guard: {}", error.label());
        std::process::exit(126);
    }
}
