//! Per-process ceilings. Preserve stricter limits inherited from the caller.
use std::{io, os::unix::process::CommandExt, process::Command};

pub enum Target {
    Application,
    Driver,
}

pub fn restrict(command: &mut Command, target: Target) {
    let (files, gib) = match target {
        Target::Application => (4096, 8),
        Target::Driver => (256, 1),
    };
    // SAFETY: only the child changes its own limits before exec. No heap
    // allocation, locks or buffered I/O in the pre_exec hook.
    unsafe {
        command.pre_exec(move || {
            for (resource, ceiling) in [
                (libc::RLIMIT_CORE, 0),
                (libc::RLIMIT_NOFILE, files),
                (libc::RLIMIT_AS, gib << 30),
            ] {
                let mut limit = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::getrlimit(resource, &mut limit) != 0 {
                    return Err(io::Error::last_os_error());
                }
                limit.rlim_max = limit.rlim_max.min(ceiling);
                limit.rlim_cur = limit.rlim_cur.min(limit.rlim_max);
                if libc::setrlimit(resource, &limit) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
}
