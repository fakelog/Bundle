//! Classic BPF for seccomp_data on Linux x86_64. Unsupported ABIs fail closed.
use bundle_core::Result;
use libc::*;
use std::{
    fs::File,
    io::{self, Seek, Write},
    os::{fd::FromRawFd, unix::process::CommandExt},
    process::Command,
};

fn instruction(out: &mut Vec<sock_filter>, code: u16, jt: u8, jf: u8, k: u32) {
    out.push(sock_filter { code, jt, jf, k });
}

const LOAD: u16 = 0x20;
const JEQ: u16 = 0x15;
const JSET: u16 = 0x45;
const RET: u16 = 0x06;
const DENY: u32 = SECCOMP_RET_ERRNO | EPERM as u32;
const ALLOW: u32 = SECCOMP_RET_ALLOW;

// Linux x86_64 UAPI: sync_file.h and dma-buf.h. Check the full request,
// including direction and payload size; neither ioctl family is GPU-exclusive.
const GPU_SYNC_REQUESTS: [u32; 6] = [
    _IOWR::<[u8; 48]>(b'>' as u32, 3) as u32, // SYNC_IOC_MERGE
    _IOWR::<[u8; 56]>(b'>' as u32, 4) as u32, // SYNC_IOC_FILE_INFO
    _IOW::<[u64; 2]>(b'>' as u32, 5) as u32,  // SYNC_IOC_SET_DEADLINE
    _IOW::<u64>(b'b' as u32, 0) as u32,       // DMA_BUF_IOCTL_SYNC
    _IOWR::<[u32; 2]>(b'b' as u32, 2) as u32, // DMA_BUF_IOCTL_EXPORT_SYNC_FILE
    _IOW::<[u32; 2]>(b'b' as u32, 3) as u32,  // DMA_BUF_IOCTL_IMPORT_SYNC_FILE
];

// Little-endian x86_64 seccomp_data.args. Integer selectors use their low
// 32 bits. Pointer comparisons must also test the high word.
const fn arg(index: u32) -> u32 {
    16 + index * 8
}

// Each body returns a decision or restores the syscall number. On a miss skip it with the syscall number
// still in the accumulator, independent of the number of argument checks.
fn rule(out: &mut Vec<sock_filter>, nr: c_long, body: impl FnOnce(&mut Vec<sock_filter>)) {
    let start = out.len();
    instruction(out, JEQ, 0, 0, nr as u32);
    body(out);
    out[start].jf = u8::try_from(out.len() - start - 1).expect("static BPF rule too long");
}

fn allow_values(out: &mut Vec<sock_filter>, nr: c_long, index: u32, values: &[u32]) {
    rule(out, nr, |b| {
        instruction(b, LOAD, 0, 0, arg(index));
        for value in values {
            instruction(b, JEQ, 0, 1, *value);
            instruction(b, RET, 0, 0, ALLOW);
        }
        instruction(b, RET, 0, 0, DENY);
    });
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DeviceAccess {
    None,
    Drm,
    Serial,
    Custom,
}

enum Profile {
    Application { network: bool, access: DeviceAccess },
    Driver { check: bool },
}

fn compile(profile: Profile) -> Vec<sock_filter> {
    let mut out = Vec::new();
    instruction(&mut out, LOAD, 0, 0, 4);
    instruction(&mut out, JEQ, 1, 0, 0xc000003e);
    instruction(&mut out, RET, 0, 0, SECCOMP_RET_KILL_PROCESS);
    instruction(&mut out, LOAD, 0, 0, 0);
    // clone3 takes a pointer, force libc to fall back to clone.
    instruction(&mut out, JEQ, 0, 1, SYS_clone3 as u32);
    instruction(&mut out, RET, 0, 0, SECCOMP_RET_ERRNO | ENOSYS as u32);
    instruction(&mut out, JEQ, 0, 4, SYS_clone as u32);
    instruction(&mut out, LOAD, 0, 0, arg(0));
    let ns = CLONE_NEWUSER
        | CLONE_NEWNS
        | CLONE_NEWIPC
        | CLONE_NEWNET
        | CLONE_NEWPID
        | CLONE_NEWUTS
        | CLONE_NEWCGROUP
        | CLONE_UNTRACED;
    instruction(&mut out, JSET, 0, 1, ns as u32);
    instruction(&mut out, RET, 0, 0, DENY);
    instruction(&mut out, RET, 0, 0, ALLOW);

    allow_values(
        &mut out,
        SYS_prctl,
        0,
        &[
            PR_GET_NAME as u32,
            PR_SET_NAME as u32,
            PR_GET_PDEATHSIG as u32,
            PR_SET_PDEATHSIG as u32,
            PR_GET_DUMPABLE as u32,
            PR_GET_SECCOMP as u32,
            PR_GET_NO_NEW_PRIVS as u32,
            PR_SET_NO_NEW_PRIVS as u32,
            PR_CAPBSET_READ as u32,
            PR_SET_VMA as u32,
        ],
    );
    // Allow loading executable file segments, but no anonymous executable
    // mappings, writable executable mappings or executable transitions.
    rule(&mut out, SYS_mmap, |b| {
        instruction(b, LOAD, 0, 0, arg(2));
        instruction(b, JSET, 1, 0, PROT_EXEC as u32);
        instruction(b, RET, 0, 0, ALLOW);
        instruction(b, JSET, 0, 1, PROT_WRITE as u32);
        instruction(b, RET, 0, 0, DENY);
        instruction(b, LOAD, 0, 0, arg(3));
        instruction(b, JSET, 0, 1, MAP_ANONYMOUS as u32);
        instruction(b, RET, 0, 0, DENY);
        instruction(b, RET, 0, 0, ALLOW);
    });
    rule(&mut out, SYS_mprotect, |b| {
        instruction(b, LOAD, 0, 0, arg(2));
        instruction(b, JSET, 0, 1, PROT_EXEC as u32);
        instruction(b, RET, 0, 0, DENY);
        instruction(b, RET, 0, 0, ALLOW);
    });
    // Query only: new_limit must be NULL.
    rule(&mut out, SYS_prlimit64, |b| {
        for offset in [arg(2), arg(2) + 4] {
            instruction(b, LOAD, 0, 0, offset);
            instruction(b, JEQ, 1, 0, 0);
            instruction(b, RET, 0, 0, DENY);
        }
        instruction(b, RET, 0, 0, ALLOW);
    });
    let mut requests = vec![TCGETS as u32, TIOCGWINSZ as u32, FIONREAD as u32];
    allow_values(&mut out, SYS_socketpair, 0, &[AF_UNIX as u32]);
    match profile {
        Profile::Driver { check } => {
            // libfuse mounts read-only. Never grant bind, remount, move,
            // propagation changes, or the ability to unmount other paths.
            let flags = MS_RDONLY | MS_NOSUID | MS_NODEV | if check { MS_NOEXEC } else { 0 };
            rule(&mut out, SYS_mount, |b| {
                instruction(b, LOAD, 0, 0, arg(3) + 4);
                instruction(b, JEQ, 1, 0, 0);
                instruction(b, RET, 0, 0, DENY);
                instruction(b, LOAD, 0, 0, arg(3));
                instruction(b, JEQ, 0, 1, flags as u32);
                instruction(b, RET, 0, 0, ALLOW);
                instruction(b, RET, 0, 0, DENY);
            });
        }
        Profile::Application { network, access } => {
            // Classic seccomp cannot resolve file descriptors. Select this
            // profile only after verifying the actual staged character nodes.
            match access {
                DeviceAccess::None => {}
                DeviceAccess::Drm => {
                    requests.extend(GPU_SYNC_REQUESTS);
                    rule(&mut out, SYS_ioctl, |b| {
                        instruction(b, LOAD, 0, 0, arg(1));
                        // Linux x86_64 _IOC_TYPE: all DRM drivers use 'd'.
                        instruction(b, 0x54, 0, 0, 0xff00); // BPF_ALU | BPF_AND | BPF_K
                        instruction(b, JEQ, 0, 1, u32::from(b'd') << 8);
                        instruction(b, RET, 0, 0, ALLOW);
                        instruction(b, LOAD, 0, 0, 0); // restore syscall for the base rules
                    });
                }
                DeviceAccess::Serial => {
                    // Exact Linux x86_64 UAPI commands for termios/termios2,
                    // modem bits, break, flow/flush and queue status. These
                    // are application-wide, not per-FD, and never fall back
                    // to the broad Custom or DRM ioctl family.
                    requests.extend([
                        0x5402,     // TCSETS
                        0x5403,     // TCSETSW
                        0x5404,     // TCSETSF
                        0x802c542a, // TCGETS2
                        0x402c542b, // TCSETS2
                        0x402c542c, // TCSETSW2
                        0x402c542d, // TCSETSF2
                        0x5409,     // TCSBRK
                        0x540a,     // TCXONC
                        0x540b,     // TCFLSH
                        0x540c,     // TIOCEXCL
                        0x540d,     // TIOCNXCL
                        0x5411,     // TIOCOUTQ
                        0x5415,     // TIOCMGET
                        0x5416,     // TIOCMBIS
                        0x5417,     // TIOCMBIC
                        0x5418,     // TIOCMSET
                        0x5425,     // TCSBRKP
                        0x5427,     // TIOCSBRK
                        0x5428,     // TIOCCBRK
                        0x80045440, // TIOCGEXCL
                        0x545c,     // TIOCMIWAIT
                        0x545d,     // TIOCGICOUNT
                    ]);
                }
                DeviceAccess::Custom => rule(&mut out, SYS_ioctl, |b| {
                    instruction(b, LOAD, 0, 0, arg(1));
                    // Never allow terminal input injection via inherited terminals.
                    for cmd in [TIOCSTI as u32, TIOCLINUX as u32] {
                        instruction(b, JEQ, 0, 1, cmd);
                        instruction(b, RET, 0, 0, DENY);
                    }
                    instruction(b, RET, 0, 0, ALLOW);
                }),
            }
            requests.extend([FIONBIO as u32, FIOCLEX as u32, FIONCLEX as u32]);
            let mut families = vec![AF_UNIX as u32];
            if network {
                families.extend([AF_INET as u32, AF_INET6 as u32]);
            }
            allow_values(&mut out, SYS_socket, 0, &families);
            for nr in [
                SYS_connect,
                SYS_accept,
                SYS_bind,
                SYS_listen,
                SYS_accept4,
                SYS_memfd_create,
                SYS_execveat,
            ] {
                instruction(&mut out, JEQ, 0, 1, nr as u32);
                instruction(&mut out, RET, 0, 0, ALLOW);
            }
        }
    }
    allow_values(&mut out, SYS_ioctl, 1, &requests);
    for nr in [
        SYS_read,
        SYS_write,
        SYS_open,
        SYS_close,
        SYS_stat,
        SYS_fstat,
        SYS_lstat,
        SYS_poll,
        SYS_lseek,
        SYS_munmap,
        SYS_brk,
        SYS_rt_sigaction,
        SYS_rt_sigprocmask,
        SYS_rt_sigreturn,
        SYS_pread64,
        SYS_pwrite64,
        SYS_readv,
        SYS_writev,
        SYS_access,
        SYS_pipe,
        SYS_select,
        SYS_sched_yield,
        SYS_mremap,
        SYS_msync,
        SYS_mincore,
        SYS_madvise,
        SYS_dup,
        SYS_dup2,
        SYS_pause,
        SYS_nanosleep,
        SYS_getitimer,
        SYS_alarm,
        SYS_setitimer,
        SYS_getpid,
        SYS_sendfile,
        SYS_sendto,
        SYS_recvfrom,
        SYS_sendmsg,
        SYS_recvmsg,
        SYS_shutdown,
        SYS_getsockname,
        SYS_getpeername,
        SYS_setsockopt,
        SYS_getsockopt,
        SYS_fork,
        SYS_vfork,
        SYS_execve,
        SYS_exit,
        SYS_wait4,
        SYS_kill,
        SYS_uname,
        SYS_fcntl,
        SYS_flock,
        SYS_fsync,
        SYS_fdatasync,
        SYS_truncate,
        SYS_ftruncate,
        SYS_getdents,
        SYS_getcwd,
        SYS_chdir,
        SYS_fchdir,
        SYS_rename,
        SYS_mkdir,
        SYS_rmdir,
        SYS_creat,
        SYS_link,
        SYS_unlink,
        SYS_symlink,
        SYS_readlink,
        SYS_chmod,
        SYS_fchmod,
        SYS_umask,
        SYS_gettimeofday,
        SYS_getrlimit,
        SYS_getrusage,
        SYS_sysinfo,
        SYS_times,
        SYS_getuid,
        SYS_getgid,
        SYS_geteuid,
        SYS_getegid,
        SYS_setpgid,
        SYS_getppid,
        SYS_getpgrp,
        SYS_setsid,
        SYS_getgroups,
        SYS_getresuid,
        SYS_getresgid,
        SYS_getpgid,
        SYS_getsid,
        SYS_capget,
        SYS_rt_sigpending,
        SYS_rt_sigtimedwait,
        SYS_rt_sigsuspend,
        SYS_sigaltstack,
        SYS_statfs,
        SYS_fstatfs,
        SYS_sched_getparam,
        SYS_sched_getscheduler,
        SYS_sched_get_priority_max,
        SYS_sched_get_priority_min,
        SYS_arch_prctl,
        SYS_gettid,
        SYS_getxattr,
        SYS_lgetxattr,
        SYS_fgetxattr,
        SYS_listxattr,
        SYS_llistxattr,
        SYS_flistxattr,
        SYS_time,
        SYS_futex,
        SYS_sched_getaffinity,
        SYS_getdents64,
        SYS_set_tid_address,
        SYS_fadvise64,
        SYS_clock_gettime,
        SYS_clock_getres,
        SYS_clock_nanosleep,
        SYS_exit_group,
        SYS_epoll_wait,
        SYS_epoll_ctl,
        SYS_tgkill,
        SYS_waitid,
        SYS_openat,
        SYS_mkdirat,
        SYS_newfstatat,
        SYS_unlinkat,
        SYS_renameat,
        SYS_linkat,
        SYS_symlinkat,
        SYS_readlinkat,
        SYS_fchmodat,
        SYS_faccessat,
        SYS_pselect6,
        SYS_ppoll,
        SYS_set_robust_list,
        SYS_splice,
        SYS_tee,
        SYS_sync_file_range,
        SYS_utimensat,
        SYS_epoll_pwait,
        SYS_signalfd,
        SYS_timerfd_create,
        SYS_eventfd,
        SYS_fallocate,
        SYS_timerfd_settime,
        SYS_timerfd_gettime,
        SYS_signalfd4,
        SYS_eventfd2,
        SYS_epoll_create1,
        SYS_dup3,
        SYS_pipe2,
        SYS_inotify_init1,
        SYS_inotify_add_watch,
        SYS_inotify_rm_watch,
        SYS_preadv,
        SYS_pwritev,
        SYS_recvmmsg,
        SYS_sendmmsg,
        SYS_getcpu,
        SYS_renameat2,
        SYS_getrandom,
        SYS_copy_file_range,
        SYS_preadv2,
        SYS_pwritev2,
        SYS_statx,
        SYS_rseq,
        SYS_close_range,
        SYS_openat2,
        SYS_faccessat2,
        SYS_epoll_pwait2,
        SYS_restart_syscall,
    ] {
        instruction(&mut out, JEQ, 0, 1, nr as u32);
        instruction(&mut out, RET, 0, 0, ALLOW);
    }
    instruction(&mut out, RET, 0, 0, DENY);
    out
}

pub fn restrict_driver(command: &mut Command, check: bool) -> Result<()> {
    let mut rules = compile(Profile::Driver { check });
    let len = u16::try_from(rules.len())?;
    // SAFETY: the closure owns the filter through the syscall. Only
    // async-signal-safe syscalls run between fork and exec.
    unsafe {
        command.pre_exec(move || {
            let program = sock_fprog {
                len,
                filter: rules.as_mut_ptr(),
            };
            // A network grant belongs to the application, never the parser.
            if unshare(CLONE_NEWNET) != 0
                || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                || syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &program) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(())
}

pub fn application(network: bool, access: DeviceAccess) -> Result<File> {
    if network && access == DeviceAccess::Serial {
        return Err("typed serial profile cannot share host networking".into());
    }
    let mut out = Vec::new();
    for rule in compile(Profile::Application { network, access }) {
        out.extend(rule.code.to_le_bytes());
        out.extend([rule.jt, rule.jf]);
        out.extend(rule.k.to_le_bytes());
    }
    // SAFETY: NUL-terminated literal, successful return is a new owned fd.
    let fd = unsafe { memfd_create(c"bundle-filter".as_ptr(), MFD_CLOEXEC | MFD_ALLOW_SEALING) };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.write_all(&out)?;
    let seals = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
    // SAFETY: fd belongs to file and F_ADD_SEALS takes an integer mask.
    if unsafe { fcntl(fd, F_ADD_SEALS, seals) } < 0 {
        return Err(io::Error::last_os_error().into());
    }
    file.rewind()?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_enforces_device_profiles() {
        use DeviceAccess::*;
        for (profile, drm, custom) in [
            (Profile::Driver { check: false }, EPERM, EPERM),
            (Profile::Driver { check: true }, EPERM, EPERM),
            (
                Profile::Application {
                    network: false,
                    access: Serial,
                },
                EPERM,
                EPERM,
            ),
            (
                Profile::Application {
                    network: false,
                    access: None,
                },
                EPERM,
                EPERM,
            ),
            (
                Profile::Application {
                    network: false,
                    access: Drm,
                },
                EBADF,
                EPERM,
            ),
            (
                Profile::Application {
                    network: true,
                    access: Drm,
                },
                EBADF,
                EPERM,
            ),
            (
                Profile::Application {
                    network: false,
                    access: Custom,
                },
                EBADF,
                EBADF,
            ),
        ] {
            let mut code = compile(profile);
            let program = sock_fprog {
                len: code.len().try_into().unwrap(),
                filter: code.as_mut_ptr(),
            };
            // Use an invalid fd: EBADF means the request reached the kernel's
            // ioctl handler, EPERM means the filter rejected it. No device needed.
            let cases = [
                (0xc01064fe_u32, drm),
                (0xc00846fe, custom),
                // Independent x86_64 Linux UAPI numbers, not the policy list.
                (0xc030_3e03, drm),    // SYNC_IOC_MERGE
                (0xc038_3e04, drm),    // SYNC_IOC_FILE_INFO
                (0x4010_3e05, drm),    // SYNC_IOC_SET_DEADLINE
                (0x4008_6200, drm),    // DMA_BUF_IOCTL_SYNC
                (0xc008_6202, drm),    // DMA_BUF_IOCTL_EXPORT_SYNC_FILE
                (0x4008_6203, drm),    // DMA_BUF_IOCTL_IMPORT_SYNC_FILE
                (0xc028_3e03, custom), // merge number, wrong size
                (0x4030_3e03, custom), // merge number, wrong direction
                (0x4010_3e06, custom), // unknown sync_file operation
                (0x4008_6201, custom), // DMA_BUF_SET_NAME
                (0xc018_4800, custom), // DMA_HEAP_IOCTL_ALLOC
                (FIONREAD as u32, EBADF),
                (TIOCSTI as u32, EPERM),
                (TIOCLINUX as u32, EPERM),
            ];
            // SAFETY: the child installs its own filter and uses only direct
            // system calls and _exit. The BPF program remains live until exit.
            unsafe {
                let pid = fork();
                if pid == 0 {
                    if prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                        || syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &program) != 0
                    {
                        _exit(100);
                    }
                    for (i, (cmd, expected)) in cases.iter().enumerate() {
                        if syscall(SYS_ioctl, -1, *cmd, 0) != -1 || *__errno_location() != *expected
                        {
                            _exit(1 + i as i32);
                        }
                    }
                    _exit(0)
                }
                assert!(pid > 0);
                let mut status = 0;
                assert_eq!(waitpid(pid, &mut status, 0), pid);
                assert_eq!(
                    status,
                    0,
                    "drm={drm} custom={custom} exit={}",
                    WEXITSTATUS(status)
                );
            }
        }
    }
}
