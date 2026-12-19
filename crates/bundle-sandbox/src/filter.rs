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

enum Profile {
    Application { network: bool },
    Driver,
}
fn compile(profile: Profile) -> Vec<sock_filter> {
    let network = matches!(profile, Profile::Application { network: true });
    let mut out = Vec::new();
    let deny = SECCOMP_RET_ERRNO | EPERM as u32;
    const LOAD: u16 = 0x20;
    const JEQ: u16 = 0x15;
    const RET: u16 = 0x06;
    instruction(&mut out, LOAD, 0, 0, 4);
    instruction(&mut out, JEQ, 1, 0, 0xc000003e);
    instruction(&mut out, RET, 0, 0, SECCOMP_RET_KILL_PROCESS);
    instruction(&mut out, LOAD, 0, 0, 0);
    // clone3 takes a pointer, force libc to fall back to clone.
    instruction(&mut out, JEQ, 0, 1, SYS_clone3 as u32);
    instruction(&mut out, RET, 0, 0, SECCOMP_RET_ERRNO | ENOSYS as u32);
    instruction(&mut out, JEQ, 0, 4, SYS_clone as u32);
    instruction(&mut out, LOAD, 0, 0, 16);
    let ns = CLONE_NEWUSER
        | CLONE_NEWNS
        | CLONE_NEWIPC
        | CLONE_NEWNET
        | CLONE_NEWPID
        | CLONE_NEWUTS
        | CLONE_NEWCGROUP
        | CLONE_UNTRACED;
    instruction(&mut out, 0x45, 0, 1, ns as u32);
    instruction(&mut out, RET, 0, 0, deny);
    instruction(&mut out, RET, 0, 0, SECCOMP_RET_ALLOW);

    let families = if network {
        vec![AF_UNIX, AF_INET, AF_INET6]
    } else {
        vec![AF_UNIX]
    };
    instruction(
        &mut out,
        JEQ,
        0,
        (2 + families.len() * 2) as u8,
        SYS_socket as u32,
    );
    instruction(&mut out, LOAD, 0, 0, 16);
    for family in families {
        instruction(&mut out, JEQ, 0, 1, family as u32);
        instruction(&mut out, RET, 0, 0, SECCOMP_RET_ALLOW);
    }
    instruction(&mut out, RET, 0, 0, deny);
    if matches!(profile, Profile::Driver) {
        for nr in [
            SYS_mount,
            SYS_umount2,
            SYS_setfsuid,
            SYS_setfsgid,
            SYS_setuid,
            SYS_setgid,
            SYS_setresuid,
            SYS_setresgid,
            SYS_capset,
            SYS_setrlimit,
        ] {
            instruction(&mut out, JEQ, 0, 1, nr as u32);
            instruction(&mut out, RET, 0, 0, SECCOMP_RET_ALLOW);
        }
    }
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
        SYS_mmap,
        SYS_mprotect,
        SYS_munmap,
        SYS_brk,
        SYS_rt_sigaction,
        SYS_rt_sigprocmask,
        SYS_rt_sigreturn,
        SYS_ioctl,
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
        SYS_connect,
        SYS_accept,
        SYS_sendto,
        SYS_recvfrom,
        SYS_sendmsg,
        SYS_recvmsg,
        SYS_shutdown,
        SYS_bind,
        SYS_listen,
        SYS_getsockname,
        SYS_getpeername,
        SYS_socketpair,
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
        SYS_prctl,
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
        SYS_accept4,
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
        SYS_prlimit64,
        SYS_sendmmsg,
        SYS_getcpu,
        SYS_renameat2,
        SYS_getrandom,
        SYS_memfd_create,
        SYS_execveat,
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
        instruction(&mut out, RET, 0, 0, SECCOMP_RET_ALLOW);
    }
    instruction(&mut out, RET, 0, 0, deny);
    out
}

pub fn restrict_driver(command: &mut Command) -> Result<()> {
    let mut rules = compile(Profile::Driver);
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

pub fn application(network: bool) -> Result<File> {
    let mut out = Vec::new();
    for rule in compile(Profile::Application { network }) {
        out.extend(rule.code.to_le_bytes());
        out.extend([rule.jt, rule.jf]);
        out.extend(rule.k.to_le_bytes());
    }
    // SAFETY: NUL-terminated literal, successful return is a new owned fd.
    let fd = unsafe { memfd_create(c"bundle-filter".as_ptr(), MFD_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.write_all(&out)?;
    file.rewind()?;
    Ok(file)
}
