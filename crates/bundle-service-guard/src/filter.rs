//! Small guard-owned irreversible native-ABI network/namespace overlay.
//! It is not a substitute for the already active systemd seccomp policy.
use crate::{Fault, Result};
use libc::*;

const LD: u16 = 0x20;
const JEQ: u16 = 0x15;
const JSET: u16 = 0x45;
const RET: u16 = 0x06;
const DENY: u32 = SECCOMP_RET_ERRNO | EPERM as u32;

fn emit(out: &mut Vec<sock_filter>, code: u16, jt: u8, jf: u8, k: u32) {
    out.push(sock_filter { code, jt, jf, k });
}

// On native x86-64, direct socket syscalls cover all address families.
// Blocking message variants also prevents SCM_RIGHTS through inherited
// journal descriptors; ordinary read/write of stdout/stderr is unchanged.
const DENIED: &[c_long] = &[
    SYS_socket,
    SYS_socketpair,
    SYS_connect,
    SYS_bind,
    SYS_listen,
    SYS_accept,
    SYS_accept4,
    SYS_sendto,
    SYS_recvfrom,
    SYS_sendmsg,
    SYS_recvmsg,
    SYS_sendmmsg,
    SYS_recvmmsg,
    SYS_getsockname,
    SYS_getpeername,
    SYS_getsockopt,
    SYS_setsockopt,
    SYS_shutdown,
    SYS_io_uring_setup,
    SYS_io_uring_enter,
    SYS_io_uring_register,
    SYS_pidfd_getfd,
    SYS_ptrace,
    SYS_process_vm_readv,
    SYS_process_vm_writev,
    SYS_unshare,
    SYS_setns,
    SYS_shmget,
    SYS_shmat,
    SYS_shmdt,
    SYS_shmctl,
    SYS_semget,
    SYS_semop,
    SYS_semtimedop,
    SYS_semctl,
    SYS_msgget,
    SYS_msgsnd,
    SYS_msgrcv,
    SYS_msgctl,
    SYS_mq_open,
    SYS_mq_unlink,
    SYS_mq_timedsend,
    SYS_mq_timedreceive,
    SYS_mq_notify,
    SYS_mq_getsetattr,
];
const NAMESPACE_FLAGS: u32 = (CLONE_NEWUSER
    | CLONE_NEWNS
    | CLONE_NEWIPC
    | CLONE_NEWNET
    | CLONE_NEWPID
    | CLONE_NEWUTS
    | CLONE_NEWCGROUP) as u32;

fn compile() -> Vec<sock_filter> {
    let mut out = Vec::new();
    emit(&mut out, LD, 0, 0, 4); // seccomp_data.arch
    emit(&mut out, JEQ, 1, 0, 0xc000003e); // AUDIT_ARCH_X86_64
    emit(&mut out, RET, 0, 0, SECCOMP_RET_KILL_PROCESS);
    emit(&mut out, LD, 0, 0, 0); // seccomp_data.nr
    // X32 shares the nominal audit architecture: kill its separate ABI.
    emit(&mut out, JSET, 0, 1, 0x40000000);
    emit(&mut out, RET, 0, 0, SECCOMP_RET_KILL_PROCESS);
    for &nr in DENIED {
        emit(&mut out, JEQ, 0, 1, nr as u32);
        emit(&mut out, RET, 0, 0, DENY);
    }
    // clone3 is pointer-based and not safely inspectable in classic BPF.
    // ENOSYS permits libc's ordinary non-namespace clone fallback.
    emit(&mut out, JEQ, 0, 1, SYS_clone3 as u32);
    emit(&mut out, RET, 0, 0, SECCOMP_RET_ERRNO | ENOSYS as u32);
    emit(&mut out, JEQ, 0, 4, SYS_clone as u32);
    emit(&mut out, LD, 0, 0, 16); // low 32 bits of clone flags
    emit(&mut out, JSET, 0, 1, NAMESPACE_FLAGS);
    emit(&mut out, RET, 0, 0, DENY);
    emit(&mut out, RET, 0, 0, SECCOMP_RET_ALLOW);
    emit(&mut out, RET, 0, 0, SECCOMP_RET_ALLOW);
    out
}

fn errno() -> Option<i32> {
    std::io::Error::last_os_error().raw_os_error()
}

/// Nonconnecting probes only. Do not submit any ring operation or connect
/// a socket. Unexpected success is closed immediately and aborts launch.
pub fn probe() -> Result<()> {
    for family in [AF_UNIX, AF_INET, AF_INET6] {
        let fd = unsafe { socket(family, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0) };
        if fd >= 0 {
            unsafe { close(fd) };
            return Err(Fault::Network);
        }
        if !matches!(errno(), Some(EPERM | EAFNOSUPPORT)) {
            return Err(Fault::Network);
        }
    }
    let mut pair = [-1; 2];
    if unsafe {
        socketpair(
            AF_UNIX,
            SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK,
            0,
            pair.as_mut_ptr(),
        )
    } == 0
    {
        for fd in pair {
            if fd >= 0 {
                unsafe { close(fd) };
            }
        }
        return Err(Fault::Network);
    }
    if errno() != Some(EPERM) {
        return Err(Fault::Network);
    }
    // Linux io_uring_params is 120 bytes, 8-byte aligned. All parameters
    // zero selects a valid ordinary one-entry ring; no kernel operation
    // is submitted. A returned FD is closed immediately and rejected.
    let mut params = [0u64; 15];
    let fd = unsafe { syscall(SYS_io_uring_setup, 1u32, params.as_mut_ptr()) };
    if fd >= 0 {
        unsafe { close(fd as c_int) };
        return Err(Fault::Network);
    }
    if !matches!(errno(), Some(EPERM | ENOSYS)) {
        return Err(Fault::Network);
    }
    let entered = unsafe {
        syscall(
            SYS_io_uring_enter,
            -1i32,
            0u32,
            0u32,
            0u32,
            std::ptr::null::<c_void>(),
            0usize,
        )
    };
    if entered >= 0 || !matches!(errno(), Some(EPERM | ENOSYS)) {
        return Err(Fault::Network);
    }
    let registered = unsafe {
        syscall(
            SYS_io_uring_register,
            -1i32,
            0u32,
            std::ptr::null::<c_void>(),
            0u32,
        )
    };
    if registered >= 0 || !matches!(errno(), Some(EPERM | ENOSYS)) {
        return Err(Fault::Network);
    }
    Ok(())
}

/// A single-threaded guard stacks this same native filter irreversibly
/// on the actual existing mode-2/NNP=1 systemd sandbox. TSYNC must return
/// exactly zero; a positive TID is a failure, not permission to proceed.
pub fn install() -> Result<()> {
    let code = compile();
    let program = sock_fprog {
        len: u16::try_from(code.len()).map_err(|_| Fault::Filter)?,
        filter: code.as_ptr().cast_mut(),
    };
    let result = unsafe {
        syscall(
            SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            SECCOMP_FILTER_FLAG_TSYNC,
            &program,
        )
    };
    if result != 0 {
        return Err(Fault::Filter);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    // Pure evaluator of this restricted cBPF instruction grammar; no
    // seccomp installation, network syscall, or service execution in tests.
    fn evaluate(nr: u32, arch: u32, arg0: u32) -> u32 {
        let code = compile();
        let mut pc = 0;
        let mut a = 0;
        for _ in 0..code.len() {
            let i = &code[pc];
            match i.code {
                LD => {
                    a = match i.k {
                        0 => nr,
                        4 => arch,
                        16 => arg0,
                        _ => panic!("bad load"),
                    };
                    pc += 1;
                }
                JEQ => pc += 1 + usize::from(if a == i.k { i.jt } else { i.jf }),
                JSET => pc += 1 + usize::from(if a & i.k != 0 { i.jt } else { i.jf }),
                RET => return i.k,
                _ => panic!("bad instruction"),
            }
        }
        panic!("unterminated filter")
    }
    #[test]
    fn native_overlay_has_no_network_or_namespace_escape() {
        const ARCH: u32 = 0xc000003e;
        for &nr in DENIED {
            assert_eq!(evaluate(nr as u32, ARCH, 0), DENY);
        }
        assert_eq!(
            evaluate(SYS_clone3 as u32, ARCH, 0),
            SECCOMP_RET_ERRNO | ENOSYS as u32
        );
        for bit in [
            CLONE_NEWUSER,
            CLONE_NEWNS,
            CLONE_NEWIPC,
            CLONE_NEWNET,
            CLONE_NEWPID,
            CLONE_NEWUTS,
            CLONE_NEWCGROUP,
        ] {
            assert_eq!(evaluate(SYS_clone as u32, ARCH, bit as u32), DENY);
        }
        assert_eq!(
            evaluate(SYS_clone as u32, ARCH, SIGCHLD as u32),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(evaluate(SYS_write as u32, ARCH, 0), SECCOMP_RET_ALLOW);
        assert_eq!(evaluate(SYS_execveat as u32, ARCH, 0), SECCOMP_RET_ALLOW);
        assert_eq!(
            evaluate(SYS_socket as u32 | 0x40000000, ARCH, 0),
            SECCOMP_RET_KILL_PROCESS
        );
        assert_eq!(
            evaluate(SYS_write as u32, 0x40000003, 0),
            SECCOMP_RET_KILL_PROCESS
        );
    }
}
