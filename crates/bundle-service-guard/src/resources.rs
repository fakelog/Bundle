//! Authenticate the actual cgroup2 instance rather than trusting a plan or
//! ambient PATH. The initial v257 unit uses system.slice and host cgroup root
//! / (a namespace-root/remapped path is unsupported, not guessed).
use crate::{Args, Fault, Result, native, procfs::Proc};
use std::{ffi::CStr, fs::File};

fn value(group: &File, name: &CStr) -> Result<String> {
    let mut file = native::regular(group, name, true)?;
    if native::fs_kind(&file)? != native::CGROUP2 {
        return Err(Fault::Cgroup);
    }
    let raw = native::read_text(&mut file, 128)?;
    let body = raw.strip_suffix('\n').ok_or(Fault::Cgroup)?;
    if body.contains('\n') || body.contains('\r') {
        return Err(Fault::Cgroup);
    }
    Ok(body.to_owned())
}

fn number(s: &str) -> Result<u64> {
    let n = crate::args::number(s).map_err(|_| Fault::Cgroup)?;
    if n == 0 {
        return Err(Fault::Cgroup);
    }
    Ok(n)
}

fn check_cpu(raw: &str, cpu: u32) -> Result<()> {
    let fields: Vec<_> = raw.split(' ').collect();
    let [quota, period] = fields.as_slice() else {
        return Err(Fault::Cgroup);
    };
    let quota = u128::from(number(quota)?);
    let period = u128::from(number(period)?);
    if quota.checked_mul(100).ok_or(Fault::Cgroup)?
        > u128::from(cpu).checked_mul(period).ok_or(Fault::Cgroup)?
    {
        return Err(Fault::Cgroup);
    }
    Ok(())
}

pub fn prove(proc: &Proc, root: &File, args: &Args) -> Result<()> {
    let path = format!("/system.slice/{}", args.unit());
    if proc.cgroup()? != format!("0::{path}\n") {
        return Err(Fault::Cgroup);
    }
    let root_stamp = native::Stamp::fd(root)?;
    if native::fs_kind(root)? != native::CGROUP2 || !native::vfs(root)?.ro {
        return Err(Fault::Cgroup);
    }
    let group = native::walk_dir(root, path.trim_start_matches('/'), root_stamp.mount, false)?;
    let group_stamp = native::Stamp::fd(&group)?;
    if group_stamp.uid != 0 || group_stamp.gid != 0 || group_stamp.perm() & 0o022 != 0 {
        return Err(Fault::Cgroup);
    }
    check_cpu(&value(&group, c"cpu.max")?, args.cpu)?;
    if number(&value(&group, c"memory.max")?)? > args.memory
        || number(&value(&group, c"pids.max")?)? > u64::from(args.tasks)
    {
        return Err(Fault::Cgroup);
    }
    // v1 effective memory plan is in exact 4 KiB host pages.
    if unsafe { libc::sysconf(libc::_SC_PAGESIZE) } != 4096 {
        return Err(Fault::Cgroup);
    }
    let mut limit = std::mem::MaybeUninit::<libc::rlimit>::uninit();
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limit.as_mut_ptr()) } != 0 {
        return Err(Fault::Cgroup);
    }
    let limit = unsafe { limit.assume_init() };
    if limit.rlim_cur < 3
        || limit.rlim_max < limit.rlim_cur
        || limit.rlim_max > u64::from(args.nofile)
    {
        return Err(Fault::Cgroup);
    }
    if !group_stamp.authority(native::Stamp::fd(&group)?)
        || proc.cgroup()? != format!("0::{path}\n")
    {
        return Err(Fault::Cgroup);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn finite_cpu_exact_ratio_no_float_or_overflow() {
        check_cpu("50000 100000", 50).unwrap();
        check_cpu("1 100000", 50).unwrap();
        check_cpu("18446744073709551615 18446744073709551615", 100).unwrap();
        for bad in [
            "max 100000",
            "0 100000",
            "50001 100000",
            "50 0",
            "50  100",
            "050 100",
            "50 100\n",
        ] {
            assert!(check_cpu(bad, 50).is_err(), "{bad}");
        }
    }
}
