//! Genuine numeric procfs for credentials, capabilities, FD inventory,
//! cgroup and mount observations; no arbitrary host process inspection.
use crate::{Args, Fault, Result, native};
use std::{ffi::CString, fs::File, os::fd::AsRawFd};

pub struct Proc {
    _root: File,
    process: File,
    pub mount: u64,
}

// Run before any guard file opens. This dedicated reader is the only
// permitted additional descriptor in the actual inherited inventory.
pub fn initial_descriptors() -> Result<()> {
    let mut before = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::statfs(c"/proc".as_ptr(), before.as_mut_ptr()) } != 0
        || unsafe { before.assume_init() }.f_type as u32 != native::PROC
    {
        return Err(Fault::Proc);
    }
    let proc_id = native::named_absolute(c"/proc")?;
    let pid = unsafe { libc::getpid() }.to_string();
    if native::readlink(libc::AT_FDCWD, c"/proc/self")? != pid.as_bytes() {
        return Err(Fault::Proc);
    }
    let reader = native::initial_fd_dir()?;
    let observed = native::Stamp::fd(&reader)?;
    let path = CString::new(format!("/proc/{pid}/fd")).map_err(|_| Fault::Proc)?;
    if native::fs_kind(&reader)? != native::PROC
        || observed.mount != proc_id.mount
        || !observed.dir()
        || !observed.authority(native::named_absolute(&path)?)
    {
        return Err(Fault::Proc);
    }
    let n = reader.as_raw_fd();
    let mut expected = vec![
        b"0".to_vec(),
        b"1".to_vec(),
        b"2".to_vec(),
        n.to_string().into_bytes(),
    ];
    expected.sort();
    if native::names(&reader, 5)? != expected
        || !observed.authority(native::named_absolute(&path)?)
        || !proc_id.authority(native::named_absolute(c"/proc")?)
        || native::readlink(libc::AT_FDCWD, c"/proc/self")? != pid.as_bytes()
    {
        return Err(Fault::Descriptors);
    }
    // Require actual manager-provided null input and journal socket output;
    // no socket query or device data read, just kernel descriptor metadata.
    for fd in 0..3 {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        let access = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        let mut info = std::mem::MaybeUninit::<libc::stat>::uninit();
        if flags < 0
            || flags & libc::FD_CLOEXEC != 0
            || access < 0
            || unsafe { libc::fstat(fd, info.as_mut_ptr()) } != 0
        {
            return Err(Fault::Descriptors);
        }
        let info = unsafe { info.assume_init() };
        let kind = info.st_mode & libc::S_IFMT;
        if fd == 0 {
            if kind != libc::S_IFCHR
                || libc::major(info.st_rdev) != 1
                || libc::minor(info.st_rdev) != 3
                || !matches!(access & libc::O_ACCMODE, libc::O_RDONLY | libc::O_RDWR)
            {
                return Err(Fault::Descriptors);
            }
        } else if kind != libc::S_IFSOCK || access & libc::O_ACCMODE == libc::O_RDONLY {
            return Err(Fault::Descriptors);
        }
    }
    Ok(())
}

impl Proc {
    pub fn open(root: &File) -> Result<Self> {
        let proc = native::dir(root, c"proc")?;
        let stamp = native::Stamp::fd(&proc)?;
        if native::fs_kind(&proc)? != native::PROC || stamp.uid != 0 || stamp.gid != 0 {
            return Err(Fault::Proc);
        }
        let pid = unsafe { libc::getpid() }.to_string();
        if native::readlink(proc.as_raw_fd(), c"self")? != pid.as_bytes() {
            return Err(Fault::Proc);
        }
        let name = CString::new(pid).map_err(|_| Fault::Proc)?;
        let process = native::dir(&proc, &name)?;
        let actual = native::Stamp::fd(&process)?;
        if actual.mount != stamp.mount || native::fs_kind(&process)? != native::PROC {
            return Err(Fault::Proc);
        }
        Ok(Self {
            _root: proc,
            process,
            mount: stamp.mount,
        })
    }
    fn text(&self, name: &std::ffi::CStr, bound: usize) -> Result<String> {
        let mut file = native::regular(&self.process, name, true)?;
        if native::fs_kind(&file)? != native::PROC {
            return Err(Fault::Proc);
        }
        native::read_text(&mut file, bound)
    }
    pub fn self_exe(&self) -> Result<File> {
        native::self_exe(&self.process, self.mount)
    }
    pub fn mountinfo(&self) -> Result<String> {
        self.text(c"mountinfo", 512 * 1024)
    }
    pub fn cgroup(&self) -> Result<String> {
        self.text(c"cgroup", 4096)
    }
    /// All later guard-owned descriptors are close-on-exec. The process is
    /// single threaded and this genuine numeric FD directory is bounded;
    /// fail rather than leaking a descriptor into the payload.
    pub fn final_descriptors(&self) -> Result<()> {
        let dir = native::dir(&self.process, c"fd")?;
        if native::Stamp::fd(&dir)?.mount != self.mount {
            return Err(Fault::Descriptors);
        }
        // directory_names creates a temporary CLOEXEC reader. Its FD is
        // also listed, but closes before this loop. Permit only that one
        // vanished number: all remaining live >2 must be CLOEXEC.
        let names = native::directory_names(&dir, 256)?;
        let mut vanished = 0;
        let mut stdio = [false; 3];
        for bytes in names {
            let raw = std::str::from_utf8(&bytes).map_err(|_| Fault::Descriptors)?;
            let fd = i32::try_from(crate::args::number(raw).map_err(|_| Fault::Descriptors)?)
                .map_err(|_| Fault::Descriptors)?;
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            if fd < 3 {
                if flags < 0 || flags & libc::FD_CLOEXEC != 0 {
                    return Err(Fault::Descriptors);
                }
                stdio[fd as usize] = true;
            } else if flags < 0 {
                if std::io::Error::last_os_error().raw_os_error() != Some(libc::EBADF) {
                    return Err(Fault::Descriptors);
                }
                vanished += 1;
            } else if flags & libc::FD_CLOEXEC == 0 {
                return Err(Fault::Descriptors);
            }
        }
        if stdio != [true; 3] || vanished != 1 {
            return Err(Fault::Descriptors);
        }
        Ok(())
    }

    pub fn credentials(&self, args: &Args) -> Result<()> {
        let (mut u, mut e, mut s) = (0, 0, 0);
        let (mut g, mut eg, mut sg) = (0, 0, 0);
        if unsafe { libc::getresuid(&mut u, &mut e, &mut s) } != 0
            || unsafe { libc::getresgid(&mut g, &mut eg, &mut sg) } != 0
            || [u, e, s] != [args.uid; 3]
            || [g, eg, sg] != [args.gid; 3]
        {
            return Err(Fault::Identity);
        }
        let mut groups = [0; 1];
        let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
        if !(0..=1).contains(&count)
            || unsafe { libc::getgroups(count, groups.as_mut_ptr()) } != count
            || (count == 1 && groups[0] != args.gid)
        {
            return Err(Fault::Identity);
        }
        let status = self.text(c"status", 64 * 1024)?;
        check_status(&status, args.uid, args.gid, &groups[..count as usize])?;
        // Matching numeric IDs in an arbitrary user namespace do not
        // authenticate the host dedicated account. Require the genuine
        // own proc maps to be the full host identity mappings, both before
        // and after our own filter (credentials is called twice).
        full_map(&self.text(c"uid_map", 128)?)?;
        full_map(&self.text(c"gid_map", 128)?)?;

        // Headless profile must not already possess a controlling tty.
        // proc stat's command may contain spaces/parentheses; the final
        // ')' terminates it before the fixed numeric tty_nr field.
        let stat = self.text(c"stat", 4096)?;
        let (_, after_comm) = stat.rsplit_once(')').ok_or(Fault::Proc)?;
        let tty = after_comm
            .split_ascii_whitespace()
            .nth(4)
            .ok_or(Fault::Proc)?;
        if tty != "0" {
            return Err(Fault::Descriptors);
        }

        // Require these kernel values prior to installing any own filter.
        if unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) } != 1
            || unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) } != 2
        {
            return Err(Fault::Identity);
        }
        let task = native::dir(&self.process, c"task")?;
        let pid = unsafe { libc::getpid() }.to_string().into_bytes();
        if native::Stamp::fd(&task)?.mount != self.mount
            || native::directory_names(&task, 2)? != vec![pid]
        {
            return Err(Fault::Identity);
        }
        Ok(())
    }
}

fn full_map(text: &str) -> Result<()> {
    if text.split_ascii_whitespace().collect::<Vec<_>>() != ["0", "0", "4294967295"] {
        return Err(Fault::Identity);
    }
    Ok(())
}

fn field<'a>(status: &'a str, key: &str) -> Result<&'a str> {
    let mut found = status.lines().filter_map(|line| line.strip_prefix(key));
    let value = found.next().ok_or(Fault::Proc)?;
    if found.next().is_some() {
        return Err(Fault::Proc);
    }
    Ok(value.trim_ascii())
}

fn ids(value: &str, expected: &[u32]) -> Result<()> {
    let mut count = 0;
    for field in value.split_ascii_whitespace() {
        let actual = crate::args::number(field).map_err(|_| Fault::Identity)?;
        if expected.get(count).copied().map(u64::from) != Some(actual) {
            return Err(Fault::Identity);
        }
        count += 1;
    }
    if count != expected.len() {
        return Err(Fault::Identity);
    }
    Ok(())
}

fn check_status(status: &str, uid: u32, gid: u32, groups: &[u32]) -> Result<()> {
    ids(field(status, "Uid:")?, &[uid; 4])?;
    ids(field(status, "Gid:")?, &[gid; 4])?;
    ids(field(status, "Groups:")?, groups)?;
    for key in ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"] {
        let cap = field(status, key)?;
        if cap.len() != 16 || !cap.bytes().all(|b| b == b'0') {
            return Err(Fault::Identity);
        }
    }
    if field(status, "NoNewPrivs:")? != "1"
        || field(status, "Seccomp:")? != "2"
        || field(status, "Threads:")? != "1"
    {
        return Err(Fault::Identity);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn host_id_maps_must_be_full_identity() {
        full_map("         0          0 4294967295\n").unwrap();
        for other in [
            "0 100000 65536\n",
            "1000 1000 1\n",
            "0 0 4294967294\n",
            "0 0 4294967295\n1 1 1\n",
            "",
        ] {
            assert!(full_map(other).is_err());
        }
    }
    #[test]
    fn exact_status_identity_and_all_cap_sets() {
        let valid = "Uid:\t1000\t1000\t1000\t1000\nGid:\t1001\t1001\t1001\t1001\nGroups:\t1001\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t0000000000000000\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\nThreads:\t1\n";
        check_status(valid, 1000, 1001, &[1001]).unwrap();
        for invalid in [
            valid.replace("1000\n", "0\n"),
            valid.replace("Groups:\t1001", "Groups:\t1001 0"),
            valid.replace("CapBnd:\t0000000000000000", "CapBnd:\t0000000000000001"),
            valid.replace("Seccomp:\t2", "Seccomp:\t1"),
            valid.replace("Threads:\t1", "Threads:\t2"),
            format!("{valid}CapEff:\t0000000000000000\n"),
        ] {
            assert!(check_status(&invalid, 1000, 1001, &[1001]).is_err());
        }
    }
}
