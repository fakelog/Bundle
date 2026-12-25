//! Hash and classify the exact held RO guard and signed payload entry.
//! Execute only the same authenticated ELF descriptor via execveat.
use crate::{Args, Deadline, Fault, Result, native, procfs::Proc};
use sha2::{Digest, Sha256};
use std::{
    ffi::CString,
    fs::File,
    os::{fd::AsRawFd, unix::fs::FileExt},
};

const ELF: Fault = Fault::Artifact;

fn u16_at(b: &[u8], i: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        b.get(i..i + 2).ok_or(ELF)?.try_into().map_err(|_| ELF)?,
    ))
}
fn u32_at(b: &[u8], i: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        b.get(i..i + 4).ok_or(ELF)?.try_into().map_err(|_| ELF)?,
    ))
}
fn u64_at(b: &[u8], i: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        b.get(i..i + 8).ok_or(ELF)?.try_into().map_err(|_| ELF)?,
    ))
}

/// Same deliberately narrow ELF64LE x86-64 ET_EXEC contract as S1. The
/// exact verified file, not a path or detached header, supplies all bytes.
fn check_elf(file: &File, len: u64) -> Result<()> {
    check_elf_read(len, |offset, bytes| {
        file.read_exact_at(bytes, offset).map_err(|_| ELF)
    })
}
fn check_elf_read(len: u64, mut read: impl FnMut(u64, &mut [u8]) -> Result<()>) -> Result<()> {
    let mut header = [0; 64];
    read(0, &mut header)?;
    if &header[..7] != b"\x7fELF\x02\x01\x01"
        || !matches!(header[7], 0 | 3)
        || header[8] != 0
        || u16_at(&header, 16)? != 2
        || u16_at(&header, 18)? != 62
        || u32_at(&header, 20)? != 1
        || u32_at(&header, 48)? != 0
        || u16_at(&header, 52)? != 64
        || u16_at(&header, 54)? != 56
    {
        return Err(ELF);
    }
    let entry = u64_at(&header, 24)?;
    let phoff = u64_at(&header, 32)?;
    let count = u64::from(u16_at(&header, 56)?);
    if phoff < 64
        || !(1..=128).contains(&count)
        || phoff.checked_add(count * 56).is_none_or(|end| end > len)
    {
        return Err(ELF);
    }
    let mut exec_entry = false;
    for i in 0..count {
        let mut ph = [0; 56];
        read(phoff + i * 56, &mut ph)?;
        let kind = u32_at(&ph, 0)?;
        if matches!(kind, 2 | 3) {
            return Err(ELF);
        } // PT_DYNAMIC / PT_INTERP
        let offset = u64_at(&ph, 8)?;
        let vaddr = u64_at(&ph, 16)?;
        let filesz = u64_at(&ph, 32)?;
        let memsz = u64_at(&ph, 40)?;
        let align = u64_at(&ph, 48)?;
        if offset.checked_add(filesz).is_none_or(|end| end > len) {
            return Err(ELF);
        }
        if kind == 1 {
            if filesz > memsz
                || vaddr.checked_add(memsz).is_none()
                || (align > 1 && (!align.is_power_of_two() || offset % align != vaddr % align))
            {
                return Err(ELF);
            }
            if u32_at(&ph, 4)? & 1 != 0
                && (vaddr..vaddr.checked_add(filesz).ok_or(ELF)?).contains(&entry)
            {
                exec_entry = true;
            }
        }
    }
    if !exec_entry {
        return Err(ELF);
    }
    Ok(())
}

fn no_security_metadata(file: &File) -> Result<()> {
    for attr in [c"security.capability", c"system.posix_acl_access"] {
        if unsafe { libc::fgetxattr(file.as_raw_fd(), attr.as_ptr(), std::ptr::null_mut(), 0) } >= 0
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::ENODATA)
        {
            return Err(Fault::Artifact);
        }
    }
    Ok(())
}

fn verify(
    file: &File,
    before: native::Stamp,
    digest: &[u8; 32],
    bound: u64,
    deadline: &Deadline,
) -> Result<()> {
    if !before.regular()
        || before.uid != 0
        || before.gid != 0
        || before.links != 1
        || before.len < 64
        || before.len > bound
        || !native::vfs(file)?.ro
        || native::vfs(file)?.noexec
        || native::Stamp::fd(file)? != before
    {
        return Err(Fault::Artifact);
    }
    native::native_data(file)?;
    no_security_metadata(file)?;
    let mut hash = Sha256::new();
    let mut data = [0u8; 64 * 1024];
    let mut offset = 0;
    while offset < before.len {
        deadline.check()?;
        let n = (before.len - offset).min(data.len() as u64) as usize;
        file.read_exact_at(&mut data[..n], offset)
            .map_err(|_| Fault::Artifact)?;
        hash.update(&data[..n]);
        offset += n as u64;
    }
    let actual: [u8; 32] = hash.finalize().into();
    if &actual != digest {
        return Err(Fault::Artifact);
    }
    check_elf(file, before.len)?;
    no_security_metadata(file)?;
    if native::Stamp::fd(file)? != before {
        return Err(Fault::Artifact);
    }
    deadline.check()
}

pub fn self_guard(
    root: &File,
    proc: &Proc,
    args: &Args,
    guard_mount: u64,
    deadline: &Deadline,
) -> Result<()> {
    let run = native::dir(root, c"run")?;
    let file = native::regular_immutable(&run, c"bundle-service-guard", false)?;
    let stamp = native::Stamp::fd(&file)?;
    if stamp.mount != guard_mount || !matches!(stamp.perm(), 0o555 | 0o755) {
        return Err(Fault::Artifact);
    }
    let actual = proc.self_exe()?;
    if native::Stamp::fd(&actual)? != stamp {
        return Err(Fault::Artifact);
    }
    verify(
        &file,
        stamp,
        &args.guard_sha,
        crate::args::MAX_GUARD_BYTES,
        deadline,
    )?;
    if native::Stamp::fd(&actual)? != stamp
        || native::Stamp::at(&run, c"bundle-service-guard")? != stamp
    {
        return Err(Fault::Artifact);
    }
    Ok(())
}

/// The exact final entry FD is retained until execveat. Parent is retained
/// only for the last identity recheck, never a pathname-based exec fallback.
pub struct Entry {
    file: File,
    stamp: native::Stamp,
    parent: File,
    name: CString,
}
impl Entry {
    pub fn open(root: &File, args: &Args, mount: u64, deadline: &Deadline) -> Result<Self> {
        let (parent, name) = match args.entry.rsplit_once('/') {
            Some((parent, name)) => (native::walk_dir(root, parent, mount, true)?, name),
            None => (
                root.try_clone().map_err(|_| Fault::Artifact)?,
                args.entry.as_str(),
            ),
        };
        let name = CString::new(name).map_err(|_| Fault::Artifact)?;
        let file = native::regular_immutable(&parent, &name, true)?;
        let stamp = native::Stamp::fd(&file)?;
        if stamp.mount != mount || stamp.perm() != 0o555 || stamp.len != args.entry_len {
            return Err(Fault::Artifact);
        }
        verify(
            &file,
            stamp,
            &args.entry_sha,
            crate::args::MAX_ENTRY_BYTES,
            deadline,
        )?;
        if native::Stamp::at(&parent, &name)? != stamp {
            return Err(Fault::Artifact);
        }
        Ok(Self {
            file,
            stamp,
            parent,
            name,
        })
    }
    pub fn exec(self, args: &Args, deadline: &Deadline) -> Result<()> {
        if native::Stamp::fd(&self.file)? != self.stamp
            || native::Stamp::at(&self.parent, &self.name)? != self.stamp
            || !native::vfs(&self.file)?.ro
        {
            return Err(Fault::Artifact);
        }
        let fd = self.file.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        let access = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if fd < 3
            || flags < 0
            || flags & libc::FD_CLOEXEC == 0
            || access < 0
            || access & libc::O_ACCMODE != libc::O_RDONLY
        {
            return Err(Fault::Artifact);
        }
        let argv0 = CString::new(format!("/{}", args.entry)).map_err(|_| Fault::Artifact)?;
        let argv = [argv0.as_ptr(), std::ptr::null()];
        let envp = [
            c"LANG=C.UTF-8".as_ptr(),
            c"BUNDLE_STATE=/var/lib/bundle-state".as_ptr(),
            c"BUNDLE_CONFIG=/etc/bundle-config".as_ptr(),
            std::ptr::null(),
        ];
        deadline.check()?;
        // Disarm guard-only deadline immediately before successful
        // replacement; if the syscall fails, there is no fallback/retry.
        unsafe { libc::alarm(0) };
        // SAFETY: exact held RO static ELF, terminated argv/env arrays, no
        // path lookup by any untrusted data. CLOEXEC drops this FD on exec.
        unsafe {
            libc::syscall(
                libc::SYS_execveat,
                fd,
                c"".as_ptr(),
                argv.as_ptr(),
                envp.as_ptr(),
                libc::AT_EMPTY_PATH,
            )
        };
        Err(Fault::Exec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Vec<u8> {
        let mut b = vec![0; 128];
        b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        b[16..18].copy_from_slice(&2u16.to_le_bytes());
        b[18..20].copy_from_slice(&62u16.to_le_bytes());
        b[20..24].copy_from_slice(&1u32.to_le_bytes());
        b[24..32].copy_from_slice(&0x400078u64.to_le_bytes());
        b[32..40].copy_from_slice(&64u64.to_le_bytes());
        b[52..54].copy_from_slice(&64u16.to_le_bytes());
        b[54..56].copy_from_slice(&56u16.to_le_bytes());
        b[56..58].copy_from_slice(&1u16.to_le_bytes());
        b[64..68].copy_from_slice(&1u32.to_le_bytes());
        b[68..72].copy_from_slice(&5u32.to_le_bytes());
        b[80..88].copy_from_slice(&0x400000u64.to_le_bytes());
        b[96..104].copy_from_slice(&128u64.to_le_bytes());
        b[104..112].copy_from_slice(&128u64.to_le_bytes());
        b[112..120].copy_from_slice(&4096u64.to_le_bytes());
        b
    }
    fn classify(bytes: &[u8]) -> Result<()> {
        check_elf_read(bytes.len() as u64, |offset, buf| {
            let start = usize::try_from(offset).map_err(|_| ELF)?;
            let end = start.checked_add(buf.len()).ok_or(ELF)?;
            buf.copy_from_slice(bytes.get(start..end).ok_or(ELF)?);
            Ok(())
        })
    }
    #[test]
    fn guard_entry_classifier_is_static_file_backed_only() {
        classify(&fixture()).unwrap();
        for (offset, replace) in [
            (16, 3u16.to_le_bytes().to_vec()),
            (64, 2u32.to_le_bytes().to_vec()),
            (64, 3u32.to_le_bytes().to_vec()),
            (56, 129u16.to_le_bytes().to_vec()),
            (24, 0x400080u64.to_le_bytes().to_vec()),
            (68, 4u32.to_le_bytes().to_vec()),
            (96, 129u64.to_le_bytes().to_vec()),
            (32, u64::MAX.to_le_bytes().to_vec()),
        ] {
            let mut b = fixture();
            b[offset..offset + replace.len()].copy_from_slice(&replace);
            assert!(classify(&b).is_err());
        }
    }
}
