//! Actual selected service process root and literal state/config bind
//! custody. Positive payload evidence only; never consulted by historical
//! stop reduction. No arbitrary mount paths or directory-content reads.
use super::*;
use crate::service::store::installed::PayloadStoragePin;
use crate::service::store::native::{child_dir, held_mount_flags, openat2, persistent};
use std::ffi::{CStr, CString};

const NODEV: libc::c_ulong = 4; // Linux statvfs ST_NODEV

fn same_directory_backing(actual: Stamp, source: Stamp) -> bool {
    // Directory metadata, not mutable application state contents. Same
    // device/inode/type/owners/mode, ignoring ONLY the private mount ID.
    source.dir_authority(Stamp {
        id: Identity {
            mount: source.id.mount,
            ..actual.id
        },
        ..actual
    })
}
fn mount_flags(flags: libc::c_ulong, read_only: bool, executable: bool) -> Result<()> {
    if flags & NODEV == 0
        || flags & libc::ST_NOSUID == 0
        || (flags & libc::ST_RDONLY != 0) != read_only
        || (executable && flags & libc::ST_NOEXEC != 0)
    {
        return Err(CHANGED.into());
    }
    Ok(())
}

struct Directory {
    leaf: CString,
    file: File,
    stamp: Stamp,
}
impl Directory {
    fn current(&self, parent: &File) -> Result<()> {
        native(&self.file)?;
        self.stamp.check_dir_named(parent, &self.leaf, &self.file)?;
        no_acl(&self.file, true)?;
        self.stamp.check_dir_named(parent, &self.leaf, &self.file)
    }
}
struct BoundDirectory {
    chain: Vec<Directory>,
    source: Stamp,
    root_mount: u64,
    read_only: bool,
    flags: libc::c_ulong,
}
impl BoundDirectory {
    fn capture(root: &File, parts: &[&CStr], source: Stamp, read_only: bool) -> Result<Self> {
        let (last, parents) = parts.split_last().ok_or(CHANGED)?;
        let root_mount = Stamp::fd(root)?.id.mount;
        let mut chain: Vec<Directory> = Vec::with_capacity(parts.len());
        for part in parents {
            let parent = chain.last().map_or(root, |d| &d.file);
            let (file, stamp) = child_dir(parent, part, 0, Some(0), Some(0o555), true)?;
            if stamp.id.mount != root_mount {
                return Err(CHANGED.into());
            }
            chain.push(Directory {
                leaf: (*part).to_owned(),
                file,
                stamp,
            });
        }
        let parent = chain.last().map_or(root, |d| &d.file);
        // Only the final literal leaf crosses to the expected private
        // bind. Same original backing source, not arbitrary same bytes.
        let (file, stamp) = child_dir(
            parent,
            last,
            source.uid,
            Some(source.gid),
            Some(source.mode),
            false,
        )?;
        if stamp.id.mount == root_mount || !same_directory_backing(stamp, source) {
            return Err(CHANGED.into());
        }
        persistent(&file)?;
        let flags = held_mount_flags(&file)?;
        mount_flags(flags, read_only, false)?;
        chain.push(Directory {
            leaf: (*last).to_owned(),
            file,
            stamp,
        });
        let held = Self {
            chain,
            source,
            root_mount,
            read_only,
            flags,
        };
        held.current(root, source)?;
        Ok(held)
    }
    fn current(&self, root: &File, source: Stamp) -> Result<()> {
        if !same_directory_backing(self.source, source)
            || Stamp::fd(root)?.id.mount != self.root_mount
        {
            return Err(CHANGED.into());
        }
        let mut parent = root;
        let (last, parents) = self.chain.split_last().ok_or(CHANGED)?;
        for d in parents {
            if d.stamp.id.mount != self.root_mount {
                return Err(CHANGED.into());
            }
            d.current(parent)?;
            parent = &d.file;
        }
        last.current(parent)?;
        persistent(&last.file)?;
        if last.stamp.id.mount == self.root_mount
            || !same_directory_backing(last.stamp, source)
            || held_mount_flags(&last.file)? != self.flags
        {
            return Err(CHANGED.into());
        }
        mount_flags(self.flags, self.read_only, false)?;
        for (i, d) in self.chain.iter().enumerate().rev() {
            let parent = if i == 0 {
                root
            } else {
                &self.chain[i - 1].file
            };
            d.stamp.check_dir_named(parent, &d.leaf, &d.file)?;
        }
        Ok(())
    }
    fn stamp(&self) -> Result<Stamp> {
        Ok(self.chain.last().ok_or(CHANGED)?.stamp)
    }
}

/// Actual different mount, network and IPC namespace from same original
/// genuine PID1. The original main-process proof already separately
/// requires same host user/PID/cgroup namespaces and exact membership.
struct SandboxNamespaces {
    service_mount: Namespace,
    service_net: Namespace,
    service_ipc: Namespace,
    host_net: Namespace,
    host_ipc: Namespace,
}
impl SandboxNamespaces {
    fn capture(main: &ServiceMainPin<'_>) -> Result<Self> {
        let admin = main.live.admin();
        let service = &main.process.namespaces.dir.file;
        let host = &main.live.host_pid1().namespaces.dir.file;
        let mount = admin.proc_id.mount;
        let ns = Self {
            service_mount: Namespace::capture(service, c"mnt", mount, libc::CLONE_NEWNS)?,
            service_net: Namespace::capture(service, c"net", mount, libc::CLONE_NEWNET)?,
            service_ipc: Namespace::capture(service, c"ipc", mount, libc::CLONE_NEWIPC)?,
            host_net: Namespace::capture(host, c"net", mount, libc::CLONE_NEWNET)?,
            host_ipc: Namespace::capture(host, c"ipc", mount, libc::CLONE_NEWIPC)?,
        };
        ns.current(main)?;
        Ok(ns)
    }
    fn current(&self, main: &ServiceMainPin<'_>) -> Result<()> {
        let pid1 = main.live.host_pid1();
        let host = &pid1.namespaces.dir.file;
        let service = &main.process.namespaces.dir.file;
        let host_mount = pid1.namespaces.mount.as_ref().ok_or(CHANGED)?;
        self.service_mount.current(service)?;
        self.service_net.current(service)?;
        self.service_ipc.current(service)?;
        host_mount.current(host)?;
        self.host_net.current(host)?;
        self.host_ipc.current(host)?;
        if self.service_mount.magic.target_id == host_mount.magic.target_id
            || self.service_net.magic.target_id == self.host_net.magic.target_id
            || self.service_ipc.magic.target_id == self.host_ipc.magic.target_id
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }
}

pub(super) struct PayloadMounts<'a> {
    main: &'a ServiceMainPin<'a>,
    storage: &'a PayloadStoragePin<'a>,
    root: MagicPin,
    root_readable: File,
    root_stamp: Stamp,
    root_flags: libc::c_ulong,
    state: BoundDirectory,
    config: BoundDirectory,
    ns: SandboxNamespaces,
}
impl<'a> PayloadMounts<'a> {
    pub(super) fn capture(
        main: &'a ServiceMainPin<'a>,
        storage: &'a PayloadStoragePin<'a>,
    ) -> Result<Self> {
        main.current()?;
        if !std::ptr::eq(main.live.admin(), storage.admin()) {
            return Err(CHANGED.into());
        }
        let [code_source, state_source, config_source] = storage.current_stamps()?;
        let admin = main.live.admin();
        let root = MagicPin::capture(
            &main.process.proc.file,
            c"root",
            admin.proc_id.mount,
            libc::O_PATH | libc::O_DIRECTORY,
        )?;
        persistent(&root.target)?;
        let root_stamp = Stamp::fd(&root.target)?.dir(0, Some(0), Some(0o555), None)?;
        if !same_directory_backing(root_stamp, code_source) {
            return Err(CHANGED.into());
        }
        let root_readable = openat2(
            &root.target,
            c".",
            libc::O_RDONLY | libc::O_DIRECTORY,
            0,
            true,
        )?;
        persistent(&root_readable)?;
        if !root_stamp.dir_authority(Stamp::fd(&root_readable)?) {
            return Err(CHANGED.into());
        }
        no_acl(&root_readable, true)?;
        let root_flags = held_mount_flags(&root_readable)?;
        mount_flags(root_flags, true, true)?;
        let state = BoundDirectory::capture(
            &root_readable,
            &[c"var", c"lib", c"bundle-state"],
            state_source,
            false,
        )?;
        let config = BoundDirectory::capture(
            &root_readable,
            &[c"etc", c"bundle-config"],
            config_source,
            true,
        )?;
        let ns = SandboxNamespaces::capture(main)?;
        let proof = Self {
            main,
            storage,
            root,
            root_readable,
            root_stamp,
            root_flags,
            state,
            config,
            ns,
        };
        proof.current()?;
        Ok(proof)
    }
    pub(super) fn current(&self) -> Result<()> {
        self.main.current()?;
        let [code_source, state_source, config_source] = self.storage.current_stamps()?;
        self.root.current(&self.main.process.proc.file, c"root")?;
        persistent(&self.root.target)?;
        persistent(&self.root_readable)?;
        if !self.root_stamp.dir_authority(Stamp::fd(&self.root.target)?)
            || !self
                .root_stamp
                .dir_authority(Stamp::fd(&self.root_readable)?)
            || !same_directory_backing(self.root_stamp, code_source)
            || held_mount_flags(&self.root_readable)? != self.root_flags
        {
            return Err(CHANGED.into());
        }
        no_acl(&self.root_readable, true)?;
        mount_flags(self.root_flags, true, true)?;
        self.state.current(&self.root_readable, state_source)?;
        self.config.current(&self.root_readable, config_source)?;
        let a = self.state.stamp()?.id;
        let b = self.config.stamp()?.id;
        let c = self.root_stamp.id;
        let physical = |id: Identity| (id.dev, id.ino);
        if a.mount == b.mount
            || a.mount == c.mount
            || b.mount == c.mount
            || physical(a) == physical(b)
            || physical(a) == physical(c)
            || physical(b) == physical(c)
        {
            return Err(CHANGED.into());
        }
        self.ns.current(self.main)?;
        self.root.current(&self.main.process.proc.file, c"root")?;
        self.storage.current_stamps()?;
        self.main.current()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_required_mount_flags_for_actual_positive_binds() {
        let protected = NODEV | libc::ST_NOSUID;
        assert!(mount_flags(protected | libc::ST_RDONLY, true, true).is_ok());
        assert!(mount_flags(protected, false, false).is_ok());
        assert!(mount_flags(protected | libc::ST_RDONLY, true, false).is_ok());
        for (f, ro, exec) in [
            (protected, true, true),
            (protected | libc::ST_RDONLY | libc::ST_NOEXEC, true, true),
            (NODEV | libc::ST_RDONLY, true, true),
            (libc::ST_NOSUID | libc::ST_RDONLY, true, true),
            (protected | libc::ST_RDONLY, false, false),
        ] {
            assert!(mount_flags(f, ro, exec).is_err());
        }
    }
}
