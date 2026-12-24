//! Read-only estimates from pinned metadata. No application file is opened for I/O.
use super::{HOLD_ROOT, Profile, nonroot, private, valid_id};
use crate::{
    profile_transfer::{fd_path, pin_child},
    shared::has_live_reader,
};
use bundle_core::Result;
use bundle_format::Package;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    ffi::OsStr,
    fmt,
    fs::{self, File, Metadata, TryLockError},
    io,
    os::unix::fs::MetadataExt,
};

const MAX_ENTRIES: usize = 1_000_000;
const MAX_DEPTH: usize = 64;
type Reasons = BTreeSet<&'static str>;

#[derive(Default, Serialize)]
struct Counts {
    // Number of encountered directory entries below this root, including hard links.
    entries: u64,
    // File lengths only; an empty directory has no logical payload.
    logical_bytes: u64,
    // Includes directory blocks, including those of the root itself.
    allocated_bytes_estimate: u64,
}

#[derive(Serialize)]
struct Tree {
    state: &'static str,
    counts: Option<Counts>,
    reasons: Reasons,
}

impl Tree {
    fn state(state: &'static str) -> Self {
        Self {
            state,
            counts: None,
            reasons: Reasons::new(),
        }
    }

    fn issue(state: &'static str, reason: &'static str) -> Self {
        let mut tree = Self::state(state);
        tree.reasons.insert(reason);
        tree
    }

    fn complete(&self) -> bool {
        matches!(self.state, "missing" | "present")
    }

    fn display(&self, f: &mut fmt::Formatter<'_>, label: &str) -> fmt::Result {
        write!(f, "{label}: {}", self.state)?;
        if let Some(c) = &self.counts {
            write!(
                f,
                ", {} entries, {} logical bytes, {} estimated allocated bytes",
                c.entries, c.logical_bytes, c.allocated_bytes_estimate
            )?;
        }
        reasons(f, &self.reasons)
    }
}

#[derive(Serialize)]
struct Holds {
    state: &'static str,
    items: BTreeMap<String, Tree>,
    reasons: Reasons,
}

impl Holds {
    fn state(state: &'static str) -> Self {
        Self {
            state,
            items: BTreeMap::new(),
            reasons: Reasons::new(),
        }
    }

    fn issue(state: &'static str, reason: &'static str) -> Self {
        let mut holds = Self::state(state);
        holds.reasons.insert(reason);
        holds
    }
}

#[derive(Serialize)]
pub struct Usage {
    schema: u32,
    id: String,
    digest: String,
    profile: &'static str,
    approximate: bool,
    complete: bool,
    reasons: Reasons,
    data: Tree,
    config: Tree,
    cache: Tree,
    holds: Holds,
}

fn reasons(f: &mut fmt::Formatter<'_>, values: &Reasons) -> fmt::Result {
    for (i, reason) in values.iter().enumerate() {
        write!(f, "{}{}", if i == 0 { ": " } else { ", " }, reason)?;
    }
    Ok(())
}

impl fmt::Display for Usage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {}: profile {}, {}{}",
            self.id,
            self.digest,
            self.profile,
            if self.complete {
                "complete"
            } else {
                "incomplete"
            },
            if self.approximate {
                " (approximate)"
            } else {
                ""
            }
        )?;
        reasons(f, &self.reasons)?;
        for (label, tree) in [
            ("data", &self.data),
            ("config", &self.config),
            ("cache", &self.cache),
        ] {
            writeln!(f)?;
            tree.display(f, label)?;
        }
        write!(f, "\nheld caches: {}", self.holds.state)?;
        reasons(f, &self.holds.reasons)?;
        for (id, tree) in &self.holds.items {
            writeln!(f)?;
            tree.display(f, id)?;
        }
        Ok(())
    }
}

fn error_reason(e: &io::Error) -> &'static str {
    match e.raw_os_error() {
        Some(libc::EXDEV) => "mount_boundary",
        Some(libc::ELOOP) => "unsupported_link",
        Some(libc::EACCES) | Some(libc::EPERM) => "access_denied",
        Some(libc::ENOSYS) => "pinning_unavailable",
        Some(libc::ENOENT) | Some(libc::ESTALE) => "entry_changed",
        _ => "metadata_unavailable",
    }
}

struct Budget(usize);

impl Budget {
    fn take(&mut self) -> bool {
        if self.0 == 0 {
            return false;
        }
        self.0 -= 1;
        true
    }
}

fn unchanged(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev()
        && a.ino() == b.ino()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
}

struct Meter<'a> {
    counts: Counts,
    reasons: Reasons,
    // Single-link files have no second name in a stable tree. Directories are never followed
    // through symlinks, bind mounts, or '..'; ordinary directory hard links are not allowed.
    links: HashSet<(u64, u64)>,
    budget: &'a mut Budget,
}

impl Meter<'_> {
    fn visit(&mut self, pin: &File, meta: &Metadata, depth: usize) {
        let dir = meta.is_dir();
        if !dir && !meta.is_file() {
            self.reasons.insert("unsupported_entry");
            return;
        }
        if !dir && meta.nlink() > 1 && !self.links.insert((meta.dev(), meta.ino())) {
            return;
        }
        let logical = if dir { 0 } else { meta.len() };
        let totals = self.counts.logical_bytes.checked_add(logical).zip(
            meta.blocks()
                .checked_mul(512)
                .and_then(|n| self.counts.allocated_bytes_estimate.checked_add(n)),
        );
        if let Some((logical, allocated)) = totals {
            self.counts.logical_bytes = logical;
            self.counts.allocated_bytes_estimate = allocated;
        } else {
            self.reasons.insert("byte_count_overflow");
        }
        if !dir {
            return;
        }
        let children = match fs::read_dir(fd_path(pin)) {
            Ok(entries) => entries,
            Err(e) => {
                self.reasons.insert(error_reason(&e));
                return;
            }
        };
        for child in children {
            if !self.budget.take() {
                self.reasons.insert("entry_limit");
                break;
            }
            // Counts cannot exceed the shared budget.
            self.counts.entries += 1;
            let name = match child {
                Ok(entry) => entry.file_name(),
                Err(e) => {
                    self.reasons.insert(error_reason(&e));
                    break;
                }
            };
            if depth >= MAX_DEPTH {
                self.reasons.insert("depth_limit");
                break;
            }
            match pin_child(pin, &name).and_then(|child| Ok((child.metadata()?, child))) {
                Ok((meta, child)) => self.visit(&child, &meta, depth + 1),
                Err(e) => {
                    self.reasons.insert(error_reason(&e));
                }
            }
        }
        if !pin.metadata().is_ok_and(|after| unchanged(meta, &after)) {
            self.reasons.insert("tree_changed");
        }
    }
}

// The caller charged the root entry to the global budget before calling this.
fn measure(parent: &File, name: &OsStr, budget: &mut Budget, enumerated: bool) -> Tree {
    let pin = match pin_child(parent, name) {
        Ok(pin) => pin,
        Err(e) if e.kind() == io::ErrorKind::NotFound && !enumerated => {
            return Tree::state("missing");
        }
        Err(e) => return Tree::issue("unavailable", error_reason(&e)),
    };
    let meta = match pin.metadata() {
        Ok(meta) if private(&meta) => meta,
        Ok(_) => return Tree::issue("unavailable", "not_private_directory"),
        Err(e) => return Tree::issue("unavailable", error_reason(&e)),
    };
    let mut meter = Meter {
        counts: Counts::default(),
        reasons: Reasons::new(),
        links: HashSet::new(),
        budget,
    };
    meter.visit(&pin, &meta, 0);
    if !pin_child(parent, name)
        .and_then(|p| p.metadata())
        .is_ok_and(|after| unchanged(&meta, &after))
    {
        meter.reasons.insert("tree_changed");
    }
    Tree {
        state: if meter.reasons.is_empty() {
            "present"
        } else {
            "incomplete"
        },
        counts: Some(meter.counts),
        reasons: meter.reasons,
    }
}

fn fixed(profile: &File, label: &str, budget: &mut Budget) -> Tree {
    if !budget.take() {
        return Tree::issue("unavailable", "entry_limit");
    }
    measure(profile, OsStr::new(label), budget, false)
}

fn holds(profile: &File, budget: &mut Budget) -> Holds {
    if !budget.take() {
        return Holds::issue("unavailable", "entry_limit");
    }
    let root = match pin_child(profile, OsStr::new(HOLD_ROOT)) {
        Ok(root) => root,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Holds::state("missing"),
        Err(e) => return Holds::issue("unavailable", error_reason(&e)),
    };
    let meta = match root.metadata() {
        Ok(meta) if private(&meta) => meta,
        Ok(_) => return Holds::issue("unavailable", "not_private_directory"),
        Err(e) => return Holds::issue("unavailable", error_reason(&e)),
    };
    let entries = match fs::read_dir(fd_path(&root)) {
        Ok(entries) => entries,
        Err(e) => return Holds::issue("unavailable", error_reason(&e)),
    };
    let mut result = Holds::state("present");
    for entry in entries {
        if !budget.take() {
            result.reasons.insert("entry_limit");
            break;
        }
        let name = match entry {
            Ok(entry) => entry.file_name(),
            Err(e) => {
                result.reasons.insert(error_reason(&e));
                break;
            }
        };
        let Some(id) = name.to_str().filter(|id| valid_id(id)) else {
            result.reasons.insert("unrecognized_hold_entry");
            continue;
        };
        let tree = measure(&root, &name, budget, true);
        if !tree.complete() {
            result.reasons.insert("incomplete_hold");
        }
        // Do not advertise arbitrary entries (including syntactically plausible IDs)
        // as held caches. Only a measured private directory gets a printed ID.
        if tree.counts.is_some() {
            result.items.insert(id.to_owned(), tree);
        }
    }
    if !pin_child(profile, OsStr::new(HOLD_ROOT))
        .and_then(|p| p.metadata())
        .is_ok_and(|after| unchanged(&meta, &after))
    {
        result.reasons.insert("tree_changed");
    }
    if !result.reasons.is_empty() {
        result.state = "incomplete";
    }
    result
}

impl Usage {
    fn blank(p: &Package, profile: &'static str, why: Option<&'static str>) -> Self {
        let missing = profile == "absent";
        let state = if missing { "missing" } else { "unavailable" };
        Self {
            schema: 1,
            id: p.manifest.id.clone(),
            digest: p.key(),
            profile,
            approximate: !missing,
            complete: missing,
            reasons: why.into_iter().collect(),
            data: Tree::state(state),
            config: Tree::state(state),
            cache: Tree::state(state),
            holds: Holds::state(state),
        }
    }
}

/// Inspect only fixed app-owned trees and recognized held caches of this verified digest.
/// No profile is created. Do not confuse observed logical bytes with reclaimable space.
pub fn usage(p: &Package) -> Result<Usage> {
    nonroot()?;
    let profile = match Profile::open(p) {
        Ok(None) => return Ok(Usage::blank(p, "absent", None)),
        Ok(Some(profile)) => profile,
        Err(_) => return Ok(Usage::blank(p, "unknown", Some("profile_unavailable"))),
    };
    let source = &profile.file;
    match source.try_lock_shared() {
        Ok(()) => (),
        Err(TryLockError::WouldBlock) => {
            return Ok(Usage::blank(p, "busy", Some("profile_locked")));
        }
        Err(_) => return Ok(Usage::blank(p, "unknown", Some("lock_unavailable"))),
    }
    if profile.current().is_err() {
        return Ok(Usage::blank(p, "unknown", Some("profile_changed")));
    }
    let live = match has_live_reader(source) {
        Ok(live) => live,
        Err(_) => return Ok(Usage::blank(p, "unknown", Some("lease_unavailable"))),
    };
    let before = source.metadata();
    let mut budget = Budget(MAX_ENTRIES);
    let mut report = Usage::blank(p, if live { "live" } else { "idle" }, None);
    report.data = fixed(source, "data", &mut budget);
    report.config = fixed(source, "config", &mut budget);
    report.cache = fixed(source, "cache", &mut budget);
    report.holds = holds(source, &mut budget);
    if profile.current().is_err()
        || !before.is_ok_and(|meta| {
            source
                .metadata()
                .is_ok_and(|after| unchanged(&meta, &after))
        })
    {
        report.reasons.insert("profile_changed");
    }
    report.complete = report.reasons.is_empty()
        && report.data.complete()
        && report.config.complete()
        && report.cache.complete()
        && matches!(report.holds.state, "missing" | "present");
    report.approximate = live || !report.complete;
    Ok(report)
}
