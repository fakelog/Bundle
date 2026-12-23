//! Optional, passive snapshot for the inner payload. Never copy the host
//! environment wholesale or hand a host-supplied pathname to the payload.
use std::{
    collections::VecDeque,
    env,
    fs::{self, File, Metadata, OpenOptions},
    io::Read,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

pub(super) const DEFAULT_LANG: &str = "C.UTF-8";
const ZONEINFO: &str = "/usr/share/zoneinfo";
const LOCALES: &[&str] = &[
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "LC_NUMERIC",
    "LC_TIME",
    "LC_COLLATE",
    "LC_MONETARY",
    "LC_MESSAGES",
    "LC_PAPER",
    "LC_NAME",
    "LC_ADDRESS",
    "LC_TELEPHONE",
    "LC_MEASUREMENT",
    "LC_IDENTIFICATION",
];

fn locale(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && !s.contains("..")
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.@-".contains(&c))
}

fn languages(s: &str) -> bool {
    s.len() <= 512 && s.split(':').count() <= 8 && s.split(':').all(locale)
}

fn zone_component(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_+-".contains(&c))
}

fn zone_id(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.split('/').all(zone_component)
        // Do not pass a flat POSIX offset/DST expression to libc, even when
        // an installation happens to ship a compatibility file with its name.
        && (s.contains('/')
            || !s.bytes().any(|c| c.is_ascii_digit() || b"+-".contains(&c)))
}

fn trusted(meta: &Metadata) -> bool {
    meta.uid() == 0 && meta.mode() & 0o022 == 0
}

fn zoneinfo_ready(root: &Path) -> bool {
    // Verify the fixed root from / downward, before consulting aliases. Do
    // not traverse symlinked or user-writable ancestors of the database.
    let mut path = PathBuf::new();
    root.components().all(|part| {
        path.push(part.as_os_str());
        fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir() && trusted(&m))
    })
}

fn zone_file(path: &Path) -> Option<()> {
    // O_PATH cannot activate a device, open a FIFO for reading, or follow a
    // replaced leaf symlink. Check type/ownership/size BEFORE opening data.
    let pin = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let meta = pin.metadata().ok()?;
    if !meta.is_file() || !trusted(&meta) || !(4..=(1024 * 1024)).contains(&meta.len()) {
        return None;
    }
    let mut file = File::open(format!("/proc/self/fd/{}", pin.as_raw_fd())).ok()?;
    let mut magic = [0; 4];
    file.read_exact(&mut magic).ok()?;
    (magic == *b"TZif").then_some(())
}

fn canonical_zone(id: &str) -> Option<String> {
    if !zone_id(id) {
        return None;
    }
    let root = Path::new(ZONEINFO);
    if !zoneinfo_ready(root) {
        return None;
    }
    // Zone aliases are common. Walk only protected directories; never follow
    // a link outside the fixed database, not even to inspect its target.
    let mut todo: VecDeque<String> = id.split('/').map(str::to_owned).collect();
    let mut rel = PathBuf::new();
    let mut links = 0;
    for _ in 0..256 {
        let part = todo.pop_front()?;
        match part.as_str() {
            "." => continue,
            ".." if rel.pop() => continue,
            _ if !zone_component(&part) => return None,
            _ => {}
        }
        let path = root.join(&rel).join(&part);
        let meta = fs::symlink_metadata(&path).ok()?;
        if meta.file_type().is_symlink() {
            links += 1;
            if links > 16 || meta.uid() != 0 {
                return None;
            }
            let link = fs::read_link(path).ok()?;
            let target = link.to_str()?;
            let suffix = if link.is_absolute() {
                rel.clear();
                target.strip_prefix("/usr/share/zoneinfo/")?
            } else {
                target
            };
            if suffix.len() > 256 {
                return None;
            }
            for s in suffix.rsplit('/') {
                todo.push_front(s.to_owned());
            }
        } else {
            rel.push(part);
            if todo.is_empty() {
                let canonical = rel.to_str()?;
                if !zone_id(canonical) {
                    return None;
                }
                zone_file(&path)?;
                return Some(canonical.into());
            }
            if !meta.is_dir() || !trusted(&meta) {
                return None;
            }
        }
    }
    None
}

fn timezone() -> Option<String> {
    if let Ok(tz) = env::var("TZ")
        && let Some(id) = canonical_zone(if tz.is_empty() { "Etc/UTC" } else { &tz })
    {
        return Some(id);
    }
    // readlink only: copied localtime files and nonstandard targets are not
    // read, hashed, guessed or mounted. A relative link is relative to /etc.
    let target = fs::read_link("/etc/localtime").ok()?;
    let raw = target.to_str()?;
    let id = raw
        .strip_prefix("/usr/share/zoneinfo/")
        .or_else(|| raw.strip_prefix("../usr/share/zoneinfo/"))?;
    canonical_zone(id)
}

pub(super) struct Selected {
    locales: Vec<(&'static str, String)>,
    zone: Option<String>,
}

pub(super) fn selected() -> Selected {
    let mut locales = Vec::new();
    for &key in LOCALES {
        if let Ok(s) = env::var(key)
            && locale(&s)
        {
            locales.push((key, s));
        }
    }
    if let Ok(s) = env::var("LANGUAGE")
        && languages(&s)
    {
        locales.push(("LANGUAGE", s));
    }
    Selected {
        locales,
        zone: timezone(),
    }
}

impl Selected {
    pub(super) fn environment(&self) -> impl Iterator<Item = (&'static str, &str)> {
        let fallback = (!self.locales.iter().any(|(key, _)| *key == "LANG"))
            .then_some(("LANG", DEFAULT_LANG));
        self.locales
            .iter()
            .map(|(key, value)| (*key, value.as_str()))
            .chain(fallback)
            .chain(self.zone.as_deref().map(|z| ("TZ", z)))
    }

    pub(super) fn observation(&self) -> (&'static str, &'static str) {
        match (!self.locales.is_empty(), self.zone.is_some()) {
            (true, true) => (
                "regional_locale_zone_selected",
                "Validated session locale preferences and a verified timezone ID selected; values withheld.",
            ),
            (true, false) => (
                "regional_locale_selected",
                "Validated session locale preferences selected; no verified timezone ID, so TZ is omitted. Values withheld.",
            ),
            (false, true) => (
                "regional_zone_selected",
                "No valid session locale preferences; LANG uses its sandbox default. A verified timezone ID is selected; value withheld.",
            ),
            (false, false) => (
                "regional_default",
                "No valid session locale preferences or verified timezone ID; only the sandbox LANG default is used.",
            ),
        }
    }
}
