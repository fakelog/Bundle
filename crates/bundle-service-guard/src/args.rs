//! Exact manager-generated literal command; no package argv or environment.
use crate::{Fault, Result};
use std::{ffi::OsString, os::unix::ffi::OsStrExt};

pub const GUARD_PATH: &str = "/run/bundle-service-guard";
pub const STATE: &str = "/var/lib/bundle-state";
pub const CONFIG: &str = "/etc/bundle-config";
pub const MAX_ENTRY_BYTES: u64 = 134_217_728;
pub const MAX_GUARD_BYTES: u64 = 32 * 1024 * 1024;
const MAX_ARGS_BYTES: usize = 1375;

/// Exact manager-generated guard protocol; each selects one fixed proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protocol {
    V1,
    V2,
}

#[derive(Debug)]
pub struct Args {
    pub protocol: Protocol,
    pub bundle: String,
    pub token: String,
    pub uid: u32,
    pub gid: u32,
    pub entry: String,
    pub entry_sha: [u8; 32],
    pub entry_len: u64,
    pub guard_sha: [u8; 32],
    pub cpu: u32,
    pub memory: u64,
    pub tasks: u32,
    pub nofile: u32,
}

pub fn number(value: &str) -> Result<u64> {
    if value.is_empty()
        || value.len() > 20
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(Fault::Arguments);
    }
    value.parse().map_err(|_| Fault::Arguments)
}

fn bounded(value: &str, min: u64, max: u64) -> Result<u64> {
    let n = number(value)?;
    if !(min..=max).contains(&n) {
        return Err(Fault::Arguments);
    }
    Ok(n)
}

pub fn digest(value: &str) -> Result<[u8; 32]> {
    let bytes = value.as_bytes();
    if bytes.len() != 64 || !bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(Fault::Arguments);
    }
    let nibble = |b: u8| {
        if b.is_ascii_digit() {
            b - b'0'
        } else {
            b - b'a' + 10
        }
    };
    let mut out = [0; 32];
    for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        out[i] = nibble(pair[0]) * 16 + nibble(pair[1]);
    }
    Ok(out)
}

/// Same strict entry path subset as the signed service manifest; a leaf
/// may not have a slash, control, dollar, percent, space or alias component.
pub fn safe_entry(entry: &str) -> bool {
    !entry.is_empty()
        && entry.len() <= 1024
        && entry.split('/').count() <= 32
        && entry.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && part.len() <= 255
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        })
}

impl Args {
    pub fn parse(raw: impl IntoIterator<Item = OsString>) -> Result<Self> {
        // Bound total bytes and count before keeping any argument strings.
        let mut bytes = 0usize;
        let mut values = Vec::with_capacity(14);
        for arg in raw {
            bytes = bytes
                .checked_add(arg.as_os_str().as_bytes().len() + 1)
                .ok_or(Fault::Arguments)?;
            if bytes > MAX_ARGS_BYTES || values.len() >= 14 {
                return Err(Fault::Arguments);
            }
            values.push(arg.into_string().map_err(|_| Fault::Arguments)?);
        }
        let [
            prog,
            version,
            bundle,
            token,
            uid,
            gid,
            entry,
            entry_sha,
            entry_len,
            guard_sha,
            cpu,
            memory,
            tasks,
            nofile,
        ] = values.as_slice()
        else {
            return Err(Fault::Arguments);
        };
        if prog != GUARD_PATH || !safe_entry(entry) {
            return Err(Fault::Arguments);
        }
        let protocol = match version.as_str() {
            "v1" => Protocol::V1,
            "v2" => Protocol::V2,
            _ => return Err(Fault::Arguments),
        };
        digest(bundle)?;
        digest(token)?;
        let memory = bounded(memory, 16 * 1024 * 1024, 1024 * 1024 * 1024 * 1024)?;
        if memory % 4096 != 0 {
            return Err(Fault::Arguments);
        }
        Ok(Self {
            protocol,
            bundle: bundle.clone(),
            token: token.clone(),
            uid: bounded(uid, 1, 65533)? as u32,
            gid: bounded(gid, 1, 65533)? as u32,
            entry: entry.clone(),
            entry_sha: digest(entry_sha)?,
            entry_len: bounded(entry_len, 64, MAX_ENTRY_BYTES)?,
            guard_sha: digest(guard_sha)?,
            cpu: bounded(cpu, 1, 1000)? as u32,
            memory,
            tasks: bounded(tasks, 1, 1024)? as u32,
            nofile: bounded(nofile, 32, 4096)? as u32,
        })
    }

    pub fn unit(&self) -> String {
        format!("bundle-service-{}.service", self.token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn good() -> Vec<OsString> {
        [
            GUARD_PATH,
            "v1",
            &"a".repeat(64),
            &"b".repeat(64),
            "1234",
            "1234",
            "bin/worker",
            &"c".repeat(64),
            "128",
            &"d".repeat(64),
            "50",
            "67108864",
            "16",
            "256",
        ]
        .into_iter()
        .map(OsString::from)
        .collect()
    }
    #[test]
    fn exact_literal_manager_args_only() {
        let args = Args::parse(good()).unwrap();
        assert_eq!(args.protocol, Protocol::V1);
        let mut v2 = good();
        v2[1] = "v2".into();
        let args_v2 = Args::parse(v2).unwrap();
        assert_eq!(args_v2.protocol, Protocol::V2);
        assert_eq!(args_v2.entry_sha, args.entry_sha);
        assert_eq!(args.entry, "bin/worker");
        assert_eq!(args.entry_sha, [0xcc; 32]);
        assert_eq!(
            args.unit(),
            format!("bundle-service-{}.service", "b".repeat(64))
        );
        for (i, invalid) in [
            (0, "/usr/bin/anything"),
            (1, "v3"),
            (1, "V2"),
            (2, "ABC"),
            (3, "bb"),
            (4, "0"),
            (5, "0123"),
            (6, "../bad"),
            (6, "/abs"),
            (6, "bin/a b"),
            (6, "bin/$x"),
            (6, "bin/%i"),
            (6, "bin//x"),
            (7, "c"),
            (8, "134217729"),
            (9, "D"),
            (10, "1001"),
            (11, "67108865"),
            (12, "0"),
            (13, "4097"),
        ] {
            let mut bad = good();
            bad[i] = invalid.into();
            assert!(Args::parse(bad).is_err());
        }
        let mut extra = good();
        extra.push("arg".into());
        assert!(Args::parse(extra).is_err());
    }
}
