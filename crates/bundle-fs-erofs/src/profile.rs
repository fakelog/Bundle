//! Optional native EROFS compression profiles for explicit authored packs.
//! Keep ordinary and reproducible arguments untouched.
use crate::{Erofs, pack_tool};
use bundle_core::Result;
use rustix::fs::{self, Mode, OFlags};
use std::{
    fs::File,
    os::{
        fd::AsRawFd,
        unix::{fs::PermissionsExt, process::CommandExt},
    },
    path::Path,
    process::Command,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErofsProfile {
    Lz4,
    Lz4Dedupe,
}

impl ErofsProfile {
    pub fn parse(name: &str) -> Result<Self> {
        match name {
            "lz4" => Ok(Self::Lz4),
            "lz4-dedupe" => Ok(Self::Lz4Dedupe),
            _ => Err("unsupported EROFS profile (expected lz4 or lz4-dedupe)".into()),
        }
    }

    fn arguments(self) -> &'static [&'static str] {
        match self {
            Self::Lz4 => &["-b", "4096", "-zlz4"],
            Self::Lz4Dedupe => &["-b", "4096", "-zlz4", "-Ededupe"],
        }
    }
}

// Exact native versions reviewed for these fixed flags. Do not infer LZ4
// support from an unrelated compressor name or an unrecognized version.
fn supports_lz4(version: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(version) else {
        return false;
    };
    let mut lines = text.lines();
    if !matches!(
        lines.next(),
        Some(
            "mkfs.erofs (erofs-utils) 1.8.6"
                | "mkfs.erofs (erofs-utils) 1.8.6-g3689cbc2"
                | "mkfs.erofs (erofs-utils) 1.9.4"
        )
    ) {
        return false;
    }
    lines
        .next()
        .and_then(|line| line.strip_prefix("available compressors: "))
        .is_some_and(|list| list.split(',').any(|name| name.trim() == "lz4"))
}

impl Erofs {
    pub fn pack_profile(source: &Path, output: &Path, profile: ErofsProfile) -> Result<()> {
        // As in the existing reproducible lane, use the same opened native
        // executable for capability observation and packing, not a resolved
        // PATH entry that may be replaced between the two operations.
        let tool = File::from(fs::open(
            pack_tool()?,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        let meta = tool.metadata()?;
        if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
            return Err("expected regular executable native mkfs.erofs".into());
        }
        let fd_path = format!("/proc/self/fd/{}", tool.as_raw_fd());
        let command = || {
            let mut cmd = Command::new(&fd_path);
            cmd.arg0("mkfs.erofs").env_clear().env("LC_ALL", "C");
            cmd
        };
        let version = command().arg("-V").output()?;
        if !version.status.success() || !supports_lz4(&version.stdout) {
            return Err("EROFS compression profile requires reviewed native mkfs.erofs 1.8.6, 1.8.6-g3689cbc2, or 1.9.4 with LZ4 support".into());
        }
        // Caller supplies fresh private staging. No overwritten output or
        // automatic alternate codec, dedupe mode, or uncompressed retry.
        File::create_new(output)?;
        let status = command()
            .args(profile.arguments())
            .arg(output)
            .arg(source)
            .status()?;
        if !status.success() {
            return Err(format!("native EROFS profile failed ({status}); no fallback").into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_flags_are_closed_and_dedupe_always_requires_lz4() {
        assert_eq!(
            ErofsProfile::parse("lz4").unwrap().arguments(),
            ["-b", "4096", "-zlz4"]
        );
        assert_eq!(
            ErofsProfile::parse("lz4-dedupe").unwrap().arguments(),
            ["-b", "4096", "-zlz4", "-Ededupe"]
        );
        for value in [
            "",
            "lz4hc",
            "dedupe",
            "lz4,level=1",
            "-Ededupe",
            "LZ4",
            "lz4 --quiet",
        ] {
            assert!(ErofsProfile::parse(value).is_err(), "{value}");
        }
    }

    #[test]
    fn profile_requires_exact_reviewed_native_version_and_codec() {
        for version in ["1.8.6", "1.8.6-g3689cbc2", "1.9.4"] {
            assert!(supports_lz4(
                format!(
                    "mkfs.erofs (erofs-utils) {version}\navailable compressors: lz4, lz4hc, zstd\n"
                )
                .as_bytes()
            ));
        }
        for version in [
            "mkfs.erofs (erofs-utils) 1.8.5\navailable compressors: lz4\n",
            "mkfs.erofs (erofs-utils) 1.8.6-gdeadbeef\navailable compressors: lz4\n",
            "mkfs.erofs (erofs-utils) 1.8.6-g3689cbc2-dirty\navailable compressors: lz4\n",
            "mkfs.erofs (erofs-utils) 1.8.6-g3689cbc\navailable compressors: lz4\n",
            "mkfs.erofs (erofs-utils) 1.9.4-g3689cbc2\navailable compressors: lz4\n",
            "mkfs.erofs (erofs-utils) 1.9.4\navailable compressors: lz4hc, zstd\n",
            "mkfs.erofs (erofs-utils) 1.8.6\n",
            "unknown tool\navailable compressors: lz4\n",
        ] {
            assert!(!supports_lz4(version.as_bytes()), "{version}");
        }
        assert!(!supports_lz4(&[0xff]));
    }
}
