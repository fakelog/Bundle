//! Orphan-only commands: immutable signed package + exact inactive journal
//! record. No user-supplied source pathname, recipient, portal ID or PID.
use bundle_core::Result;
use std::{ffi::OsString, os::unix::ffi::OsStrExt, path::Path};

pub(super) const HELP: &str = "bundle documents live recovery-list --sha256 DIGEST FILE --json
bundle documents live recovery-inspect --sha256 DIGEST FILE RECORD --json
bundle documents live recovery-cleanup --sha256 DIGEST --if-record-state TOKEN FILE RECORD --json";
enum Op<'a> {
    List,
    Inspect(&'a str),
    Cleanup(&'a str, &'a str),
}
fn record(s: &OsString) -> Result<&str> {
    let s = super::text(s)?;
    if s.len() != 32
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("expected an exact inactive recovery record".into());
    }
    Ok(s)
}
fn parse(a: &[OsString]) -> Result<(&str, &Path, Op<'_>)> {
    let (digest, path, op) = match a {
        [op, sha, digest, file, json]
            if op == "recovery-list" && sha == "--sha256" && json == "--json" =>
        {
            (digest, file, Op::List)
        }
        [op, sha, digest, file, h, json]
            if op == "recovery-inspect" && sha == "--sha256" && json == "--json" =>
        {
            (digest, file, Op::Inspect(record(h)?))
        }
        [op, sha, digest, cond, state, file, h, json]
            if op == "recovery-cleanup"
                && sha == "--sha256"
                && cond == "--if-record-state"
                && json == "--json" =>
        {
            (
                digest,
                file,
                Op::Cleanup(record(h)?, super::canonical_sha(super::text(state)?)?),
            )
        }
        _ => return Err(HELP.into()),
    };
    if path.is_empty() || path.as_bytes().starts_with(b"-") {
        return Err(HELP.into());
    }
    Ok((
        super::canonical_sha(super::text(digest)?)?,
        Path::new(path),
        op,
    ))
}
pub(super) fn command(a: &[OsString]) -> Result<()> {
    let (digest, path, op) = parse(a)?;
    let p = super::verified_review_package(path, digest)?;
    if p.publisher.is_none() {
        return Err("expected exact signed FileChooser package".into());
    }
    let unknown = |_| "recovery unavailable or not confirmed; retain receipt and inspect again (original Documents service and exact inactive record required)";
    match op {
        Op::List => {
            let report = bundle_permissions::live_recovery_inventory(&p.manifest, &p.digest)
                .map_err(unknown)?;
            println!("{}", serde_json::to_string(&report)?);
            if report.unverified != 0 {
                return Err("some recovery slots are unverified; no action on those slots".into());
            }
        }
        Op::Inspect(h) => {
            let report = bundle_permissions::live_recovery_inspect(&p.manifest, &p.digest, h)
                .map_err(unknown)?;
            println!("{}", serde_json::to_string(&report)?);
        }
        Op::Cleanup(h, state) => {
            let confirmed =
                bundle_permissions::live_recovery_cleanup(&p.manifest, &p.digest, h, state)
                    .map_err(unknown)?;
            let status = if confirmed {
                "confirmed_empty"
            } else {
                "observed_empty_retained"
            };
            println!(
                "{}",
                serde_json::json!({"schema":1,"sha256":digest,"record":h,"status":status})
            );
            if !confirmed {
                return Err("known rights reduced, but a previous export may still take effect; retain the journal".into());
            }
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recovery_grammar_rejects_paths_and_unreviewed_or_unpinned_mutation() {
        let d = "a".repeat(64);
        let h = "b".repeat(32);
        let good = [
            "recovery-cleanup",
            "--sha256",
            &d,
            "--if-record-state",
            &d,
            "editor.bundle",
            &h,
            "--json",
        ];
        let args = |v: &[&str]| v.iter().map(OsString::from).collect::<Vec<_>>();
        assert!(matches!(parse(&args(&good)), Ok((_, _, Op::Cleanup(..)))));
        for (i, bad) in [
            (1, "--digest"),
            (2, "bad"),
            (3, "--force"),
            (4, ""),
            (5, "--help"),
            (6, "/tmp/x"),
            (7, "--yes"),
        ] {
            let mut case = good;
            case[i] = bad;
            assert!(parse(&args(&case)).is_err());
        }
        assert!(parse(&args(&good[..7])).is_err());
    }
}
