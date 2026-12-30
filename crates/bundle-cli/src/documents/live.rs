//! Host-only review and reduction of the running instance's exact grant.
//! The disjoint grammar never falls through to a legacy persistent operation.
use bundle_core::Result;
use std::{ffi::OsString, os::unix::ffi::OsStrExt, path::Path};

const HELP: &str = "bundle documents live inventory --sha256 DIGEST FILE --json
bundle documents live inspect --sha256 DIGEST FILE INSTANCE GRANT --json
bundle documents live revoke --sha256 DIGEST --if-entry-state TOKEN FILE INSTANCE GRANT --json";

enum Action<'a> {
    Inventory,
    Inspect {
        instance: &'a str,
        grant: &'a str,
    },
    Revoke {
        instance: &'a str,
        grant: &'a str,
        state: &'a str,
    },
}

fn token(s: &str) -> Result<&str> {
    if s.len() != 32
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("expected an opaque lowercase live grant or reviewed state token".into());
    }
    Ok(s)
}

fn instance(s: &str) -> Result<&str> {
    if !bundle_permissions::instances::lease_name(s.as_ref()) {
        return Err("expected a verified live instance token".into());
    }
    Ok(s)
}

fn parse(args: &[OsString]) -> Result<(&str, &Path, Action<'_>)> {
    let (digest, path, action) = match args {
        [op, sha, digest, path, json]
            if op == "inventory" && sha == "--sha256" && json == "--json" =>
        {
            (digest, path, Action::Inventory)
        }
        [op, sha, digest, path, which, grant, json]
            if op == "inspect" && sha == "--sha256" && json == "--json" =>
        {
            (
                digest,
                path,
                Action::Inspect {
                    instance: instance(super::text(which)?)?,
                    grant: token(super::text(grant)?)?,
                },
            )
        }
        [op, sha, digest, condition, state, path, which, grant, json]
            if op == "revoke"
                && sha == "--sha256"
                && condition == "--if-entry-state"
                && json == "--json" =>
        {
            (
                digest,
                path,
                Action::Revoke {
                    instance: instance(super::text(which)?)?,
                    grant: token(super::text(grant)?)?,
                    state: token(super::text(state)?)?,
                },
            )
        }
        _ => return Err(HELP.into()),
    };
    if path.is_empty() || path.as_bytes().first() == Some(&b'-') {
        return Err(HELP.into());
    }
    Ok((
        super::canonical_sha(super::text(digest)?)?,
        Path::new(path),
        action,
    ))
}

pub(super) fn command(args: &[OsString]) -> Result<()> {
    if args.is_empty() || matches!(args, [flag] if flag == "--help" || flag == "-h") {
        println!("{HELP}\n{}", super::live_recovery::HELP);
        return Ok(());
    }
    if args
        .first()
        .is_some_and(|a| a.as_bytes().starts_with(b"recovery-"))
    {
        return super::live_recovery::command(args);
    }
    let (digest, path, action) = parse(args)?;
    // A fully verified build and the exact live supervisor, not a caller
    // supplied Documents recipient, decide which runtime can be queried.
    let mut file = bundle_runtime::open_explain_input(path)
        .map_err(|_| "cannot open an authenticated regular Bundle input")?;
    // Do not echo backend messages, host paths, or recipient names. A
    // data-less failure is deliberately distinct from a receipt and never
    // proves that an attempted reduction did not take effect.
    let unavailable = |_| "live review unavailable or unconfirmed; requires exact signed files-v1 build, native owner and current instance";
    let ok = match action {
        Action::Inventory => {
            let report =
                bundle_runtime::live_files_inventory(&mut file, digest).map_err(unavailable)?;
            println!("{}", serde_json::to_string(&report)?);
            report.status == "ok"
        }
        Action::Inspect { instance, grant } => {
            let report = bundle_runtime::live_files_inspect(&mut file, digest, instance, grant)
                .map_err(unavailable)?;
            println!("{}", serde_json::to_string(&report)?);
            report.status == "ok"
        }
        Action::Revoke {
            instance,
            grant,
            state,
        } => {
            let report =
                bundle_runtime::live_files_revoke(&mut file, digest, instance, grant, state)
                    .map_err(unavailable)?;
            println!("{}", serde_json::to_string(&report)?);
            report.status == "confirmed"
        }
    };
    if !ok {
        return Err(
            "live entry operation not confirmed; observe the current inventory and decide anew"
                .into(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn args(a: &[&str]) -> Vec<OsString> {
        a.iter().map(OsString::from).collect()
    }

    #[test]
    fn exact_live_grammar_never_falls_through_or_accepts_paths_as_tokens() {
        let digest = "a".repeat(64);
        let grant = "b".repeat(32);
        let state = "c".repeat(32);
        let instance = "lease-AbCdEf0123456789";
        let good = args(&[
            "revoke",
            "--sha256",
            &digest,
            "--if-entry-state",
            &state,
            "missing.bundle",
            instance,
            &grant,
            "--json",
        ]);
        assert!(matches!(parse(&good), Ok((_, _, Action::Revoke { .. }))));
        for tail in [
            vec![
                "revoke",
                "--sha256",
                &digest,
                "missing.bundle",
                instance,
                &grant,
                "--json",
            ],
            vec![
                "revoke",
                "--sha256",
                &digest,
                "--if-entry-state",
                &state,
                "missing.bundle",
                instance,
                "/tmp/file",
                "--json",
            ],
            vec![
                "revoke",
                "--sha256",
                &digest,
                "--if-entry-state",
                &state,
                "missing.bundle",
                "../lease-AbCdEf0123456789",
                &grant,
                "--json",
            ],
            vec![
                "revoke",
                "--sha256",
                &digest,
                "--if-entry-state",
                "old",
                "missing.bundle",
                instance,
                &grant,
                "--json",
            ],
            vec![
                "revoke",
                "--sha256",
                &digest,
                "--if-entry-state",
                &state,
                "--digest",
                instance,
                &grant,
                "--json",
            ],
            vec!["inventory", "--sha256", "A", "missing.bundle", "--json"],
            vec![
                "inspect",
                "--sha256",
                &digest,
                "missing.bundle",
                instance,
                &grant,
            ],
        ] {
            assert!(parse(&args(&tail)).is_err(), "{tail:?}");
        }
        let accepted = args(&[
            "inspect",
            "--sha256",
            &digest,
            "missing.bundle",
            instance,
            &grant,
            "--json",
        ]);
        assert!(matches!(
            parse(&accepted),
            Ok((_, _, Action::Inspect { .. }))
        ));
    }
}
