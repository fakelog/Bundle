//! Exact-recipient cleanup. No host-wide inventory, document deletion, mount
//! access or retry: only permissions of the verified build's h/f/w identity.
use super::{DOC_PATH, DOCUMENTS, PortalEpoch, activate, bus, bus_id, printable_id};
use bundle_core::Result;
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{Error, MapAccess, Visitor},
};
use std::{
    collections::{BTreeSet, HashMap},
    fmt,
    time::Duration,
};
use zbus::{Connection, Signature, Type};

const MAX_IDS: usize = 4096;
// Enough for 4096 PATH_MAX-sized path values and identifiers. This limits
// our decoding, not the initial message allocation inside the transport.
const MAX_LIST_BYTES: usize = 20 * 1024 * 1024;
const LIMIT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Serialize)]
pub(crate) struct Withdrawal {
    pub status: &'static str,
    pub listed: Option<usize>,
    pub acknowledged: Option<usize>,
    pub remaining: Option<usize>,
    // Internal aggregate consistency check, never a serialized report field.
    #[serde(skip)]
    pub(crate) epoch: Option<(String, String)>,
}

fn recipient(app: &str, ctx: bus::Context) -> bool {
    crate::DocumentScope::ALL
        .into_iter()
        .any(|scope| scope.matches_mode(app, ctx.is_profile_v2()))
}

struct OnlyIds(BTreeSet<String>);

impl Type for OnlyIds {
    const SIGNATURE: &'static Signature = <HashMap<String, Vec<u8>> as Type>::SIGNATURE;
}

impl<'de> Deserialize<'de> for OnlyIds {
    fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        struct Limited;
        impl<'de> Visitor<'de> for Limited {
            type Value = OnlyIds;

            fn expecting(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt.write_str("a bounded document inventory")
            }

            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut ids = BTreeSet::new();
                while let Some(id) = map.next_key::<&str>()? {
                    if ids.len() >= MAX_IDS || !printable_id(id) || !ids.insert(id.to_owned()) {
                        return Err(A::Error::custom("invalid document inventory"));
                    }
                    // Borrow and discard the path bytes. Never resolve, retain or report them.
                    let _: &[u8] = map.next_value()?;
                }
                Ok(OnlyIds(ids))
            }
        }
        de.deserialize_map(Limited)
    }
}

async fn list(conn: &Connection, epoch: &PortalEpoch, app: &str) -> Result<OnlyIds> {
    let reply = bus::call(conn, &epoch.owner, DOC_PATH, DOCUMENTS, "List", &app).await?;
    let body = reply.body();
    if body.len() > MAX_LIST_BYTES {
        return Err("oversized document inventory".into());
    }
    body.validate()?;
    Ok(body.deserialize::<OnlyIds>()?)
}

async fn current(
    conn: &Connection,
    epoch: &PortalEpoch,
    check: &dyn Fn() -> Result<()>,
) -> Result<()> {
    check()?;
    if let Some(endpoint) = &epoch.endpoint {
        endpoint.current(conn).await?;
        return check();
    }
    if bus_id(conn).await? != epoch.bus_id {
        return Err("documents portal epoch changed".into());
    }
    check()?;
    if bus::owner(conn, DOCUMENTS).await? != epoch.owner {
        return Err("documents portal epoch changed".into());
    }
    check()
}

pub(crate) fn withdraw_recipient(app: &str) -> Withdrawal {
    withdraw_inner(app, &|| Ok(()), bus::Context::host(), false)
}

pub(crate) fn withdraw_recipient_guarded(
    app: &str,
    local_current: &dyn Fn() -> Result<()>,
) -> Withdrawal {
    withdraw_recipient_guarded_in(app, local_current, bus::Context::profile_v2_host())
}

/// Scope reduction can also run from a leased embedded loader. Keep the
/// context's authenticated exclusion in the one retained session proof,
/// never reconnect through the ordinary host proof on failure.
pub(crate) fn withdraw_recipient_guarded_in(
    app: &str,
    local_current: &dyn Fn() -> Result<()>,
    ctx: bus::Context,
) -> Withdrawal {
    withdraw_inner(app, local_current, ctx, true)
}

fn withdraw_inner(
    app: &str,
    local_current: &dyn Fn() -> Result<()>,
    ctx: bus::Context,
    strict: bool,
) -> Withdrawal {
    let mut progress = Withdrawal {
        status: "unknown",
        listed: None,
        acknowledged: None,
        remaining: None,
        epoch: None,
    };
    // SAFETY: geteuid has no preconditions. Never use the host/root identity.
    if ctx.is_profile_v2() != strict || !recipient(app, ctx) || unsafe { libc::geteuid() } == 0 {
        return progress;
    }
    let deadline = std::time::Instant::now() + LIMIT;
    let observed = bus::run(LIMIT, async {
        local_current()?;
        let proof = bus::session_proof_in(ctx).await?;
        let check = || -> Result<()> {
            local_current()?;
            if strict {
                proof.recheck_held_metadata()?;
            }
            Ok(())
        };
        check()?;
        let conn = bus::connect_pinned(&proof).await?;
        check()?;
        let owner = activate(&conn, DOCUMENTS).await?;
        check()?;
        let endpoint = if strict {
            Some(std::sync::Arc::new(
                bus::EndpointEpoch::capture(
                    std::sync::Arc::clone(&proof),
                    &conn,
                    DOCUMENTS,
                    &owner,
                )
                .await?,
            ))
        } else {
            None
        };
        let epoch = PortalEpoch {
            owner,
            bus_id: bus_id(&conn).await?,
            ctx,
            endpoint,
        };
        check()?;
        if epoch.bus_id.len() != 32 || !epoch.bus_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid bus identity".into());
        }
        // Only trust the portal of this local, unprivileged session.
        check()?;
        let uid: u32 = bus::call(
            &conn,
            bus::DBUS,
            bus::BUS_PATH,
            bus::DBUS,
            "GetConnectionUnixUser",
            &epoch.owner,
        )
        .await?
        .body()
        .deserialize()?;
        // SAFETY: geteuid has no preconditions.
        if uid != unsafe { libc::geteuid() } {
            return Err("unexpected portal account".into());
        }
        current(&conn, &epoch, &check).await?;
        let ids = list(&conn, &epoch, app).await?.0;
        check()?;
        current(&conn, &epoch, &check).await?;
        progress.listed = Some(ids.len());
        progress.acknowledged = Some(0);
        let mut acknowledged = 0;
        let mut ambiguous = false;
        for id in &ids {
            current(&conn, &epoch, &check).await?;
            if strict && std::time::Instant::now() >= deadline {
                return Err("document withdrawal deadline expired before mutation".into());
            }
            let reply = bus::call(
                &conn,
                &epoch.owner,
                DOC_PATH,
                DOCUMENTS,
                "RevokePermissions",
                &(
                    id.as_str(),
                    app,
                    vec!["read", "write", "grant-permissions", "delete"],
                ),
            )
            .await;
            // An authenticated empty method return acknowledges *this call*.
            // A missing reply is ambiguous; never replay it or infer absence.
            match reply {
                Ok(m) if m.body().is_empty() && m.body().deserialize::<()>().is_ok() => {
                    acknowledged += 1;
                    progress.acknowledged = Some(acknowledged);
                }
                _ => {
                    ambiguous = true;
                    break;
                }
            }
            check()?;
        }
        current(&conn, &epoch, &check).await?;
        let remaining = list(&conn, &epoch, app).await?.0.len();
        check()?;
        current(&conn, &epoch, &check).await?;
        Ok((remaining, ambiguous, (epoch.bus_id, epoch.owner)))
    });
    // Preserve counts learned before an error or timeout, but only expose a
    // final count if its owner/epoch was verified within the same deadline.
    if let Ok((remaining, ambiguous, epoch)) = observed {
        progress.remaining = Some(remaining);
        progress.epoch = Some(epoch);
        progress.status = if ambiguous {
            "unknown"
        } else if remaining == 0 {
            "confirmed"
        } else {
            "remaining"
        };
    }
    progress
}
