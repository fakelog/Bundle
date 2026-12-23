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

fn recipient(app: &str) -> bool {
    app.strip_prefix("os.medusa.Bundle.").is_some_and(|tail| {
        let bytes = tail.as_bytes();
        bytes.len() == 65
            && matches!(bytes[0], b'h' | b'f' | b'w')
            && bytes[1..]
                .iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    })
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

async fn current(conn: &Connection, epoch: &PortalEpoch) -> Result<()> {
    if bus_id(conn).await? != epoch.bus_id || bus::owner(conn, DOCUMENTS).await? != epoch.owner {
        return Err("documents portal epoch changed".into());
    }
    Ok(())
}

pub(crate) fn withdraw_recipient(app: &str) -> Withdrawal {
    let mut progress = Withdrawal {
        status: "unknown",
        listed: None,
        acknowledged: None,
        remaining: None,
        epoch: None,
    };
    // SAFETY: geteuid has no preconditions. Never use the host/root identity.
    if !recipient(app) || unsafe { libc::geteuid() } == 0 {
        return progress;
    }
    let observed = bus::run(LIMIT, async {
        let conn = bus::connect().await?;
        let epoch = PortalEpoch {
            owner: activate(&conn, DOCUMENTS).await?,
            bus_id: bus_id(&conn).await?,
        };
        if epoch.bus_id.len() != 32 || !epoch.bus_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid bus identity".into());
        }
        // Only trust the portal of this local, unprivileged session.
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
        current(&conn, &epoch).await?;
        let ids = list(&conn, &epoch, app).await?.0;
        current(&conn, &epoch).await?;
        progress.listed = Some(ids.len());
        progress.acknowledged = Some(0);
        let mut acknowledged = 0;
        let mut ambiguous = false;
        for id in &ids {
            current(&conn, &epoch).await?;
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
        }
        current(&conn, &epoch).await?;
        let remaining = list(&conn, &epoch, app).await?.0.len();
        current(&conn, &epoch).await?;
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
