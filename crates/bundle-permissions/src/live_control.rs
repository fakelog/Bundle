//! Internal typed host-only live Documents review/reduction protocol. No
//! positive grants, host paths, recipient names, D-Bus methods or FDs travel
//! over the control socket. Transport authentication is separate and must
//! precede creating an envelope for the private broker.
use bundle_core::Result;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
        mpsc,
    },
    time::Duration,
};

pub const MAX_LIVE_ENTRIES: usize = 160;
pub const MAX_FRAME: usize = 256 * 1024;
pub const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(75);

pub fn opaque_token(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum ControlRequest {
    Inventory {},
    Inspect {
        grant: String,
    },
    Revoke {
        grant: String,
        if_entry_state: String,
    },
}
impl ControlRequest {
    pub fn validate(&self) -> Result<()> {
        let valid = match self {
            Self::Inventory {} => true,
            Self::Inspect { grant } => opaque_token(grant),
            Self::Revoke {
                grant,
                if_entry_state,
            } => opaque_token(grant) && opaque_token(if_entry_state),
        };
        if valid {
            Ok(())
        } else {
            Err("invalid live grant or review token".into())
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlStatus {
    Ok,
    Blocked,
    Stale,
    Confirmed,
    Unconfirmed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveEntry {
    pub grant: String,
    pub document_id: String,
    pub scope: String,
    pub basename_utf8_hex: Option<String>,
    pub rights: Vec<String>,
    pub entry_state: Option<String>,
}
impl LiveEntry {
    pub fn validate(&self) -> Result<()> {
        if !opaque_token(&self.grant) || self.entry_state.as_ref().is_some_and(|s| !opaque_token(s))
        {
            return Err("invalid broker live entry token".into());
        }
        crate::validate_existing_document_id(&self.document_id)?;
        if match self.scope.as_str() {
            "documents" => self.rights != ["read"],
            "documents-write" => self.rights != ["read", "write"],
            _ => true,
        } {
            return Err("invalid broker live entry scope or rights".into());
        }
        if let Some(hex) = &self.basename_utf8_hex {
            if hex.is_empty()
                || hex.len() > 510
                || hex.len() % 2 != 0
                || !hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err("invalid broker live entry basename".into());
            }
            let bytes = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
                .collect::<std::result::Result<Vec<_>, _>>()?;
            let name = std::str::from_utf8(&bytes)?;
            if crate::documents::writable::safe_basename(Path::new(name))? != name
                || name.contains(['/', '\\'])
            {
                return Err("invalid broker live entry basename".into());
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlReply {
    pub status: ControlStatus,
    pub entries: Vec<LiveEntry>,
    pub attempted: bool,
    pub acknowledged: bool,
    pub selected_absent: bool,
}
impl ControlReply {
    pub fn blocked() -> Self {
        Self::empty(ControlStatus::Blocked)
    }
    pub fn stale() -> Self {
        Self::empty(ControlStatus::Stale)
    }
    fn empty(status: ControlStatus) -> Self {
        Self {
            status,
            entries: Vec::new(),
            attempted: false,
            acknowledged: false,
            selected_absent: false,
        }
    }
    pub(crate) fn entries(entries: Vec<LiveEntry>) -> Self {
        Self {
            entries,
            ..Self::empty(ControlStatus::Ok)
        }
    }
    pub(crate) fn reduced(result: Reduction) -> Self {
        match result {
            Reduction::Confirmed => Self {
                status: ControlStatus::Confirmed,
                entries: Vec::new(),
                attempted: true,
                acknowledged: true,
                selected_absent: true,
            },
            Reduction::Blocked => Self::blocked(),
            Reduction::Unconfirmed { acknowledged } => Self {
                status: ControlStatus::Unconfirmed,
                entries: Vec::new(),
                attempted: true,
                acknowledged,
                selected_absent: false,
            },
        }
    }
    pub fn validate_for(&self, request: &ControlRequest) -> Result<()> {
        request.validate()?;
        if self.entries.len() > MAX_LIVE_ENTRIES {
            return Err("live review response too large".into());
        }
        let mut seen = HashSet::new();
        let mut documents = HashSet::new();
        for entry in &self.entries {
            entry.validate()?;
            if !seen.insert(entry.grant.as_str())
                || !documents.insert((entry.scope.as_str(), entry.document_id.as_str()))
            {
                return Err("duplicate live grant in response".into());
            }
        }
        let inactive = !self.attempted && !self.acknowledged && !self.selected_absent;
        let okay = match (&self.status, request) {
            (ControlStatus::Ok, ControlRequest::Inventory {}) => {
                inactive && self.entries.iter().all(|e| e.entry_state.is_none())
            }
            (ControlStatus::Ok, ControlRequest::Inspect { grant }) => {
                inactive
                    && matches!(self.entries.as_slice(),[e] if e.grant==*grant && e.entry_state.is_some())
            }
            (ControlStatus::Confirmed, ControlRequest::Revoke { .. }) => {
                self.entries.is_empty()
                    && self.attempted
                    && self.acknowledged
                    && self.selected_absent
            }
            (ControlStatus::Unconfirmed, ControlRequest::Revoke { .. }) => {
                self.entries.is_empty() && self.attempted && !self.selected_absent
            }
            (ControlStatus::Blocked | ControlStatus::Stale, _) => {
                self.entries.is_empty() && inactive
            }
            _ => false,
        };
        if okay {
            Ok(())
        } else {
            Err("inconsistent live review response".into())
        }
    }
}

/// Authenticated host reduction evidence, not proof of closing an already
/// open file description. An ambiguous call is never silently retried.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reduction {
    Confirmed,
    Blocked,
    Unconfirmed { acknowledged: bool },
}

const NEW: u8 = 0;
const ACTIVE: u8 = 1;
const CLOSED: u8 = 2;

#[derive(Clone)]
pub struct ControlEndpoint {
    state: Arc<AtomicU8>,
    tx: mpsc::SyncSender<Envelope>,
}

pub(crate) struct Envelope {
    pub(crate) request: ControlRequest,
    pub(crate) reply: mpsc::SyncSender<ControlReply>,
}
pub(crate) fn channel() -> (ControlEndpoint, mpsc::Receiver<Envelope>) {
    let (tx, rx) = mpsc::sync_channel(1);
    (
        ControlEndpoint {
            state: Arc::new(AtomicU8::new(NEW)),
            tx,
        },
        rx,
    )
}
impl ControlEndpoint {
    pub fn activate(&self) -> Result<()> {
        self.state
            .compare_exchange(NEW, ACTIVE, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| "live review endpoint already activated or withdrawn")?;
        Ok(())
    }
    pub fn deactivate(&self) {
        self.state.store(CLOSED, Ordering::Release);
    }
    pub fn active(&self) -> bool {
        self.state.load(Ordering::Acquire) == ACTIVE
    }
    pub(crate) fn closed(&self) -> bool {
        self.state.load(Ordering::Acquire) == CLOSED
    }
    pub fn exchange(&self, request: ControlRequest) -> Result<ControlReply> {
        request.validate()?;
        if !self.active() {
            return Err("live review endpoint inactive".into());
        }
        let (tx, rx) = mpsc::sync_channel(1);
        match self.tx.try_send(Envelope {
            request: request.clone(),
            reply: tx,
        }) {
            Ok(()) => (),
            Err(mpsc::TrySendError::Full(_)) => return Ok(ControlReply::blocked()),
            Err(mpsc::TrySendError::Disconnected(_)) => {
                return Err("live review broker disconnected".into());
            }
        }
        // The caller receives uncertainty if the service cannot return
        // authenticated confirmation. Never turn timeout into 'not sent'.
        let reply = rx
            .recv_timeout(EXCHANGE_TIMEOUT)
            .map_err(|_| "live review outcome not confirmed")?;
        reply.validate_for(&request)?;
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn token() -> String {
        "b".repeat(32)
    }
    #[test]
    fn live_control_strict_wire_and_reduction_evidence() {
        assert!(
            serde_json::from_str::<ControlRequest>(r#"{"operation":"inventory","path":"/tmp"}"#)
                .is_err()
        );
        assert!(
            ControlRequest::Inspect {
                grant: "../bad".into()
            }
            .validate()
            .is_err()
        );
        let req = ControlRequest::Revoke {
            grant: token(),
            if_entry_state: token(),
        };
        let reply = ControlReply::reduced(Reduction::Confirmed);
        reply.validate_for(&req).unwrap();
        assert!(reply.validate_for(&ControlRequest::Inventory {}).is_err());
        let uncertain = ControlReply::reduced(Reduction::Unconfirmed { acknowledged: true });
        assert!(!uncertain.selected_absent);
        uncertain.validate_for(&req).unwrap();
        let mut inconsistent = reply;
        inconsistent.selected_absent = false;
        assert!(inconsistent.validate_for(&req).is_err());
    }

    #[test]
    fn live_control_endpoint_activation_is_one_way() {
        let (endpoint, _rx) = channel();
        assert!(endpoint.exchange(ControlRequest::Inventory {}).is_err());
        endpoint.activate().unwrap();
        assert!(endpoint.active());
        assert!(endpoint.activate().is_err());
        endpoint.deactivate();
        assert!(endpoint.closed());
        assert!(endpoint.activate().is_err());
    }
    #[test]
    fn live_control_mailbox_one_request_and_checked_reply() {
        let (endpoint, receiver) = channel();
        endpoint.activate().unwrap();
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| endpoint.exchange(ControlRequest::Inventory {}).unwrap());
            let envelope = receiver.recv_timeout(Duration::from_secs(1)).unwrap();
            assert!(matches!(envelope.request, ControlRequest::Inventory {}));
            envelope
                .reply
                .send(ControlReply::entries(Vec::new()))
                .unwrap();
            assert_eq!(worker.join().unwrap().status, ControlStatus::Ok);
        });
        std::thread::scope(|scope| {
            // A malformed result cannot masquerade as checked review.
            let worker = scope.spawn(|| endpoint.exchange(ControlRequest::Inventory {}).is_err());
            let envelope = receiver.recv_timeout(Duration::from_secs(1)).unwrap();
            envelope
                .reply
                .send(ControlReply::reduced(Reduction::Confirmed))
                .unwrap();
            assert!(worker.join().unwrap());
        });
        endpoint.deactivate();
    }
}
