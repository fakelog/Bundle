//! Explicit local PC/SC v1. Only the fixed native root-owned pathname
//! socket is exposed. No daemon/card connection, NSS or credential access.
use super::cups::{NativeSocketError, NativeSocketProof};
use std::{fmt, fs::File};

pub(super) const SOCKET_PATH: &str = "/run/pcscd/pcscd.comm";
type Result<T> = std::result::Result<T, PcscError>;

#[derive(Clone, Copy, Debug)]
pub(super) enum PcscError {
    Identity,
    Socket,
    Changed,
}

impl From<NativeSocketError> for PcscError {
    fn from(error: NativeSocketError) -> Self {
        match error {
            NativeSocketError::Identity => Self::Identity,
            NativeSocketError::Socket => Self::Socket,
            NativeSocketError::Changed => Self::Changed,
        }
    }
}

impl PcscError {
    pub(super) fn diagnostic(self) -> (&'static str, &'static str) {
        match self {
            Self::Identity => (
                "pcsc_identity_unverified",
                "Cannot authenticate the current non-root smart-card service client identity.",
            ),
            Self::Socket => (
                "pcsc_socket_unavailable",
                "The fixed local PC/SC socket is absent or unsafe.",
            ),
            Self::Changed => (
                "pcsc_resource_changed",
                "The checked PC/SC socket or client identity changed before launch.",
            ),
        }
    }
}

impl fmt::Display for PcscError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.diagnostic().1)
    }
}
impl std::error::Error for PcscError {}

pub(super) struct Snapshot {
    proof: NativeSocketProof,
}

impl Snapshot {
    pub(super) fn prepare(uid: u32, gid: u32) -> Result<Self> {
        let proof = NativeSocketProof::open(uid, gid, b"pcscd", b"pcscd.comm", SOCKET_PATH)?;
        Ok(Self { proof })
    }

    pub(super) fn socket(&self) -> &File {
        self.proof.socket()
    }

    pub(super) fn recheck(&self) -> Result<()> {
        Ok(self.proof.recheck()?)
    }

    pub(super) fn recheck_metadata(&self) -> Result<()> {
        Ok(self.proof.recheck_metadata()?)
    }
}

/// Metadata only, even when the actual daemon may not be running or may
/// refuse this client. No socket connect, reader/card enumeration or IO.
pub(super) fn observe() -> Result<()> {
    // SAFETY: effective credential queries require no arguments.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    Snapshot::prepare(uid, gid).map(|_| ())
}
