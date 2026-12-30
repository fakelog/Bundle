//! One internal binding for a verified build's Documents Portal recipients.
//! Version 1 is deliberately unchanged: identity is global to the UID and
//! build digest, not the configured profile root. Neither the IDs nor the
//! marker names are grants or evidence of user consent.
use crate::{digest_key, document_root::DocumentRootProof, documents::Selection};
use bundle_core::{Permission, ProfileContract, Result};
use sha2::{Digest, Sha256};
use std::ffi::{CStr, CString};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum DocumentScope {
    Read,
    Folder,
    Write,
    Workspace,
}

impl DocumentScope {
    /// Lock acquisition order: read, folder, write, workspace (including disabled).
    pub(super) const ALL: [Self; 4] = [Self::Read, Self::Folder, Self::Write, Self::Workspace];

    pub(super) fn from_permission(p: Permission) -> Result<Self> {
        match p {
            Permission::Documents => Ok(Self::Read),
            Permission::DocumentFolders => Ok(Self::Folder),
            Permission::DocumentsWrite => Ok(Self::Write),
            Permission::DocumentFoldersWrite => Ok(Self::Workspace),
            _ => Err("expected file or folder permission".into()),
        }
    }

    pub(super) const fn permission(self) -> Permission {
        match self {
            Self::Read => Permission::Documents,
            Self::Folder => Permission::DocumentFolders,
            Self::Write => Permission::DocumentsWrite,
            Self::Workspace => Permission::DocumentFoldersWrite,
        }
    }

    pub(super) const fn lock(self) -> &'static str {
        match self {
            Self::Read => "documents.lock",
            Self::Folder => "document-folders.lock",
            Self::Write => "documents-write.lock",
            Self::Workspace => "document-folders-write.lock",
        }
    }

    pub(super) const fn lock_leaf(self) -> &'static CStr {
        match self {
            Self::Read => c"documents.lock",
            Self::Folder => c"document-folders.lock",
            Self::Write => c"documents-write.lock",
            Self::Workspace => c"document-folders-write.lock",
        }
    }

    const fn marker(self) -> &'static str {
        match self {
            Self::Read => "documents",
            Self::Folder => "document-folders",
            Self::Write => "documents-write",
            Self::Workspace => "document-folders-write",
        }
    }

    const fn marker_leaf(self) -> &'static CStr {
        match self {
            Self::Read => c"documents",
            Self::Folder => c"document-folders",
            Self::Write => c"documents-write",
            Self::Workspace => c"document-folders-write",
        }
    }

    const fn legacy_prefix(self) -> Option<&'static str> {
        match self {
            Self::Read => Some("os.medusa.Bundle.h"),
            Self::Folder => Some("os.medusa.Bundle.f"),
            Self::Write => Some("os.medusa.Bundle.w"),
            Self::Workspace => None,
        }
    }

    fn legacy_recipient(self, digest: &[u8; 32]) -> DocumentRecipient {
        DocumentRecipient {
            scope: self,
            profile_v2: false,
            digest: *digest,
            id: format!(
                "{}{}",
                self.legacy_prefix().expect("legacy document scope"),
                digest_key(digest)
            ),
            marker: MarkerName {
                text: self.marker().to_owned(),
                leaf: self.marker_leaf().to_owned(),
            },
        }
    }

    const fn profile_v2_prefix(self) -> &'static str {
        match self {
            Self::Read => "io.github.fakelog.Bundle.h2",
            Self::Folder => "io.github.fakelog.Bundle.f2",
            Self::Write => "io.github.fakelog.Bundle.w2",
            Self::Workspace => "io.github.fakelog.Bundle.p2",
        }
    }

    fn profile_v2_recipient(self, digest: &[u8; 32], hash: &str) -> Result<DocumentRecipient> {
        let text = format!("{}-v2-{hash}", self.marker());
        let leaf = CString::new(text.as_bytes())?;
        Ok(DocumentRecipient {
            scope: self,
            profile_v2: true,
            digest: *digest,
            id: format!("{}{hash}", self.profile_v2_prefix()),
            marker: MarkerName { text, leaf },
        })
    }

    // Only two exact scope-specific grammars, never inference or fallback
    // from a caller string to another recipient. All producers still start
    // with the verified package's immutable typed binding.
    pub(super) fn has_recipient_prefix(self, app: &str) -> bool {
        self.legacy_prefix()
            .is_some_and(|prefix| app.starts_with(prefix))
            || app.starts_with(self.profile_v2_prefix())
    }

    fn valid_suffix(prefix: &str, app: &str) -> bool {
        app.strip_prefix(prefix).is_some_and(|digest| {
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    }

    pub(super) fn valid_legacy_recipient(self, app: &str) -> bool {
        self.legacy_prefix()
            .is_some_and(|prefix| Self::valid_suffix(prefix, app))
    }

    pub(super) fn valid_profile_v2_recipient(self, app: &str) -> bool {
        Self::valid_suffix(self.profile_v2_prefix(), app)
    }

    pub(super) fn matches_mode(self, app: &str, profile_v2: bool) -> bool {
        if profile_v2 {
            self.valid_profile_v2_recipient(app)
        } else {
            self.valid_legacy_recipient(app)
        }
    }
}

struct MarkerName {
    text: String,
    leaf: CString,
}

/// Constructible only from the internal binding, not CLI input or a receipt.
pub(super) struct DocumentRecipient {
    scope: DocumentScope,
    profile_v2: bool,
    digest: [u8; 32],
    id: String,
    marker: MarkerName,
}

impl DocumentRecipient {
    pub(super) const fn is_profile_v2(&self) -> bool {
        self.profile_v2
    }

    pub(super) fn id(&self) -> &str {
        &self.id
    }

    pub(super) const fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    pub(super) const fn permission(&self) -> Permission {
        self.scope.permission()
    }

    pub(super) const fn selection(&self) -> Selection {
        match self.scope {
            DocumentScope::Read => Selection::File,
            DocumentScope::Folder => Selection::Folder,
            DocumentScope::Write => Selection::WritableFile,
            DocumentScope::Workspace => Selection::WritableFolderExplicit,
        }
    }

    pub(super) fn marker(&self) -> &str {
        &self.marker.text
    }

    pub(super) fn marker_leaf(&self) -> &CStr {
        &self.marker.leaf
    }

    pub(super) const fn lock(&self) -> &'static str {
        self.scope.lock()
    }
}

pub(super) const CHOOSING: &str = "documents-write-choosing";

/// Held by both managing policies and passive views. Each recipient
/// scheme selects *all* scoped IDs and marker names together.
pub(super) struct DocumentBinding {
    state: BindingState,
}

enum BindingState {
    Legacy(Recipients),
    Scoped(Recipients),
    NoDocuments,
}

struct Recipients {
    read: DocumentRecipient,
    folder: DocumentRecipient,
    write: DocumentRecipient,
    workspace: Option<DocumentRecipient>,
    choosing: String,
}

impl DocumentBinding {
    pub(super) fn legacy(digest: &[u8; 32]) -> Self {
        Self {
            state: BindingState::Legacy(Recipients {
                read: DocumentScope::Read.legacy_recipient(digest),
                folder: DocumentScope::Folder.legacy_recipient(digest),
                write: DocumentScope::Write.legacy_recipient(digest),
                workspace: None,
                choosing: CHOOSING.to_owned(),
            }),
        }
    }

    /// Selected only by an exact verified opt-in manifest.
    /// No raw configured name, guessed directory, mount ID or secret enters
    /// the hash. The proof is from the actual held native logical root.
    pub(super) fn profile_v2(proof: &DocumentRootProof, digest: &[u8; 32]) -> Result<Self> {
        let (uid, path) = proof.identity(digest)?;
        let mut hash = Sha256::new();
        hash.update(b"fakelog.Bundle.DocumentsRecipient.profile-v2\0");
        hash.update(uid.to_le_bytes());
        hash.update(digest);
        hash.update(u32::try_from(path.len())?.to_le_bytes());
        hash.update(path);
        let hash = digest_key(&hash.finalize().into());
        Ok(Self {
            state: BindingState::Scoped(Recipients {
                read: DocumentScope::Read.profile_v2_recipient(digest, &hash)?,
                folder: DocumentScope::Folder.profile_v2_recipient(digest, &hash)?,
                write: DocumentScope::Write.profile_v2_recipient(digest, &hash)?,
                workspace: Some(DocumentScope::Workspace.profile_v2_recipient(digest, &hash)?),
                choosing: format!("{CHOOSING}-v2-{hash}"),
            }),
        })
    }

    pub(super) fn no_documents() -> Self {
        Self {
            state: BindingState::NoDocuments,
        }
    }

    /// Interpret only the declared internal pair. An actual native proof
    /// supplies identity for the native lanes, never the choice of scheme.
    pub(super) fn for_contract(
        contract: ProfileContract,
        proof: Option<&DocumentRootProof>,
        digest: &[u8; 32],
    ) -> Result<Self> {
        match (
            contract.requires_native_local(),
            contract.uses_scoped_documents(),
            contract.documents_disabled(),
            proof,
        ) {
            (false, false, false, None) => Ok(Self::legacy(digest)),
            (true, true, false, Some(proof)) => Self::profile_v2(proof, digest),
            (true, false, true, Some(proof)) => {
                proof.identity(digest)?;
                Ok(Self::no_documents())
            }
            (true, true, false, None) | (true, false, true, None) => {
                Err("native document profile unavailable".into())
            }
            _ => Err("unexpected document profile proof".into()),
        }
    }

    pub(super) fn is_profile_v2(&self) -> bool {
        matches!(&self.state, BindingState::Scoped(_))
    }

    pub(super) fn is_no_documents(&self) -> bool {
        matches!(&self.state, BindingState::NoDocuments)
    }

    fn recipients(&self) -> Result<&Recipients> {
        match &self.state {
            BindingState::Legacy(recipients) | BindingState::Scoped(recipients) => Ok(recipients),
            BindingState::NoDocuments => Err("document recipient unavailable".into()),
        }
    }

    pub(super) fn for_permission(&self, p: Permission) -> Result<&DocumentRecipient> {
        self.for_scope(DocumentScope::from_permission(p)?)
    }

    pub(super) fn for_scope(&self, scope: DocumentScope) -> Result<&DocumentRecipient> {
        let recipients = self.recipients()?;
        Ok(match scope {
            DocumentScope::Read => &recipients.read,
            DocumentScope::Folder => &recipients.folder,
            DocumentScope::Write => &recipients.write,
            DocumentScope::Workspace => recipients
                .workspace
                .as_ref()
                .ok_or("workspace requires profile-v2")?,
        })
    }

    pub(super) fn marker_name<'a>(&'a self, key: &'a str) -> Result<&'a str> {
        // Without recipients, neither a legacy marker nor any spelling in
        // its reserved scoped family may fall through to local choices.
        if self.is_no_documents() {
            let reserved = std::iter::once(CHOOSING)
                .chain(DocumentScope::ALL.into_iter().map(DocumentScope::marker))
                .any(|base| {
                    key == base
                        || key
                            .strip_prefix(base)
                            .is_some_and(|tail| tail.starts_with("-v2-"))
                });
            return if reserved {
                Err("document recipient unavailable".into())
            } else {
                Ok(key)
            };
        }
        if let Some(scope) = DocumentScope::ALL
            .into_iter()
            .find(|scope| scope.permission().name() == key)
        {
            Ok(self.for_scope(scope)?.marker())
        } else {
            Ok(key)
        }
    }

    pub(super) fn choosing_marker(&self) -> Result<&str> {
        Ok(&self.recipients()?.choosing)
    }

    pub(super) fn contains_marker(&self, name: &str) -> bool {
        if self.is_no_documents() {
            return false;
        }
        self.choosing_marker().is_ok_and(|marker| name == marker)
            || DocumentScope::ALL
                .into_iter()
                .any(|scope| self.for_scope(scope).is_ok_and(|r| r.marker() == name))
    }
}

pub(super) fn valid_marker(name: &str) -> bool {
    name == CHOOSING
        || DocumentScope::ALL
            .into_iter()
            .any(|scope| name == scope.marker())
}
