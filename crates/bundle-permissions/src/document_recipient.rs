//! One internal binding for a verified build's Documents Portal recipients.
//! Version 1 is deliberately unchanged: identity is global to the UID and
//! build digest, not the configured profile root. Neither the IDs nor the
//! marker names are grants or evidence of user consent.
use crate::{digest_key, documents::Selection};
use bundle_core::{Permission, Result};
use std::ffi::CStr;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum DocumentScope {
    Read,
    Folder,
    Write,
}

impl DocumentScope {
    /// Lock acquisition order: read, folder, write (including disabled).
    pub(super) const ALL: [Self; 3] = [Self::Read, Self::Folder, Self::Write];

    pub(super) fn from_permission(p: Permission) -> Result<Self> {
        match p {
            Permission::Documents => Ok(Self::Read),
            Permission::DocumentFolders => Ok(Self::Folder),
            Permission::DocumentsWrite => Ok(Self::Write),
            _ => Err("expected file or folder permission".into()),
        }
    }

    pub(super) const fn permission(self) -> Permission {
        match self {
            Self::Read => Permission::Documents,
            Self::Folder => Permission::DocumentFolders,
            Self::Write => Permission::DocumentsWrite,
        }
    }

    pub(super) const fn lock(self) -> &'static str {
        match self {
            Self::Read => "documents.lock",
            Self::Folder => "document-folders.lock",
            Self::Write => "documents-write.lock",
        }
    }

    pub(super) const fn lock_leaf(self) -> &'static CStr {
        match self {
            Self::Read => c"documents.lock",
            Self::Folder => c"document-folders.lock",
            Self::Write => c"documents-write.lock",
        }
    }

    const fn marker(self) -> &'static str {
        match self {
            Self::Read => "documents",
            Self::Folder => "document-folders",
            Self::Write => "documents-write",
        }
    }

    const fn marker_leaf(self) -> &'static CStr {
        match self {
            Self::Read => c"documents",
            Self::Folder => c"document-folders",
            Self::Write => c"documents-write",
        }
    }

    pub(super) const fn prefix(self) -> &'static str {
        match self {
            Self::Read => "os.medusa.Bundle.h",
            Self::Folder => "os.medusa.Bundle.f",
            Self::Write => "os.medusa.Bundle.w",
        }
    }

    fn legacy_recipient(self, digest: &[u8; 32]) -> DocumentRecipient {
        DocumentRecipient {
            scope: self,
            digest: *digest,
            id: format!("{}{}", self.prefix(), digest_key(digest)),
        }
    }

    // Remote boundary checks accept only the historical exact grammar.
    pub(super) fn valid_recipient(self, app: &str) -> bool {
        app.strip_prefix(self.prefix()).is_some_and(|digest| {
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    }

    pub(super) fn valid_any_recipient(app: &str) -> bool {
        Self::ALL
            .into_iter()
            .any(|scope| scope.valid_recipient(app))
    }
}

/// Constructible only from the internal binding, not CLI input or a receipt.
pub(super) struct DocumentRecipient {
    scope: DocumentScope,
    digest: [u8; 32],
    id: String,
}

impl DocumentRecipient {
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
        }
    }

    pub(super) const fn marker(&self) -> &'static str {
        self.scope.marker()
    }

    pub(super) const fn marker_leaf(&self) -> &'static CStr {
        self.scope.marker_leaf()
    }

    pub(super) const fn lock(&self) -> &'static str {
        self.scope.lock()
    }
}

pub(super) const CHOOSING: &str = "documents-write-choosing";

/// Held by both managing policies and passive views. A future recipient
/// scheme must select *all* scoped IDs and marker names together.
pub(super) struct DocumentBinding {
    read: DocumentRecipient,
    folder: DocumentRecipient,
    write: DocumentRecipient,
}

impl DocumentBinding {
    pub(super) fn legacy(digest: &[u8; 32]) -> Self {
        Self {
            read: DocumentScope::Read.legacy_recipient(digest),
            folder: DocumentScope::Folder.legacy_recipient(digest),
            write: DocumentScope::Write.legacy_recipient(digest),
        }
    }

    pub(super) fn for_permission(&self, p: Permission) -> Result<&DocumentRecipient> {
        Ok(self.for_scope(DocumentScope::from_permission(p)?))
    }

    pub(super) fn for_scope(&self, scope: DocumentScope) -> &DocumentRecipient {
        match scope {
            DocumentScope::Read => &self.read,
            DocumentScope::Folder => &self.folder,
            DocumentScope::Write => &self.write,
        }
    }

    pub(super) fn marker_name<'a>(&'a self, key: &'a str) -> &'a str {
        DocumentScope::ALL
            .into_iter()
            .find(|scope| scope.permission().name() == key)
            .map_or(key, |scope| self.for_scope(scope).marker())
    }

    pub(super) fn choosing_marker(&self) -> &'static str {
        CHOOSING
    }
}

pub(super) fn valid_marker(name: &str) -> bool {
    name == CHOOSING
        || DocumentScope::ALL
            .into_iter()
            .any(|scope| name == scope.marker())
}
