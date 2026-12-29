//! One local Documents Portal permission transaction. The remote service is
//! outside this authority: these witnesses concern only the exact profile's
//! saved markers and actual recipient locks, not a remote portal inventory.
use super::{
    Policy,
    launch_authority::{ChoicesGuard, Profile, check_selection_marker},
};
use crate::{DocumentScope, serial_state::launch_leaf::LaunchLeaf};
use bundle_core::{Manifest, Permission, Result};
use std::{fs::File, sync::Arc};

// Match withdraw::apply_portals. Always acquire all declared rows in this
// order, including disabled ones, with try-exclusive (never a wait).
const SCOPES: [Permission; 4] = [
    DocumentScope::Read.permission(),
    DocumentScope::Folder.permission(),
    DocumentScope::Write.permission(),
    DocumentScope::Workspace.permission(),
];
const CHANGED: &str = "local document permissions changed; reopen the application";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SelectionKind {
    None,
    ReadBatch,
    ChosenRead,
    ExistingRead,
    Folder,
    Workspace,
    Edit,
    Copy,
    Copies,
}

impl SelectionKind {
    pub(super) fn scope(self) -> Option<Permission> {
        match self {
            Self::None => None,
            Self::ReadBatch | Self::ChosenRead | Self::ExistingRead | Self::Copy | Self::Copies => {
                Some(Permission::Documents)
            }
            Self::Folder => Some(Permission::DocumentFolders),
            Self::Workspace => Some(Permission::DocumentFoldersWrite),
            Self::Edit => Some(Permission::DocumentsWrite),
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Mode {
    Disabled,
    Aggregate,
    SelectedLive,
    SuppressedCopy,
}

struct Row {
    scope: Permission,
    guard: ChoicesGuard,
    marker: LaunchLeaf,
    recipient_id: String,
    // A saved choice and its launch effect are not interchangeable. A copy
    // deliberately has no live h-recipient even when saved is true; edit
    // deliberately substitutes only the selected writable ID directory.
    saved: bool,
    mode: Mode,
}

fn profile(policy: &Policy) -> Result<&File> {
    policy
        .profile
        .as_deref()
        .ok_or_else(|| "missing held launch profile".into())
}

fn local_saved(policy: &Policy, scope: Permission, marker: &LaunchLeaf) -> Result<bool> {
    let saved = if policy.document_binding.is_profile_v2() {
        if marker.exists() && !marker.strict_regular() {
            return Err("invalid profile-v2 document marker".into());
        }
        marker.strict_regular()
    } else {
        marker.empty_regular()
    };
    // Preserve canonical mode's stricter local record contract. Ordinary
    // legacy markers still have the historical plain regular/zero semantics,
    // but nested mounts, malformed nonempty or nonregular leaves never grant.
    if let Some(system) = &policy.system
        && system.marker(policy.document_binding.for_permission(scope)?.marker())? != saved
    {
        return Err(CHANGED.into());
    }
    Ok(saved)
}

// A workspace marker is for review/revocation, not permission to mount
// a previously selected project on ordinary launches or other actions.
fn unselected_mode(scope: Permission, saved: bool) -> Mode {
    if saved && scope != Permission::DocumentFoldersWrite {
        Mode::Aggregate
    } else {
        Mode::Disabled
    }
}

fn local_mode(
    policy: &Policy,
    selection: SelectionKind,
    scope: Permission,
    marker: &LaunchLeaf,
    saved: bool,
) -> Result<Mode> {
    if selection.scope() != Some(scope) {
        return Ok(unselected_mode(scope, saved));
    }
    match selection {
        SelectionKind::Copy | SelectionKind::Copies => {
            // Preserve the original receipt's strict marker-or-absence
            // contract. An invalid marker is not absence or a copy grant.
            if marker.exists() && !marker.strict_regular() {
                return Err("invalid selected copy permission marker".into());
            }
            Ok(Mode::SuppressedCopy)
        }
        SelectionKind::ReadBatch
        | SelectionKind::ChosenRead
        | SelectionKind::ExistingRead
        | SelectionKind::Folder
        | SelectionKind::Workspace
        | SelectionKind::Edit => {
            if !saved {
                return Err("selected document access is disabled; reopen the package".into());
            }
            // ExistingRead and Edit use the old strict 0600 contract.
            // Plain selected read/folder retain their existing marker check.
            let strict = matches!(selection, SelectionKind::ExistingRead | SelectionKind::Edit);
            check_selection_marker(policy, scope, strict)?;
            Ok(Mode::SelectedLive)
        }
        SelectionKind::None => Err(CHANGED.into()),
    }
}

pub(super) struct PortalDecisions {
    selection: SelectionKind,
    live_files: bool,
    rows: Vec<Row>,
}

impl PortalDecisions {
    pub(super) fn capture(
        policy: &Policy,
        manifest: &Manifest,
        profile_authority: Arc<Profile>,
        choices: Option<&ChoicesGuard>,
        selection: SelectionKind,
    ) -> Result<Self> {
        if !manifest.builtins().eq(policy.requested.iter().copied()) {
            return Err("portal declarations do not match verified launch".into());
        }
        if let Some(scope) = selection.scope()
            && !policy.requested.contains(&scope)
        {
            return Err("selected portal scope is not declared by the verified package".into());
        }
        if policy.document_binding.is_no_documents()
            && (selection.scope().is_some()
                || SCOPES
                    .into_iter()
                    .any(|scope| policy.requested.contains(&scope)))
        {
            return Err("document recipient unavailable".into());
        }
        policy.validate_document_root()?;
        let dir = profile(policy)?;
        let mut guards = Vec::new();
        for scope in SCOPES {
            if !policy.requested.contains(&scope) {
                continue;
            }
            if manifest.required(scope) {
                return Err("portal permissions cannot be required".into());
            }
            let choices = choices.ok_or("missing portal choices guard")?;
            choices.validate(policy)?;
            let guard =
                ChoicesGuard::acquire_recipient(policy, Arc::clone(&profile_authority), scope)
                    .map_err(|e| format!("cannot lock {} for launch: {e}", scope.name()))?;
            guards.push((scope, guard));
        }
        // Only inspect the marker vector after all declared recipient locks
        // are owned. No D-Bus calls or portal/FUSE views in this transaction.
        let live_files = manifest.live_file_chooser_files_v1();
        if live_files && selection != SelectionKind::None {
            return Err("live file mode cannot use a saved selection".into());
        }
        let mut rows = Vec::new();
        for (scope, guard) in guards {
            let recipient = policy.document_binding.for_permission(scope)?;
            let marker = LaunchLeaf::capture(dir, recipient.marker(), 0)?;
            let saved = local_saved(policy, scope, &marker)?;
            let mode = if live_files {
                Mode::Disabled
            } else {
                local_mode(policy, selection, scope, &marker, saved)?
            };
            rows.push(Row {
                scope,
                guard,
                marker,
                recipient_id: recipient.id().to_owned(),
                saved,
                mode,
            });
        }
        let access = Self {
            selection,
            live_files,
            rows,
        };
        access.validate(policy)?;
        Ok(access)
    }

    // Internal pre-receipt proof only: a SelectedLive mode here is an intent,
    // not authorization to expose a missing staged view. The actual receipt
    // must additionally match at every public constructor return/pre-stage
    // and final spawn checkpoint.
    pub(super) fn validate(&self, policy: &Policy) -> Result<()> {
        policy.validate_document_root()?;
        let dir = profile(policy)?;
        if !SCOPES
            .into_iter()
            .filter(|p| policy.requested.contains(p))
            .eq(self.rows.iter().map(|row| row.scope))
        {
            return Err(CHANGED.into());
        }
        for row in &self.rows {
            row.guard.validate(policy)?;
            if policy.document_binding.for_permission(row.scope)?.id() != row.recipient_id {
                return Err(CHANGED.into());
            }
            row.marker.validate(dir)?;
            let saved = local_saved(policy, row.scope, &row.marker)?;
            if saved != row.saved
                || (if self.live_files {
                    Mode::Disabled
                } else {
                    local_mode(policy, self.selection, row.scope, &row.marker, saved)?
                }) != row.mode
            {
                return Err(CHANGED.into());
            }
            row.marker.validate(dir)?;
        }
        policy.validate_document_root()
    }

    // A missing/mismatched receipt cannot become a best-effort aggregate
    // launch. Compare both the exact variant and the actual recipient scope.
    pub(super) fn check_selection(
        &self,
        actual: Option<(SelectionKind, Permission)>,
    ) -> Result<()> {
        let expected = self.selection.scope().map(|scope| (self.selection, scope));
        if actual != expected {
            return Err("explicit portal selection missing or changed".into());
        }
        Ok(())
    }

    pub(super) fn requires_choices(&self) -> bool {
        !self.rows.is_empty()
    }

    pub(super) fn recipient(&self, scope: Permission) -> Result<&ChoicesGuard> {
        self.rows
            .iter()
            .find(|row| row.scope == scope)
            .map(|row| &row.guard)
            .ok_or_else(|| "missing declared portal recipient lock".into())
    }

    fn mode(&self, scope: Permission) -> Mode {
        self.rows
            .iter()
            .find(|row| row.scope == scope)
            .map_or(Mode::Disabled, |row| row.mode)
    }
    pub(super) fn allows(&self, scope: Permission) -> bool {
        matches!(self.mode(scope), Mode::Aggregate | Mode::SelectedLive)
    }
    pub(super) fn aggregate(&self, scope: Permission) -> bool {
        self.mode(scope) == Mode::Aggregate
    }
}

#[cfg(test)]
mod workspace_tests {
    use super::*;
    #[test]
    fn saved_workspace_never_implies_an_aggregate_mount() {
        assert!(unselected_mode(Permission::DocumentFoldersWrite, true) == Mode::Disabled);
        assert!(unselected_mode(Permission::DocumentFoldersWrite, false) == Mode::Disabled);
        assert!(unselected_mode(Permission::DocumentFolders, true) == Mode::Aggregate);
        assert_eq!(
            SelectionKind::Workspace.scope(),
            Some(Permission::DocumentFoldersWrite)
        );
        assert_eq!(
            SelectionKind::Folder.scope(),
            Some(Permission::DocumentFolders)
        );
    }
}
