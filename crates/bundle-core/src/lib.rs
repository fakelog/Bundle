mod devices;
pub use devices::{Device, Requests, serial_node};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Desktop {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

/// Opt-in private application home layout. Manifest metadata is covered by
/// the artifact signature when signed, not a permission or host home alias.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HomeLayout {
    #[serde(rename = "xdg-v1")]
    XdgV1,
}

// An absent field preserves the legacy layout. An explicitly supplied value
// must be the literal string, not null or an externally tagged enum object.
fn deserialize_home_layout<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<HomeLayout>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    match value.as_str() {
        "xdg-v1" => Ok(Some(HomeLayout::XdgV1)),
        _ => Err(serde::de::Error::unknown_variant(&value, &["xdg-v1"])),
    }
}

/// Require an authenticated local profile without Documents Portal recipients.
/// This declaration does not grant access.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LocalProfile {
    #[serde(rename = "native-v1")]
    NativeV1,
}

// Absence retains the pre-existing contract. Explicit input must be the
// literal string, not null, another type or an externally tagged object.
fn deserialize_local_profile<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<LocalProfile>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    match value.as_str() {
        "native-v1" => Ok(Some(LocalProfile::NativeV1)),
        _ => Err(serde::de::Error::unknown_variant(&value, &["native-v1"])),
    }
}

/// Opt-in Documents Portal recipient identity. This is a scheme for
/// already declared optional rights, never a permission or trust grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DocumentRecipientMode {
    #[serde(rename = "profile-v2")]
    ProfileV2,
}

// Internal interpretation, not a serializable part of a bundle. Only
// Manifest can derive the pair, from the supported declarations.
#[derive(Clone, Copy, Eq, PartialEq)]
enum LocalProfileMode {
    LegacyLocal,
    NativeLocalRequired,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum DocumentScheme {
    LegacyDigest,
    ScopedRootV2,
    NoDocuments,
}

#[doc(hidden)]
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ProfileContract {
    local: LocalProfileMode,
    documents: DocumentScheme,
}

impl ProfileContract {
    pub const fn requires_native_local(self) -> bool {
        matches!(self.local, LocalProfileMode::NativeLocalRequired)
    }

    pub const fn uses_scoped_documents(self) -> bool {
        matches!(self.documents, DocumentScheme::ScopedRootV2)
    }

    #[doc(hidden)]
    pub const fn documents_disabled(self) -> bool {
        matches!(self.documents, DocumentScheme::NoDocuments)
    }
}

fn deserialize_document_recipient<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<DocumentRecipientMode>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    // Explicit null or an externally tagged object is not absence.
    let value = String::deserialize(deserializer)?;
    match value.as_str() {
        "profile-v2" => Ok(Some(DocumentRecipientMode::ProfileV2)),
        _ => Err(serde::de::Error::unknown_variant(&value, &["profile-v2"])),
    }
}

/// Opt-in reserved argument namespace for an installed application's own
/// trusted managed executable. It does not declare or grant a permission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ManagedLaunchActions {
    #[serde(rename = "permission-v1")]
    PermissionV1,
    #[serde(rename = "permission-documents-v1")]
    PermissionDocumentsV1,
    #[serde(rename = "permission-documents-folders-v1")]
    PermissionDocumentsFoldersV1,
    #[serde(rename = "permission-documents-folders-write-v1")]
    PermissionDocumentsFoldersWriteV1,
    #[serde(rename = "permission-documents-folders-write-copy-v1")]
    PermissionDocumentsFoldersWriteCopyV1,
    #[serde(rename = "permission-workspace-v1")]
    PermissionWorkspaceV1,
}

fn deserialize_managed_launch_actions<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<ManagedLaunchActions>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    // Only absence retains the legacy opaque managed argv contract.
    let value = String::deserialize(deserializer)?;
    match value.as_str() {
        "permission-v1" => Ok(Some(ManagedLaunchActions::PermissionV1)),
        "permission-documents-v1" => Ok(Some(ManagedLaunchActions::PermissionDocumentsV1)),
        "permission-documents-folders-v1" => {
            Ok(Some(ManagedLaunchActions::PermissionDocumentsFoldersV1))
        }
        "permission-documents-folders-write-v1" => Ok(Some(
            ManagedLaunchActions::PermissionDocumentsFoldersWriteV1,
        )),
        "permission-documents-folders-write-copy-v1" => Ok(Some(
            ManagedLaunchActions::PermissionDocumentsFoldersWriteCopyV1,
        )),
        "permission-workspace-v1" => Ok(Some(ManagedLaunchActions::PermissionWorkspaceV1)),
        _ => Err(serde::de::Error::unknown_variant(
            &value,
            &[
                "permission-v1",
                "permission-documents-v1",
                "permission-documents-folders-v1",
                "permission-documents-folders-write-v1",
                "permission-documents-folders-write-copy-v1",
                "permission-workspace-v1",
            ],
        )),
    }
}

/// Opt-in to the narrowly scoped, per-launch FileChooser broker. This is
/// not permission to a project, not an instruction to interpret the
/// application's argv, and not access to the host session bus.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LiveFileChooser {
    #[serde(rename = "directory-write-v1")]
    DirectoryWriteV1,
    /// Same per-instance directory picker with explicitly shared host network.
    #[serde(rename = "directory-write-shared-network-v1")]
    DirectoryWriteSharedNetworkV1,
    #[serde(rename = "files-v1")]
    FilesV1,
}

fn deserialize_live_file_chooser<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<LiveFileChooser>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    // Only absence retains the old launcher and session-bus contract.
    let value = String::deserialize(deserializer)?;
    match value.as_str() {
        "directory-write-v1" => Ok(Some(LiveFileChooser::DirectoryWriteV1)),
        "directory-write-shared-network-v1" => {
            Ok(Some(LiveFileChooser::DirectoryWriteSharedNetworkV1))
        }
        "files-v1" => Ok(Some(LiveFileChooser::FilesV1)),
        _ => Err(serde::de::Error::unknown_variant(
            &value,
            &[
                "directory-write-v1",
                "directory-write-shared-network-v1",
                "files-v1",
            ],
        )),
    }
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub version: u32,
    pub id: String,
    pub entrypoint: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub argv: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub environment: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desktop: Option<Desktop>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<Permission>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission: Option<Requests>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_home_layout"
    )]
    pub home_layout: Option<HomeLayout>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_local_profile"
    )]
    pub local_profile: Option<LocalProfile>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_document_recipient"
    )]
    pub document_recipient: Option<DocumentRecipientMode>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_managed_launch_actions"
    )]
    pub managed_launch_actions: Option<ManagedLaunchActions>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_live_file_chooser"
    )]
    pub live_file_chooser: Option<LiveFileChooser>,
}

pub fn validate_id(id: &str) -> Result<()> {
    if id.len() > 255
        || id
            .split('.')
            .any(|s| s.is_empty() || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
    {
        return Err("invalid app id".into());
    }
    Ok(())
}

impl Manifest {
    pub fn new(id: String, entrypoint: String, permissions: Vec<Permission>) -> Self {
        Self {
            version: 1,
            id,
            entrypoint,
            permissions,
            permission: None,
            argv: Vec::new(),
            environment: BTreeMap::new(),
            desktop: None,
            home_layout: None,
            local_profile: None,
            document_recipient: None,
            managed_launch_actions: None,
            live_file_chooser: None,
        }
    }

    /// Requirements for acquiring a local profile and naming its Documents
    /// Portal recipients. Neither the declaration nor this value grants access.
    #[doc(hidden)]
    pub const fn profile_contract(&self) -> ProfileContract {
        if matches!(self.local_profile, Some(LocalProfile::NativeV1)) {
            return ProfileContract {
                local: LocalProfileMode::NativeLocalRequired,
                documents: DocumentScheme::NoDocuments,
            };
        }
        match self.document_recipient {
            None => ProfileContract {
                local: LocalProfileMode::LegacyLocal,
                documents: DocumentScheme::LegacyDigest,
            },
            Some(DocumentRecipientMode::ProfileV2) => ProfileContract {
                local: LocalProfileMode::NativeLocalRequired,
                documents: DocumentScheme::ScopedRootV2,
            },
        }
    }

    /// Whether the declared contract uses profile-scoped document recipients.
    #[doc(hidden)]
    pub const fn document_recipient_profile_v2(&self) -> bool {
        self.profile_contract().uses_scoped_documents()
    }

    /// Absent mode never interprets any managed user arguments.
    #[doc(hidden)]
    pub const fn managed_permission_v1(&self) -> bool {
        matches!(
            self.managed_launch_actions,
            Some(ManagedLaunchActions::PermissionV1)
        )
    }

    /// Explicit managed options and native profile-v2 selected read files.
    #[doc(hidden)]
    pub const fn managed_permission_documents_v1(&self) -> bool {
        matches!(
            self.managed_launch_actions,
            Some(ManagedLaunchActions::PermissionDocumentsV1)
        )
    }

    /// Separately opted-in native read-only folder selection. Earlier
    /// managed actions remain limited to their own exact modes.
    #[doc(hidden)]
    pub const fn managed_permission_documents_folders_v1(&self) -> bool {
        matches!(
            self.managed_launch_actions,
            Some(ManagedLaunchActions::PermissionDocumentsFoldersV1)
        )
    }

    /// Separately opted-in native edit-existing selection. It does not grant
    /// documents-write, folder-write, or an export for an arbitrary name.
    #[doc(hidden)]
    pub const fn managed_permission_documents_folders_write_v1(&self) -> bool {
        matches!(
            self.managed_launch_actions,
            Some(ManagedLaunchActions::PermissionDocumentsFoldersWriteV1)
        )
    }

    /// Separately opted-in native one-launch sealed copy selection. A read
    /// declaration is required, but no saved Documents grant is implied.
    #[doc(hidden)]
    pub const fn managed_permission_documents_folders_write_copy_v1(&self) -> bool {
        matches!(
            self.managed_launch_actions,
            Some(ManagedLaunchActions::PermissionDocumentsFoldersWriteCopyV1)
        )
    }

    /// Authorizes interpretation of the workspace chooser switch by the
    /// managed entry. It neither exports a directory nor implies read-folder
    /// or single-file write permission.
    #[doc(hidden)]
    pub const fn managed_permission_workspace_v1(&self) -> bool {
        matches!(
            self.managed_launch_actions,
            Some(ManagedLaunchActions::PermissionWorkspaceV1)
        )
    }

    /// Both directory modes use the same explicit per-instance chooser
    /// protocol. Neither implies any existing saved document grant.
    pub const fn live_file_chooser_directory_write_v1(&self) -> bool {
        matches!(
            self.live_file_chooser,
            Some(
                LiveFileChooser::DirectoryWriteV1 | LiveFileChooser::DirectoryWriteSharedNetworkV1
            )
        )
    }

    /// The separately declared shared-network mode requires actual network
    /// consent. It does not authorize network or a directory by itself.
    pub const fn live_file_chooser_shared_network_v1(&self) -> bool {
        matches!(
            self.live_file_chooser,
            Some(LiveFileChooser::DirectoryWriteSharedNetworkV1)
        )
    }

    /// A private per-instance portal may select ordinary files, without a
    /// workspace declaration or a preselected persistent Documents grant.
    pub const fn live_file_chooser_files_v1(&self) -> bool {
        matches!(self.live_file_chooser, Some(LiveFileChooser::FilesV1))
    }

    pub const fn live_file_chooser_enabled(&self) -> bool {
        self.live_file_chooser.is_some()
    }

    /// Whether this manifest declares the private HTTPS handoff interface.
    /// This is not a saved grant and never authorizes dispatching a URI.
    pub fn open_uri_https(&self) -> bool {
        self.permission
            .as_ref()
            .is_some_and(|r| r.optional.open_uri_https)
    }

    /// Independent private Notification interface; declaration is not a grant.
    pub fn portal_notifications(&self) -> bool {
        self.permission
            .as_ref()
            .is_some_and(|r| r.optional.portal_notifications)
    }

    pub fn private_portal_enabled(&self) -> bool {
        self.live_file_chooser_enabled() || self.open_uri_https() || self.portal_notifications()
    }

    pub fn builtins(&self) -> impl Iterator<Item = Permission> {
        self.permissions.iter().copied().chain(
            self.permission
                .iter()
                .flat_map(|r| r.required.builtins().chain(r.optional.builtins())),
        )
    }

    pub fn devices(&self) -> impl Iterator<Item = (&str, &Device, bool)> {
        self.permission.iter().flat_map(Requests::devices)
    }

    pub fn required(&self, p: Permission) -> bool {
        self.permission
            .as_ref()
            .is_some_and(|r| r.required.builtins().any(|item| item == p))
    }

    pub fn validate(&self) -> Result<()> {
        if self.version != 1 {
            return Err("unsupported manifest version".into());
        }
        validate_id(&self.id)?;
        if self.permissions.contains(&Permission::X11) {
            return Err(
                "x11 must be declared in permission.required or permission.optional".into(),
            );
        }
        if self.permissions.contains(&Permission::Cups) {
            return Err(
                "cups must be declared in permission.required or permission.optional".into(),
            );
        }
        if self.permissions.contains(&Permission::Pcsc) {
            return Err(
                "pcsc must be declared in permission.required or permission.optional".into(),
            );
        }
        if self.permissions.contains(&Permission::UserFonts) {
            return Err("user-fonts must be declared in permission.optional".into());
        }
        if self.permissions.contains(&Permission::RegionalSettings) {
            return Err("regional-settings must be declared in permission.optional".into());
        }
        if self.permissions.contains(&Permission::PortalNotifications) {
            return Err("portal-notifications must be declared in permission.optional".into());
        }
        if self.permissions.contains(&Permission::OpenUriHttps) {
            return Err("open-uri-https must be declared in permission.optional".into());
        }
        if self.permissions.contains(&Permission::DesktopSettings) {
            return Err("desktop-settings must be declared in permission.optional".into());
        }
        if self.permissions.contains(&Permission::DocumentsWrite) {
            return Err("documents-write must be declared in permission.optional".into());
        }
        if self.permissions.contains(&Permission::DocumentFolders) {
            return Err("document-folders must be declared in permission.optional".into());
        }
        if self.permissions.contains(&Permission::DocumentFoldersWrite) {
            return Err("document-folders-write must be declared in permission.optional".into());
        }
        if let Some(r) = &self.permission {
            r.validate()?;
            if !self.permissions.is_empty() || r.optional.builtins().any(|p| self.required(p)) {
                return Err("conflicting permission declarations".into());
            }
        }
        if self.profile_contract().documents_disabled() {
            if self.permission.is_none() || !self.permissions.is_empty() {
                return Err("local_profile = native-v1 requires grouped permissions".into());
            }
            if self.document_recipient.is_some() {
                return Err("local_profile = native-v1 conflicts with document_recipient".into());
            }
            if self.builtins().any(|p| {
                matches!(
                    p,
                    Permission::Documents
                        | Permission::DocumentFolders
                        | Permission::DocumentFoldersWrite
                        | Permission::DocumentsWrite
                )
            }) {
                return Err("local_profile = native-v1 does not allow document permissions".into());
            }
        }
        let workspace = self
            .permission
            .as_ref()
            .is_some_and(|r| r.optional.document_folders_write);
        if workspace && !self.document_recipient_profile_v2() {
            return Err("document-folders-write requires document_recipient = profile-v2".into());
        }
        if self.document_recipient_profile_v2()
            && !self.permission.as_ref().is_some_and(|r| {
                r.optional.documents
                    || r.optional.document_folders
                    || r.optional.documents_write
                    || r.optional.document_folders_write
            })
        {
            return Err(
                "document_recipient = profile-v2 requires a grouped optional documents, document-folders, documents-write or document-folders-write declaration"
                    .into(),
            );
        }
        if self.managed_permission_v1()
            && !self.permission.as_ref().is_some_and(|r| {
                r.optional
                    .builtins()
                    .any(|p| p.supports_optional_launch_request() && !self.required(p))
            })
        {
            return Err("managed_launch_actions = permission-v1 requires a declared non-portal optional builtin permission".into());
        }
        if self.managed_permission_workspace_v1()
            && (!self.document_recipient_profile_v2() || !workspace)
        {
            return Err("managed_launch_actions = permission-workspace-v1 requires document_recipient = profile-v2 and grouped optional document-folders-write".into());
        }
        let live_chooser = self.live_file_chooser_enabled();
        let live_files = self.live_file_chooser_files_v1();
        let shared_network = self.live_file_chooser_shared_network_v1();
        if self.portal_notifications()
            && !live_chooser
            && !self.profile_contract().documents_disabled()
        {
            return Err(
                "standalone portal-notifications requires local_profile = native-v1".into(),
            );
        }
        if self.open_uri_https() && !live_chooser && !self.profile_contract().documents_disabled() {
            return Err("standalone open-uri-https requires local_profile = native-v1".into());
        }
        if self.live_file_chooser_directory_write_v1()
            && (!self.document_recipient_profile_v2() || !workspace)
        {
            return Err("live directory FileChooser requires document_recipient = profile-v2 and grouped optional document-folders-write".into());
        }
        // The network-sharing declaration is not an optional upgrade of
        // the isolated directory mode. Require the normal, grouped required
        // network permission and keep every other private portal isolated.
        if shared_network && !self.required(Permission::Network) {
            return Err("live_file_chooser = directory-write-shared-network-v1 requires grouped required network".into());
        }
        if shared_network
            && (self.portal_notifications()
                || self.open_uri_https()
                || self.builtins().any(|p| p == Permission::DesktopSettings))
        {
            return Err("shared-network live directory FileChooser conflicts with additional private portal interfaces".into());
        }
        if live_files
            && (!self.document_recipient_profile_v2()
                || !self
                    .permission
                    .as_ref()
                    .is_some_and(|r| r.optional.documents || r.optional.documents_write))
        {
            return Err("live_file_chooser = files-v1 requires document_recipient = profile-v2 and grouped optional documents or documents-write".into());
        }
        if self.private_portal_enabled() {
            let mode = if live_files {
                "live_file_chooser = files-v1"
            } else if shared_network {
                "live_file_chooser = directory-write-shared-network-v1"
            } else if live_chooser {
                "live_file_chooser = directory-write-v1"
            } else if self.portal_notifications() {
                "portal-notifications"
            } else {
                "open-uri-https"
            };
            if self.managed_launch_actions.is_some() {
                return Err(format!("{mode} conflicts with managed_launch_actions").into());
            }
            // A single private broker is the app's session bus. Settings
            // and each side-effecting portal require independent optional grants.
            // No saved document lane or X11/Notifications policy may join
            // it. Host networking is a separate required user permission
            // only for the explicitly named shared-network directory mode.
            for permission in self.builtins() {
                if matches!(
                    permission,
                    Permission::DocumentFolders | Permission::Notifications | Permission::X11
                ) || (!shared_network && permission == Permission::Network)
                    || (!live_files
                        && matches!(
                            permission,
                            Permission::Documents | Permission::DocumentsWrite
                        ))
                    || (live_files && permission == Permission::DocumentFoldersWrite)
                {
                    return Err(format!("{mode} conflicts with {}", permission.name()).into());
                }
            }
        }
        if self.managed_permission_documents_v1()
            && (!self.document_recipient_profile_v2()
                || !self
                    .permission
                    .as_ref()
                    .is_some_and(|r| r.optional.documents && !self.required(Permission::Documents)))
        {
            return Err("managed_launch_actions = permission-documents-v1 requires document_recipient = profile-v2 and grouped optional documents".into());
        }
        if self.managed_permission_documents_folders_v1()
            && (!self.document_recipient_profile_v2()
                || !self.permission.as_ref().is_some_and(|r| {
                    r.optional.document_folders && !self.required(Permission::DocumentFolders)
                }))
        {
            return Err("managed_launch_actions = permission-documents-folders-v1 requires document_recipient = profile-v2 and grouped optional document-folders".into());
        }
        if self.managed_permission_documents_folders_write_v1()
            && (!self.document_recipient_profile_v2()
                || !self.permission.as_ref().is_some_and(|r| {
                    r.optional.documents_write && !self.required(Permission::DocumentsWrite)
                }))
        {
            return Err("managed_launch_actions = permission-documents-folders-write-v1 requires document_recipient = profile-v2 and grouped optional documents-write".into());
        }
        if self.managed_permission_documents_folders_write_copy_v1()
            && (!self.document_recipient_profile_v2()
                || !self
                    .permission
                    .as_ref()
                    .is_some_and(|r| r.optional.documents && !self.required(Permission::Documents)))
        {
            return Err("managed_launch_actions = permission-documents-folders-write-copy-v1 requires document_recipient = profile-v2 and grouped optional documents".into());
        }
        if self.entrypoint.len() > 4095
            || self.entrypoint.chars().any(char::is_control)
            || self
                .entrypoint
                .split('/')
                .any(|s| matches!(s, "" | "." | ".."))
        {
            return Err("invalid relative entry path".into());
        }
        if self.argv.iter().any(|arg| arg.contains('\0')) {
            return Err("NUL in argument".into());
        }
        for (key, value) in &self.environment {
            if !key.starts_with("APP_")
                || !(5..=128).contains(&key.len())
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                || value.contains('\0')
            {
                return Err("expected APP_ environment variable and NUL-free value".into());
            }
        }
        if let Some(desktop) = &self.desktop {
            for text in std::iter::once(&desktop.name).chain(&desktop.comment) {
                if text.is_empty()
                    || text.len() > 255
                    || text.trim() != text
                    || text.contains('\\')
                    || text.chars().any(char::is_control)
                {
                    return Err("invalid desktop text".into());
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Permission {
    Network,
    Wayland,
    X11,
    Cups,
    Pcsc,
    #[serde(rename = "device=dri")]
    DeviceDri,
    Audio,
    Documents,
    #[serde(rename = "document-folders")]
    DocumentFolders,
    #[serde(rename = "documents-write")]
    DocumentsWrite,
    Notifications,
    #[serde(rename = "desktop-settings")]
    DesktopSettings,
    #[serde(rename = "regional-settings")]
    RegionalSettings,
    #[serde(rename = "user-fonts")]
    UserFonts,
    #[serde(rename = "document-folders-write")]
    DocumentFoldersWrite,
    #[serde(rename = "open-uri-https")]
    OpenUriHttps,
    #[serde(rename = "portal-notifications")]
    PortalNotifications,
}

impl Permission {
    /// The existing explicit optional consent family. Manifest opt-in and
    /// the actual host consent validator share this allowlist; neither named
    /// devices nor any Documents Portal export are eligible here.
    pub const fn supports_optional_launch_request(self) -> bool {
        matches!(
            self,
            Self::Network
                | Self::Wayland
                | Self::X11
                | Self::Cups
                | Self::Pcsc
                | Self::DeviceDri
                | Self::Audio
                | Self::Notifications
                | Self::DesktopSettings
                | Self::RegionalSettings
                | Self::UserFonts
        )
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Network => "network",
            Self::Wayland => "wayland",
            Self::X11 => "x11",
            Self::Cups => "cups",
            Self::Pcsc => "pcsc",
            Self::DeviceDri => "device=dri",
            Self::Audio => "audio",
            Self::Documents => "documents",
            Self::DocumentsWrite => "documents-write",
            Self::DocumentFolders => "document-folders",
            Self::DocumentFoldersWrite => "document-folders-write",
            Self::Notifications => "notifications",
            Self::DesktopSettings => "desktop-settings",
            Self::OpenUriHttps => "open-uri-https",
            Self::PortalNotifications => "portal-notifications",
            Self::RegionalSettings => "regional-settings",
            Self::UserFonts => "user-fonts",
        }
    }
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "network" => Ok(Self::Network),
            "wayland" => Ok(Self::Wayland),
            "x11" => Ok(Self::X11),
            "cups" => Ok(Self::Cups),
            "pcsc" => Ok(Self::Pcsc),
            "--device=dri" | "device=dri" => Ok(Self::DeviceDri),
            "audio" => Ok(Self::Audio),
            "documents" => Ok(Self::Documents),
            "documents-write" => Ok(Self::DocumentsWrite),
            "document-folders" => Ok(Self::DocumentFolders),
            "document-folders-write" => Ok(Self::DocumentFoldersWrite),
            "notifications" => Ok(Self::Notifications),
            "desktop-settings" => Ok(Self::DesktopSettings),
            "open-uri-https" => Ok(Self::OpenUriHttps),
            "portal-notifications" => Ok(Self::PortalNotifications),
            "regional-settings" => Ok(Self::RegionalSettings),
            "user-fonts" => Ok(Self::UserFonts),
            _ => Err("unknown permission".into()),
        }
    }
}
