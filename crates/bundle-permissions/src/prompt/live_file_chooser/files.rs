//! Ephemeral single-file document lanes: declaration permits asking, never
//! mounting an older aggregate, enabling a saved marker, or using a host path.
use super::{
    Authority, LiveMutationGate, MAX_BODY, MAX_FOLDER_HINT, OpenOptions, Outcome, PickerCancelled,
    empty_array_hint, path_for, uri_in,
};
use crate::{
    Permission, Policy,
    document_markers::MarkerWitness,
    documents::{
        LiveFilter, LiveFilters,
        read::live::{ReadGrant, ReadSelection, ReadView},
        writable::live::{
            BatchNames, MAX_BATCH, WritableGrant, WritableView, WriteChoice, WriteSelection,
        },
    },
};
use bundle_core::{Manifest, Result};
use std::{
    collections::HashMap,
    fs::File,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};
use zbus::{Message, OwnedVariant};

pub(super) const SAVE_METHOD: &str = r#"<method name="SaveFile"><arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="a{sv}" direction="in"/><arg type="o" direction="out"/></method><method name="SaveFiles"><arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="a{sv}" direction="in"/><arg type="o" direction="out"/></method>"#;
pub(super) const READ_ROOT: &str = "bundle-live-read";
pub(super) const WRITE_ROOT: &str = "bundle-live-write";

pub(super) struct FileViews {
    read: Option<ReadView>,
    write: Option<WritableView>,
}
impl FileViews {
    pub(super) fn prepare(
        policy: &Policy,
        manifest: &Manifest,
        journal: &crate::documents::read::recovery::RecoverySet,
    ) -> Result<Self> {
        let ctx = policy.consent_context()?;
        let read = if manifest.live_file_chooser_files_v1()
            && policy.requested.contains(&Permission::Documents)
        {
            let base = policy
                .document_binding
                .for_permission(Permission::Documents)?;
            Some(ReadView::prepare(
                base.id(),
                ctx,
                journal.recipient(Permission::Documents)?,
            )?)
        } else {
            None
        };
        let write = if manifest.live_file_chooser_files_v1()
            && policy.requested.contains(&Permission::DocumentsWrite)
        {
            let base = policy
                .document_binding
                .for_permission(Permission::DocumentsWrite)?;
            Some(WritableView::prepare(
                base.id(),
                ctx,
                journal.recipient(Permission::DocumentsWrite)?,
            )?)
        } else {
            None
        };
        Ok(Self { read, write })
    }
    pub(super) fn read(&self) -> Option<&File> {
        self.read.as_ref().map(ReadView::file)
    }
    pub(super) fn write(&self) -> Option<&File> {
        self.write.as_ref().map(WritableView::file)
    }
    pub(super) fn recheck(&self) -> Result<()> {
        if let Some(read) = &self.read {
            read.recheck()?;
        }
        if let Some(write) = &self.write {
            write.recheck()?;
        }
        Ok(())
    }
    pub(super) fn recheck_metadata(&self) -> Result<()> {
        if let Some(read) = &self.read {
            read.recheck_metadata()?;
        }
        if let Some(write) = &self.write {
            write.recheck_metadata()?;
        }
        Ok(())
    }
    pub(super) fn revoke_all(&self) -> Result<()> {
        // Both exact recipients are reduced even if one fails.
        let read = self.read.as_ref().map(ReadView::revoke_all).transpose();
        let write = self
            .write
            .as_ref()
            .map(WritableView::revoke_all)
            .transpose();
        read?;
        write?;
        Ok(())
    }
    pub(super) fn supports(&self, request: &Request) -> bool {
        match &request.kind {
            Kind::Read { .. } => self.read.is_some(),
            Kind::Save { .. } | Kind::Batch { .. } => self.write.is_some(),
        }
    }
    pub(super) fn revoke_grant(&self, grant: FileGrant) -> Result<()> {
        let mut confirmed = true;
        match grant {
            FileGrant::Read(grants) => {
                let view = self.read.as_ref().ok_or("missing live read view")?;
                confirmed &= view.revoke_grants(grants).is_ok();
            }
            FileGrant::Write(grants) => {
                let view = self.write.as_ref().ok_or("missing live write view")?;
                for grant in grants.into_iter().rev() {
                    confirmed &= view.revoke_grant(grant).is_ok();
                }
            }
        }
        if confirmed {
            Ok(())
        } else {
            Err("exact live file rollback not confirmed".into())
        }
    }
    pub(super) fn choose(
        &self,
        authority: &Authority<'_>,
        request: Request,
        endpoint: &crate::live_control::ControlEndpoint,
        gate: &LiveMutationGate,
        fatal: &AtomicBool,
    ) -> Outcome {
        let result = authority.pick_files(self, request, endpoint, gate, fatal);
        match result {
            Ok(grant) => {
                if gate.finish_export(true).is_err()
                    || gate.cancelled().load(Ordering::Acquire)
                    || !endpoint.active()
                {
                    return super::fatal_reduction(fatal, || self.revoke_grant(grant));
                }
                match grant.uris() {
                    Ok(uris) => Outcome::Success(super::Grant::Files(grant), uris),
                    Err(_) => super::fatal_reduction(fatal, || self.revoke_grant(grant)),
                }
            }
            Err(_) if fatal.load(Ordering::Acquire) => Outcome::Fatal,
            Err(e) if e.is::<PickerCancelled>() || gate.cancelled().load(Ordering::Acquire) => {
                Outcome::Cancelled
            }
            Err(_) => {
                eprintln!("live file selection or grant not confirmed");
                Outcome::Failed
            }
        }
    }
}

pub(super) enum FileGrant {
    Read(Vec<ReadGrant>),
    Write(Vec<WritableGrant>),
}
impl FileGrant {
    pub(super) fn scope(&self) -> Permission {
        match self {
            Self::Read(_) => Permission::Documents,
            Self::Write(_) => Permission::DocumentsWrite,
        }
    }
    fn uris(&self) -> Result<Vec<String>> {
        // The host export APIs return exactly selected receipts. Do not
        // reconstruct source paths or resolve client path names here.
        let uid = unsafe { libc::geteuid() };
        let uris: Vec<String> = match self {
            Self::Read(grants) if !grants.is_empty() && grants.len() <= 16 => grants
                .iter()
                .map(|g| uri_in(uid, READ_ROOT, g.relative_path()))
                .collect::<Result<_>>()?,
            Self::Write(grants) if (1..=MAX_BATCH).contains(&grants.len()) => grants
                .iter()
                .map(|g| uri_in(uid, WRITE_ROOT, g.relative_path()))
                .collect::<Result<_>>()?,
            _ => return Err("invalid live file receipt cardinality".into()),
        };
        if uris.iter().collect::<std::collections::HashSet<_>>().len() != uris.len() {
            return Err("duplicate live file receipt".into());
        }
        Ok(uris)
    }
}

// Exact launch-time local marker witness for each declared lane. It does
// not need to be present and never creates an aggregate grant. A legacy
// marker substitution cannot manufacture live authority.
pub(super) struct MarkerSet {
    read: Option<MarkerWitness>,
    write: Option<MarkerWitness>,
}
impl MarkerSet {
    pub(super) fn capture(policy: &Policy, manifest: &Manifest) -> Result<Self> {
        let capture = |scope| -> Result<Option<MarkerWitness>> {
            if !manifest.live_file_chooser_files_v1() || !policy.requested.contains(&scope) {
                return Ok(None);
            }
            let recipient = policy.document_binding.for_permission(scope)?;
            MarkerWitness::capture(policy, recipient.marker()).map(Some)
        };
        Ok(Self {
            read: capture(Permission::Documents)?,
            write: capture(Permission::DocumentsWrite)?,
        })
    }
    pub(super) fn validate(&self, policy: &Policy) -> Result<()> {
        for marker in [&self.read, &self.write].into_iter().flatten() {
            marker.validate(policy)?;
        }
        Ok(())
    }
    fn scope(&self, scope: Permission) -> Result<&MarkerWitness> {
        match scope {
            Permission::Documents => self.read.as_ref(),
            Permission::DocumentsWrite => self.write.as_ref(),
            _ => None,
        }
        .ok_or_else(|| "live file scope not declared".into())
    }
}

impl Authority<'_> {
    pub(super) fn file_current(&self, scope: Permission) -> Result<()> {
        self.current()?;
        if !self.manifest.live_file_chooser_files_v1()
            || self.manifest.required(scope)
            || !self.policy.requested.contains(&scope)
        {
            return Err("expected optional live file scope".into());
        }
        self.file_markers.scope(scope)?.validate(self.policy)
    }
    fn pick_files(
        &self,
        views: &FileViews,
        request: Request,
        endpoint: &crate::live_control::ControlEndpoint,
        gate: &LiveMutationGate,
        fatal: &AtomicBool,
    ) -> Result<FileGrant> {
        let scope = match &request.kind {
            Kind::Read { .. } => Permission::Documents,
            Kind::Save { .. } | Kind::Batch { .. } => Permission::DocumentsWrite,
        };
        self.file_current(scope)?;
        self.trusted()?;
        let lock = self.policy.document_lock(scope)?;
        let recipient = self.policy.document_binding.for_permission(scope)?;
        let current = || {
            // A picker may be open while the verified host socket or lease
            // disappears. Do not create or confirm new authority once the
            // owning review endpoint has reported lost custody.
            if !endpoint.active() {
                return Err("live review endpoint unavailable".into());
            }
            self.file_current(scope)?;
            self.policy.validate_lock(recipient.lock(), &lock)
        };
        let authorize = || {
            if gate.cancelled().load(Ordering::Acquire) {
                return Err("live request cancelled before export".into());
            }
            current()?;
            let publisher = self
                .policy
                .selection_publisher_guard(&self.stamp, Some(&self.publisher))?;
            current()?;
            Ok(publisher)
        };
        drop(authorize()?);
        let label = format!(
            "{} · Доверенный издатель · SHA-256: {}",
            self.policy.app_id,
            crate::digest_key(&self.policy.digest)
        );
        let state = self.policy.document_logical_root();
        let write_choice = match &request.kind {
            Kind::Read { multiple } => {
                return views
                    .read
                    .as_ref()
                    .ok_or("read file view not authorized")?
                    .select_commit(
                        ReadSelection {
                            label: &label,
                            state_root: state,
                            multiple: *multiple,
                            filters: &request.filters,
                            initial_filter: request.initial_filter.as_ref(),
                        },
                        gate,
                        fatal,
                        authorize,
                        current,
                    )
                    .map(FileGrant::Read);
            }
            Kind::Save { name } => WriteChoice::Single {
                suggested_name: name.as_deref(),
                filters: &request.filters,
                initial_filter: request.initial_filter.as_ref(),
            },
            Kind::Batch { names } => WriteChoice::Batch {
                names: names.clone(),
                app_id: &self.policy.app_id,
            },
        };
        views
            .write
            .as_ref()
            .ok_or("save file view not authorized")?
            .select_commit(
                WriteSelection {
                    label: &label,
                    state_root: state,
                    choice: write_choice,
                },
                gate,
                fatal,
                authorize,
                current,
            )
            .map(FileGrant::Write)
    }
}

enum Kind {
    Read { multiple: bool },
    Save { name: Option<String> },
    Batch { names: BatchNames },
}
pub(super) struct Request {
    pub(super) path: String,
    kind: Kind,
    filters: LiveFilters,
    initial_filter: Option<LiveFilter>,
}

fn bool_option(opts: &HashMap<String, OwnedVariant>, key: &str) -> Result<bool> {
    Ok(opts
        .get(key)
        .map(bool::try_from)
        .transpose()?
        .unwrap_or(false))
}

fn checked_path_hint(opts: &HashMap<String, OwnedVariant>, key: &str) -> Result<()> {
    if let Some(value) = opts.get(key) {
        let array = <&zbus::Array<'_>>::try_from(value)?;
        if array.signature() != &zbus::signature!("ay")
            || array.is_empty()
            || array.len() > MAX_FOLDER_HINT
        {
            return Err("invalid path hint".into());
        }
        let bytes = Vec::<u8>::try_from(value.try_clone()?)?;
        if !bytes.strip_suffix(&[0]).is_some_and(|p| !p.contains(&0)) {
            return Err("expected NUL-terminated path hint".into());
        }
    }
    Ok(())
}

fn valid_filter(filter: &LiveFilter) -> bool {
    let (name, patterns) = filter;
    !name.is_empty()
        && name.len() <= 96
        && name.trim() == name
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" ._()-+,".contains(&b))
        && !patterns.is_empty()
        && patterns.len() <= 16
        && patterns.iter().all(|(kind, pattern)| {
            if pattern.is_empty() || pattern.len() > 128 {
                return false;
            }
            match kind {
                0 => pattern
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".*?[]!-_".contains(&b)),
                1 => pattern.split_once('/').is_some_and(|(a, b)| {
                    let token = |v: &str| {
                        !v.is_empty()
                            && v.bytes().all(|c| {
                                c.is_ascii_lowercase() || c.is_ascii_digit() || b".+-_".contains(&c)
                            })
                    };
                    token(a) && (token(b) || b == "*")
                }),
                _ => false,
            }
        })
}

fn filters(opts: &HashMap<String, OwnedVariant>) -> Result<(LiveFilters, Option<LiveFilter>)> {
    let filters = if let Some(value) = opts.get("filters") {
        if value.value_signature() != &zbus::signature!("a(sa(us))") {
            return Err("invalid filter wire type".into());
        }
        let filters = LiveFilters::try_from(value.try_clone()?)?;
        if filters.len() > 8
            || filters.iter().any(|f| !valid_filter(f))
            || filters
                .iter()
                .map(|(n, _)| n)
                .collect::<std::collections::HashSet<_>>()
                .len()
                != filters.len()
        {
            return Err("unsupported FileChooser filter".into());
        }
        filters
    } else {
        Vec::new()
    };
    let initial = if let Some(value) = opts.get("current_filter") {
        if value.value_signature() != &zbus::signature!("(sa(us))") {
            return Err("invalid current filter wire type".into());
        }
        let initial = LiveFilter::try_from(&**value)?;
        if !filters.contains(&initial) {
            return Err("current_filter must match an exact requested filter".into());
        }
        Some(initial)
    } else {
        None
    };
    Ok((filters, initial))
}

pub(super) fn parse(message: &Message, sender: &str) -> Result<Request> {
    let header = message.header();
    let member = header
        .member()
        .map(|v| v.as_str())
        .ok_or("missing FileChooser method")?;
    if !matches!(member, "OpenFile" | "SaveFile" | "SaveFiles") {
        return Err("unsupported FileChooser method".into());
    }
    let body = message.body();
    if body.len() > MAX_BODY
        || body.signature() != &zbus::signature!("(ssa{sv})")
        || message.header().unix_fds().unwrap_or(0) != 0
    {
        return Err("invalid file chooser request".into());
    }
    body.validate()?;
    let (parent, title, OpenOptions(opts)): (String, String, OpenOptions<false, true>) =
        body.deserialize()?;
    if parent.len() > 512
        || title.len() > 512
        || bool_option(&opts, "directory")?
        || bool_option(&opts, "writable")?
    {
        // OpenFile never grants write; SaveFile alone selects a writable
        // target and only if its independent scope is declared.
        return Err("unsupported file chooser operation".into());
    }
    let multiple = bool_option(&opts, "multiple")?;
    let _ = bool_option(&opts, "modal")?;
    let (filters, initial_filter) = filters(&opts)?;
    empty_array_hint(&opts, "choices", &zbus::signature!("a(ssa(ss)s)"))?;
    if let Some(label) = opts.get("accept_label")
        && !<&str>::try_from(label)?.is_empty()
    {
        return Err("custom accept label unsupported".into());
    }
    checked_path_hint(&opts, "current_folder")?;
    if member != "SaveFiles" && opts.contains_key("files") {
        return Err("batch names only accepted by SaveFiles".into());
    }
    let kind = if member == "SaveFiles" {
        // Reject single-file, filter and read-only request shapes even when
        // their values look innocuous. No host hint is used as authority.
        if opts.keys().any(|k| {
            !matches!(
                k.as_str(),
                "handle_token" | "accept_label" | "modal" | "choices" | "current_folder" | "files"
            )
        }) {
            return Err("unsupported SaveFiles option".into());
        }
        let files = opts.get("files").ok_or("missing batch names")?;
        if files.value_signature() != &zbus::signature!("aay") {
            return Err("expected an array of NUL-terminated batch names".into());
        }
        Kind::Batch {
            names: BatchNames::parse(Vec::<Vec<u8>>::try_from(files.try_clone()?)?)?,
        }
    } else if member == "SaveFile" {
        if multiple {
            return Err("SaveFile requires exactly one target".into());
        }
        checked_path_hint(&opts, "current_file")?;
        let name = opts.get("current_name").map(<&str>::try_from).transpose()?;
        let name = name
            .filter(|n| !n.is_empty())
            .map(|n| -> Result<String> {
                if n.len() > 128
                    || !n
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._- ".contains(&b))
                    || n.trim() != n
                    || n.starts_with('.')
                    || crate::documents::writable::safe_basename(Path::new(n))? != n
                {
                    return Err("unsafe save filename hint".into());
                }
                Ok(n.to_owned())
            })
            .transpose()?;
        Kind::Save { name }
    } else {
        if opts.contains_key("current_file") || opts.contains_key("current_name") {
            return Err("save hints not accepted for OpenFile".into());
        }
        Kind::Read { multiple }
    };
    let token = match opts.get("handle_token") {
        Some(value) => <&str>::try_from(value)?.to_owned(),
        None => format!("bundle_{}", crate::bus::token()?),
    };
    Ok(Request {
        path: path_for(sender, &token)?,
        kind,
        filters,
        initial_filter,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use zbus::Variant;
    fn message(method: &str, options: HashMap<&str, Variant<'_>>) -> Message {
        Message::method_call(super::super::DESKTOP, method)
            .interface(super::super::CHOOSER)
            .build(&("wayland:untrusted", "untrusted title", options))
            .unwrap()
    }

    #[test]
    fn save_files_exact_wire_shape_and_no_cross_method_authority() {
        let args = || {
            HashMap::from([(
                "files",
                Variant::from(vec![b"a.txt\0".to_vec(), b"b.txt\0".to_vec()]),
            )])
        };
        let req = parse(&message("SaveFiles", args()), ":1.2").unwrap();
        assert!(matches!(req.kind, Kind::Batch { .. }));
        assert!(parse(&message("OpenFile", args()), ":1.2").is_err());
        assert!(parse(&message("SaveFile", args()), ":1.2").is_err());
        assert!(parse(&message("SaveFiles", HashMap::new()), ":1.2").is_err());
        for (k, v) in [
            ("files", Variant::from(vec!["a.txt"])),
            ("files", Variant::from(b"a.txt\0".to_vec())),
            ("files", Variant::from(vec![b"a.txt".to_vec()])),
            (
                "files",
                Variant::from(vec![b"x\0".to_vec(), b"X\0".to_vec()]),
            ),
            ("writable", Variant::from(false)),
            ("current_name", Variant::from("x")),
            ("multiple", Variant::from(false)),
            ("directory", Variant::from(false)),
            ("accept_label", Variant::from("Always approve")),
        ] {
            let mut options = args();
            options.insert(k, v);
            assert!(
                parse(&message("SaveFiles", options), ":1.2").is_err(),
                "{k}"
            );
        }
        assert!(SAVE_METHOD.contains("name=\"SaveFiles\""));
    }
    #[test]
    fn read_many_and_save_name_are_separate_requests() {
        let read = parse(
            &message(
                "OpenFile",
                HashMap::from([
                    ("handle_token", Variant::from("gtk_read")),
                    ("multiple", Variant::from(true)),
                    ("directory", Variant::from(false)),
                    (
                        "current_folder",
                        Variant::from(b"/untrusted/path\0".to_vec()),
                    ),
                ]),
            ),
            ":1.4",
        )
        .unwrap();
        assert!(matches!(read.kind, Kind::Read { multiple: true }));
        assert_eq!(
            read.path,
            "/org/freedesktop/portal/desktop/request/1_4/gtk_read"
        );
        let save = parse(
            &message(
                "SaveFile",
                HashMap::from([
                    ("current_name", Variant::from("Project notes.txt")),
                    (
                        "current_file",
                        Variant::from(b"/sandbox/project/existing.txt\0".to_vec()),
                    ),
                ]),
            ),
            ":1.4",
        )
        .unwrap();
        assert!(matches!(save.kind, Kind::Save {name: Some(name)} if name == "Project notes.txt"));
        assert_ne!(save.path, read.path);
        assert_eq!(
            uri_in(1000, READ_ROOT, Path::new("abc/notes.txt")).unwrap(),
            "file:///run/user/1000/bundle-live-read/abc/notes%2Etxt"
        );
        assert_eq!(
            uri_in(1000, WRITE_ROOT, Path::new("def/notes.txt")).unwrap(),
            "file:///run/user/1000/bundle-live-write/def/notes%2Etxt"
        );
    }
    #[test]
    fn file_chooser_rejects_cross_scope_and_path_authority() {
        for (key, value) in [
            ("writable", Variant::from(true)),
            ("directory", Variant::from(true)),
            ("current_name", Variant::from("note.txt")),
            ("current_file", Variant::from(b"/tmp/source\0".to_vec())),
            ("accept_label", Variant::from("Approve arbitrary access")),
            ("current_folder", Variant::from(vec![b'/', 0, b'a', 0])),
        ] {
            assert!(
                parse(&message("OpenFile", HashMap::from([(key, value)])), ":1.4").is_err(),
                "{key}"
            );
        }
        for name in [
            "../notes.txt",
            "folder/notes.txt",
            "/tmp/notes.txt",
            ".",
            "..",
            "  bad.txt",
            "file\nname",
        ] {
            assert!(
                parse(
                    &message(
                        "SaveFile",
                        HashMap::from([("current_name", Variant::from(name))])
                    ),
                    ":1.4"
                )
                .is_err(),
                "{name}"
            );
        }
        assert!(
            parse(
                &message(
                    "SaveFile",
                    HashMap::from([("multiple", Variant::from(true))])
                ),
                ":1.4"
            )
            .is_err()
        );
    }
    #[test]
    fn file_chooser_typed_bounded_filters_and_exact_initial_choice() {
        let text = (
            "Text documents".to_owned(),
            vec![(0u32, "*.txt".to_owned()), (1, "text/plain".to_owned())],
        );
        let images = ("Images".to_owned(), vec![(1u32, "image/*".to_owned())]);
        let filters = vec![text.clone(), images.clone()];
        for save in [false, true] {
            let call = message(
                if save { "SaveFile" } else { "OpenFile" },
                HashMap::from([
                    ("filters", Variant::from(filters.clone())),
                    ("current_filter", Variant::from(images.clone())),
                ]),
            );
            let req = parse(&call, ":1.2").unwrap();
            assert_eq!(req.filters, filters);
            assert_eq!(req.initial_filter, Some(images.clone()));
        }
        let mismatch = ("Forged".to_string(), vec![(0u32, "*".to_string())]);
        assert!(
            parse(
                &message(
                    "OpenFile",
                    HashMap::from([
                        ("filters", Variant::from(filters.clone())),
                        ("current_filter", Variant::from(mismatch)),
                    ])
                ),
                ":1.2"
            )
            .is_err()
        );
        for filter in [
            ("unsafe\nname".to_owned(), vec![(0u32, "*".to_owned())]),
            ("bad pattern".to_owned(), vec![(0u32, "/home/*".to_owned())]),
            ("unknown kind".to_owned(), vec![(2u32, "*.txt".to_owned())]),
            ("markup".to_owned(), vec![(1u32, "text/<bad>".to_owned())]),
        ] {
            assert!(
                parse(
                    &message(
                        "OpenFile",
                        HashMap::from([("filters", Variant::from(vec![filter]))])
                    ),
                    ":1.2"
                )
                .is_err()
            );
        }
        assert!(
            parse(
                &message(
                    "OpenFile",
                    HashMap::from([("filters", Variant::from(vec![text.clone(), text]))])
                ),
                ":1.2"
            )
            .is_err()
        );
    }
}

// Host-only ledger. Every row comes directly from a completed grant
// transaction, never from a global Documents List or a caller path.
mod ledger {
    use super::*;
    use crate::live_control::{
        ControlReply, ControlRequest, LiveEntry, MAX_LIVE_ENTRIES, Reduction,
    };
    use std::{
        collections::{BTreeMap, HashSet},
        thread,
    };

    enum Entry {
        Read(ReadGrant),
        Write(WritableGrant),
    }
    impl Entry {
        fn row(&self, token: &str, review: Option<String>) -> LiveEntry {
            let (scope, relative, rights) = match self {
                Entry::Read(g) => ("documents", g.relative_path(), vec!["read".to_owned()]),
                Entry::Write(g) => (
                    "documents-write",
                    g.relative_path(),
                    vec!["read".to_owned(), "write".to_owned()],
                ),
            };
            // Already validated when forming the private portal URI. Do not
            // display a raw path or arbitrarily reinterpret invalid bytes.
            let document_id = relative
                .parent()
                .and_then(Path::to_str)
                .unwrap_or("")
                .to_owned();
            let basename_utf8_hex = crate::documents::writable::safe_basename(relative)
                .ok()
                .filter(|name| !name.contains(['/', '\\']))
                .map(|name| {
                    name.as_bytes()
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>()
                });
            LiveEntry {
                grant: token.to_owned(),
                document_id,
                scope: scope.to_owned(),
                basename_utf8_hex,
                rights,
                entry_state: review,
            }
        }
        fn review(&self, views: &FileViews) -> Result<()> {
            match self {
                Self::Read(grant) => views
                    .read
                    .as_ref()
                    .ok_or("missing live read view")?
                    .review_grant(grant),
                Self::Write(grant) => views
                    .write
                    .as_ref()
                    .ok_or("missing live write view")?
                    .review_grant(grant),
            }
        }
        fn revoke(&self, views: &FileViews, fatal: &AtomicBool) -> Reduction {
            match self {
                Self::Read(grant) => views.read.as_ref().map_or(Reduction::Blocked, |view| {
                    view.revoke_reviewed(grant, fatal)
                }),
                Self::Write(grant) => views.write.as_ref().map_or(Reduction::Blocked, |view| {
                    view.revoke_reviewed(grant, fatal)
                }),
            }
        }
    }

    #[derive(Default)]
    struct Review {
        // The token is a one-use random witness for this exact current row.
        // The authenticated view retains its original endpoint and receipt,
        // and observes the full preimage again at revoke's actual boundary.
        current: Option<(String, String)>,
    }
    impl Review {
        fn invalidate(&mut self) {
            self.current = None;
        }
        fn issue(&mut self, grant: &str, token: String) {
            self.current = Some((grant.to_owned(), token));
        }
        fn take(&mut self, grant: &str, token: &str) -> bool {
            let matches = self
                .current
                .as_ref()
                .is_some_and(|(g, t)| g == grant && t == token);
            if matches {
                self.current = None;
            }
            matches
        }
    }

    #[derive(Default)]
    pub(in super::super) struct Ledger {
        rows: BTreeMap<String, Entry>,
        issued: HashSet<String>,
        review_tokens: HashSet<String>,
        review: Review,
    }
    impl Ledger {
        pub(in super::super) fn invalidate_review(&mut self) {
            self.review.invalidate();
        }
        pub(in super::super) fn prepare(&mut self, grant: &FileGrant) -> Result<Vec<String>> {
            let len = match grant {
                FileGrant::Read(grants) => grants.len(),
                FileGrant::Write(grants) => grants.len(),
            };
            if len == 0
                || self.rows.len().saturating_add(len) > MAX_LIVE_ENTRIES
                || self.issued.len().saturating_add(len) > 512
            {
                return Err("live grant ledger capacity exceeded".into());
            }
            let mut tokens = Vec::with_capacity(len);
            for _ in 0..len {
                let token = crate::bus::token()?;
                if !self.issued.insert(token.clone()) {
                    return Err("live grant token collision".into());
                }
                tokens.push(token);
            }
            Ok(tokens)
        }
        pub(in super::super) fn commit(
            &mut self,
            grant: FileGrant,
            tokens: Vec<String>,
        ) -> Result<()> {
            let entries = match grant {
                FileGrant::Read(grants) => grants.into_iter().map(Entry::Read).collect::<Vec<_>>(),
                FileGrant::Write(grants) => grants.into_iter().map(Entry::Write).collect(),
            };
            if entries.len() != tokens.len()
                || tokens
                    .iter()
                    .any(|token| !self.issued.contains(token) || self.rows.contains_key(token))
            {
                return Err("live grant ledger token mismatch".into());
            }
            self.review.invalidate();
            for (token, entry) in tokens.into_iter().zip(entries) {
                self.rows.insert(token, entry);
            }
            Ok(())
        }
        fn review_inventory(&self, views: &FileViews) -> Result<()> {
            let read = self
                .rows
                .values()
                .filter_map(|row| match row {
                    Entry::Read(g) => Some(g),
                    _ => None,
                })
                .collect::<Vec<_>>();
            let write = self
                .rows
                .values()
                .filter_map(|row| match row {
                    Entry::Write(g) => Some(g),
                    _ => None,
                })
                .collect::<Vec<_>>();
            // Separate pinned recipient epochs. The total bound is the
            // larger of their two host observation deadlines, not N rows.
            thread::scope(|scope| {
                let read = scope.spawn(move || match &views.read {
                    Some(view) => view.review_grants(&read).is_ok(),
                    None => read.is_empty(),
                });
                let write = match &views.write {
                    Some(view) => view.review_grants(&write).is_ok(),
                    None => write.is_empty(),
                };
                if read.join().unwrap_or(false) && write {
                    Ok(())
                } else {
                    Err("live file inventory not confirmed".into())
                }
            })
        }
        pub(in super::super) fn handle(
            &mut self,
            views: &FileViews,
            request: ControlRequest,
            fatal: &AtomicBool,
        ) -> ControlReply {
            match request {
                ControlRequest::Inventory {} => {
                    if self.review_inventory(views).is_err() {
                        self.review.invalidate();
                        // Observation unavailable is not proof of unsafe
                        // authority and does not authorize stopping an editor.
                        return ControlReply::blocked();
                    }
                    ControlReply::entries(
                        self.rows
                            .iter()
                            .map(|(token, entry)| entry.row(token, None))
                            .collect(),
                    )
                }
                ControlRequest::Inspect { grant } => {
                    self.review.invalidate();
                    let Some(entry) = self.rows.get(&grant) else {
                        return ControlReply::stale();
                    };
                    if entry.review(views).is_err() {
                        return ControlReply::blocked();
                    }
                    // Bounded random tokens, retired forever during this
                    // process. Re-review never revives an older token.
                    if self.review_tokens.len() >= 4096 {
                        return ControlReply::blocked();
                    }
                    let Ok(token) = crate::bus::token() else {
                        return ControlReply::blocked();
                    };
                    if !self.review_tokens.insert(token.clone()) {
                        return ControlReply::blocked();
                    }
                    self.review.issue(&grant, token.clone());
                    ControlReply::entries(vec![entry.row(&grant, Some(token))])
                }
                ControlRequest::Revoke {
                    grant,
                    if_entry_state,
                } => {
                    // Invalid/old token must not reach any host IPC. A token
                    // consumed by one attempt is never retried automatically.
                    if !self.review.take(&grant, &if_entry_state) {
                        return ControlReply::stale();
                    }
                    let Some(entry) = self.rows.get(&grant) else {
                        return ControlReply::stale();
                    };
                    let result = entry.revoke(views, fatal);
                    if result == Reduction::Confirmed {
                        self.rows.remove(&grant);
                    }
                    if matches!(result, Reduction::Unconfirmed { .. }) {
                        fatal.store(true, Ordering::Release);
                    }
                    ControlReply::reduced(result)
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn live_review_tokens_are_exact_single_attempt_and_invalidated() {
            let mut review = Review::default();
            review.issue("grant-a", "token-a".into());
            assert!(!review.take("grant-b", "token-a"));
            assert!(review.take("grant-a", "token-a"));
            assert!(!review.take("grant-a", "token-a"));
            review.issue("grant-a", "token-b".into());
            review.invalidate();
            assert!(!review.take("grant-a", "token-b"));
            review.issue("grant-b", "token-c".into());
            assert!(review.take("grant-b", "token-c"));
            assert!(!review.take("grant-b", "token-c"));
        }
    }
}
pub(super) use ledger::Ledger;
