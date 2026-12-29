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
        read::live::{ReadGrant, ReadView},
        writable::live::{WritableGrant, WritableView},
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

pub(super) const SAVE_METHOD: &str = r#"<method name="SaveFile"><arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="a{sv}" direction="in"/><arg type="o" direction="out"/></method>"#;
pub(super) const READ_ROOT: &str = "bundle-live-read";
pub(super) const WRITE_ROOT: &str = "bundle-live-write";

pub(super) struct FileViews {
    read: Option<ReadView>,
    write: Option<WritableView>,
}
impl FileViews {
    pub(super) fn prepare(policy: &Policy, manifest: &Manifest) -> Result<Self> {
        let ctx = policy.consent_context()?;
        let read = if manifest.live_file_chooser_files_v1()
            && policy.requested.contains(&Permission::Documents)
        {
            let base = policy
                .document_binding
                .for_permission(Permission::Documents)?;
            Some(ReadView::prepare(base.id(), ctx)?)
        } else {
            None
        };
        let write = if manifest.live_file_chooser_files_v1()
            && policy.requested.contains(&Permission::DocumentsWrite)
        {
            let base = policy
                .document_binding
                .for_permission(Permission::DocumentsWrite)?;
            Some(WritableView::prepare(base.id(), ctx)?)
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
            Kind::Save { .. } => self.write.is_some(),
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
        gate: &LiveMutationGate,
        fatal: &AtomicBool,
    ) -> Outcome {
        let result = authority.pick_files(self, request, gate, fatal);
        match result {
            Ok(grant) => {
                if gate.cancelled().load(Ordering::Acquire) {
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
            Self::Write(grants) if grants.len() == 1 => grants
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
        gate: &LiveMutationGate,
        fatal: &AtomicBool,
    ) -> Result<FileGrant> {
        let scope = match &request.kind {
            Kind::Read { .. } => Permission::Documents,
            Kind::Save { .. } => Permission::DocumentsWrite,
        };
        self.file_current(scope)?;
        self.trusted()?;
        let lock = self.policy.document_lock(scope)?;
        let recipient = self.policy.document_binding.for_permission(scope)?;
        let current = || {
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
        let reduce = || {
            // No new grant is possible in reduction. Exact pinned recipient
            // and receipts in host view are the only reduction authority.
            // Do not require trust to have survived a raced revocation.
            Ok(None)
        };
        drop(authorize()?);
        let label = format!(
            "{} · Доверенный издатель · SHA-256: {}",
            self.policy.app_id,
            crate::digest_key(&self.policy.digest)
        );
        let state = self.policy.document_logical_root();
        match request.kind {
            Kind::Read { multiple } => views
                .read
                .as_ref()
                .ok_or("read file view not authorized")?
                .select_commit(
                    &label,
                    state,
                    multiple,
                    &request.filters,
                    request.initial_filter.as_ref(),
                    gate,
                    fatal,
                    authorize,
                    current,
                )
                .map(FileGrant::Read),
            Kind::Save { name } => views
                .write
                .as_ref()
                .ok_or("save file view not authorized")?
                .select_commit(
                    &label,
                    state,
                    name.as_deref(),
                    &request.filters,
                    request.initial_filter.as_ref(),
                    gate,
                    fatal,
                    authorize,
                    current,
                    reduce,
                )
                .map(FileGrant::Write),
        }
    }
}

enum Kind {
    Read { multiple: bool },
    Save { name: Option<String> },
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

pub(super) fn parse(message: &Message, sender: &str, save: bool) -> Result<Request> {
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
    let kind = if save {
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
            false,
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
            true,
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
                parse(
                    &message("OpenFile", HashMap::from([(key, value)])),
                    ":1.4",
                    false
                )
                .is_err(),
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
                    ":1.4",
                    true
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
                ":1.4",
                true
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
            let req = parse(&call, ":1.2", save).unwrap();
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
                ":1.2",
                false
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
                    ":1.2",
                    false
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
                ":1.2",
                false
            )
            .is_err()
        );
    }
}
