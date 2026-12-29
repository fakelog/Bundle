//! Opt-in, instance-local desktop portal broker. The app talks
//! to a private message bus, never a forwarding proxy to the host. The sole
//! live workspace authority is the verified runtime policy, explicit trusted
//! host picker, and a fresh, separately mounted Documents Portal recipient.
//! An OpenURI-only launch creates no such recipient or mount.
mod files;
mod notification;
mod notification_host;
mod open_uri;
mod open_uri_host;
mod private_bus;
mod settings;
use super::PublisherStamp;
use super::launch_decisions::SavedPortalGrant;
use crate::live_control::{self, ControlEndpoint, ControlReply, Envelope};
use crate::{
    Permission, Policy,
    documents::{
        PickerCancelled,
        read::folder::{LiveGrant, LiveMutationGate, LiveView, UncertainLiveGrant},
    },
};
use bundle_core::{Manifest, Result};
use futures_util::StreamExt;
use private_bus::PrivateBus;
use std::{
    collections::{HashMap, HashSet},
    fs::File,
    num::NonZeroUsize,
    os::unix::net::UnixStream,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};
use zbus::{
    Message, MessageStream, OwnedObjectPath, OwnedVariant, Variant,
    message::{Flags, Type},
};

const SERVICE: &str = "org.freedesktop.portal.Desktop";
const DESKTOP: &str = "/org/freedesktop/portal/desktop";
const CHOOSER: &str = "org.freedesktop.portal.FileChooser";
const REQUEST: &str = "org.freedesktop.portal.Request";
const PROPS: &str = "org.freedesktop.DBus.Properties";
const INVALID: &str = "org.freedesktop.DBus.Error.InvalidArgs";
const UNKNOWN: &str = "org.freedesktop.DBus.Error.UnknownMethod";
const NOT_ALLOWED: &str = "org.freedesktop.portal.Error.NotAllowed";
const MAX_REQUESTS: usize = 8;
const MAX_FILE_REQUESTS: usize = 32;
const MAX_BODY: usize = 8192;

struct Authority<'p> {
    policy: &'p Policy,
    manifest: &'p Manifest,
    publisher: [u8; 32],
    stamp: PublisherStamp,
    open_uri: Option<SavedPortalGrant>,
    notifications: Option<SavedPortalGrant>,
    file_markers: files::MarkerSet,
    journal: crate::documents::read::recovery::RecoverySet<'p>,
}
impl Authority<'_> {
    fn current(&self) -> Result<()> {
        self.policy.validate_document_root()?;
        if !self.manifest.private_portal_enabled()
            || self.policy.system.is_some()
            || self.policy.host_administration
            || !self.policy.document_runtime
            || !self.policy.profile_contract.requires_native_local()
            || self.manifest.id != self.policy.app_id
            || (self.manifest.live_file_chooser_directory_write_v1()
                && (!self.policy.document_binding.is_profile_v2()
                    || !self
                        .policy
                        .requested
                        .contains(&Permission::DocumentFoldersWrite)))
        {
            return Err("private portal launch authority changed".into());
        }
        self.file_markers.validate(self.policy)?;
        self.journal.check()?;
        Ok(())
    }
    fn trusted(&self) -> Result<()> {
        self.current()?;
        drop(
            self.policy
                .selection_publisher_guard(&self.stamp, Some(&self.publisher))?,
        );
        self.current()
    }
    fn choose(
        &self,
        view: &LiveView,
        gate: &LiveMutationGate,
        fatal: &AtomicBool,
    ) -> Result<LiveGrant> {
        let cancel = gate.cancelled();
        self.trusted()?;
        if cancel.load(Ordering::Acquire) {
            return Err("request cancelled".into());
        }
        // Same checked per-build scope lock and publisher witness as the
        // ordinary workspace picker, but no persistent marker publication.
        let guard = self.policy.prepare_read_selection(
            Permission::DocumentFoldersWrite,
            self.manifest,
            &self.policy.digest,
            Some(&self.publisher),
        )?;
        let selected = view.select(&guard.label, self.policy.document_logical_root(), cancel)?;
        let current = || {
            self.current()?;
            guard.current(self.policy)
        };
        let authorize = || {
            if cancel.load(Ordering::Acquire) {
                return Err("request cancelled before grant".into());
            }
            guard.authorize(self.policy, Some(&self.publisher))
        };
        drop(authorize()?);
        view.commit(selected, gate, fatal, authorize, current, || {
            guard.authorize_reduction(self.policy, Some(&self.publisher))
        })
    }
}

pub struct Broker<'p> {
    authority: Authority<'p>,
    view: Option<LiveView>,
    files: files::FileViews,
    control: Option<(ControlEndpoint, Mutex<Option<mpsc::Receiver<Envelope>>>)>,
    bus: PrivateBus,
    settings: Option<settings::Settings<'p>>,
    fatal: AtomicBool,
}
impl<'p> Broker<'p> {
    pub(super) fn prepare(
        policy: &'p Policy,
        manifest: &'p Manifest,
        publisher: [u8; 32],
        settings_grant: Option<SavedPortalGrant>,
        uri_grant: Option<SavedPortalGrant>,
        notifications: Option<SavedPortalGrant>,
    ) -> Result<Self> {
        manifest.validate()?;
        let stamp = policy.with_captured_publisher(Some(&publisher), Ok)?;
        let authority = Authority {
            policy,
            manifest,
            publisher,
            stamp,
            open_uri: uri_grant,
            notifications,
            file_markers: files::MarkerSet::capture(policy, manifest)?,
            journal: crate::documents::read::recovery::RecoverySet::prepare(policy, manifest)?,
        };
        authority.trusted()?;
        let settings = settings_grant
            .map(|grant| settings::Settings::prepare(policy, manifest, publisher, grant))
            .transpose()?;
        let ctx = policy.consent_context()?;
        let exclusion = ctx
            .exclusion()
            .ok_or("missing acquired private portal profile")?;
        let view = if manifest.live_file_chooser_directory_write_v1() {
            let base = policy
                .document_binding
                .for_permission(Permission::DocumentFoldersWrite)?;
            Some(LiveView::prepare(
                base.id(),
                ctx,
                authority
                    .journal
                    .recipient(Permission::DocumentFoldersWrite)?,
            )?)
        } else {
            None
        };
        let files = files::FileViews::prepare(policy, manifest, &authority.journal)?;
        let control = manifest.live_file_chooser_files_v1().then(|| {
            let (endpoint, rx) = live_control::channel();
            (endpoint, Mutex::new(Some(rx)))
        });
        let bus = PrivateBus::start(exclusion)?;
        let this = Self {
            authority,
            view,
            files,
            control,
            bus,
            settings,
            fatal: AtomicBool::new(false),
        };
        this.recheck()?;
        Ok(this)
    }
    pub fn socket(&self) -> &File {
        self.bus.socket()
    }
    pub fn view(&self) -> Option<&File> {
        self.view.as_ref().map(LiveView::file)
    }
    pub fn read_view(&self) -> Option<&File> {
        self.files.read()
    }
    pub fn write_view(&self) -> Option<&File> {
        self.files.write()
    }
    /// Only the verified host supervisor gets this mailbox endpoint. It is
    /// activated once its matching lease and pinned control socket are ready.
    #[doc(hidden)]
    pub fn control_endpoint(&self) -> Option<ControlEndpoint> {
        self.control.as_ref().map(|(endpoint, _)| endpoint.clone())
    }
    /// The SAME live acquired profile object. Cloning its Arc never opens,
    /// duplicates or closes the POSIX snapshot-lease directory descriptor.
    #[doc(hidden)]
    pub fn control_profile(&self) -> Option<Arc<File>> {
        self.control.as_ref()?;
        self.authority.policy.profile.as_ref().map(Arc::clone)
    }

    /// Full host checks outside the launch's short publisher section.
    pub fn recheck(&self) -> Result<()> {
        self.authority.trusted()?;
        if let Some(view) = &self.view {
            view.recheck()?;
        }
        self.files.recheck()?;
        self.bus.recheck()
    }
    /// Held metadata only; caller may already hold publisher custody.
    pub fn recheck_metadata(&self) -> Result<()> {
        self.authority.current()?;
        if let Some(view) = &self.view {
            view.recheck_metadata()?;
        }
        self.files.recheck_metadata()?;
        self.bus.recheck_metadata()
    }
    /// Atomic-only liveness check for the runtime's owned-child supervisor.
    /// No new state observation or blocking portal IPC in its polling loop.
    pub fn check_serving(&self) -> Result<()> {
        if self.fatal.load(Ordering::Acquire) {
            return Err("live FileChooser broker no longer has confirmed grant authority".into());
        }
        Ok(())
    }
    /// Service readiness precedes outer sandbox spawn. The borrowed policy
    /// remains the original runtime authority; no reopen or duplicate of its
    /// leased directory. Scoped threads cannot outlive its supervision.
    pub fn serve<T>(&self, run: impl FnOnce() -> Result<T>) -> Result<T> {
        let stream = self.bus.connect()?;
        let control = self
            .control
            .as_ref()
            .map(|(endpoint, rx)| -> Result<_> {
                let receiver = rx
                    .lock()
                    .map_err(|_| "live control mailbox poisoned")?
                    .take()
                    .ok_or("live control service already consumed")?;
                Ok((endpoint.clone(), receiver))
            })
            .transpose()?;
        let stop = AtomicBool::new(false);
        let (tx, rx) = mpsc::sync_channel::<std::result::Result<(), String>>(1);
        let authority = &self.authority;
        let view = self.view.as_ref();
        let files = &self.files;
        let settings = self.settings.as_ref();
        let fatal = &self.fatal;
        self.authority.journal.start_serving();
        let result = thread::scope(|scope| {
            let stop = &stop;
            let settings_worker = settings.map(|s| scope.spawn(move || s.run_host(stop)));
            let service = scope.spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    service_thread(
                        stream,
                        authority,
                        ServiceViews {
                            view,
                            files,
                            settings,
                        },
                        control,
                        stop,
                        fatal,
                        tx,
                    )
                }));
                match result {
                    Ok(Ok(())) => Ok(()),
                    _ => {
                        fatal.store(true, Ordering::Release);
                        Err("live FileChooser service failed".to_owned())
                    }
                }
            });
            struct Stop<'a>(&'a AtomicBool);
            impl Drop for Stop<'_> {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::Release);
                }
            }
            let _stop = Stop(stop);
            let result = match rx.recv_timeout(Duration::from_secs(6)) {
                Ok(Ok(())) => run(),
                Ok(Err(e)) => Err(format!("live FileChooser service unavailable: {e}").into()),
                Err(_) => Err("live FileChooser service did not become ready".into()),
            };
            stop.store(true, Ordering::Release);
            let service_ok = matches!(service.join(), Ok(Ok(())));
            // Independent optional worker; it clears unavailable/stale
            // samples itself and never grants another portal capability.
            if let Some(worker) = settings_worker {
                let _ = worker.join();
            }
            if !service_ok && result.is_ok() {
                return Err("live FileChooser service failed; instance supervision ended".into());
            }
            result
        });
        // Reduce only this random recipient and never rely on automatic
        // portal expiration as proof. No successor instance reuses the ID.
        let files_clean = self.files.revoke_all().is_ok();
        if self
            .view
            .as_ref()
            .is_some_and(|view| view.revoke_all().is_err())
        {
            eprintln!(
                "live workspace cleanup not confirmed; instance recipient will not be reused"
            );
            if result.is_ok() {
                return Err("live workspace cleanup not confirmed".into());
            }
        }
        if !files_clean {
            eprintln!("live file cleanup not confirmed; instance recipients will not be reused");
            if result.is_ok() {
                return Err("live file cleanup not confirmed".into());
            }
        }
        if files_clean {
            self.authority.journal.finish()?;
        }
        result
    }
}

fn path_for(sender: &str, token: &str) -> Result<String> {
    if sender.len() < 2
        || sender.len() > 64
        || !sender.starts_with(':')
        || !sender[1..].bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || token.is_empty()
        || token.len() > 64
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err("invalid request identity or handle token".into());
    }
    Ok(format!(
        "{DESKTOP}/request/{}/{}",
        sender[1..].replace('.', "_"),
        token
    ))
}

const MAX_OPTIONS: usize = 8;
const MAX_FOLDER_HINT: usize = 4097; // at most 4096 filesystem bytes plus NUL

// An ordinary HashMap deserializer silently overwrites duplicate keys. Keep
// the exact allowed dictionary shape and reject ambiguous or unknown options
// before a request can reach the trusted picker. The outer body is bounded
// independently before deserializing any variant.
struct OpenOptions<const URI: bool = false, const FILES: bool = false>(
    HashMap<String, OwnedVariant>,
);
impl<const URI: bool, const FILES: bool> zbus::Type for OpenOptions<URI, FILES> {
    const SIGNATURE: &'static zbus::Signature =
        <HashMap<String, OwnedVariant> as zbus::Type>::SIGNATURE;
}
impl<'de, const URI: bool, const FILES: bool> serde::Deserialize<'de> for OpenOptions<URI, FILES> {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        use serde::de::{Error, MapAccess, Visitor};
        struct V<const URI: bool, const FILES: bool>;
        impl<'de, const URI: bool, const FILES: bool> Visitor<'de> for V<URI, FILES> {
            type Value = OpenOptions<URI, FILES>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("bounded unique private portal options")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<OpenOptions<URI, FILES>, A::Error> {
                let mut opts = HashMap::new();
                while let Some(key) = map.next_key::<&str>()? {
                    if opts.len() >= if FILES { 12 } else { MAX_OPTIONS }
                        || opts.contains_key(key)
                        || (URI
                            && !matches!(
                                key,
                                "handle_token" | "activation_token" | "ask" | "writable"
                            ))
                        || (!URI
                            && !matches!(
                                key,
                                "directory"
                                    | "multiple"
                                    | "modal"
                                    | "handle_token"
                                    | "filters"
                                    | "choices"
                                    | "current_folder"
                                    | "accept_label"
                            )
                            && !(FILES
                                && matches!(
                                    key,
                                    "writable"
                                        | "current_name"
                                        | "current_file"
                                        | "current_filter"
                                        | "files"
                                )))
                    {
                        return Err(A::Error::custom(
                            "unsupported or duplicate private portal option",
                        ));
                    }
                    opts.insert(key.to_owned(), map.next_value()?);
                }
                Ok(OpenOptions(opts))
            }
        }
        de.deserialize_map(V::<URI, FILES>)
    }
}

fn empty_array_hint(
    opts: &HashMap<String, OwnedVariant>,
    key: &str,
    signature: &zbus::Signature,
) -> Result<()> {
    if let Some(value) = opts.get(key) {
        let array = <&zbus::Array<'_>>::try_from(value)?;
        if array.signature() != signature || !array.is_empty() {
            return Err("unsupported nonempty or mistyped FileChooser filter/choice list".into());
        }
    }
    Ok(())
}

fn check_folder_hint(opts: &HashMap<String, OwnedVariant>) -> Result<()> {
    if let Some(value) = opts.get("current_folder") {
        let array = <&zbus::Array<'_>>::try_from(value)?;
        if array.signature() != &zbus::signature!("ay")
            || array.is_empty()
            || array.len() > MAX_FOLDER_HINT
        {
            return Err("invalid FileChooser current_folder hint".into());
        }
        let bytes = Vec::<u8>::try_from(value.try_clone()?)?;
        if !bytes
            .strip_suffix(&[0])
            .is_some_and(|path| !path.contains(&0))
        {
            return Err("FileChooser current_folder must be a NUL-terminated byte string".into());
        }
        // OpenFile specifies that this suggestion may be ignored. Never
        // decode it as a path, resolve it on the host, or forward it. Only
        // the independently chosen host directory can become a grant.
    }
    Ok(())
}

fn open_options(message: &Message) -> Result<String> {
    let body = message.body();
    if body.len() > MAX_BODY || body.signature() != &zbus::signature!("(ssa{sv})") {
        return Err("invalid FileChooser request signature or size".into());
    }
    body.validate()?;
    let (parent, title, OpenOptions(opts)): (String, String, OpenOptions) = body.deserialize()?;
    // Caller parent and title are bounded but never forwarded: the dialog
    // is labelled exclusively with trusted build and read/write authority.
    if parent.len() > 512 || title.len() > 512 {
        return Err("unsupported FileChooser options".into());
    }
    let option = |name: &str| -> Result<Option<bool>> {
        opts.get(name)
            .map(|v| bool::try_from(v).map_err(Into::into))
            .transpose()
    };
    if option("directory")? != Some(true) || option("multiple")? == Some(true) {
        return Err("only one explicitly selected directory is supported".into());
    }
    let _ = option("modal")?; // typed hint ignored, trusted picker owns modality
    // GTK sends an empty filter list even for ordinary directory selection.
    // Empty typed arrays express no requested filter or returned choice.
    // Nonempty filters/current_filter/choices are unsupported, not silently
    // discarded or simulated. See the FileChooser OpenFile specification.
    empty_array_hint(&opts, "filters", &zbus::signature!("a(sa(us))"))?;
    empty_array_hint(&opts, "choices", &zbus::signature!("a(ssa(ss)s)"))?;
    check_folder_hint(&opts)?;
    if let Some(label) = opts.get("accept_label")
        && !<&str>::try_from(label)?.is_empty()
    {
        // The accept button describes read/write/delete consent. A caller
        // cannot customize it. An empty label requests no customization.
        return Err("custom FileChooser accept labels are unsupported".into());
    }
    let token = String::try_from(
        opts.get("handle_token")
            .ok_or("missing handle token")?
            .try_clone()?,
    )?;
    if token.is_empty()
        || token.len() > 64
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err("invalid handle token".into());
    }
    Ok(token)
}

fn uri(uid: u32, path: &Path) -> Result<String> {
    uri_in(uid, "bundle-live-doc", path)
}
fn uri_in(uid: u32, root: &'static str, path: &Path) -> Result<String> {
    use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
    let relative = path.to_str().ok_or("invalid live document URI")?;
    let (id, name) = relative
        .split_once('/')
        .ok_or("invalid live document URI")?;
    crate::validate_existing_document_id(id)?;
    if name.contains('/') || crate::documents::writable::safe_basename(Path::new(name))? != name {
        return Err("invalid live document URI".into());
    }
    Ok(format!(
        "file:///run/user/{uid}/{root}/{id}/{}",
        utf8_percent_encode(name, NON_ALPHANUMERIC)
    ))
}

const INTRO_CHOOSER: &str = r#"<interface name="org.freedesktop.portal.FileChooser">"#;
const INTRO_OPEN: &str = r#"<method name="OpenFile"><arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="a{sv}" direction="in"/><arg type="o" direction="out"/></method>"#;
const INTRO_VERSION: &str = r#"<property name="version" type="u" access="read"/></interface>"#;

fn chooser_intro(open: bool, save: bool) -> String {
    if !open && !save {
        return String::new();
    }
    let mut intro = INTRO_CHOOSER.to_owned();
    if open {
        intro.push_str(INTRO_OPEN);
    }
    if save {
        intro.push_str(files::SAVE_METHOD);
    }
    intro.push_str(INTRO_VERSION);
    intro
}

const INTRO_REQUEST: &str = r#"<node><interface name="org.freedesktop.portal.Request"><method name="Close"/><signal name="Response"><arg type="u"/><arg type="a{sv}"/></signal></interface></node>"#;

struct Pending {
    sender: String,
    path: String,
    gate: Arc<LiveMutationGate>,
    is_uri: bool,
    closed: bool,
    closing: Option<Message>,
}
impl Pending {
    fn cancel(&mut self, fatal: &AtomicBool) {
        self.closed = true;
        if self.gate.cancel() && !self.is_uri {
            fatal.store(true, Ordering::Release);
        }
    }
}
impl Drop for Pending {
    fn drop(&mut self) {
        self.gate.cancel();
    }
}

enum Grant {
    Directory(LiveGrant),
    Files(files::FileGrant),
}
enum Outcome {
    Success(Grant, Vec<String>),
    Uri(u32),
    Cancelled,
    Failed,
    Fatal,
}

fn fatal_reduction(
    fatal: &AtomicBool,
    reduce_exact_newest: impl FnOnce() -> Result<()>,
) -> Outcome {
    // Names alone cannot revoke already-open file descriptions. Stop the
    // affected instance even if reducing the newest grant is successful.
    fatal.store(true, Ordering::Release);
    let _ = reduce_exact_newest();
    Outcome::Fatal
}
fn rollback_fatal(view: &LiveView, grant: LiveGrant, fatal: &AtomicBool) -> Outcome {
    fatal_reduction(fatal, || view.revoke_grant(grant))
}
fn rollback_any(
    view: Option<&LiveView>,
    files: &files::FileViews,
    grant: Grant,
    fatal: &AtomicBool,
) -> Outcome {
    fatal_reduction(fatal, || match grant {
        Grant::Directory(grant) => view
            .ok_or("missing live workspace view")?
            .revoke_grant(grant),
        Grant::Files(grant) => files.revoke_grant(grant),
    })
}
fn choose(
    authority: &Authority<'_>,
    view: &LiveView,
    gate: &LiveMutationGate,
    fatal: &AtomicBool,
) -> Outcome {
    match authority.choose(view, gate, fatal) {
        Ok(grant)
            if gate.finish_export(true).is_err() || gate.cancelled().load(Ordering::Acquire) =>
        {
            rollback_fatal(view, grant, fatal)
        }
        Ok(grant) => match uri(unsafe { libc::geteuid() }, grant.relative_path()) {
            Ok(uri) => Outcome::Success(Grant::Directory(grant), vec![uri]),
            Err(_) => rollback_fatal(view, grant, fatal),
        },
        Err(e) if e.is::<UncertainLiveGrant>() => {
            fatal.store(true, Ordering::Release);
            Outcome::Fatal
        }
        Err(e) if e.is::<PickerCancelled>() || gate.cancelled().load(Ordering::Acquire) => {
            Outcome::Cancelled
        }
        Err(_) => {
            eprintln!("live workspace selection or grant rejected");
            Outcome::Failed
        }
    }
}

/// All private-bus traffic is bounded, including malicious or stuck local
/// clients that cannot force the native supervisor to wait indefinitely.
async fn bounded<T>(f: impl std::future::Future<Output = zbus::Result<T>>) -> Result<T> {
    Ok(tokio::time::timeout(Duration::from_secs(3), f).await??)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Complete {
    Deliver,
    Rollback,
    AcknowledgeClose,
    Reject,
    Cancel,
    Fatal,
}
fn completion(closed: bool, newly_granted: bool, was_cancelled: bool, fatal: bool) -> Complete {
    if fatal {
        Complete::Fatal
    } else if closed && newly_granted {
        Complete::Rollback
    } else if closed {
        Complete::AcknowledgeClose
    } else if newly_granted {
        Complete::Deliver
    } else if was_cancelled {
        Complete::Cancel
    } else {
        Complete::Reject
    }
}

struct ServiceViews<'a> {
    view: Option<&'a LiveView>,
    files: &'a files::FileViews,
    settings: Option<&'a settings::Settings<'a>>,
}

fn service_thread(
    stream: UnixStream,
    authority: &Authority<'_>,
    ServiceViews {
        view,
        files,
        settings,
    }: ServiceViews<'_>,
    control: Option<(ControlEndpoint, mpsc::Receiver<Envelope>)>,
    stop: &AtomicBool,
    fatal: &AtomicBool,
    ready: mpsc::SyncSender<std::result::Result<(), String>>,
) -> Result<()> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    // Retain the worker-result channel outside the private bus event loop.
    // If Close or service failure stops the loop while a committed result
    // was queued, the exact receipt must not be lost before reduction.
    let (tx, rx) = mpsc::channel::<Outcome>();
    let notification_done = AtomicBool::new(false);
    let result = thread::scope(|scope| {
        let (notification_tx, notification_rx) = mpsc::sync_channel(notification::PIPELINE);
        let (reply_tx, reply_rx) = mpsc::sync_channel(notification::PIPELINE);
        let ending = &notification_done;
        let worker = authority.notifications.is_some().then(|| {
            scope.spawn(move || {
                notification::worker(authority, notification_rx, reply_tx, stop, ending)
            })
        });
        let outcome = rt.block_on(async {
            let (conn, mut messages) = match tokio::time::timeout(Duration::from_secs(4), async {
                let conn = zbus::connection::Builder::unix_stream(stream)
                    .auth_mechanism(zbus::connection::AuthMechanism::External)
                    .max_queued(NonZeroUsize::new(16).unwrap()).method_timeout(Duration::from_secs(3)).build().await?;
                let messages = MessageStream::from(&conn);
                // zbus's default ALLOW_REPLACEMENT is not acceptable here.
                let own = conn.request_name_with_flags(SERVICE, zbus::fdo::RequestNameFlags::DO_NOT_QUEUE).await?;
                if own != zbus::fdo::RequestNameReply::PrimaryOwner { return Err(zbus::Error::NameTaken); }
                conn.call_method(Some("org.freedesktop.DBus"), "/org/freedesktop/DBus", Some("org.freedesktop.DBus"), "AddMatch", &"type='signal',sender='org.freedesktop.DBus',interface='org.freedesktop.DBus',member='NameOwnerChanged'").await?;
                Ok::<_, zbus::Error>((conn, messages))
            }).await {
                Ok(Ok(pair)) => { let _ = ready.send(Ok(())); pair },
                _ => { let _ = ready.send(Err("private bus service registration failed".to_owned())); return Err("private bus service registration failed".into()); }
            };
            let mut notification_pending = std::collections::VecDeque::new();
            let mut seen = HashSet::new();
            let request_limit = if authority.manifest.live_file_chooser_files_v1() { MAX_FILE_REQUESTS } else { MAX_REQUESTS };
            let mut pending: Option<Pending> = None;
            // The ledger has one owner. A host review/withdraw worker takes
            // it out of the event loop; while unavailable we admit no new
            // picker mutation. Host calls never block this Tokio runtime.
            let mut ledger=Some(files::Ledger::default());
            let (control_tx,control_rx)=mpsc::channel::<files::Ledger>();
            let mut last_check = std::time::Instant::now();
            let mut last_settings = settings.map_or_else(settings::Values::new, settings::Settings::initial_values);
            while !stop.load(Ordering::Acquire) {
                let answer = match reply_rx.try_recv() {
                    Ok(reply) => Some(reply),
                    Err(mpsc::TryRecvError::Empty) => None,
                    Err(mpsc::TryRecvError::Disconnected) => Some(Err((NOT_ALLOWED,"notification worker unavailable"))),
                };
                if let Some(answer) = answer && let Some(msg) = notification_pending.pop_front() {
                    notification::reply(&conn, &msg, answer).await?;
                }
                if let Ok(returned)=control_rx.try_recv()
                    && ledger.replace(returned).is_some(){return Err("duplicate live control ledger".into());}
                if fatal.load(Ordering::Acquire) { return Err("uncertain live grant; terminating instance".into()); }
                if let Some((endpoint,requests))=control.as_ref() && let Ok(envelope)=requests.try_recv() {
                    if !endpoint.active() || pending.is_some() || ledger.is_none() {
                        let _=envelope.reply.try_send(ControlReply::blocked());
                    } else {
                        let mut owned=ledger.take().expect("available live ledger");
                        let returned=control_tx.clone();
                        scope.spawn(move || {
                            let is_revoke=matches!(&envelope.request, live_control::ControlRequest::Revoke{..});
                            let answer=match std::panic::catch_unwind(std::panic::AssertUnwindSafe(||owned.handle(files,envelope.request,fatal))) {
                                Ok(reply)=>Some(reply),
                                Err(_) if !is_revoke=>{
                                    // A failed passive observation is not an
                                    // instruction to close the editor.
                                    owned.invalidate_review();
                                    Some(ControlReply::blocked())
                                },
                                // The caller gets transport uncertainty, not
                                // fabricated evidence of attempted mutation.
                                Err(_)=>{fatal.store(true,Ordering::Release);None}
                            };
                            // Return custody before answering so the very
                            // next inspected request can use its review token.
                            if returned.send(owned).is_err(){fatal.store(true,Ordering::Release);}
                            if let Some(reply)=answer{let _=envelope.reply.try_send(reply);}
                        });
                    }
                }
                // The marker witness is never recaptured. It is checked
                // independently of app requests; a changed exact marker
                // terminates this instance, not just its next chooser call.
                if authority.manifest.live_file_chooser_files_v1() && last_check.elapsed() >= Duration::from_millis(500) {
                    authority.current()?;
                    files.recheck_metadata()?;
                    last_check = std::time::Instant::now();
                }
                if let Ok(outcome) = rx.try_recv() {
                    let Some(p) = pending.take() else { return Err("unexpected live selection worker result".into()); };
                    if let Outcome::Uri(code) = outcome {
                        if !p.is_uri { return Err("invalid private portal completion".into()); }
                        if p.closed {
                            if let Some(close) = p.closing.as_ref() { bounded(conn.reply(&close.header(), &())).await?; }
                        } else {
                            bounded(conn.emit_signal(Some(p.sender.as_str()), p.path.as_str(), REQUEST, "Response",
                                &(code, HashMap::<&str,Variant<'_>>::new()))).await?;
                        }
                        continue;
                    }
                    let action = completion(p.closed, matches!(outcome, Outcome::Success(..)), matches!(outcome, Outcome::Cancelled), matches!(outcome, Outcome::Fatal));
                    match (action, outcome) {
                        (Complete::Rollback, Outcome::Success(grant, _)) => {
                            // Close raced a confirmed AddFull. Never acknowledge
                            // a safe cancellation; reduce exactly the newest
                            // ID and terminate the instance to close open FDs.
                            fatal.store(true, Ordering::Release);
                            scope.spawn(move || { let _ = rollback_any(view, files, grant, fatal); });
                            return Err("Close raced live grant; terminating instance".into());
                        }
                        (Complete::AcknowledgeClose, _) => {
                            if let Some(close) = p.closing.as_ref() {
                                bounded(conn.reply(&close.header(), &())).await?;
                            }
                        }
                        (Complete::Deliver, Outcome::Success(grant, uris)) => {
                            // No stale success after the exact launch marker
                            // or trust has changed while the worker completed.
                            let current = match &grant {
                                Grant::Directory(_) => Ok(()),
                                Grant::Files(g) if control.as_ref().is_some_and(|(endpoint,_)|endpoint.active()) => authority.file_current(g.scope()).and_then(|_| authority.trusted()),
                                Grant::Files(_) => Err("live review endpoint unavailable".into()),
                            };
                            let tokens=match &grant {
                                Grant::Directory(_)=>Ok(Vec::new()),
                                Grant::Files(g)=>ledger.as_mut().ok_or_else(|| -> Box<dyn std::error::Error> {"live grant ledger unavailable".into()}).and_then(|l|l.prepare(g)),
                            };
                            if current.is_err() || tokens.is_err() || p.gate.deliver().is_err() {
                                fatal.store(true, Ordering::Release);
                                scope.spawn(move || { let _ = rollback_any(view, files, grant, fatal); });
                                return Err("live request cancelled at response boundary".into());
                            }
                            let fields = HashMap::from([("uris", Variant::from(uris))]);
                            let response = bounded(conn.emit_signal(Some(p.sender.as_str()), p.path.as_str(), REQUEST, "Response", &(0u32, fields))).await;
                            if response.is_err() {
                                // Ambiguous delivery: reduce the precise new
                                // grant and terminate if the bus is unusable.
                                fatal.store(true, Ordering::Release);
                                scope.spawn(move || { let _ = rollback_any(view, files, grant, fatal); });
                                return Err("live FileChooser response delivery not confirmed".into());
                            }
                            if let Grant::Files(grant)=grant {
                                // A confirmed successful response is the only
                                // route from selection receipt into inventory.
                                if ledger.as_mut().ok_or("missing live grant ledger")?.commit(grant,tokens?) .is_err() {
                                    fatal.store(true,Ordering::Release);
                                    return Err("live file receipt could not be retained".into());
                                }
                            }
                        }
                        (Complete::Cancel | Complete::Reject, _) => {
                            let code = if action == Complete::Cancel { 1u32 } else { 2u32 };
                            bounded(conn.emit_signal(Some(p.sender.as_str()), p.path.as_str(), REQUEST, "Response", &(code, HashMap::<&str,Variant<'_>>::new()))).await?;
                        }
                        (Complete::Fatal, _) => { fatal.store(true, Ordering::Release); return Err("uncertain live grant; terminating instance".into()); }
                        _ => { fatal.store(true, Ordering::Release); return Err("invalid live completion state".into()); }
                    }
                }
                if let Some(settings) = settings {
                    settings.emit_changes(&conn, &mut last_settings).await?;
                }
                let msg = match tokio::time::timeout(Duration::from_millis(40), messages.next()).await {
                    Ok(Some(msg)) => msg?, Ok(None) => return Err("private FileChooser connection closed".into()), Err(_) => continue,
                };
                let h = msg.header();
                if msg.message_type() == Type::Signal {
                    if h.sender().is_some_and(|s| s.as_str() == "org.freedesktop.DBus")
                        && h.path().is_some_and(|p| p.as_str() == "/org/freedesktop/DBus")
                        && h.interface().is_some_and(|i| i.as_str() == "org.freedesktop.DBus")
                        && h.member().is_some_and(|m| m.as_str() == "NameOwnerChanged")
                        && msg.body().len() <= 512
                        && let Ok((name, old, new)) = msg.body().deserialize::<(String,String,String)>()
                        && let Some(p) = pending.as_mut()
                        && old == p.sender && name == p.sender && new.is_empty() {
                        p.cancel(fatal);
                        p.closing = None;
                    }
                    continue;
                }
                if msg.message_type() != Type::MethodCall { continue; }
                if notification::handle(authority, &conn, &msg, &notification_tx, &mut notification_pending).await? { continue; }
                if h.primary().flags().contains(Flags::NO_REPLY_EXPECTED) { continue; }
                let Some(sender) = h.sender().map(|s| s.as_str()) else { continue; };
                let path = h.path().map(|p| p.as_str()).unwrap_or("");
                let interface = h.interface().map(|i| i.as_str()).unwrap_or("");
                let member = h.member().map(|m| m.as_str()).unwrap_or("");
                if settings::handle(settings, &conn, &msg).await? { continue; }
                if path == DESKTOP && interface == open_uri::INTERFACE && member == "OpenURI" {
                    if pending.is_some() || ledger.is_none() || seen.len() >= request_limit || !authority.uri_authorized() {
                        bounded(conn.reply_error(&h, NOT_ALLOWED, &"HTTPS portal unavailable or not independently authorized")).await?; continue;
                    }
                    let Ok(request) = open_uri::parse(&msg, sender) else {
                        bounded(conn.reply_error(&h, INVALID, &"unsupported HTTPS destination or OpenURI options")).await?; continue;
                    };
                    let req = request.path.clone();
                    if !seen.insert(req.clone()) { bounded(conn.reply_error(&h, INVALID, &"request handle already used")).await?; continue; }
                    let handle = OwnedObjectPath::try_from(req.as_str())?;
                    bounded(conn.reply(&h, &handle)).await?;
                    let gate = Arc::new(LiveMutationGate::new());
                    pending = Some(Pending {sender: sender.to_owned(), path: req, gate: Arc::clone(&gate), closed: false, closing: None, is_uri: true});
                    let tx = tx.clone();
                    scope.spawn(move || {
                        let code = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| authority.open_uri(request, &gate))).ok().and_then(|r| r.ok()).filter(|v| *v <= 2).unwrap_or(2);
                        let _ = tx.send(Outcome::Uri(code));
                    });
                    continue;
                }
                if path == DESKTOP && interface == CHOOSER && authority.manifest.live_file_chooser_files_v1() && matches!(member, "OpenFile" | "SaveFile" | "SaveFiles") {
                    // The application may call immediately at exec. The
                    // existing registry deliberately publishes only after
                    // bwrap spawn; wait a short bounded time for its actual
                    // host endpoint, never export while it is absent.
                    let ready=if let Some((endpoint,_))=control.as_ref() {
                        tokio::time::timeout(Duration::from_secs(3),async {
                            while !endpoint.active() && !endpoint.closed() && !fatal.load(Ordering::Acquire) && !stop.load(Ordering::Acquire) {
                                tokio::time::sleep(Duration::from_millis(20)).await;
                            }
                            endpoint.active()
                        }).await.unwrap_or(false)
                    }else{false};
                    if !ready {
                        bounded(conn.reply_error(&h, NOT_ALLOWED, &"live file review endpoint unavailable")).await?;
                        continue;
                    }
                    let endpoint=control.as_ref().ok_or("missing live review endpoint")?.0.clone();
                    if pending.is_some() || ledger.is_none() || seen.len() >= request_limit {
                        bounded(conn.reply_error(&h, NOT_ALLOWED, &"one pending request or instance request quota exceeded")).await?; continue;
                    }
                    let Ok(request) = files::parse(&msg, sender) else {
                        bounded(conn.reply_error(&h, INVALID, &"unsupported live file chooser operation or hints")).await?; continue;
                    };
                    if !files.supports(&request) {
                        bounded(conn.reply_error(&h, NOT_ALLOWED, &"file chooser scope not declared")).await?; continue;
                    }
                    let req = request.path.clone();
                    if !seen.insert(req.clone()) { bounded(conn.reply_error(&h, INVALID, &"request handle already used")).await?; continue; }
                    ledger.as_mut().expect("available live ledger").invalidate_review();
                    let handle = OwnedObjectPath::try_from(req.as_str())?;
                    bounded(conn.reply(&h, &handle)).await?;
                    let lane=if member=="OpenFile" {Permission::Documents}else{Permission::DocumentsWrite};
                    let gate = Arc::new(LiveMutationGate::journaled(authority.journal.recipient(lane)?.dispatch()));
                    pending = Some(Pending {sender: sender.to_owned(), path: req, gate: Arc::clone(&gate), closed: false, closing: None, is_uri: false});
                    let tx = tx.clone();
                    scope.spawn(move || {
                        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| files.choose(authority, request, &endpoint, &gate, fatal))).unwrap_or_else(|_| {
                            fatal.store(true, Ordering::Release);
                            Outcome::Fatal
                        });
                        // Verified grants settled in the worker. A cancelled premark
                        // may also settle if this worker never began dispatch.
                        let outcome=if gate.finish_export(false).is_err() {
                            fatal.store(true,Ordering::Release);Outcome::Fatal
                        }else{outcome};
                        let _ = tx.send(outcome);
                    });
                    continue;
                }
                if path == DESKTOP && interface == CHOOSER && member == "OpenFile" && let Some(view) = view {
                    if pending.is_some() || ledger.is_none() || seen.len() >= request_limit {
                        bounded(conn.reply_error(&h, NOT_ALLOWED, &"one pending request or instance request quota exceeded")).await?;
                        continue;
                    }
                    let req = open_options(&msg).and_then(|token| path_for(sender, &token));
                    let Ok(req) = req else { bounded(conn.reply_error(&h, INVALID, &"expected single directory=true, handle_token and supported options only")).await?; continue; };
                    if !seen.insert(req.clone()) { bounded(conn.reply_error(&h, INVALID, &"request handle already used")).await?; continue; }
                    let handle = OwnedObjectPath::try_from(req.as_str())?;
                    bounded(conn.reply(&h, &handle)).await?;
                    let gate = Arc::new(LiveMutationGate::journaled(authority.journal.recipient(Permission::DocumentFoldersWrite)?.dispatch()));
                    pending = Some(Pending { sender: sender.to_owned(), path: req, gate: Arc::clone(&gate), closed: false, closing: None, is_uri: false });
                    let tx = tx.clone();
                    scope.spawn(move || {
                        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| choose(authority, view, &gate, fatal)));
                        let outcome = match result { Ok(outcome) => outcome, Err(_) => { fatal.store(true, Ordering::Release); Outcome::Fatal } };
                        // Verified grants settled in the worker. A cancelled premark
                        // may also settle if this worker never began dispatch.
                        let outcome=if gate.finish_export(false).is_err() {
                            fatal.store(true,Ordering::Release);Outcome::Fatal
                        }else{outcome};
                        let _ = tx.send(outcome);
                    });
                    continue;
                }
                if interface == REQUEST && member == "Close" {
                    if let Some(p) = pending.as_mut()
                        && path == p.path && sender == p.sender && msg.body().is_empty() && !p.closed {
                        if p.is_uri && !p.gate.try_cancel_before_dispatch() {
                            bounded(conn.reply_error(&h, NOT_ALLOWED, &"host handoff already committed; cannot promise cancellation")).await?;
                            continue;
                        }
                        p.cancel(fatal);
                        p.closing = Some(msg.clone());
                        continue;
                    }
                    bounded(conn.reply_error(&h, NOT_ALLOWED, &"no matching pending request owned by this caller")).await?;
                    continue;
                }
                if path == DESKTOP && interface == PROPS && msg.body().len() <= MAX_BODY {
                    if authority.manifest.open_uri_https() && open_uri::property(&conn, &msg, authority.uri_authorized()).await? {continue;}
                    if authority.manifest.live_file_chooser_enabled() && member == "Get" && msg.body().deserialize::<(String,String)>().is_ok_and(|(i,p)| i == CHOOSER && p == "version") {
                        bounded(conn.reply(&h, &Variant::from(3u32))).await?; continue;
                    }
                    if authority.manifest.live_file_chooser_enabled() && member == "GetAll" && msg.body().deserialize::<String>().is_ok_and(|i| i == CHOOSER) {
                        bounded(conn.reply(&h, &HashMap::from([("version", Variant::from(3u32))]))).await?; continue;
                    }
                }
                if interface == "org.freedesktop.DBus.Introspectable" && member == "Introspect" && msg.body().is_empty() {
                    if path == DESKTOP {
                        let mut intro = String::from("<node>");
                        intro.push_str(&chooser_intro(view.is_some() || files.read().is_some(), files.write().is_some()));
                        if settings.is_some_and(settings::Settings::authorized) { intro.push_str(settings::INTRO); }
                        if authority.uri_authorized() { intro.push_str(open_uri::INTRO); }
                        if authority.notification_authorized() { intro.push_str(notification::INTRO); }
                        intro.push_str("</node>");
                        bounded(conn.reply(&h, &intro)).await?;
                        continue;
                    }
                    if pending.as_ref().is_some_and(|p| p.path == path && p.sender == sender) {
                        bounded(conn.reply(&h, &INTRO_REQUEST)).await?; continue;
                    }
                }
                if path == DESKTOP && interface == "org.freedesktop.DBus.Peer" && member == "Ping" && msg.body().is_empty() {
                    bounded(conn.reply(&h, &())).await?; continue;
                }
                bounded(conn.reply_error(&h, UNKNOWN, &"unsupported private portal method")).await?;
            }
            // Pending's Drop cancels the host picker even when connection fails.
            Ok(())
        });
        if outcome.is_err() && !stop.load(Ordering::Acquire) {
            fatal.store(true, Ordering::Release);
        }
        notification_done.store(true, Ordering::Release);
        drop(notification_tx);
        if let Some(worker) = worker {
            worker.join().map_err(|_| "notification worker failed")??;
        }
        outcome
    });
    rt.shutdown_background();
    // Scoped workers have joined. The private event loop may have stopped
    // before seeing its final success result, e.g. at a raced Close.
    while let Ok(outcome) = rx.try_recv() {
        if let Outcome::Success(grant, _) = outcome {
            let _ = rollback_any(view, files, grant, fatal);
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request(opts: HashMap<&str, Variant<'_>>) -> Message {
        Message::method_call(DESKTOP, "OpenFile")
            .interface(CHOOSER)
            .build(&("untrusted-parent", "untrusted-title", opts))
            .unwrap()
    }
    #[test]
    fn file_chooser_introspection_never_advertises_other_lane() {
        for read in [false, true] {
            assert!(!chooser_intro(read, false).contains(r#"name="SaveFiles""#));
            assert!(chooser_intro(read, true).contains(r#"name="SaveFiles""#));
        }
        assert!(chooser_intro(true, false).contains("OpenFile"));
        assert!(!chooser_intro(true, false).contains("SaveFile"));
        assert!(!chooser_intro(false, true).contains("OpenFile"));
        assert!(chooser_intro(false, true).contains("SaveFile"));
        assert!(chooser_intro(true, true).contains("OpenFile"));
        assert!(chooser_intro(true, true).contains("SaveFile"));
        assert!(chooser_intro(false, false).is_empty());
    }
    #[test]
    fn narrow_open_options_and_request_paths() {
        let good = HashMap::from([
            ("directory", Variant::from(true)),
            ("handle_token", Variant::from("request_1")),
        ]);
        assert_eq!(open_options(&request(good)).unwrap(), "request_1");
        for (key, value) in [
            ("directory", Variant::from(false)),
            ("multiple", Variant::from(true)),
            ("current_folder", Variant::from("/not-forwarded")),
            ("handle_token", Variant::from("bad/handle")),
            ("modal", Variant::from("invalid")),
        ] {
            let mut opts = HashMap::from([
                ("directory", Variant::from(true)),
                ("handle_token", Variant::from("request_1")),
            ]);
            opts.insert(key, value);
            assert!(open_options(&request(opts)).is_err(), "{key}");
        }
        assert!(open_options(&request(HashMap::new())).is_err());
        assert_eq!(
            path_for(":1.42", "ok").unwrap(),
            "/org/freedesktop/portal/desktop/request/1_42/ok"
        );
        assert!(path_for("org.untrusted", "ok").is_err());
        assert!(path_for(":1.42", "/not-an-id").is_err());
    }
    #[test]
    fn live_file_chooser_gtk_and_qt_directory_request_shapes() {
        // GTK FileChooserNative emits all four base options and an empty
        // a(sa(us)) filter array even when no file filters are configured.
        // Qt's portal platform theme sends the base options and may add
        // the NUL-terminated, filesystem-encoded current_folder byte array.
        type Filter = (String, Vec<(u32, String)>);
        type Choice = (String, String, Vec<(String, String)>, String);
        let gtk = HashMap::from([
            ("handle_token", Variant::from("gtk_42")),
            ("directory", Variant::from(true)),
            ("multiple", Variant::from(false)),
            ("modal", Variant::from(true)),
            ("filters", Variant::from(Vec::<Filter>::new())),
        ]);
        assert_eq!(open_options(&request(gtk)).unwrap(), "gtk_42");
        let qt = HashMap::from([
            ("handle_token", Variant::from("qt42")),
            ("directory", Variant::from(true)),
            ("multiple", Variant::from(false)),
            ("modal", Variant::from(false)),
            (
                "current_folder",
                Variant::from(b"/sandbox/project\0".to_vec()),
            ),
        ]);
        assert_eq!(open_options(&request(qt)).unwrap(), "qt42");
        // All eight allowed options may appear. Bytes are a nonauthorizing
        // hint, not a UTF-8 path to be resolved; non-UTF-8 is valid here.
        let all = HashMap::from([
            ("directory", Variant::from(true)),
            ("handle_token", Variant::from("all_42")),
            ("multiple", Variant::from(false)),
            ("modal", Variant::from(true)),
            ("filters", Variant::from(Vec::<Filter>::new())),
            ("choices", Variant::from(Vec::<Choice>::new())),
            ("current_folder", Variant::from(vec![b'/', 0xff, 0])),
            ("accept_label", Variant::from("")),
        ]);
        assert_eq!(open_options(&request(all)).unwrap(), "all_42");
    }

    #[test]
    fn live_file_chooser_rejects_unsupported_semantics_and_invalid_hints() {
        let nonempty_filter = Variant::from(vec![("Text", vec![(0u32, "*.txt")])]);
        let nonempty_choice =
            Variant::from(vec![("option", "Option", vec![("yes", "Yes")], "yes")]);
        let mut too_long = vec![b'a'; MAX_FOLDER_HINT];
        too_long.push(0);
        for (key, value) in [
            ("filters", nonempty_filter),
            ("filters", Variant::from(Vec::<String>::new())),
            ("choices", nonempty_choice),
            ("choices", Variant::from(Vec::<String>::new())),
            ("current_filter", Variant::new(("All", vec![(0u32, "*")]))),
            (
                "current_folder",
                Variant::from(b"/missing/terminator".to_vec()),
            ),
            (
                "current_folder",
                Variant::from(b"/embedded\0nul\0".to_vec()),
            ),
            ("current_folder", Variant::from(Vec::<u8>::new())),
            ("current_folder", Variant::from(too_long)),
            ("current_folder", Variant::from(vec![0u32])),
            ("accept_label", Variant::from("Custom approval")),
            ("accept_label", Variant::from(true)),
            ("cancel_label", Variant::from("Custom cancel")),
        ] {
            let mut opts = HashMap::from([
                ("directory", Variant::from(true)),
                ("handle_token", Variant::from("request_1")),
            ]);
            opts.insert(key, value);
            assert!(open_options(&request(opts)).is_err(), "{key}");
        }
    }

    #[test]
    fn live_file_chooser_does_not_overwrite_duplicate_options() {
        struct Duplicate;
        impl zbus::Type for Duplicate {
            const SIGNATURE: &'static zbus::Signature = <OpenOptions as zbus::Type>::SIGNATURE;
        }
        impl serde::Serialize for Duplicate {
            fn serialize<S: serde::Serializer>(
                &self,
                s: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                use serde::ser::SerializeMap;
                let mut m = s.serialize_map(Some(3))?;
                m.serialize_entry("directory", &Variant::from(false))?;
                m.serialize_entry("directory", &Variant::from(true))?;
                m.serialize_entry("handle_token", &Variant::from("duplicate"))?;
                m.end()
            }
        }
        let message = Message::method_call(DESKTOP, "OpenFile")
            .interface(CHOOSER)
            .build(&("", "", Duplicate))
            .unwrap();
        assert!(open_options(&message).is_err());
    }
    #[test]
    fn only_virtual_uri_and_cancellation_state() {
        assert_eq!(
            uri(1000, Path::new("id/Project fixture")).unwrap(),
            "file:///run/user/1000/bundle-live-doc/id/Project%20fixture"
        );
        for bad in [
            "/home/user/project",
            "id/../project",
            "../project",
            "id/.hidden",
        ] {
            assert!(uri(1000, Path::new(bad)).is_err());
        }
        let gate = Arc::new(LiveMutationGate::new());
        let p = Pending {
            is_uri: false,
            sender: ":1.42".to_owned(),
            path: "/valid".to_owned(),
            gate: Arc::clone(&gate),
            closed: false,
            closing: None,
        };
        drop(p);
        assert!(gate.cancelled().load(Ordering::Acquire));
    }
    #[test]
    fn live_file_chooser_failed_new_grant_stops_even_with_exact_mock_rollback() {
        let fatal = AtomicBool::new(false);
        let mut entries = std::collections::BTreeSet::from(["prior", "new"]);
        assert_eq!(completion(true, true, false, false), Complete::Rollback);
        assert!(matches!(
            fatal_reduction(&fatal, || {
                // Supervisor must already be told to stop, not only after a
                // potentially stalled reduction. Remove only the new receipt.
                assert!(fatal.load(Ordering::Acquire));
                assert!(entries.remove("new"));
                Ok(())
            }),
            Outcome::Fatal
        ));
        assert_eq!(entries, std::collections::BTreeSet::from(["prior"]));
        fatal.store(false, Ordering::Release);
        assert!(matches!(
            fatal_reduction(&fatal, || Err("unconfirmed mock rollback".into())),
            Outcome::Fatal
        ));
        assert!(fatal.load(Ordering::Acquire));
        assert_eq!(
            completion(true, false, true, false),
            Complete::AcknowledgeClose
        );
        assert_eq!(completion(false, true, false, false), Complete::Deliver);
        assert_eq!(completion(false, false, false, true), Complete::Fatal);
    }
}
