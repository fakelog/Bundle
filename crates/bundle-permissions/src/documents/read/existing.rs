//! Read-only attestation of an existing exact-recipient document grant.
//! No source selection, host path open, AddFull, or rollback authority.
use super::{
    SHORT, Session, bus, check_recipient, filesystem, pin_entry, pin_recipient_view, printable_id,
    verified_mount,
};
use bundle_core::Result;
use std::{
    fs::File,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

/// The same printable opaque ID grammar used by the existing portal inventory.
pub fn validate_existing_document_id(id: &str) -> Result<()> {
    if !printable_id(id) {
        return Err("invalid portal document ID".into());
    }
    Ok(())
}

struct Observation {
    host: PathBuf,
    relative: PathBuf,
    view: File,
    file: File,
}

async fn capture(session: &Session, app: &str, id: &str) -> Result<Observation> {
    // read_location checks exact List/Info bytes, exact read rights and a
    // normalized host name with a safe final basename. Never open that name.
    let (host, relative) = session
        .read_location(app, id, &session.list(app).await?)
        .await?;
    let mount = verified_mount(&session.conn, &session.owner).await?;
    let recipient = app.to_owned();
    let rel = relative.clone();
    let mount_for_pin = mount.clone();
    let (view, file) = filesystem(move || {
        let view = pin_recipient_view(&mount_for_pin, &recipient)?;
        let file = pin_entry(&view, &rel)?;
        Ok((view, file))
    })
    .await?;
    // Check the metadata again after FUSE IO. Only take this observation if
    // the exact selected grant and the advertised mount remain confirmed.
    let (host_now, relative_now) = session
        .read_location(app, id, &session.list(app).await?)
        .await?;
    if host.as_os_str() != host_now.as_os_str()
        || relative.as_os_str() != relative_now.as_os_str()
        || verified_mount(&session.conn, &session.owner)
            .await?
            .as_os_str()
            != mount.as_os_str()
    {
        return Err("existing document changed during observation".into());
    }
    session.current().await?;
    Ok(Observation {
        host,
        relative,
        view,
        file,
    })
}

// Private receipt contains only the observed virtual entry and service epoch.
// Host path bytes stay here solely for exact metadata comparison.
pub(crate) struct Existing {
    app: String,
    id: String,
    owner: String,
    bus_id: String,
    initial: Observation,
}

impl Existing {
    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    pub(crate) fn relative_path(&self) -> &Path {
        &self.initial.relative
    }

    pub(crate) fn pins(&self) -> Result<(File, File)> {
        Ok((
            self.initial.view.try_clone()?,
            self.initial.file.try_clone()?,
        ))
    }

    /// Repeat the read-only observation on the same bus/service, then require
    /// both the original FUSE directory and virtual file identities.
    pub(crate) fn launch_view(&self) -> Result<(File, File)> {
        bus::run(SHORT, async {
            let session = Session::open().await?;
            if session.owner != self.owner || session.bus_id != self.bus_id {
                return Err("documents portal session changed".into());
            }
            let current = capture(&session, &self.app, &self.id).await?;
            if current.host.as_os_str() != self.initial.host.as_os_str()
                || current.relative.as_os_str() != self.initial.relative.as_os_str()
            {
                return Err("existing document location changed".into());
            }
            let (original_view, original_file) = self.pins()?;
            let pins = filesystem(move || {
                let same = |a: &File, b: &File, directory: bool| -> Result<bool> {
                    let x = a.metadata()?;
                    let y = b.metadata()?;
                    let type_ok = if directory {
                        x.is_dir() && y.is_dir()
                    } else {
                        x.is_file() && y.is_file() && x.nlink() != 0 && y.nlink() != 0
                    };
                    Ok(type_ok
                        && (x.dev(), x.ino()) == (y.dev(), y.ino())
                        && crate::protected_paths::mount(a)? == crate::protected_paths::mount(b)?)
                };
                if !same(&original_view, &current.view, true)?
                    || !same(&original_file, &current.file, false)?
                {
                    return Err("existing document view or file changed".into());
                }
                Ok((current.view, current.file))
            })
            .await?;
            // Compare again after the blocking identity checks; the last
            // portal observation before spawn must still be the same grant.
            let (host, relative) = session
                .read_location(&self.app, &self.id, &session.list(&self.app).await?)
                .await?;
            if host.as_os_str() != self.initial.host.as_os_str()
                || relative.as_os_str() != self.initial.relative.as_os_str()
            {
                return Err("existing document location changed".into());
            }
            session.current().await?;
            Ok(pins)
        })
        .map_err(|_| "existing document grant or portal view no longer confirmed".into())
    }
}

pub(crate) fn open_existing(app: &str, id: &str) -> Result<Existing> {
    check_recipient(app)?;
    validate_existing_document_id(id)?;
    bus::run(SHORT, async {
        let session = Session::open().await?;
        let initial = capture(&session, app, id).await?;
        Ok(Existing {
            app: app.to_owned(),
            id: id.to_owned(),
            owner: session.owner,
            bus_id: session.bus_id,
            initial,
        })
    })
    .map_err(|_| "existing read-only document not confirmed for this build".into())
}
