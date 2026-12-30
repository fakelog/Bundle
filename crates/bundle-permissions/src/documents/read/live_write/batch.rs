//! A bounded set of explicitly disclosed *names*, never a directory grant.
//! Order is preserved through consent, AddNamedFull, receipts, and URI results.
use super::*;

/// Keep the trusted consent prompt legible and the transaction bounded.
pub(crate) const MAX_BATCH: usize = 8;

#[derive(Clone)]
pub(crate) struct BatchNames(Vec<String>);
impl BatchNames {
    pub(super) fn len(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn parse(raw: Vec<Vec<u8>>) -> Result<Self> {
        if raw.is_empty() || raw.len() > MAX_BATCH {
            return Err("expected one to eight batch targets".into());
        }
        let mut names = Vec::with_capacity(raw.len());
        let mut seen = std::collections::HashSet::new();
        for bytes in raw {
            let name =
                std::str::from_utf8(bytes.strip_suffix(&[0]).ok_or("missing terminal NUL")?)?;
            if name.is_empty()
                || name.len() > 128
                || name.trim() != name
                || name.starts_with('.')
                || !name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b" ._-".contains(&c))
                || !safe_suggestion(name)
                || !seen.insert(name.to_ascii_lowercase())
            {
                return Err("expected distinct visible batch basenames".into());
            }
            names.push(name.to_owned());
        }
        Ok(Self(names))
    }

    fn disclosure(&self, label: &str, parent: &Path) -> Result<String> {
        validate_path(parent)?;
        let parent = parent.to_str().ok_or("unprintable batch parent")?;
        // A conservative subset avoids markup, bidi, accelerator escapes,
        // controls, or ambiguous/truncated paths in the trusted grant UI.
        if parent.len() > 512
            || !parent
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"/ ._-".contains(&c))
            || parent.split('/').any(|c| c.trim() != c)
        {
            return Err("batch destination cannot be disclosed exactly".into());
        }
        let mut lines = String::new();
        for (index, name) in self.0.iter().enumerate() {
            use std::fmt::Write;
            writeln!(&mut lines, "{}. {name}", index + 1)?;
        }
        Ok(format!(
            "{label}\nПапка назначения: {parent}\n\nРазрешить этому экземпляру приложения создавать, читать, изменять, заменять и удалять только следующие имена в указанной папке? Вся папка и её остальные файлы не предоставляются. Существующие имена при выдаче не принимаются.\n\n{lines}"
        ))
    }

    /// Pin one selected parent before confirmation. Construct all entries
    /// strictly as absent named targets; never fall back to an existing file.
    pub(super) fn acquire(
        &self,
        path: PathBuf,
        state: PathBuf,
        ctx: bus::Context,
    ) -> Result<Vec<Arc<Source>>> {
        let lease = ctx.lease_inode().ok_or("missing acquired profile")?;
        let parent = Arc::new(FolderSource::open(
            &path,
            Some(lease),
            Some(state),
            ctx,
            None,
        )?);
        self.0
            .iter()
            .map(|name| {
                let joined = parent.path().join(name);
                validate_path(&joined)?;
                let source = Source::New {
                    path: joined,
                    parent: Arc::clone(&parent),
                    name: name.clone(),
                };
                source.check()?;
                Ok(Arc::new(source))
            })
            .collect()
    }

    pub(super) fn confirm(
        &self,
        view: &WritableView,
        app_id: &str,
        label: &str,
        parent: &Path,
        cancel: &AtomicBool,
    ) -> Result<()> {
        let text = self.disclosure(label, parent)?;
        let result = bus::run(Duration::from_secs(230), async {
            let proof = view.epoch.proof().clone();
            let conn = bus::connect_pinned_with_timeout(&proof, Duration::from_secs(180)).await?;
            view.epoch.current(&conn).await?;
            let answer = crate::portal::confirm_save_batch(
                view.ctx,
                proof,
                conn.clone(),
                app_id,
                &text,
                cancel,
            )
            .await?;
            view.epoch.current(&conn).await?;
            Ok(answer)
        })?;
        match result {
            crate::portal::Outcome::AllowOnce if !cancel.load(Ordering::Acquire) => Ok(()),
            crate::portal::Outcome::Deny
            | crate::portal::Outcome::Unanswered(crate::portal::NoAnswer::Closed) => {
                Err(PickerCancelled.into())
            }
            _ => Err("batch save not confirmed".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn names(values: &[&[u8]]) -> Result<BatchNames> {
        BatchNames::parse(values.iter().map(|v| v.to_vec()).collect())
    }
    #[test]
    fn batch_validates_order_count_and_unique_disclosable_names() {
        let list = names(&[b"z 2.txt\0", b"a.txt\0"]).unwrap();
        assert_eq!(list.0, ["z 2.txt", "a.txt"]);
        for bad in [
            b"x".as_slice(),
            b"x\0\0",
            b"x\0y\0",
            b".x\0",
            b"../foo\0",
            b"x/y\0",
            b"<x>\0",
            b"a&b\0",
            b" x\0",
            b"x \0",
            b"x\ny\0",
            b"a\xff\0",
            b"\0",
        ] {
            assert!(names(&[bad]).is_err(), "{bad:?}");
        }
        assert!(names(&[]).is_err());
        assert!(names(&[b"x\0", b"X\0"]).is_err());
        assert!(
            BatchNames::parse((0..9).map(|n| format!("f{n}\0").into_bytes()).collect()).is_err()
        );
        assert!(
            BatchNames::parse((0..8).map(|n| format!("f{n}\0").into_bytes()).collect()).is_ok()
        );
        assert!(BatchNames::parse(vec![format!("{}\0", "a".repeat(129)).into_bytes()]).is_err());
    }
    #[test]
    fn confirmation_discloses_exact_parent_names_and_order() {
        let list = names(&[b"second.txt\0", b"first.txt\0"]).unwrap();
        let body = list
            .disclosure(
                "org.example.Editor / digest",
                Path::new("/home/user/Export 1"),
            )
            .unwrap();
        assert!(
            body.contains("/home/user/Export 1\n")
                && body.ends_with("1. second.txt\n2. first.txt\n")
        );
        for path in [
            "/home/<img>",
            "/home/user/space ",
            "/home/bad&name",
            "/home/foo\nbar",
            "/home/user/../other",
        ] {
            assert!(list.disclosure("label", Path::new(path)).is_err());
        }
    }
}
