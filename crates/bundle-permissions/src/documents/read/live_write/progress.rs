//! Exact names and acknowledged IDs for one (possibly partially dispatched)
//! transaction. An unacknowledged call has no ID the broker may guess.
use super::*;

pub(super) struct ExportProgress {
    approved: Vec<PathBuf>,
    attempted: usize,
    known: Vec<WritableGrant>,
}
impl ExportProgress {
    pub(super) fn new(approved: Vec<PathBuf>, previous: usize) -> Result<Self> {
        if approved.is_empty()
            || approved.len() > MAX_BATCH
            || previous.saturating_add(approved.len()) > MAX_LIVE
            || approved
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
                != approved.len()
        {
            return Err("invalid or excess live writable batch".into());
        }
        Ok(Self {
            known: Vec::with_capacity(approved.len()),
            approved,
            attempted: 0,
        })
    }
    pub(super) fn dispatch(&mut self, path: &Path, gate: &LiveMutationGate) -> Result<()> {
        if self.approved.get(self.attempted).map(PathBuf::as_path) != Some(path)
            || self.known.len() != self.attempted
            || self.known.last().is_some_and(|g| g.id_dir.is_none())
            || gate.cancelled().load(Ordering::Acquire)
        {
            return Err("batch dispatch order or request changed".into());
        }
        if self.attempted == 0 {
            gate.begin()?; // cancellation linearizes against the whole batch
        }
        self.attempted += 1;
        Ok(())
    }
    pub(super) fn returned(
        &mut self,
        app: &str,
        id: &str,
        path: &Path,
        wanted: &mut HashMap<String, Vec<u8>>,
    ) -> Result<()> {
        if self.known.len().checked_add(1) != Some(self.attempted)
            || self.approved.get(self.known.len()).map(PathBuf::as_path) != Some(path)
            || !printable_id(id)
            || wanted.contains_key(id)
        {
            return Err("no fresh ID for exact next approved name".into());
        }
        let relative = Path::new(id).join(safe_basename(path)?);
        let raw = CString::new(path.as_os_str().as_bytes())?.into_bytes_with_nul();
        self.known.push(WritableGrant {
            app: app.to_owned(),
            id: id.to_owned(),
            source: path.to_owned(),
            relative,
            id_dir: None,
        });
        wanted.insert(id.to_owned(), raw);
        Ok(())
    }
    pub(super) fn confirmed(&mut self, relative: &Path, dir: File) -> Result<()> {
        let grant = self.known.last_mut().ok_or("missing returned ID")?;
        if grant.relative != relative || grant.id_dir.is_some() {
            return Err("wrong or repeated virtual writable directory".into());
        }
        grant.id_dir = Some(dir);
        Ok(())
    }
    pub(super) fn receipts(&self) -> Vec<&WritableGrant> {
        self.known.iter().collect()
    }

    pub(super) fn complete(&self) -> bool {
        self.attempted == self.approved.len()
            && self.known.len() == self.approved.len()
            && self
                .known
                .iter()
                .zip(&self.approved)
                .all(|(g, p)| g.source == *p && g.id_dir.is_some())
    }
    /// No response URIs can be produced unless every approved name has an
    /// authenticated, ordered, pinned receipt and the host postcheck passed.
    /// A timeout may have mutated even without an ID: fail closed then,
    /// compensating only acknowledged IDs (the caller revalidates rights).
    pub(super) fn finish(
        self,
        verified: bool,
        fatal: &AtomicBool,
        mut reduce: impl FnMut(WritableGrant) -> Result<()>,
    ) -> Result<Vec<WritableGrant>> {
        if verified && self.complete() {
            return Ok(self.known);
        }
        if self.attempted != 0 {
            fatal.store(true, Ordering::Release);
            for grant in self.known.into_iter().rev() {
                let _ = reduce(grant);
            }
            return Err(UncertainLiveGrant.into());
        }
        Err("writable document export not attempted".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn paths() -> Vec<PathBuf> {
        ["/approved/z.txt", "/approved/a.txt", "/approved/b.txt"]
            .iter()
            .map(PathBuf::from)
            .collect()
    }
    fn inventory() -> HashMap<String, Vec<u8>> {
        HashMap::from([("prior".into(), b"/previous/file\0".to_vec())])
    }
    fn ack(
        progress: &mut ExportProgress,
        index: usize,
        want: &mut HashMap<String, Vec<u8>>,
        dir: &File,
        gate: &LiveMutationGate,
    ) {
        let path = &paths()[index];
        let id = format!("new{index}");
        progress.dispatch(path, gate).unwrap();
        progress
            .returned("org.example.Recipient", &id, path, want)
            .unwrap();
        progress
            .confirmed(
                &Path::new(&id).join(path.file_name().unwrap()),
                dir.try_clone().unwrap(),
            )
            .unwrap();
    }
    #[test]
    fn ordered_batch_is_returned_only_after_all_entries_and_final_verification() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = File::open(tmp.path()).unwrap();
        let gate = LiveMutationGate::new();
        let fatal = AtomicBool::new(false);
        let mut want = inventory();
        let mut p = ExportProgress::new(paths(), want.len()).unwrap();
        for n in 0..3 {
            assert!(!p.complete());
            ack(&mut p, n, &mut want, &dir, &gate);
        }
        let rows = p
            .finish(true, &fatal, |_| panic!("no success rollback"))
            .unwrap();
        assert_eq!(
            rows.iter().map(|g| g.source.clone()).collect::<Vec<_>>(),
            paths()
        );
        assert_eq!(
            rows.iter().map(|g| g.id.as_str()).collect::<Vec<_>>(),
            ["new0", "new1", "new2"]
        );
        assert!(!fatal.load(Ordering::Acquire));
    }
    #[test]
    fn second_or_later_call_failure_never_returns_partial_and_reduces_only_known_ids() {
        for failed in 1..3 {
            for has_reply in [false, true] {
                let tmp = tempfile::tempdir().unwrap();
                let dir = File::open(tmp.path()).unwrap();
                let gate = LiveMutationGate::new();
                let fatal = AtomicBool::new(false);
                let mut want = inventory();
                let mut p = ExportProgress::new(paths(), want.len()).unwrap();
                for n in 0..failed {
                    ack(&mut p, n, &mut want, &dir, &gate);
                }
                let path = &paths()[failed];
                p.dispatch(path, &gate).unwrap();
                // Simulated AddNamedFull lost its reply OR returned an ID
                // whose Info/virtual confirmation then failed.
                if has_reply {
                    p.returned(
                        "org.example.Recipient",
                        &format!("new{failed}"),
                        path,
                        &mut want,
                    )
                    .unwrap();
                }
                assert!(!p.complete());
                let mut reduced = Vec::new();
                let err = p
                    .finish(false, &fatal, |g| {
                        reduced.push(g.id);
                        Ok(())
                    })
                    .err()
                    .unwrap();
                assert!(err.is::<UncertainLiveGrant>() && fatal.load(Ordering::Acquire));
                let expected = (0..failed + usize::from(has_reply))
                    .rev()
                    .map(|i| format!("new{i}"))
                    .collect::<Vec<_>>();
                assert_eq!(reduced, expected); // never a prior or guessed ID
            }
        }
    }
    #[test]
    fn repeated_or_preexisting_export_id_is_not_new_reduction_authority() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = File::open(tmp.path()).unwrap();
        for duplicate in ["prior", "new0", "../foreign"] {
            let mut want = inventory();
            let gate = LiveMutationGate::new();
            let fatal = AtomicBool::new(false);
            let mut p = ExportProgress::new(paths(), want.len()).unwrap();
            ack(&mut p, 0, &mut want, &dir, &gate);
            p.dispatch(&paths()[1], &gate).unwrap();
            assert!(
                p.returned("org.example.Recipient", duplicate, &paths()[1], &mut want)
                    .is_err()
            );
            let mut reduced = Vec::new();
            assert!(
                p.finish(false, &fatal, |g| {
                    reduced.push(g.id);
                    Ok(())
                })
                .is_err()
            );
            assert_eq!(reduced, ["new0"]);
            assert!(fatal.load(Ordering::Acquire));
            assert_eq!(want.get("prior"), Some(&b"/previous/file\0".to_vec()));
        }
    }

    #[test]
    fn collision_quota_cancel_or_out_of_order_cannot_create_first_grant() {
        assert!(ExportProgress::new(paths(), MAX_LIVE - 2).is_err());
        assert!(ExportProgress::new(vec![paths()[0].clone(), paths()[0].clone()], 0).is_err());
        let gate = LiveMutationGate::new();
        let fatal = AtomicBool::new(false);
        let mut p = ExportProgress::new(paths(), 0).unwrap();
        assert!(p.dispatch(&paths()[1], &gate).is_err());
        gate.cancel();
        assert!(p.dispatch(&paths()[0], &gate).is_err());
        assert!(p.finish(false, &fatal, |_| panic!("no mutation")).is_err());
        assert!(!fatal.load(Ordering::Acquire));
    }
}
