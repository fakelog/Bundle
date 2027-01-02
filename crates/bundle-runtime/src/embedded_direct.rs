//! Ordinary autonomous embedded launch of an exact reviewed signed build.
//! This runs inside an ELF that has already been executed: its own verification
//! cannot establish pre-execution trust in an arbitrary downloaded program.
use crate::{Action, Launch, ManagedInput, launch, portal_open::PortableReview, system_apps};
use bundle_core::Result;
use bundle_format::Package;
use std::fs::File;

#[doc(hidden)]
pub struct EmbeddedDirectInput(ManagedInput);

impl EmbeddedDirectInput {
    /// The binary captures inherited stdin before opening the executable or
    /// other descriptors. Generic Desktop/Run callers cannot select this lane.
    pub fn capture() -> Self {
        Self(ManagedInput::capture())
    }

    pub(super) fn run(self, file: &mut File, observed: &Package) -> Result<i32> {
        let reviewed = ReviewedEmbeddedDirect::new(PortableReview::new(self.0, observed)?);
        reviewed.check_source(file)?;
        // A fresh immutable verified snapshot must match the original exact
        // signed file observation before a publisher dialog or grant.
        let package = crate::verify_snapshot(file)?;
        reviewed.check(&package, false)?;
        crate::ensure_reviewed_portable_publisher(file, &package, |source, package| {
            reviewed.check_source(source)?;
            reviewed.check(package, false)
        })?;
        reviewed.check_source(file)?;
        reviewed.check(&package, false)?;
        launch(
            file,
            Action::Launch(Launch::EmbeddedDirect(&reviewed)),
            None,
            None,
        )
    }
}

/// This type is intentionally distinct from the trusted host file opener.
pub(super) struct ReviewedEmbeddedDirect(PortableReview);

impl ReviewedEmbeddedDirect {
    pub(super) fn new(reviewed: PortableReview) -> Self {
        Self(reviewed)
    }

    pub(super) fn check_source(&self, file: &File) -> Result<()> {
        // This existing procfs validator authenticates that file is the
        // kernel's actual executable, not argv0 or a caller-selected pathname.
        // A newly recognized system slot never inherits the ordinary lane.
        if system_apps::Admission::prepare(file)?.is_some() {
            return Err(
                "embedded shared-network FileChooser cannot use system-slot admission".into(),
            );
        }
        Ok(())
    }

    pub(super) fn check(&self, package: &Package, admitted: bool) -> Result<()> {
        self.0.check(package, admitted)
    }

    pub(super) fn check_eligible(&self) -> Result<()> {
        self.0.check_eligible()
    }
}
