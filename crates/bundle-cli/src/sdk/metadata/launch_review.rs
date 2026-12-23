//! Static comparison with Bundle's generated desktop-entry templates. Only the
//! main group's boolean is inspected; the report cannot contain command text.
use serde::Serialize;

#[derive(Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Status {
    NotEvaluated,
    NeedsAuthorReview,
    NoTerminalRequest,
}

#[derive(Serialize)]
pub(super) struct LaunchReview {
    status: Status,
    terminal: Option<bool>,
    reason: &'static str,
}

impl LaunchReview {
    pub(super) fn not_evaluated() -> Self {
        Self {
            status: Status::NotEvaluated,
            terminal: None,
            reason: "local_metadata_check_not_completed",
        }
    }

    pub(super) fn summary(&self) -> &'static str {
        match self.status {
            Status::NotEvaluated => "not evaluated: local metadata check did not complete",
            Status::NeedsAuthorReview => {
                "author review needed: source requests a terminal, but Bundle shortcuts do not open one; document a CLI launch for console apps"
            }
            Status::NoTerminalRequest if self.terminal.is_some() => {
                "source explicitly sets Terminal=false"
            }
            Status::NoTerminalRequest => "source does not declare Terminal",
        }
    }

    pub(super) fn from_terminal(terminal: Option<bool>) -> Self {
        let (status, reason) = match terminal {
            Some(true) => (
                Status::NeedsAuthorReview,
                "terminal_requested_but_bundle_shortcut_does_not_open_terminal",
            ),
            Some(false) => (Status::NoTerminalRequest, "terminal_explicitly_false"),
            None => (Status::NoTerminalRequest, "terminal_key_absent"),
        };
        Self {
            status,
            terminal,
            reason,
        }
    }
}
