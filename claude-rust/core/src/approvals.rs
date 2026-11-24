//! File: claude-rust/core/src/approvals.rs
//!
//! Purpose: native confirmations for sensitive actions (plan section 4.3). The app, not the window, decides that
//! an action needs the person's consent, shows a native dialog, binds the decision to a SHA-256 digest of the
//! exact request, and writes the decision to the activity log. Port of claude-electron `src/main/approvals.ts`.
//! Inputs: ApprovalRequest values built by crate::describe from the validated request (the details quote
//!         window-supplied values such as tool names and arguments, so they are cleaned again here).
//! Outputs: Allowed | Declined | Expired, plus an activity-log entry for every decision.
//! Security:
//!  - There is no bridge method that approves anything; a compromised window can only ask, and the person
//!    answers in a native dialog the window cannot draw over or click (CWE-862, NIST AC-3, AC-6).
//!  - The dialog's default is Cancel; only one dialog is shown at a time, with at most 5 waiting, so a flood of
//!    requests cannot trick or wear down the person (CWE-451, CWE-400).
//!  - A question expires after 120 s. On Linux and the BSDs the app's GTK dialog then closes itself. The macOS
//!    and Windows dialogs (rfd) cannot be closed by the app, so an expired one may stay on screen: its later
//!    answer is ignored (the request was already recorded as expired), the dialog says so, and the next question
//!    waits until it is closed, so two dialogs never show at once.
//!  - Quoted values lose control, separator and bidi characters and are shortened, so they cannot push the real
//!    question off screen or fake extra lines (CWE-451, CWE-117).
//!  - A dialog that fails counts as declined: errors never count as consent (CWE-636).
//!  - Each decision is audited with the request digest (NIST AU-2, AU-3, AU-10).
//!
//! Dependencies: tokio (timer, FIFO mutex), crate::audit (request_digest), crate::audit_log, crate::describe.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::audit::{request_digest, AuditEntry, NewAuditEntry};
use crate::audit_log::AuditLog;
use crate::describe::{quote, ApprovalRequest};
use crate::errors::{BridgeError, ErrorCode};
use crate::limits::{APPROVAL_TIMEOUT_MS, MAX_PENDING_APPROVALS};

/// The person's answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Allowed,
    Declined,
    Expired,
}

impl Decision {
    /// The decision as the activity log spells it.
    pub fn as_str(self) -> &'static str {
        match self {
            Decision::Allowed => "allowed",
            Decision::Declined => "declined",
            Decision::Expired => "expired",
        }
    }
}

/// What a native dialog shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DialogQuestion {
    pub title: String,
    pub message: String,
    pub detail: String,
    pub allow_label: String,
}

/// A boxed future, so the dialog layer can be a trait object.
pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

/// What the native dialog layer must provide (the Tauri dialog plugin in the app; a stub in tests).
pub trait DialogPort: Send + Sync {
    /// Shows a modal question whose default answer is Cancel; resolves true only when the person chose the allow
    /// button. The future may keep running after the caller stopped waiting (expired).
    fn confirm(&self, question: DialogQuestion) -> BoxFuture<bool>;
}

/// The answer and its record.
#[derive(Clone, Debug)]
pub struct Answer {
    pub decision: Decision,
    pub entry: AuditEntry,
    pub digest: String,
}

// Dialog limits: at most 12 detail lines of at most 300 characters each, so a request cannot fill the screen.
// TODO(security): longer lines are cut with an ellipsis and further lines are left out; wrap or page them instead
// so nothing that decides what runs is hidden (planned for PR 4c; docs/features/claude-desktop.md section 6).
const MAX_DETAIL_LINE: usize = 300;
const MAX_DETAIL_LINES: usize = 12;
/// Shown in every dialog, because an expired dialog may stay on screen (see the header).
pub const EXPIRY_NOTE: &str = "If there is no answer within 2 minutes, nothing is done.";

/// Builds the dialog for a request (exported for tests and the dialog layer).
pub fn question(req: &ApprovalRequest, digest: &str) -> DialogQuestion {
    let mut lines: Vec<String> = req
        .detail
        .iter()
        .take(MAX_DETAIL_LINES)
        .map(|l| quote(l, MAX_DETAIL_LINE))
        .collect();
    lines.push(String::new());
    lines.push(EXPIRY_NOTE.to_string());
    lines.push(format!(
        "Request {} · recorded in Activity",
        &digest[..12.min(digest.len())]
    ));
    DialogQuestion {
        title: "NEXUS Desktop".to_string(),
        message: quote(&req.title, 160),
        detail: lines.join("\n"),
        allow_label: req
            .allow_label
            .clone()
            .unwrap_or_else(|| "Allow once".to_string()),
    }
}

/// Decrements the pending count when a request finishes, whatever the outcome.
struct PendingGuard<'a>(&'a AtomicUsize);
impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The confirmation service.
pub struct Approvals {
    dialog: Arc<dyn DialogPort>,
    audit: Arc<AuditLog>,
    timeout: Duration,
    pending: AtomicUsize,
    /// Held while a dialog is on screen; tokio's mutex is fair, so questions are shown in request order.
    turn: Arc<tokio::sync::Mutex<()>>,
}

impl Approvals {
    pub fn new(dialog: Arc<dyn DialogPort>, audit: Arc<AuditLog>) -> Self {
        Approvals::with_timeout(dialog, audit, Duration::from_millis(APPROVAL_TIMEOUT_MS))
    }

    pub fn with_timeout(
        dialog: Arc<dyn DialogPort>,
        audit: Arc<AuditLog>,
        timeout: Duration,
    ) -> Self {
        Approvals {
            dialog,
            audit,
            timeout,
            pending: AtomicUsize::new(0),
            turn: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    /// Asks the person and records the answer.
    /// @returns the decision; the caller must run the action only for Allowed.
    /// @throws BridgeError E_BUSY when too many confirmations are already waiting, E_INTERNAL when the decision
    ///         cannot be recorded (the action then does not run).
    pub async fn request(&self, req: &ApprovalRequest) -> Result<Answer, BridgeError> {
        // SECURITY: bounded queue so a window cannot stack up dialogs without end (CWE-400).
        if self.pending.fetch_add(1, Ordering::SeqCst) >= MAX_PENDING_APPROVALS {
            self.pending.fetch_sub(1, Ordering::SeqCst);
            return Err(BridgeError::new(
                ErrorCode::Busy,
                "Too many confirmations are waiting. Answer the open one first.",
            ));
        }
        let _pending = PendingGuard(&self.pending);
        let digest =
            request_digest(&req.action, Some(&req.body)).map_err(|_| BridgeError::internal())?;
        let decision = self.ask(req, &digest).await;
        let detail = match decision {
            Decision::Allowed => "Allowed in the confirmation dialog",
            Decision::Declined => "Declined in the confirmation dialog",
            Decision::Expired => "No answer within 120 seconds",
        };
        let fields = NewAuditEntry {
            action: req.action.clone(),
            target: quote(&req.target, 200),
            decision: decision.as_str().to_string(),
            detail: detail.to_string(),
            digest: digest.clone(),
        };
        // SECURITY: an allowed action whose decision cannot be recorded does not run (AU-5 fail closed).
        let entry = self
            .audit
            .append(fields)
            .await
            .map_err(|_| BridgeError::internal())?;
        Ok(Answer {
            decision,
            entry,
            digest,
        })
    }

    async fn ask(&self, req: &ApprovalRequest, digest: &str) -> Decision {
        let turn = Arc::clone(&self.turn).lock_owned().await;
        // The timer starts when the dialog is shown, so a queued request gets the full time.
        let shown = self.dialog.confirm(question(req, digest));
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let allowed = shown.await;
            let _ = tx.send(allowed);
            // The turn is released only when the dialog is really closed (see the header).
            drop(turn);
        });
        match tokio::time::timeout(self.timeout, rx).await {
            Ok(Ok(true)) => Decision::Allowed,
            // SECURITY: fail closed; a dialog error never counts as consent (CWE-636).
            Ok(Ok(false)) | Ok(Err(_)) => Decision::Declined,
            Err(_) => Decision::Expired,
        }
    }
}

#[cfg(test)]
pub(crate) mod testdialog {
    use super::*;
    use std::sync::Mutex;

    /// Answers with a fixed value after a delay, or never; records every question.
    pub struct ScriptedDialog {
        pub answer: Mutex<Option<bool>>,
        pub delay: Duration,
        pub asked: Mutex<Vec<DialogQuestion>>,
    }

    impl ScriptedDialog {
        pub fn new(answer: Option<bool>, delay: Duration) -> Arc<Self> {
            Arc::new(ScriptedDialog {
                answer: Mutex::new(answer),
                delay,
                asked: Mutex::new(vec![]),
            })
        }
    }

    impl DialogPort for ScriptedDialog {
        fn confirm(&self, question: DialogQuestion) -> BoxFuture<bool> {
            self.asked.lock().unwrap().push(question);
            let answer = *self.answer.lock().unwrap();
            let delay = self.delay;
            Box::pin(async move {
                tokio::time::sleep(delay).await;
                match answer {
                    Some(a) => a,
                    None => std::future::pending().await,
                }
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testdialog::ScriptedDialog;
    use super::*;
    use crate::audit_log::AuditOptions;
    use crate::fsutil::test_dir;
    use serde_json::json;

    fn request(title: &str) -> ApprovalRequest {
        ApprovalRequest {
            action: "proxy.toolsExecute".into(),
            target: "fs:write\u{202e}".into(),
            title: title.into(),
            detail: vec!["line\none".into()],
            body: json!({"tool": "fs:write"}),
            allow_label: None,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn records_each_decision() {
        let dir = test_dir("approvals");
        let audit = AuditLog::open(AuditOptions::new(dir.join("audit.jsonl"))).unwrap();
        let dialog = ScriptedDialog::new(Some(true), Duration::from_millis(10));
        let approvals =
            Approvals::with_timeout(dialog.clone(), audit.clone(), Duration::from_secs(120));
        let a = approvals
            .request(&request("Run the tool fs:write?"))
            .await
            .unwrap();
        assert_eq!(a.decision, Decision::Allowed);
        assert_eq!(a.entry.detail, "Allowed in the confirmation dialog");
        assert_eq!(a.entry.target, "fs:write", "bidi controls are removed");
        let q = dialog.asked.lock().unwrap()[0].clone();
        assert_eq!(q.title, "NEXUS Desktop");
        assert!(
            q.detail.starts_with("line one\n\n")
                && q.detail.ends_with(&format!(
                    "Request {} · recorded in Activity",
                    &a.digest[..12]
                ))
        );
        // No answer: expired after the timeout, and the late answer is ignored.
        *dialog.answer.lock().unwrap() = None;
        let e = approvals.request(&request("Again?")).await.unwrap();
        assert_eq!(
            (e.decision, e.entry.detail.as_str()),
            (Decision::Expired, "No answer within 120 seconds")
        );
        assert_eq!(audit.list_blocking(10).len(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn bounds_the_queue() {
        let dir = test_dir("approvals-queue");
        let audit = AuditLog::open(AuditOptions::new(dir.join("audit.jsonl"))).unwrap();
        let dialog = ScriptedDialog::new(Some(false), Duration::from_secs(1));
        let approvals = Arc::new(Approvals::with_timeout(
            dialog,
            audit,
            Duration::from_secs(120),
        ));
        let mut tasks = vec![];
        for _ in 0..MAX_PENDING_APPROVALS {
            let a = approvals.clone();
            tasks.push(tokio::spawn(async move { a.request(&request("Q?")).await }));
        }
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(1)).await;
        let busy = approvals
            .request(&request("One too many?"))
            .await
            .unwrap_err();
        assert_eq!(busy.code, ErrorCode::Busy);
        for t in tasks {
            assert_eq!(t.await.unwrap().unwrap().decision, Decision::Declined);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
