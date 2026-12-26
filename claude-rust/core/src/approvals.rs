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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;
use tokio::sync::Notify;

use crate::audit::{request_digest, AuditEntry, NewAuditEntry};
use crate::audit_log::{now_ms, AuditLog};
use crate::computer_policy::{self, Area, Role};
use crate::describe::{clean_dialog_text, quote, ApprovalRequest};
use crate::errors::{BridgeError, ErrorCode};
use crate::js::utf16_len;
use crate::limits::{APPROVAL_TIMEOUT_MS, MAX_PENDING_APPROVALS};
use crate::rng::random_hex;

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

    /// True when dropping the future returned by `confirm` closes the dialog on screen (the GTK dialog does; the
    /// macOS and Windows ones cannot be closed by the app). Then an expired question is closed at once instead of
    /// staying open until somebody clicks it (friction found by the W6 desktop run).
    fn closes_when_dropped(&self) -> bool {
        false
    }

    /// Shows the native "Browse files" (folder = false, several model files) or "Browse folder" (folder = true)
    /// dialog over the app window and resolves with the chosen absolute paths, or None when the person cancelled
    /// or the platform has no dialog. The paths are validated by crate::model_intake before anything uses them.
    /// Added 2026-11-30 for the Model Workshop (owner request). The default has no dialog (tests, headless).
    fn pick_paths(&self, folder: bool) -> BoxFuture<Option<Vec<std::path::PathBuf>>> {
        let _ = folder;
        Box::pin(async { None })
    }

    /// Shows the native file dialog for one program file ("Choose your IDE", plan FQK-3) and resolves with its
    /// absolute path, or None when the person cancelled or the platform has no dialog. crate::ide_program checks the
    /// file before anything uses it. The default has no dialog (headless).
    fn pick_program(&self) -> BoxFuture<Option<std::path::PathBuf>> {
        Box::pin(async { None })
    }

    /// Shows the native dialog for one folder with `title` as its caption, and resolves with the absolute path, or
    /// None when the person cancelled or the platform has no dialog. The caller checks the folder before it is used
    /// (crate::handoff). The default has no dialog (headless).
    fn pick_folder(&self, title: &str) -> BoxFuture<Option<std::path::PathBuf>> {
        let _ = title;
        Box::pin(async { None })
    }

    /// Shows the native "Save as" dialog with `suggested` as the file name (PC check NTI-PC-7, 2026-12-13: a pack
    /// was saved straight into Downloads with no choice) and resolves with the chosen absolute path, or None when
    /// the person cancelled or the platform has no dialog. The person chooses the place; the page never names a
    /// path. The default has no dialog (tests, headless).
    fn pick_save_path(&self, suggested: &str) -> BoxFuture<Option<std::path::PathBuf>> {
        let _ = suggested;
        Box::pin(async { None })
    }
}

/// The answer and its record.
#[derive(Clone, Debug)]
pub struct Answer {
    pub decision: Decision,
    pub entry: AuditEntry,
    pub digest: String,
}

/// Longest dialog line, in UTF-16 units (claude-ui shared/approval-pages.ts `DIALOG_LINE_CHARS`).
pub const DIALOG_LINE_CHARS: usize = 300;
/// Lines on one dialog page.
pub const DIALOG_PAGE_LINES: usize = 12;
/// Most pages a confirmation may have; a longer request is refused.
pub const DIALOG_MAX_PAGES: usize = 8;
/// Start of a wrapped line's continuation.
const CONTINUATION: &str = "  ";
/// Longest question in a dialog's title line; a longer one is also shown in full in the details.
const MAX_TITLE: usize = 160;
/// Label of the button that moves to the next page of a long confirmation.
pub const NEXT_PAGE_LABEL: &str = "Next page";
/// Shown in every dialog, because an expired dialog may stay on screen (see the header).
pub const EXPIRY_NOTE: &str = "If there is no answer within 2 minutes, nothing is done.";

/// The pages of a dialog, or the number of lines when they would not fit in [`DIALOG_MAX_PAGES`] pages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DialogLayout {
    Pages(Vec<Vec<String>>),
    TooLong(usize),
}

/// Wraps one cleaned line into pieces of at most [`DIALOG_LINE_CHARS`] UTF-16 units. Port of `wrapDialogLine`: a
/// piece ends at the last space that keeps it within the limit when that space is in the second half (the space is
/// dropped); otherwise the line is cut at the limit, one unit earlier if the cut would split a surrogate pair.
/// Pieces after the first start with two spaces.
pub fn wrap_dialog_line(line: &str) -> Vec<String> {
    let units: Vec<u16> = line.encode_utf16().collect();
    let text = |u: &[u16]| String::from_utf16_lossy(u);
    let mut out = Vec::new();
    let mut rest: &[u16] = &units;
    let mut prefix = "";
    let mut width = DIALOG_LINE_CHARS;
    while rest.len() > width {
        // lastIndexOf(" ", width): the last space at an index of at most `width`.
        let space = rest[..=width].iter().rposition(|&u| u == u16::from(b' '));
        match space {
            Some(at) if at >= width / 2 => {
                out.push(format!("{prefix}{}", text(&rest[..at])));
                rest = &rest[at + 1..];
            }
            _ => {
                let mut cut = width;
                let low = (0xdc00..=0xdfff).contains(&rest[cut]);
                let high = (0xd800..=0xdbff).contains(&rest[cut - 1]);
                if low && high {
                    cut -= 1;
                }
                out.push(format!("{prefix}{}", text(&rest[..cut])));
                rest = &rest[cut..];
            }
        }
        prefix = CONTINUATION;
        width = DIALOG_LINE_CHARS - CONTINUATION.len();
    }
    out.push(format!("{prefix}{}", text(rest)));
    out
}

/// Lays out a dialog's detail lines in pages (port of `layoutDialogDetail`): every line cleaned (control, separator
/// and bidi characters become a space), wrapped, then split into pages of [`DIALOG_PAGE_LINES`]; one empty page
/// when there are no lines; [`DialogLayout::TooLong`] when more than [`DIALOG_MAX_PAGES`] pages would be needed.
/// Security: nothing is cut, so nothing that decides what runs is hidden; a request too long to read is refused
/// instead of shown in part (CWE-451, CWE-636).
pub fn layout_dialog_detail(detail: &[String]) -> DialogLayout {
    let lines: Vec<String> = detail
        .iter()
        .flat_map(|l| wrap_dialog_line(&clean_dialog_text(l)))
        .collect();
    let mut pages: Vec<Vec<String>> = lines
        .chunks(DIALOG_PAGE_LINES)
        .map(|c| c.to_vec())
        .collect();
    if pages.is_empty() {
        pages.push(Vec::new());
    }
    if pages.len() > DIALOG_MAX_PAGES {
        return DialogLayout::TooLong(lines.len());
    }
    DialogLayout::Pages(pages)
}

/// The page line of a dialog with more than one page ("Page 2 of 3").
pub fn dialog_page_line(page: usize, total: usize) -> Option<String> {
    (total > 1).then(|| format!("Page {page} of {total}"))
}

/// The plain-English reason given when a request is too long to show in full (port of `tooLongToShow`).
pub fn too_long_to_show(lines: usize) -> String {
    format!(
        "This request is too long to show in full in a confirmation ({lines} lines; at most {} fit on {} pages), so it was not done. Make the change in smaller parts.",
        DIALOG_MAX_PAGES * DIALOG_PAGE_LINES,
        DIALOG_MAX_PAGES
    )
}

/// The detail lines a request is laid out from: when the question is longer than the title line, it is repeated
/// in full first, so a long name in it is still shown whole (CWE-451).
pub fn dialog_lines(req: &ApprovalRequest) -> Vec<String> {
    let question = clean_dialog_text(&req.title);
    if utf16_len(&question) > MAX_TITLE {
        let mut lines = vec![format!("Question in full: {question}")];
        lines.extend(req.detail.iter().cloned());
        lines
    } else {
        req.detail.clone()
    }
}

/// Builds the dialog for one page of a request (exported for tests and the dialog layer).
/// @param page 0-based page; @param pages every page of the request, from [`layout_dialog_detail`].
pub fn page_question(
    req: &ApprovalRequest,
    digest: &str,
    pages: &[Vec<String>],
    page: usize,
) -> DialogQuestion {
    let mut lines = pages[page].clone();
    lines.push(String::new());
    if let Some(line) = dialog_page_line(page + 1, pages.len()) {
        lines.push(line);
    }
    lines.push(EXPIRY_NOTE.to_string());
    lines.push(format!(
        "Request {} · recorded in Activity",
        &digest[..12.min(digest.len())]
    ));
    let last = page + 1 == pages.len();
    DialogQuestion {
        title: "NEXUS Desktop".to_string(),
        message: quote(&req.title, MAX_TITLE),
        detail: lines.join("\n"),
        // SECURITY: the allow button is only on the last page, after every line was shown (CWE-451).
        allow_label: if last {
            req.allow_label
                .clone()
                .unwrap_or_else(|| "Allow once".to_string())
        } else {
            NEXT_PAGE_LABEL.to_string()
        },
    }
}

/// A confirmation that is waiting or on screen, as the approvals inbox in Activity shows it.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingApproval {
    pub id: String,
    pub action: String,
    pub target: String,
    pub title: String,
    pub since: f64,
    pub shown: bool,
}

struct Waiting {
    item: PendingApproval,
    /// Set when the person declined it in Activity.
    declined: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

/// Called with the inbox list whenever it changes (the app sends it to the window as the `approvals` event).
pub type OnChange = Arc<dyn Fn(Vec<PendingApproval>) + Send + Sync>;

/// Removes a request from the inbox when it finishes, whatever the outcome.
struct WaitingGuard<'a> {
    approvals: &'a Approvals,
    id: String,
}
impl Drop for WaitingGuard<'_> {
    fn drop(&mut self) {
        self.approvals.lock().retain(|w| w.item.id != self.id);
        self.approvals.changed();
    }
}

/// A random id in the 8-4-4-4-12 hex form the bridge accepts for `approvals.decline`.
fn new_id() -> Result<String, BridgeError> {
    let h = random_hex(16).map_err(|_| BridgeError::internal())?;
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    ))
}

/// The confirmation service.
pub struct Approvals {
    dialog: Arc<dyn DialogPort>,
    audit: Arc<AuditLog>,
    timeout: Duration,
    waiting: Mutex<Vec<Waiting>>,
    /// The role of this person on a shared computer, looked up for every question (UIX-21).
    role: fn() -> Role,
    on_change: Mutex<Option<OnChange>>,
    /// Held while a dialog is on screen; tokio's mutex is fair, so questions are shown in request order.
    turn: Arc<tokio::sync::Mutex<()>>,
}

impl Approvals {
    /// The native dialogs (also used for the Workshop's file and folder pickers, crate::model_intake).
    pub fn dialog(&self) -> Arc<dyn DialogPort> {
        Arc::clone(&self.dialog)
    }

    pub fn new(dialog: Arc<dyn DialogPort>, audit: Arc<AuditLog>) -> Self {
        Approvals::with_timeout(dialog, audit, Duration::from_millis(APPROVAL_TIMEOUT_MS))
    }

    /// @param timeout time to answer one page (120 s in the app).
    pub fn with_timeout(
        dialog: Arc<dyn DialogPort>,
        audit: Arc<AuditLog>,
        timeout: Duration,
    ) -> Self {
        Approvals {
            dialog,
            audit,
            timeout,
            waiting: Mutex::new(Vec::new()),
            role: computer_policy::role,
            on_change: Mutex::new(None),
            turn: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    /// Another source of the role (tests).
    #[cfg(test)]
    pub fn with_role(mut self, role: fn() -> Role) -> Self {
        self.role = role;
        self
    }

    /// The role of this person now.
    pub fn role(&self) -> Role {
        (self.role)()
    }

    /// Refuses what the manager of a shared computer decides about, before any question is shown.
    /// @param action the name of the action, @param target what it is about, for the activity log
    /// @throws BridgeError E_NOT_ALLOWED with a text for the person
    /// Security: NIST AC-3, AC-6; CWE-862. Each refusal is recorded (AU-2); when that fails the action still does not run.
    pub async fn check_role(&self, area: Option<Area>, action: &str, target: &str) -> Result<(), BridgeError> {
        let Some(area) = area else { return Ok(()) };
        let role = self.role();
        if role.may(area) {
            return Ok(());
        }
        let _ = self
            .audit
            .append(NewAuditEntry {
                action: action.to_string(),
                target: quote(target, 200),
                decision: "declined".into(),
                detail: format!("Refused: the manager of this computer decides about {}", area.as_str()),
                digest: request_digest(action, None).map_err(|_| BridgeError::internal())?,
            })
            .await;
        Err(BridgeError::new(ErrorCode::NotAllowed, role.refusal(area)))
    }

    /// Sets the listener for inbox changes.
    pub fn set_on_change(&self, f: OnChange) {
        *self.on_change.lock().unwrap_or_else(|e| e.into_inner()) = Some(f);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Waiting>> {
        self.waiting.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn changed(&self) {
        let items = self.pending();
        let f = self
            .on_change
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(f) = f {
            // The inbox is a view; failing to update it never changes a decision.
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(items)));
        }
    }

    /// The waiting confirmations, oldest first (bridge `approvals.pending`).
    pub fn pending(&self) -> Vec<PendingApproval> {
        self.lock().iter().map(|w| w.item.clone()).collect()
    }

    /// Declines a waiting confirmation from the approvals inbox (bridge `approvals.decline`). A queued one is never
    /// shown; for one on screen the app stops waiting (a GTK dialog closes; a macOS or Windows dialog may stay
    /// until closed, and its answer is then ignored, as for an expired one).
    /// @returns true when the id named a waiting confirmation.
    /// Security: declining never grants anything, so the window may ask for it.
    pub fn decline(&self, id: &str) -> bool {
        let found = {
            let list = self.lock();
            list.iter()
                .find(|w| w.item.id == id)
                .map(|w| (w.declined.clone(), w.notify.clone()))
        };
        match found {
            Some((declined, notify)) if !declined.swap(true, Ordering::SeqCst) => {
                notify.notify_waiters();
                notify.notify_one();
                true
            }
            _ => false,
        }
    }

    /// Asks the person and records the answer.
    /// @returns the decision; the caller must run the action only for Allowed.
    /// @throws BridgeError E_NOT_ALLOWED when the manager of a shared computer decides about it; E_BUSY when too many confirmations are already waiting; E_TOO_LARGE when the request is
    ///         too long to show in full (the refusal is recorded and nothing is shown); E_INTERNAL when the
    ///         decision cannot be recorded (the action then does not run).
    pub async fn request(&self, req: &ApprovalRequest) -> Result<Answer, BridgeError> {
        // SECURITY: every sensitive action comes through here, so a member cannot reach one by another way (CWE-862).
        self.check_role(computer_policy::area_of(&req.action), &req.action, &req.target).await?;
        let id = new_id()?;
        let declined = Arc::new(AtomicBool::new(false));
        let notify = Arc::new(Notify::new());
        {
            let mut list = self.lock();
            // SECURITY: bounded queue so a window cannot stack up dialogs without end (CWE-400).
            if list.len() >= MAX_PENDING_APPROVALS {
                return Err(BridgeError::new(
                    ErrorCode::Busy,
                    "Too many confirmations are waiting. Answer the open one first.",
                ));
            }
            list.push(Waiting {
                item: PendingApproval {
                    id: id.clone(),
                    action: req.action.clone(),
                    target: quote(&req.target, 200),
                    title: quote(&req.title, MAX_TITLE),
                    since: now_ms(),
                    shown: false,
                },
                declined: declined.clone(),
                notify: notify.clone(),
            });
        }
        let _guard = WaitingGuard {
            approvals: self,
            id: id.clone(),
        };
        self.changed();
        let digest =
            request_digest(&req.action, Some(&req.body)).map_err(|_| BridgeError::internal())?;
        let pages = match layout_dialog_detail(&dialog_lines(req)) {
            DialogLayout::Pages(p) => p,
            DialogLayout::TooLong(lines) => {
                // SECURITY: a request that cannot be shown in full is refused, never shown in part (CWE-451).
                self.record(
                    req,
                    "declined",
                    &format!("Refused: too long to show in full ({lines} lines)"),
                    &digest,
                )
                .await?;
                return Err(BridgeError::new(
                    ErrorCode::TooLarge,
                    too_long_to_show(lines),
                ));
            }
        };
        let decision = self
            .ask(req, &digest, &pages, &id, &declined, &notify)
            .await;
        let detail = match decision {
            Decision::Allowed => "Allowed in the confirmation dialog",
            Decision::Expired => "No answer within 120 seconds",
            Decision::Declined if declined.load(Ordering::SeqCst) => "Declined in Activity",
            Decision::Declined => "Declined in the confirmation dialog",
        };
        let entry = self.record(req, decision.as_str(), detail, &digest).await?;
        Ok(Answer {
            decision,
            entry,
            digest,
        })
    }

    async fn record(
        &self,
        req: &ApprovalRequest,
        decision: &str,
        detail: &str,
        digest: &str,
    ) -> Result<AuditEntry, BridgeError> {
        let fields = NewAuditEntry {
            action: req.action.clone(),
            target: quote(&req.target, 200),
            decision: decision.to_string(),
            detail: detail.to_string(),
            digest: digest.to_string(),
        };
        // SECURITY: an allowed action whose decision cannot be recorded does not run (AU-5 fail closed).
        self.audit
            .append(fields)
            .await
            .map_err(|_| BridgeError::internal())
    }

    async fn ask(
        &self,
        req: &ApprovalRequest,
        digest: &str,
        pages: &[Vec<String>],
        id: &str,
        declined: &AtomicBool,
        notify: &Notify,
    ) -> Decision {
        let turn = {
            let wait = Arc::clone(&self.turn).lock_owned();
            let gone = notify.notified();
            tokio::pin!(gone);
            gone.as_mut().enable();
            if declined.load(Ordering::SeqCst) {
                return Decision::Declined;
            }
            tokio::select! {
                t = wait => Arc::new(t),
                // A confirmation declined in Activity while it waited is never shown.
                _ = &mut gone => return Decision::Declined,
            }
        };
        if declined.load(Ordering::SeqCst) {
            return Decision::Declined;
        }
        for w in self.lock().iter_mut().filter(|w| w.item.id == id) {
            w.item.shown = true;
        }
        self.changed();
        for page in 0..pages.len() {
            let gone = notify.notified();
            tokio::pin!(gone);
            gone.as_mut().enable();
            if declined.load(Ordering::SeqCst) {
                return Decision::Declined;
            }
            // The timer starts when the page is shown, so every page gets the full time.
            let shown = self.dialog.confirm(page_question(req, digest, pages, page));
            let (tx, rx) = tokio::sync::oneshot::channel();
            let held = Arc::clone(&turn);
            let task = tokio::spawn(async move {
                let allowed = shown.await;
                let _ = tx.send(allowed);
                // The turn is released only when every page's dialog is really closed (see the header).
                drop(held);
            });
            let answer = tokio::select! {
                r = tokio::time::timeout(self.timeout, rx) => match r {
                    Ok(Ok(true)) => None,
                    // SECURITY: fail closed; a dialog error never counts as consent (CWE-636).
                    Ok(Ok(false)) | Ok(Err(_)) => Some(Decision::Declined),
                    Err(_) => Some(Decision::Expired),
                },
                _ = &mut gone => Some(Decision::Declined),
            };
            // SECURITY: an expired or declined question must not stay on screen where a later click would look like
            // consent for something already refused (CWE-451); where dropping the dialog future closes the dialog,
            // stop the task so it closes now and the next question is not held up (CWE-400).
            if matches!(answer, Some(Decision::Expired) | Some(Decision::Declined)) && self.dialog.closes_when_dropped() {
                task.abort();
            }
            if declined.load(Ordering::SeqCst) {
                return Decision::Declined;
            }
            if let Some(d) = answer {
                return d;
            }
        }
        Decision::Allowed
    }
}

#[cfg(test)]
pub(crate) mod testdialog {
    use super::*;
    use std::sync::Mutex;

    /// Answers with a fixed value after a delay, or never; records every question. Answers in `queue` (NTI-78:
    /// a run that asks several times) are used first, in order.
    pub struct ScriptedDialog {
        pub answer: Mutex<Option<bool>>,
        pub queue: Mutex<std::collections::VecDeque<bool>>,
        pub delay: Duration,
        pub asked: Mutex<Vec<DialogQuestion>>,
        /// What the "Browse files" dialog returns (NTI-128 tests); None = cancelled.
        pub picks: Mutex<Option<Vec<std::path::PathBuf>>>,
        /// File names the "Save as" dialog was opened with (NTI-PC-7 tests); it answers with the first pick.
        pub save_names: Mutex<Vec<String>>,
        /// Runs once, while the next question is open: what another program does to the stores meanwhile.
        pub meanwhile: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl ScriptedDialog {
        pub fn new(answer: Option<bool>, delay: Duration) -> Arc<Self> {
            Arc::new(ScriptedDialog {
                answer: Mutex::new(answer),
                queue: Mutex::new(Default::default()),
                delay,
                asked: Mutex::new(vec![]),
                picks: Mutex::new(None),
                save_names: Mutex::new(vec![]),
                meanwhile: Mutex::new(None),
            })
        }
    }

    impl DialogPort for ScriptedDialog {
        fn confirm(&self, question: DialogQuestion) -> BoxFuture<bool> {
            self.asked.lock().unwrap().push(question);
            if let Some(act) = self.meanwhile.lock().unwrap().take() {
                act();
            }
            let queued = self.queue.lock().unwrap().pop_front();
            let answer = queued.or(*self.answer.lock().unwrap());
            let delay = self.delay;
            Box::pin(async move {
                tokio::time::sleep(delay).await;
                match answer {
                    Some(a) => a,
                    None => std::future::pending().await,
                }
            })
        }

        fn pick_program(&self) -> BoxFuture<Option<std::path::PathBuf>> {
            let first = self.picks.lock().unwrap().as_ref().and_then(|p| p.first().cloned());
            Box::pin(async move { first })
        }

        fn pick_folder(&self, _title: &str) -> BoxFuture<Option<std::path::PathBuf>> {
            self.pick_program()
        }

        fn pick_paths(&self, _folder: bool) -> BoxFuture<Option<Vec<std::path::PathBuf>>> {
            let picks = self.picks.lock().unwrap().clone();
            Box::pin(async move { picks })
        }

        fn pick_save_path(&self, suggested: &str) -> BoxFuture<Option<std::path::PathBuf>> {
            self.save_names.lock().unwrap().push(suggested.to_string());
            let pick = self
                .picks
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|v| v.first().cloned());
            Box::pin(async move { pick })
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

    /// A dialog that never answers and records when its future is dropped (the GTK dialog closes on drop).
    struct HangingDialog {
        closes: bool,
        dropped: Arc<AtomicBool>,
    }
    struct DropFlag(Arc<AtomicBool>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    impl DialogPort for HangingDialog {
        fn confirm(&self, _q: DialogQuestion) -> BoxFuture<bool> {
            let flag = DropFlag(self.dropped.clone());
            Box::pin(async move {
                let _flag = flag;
                std::future::pending::<bool>().await
            })
        }
        fn closes_when_dropped(&self) -> bool {
            self.closes
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_expired_question_is_closed_where_dropping_closes_it() {
        for closes in [true, false] {
            let dir = test_dir("approvals-expiry-close");
            let audit = AuditLog::open(AuditOptions::new(dir.join("audit.jsonl"))).unwrap();
            let dropped = Arc::new(AtomicBool::new(false));
            let dialog = Arc::new(HangingDialog { closes, dropped: dropped.clone() });
            let approvals = Approvals::with_timeout(dialog, audit, Duration::from_secs(120));
            let a = approvals.request(&request("Run the tool fs:write?")).await.unwrap();
            assert_eq!(a.decision, Decision::Expired);
            tokio::task::yield_now().await;
            // GTK: the dialog future is dropped at once. rfd: it stays (the turn is held until it is closed).
            assert_eq!(dropped.load(Ordering::SeqCst), closes, "closes_when_dropped = {closes}");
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

    fn long_request(detail: Vec<String>) -> ApprovalRequest {
        ApprovalRequest {
            action: "config.set".into(),
            target: "settings".into(),
            title: "Save these settings?".into(),
            detail,
            body: json!({"n": 1}),
            allow_label: Some("Save".into()),
        }
    }

    #[test]
    fn wraps_and_pages_without_cutting() {
        assert_eq!(wrap_dialog_line(&"x".repeat(300)), vec!["x".repeat(300)]);
        let long = wrap_dialog_line(&"x".repeat(700));
        assert_eq!(
            long.iter().map(|l| l.len()).collect::<Vec<_>>(),
            vec![300, 300, 104]
        );
        let face = char::from_u32(0x1f600).unwrap().to_string();
        assert_eq!(
            wrap_dialog_line(&format!("{}{face}", "x".repeat(299))),
            vec!["x".repeat(299), format!("  {face}")]
        );
        let lines = |n: usize| (1..=n).map(|i| format!("line {i}")).collect::<Vec<_>>();
        assert_eq!(layout_dialog_detail(&[]), DialogLayout::Pages(vec![vec![]]));
        match layout_dialog_detail(&lines(13)) {
            DialogLayout::Pages(p) => assert_eq!((p.len(), p[1][0].as_str()), (2, "line 13")),
            other => panic!("{other:?}"),
        }
        assert_eq!(layout_dialog_detail(&lines(97)), DialogLayout::TooLong(97));
        assert!(too_long_to_show(97).contains("97 lines; at most 96 fit on 8 pages"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_long_request_has_pages_and_the_allow_button_only_on_the_last() {
        let dir = test_dir("approvals-pages");
        let audit = AuditLog::open(AuditOptions::new(dir.join("audit.jsonl"))).unwrap();
        let dialog = ScriptedDialog::new(Some(true), Duration::from_millis(10));
        let approvals =
            Approvals::with_timeout(dialog.clone(), audit.clone(), Duration::from_secs(120));
        let mut detail: Vec<String> = (1..=20).map(|i| format!("change {i}")).collect();
        detail.push("x".repeat(650));
        let a = approvals.request(&long_request(detail)).await.unwrap();
        assert_eq!(a.decision, Decision::Allowed);
        let asked = dialog.asked.lock().unwrap().clone();
        assert_eq!(
            asked
                .iter()
                .map(|q| q.allow_label.as_str())
                .collect::<Vec<_>>(),
            vec![NEXT_PAGE_LABEL, "Save"]
        );
        assert!(asked[0].detail.contains("Page 1 of 2") && asked[1].detail.contains("Page 2 of 2"));
        let shown: String = asked
            .iter()
            .map(|q| q.detail.clone())
            .collect::<Vec<_>>()
            .join("\n");
        for i in 1..=20 {
            assert!(
                shown.lines().any(|l| l == format!("change {i}")),
                "change {i} is shown"
            );
        }
        assert_eq!(shown.matches('x').count(), 650, "nothing is cut");
        // Cancel on the first page declines and never shows the second.
        *dialog.answer.lock().unwrap() = Some(false);
        let detail: Vec<String> = (1..=13).map(|i| format!("line {i}")).collect();
        let d = approvals.request(&long_request(detail)).await.unwrap();
        assert_eq!(d.decision, Decision::Declined);
        assert_eq!(dialog.asked.lock().unwrap().len(), 3);
        // Too long to show: refused, recorded, nothing shown.
        let detail: Vec<String> = (1..=97).map(|i| format!("line {i}")).collect();
        let e = approvals.request(&long_request(detail)).await.unwrap_err();
        assert_eq!(e.code, ErrorCode::TooLarge);
        assert_eq!(dialog.asked.lock().unwrap().len(), 3);
        let last = audit.list_blocking(1)[0].clone();
        assert_eq!(
            (last.decision.as_str(), last.detail.as_str()),
            ("declined", "Refused: too long to show in full (97 lines)")
        );
        // A long question is repeated in full in the details.
        *dialog.answer.lock().unwrap() = Some(true);
        let name = "n".repeat(200);
        let mut req = request(&format!("Run the tool {name}?"));
        req.detail = vec![];
        approvals.request(&req).await.unwrap();
        let q = dialog.asked.lock().unwrap().last().unwrap().clone();
        assert!(q.message.ends_with('…'));
        assert!(q
            .detail
            .replace("\n  ", "")
            .contains(&format!("Question in full: Run the tool {name}?")));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn the_inbox_lists_and_only_declines() {
        let dir = test_dir("approvals-inbox");
        let audit = AuditLog::open(AuditOptions::new(dir.join("audit.jsonl"))).unwrap();
        let dialog = ScriptedDialog::new(None, Duration::from_millis(1));
        let approvals = Arc::new(Approvals::with_timeout(
            dialog.clone(),
            audit,
            Duration::from_secs(120),
        ));
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        approvals.set_on_change(Arc::new(move |items| {
            seen2.lock().unwrap().push(items.len())
        }));
        let (a1, a2) = (approvals.clone(), approvals.clone());
        let first = tokio::spawn(async move { a1.request(&request("First?")).await });
        tokio::time::sleep(Duration::from_millis(5)).await;
        let second = tokio::spawn(async move { a2.request(&request("Second?")).await });
        tokio::time::sleep(Duration::from_millis(5)).await;
        let pending = approvals.pending();
        assert_eq!(
            pending
                .iter()
                .map(|p| (p.title.as_str(), p.shown))
                .collect::<Vec<_>>(),
            vec![("First?", true), ("Second?", false)]
        );
        let id = &pending[0].id;
        assert_eq!(id.len(), 36);
        assert!(id.split('-').map(str::len).eq([8, 4, 4, 4, 12]));
        // The queued one first: it is never shown.
        assert!(approvals.decline(&pending[1].id));
        assert!(!approvals.decline(&pending[1].id), "only once");
        assert!(!approvals.decline("not-an-id"));
        assert!(approvals.decline(&pending[0].id));
        let (r1, r2) = (
            first.await.unwrap().unwrap(),
            second.await.unwrap().unwrap(),
        );
        assert_eq!(
            (r1.decision, r2.decision),
            (Decision::Declined, Decision::Declined)
        );
        assert_eq!(r1.entry.detail, "Declined in Activity");
        assert_eq!(
            dialog.asked.lock().unwrap().len(),
            1,
            "the queued one was never shown"
        );
        assert!(approvals.pending().is_empty());
        assert_eq!(seen.lock().unwrap().last(), Some(&0));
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
