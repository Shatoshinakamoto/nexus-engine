// =============================================================================
// Security references in this file: CWE-400, CWE-89, CWE-662, CWE-460, CWE-362, NIST AU-2 (cited in the comments below).
//
// File: crates/nexus-runtime/src/interrupt.rs
// Purpose: CAP-411 (fourth mode, Domain XI) - user interrupt that keeps the exact model state.
//          A user interrupt (Ctrl+C in a client, a Stop button) sets a flag; generation checks it
//          before every token, so it stops at token granularity. At that point:
//            1. an open tool savepoint (SQLite `SAVEPOINT`) is rolled back, so a half-executed tool
//               call leaves no partial writes;
//            2. the session is snapshotted with `GenSession::checkpoint` (KV pages copy-on-write
//               plus the per-layer SSM / recurrent state, RCR-6), so nothing computed so far is lost;
//            3. the caller can inject a correction (`resume_with_correction`, a user turn through the
//               model's own chat markers, RCR-4) and continue the same session without re-reading
//               the prompt, or roll back to the snapshot and continue exactly as if never stopped.
// Inputs:  a running `GenSession`, an `InterruptHandle` shared with the UI thread, an optional
//          `ToolSavepoint` over the tool's SQLite connection, correction text from the user.
// Outputs: `RunOutcome` (finished, or the interrupt point with its snapshot).
// Trust boundaries: correction text is user input; it goes through the session's injection path,
//          which tokenizes it as ordinary text and caps its size (`MAX_INJECT_TOKENS`, CWE-400).
// Security controls:
//   - CWE-89: savepoint names are built from a `u32` only, never from caller text.
//   - CWE-662 / CWE-460 (cleanup on thrown exception): a `ToolSavepoint` dropped while open rolls
//     back (error and panic paths included), so a tool write is never left half-committed.
//   - CWE-362: the interrupt flag is an atomic shared by `Arc`; it is cleared only by the
//     generating side after it acted on it.
//   - NIST AU-2: the interrupt point records the token count and time, for the session log.
// Dependencies: `rusqlite` (workspace pin, bundled SQLite; already a dependency of this crate).
// =============================================================================

use crate::engine::{GenSession, SessionCheckpoint};
use crate::error::{Result, RuntimeError};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Shared interrupt flag (clone it into the UI / signal-handler side).
#[derive(Clone, Default)]
pub struct InterruptHandle(Arc<AtomicBool>);

impl InterruptHandle {
    /// A new, un-raised handle.
    pub fn new() -> Self {
        Self::default()
    }
    /// Raises the interrupt (callable from any thread or a signal-safe context: one atomic store).
    pub fn request(&self) {
        self.0.store(true, Ordering::Release);
    }
    /// True while an interrupt is pending.
    pub fn is_requested(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
    fn clear(&self) {
        self.0.store(false, Ordering::Release);
    }
}

/// An uncommitted unit of tool work on a SQLite connection (`SAVEPOINT nexus_tool_<id>`).
pub struct ToolSavepoint<'c> {
    conn: &'c rusqlite::Connection,
    name: String,
    open: bool,
}

impl<'c> ToolSavepoint<'c> {
    /// Opens `SAVEPOINT nexus_tool_<id>`.
    ///
    /// # Security
    /// The name is built from the `u32` only (CWE-89).
    pub fn begin(conn: &'c rusqlite::Connection, id: u32) -> Result<Self> {
        let name = format!("nexus_tool_{id}");
        conn.execute_batch(&format!("SAVEPOINT {name};"))
            .map_err(|e| RuntimeError::InvalidInput(format!("tool savepoint failed: {e}")))?;
        Ok(Self {
            conn,
            name,
            open: true,
        })
    }
    /// Commits the tool's writes (`RELEASE`).
    pub fn commit(mut self) -> Result<()> {
        self.open = false;
        self.conn
            .execute_batch(&format!("RELEASE SAVEPOINT {};", self.name))
            .map_err(|e| RuntimeError::InvalidInput(format!("tool commit failed: {e}")))
    }
    /// Undoes the tool's writes. Returns true when there was something open to roll back.
    pub fn rollback(&mut self) -> bool {
        if !self.open {
            return false;
        }
        self.open = false;
        self.conn
            .execute_batch(&format!(
                "ROLLBACK TO SAVEPOINT {0}; RELEASE SAVEPOINT {0};",
                self.name
            ))
            .is_ok()
    }
    /// True until committed or rolled back.
    pub fn is_open(&self) -> bool {
        self.open
    }
}

impl Drop for ToolSavepoint<'_> {
    fn drop(&mut self) {
        // SECURITY (CWE-460): never leave a tool write half-committed on an error or panic path.
        let _ = self.rollback();
    }
}

/// Where an interrupted generation stopped.
pub struct InterruptPoint<'e> {
    /// Exact snapshot of the session at the interrupt (KV + recurrent state + sampler position).
    pub checkpoint: SessionCheckpoint<'e>,
    /// Tokens generated before the interrupt.
    pub generated: usize,
    /// True when an open tool savepoint was rolled back.
    pub tool_rolled_back: bool,
    /// Unix milliseconds of the interrupt (AU-2).
    pub at_unix_ms: u128,
}

/// Outcome of [`run_until_interrupt`].
pub enum RunOutcome<'e> {
    /// Generation ended on its own (stop, length); call `GenSession::finish` for the result.
    Finished,
    /// The user interrupted; the session is still alive and can be resumed.
    Interrupted(InterruptPoint<'e>),
}

/// Runs `session` to the end or until `handle` is raised, checking before every prefill chunk
/// and every token.
pub fn run_until_interrupt<'e, F: FnMut(u32, &str) -> bool>(
    session: &mut GenSession<'e>,
    handle: &InterruptHandle,
    mut tool: Option<&mut ToolSavepoint<'_>>,
    on_token: &mut F,
) -> Result<RunOutcome<'e>> {
    loop {
        if handle.is_requested() {
            let tool_rolled_back = tool.as_deref_mut().is_some_and(|t| t.rollback());
            let checkpoint = session.checkpoint();
            handle.clear();
            let at_unix_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0);
            return Ok(RunOutcome::Interrupted(InterruptPoint {
                generated: checkpoint.generated(),
                checkpoint,
                tool_rolled_back,
                at_unix_ms,
            }));
        }
        if session.needs_prefill() {
            session.prefill(session.prefill_chunk(64))?;
            continue;
        }
        if session.is_done() {
            return Ok(RunOutcome::Finished);
        }
        session.step(on_token)?;
    }
}

/// Injects the user's correction as a new user turn (or plain text when the model has no chat
/// markers) into the interrupted session, which then continues without re-reading its prompt.
///
/// # Security
/// `correction` is user text: tokenized as ordinary text (control markup is not turned into
/// control tokens) and size-capped by the session's injection mailbox (CWE-400).
pub fn resume_with_correction(session: &mut GenSession<'_>, correction: &str) -> Result<()> {
    if correction.trim().is_empty() {
        return Err(RuntimeError::InvalidInput(
            "correction must not be empty".into(),
        ));
    }
    session
        .inject_user_turn(correction)
        .or_else(|_| session.inject_text(correction))
}
