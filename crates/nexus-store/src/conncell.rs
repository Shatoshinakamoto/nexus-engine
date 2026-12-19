// =============================================================================
// File: crates/nexus-store/src/conncell.rs
// Purpose: The one SQLite connection a store owns, plus "transitions": a caller can run several
//          store operations as ONE atomic unit (an outer SAVEPOINT) that commits or rolls back as
//          a whole (fourth mode Domain VII rollback / crash-recovery and canary qualities,
//          2026-12-08). While a transition is open, only the thread that opened it can use the
//          connection; every other caller waits, so no other caller's writes ever land inside
//          (and get rolled back with) someone else's transition.
//
//          Write paths call `begin_write`: outside a transition it opens a normal transaction
//          (IMMEDIATE for writers), inside one it opens a nested SAVEPOINT, so existing store
//          methods compose inside a transition without "cannot start a transaction within a
//          transaction" errors.
//
// Inputs:  none from callers beyond closures run by the owning thread.
// Outputs: locked connection guards, write transactions.
// Security controls:
//   - NIST SC-28 / SI-7 (integrity): a failed transition leaves the database exactly at its
//     pre-transition state (ROLLBACK TO SAVEPOINT), including when the body panics.
//   - CWE-362 (race condition): the owner gate is taken before the connection mutex (fixed lock
//     order owner -> conn, no deadlock), so a foreign thread can never interleave writes into an
//     open transition.
//   - CWE-89: savepoint names are constants; no caller text reaches SQL here.
//   - CWE-400: transitions do not nest (refused), so there is at most one open per connection.
// Dependencies: std, rusqlite (already used by this crate).
// =============================================================================

use rusqlite::{Connection, Savepoint, Transaction, TransactionBehavior};
use std::ops::Deref;
use std::sync::{Condvar, Mutex, MutexGuard};
use std::thread::ThreadId;

#[cfg(feature = "sqlite-nx")]
use crate::StoreError;

/// Name of the outer savepoint of a transition (constant: no caller text in SQL, CWE-89).
#[cfg(feature = "sqlite-nx")]
const TRANSITION_SAVEPOINT: &str = "nexus_transition";

/// A connection guarded by a mutex plus an "owner" gate for transitions.
pub(crate) struct ConnCell {
    conn: Mutex<Connection>,
    owner: Mutex<Option<ThreadId>>,
    owner_cv: Condvar,
    /// Active SLA deadline of the owning caller (qualities::with_sla), if any. Every progress
    /// handler installed on this connection also honours it (see `install_progress`).
    #[cfg(feature = "sqlite-nx")]
    deadline: Mutex<Option<std::time::Instant>>,
}

impl std::fmt::Debug for ConnCell {
    /// The connection itself is not printed (no paths or data in logs, CWE-532).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ConnCell(<sqlite connection>)")
    }
}

impl ConnCell {
    /// Wraps an open connection.
    pub(crate) fn new(conn: Connection) -> Self {
        Self {
            conn: Mutex::new(conn),
            owner: Mutex::new(None),
            owner_cv: Condvar::new(),
            #[cfg(feature = "sqlite-nx")]
            deadline: Mutex::new(None),
        }
    }

    /// Locks the connection. Waits while another thread owns an open transition.
    ///
    /// # Security
    /// Lock order is always owner gate -> connection (CWE-362/CWE-833). A poisoned mutex is
    /// recovered: SQLite rolls back any half-finished statement of the panicking thread.
    pub(crate) fn lock(&self) -> MutexGuard<'_, Connection> {
        let me = std::thread::current().id();
        let mut owner = self.owner.lock().unwrap_or_else(|e| e.into_inner());
        while owner.is_some_and(|t| t != me) {
            owner = self.owner_cv.wait(owner).unwrap_or_else(|e| e.into_inner());
        }
        // Holding the owner gate while taking the connection closes the window in which a
        // transition could start between the check above and our first statement.
        let guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        drop(owner);
        guard
    }

    // Used by the opt-in SQLite-NX quality layer (sqlite_nx/qualities.rs).
    #[cfg(feature = "sqlite-nx")]
    /// The SLA deadline in force for the current caller, if any.
    pub(crate) fn deadline(&self) -> Option<std::time::Instant> {
        *self.deadline.lock().unwrap_or_else(|e| e.into_inner())
    }

    // Used by the opt-in SQLite-NX quality layer (sqlite_nx/qualities.rs).
    #[cfg(feature = "sqlite-nx")]
    /// Sets or clears the SLA deadline (only called by the exclusive SLA runner).
    pub(crate) fn set_deadline(&self, d: Option<std::time::Instant>) {
        *self.deadline.lock().unwrap_or_else(|e| e.into_inner()) = d;
    }

    // Used by the opt-in SQLite-NX quality layer (sqlite_nx/qualities.rs).
    #[cfg(feature = "sqlite-nx")]
    /// Runs `f` while this thread owns the connection (no savepoint): other threads wait.
    /// Re-entrant for the owning thread (then `f` just runs).
    pub(crate) fn exclusive<T>(&self, f: impl FnOnce() -> T) -> Result<T, StoreError> {
        let me = std::thread::current().id();
        {
            let mut owner = self.owner.lock().unwrap_or_else(|e| e.into_inner());
            if *owner == Some(me) {
                drop(owner);
                return Ok(f());
            }
            while owner.is_some() {
                owner = self.owner_cv.wait(owner).unwrap_or_else(|e| e.into_inner());
            }
            *owner = Some(me);
        }
        let _release = Release(self);
        Ok(f())
    }

    // Used by the opt-in SQLite-NX quality layer (sqlite_nx/qualities.rs).
    #[cfg(feature = "sqlite-nx")]
    /// Runs `body` as one atomic transition on this thread. If `body` errors, panics or
    /// `verify` returns false, the database goes back to its state before the call.
    ///
    /// See [`TransitionOutcome`] for what is returned.
    ///
    /// # Errors
    /// `Validation` when called inside another transition (no nesting); errors of `body`.
    pub(crate) fn transition<T>(
        &self,
        body: impl FnOnce() -> Result<T, StoreError>,
        verify: impl FnOnce(&T) -> bool,
    ) -> Result<TransitionOutcome<T>, StoreError> {
        let me = std::thread::current().id();
        {
            let mut owner = self.owner.lock().unwrap_or_else(|e| e.into_inner());
            if *owner == Some(me) {
                return Err(StoreError::Validation("transitions do not nest".into()));
            }
            while owner.is_some() {
                owner = self.owner_cv.wait(owner).unwrap_or_else(|e| e.into_inner());
            }
            *owner = Some(me);
        }
        // From here on we own the gate; `Release` frees it on every path (also unwinding).
        let _release = Release(self);

        {
            let conn = self.lock();
            if !conn.is_autocommit() {
                return Err(StoreError::Validation(
                    "a transaction is already open on this connection".into(),
                ));
            }
            // SECURITY: constant savepoint name (CWE-89).
            conn.execute_batch(&format!("SAVEPOINT {TRANSITION_SAVEPOINT};"))?;
        }
        let rollback = |cell: &ConnCell| -> Result<std::time::Duration, StoreError> {
            let conn = cell.lock();
            let t = std::time::Instant::now();
            // SECURITY: constant savepoint name (CWE-89).
            conn.execute_batch(&format!("ROLLBACK TO SAVEPOINT {TRANSITION_SAVEPOINT}; RELEASE SAVEPOINT {TRANSITION_SAVEPOINT};"))?;
            Ok(t.elapsed())
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(body));
        match result {
            Ok(Ok(v)) if verify(&v) => {
                let conn = self.lock();
                // SECURITY: constant savepoint name (CWE-89).
                conn.execute_batch(&format!("RELEASE SAVEPOINT {TRANSITION_SAVEPOINT};"))?;
                Ok(TransitionOutcome::Committed(v))
            }
            Ok(Ok(_)) => Ok(TransitionOutcome::RolledBack {
                rollback: rollback(self)?,
                error: None,
            }),
            Ok(Err(e)) => Ok(TransitionOutcome::RolledBack {
                rollback: rollback(self)?,
                error: Some(e.to_string()),
            }),
            Err(p) => {
                let _ = rollback(self);
                std::panic::resume_unwind(p)
            }
        }
    }
}

/// Frees the owner gate when dropped (normal return, error or panic).
#[cfg(feature = "sqlite-nx")]
struct Release<'a>(&'a ConnCell);
#[cfg(feature = "sqlite-nx")]
impl Drop for Release<'_> {
    fn drop(&mut self) {
        let mut owner = self.0.owner.lock().unwrap_or_else(|e| e.into_inner());
        *owner = None;
        self.0.owner_cv.notify_all();
    }
}

/// Result of a transition.
#[cfg(feature = "sqlite-nx")]
#[derive(Debug, Clone, PartialEq)]
pub enum TransitionOutcome<T> {
    /// Body succeeded and `verify` accepted: all its writes are committed.
    Committed(T),
    /// Body failed or was refused: the database is back at the pre-transition state.
    /// `rollback` is the time the ROLLBACK TO SAVEPOINT took; `error` the body's error text.
    RolledBack {
        rollback: std::time::Duration,
        error: Option<String>,
    },
}

/// A write transaction: a real transaction outside a transition, a nested savepoint inside one.
pub(crate) enum WriteTx<'c> {
    Tx(Transaction<'c>),
    Sp(Savepoint<'c>),
}

impl Deref for WriteTx<'_> {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        match self {
            WriteTx::Tx(t) => t,
            WriteTx::Sp(s) => s,
        }
    }
}

impl WriteTx<'_> {
    /// Commits (transaction) or releases (savepoint). Dropping without commit rolls back.
    pub(crate) fn commit(self) -> rusqlite::Result<()> {
        match self {
            WriteTx::Tx(t) => t.commit(),
            WriteTx::Sp(s) => s.commit(),
        }
    }
}

/// SQLite VM steps between progress-handler calls.
#[cfg(feature = "sqlite-nx")]
pub(crate) const PROGRESS_EVERY: i32 = 1000;

/// Installs the one progress handler a connection can have, composed of an optional SLA
/// deadline and an optional step budget (in handler calls). With neither, removes it.
///
/// # Security
/// Composing (instead of each feature installing its own handler) means a sandbox step budget
/// can never silently replace an SLA deadline or the other way round (CWE-400).
#[cfg(feature = "sqlite-nx")]
pub(crate) fn install_progress(
    conn: &mut Connection,
    deadline: Option<std::time::Instant>,
    budget: Option<u64>,
) -> rusqlite::Result<()> {
    if deadline.is_none() && budget.is_none() {
        return conn.progress_handler(0, None::<fn() -> bool>);
    }
    let mut calls = 0u64;
    conn.progress_handler(
        PROGRESS_EVERY,
        Some(move || {
            calls += 1;
            deadline.is_some_and(|d| std::time::Instant::now() > d)
                || budget.is_some_and(|b| calls > b)
        }),
    )
}

/// Opens a write transaction that nests inside an open transition.
pub(crate) fn begin_write(
    conn: &mut Connection,
    behavior: TransactionBehavior,
) -> rusqlite::Result<WriteTx<'_>> {
    if conn.is_autocommit() {
        Ok(WriteTx::Tx(conn.transaction_with_behavior(behavior)?))
    } else {
        Ok(WriteTx::Sp(conn.savepoint()?))
    }
}
