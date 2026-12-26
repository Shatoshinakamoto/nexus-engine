//! File: crates/nexus-runtime/src/request_cancel.rs
//!
//! Purpose: NTI-115 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md): stop generation when the client that asked for
//! it has gone. Found by NTI-100: coding-agent clients give up on long prompts (a 14k-token prompt takes over ten
//! minutes to read on a 4-core CPU) and retry, and every abandoned request kept computing to the end, so the
//! runtime fell further behind with each retry.
//!
//! How: the request handler installs a probe for the worker thread that runs the generation ([`CancelGuard`]); the
//! prompt-reading loop (`GenSession::prefill`, once per sub-chunk of at most 64 tokens, and between two layers when a
//! model from the disk takes more tokens per pass) and the per-token callbacks ask [`requested`]. A streaming
//! handler's probe is "the stream's receiver is gone"; a plain handler holds an [`AliveGuard`] in its future, so when
//! the server drops the future (the connection closed) the flag flips.
//!
//! Trust boundaries: none crossed; the probe reads only local state of this request. A thread-local is used so the
//! many generation entry points need no new parameter; the guard removes the probe when the worker's job ends, so
//! a pooled thread never carries a stale probe into the next request (CWE-668).
//!
//! Security: freeing the CPU from abandoned work limits resource exhaustion by retries or by a client that opens
//! and drops requests (CWE-400, CWE-770). Cancelling never changes the result of a request that is still wanted.
//!
//! Dependencies: std only.

use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

thread_local! {
    static PROBE: RefCell<Option<Box<dyn Fn() -> bool>>> = const { RefCell::new(None) };
}

/// Generations stopped because their client had gone (process-wide, for diagnostics and tests).
static CANCELLED: AtomicU64 = AtomicU64::new(0);

/// Installs a cancel probe for this thread until the guard drops.
pub struct CancelGuard {
    // The generation counts as in-flight work, so idle suspension (CAP-421) never releases weight pages under it.
    _busy: crate::idle_suspend::BusyGuard,
}

impl CancelGuard {
    /// `probe` returns `true` once the request's client has gone.
    pub fn set(probe: impl Fn() -> bool + 'static) -> Self {
        PROBE.with(|p| *p.borrow_mut() = Some(Box::new(probe)));
        CancelGuard {
            _busy: crate::idle_suspend::busy(),
        }
    }
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        // Count once per request: a request whose client had gone by the time its worker finished was stopped early
        // (prefill error or decode callback returning `false`), so the count says how often the probe saved work.
        if requested() {
            CANCELLED.fetch_add(1, Ordering::Relaxed);
        }
        PROBE.with(|p| *p.borrow_mut() = None);
    }
}

/// True when this thread's request has a probe and the probe says its client is gone.
pub fn requested() -> bool {
    PROBE.with(|p| p.borrow().as_ref().is_some_and(|f| f()))
}

/// The error a generation ends with when its client has gone (counted when the request's guard drops).
pub fn cancelled_error() -> crate::error::RuntimeError {
    crate::error::RuntimeError::InvalidInput("client-disconnected: generation stopped".into())
}

/// Requests whose client had gone before their generation finished (shown on `/health`).
pub fn cancelled_count() -> u64 {
    CANCELLED.load(Ordering::Relaxed)
}

/// Held by an async handler: when the handler's future is dropped (its client closed the connection), the shared
/// flag turns `false`.
pub struct AliveGuard(Arc<AtomicBool>);

impl Drop for AliveGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// A new alive flag and the guard that clears it on drop.
pub fn alive() -> (Arc<AtomicBool>, AliveGuard) {
    let f = Arc::new(AtomicBool::new(true));
    (f.clone(), AliveGuard(f))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_is_scoped_to_the_guard_and_the_thread() {
        assert!(!requested());
        let before = cancelled_count();
        let (flag, guard) = alive();
        {
            let f = flag.clone();
            let _g = CancelGuard::set(move || !f.load(Ordering::SeqCst));
            assert!(!requested());
            // Another thread never sees this thread's probe.
            assert!(!std::thread::spawn(requested).join().unwrap());
            drop(guard);
            assert!(requested());
        }
        // The guard is gone: a later job on this thread starts clean.
        assert!(!requested());
        // The dropped guard saw a gone client, so it counted one stopped request (other tests may add more).
        assert!(cancelled_count() > before);
        let _ = cancelled_error();
    }
}
