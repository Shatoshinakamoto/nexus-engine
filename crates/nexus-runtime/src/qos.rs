// =============================================================================
// Security references in this file: CWE-400, NIST SC-5, CWE-833, CWE-362 (cited in the comments below).
//
// File: crates/nexus-runtime/src/qos.rs
// Purpose: CAP-424 (fourth mode, Domain XI) - priority QoS lanes. Interactive chat requests
//          preempt background work: while any interactive request is in flight, a thread that
//          runs in a background lane (`Sweep` or `Dream`) parks at its next transformer layer
//          boundary and resumes when the interactive work is done. Model state is untouched
//          while parked (the layer loop simply waits), so a preempted sweep produces exactly
//          the same tokens as an unpreempted one.
//
//          Lanes are per thread: a thread is `Interactive` unless code enters a background lane
//          with `enter_lane` (the sweep routes do this on their blocking worker thread). The
//          chat routes hold an `InteractiveGuard` for the duration of the request (server.rs
//          middleware). `layer_boundary()` is called before every layer by
//          `NexusEngine::forward_token_layers` (one token at a time) and by
//          `NexusEngine::forward_batch_layers` (a prompt read in chunks).
//
//          Measured yield latency (time from the first interactive arrival to the background
//          thread parking) is kept in `stats()`; the encyclopedia target is < 2 ms.
// Inputs:  none from users; lanes are set by server code paths, not by request fields.
// Outputs: parking of background threads; counters in `QosStats`.
// Trust boundaries: none crossed. Request bodies cannot pick a lane (no privilege escalation
//          of a sweep into the interactive lane through a header or field).
// Security controls:
//   - CWE-400 / NIST SC-5 (denial of service): interactive users are not starved by long
//     background sweeps.
//   - CWE-833 (deadlock) / CWE-400: a background thread never parks longer than
//     `MAX_PARK` per boundary (a leaked guard cannot freeze sweeps forever), and guards
//     decrement on drop, including during unwinding.
//   - CWE-362: counters are atomics; the park/notify pair uses a Mutex + Condvar, with the
//     condition re-checked after every wake (spurious wake-ups are harmless).
// Dependencies: std only.
// =============================================================================

use std::cell::Cell;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

/// Longest a background thread waits at one layer boundary before it continues anyway.
pub const MAX_PARK: Duration = Duration::from_secs(10);

/// Priority lane of the current thread's model work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Lane {
    /// User-facing chat / completion work (default for every thread).
    Interactive,
    /// Background sweeps (`/v1/nexus/sweep/run`, `/v1/nexus/sweep/stream`).
    Sweep,
    /// Background dreaming / consolidation work.
    Dream,
}

impl Lane {
    fn is_background(self) -> bool {
        !matches!(self, Lane::Interactive)
    }
}

thread_local! {
    static LANE: Cell<Lane> = const { Cell::new(Lane::Interactive) };
}

/// Number of interactive requests in flight (fast path: one relaxed load per layer).
static INTERACTIVE: AtomicU32 = AtomicU32::new(0);
/// Monotonic nanoseconds (since `epoch()`) when the interactive count last went 0 -> 1.
static ARRIVAL_NS: AtomicU64 = AtomicU64::new(0);
static YIELDS: AtomicU64 = AtomicU64::new(0);
static LAST_YIELD_NS: AtomicU64 = AtomicU64::new(0);
static MAX_YIELD_NS: AtomicU64 = AtomicU64::new(0);
static PARK_TIMEOUTS: AtomicU64 = AtomicU64::new(0);

/// Park / wake pair. The mutex guards nothing but the condition wait itself.
static PARK: (Mutex<()>, Condvar) = (Mutex::new(()), Condvar::new());

fn epoch() -> Instant {
    static E: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    *E.get_or_init(Instant::now)
}

fn now_ns() -> u64 {
    u64::try_from(epoch().elapsed().as_nanos()).unwrap_or(u64::MAX)
}

/// Lane of the current thread.
pub fn current_lane() -> Lane {
    LANE.with(|l| l.get())
}

/// Restores the previous lane of this thread on drop.
pub struct LaneGuard {
    prev: Lane,
}

impl Drop for LaneGuard {
    fn drop(&mut self) {
        let prev = self.prev;
        LANE.with(|l| l.set(prev));
    }
}

/// Puts the current thread into `lane` until the guard is dropped.
pub fn enter_lane(lane: Lane) -> LaneGuard {
    let prev = LANE.with(|l| l.replace(lane));
    LaneGuard { prev }
}

/// Marks one interactive request in flight until dropped.
pub struct InteractiveGuard(());

impl Drop for InteractiveGuard {
    fn drop(&mut self) {
        // SECURITY: saturating decrement under the park mutex, then wake every parked thread
        // (CWE-362: no lost wake-up between a parker's check and its wait).
        let _g = PARK.0.lock().unwrap_or_else(|p| p.into_inner());
        let _ = INTERACTIVE.try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1));
        PARK.1.notify_all();
    }
}

/// Starts an interactive request: background lanes yield at their next layer boundary.
pub fn interactive_begin() -> InteractiveGuard {
    let _g = PARK.0.lock().unwrap_or_else(|p| p.into_inner());
    if INTERACTIVE.fetch_add(1, Ordering::AcqRel) == 0 {
        ARRIVAL_NS.store(now_ns(), Ordering::Release);
    }
    InteractiveGuard(())
}

/// Number of interactive requests in flight.
pub fn interactive_in_flight() -> u32 {
    INTERACTIVE.load(Ordering::Acquire)
}

/// Called before every transformer layer. Interactive threads return at once; a background
/// thread parks while interactive work is in flight (at most `MAX_PARK`).
#[inline]
pub fn layer_boundary() {
    if INTERACTIVE.load(Ordering::Relaxed) == 0 {
        return;
    }
    if !current_lane().is_background() {
        return;
    }
    park_background();
}

#[cold]
fn park_background() {
    let (lock, cv) = &PARK;
    let mut g = lock.lock().unwrap_or_else(|p| p.into_inner());
    if INTERACTIVE.load(Ordering::Acquire) == 0 {
        return;
    }
    // Yield latency: arrival of the interactive request -> this thread parks.
    let lat = now_ns().saturating_sub(ARRIVAL_NS.load(Ordering::Acquire));
    YIELDS.fetch_add(1, Ordering::Relaxed);
    LAST_YIELD_NS.store(lat, Ordering::Relaxed);
    MAX_YIELD_NS.fetch_max(lat, Ordering::Relaxed);
    let deadline = Instant::now() + MAX_PARK;
    while INTERACTIVE.load(Ordering::Acquire) > 0 {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            // SECURITY (CWE-833): a leaked guard cannot stop background work for ever.
            PARK_TIMEOUTS.fetch_add(1, Ordering::Relaxed);
            return;
        }
        g = cv
            .wait_timeout(g, left)
            .unwrap_or_else(|p| p.into_inner())
            .0;
    }
}

/// Counters for status pages and tests.
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct QosStats {
    /// Interactive requests in flight now.
    pub interactive_in_flight: u32,
    /// Times a background thread parked at a layer boundary.
    pub yields: u64,
    /// Yield latency of the most recent park, microseconds.
    pub last_yield_us: f64,
    /// Largest yield latency seen, microseconds.
    pub max_yield_us: f64,
    /// Parks that ended by `MAX_PARK` instead of the interactive work finishing.
    pub park_timeouts: u64,
}

/// Snapshot of the QoS counters.
pub fn stats() -> QosStats {
    QosStats {
        interactive_in_flight: interactive_in_flight(),
        yields: YIELDS.load(Ordering::Relaxed),
        last_yield_us: LAST_YIELD_NS.load(Ordering::Relaxed) as f64 / 1e3,
        max_yield_us: MAX_YIELD_NS.load(Ordering::Relaxed) as f64 / 1e3,
        park_timeouts: PARK_TIMEOUTS.load(Ordering::Relaxed),
    }
}

/// Paths whose requests are interactive (the chat / completion surface).
/// `/api/v1/chat` is the LM Studio-compatible chat (NTI-14).
pub const INTERACTIVE_PATHS: &[&str] = &[
    "/v1/chat/completions",
    "/v1/completions",
    "/api/chat",
    "/api/generate",
    "/api/v1/chat",
    "/v1/nexus/alternatives",
];

/// Axum middleware: holds an [`InteractiveGuard`] while an interactive route runs. The guard
/// moves into the response body, so a streamed answer keeps background lanes parked until its
/// last byte is sent (or the client disconnects and the body is dropped).
pub async fn interactive_lane_middleware(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    if !INTERACTIVE_PATHS.contains(&req.uri().path()) {
        return next.run(req).await;
    }
    let guard = interactive_begin();
    let resp = next.run(req).await;
    let (parts, body) = resp.into_parts();
    let stream = futures_util::StreamExt::map(body.into_data_stream(), move |chunk| {
        let _keep = &guard; // dropped with the stream: end of body or client disconnect
        chunk
    });
    axum::response::Response::from_parts(parts, axum::body::Body::from_stream(stream))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lanes_nest_and_restore() {
        assert_eq!(current_lane(), Lane::Interactive);
        {
            let _a = enter_lane(Lane::Sweep);
            assert_eq!(current_lane(), Lane::Sweep);
            {
                let _b = enter_lane(Lane::Dream);
                assert_eq!(current_lane(), Lane::Dream);
            }
            assert_eq!(current_lane(), Lane::Sweep);
        }
        assert_eq!(current_lane(), Lane::Interactive);
    }

    #[test]
    fn interactive_thread_never_parks() {
        let _g = interactive_begin();
        let t = Instant::now();
        layer_boundary();
        assert!(t.elapsed() < Duration::from_millis(50));
    }
}
