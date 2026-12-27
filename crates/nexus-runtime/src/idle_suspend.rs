// =============================================================================
// Security references in this file: CWE-119, CWE-1188, CWE-400, NIST SC-6, CWE-20, CWE-191, CWE-200 (cited in the comments below).
//
// File: crates/nexus-runtime/src/idle_suspend.rs
// Purpose: CAP-421 (fourth mode, Domain XI) - zero-overhead idle suspension. Model weights are
//          clean, read-only file mappings, so when the runtime has been idle for a while (default
//          60 s) it hands every file-backed weight page back to the OS (`madvise(MADV_DONTNEED)` on
//          Unix, `VirtualUnlock` on Windows, via `neuro_elastic::release_range`). Nothing is lost: the
//          next request faults the pages back in from the file. RAM buffers (tensors transcoded at
//          load, norm vectors) are never released (that would turn weights into zeros).
//
//          The server records activity on every request (middleware) and runs one background task
//          that never suspends while a request is in flight (`busy()` guards held by the middleware and
//          by every generation worker, 2026-12-13 fix: a long prompt used to lose its weight pages
//          60 s after it ARRIVED, mid-prefill, because only arrival counted as activity). The task
//          checks the idle clock every few seconds; `NEXUS_IDLE_SUSPEND_SECS` sets the idle
//          time (0 turns suspension off). Residency is read from `/proc/self/pagemap` on Linux, so the
//          released figure is observed, not assumed.
// Inputs:  the loaded engines (trusted, owned by the server); the env var above (bounded parse).
// Outputs: released bytes and resident-page measurements (`SuspendReport`); log line on suspend.
// Trust boundaries: none crossed; no request data reaches this module.
// Security controls:
//   - CWE-119 / CWE-1188: only pages of file-backed tensors are released (checked per tensor with
//     `NexusFile::tensor_is_file_backed`), only whole pages strictly inside each tensor.
//   - CWE-400 / NIST SC-6 (resource availability): idle models stop holding RAM other programs need.
//   - CWE-20: `NEXUS_IDLE_SUSPEND_SECS` accepts 0..=86400 only; anything else keeps the default.
// Dependencies: `libc` (already pinned =0.2.191 in this crate) for `sysconf`.
// =============================================================================

use crate::engine::NexusEngine;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Default idle time before weights are released.
pub const DEFAULT_IDLE: Duration = Duration::from_secs(60);

/// Seconds (since `epoch()`) of the last recorded activity.
static LAST_ACTIVITY_MS: AtomicU64 = AtomicU64::new(0);
/// Activity counter value at the last suspension (so one idle period suspends once).
static SUSPENDED_AT_MS: AtomicU64 = AtomicU64::new(u64::MAX);

fn epoch() -> Instant {
    static E: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    *E.get_or_init(Instant::now)
}

fn now_ms() -> u64 {
    u64::try_from(epoch().elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Records activity (every request does this through the server middleware).
pub fn note_activity() {
    LAST_ACTIVITY_MS.store(now_ms(), Ordering::Release);
}

/// Requests (and generation workers) running now. Suspension waits while this is above zero.
static IN_FLIGHT: AtomicU64 = AtomicU64::new(0);

/// Held while a request or a generation runs; dropping it ends the work and restarts the idle clock.
pub struct BusyGuard {
    _private: (),
}

/// Marks work as running until the returned guard drops (nesting is fine: it is a counter).
pub fn busy() -> BusyGuard {
    IN_FLIGHT.fetch_add(1, Ordering::AcqRel);
    note_activity();
    BusyGuard { _private: () }
}

impl Drop for BusyGuard {
    fn drop(&mut self) {
        // The idle period starts when the work ENDS, not when the request arrived.
        note_activity();
        // Saturating: never wraps below zero even if guards were mismatched (CWE-191).
        let _ = IN_FLIGHT.try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            Some(n.saturating_sub(1))
        });
    }
}

/// Requests or generations running now.
pub fn in_flight() -> u64 {
    IN_FLIGHT.load(Ordering::Acquire)
}

/// Time since the last recorded activity.
pub fn idle_for() -> Duration {
    Duration::from_millis(now_ms().saturating_sub(LAST_ACTIVITY_MS.load(Ordering::Acquire)))
}

/// Idle time from `NEXUS_IDLE_SUSPEND_SECS` (`None` = off). A bare number is seconds, `10min` is read with its unit
/// (OMS-E4). SECURITY: bounded parse, wrong dimension refused (CWE-20, CWE-1284); the default then applies, and the
/// reason is printed once.
pub fn configured_idle() -> Option<Duration> {
    let Ok(v) = std::env::var("NEXUS_IDLE_SUSPEND_SECS") else {
        return Some(DEFAULT_IDLE);
    };
    match nexus_sheet::quantity::whole(&v, "s", "s", 0, 86_400) {
        Ok(0) => None,
        Ok(s) => Some(Duration::from_secs(s)),
        Err(e) => {
            static TOLD: std::sync::Once = std::sync::Once::new();
            TOLD.call_once(|| {
                eprintln!(
                    "[nexus-runtime] warning: NEXUS_IDLE_SUSPEND_SECS: {e}; using the default"
                )
            });
            Some(DEFAULT_IDLE)
        }
    }
}

/// Totals across suspensions (for the idle-period snapshot).
static SUSPENSIONS: AtomicU64 = AtomicU64::new(0);
static RELEASED_TOTAL: AtomicU64 = AtomicU64::new(0);

/// The idle-suspension controller state (Domain XI topic 7, 2026-12-08): a serialisable snapshot of
/// the clock and counters `maybe_suspend` decides on. `due()` is the exact decision rule the
/// server uses; `mark_suspended()` is the exact bookkeeping it does.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct IdlePeriod {
    /// Idle time before suspension, ms (0..=86_400_000).
    pub idle_after_ms: u64,
    /// Clock (ms since process start) when the snapshot was taken.
    pub now_ms: u64,
    /// Clock of the last recorded activity.
    pub last_activity_ms: u64,
    /// The activity time whose idle period was already suspended (once per period).
    pub suspended_for_activity_ms: Option<u64>,
    /// Suspensions so far.
    pub suspensions: u64,
    /// Bytes handed back so far.
    pub released_bytes: u64,
}

impl IdlePeriod {
    /// Fresh controller at time `now_ms` with activity at `now_ms`.
    pub fn new(idle_after: Duration, now_ms: u64) -> Self {
        Self {
            idle_after_ms: u64::try_from(idle_after.as_millis())
                .unwrap_or(u64::MAX)
                .min(86_400_000),
            now_ms,
            last_activity_ms: now_ms,
            suspended_for_activity_ms: None,
            suspensions: 0,
            released_bytes: 0,
        }
    }

    /// Consistency: activity not in the future, suspension mark not after the last activity, idle
    /// time within the configured bound.
    pub fn check(&self) -> crate::error::Result<()> {
        let bad = |m: &str| crate::error::RuntimeError::InvalidInput(format!("idle period: {m}"));
        if self.idle_after_ms > 86_400_000 {
            return Err(bad("idle_after_ms above 1 day"));
        }
        if self.last_activity_ms > self.now_ms {
            return Err(bad("activity in the future"));
        }
        if self
            .suspended_for_activity_ms
            .is_some_and(|s| s > self.last_activity_ms)
        {
            return Err(bad("suspension mark after the last activity"));
        }
        if self.suspended_for_activity_ms.is_some() && self.suspensions == 0 {
            return Err(bad("marked suspended with no suspension counted"));
        }
        Ok(())
    }

    /// Idle time at the snapshot.
    pub fn idle_ms(&self) -> u64 {
        self.now_ms.saturating_sub(self.last_activity_ms)
    }

    /// True when the weights should be released now: idle long enough and not yet suspended in
    /// this idle period.
    pub fn due(&self) -> bool {
        self.idle_ms() >= self.idle_after_ms
            && self.suspended_for_activity_ms != Some(self.last_activity_ms)
    }

    /// Records a suspension of this idle period that released `released` bytes.
    pub fn mark_suspended(&mut self, released: u64) {
        self.suspended_for_activity_ms = Some(self.last_activity_ms);
        self.suspensions = self.suspensions.saturating_add(1);
        self.released_bytes = self.released_bytes.saturating_add(released);
    }

    /// Activity at the current clock (a request arrived).
    pub fn note(&mut self) {
        self.last_activity_ms = self.now_ms;
    }

    /// Moves the clock forward.
    pub fn advance(&mut self, ms: u64) {
        self.now_ms = self.now_ms.saturating_add(ms);
    }
}

/// Snapshot of the process-wide controller for idle time `idle`.
pub fn snapshot(idle: Duration) -> IdlePeriod {
    let suspended = SUSPENDED_AT_MS.load(Ordering::Acquire);
    IdlePeriod {
        suspended_for_activity_ms: (suspended != u64::MAX).then_some(suspended),
        suspensions: SUSPENSIONS.load(Ordering::Acquire),
        released_bytes: RELEASED_TOTAL.load(Ordering::Acquire),
        last_activity_ms: LAST_ACTIVITY_MS.load(Ordering::Acquire),
        now_ms: now_ms(),
        ..IdlePeriod::new(idle, 0)
    }
}

/// What one suspension did.
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct SuspendReport {
    /// File-backed tensors visited.
    pub tensors: usize,
    /// Bytes of file-backed weights.
    pub file_backed_bytes: u64,
    /// Bytes handed back to the OS (whole pages inside tensors).
    pub released_bytes: u64,
    /// Resident weight bytes before (Linux pagemap; `None` where not measurable).
    pub resident_before: Option<u64>,
    /// Resident weight bytes after.
    pub resident_after: Option<u64>,
}

/// Visits the mapped bytes of every file-backed tensor of `engine`.
fn for_each_file_backed(engine: &NexusEngine, mut f: impl FnMut(&[u8])) -> (usize, u64) {
    let file = engine.file();
    let mut n = 0usize;
    let mut bytes = 0u64;
    for e in &file.manifest().tensors {
        // SECURITY: RAM buffers are skipped; releasing them would zero the weights (CWE-119).
        if !file.tensor_is_file_backed(e) {
            continue;
        }
        // SECURITY: the mapped file bytes, never a RAM copy (CWE-119).
        if let Ok(b) = file.tensor_file_bytes(e) {
            n += 1;
            bytes = bytes.saturating_add(b.len() as u64);
            f(b);
        }
    }
    (n, bytes)
}

/// Bytes of the file-backed weights mapped into this process now (Linux `/proc/self/pagemap`
/// present bit); `None` on other systems. `mincore` is not used on purpose: it reports the OS page
/// cache, which keeps clean file pages after this process lets go of them.
pub fn resident_weight_bytes(engine: &NexusEngine) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        use std::io::{Read, Seek, SeekFrom};
        let mut pm = std::fs::File::open("/proc/self/pagemap").ok()?;
        let mut total = 0u64;
        let mut ok = true;
        for_each_file_backed(engine, |b| match present_in(&mut pm, b) {
            Some(r) => total = total.saturating_add(r),
            None => ok = false,
        });
        fn present_in(pm: &mut std::fs::File, bytes: &[u8]) -> Option<u64> {
            // SAFETY of the call: sysconf has no preconditions.
            let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            let page = if page > 0 { page as u64 } else { 4096 };
            let start = bytes.as_ptr() as u64;
            let first = start / page;
            let last = (start + bytes.len() as u64).div_ceil(page);
            let n = usize::try_from(last.saturating_sub(first)).ok()?;
            // SECURITY: bounded by the tensor's own length (CWE-400); reads only this process's map.
            let mut buf = vec![0u8; n.checked_mul(8)?];
            pm.seek(SeekFrom::Start(first.checked_mul(8)?)).ok()?;
            pm.read_exact(&mut buf).ok()?;
            // Bit 63 of each little-endian entry is "page present in this process".
            let present = buf
                .as_chunks::<8>()
                .0
                .iter()
                .filter(|c| c[7] & 0x80 != 0)
                .count();
            Some(present as u64 * page)
        }
        ok.then_some(total)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = engine;
        None
    }
}

/// Releases every file-backed weight page of `engine` now and measures residency around it.
pub fn suspend_engine(engine: &NexusEngine) -> SuspendReport {
    let resident_before = resident_weight_bytes(engine);
    let mut released = 0u64;
    let (tensors, file_backed_bytes) = for_each_file_backed(engine, |b| {
        released = released.saturating_add(crate::neuro_elastic::release_pages(b))
    });
    SuspendReport {
        tensors,
        file_backed_bytes,
        released_bytes: released,
        resident_before,
        resident_after: resident_weight_bytes(engine),
    }
}

/// Suspends every engine once per idle period when the idle clock passed `idle`; returns what was
/// done (empty when not idle long enough or already suspended in this idle period).
pub fn maybe_suspend<'a>(
    engines: impl IntoIterator<Item = &'a NexusEngine>,
    idle: Duration,
) -> Vec<SuspendReport> {
    let mut period = snapshot(idle);
    // SECURITY (CWE-400 / availability): never release weight pages under a running request; the
    // prompt would fault every page back in mid-prefill (seen on the PC check of NTI-115).
    if !period.due() || in_flight() > 0 {
        return Vec::new();
    }
    SUSPENDED_AT_MS.store(period.last_activity_ms, Ordering::Release);
    let reports: Vec<SuspendReport> = engines.into_iter().map(suspend_engine).collect();
    let released: u64 = reports.iter().map(|r| r.released_bytes).sum();
    period.mark_suspended(released);
    SUSPENSIONS.store(period.suspensions, Ordering::Release);
    RELEASED_TOTAL.store(period.released_bytes, Ordering::Release);
    // Telemetry quality: numbers only (CWE-200).
    crate::telemetry_bus::publish(
        "idle.suspend",
        "runtime",
        crate::telemetry_bus::TelemetryKind::Progress,
        released as f64,
        Some(reports.len() as f64),
        true,
    );
    // SECURITY (AU-3): fixed-format line, numbers only.
    eprintln!("[nexus-runtime] idle suspension: released {released} bytes of weight pages from {} loaded model(s)", reports.len());
    reports
}

/// Whether a request with this method uses a model. Reading a list or a status does not.
///
/// Until 2026-12-26 every request counted. NEXUS Desktop asks for `/api/ps` and `/health` every few seconds, so the
/// idle time never passed while its window was open and the weight pages of idle models were never given back.
/// A WebSocket session starts with a GET; its generations hold their own [`busy`] guard.
pub fn is_use(method: &axum::http::Method) -> bool {
    !matches!(
        *method,
        axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS
    )
}

/// Axum middleware: a request that can use a model ([`is_use`]) counts as activity and as in-flight work until its
/// handler returns.
/// A streamed body keeps running after that; the generation worker holds its own `busy()` guard
/// (through `request_cancel::CancelGuard`), so streams stay covered too.
pub async fn activity_middleware(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let _busy = is_use(req.method()).then(busy);
    next.run(req).await
}

/// Spawns the idle checker for `state` (no-op when `NEXUS_IDLE_SUSPEND_SECS=0`).
pub fn spawn_idle_task(state: std::sync::Arc<crate::server::RuntimeAppState>) {
    let Some(idle) = configured_idle() else {
        return;
    };
    note_activity();
    let tick = (idle / 4).clamp(Duration::from_millis(250), Duration::from_secs(5));
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(tick).await;
            if idle_for() < idle || in_flight() > 0 {
                continue;
            }
            let engines: Vec<std::sync::Arc<NexusEngine>> = state.loaded_engines();
            if engines.is_empty() {
                continue;
            }
            let _ = tokio::task::spawn_blocking(move || {
                maybe_suspend(engines.iter().map(|e| e.as_ref()), idle)
            })
            .await;
        }
    });
}
