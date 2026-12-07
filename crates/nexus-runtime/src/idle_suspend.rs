// =============================================================================
// File: crates/nexus-runtime/src/idle_suspend.rs
// Purpose: CAP-421 (fourth mode, Domain XI) - zero-overhead idle suspension. Model weights are
//          clean, read-only file mappings, so when the runtime has been idle for a while (default
//          60 s) it hands every file-backed weight page back to the OS (`madvise(MADV_DONTNEED)` on
//          Unix, `VirtualUnlock` on Windows, via `neuro_elastic::release_range`). Nothing is lost: the
//          next request faults the pages back in from the file. RAM buffers (tensors transcoded at
//          load, norm vectors) are never released (that would turn weights into zeros).
//
//          The server records activity on every request (middleware) and runs one background task
//          that checks the idle clock every few seconds; `NEXUS_IDLE_SUSPEND_SECS` sets the idle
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

/// Time since the last recorded activity.
pub fn idle_for() -> Duration {
    Duration::from_millis(now_ms().saturating_sub(LAST_ACTIVITY_MS.load(Ordering::Acquire)))
}

/// Idle time from `NEXUS_IDLE_SUSPEND_SECS` (`None` = off). Bounded parse (CWE-20).
pub fn configured_idle() -> Option<Duration> {
    match std::env::var("NEXUS_IDLE_SUSPEND_SECS").ok().map(|v| v.trim().parse::<u64>()) {
        Some(Ok(0)) => None,
        Some(Ok(s)) if s <= 86_400 => Some(Duration::from_secs(s)),
        _ => Some(DEFAULT_IDLE),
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
            let present = buf.chunks_exact(8).filter(|c| c[7] & 0x80 != 0).count();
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
    let (tensors, file_backed_bytes) =
        for_each_file_backed(engine, |b| released = released.saturating_add(crate::neuro_elastic::release_pages(b)));
    SuspendReport { tensors, file_backed_bytes, released_bytes: released, resident_before, resident_after: resident_weight_bytes(engine) }
}

/// Suspends every engine once per idle period when the idle clock passed `idle`; returns what was
/// done (empty when not idle long enough or already suspended in this idle period).
pub fn maybe_suspend<'a>(engines: impl IntoIterator<Item = &'a NexusEngine>, idle: Duration) -> Vec<SuspendReport> {
    let last = LAST_ACTIVITY_MS.load(Ordering::Acquire);
    if idle_for() < idle || SUSPENDED_AT_MS.load(Ordering::Acquire) == last {
        return Vec::new();
    }
    SUSPENDED_AT_MS.store(last, Ordering::Release);
    let reports: Vec<SuspendReport> = engines.into_iter().map(suspend_engine).collect();
    let released: u64 = reports.iter().map(|r| r.released_bytes).sum();
    // SECURITY (AU-3): fixed-format line, numbers only.
    eprintln!("[nexus-runtime] CAP-421 idle suspension: released {released} bytes of weight pages from {} model(s)", reports.len());
    reports
}

/// Axum middleware: every request counts as activity.
pub async fn activity_middleware(req: axum::extract::Request, next: axum::middleware::Next) -> axum::response::Response {
    note_activity();
    next.run(req).await
}

/// Spawns the idle checker for `state` (no-op when `NEXUS_IDLE_SUSPEND_SECS=0`).
pub fn spawn_idle_task(state: std::sync::Arc<crate::server::RuntimeAppState>) {
    let Some(idle) = configured_idle() else { return };
    note_activity();
    let tick = (idle / 4).clamp(Duration::from_millis(250), Duration::from_secs(5));
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(tick).await;
            if idle_for() < idle {
                continue;
            }
            let engines: Vec<std::sync::Arc<NexusEngine>> = state.loaded_engines();
            if engines.is_empty() {
                continue;
            }
            let _ = tokio::task::spawn_blocking(move || maybe_suspend(engines.iter().map(|e| e.as_ref()), idle)).await;
        }
    });
}
