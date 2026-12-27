// =============================================================================
// Security references in this file: CWE-400, NIST SC-5, CWE-20, ASVS V5.1, CWE-190, CWE-345, CWE-459, CWE-158 (cited in the comments below).
//
// File: crates/nexus-ollama/src/write_guard.rs
// Purpose: Write-side drive safeguards for fuse (DRV-7 of
//          docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md, 2026-12-05).
//
//          Writing a fused 600B-class model writes hundreds of GB. Two real
//          runs on the owner's PC showed what that does: a fuse stopped on a
//          full disk after 8 of 9 shards (2026-11-30), and after about 1.3 TB
//          of writes the disk fell to about 0.07 GiB/s (2026-11-29), the usual
//          sign of an SSD whose fast write cache is full. This module gives the
//          fuse writer two switchable protections:
//
//          1. Free-space floor: before each output shard, and again every
//             4 GiB written, the free space of the output volume must cover
//             what is still to be written plus a floor. Otherwise the fuse
//             stops with a `disk-floor` error before the disk fills, so the
//             rest of the computer keeps working and `--resume` can continue.
//          2. Write slowdown pause: only the time spent inside write calls is
//             measured, in windows of at least 256 MiB. When two windows in a
//             row fall under half the best early window, a `write-slowdown`
//             event is recorded and, when switched on, writes pause for a
//             short, bounded cool-down so the drive can flush its cache.
//
// Inputs/Outputs: byte counts and write durations from the caller in; wait
//                 durations and a JSON-serialisable report out. The only OS
//                 call is a free-space query for the output folder.
// Trust Boundaries: the configuration comes from the runtime's safeguard
//                   registry or the CLI and is range-checked here; the output
//                   folder was already confined by the caller.
// Security Controls:
//   - CWE-400 / NIST SC-5, SC-6: bounded pauses (each capped at 30 s, at most
//     20 per run), bounded event list (256); the caller sleeps in short steps
//     and checks its stop flag.
//   - CWE-20 / ASVS V5.1: `WriteGuardConfig::validate` refuses out-of-range
//     values instead of clamping them.
//   - CWE-190: saturating arithmetic on byte counters.
//   - Fail direction: an unreadable free-space figure is recorded as an event
//     and does not stop the run (the OS still refuses writes on a full disk);
//     a known shortfall stops the run (fail closed before damage).
//   - The guard changes when and whether bytes are written, never what is
//     written: digests and the fuse report are unchanged (CWE-345).
// Dependencies: Rust standard library; `libc` (unix, `statvfs`) and
//               `windows-sys` (Windows, `GetDiskFreeSpaceExW`), both already in
//               Cargo.lock.
// =============================================================================

use crate::error::{fmt_err, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

/// Free space is re-checked after this many bytes written inside one shard.
pub const RECHECK_BYTES: u64 = 4 << 30;
/// A throughput window closes after this many bytes written.
const WINDOW_BYTES: u64 = 256 << 20;
/// Windows used to set the baseline (best of these).
const BASELINE_WINDOWS: u32 = 3;
/// Slow windows in a row before the guard acts.
const SLOW_WINDOWS_TO_ACT: u32 = 2;
/// A window under this fraction of the baseline counts as slow.
const SLOW_FRACTION: f64 = 0.5;
/// Pauses per run before the guard only reports.
const MAX_COOLDOWNS: u32 = 20;
/// Longest single pause the guard asks for.
const MAX_SINGLE_WAIT: Duration = Duration::from_secs(30);
/// Events kept per run.
const MAX_EVENTS: usize = 256;
/// Largest floor accepted (64 TiB).
const MAX_FLOOR: u64 = 64 << 40;

/// Settings of the write safeguards for one run. `Default` is everything off.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct WriteGuardConfig {
    /// DRV-7a: free bytes to leave on the output volume after the shard being written. `None` = off.
    pub min_free_bytes: Option<u64>,
    /// DRV-7b: pause writes when the write speed collapses (events are recorded either way).
    pub slowdown_pause: bool,
    /// Length of one pause in milliseconds (0 = 5000; otherwise 100..=30000).
    pub cooldown_ms: u64,
    /// DRV-13: automatic throttle for long constant writes (see `auto_throttle.rs`); off unless `enabled`.
    #[serde(default)]
    pub auto_throttle: crate::auto_throttle::AutoThrottleConfig,
    /// DRV-14: short bounded pauses while the machine's free RAM stays low or its CPU stays pegged (off by default).
    #[serde(default)]
    pub resource: crate::resource_monitor::ResourceGuardConfig,
}

impl WriteGuardConfig {
    /// Range-checks every value (CWE-20). Out-of-range values are refused, never clamped.
    pub fn validate(&self) -> Result<()> {
        if self.min_free_bytes.is_some_and(|b| b > MAX_FLOOR) {
            return fmt_err("free-space floor must be at most 64 TiB");
        }
        if self.cooldown_ms != 0 && !(100..=30_000).contains(&self.cooldown_ms) {
            return fmt_err("write cool-down must be 100 to 30000 ms");
        }
        self.auto_throttle.validate()?;
        self.resource.validate()
    }

    fn cooldown(&self) -> Duration {
        Duration::from_millis(if self.cooldown_ms == 0 {
            5000
        } else {
            self.cooldown_ms
        })
    }
}

/// One thing the guard did or noticed, for the run report.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WriteEvent {
    /// `free-check`, `free-unknown`, `disk-floor`, `write-slowdown`, `write-cooldown`, `write-slowdown-persistent`.
    pub kind: String,
    pub detail: String,
}

/// What the write guard measured and did in one run.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct WriteReport {
    pub config: WriteGuardConfig,
    pub bytes_written: u64,
    /// Seconds spent inside write calls (the drive's share of the wall time).
    pub write_s: f64,
    /// Best early window, bytes per second of write time (0 when no window closed).
    pub baseline_bytes_per_s: f64,
    /// Slowest later window, bytes per second of write time (0 when none).
    pub slowest_bytes_per_s: f64,
    pub windows: u32,
    pub slow_windows: u32,
    pub cooldowns: u32,
    pub paused_ms: f64,
    pub free_checks: u32,
    /// Lowest free space seen on the output volume, bytes (0 when never read).
    pub min_free_seen: u64,
    pub events: Vec<WriteEvent>,
    /// What the automatic throttle learned and did, with its usage timeline (absent when it was off).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub throttle: Option<crate::auto_throttle::ThrottleReport>,
    /// DRV-14: what the resource guard measured and did (absent when off).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<crate::resource_monitor::ResourceReport>,
}

#[derive(Debug)]
struct State {
    started: std::time::Instant,
    win_started: std::time::Instant,
    throttle: Option<crate::auto_throttle::AutoThrottle>,
    bucket: crate::auto_throttle::Bucket,
    bytes: u64,
    write_time: Duration,
    win_bytes: u64,
    win_time: Duration,
    windows: u32,
    baseline: f64,
    slowest: f64,
    slow_in_a_row: u32,
    slow_windows: u32,
    cooldowns: u32,
    pending: bool,
    persistent_noted: bool,
    paused: Duration,
    free_checks: u32,
    min_free: u64,
    events: Vec<WriteEvent>,
}

/// Guard for one fuse run. Usage: `check_free` before a shard and every [`RECHECK_BYTES`]; time each write and
/// call `after_write`; sleep for `take_pause()` in short steps while checking the stop flag.
#[derive(Debug)]
pub struct WriteGuard {
    cfg: WriteGuardConfig,
    state: Mutex<State>,
    /// DRV-14 resource guard, present when switched on.
    resource: Option<crate::resource_monitor::ResourceGuard>,
}

impl WriteGuard {
    /// Builds a guard after validating `cfg`.
    pub fn new(cfg: WriteGuardConfig) -> Result<Self> {
        cfg.validate()?;
        let throttle = if cfg.auto_throttle.enabled {
            Some(crate::auto_throttle::AutoThrottle::new(
                cfg.auto_throttle.clone(),
            )?)
        } else {
            None
        };
        let resource = if cfg.resource.enabled || cfg.resource.gpu {
            Some(crate::resource_monitor::ResourceGuard::new(
                cfg.resource.clone(),
            )?)
        } else {
            None
        };
        let now = std::time::Instant::now();
        Ok(Self {
            resource,
            cfg,
            state: Mutex::new(State {
                started: now,
                win_started: now,
                throttle,
                bucket: Default::default(),
                bytes: 0,
                write_time: Duration::ZERO,
                win_bytes: 0,
                win_time: Duration::ZERO,
                windows: 0,
                baseline: 0.0,
                slowest: 0.0,
                slow_in_a_row: 0,
                slow_windows: 0,
                cooldowns: 0,
                pending: false,
                persistent_noted: false,
                paused: Duration::ZERO,
                free_checks: 0,
                min_free: 0,
                events: Vec::new(),
            }),
        })
    }

    fn event(s: &mut State, kind: &str, detail: String) {
        if s.events.len() < MAX_EVENTS {
            s.events.push(WriteEvent {
                kind: kind.to_string(),
                detail,
            });
        }
    }

    /// Checks that the volume holding `dir` can take `still_to_write` bytes and keep the floor.
    ///
    /// Returns an error starting with `disk-floor:` when it cannot; does nothing when the floor is off.
    pub fn check_free(&self, dir: &Path, still_to_write: u64) -> Result<()> {
        let Some(floor) = self.cfg.min_free_bytes else {
            return Ok(());
        };
        self.check_with(free_disk_bytes(dir), still_to_write, floor)
    }

    /// The decision of `check_free` for a known free-space figure (separate so it can be tested).
    fn check_with(&self, free: Option<u64>, still_to_write: u64, floor: u64) -> Result<()> {
        let Ok(mut s) = self.state.lock() else {
            return Ok(());
        };
        s.free_checks += 1;
        let Some(free) = free else {
            if !s.events.iter().any(|e| e.kind == "free-unknown") {
                Self::event(
                    &mut s,
                    "free-unknown",
                    "free space of the output folder could not be read; the floor is not enforced"
                        .into(),
                );
            }
            return Ok(());
        };
        s.min_free = if s.min_free == 0 {
            free
        } else {
            s.min_free.min(free)
        };
        let need = still_to_write.saturating_add(floor);
        if free < need {
            let gib = |b: u64| b as f64 / (1u64 << 30) as f64;
            let detail = format!(
                "{:.1} GiB free, {:.1} GiB still to write plus a {:.1} GiB floor",
                gib(free),
                gib(still_to_write),
                gib(floor)
            );
            Self::event(&mut s, "disk-floor", detail.clone());
            return fmt_err(format!(
                "disk-floor: {detail}; free space or lower the floor, then resume"
            ));
        }
        Ok(())
    }

    /// Records a write of `len` bytes that spent `took` inside the write call.
    pub fn after_write(&self, len: u64, took: Duration) {
        let Ok(mut s) = self.state.lock() else {
            return;
        };
        s.bytes = s.bytes.saturating_add(len);
        s.write_time += took;
        s.win_bytes = s.win_bytes.saturating_add(len);
        s.win_time += took;
        if s.win_bytes < WINDOW_BYTES {
            return;
        }
        let bps = s.win_bytes as f64 / s.win_time.as_secs_f64().max(1e-3);
        // Utilisation: the share of the window's wall time spent inside write calls.
        let wall = s.win_started.elapsed().as_secs_f64().max(1e-3);
        let util = (s.win_time.as_secs_f64() / wall).min(1.0);
        let t_now = s.started.elapsed().as_secs_f64();
        if let Some(th) = s.throttle.as_mut() {
            th.on_window_util(t_now, bps, Some(util));
        }
        s.win_started = std::time::Instant::now();
        s.win_bytes = 0;
        s.win_time = Duration::ZERO;
        s.windows += 1;
        if s.windows <= BASELINE_WINDOWS {
            s.baseline = s.baseline.max(bps);
            return;
        }
        s.slowest = if s.slowest == 0.0 {
            bps
        } else {
            s.slowest.min(bps)
        };
        if bps >= s.baseline * SLOW_FRACTION {
            s.slow_in_a_row = 0;
            return;
        }
        s.slow_windows += 1;
        s.slow_in_a_row += 1;
        if s.slow_in_a_row < SLOW_WINDOWS_TO_ACT {
            return;
        }
        s.slow_in_a_row = 0;
        let detail = format!(
            "write speed {:.0} MiB/s is under {:.0} % of the early {:.0} MiB/s (cache full or drive hot)",
            bps / 1048576.0,
            SLOW_FRACTION * 100.0,
            s.baseline / 1048576.0
        );
        Self::event(&mut s, "write-slowdown", detail);
        if !self.cfg.slowdown_pause {
            return;
        }
        if s.cooldowns < MAX_COOLDOWNS {
            s.pending = true;
        } else if !s.persistent_noted {
            s.persistent_noted = true;
            Self::event(
                &mut s,
                "write-slowdown-persistent",
                format!("{MAX_COOLDOWNS} pauses did not restore the speed; check free space, temperature and health"),
            );
        }
    }

    /// The pause to take now (zero when none is pending), capped at 30 s. The caller sleeps it and reports
    /// the time actually slept with `paused`.
    pub fn take_pause(&self) -> Duration {
        // DRV-14: a pause while the machine is short of RAM or CPU, taken when no write cool-down is due.
        let resource = match &self.resource {
            Some(r) => {
                let p = r.take_pause();
                if !p.is_zero() {
                    r.paused(p);
                }
                p
            }
            None => Duration::ZERO,
        };
        let Ok(mut s) = self.state.lock() else {
            return resource;
        };
        if !s.pending {
            return resource;
        }
        s.pending = false;
        s.cooldowns += 1;
        let d = self.cfg.cooldown().min(MAX_SINGLE_WAIT);
        let n = s.cooldowns;
        Self::event(
            &mut s,
            "write-cooldown",
            format!("pause {} ms (cool-down {n})", d.as_millis()),
        );
        d
    }

    /// DRV-13: call before writing `len` bytes; returns how long to wait first under the automatic throttle's
    /// current cap (zero when it is off or not throttling), capped at 30 s (CWE-400).
    pub fn before_write(&self, len: u64) -> Duration {
        let Ok(mut s) = self.state.lock() else {
            return Duration::ZERO;
        };
        let t = s.started.elapsed().as_secs_f64();
        let cap = s.throttle.as_ref().and_then(|th| th.cap());
        let need = s.bucket.take(t, len, cap);
        Duration::from_secs_f64(need.min(MAX_SINGLE_WAIT.as_secs_f64()))
    }

    /// Adds time actually slept for a pause to the report.
    pub fn paused(&self, slept: Duration) {
        if let Ok(mut s) = self.state.lock() {
            s.paused += slept;
        }
    }

    /// Snapshot of what was measured and done.
    pub fn report(&self) -> WriteReport {
        let s = match self.state.lock() {
            Ok(s) => s,
            Err(p) => p.into_inner(),
        };
        WriteReport {
            config: {
                // Report the throttle values in force, not the raw `0 = default` settings.
                let mut c = self.cfg.clone();
                c.auto_throttle = c.auto_throttle.resolved();
                c
            },
            bytes_written: s.bytes,
            write_s: s.write_time.as_secs_f64(),
            baseline_bytes_per_s: s.baseline,
            slowest_bytes_per_s: s.slowest,
            windows: s.windows,
            slow_windows: s.slow_windows,
            cooldowns: s.cooldowns,
            paused_ms: s.paused.as_secs_f64() * 1e3,
            free_checks: s.free_checks,
            min_free_seen: s.min_free,
            events: s.events.clone(),
            resource: self.resource.as_ref().map(|r| r.report()),
            throttle: s
                .throttle
                .as_ref()
                .map(|t| t.report(s.started.elapsed().as_secs_f64())),
        }
    }
}

// -----------------------------------------------------------------------------
// DRV-15 (2026-12-06): the same guard for conversion and growth writes.
//
// Conversion (`.nexus`/`.nxm`), growth and native merge write through several
// layers of code that do not share an options struct. Rather than thread a new
// parameter through every one of them, the caller that owns the job enters a
// scope on its own thread (`enter_scope`); the writers in that call wrap their
// output file in `GuardedWrite`, which picks the scope's guard up. Outside a
// scope `GuardedWrite` is a plain pass-through, so every other caller (tests,
// the CLI without flags) behaves exactly as before.
// -----------------------------------------------------------------------------

/// Largest piece handed to the drive in one timed write, so the throttle and the slowdown windows stay smooth.
const GUARDED_CHUNK: usize = 64 << 20;

thread_local! {
    /// The guard of the job running on this thread, if its caller entered a scope.
    static AMBIENT: std::cell::RefCell<Option<std::sync::Arc<WriteGuard>>> =
        const { std::cell::RefCell::new(None) };
}

/// Restores the previous scope of this thread when dropped. Not `Send`, so it is dropped on the thread that
/// entered it.
#[must_use = "the scope ends when this value is dropped"]
pub struct WriteScope {
    prev: Option<std::sync::Arc<WriteGuard>>,
    _not_send: std::marker::PhantomData<*const ()>,
}

impl Drop for WriteScope {
    fn drop(&mut self) {
        let prev = self.prev.take();
        AMBIENT.with(|a| *a.borrow_mut() = prev);
    }
}

/// Makes `guard` apply to every [`GuardedWrite`] created on this thread until the returned value is dropped.
///
/// Security: the guard only delays writes or stops a run before the disk fills (CWE-400); it never changes the
/// bytes written, so digests and verification are unaffected (CWE-345).
pub fn enter_scope(guard: std::sync::Arc<WriteGuard>) -> WriteScope {
    let prev = AMBIENT.with(|a| a.borrow_mut().replace(guard));
    WriteScope {
        prev,
        _not_send: std::marker::PhantomData,
    }
}

/// The guard of the current scope on this thread, if any.
pub fn current() -> Option<std::sync::Arc<WriteGuard>> {
    AMBIENT.with(|a| a.borrow().clone())
}

/// A writer that applies the current scope's [`WriteGuard`] to every write: it waits under the automatic
/// throttle (DRV-13), times only the write call (DRV-7b), takes a pending cool-down, and re-checks the free-space
/// floor of `dir` every [`RECHECK_BYTES`] (DRV-7a). Without a guard it passes writes straight through.
///
/// Put it *under* a `BufWriter` (`BufWriter::with_capacity(8 << 20, GuardedWrite::new(file, dir))`) so the guard
/// sees large writes. Waits are bounded (30 s each); callers keep checking their own stop flag between tensors.
pub struct GuardedWrite<W: std::io::Write> {
    inner: W,
    guard: Option<std::sync::Arc<WriteGuard>>,
    dir: Option<std::path::PathBuf>,
    since_check: u64,
}

impl<W: std::io::Write> GuardedWrite<W> {
    /// Wraps `inner` with the current scope's guard (none outside a scope). `dir` is the output folder used for
    /// the free-space re-check; `None` skips it.
    pub fn new(inner: W, dir: Option<&Path>) -> Self {
        Self::with_guard(inner, current(), dir)
    }

    /// Wraps `inner` with an explicit guard.
    pub fn with_guard(
        inner: W,
        guard: Option<std::sync::Arc<WriteGuard>>,
        dir: Option<&Path>,
    ) -> Self {
        Self {
            inner,
            guard,
            dir: dir.map(Path::to_path_buf),
            since_check: 0,
        }
    }

    /// The guard in use, if any.
    pub fn guard(&self) -> Option<&std::sync::Arc<WriteGuard>> {
        self.guard.as_ref()
    }

    /// The wrapped writer.
    pub fn get_ref(&self) -> &W {
        &self.inner
    }

    /// Unwraps the writer.
    pub fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: std::io::Write> std::io::Write for GuardedWrite<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let Some(g) = self.guard.clone() else {
            return self.inner.write(buf);
        };
        for piece in buf.chunks(GUARDED_CHUNK) {
            let len = piece.len() as u64;
            // DRV-13: wait under the automatic throttle's current cap (zero when off or not throttling).
            let wait = g.before_write(len);
            if !wait.is_zero() {
                std::thread::sleep(wait);
                g.paused(wait);
            }
            // DRV-7b: only the time inside the write call is the drive's.
            let t = std::time::Instant::now();
            self.inner.write_all(piece)?;
            g.after_write(len, t.elapsed());
            let pause = g.take_pause();
            if !pause.is_zero() {
                std::thread::sleep(pause);
                g.paused(pause);
            }
            // DRV-7a: other programs may fill the drive too. SECURITY: fail closed before the disk is full (CWE-400).
            self.since_check = self.since_check.saturating_add(len);
            if self.since_check >= RECHECK_BYTES {
                self.since_check = 0;
                if let Some(dir) = &self.dir {
                    g.check_free(dir, 0)
                        .map_err(|e| std::io::Error::other(e.to_string()))?;
                }
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let t = std::time::Instant::now();
        self.inner.flush()?;
        if let Some(g) = &self.guard {
            g.after_write(0, t.elapsed());
        }
        Ok(())
    }
}

/// Checks the current scope's free-space floor for `still_to_write` bytes in `dir`; does nothing outside a
/// scope. Call it *before* creating the output file so a refusal leaves nothing behind.
///
/// Security: fails closed before any byte is written when the floor would be crossed (CWE-400, CWE-459).
pub fn check_scope_floor(dir: &Path, still_to_write: u64) -> Result<()> {
    match current() {
        Some(g) => g.check_free(dir, still_to_write),
        None => Ok(()),
    }
}

/// Wraps a newly created output `file` in an 8 MiB buffered [`GuardedWrite`] that applies the current scope's
/// guard (a plain buffered writer outside a scope); the floor is re-checked every 4 GiB of `dir`. Finish with
/// [`finish_guarded`].
pub fn guarded_file(
    file: std::fs::File,
    dir: &Path,
) -> std::io::BufWriter<GuardedWrite<std::fs::File>> {
    std::io::BufWriter::with_capacity(8 << 20, GuardedWrite::new(file, Some(dir)))
}

/// Flushes a writer from [`guarded_file`] and returns the file, so the caller can `sync_all` it.
pub fn finish_guarded(
    w: std::io::BufWriter<GuardedWrite<std::fs::File>>,
) -> std::io::Result<std::fs::File> {
    Ok(w.into_inner().map_err(|e| e.into_error())?.into_inner())
}

/// True when `e` is the guard's free-space stop (its message starts with `disk-floor:`).
pub fn is_disk_floor(e: &dyn std::fmt::Display) -> bool {
    e.to_string().contains("disk-floor:")
}

/// Free bytes available to this (non-root) user on the volume holding `path`; `None` when unknown.
///
/// SECURITY: the empty path means the current folder. `Path::parent` gives it for a bare file name, and the system calls
/// below know no empty path, so without this step an output named `a.nxu` would get no free-space floor (CWE-400).
pub fn free_disk_bytes(path: &Path) -> Option<u64> {
    let path = if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    };
    imp::free_disk_bytes(path)
}

#[cfg(unix)]
mod imp {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    pub fn free_disk_bytes(path: &Path) -> Option<u64> {
        // SECURITY: an interior NUL makes CString fail, so no truncated path reaches the OS (CWE-158).
        let c = CString::new(path.as_os_str().as_bytes()).ok()?;
        // SAFETY: `c` is NUL-terminated for the whole call; `st` is a zeroed, correctly sized out-parameter.
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statvfs(c.as_ptr(), &mut st) };
        if rc != 0 {
            return None;
        }
        // f_bavail: blocks this user may use (not f_bfree, which includes the root reserve).
        #[allow(clippy::unnecessary_cast)] // the field types differ between unix targets
        (st.f_bavail as u64).checked_mul(st.f_frsize as u64)
    }
}

#[cfg(windows)]
mod imp {
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    pub fn free_disk_bytes(path: &Path) -> Option<u64> {
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut avail: u64 = 0;
        // SAFETY: `wide` is NUL-terminated and outlives the call; the unused out-parameters may be null.
        let ok = unsafe {
            windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &mut avail,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        (ok != 0).then_some(avail)
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    pub fn free_disk_bytes(_path: &std::path::Path) -> Option<u64> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1 << 20;
    const GIB: u64 = 1 << 30;

    /// DRV-14: the resource guard rides on the write guard: its report appears only when it is on, and a bad
    /// setting is refused when the write guard is built.
    #[test]
    fn resource_guard_is_reported_only_when_on_and_validated() {
        let off = WriteGuard::new(WriteGuardConfig::default()).unwrap();
        assert!(off.report().resource.is_none());
        let on = WriteGuard::new(WriteGuardConfig {
            resource: crate::resource_monitor::ResourceGuardConfig {
                enabled: true,
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
        // One real reading of this machine; pauses need three low readings in a row, so none is due yet.
        assert!(on.take_pause() <= Duration::from_secs(30));
        let r = on.report().resource.unwrap();
        assert!(r.samples >= 1);
        assert!(WriteGuard::new(WriteGuardConfig {
            resource: crate::resource_monitor::ResourceGuardConfig {
                enabled: true,
                min_free_ram_pct: 90,
                ..Default::default()
            },
            ..Default::default()
        })
        .is_err());
    }

    fn guard(floor: Option<u64>, pause: bool) -> WriteGuard {
        WriteGuard::new(WriteGuardConfig {
            min_free_bytes: floor,
            slowdown_pause: pause,
            cooldown_ms: 0,
            ..Default::default()
        })
        .unwrap()
    }

    #[test]
    fn bad_settings_are_refused() {
        assert!(WriteGuardConfig {
            min_free_bytes: Some(MAX_FLOOR + 1),
            ..Default::default()
        }
        .validate()
        .is_err());
        for ms in [1, 99, 30_001] {
            assert!(WriteGuardConfig {
                cooldown_ms: ms,
                ..Default::default()
            }
            .validate()
            .is_err());
        }
        assert!(WriteGuardConfig::default().validate().is_ok());
    }

    #[test]
    fn floor_stops_before_the_disk_fills() {
        let g = guard(Some(10 * GIB), false);
        assert!(g.check_with(Some(100 * GIB), 80 * GIB, 10 * GIB).is_ok());
        let e = g
            .check_with(Some(100 * GIB), 95 * GIB, 10 * GIB)
            .unwrap_err()
            .to_string();
        assert!(e.contains("disk-floor"), "{e}");
        let r = g.report();
        assert_eq!(r.free_checks, 2);
        assert_eq!(r.min_free_seen, 100 * GIB);
        assert!(r.events.iter().any(|e| e.kind == "disk-floor"));
    }

    #[test]
    fn unknown_free_space_does_not_stop_and_is_noted_once() {
        let g = guard(Some(GIB), false);
        assert!(g.check_with(None, 10 * GIB, GIB).is_ok());
        assert!(g.check_with(None, 10 * GIB, GIB).is_ok());
        let n = g
            .report()
            .events
            .iter()
            .filter(|e| e.kind == "free-unknown")
            .count();
        assert_eq!(n, 1);
    }

    #[test]
    fn floor_off_checks_nothing() {
        let g = guard(None, false);
        assert!(g
            .check_free(Path::new("/definitely/not/here"), u64::MAX)
            .is_ok());
        assert_eq!(g.report().free_checks, 0);
    }

    #[test]
    fn free_space_of_this_folder_is_readable() {
        #[cfg(any(unix, windows))]
        {
            assert!(free_disk_bytes(Path::new(".")).is_some());
            // The folder of an output that is a bare file name: the floor counts there too.
            let folder = Path::new("a.nxu").parent().unwrap();
            assert!(free_disk_bytes(folder).is_some());
            let g = guard(Some(64 << 40), false);
            let e = g.check_free(folder, 1).unwrap_err().to_string();
            assert!(e.contains("disk-floor:"), "{e}");
        }
        assert!(free_disk_bytes(Path::new("bad\0path")).is_none());
    }

    /// Feeds `n` windows at `mib_s` MiB/s of write time.
    fn feed(g: &WriteGuard, n: u32, mib_s: f64) {
        for _ in 0..n {
            g.after_write(
                WINDOW_BYTES,
                Duration::from_secs_f64(WINDOW_BYTES as f64 / (mib_s * MIB as f64)),
            );
        }
    }

    #[test]
    fn write_collapse_is_reported_and_paused() {
        let g = guard(None, true);
        feed(&g, 3, 2000.0); // baseline
        feed(&g, 1, 1500.0); // fine
        assert_eq!(g.take_pause(), Duration::ZERO);
        feed(&g, 2, 70.0); // the 0.07 GiB/s collapse
        assert_eq!(g.take_pause(), Duration::from_millis(5000));
        assert_eq!(g.take_pause(), Duration::ZERO);
        g.paused(Duration::from_millis(5000));
        let r = g.report();
        assert_eq!(r.windows, 6);
        assert_eq!(r.slow_windows, 2);
        assert_eq!(r.cooldowns, 1);
        assert!((r.baseline_bytes_per_s / MIB as f64 - 2000.0).abs() < 1.0);
        assert!(r.events.iter().any(|e| e.kind == "write-slowdown"));
        assert!(r.paused_ms >= 5000.0);
    }

    #[test]
    fn report_only_mode_never_pauses() {
        let g = guard(None, false);
        feed(&g, 3, 2000.0);
        feed(&g, 4, 50.0);
        assert_eq!(g.take_pause(), Duration::ZERO);
        let r = g.report();
        assert_eq!(r.cooldowns, 0);
        assert_eq!(
            r.events
                .iter()
                .filter(|e| e.kind == "write-slowdown")
                .count(),
            2
        );
    }

    #[test]
    fn pauses_are_bounded() {
        let g = guard(None, true);
        feed(&g, 3, 2000.0);
        for _ in 0..(MAX_COOLDOWNS + 5) {
            feed(&g, 2, 10.0);
            let _ = g.take_pause();
        }
        let r = g.report();
        assert_eq!(r.cooldowns, MAX_COOLDOWNS);
        assert!(r
            .events
            .iter()
            .any(|e| e.kind == "write-slowdown-persistent"));
        assert!(r.events.len() <= MAX_EVENTS);
    }

    #[test]
    fn counters_saturate() {
        let g = guard(None, false);
        g.after_write(u64::MAX, Duration::from_secs(1));
        g.after_write(u64::MAX, Duration::from_secs(1));
        assert_eq!(g.report().bytes_written, u64::MAX);
    }
}
