// =============================================================================
// Security references in this file: CWE-400, NIST SC-5, CWE-20, ASVS V5.1, CWE-190, CWE-345, CWE-200 (cited in the comments below).
//
// File: crates/nexus-ollama/src/resource_monitor.rs
// Purpose: DRV-14 of docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (owner
//          request 2026-12-06): one monitor of the machine's free RAM and CPU
//          load, and a resource guard on it that the drive guards consult.
//
//          Long runs (sliced 600B-class loads, conversions, fuses, growth) can
//          starve the rest of the computer: on 2026-12-05 another job held
//          about 104 GB and Windows logged a low-memory event, and a 671B
//          conversion ran with 7-10 GB free. The guard watches system-wide
//          free RAM and CPU busy share over a short rolling window and, when
//          switched on, asks the run for a short bounded pause while RAM stays
//          under a floor or the CPU stays pegged, so the person's other
//          programs (and the OS) get room. It never stops a run and never
//          changes what is read or written.
//
// Inputs/Outputs: OS counters in (Linux `/proc/meminfo`, `/proc/stat`; Windows
//                 `GlobalMemoryStatusEx`, `GetSystemTimes`); pause durations
//                 and a JSON-serialisable report out.
// Trust Boundaries: the configuration comes from the runtime's safeguard
//                   registry or the CLI and is range-checked here. OS counters
//                   are read-only and parsed defensively (bad text = unknown).
// Security Controls:
//   - CWE-400 / NIST SC-5, SC-6: bounded pauses (each at most 30 s, at most 200
//     per run), samples at most once a second, bounded timeline (720) and
//     events (128); the caller sleeps in short steps that honour Cancel.
//   - CWE-20 / ASVS V5.1: `ResourceGuardConfig::validate` refuses out-of-range
//     values instead of clamping them.
//   - CWE-190: saturating and checked arithmetic on counters.
//   - Fail direction: an unreadable counter is "unknown" and never triggers a
//     pause (availability); a poisoned lock makes the guard a no-op.
//   - The guard changes only timing, never data (CWE-345).
//   - GPU source (2026-12-12, owner's standing yes for bounded GPU work): off
//     unless `gpu` is set; reads driver counters on one helper thread
//     (`gpu_telemetry.rs`), never creates a GPU device or submits work, and
//     only pauses the run when a person also sets `max_gpu_pct`.
// Dependencies: Rust standard library; kernel32 (Windows, linked by std).
// =============================================================================

use crate::error::{fmt_err, Result};
use serde::{Deserialize, Serialize};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Shortest time between two samples.
const SAMPLE_EVERY: Duration = Duration::from_secs(1);
/// Samples kept for the report's timeline.
const MAX_TIMELINE: usize = 720;
/// Events kept per run.
const MAX_EVENTS: usize = 128;
/// Pauses per run before the guard only reports.
const MAX_PAUSES: u32 = 200;
/// Longest single pause.
const MAX_SINGLE_WAIT: Duration = Duration::from_secs(30);
/// Pressure must last this many samples in a row before the guard acts (about 3 s).
const SUSTAINED_SAMPLES: u32 = 3;

/// One reading of the machine.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
pub struct ResourceSample {
    /// Seconds since the monitor started.
    pub t: f64,
    /// Free (available) physical RAM in bytes; 0 when unknown.
    pub avail_ram: u64,
    /// Installed physical RAM in bytes; 0 when unknown.
    pub total_ram: u64,
    /// Share of CPU time the whole machine was busy since the previous sample (0..=1); `None` when unknown.
    pub cpu_busy: Option<f64>,
    /// Busiest GPU's utilisation (0..=1), only when GPU readings are on (`gpu`); `None` otherwise or unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_busy: Option<f64>,
    /// Power of all GPUs that report it, watts (DIAG-2); `None` when off or unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_power_w: Option<f64>,
}

impl ResourceSample {
    /// Free RAM as a share of installed RAM; `None` when unknown.
    pub fn ram_free_frac(&self) -> Option<f64> {
        (self.total_ram > 0).then(|| self.avail_ram as f64 / self.total_ram as f64)
    }
}

/// Settings of the resource guard. `Default` is off.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ResourceGuardConfig {
    /// Act on the readings (the monitor still reports when off).
    pub enabled: bool,
    /// Pause while free RAM stays under this percent of installed RAM (1..=50; 0 = default 10).
    pub min_free_ram_pct: u8,
    /// Pause while the machine's CPU stays busier than this percent (50..=100; 0 = default 95; 100 = never).
    pub max_cpu_pct: u8,
    /// Length of one pause in ms (100..=30000; 0 = default 2000).
    pub pause_ms: u64,
    /// DRV-14 GPU source: also read GPU load and power (driver counters only, no GPU device is ever created;
    /// see `gpu_telemetry.rs`). Off by default; readings are taken on a helper thread every 5 s.
    #[serde(default)]
    pub gpu: bool,
    /// Pause while the busiest GPU stays busier than this percent (50..=100; 0 = default 100 = never: the GPU
    /// is reported, and only a person who sets a ceiling makes it pause the run).
    #[serde(default)]
    pub max_gpu_pct: u8,
}

impl ResourceGuardConfig {
    /// Range-checks every value (CWE-20). Out-of-range values are refused, never clamped.
    pub fn validate(&self) -> Result<()> {
        if self.min_free_ram_pct != 0 && !(1..=50).contains(&self.min_free_ram_pct) {
            return fmt_err("free-RAM floor must be 1 to 50 percent");
        }
        if self.max_cpu_pct != 0 && !(50..=100).contains(&self.max_cpu_pct) {
            return fmt_err("CPU ceiling must be 50 to 100 percent");
        }
        if self.max_gpu_pct != 0 && !(50..=100).contains(&self.max_gpu_pct) {
            return fmt_err("GPU ceiling must be 50 to 100 percent");
        }
        if self.max_gpu_pct != 0 && !self.gpu {
            return fmt_err("a GPU ceiling needs GPU readings switched on");
        }
        if self.pause_ms != 0 && !(100..=30_000).contains(&self.pause_ms) {
            return fmt_err("resource pause must be 100 to 30000 ms");
        }
        Ok(())
    }

    fn ram_floor(&self) -> f64 {
        f64::from(if self.min_free_ram_pct == 0 {
            10
        } else {
            self.min_free_ram_pct
        }) / 100.0
    }

    fn cpu_ceiling(&self) -> f64 {
        f64::from(if self.max_cpu_pct == 0 {
            95
        } else {
            self.max_cpu_pct
        }) / 100.0
    }

    fn gpu_ceiling(&self) -> f64 {
        f64::from(if self.max_gpu_pct == 0 {
            100
        } else {
            self.max_gpu_pct
        }) / 100.0
    }

    fn pause(&self) -> Duration {
        Duration::from_millis(if self.pause_ms == 0 {
            2000
        } else {
            self.pause_ms
        })
        .min(MAX_SINGLE_WAIT)
    }
}

/// One thing the guard noticed or did.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ResourceEvent {
    /// Seconds since the monitor started.
    pub t: f64,
    /// `ram-low`, `cpu-high`, `gpu-high`, `pause`, `pauses-exhausted`.
    pub kind: String,
    pub detail: String,
}

/// What the monitor measured and the guard did, for run reports.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ResourceReport {
    pub config: ResourceGuardConfig,
    pub samples: u64,
    /// Lowest free RAM seen, bytes (0 when unknown).
    pub min_avail_ram: u64,
    /// Highest CPU busy share seen (0..=1).
    pub max_cpu_busy: f64,
    /// Highest GPU busy share seen (0..=1; stays 0 when GPU readings are off or unknown).
    #[serde(default)]
    pub max_gpu_busy: f64,
    /// Highest GPU power seen, watts (0 when off or unknown).
    #[serde(default)]
    pub max_gpu_power_w: f64,
    /// Where the GPU readings came from (`sysfs`, `nvidia-smi`, `typeperf`); empty when off or none answered.
    #[serde(default)]
    pub gpu_source: String,
    pub pauses: u32,
    pub paused_ms: f64,
    /// Up to 720 samples, thinned evenly when the run is longer.
    pub timeline: Vec<ResourceSample>,
    pub events: Vec<ResourceEvent>,
}

/// A source of readings; the real one reads the OS, tests feed their own.
pub trait ResourceProbe: Send {
    /// `(avail_ram, total_ram)` in bytes, zeros when unknown.
    fn ram(&mut self) -> (u64, u64);
    /// Cumulative `(busy, total)` CPU time in any fixed unit; `None` when unknown.
    fn cpu_times(&mut self) -> Option<(u64, u64)>;
    /// The newest GPU reading and its sequence number (a new number = a fresh reading); `None` when off.
    fn gpu(&mut self) -> Option<(u64, crate::gpu_telemetry::GpuReading)> {
        None
    }
}

/// Time between two GPU readings (each can take about a second on Windows).
const GPU_EVERY: Duration = Duration::from_secs(5);

/// Reads GPU telemetry on its own thread so a slow tool never delays the run; stops when dropped.
struct GpuSampler {
    latest: std::sync::Arc<Mutex<Option<(u64, crate::gpu_telemetry::GpuReading)>>>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl GpuSampler {
    fn start() -> Self {
        use std::sync::atomic::Ordering;
        let latest = std::sync::Arc::new(Mutex::new(None));
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (l, st) = (std::sync::Arc::clone(&latest), std::sync::Arc::clone(&stop));
        // SECURITY: one bounded helper thread per guard; it only reads driver counters (no GPU device, no
        // submissions: GPU safety rules) and ends within 250 ms of the guard being dropped (CWE-400).
        let _ = std::thread::Builder::new()
            .name("nexus-gpu-telemetry".into())
            .spawn(move || {
                let mut seq = 0u64;
                while !st.load(Ordering::Relaxed) {
                    let r = crate::gpu_telemetry::read();
                    seq += 1;
                    if let Ok(mut g) = l.lock() {
                        *g = Some((seq, r));
                    }
                    let until = Instant::now() + GPU_EVERY;
                    while Instant::now() < until && !st.load(Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_millis(250));
                    }
                }
            });
        Self { latest, stop }
    }
}

impl Drop for GpuSampler {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

/// The operating system's counters (and, when asked, GPU driver counters).
#[derive(Default)]
pub struct OsProbe {
    gpu: Option<GpuSampler>,
}

impl std::fmt::Debug for OsProbe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsProbe")
            .field("gpu", &self.gpu.is_some())
            .finish()
    }
}

impl OsProbe {
    /// A probe that also reads GPU load and power when `gpu` is true.
    pub fn new(gpu: bool) -> Self {
        Self {
            gpu: gpu.then(GpuSampler::start),
        }
    }
}

impl ResourceProbe for OsProbe {
    fn gpu(&mut self) -> Option<(u64, crate::gpu_telemetry::GpuReading)> {
        self.gpu.as_ref()?.latest.lock().ok()?.clone()
    }

    fn ram(&mut self) -> (u64, u64) {
        let m = crate::big_model::mem_sample();
        // Clean pages of a mapped model file count as free here: Windows reports them as in use, but drops them
        // without paging when programs need RAM (same reading as the DRV-9 paging guard).
        (
            crate::paging_guard::room_without_paging(m.avail_phys, m.total_phys, m.commit_used),
            m.total_phys,
        )
    }

    fn cpu_times(&mut self) -> Option<(u64, u64)> {
        cpu::times()
    }
}

struct State {
    started: Instant,
    last: Option<Instant>,
    prev_cpu: Option<(u64, u64)>,
    current: Option<ResourceSample>,
    ram_low_run: u32,
    cpu_high_run: u32,
    gpu_high_run: u32,
    gpu_seq: u64,
    pending: bool,
    report: ResourceReport,
    stride: u64,
}

/// The monitor plus the guard acting on it. Call [`ResourceGuard::take_pause`] between units of work.
pub struct ResourceGuard {
    cfg: ResourceGuardConfig,
    probe: Mutex<Box<dyn ResourceProbe>>,
    state: Mutex<State>,
}

impl std::fmt::Debug for ResourceGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResourceGuard")
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

impl ResourceGuard {
    /// A guard on the OS counters, after validating `cfg`.
    pub fn new(cfg: ResourceGuardConfig) -> Result<Self> {
        // Validate before starting the GPU helper thread.
        cfg.validate()?;
        let gpu = cfg.gpu;
        Self::with_probe(cfg, Box::new(OsProbe::new(gpu)))
    }

    /// A guard on any probe (tests).
    pub fn with_probe(cfg: ResourceGuardConfig, probe: Box<dyn ResourceProbe>) -> Result<Self> {
        cfg.validate()?;
        let report = ResourceReport {
            config: cfg.clone(),
            ..Default::default()
        };
        Ok(Self {
            cfg,
            probe: Mutex::new(probe),
            state: Mutex::new(State {
                started: Instant::now(),
                last: None,
                prev_cpu: None,
                current: None,
                ram_low_run: 0,
                cpu_high_run: 0,
                gpu_high_run: 0,
                gpu_seq: 0,
                pending: false,
                report,
                stride: 1,
            }),
        })
    }

    fn event(s: &mut State, t: f64, kind: &str, detail: String) {
        if s.report.events.len() < MAX_EVENTS {
            s.report.events.push(ResourceEvent {
                t,
                kind: kind.to_string(),
                detail,
            });
        }
    }

    /// Takes a reading when at least a second has passed since the last one (cheap otherwise).
    pub fn tick(&self) {
        let Ok(mut s) = self.state.lock() else {
            return;
        };
        if s.last.is_some_and(|l| l.elapsed() < SAMPLE_EVERY) {
            return;
        }
        let (ram, cpu, gpu) = match self.probe.lock() {
            Ok(mut p) => (p.ram(), p.cpu_times(), p.gpu()),
            Err(_) => return,
        };
        let t = s.started.elapsed().as_secs_f64();
        s.last = Some(Instant::now());
        self.record(&mut s, t, ram, cpu);
        if let Some((seq, r)) = gpu {
            self.record_gpu(&mut s, t, seq, &r);
        }
    }

    /// Feeds one reading at time `t` (separate from `tick` so tests control time).
    fn record(&self, s: &mut State, t: f64, (avail, total): (u64, u64), cpu: Option<(u64, u64)>) {
        let cpu_busy = match (s.prev_cpu, cpu) {
            (Some((b0, t0)), Some((b1, t1))) if t1 > t0 && b1 >= b0 => {
                Some(((b1 - b0) as f64 / (t1 - t0) as f64).clamp(0.0, 1.0))
            }
            _ => None,
        };
        if cpu.is_some() {
            s.prev_cpu = cpu;
        }
        let sample = ResourceSample {
            t,
            avail_ram: avail,
            total_ram: total,
            cpu_busy,
            gpu_busy: None,
            gpu_power_w: None,
        };
        s.current = Some(sample);
        let r = &mut s.report;
        r.samples += 1;
        if avail > 0 {
            r.min_avail_ram = if r.min_avail_ram == 0 {
                avail
            } else {
                r.min_avail_ram.min(avail)
            };
        }
        if let Some(c) = cpu_busy {
            r.max_cpu_busy = r.max_cpu_busy.max(c);
        }
        // Bounded timeline: keep every `stride`-th sample; halve the list and double the stride when full.
        if r.samples.is_multiple_of(s.stride) {
            if r.timeline.len() >= MAX_TIMELINE {
                let thinned: Vec<ResourceSample> = r.timeline.iter().step_by(2).copied().collect();
                r.timeline = thinned;
                s.stride = s.stride.saturating_mul(2);
            }
            s.report.timeline.push(sample);
        }

        let ram_low = sample
            .ram_free_frac()
            .is_some_and(|f| f < self.cfg.ram_floor());
        let cpu_high =
            self.cfg.cpu_ceiling() < 1.0 && cpu_busy.is_some_and(|c| c > self.cfg.cpu_ceiling());
        s.ram_low_run = if ram_low { s.ram_low_run + 1 } else { 0 };
        s.cpu_high_run = if cpu_high { s.cpu_high_run + 1 } else { 0 };
        let gib = |b: u64| b as f64 / (1u64 << 30) as f64;
        if s.ram_low_run == SUSTAINED_SAMPLES {
            let d = format!(
                "{:.1} GiB of {:.1} GiB RAM free, under the {:.0} % floor",
                gib(avail),
                gib(total),
                self.cfg.ram_floor() * 100.0
            );
            Self::event(s, t, "ram-low", d);
        }
        if s.cpu_high_run == SUSTAINED_SAMPLES {
            let d = format!(
                "CPU {:.0} % busy, over the {:.0} % ceiling",
                cpu_busy.unwrap_or(0.0) * 100.0,
                self.cfg.cpu_ceiling() * 100.0
            );
            Self::event(s, t, "cpu-high", d);
        }
        if self.cfg.enabled
            && (s.ram_low_run >= SUSTAINED_SAMPLES || s.cpu_high_run >= SUSTAINED_SAMPLES)
        {
            s.pending = true;
        }
    }

    /// Feeds one GPU reading; only a new sequence number counts toward sustained load.
    fn record_gpu(&self, s: &mut State, t: f64, seq: u64, r: &crate::gpu_telemetry::GpuReading) {
        if let Some(c) = s.current.as_mut() {
            c.gpu_busy = r.busy;
            c.gpu_power_w = r.power_w;
        }
        if let Some(last) = s.report.timeline.last_mut() {
            if last.t == t {
                last.gpu_busy = r.busy;
                last.gpu_power_w = r.power_w;
            }
        }
        if seq == s.gpu_seq {
            return;
        }
        s.gpu_seq = seq;
        let rep = &mut s.report;
        if let Some(b) = r.busy {
            rep.max_gpu_busy = rep.max_gpu_busy.max(b);
        }
        if let Some(w) = r.power_w {
            rep.max_gpu_power_w = rep.max_gpu_power_w.max(w);
        }
        if rep.gpu_source.is_empty() && !r.source.is_empty() {
            // Only the fixed source names are kept (CWE-200).
            rep.gpu_source = r.source.chars().take(64).collect();
        }
        let high =
            self.cfg.gpu_ceiling() < 1.0 && r.busy.is_some_and(|b| b > self.cfg.gpu_ceiling());
        s.gpu_high_run = if high { s.gpu_high_run + 1 } else { 0 };
        if s.gpu_high_run == SUSTAINED_SAMPLES {
            let d = format!(
                "GPU {:.0} % busy, over the {:.0} % ceiling",
                r.busy.unwrap_or(0.0) * 100.0,
                self.cfg.gpu_ceiling() * 100.0
            );
            Self::event(s, t, "gpu-high", d);
        }
        if self.cfg.enabled && s.gpu_high_run >= SUSTAINED_SAMPLES {
            s.pending = true;
        }
    }

    /// The pause to take now (zero when none is due). The caller sleeps it in short steps that honour its stop
    /// flag and reports the time slept with [`ResourceGuard::paused`].
    pub fn take_pause(&self) -> Duration {
        self.tick();
        let Ok(mut s) = self.state.lock() else {
            return Duration::ZERO;
        };
        if !s.pending {
            return Duration::ZERO;
        }
        s.pending = false;
        let t = s.started.elapsed().as_secs_f64();
        if s.report.pauses >= MAX_PAUSES {
            if !s.report.events.iter().any(|e| e.kind == "pauses-exhausted") {
                Self::event(
                    &mut s,
                    t,
                    "pauses-exhausted",
                    format!("{MAX_PAUSES} pauses taken; only reporting now"),
                );
            }
            return Duration::ZERO;
        }
        s.report.pauses += 1;
        // Pressure keeps counting from zero after a pause, so the next pause needs SUSTAINED_SAMPLES new readings.
        s.ram_low_run = 0;
        s.cpu_high_run = 0;
        s.gpu_high_run = 0;
        let d = self.cfg.pause();
        let n = s.report.pauses;
        Self::event(
            &mut s,
            t,
            "pause",
            format!("pause {} ms ({n})", d.as_millis()),
        );
        d
    }

    /// Adds time actually slept to the report.
    pub fn paused(&self, slept: Duration) {
        if let Ok(mut s) = self.state.lock() {
            s.report.paused_ms += slept.as_secs_f64() * 1e3;
        }
    }

    /// The latest reading, if any.
    pub fn current(&self) -> Option<ResourceSample> {
        self.state.lock().ok().and_then(|s| s.current)
    }

    /// Snapshot of what was measured and done.
    pub fn report(&self) -> ResourceReport {
        match self.state.lock() {
            Ok(s) => s.report.clone(),
            Err(p) => p.into_inner().report.clone(),
        }
    }
}

#[cfg(target_os = "linux")]
mod cpu {
    /// Cumulative `(busy, total)` jiffies from the first line of `/proc/stat`.
    pub fn times() -> Option<(u64, u64)> {
        let text = std::fs::read_to_string("/proc/stat").ok()?;
        parse(text.lines().next()?)
    }

    /// Parses `cpu  user nice system idle iowait irq softirq steal ...`; idle = idle + iowait.
    pub fn parse(line: &str) -> Option<(u64, u64)> {
        let mut it = line.split_whitespace();
        if it.next()? != "cpu" {
            return None;
        }
        let v: Vec<u64> = it.take(8).map(|x| x.parse().ok()).collect::<Option<_>>()?;
        if v.len() < 5 {
            return None;
        }
        let total = v.iter().try_fold(0u64, |a, x| a.checked_add(*x))?;
        let idle = v[3].checked_add(v[4])?;
        Some((total.checked_sub(idle)?, total))
    }
}

#[cfg(windows)]
mod cpu {
    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct FileTime {
        low: u32,
        high: u32,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemTimes(idle: *mut FileTime, kernel: *mut FileTime, user: *mut FileTime) -> i32;
    }
    fn v(f: FileTime) -> u64 {
        (u64::from(f.high) << 32) | u64::from(f.low)
    }
    /// Cumulative `(busy, total)` 100 ns units; kernel time includes idle time.
    pub fn times() -> Option<(u64, u64)> {
        let (mut i, mut k, mut u) = (
            FileTime::default(),
            FileTime::default(),
            FileTime::default(),
        );
        // SAFETY: three valid, correctly sized out-parameters; the call only writes into them.
        if unsafe { GetSystemTimes(&mut i, &mut k, &mut u) } == 0 {
            return None;
        }
        let total = v(k).checked_add(v(u))?;
        Some((total.checked_sub(v(i))?, total))
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod cpu {
    pub fn times() -> Option<(u64, u64)> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1 << 30;

    /// A probe whose readings the test sets.
    struct Fake {
        ram: std::sync::Arc<Mutex<(u64, u64)>>,
        cpu: std::sync::Arc<Mutex<Option<(u64, u64)>>>,
    }
    impl ResourceProbe for Fake {
        fn ram(&mut self) -> (u64, u64) {
            *self.ram.lock().unwrap()
        }
        fn cpu_times(&mut self) -> Option<(u64, u64)> {
            *self.cpu.lock().unwrap()
        }
    }

    fn guard(cfg: ResourceGuardConfig) -> ResourceGuard {
        ResourceGuard::with_probe(
            cfg,
            Box::new(Fake {
                ram: Default::default(),
                cpu: Default::default(),
            }),
        )
        .unwrap()
    }

    /// Feeds a reading at time `t` straight into the guard.
    fn feed(g: &ResourceGuard, t: f64, avail: u64, cpu: Option<(u64, u64)>) {
        let mut s = g.state.lock().unwrap();
        // Mark a fresh sample so `take_pause`'s own `tick` does not read the fake probe in between.
        s.last = Some(Instant::now());
        g.record(&mut s, t, (avail, 64 * GIB), cpu);
    }

    fn on() -> ResourceGuardConfig {
        ResourceGuardConfig {
            enabled: true,
            ..Default::default()
        }
    }

    #[test]
    fn bad_settings_are_refused() {
        for c in [
            ResourceGuardConfig {
                min_free_ram_pct: 51,
                ..on()
            },
            ResourceGuardConfig {
                max_cpu_pct: 49,
                ..on()
            },
            ResourceGuardConfig {
                max_cpu_pct: 101,
                ..on()
            },
            ResourceGuardConfig {
                pause_ms: 50,
                ..on()
            },
            ResourceGuardConfig {
                pause_ms: 30_001,
                ..on()
            },
            ResourceGuardConfig {
                gpu: true,
                max_gpu_pct: 49,
                ..on()
            },
            ResourceGuardConfig {
                max_gpu_pct: 90,
                ..on()
            },
        ] {
            assert!(c.validate().is_err(), "{c:?}");
        }
        assert!(on().validate().is_ok());
    }

    #[test]
    fn sustained_low_ram_asks_for_a_bounded_pause() {
        let g = guard(on());
        // 10 % of 64 GiB is 6.4 GiB; two low readings are not enough.
        feed(&g, 0.0, 4 * GIB, None);
        feed(&g, 1.0, 4 * GIB, None);
        assert_eq!(g.take_pause(), Duration::ZERO);
        feed(&g, 2.0, 4 * GIB, None);
        assert_eq!(g.take_pause(), Duration::from_millis(2000));
        // The next pause needs three new low readings.
        assert_eq!(g.take_pause(), Duration::ZERO);
        let r = g.report();
        assert_eq!(r.pauses, 1);
        assert_eq!(r.min_avail_ram, 4 * GIB);
        assert!(r.events.iter().any(|e| e.kind == "ram-low"));
    }

    #[test]
    fn a_short_dip_or_plenty_of_ram_does_nothing() {
        let g = guard(on());
        feed(&g, 0.0, 4 * GIB, None);
        feed(&g, 1.0, 4 * GIB, None);
        feed(&g, 2.0, 32 * GIB, None);
        feed(&g, 3.0, 4 * GIB, None);
        assert_eq!(g.take_pause(), Duration::ZERO);
        assert!(g.report().events.is_empty());
    }

    #[test]
    fn sustained_cpu_load_pauses_and_100_percent_means_never() {
        let g = guard(on());
        let mut busy = 0;
        let mut total = 0;
        for t in 0..5 {
            busy += 99;
            total += 100;
            feed(&g, f64::from(t), 32 * GIB, Some((busy, total)));
        }
        assert!(g.report().max_cpu_busy > 0.98);
        assert!(!g.take_pause().is_zero());

        let g = guard(ResourceGuardConfig {
            max_cpu_pct: 100,
            ..on()
        });
        let (mut busy, mut total) = (0, 0);
        for t in 0..5 {
            busy += 100;
            total += 100;
            feed(&g, f64::from(t), 32 * GIB, Some((busy, total)));
        }
        assert!(g.take_pause().is_zero());
    }

    #[test]
    fn sustained_gpu_load_pauses_only_with_a_ceiling_and_fresh_readings() {
        use crate::gpu_telemetry::GpuReading;
        let busy = GpuReading {
            busy: Some(0.97),
            power_w: Some(250.0),
            source: "sysfs".into(),
            gpus: 1,
        };
        let g = guard(ResourceGuardConfig {
            gpu: true,
            max_gpu_pct: 90,
            ..on()
        });
        for seq in [1, 1, 1, 2] {
            feed(&g, f64::from(seq as u32), 32 * GIB, None);
            let mut s = g.state.lock().unwrap();
            g.record_gpu(&mut s, f64::from(seq as u32), seq, &busy);
        }
        assert!(
            g.take_pause().is_zero(),
            "a repeated reading is not a new one"
        );
        {
            let mut s = g.state.lock().unwrap();
            g.record_gpu(&mut s, 5.0, 3, &busy);
        }
        assert!(!g.take_pause().is_zero());
        let r = g.report();
        assert_eq!(
            (r.max_gpu_busy, r.max_gpu_power_w, r.gpu_source.as_str()),
            (0.97, 250.0, "sysfs")
        );
        assert!(r.events.iter().any(|e| e.kind == "gpu-high"));
        assert_eq!(g.current().unwrap().gpu_power_w, Some(250.0));

        // Readings on, no ceiling: reported, never a pause.
        let g = guard(ResourceGuardConfig { gpu: true, ..on() });
        for seq in 1..=5 {
            let mut s = g.state.lock().unwrap();
            g.record_gpu(&mut s, f64::from(seq as u32), seq, &busy);
        }
        assert!(g.take_pause().is_zero());
        assert_eq!(g.report().max_gpu_busy, 0.97);
    }

    #[test]
    fn off_only_reports() {
        let g = guard(ResourceGuardConfig::default());
        for t in 0..5 {
            feed(&g, f64::from(t), GIB, None);
        }
        assert!(g.take_pause().is_zero());
        let r = g.report();
        assert_eq!(r.pauses, 0);
        assert!(r.events.iter().any(|e| e.kind == "ram-low"));
    }

    #[test]
    fn unknown_readings_never_pause() {
        let g = guard(on());
        for t in 0..10 {
            let mut s = g.state.lock().unwrap();
            s.last = Some(Instant::now());
            g.record(&mut s, f64::from(t), (0, 0), None);
        }
        assert!(g.take_pause().is_zero());
    }

    #[test]
    fn pauses_timeline_and_events_are_bounded() {
        let g = guard(on());
        let mut t = 0.0;
        for _ in 0..(MAX_PAUSES + 20) {
            for _ in 0..SUSTAINED_SAMPLES {
                feed(&g, t, GIB, None);
                t += 1.0;
            }
            let _ = g.take_pause();
        }
        let r = g.report();
        assert_eq!(r.pauses, MAX_PAUSES);
        assert!(r.timeline.len() <= MAX_TIMELINE);
        assert!(r.events.len() <= MAX_EVENTS);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proc_stat_parses_and_rejects_junk() {
        assert_eq!(cpu::parse("cpu  10 0 5 80 5 0 0 0 0 0"), Some((15, 100)));
        assert_eq!(cpu::parse("cpu0 1 2 3 4 5"), None);
        assert_eq!(cpu::parse("cpu  a b c d e"), None);
        assert_eq!(cpu::parse("cpu  1 2"), None);
        // The real file reads, and busy never exceeds total.
        if let Some((b, t)) = cpu::times() {
            assert!(b <= t);
        }
    }
}
