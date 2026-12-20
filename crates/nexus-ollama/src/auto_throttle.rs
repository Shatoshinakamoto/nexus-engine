// =============================================================================
// Security references in this file: CWE-20, ASVS V5.1, CWE-400, NIST SC-5 (cited in the comments below).
//
// File: crates/nexus-ollama/src/auto_throttle.rs
// Purpose: Automatic drive throttle with a built-in usage monitor (DRV-13 of
//          docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md; owner request
//          2026-12-06: "throttle for a while, then return to full speed, and
//          determine the throttle speed automatically as it goes").
//
//          A pause (DRV-2, DRV-7b) only reacts after a drive has already
//          slowed. This module acts earlier, on long constant work:
//
//          1. Monitor: every closed measurement window (about 2 s) is one
//             sample of drive speed. The best speed seen at full speed is the
//             drive's learned peak. The share of the last minutes the run kept
//             the drive near that peak is its recent usage.
//          2. Detect a long, constant run: once the run has gone on for
//             `sustained_s` and its recent usage stays high, it is the kind of
//             load that heats an NVMe drive or fills an SSD's write cache.
//          3. Cycle: throttle to a level (a share of the learned peak) for
//             `throttle_s`, then run at full speed for `burst_s`, and repeat.
//             The level starts at `high_pct` (80 %) and is chosen as it goes:
//             when the full-speed burst still reaches the peak, the drive is
//             healthy and the level goes back up; when the burst no longer
//             reaches it (heat, full cache, wear), the level steps down toward
//             `low_pct` (50 %). When the run stops keeping the drive busy (for
//             example a compute-bound stretch), the throttle lets go.
//
// Inputs/Outputs: per-window speeds and a clock (seconds since the run
//                 started) in; the current cap in bytes per second and a
//                 bounded, JSON-serialisable report (timeline) out.
// Trust Boundaries: none crossed; settings come from the runtime's audited
//                   safeguard registry or the CLI and are range-checked here.
// Security Controls:
//   - CWE-20 / ASVS V5.1: `AutoThrottleConfig::validate` refuses out-of-range
//     values (never clamps).
//   - CWE-400 / NIST SC-5, SC-6: the timeline and event lists are bounded
//     (MAX_SAMPLES, MAX_EVENTS); the throttle never stops a run, it only lowers
//     a rate, and the floor is a share of the drive's own measured speed, so a
//     run always progresses.
//   - Pure logic: no I/O, no unsafe, no allocation proportional to input.
// Dependencies: serde (already used by the crate) for the report.
// =============================================================================

use crate::error::{fmt_err, Result};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

/// Samples kept in the report timeline (oldest dropped first).
const MAX_SAMPLES: usize = 720;
/// Events kept per run.
const MAX_EVENTS: usize = 128;
/// Seconds of history the recent-usage figure covers.
const USAGE_SPAN_S: f64 = 120.0;
/// A window at or above this share of the peak counts as "busy".
const BUSY_SHARE: f64 = 0.7;
/// Recent usage at or above this share of busy time means a constant run.
const CONSTANT_USAGE: f64 = 0.6;
/// A burst reaching this share of the peak means the drive is still healthy.
const HEALTHY_BURST: f64 = 0.9;
/// A burst under this share of the peak means the drive is tiring.
const TIRED_BURST: f64 = 0.75;
/// Level change per cycle, in percent of the peak.
const STEP_PCT: u8 = 10;
/// Seconds of full-speed history the learned peak is taken from.
const PEAK_SPAN_S: f64 = 1800.0;
/// The learned peak is this percentile of full-speed windows (not the maximum: a model still partly in the page
/// cache reads several times faster than the drive for the first seconds, 2026-12-05 PC run).
const PEAK_PERCENTILE: f64 = 0.9;

/// Settings of the automatic throttle. `Default` is off.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AutoThrottleConfig {
    pub enabled: bool,
    /// Highest throttled level, percent of the learned peak (0 = 80; else 10..=95).
    #[serde(default)]
    pub high_pct: u8,
    /// Lowest throttled level, percent of the learned peak (0 = 50; else 10..=high).
    #[serde(default)]
    pub low_pct: u8,
    /// Seconds of busy work before throttling starts (0 = 300; else 30..=86400).
    #[serde(default)]
    pub sustained_s: u32,
    /// Seconds of each throttled phase (0 = 120; else 10..=3600).
    #[serde(default)]
    pub throttle_s: u32,
    /// Seconds of each full-speed burst (0 = 30; else 5..=3600).
    #[serde(default)]
    pub burst_s: u32,
}

impl AutoThrottleConfig {
    /// Range-checks every value (CWE-20). Out-of-range values are refused, never clamped.
    pub fn validate(&self) -> Result<()> {
        let (hi, lo) = (self.high(), self.low());
        if !(10..=95).contains(&hi) || !(10..=95).contains(&lo) || lo > hi {
            return fmt_err("throttle levels must be 10..=95 % with low <= high");
        }
        if !(30..=86_400).contains(&self.sustained()) {
            return fmt_err("throttle sustained_s must be 30..=86400");
        }
        if !(10..=3600).contains(&self.throttle()) || !(5..=3600).contains(&self.burst()) {
            return fmt_err("throttle_s must be 10..=3600 and burst_s 5..=3600");
        }
        Ok(())
    }
    /// The same settings with every `0` ("use the default") replaced by the value the throttle really uses, for
    /// reports. The throttle itself always reads the defaults through the accessors below, so a report that
    /// echoed the raw zeros made a working throttle look inert (PC pass 2026-12-08, slice-run.json).
    pub fn resolved(&self) -> Self {
        Self {
            enabled: self.enabled,
            high_pct: self.high(),
            low_pct: self.low(),
            sustained_s: self.sustained(),
            throttle_s: self.throttle(),
            burst_s: self.burst(),
        }
    }
    fn high(&self) -> u8 {
        if self.high_pct == 0 {
            80
        } else {
            self.high_pct
        }
    }
    fn low(&self) -> u8 {
        if self.low_pct == 0 {
            50
        } else {
            self.low_pct
        }
    }
    fn sustained(&self) -> u32 {
        if self.sustained_s == 0 {
            300
        } else {
            self.sustained_s
        }
    }
    fn throttle(&self) -> u32 {
        if self.throttle_s == 0 {
            120
        } else {
            self.throttle_s
        }
    }
    fn burst(&self) -> u32 {
        if self.burst_s == 0 {
            30
        } else {
            self.burst_s
        }
    }
}

/// Phase of the throttle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// Not throttling: learning the peak, or the run is not constant.
    Free,
    /// Throttled to the current level.
    Throttled,
    /// Full speed between throttled phases (also measures the drive's health).
    Burst,
}

/// One monitor sample.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Sample {
    pub t_s: f64,
    pub bytes_per_s: f64,
    /// Cap in force when the sample closed (0 = none).
    pub cap_bytes_per_s: f64,
    pub phase: Phase,
}

/// One change of phase or level.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThrottleEvent {
    pub t_s: f64,
    /// `throttle-on`, `burst`, `level-down`, `level-up`, `release`.
    pub kind: String,
    pub detail: String,
}

/// What the throttle learned and did in one run.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ThrottleReport {
    pub config: AutoThrottleConfig,
    pub peak_bytes_per_s: f64,
    /// Level at the end of the run, percent of the peak.
    pub level_pct: u8,
    pub lowest_level_pct: u8,
    pub cycles: u32,
    pub throttled_s: f64,
    /// Share of the last two minutes the drive was busy (0..=1).
    pub recent_usage: f64,
    /// Bounded timeline of samples (the built-in monitor).
    pub timeline: Vec<Sample>,
    pub events: Vec<ThrottleEvent>,
}

/// The throttle's state machine. Not thread-safe by itself; the guards hold it behind their lock.
#[derive(Debug)]
pub struct AutoThrottle {
    cfg: AutoThrottleConfig,
    phase: Phase,
    phase_since: f64,
    level: u8,
    lowest: u8,
    peak: f64,
    free_hist: VecDeque<(f64, f64)>,
    burst_best: f64,
    busy_since: Option<f64>,
    recent: VecDeque<(f64, bool)>,
    cycles: u32,
    throttled_s: f64,
    timeline: VecDeque<Sample>,
    events: Vec<ThrottleEvent>,
}

impl AutoThrottle {
    /// Builds a throttle after validating `cfg`.
    pub fn new(cfg: AutoThrottleConfig) -> Result<Self> {
        cfg.validate()?;
        let level = cfg.high();
        Ok(Self {
            cfg,
            phase: Phase::Free,
            phase_since: 0.0,
            level,
            lowest: level,
            peak: 0.0,
            free_hist: VecDeque::new(),
            burst_best: 0.0,
            busy_since: None,
            recent: VecDeque::new(),
            cycles: 0,
            throttled_s: 0.0,
            timeline: VecDeque::new(),
            events: Vec::new(),
        })
    }

    fn event(&mut self, t: f64, kind: &str, detail: String) {
        if self.events.len() < MAX_EVENTS {
            self.events.push(ThrottleEvent {
                t_s: t,
                kind: kind.into(),
                detail,
            });
        }
    }

    /// The cap to apply now, bytes per second; `None` = full speed.
    pub fn cap(&self) -> Option<f64> {
        (self.phase == Phase::Throttled && self.peak > 0.0)
            .then(|| self.peak * f64::from(self.level) / 100.0)
    }

    /// Share of the last `USAGE_SPAN_S` the drive was busy.
    fn usage(&self) -> f64 {
        if self.recent.is_empty() {
            return 0.0;
        }
        self.recent.iter().filter(|(_, b)| *b).count() as f64 / self.recent.len() as f64
    }

    /// Feeds one closed window: `bps` is the drive's speed in it, `t` seconds since the run started.
    pub fn on_window(&mut self, t: f64, bps: f64) {
        self.on_window_util(t, bps, None);
    }

    /// Like `on_window`, with the drive's utilisation in the window when the caller knows it (writes: time
    /// inside write calls over wall time, 0..=1). A compute-bound fuse then never counts as busy, so it is not
    /// slowed down for nothing.
    pub fn on_window_util(&mut self, t: f64, bps: f64, util: Option<f64>) {
        if !bps.is_finite() || bps < 0.0 {
            return;
        }
        let cap = self.cap();
        // The peak is learned only at full speed, so a throttled window never lowers it.
        if cap.is_none() {
            self.free_hist.push_back((t, bps));
            while self
                .free_hist
                .front()
                .is_some_and(|(t0, _)| t - t0 > PEAK_SPAN_S)
            {
                self.free_hist.pop_front();
            }
            let mut v: Vec<f64> = self.free_hist.iter().map(|(_, b)| *b).collect();
            v.sort_by(|a, b| a.total_cmp(b));
            let i = ((v.len() as f64 - 1.0) * PEAK_PERCENTILE).round() as usize;
            self.peak = v[i.min(v.len() - 1)];
        }
        // Busy = near the speed the drive is allowed right now (near the cap while throttled).
        let allowed = cap.unwrap_or(self.peak);
        let busy = match util.filter(|u| u.is_finite()) {
            Some(u) => u >= BUSY_SHARE,
            None => allowed > 0.0 && bps >= allowed * BUSY_SHARE,
        };
        self.recent.push_back((t, busy));
        while self
            .recent
            .front()
            .is_some_and(|(t0, _)| t - t0 > USAGE_SPAN_S)
        {
            self.recent.pop_front();
        }
        if busy {
            self.busy_since.get_or_insert(t);
        }
        if self.phase == Phase::Burst {
            self.burst_best = self.burst_best.max(bps);
        }
        if self.timeline.len() == MAX_SAMPLES {
            self.timeline.pop_front();
        }
        self.timeline.push_back(Sample {
            t_s: t,
            bytes_per_s: bps,
            cap_bytes_per_s: cap.unwrap_or(0.0),
            phase: self.phase,
        });
        self.step(t);
    }

    /// Advances the phase machine to time `t`.
    fn step(&mut self, t: f64) {
        let in_phase = t - self.phase_since;
        let constant = self.usage() >= CONSTANT_USAGE;
        match self.phase {
            Phase::Free => {
                let long = self
                    .busy_since
                    .is_some_and(|s| t - s >= f64::from(self.cfg.sustained()));
                if long && constant && self.peak > 0.0 {
                    self.phase = Phase::Throttled;
                    self.phase_since = t;
                    let lvl = self.level;
                    self.event(
                        t,
                        "throttle-on",
                        format!("long constant run: throttle to {lvl} % of the learned peak"),
                    );
                } else if !constant {
                    // The run is not keeping the drive busy: restart the "long run" clock.
                    self.busy_since = None;
                }
            }
            Phase::Throttled => {
                if in_phase >= f64::from(self.cfg.throttle()) {
                    self.throttled_s += in_phase;
                    self.phase = Phase::Burst;
                    self.phase_since = t;
                    self.burst_best = 0.0;
                    self.event(t, "burst", "full speed between throttled phases".into());
                }
            }
            Phase::Burst => {
                if in_phase < f64::from(self.cfg.burst()) {
                    return;
                }
                self.cycles += 1;
                let share = if self.peak > 0.0 {
                    self.burst_best / self.peak
                } else {
                    1.0
                };
                let (hi, lo) = (self.cfg.high(), self.cfg.low());
                if share < TIRED_BURST && self.level > lo {
                    self.level = self.level.saturating_sub(STEP_PCT).max(lo);
                    let lvl = self.level;
                    self.event(
                        t,
                        "level-down",
                        format!(
                            "burst reached {:.0} % of the peak: throttle to {lvl} %",
                            share * 100.0
                        ),
                    );
                } else if share >= HEALTHY_BURST && self.level < hi {
                    self.level = (self.level + STEP_PCT).min(hi);
                    let lvl = self.level;
                    self.event(
                        t,
                        "level-up",
                        format!(
                            "burst reached {:.0} % of the peak: throttle to {lvl} %",
                            share * 100.0
                        ),
                    );
                }
                self.lowest = self.lowest.min(self.level);
                if self.usage() >= CONSTANT_USAGE {
                    self.phase = Phase::Throttled;
                } else {
                    self.phase = Phase::Free;
                    self.busy_since = None;
                    self.event(
                        t,
                        "release",
                        "the run no longer keeps the drive busy: full speed".into(),
                    );
                }
                self.phase_since = t;
            }
        }
    }

    /// Snapshot for the run report.
    pub fn report(&self, t: f64) -> ThrottleReport {
        let extra = if self.phase == Phase::Throttled {
            (t - self.phase_since).max(0.0)
        } else {
            0.0
        };
        ThrottleReport {
            config: self.cfg.clone(),
            peak_bytes_per_s: self.peak,
            level_pct: self.level,
            lowest_level_pct: self.lowest,
            cycles: self.cycles,
            throttled_s: self.throttled_s + extra,
            recent_usage: self.usage(),
            timeline: self.timeline.iter().cloned().collect(),
            events: self.events.clone(),
        }
    }
}

/// Token bucket with a rate that may change between calls (shared by the read and write guards).
#[derive(Debug, Default)]
pub struct Bucket {
    tokens: f64,
    last_t: f64,
    rate: f64,
}

impl Bucket {
    /// Takes `len` bytes at time `t` under `rate` bytes/s (`None` = unlimited). Returns seconds to wait.
    /// The bucket holds at most one second of credit; the wait is capped by the caller.
    pub fn take(&mut self, t: f64, len: u64, rate: Option<f64>) -> f64 {
        let Some(rate) = rate.filter(|r| *r > 0.0) else {
            self.rate = 0.0;
            self.last_t = t;
            return 0.0;
        };
        if self.rate == 0.0 {
            self.tokens = rate; // start a capped stretch with one second of credit
        } else {
            self.tokens = (self.tokens + (t - self.last_t).max(0.0) * rate).min(rate);
        }
        self.rate = rate;
        self.last_t = t;
        self.tokens -= len as f64;
        if self.tokens < 0.0 {
            -self.tokens / rate
        } else {
            0.0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolved_shows_the_defaults_the_throttle_uses() {
        let r = AutoThrottleConfig {
            enabled: true,
            ..Default::default()
        }
        .resolved();
        assert_eq!(
            (
                r.high_pct,
                r.low_pct,
                r.sustained_s,
                r.throttle_s,
                r.burst_s
            ),
            (80, 50, 300, 120, 30)
        );
        assert!(r.validate().is_ok());
        let set = AutoThrottleConfig {
            enabled: true,
            high_pct: 70,
            low_pct: 40,
            sustained_s: 60,
            throttle_s: 20,
            burst_s: 10,
        };
        assert_eq!(set.resolved(), set, "explicit values are echoed unchanged");
    }

    const MB: f64 = 1048576.0;

    fn on() -> AutoThrottle {
        AutoThrottle::new(AutoThrottleConfig {
            enabled: true,
            sustained_s: 60,
            throttle_s: 20,
            burst_s: 10,
            ..Default::default()
        })
        .unwrap()
    }

    /// Feeds 2 s windows from `t0` to `t1`; `speed(t, cap)` gives the drive's speed.
    fn run(a: &mut AutoThrottle, t0: f64, t1: f64, speed: impl Fn(f64, Option<f64>) -> f64) -> f64 {
        let mut t = t0;
        while t < t1 {
            t += 2.0;
            let s = speed(t, a.cap());
            a.on_window(t, s);
        }
        t
    }

    fn drive(peak: f64) -> impl Fn(f64, Option<f64>) -> f64 {
        move |_, cap| cap.map_or(peak, |c| c.min(peak))
    }

    #[test]
    fn bad_settings_are_refused() {
        for c in [
            AutoThrottleConfig {
                high_pct: 96,
                ..Default::default()
            },
            AutoThrottleConfig {
                low_pct: 90,
                high_pct: 60,
                ..Default::default()
            },
            AutoThrottleConfig {
                sustained_s: 5,
                ..Default::default()
            },
            AutoThrottleConfig {
                throttle_s: 1,
                ..Default::default()
            },
            AutoThrottleConfig {
                burst_s: 4000,
                ..Default::default()
            },
        ] {
            assert!(c.validate().is_err(), "{c:?}");
        }
        assert!(AutoThrottleConfig::default().validate().is_ok());
    }

    #[test]
    fn short_runs_are_never_throttled() {
        let mut a = on();
        run(&mut a, 0.0, 50.0, drive(2000.0 * MB));
        assert_eq!(a.cap(), None);
        assert_eq!(a.report(50.0).cycles, 0);
    }

    #[test]
    fn a_long_constant_run_throttles_then_bursts_at_full_speed() {
        let mut a = on();
        run(&mut a, 0.0, 64.0, drive(2000.0 * MB));
        let cap = a.cap().expect("throttled after the sustained time");
        assert!(
            (cap / MB - 1600.0).abs() < 1.0,
            "80 % of the peak, got {}",
            cap / MB
        );
        run(&mut a, 64.0, 86.0, drive(2000.0 * MB));
        assert_eq!(a.cap(), None, "burst at full speed");
        let r = a.report(86.0);
        assert!(r.events.iter().any(|e| e.kind == "throttle-on"));
        assert!(r.events.iter().any(|e| e.kind == "burst"));
        assert!(r
            .timeline
            .iter()
            .any(|s| s.phase == Phase::Throttled && s.cap_bytes_per_s > 0.0));
    }

    #[test]
    fn a_tiring_drive_steps_the_level_down_to_the_floor() {
        let mut a = on();
        // Healthy until 60 s, then the drive only reaches 60 % of its peak at full speed (heat).
        let tired = |t: f64, cap: Option<f64>| {
            let top = if t > 60.0 { 1200.0 * MB } else { 2000.0 * MB };
            cap.map_or(top, |c| c.min(top))
        };
        run(&mut a, 0.0, 600.0, tired);
        let r = a.report(600.0);
        assert_eq!(r.lowest_level_pct, 50, "{:?}", r.events);
        assert!(r.events.iter().any(|e| e.kind == "level-down"));
        assert!(
            (r.peak_bytes_per_s / MB - 2000.0).abs() < 1.0,
            "throttled windows never lower the peak"
        );
    }

    #[test]
    fn a_healthy_drive_climbs_back_up() {
        let mut a = on();
        a.level = 50;
        run(&mut a, 0.0, 400.0, drive(2000.0 * MB));
        assert_eq!(a.report(400.0).level_pct, 80);
    }

    #[test]
    fn the_throttle_lets_go_when_the_run_stops_being_constant() {
        let mut a = on();
        run(&mut a, 0.0, 64.0, drive(2000.0 * MB));
        assert!(a.cap().is_some());
        // Compute-bound stretch: the drive is mostly idle.
        run(&mut a, 64.0, 400.0, |_, _| 100.0 * MB);
        assert_eq!(a.cap(), None);
        assert!(a.report(400.0).events.iter().any(|e| e.kind == "release"));
    }

    #[test]
    fn a_cached_start_does_not_set_the_peak() {
        let mut a = on();
        // 10 s of page-cache reads at 8 GB/s, then the drive at 2 GB/s.
        run(&mut a, 0.0, 400.0, |t, cap| {
            let top = if t <= 10.0 { 8000.0 * MB } else { 2000.0 * MB };
            cap.map_or(top, |c| c.min(top))
        });
        let r = a.report(400.0);
        assert!(
            (r.peak_bytes_per_s / MB - 2000.0).abs() < 1.0,
            "{}",
            r.peak_bytes_per_s / MB
        );
        assert!(
            r.events.iter().any(|e| e.kind == "throttle-on"),
            "an inflated peak would block throttling"
        );
    }

    #[test]
    fn a_compute_bound_writer_is_not_throttled() {
        let mut a = on();
        let mut t = 0.0;
        while t < 600.0 {
            t += 2.0;
            a.on_window_util(t, 2000.0 * MB, Some(0.3)); // fast drive, idle 70 % of the time
        }
        assert_eq!(a.cap(), None);
        let mut t2 = t;
        while t2 < t + 200.0 {
            t2 += 2.0;
            a.on_window_util(t2, 2000.0 * MB, Some(0.95)); // now the drive is the bottleneck
        }
        assert!(a.cap().is_some());
    }

    #[test]
    fn timeline_and_events_are_bounded() {
        let mut a = on();
        run(&mut a, 0.0, 20_000.0, drive(2000.0 * MB));
        let r = a.report(20_000.0);
        assert_eq!(r.timeline.len(), MAX_SAMPLES);
        assert!(r.events.len() <= MAX_EVENTS);
        a.on_window(20_002.0, f64::NAN); // ignored, never poisons the peak
        assert!(a.report(20_002.0).peak_bytes_per_s.is_finite());
    }

    #[test]
    fn bucket_waits_under_a_cap_and_not_without_one() {
        let mut b = Bucket::default();
        assert_eq!(b.take(0.0, 10 << 20, None), 0.0);
        assert_eq!(b.take(0.0, 1 << 20, Some(MB)), 0.0); // one second of credit
        let w = b.take(0.0, 1 << 20, Some(MB));
        assert!((w - 1.0).abs() < 1e-9, "{w}");
        assert_eq!(b.take(5.0, 1 << 20, None), 0.0);
    }
}
