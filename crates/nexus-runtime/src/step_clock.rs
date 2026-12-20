//! step_clock.rs -- BSL-8 (Basalt plan): where a decode step's time goes (opt-in).
//!
//! Security references in this file: CWE-200, CWE-532, CWE-190, CWE-400 (cited in the comments below).
//!
//! Purpose: a speed claim needs a cause. With `NEXUS_STEP_CLOCK=1`, every decode step (`GenSession::step`) is split
//! into exclusive time parts: weight matvecs, attention over the KV cache, the LM head, sampling, drafting, and
//! "other" (norms, RoPE, residual adds, routing, bookkeeping: whatever no named part claimed). Parts are exclusive:
//! entering a part pauses the part around it, so the parts of a step add up to the step's wall time. The head and
//! attention parts absorb what they call (the head's matvec counts as head, not matvec). Prefill is not counted:
//! parts are recorded only inside a step.
//!
//! The totals are process-wide (atomic counters) and are shown in `GET /api/ps` under `nexus_serving.step_clock`
//! while the switch is on. Work done by pool workers for a matvec is inside the caller's matvec part (wall time as
//! the token sees it), so the split is "time of the token", not CPU time.
//!
//! Basalt's `window_clock.hpp` splits a GPU decode window into gpu_wait / cpu_offload / launch / side; NEXUS is
//! CPU-first, so its parts are the CPU stages of a step instead.
//!
//! Attribution: idea follows Basalt's `include/basalt/core/window_clock.hpp` (commit 2b9ba7f,
//! https://github.com/jesdga95/basalt, MIT, Copyright (c) 2026 Jesús Gulfo); written for NEXUS, no code copied.
//!
//! Inputs / trust boundary: none from users; the switch is an environment variable read once.
//! Security controls: counters are numbers only (no prompts, tokens or paths, CWE-200 / CWE-532); saturating adds
//! (CWE-190); a fixed-size part stack per thread (CWE-400: nesting deeper than [`MAX_DEPTH`] is not timed, never
//! grows memory); no `unsafe`. Off by default, and when off a guard costs one cached boolean read.
//! Dependencies: std only.

use std::cell::RefCell;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::OnceLock;
use std::time::Instant;

/// A named part of a decode step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum Part {
    /// Time inside a step that no other part claimed.
    Other = 0,
    /// Weight matvecs (`linear`, `linear_batch`).
    Matvec = 1,
    /// Attention over the KV cache (scores, softmax, weighted sum).
    Attention = 2,
    /// Output norm and LM head (absorbs its matvec).
    Head = 3,
    /// Choosing the next token from the logits.
    Sample = 4,
    /// Proposing draft tokens (speculative decoding).
    Draft = 5,
}

/// Number of parts.
pub const PARTS: usize = 6;
/// Part names in JSON order.
pub const NAMES: [&str; PARTS] = ["other", "matvec", "attention", "head", "sample", "draft"];
/// SECURITY: deepest nesting that is timed (CWE-400); deeper guards are no-ops.
pub const MAX_DEPTH: usize = 16;

static NANOS: [AtomicU64; PARTS] = [const { AtomicU64::new(0) }; PARTS];
static STEPS: AtomicU64 = AtomicU64::new(0);
static STEP_NANOS: AtomicU64 = AtomicU64::new(0);

/// Whether `NEXUS_STEP_CLOCK` is `1`/`on`/`true` (read once; default off).
pub fn enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        matches!(
            std::env::var("NEXUS_STEP_CLOCK")
                .map(|v| v.trim().to_ascii_lowercase())
                .as_deref(),
            Ok("1") | Ok("on") | Ok("true")
        )
    })
}

/// Per-thread stack of open parts: (part, absorbing, time the part was last resumed).
struct Stack {
    open: [(Part, bool); MAX_DEPTH],
    depth: usize,
    /// Depth past MAX_DEPTH or inside an absorbing part: guards that were not pushed.
    skipped: usize,
    since: Option<Instant>,
}

thread_local! {
    static STACK: RefCell<Stack> =
        const { RefCell::new(Stack { open: [(Part::Other, false); MAX_DEPTH], depth: 0, skipped: 0, since: None }) };
}

fn add(part: Part, nanos: u128) {
    let n = u64::try_from(nanos).unwrap_or(u64::MAX);
    // SECURITY: saturating add on a shared counter (CWE-190).
    let _ = NANOS[part as usize].try_update(Relaxed, Relaxed, |v| Some(v.saturating_add(n)));
}

/// Charges the time since the last resume to the innermost open part and restarts the clock.
fn charge(s: &mut Stack, now: Instant) {
    if s.depth > 0 {
        if let Some(t) = s.since {
            add(s.open[s.depth - 1].0, now.duration_since(t).as_nanos());
        }
    }
    s.since = Some(now);
}

/// An open part; closes on drop. Created by [`part`], [`absorbing`] or [`step`].
pub struct Guard {
    pushed: bool,
    root: Option<Instant>,
}

fn open(p: Part, absorb: bool, root: bool) -> Guard {
    if !enabled() {
        return Guard {
            pushed: false,
            root: None,
        };
    }
    STACK.with(|c| {
        let mut s = c.borrow_mut();
        // Parts count only inside a step (prefill and other work are not timed).
        let inside_absorbing = s.depth > 0 && s.open[s.depth - 1].1;
        if (!root && s.depth == 0)
            || inside_absorbing
            || s.depth >= MAX_DEPTH
            || (root && s.depth > 0)
        {
            s.skipped += 1;
            return Guard {
                pushed: false,
                root: None,
            };
        }
        let now = Instant::now();
        charge(&mut s, now);
        let d = s.depth;
        s.open[d] = (p, absorb);
        s.depth += 1;
        Guard {
            pushed: true,
            root: root.then_some(now),
        }
    })
}

/// Opens part `p` (nested parts inside it take their own time).
pub fn part(p: Part) -> Guard {
    open(p, false, false)
}

/// Opens part `p` that also takes the time of every part opened inside it (used for the head and attention).
pub fn absorbing(p: Part) -> Guard {
    open(p, true, false)
}

/// Opens a decode step (the root); its unclaimed time is [`Part::Other`].
pub fn step() -> Guard {
    open(Part::Other, false, true)
}

impl Drop for Guard {
    fn drop(&mut self) {
        let pushed = self.pushed;
        let root = self.root;
        STACK.with(|c| {
            let mut s = c.borrow_mut();
            if !pushed {
                s.skipped = s.skipped.saturating_sub(1);
                return;
            }
            let now = Instant::now();
            charge(&mut s, now);
            s.depth = s.depth.saturating_sub(1);
            if s.depth == 0 {
                s.since = None;
            }
            if let Some(t) = root {
                STEPS.fetch_add(1, Relaxed);
                let n = u64::try_from(now.duration_since(t).as_nanos()).unwrap_or(u64::MAX);
                let _ = STEP_NANOS.try_update(Relaxed, Relaxed, |v| Some(v.saturating_add(n)));
            }
        });
    }
}

/// Totals since start (or the last [`reset`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// Decode steps timed.
    pub steps: u64,
    /// Wall nanoseconds of all timed steps.
    pub step_nanos: u64,
    /// Exclusive nanoseconds per part, in [`NAMES`] order.
    pub nanos: [u64; PARTS],
}

/// Current totals.
pub fn snapshot() -> Snapshot {
    let mut nanos = [0u64; PARTS];
    for (i, n) in nanos.iter_mut().enumerate() {
        *n = NANOS[i].load(Relaxed);
    }
    Snapshot {
        steps: STEPS.load(Relaxed),
        step_nanos: STEP_NANOS.load(Relaxed),
        nanos,
    }
}

/// Clears the totals (tests, A/B runs in one process).
pub fn reset() {
    for n in &NANOS {
        n.store(0, Relaxed);
    }
    STEPS.store(0, Relaxed);
    STEP_NANOS.store(0, Relaxed);
}

/// JSON for `/api/ps`: `null` when the switch is off; otherwise steps, ms per step and each part's share.
pub fn json() -> serde_json::Value {
    if !enabled() {
        return serde_json::Value::Null;
    }
    let s = snapshot();
    let mut parts = serde_json::Map::new();
    for (i, name) in NAMES.iter().enumerate() {
        let share = if s.step_nanos > 0 {
            s.nanos[i] as f64 / s.step_nanos as f64
        } else {
            0.0
        };
        let ms_per_step = if s.steps > 0 {
            s.nanos[i] as f64 / s.steps as f64 / 1e6
        } else {
            0.0
        };
        parts.insert(
            (*name).to_string(),
            serde_json::json!({"share": (share * 1e4).round() / 1e4, "ms_per_step": (ms_per_step * 1e4).round() / 1e4}),
        );
    }
    let ms = if s.steps > 0 {
        s.step_nanos as f64 / s.steps as f64 / 1e6
    } else {
        0.0
    };
    serde_json::json!({"steps": s.steps, "ms_per_step": (ms * 1e4).round() / 1e4, "parts": parts})
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn busy(d: Duration) {
        let t = Instant::now();
        while t.elapsed() < d {
            std::hint::spin_loop();
        }
    }

    // The switch is read once per process; these tests exercise the stack logic directly when it is off.
    #[test]
    fn parts_are_exclusive_and_add_up_when_enabled() {
        if !enabled() {
            // Off: guards are no-ops and record nothing.
            let before = snapshot();
            {
                let _s = step();
                let _m = part(Part::Matvec);
                busy(Duration::from_millis(1));
            }
            assert_eq!(snapshot(), before);
            return;
        }
        reset();
        {
            let _s = step();
            {
                let _m = part(Part::Matvec);
                busy(Duration::from_millis(4));
            }
            {
                let _h = absorbing(Part::Head);
                let _inner = part(Part::Matvec); // absorbed into head
                busy(Duration::from_millis(4));
            }
            busy(Duration::from_millis(2));
        }
        let s = snapshot();
        assert_eq!(s.steps, 1);
        let sum: u64 = s.nanos.iter().sum();
        assert!(
            sum <= s.step_nanos + 1_000 && sum + 1_000_000 >= s.step_nanos,
            "parts add up: {s:?}"
        );
        assert!(
            s.nanos[Part::Matvec as usize] >= 3_500_000
                && s.nanos[Part::Matvec as usize] < 7_000_000
        );
        assert!(s.nanos[Part::Head as usize] >= 3_500_000);
        assert!(s.nanos[Part::Other as usize] >= 1_500_000);
        // A part outside any step is not timed.
        {
            let _m = part(Part::Matvec);
            busy(Duration::from_micros(200));
        }
        assert_eq!(snapshot(), s);
    }
}
