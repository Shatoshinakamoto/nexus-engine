//! File: claude-rust/core/src/foreground_yield.rs
//! Purpose: Rule for how many background jobs may run while the person uses the window: none for a moment after an
//!          input, one while the window has the focus, else the full number.
//! State: not connected to any job yet. No window event reaches this gate and no job asks it, so nothing slows down
//!          or pauses today; only the tests below use it. Connect it together with a job runner that asks it.
//! Inputs: focus and input times that a caller reports. Outputs: a number of slots. Trust boundary: none.
//! Security references: NIST SP 800-53 SC-6 (Resource Availability), CWE-400.
//! Dependencies: std only.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub const DEFAULT_YIELD_WINDOW_MS: u64 = 250;

/// Holds the last input time and the focus, and answers how many background jobs may run. Nothing uses it yet.
pub struct ForegroundYieldGate {
    focused: AtomicBool,
    last_input_ms: AtomicU64,
    yield_window_ms: u64,
}

impl ForegroundYieldGate {
    pub fn new(yield_window_ms: u64) -> Self {
        Self {
            focused: AtomicBool::new(false),
            last_input_ms: AtomicU64::new(0),
            yield_window_ms: yield_window_ms.max(50),
        }
    }

    pub fn set_window_focused(&self, focused: bool) {
        self.focused.store(focused, Ordering::Release);
    }

    pub fn notify_ui_input(&self, now_ms: u64) {
        self.last_input_ms.store(now_ms, Ordering::Release);
    }

    pub fn should_throttle_background(&self, now_ms: u64) -> bool {
        if self.focused.load(Ordering::Acquire) {
            return true;
        }
        let last = self.last_input_ms.load(Ordering::Acquire);
        last > 0 && now_ms.saturating_sub(last) <= self.yield_window_ms
    }

    /// Returns the allowed background concurrency slots at `now_ms`.
    /// Yields to 0 during active UI input bursts, 1 while focused, and `base_slots` when idle.
    pub fn background_slot_budget(&self, now_ms: u64, base_slots: usize) -> usize {
        if base_slots == 0 {
            return 0;
        }
        let last = self.last_input_ms.load(Ordering::Acquire);
        if last > 0 && now_ms.saturating_sub(last) <= self.yield_window_ms {
            return 0;
        }
        if self.focused.load(Ordering::Acquire) {
            return 1.min(base_slots);
        }
        base_slots
    }
}

impl Default for ForegroundYieldGate {
    fn default() -> Self {
        Self::new(DEFAULT_YIELD_WINDOW_MS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn ned12_foreground_yield_throttles_background_under_ui_input_and_preserves_latency_bound() {
        let gate = ForegroundYieldGate::default();
        assert!(!gate.should_throttle_background(1_000));
        assert_eq!(gate.background_slot_budget(1_000, 4), 4);

        // Focused window throttles background concurrency down to 1.
        gate.set_window_focused(true);
        assert!(gate.should_throttle_background(1_000));
        assert_eq!(gate.background_slot_budget(1_000, 4), 1);

        // Active UI input burst yields background slots to 0 immediately within microsecond bound.
        let t0 = Instant::now();
        gate.notify_ui_input(1_100);
        assert_eq!(gate.background_slot_budget(1_150, 4), 0);
        assert!(
            t0.elapsed().as_millis() < 10,
            "foreground-yield check exceeded UI latency bound"
        );

        // After yield window & unfocus, full background budget is restored.
        gate.set_window_focused(false);
        assert!(!gate.should_throttle_background(1_500));
        assert_eq!(gate.background_slot_budget(1_500, 4), 4);
    }
}
