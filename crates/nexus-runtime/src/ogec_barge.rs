//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/ogec_barge.rs
// Purpose: OGEC-5 of docs/roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md: the
//          pieces of barge-in that sit between a speech generator and the
//          speaker. A `PlaybackQueue` holds generated audio that is not yet
//          played; `barge_in()` raises the generator's shared cancel flag
//          (checked before every Parler decoder step, `ogec_tts.rs`) and drops
//          every queued sample at once, so playback falls silent on the next
//          tick and the engine stops within one decoder step. `summarize`
//          turns measured trials into the numbers the plan asks for
//          (speech start to silence, over 20 trials).
// Inputs:  audio chunks from the generator thread; a barge-in call from the
//          thread that runs the live VAD (`speech_vad::StreamingVad`).
// Outputs: played samples, a `BargeInRecord` per barge-in, trial summaries.
// Trust boundary: none crossed here; the audio is our own generator's output
//          and the VAD input is local. Routes that expose this must keep the
//          usual gates.
// Security controls:
//   - CWE-400 / NIST SC-5: the queue is capped (`max_samples`); a push that
//     would exceed it is refused instead of growing memory; once cancelled the
//     queue accepts nothing, so a generator that missed the flag cannot refill it.
//   - CWE-362: queue and flag are used under one mutex by the owner; the flag
//     is an `AtomicBool` with release/acquire ordering so the generator thread
//     sees it before its next step.
//   - CWE-200 / CWE-532: no audio is logged or stored.
// Dependencies: std only.
// =============================================================================

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde::Serialize;

/// Audio generated but not yet played, plus the generator's cancel flag.
pub struct PlaybackQueue {
    queue: VecDeque<i16>,
    max_samples: usize,
    cancel: Arc<AtomicBool>,
    played: usize,
    dropped: usize,
}

/// What one barge-in did.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct BargeInRecord {
    /// Queued samples thrown away (never played).
    pub dropped_samples: usize,
    /// Samples played before the barge-in.
    pub played_samples: usize,
}

impl PlaybackQueue {
    /// A queue holding at most `max_samples`, sharing `cancel` with the
    /// generator (install the same flag with `ParlerTts::set_cancel_flag`).
    pub fn new(max_samples: usize, cancel: Arc<AtomicBool>) -> Self {
        Self {
            queue: VecDeque::new(),
            max_samples,
            cancel,
            played: 0,
            dropped: 0,
        }
    }

    /// True once `barge_in` ran.
    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Acquire)
    }

    /// Queues generated samples. Returns false (and queues nothing) when
    /// the queue was cancelled or the samples would pass the cap; a
    /// generator callback can return this value to stop at once.
    pub fn push(&mut self, samples: &[i16]) -> bool {
        // SECURITY: CWE-400 - refuse rather than grow past the cap.
        if self.cancelled() || self.queue.len() + samples.len() > self.max_samples {
            return false;
        }
        self.queue.extend(samples.iter().copied());
        true
    }

    /// Takes up to `n` samples for the speaker (fewer when the generator is
    /// behind; none after a barge-in).
    pub fn pull(&mut self, n: usize) -> Vec<i16> {
        let k = n.min(self.queue.len());
        self.played += k;
        self.queue.drain(..k).collect()
    }

    /// Samples waiting to be played.
    pub fn queued(&self) -> usize {
        self.queue.len()
    }

    /// The person started speaking: stop the generator before its next
    /// step and drop everything queued, so the next `pull` is silent.
    pub fn barge_in(&mut self) -> BargeInRecord {
        self.cancel.store(true, Ordering::Release);
        let dropped = self.queue.len();
        self.queue.clear();
        self.dropped += dropped;
        BargeInRecord {
            dropped_samples: dropped,
            played_samples: self.played,
        }
    }
}

/// Median, 95th percentile and maximum of a set of measurements.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Summary {
    pub n: usize,
    pub median: f64,
    pub p95: f64,
    pub max: f64,
}

/// Summarises measurements (nearest-rank percentiles). `None` when empty
/// or when any value is not finite.
pub fn summarize(values: &[f64]) -> Option<Summary> {
    if values.is_empty() || values.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let mut v = values.to_vec();
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let rank = |q: f64| v[((q * v.len() as f64).ceil() as usize).clamp(1, v.len()) - 1];
    Some(Summary {
        n: v.len(),
        median: rank(0.5),
        p95: rank(0.95),
        max: v[v.len() - 1],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn barge_in_drops_the_queue_raises_the_flag_and_refuses_more_audio() {
        let flag = Arc::new(AtomicBool::new(false));
        let mut q = PlaybackQueue::new(1000, flag.clone());
        assert!(q.push(&[1; 600]));
        assert_eq!(q.pull(100).len(), 100);
        // Over the cap: refused, nothing queued.
        assert!(!q.push(&[2; 600]));
        assert_eq!(q.queued(), 500);
        let r = q.barge_in();
        assert_eq!(
            r,
            BargeInRecord {
                dropped_samples: 500,
                played_samples: 100
            }
        );
        assert!(flag.load(Ordering::Acquire));
        // Silent from the next tick on, and the generator cannot refill it.
        assert!(q.pull(100).is_empty());
        assert!(!q.push(&[3; 10]));
        assert_eq!(q.queued(), 0);
    }

    #[test]
    fn summary_uses_nearest_rank_and_refuses_bad_input() {
        let v: Vec<f64> = (1..=20).map(f64::from).collect();
        let s = summarize(&v).unwrap();
        assert_eq!((s.n, s.median, s.p95, s.max), (20, 10.0, 19.0, 20.0));
        assert!(summarize(&[]).is_none());
        assert!(summarize(&[1.0, f64::NAN]).is_none());
    }
}
