// =============================================================================
// File: crates/nexus-runtime/src/decode_rate.rs
// Purpose: Remembers how fast the last answers of this process were written, as weight bytes read per second, so that
//          the Auto panel (`POST /v1/nexus/auto-plan`) can tell a computer that waits for its memory from one that
//          waits for its cores. Prompt lookup only pays on the first kind (docs/features/serving-runtime.md).
// Inputs: numbers of finished generations (engine.rs). Outputs: one number, or None while too little is known.
// Security: numbers only, no text, model name or path is kept (CWE-200, CWE-532); the list has a fixed length
//           (CWE-400) and values that are not finite are dropped (CWE-20, NIST SP 800-53 SI-10).
// Dependencies: the standard library.
// =============================================================================

use std::collections::VecDeque;
use std::sync::Mutex;

/// Answers kept. The middle value of them counts, so one that ran beside other work does not decide.
const KEPT: usize = 9;
/// Answers needed before anything is said.
const NEEDED: usize = 3;
/// Tokens after the first one that an answer needs; a shorter one measures mostly noise.
const MIN_TOKENS: usize = 16;
/// Bytes per token below which the weights may come from the processor cache, not from memory. The size of the
/// bandwidth probe's buffer (`mem_bandwidth::DEFAULT_MIB`).
const MIN_BYTES_PER_TOKEN: u64 = 256 * 1024 * 1024;

static SEEN: Mutex<VecDeque<f64>> = Mutex::new(VecDeque::new());

/// Weight bytes per second of one answer, or `None` when it says nothing about the memory.
///
/// `generated` tokens, `decode_ms` from the first token to the end, `bytes_per_token` read from the weights.
fn bytes_per_s(generated: usize, decode_ms: f64, bytes_per_token: u64) -> Option<f64> {
    let steps = generated.checked_sub(1)?;
    if steps < MIN_TOKENS || bytes_per_token < MIN_BYTES_PER_TOKEN || decode_ms <= 0.0 {
        return None;
    }
    let v = steps as f64 / (decode_ms / 1000.0) * bytes_per_token as f64;
    v.is_finite().then_some(v)
}

/// Notes one finished answer. The caller leaves out answers with drafts or GPU work: they read other amounts per token.
pub fn note(generated: usize, decode_ms: f64, bytes_per_token: u64) {
    let Some(v) = bytes_per_s(generated, decode_ms, bytes_per_token) else {
        return;
    };
    // A poisoned lock only loses a measurement.
    if let Ok(mut seen) = SEEN.lock() {
        if seen.len() == KEPT {
            seen.pop_front();
        }
        seen.push_back(v);
    }
}

/// The middle value of the last answers in bytes per second, or `None` before three of them.
pub fn typical_bytes_per_s() -> Option<f64> {
    middle(SEEN.lock().ok()?.iter().copied().collect())
}

/// The middle value of at least three numbers.
fn middle(mut v: Vec<f64>) -> Option<f64> {
    if v.len() < NEEDED {
        return None;
    }
    v.sort_by(f64::total_cmp);
    Some(v[v.len() / 2])
}

/// The share of the measured memory bandwidth (`peak_mb_s`, in 10^6 bytes per second) that decoding uses, as in the
/// measured fit cards (`fit_recommend::observe`). `None` without a measured bandwidth.
pub fn efficiency(bytes_per_s: f64, peak_mb_s: u64) -> Option<f64> {
    let e = bytes_per_s / (peak_mb_s as f64 * 1e6);
    (peak_mb_s > 0 && e.is_finite() && e > 0.0).then_some(e)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_counts_only_when_it_says_something_about_the_memory() {
        let gib = 1024 * 1024 * 1024;
        // 20 steps in one second of 1 GiB each.
        assert_eq!(bytes_per_s(21, 1000.0, gib), Some(20.0 * gib as f64));
        assert_eq!(bytes_per_s(16, 1000.0, gib), None, "too short");
        assert_eq!(bytes_per_s(0, 1000.0, gib), None);
        assert_eq!(bytes_per_s(21, 0.0, gib), None);
        assert_eq!(bytes_per_s(21, 1000.0, 1024), None, "fits into the cache");
    }

    #[test]
    fn three_answers_are_needed_and_the_middle_one_counts() {
        assert_eq!(middle(vec![1.0, 2.0]), None);
        assert_eq!(middle(vec![9.0, 1.0, 2.0]), Some(2.0));
        let e = efficiency(21.0e9, 30_000).unwrap();
        assert!((e - 0.7).abs() < 1e-9);
        assert_eq!(efficiency(21.0e9, 0), None);
        assert_eq!(efficiency(f64::NAN, 30_000), None);
    }
}
