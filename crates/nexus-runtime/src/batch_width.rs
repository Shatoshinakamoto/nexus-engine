// =============================================================================
// batch_width.rs — RTM-6 / PRC-45b: measured width costs c(W) and the batch width for parallel chats
// =============================================================================
//
// Purpose: two measurements (each the fastest of several repetitions, see `fastest`) the fit card can keep on disk (MeasuredCard `width_cost_us`, `batch_width`):
//   1. c(W): wall time of one forward pass of W consecutive tokens of ONE sequence (the speculative verify pass,
//      W = 1..=MAX_MEASURED_WIDTH). The adaptive draft scheduler (`spec_adaptive`, NEXUS_SPEC_ADAPTIVE=1) picks k by
//      maximising E[A(k)] / c(k+1); seeding it from a stored table skips its warm-up probes.
//   2. Batch width: how many parallel chats to decode per step (the continuous-batching `max_running`,
//      NEXUS_BATCH_MAX_RUNNING / `serve --max-sessions`). Throughput T(B) = B / t(one decode step of B sequences)
//      rises while the weight pass is shared and flattens or falls when attention and cache traffic dominate; the
//      best B is found by Fibonacci search (unimodal maximum, few evaluations) instead of trying every B.
// Inputs:  a loaded `NexusEngine` (operator-chosen model); widths bounded by constants below.
// Outputs: microsecond integers and a chosen width; nothing is written by this module.
// Security controls:
//   - CWE-400: widths capped (MAX_MEASURED_WIDTH, MAX_BATCH_SEARCH <= crate::MAX_BATCH_ITEMS), repetitions capped,
//     the search evaluates at most `MAX_EVALS` widths; every state is dropped after its measurement.
//   - CWE-20: inputs range-checked with fixed error messages; tokens used are id 1 (or 0 for one-token vocabularies),
//     always inside the vocabulary.
//   - No GPU work: CPU forward passes only (owner GPU rule 2026-12-01 not engaged).
// Dependencies: crate::engine (forward_batch), std::time. No new crates.
// =============================================================================

use crate::engine::{BatchToken, InferenceState};
use crate::{NexusEngine, Result, RuntimeError};
use std::time::Instant;

/// Largest single-sequence width measured for c(W).
pub const MAX_MEASURED_WIDTH: usize = 16;
/// Largest batch width the search considers.
pub const MAX_BATCH_SEARCH: usize = 64;
/// Most repetitions per measurement (the median is kept).
pub const MAX_REPS: usize = 15;
/// Most widths one Fibonacci search evaluates.
pub const MAX_EVALS: usize = 20;
/// Prompt tokens each sequence holds before decode steps are timed (a short, realistic context).
const CONTEXT_TOKENS: usize = 16;

/// Fastest of the samples. Noise on a shared machine (other processes, frequency changes) only ever adds time, so
/// the minimum is the most repeatable estimate of what the pass costs; a median let one busy moment move the batch
/// pick by 2x in the first cloud runs.
fn fastest(v: Vec<u64>) -> u64 {
    v.into_iter().min().unwrap_or(1)
}

fn probe_token(engine: &NexusEngine) -> u32 {
    // SECURITY: always a valid vocabulary id (CWE-20).
    if engine.manifest().architecture.vocab_size > 1 {
        1
    } else {
        0
    }
}

/// Measures c(W) for W = 1..=`max_w`: fastest-of-`reps` microseconds of a forward pass of W tokens of one sequence, after a
/// [`CONTEXT_TOKENS`]-token prefill. Index 0 of the result is 0 (no width 0).
///
/// # Errors
/// `InvalidInput` when `max_w` is 0 or above [`MAX_MEASURED_WIDTH`], or `reps` is 0 or above [`MAX_REPS`];
/// engine errors from the forward pass.
pub fn measure_width_costs(engine: &NexusEngine, max_w: usize, reps: usize) -> Result<Vec<u64>> {
    if max_w == 0 || max_w > MAX_MEASURED_WIDTH || reps == 0 || reps > MAX_REPS {
        return Err(RuntimeError::InvalidInput(
            "width 1..=16 and reps 1..=15".into(),
        ));
    }
    let tok = probe_token(engine);
    let mut out = vec![0u64; max_w + 1];
    for (w, slot) in out.iter_mut().enumerate().skip(1) {
        let mut samples = Vec::with_capacity(reps);
        for _ in 0..reps {
            let mut st = engine.new_state()?;
            prefill(engine, &mut st, CONTEXT_TOKENS, tok)?;
            let items: Vec<BatchToken> = (0..w)
                .map(|i| BatchToken {
                    state: 0,
                    token: tok,
                    pos: CONTEXT_TOKENS + i,
                    want_logits: true,
                })
                .collect();
            let t0 = Instant::now();
            engine.forward_batch(&mut [&mut st], &items)?;
            samples.push(t0.elapsed().as_micros().max(1) as u64);
        }
        *slot = fastest(samples);
    }
    Ok(out)
}

fn prefill(engine: &NexusEngine, st: &mut InferenceState, n: usize, tok: u32) -> Result<()> {
    let items: Vec<BatchToken> = (0..n)
        .map(|i| BatchToken {
            state: 0,
            token: tok,
            pos: i,
            want_logits: i + 1 == n,
        })
        .collect();
    engine.forward_batch(&mut [st], &items)?;
    Ok(())
}

/// Fastest-of-`reps` microseconds of one decode step of `b` parallel sequences (after one untimed warm-up step) (one token each), after each sequence holds a
/// [`CONTEXT_TOKENS`]-token context.
///
/// # Errors
/// `InvalidInput` when `b` is 0 or above [`MAX_BATCH_SEARCH`], or `reps` out of 1..=[`MAX_REPS`].
pub fn measure_batch_step_us(engine: &NexusEngine, b: usize, reps: usize) -> Result<u64> {
    if b == 0 || b > MAX_BATCH_SEARCH || b > crate::MAX_BATCH_ITEMS || reps == 0 || reps > MAX_REPS
    {
        return Err(RuntimeError::InvalidInput(
            "batch 1..=64 and reps 1..=15".into(),
        ));
    }
    let tok = probe_token(engine);
    let mut states = Vec::with_capacity(b);
    for _ in 0..b {
        let mut st = engine.new_state()?;
        prefill(engine, &mut st, CONTEXT_TOKENS, tok)?;
        states.push(st);
    }
    let mut samples = Vec::with_capacity(reps);
    for r in 0..=reps {
        let items: Vec<BatchToken> = (0..b)
            .map(|s| BatchToken {
                state: s,
                token: tok,
                pos: CONTEXT_TOKENS + r,
                want_logits: true,
            })
            .collect();
        let mut refs: Vec<&mut InferenceState> = states.iter_mut().collect();
        let t0 = Instant::now();
        engine.forward_batch(&mut refs, &items)?;
        // Step 0 is a warm-up (first touch of the new states' caches) and is not timed.
        if r > 0 {
            samples.push(t0.elapsed().as_micros().max(1) as u64);
        }
    }
    Ok(fastest(samples))
}

/// Fibonacci (golden-section) search for the integer `x` in `lo..=hi` that maximises `f`, assuming `f` is unimodal.
/// Each round keeps the side of the better of two probe points placed at the golden ratio (the limit of the
/// Fibonacci ratios), so one probe is reused per round; once three or fewer candidates remain they are all checked.
/// Evaluations are cached and capped at [`MAX_EVALS`]. Returns the best evaluated point and every `(x, f(x))` in
/// evaluation order. Ties go to the smaller `x` (fewer parallel chats, less memory).
///
/// # Errors
/// Whatever `f` returns; `InvalidInput` when `lo` is 0 or `lo > hi`.
pub fn fibonacci_argmax<F>(lo: usize, hi: usize, mut f: F) -> Result<(usize, Vec<(usize, f64)>)>
where
    F: FnMut(usize) -> Result<f64>,
{
    if lo == 0 || lo > hi {
        return Err(RuntimeError::InvalidInput(
            "search range must be 1 <= lo <= hi".into(),
        ));
    }
    let mut seen: Vec<(usize, f64)> = Vec::new();
    // SECURITY: bounded work (CWE-400): a point past the cap scores -inf instead of being measured.
    let mut get = |x: usize, seen: &mut Vec<(usize, f64)>| -> Result<f64> {
        if let Some(&(_, v)) = seen.iter().find(|(p, _)| *p == x) {
            return Ok(v);
        }
        if seen.len() >= MAX_EVALS {
            return Ok(f64::NEG_INFINITY);
        }
        let v = f(x)?;
        seen.push((x, v));
        Ok(v)
    };
    let (mut a, mut b) = (lo, hi);
    while b - a >= 3 {
        let d = (((b - a) as f64) * 0.381_966_011_250_105).round().max(1.0) as usize;
        let x1 = a + d;
        let x2 = (b - d).max(x1 + 1);
        if get(x1, &mut seen)? >= get(x2, &mut seen)? {
            b = x2 - 1;
        } else {
            a = x1 + 1;
        }
    }
    for x in a..=b {
        get(x, &mut seen)?;
    }
    let best = seen
        .iter()
        .copied()
        .fold(None::<(usize, f64)>, |acc, (x, v)| match acc {
            Some((bx, bv)) if bv > v || (bv == v && bx < x) => Some((bx, bv)),
            _ => Some((x, v)),
        })
        .map(|(x, _)| x)
        .unwrap_or(lo);
    Ok((best, seen))
}

/// Result of [`choose_batch_width`].
#[derive(Debug, Clone, PartialEq)]
pub struct BatchWidthChoice {
    /// Chosen number of parallel chats per decode step.
    pub width: usize,
    /// Every width measured: `(width, decode-step microseconds)`.
    pub measured_step_us: Vec<(usize, u64)>,
}

/// Picks the batch width for parallel chats by Fibonacci search on measured decode throughput `B / t(B)` over
/// `1..=max_b`.
///
/// # Errors
/// `InvalidInput` for `max_b` outside 1..=[`MAX_BATCH_SEARCH`]; engine errors.
pub fn choose_batch_width(
    engine: &NexusEngine,
    max_b: usize,
    reps: usize,
) -> Result<BatchWidthChoice> {
    if max_b == 0 || max_b > MAX_BATCH_SEARCH {
        return Err(RuntimeError::InvalidInput(
            "max batch width must be 1..=64".into(),
        ));
    }
    let mut steps: Vec<(usize, u64)> = Vec::new();
    let (width, _) = fibonacci_argmax(1, max_b, |b| {
        let us = measure_batch_step_us(engine, b, reps)?;
        steps.push((b, us));
        Ok(b as f64 / us as f64)
    })?;
    Ok(BatchWidthChoice {
        width,
        measured_step_us: steps,
    })
}

/// BSL-12: expected distinct experts one MoE layer reads for `rows` batch rows, each routing `top_k` of `experts`
/// experts independently: `E (1 - (1 - k/E)^R)`.
///
/// Measured on Granite 4 Tiny (E = 64, k = 6, 8 different prompts, 2026-12-13): real routing overlaps a little more
/// than independent picks, so the real union is 5-10 % below this value (R = 8: 31.2 vs 34.9). The formula is
/// therefore a safe upper bound on the expert reads of a batched step.
/// Attribution: the union curve and the cap it drives follow Basalt's `docs/architecture/batching.md` (MoE caveat;
/// https://github.com/jesdga95/basalt, MIT,
/// (c) 2026 Jesús Gulfo); no code copied.
pub fn moe_union_experts(experts: usize, top_k: usize, rows: usize) -> f64 {
    if experts == 0 || top_k == 0 || rows == 0 {
        return 0.0;
    }
    let e = experts as f64;
    let k = (top_k.min(experts)) as f64;
    e * (1.0 - (1.0 - k / e).powi(rows.min(i32::MAX as usize) as i32))
}

/// BSL-12: the largest batch width up to `max_rows` at which adding one more row still cuts the expert reads per row
/// by at least `min_gain` (for example 0.03 = 3 %). When the experts are read from the drive (a MoE larger than RAM),
/// a batched step costs about its expert union, so past this width each extra row mostly adds latency for every row
/// while saving almost no reads. Returns at least 1.
///
/// # Security
/// Pure arithmetic on bounded inputs; `max_rows` is clamped to [`MAX_BATCH_SEARCH`] (CWE-400).
pub fn moe_spilled_batch_cap(
    experts: usize,
    top_k: usize,
    max_rows: usize,
    min_gain: f64,
) -> usize {
    let max_rows = max_rows.clamp(1, MAX_BATCH_SEARCH);
    let per_row = |r: usize| moe_union_experts(experts, top_k, r) / r as f64;
    let mut cap = 1;
    for r in 2..=max_rows {
        let before = per_row(r - 1);
        if before <= 0.0 || (before - per_row(r)) / before < min_gain {
            break;
        }
        cap = r;
    }
    cap
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moe_union_curve_and_spilled_cap() {
        assert!((moe_union_experts(64, 6, 1) - 6.0).abs() < 1e-9);
        assert!((moe_union_experts(64, 6, 8) - 34.88).abs() < 0.01);
        assert_eq!(moe_union_experts(0, 6, 8), 0.0);
        // Few experts per layer: rows share a lot, so batching pays for longer.
        let small = moe_spilled_batch_cap(8, 2, 64, 0.03);
        let granite = moe_spilled_batch_cap(64, 6, 64, 0.03);
        let deepseek = moe_spilled_batch_cap(256, 8, 64, 0.03);
        assert!(
            small > granite && granite > deepseek,
            "{small} {granite} {deepseek}"
        );
        assert_eq!(
            moe_spilled_batch_cap(256, 8, 64, 0.03),
            1,
            "DeepSeek: each extra row saves under 3 % of reads"
        );
        assert_eq!(moe_spilled_batch_cap(64, 6, 0, 0.0), 1);
    }

    #[test]
    fn fibonacci_finds_the_peak_of_unimodal_curves_with_few_evaluations() {
        for peak in [1usize, 2, 5, 9, 17, 32, 63, 64] {
            let (best, seen) =
                fibonacci_argmax(1, 64, |x| Ok(-((x as f64) - peak as f64).abs())).unwrap();
            assert_eq!(best, peak, "peak {peak}, evaluated {seen:?}");
            assert!(seen.len() <= MAX_EVALS);
        }
        // Monotone rising (batching keeps paying off): picks the top of the range.
        assert_eq!(fibonacci_argmax(1, 8, |x| Ok(x as f64)).unwrap().0, 8);
        // Flat: ties go to the smallest width.
        assert_eq!(fibonacci_argmax(1, 8, |_| Ok(1.0)).unwrap().0, 1);
        // One-point range.
        assert_eq!(fibonacci_argmax(3, 3, |x| Ok(x as f64)).unwrap().0, 3);
    }

    #[test]
    fn bad_ranges_are_refused() {
        assert!(fibonacci_argmax(0, 4, |_| Ok(0.0)).is_err());
        assert!(fibonacci_argmax(5, 4, |_| Ok(0.0)).is_err());
    }
}
