// =============================================================================
// File: crates/nexus-runtime/src/superposed_drafts.rs
// Purpose: RTM-13: several answers to one prompt. One prompt pass, `k` forks with
//          their own seeds, one batched pass per step. Used by
//          `POST /v1/nexus/alternatives` (`alternatives_route.rs`).
// Inputs:  prompt tokens, sampling settings, one seed per answer.
// Outputs: one `GenerationResult` per seed, each equal to its own serial run.
// Security Controls:
//   - CWE-400 / CWE-770 (Resource Bounds): at most `MAX_SUPERPOSED_K` answers.
//   - A cancelled request stops at the next token (NIST SC-5).
// Dependencies: std and the engine. No new crates.
// =============================================================================

use crate::engine::{BatchToken, GenerationResult, InferenceState, NexusEngine, SpecOptions};
use crate::error::{Result, RuntimeError};
use crate::sampler::GenParams;

/// Maximum number of superposed alternatives permitted in one call (`CWE-400`).
pub const MAX_SUPERPOSED_K: usize = 8;

/// `k` answers to one prompt, and what making them cost (`RTM-13`).
#[derive(Debug, Clone)]
pub struct Alternatives {
    /// One result per seed, in the order of the seeds.
    pub results: Vec<GenerationResult>,
    /// True when the answers shared decode passes; false when they ran one after another from the shared prompt.
    pub batched: bool,
    /// Milliseconds spent reading the prompt (once for all answers).
    pub prefill_ms: f64,
    /// Milliseconds spent writing all answers.
    pub decode_ms: f64,
}

/// Writes one answer per seed to the same prompt. The prompt is read once; the answers then share every decode pass,
/// which reads each weight once for all of them. Each answer is bit-identical to a request with its own seed, so this
/// is a pure cost choice. Models without batched passes (recurrent layers, a tensor on the GPU) write the answers one
/// after another, still from the shared prompt.
///
/// # Errors
/// `InvalidInput` for no seeds or more than [`MAX_SUPERPOSED_K`] (`CWE-400`); a cancelled request; engine errors.
pub fn run_alternatives(
    engine: &NexusEngine,
    prompt_ids: Vec<u32>,
    params: &GenParams,
    seeds: &[u64],
) -> Result<Alternatives> {
    // SECURITY: every answer holds its own KV, so their number is capped before anything is allocated (CWE-770).
    if seeds.is_empty() || seeds.len() > MAX_SUPERPOSED_K {
        return Err(RuntimeError::InvalidInput(format!(
            "ask for 1 to {MAX_SUPERPOSED_K} alternatives"
        )));
    }
    let t0 = std::time::Instant::now();
    let mut base = engine.begin_session(prompt_ids, params, SpecOptions::off())?;
    while !base.prefill(usize::MAX)? {}
    let prefill_ms = t0.elapsed().as_secs_f64() * 1e3;
    let mut sessions = seeds
        .iter()
        .map(|&s| base.fork_with_seed(s))
        .collect::<Result<Vec<_>>>()?;
    drop(base);
    let t1 = std::time::Instant::now();
    let batched = sessions.len() > 1 && engine.batched_forward_supported();
    let mut quiet = |_: u32, _: &str| true;
    if batched {
        loop {
            // SECURITY: a client that has gone stops all answers at the next token (CWE-400).
            if crate::request_cancel::requested() {
                return Err(crate::request_cancel::cancelled_error());
            }
            let mut plans = Vec::with_capacity(sessions.len());
            for (i, s) in sessions.iter_mut().enumerate() {
                if let Some(p) = s.begin_step(&mut quiet)? {
                    plans.push((i, p));
                }
            }
            if plans.is_empty() {
                break;
            }
            // Without speculation every plan is one token.
            let items: Vec<BatchToken> = plans
                .iter()
                .enumerate()
                .map(|(slot, (_, p))| BatchToken {
                    state: slot,
                    token: p.tokens[0],
                    pos: p.pos,
                    want_logits: true,
                })
                .collect();
            let logits = {
                let mut states: Vec<&mut InferenceState> = sessions
                    .iter_mut()
                    .enumerate()
                    .filter(|(i, _)| plans.iter().any(|(j, _)| j == i))
                    .map(|(_, s)| s.state_mut())
                    .collect();
                engine.forward_batch(&mut states, &items)?
            };
            for ((i, plan), l) in plans.into_iter().zip(logits) {
                let l =
                    l.ok_or_else(|| RuntimeError::Format("batched step gave no logits".into()))?;
                sessions[i].complete_step(plan, vec![l], &mut quiet)?;
            }
        }
    } else {
        for s in &mut sessions {
            while !s.is_done() {
                if crate::request_cancel::requested() {
                    return Err(crate::request_cancel::cancelled_error());
                }
                s.step(&mut quiet)?;
            }
        }
    }
    Ok(Alternatives {
        results: sessions.into_iter().map(|s| s.finish(&mut quiet)).collect(),
        batched,
        prefill_ms,
        decode_ms: t1.elapsed().as_secs_f64() * 1e3,
    })
}
