//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/layer_probe.rs
// @security CWE-20, CWE-125, CWE-400; NIST SI-10, SC-5, SA-11: see "Security" below.
// Purpose: Measurements behind two sweep rows. SWP-W1: if the model stopped after layer L, would it name the same next
//          token as after its last layer, and how sure would it be? SWP-W5: do the experts of the next layer, guessed
//          before that layer's attention has run, match the ones it really picks? Both decide whether a runtime feature
//          is worth having for a model; nothing in serving calls this file.
// Inputs:  a loaded model and token ids (bounded).
// Outputs: per-layer guesses with their probability, and expert hit counts per layer.
// Trust boundary: token ids come from the caller; the model file was checked at load.
// Security: ids and length are checked before any pass (CWE-20, CWE-125); at most `MAX_PROBE_TOKENS` tokens (CWE-400).
// Dependencies: the engine only.
// =============================================================================

use crate::engine::NexusEngine;
use crate::error::{Result, RuntimeError};
use serde::Serialize;

/// Most tokens one probe runs (CWE-400): the head runs once per layer for each scored token.
pub const MAX_PROBE_TOKENS: usize = 4096;

/// What one layer would answer for one token position.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct ExitGuess {
    /// Most likely next token when the model stops after this layer.
    pub token: u32,
    /// Its softmax probability.
    pub probability: f32,
}

/// Expert guesses for one MoE layer.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct ExpertHits {
    /// Layer index.
    pub layer: usize,
    /// Experts the layer really used, over all tokens.
    pub used: u64,
    /// How many of them the guess had named.
    pub guessed: u64,
    /// How many of them the same layer had used for the token before (the free guess to beat).
    pub repeated: u64,
}

/// Result of [`NexusEngine::probe_layers`].
#[derive(Debug, Clone, Default, Serialize)]
pub struct LayerProbe {
    /// For each scored position, one guess per layer (the last entry is the model's real answer).
    pub exits: Vec<Vec<ExitGuess>>,
    /// One entry per MoE layer after the first layer; empty for dense models.
    pub experts: Vec<ExpertHits>,
}

impl NexusEngine {
    /// Runs `ids` token by token and records, for the positions from `score_from` on, what every layer would answer,
    /// and for every token how well the next layer's experts can be guessed.
    ///
    /// # Errors
    /// `InvalidInput` for no tokens, more than [`MAX_PROBE_TOKENS`], or an id outside the vocabulary; engine errors.
    pub fn probe_layers(&self, ids: &[u32], score_from: usize) -> Result<LayerProbe> {
        // SECURITY: bounded work (CWE-400); ids are range-checked by `token_embedding` (CWE-125).
        if ids.is_empty() || ids.len() > MAX_PROBE_TOKENS {
            return Err(RuntimeError::InvalidInput(format!(
                "a layer probe takes 1 to {MAX_PROBE_TOKENS} tokens"
            )));
        }
        let layers = &self.manifest().layers;
        let mut state = self.new_state()?;
        let mut out = LayerProbe::default();
        let mut hits = vec![ExpertHits::default(); layers.len()];
        let mut last: Vec<Vec<usize>> = vec![Vec::new(); layers.len()];
        for (pos, &token) in ids.iter().enumerate() {
            let mut hidden = self.token_embedding(token)?;
            self.prepare_ple(token, pos, &hidden, &mut state)?;
            let mut exits = Vec::new();
            for (l, layer) in layers.iter().enumerate() {
                let guess = if l > 0 {
                    self.guess_experts(layer, &hidden, &mut state)?
                } else {
                    None
                };
                state.route_tap = guess.is_some().then(Vec::new);
                self.forward_token_layers(pos, &mut state, &mut hidden, l..l + 1)?;
                if let (Some(guess), Some(used)) = (guess, state.route_tap.take()) {
                    let h = &mut hits[l];
                    h.layer = layer.index;
                    h.used += used.len() as u64;
                    h.guessed += used.iter().filter(|e| guess.contains(e)).count() as u64;
                    h.repeated += used.iter().filter(|e| last[l].contains(e)).count() as u64;
                    last[l] = used;
                }
                if pos >= score_from {
                    exits.push(top_guess(&self.logits_from_hidden(&hidden, &mut state)?));
                }
            }
            if pos >= score_from {
                out.exits.push(exits);
            }
        }
        out.experts = hits.into_iter().filter(|h| h.used > 0).collect();
        Ok(out)
    }
}

/// The most likely token and its softmax probability; non-finite logits (padding rows) never win.
fn top_guess(logits: &[f32]) -> ExitGuess {
    let finite = || logits.iter().enumerate().filter(|(_, v)| v.is_finite());
    let (token, max) = finite().fold((0usize, f32::NEG_INFINITY), |a, (i, &v)| {
        if v > a.1 {
            (i, v)
        } else {
            a
        }
    });
    let sum: f64 = finite().map(|(_, &v)| f64::from(v - max).exp()).sum();
    ExitGuess {
        token: token as u32,
        probability: if sum > 0.0 { (1.0 / sum) as f32 } else { 0.0 },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_top_guess_skips_padding_rows() {
        let g = top_guess(&[0.0, f32::NEG_INFINITY, 1.0, f32::NAN]);
        assert_eq!(g.token, 2);
        let want = 1.0 / (1.0 + (-1.0f32).exp());
        assert!((g.probability - want).abs() < 1e-6);
    }
}
