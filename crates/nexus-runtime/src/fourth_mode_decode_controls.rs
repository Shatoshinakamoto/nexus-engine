// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_decode_controls.rs
// @security NIST SP 800-53 SI-10 / SC-5, NIST SSDF PW.5, CWE-20 / CWE-119 / CWE-400 / CWE-682
// Purpose: Fourth mode decode-time controls (2026-12-08, opt-in file; the default generate
//          path does not call these):
//            CAP-335  H_halt early-exit (layer-skip) gate per token
//            CAP-336  deep ponder loop on high-entropy decision tokens
//            CAP-343  fill-in-the-middle prompts + suffix anchor state that stops and trims
//                     the middle when it converges onto the right-hand suffix
//            CAP-352  packed vocabulary grammar masks applied with AVX2 (scalar fallback),
//                     batched over rows
// Inputs:  hidden states / logits from a model (trusted numbers, but sizes are checked),
//          prefix / suffix text (UNTRUSTED), grammar masks.
// Outputs: logits, per-token traces, prompts, trimmed middles.
// Security controls:
//   - CWE-119 / CWE-125: the AVX2 kernel is only entered after `is_x86_feature_detected!`
//     and with exact length checks; every pointer offset stays below the checked length.
//   - CWE-400: ponder steps, layer counts, prompt sizes and mask sizes are bounded.
//   - CWE-682: NaN / infinite halt confidences and entropies never trigger an early exit.
// Dependencies: std only (`std::arch` for AVX2).
// =============================================================================

use crate::error::{Result, RuntimeError};
use serde::{Deserialize, Serialize};

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}

// =============================================================================
// CAP-335 / CAP-336: early exit and ponder
// =============================================================================

/// A layer stack with an `H_halt` probe, a recurrent "think" step (Coconut-style continuous
/// thought through the reasoning micro-cells) and the output head.
pub trait PonderStack {
    fn n_layers(&self) -> usize;
    /// Runs layer `l` in place on the hidden state.
    fn layer(&self, l: usize, h: &mut [f32]);
    /// `H_halt` confidence in [0, 1] that the token is already decided after layer `l`.
    fn halt_confidence(&self, l: usize, h: &[f32]) -> f32;
    /// One recurrent ponder step on the final hidden state.
    fn think(&self, h: &mut [f32]);
    /// Output norm + unembedding.
    fn logits(&self, h: &[f32]) -> Vec<f32>;
}

/// Controller settings.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PonderConfig {
    /// Exit once `halt_confidence > tau_exit` (set above 1 to disable early exit).
    pub tau_exit: f32,
    /// First layer index after which an exit is allowed (the CAP text: l in [4, L]).
    pub min_exit_layer: usize,
    /// Ponder when the output entropy (nats) is above this.
    pub ponder_entropy: f32,
    /// Most ponder steps for one token (P_max).
    pub p_max: usize,
}

impl Default for PonderConfig {
    fn default() -> Self {
        Self {
            tau_exit: 0.9,
            min_exit_layer: 4,
            ponder_entropy: 1.5,
            p_max: 4,
        }
    }
}

/// What happened for one token.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TokenTrace {
    pub layers_run: usize,
    pub exited_early: bool,
    pub ponder_steps: usize,
    pub entropy_before_ponder: f32,
    pub entropy_after_ponder: f32,
    pub logits: Vec<f32>,
}

/// Softmax entropy in nats (NaN for empty or non-finite input).
pub fn entropy_nats(logits: &[f32]) -> f32 {
    if logits.is_empty() || logits.iter().any(|x| !x.is_finite()) {
        return f32::NAN;
    }
    let m = logits.iter().cloned().fold(f32::NEG_INFINITY, f32::max);
    let z: f64 = logits.iter().map(|&x| ((x - m) as f64).exp()).sum();
    let mut h = 0.0f64;
    for &x in logits {
        let p = ((x - m) as f64).exp() / z;
        if p > 0.0 {
            h -= p * p.ln();
        }
    }
    h as f32
}

/// Decodes one token: runs layers until `H_halt` allows an exit (never before
/// `min_exit_layer`), then, if the token's entropy is high, ponders up to `p_max` steps,
/// stopping as soon as the entropy falls to the threshold.
pub fn ponder_decode_step<S: PonderStack>(
    stack: &S,
    cfg: &PonderConfig,
    h: &mut [f32],
) -> Result<TokenTrace> {
    let n = stack.n_layers();
    if n == 0 || n > 4096 || cfg.p_max > 64 || h.is_empty() {
        return Err(bad(
            "layer count 1..4096, p_max <= 64, non-empty hidden state",
        ));
    }
    let mut layers_run = 0;
    let mut exited_early = false;
    for l in 0..n {
        stack.layer(l, h);
        layers_run += 1;
        if l + 1 < n && l >= cfg.min_exit_layer {
            let c = stack.halt_confidence(l, h);
            // SECURITY: NaN / inf confidence never skips layers (CWE-682).
            if c.is_finite() && c > cfg.tau_exit {
                exited_early = true;
                break;
            }
        }
    }
    let mut logits = stack.logits(h);
    let before = entropy_nats(&logits);
    let mut after = before;
    let mut steps = 0;
    while steps < cfg.p_max && after.is_finite() && after > cfg.ponder_entropy {
        stack.think(h);
        logits = stack.logits(h);
        after = entropy_nats(&logits);
        steps += 1;
    }
    Ok(TokenTrace {
        layers_run,
        exited_early,
        ponder_steps: steps,
        entropy_before_ponder: before,
        entropy_after_ponder: after,
        logits,
    })
}

// =============================================================================
// CAP-343: fill-in-the-middle prompts and the suffix anchor
// =============================================================================

/// FIM prompt layouts published by the model families (prefix-suffix-middle order).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FimFamily {
    /// Qwen2.5-Coder / Qwen3-Coder: `<|fim_prefix|>P<|fim_suffix|>S<|fim_middle|>`.
    Qwen,
    /// StarCoder / StarCoder2: `<fim_prefix>P<fim_suffix>S<fim_middle>`.
    StarCoder,
    /// CodeLlama infilling: `<PRE> P <SUF>S <MID>`.
    CodeLlama,
    /// DeepSeek-Coder: `<｜fim▁begin｜>P<｜fim▁hole｜>S<｜fim▁end｜>`.
    DeepSeek,
}

/// Largest prefix / suffix accepted (1 MiB each). SECURITY: CWE-400.
pub const MAX_FIM_PART: usize = 1 << 20;

/// Builds the infill prompt. Prefix or suffix text containing any sentinel of the family is
/// refused, so a document cannot smuggle a fake hole marker (prompt-structure injection).
pub fn fim_prompt(family: FimFamily, prefix: &str, suffix: &str) -> Result<String> {
    if prefix.len() > MAX_FIM_PART || suffix.len() > MAX_FIM_PART {
        return Err(bad("prefix / suffix above 1 MiB"));
    }
    let sentinels: &[&str] = match family {
        FimFamily::Qwen => &[
            "<|fim_prefix|>",
            "<|fim_suffix|>",
            "<|fim_middle|>",
            "<|fim_pad|>",
        ],
        FimFamily::StarCoder => &["<fim_prefix>", "<fim_suffix>", "<fim_middle>", "<fim_pad>"],
        FimFamily::CodeLlama => &["<PRE>", "<SUF>", "<MID>", "<EOT>"],
        FimFamily::DeepSeek => &["<｜fim▁begin｜>", "<｜fim▁hole｜>", "<｜fim▁end｜>"],
    };
    // SECURITY: sentinel strings in untrusted text would re-shape the prompt (CWE-74).
    if sentinels
        .iter()
        .any(|s| prefix.contains(s) || suffix.contains(s))
    {
        return Err(bad("prefix or suffix contains a FIM sentinel"));
    }
    Ok(match family {
        FimFamily::Qwen => format!("<|fim_prefix|>{prefix}<|fim_suffix|>{suffix}<|fim_middle|>"),
        FimFamily::StarCoder => format!("<fim_prefix>{prefix}<fim_suffix>{suffix}<fim_middle>"),
        FimFamily::CodeLlama => format!("<PRE> {prefix} <SUF>{suffix} <MID>"),
        FimFamily::DeepSeek => {
            format!("<｜fim▁begin｜>{prefix}<｜fim▁hole｜>{suffix}<｜fim▁end｜>")
        }
    })
}

/// Anchor state for the right-hand suffix: the suffix is scanned once, right to left, into
/// its non-whitespace character sequence; while the middle streams in, the anchor detects
/// the point where the middle starts repeating the suffix (models often re-emit it), so
/// decoding stops there and the repeat is trimmed. It also reports the bracket balance the
/// middle must reach so that prefix + middle + suffix closes cleanly.
#[derive(Debug, Clone)]
pub struct SuffixAnchor {
    /// Suffix without whitespace, as chars.
    sig: Vec<char>,
    /// Minimum non-whitespace overlap that counts as convergence.
    min_overlap: usize,
    /// Net open brackets the middle must close: depth(prefix) + depth(middle) must equal the
    /// closers the suffix brings.
    pub need_balance: i64,
    middle: String,
    done_at: Option<usize>,
}

fn depth(s: &str) -> i64 {
    s.chars()
        .map(|c| match c {
            '(' | '[' | '{' => 1,
            ')' | ']' | '}' => -1,
            _ => 0,
        })
        .sum()
}

impl SuffixAnchor {
    pub fn new(prefix: &str, suffix: &str, min_overlap: usize) -> Result<Self> {
        if prefix.len() > MAX_FIM_PART || suffix.len() > MAX_FIM_PART || min_overlap == 0 {
            return Err(bad("prefix / suffix above 1 MiB or zero overlap"));
        }
        // The reverse scan: walk the suffix from the right keeping its non-whitespace head.
        let mut sig: Vec<char> = suffix
            .chars()
            .rev()
            .filter(|c| !c.is_whitespace())
            .collect();
        sig.reverse();
        Ok(Self {
            sig,
            min_overlap,
            need_balance: -depth(suffix) - depth(prefix),
            middle: String::new(),
            done_at: None,
        })
    }

    /// Feeds generated middle text; returns true once the middle has converged onto the suffix
    /// (callers stop decoding then).
    pub fn push(&mut self, chunk: &str) -> bool {
        if self.done_at.is_some() {
            return true;
        }
        self.middle.push_str(chunk);
        // Find the earliest start position in the middle whose non-whitespace text equals a
        // prefix of the suffix signature of at least `min_overlap` chars and runs to the end.
        let chars: Vec<(usize, char)> = self
            .middle
            .char_indices()
            .filter(|(_, c)| !c.is_whitespace())
            .collect();
        let need = self.min_overlap.min(self.sig.len());
        if need == 0 {
            return false;
        }
        for s in 0..chars.len() {
            let tail = chars.len() - s;
            if tail < need {
                break;
            }
            let k = tail.min(self.sig.len());
            if chars[s..s + k]
                .iter()
                .map(|(_, c)| *c)
                .eq(self.sig[..k].iter().cloned())
                && tail <= self.sig.len()
            {
                // Converged only if the middle before `s` already balances the brackets.
                let before = &self.middle[..chars[s].0];
                if depth(before) == self.need_balance {
                    self.done_at = Some(chars[s].0);
                    return true;
                }
            }
        }
        false
    }

    /// The middle with any repeated suffix removed (trailing whitespace before the repeat kept
    /// only up to the last newline).
    pub fn middle(&self) -> &str {
        match self.done_at {
            Some(i) => &self.middle[..i],
            None => &self.middle,
        }
    }

    /// True when prefix + middle + suffix has balanced brackets.
    pub fn balanced(&self) -> bool {
        depth(self.middle()) == self.need_balance
    }
}

// =============================================================================
// CAP-352: packed grammar masks with AVX2
// =============================================================================

/// Largest vocabulary a mask may cover (1 << 22 tokens). SECURITY: CWE-400.
pub const MAX_MASK_VOCAB: usize = 1 << 22;

/// Packs a valid-token list into `ceil(vocab/32)` little-endian bit words (bit t%32 of word
/// t/32 set = token t allowed).
pub fn pack_mask(vocab: usize, allowed: &[u32]) -> Result<Vec<u32>> {
    if vocab == 0 || vocab > MAX_MASK_VOCAB {
        return Err(bad("vocab 1..4194304"));
    }
    let mut w = vec![0u32; vocab.div_ceil(32)];
    for &t in allowed {
        let t = t as usize;
        if t >= vocab {
            return Err(bad("allowed token outside the vocabulary"));
        }
        w[t / 32] |= 1 << (t % 32);
    }
    Ok(w)
}

/// Scalar reference: disallowed logits become negative infinity.
pub fn apply_mask_scalar(logits: &mut [f32], words: &[u32]) -> Result<()> {
    if words.len() != logits.len().div_ceil(32) {
        return Err(bad("mask has the wrong number of words for these logits"));
    }
    for (t, x) in logits.iter_mut().enumerate() {
        if words[t / 32] >> (t % 32) & 1 == 0 {
            *x = f32::NEG_INFINITY;
        }
    }
    Ok(())
}

/// Applies the mask with AVX2 when the CPU has it (bit-identical to the scalar path), else
/// falls back to scalar. Returns true when the AVX2 kernel ran.
pub fn apply_mask(logits: &mut [f32], words: &[u32]) -> Result<bool> {
    if words.len() != logits.len().div_ceil(32) {
        return Err(bad("mask has the wrong number of words for these logits"));
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 is present (checked above) and the kernel only touches indices below
            // `logits.len()` and `words.len()`, which were checked to match.
            unsafe { apply_mask_avx2(logits, words) };
            return Ok(true);
        }
    }
    apply_mask_scalar(logits, words)?;
    Ok(false)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn apply_mask_avx2(logits: &mut [f32], words: &[u32]) {
    use std::arch::x86_64::*;
    let n = logits.len();
    let lanes = _mm256_setr_epi32(1, 2, 4, 8, 16, 32, 64, 128);
    let neg_inf = _mm256_set1_ps(f32::NEG_INFINITY);
    let full = n / 8 * 8;
    let mut i = 0;
    while i < full {
        // Eight mask bits for logits i..i+8 (i is a multiple of 8, so they sit in one word).
        let bits = ((words[i / 32] >> (i % 32)) & 0xFF) as i32;
        let b = _mm256_and_si256(_mm256_set1_epi32(bits), lanes);
        let keep = _mm256_castsi256_ps(_mm256_cmpeq_epi32(b, lanes));
        let p = logits.as_mut_ptr().add(i);
        let v = _mm256_loadu_ps(p);
        _mm256_storeu_ps(p, _mm256_blendv_ps(neg_inf, v, keep));
        i += 8;
    }
    for t in full..n {
        if words[t / 32] >> (t % 32) & 1 == 0 {
            logits[t] = f32::NEG_INFINITY;
        }
    }
}

/// Batched form: `logits` holds `rows` rows of `vocab` logits, `masks[r]` is row r's mask.
pub fn apply_mask_batch(logits: &mut [f32], vocab: usize, masks: &[Vec<u32>]) -> Result<bool> {
    if vocab == 0 || logits.len() != vocab * masks.len() {
        return Err(bad("logits must be rows x vocab"));
    }
    let mut simd = false;
    for (row, m) in logits.chunks_mut(vocab).zip(masks) {
        simd |= apply_mask(row, m)?;
    }
    Ok(simd)
}
