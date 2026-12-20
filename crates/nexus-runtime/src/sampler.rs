// =============================================================================
// File: crates/nexus-runtime/src/sampler.rs
// Purpose: Genuine autoregressive logit sampling pipeline supporting repetition
//          penalty, greedy argmax (`temperature == 0.0`), temperature scaling,
//          top-k filtering, top-p (nucleus) filtering, and deterministic
//          SplitMix64 PRNG sampling.
// Inputs/Outputs: Accepts FP32 logit slice `[vocab_size]`, prior token history,
//                 and `GenParams`; returns the sampled next token ID `u32`.
// Trust Boundaries: Untrusted generation hyperparameters from CLI/HTTP clients
//                   and FP32 logits from model forward passes.
// Security Controls:
//   - NIST SP 800-53 SI-10 (Information Input Validation).
//   - OWASP ASVS L2 V5.1 (Input Validation): Sanitizes non-finite logits/params
//     and enforces generation token caps (`CWE-20`, `CWE-369`, `CWE-400`).
//   - CWE-330 note: Deterministic SplitMix64 PRNG is used strictly for
//     reproducible LLM token sampling, NEVER for cryptographic keys or secrets.
//   - ACC-5 "Focus" (2026-12-13, opt-in, off by default): `NEXUS_SAMPLER_ENTROPY_CAP`
//     lowers the temperature of one sampling step until the entropy of the top-k
//     candidates is at most the cap. Read once, range-checked (CWE-20); bounded
//     bisection over at most top-k entries (CWE-400). Greedy is never changed.
// Dependencies: `serde`, `crate::error`.
// =============================================================================

use crate::error::{Result, RuntimeError};
use serde::{Deserialize, Serialize};

/// Hard safety cap on generated tokens per single request (`CWE-400`).
pub const MAX_GENERATION_TOKENS: usize = 4096;

/// Generation and logit-sampling parameters.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GenParams {
    /// Maximum number of new tokens to generate (capped at [`MAX_GENERATION_TOKENS`]).
    pub max_tokens: usize,
    /// Sampling temperature (`0.0` selects deterministic greedy argmax).
    pub temperature: f32,
    /// Top-k candidate cutoff (`0` disables top-k filtering).
    pub top_k: usize,
    /// Top-p (nucleus) cumulative probability cutoff in `(0.0, 1.0]`.
    pub top_p: f32,
    /// Repetition penalty (`1.0` disables penalty; `> 1.0` penalizes tokens
    /// appearing in the full supplied history once per distinct token).
    pub repetition_penalty: f32,
    /// Deterministic PRNG seed for reproducible sampling.
    pub seed: u64,
    /// Optional stop sequences terminating generation once emitted.
    #[serde(default)]
    pub stop_sequences: Vec<String>,
}

impl Default for GenParams {
    fn default() -> Self {
        Self {
            max_tokens: 32,
            temperature: 0.0,
            top_k: 40,
            top_p: 0.9,
            repetition_penalty: 1.0,
            seed: 42,
            stop_sequences: Vec::new(),
        }
    }
}

impl GenParams {
    /// Validates generation parameters and enforces resource caps (`CWE-400`, `CWE-20`).
    pub fn validate(&self) -> Result<()> {
        nexus_ollama::nexus_format::validate_stop_sequences(&self.stop_sequences).map_err(|e| {
            RuntimeError::InvalidInput(format!("invalid request stop sequences: {e}"))
        })?;
        if self.max_tokens > MAX_GENERATION_TOKENS {
            return Err(RuntimeError::Security(format!(
                "max_tokens {} exceeds safety cap {}",
                self.max_tokens, MAX_GENERATION_TOKENS
            )));
        }
        if !self.temperature.is_finite() || self.temperature < 0.0 {
            return Err(RuntimeError::InvalidInput(format!(
                "temperature must be finite and >= 0.0, got {}",
                self.temperature
            )));
        }
        if !self.top_p.is_finite() || self.top_p <= 0.0 || self.top_p > 1.0 {
            return Err(RuntimeError::InvalidInput(format!(
                "top_p must be in (0.0, 1.0], got {}",
                self.top_p
            )));
        }
        if !self.repetition_penalty.is_finite() || self.repetition_penalty <= 0.0 {
            return Err(RuntimeError::InvalidInput(format!(
                "repetition_penalty must be finite and > 0.0, got {}",
                self.repetition_penalty
            )));
        }
        Ok(())
    }
}

/// MPX-9: most logit-bias entries one live update may carry (`CWE-400`; the same cap as OpenAI's `logit_bias`).
pub const MAX_LOGIT_BIAS_ENTRIES: usize = 300;
/// MPX-9: largest absolute logit bias (`-100` effectively bans a token, `+100` effectively forces it).
pub const MAX_LOGIT_BIAS: f32 = 100.0;

/// MPX-9 live parameter update (V12): sampling settings a client changes while its answer is being written. Every
/// field is optional; `None` keeps the current value. Applied at a step boundary like an injection, so no token is
/// added and the KV cache is untouched; the answer continues from the same point under the new settings.
///
/// `max_tokens` and `seed` are not here on purpose: the budget changes through `extend_tokens` (MPX-2), and the
/// random stream keeps going so the run stays reproducible from the switch point.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LiveParams {
    /// New temperature (`0.0` = greedy).
    pub temperature: Option<f32>,
    /// New top-k (`0` disables it).
    pub top_k: Option<usize>,
    /// New top-p in `(0.0, 1.0]`.
    pub top_p: Option<f32>,
    /// New repetition penalty (`> 0.0`).
    pub repetition_penalty: Option<f32>,
    /// Replaces the request's stop strings (the model's own stop strings always stay). `Some(vec![])` clears them.
    pub stop_sequences: Option<Vec<String>>,
    /// Replaces the logit bias: `(token id, bias)` pairs added to the logits before sampling. `Some(vec![])`
    /// clears it.
    pub logit_bias: Option<Vec<(u32, f32)>>,
}

impl LiveParams {
    /// True when the update changes nothing.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// The request parameters after this update, validated as a whole (`GenParams::validate`).
    ///
    /// # Errors
    /// Any value outside its range (same rules as the request itself).
    pub fn applied_to(&self, base: &GenParams) -> Result<GenParams> {
        let mut next = base.clone();
        if let Some(t) = self.temperature {
            next.temperature = t;
        }
        if let Some(k) = self.top_k {
            next.top_k = k;
        }
        if let Some(p) = self.top_p {
            next.top_p = p;
        }
        if let Some(r) = self.repetition_penalty {
            next.repetition_penalty = r;
        }
        if let Some(s) = &self.stop_sequences {
            next.stop_sequences = s.clone();
        }
        // SECURITY: the patched set passes the same validation as a new request (CWE-20, NIST SI-10).
        next.validate()?;
        Ok(next)
    }

    /// Checks the logit bias against a vocabulary of `vocab` tokens.
    ///
    /// # Errors
    /// Too many entries, an id outside the vocabulary, a duplicate id, or a bias that is not finite or above
    /// [`MAX_LOGIT_BIAS`] in size.
    ///
    /// # Security
    /// Bounded count and range-checked ids before any logits are indexed (CWE-20, CWE-129, CWE-400).
    pub fn validate_logit_bias(&self, vocab: usize) -> Result<()> {
        let Some(bias) = &self.logit_bias else {
            return Ok(());
        };
        if bias.len() > MAX_LOGIT_BIAS_ENTRIES {
            return Err(RuntimeError::InvalidInput(format!(
                "logit_bias may hold at most {MAX_LOGIT_BIAS_ENTRIES} entries"
            )));
        }
        let mut seen = std::collections::HashSet::with_capacity(bias.len());
        for &(id, b) in bias {
            if id as usize >= vocab {
                return Err(RuntimeError::InvalidInput(format!(
                    "logit_bias token id {id} is outside the vocabulary ({vocab})"
                )));
            }
            if !seen.insert(id) {
                return Err(RuntimeError::InvalidInput(format!(
                    "logit_bias lists token id {id} twice"
                )));
            }
            if !b.is_finite() || b.abs() > MAX_LOGIT_BIAS {
                return Err(RuntimeError::InvalidInput(format!(
                    "logit_bias values must be finite and within -{MAX_LOGIT_BIAS}..={MAX_LOGIT_BIAS}"
                )));
            }
        }
        Ok(())
    }
}

/// Deterministic SplitMix64 PRNG for reproducible token sampling (non-cryptographic).
#[derive(Debug, Clone)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    /// Creates a new SplitMix64 generator initialized with `seed`.
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Generates the next pseudo-random `u64`.
    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Generates a uniform `f64` in `[0.0, 1.0)`.
    #[inline]
    pub fn next_f64(&mut self) -> f64 {
        // Use top 53 bits for exact IEEE 754 f64 mantissa precision.
        ((self.next_u64() >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
    }
}

/// Stateful autoregressive logit sampler.
#[derive(Debug, Clone)]
pub struct Sampler {
    rng: SplitMix64,
    /// ACC-5 "Focus": entropy cap in nats for stochastic steps, `None` = off (the default).
    entropy_cap: Option<f64>,
}

/// ACC-5: environment switch for the "Focus" entropy cap (nats). Unset, empty or out of range = off.
pub const ENTROPY_CAP_ENV: &str = "NEXUS_SAMPLER_ENTROPY_CAP";
/// ACC-5: allowed cap range in nats (0.05 nats is nearly greedy; 8 nats is beyond any top-k of 2,980 tokens).
pub const ENTROPY_CAP_RANGE: (f64, f64) = (0.05, 8.0);
/// ACC-5: Focus only looks at this many leading candidates when top-k is off, so a step stays bounded (CWE-400).
pub const ENTROPY_CAP_MAX_CANDIDATES: usize = 256;

/// ACC-5: parses an entropy cap. Returns `None` for anything that is not a finite number inside
/// [`ENTROPY_CAP_RANGE`], so a typo turns the feature off instead of changing sampling in an unknown way (CWE-20).
pub fn parse_entropy_cap(raw: &str) -> Option<f64> {
    let v: f64 = raw.trim().parse().ok()?;
    (v.is_finite() && v >= ENTROPY_CAP_RANGE.0 && v <= ENTROPY_CAP_RANGE.1).then_some(v)
}

/// ACC-5: the process-wide cap from [`ENTROPY_CAP_ENV`], read once.
fn env_entropy_cap() -> Option<f64> {
    static CAP: std::sync::OnceLock<Option<f64>> = std::sync::OnceLock::new();
    *CAP.get_or_init(|| {
        let raw = std::env::var(ENTROPY_CAP_ENV).ok()?;
        let cap = parse_entropy_cap(&raw);
        if cap.is_none() && !raw.trim().is_empty() {
            // SECURITY: the raw value is not echoed (it is operator input, CWE-117); only the rule is.
            eprintln!("nexus-runtime: {ENTROPY_CAP_ENV} ignored (needs a number from 0.05 to 8)");
        }
        cap
    })
}

/// Shannon entropy (nats) of `exp((l_i - max) / t)` normalised over `logits`; also fills `probs`.
fn tempered(logits: &[f64], max: f64, t: f64, probs: &mut [f64]) -> f64 {
    let mut sum = 0.0;
    for (p, l) in probs.iter_mut().zip(logits) {
        *p = ((l - max) / t).exp();
        sum += *p;
    }
    let mut h = 0.0;
    for p in probs.iter_mut() {
        *p /= sum;
        if *p > 0.0 {
            h -= *p * p.ln();
        }
    }
    h
}

/// ACC-5 "Focus": when the candidates' entropy at temperature `temp` is above `cap`, finds by bisection the highest
/// temperature in `(temp / 1000, temp]` whose entropy is at most `cap` and rewrites the candidates' probabilities
/// with it. Order is unchanged (a lower temperature keeps the ranking), so later top-p and drawing work as before.
fn focus(candidates: &mut [(u32, f64)], adjusted: &[f32], max_logit: f32, temp: f64, cap: f64) {
    let n = candidates.len().min(ENTROPY_CAP_MAX_CANDIDATES);
    if n < 2 {
        return;
    }
    let head = &mut candidates[..n];
    let logits: Vec<f64> = head
        .iter()
        .map(|(id, _)| adjusted[*id as usize] as f64)
        .collect();
    let max = max_logit as f64;
    let mut probs = vec![0.0; n];
    if tempered(&logits, max, temp, &mut probs) <= cap {
        return;
    }
    let (mut lo, mut hi) = (temp / 1000.0, temp);
    for _ in 0..40 {
        let mid = 0.5 * (lo + hi);
        if tempered(&logits, max, mid, &mut probs) > cap {
            hi = mid;
        } else {
            lo = mid;
        }
    }
    tempered(&logits, max, lo, &mut probs);
    for ((_, p), q) in head.iter_mut().zip(&probs) {
        *p = *q;
    }
    // Entries past the head (top-k off) get no mass once focused: Focus is about the leading candidates.
    for (_, p) in candidates[n..].iter_mut() {
        *p = 0.0;
    }
}

impl Sampler {
    /// Creates a new [`Sampler`] seeded with `seed`.
    pub fn new(seed: u64) -> Self {
        Self {
            rng: SplitMix64::new(seed),
            entropy_cap: env_entropy_cap(),
        }
    }

    /// ACC-5: a sampler with an explicit Focus entropy cap (`None` = off), ignoring the environment.
    /// Out-of-range caps are treated as off, like the environment switch (CWE-20).
    pub fn with_entropy_cap(seed: u64, cap: Option<f64>) -> Self {
        Self {
            rng: SplitMix64::new(seed),
            entropy_cap: cap.filter(|c| {
                c.is_finite() && *c >= ENTROPY_CAP_RANGE.0 && *c <= ENTROPY_CAP_RANGE.1
            }),
        }
    }

    /// Samples the next token ID from `logits` according to `params` and `history`.
    ///
    /// # Security
    /// Rejects empty logits and safely handles non-finite values without panicking (`CWE-20`, `CWE-369`).
    pub fn sample(&mut self, logits: &[f32], history: &[u32], params: &GenParams) -> Result<u32> {
        if logits.is_empty() {
            return Err(RuntimeError::InvalidInput(
                "cannot sample from empty logits slice".into(),
            ));
        }

        // Copy & sanitize logits so non-finite values cannot corrupt argmax or softmax.
        let mut adjusted: Vec<f32> = logits
            .iter()
            .map(|&v| if v.is_finite() { v } else { f32::NEG_INFINITY })
            .collect();

        // 1. Apply the penalty once per distinct token, not once per occurrence.
        // The supplied history currently includes the full prompt and output;
        // it is not an Ollama-compatible repeat_last_n window.
        if (params.repetition_penalty - 1.0).abs() > 1e-6 {
            let pen = params.repetition_penalty;
            let mut seen = vec![false; adjusted.len()];
            for &tok in history {
                let index = tok as usize;
                if let (Some(slot), Some(was_seen)) = (adjusted.get_mut(index), seen.get_mut(index))
                {
                    if !*was_seen && slot.is_finite() {
                        *was_seen = true;
                        if *slot > 0.0 {
                            *slot /= pen;
                        } else {
                            *slot *= pen;
                        }
                    }
                }
            }
        }

        // Verify at least one candidate logit is finite after penalty application (B13).
        let mut max_logit = f32::NEG_INFINITY;
        let mut max_idx = 0usize;
        let mut any_finite = false;
        for (i, &v) in adjusted.iter().enumerate() {
            if v.is_finite() {
                any_finite = true;
                if v > max_logit {
                    max_logit = v;
                    max_idx = i;
                }
            }
        }
        if !any_finite {
            return Err(RuntimeError::InvalidInput(
                "cannot sample when all logits are non-finite".into(),
            ));
        }

        // 2. Greedy argmax when temperature == 0.0 (deterministic tie-break by lowest index).
        if params.temperature <= 0.0 {
            return Ok(max_idx as u32);
        }

        // 3. Numerically stable temperature-scaled softmax in f64 (subtract max_logit BEFORE
        // dividing by temperature so small positive temperatures never overflow f32 to +Inf).
        let temp_f64 = params.temperature as f64;
        let max_f64 = max_logit as f64;
        let mut candidates: Vec<(u32, f64)> = Vec::with_capacity(adjusted.len());
        let mut sum_exp = 0.0f64;
        for (i, &v) in adjusted.iter().enumerate() {
            let p = if v.is_finite() {
                (((v as f64) - max_f64) / temp_f64).exp()
            } else {
                0.0
            };
            sum_exp += p;
            candidates.push((i as u32, p));
        }

        if sum_exp <= 0.0 || !sum_exp.is_finite() {
            return Err(RuntimeError::InvalidInput(
                "softmax probability mass collapsed to non-positive or non-finite sum".into(),
            ));
        }
        let inv_sum = 1.0 / sum_exp;
        for (_, p) in &mut candidates {
            *p *= inv_sum;
        }

        // Sort descending by probability (tie-break by ascending token ID for determinism), then 4. top-k truncation.
        // LAT-2 (latency plan): with top-k on, select the k best in O(n) first and sort only those k, instead of
        // sorting the whole vocabulary (150k entries for Qwen) every token. The comparator is a strict total order
        // (ties broken by token id), so the selected set and its sorted order are exactly those of the full sort.
        let order =
            |a: &(u32, f64), b: &(u32, f64)| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0));
        if params.top_k > 0 && params.top_k < candidates.len() {
            candidates.select_nth_unstable_by(params.top_k - 1, order);
            candidates.truncate(params.top_k);
        }
        candidates.sort_by(order);

        // 4b. ACC-5 "Focus" (opt-in): cap the entropy of the leading candidates by lowering this step's temperature.
        if let Some(cap) = self.entropy_cap {
            focus(&mut candidates, &adjusted, max_logit, temp_f64, cap);
        }

        // 5. Top-p is a fraction of the probability mass remaining after
        // top-k, not of the original full-vocabulary distribution.
        if params.top_p < 1.0 {
            let top_k_mass: f64 = candidates.iter().map(|(_, p)| *p).sum();
            let threshold = params.top_p as f64 * top_k_mass;
            let mut cum = 0.0f64;
            let mut keep = 0usize;
            for &(_, p) in &candidates {
                cum += p;
                keep += 1;
                if cum >= threshold {
                    break;
                }
            }
            candidates.truncate(keep.max(1));
        }

        // 6. Renormalize and draw from SplitMix64.
        let filtered_sum: f64 = candidates.iter().map(|(_, p)| *p).sum();
        if filtered_sum <= 0.0 || !filtered_sum.is_finite() {
            return Ok(candidates[0].0);
        }

        let r = self.rng.next_f64() * filtered_sum;
        let mut acc = 0.0f64;
        for &(tok_id, p) in &candidates {
            acc += p;
            if r <= acc {
                return Ok(tok_id);
            }
        }

        Ok(candidates.last().map(|&(id, _)| id).unwrap_or(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sampler_greedy_and_repetition_penalty() {
        let logits = [0.2f32, 3.5, 2.8, -1.0];
        let mut s = Sampler::new(42);
        let greedy = GenParams {
            temperature: 0.0,
            ..GenParams::default()
        };
        assert_eq!(s.sample(&logits, &[], &greedy).unwrap(), 1);

        // Strong repetition penalty on token 1 shifts argmax to token 2.
        let penalized = GenParams {
            temperature: 0.0,
            repetition_penalty: 2.0,
            ..GenParams::default()
        };
        assert_eq!(s.sample(&logits, &[1], &penalized).unwrap(), 2);
    }

    #[test]
    fn repetition_penalty_is_applied_once_per_distinct_history_token() {
        let params = GenParams {
            temperature: 0.0,
            repetition_penalty: 1.1,
            ..GenParams::default()
        };
        let mut sampler = Sampler::new(42);
        let positive = [4.0f32, 3.2];
        assert_eq!(sampler.sample(&positive, &[0], &params).unwrap(), 0);
        assert_eq!(
            sampler
                .sample(&positive, &[0, 0, 0, u32::MAX, 0], &params)
                .unwrap(),
            0
        );
        let negative = [-2.0f32, -2.3];
        assert_eq!(sampler.sample(&negative, &[0], &params).unwrap(), 0);
        assert_eq!(sampler.sample(&negative, &[0, 0, 0], &params).unwrap(), 0);
        assert_eq!(
            sampler.sample(&positive, &[0, 1, 0, 1], &params).unwrap(),
            0
        );
    }

    #[test]
    fn top_p_threshold_is_relative_to_top_k_probability_mass() {
        // Full softmax is [0.4, 0.3, 0.2, 0.1]. After top_k=2, the first
        // candidate has probability 4/7 > 0.5, so nucleus keeps only it.
        let logits = [4.0f32.ln(), 3.0f32.ln(), 2.0f32.ln(), 1.0f32.ln()];
        let params = GenParams {
            temperature: 1.0,
            top_k: 2,
            top_p: 0.5,
            ..GenParams::default()
        };
        for seed in 0..128 {
            assert_eq!(Sampler::new(seed).sample(&logits, &[], &params).unwrap(), 0);
        }
        let untruncated = GenParams {
            top_p: 1.0,
            ..params
        };
        assert!((0..128).any(|seed| Sampler::new(seed)
            .sample(&logits, &[], &untruncated)
            .unwrap()
            == 1));
    }

    #[test]
    fn test_sampler_stochastic_is_deterministic_per_seed_and_respects_topk() {
        let logits = [0.1f32, 2.0, 1.9, 1.8, -5.0, -6.0];
        let params = GenParams {
            temperature: 0.8,
            top_k: 2,
            top_p: 0.95,
            seed: 999,
            ..GenParams::default()
        };

        let mut s1 = Sampler::new(params.seed);
        let mut s2 = Sampler::new(params.seed);
        let mut seq1 = Vec::new();
        let mut seq2 = Vec::new();
        for _ in 0..20 {
            let t1 = s1.sample(&logits, &[], &params).unwrap();
            let t2 = s2.sample(&logits, &[], &params).unwrap();
            assert!(t1 == 1 || t1 == 2, "top_k=2 must only pick tokens 1 or 2");
            seq1.push(t1);
            seq2.push(t2);
        }
        assert_eq!(seq1, seq2);
    }

    #[test]
    fn test_sampler_rejects_excessive_max_tokens() {
        let params = GenParams {
            max_tokens: MAX_GENERATION_TOKENS + 1,
            ..GenParams::default()
        };
        assert!(params.validate().is_err());
    }

    #[test]
    fn test_sampler_rejects_all_non_finite_and_handles_tiny_temperature() {
        let mut s = Sampler::new(42);
        let bad_logits = [f32::NAN, f32::INFINITY, f32::NEG_INFINITY];

        let greedy = GenParams {
            temperature: 0.0,
            ..GenParams::default()
        };
        assert!(s.sample(&bad_logits, &[], &greedy).is_err());

        let stochastic = GenParams {
            temperature: 0.7,
            ..GenParams::default()
        };
        assert!(s.sample(&bad_logits, &[], &stochastic).is_err());

        // Extreme tiny positive temperature (1e-35) must not overflow f32 logits to +Inf
        let tiny_temp = GenParams {
            temperature: 1e-35,
            top_k: 4,
            top_p: 1.0,
            ..GenParams::default()
        };
        let valid_logits = [1.0f32, 5.0, 12.0, 3.0];
        assert_eq!(s.sample(&valid_logits, &[], &tiny_temp).unwrap(), 2);
    }

    /// ACC-5: Focus lowers the temperature only when the entropy is above the cap, keeps greedy unchanged, and
    /// rejects caps outside the allowed range.
    #[test]
    fn focus_entropy_cap_sharpens_flat_steps_only() {
        let params = GenParams {
            temperature: 1.0,
            top_k: 0,
            top_p: 1.0,
            ..GenParams::default()
        };
        // A flat distribution over 8 tokens has entropy ln 8 = 2.08 nats.
        let flat = [0.0f32, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 2.0];
        let draws = |cap: Option<f64>| {
            let mut s = Sampler::with_entropy_cap(9, cap);
            (0..400)
                .filter(|_| s.sample(&flat, &[], &params).unwrap() == 7)
                .count()
        };
        let plain = draws(None);
        let focused = draws(Some(0.3));
        assert!(
            focused > plain + 100,
            "focus should favour the top token: plain {plain}, focused {focused}"
        );
        // A confident step (entropy far below the cap) is unchanged, draw for draw.
        let sharp = [0.0f32, 0.0, 12.0];
        let mut a = Sampler::with_entropy_cap(5, None);
        let mut b = Sampler::with_entropy_cap(5, Some(2.0));
        for _ in 0..50 {
            assert_eq!(
                a.sample(&sharp, &[], &params).unwrap(),
                b.sample(&sharp, &[], &params).unwrap()
            );
        }
        // Greedy never changes.
        let greedy = GenParams {
            temperature: 0.0,
            ..params.clone()
        };
        assert_eq!(
            Sampler::with_entropy_cap(1, Some(0.05))
                .sample(&flat, &[], &greedy)
                .unwrap(),
            7
        );
        // Range checks (CWE-20).
        assert_eq!(parse_entropy_cap("1.5"), Some(1.5));
        for bad in ["", "abc", "0", "-1", "NaN", "inf", "9"] {
            assert_eq!(parse_entropy_cap(bad), None, "{bad}");
        }
        assert!(Sampler::with_entropy_cap(1, Some(100.0))
            .entropy_cap
            .is_none());
    }
}
