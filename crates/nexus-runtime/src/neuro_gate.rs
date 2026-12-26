// =============================================================================
// File: crates/nexus-runtime/src/neuro_gate.rs
// Purpose: Neuro-Synaptic activation gate (NNS-1) and activation-energy profiler (NNS-0) for the native engine.
//          After a dense FFN computes its SwiGLU / GeGLU intermediate, the gate keeps only the 32-wide blocks
//          with the most energy ("lateral inhibition", top-K) or above a relative threshold ("firing
//          threshold"), and the down projection reads only those blocks of its weights. Plan and honest
//          expectations: docs/roadmap/NEURO-SYNAPTIC-PLAN.md; feature page: docs/features/neuro-synaptic-gate.md.
// Inputs/Outputs: FP32 activation vectors from the engine (trusted, in-process); weights from the loaded
//                 `.nexus` file (validated by the loader and again by the kernels); gate settings from
//                 `NEXUS_NNS_GATE` / `NEXUS_NNS_PROFILE` or `NexusEngine::set_activation_gate`.
// Trust Boundaries: environment variables and API strings are parsed against an allow-list grammar; model
//                   bytes cross into the block-masked kernels, which bounds-check everything.
// Security Controls:
//   - NNS-SR-1 / NNS-D3: the gate is OFF unless explicitly enabled; it never touches safety gates.
//   - NNS-SR-2 / CWE-20: settings are range-checked; `parse` returns a named error, and an invalid environment
//     value leaves the gate off (fail safe, no silent quality change) with a warning on stderr.
//   - CWE-125 / CWE-190: tensor shape and byte lengths are checked before any slicing; row shards are disjoint
//     (CWE-362); thread count bounded by `matvec_threads()` (CWE-400).
//   - Statistics are process-wide counters of block counts only (no activation values, no user data, CWE-200).
// Dependencies: `nexus-ternary-kernels` (block-masked kernels in this workspace), `nexus-ollama` (file access).
// =============================================================================

use std::sync::atomic::{AtomicU64, Ordering};

use nexus_ollama::{NexusFile, NexusTensorDtype};
use nexus_ternary_kernels::{
    matvec_f16_active_blocks, matvec_f32_active_blocks, matvec_q4_0_active_blocks,
    matvec_q8_0_active_blocks, GATE_BLOCK,
};

use crate::error::{Result, RuntimeError};

/// Smallest allowed keep fraction: below this the model output is mostly noise, so it is refused.
pub const MIN_KEEP: f32 = 0.05;
/// Largest allowed relative threshold (a block must carry `tau` times the mean block energy to stay).
pub const MAX_TAU: f32 = 4.0;

/// How the gate chooses which activation blocks stay active.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum GateMode {
    /// No gating: the dense kernels run unchanged (default).
    Off,
    /// Keep the `ceil(keep * blocks)` blocks with the highest energy (top-K lateral inhibition), `MIN_KEEP..=1`.
    Keep(f32),
    /// Keep blocks whose energy is at least `tau` times the mean block energy (relative firing threshold),
    /// `0..=MAX_TAU`. At least the strongest block always stays.
    Threshold(f32),
    /// Measurement mode (NNS-0): zero all but the `ceil(keep * len)` largest-magnitude elements (unstructured,
    /// TEAL-style), then run the DENSE kernel. Shows the quality of element-level sparsity; gives no speed-up,
    /// because row-major quantised weights cannot skip single columns (that needs NNS-5).
    KeepElements(f32),
    /// NNS-1b: keep the largest-magnitude `ceil(keep * n)` elements of the FFN intermediate and run `down_proj`
    /// from an input-major Q8_0 copy that reads only their rows (real speed-up; small re-quantisation error).
    SparseDown(f32),
    /// NNS-1b: as `SparseDown`, and also sparsify the normalised FFN input so `gate_proj` / `up_proj` run from
    /// input-major copies too (all three FFN projections skip reads).
    SparseFfn(f32),
    /// NNS-1c: per-layer keep fractions from the engine's calibrated [`GateProfile`] (input-major kernels, like
    /// `SparseFfn`). Dense when no profile is installed.
    Profile,
    /// NNS-1c calibration pass: runs dense and records, per layer, the keep fraction that retains `1 - eps` of the
    /// activation energy. Set only by `NexusEngine::calibrate_gate`.
    Calibrate(f32),
    /// NNS-5 gate-guided neurons (CATS-style): `gate_proj` runs in full, its activation magnitude ranks the FFN
    /// neurons, and only the `ceil(keep * n)` strongest neurons' rows of `up_proj` and columns of `down_proj` (from its
    /// input-major copy) are computed. Dense FFN layers only; MoE experts run unchanged.
    Predict(f32),
    /// NNS-5 research mode: as `Predict`, but a training-free rank-64 copy of `gate_proj` and `up_proj`
    /// (`neuro_predictor.rs`) ranks the neurons, so `gate_proj` also runs only on the selected rows. Measured much
    /// worse than `Predict` (plan section 7.11); kept for comparison.
    LowRankPredict(f32),
    /// NNS-5 trained predictor (Deja Vu style, `neuro_trained_predictor.rs`): a small network trained in this process
    /// on the model's own FFN inputs ranks the neurons; only the selected rows of `gate_proj` / `up_proj` and columns
    /// of `down_proj` run. Layers without a trained predictor run dense, so this is a no-op until
    /// `NexusEngine::train_ffn_predictors` has run.
    TrainedPredict(f32),
}

/// Why `tpred` is refused as a setting: only code in this process can train its predictors
/// (`NexusEngine::train_ffn_predictors`), and no command or route does that today.
pub const TPRED_UNTRAINED: &str =
    "this model has no trained predictors, so the tpred setting would do nothing; \
     choose another gate setting";

impl GateMode {
    /// The setting text for this mode, in the form [`ActivationGate::parse_mode`] accepts (`off`, `sffn=0.7`,
    /// `profile`, ...). `Calibrate` is internal and shows as `calibrate=<eps>`, which is not accepted as input.
    pub fn setting(&self) -> String {
        match self {
            GateMode::Off => "off".into(),
            GateMode::Keep(v) => format!("keep={v}"),
            GateMode::Threshold(v) => format!("tau={v}"),
            GateMode::KeepElements(v) => format!("ekeep={v}"),
            GateMode::SparseDown(v) => format!("sdown={v}"),
            GateMode::SparseFfn(v) => format!("sffn={v}"),
            GateMode::Profile => "profile".into(),
            GateMode::Calibrate(v) => format!("calibrate={v}"),
            GateMode::Predict(v) => format!("pred={v}"),
            GateMode::LowRankPredict(v) => format!("lpred={v}"),
            GateMode::TrainedPredict(v) => format!("tpred={v}"),
        }
    }
}

/// Gate settings for one engine.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ActivationGate {
    /// Selection rule.
    pub mode: GateMode,
    /// When true, every FFN intermediate is also recorded in the energy histogram (NNS-0), gate on or off.
    pub profile: bool,
}

impl Default for ActivationGate {
    fn default() -> Self {
        Self {
            mode: GateMode::Off,
            profile: false,
        }
    }
}

impl ActivationGate {
    /// Parses a gate setting: `off`, `profile`, `keep=<fraction>`, `tau=<ratio>`, `ekeep=<fraction>`,
    /// `sdown=<fraction>`, `sffn=<fraction>`, `pred=<fraction>` or `lpred=<fraction>` (NNS-5).
    ///
    /// # Errors
    /// [`RuntimeError::InvalidInput`] for any other text, a non-finite number, or a value out of range
    /// (`keep` / `ekeep` / `sdown` / `sffn` / `pred` / `lpred` in `0.05..=1`, `tau` in `0..=4`).
    ///
    /// # Security
    /// Allow-list grammar with range checks (CWE-20, NNS-SR-2); input longer than 32 bytes is refused (CWE-400).
    pub fn parse_mode(text: &str) -> Result<GateMode> {
        let t = text.trim();
        if t.len() > 32 {
            return Err(RuntimeError::InvalidInput(
                "activation gate setting is too long".into(),
            ));
        }
        if t.eq_ignore_ascii_case("off") || t.is_empty() {
            return Ok(GateMode::Off);
        }
        if t.eq_ignore_ascii_case("profile") {
            return Ok(GateMode::Profile);
        }
        let (key, val) = t.split_once('=').ok_or_else(|| {
            RuntimeError::InvalidInput("activation gate must be off, keep=<f> or tau=<f>".into())
        })?;
        let v: f32 = val.trim().parse().map_err(|_| {
            RuntimeError::InvalidInput("activation gate value is not a number".into())
        })?;
        if !v.is_finite() {
            return Err(RuntimeError::InvalidInput(
                "activation gate value must be finite".into(),
            ));
        }
        match key.trim().to_ascii_lowercase().as_str() {
            "keep" if (MIN_KEEP..=1.0).contains(&v) => Ok(GateMode::Keep(v)),
            "keep" => Err(RuntimeError::InvalidInput(format!(
                "activation gate keep must be between {MIN_KEEP} and 1"
            ))),
            "tau" if (0.0..=MAX_TAU).contains(&v) => Ok(GateMode::Threshold(v)),
            "ekeep" if (MIN_KEEP..=1.0).contains(&v) => Ok(GateMode::KeepElements(v)),
            "sdown" if (MIN_KEEP..=1.0).contains(&v) => Ok(GateMode::SparseDown(v)),
            "sffn" if (MIN_KEEP..=1.0).contains(&v) => Ok(GateMode::SparseFfn(v)),
            "pred" if (MIN_KEEP..=1.0).contains(&v) => Ok(GateMode::Predict(v)),
            "lpred" if (MIN_KEEP..=1.0).contains(&v) => Ok(GateMode::LowRankPredict(v)),
            "tpred" if (MIN_KEEP..=1.0).contains(&v) => Ok(GateMode::TrainedPredict(v)),
            "sdown" | "sffn" | "pred" | "lpred" | "tpred" => Err(RuntimeError::InvalidInput(format!(
                "activation gate sdown / sffn / pred / lpred / tpred must be between {MIN_KEEP} and 1"
            ))),
            "ekeep" => Err(RuntimeError::InvalidInput(format!(
                "activation gate ekeep must be between {MIN_KEEP} and 1"
            ))),
            "tau" => Err(RuntimeError::InvalidInput(format!(
                "activation gate tau must be between 0 and {MAX_TAU}"
            ))),
            _ => Err(RuntimeError::InvalidInput(
                "activation gate must be off, keep=<f> or tau=<f>".into(),
            )),
        }
    }

    /// [`Self::parse_mode`] for a setting that counts from the start of a model: `tpred` is refused too, because a
    /// model that was just loaded never has trained predictors.
    ///
    /// # Errors
    /// Those of [`Self::parse_mode`], and [`TPRED_UNTRAINED`] for `tpred=<f>`.
    fn parse_start_mode(text: &str) -> Result<GateMode> {
        match Self::parse_mode(text)? {
            GateMode::TrainedPredict(_) => Err(RuntimeError::InvalidInput(TPRED_UNTRAINED.into())),
            mode => Ok(mode),
        }
    }

    /// Reads `NEXUS_NNS_GATE` (mode) and `NEXUS_NNS_PROFILE` (`1` turns the profiler on).
    ///
    /// # Security
    /// Fail safe: an invalid `NEXUS_NNS_GATE` leaves the gate off and prints one warning (NNS-SR-2), so a typo
    /// can never silently change model output.
    pub fn from_env() -> Self {
        let mode = match std::env::var("NEXUS_NNS_GATE") {
            Ok(v) => Self::parse_start_mode(&v).unwrap_or_else(|e| {
                eprintln!("[nexus-runtime] NEXUS_NNS_GATE ignored, gate stays off: {e}");
                GateMode::Off
            }),
            Err(_) => GateMode::Off,
        };
        let profile = std::env::var("NEXUS_NNS_PROFILE").is_ok_and(|v| v.trim() == "1");
        Self { mode, profile }
    }

    /// True when the gate may skip blocks.
    pub fn is_on(&self) -> bool {
        !matches!(self.mode, GateMode::Off)
    }

    /// True for the settings that run from a second, input-major copy of the FFN weights (`sdown`, `sffn`,
    /// `profile`, `pred`, `lpred`, `tpred`). For the others the engine gives those copies back (CWE-401).
    pub fn uses_weight_copies(&self) -> bool {
        match self.mode {
            GateMode::SparseDown(_)
            | GateMode::SparseFfn(_)
            | GateMode::Profile
            | GateMode::Predict(_)
            | GateMode::LowRankPredict(_)
            | GateMode::TrainedPredict(_) => true,
            GateMode::Off
            | GateMode::Keep(_)
            | GateMode::Threshold(_)
            | GateMode::KeepElements(_)
            | GateMode::Calibrate(_) => false,
        }
    }

    /// Chooses the active blocks of `x` (length a multiple of 32) into `active`, ascending.
    ///
    /// Returns `false` (and leaves `active` empty) when the gate is off, `x` is not block-aligned, or every block
    /// stays active, so the caller can run the dense kernel unchanged.
    pub fn select(&self, x: &[f32], active: &mut Vec<u32>) -> bool {
        active.clear();
        if !self.is_on() || x.is_empty() || !x.len().is_multiple_of(GATE_BLOCK) {
            return false;
        }
        if matches!(
            self.mode,
            GateMode::KeepElements(_)
                | GateMode::SparseDown(_)
                | GateMode::SparseFfn(_)
                | GateMode::Profile
                | GateMode::Calibrate(_)
                | GateMode::Predict(_)
                | GateMode::LowRankPredict(_)
                | GateMode::TrainedPredict(_)
        ) {
            return false; // element modes never use the block kernel
        }
        let n = x.len() / GATE_BLOCK;
        let energy: Vec<f32> = x
            .as_chunks::<GATE_BLOCK>()
            .0
            .iter()
            .map(|b| b.iter().map(|v| v * v).sum())
            .collect();
        match self.mode {
            GateMode::Off
            | GateMode::KeepElements(_)
            | GateMode::SparseDown(_)
            | GateMode::SparseFfn(_)
            | GateMode::Profile
            | GateMode::Calibrate(_)
            | GateMode::Predict(_)
            | GateMode::LowRankPredict(_)
            | GateMode::TrainedPredict(_) => return false,
            GateMode::Keep(f) => {
                let k = ((f * n as f32).ceil() as usize).clamp(1, n);
                if k == n {
                    return false;
                }
                let mut idx: Vec<u32> = (0..n as u32).collect();
                // Partition so the k strongest blocks come first (ties broken by index for determinism).
                idx.select_nth_unstable_by(k - 1, |&a, &b| {
                    energy[b as usize]
                        .total_cmp(&energy[a as usize])
                        .then(a.cmp(&b))
                });
                idx.truncate(k);
                idx.sort_unstable();
                *active = idx;
            }
            GateMode::Threshold(tau) => {
                let mean = energy.iter().sum::<f32>() / n as f32;
                let cut = tau * mean;
                active.extend((0..n as u32).filter(|&b| energy[b as usize] >= cut));
                if active.is_empty() {
                    // Always keep the strongest block so the layer is never silenced entirely.
                    let best = (0..n)
                        .max_by(|&a, &b| energy[a].total_cmp(&energy[b]))
                        .unwrap_or(0);
                    active.push(best as u32);
                }
                if active.len() == n {
                    active.clear();
                    return false;
                }
            }
        }
        GATED_CALLS.fetch_add(1, Ordering::Relaxed);
        BLOCKS_TOTAL.fetch_add(n as u64, Ordering::Relaxed);
        BLOCKS_SKIPPED.fetch_add((n - active.len()) as u64, Ordering::Relaxed);
        true
    }
}

/// Element-level measurement mode (`GateMode::KeepElements`): zeroes all but the largest-magnitude
/// `ceil(keep * len)` entries of `x` in place. Returns the number of zeroed entries (0 when not in that mode).
pub fn apply_elements(gate: &ActivationGate, x: &mut [f32]) -> usize {
    let GateMode::KeepElements(f) = gate.mode else {
        return 0;
    };
    sparsify_top(x, f, None)
}

impl ActivationGate {
    /// Keep fraction for the FFN intermediate under the input-major modes (`SparseDown` / `SparseFfn`).
    pub fn sparse_down_keep(&self) -> Option<f32> {
        match self.mode {
            GateMode::SparseDown(f) | GateMode::SparseFfn(f) => Some(f),
            _ => None,
        }
    }

    /// Keep fraction for the normalised FFN input (only `SparseFfn`).
    pub fn sparse_in_keep(&self) -> Option<f32> {
        match self.mode {
            GateMode::SparseFfn(f) => Some(f),
            _ => None,
        }
    }
}

/// Zeroes all but the `ceil(keep * len)` largest-magnitude entries of `x` and, when `kept` is given, writes the
/// indices of the remaining non-zero entries into it (ascending). Returns how many entries were zeroed.
pub fn sparsify_top(x: &mut [f32], keep: f32, kept: Option<&mut Vec<u32>>) -> usize {
    let n = x.len();
    let fill_all = |kept: Option<&mut Vec<u32>>, x: &[f32]| {
        if let Some(k) = kept {
            k.clear();
            k.extend((0..x.len() as u32).filter(|&i| x[i as usize] != 0.0));
        }
    };
    if n == 0 {
        fill_all(kept, x);
        return 0;
    }
    let f = keep;
    let k = ((f * n as f32).ceil() as usize).clamp(1, n);
    if k == n {
        fill_all(kept, x);
        return 0;
    }
    let mut mags: Vec<f32> = x.iter().map(|v| v.abs()).collect();
    // The k-th largest magnitude is the cut; ties at the cut may keep a few extra entries (harmless).
    let (_, cut, _) = mags.select_nth_unstable_by(n - k, |a, b| a.total_cmp(b));
    let cut = *cut;
    let mut zeroed = 0;
    for v in x.iter_mut() {
        if v.abs() < cut {
            *v = 0.0;
            zeroed += 1;
        }
    }
    ELEMENTS_TOTAL.fetch_add(n as u64, Ordering::Relaxed);
    ELEMENTS_ZEROED.fetch_add(zeroed as u64, Ordering::Relaxed);
    fill_all(kept, x);
    zeroed
}

/// Smallest keep fraction that retains at least `1 - eps` of the squared L2 energy of `x` (NNS-1c calibration).
/// Returns 1.0 for an empty or all-zero vector.
pub fn needed_keep(x: &[f32], eps: f32) -> f32 {
    let mut sq: Vec<f32> = x.iter().map(|v| v * v).collect();
    let total: f32 = sq.iter().sum();
    if x.is_empty() || !(total > 0.0 && total.is_finite()) {
        return 1.0;
    }
    sq.sort_unstable_by(|a, b| b.total_cmp(a));
    let target = (1.0 - eps.clamp(0.0, 1.0)) * total;
    let mut acc = 0.0f32;
    for (i, v) in sq.iter().enumerate() {
        acc += v;
        if acc >= target {
            return (i + 1) as f32 / x.len() as f32;
        }
    }
    1.0
}

/// Per-layer calibrated keep fractions for the input-major FFN gate (NNS-1c). Serialised as JSON until the signed
/// `.nxn` container (NNS-6) carries it.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateProfile {
    /// Format version (1).
    pub version: u32,
    /// Energy fraction allowed to be dropped per vector during calibration.
    pub eps: f32,
    /// Percentile of the per-token needed keep used per layer (e.g. 0.9).
    pub percentile: f32,
    /// Calibration tokens seen.
    pub tokens: usize,
    /// One row per dense FFN layer.
    pub layers: Vec<LayerKeep>,
}

/// Calibrated keep fractions of one layer.
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayerKeep {
    /// Layer index (`LayerDescriptor::index`).
    pub index: usize,
    /// Keep fraction for the normalised FFN input (gate / up projections).
    pub in_keep: f32,
    /// Keep fraction for the FFN intermediate (down projection).
    pub down_keep: f32,
}

/// Largest profile accepted (layers), so a hostile file cannot exhaust memory (CWE-400).
pub const MAX_PROFILE_LAYERS: usize = 4096;

impl GateProfile {
    /// Builds a profile from per-layer samples of needed keep fractions `(index, in_samples, down_samples)`,
    /// taking the given percentile of each (higher = safer).
    pub fn from_samples(
        eps: f32,
        percentile: f32,
        tokens: usize,
        samples: &[(usize, Vec<f32>, Vec<f32>)],
    ) -> Self {
        let pick = |v: &[f32]| -> f32 {
            if v.is_empty() {
                return 1.0;
            }
            let mut s = v.to_vec();
            s.sort_unstable_by(|a, b| a.total_cmp(b));
            let i = ((percentile.clamp(0.0, 1.0) * (s.len() - 1) as f32).round() as usize)
                .min(s.len() - 1);
            s[i].clamp(MIN_KEEP, 1.0)
        };
        let layers = samples
            .iter()
            .map(|(index, a, b)| LayerKeep {
                index: *index,
                in_keep: pick(a),
                down_keep: pick(b),
            })
            .collect();
        Self {
            version: 1,
            eps,
            percentile,
            tokens,
            layers,
        }
    }

    /// Parses and validates a JSON profile.
    ///
    /// # Errors
    /// Malformed JSON, unknown fields, wrong version, too many layers, duplicate layer index, or a keep fraction
    /// outside `0.05..=1`.
    ///
    /// # Security
    /// Strict schema (`deny_unknown_fields`, CWE-915), size cap on input and layer count (CWE-400), range checks
    /// (CWE-20). The profile only selects keep fractions; it cannot name tensors or files.
    pub fn from_json(text: &str) -> Result<Self> {
        if text.len() > 1 << 20 {
            return Err(RuntimeError::InvalidInput(
                "gate profile larger than 1 MiB".into(),
            ));
        }
        let p: GateProfile = serde_json::from_str(text)
            .map_err(|e| RuntimeError::InvalidInput(format!("gate profile is not valid: {e}")))?;
        p.validate()?;
        Ok(p)
    }

    /// Checks a profile however it was read (JSON or the `.nxn` binary section, NNS-6): version 1, at most
    /// [`MAX_PROFILE_LAYERS`] layers, no repeated layer index, every keep finite and in `0.05..=1`, `eps` and
    /// `percentile` finite and in `0..=1`.
    ///
    /// # Security
    /// Range and count checks on untrusted numbers (CWE-20, CWE-400).
    pub fn validate(&self) -> Result<()> {
        let p = self;
        let unit = |x: f32| x.is_finite() && (0.0..=1.0).contains(&x);
        if !unit(p.eps) || !unit(p.percentile) {
            return Err(RuntimeError::InvalidInput(
                "gate profile eps or percentile out of range".into(),
            ));
        }
        if p.version != 1 {
            return Err(RuntimeError::InvalidInput(
                "gate profile version must be 1".into(),
            ));
        }
        if p.layers.len() > MAX_PROFILE_LAYERS {
            return Err(RuntimeError::InvalidInput(
                "gate profile has too many layers".into(),
            ));
        }
        let mut seen = std::collections::HashSet::new();
        for l in &p.layers {
            let ok = |k: f32| k.is_finite() && (MIN_KEEP..=1.0).contains(&k);
            if !ok(l.in_keep) || !ok(l.down_keep) || !seen.insert(l.index) {
                return Err(RuntimeError::InvalidInput(format!(
                    "gate profile layer {} is invalid or repeated",
                    l.index
                )));
            }
        }
        Ok(())
    }

    /// Keep fractions for one layer, if the profile has it.
    pub fn keeps(&self, index: usize) -> Option<LayerKeep> {
        self.layers.iter().find(|l| l.index == index).copied()
    }

    /// Mean of the per-layer keep fractions `(in, down)`.
    pub fn mean_keeps(&self) -> (f32, f32) {
        let n = self.layers.len().max(1) as f32;
        (
            self.layers.iter().map(|l| l.in_keep).sum::<f32>() / n,
            self.layers.iter().map(|l| l.down_keep).sum::<f32>() / n,
        )
    }
}

/// Input-major Q8_0 copy of one projection (NNS-1b): the weights that multiply input element `i` (column `i` of
/// the stored `[out, in]` matrix), quantised to Q8_0 along the output axis and stored block-major so a 32-output
/// block's inputs are contiguous.
#[derive(Debug)]
pub struct InputMajorQ8 {
    /// Number of input elements (rows of this copy).
    pub in_dim: usize,
    /// Number of outputs (row length, a multiple of 32).
    pub out_dim: usize,
    data: Vec<u8>,
}

/// Largest projection this module will copy (elements), so a huge model cannot exhaust RAM by accident
/// (CWE-400). 1 << 31 elements is about 2.1 GB as Q8_0.
pub const MAX_INPUT_MAJOR_ELEMS: usize = 1 << 31;

/// Most bytes all input-major copies of one engine may hold together (NNS-2, CWE-400). Dense models stay far below
/// it (Phi-4-mini: about 2.5 GiB for every FFN projection); MoE models with many experts reach it, and projections past
/// the cap run the dense kernel on the sparsified input.
pub const MAX_INPUT_MAJOR_CACHE_BYTES: usize = 6 << 30;

impl InputMajorQ8 {
    /// Builds the copy from a `.nexus` tensor of any dtype (dequantised to f32, transposed, re-quantised).
    ///
    /// # Errors
    /// Missing or non-2D tensor, `out` not a multiple of 32, or more than [`MAX_INPUT_MAJOR_ELEMS`] elements.
    ///
    /// # Security
    /// Sizes checked with checked arithmetic before allocation (CWE-190, CWE-400).
    pub fn build(nf: &NexusFile, name: &str) -> Result<Self> {
        let entry = nf.tensor_entry(name).ok_or_else(|| {
            RuntimeError::Format(format!("tensor '{name}' not found in .nexus file"))
        })?;
        if entry.shape.len() != 2 {
            return Err(RuntimeError::Format(format!(
                "input-major copy of '{name}' needs a 2D tensor"
            )));
        }
        let (out_dim, in_dim) = (entry.shape[0], entry.shape[1]);
        let elems = out_dim
            .checked_mul(in_dim)
            .filter(|&e| e <= MAX_INPUT_MAJOR_ELEMS)
            .ok_or_else(|| {
                RuntimeError::Format(format!("'{name}' is too large for an input-major copy"))
            })?;
        if out_dim % GATE_BLOCK != 0 || out_dim == 0 || in_dim == 0 {
            return Err(RuntimeError::Format(format!(
                "input-major copy of '{name}' needs an output size that is a multiple of 32"
            )));
        }
        let w = nf
            .read_tensor_f32(name)
            .map_err(|e| RuntimeError::Format(e.to_string()))?;
        if w.len() != elems {
            return Err(RuntimeError::Format(format!(
                "'{name}' decoded to the wrong length"
            )));
        }
        // Block-major layout (see `axpy_q8_0_block_major`): for each 32-output block, every input's 32 weights.
        let out_blocks = out_dim / GATE_BLOCK;
        let mut data = Vec::with_capacity(in_dim * out_blocks * 34);
        let mut chunk = vec![0.0f32; GATE_BLOCK];
        for b in 0..out_blocks {
            for i in 0..in_dim {
                for (j, c) in chunk.iter_mut().enumerate() {
                    *c = w[(b * GATE_BLOCK + j) * in_dim + i];
                }
                data.extend_from_slice(
                    &nexus_ollama::quantize_q8_0(&chunk)
                        .map_err(|e| RuntimeError::Format(e.to_string()))?,
                );
            }
        }
        Ok(Self {
            in_dim,
            out_dim,
            data,
        })
    }

    /// Heap bytes held by this copy.
    /// Bytes a copy of tensor `name` would take (34 bytes per 32 weights), or `None` when no copy can be built
    /// (missing or non-2D tensor, output size not a multiple of 32, too many elements). Reads only the tensor's shape.
    pub fn planned_bytes(nf: &NexusFile, name: &str) -> Option<usize> {
        let entry = nf.tensor_entry(name)?;
        if entry.shape.len() != 2 {
            return None;
        }
        let (out_dim, in_dim) = (entry.shape[0], entry.shape[1]);
        let elems = out_dim
            .checked_mul(in_dim)
            .filter(|&e| e <= MAX_INPUT_MAJOR_ELEMS)?;
        if out_dim == 0 || in_dim == 0 || out_dim % GATE_BLOCK != 0 {
            return None;
        }
        Some(elems / GATE_BLOCK * 34)
    }

    pub fn bytes(&self) -> usize {
        self.data.len()
    }

    /// `out = W * x` using only the rows listed in `idx` (the non-zero inputs), split over up to `threads`.
    ///
    /// # Security
    /// Lengths are checked by the kernel; each thread writes a disjoint output range (CWE-125, CWE-362).
    pub fn matvec_sparse(
        &self,
        x: &[f32],
        idx: &[u32],
        out: &mut [f32],
        threads: usize,
    ) -> Result<()> {
        if out.len() != self.out_dim {
            return Err(RuntimeError::Format(
                "input-major output length mismatch".into(),
            ));
        }
        let blocks = self.out_dim / GATE_BLOCK;
        let threads = threads.clamp(1, crate::MATVEC_MAX_THREADS).min(blocks);
        let per = blocks.div_ceil(threads);
        let run = |lo: usize, chunk: &mut [f32]| -> Result<()> {
            let hi = lo + chunk.len() / GATE_BLOCK;
            nexus_ternary_kernels::axpy_q8_0_block_major(
                self.in_dim,
                self.out_dim,
                &self.data,
                x,
                idx,
                lo,
                hi,
                chunk,
            )
            .map_err(|e| RuntimeError::Format(format!("input-major matvec: {e}")))
        };
        if threads == 1 {
            return run(0, out);
        }
        // NNS-10: disjoint output chunks on the persistent matvec pool (same kernel per chunk, same numbers).
        let items: Vec<(usize, &mut [f32])> =
            out.chunks_mut(per * GATE_BLOCK).enumerate().collect();
        crate::matvec_pool::run_shards(items, |(t, chunk)| run(t * per, chunk))
    }
}

/// Zeroes every block of `x` that is not in `active` (ascending), so any path that still reads the full vector
/// (adapters, GPU offload, ternary fallback) computes exactly what the block-masked kernel computes.
pub fn zero_inactive(x: &mut [f32], active: &[u32]) {
    let mut it = active.iter().peekable();
    for (b, blk) in x.as_chunks_mut::<GATE_BLOCK>().0.iter_mut().enumerate() {
        if it.peek().is_some_and(|&&a| a as usize == b) {
            it.next();
        } else {
            blk.fill(0.0);
        }
    }
}

// ---------------------------------------------------------------------------------------------------------
// Counters and the NNS-0 profile histogram (process-wide; block counts only, never activation values).
// ---------------------------------------------------------------------------------------------------------

static GATED_CALLS: AtomicU64 = AtomicU64::new(0);
static BLOCKS_TOTAL: AtomicU64 = AtomicU64::new(0);
static BLOCKS_SKIPPED: AtomicU64 = AtomicU64::new(0);
static ELEMENTS_TOTAL: AtomicU64 = AtomicU64::new(0);
static ELEMENTS_ZEROED: AtomicU64 = AtomicU64::new(0);

/// Upper edges of the profile bins, as a fraction of the mean block energy of the same vector.
pub const PROFILE_EDGES: [f32; 8] = [0.01, 0.03, 0.1, 0.2, 0.3, 0.5, 1.0, 2.0];
static PROFILE_BINS: [AtomicU64; 9] = [const { AtomicU64::new(0) }; 9];

/// Snapshot of the gate counters and the energy histogram.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct GateStats {
    /// FFN calls where the gate skipped at least one block.
    pub gated_calls: u64,
    /// Blocks considered in those calls.
    pub blocks_total: u64,
    /// Blocks skipped in those calls.
    pub blocks_skipped: u64,
    /// Elements considered by the element-level measurement mode.
    pub elements_total: u64,
    /// Elements it zeroed.
    pub elements_zeroed: u64,
    /// `PROFILE_EDGES.len() + 1` counts: blocks whose energy / mean energy fell under each edge (last = above).
    pub profile_bins: Vec<u64>,
}

/// Records the per-block energy distribution of one FFN intermediate (NNS-0 profiler).
pub fn record_profile(x: &[f32]) {
    if x.is_empty() || !x.len().is_multiple_of(GATE_BLOCK) {
        return;
    }
    let energy: Vec<f32> = x
        .as_chunks::<GATE_BLOCK>()
        .0
        .iter()
        .map(|b| b.iter().map(|v| v * v).sum())
        .collect();
    let mean = energy.iter().sum::<f32>() / energy.len() as f32;
    if !(mean > 0.0 && mean.is_finite()) {
        return;
    }
    for e in energy {
        let r = e / mean;
        let bin = PROFILE_EDGES
            .iter()
            .position(|&edge| r < edge)
            .unwrap_or(PROFILE_EDGES.len());
        PROFILE_BINS[bin].fetch_add(1, Ordering::Relaxed);
    }
}

/// Current counters (see [`GateStats`]).
pub fn stats() -> GateStats {
    GateStats {
        gated_calls: GATED_CALLS.load(Ordering::Relaxed),
        blocks_total: BLOCKS_TOTAL.load(Ordering::Relaxed),
        blocks_skipped: BLOCKS_SKIPPED.load(Ordering::Relaxed),
        elements_total: ELEMENTS_TOTAL.load(Ordering::Relaxed),
        elements_zeroed: ELEMENTS_ZEROED.load(Ordering::Relaxed),
        profile_bins: PROFILE_BINS
            .iter()
            .map(|b| b.load(Ordering::Relaxed))
            .collect(),
    }
}

/// Resets every counter (tests and measurement runs).
pub fn reset_stats() {
    GATED_CALLS.store(0, Ordering::Relaxed);
    BLOCKS_TOTAL.store(0, Ordering::Relaxed);
    BLOCKS_SKIPPED.store(0, Ordering::Relaxed);
    ELEMENTS_TOTAL.store(0, Ordering::Relaxed);
    ELEMENTS_ZEROED.store(0, Ordering::Relaxed);
    for b in &PROFILE_BINS {
        b.store(0, Ordering::Relaxed);
    }
}

// ---------------------------------------------------------------------------------------------------------
// Block-masked matvec over a `.nexus` tensor.
// ---------------------------------------------------------------------------------------------------------

/// `out = W[tensor] * x`, reading only the `active` 32-wide input blocks of each weight row. Rows are split
/// over up to `threads` scoped threads for large tensors.
///
/// Returns `Ok(false)` without writing when the tensor's encoding has no block-masked kernel (ternary): the
/// caller then runs the dense kernel on the zeroed input, which gives the same result.
///
/// # Errors
/// Missing tensor, non-2D shape, or length mismatch.
///
/// # Security
/// Shape and lengths are checked before slicing (CWE-125, CWE-190); every shard writes a disjoint `out` range
/// (CWE-362); `threads` is clamped to `1..=MATVEC_MAX_THREADS` (CWE-400).
pub fn matvec_tensor_active_blocks(
    nf: &NexusFile,
    tensor_name: &str,
    x: &[f32],
    active: &[u32],
    out: &mut [f32],
    threads: usize,
) -> Result<bool> {
    let entry = nf.tensor_entry(tensor_name).ok_or_else(|| {
        RuntimeError::Format(format!("tensor '{tensor_name}' not found in .nexus file"))
    })?;
    if entry.shape.len() != 2 {
        return Err(RuntimeError::Format(format!(
            "matvec tensor '{tensor_name}' must be 2D"
        )));
    }
    let (rows, cols) = (entry.shape[0], entry.shape[1]);
    if x.len() != cols || out.len() != rows {
        return Err(RuntimeError::Format(format!(
            "gated matvec shape mismatch for '{tensor_name}': W=[{rows},{cols}], x={}, out={}",
            x.len(),
            out.len()
        )));
    }
    // Bytes per weight row for each encoding with a block-masked kernel.
    let row_bytes = match entry.dtype {
        NexusTensorDtype::Q8_0 => cols / GATE_BLOCK * 34,
        NexusTensorDtype::Q4_0 => cols / GATE_BLOCK * 18,
        NexusTensorDtype::F16 => cols * 2,
        NexusTensorDtype::F32 => cols * 4,
        // NFL-2 K-quant / BF16 tensors have no block-masked kernel: the caller runs the plain matvec.
        NexusTensorDtype::Ternary2BitGrouped
        | NexusTensorDtype::Q4_K
        | NexusTensorDtype::Q5_K
        | NexusTensorDtype::Q6_K
        | NexusTensorDtype::BF16
        | NexusTensorDtype::LowBit(_) => return Ok(false),
    };
    let data = nf.tensor_bytes(entry)?;
    let need = rows
        .checked_mul(row_bytes)
        .ok_or_else(|| RuntimeError::Format("gated matvec size overflow".into()))?;
    if data.len() < need || cols % GATE_BLOCK != 0 {
        return Err(RuntimeError::Format(format!(
            "gated matvec: tensor '{tensor_name}' has {} bytes, needs {need} and cols % 32 == 0",
            data.len()
        )));
    }
    let dtype = entry.dtype;
    let run = |r0: usize, chunk: &mut [f32]| -> Result<()> {
        let n = chunk.len();
        let d = &data[r0 * row_bytes..(r0 + n) * row_bytes];
        let res = match dtype {
            NexusTensorDtype::Q8_0 => matvec_q8_0_active_blocks(n, cols, d, x, active, chunk),
            NexusTensorDtype::Q4_0 => matvec_q4_0_active_blocks(n, cols, d, x, active, chunk),
            NexusTensorDtype::F16 => matvec_f16_active_blocks(n, cols, d, x, active, chunk),
            NexusTensorDtype::F32 => {
                let w = bytemuck::try_cast_slice::<u8, f32>(d).map_err(|_| {
                    RuntimeError::Format("misaligned F32 tensor for gated matvec".into())
                })?;
                matvec_f32_active_blocks(n, cols, w, x, active, chunk)
            }
            NexusTensorDtype::Ternary2BitGrouped
            | NexusTensorDtype::Q4_K
            | NexusTensorDtype::Q5_K
            | NexusTensorDtype::Q6_K
            | NexusTensorDtype::BF16
            | NexusTensorDtype::LowBit(_) => unreachable!("handled above"),
        };
        res.map_err(|e| RuntimeError::Format(format!("gated matvec '{tensor_name}': {e}")))
    };
    let threads = threads.clamp(1, crate::MATVEC_MAX_THREADS);
    if threads == 1 || rows < 2 * threads {
        run(0, out)?;
        return Ok(true);
    }
    let per = rows.div_ceil(threads);
    // NNS-10: disjoint output chunks on the persistent matvec pool (same kernel per chunk, same numbers).
    let items: Vec<(usize, &mut [f32])> = out.chunks_mut(per).enumerate().collect();
    crate::matvec_pool::run_shards(items, |(i, chunk)| run(i * per, chunk))?;
    Ok(true)
}

// -----------------------------------------------------------------------------
// NNS-3: adaptive expert count. After the router picks its top-k experts, keep only the strongest ones that together
// hold `mass` of the selected router weight; the rest are skipped for this token. Off by default (NNS-SR-1).
// -----------------------------------------------------------------------------

/// Smallest expert mass accepted: below it most tokens would run a single expert, which no model was trained for.
pub const MIN_EXPERT_MASS: f32 = 0.5;

/// Parses an expert-mass setting: `off` / empty = `None`; `mass=<f>` with `f` in [`MIN_EXPERT_MASS`]..=1.
///
/// # Errors
/// Any other text, a non-finite number or a value out of range (NNS-SR-2: refused, never clamped; CWE-20).
pub fn parse_expert_mass(text: &str) -> Result<Option<f32>> {
    let t = text.trim();
    if t.len() > 32 {
        return Err(RuntimeError::InvalidInput(
            "expert setting is too long".into(),
        ));
    }
    if t.is_empty() || t.eq_ignore_ascii_case("off") {
        return Ok(None);
    }
    let v = t
        .strip_prefix("mass=")
        .ok_or_else(|| RuntimeError::InvalidInput("expert setting must be off or mass=<f>".into()))?
        .parse::<f32>()
        .map_err(|_| RuntimeError::InvalidInput("expert mass is not a number".into()))?;
    if v.is_finite() && (MIN_EXPERT_MASS..=1.0).contains(&v) {
        Ok(Some(v))
    } else {
        Err(RuntimeError::InvalidInput(format!(
            "expert mass must be between {MIN_EXPERT_MASS} and 1"
        )))
    }
}

/// `NEXUS_NNS_EXPERTS` at model load: an invalid value prints one warning and leaves the setting off (fail safe).
pub fn expert_mass_from_env() -> Option<f32> {
    match std::env::var("NEXUS_NNS_EXPERTS") {
        Ok(v) => parse_expert_mass(&v).unwrap_or_else(|e| {
            eprintln!("[nexus-runtime] NEXUS_NNS_EXPERTS ignored, all routed experts run: {e}");
            None
        }),
        Err(_) => None,
    }
}

/// Keeps the strongest experts of `selected` (router weight, any order) until their weights reach `mass` of the
/// total selected weight; always keeps at least one. The kept weights are not renormalised, so the layer output is
/// the full top-k output minus the skipped experts' contributions. Returns how many experts were dropped.
pub fn trim_experts(selected: &mut Vec<(usize, f32)>, mass: f32) -> usize {
    let total: f32 = selected.iter().map(|e| e.1.max(0.0)).sum();
    if selected.len() <= 1 || !(total > 0.0 && total.is_finite()) || mass >= 1.0 {
        return 0;
    }
    selected.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
    let (mut acc, mut keep) = (0.0f32, 0usize);
    for e in selected.iter() {
        acc += e.1.max(0.0);
        keep += 1;
        if acc >= mass * total {
            break;
        }
    }
    let dropped = selected.len() - keep;
    selected.truncate(keep);
    dropped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_accepts_the_grammar_and_refuses_everything_else() {
        assert_eq!(ActivationGate::parse_mode("off").unwrap(), GateMode::Off);
        assert_eq!(
            ActivationGate::parse_mode(" keep=0.5 ").unwrap(),
            GateMode::Keep(0.5)
        );
        assert_eq!(
            ActivationGate::parse_mode("TAU=0.25").unwrap(),
            GateMode::Threshold(0.25)
        );
        assert_eq!(
            ActivationGate::parse_mode("ekeep=0.5").unwrap(),
            GateMode::KeepElements(0.5)
        );
        // SECURITY tests (CWE-20, NNS-SR-2): out of range, non-finite, unknown keys, junk, oversized.
        for bad in [
            "keep=0",
            "keep=1.5",
            "ekeep=0.01",
            "keep=nan",
            "tau=-1",
            "tau=9",
            "tau=inf",
            "speed=1",
            "keep",
            "x".repeat(40).as_str(),
        ] {
            assert!(
                ActivationGate::parse_mode(bad).is_err(),
                "{bad} must be refused"
            );
        }
    }

    #[test]
    fn a_start_setting_that_would_do_nothing_is_refused() {
        // `tpred` parses (tests train predictors and set it), but a freshly loaded model has none to use.
        assert_eq!(
            ActivationGate::parse_mode("tpred=0.5").unwrap(),
            GateMode::TrainedPredict(0.5)
        );
        let e = ActivationGate::parse_start_mode("tpred=0.5").unwrap_err();
        assert!(e.to_string().contains("no trained predictors"), "{e}");
        assert_eq!(
            ActivationGate::parse_start_mode("sffn=0.5").unwrap(),
            GateMode::SparseFfn(0.5)
        );
        assert!(ActivationGate::parse_start_mode("keep=7").is_err());
    }

    #[test]
    fn only_the_input_major_settings_use_weight_copies() {
        let uses = |text: &str| {
            ActivationGate {
                mode: ActivationGate::parse_mode(text).unwrap(),
                profile: false,
            }
            .uses_weight_copies()
        };
        for on in [
            "sdown=1", "sffn=1", "profile", "pred=1", "lpred=1", "tpred=1",
        ] {
            assert!(uses(on), "{on}");
        }
        for off in ["off", "keep=1", "tau=1", "ekeep=1"] {
            assert!(!uses(off), "{off}");
        }
    }

    #[test]
    fn keep_selects_the_strongest_blocks_in_ascending_order() {
        let mut x = vec![0.0f32; 32 * 4];
        x[0] = 1.0; // block 0 weak
        x[32] = 5.0; // block 1 strongest
        x[64] = 0.1; // block 2 weakest
        x[96] = 3.0; // block 3 second
        let g = ActivationGate {
            mode: GateMode::Keep(0.5),
            profile: false,
        };
        let mut active = Vec::new();
        assert!(g.select(&x, &mut active));
        assert_eq!(active, vec![1, 3]);
        zero_inactive(&mut x, &active);
        assert_eq!((x[0], x[32], x[64], x[96]), (0.0, 5.0, 0.0, 3.0));
    }

    #[test]
    fn threshold_keeps_at_least_one_block_and_reports_dense_when_nothing_is_skipped() {
        let x = vec![1.0f32; 64];
        let mut active = Vec::new();
        let g = ActivationGate {
            mode: GateMode::Threshold(0.5),
            profile: false,
        };
        assert!(
            !g.select(&x, &mut active),
            "equal blocks all pass: dense path"
        );
        let g = ActivationGate {
            mode: GateMode::Threshold(4.0),
            profile: false,
        };
        let mut y = vec![0.0f32; 64];
        y[40] = 1.0;
        assert!(g.select(&y, &mut active));
        assert_eq!(active, vec![1]);
        let off = ActivationGate::default();
        assert!(!off.select(&y, &mut active) && active.is_empty());
    }

    #[test]
    fn element_mode_keeps_the_largest_magnitudes() {
        let g = ActivationGate {
            mode: GateMode::KeepElements(0.5),
            profile: false,
        };
        let mut x = vec![0.1f32, -4.0, 0.2, 3.0];
        assert_eq!(apply_elements(&g, &mut x), 2);
        assert_eq!(x, vec![0.0, -4.0, 0.0, 3.0]);
        let mut active = Vec::new();
        assert!(
            !g.select(&x, &mut active),
            "element mode never uses the block kernel"
        );
    }

    #[test]
    fn sparse_modes_parse_and_report_their_keep_fractions() {
        let d = ActivationGate {
            mode: ActivationGate::parse_mode("sdown=0.5").unwrap(),
            profile: false,
        };
        assert_eq!(
            (d.sparse_down_keep(), d.sparse_in_keep()),
            (Some(0.5), None)
        );
        let f = ActivationGate {
            mode: ActivationGate::parse_mode("sffn=0.6").unwrap(),
            profile: false,
        };
        assert_eq!(
            (f.sparse_down_keep(), f.sparse_in_keep()),
            (Some(0.6), Some(0.6))
        );
        assert!(ActivationGate::parse_mode("sffn=0").is_err());
        let mut x = vec![0.5f32, -3.0, 0.1, 2.0, 0.0, 1.0];
        let mut kept = Vec::new();
        sparsify_top(&mut x, 0.5, Some(&mut kept));
        assert_eq!(kept, vec![1, 3, 5]);
        assert_eq!(x, vec![0.0, -3.0, 0.0, 2.0, 0.0, 1.0]);
    }

    #[test]
    fn needed_keep_and_profile_validation() {
        assert_eq!(needed_keep(&[3.0, 4.0, 0.0, 0.0], 0.0), 0.5);
        assert_eq!(needed_keep(&[3.0, 4.0, 0.0, 0.0], 0.5), 0.25); // 16 of 25 >= 12.5
        assert_eq!(needed_keep(&[], 0.1), 1.0);
        let p = GateProfile::from_samples(
            0.05,
            0.9,
            3,
            &[(0, vec![0.2, 0.4, 0.6], vec![0.5, 0.5, 0.9])],
        );
        let back = GateProfile::from_json(&serde_json::to_string(&p).unwrap()).unwrap();
        assert_eq!(back, p);
        assert_eq!(p.keeps(0).unwrap().in_keep, 0.6);
        // SECURITY tests (CWE-20, CWE-915): bad version, unknown key, out-of-range, repeated layer.
        for bad in [
            r#"{"version":2,"eps":0.1,"percentile":0.9,"tokens":1,"layers":[]}"#,
            r#"{"version":1,"eps":0.1,"percentile":0.9,"tokens":1,"layers":[],"x":1}"#,
            r#"{"version":1,"eps":0.1,"percentile":0.9,"tokens":1,"layers":[{"index":0,"in_keep":0.0,"down_keep":1}]}"#,
            r#"{"version":1,"eps":0.1,"percentile":0.9,"tokens":1,"layers":[{"index":0,"in_keep":1,"down_keep":1},{"index":0,"in_keep":1,"down_keep":1}]}"#,
        ] {
            assert!(GateProfile::from_json(bad).is_err(), "{bad}");
        }
        assert_eq!(
            ActivationGate::parse_mode("profile").unwrap(),
            GateMode::Profile
        );
    }

    #[test]
    fn profile_counts_every_block() {
        let before: u64 = stats().profile_bins.iter().sum();
        record_profile(&[1.0f32; 96]);
        let after: u64 = stats().profile_bins.iter().sum();
        assert!(after >= before + 3);
    }

    #[test]
    fn expert_mass_parsing_is_strict() {
        assert_eq!(parse_expert_mass("off").unwrap(), None);
        assert_eq!(parse_expert_mass("").unwrap(), None);
        assert_eq!(parse_expert_mass("mass=0.8").unwrap(), Some(0.8));
        for bad in [
            "mass=0.4", "mass=1.1", "mass=NaN", "mass=inf", "0.8", "keep=0.8", "mass=",
        ] {
            assert!(parse_expert_mass(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn trim_experts_keeps_the_strongest_until_the_mass_is_reached() {
        let mut s = vec![(3, 0.1f32), (1, 0.5), (7, 0.3), (2, 0.1)];
        assert_eq!(trim_experts(&mut s, 0.8), 2);
        assert_eq!(s, vec![(1, 0.5), (7, 0.3)]);
        let mut s = vec![(3, 0.1f32), (1, 0.5)];
        assert_eq!(trim_experts(&mut s, 1.0), 0, "full mass keeps every expert");
        let mut s = vec![(1, 0.9f32), (2, 0.1)];
        assert_eq!(trim_experts(&mut s, 0.5), 1);
        assert_eq!(s.len(), 1, "at least one expert stays");
        let mut s = vec![(1, 0.0f32), (2, 0.0)];
        assert_eq!(trim_experts(&mut s, 0.5), 0, "no usable weights: unchanged");
    }
}
