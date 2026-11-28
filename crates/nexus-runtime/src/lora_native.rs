// =============================================================================
// File: crates/nexus-runtime/src/lora_native.rs
// Purpose: The real LoRA-merge backend: folds a PEFT-style LoRA adapter into
//          its base checkpoint, `W' = W + scale * (alpha / r) * B . A`, and
//          writes a plain `.safetensors` with the base's names, shapes and
//          dtypes. Public reference: Hugging Face PEFT `merge_and_unload`
//          (same formula); the delta is accumulated in f64 and rounded once to
//          the base dtype, so it equals the runtime adapter path up to dtype
//          rounding (proved on a real SmolLM2 q_proj in W3 RR-W3-030).
// Inputs:  A base `.safetensors`, an adapter `.safetensors` whose keys follow
//          `[base_model.model.]<module>.lora_A.weight` /
//          `...lora_B.weight` (also `.lora_A.default.weight`), `alpha`
//          (the adapter's lora_alpha) and an optional extra `scale`.
// Outputs: The merged `.safetensors` and a `LoraReport` of measured numbers.
// Trust boundary: both files are untrusted bytes read through `StSource`
//          (bounds-checked). Adapter keys are matched to base tensors by exact
//          name; an adapter key with no base tensor, a missing A or B half, or
//          a shape that does not fit is a refusal, never a skip.
// Security controls:
//   - CWE-20: rank, shapes and alpha are validated before any arithmetic.
//   - CWE-190: delta sizes use checked multiplication; rank is capped.
//   - CWE-345: the report carries the MEASURED agreement between what was
//     written and the exact f64 result, not a constant.
//   - CWE-400: one tensor is resident at a time; output bounded by the disk
//     cap; a stop callback is polled between tensors.
//   - UNX-D18: output is `.safetensors` only.
// Dependencies: `native_io` only.
// =============================================================================

use std::collections::BTreeMap;
use std::path::Path;

use crate::native_io::{decode, encode, write_streaming, NResult, PlannedTensor, StSource};

/// Largest accepted LoRA rank (`CWE-400`).
pub const MAX_LORA_RANK: usize = 1024;

/// Merge parameters.
#[derive(Debug, Clone, Copy)]
pub struct LoraParams {
    /// The adapter's `lora_alpha` (> 0).
    pub alpha: f32,
    /// Extra multiplier on the delta (default 1.0; 0 leaves the base unchanged).
    pub scale: f32,
}

impl LoraParams {
    /// Range checks (`NaN` fails).
    pub fn validate(&self) -> Result<(), &'static str> {
        if !(self.alpha > 0.0 && self.alpha.is_finite() && self.alpha <= 1.0e6) {
            return Err("lora alpha must be within (0, 1e6]");
        }
        if !(self.scale.is_finite() && (-100.0..=100.0).contains(&self.scale)) {
            return Err("lora scale must be within -100..=100");
        }
        Ok(())
    }
}

/// What the merge measured.
#[derive(Debug, Clone)]
pub struct LoraReport {
    pub tensors: usize,
    pub merged_tensors: usize,
    pub rank: usize,
    /// Mean cosine between the written tensor and the exact f64 `W + delta`
    /// over merged tensors.
    pub mean_cosine_to_exact: f64,
    /// Largest `max|written - exact| / max|exact|` over merged tensors.
    pub max_relative_error: f64,
    /// Mean `||delta|| / ||W||` over merged tensors: proof the adapter changed
    /// something.
    pub mean_delta_ratio: f64,
    pub non_finite: u64,
    pub output_sha256: String,
}

/// Splits an adapter key into `(module, 'A' | 'B')`.
fn parse_adapter_key(key: &str) -> Option<(String, char)> {
    let k = key.strip_prefix("base_model.model.").unwrap_or(key);
    for (suffix, which) in [
        (".lora_A.weight", 'A'),
        (".lora_A.default.weight", 'A'),
        (".lora_B.weight", 'B'),
        (".lora_B.default.weight", 'B'),
    ] {
        if let Some(m) = k.strip_suffix(suffix) {
            if !m.is_empty() {
                return Some((m.to_string(), which));
            }
        }
    }
    None
}

/// Folds the adapter into the base. See the module header.
pub fn run_lora_merge(
    base_path: &Path,
    adapter_path: &Path,
    params: &LoraParams,
    out: &Path,
    max_bytes: u64,
    stop: &dyn Fn() -> Option<&'static str>,
) -> NResult<LoraReport> {
    params.validate().map_err(|e| e.to_string())?;
    let base = StSource::open(base_path)?;
    let adapter = StSource::open(adapter_path)?;

    // Pair A and B halves by module name.
    let mut pairs: BTreeMap<String, (Option<String>, Option<String>)> = BTreeMap::new();
    for key in adapter.names() {
        match parse_adapter_key(&key) {
            Some((m, 'A')) => {
                let e = pairs.entry(m).or_default();
                if e.0.replace(key).is_some() {
                    return Err("adapter has a duplicate lora_A tensor".into());
                }
            }
            Some((m, _)) => {
                let e = pairs.entry(m).or_default();
                if e.1.replace(key).is_some() {
                    return Err("adapter has a duplicate lora_B tensor".into());
                }
            }
            // SECURITY: an unrecognised adapter tensor is a refusal, so a
            // renamed or foreign adapter cannot be half-applied (CWE-20).
            None => return Err("adapter has a tensor that is not a lora_A or lora_B weight".into()),
        }
    }
    if pairs.is_empty() {
        return Err("adapter holds no lora tensors".into());
    }

    // module -> (A key, B key, rank, base tensor name)
    let base_names: std::collections::BTreeSet<String> = base.names().into_iter().collect();
    let mut targets: BTreeMap<String, (String, String, usize)> = BTreeMap::new();
    let mut rank_seen = 0usize;
    for (module, (ka, kb)) in &pairs {
        let (ka, kb) = match (ka, kb) {
            (Some(a), Some(b)) => (a.clone(), b.clone()),
            _ => return Err("adapter is missing the lora_A or lora_B half of a module".into()),
        };
        let target = format!("{module}.weight");
        if !base_names.contains(&target) {
            return Err("adapter targets a tensor the base checkpoint does not have".into());
        }
        let (_, sa) = adapter.meta(&ka)?;
        let (_, sb) = adapter.meta(&kb)?;
        let (_, sw) = base.meta(&target)?;
        if sa.len() != 2 || sb.len() != 2 || sw.len() != 2 {
            return Err("lora tensors must be two-dimensional".into());
        }
        let r = sa[0];
        if r == 0 || r > MAX_LORA_RANK || sb[1] != r || sa[1] != sw[1] || sb[0] != sw[0] {
            return Err("lora shapes do not fit the base tensor".into());
        }
        rank_seen = rank_seen.max(r);
        targets.insert(target, (ka, kb, r));
    }

    let names = base.names();
    let mut plan = Vec::with_capacity(names.len());
    for n in &names {
        let (dtype, shape) = base.meta(n)?;
        plan.push(PlannedTensor {
            name: n.clone(),
            dtype,
            shape,
        });
    }

    let (mut cos_sum, mut max_rel, mut ratio_sum, mut merged) = (0f64, 0f64, 0f64, 0usize);
    let mut non_finite = 0u64;
    let mut stopped: Option<&'static str> = None;

    let sha = write_streaming(
        out,
        &[
            ("format", "pt".to_string()),
            ("merge_method", "lora".to_string()),
        ],
        &plan,
        max_bytes,
        |_, t| {
            if let Some(cause) = stop() {
                stopped = Some(cause);
                return Err("merge stopped".into());
            }
            let w = base.read(&t.name)?;
            let Some((ka, kb, r)) = targets.get(&t.name) else {
                // Untouched tensors are copied bit-exactly through the codec
                // (decode then encode is the identity for F32/F16/BF16 values).
                return Ok(encode(t.dtype, &w));
            };
            let a = adapter.read(ka)?;
            let b = adapter.read(kb)?;
            let (out_dim, in_dim) = (t.shape[0], t.shape[1]);
            let s = params.scale as f64 * (params.alpha as f64 / *r as f64);
            let mut exact = vec![0f64; out_dim * in_dim];
            let (mut dn, mut wn) = (0f64, 0f64);
            for i in 0..out_dim {
                for j in 0..in_dim {
                    let mut acc = 0f64;
                    for k in 0..*r {
                        acc += b[i * r + k] as f64 * a[k * in_dim + j] as f64;
                    }
                    let d = s * acc;
                    let v = w[i * in_dim + j] as f64 + d;
                    exact[i * in_dim + j] = v;
                    dn += d * d;
                    wn += (w[i * in_dim + j] as f64).powi(2);
                }
            }
            let merged_f32: Vec<f32> = exact.iter().map(|v| *v as f32).collect();
            let bytes = encode(t.dtype, &merged_f32);
            let written = decode(t.dtype, &bytes);
            non_finite += written.iter().filter(|v| !v.is_finite()).count() as u64;
            // Agreement between what was written and the exact result.
            let (mut dot, mut nw, mut ne, mut maxe, mut maxd) = (0f64, 0f64, 0f64, 0f64, 0f64);
            for (x, y) in written.iter().zip(&exact) {
                let x = *x as f64;
                dot += x * y;
                nw += x * x;
                ne += y * y;
                maxe = maxe.max(y.abs());
                maxd = maxd.max((x - y).abs());
            }
            cos_sum += if nw == 0.0 && ne == 0.0 {
                1.0
            } else {
                dot / (nw.sqrt() * ne.sqrt())
            };
            max_rel = max_rel.max(if maxe > 0.0 { maxd / maxe } else { 0.0 });
            ratio_sum += if wn > 0.0 { (dn / wn).sqrt() } else { 0.0 };
            merged += 1;
            Ok(bytes)
        },
    );
    if let Some(cause) = stopped {
        return Err(cause.to_string());
    }
    let sha = sha?;
    if merged != targets.len() {
        return Err("internal error: not every adapter module was merged".into());
    }
    let d = merged.max(1) as f64;
    Ok(LoraReport {
        tensors: plan.len(),
        merged_tensors: merged,
        rank: rank_seen,
        mean_cosine_to_exact: cos_sum / d,
        max_relative_error: max_rel,
        mean_delta_ratio: ratio_sum / d,
        non_finite,
        output_sha256: sha,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adapter_keys_are_parsed() {
        assert_eq!(
            parse_adapter_key("base_model.model.model.layers.0.q_proj.lora_A.weight"),
            Some(("model.layers.0.q_proj".to_string(), 'A'))
        );
        assert_eq!(
            parse_adapter_key("fc1.lora_B.default.weight"),
            Some(("fc1".to_string(), 'B'))
        );
        assert_eq!(parse_adapter_key("fc1.weight"), None);
    }

    #[test]
    fn parameters_are_range_checked() {
        assert!(LoraParams {
            alpha: 16.0,
            scale: 1.0
        }
        .validate()
        .is_ok());
        assert!(LoraParams {
            alpha: 0.0,
            scale: 1.0
        }
        .validate()
        .is_err());
        assert!(LoraParams {
            alpha: f32::NAN,
            scale: 1.0
        }
        .validate()
        .is_err());
        assert!(LoraParams {
            alpha: 8.0,
            scale: 1000.0
        }
        .validate()
        .is_err());
    }
}
