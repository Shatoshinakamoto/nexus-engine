//! File: crates/nexus-runtime/src/category_adapters.rs
//!
//! Purpose: DBA-9 (per-category LoRA adapters) & DBA-10 (research-cache learning
//!          exported as signed `.nxu` deltas).
//!
//! How:     Each category in `nexus-catdb` can bind a lightweight rank-r LoRA
//!          delta `(A, B)` trained on category-specific `(x, target)` pairs so a
//!          small base model specializes per routed category without modifying
//!          base weights. Research-cache passages (URL-normalized and deduplicated
//!          via `nexus_catdb::research`) can be distilled into `.nxu` signed
//!          updates via `crate::nxu::build_update` and verified fail-closed via
//!          `crate::nxu::verify`.
//!
//! Security controls:
//!   - CWE-20: category names are allow-listed (`[a-zA-Z0-9._-]`, 1..=64 chars).
//!   - CWE-918 / CWE-522: URL normalization delegates to `nexus_catdb::research::normalize_url`
//!     (no network fetch here; credentialed URLs refused).
//!   - CWE-345: `.nxu` updates are signed with Ed25519 and verified against the
//!     exact `BaseView` before activation.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::media_signing::SigningKey;
use crate::native_io::Dt;
use crate::nxu::{
    self, sha256_hex, AdapterTensor, BaseRef, BaseView, SignRequest, Stats, VerifyPolicy,
};

/// Maximum category name length.
pub const MAX_CATEGORY_LEN: usize = 64;
/// Maximum LoRA rank accepted for category adapters.
pub const MAX_CATEGORY_RANK: usize = 64;

/// Validates a category identifier (`[a-zA-Z0-9._-]`, 1..=64 chars).
pub fn validate_category_name(category: &str) -> Result<(), String> {
    if category.is_empty() || category.len() > MAX_CATEGORY_LEN {
        return Err(format!(
            "category name length out of range (1..={MAX_CATEGORY_LEN})"
        ));
    }
    if !category
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(format!(
            "category '{category}' contains disallowed characters"
        ));
    }
    Ok(())
}

/// Before/after evaluation metrics on a category eval set (`DBA-9` / `DBA-10`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CategoryEvalReport {
    pub category: String,
    pub samples: usize,
    pub steps: usize,
    pub before_mse: f64,
    pub after_mse: f64,
    pub before_cosine: f64,
    pub after_cosine: f64,
}

impl CategoryEvalReport {
    /// True when the category adapter measurably reduced MSE and preserved or improved cosine similarity.
    pub fn improved(&self) -> bool {
        self.after_mse < self.before_mse && (self.after_cosine + 1e-3 >= self.before_cosine)
    }
}

/// A rank-`r` LoRA delta (`W_eff(x) = W_base(x) + (alpha / r) * B * (A * x)`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CategoryLoRaDelta {
    pub category: String,
    pub target_weight: String,
    pub in_dim: usize,
    pub out_dim: usize,
    pub rank: usize,
    pub alpha: f32,
    /// `[rank, in_dim]` row-major.
    pub a: Vec<f32>,
    /// `[out_dim, rank]` row-major.
    pub b: Vec<f32>,
}

impl CategoryLoRaDelta {
    /// Computes `(alpha / rank) * B * (A * x)` for a single `in_dim` vector `x`.
    pub fn apply(&self, x: &[f32]) -> Result<Vec<f32>, String> {
        if x.len() != self.in_dim {
            return Err(format!(
                "input dim mismatch: expected {}, got {}",
                self.in_dim,
                x.len()
            ));
        }
        let scale = self.alpha / (self.rank.max(1) as f32);
        let mut h = vec![0.0f32; self.rank];
        for r in 0..self.rank {
            let mut acc = 0.0f32;
            let row = &self.a[r * self.in_dim..(r + 1) * self.in_dim];
            for (w, xv) in row.iter().zip(x.iter()) {
                acc += w * xv;
            }
            h[r] = acc;
        }
        let mut out = vec![0.0f32; self.out_dim];
        for o in 0..self.out_dim {
            let mut acc = 0.0f32;
            let row = &self.b[o * self.rank..(o + 1) * self.rank];
            for (w, hv) in row.iter().zip(h.iter()) {
                acc += w * hv;
            }
            out[o] = scale * acc;
        }
        Ok(out)
    }

    /// Exports this LoRA delta as `.nxu` `AdapterTensor`s (`<stem>.lora_A.weight`, `<stem>.lora_B.weight`).
    pub fn to_adapter_tensors(&self) -> Vec<AdapterTensor> {
        let stem = self
            .target_weight
            .strip_suffix(".weight")
            .unwrap_or(&self.target_weight);
        vec![
            AdapterTensor {
                name: format!("{stem}.lora_A.weight"),
                dtype: Dt::F32,
                shape: vec![self.rank, self.in_dim],
                data: self.a.iter().flat_map(|v| v.to_le_bytes()).collect(),
            },
            AdapterTensor {
                name: format!("{stem}.lora_B.weight"),
                dtype: Dt::F32,
                shape: vec![self.out_dim, self.rank],
                data: self.b.iter().flat_map(|v| v.to_le_bytes()).collect(),
            },
        ]
    }
}

/// Evaluates `base_proj(x) + delta(x)` against `target` across `(x, target)` pairs.
pub fn evaluate_category_pairs(
    base_weight: &[f32],
    in_dim: usize,
    out_dim: usize,
    delta: Option<&CategoryLoRaDelta>,
    pairs: &[(Vec<f32>, Vec<f32>)],
) -> Result<(f64, f64), String> {
    if pairs.is_empty() || base_weight.len() != out_dim * in_dim {
        return Err("invalid base weight or empty eval pairs".into());
    }
    let mut mse_sum = 0.0f64;
    let mut cos_sum = 0.0f64;
    for (x, target) in pairs {
        if x.len() != in_dim || target.len() != out_dim {
            return Err("eval pair dimension mismatch".into());
        }
        let mut pred = vec![0.0f32; out_dim];
        for o in 0..out_dim {
            let row = &base_weight[o * in_dim..(o + 1) * in_dim];
            pred[o] = row.iter().zip(x.iter()).map(|(w, xv)| w * xv).sum();
        }
        if let Some(d) = delta {
            let adj = d.apply(x)?;
            for (p, a) in pred.iter_mut().zip(adj.iter()) {
                *p += *a;
            }
        }
        let mut err_sq = 0.0f64;
        let mut dot = 0.0f64;
        let mut np = 0.0f64;
        let mut nt = 0.0f64;
        for (p, t) in pred.iter().zip(target.iter()) {
            let p64 = *p as f64;
            let t64 = *t as f64;
            let diff = p64 - t64;
            err_sq += diff * diff;
            dot += p64 * t64;
            np += p64 * p64;
            nt += t64 * t64;
        }
        mse_sum += err_sq / (out_dim as f64);
        let denom = np.sqrt() * nt.sqrt();
        cos_sum += if denom > 1e-12 { dot / denom } else { 0.0 };
    }
    let n = pairs.len() as f64;
    Ok((mse_sum / n, cos_sum / n))
}

/// Trains a rank-`r` category LoRA delta (`DBA-9`) on `(input, target)` pairs and
/// returns both the trained delta and its before/after [`CategoryEvalReport`].
pub fn train_category_lora(
    category: &str,
    target_weight: &str,
    base_weight: &[f32],
    in_dim: usize,
    out_dim: usize,
    rank: usize,
    alpha: f32,
    lr: f32,
    steps: usize,
    pairs: &[(Vec<f32>, Vec<f32>)],
) -> Result<(CategoryLoRaDelta, CategoryEvalReport), String> {
    validate_category_name(category)?;
    if rank == 0 || rank > MAX_CATEGORY_RANK || in_dim == 0 || out_dim == 0 {
        return Err("invalid LoRA rank or dimensions".into());
    }
    if pairs.is_empty() || base_weight.len() != out_dim * in_dim {
        return Err("invalid training pairs or base weight".into());
    }

    let (before_mse, before_cosine) =
        evaluate_category_pairs(base_weight, in_dim, out_dim, None, pairs)?;

    // Deterministic non-zero initialization for A; zero initialization for B (standard LoRA).
    let mut a = vec![0.0f32; rank * in_dim];
    for r in 0..rank {
        for i in 0..in_dim {
            let phase = ((r * 31 + i * 17 + 1) % 23) as f32 - 11.0;
            a[r * in_dim + i] = phase * 0.02;
        }
    }
    let b = vec![0.0f32; out_dim * rank];
    let scale = alpha / (rank as f32);
    let n_inv = 1.0 / (pairs.len() as f32 * out_dim as f32);

    let mut delta = CategoryLoRaDelta {
        category: category.to_string(),
        target_weight: target_weight.to_string(),
        in_dim,
        out_dim,
        rank,
        alpha,
        a,
        b,
    };

    for _ in 0..steps {
        let mut grad_a = vec![0.0f32; rank * in_dim];
        let mut grad_b = vec![0.0f32; out_dim * rank];
        for (x, target) in pairs {
            // Forward: y = W_base * x + scale * B * (A * x)
            let mut h = vec![0.0f32; rank];
            for r in 0..rank {
                let row = &delta.a[r * in_dim..(r + 1) * in_dim];
                h[r] = row.iter().zip(x.iter()).map(|(w, xv)| w * xv).sum();
            }
            let mut err = vec![0.0f32; out_dim];
            for o in 0..out_dim {
                let base_y: f32 = base_weight[o * in_dim..(o + 1) * in_dim]
                    .iter()
                    .zip(x.iter())
                    .map(|(w, xv)| w * xv)
                    .sum();
                let lora_y: f32 = delta.b[o * rank..(o + 1) * rank]
                    .iter()
                    .zip(h.iter())
                    .map(|(w, hv)| w * hv)
                    .sum();
                let pred = base_y + scale * lora_y;
                err[o] = 2.0 * n_inv * (pred - target[o]);
            }
            // Backprop into B and A
            for o in 0..out_dim {
                for r in 0..rank {
                    grad_b[o * rank + r] += scale * err[o] * h[r];
                }
            }
            for r in 0..rank {
                let mut dh = 0.0f32;
                for o in 0..out_dim {
                    dh += err[o] * delta.b[o * rank + r];
                }
                dh *= scale;
                for i in 0..in_dim {
                    grad_a[r * in_dim + i] += dh * x[i];
                }
            }
        }
        for (w, g) in delta.a.iter_mut().zip(grad_a.iter()) {
            *w -= lr * g;
        }
        for (w, g) in delta.b.iter_mut().zip(grad_b.iter()) {
            *w -= lr * g;
        }
    }

    let (after_mse, after_cosine) =
        evaluate_category_pairs(base_weight, in_dim, out_dim, Some(&delta), pairs)?;
    let report = CategoryEvalReport {
        category: category.to_string(),
        samples: pairs.len(),
        steps,
        before_mse,
        after_mse,
        before_cosine,
        after_cosine,
    };
    Ok((delta, report))
}

/// One research-cache entry distilled for `DBA-10`.
#[derive(Debug, Clone)]
pub struct ResearchCacheSample {
    pub raw_url: String,
    pub input: Vec<f32>,
    pub target: Vec<f32>,
}

/// Result of `learn_research_cache_nxu` (`DBA-10`): normalized/deduplicated URL keys,
/// trained delta, signed `.nxu` bytes, verification result, and eval report.
#[derive(Debug, Clone)]
pub struct ResearchNxmDelta {
    pub category: String,
    pub unique_url_keys: Vec<String>,
    pub nxu_bytes: Vec<u8>,
    pub update_id: String,
    pub delta: CategoryLoRaDelta,
    pub eval: CategoryEvalReport,
}

/// Entry stored in [`CategoryAdapterRegistry`] per category (`DBA-9` + `DBA-10`).
#[derive(Debug, Clone)]
pub struct CategoryAdapterEntry {
    pub category: String,
    pub update_id: String,
    pub nxu_bytes: Vec<u8>,
    pub delta: CategoryLoRaDelta,
    pub eval: CategoryEvalReport,
}

/// In-memory registry mapping `nexus-catdb` category names to verified LoRA deltas.
#[derive(Debug, Default)]
pub struct CategoryAdapterRegistry {
    entries: BTreeMap<String, CategoryAdapterEntry>,
}

impl CategoryAdapterRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a verified category adapter (refuses invalid category names).
    pub fn register(&mut self, entry: CategoryAdapterEntry) -> Result<(), String> {
        validate_category_name(&entry.category)?;
        self.entries.insert(entry.category.clone(), entry);
        Ok(())
    }

    /// Returns the adapter bound to `routed_category`, if any (`None` = unadapted base).
    pub fn select(&self, routed_category: &str) -> Option<&CategoryAdapterEntry> {
        self.entries.get(routed_category)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Distills deduplicated research-cache samples into a signed `.nxu` LoRA delta
/// (`DBA-10`), verifies the `.nxu` envelope against `base_view`, and returns
/// the verified update + eval metrics.
#[allow(clippy::too_many_arguments)]
pub fn learn_research_cache_nxu(
    category: &str,
    target_weight: &str,
    base_weight: &[f32],
    in_dim: usize,
    out_dim: usize,
    rank: usize,
    alpha: f32,
    lr: f32,
    steps: usize,
    samples: &[ResearchCacheSample],
    signing_key: &SigningKey,
    base_ref: BaseRef,
    base_view: &dyn BaseView,
    now_s: i64,
    lifetime_s: i64,
) -> Result<ResearchNxmDelta, String> {
    validate_category_name(category)?;
    if samples.is_empty() {
        return Err("research cache samples must not be empty".into());
    }

    // Deduplicate by normalized URL key (refusing credentialed or malformed URLs).
    let mut seen = BTreeMap::new();
    let mut pairs = Vec::with_capacity(samples.len());
    for s in samples {
        let norm = nexus_catdb::research::normalize_url(&s.raw_url).map_err(|e| e.0.to_string())?;
        let key = nexus_catdb::research::url_key(&norm);
        seen.entry(key).or_insert_with(|| {
            pairs.push((s.input.clone(), s.target.clone()));
        });
    }
    let unique_url_keys: Vec<String> = seen.into_keys().collect();

    let (delta, eval) = train_category_lora(
        category,
        target_weight,
        base_weight,
        in_dim,
        out_dim,
        rank,
        alpha,
        lr,
        steps,
        &pairs,
    )?;

    let tensors = delta.to_adapter_tensors();
    let req = SignRequest {
        base: base_ref,
        alpha_milli: (alpha * 1000.0).round() as u64,
        parent: None,
        stats: Stats {
            rows: pairs.len() as u64,
            steps: steps as u64,
            dp_epsilon_milli: None,
            clip_norm_milli: 0,
        },
        issued_at: now_s,
        lifetime_s,
    };
    let nxu_bytes = nxu::build_update(signing_key, &tensors, &req)?;
    nxu::verify(&nxu_bytes, base_view, &VerifyPolicy::at(now_s))
        .map_err(|e| format!("nxu self-verify failed: {e}"))?;
    let update_id = sha256_hex(&nxu_bytes);

    Ok(ResearchNxmDelta {
        category: category.to_string(),
        unique_url_keys,
        nxu_bytes,
        update_id,
        delta,
        eval,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_io::{encode, write_streaming, PlannedTensor};
    use crate::nxu::SafetensorsBase;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    fn tmp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "nexus-catdb-adpt-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn make_base_safetensors(
        dir: &std::path::Path,
        name: &str,
        w: &[f32],
        rows: usize,
        cols: usize,
    ) -> (BaseRef, SafetensorsBase) {
        let path = dir.join("base.safetensors");
        let plan = vec![PlannedTensor {
            name: name.to_string(),
            dtype: Dt::F32,
            shape: vec![rows, cols],
        }];
        write_streaming(&path, &[], &plan, 1 << 20, |_, _| Ok(encode(Dt::F32, w))).unwrap();
        let view = SafetensorsBase::open(&path, None, Some("llama".into())).unwrap();
        let base_ref = BaseRef {
            sha256: view.sha256().to_string(),
            arch: "llama".into(),
            params: (rows * cols) as u64,
        };
        (base_ref, view)
    }

    #[test]
    fn dba9_category_lora_improves_category_eval_without_cross_talk() {
        let (in_dim, out_dim) = (4usize, 4usize);
        let base_w = vec![
            1.0, 0.0, 0.0, 0.0, //
            0.0, 1.0, 0.0, 0.0, //
            0.0, 0.0, 1.0, 0.0, //
            0.0, 0.0, 0.0, 1.0,
        ];
        let rust_pairs = vec![
            (vec![1.0, 0.0, 0.5, 0.0], vec![2.0, 0.0, 1.0, 0.0]),
            (vec![0.0, 1.0, 0.0, 0.5], vec![0.0, 2.0, 0.0, 1.0]),
        ];
        let sql_pairs = vec![
            (vec![1.0, 1.0, 0.0, 0.0], vec![-1.0, 1.0, 0.0, 0.0]),
            (vec![0.0, 0.0, 1.0, 1.0], vec![0.0, 0.0, -1.0, 1.0]),
        ];

        let (rust_delta, rust_eval) = train_category_lora(
            "rust",
            "blk.0.attn_q.weight",
            &base_w,
            in_dim,
            out_dim,
            2,
            4.0,
            0.05,
            120,
            &rust_pairs,
        )
        .unwrap();
        assert!(
            rust_eval.improved(),
            "rust eval should improve: {rust_eval:?}"
        );

        let (sql_delta, sql_eval) = train_category_lora(
            "sql",
            "blk.0.attn_q.weight",
            &base_w,
            in_dim,
            out_dim,
            2,
            4.0,
            0.05,
            120,
            &sql_pairs,
        )
        .unwrap();
        assert!(sql_eval.improved(), "sql eval should improve: {sql_eval:?}");

        let mut reg = CategoryAdapterRegistry::new();
        reg.register(CategoryAdapterEntry {
            category: "rust".into(),
            update_id: "u-rust".into(),
            nxu_bytes: Vec::new(),
            delta: rust_delta,
            eval: rust_eval,
        })
        .unwrap();
        reg.register(CategoryAdapterEntry {
            category: "sql".into(),
            update_id: "u-sql".into(),
            nxu_bytes: Vec::new(),
            delta: sql_delta,
            eval: sql_eval,
        })
        .unwrap();
        assert_eq!(reg.len(), 2);
        assert_eq!(reg.select("rust").unwrap().update_id, "u-rust");
        assert!(reg.select("unknown_cat").is_none());
    }

    #[test]
    fn dba10_research_cache_signed_nxu_delta_verifies_and_improves_eval() {
        let dir = tmp_dir("dba10");
        let (in_dim, out_dim) = (4usize, 4usize);
        let base_w = vec![
            1.0, 0.0, 0.0, 0.0, //
            0.0, 1.0, 0.0, 0.0, //
            0.0, 0.0, 1.0, 0.0, //
            0.0, 0.0, 0.0, 1.0,
        ];
        let (base_ref, base_view) =
            make_base_safetensors(&dir, "blk.0.attn_q.weight", &base_w, out_dim, in_dim);

        let key = SigningKey::load_or_create_at(&dir.join("k.pk8")).unwrap();
        let samples = vec![
            ResearchCacheSample {
                raw_url: "HTTPS://Example.Org:443/docs?utm_source=test#top".into(),
                input: vec![1.0, 0.0, 0.0, 0.0],
                target: vec![1.05, 0.0, 0.0, 0.0],
            },
            ResearchCacheSample {
                raw_url: "https://example.org/docs".into(),
                input: vec![1.0, 0.0, 0.0, 0.0],
                target: vec![1.05, 0.0, 0.0, 0.0],
            },
            ResearchCacheSample {
                raw_url: "https://example.org/guide".into(),
                input: vec![0.0, 1.0, 0.0, 0.0],
                target: vec![0.0, 1.05, 0.0, 0.0],
            },
        ];

        let learned = learn_research_cache_nxu(
            "docs",
            "blk.0.attn_q.weight",
            &base_w,
            in_dim,
            out_dim,
            2,
            1.0,
            0.1,
            120,
            &samples,
            &key,
            base_ref.clone(),
            &base_view,
            1_700_000_000,
            3600,
        )
        .unwrap();

        assert_eq!(learned.unique_url_keys.len(), 2);
        assert!(
            learned.eval.improved(),
            "research delta should improve eval: {:?}",
            learned.eval
        );

        let mut tampered = learned.nxu_bytes.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert!(nxu::verify(&tampered, &base_view, &VerifyPolicy::at(1_700_000_000)).is_err());

        let bad_samples = vec![ResearchCacheSample {
            raw_url: "https://user:secret@example.org/private".into(),
            input: vec![1.0; 4],
            target: vec![2.0; 4],
        }];
        assert!(learn_research_cache_nxu(
            "docs",
            "blk.0.attn_q.weight",
            &base_w,
            in_dim,
            out_dim,
            2,
            4.0,
            0.05,
            10,
            &bad_samples,
            &key,
            base_ref,
            &base_view,
            1_700_000_000,
            3600,
        )
        .is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
