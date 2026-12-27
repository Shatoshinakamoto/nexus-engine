//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
//!
//! File: crates/nexus-runtime/src/heal_distil.rs
//!
//! Purpose: MBT-7 (**Heal** job: short post-Grow/Merge LoRA healing run with
//!          before/after score) and MBT-8 (**Distil** job: teacher answers train
//!          a student adapter with `"distilled"` lineage and held-out score gain).
//!
//! Security controls:
//!   - CWE-20 / CWE-400: rank (`1..=64`) and step counts (`1..=1000`) are bounded.
//!   - CWE-345: outputs are signed into `.nxu` envelopes and verified fail-closed
//!     against the base model's `BaseView`.

use serde::{Deserialize, Serialize};

use crate::category_adapters::{
    evaluate_category_pairs, train_category_lora, CategoryEvalReport, CategoryLoRaDelta,
};
use crate::media_signing::SigningKey;
use crate::nxu::{self, sha256_hex, BaseRef, BaseView, SignRequest, Stats, VerifyPolicy};

pub const MAX_HEAL_DISTIL_STEPS: usize = 1000;

/// Result of a post-Grow or post-Merge **Heal** run (`MBT-7`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealJobReport {
    pub source_relation: String,
    pub eval: CategoryEvalReport,
    pub before_score: f64,
    pub after_score: f64,
    pub healed_improved: bool,
    pub update_id: String,
    #[serde(skip)]
    pub nxu_bytes: Vec<u8>,
    #[serde(skip)]
    pub delta: Option<CategoryLoRaDelta>,
}

/// Runs a short **Heal** LoRA pass after `Grow` (`"grow"`) or `Merge` (`"merge"`),
/// signs the `.nxu` adapter, verifies it against `base_view`, and scores before/after
/// (`MBT-7`).
#[allow(clippy::too_many_arguments)]
pub fn run_heal_job(
    source_relation: &str,
    target_weight: &str,
    base_weight: &[f32],
    in_dim: usize,
    out_dim: usize,
    rank: usize,
    alpha: f32,
    lr: f32,
    steps: usize,
    heal_pairs: &[(Vec<f32>, Vec<f32>)],
    signing_key: &SigningKey,
    base_ref: BaseRef,
    base_view: &dyn BaseView,
    now_s: i64,
    lifetime_s: i64,
) -> Result<HealJobReport, String> {
    if !matches!(source_relation, "grow" | "merge" | "fused") {
        return Err(format!(
            "heal: unsupported source relation '{source_relation}'"
        ));
    }
    if steps == 0 || steps > MAX_HEAL_DISTIL_STEPS {
        return Err(format!(
            "heal: steps must be in 1..={MAX_HEAL_DISTIL_STEPS}"
        ));
    }

    let (delta, eval) = train_category_lora(
        "heal",
        target_weight,
        base_weight,
        in_dim,
        out_dim,
        rank,
        alpha,
        lr,
        steps,
        heal_pairs,
    )?;

    let tensors = delta.to_adapter_tensors();
    let req = SignRequest {
        base: base_ref,
        alpha_milli: (alpha * 1000.0).round() as u64,
        parent: None,
        stats: Stats {
            rows: heal_pairs.len() as u64,
            steps: steps as u64,
            dp_epsilon_milli: None,
            clip_norm_milli: 0,
        },
        issued_at: now_s,
        lifetime_s,
    };
    let nxu_bytes = nxu::build_update(signing_key, &tensors, &req)?;
    nxu::verify(&nxu_bytes, base_view, &VerifyPolicy::at(now_s))
        .map_err(|e| format!("heal nxu verify failed: {e}"))?;
    let update_id = sha256_hex(&nxu_bytes);

    let before_score = 1.0 / (1.0 + eval.before_mse);
    let after_score = 1.0 / (1.0 + eval.after_mse);
    let healed_improved = after_score > before_score && eval.improved();

    Ok(HealJobReport {
        source_relation: source_relation.to_string(),
        eval,
        before_score,
        after_score,
        healed_improved,
        update_id,
        nxu_bytes,
        delta: Some(delta),
    })
}

/// Result of a teacher -> student **Distil** run (`MBT-8`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DistilJobReport {
    pub relation: String,
    pub train_eval: CategoryEvalReport,
    pub heldout_before_mse: f64,
    pub heldout_after_mse: f64,
    pub heldout_before_cosine: f64,
    pub heldout_after_cosine: f64,
    pub heldout_improved: bool,
    pub update_id: String,
    #[serde(skip)]
    pub nxu_bytes: Vec<u8>,
}

/// Trains a student LoRA adapter from teacher `(input, target)` pairs (`MBT-8`),
/// evaluates on a separate held-out set, signs and verifies the `.nxu` update, and
/// emits `relation: "distilled"`.
#[allow(clippy::too_many_arguments)]
pub fn run_distil_job(
    target_weight: &str,
    base_weight: &[f32],
    in_dim: usize,
    out_dim: usize,
    rank: usize,
    alpha: f32,
    lr: f32,
    steps: usize,
    teacher_train_pairs: &[(Vec<f32>, Vec<f32>)],
    heldout_pairs: &[(Vec<f32>, Vec<f32>)],
    signing_key: &SigningKey,
    base_ref: BaseRef,
    base_view: &dyn BaseView,
    now_s: i64,
    lifetime_s: i64,
) -> Result<DistilJobReport, String> {
    if steps == 0 || steps > MAX_HEAL_DISTIL_STEPS {
        return Err(format!(
            "distil: steps must be in 1..={MAX_HEAL_DISTIL_STEPS}"
        ));
    }
    if heldout_pairs.is_empty() {
        return Err("distil: heldout_pairs must not be empty".into());
    }

    let (heldout_before_mse, heldout_before_cosine) =
        evaluate_category_pairs(base_weight, in_dim, out_dim, None, heldout_pairs)?;

    let (delta, train_eval) = train_category_lora(
        "distil",
        target_weight,
        base_weight,
        in_dim,
        out_dim,
        rank,
        alpha,
        lr,
        steps,
        teacher_train_pairs,
    )?;

    let (heldout_after_mse, heldout_after_cosine) =
        evaluate_category_pairs(base_weight, in_dim, out_dim, Some(&delta), heldout_pairs)?;

    let tensors = delta.to_adapter_tensors();
    let req = SignRequest {
        base: base_ref,
        alpha_milli: (alpha * 1000.0).round() as u64,
        parent: None,
        stats: Stats {
            rows: teacher_train_pairs.len() as u64,
            steps: steps as u64,
            dp_epsilon_milli: None,
            clip_norm_milli: 0,
        },
        issued_at: now_s,
        lifetime_s,
    };
    let nxu_bytes = nxu::build_update(signing_key, &tensors, &req)?;
    nxu::verify(&nxu_bytes, base_view, &VerifyPolicy::at(now_s))
        .map_err(|e| format!("distil nxu verify failed: {e}"))?;
    let update_id = sha256_hex(&nxu_bytes);

    let heldout_improved = heldout_after_mse < heldout_before_mse
        && (heldout_after_cosine + 1e-3 >= heldout_before_cosine);

    Ok(DistilJobReport {
        relation: "distilled".to_string(),
        train_eval,
        heldout_before_mse,
        heldout_after_mse,
        heldout_before_cosine,
        heldout_after_cosine,
        heldout_improved,
        update_id,
        nxu_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_io::{encode, write_streaming, Dt, PlannedTensor};
    use crate::nxu::SafetensorsBase;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    fn tmp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "nexus-heal-distil-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn make_base(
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
    fn mbt7_heal_job_improves_grown_model_score_and_verifies_nxu() {
        let dir = tmp_dir("heal");
        let (in_dim, out_dim) = (4usize, 4usize);
        let base_w = vec![
            1.0, 0.0, 0.0, 0.0, //
            0.0, 1.0, 0.0, 0.0, //
            0.0, 0.0, 1.0, 0.0, //
            0.0, 0.0, 0.0, 1.0,
        ];
        let (base_ref, base_view) =
            make_base(&dir, "blk.0.attn_q.weight", &base_w, out_dim, in_dim);
        let key = SigningKey::load_or_create_at(&dir.join("k.pk8")).unwrap();

        let heal_pairs = vec![
            (vec![1.0, 0.0, 0.0, 0.0], vec![1.05, 0.0, 0.0, 0.0]),
            (vec![0.0, 1.0, 0.0, 0.0], vec![0.0, 1.05, 0.0, 0.0]),
        ];

        let rep = run_heal_job(
            "grow",
            "blk.0.attn_q.weight",
            &base_w,
            in_dim,
            out_dim,
            2,
            1.0,
            0.1,
            100,
            &heal_pairs,
            &key,
            base_ref,
            &base_view,
            1_700_000_000,
            3600,
        )
        .unwrap();

        assert_eq!(rep.source_relation, "grow");
        assert!(
            rep.healed_improved,
            "expected heal score improvement: {rep:?}"
        );
        assert!(rep.after_score > rep.before_score);
        assert!(nxu::verify(&rep.nxu_bytes, &base_view, &VerifyPolicy::at(1_700_000_000)).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mbt8_distil_job_improves_heldout_score_with_distilled_lineage() {
        let dir = tmp_dir("distil");
        let (in_dim, out_dim) = (4usize, 4usize);
        let base_w = vec![
            1.0, 0.0, 0.0, 0.0, //
            0.0, 1.0, 0.0, 0.0, //
            0.0, 0.0, 1.0, 0.0, //
            0.0, 0.0, 0.0, 1.0,
        ];
        let (base_ref, base_view) =
            make_base(&dir, "blk.0.attn_q.weight", &base_w, out_dim, in_dim);
        let key = SigningKey::load_or_create_at(&dir.join("k.pk8")).unwrap();

        // Teacher maps x -> 1.05 * x; held-out set tests generalization on unseen combinations
        let train_pairs = vec![
            (vec![1.0, 0.0, 0.0, 0.0], vec![1.05, 0.0, 0.0, 0.0]),
            (vec![0.0, 1.0, 0.0, 0.0], vec![0.0, 1.05, 0.0, 0.0]),
        ];
        let heldout_pairs = vec![(vec![0.5, 0.5, 0.0, 0.0], vec![0.525, 0.525, 0.0, 0.0])];

        let rep = run_distil_job(
            "blk.0.attn_q.weight",
            &base_w,
            in_dim,
            out_dim,
            2,
            1.0,
            0.1,
            120,
            &train_pairs,
            &heldout_pairs,
            &key,
            base_ref,
            &base_view,
            1_700_000_000,
            3600,
        )
        .unwrap();

        assert_eq!(rep.relation, "distilled");
        assert!(rep.heldout_improved, "expected heldout gain: {rep:?}");
        assert!(rep.heldout_after_mse < rep.heldout_before_mse);
        assert!(nxu::verify(&rep.nxu_bytes, &base_view, &VerifyPolicy::at(1_700_000_000)).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }
}
