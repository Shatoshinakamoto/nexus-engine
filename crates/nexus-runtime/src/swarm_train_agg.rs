//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/swarm_train_agg.rs
// Purpose: Robust per-target aggregation of several swarm trainers of the same layer slice (`SWM-19`, closure item
//          PRC-37, docs/roadmap/PEER-SWARM-PLAN.md). Several peers train LoRA adapters for the same layer range
//          (training stages, type 43, each on its own share of the examples or its own seed). Their adapters are
//          combined target by target with the network-training robust aggregator (`aggregate.rs`, NT-04: median
//          norm clipping, then trimmed mean / median / Multi-Krum on the effective delta `(alpha/r) B A`), and the
//          result is re-factored into one adapter of the trainers' rank and alpha that loads like any other.
// Inputs / trust boundaries: each trainer's adapter tensors for the slice (from its signed `.nxu` after the full
//          verifier, or from a local training stage) with the signer key: the CONTENT is untrusted (a trainer may
//          be poisoned); names, shapes and values are checked here before any math.
// Outputs: the combined adapter tensors (`<stem>.lora_A.weight [r, in]`, `<stem>.lora_B.weight [out, r]`, F32) and
//          the aggregator's per-trainer report (counted, clipped, weight, reason codes).
// Security controls:
//   - Poisoning bound (NIST SI-7, design 7.2): a minority of trainers cannot pull a target further than the median
//     norm, and trimmed mean / median / Multi-Krum drop outliers (the aggregator's own guarantees).
//   - Sybil dampening: one input per signer key (the aggregator keeps the newest).
//   - CWE-20 / CWE-130: every tensor must belong to a complete `lora_A` / `lora_B` pair with shapes `[r, in]` and
//     `[out, r]` of one rank, byte length matching F32/F16/BF16, finite values; all trainers must name the same
//     slice (layer range) and alpha.
//   - CWE-400: at most `MAX_TRAINERS` trainers; the aggregator's element caps apply.
//   - Correct LoRA math: combination on the effective delta, never on A and B separately.
//   - The held-out keep gate (design 7.3) still decides whether the result is kept; this module only combines.
// Dependencies: crate::aggregate (robust aggregator), crate::nxu (AdapterTensor, LoraFactors). No new crates.
// =============================================================================

//! Robust per-target aggregation of several swarm trainers of one slice (`SWM-19`, PRC-37).

use std::collections::BTreeMap;
use std::ops::Range;

use crate::aggregate::{self, Candidate, Method, Params, TargetDelta};
use crate::error::{Result, RuntimeError};
use crate::native_io::Dt;
use crate::nxu::{AdapterTensor, LoraFactors};

/// Most trainers combined in one round (CWE-400).
pub const MAX_TRAINERS: usize = 64;

/// One trainer's result for a slice.
#[derive(Debug, Clone)]
pub struct TrainerAdapters {
    /// The trainer's public key (signer of its `.nxu`).
    pub peer: [u8; 32],
    /// The layer range it trained.
    pub layers: Range<usize>,
    /// Its adapter tensors for that range.
    pub tensors: Vec<AdapterTensor>,
}

/// The combined slice adapter and the aggregator's report.
#[derive(Debug, Clone)]
pub struct SliceAggregate {
    pub layers: Range<usize>,
    /// `<stem>.lora_A.weight` / `.lora_B.weight` pairs with the trainers' rank, to be loaded with the same alpha.
    pub tensors: Vec<AdapterTensor>,
    pub method: &'static str,
    /// Per trainer: counted, clipped, weight, reason.
    pub contributions: Vec<aggregate::Contribution>,
    /// Largest relative error of the rank re-factoring over the targets.
    pub max_refactor_error: f64,
}

fn decode(t: &AdapterTensor) -> Result<Vec<f32>> {
    let n: usize = t
        .shape
        .iter()
        .try_fold(1usize, |a, &d| a.checked_mul(d))
        .ok_or_else(|| bad("adapter shape overflows"))?;
    // SECURITY: declared shape must match the bytes (CWE-130).
    if n.checked_mul(t.dtype.bytes()) != Some(t.data.len()) {
        return Err(bad("adapter bytes do not match the shape"));
    }
    let v = crate::native_io::decode(t.dtype, &t.data);
    if v.iter().any(|x| !x.is_finite()) {
        return Err(bad("adapter holds non-finite values"));
    }
    Ok(v)
}

fn bad(m: &str) -> RuntimeError {
    RuntimeError::InvalidInput(m.to_string())
}

/// Pair a trainer's tensors into factored deltas per target (`<stem>.weight`), with scale `alpha / rank`.
fn factors(
    tensors: &[AdapterTensor],
    alpha: f32,
) -> Result<(usize, BTreeMap<String, TargetDelta>)> {
    let mut a: BTreeMap<&str, &AdapterTensor> = BTreeMap::new();
    let mut b: BTreeMap<&str, &AdapterTensor> = BTreeMap::new();
    for t in tensors {
        let (map, stem) = if let Some(s) = t.name.strip_suffix(".lora_A.weight") {
            (&mut a, s)
        } else if let Some(s) = t.name.strip_suffix(".lora_B.weight") {
            (&mut b, s)
        } else {
            return Err(bad("adapter tensor is not a lora_A / lora_B weight"));
        };
        if map.insert(stem, t).is_some() {
            return Err(bad("adapter tensor named twice"));
        }
    }
    if a.len() != b.len() || a.is_empty() {
        return Err(bad("adapter tensors are not complete pairs"));
    }
    let mut rank = None;
    let mut out = BTreeMap::new();
    for (stem, ta) in a {
        let tb = b
            .get(stem)
            .ok_or_else(|| bad("adapter tensors are not complete pairs"))?;
        // SECURITY: A is [r, in], B is [out, r], one rank for every target (CWE-20).
        let (&[r, inp], &[outd, rb]) = (ta.shape.as_slice(), tb.shape.as_slice()) else {
            return Err(bad("adapter tensors must be two-dimensional"));
        };
        if r == 0 || r != rb || inp == 0 || outd == 0 || rank.is_some_and(|x| x != r) {
            return Err(bad("adapter ranks or shapes do not agree"));
        }
        rank = Some(r);
        out.insert(
            format!("{stem}.weight"),
            TargetDelta::Factored(LoraFactors {
                out: outd,
                inp,
                rank: r,
                scale: alpha / r as f32,
                a: decode(ta)?,
                b: decode(tb)?,
            }),
        );
    }
    Ok((rank.unwrap_or(0), out))
}

/// Combine the adapters of several trainers of the same slice, target by target, with `method` (trimmed mean,
/// median or Multi-Krum), after clipping every target to the round's median norm. `alpha` is the trainers' LoRA
/// alpha; the result has the trainers' rank and loads with the same alpha.
///
/// # Errors
/// Fewer than three or more than [`MAX_TRAINERS`] trainers, trainers of different slices or ranks, malformed
/// tensors, or the aggregator's own refusals (for example too few updates for every target).
///
/// # Security
/// See the module header: inputs checked before any math; a poisoned minority is clipped and trimmed.
pub fn aggregate_slice(
    trainers: &[TrainerAdapters],
    alpha: f32,
    method: Method,
) -> Result<SliceAggregate> {
    if trainers.len() < 3 || trainers.len() > MAX_TRAINERS {
        return Err(bad("robust aggregation needs 3 to 64 trainers"));
    }
    if !(alpha.is_finite() && alpha > 0.0) {
        return Err(bad("alpha must be positive"));
    }
    let layers = trainers[0].layers.clone();
    let mut rank = 0;
    let mut cands = Vec::with_capacity(trainers.len());
    for (i, t) in trainers.iter().enumerate() {
        // SECURITY: every trainer worked on the same slice (CWE-20).
        if t.layers != layers {
            return Err(bad("trainers did not train the same layer range"));
        }
        let (r, deltas) = factors(&t.tensors, alpha)?;
        if rank != 0 && r != rank {
            return Err(bad("trainers used different ranks"));
        }
        rank = r;
        cands.push(Candidate {
            update_id: format!("trainer-{i}"),
            peer: hex::encode(t.peer),
            issued_at: i as i64,
            deltas,
        });
    }
    let params = Params {
        method,
        out_rank: rank,
        ..Params::default()
    };
    let agg = aggregate::aggregate(cands, &params)
        .map_err(|e| RuntimeError::InvalidInput(format!("aggregation: {e}")))?;
    // Factors are scale 1 (delta = B A); the trainers' adapters are scaled alpha / r, so B carries r / alpha.
    let back = rank as f32 / alpha;
    let mut tensors = Vec::new();
    for (target, f) in &agg.factors {
        let stem = target.strip_suffix(".weight").unwrap_or(target);
        let r = agg.rank;
        let inp = f.a.len() / r.max(1);
        let out = f.b.len() / r.max(1);
        let b: Vec<f32> = f.b.iter().map(|v| v * back).collect();
        tensors.push(AdapterTensor {
            name: format!("{stem}.lora_A.weight"),
            dtype: Dt::F32,
            shape: vec![r, inp],
            data: crate::native_io::encode(Dt::F32, &f.a),
        });
        tensors.push(AdapterTensor {
            name: format!("{stem}.lora_B.weight"),
            dtype: Dt::F32,
            shape: vec![out, r],
            data: crate::native_io::encode(Dt::F32, &b),
        });
    }
    if !agg.skipped_targets.is_empty() {
        // SECURITY: a slice is combined whole or not at all; a half-combined slice would load stale targets.
        return Err(bad("some targets had too few trainers"));
    }
    let max_refactor_error = agg.refactor_rel_error.values().copied().fold(0.0, f64::max);
    Ok(SliceAggregate {
        layers,
        tensors,
        method: agg.method,
        contributions: agg.contributions,
        max_refactor_error,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(name: &str, shape: Vec<usize>, vals: &[f32]) -> AdapterTensor {
        AdapterTensor {
            name: name.into(),
            dtype: Dt::F32,
            shape,
            data: crate::native_io::encode(Dt::F32, vals),
        }
    }

    /// One rank-1 target `blk.0.attn_q` of shape [2, 3]: A = a, B = b.
    fn trainer(peer: u8, a: [f32; 3], b: [f32; 2]) -> TrainerAdapters {
        TrainerAdapters {
            peer: [peer; 32],
            layers: 0..1,
            tensors: vec![
                t("blk.0.attn_q.lora_A.weight", vec![1, 3], &a),
                t("blk.0.attn_q.lora_B.weight", vec![2, 1], &b),
            ],
        }
    }

    fn dense(s: &SliceAggregate, alpha: f32) -> Vec<f32> {
        let f = |n: &str| -> Vec<f32> {
            crate::native_io::decode(
                Dt::F32,
                &s.tensors.iter().find(|x| x.name.ends_with(n)).unwrap().data,
            )
        };
        let (a, b) = (f("lora_A.weight"), f("lora_B.weight"));
        let r = a.len() / 3;
        let mut d = vec![0.0f32; 6];
        for o in 0..2 {
            for i in 0..3 {
                d[o * 3 + i] =
                    (0..r).map(|k| b[o * r + k] * a[k * 3 + i]).sum::<f32>() * alpha / r as f32;
            }
        }
        d
    }

    #[test]
    fn a_poisoned_trainer_is_clipped_and_trimmed() {
        let honest = [
            trainer(1, [1.0, 0.0, 0.0], [1.0, 0.0]),
            trainer(2, [1.1, 0.0, 0.0], [1.0, 0.0]),
            trainer(3, [0.9, 0.0, 0.0], [1.0, 0.0]),
            trainer(4, [1.0, 0.0, 0.0], [1.05, 0.0]),
        ];
        let mut all = honest.to_vec();
        all.push(trainer(9, [0.0, 0.0, 500.0], [0.0, -500.0]));
        for m in [
            Method::TrimmedMean { trim_milli: 200 },
            Method::Median,
            Method::MultiKrum { f: 1 },
        ] {
            let s = aggregate_slice(&all, 2.0, m).unwrap();
            let d = dense(&s, 2.0);
            // The honest effective delta is about 2.0 at [0][0]; the poisoned one lives at [1][2].
            assert!(
                (d[0] - 2.0).abs() < 0.25,
                "{}: honest direction kept: {d:?}",
                s.method
            );
            assert!(d[5].abs() < 0.5, "{}: poison bounded: {d:?}", s.method);
            let bad = s
                .contributions
                .iter()
                .find(|c| c.peer == hex::encode([9u8; 32]))
                .unwrap();
            assert!(
                bad.clipped || !bad.counted,
                "{}: poisoned trainer clipped or dropped",
                s.method
            );
        }
    }

    #[test]
    fn malformed_or_mismatched_trainers_are_refused() {
        let ok = [
            trainer(1, [1.0, 0.0, 0.0], [1.0, 0.0]),
            trainer(2, [1.0, 0.0, 0.0], [1.0, 0.0]),
            trainer(3, [1.0, 0.0, 0.0], [1.0, 0.0]),
        ];
        assert!(
            aggregate_slice(&ok[..2], 2.0, Method::Median).is_err(),
            "fewer than three"
        );
        assert!(aggregate_slice(&ok, 0.0, Method::Median).is_err(), "alpha");
        let mut other = ok.to_vec();
        other[2].layers = 1..2;
        assert!(
            aggregate_slice(&other, 2.0, Method::Median).is_err(),
            "different slices"
        );
        let mut half = ok.to_vec();
        half[1].tensors.pop();
        assert!(
            aggregate_slice(&half, 2.0, Method::Median).is_err(),
            "missing B"
        );
        let mut nan = ok.to_vec();
        nan[0].tensors[0] = t(
            "blk.0.attn_q.lora_A.weight",
            vec![1, 3],
            &[f32::NAN, 0.0, 0.0],
        );
        assert!(
            aggregate_slice(&nan, 2.0, Method::Median).is_err(),
            "non-finite"
        );
        let mut short = ok.to_vec();
        short[0].tensors[0].data.pop();
        assert!(
            aggregate_slice(&short, 2.0, Method::Median).is_err(),
            "bytes vs shape"
        );
        let mut odd = ok.to_vec();
        odd[0].tensors[0].name = "blk.0.attn_q.weight".into();
        assert!(
            aggregate_slice(&odd, 2.0, Method::Median).is_err(),
            "not a lora tensor"
        );
    }
}
