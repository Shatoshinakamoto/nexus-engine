// =============================================================================
// Security references in this file: CWE-190, CWE-400, CWE-125, CWE-754, CWE-20 (cited in the comments below).
//
// File: crates/nexus-runtime/src/neuro_trained_predictor.rs
// Purpose: Neuro-Synaptic plan task NNS-5 (docs/roadmap/NEURO-SYNAPTIC-PLAN.md), the trained part: a small two-layer
//          network per dense FFN layer (Deja Vu, Liu et al. 2023) that predicts which FFN neurons matter for the
//          current token, trained on the model's own FFN inputs. The training-free predictors in `neuro_predictor.rs`
//          (`lpred`, `pred`) either ranked badly or cost the full `gate_proj`; this one costs a rank-`r` bottleneck
//          (`hidden x r` + `r x inter`, about 8 % of `gate_proj` at r = 64 on Qwen2.5 0.5B) and is fitted to the
//          neurons that actually fire.
//          Training: the engine records FFN inputs (`set_ffn_capture`) while it runs a calibration text; for each
//          layer the label of a neuron is 1 when its exact `|act(gate . x) * (up . x)|` is in the top `label_keep`
//          share of that token, else 0. The network `x -> ReLU(W1 x + b1) -> W2 h + b2` is fitted with AdamW on the
//          binary cross-entropy of those labels (candle). At run time the top `keep` share of its logits run.
// Inputs/Outputs: captured f32 activations and f32 weights decoded from the verified, loaded `.nexus` file (all
//                 in-process); outputs per-neuron logits and a held-out recall figure.
// Trust Boundaries: none crossed here. The calibration text is chosen by the operator or a test, never by a request;
//                   predictors live only in RAM (nothing is written or loaded from disk yet).
// Security Controls:
//   - NNS-SR-1: only used when the `tpred=<keep>` gate is set AND predictors were trained in this process; any
//     layer without one runs dense.
//   - CWE-190 / CWE-400: sizes use checked arithmetic; ranks, epochs and sample counts are capped
//     (`MAX_RANK`, `MAX_EPOCHS`, `MAX_TRAIN_SAMPLES`); capture is capped at `MAX_CAPTURE_BYTES`.
//   - CWE-125: every slice length is checked before use; the engine re-checks row indices in the row kernel.
//   - CWE-754: non-finite logits rank last; non-finite training loss stops training with an error.
//   - The batch shuffle uses a fixed-seed xorshift: NOT a security primitive, used only so training is
//     reproducible.
// Dependencies: `candle-core` / `candle-nn` 0.11.1 (already workspace dependencies, used by the music and VITS
//               paths; no new crate) for batched matrix products and AdamW.
// =============================================================================

use candle_core::{DType, Device, Tensor};
use candle_nn::{Module, Optimizer, VarBuilder, VarMap};

use crate::error::{Result, RuntimeError};

/// Default bottleneck width.
pub const DEFAULT_RANK: usize = 64;
/// Largest bottleneck width accepted (CWE-400).
pub const MAX_RANK: usize = 1024;
/// Largest number of epochs accepted (CWE-400).
pub const MAX_EPOCHS: usize = 200;
/// Most training samples used per layer (CWE-400); extra captured rows are ignored.
pub const MAX_TRAIN_SAMPLES: usize = 65_536;
/// Most bytes of FFN inputs the engine records during a capture (CWE-400).
pub const MAX_CAPTURE_BYTES: usize = 2 << 30;
/// Most bytes all trained predictors of one engine may hold (CWE-400).
pub const MAX_TRAINED_BYTES: usize = 1 << 30;

/// Training settings. Values are clamped by [`TrainOptions::checked`].
#[derive(Debug, Clone, Copy)]
pub struct TrainOptions {
    /// Bottleneck width `r` (1..=`MAX_RANK`).
    pub rank: usize,
    /// Passes over the training rows (1..=`MAX_EPOCHS`).
    pub epochs: usize,
    /// Share of neurons labelled 1 per token (0 < x < 1).
    pub label_keep: f32,
    /// AdamW learning rate.
    pub lr: f64,
    /// Rows per optimizer step.
    pub batch: usize,
    /// Share of rows held out for the recall figure (0..0.5).
    pub holdout: f32,
    /// Seed of the weight init and the batch shuffle (reproducibility only).
    pub seed: u64,
}

impl Default for TrainOptions {
    fn default() -> Self {
        Self {
            rank: DEFAULT_RANK,
            epochs: 20,
            label_keep: 0.5,
            lr: 3e-3,
            batch: 256,
            holdout: 0.1,
            seed: 5,
        }
    }
}

impl TrainOptions {
    /// Rejects out-of-range settings (CWE-20, CWE-400).
    ///
    /// # Errors
    /// Any field outside its documented range.
    pub fn checked(self) -> Result<Self> {
        let ok = (1..=MAX_RANK).contains(&self.rank)
            && (1..=MAX_EPOCHS).contains(&self.epochs)
            && self.label_keep > 0.0
            && self.label_keep < 1.0
            && self.lr.is_finite()
            && self.lr > 0.0
            && (1..=8192).contains(&self.batch)
            && (0.0..0.5).contains(&self.holdout);
        if ok {
            Ok(self)
        } else {
            Err(RuntimeError::Format(
                "trained predictor: training setting out of range".into(),
            ))
        }
    }
}

/// One trained predictor: `logits = W2 ReLU(W1 x + b1) + b2`.
#[derive(Debug, Clone)]
pub struct TrainedPredictor {
    hidden: usize,
    rank: usize,
    inter: usize,
    /// `rank x hidden`, row-major.
    w1: Vec<f32>,
    b1: Vec<f32>,
    /// `inter x rank`, row-major.
    w2: Vec<f32>,
    b2: Vec<f32>,
}

/// What one layer's training reached.
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct TrainReport {
    /// Rows used for training and for the held-out figure.
    pub train_rows: usize,
    pub holdout_rows: usize,
    /// Final mean training loss.
    pub loss: f32,
    /// Held-out share of the true top-`label_keep` neurons found in the predicted top-`label_keep` (1.0 = exact).
    pub recall: f32,
    /// Held-out share of the true `|act(g) * u|` mass inside the predicted top-`label_keep` neurons.
    pub mass_recall: f32,
}

fn cerr(e: candle_core::Error) -> RuntimeError {
    RuntimeError::Format(format!("trained predictor: {e}"))
}

/// SiLU or tanh-GELU of one value.
fn act(a: f32, gelu: bool) -> f32 {
    if gelu {
        0.5 * a * (1.0 + (0.797_884_6 * (a + 0.044_715 * a * a * a)).tanh())
    } else {
        a / (1.0 + (-a).exp())
    }
}

/// Exact per-neuron magnitudes `|act(gate . x) * (up . x)|` for `n` rows of `x` (`n x hidden`), as an
/// `n x inter` row-major block. Uses candle's batched matrix product.
///
/// # Errors
/// Shape mismatch or a candle failure.
pub fn exact_magnitudes(
    x: &[f32],
    gate: &[f32],
    up: &[f32],
    hidden: usize,
    inter: usize,
    gelu: bool,
) -> Result<Vec<f32>> {
    let wn = hidden
        .checked_mul(inter)
        .ok_or_else(|| RuntimeError::Format("trained predictor: size".into()))?;
    if hidden == 0 || !x.len().is_multiple_of(hidden) || gate.len() != wn || up.len() != wn {
        return Err(RuntimeError::Format(
            "trained predictor: shape mismatch".into(),
        ));
    }
    let n = x.len() / hidden;
    let dev = Device::Cpu;
    let xt = Tensor::from_slice(x, (n, hidden), &dev).map_err(cerr)?;
    let g = Tensor::from_slice(gate, (inter, hidden), &dev).map_err(cerr)?;
    let u = Tensor::from_slice(up, (inter, hidden), &dev).map_err(cerr)?;
    let gx = xt.matmul(&g.t().map_err(cerr)?).map_err(cerr)?;
    let ux = xt.matmul(&u.t().map_err(cerr)?).map_err(cerr)?;
    let gv = gx
        .flatten_all()
        .map_err(cerr)?
        .to_vec1::<f32>()
        .map_err(cerr)?;
    let uv = ux
        .flatten_all()
        .map_err(cerr)?
        .to_vec1::<f32>()
        .map_err(cerr)?;
    Ok(gv
        .iter()
        .zip(&uv)
        .map(|(&a, &b)| {
            let s = (act(a, gelu) * b).abs();
            if s.is_finite() {
                s
            } else {
                0.0
            }
        })
        .collect())
}

/// 0/1 labels marking the `ceil(keep * inter)` largest magnitudes of each row.
fn top_labels(mag: &[f32], inter: usize, keep: f32) -> Vec<f32> {
    let mut out = vec![0.0f32; mag.len()];
    for (row, dst) in mag.chunks_exact(inter).zip(out.chunks_exact_mut(inter)) {
        for i in crate::neuro_predictor::select_top(row, keep) {
            dst[i as usize] = 1.0;
        }
    }
    out
}

impl TrainedPredictor {
    /// Input width.
    pub fn hidden(&self) -> usize {
        self.hidden
    }

    /// Number of neurons scored.
    pub fn inter(&self) -> usize {
        self.inter
    }

    /// Heap bytes held.
    pub fn bytes(&self) -> usize {
        (self.w1.len() + self.b1.len() + self.w2.len() + self.b2.len()) * 4
    }

    /// Predicted logits of every neuron for one input `x` (`hidden` floats). Non-finite logits are replaced by
    /// `-inf` so they rank last (CWE-754).
    ///
    /// # Errors
    /// `x` of the wrong length (CWE-125).
    pub fn scores(&self, x: &[f32]) -> Result<Vec<f32>> {
        if x.len() != self.hidden {
            return Err(RuntimeError::Format(
                "trained predictor: input width mismatch".into(),
            ));
        }
        let mut h = self.b1.clone();
        for (hv, row) in h.iter_mut().zip(self.w1.chunks_exact(self.hidden)) {
            let d: f32 = row.iter().zip(x).map(|(a, b)| a * b).sum();
            *hv = (*hv + d).max(0.0);
        }
        Ok(self
            .w2
            .chunks_exact(self.rank)
            .zip(&self.b2)
            .map(|(row, &b)| {
                let s = b + row.iter().zip(&h).map(|(a, c)| a * c).sum::<f32>();
                if s.is_finite() {
                    s
                } else {
                    f32::NEG_INFINITY
                }
            })
            .collect())
    }

    /// Trains a predictor for one layer from captured FFN inputs `x` (`n x hidden`) and the layer's f32 `gate` and
    /// `up` weights (`inter x hidden` each). The last `holdout` share of rows is kept out of training and used for
    /// the recall figures.
    ///
    /// # Errors
    /// Bad options, shape mismatch, too few rows, non-finite loss, or a candle failure.
    pub fn train(
        x: &[f32],
        gate: &[f32],
        up: &[f32],
        hidden: usize,
        inter: usize,
        gelu: bool,
        opts: TrainOptions,
    ) -> Result<(Self, TrainReport)> {
        let opts = opts.checked()?;
        if hidden == 0 || inter == 0 || !x.len().is_multiple_of(hidden) {
            return Err(RuntimeError::Format(
                "trained predictor: shape mismatch".into(),
            ));
        }
        // SECURITY: cap the rows used so a long capture cannot blow up training memory (CWE-400).
        let n = (x.len() / hidden).min(MAX_TRAIN_SAMPLES);
        let x = &x[..n * hidden];
        let n_hold = ((n as f32) * opts.holdout) as usize;
        let n_train = n - n_hold;
        if n_train < 16 {
            return Err(RuntimeError::Format(
                "trained predictor: too few captured rows".into(),
            ));
        }
        // Labels in chunks so the n x inter magnitude block never holds more than ~4096 rows at once.
        let mut labels = Vec::with_capacity(n * inter);
        let mut mags_hold = Vec::with_capacity(n_hold * inter);
        for start in (0..n).step_by(4096) {
            let end = (start + 4096).min(n);
            let m = exact_magnitudes(
                &x[start * hidden..end * hidden],
                gate,
                up,
                hidden,
                inter,
                gelu,
            )?;
            labels.extend(top_labels(&m, inter, opts.label_keep));
            if end > n_train {
                let from = n_train.max(start) - start;
                mags_hold.extend_from_slice(&m[from * inter..]);
            }
        }

        let dev = Device::Cpu;
        let varmap = VarMap::new();
        let vb = VarBuilder::from_varmap(&varmap, DType::F32, &dev);
        let l1 = candle_nn::linear(hidden, opts.rank, vb.pp("l1")).map_err(cerr)?;
        let l2 = candle_nn::linear(opts.rank, inter, vb.pp("l2")).map_err(cerr)?;
        let mut opt = candle_nn::AdamW::new(
            varmap.all_vars(),
            candle_nn::ParamsAdamW {
                lr: opts.lr,
                weight_decay: 1e-4,
                ..Default::default()
            },
        )
        .map_err(cerr)?;
        // Standardise each input feature over the training rows: FFN inputs of real models carry a few huge outlier
        // channels that make plain AdamW diverge. The scaling is folded back into W1 / b1 after training, so
        // `scores` takes raw inputs.
        let mut mu = vec![0.0f64; hidden];
        let mut var = vec![0.0f64; hidden];
        for row in x[..n_train * hidden].chunks_exact(hidden) {
            for (m, &v) in mu.iter_mut().zip(row) {
                *m += v as f64;
            }
        }
        mu.iter_mut().for_each(|m| *m /= n_train as f64);
        for row in x[..n_train * hidden].chunks_exact(hidden) {
            for ((s2, &v), m) in var.iter_mut().zip(row).zip(&mu) {
                *s2 += (v as f64 - m) * (v as f64 - m);
            }
        }
        let sigma: Vec<f32> = var
            .iter()
            .map(|v| ((v / n_train as f64).sqrt() as f32).max(1e-6))
            .collect();
        let mu: Vec<f32> = mu.iter().map(|&m| m as f32).collect();
        let xn: Vec<f32> = x[..n_train * hidden]
            .chunks_exact(hidden)
            .flat_map(|row| {
                row.iter()
                    .zip(&mu)
                    .zip(&sigma)
                    .map(|((&v, &m), &s)| (v - m) / s)
            })
            .collect();
        let xs = Tensor::from_slice(&xn, (n_train, hidden), &dev).map_err(cerr)?;
        let ys =
            Tensor::from_slice(&labels[..n_train * inter], (n_train, inter), &dev).map_err(cerr)?;
        let mut order: Vec<u32> = (0..n_train as u32).collect();
        let mut rng = opts.seed | 1;
        let mut loss_sum = 0.0f32;
        for _ in 0..opts.epochs {
            // Fisher-Yates with xorshift64 (reproducibility only, not security).
            for i in (1..order.len()).rev() {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                order.swap(i, (rng % (i as u64 + 1)) as usize);
            }
            let (mut sum, mut steps) = (0.0f32, 0usize);
            for chunk in order.chunks(opts.batch) {
                let idx = Tensor::from_slice(chunk, chunk.len(), &dev).map_err(cerr)?;
                let bx = xs.index_select(&idx, 0).map_err(cerr)?;
                let by = ys.index_select(&idx, 0).map_err(cerr)?;
                let logits = l2
                    .forward(&l1.forward(&bx).map_err(cerr)?.relu().map_err(cerr)?)
                    .map_err(cerr)?;
                let loss =
                    candle_nn::loss::binary_cross_entropy_with_logit(&logits, &by).map_err(cerr)?;
                opt.backward_step(&loss).map_err(cerr)?;
                let l = loss.to_scalar::<f32>().map_err(cerr)?;
                // SECURITY: a diverged fit stops here instead of installing garbage weights (CWE-754).
                if !l.is_finite() {
                    return Err(RuntimeError::Format(
                        "trained predictor: training diverged".into(),
                    ));
                }
                sum += l;
                steps += 1;
            }
            loss_sum = sum / steps.max(1) as f32;
        }
        let flat = |t: &Tensor| -> Result<Vec<f32>> {
            t.flatten_all()
                .map_err(cerr)?
                .to_vec1::<f32>()
                .map_err(cerr)
        };
        // Fold the standardisation: W1' = W1 / sigma (per column), b1' = b1 - W1' mu.
        let mut w1 = flat(l1.weight())?;
        let mut b1 = flat(
            l1.bias()
                .ok_or_else(|| RuntimeError::Format("trained predictor: no bias".into()))?,
        )?;
        for (row, b) in w1.chunks_exact_mut(hidden).zip(b1.iter_mut()) {
            let mut shift = 0.0f32;
            for ((w, &s), &m) in row.iter_mut().zip(&sigma).zip(&mu) {
                *w /= s;
                shift += *w * m;
            }
            *b -= shift;
        }
        let p = Self {
            hidden,
            rank: opts.rank,
            inter,
            w1,
            b1,
            w2: flat(l2.weight())?,
            b2: flat(
                l2.bias()
                    .ok_or_else(|| RuntimeError::Format("trained predictor: no bias".into()))?,
            )?,
        };
        // Held-out recall: how many true top neurons, and how much of the true magnitude, the predicted top keeps.
        let (mut hit, mut total, mut mass_in, mut mass_all) = (0usize, 0usize, 0.0f64, 0.0f64);
        for (r, row) in mags_hold.chunks_exact(inter).enumerate() {
            let xi = &x[(n_train + r) * hidden..(n_train + r + 1) * hidden];
            let pred = crate::neuro_predictor::select_top(&p.scores(xi)?, opts.label_keep);
            let truth = crate::neuro_predictor::select_top(row, opts.label_keep);
            let mut mark = vec![false; inter];
            for &i in &truth {
                mark[i as usize] = true;
            }
            hit += pred.iter().filter(|&&i| mark[i as usize]).count();
            total += truth.len();
            mass_in += pred.iter().map(|&i| row[i as usize] as f64).sum::<f64>();
            mass_all += row.iter().map(|&v| v as f64).sum::<f64>();
        }
        let report = TrainReport {
            train_rows: n_train,
            holdout_rows: n_hold,
            loss: loss_sum,
            recall: if total > 0 {
                hit as f32 / total as f32
            } else {
                0.0
            },
            mass_recall: if mass_all > 0.0 {
                (mass_in / mass_all) as f32
            } else {
                0.0
            },
        };
        Ok((p, report))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_are_range_checked() {
        assert!(TrainOptions::default().checked().is_ok());
        for bad in [
            TrainOptions {
                rank: 0,
                ..Default::default()
            },
            TrainOptions {
                rank: MAX_RANK + 1,
                ..Default::default()
            },
            TrainOptions {
                epochs: 0,
                ..Default::default()
            },
            TrainOptions {
                label_keep: 1.0,
                ..Default::default()
            },
            TrainOptions {
                lr: f64::NAN,
                ..Default::default()
            },
            TrainOptions {
                holdout: 0.5,
                ..Default::default()
            },
        ] {
            assert!(bad.checked().is_err(), "{bad:?}");
        }
    }

    /// A tiny FFN whose active neurons depend linearly on the input: the trained predictor must find them far
    /// better than chance (0.5 recall and about 0.5 mass at keep 0.5). Measured 0.67 / 0.83.
    #[test]
    fn learns_a_synthetic_ffn() {
        let (hidden, inter, n) = (32usize, 64usize, 2048usize);
        let mut s = 0x1234_5678_9abc_def1u64;
        let mut rnd = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            (s >> 40) as f32 / (1u64 << 24) as f32 - 0.5
        };
        let gate: Vec<f32> = (0..hidden * inter).map(|_| rnd()).collect();
        let up: Vec<f32> = (0..hidden * inter).map(|_| rnd()).collect();
        let x: Vec<f32> = (0..hidden * n).map(|_| rnd() * 4.0).collect();
        let opts = TrainOptions {
            rank: 32,
            epochs: 30,
            batch: 128,
            ..Default::default()
        };
        let (p, rep) = TrainedPredictor::train(&x, &gate, &up, hidden, inter, false, opts).unwrap();
        assert_eq!(p.scores(&x[..hidden]).unwrap().len(), inter);
        assert!(p.scores(&x[..hidden - 1]).is_err());
        assert!(rep.recall > 0.6, "{rep:?}");
        assert!(rep.mass_recall > 0.75, "{rep:?}");
    }
}
