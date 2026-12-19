// =============================================================================
// @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
// File: crates/nexus-runtime/src/gated_delta.rs
// Purpose: The Gated DeltaNet token step (NRT-3 "Qwen3.5 Gated DeltaNet"): the
//          linear-attention mixer of Qwen3.5 / Qwen3.6 (and Qwen3-Next), run
//          natively for one token with an O(1) recurrent state per sequence.
//          The engine calls `gdn_step` from `run_gated_delta_block` between the
//          input projections and `out_proj`.
// Math (Yang, Kautz, Hatamizadeh 2024 "Gated Delta Networks: Improving Mamba2
//       with Delta Rule"; Hugging Face `Qwen3NextGatedDeltaNet` recurrent form):
//   y      = SiLU(causal_depthwise_conv(q|k|v))         (conv state: K-1 inputs)
//   q, k   = l2norm(q), l2norm(k) per key head; q *= 1/sqrt(dk)
//   beta   = sigmoid(b);  g = A * softplus(a + dt_bias);  A = -exp(A_log) < 0
//   S      = exp(g) * S                                   (per value head, dk x dv)
//   S     += k (beta * (v - S^T k))^T
//   o      = S^T q;  o = RMSNorm(o) * w * SiLU(z)          (per value head)
// Inputs:  the projected vectors of one token, the layer's small weights (read
//          from the model at load and length-checked there), and the
//          sequence's state buffers.
// Outputs: the gated per-head output (`v_heads * head_v_dim`) for `out_proj`.
// Trust boundary: model weights are untrusted file data (checked at load);
//          activations come from our own projections.
// Security controls:
//   - CWE-125 / CWE-787: every slice length is checked against the geometry
//     before any indexing; a mismatch is an error, never a panic or a partial
//     write.
//   - CWE-190: the geometry is bounded by `GatedDeltaSpec::is_valid` (checked
//     here again) so every product below is small.
//   - Numerical safety: softplus is computed in its overflow-free form; the
//     L2 and RMS norms add epsilon before the reciprocal square root.
// Dependencies: none beyond the workspace (`nexus-ollama` for the spec type).
// =============================================================================

use nexus_ollama::GatedDeltaSpec;

/// Small per-layer parameters of one Gated DeltaNet layer, owned by the engine.
#[derive(Debug, Clone)]
pub struct GdnWeights {
    /// Geometry (validated).
    pub spec: GatedDeltaSpec,
    /// Depthwise conv taps `[conv_dim][conv_kernel]` (row-major; tap `K-1` multiplies the current input).
    pub conv_weight: Vec<f32>,
    /// `A = -exp(A_log)` per value head (GGUF `ssm_a`), all `<= 0`.
    pub a: Vec<f32>,
    /// `dt_bias` per value head.
    pub dt_bias: Vec<f32>,
    /// Gated RMS norm weight, `head_v_dim` values shared by every head.
    pub norm_weight: Vec<f32>,
}

/// Length of the conv history a state keeps: `(K - 1) * conv_dim`.
pub fn conv_state_len(spec: &GatedDeltaSpec) -> usize {
    (spec.conv_kernel - 1) * spec.conv_dim()
}

/// Length of the recurrent state: `v_heads * head_k_dim * head_v_dim`.
pub fn ssm_state_len(spec: &GatedDeltaSpec) -> usize {
    spec.v_heads * spec.head_k_dim * spec.head_v_dim
}

fn silu(x: f32) -> f32 {
    x / (1.0 + (-x).exp())
}

fn sigmoid(x: f32) -> f32 {
    1.0 / (1.0 + (-x).exp())
}

/// `ln(1 + e^x)` without overflow (PyTorch `softplus`, threshold 20).
fn softplus(x: f32) -> f32 {
    if x > 20.0 {
        x
    } else {
        x.exp().ln_1p()
    }
}

/// `x / sqrt(sum(x^2) + eps)` in place (Hugging Face `l2norm`, eps 1e-6).
fn l2norm(x: &mut [f32]) {
    let ss: f32 = x.iter().map(|v| v * v).sum();
    let inv = 1.0 / (ss + 1e-6).sqrt();
    x.iter_mut().for_each(|v| *v *= inv);
}

/// Runs one token through a Gated DeltaNet mixer.
///
/// * `qkv`: the `q | k | v` projection before the convolution (`conv_dim` values).
/// * `z`: the output-gate projection (`value_dim`).
/// * `b`, `a_in`: the beta and alpha projections (`v_heads` each).
/// * `conv_state`: the last `K-1` inputs, `[conv_dim][K-1]` (updated).
/// * `state`: `S` for every value head, `[v_heads][head_k_dim][head_v_dim]` (updated).
/// * `out`: receives the gated output (`value_dim`).
///
/// # Errors
/// A geometry that fails [`GatedDeltaSpec::is_valid`] or any slice of the wrong length.
///
/// # Security
/// All lengths are checked before indexing (CWE-125, CWE-787); nothing is written on error.
#[allow(clippy::too_many_arguments)]
pub fn gdn_step(
    w: &GdnWeights,
    qkv: &[f32],
    z: &[f32],
    b: &[f32],
    a_in: &[f32],
    eps: f32,
    conv_state: &mut [f32],
    state: &mut [f32],
    out: &mut [f32],
) -> Result<(), String> {
    let s = &w.spec;
    // SECURITY: re-check the geometry and every length before any index arithmetic (CWE-125, CWE-190).
    if !s.is_valid() {
        return Err("invalid Gated DeltaNet geometry".into());
    }
    let (nk, nv, dk, dv, kw) = (
        s.k_heads,
        s.v_heads,
        s.head_k_dim,
        s.head_v_dim,
        s.conv_kernel,
    );
    let conv_dim = s.conv_dim();
    let value_dim = s.value_dim();
    if qkv.len() != conv_dim
        || z.len() != value_dim
        || b.len() != nv
        || a_in.len() != nv
        || conv_state.len() != conv_state_len(s)
        || state.len() != ssm_state_len(s)
        || out.len() != value_dim
        || w.conv_weight.len() != conv_dim * kw
        || w.a.len() != nv
        || w.dt_bias.len() != nv
        || w.norm_weight.len() != dv
    {
        return Err("Gated DeltaNet buffer sizes do not match the layer geometry".into());
    }
    // 1. Causal depthwise convolution over [history..., current], then SiLU; shift the history.
    let hist = kw - 1;
    let mut y = vec![0.0f32; conv_dim];
    for c in 0..conv_dim {
        let taps = &w.conv_weight[c * kw..(c + 1) * kw];
        let h = &mut conv_state[c * hist..(c + 1) * hist];
        let mut acc = taps[hist] * qkv[c];
        for t in 0..hist {
            acc += taps[t] * h[t];
        }
        y[c] = silu(acc);
        h.copy_within(1.., 0);
        h[hist - 1] = qkv[c];
    }
    let (q_all, rest) = y.split_at_mut(nk * dk);
    let (k_all, v_all) = rest.split_at_mut(nk * dk);
    // 2. L2-normalise q and k per key head; scale q.
    let scale = 1.0 / (dk as f32).sqrt();
    for h in 0..nk {
        l2norm(&mut q_all[h * dk..(h + 1) * dk]);
        l2norm(&mut k_all[h * dk..(h + 1) * dk]);
        q_all[h * dk..(h + 1) * dk]
            .iter_mut()
            .for_each(|x| *x *= scale);
    }
    // 3. Delta rule per value head.
    let ratio = nv / nk;
    let mut kv = vec![0.0f32; dv];
    for j in 0..nv {
        let kh = if s.v_tiled { j % nk } else { j / ratio };
        let q = &q_all[kh * dk..(kh + 1) * dk];
        let k = &k_all[kh * dk..(kh + 1) * dk];
        let v = &v_all[j * dv..(j + 1) * dv];
        let beta = sigmoid(b[j]);
        let decay = (w.a[j] * softplus(a_in[j] + w.dt_bias[j])).exp();
        let sj = &mut state[j * dk * dv..(j + 1) * dk * dv];
        sj.iter_mut().for_each(|x| *x *= decay);
        kv.iter_mut().for_each(|x| *x = 0.0);
        for i in 0..dk {
            let row = &sj[i * dv..(i + 1) * dv];
            for (acc, &r) in kv.iter_mut().zip(row) {
                *acc += r * k[i];
            }
        }
        // delta = beta * (v - S^T k), then S += k delta^T
        for (d, &vv) in kv.iter_mut().zip(v) {
            *d = beta * (vv - *d);
        }
        for i in 0..dk {
            let ki = k[i];
            for (r, &d) in sj[i * dv..(i + 1) * dv].iter_mut().zip(kv.iter()) {
                *r += ki * d;
            }
        }
        // o = S^T q
        let o = &mut out[j * dv..(j + 1) * dv];
        o.iter_mut().for_each(|x| *x = 0.0);
        for i in 0..dk {
            let qi = q[i];
            for (acc, &r) in o.iter_mut().zip(&sj[i * dv..(i + 1) * dv]) {
                *acc += r * qi;
            }
        }
        // 4. Gated RMS norm: RMSNorm(o) * w * SiLU(z).
        let ms: f32 = o.iter().map(|x| x * x).sum::<f32>() / dv as f32;
        let inv = 1.0 / (ms + eps).sqrt();
        let zj = &z[j * dv..(j + 1) * dv];
        for ((x, &nw), &g) in o.iter_mut().zip(&w.norm_weight).zip(zj) {
            *x = *x * inv * nw * silu(g);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(nk: usize, nv: usize, tiled: bool) -> GatedDeltaSpec {
        GatedDeltaSpec {
            k_heads: nk,
            v_heads: nv,
            head_k_dim: 4,
            head_v_dim: 3,
            conv_kernel: 4,
            v_tiled: tiled,
        }
    }

    fn weights(s: GatedDeltaSpec) -> GdnWeights {
        let cd = s.conv_dim();
        GdnWeights {
            conv_weight: (0..cd * s.conv_kernel)
                .map(|i| ((i % 7) as f32 - 3.0) * 0.1)
                .collect(),
            a: (0..s.v_heads).map(|j| -0.5 - 0.1 * j as f32).collect(),
            dt_bias: (0..s.v_heads).map(|j| 0.2 * j as f32).collect(),
            norm_weight: vec![1.0, 0.5, 2.0],
            spec: s,
        }
    }

    /// Straightforward reference with full matrices and explicit conv windows (the same formulas, no shared code).
    #[allow(clippy::needless_range_loop)]
    fn reference(
        w: &GdnWeights,
        xs: &[Vec<f32>],
        zs: &[Vec<f32>],
        bs: &[Vec<f32>],
        as_: &[Vec<f32>],
    ) -> Vec<Vec<f32>> {
        let s = &w.spec;
        let (nk, nv, dk, dv, kw) = (
            s.k_heads,
            s.v_heads,
            s.head_k_dim,
            s.head_v_dim,
            s.conv_kernel,
        );
        let cd = s.conv_dim();
        let mut st = vec![vec![vec![0.0f64; dv]; dk]; nv];
        let mut outs = Vec::new();
        for t in 0..xs.len() {
            let mut y = vec![0.0f64; cd];
            for c in 0..cd {
                let mut acc = 0.0f64;
                for tap in 0..kw {
                    let src = t as isize - (kw - 1) as isize + tap as isize;
                    if src >= 0 {
                        acc += w.conv_weight[c * kw + tap] as f64 * xs[src as usize][c] as f64;
                    }
                }
                y[c] = acc / (1.0 + (-acc).exp());
            }
            let norm = |v: &[f64]| {
                let n = (v.iter().map(|x| x * x).sum::<f64>() + 1e-6).sqrt();
                v.iter().map(|x| x / n).collect::<Vec<f64>>()
            };
            let mut out = vec![0.0f64; nv * dv];
            for j in 0..nv {
                let kh = if s.v_tiled { j % nk } else { j / (nv / nk) };
                let q: Vec<f64> = norm(&y[kh * dk..(kh + 1) * dk])
                    .iter()
                    .map(|x| x / (dk as f64).sqrt())
                    .collect();
                let k = norm(&y[nk * dk + kh * dk..nk * dk + (kh + 1) * dk]);
                let v = &y[2 * nk * dk + j * dv..2 * nk * dk + (j + 1) * dv];
                let beta = 1.0 / (1.0 + (-(bs[t][j] as f64)).exp());
                let sp = ((as_[t][j] + w.dt_bias[j]) as f64).exp().ln_1p();
                let decay = (w.a[j] as f64 * sp).exp();
                for i in 0..dk {
                    for d in 0..dv {
                        st[j][i][d] *= decay;
                    }
                }
                for d in 0..dv {
                    let kv: f64 = (0..dk).map(|i| st[j][i][d] * k[i]).sum();
                    let delta = beta * (v[d] - kv);
                    for i in 0..dk {
                        st[j][i][d] += k[i] * delta;
                    }
                }
                let o: Vec<f64> = (0..dv)
                    .map(|d| (0..dk).map(|i| st[j][i][d] * q[i]).sum())
                    .collect();
                let ms = o.iter().map(|x| x * x).sum::<f64>() / dv as f64;
                for d in 0..dv {
                    let g = zs[t][j * dv + d] as f64;
                    out[j * dv + d] = o[d] / (ms + 1e-6).sqrt() * w.norm_weight[d] as f64 * g
                        / (1.0 + (-g).exp());
                }
            }
            outs.push(out.into_iter().map(|x| x as f32).collect());
        }
        outs
    }

    fn run(tiled: bool, nk: usize, nv: usize) {
        let s = spec(nk, nv, tiled);
        let w = weights(s.clone());
        let n = 6;
        let f = |t: usize, len: usize, m: f32| -> Vec<f32> {
            (0..len)
                .map(|i| (((t * 31 + i * 17) % 23) as f32 - 11.0) * m)
                .collect()
        };
        let xs: Vec<_> = (0..n).map(|t| f(t, s.conv_dim(), 0.11)).collect();
        let zs: Vec<_> = (0..n).map(|t| f(t + 3, s.value_dim(), 0.07)).collect();
        let bs: Vec<_> = (0..n).map(|t| f(t + 5, nv, 0.2)).collect();
        let as_: Vec<_> = (0..n).map(|t| f(t + 7, nv, 0.15)).collect();
        let want = reference(&w, &xs, &zs, &bs, &as_);
        let mut cs = vec![0.0; conv_state_len(&s)];
        let mut ss = vec![0.0; ssm_state_len(&s)];
        for t in 0..n {
            let mut out = vec![0.0; s.value_dim()];
            gdn_step(
                &w, &xs[t], &zs[t], &bs[t], &as_[t], 1e-6, &mut cs, &mut ss, &mut out,
            )
            .unwrap();
            for (a, b) in out.iter().zip(&want[t]) {
                assert!((a - b).abs() < 1e-4, "token {t}: {a} vs {b}");
            }
        }
    }

    #[test]
    fn matches_the_reference_recurrence() {
        run(true, 2, 2);
        run(true, 2, 4);
        run(false, 2, 4);
    }

    #[test]
    fn wrong_sizes_and_geometry_are_refused() {
        let s = spec(2, 2, true);
        let w = weights(s.clone());
        let mut cs = vec![0.0; conv_state_len(&s)];
        let mut ss = vec![0.0; ssm_state_len(&s)];
        let mut out = vec![0.0; s.value_dim()];
        let short = vec![0.0; s.conv_dim() - 1];
        let z = vec![0.0; s.value_dim()];
        assert!(
            gdn_step(&w, &short, &z, &[0.0; 2], &[0.0; 2], 1e-6, &mut cs, &mut ss, &mut out)
                .is_err()
        );
        let mut bad = w.clone();
        bad.spec.v_heads = 3; // not a multiple of k_heads
        let qkv = vec![0.0; s.conv_dim()];
        assert!(
            gdn_step(&bad, &qkv, &z, &[0.0; 2], &[0.0; 2], 1e-6, &mut cs, &mut ss, &mut out)
                .is_err()
        );
        assert!(out.iter().all(|&x| x == 0.0), "nothing written on error");
    }
}
