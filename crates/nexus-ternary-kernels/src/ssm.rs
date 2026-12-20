// =============================================================================
// File: crates/nexus-ternary-kernels/src/ssm.rs
// Purpose: Genuine Mamba / Selective State-Space Model (SSM / S6) single-step
//          recurrent scan kernel with persistent O(1)-memory convolutional and
//          hidden state (`conv_state`, `ssm_state`).
// Inputs/Outputs: Accepts `(x, z)` branches `[d_inner]` from `in_proj`, SSM
//                 weights, and mutable `SsmLayerState`; updates recurrent state
//                 in-place and emits gated output `[d_inner]`.
// Trust Boundaries: Untrusted layer dimensions and weight slices from model files.
// Security Controls:
//   - NIST SP 800-53 SI-10 (Information Input Validation).
//   - NIST SP 800-218 PW.4 (Memory Safe Systems Programming).
//   - CWE-125 / CWE-787: Strict bounds verification on all weight & state slices.
//   - CWE-190 (Integer Overflow): Checked dimension multiplications.
// Dependencies: `crate::ops::{silu, softplus}`, `crate::TernaryError`.
// =============================================================================

use crate::ops::{silu, softplus};
use crate::TernaryError;

/// Persistent per-layer recurrent state for Mamba/SSM inference.
///
/// Memory footprint is strictly $O(d_{inner} \cdot (d_{conv} + d_{state}))$ —
/// independent of sequence length ($O(1)$ per generated token).
#[derive(Debug, Clone, PartialEq)]
pub struct SsmLayerState {
    /// Inner expanded channel dimension (`d_inner`).
    pub d_inner: usize,
    /// Causal depthwise 1D convolution kernel width (`d_conv`).
    pub d_conv: usize,
    /// Latent state-space dimension (`d_state`).
    pub d_state: usize,
    /// Rolling causal convolution window `[d_inner, d_conv]` (row-major).
    pub conv_state: Vec<f32>,
    /// Recurrent SSM hidden state `h` `[d_inner, d_state]` (row-major).
    pub ssm_state: Vec<f32>,
}

impl SsmLayerState {
    /// Allocates a zero-initialized [`SsmLayerState`] for `(d_inner, d_conv, d_state)`.
    ///
    /// # Security
    /// Rejects zero dimensions and checks multiplication overflow (`CWE-190`).
    pub fn new(d_inner: usize, d_conv: usize, d_state: usize) -> Result<Self, TernaryError> {
        if d_inner == 0 || d_conv == 0 || d_state == 0 {
            return Err(TernaryError::ZeroDimensions {
                rows: d_inner,
                cols: d_state,
            });
        }
        let conv_len = d_inner
            .checked_mul(d_conv)
            .ok_or_else(|| TernaryError::CorruptData("SSM conv_state overflow".into()))?;
        let ssm_len = d_inner
            .checked_mul(d_state)
            .ok_or_else(|| TernaryError::CorruptData("SSM ssm_state overflow".into()))?;
        Ok(Self {
            d_inner,
            d_conv,
            d_state,
            conv_state: vec![0.0f32; conv_len],
            ssm_state: vec![0.0f32; ssm_len],
        })
    }

    /// Resets both `conv_state` and `ssm_state` to zero for a fresh sequence.
    pub fn reset(&mut self) {
        self.conv_state.fill(0.0);
        self.ssm_state.fill(0.0);
    }
}

/// Borrowed parameter slices for a single Mamba/SSM selective scan step.
#[derive(Debug, Clone, Copy)]
pub struct SsmWeights<'a> {
    /// Depthwise causal conv1d weights `[d_inner, d_conv]` (row-major).
    pub conv_weight: &'a [f32],
    /// Optional depthwise conv1d bias `[d_inner]`.
    pub conv_bias: Option<&'a [f32]>,
    /// Input projection `x_proj` weights `[dt_rank + 2 * d_state, d_inner]` (row-major).
    pub x_proj_weight: &'a [f32],
    /// Time-step projection `dt_proj` weights `[d_inner, dt_rank]` (row-major).
    pub dt_proj_weight: &'a [f32],
    /// Optional `dt_proj` bias `[d_inner]`.
    pub dt_proj_bias: Option<&'a [f32]>,
    /// Log-space state transition matrix `A_log` `[d_inner, d_state]` (row-major).
    pub a_log: &'a [f32],
    /// Residual skip vector `D` `[d_inner]`.
    pub d_skip: &'a [f32],
    /// Rank of the delta time-step projection (`dt_rank`).
    pub dt_rank: usize,
}

/// Executes one autoregressive Mamba/SSM selective scan step:
///
/// 1. Causal depthwise `conv1d` over `state.conv_state` with new input `x` -> `SiLU` (`x_act`).
/// 2. Selective projection `(dt_raw, B, C) = x_proj(x_act)`.
/// 3. Discretization step size `dt = softplus(dt_proj(dt_raw) + dt_bias)`.
/// 4. Zero-Order Hold (ZOH) discretization:
///    `A_bar = exp(dt * (-exp(A_log)))`, `B_bar = dt * B`.
/// 5. Recurrent hidden state update: `h = A_bar * h + B_bar * x_act`.
/// 6. Output readout + gating: `y = sum_n(h_n * C_n) + D * x_act`, `out = y * silu(z)`.
///
/// # Security
/// Exhaustively verifies every weight, input, output, and state slice length using
/// checked arithmetic before any indexing (`CWE-125`, `CWE-787`, `CWE-190`).
pub fn ssm_step(
    x: &[f32],
    z: &[f32],
    weights: &SsmWeights<'_>,
    state: &mut SsmLayerState,
    out: &mut [f32],
) -> Result<(), TernaryError> {
    let d_inner = state.d_inner;
    let d_conv = state.d_conv;
    let d_state = state.d_state;
    let dt_rank = weights.dt_rank;

    if d_inner == 0 || d_conv == 0 || d_state == 0 || dt_rank == 0 {
        return Err(TernaryError::ZeroDimensions {
            rows: d_inner,
            cols: dt_rank,
        });
    }

    // Validate input/output lengths.
    if x.len() != d_inner || z.len() != d_inner || out.len() != d_inner {
        return Err(TernaryError::InputLengthMismatch {
            expected: d_inner,
            found: if x.len() != d_inner {
                x.len()
            } else if z.len() != d_inner {
                z.len()
            } else {
                out.len()
            },
        });
    }

    // Validate state buffers.
    let conv_len = d_inner
        .checked_mul(d_conv)
        .ok_or_else(|| TernaryError::CorruptData("SSM conv size overflow".into()))?;
    let ssm_len = d_inner
        .checked_mul(d_state)
        .ok_or_else(|| TernaryError::CorruptData("SSM state size overflow".into()))?;
    if state.conv_state.len() != conv_len || state.ssm_state.len() != ssm_len {
        return Err(TernaryError::CorruptData(
            "SSM state buffer dimensions do not match state metadata".into(),
        ));
    }

    // Validate weight buffers.
    let x_proj_rows = dt_rank
        .checked_add(
            2usize
                .checked_mul(d_state)
                .ok_or_else(|| TernaryError::CorruptData("SSM x_proj rows overflow".into()))?,
        )
        .ok_or_else(|| TernaryError::CorruptData("SSM x_proj rows overflow".into()))?;
    let x_proj_len = x_proj_rows
        .checked_mul(d_inner)
        .ok_or_else(|| TernaryError::CorruptData("SSM x_proj size overflow".into()))?;
    let dt_proj_len = d_inner
        .checked_mul(dt_rank)
        .ok_or_else(|| TernaryError::CorruptData("SSM dt_proj size overflow".into()))?;

    if weights.conv_weight.len() != conv_len {
        return Err(TernaryError::WeightLengthMismatch {
            expected: conv_len,
            found: weights.conv_weight.len(),
        });
    }
    if let Some(cb) = weights.conv_bias {
        if cb.len() != d_inner {
            return Err(TernaryError::WeightLengthMismatch {
                expected: d_inner,
                found: cb.len(),
            });
        }
    }
    if weights.x_proj_weight.len() != x_proj_len {
        return Err(TernaryError::WeightLengthMismatch {
            expected: x_proj_len,
            found: weights.x_proj_weight.len(),
        });
    }
    if weights.dt_proj_weight.len() != dt_proj_len {
        return Err(TernaryError::WeightLengthMismatch {
            expected: dt_proj_len,
            found: weights.dt_proj_weight.len(),
        });
    }
    if let Some(db) = weights.dt_proj_bias {
        if db.len() != d_inner {
            return Err(TernaryError::WeightLengthMismatch {
                expected: d_inner,
                found: db.len(),
            });
        }
    }
    if weights.a_log.len() != ssm_len {
        return Err(TernaryError::WeightLengthMismatch {
            expected: ssm_len,
            found: weights.a_log.len(),
        });
    }
    if weights.d_skip.len() != d_inner {
        return Err(TernaryError::WeightLengthMismatch {
            expected: d_inner,
            found: weights.d_skip.len(),
        });
    }

    // 1. Causal depthwise conv1d + SiLU activation.
    let mut x_act = vec![0.0f32; d_inner];
    for c in 0..d_inner {
        let base = c * d_conv;
        for k in 0..(d_conv - 1) {
            state.conv_state[base + k] = state.conv_state[base + k + 1];
        }
        state.conv_state[base + d_conv - 1] = x[c];

        let mut acc = weights.conv_bias.map_or(0.0, |b| b[c]);
        for k in 0..d_conv {
            acc += state.conv_state[base + k] * weights.conv_weight[base + k];
        }
        x_act[c] = silu(acc);
    }

    // 2. Selective projection: [dt_raw (dt_rank) || B (d_state) || C (d_state)] = x_proj * x_act.
    let mut proj = vec![0.0f32; x_proj_rows];
    for (r, projected) in proj.iter_mut().enumerate() {
        let w_row = &weights.x_proj_weight[r * d_inner..(r + 1) * d_inner];
        let mut acc = 0.0f32;
        for c in 0..d_inner {
            acc += w_row[c] * x_act[c];
        }
        *projected = acc;
    }
    let dt_raw = &proj[0..dt_rank];
    let b_vec = &proj[dt_rank..dt_rank + d_state];
    let c_vec = &proj[dt_rank + d_state..dt_rank + 2 * d_state];

    // 3-6. Per-channel dt = softplus(dt_proj(dt_raw) + bias), ZOH discretization,
    //      recurrent state update, readout, and SiLU(z) gating.
    for c in 0..d_inner {
        let dt_w_row = &weights.dt_proj_weight[c * dt_rank..(c + 1) * dt_rank];
        let mut dt_pre = weights.dt_proj_bias.map_or(0.0, |b| b[c]);
        for k in 0..dt_rank {
            dt_pre += dt_w_row[k] * dt_raw[k];
        }
        let dt = softplus(dt_pre);

        let xc = x_act[c];
        let s_base = c * d_state;
        let mut y_c = weights.d_skip[c] * xc;

        for n in 0..d_state {
            // A = -exp(A_log) < 0 ensures exponential stability (decay) for dt > 0.
            let a = -(weights.a_log[s_base + n].exp());
            let a_bar = (dt * a).exp();
            let b_bar = dt * b_vec[n];
            let h_new = a_bar * state.ssm_state[s_base + n] + b_bar * xc;
            state.ssm_state[s_base + n] = h_new;
            y_c += h_new * c_vec[n];
        }

        out[c] = y_c * silu(z[c]);
    }

    Ok(())
}

impl SsmLayerState {
    /// Allocates a zero state for one Mamba-2 layer (mock audit MA-25, Granite 4 hybrid).
    ///
    /// `conv_channels` is `d_inner + 2 * n_group * d_state` (the convolved `x`, `B` and `C`); the recurrent state is
    /// `[n_head, head_dim, d_state]` = `d_inner * d_state` values.
    ///
    /// # Security
    /// Rejects zero dimensions and checks every multiplication (`CWE-190`).
    pub fn new_mamba2(
        d_inner: usize,
        conv_channels: usize,
        d_conv: usize,
        d_state: usize,
    ) -> Result<Self, TernaryError> {
        if d_inner == 0 || conv_channels == 0 || d_conv == 0 || d_state == 0 {
            return Err(TernaryError::ZeroDimensions {
                rows: d_inner,
                cols: d_state,
            });
        }
        let conv_len = conv_channels
            .checked_mul(d_conv)
            .ok_or_else(|| TernaryError::CorruptData("Mamba-2 conv_state overflow".into()))?;
        let ssm_len = d_inner
            .checked_mul(d_state)
            .ok_or_else(|| TernaryError::CorruptData("Mamba-2 ssm_state overflow".into()))?;
        Ok(Self {
            d_inner,
            d_conv,
            d_state,
            conv_state: vec![0.0f32; conv_len],
            ssm_state: vec![0.0f32; ssm_len],
        })
    }
}

/// Borrowed parameters of one Mamba-2 mixer (the layout llama.cpp's `build_mamba2_layer` reads from GGUF).
#[derive(Debug, Clone, Copy)]
pub struct Mamba2Weights<'a> {
    /// Depthwise causal conv1d weights `[conv_channels, d_conv]` (row-major).
    pub conv_weight: &'a [f32],
    /// Optional conv1d bias `[conv_channels]`.
    pub conv_bias: Option<&'a [f32]>,
    /// Time-step bias `[n_head]`, added before softplus.
    pub dt_bias: &'a [f32],
    /// Per-head decay `A` `[n_head]`, already `-exp(A_log)` as GGUF stores it (`ssm_a`).
    pub a: &'a [f32],
    /// Per-head skip `D` `[n_head]`.
    pub d_skip: &'a [f32],
    /// Grouped RMS norm weight `[d_inner]`, applied after the `silu(z)` gate.
    pub norm_weight: &'a [f32],
    /// Number of heads (`ssm.time_step_rank`).
    pub n_head: usize,
    /// Number of `B`/`C` groups (`ssm.group_count`); `n_head` must be a multiple of it.
    pub n_group: usize,
    /// RMS norm epsilon.
    pub eps: f32,
}

/// One autoregressive Mamba-2 step (SSD recurrence, following llama.cpp `ggml_ssm_scan` for Mamba-2).
///
/// `zxbcdt` is the `in_proj` output `[d_inner (z) | d_inner + 2*G*N (xBC) | n_head (dt)]`. Steps:
/// 1. causal depthwise conv over `xBC`, plus bias, then SiLU; split into `x`, `B` `[G, N]`, `C` `[G, N]`;
/// 2. per head `h` (group `g = h / (n_head / G)`): `dt = softplus(dt_raw + dt_bias)`, `dA = exp(dt * A[h])`,
///    `state = state * dA + B[g] * x * dt`, `y = state . C[g] + D[h] * x`;
/// 3. `y = y * silu(z)`, then RMS norm over each of the `G` groups of `d_inner / G` values, times `norm_weight`.
///
/// # Security
/// Every slice length is checked with overflow-checked arithmetic before any indexing (`CWE-125`, `CWE-787`,
/// `CWE-190`); a head count that is not a multiple of the group count is refused (`CWE-754`).
pub fn mamba2_step(
    zxbcdt: &[f32],
    weights: &Mamba2Weights<'_>,
    state: &mut SsmLayerState,
    out: &mut [f32],
) -> Result<(), TernaryError> {
    let d_inner = state.d_inner;
    let d_conv = state.d_conv;
    let d_state = state.d_state;
    let n_head = weights.n_head;
    let n_group = weights.n_group;
    if n_head == 0
        || n_group == 0
        || !n_head.is_multiple_of(n_group)
        || !d_inner.is_multiple_of(n_head)
        || !d_inner.is_multiple_of(n_group)
    {
        return Err(TernaryError::CorruptData(format!(
            "Mamba-2 geometry is not valid: d_inner {d_inner}, heads {n_head}, groups {n_group}"
        )));
    }
    let head_dim = d_inner / n_head;
    let heads_per_group = n_head / n_group;
    let bc = n_group
        .checked_mul(d_state)
        .ok_or_else(|| TernaryError::CorruptData("Mamba-2 B/C size overflow".into()))?;
    let conv_ch = d_inner
        .checked_add(2 * bc)
        .ok_or_else(|| TernaryError::CorruptData("Mamba-2 conv channel overflow".into()))?;
    let total = d_inner
        .checked_add(conv_ch)
        .and_then(|v| v.checked_add(n_head))
        .ok_or_else(|| TernaryError::CorruptData("Mamba-2 in_proj size overflow".into()))?;
    if zxbcdt.len() != total {
        return Err(TernaryError::InputLengthMismatch {
            expected: total,
            found: zxbcdt.len(),
        });
    }
    if out.len() != d_inner {
        return Err(TernaryError::InputLengthMismatch {
            expected: d_inner,
            found: out.len(),
        });
    }
    let conv_len = conv_ch
        .checked_mul(d_conv)
        .ok_or_else(|| TernaryError::CorruptData("Mamba-2 conv size overflow".into()))?;
    let ssm_len = d_inner
        .checked_mul(d_state)
        .ok_or_else(|| TernaryError::CorruptData("Mamba-2 state size overflow".into()))?;
    if state.conv_state.len() != conv_len || state.ssm_state.len() != ssm_len {
        return Err(TernaryError::CorruptData(
            "Mamba-2 state buffer dimensions do not match the layer".into(),
        ));
    }
    let check = |found: usize, expected: usize| -> Result<(), TernaryError> {
        if found == expected {
            Ok(())
        } else {
            Err(TernaryError::WeightLengthMismatch { expected, found })
        }
    };
    check(weights.conv_weight.len(), conv_len)?;
    if let Some(b) = weights.conv_bias {
        check(b.len(), conv_ch)?;
    }
    check(weights.dt_bias.len(), n_head)?;
    check(weights.a.len(), n_head)?;
    check(weights.d_skip.len(), n_head)?;
    check(weights.norm_weight.len(), d_inner)?;

    let (z, rest) = zxbcdt.split_at(d_inner);
    let (xbc_in, dt_raw) = rest.split_at(conv_ch);

    // 1. Causal depthwise conv over the rolling window, then SiLU.
    let mut xbc = vec![0.0f32; conv_ch];
    for c in 0..conv_ch {
        let base = c * d_conv;
        state.conv_state.copy_within(base + 1..base + d_conv, base);
        state.conv_state[base + d_conv - 1] = xbc_in[c];
        let mut acc = weights.conv_bias.map_or(0.0, |b| b[c]);
        for k in 0..d_conv {
            acc += state.conv_state[base + k] * weights.conv_weight[base + k];
        }
        xbc[c] = silu(acc);
    }
    let (x, bcs) = xbc.split_at(d_inner);
    let (b_all, c_all) = bcs.split_at(bc);

    // 2. Per-head selective scan.
    let mut y = vec![0.0f32; d_inner];
    #[allow(clippy::needless_range_loop)]
    // `h` indexes five per-head arrays and the head's slice of the state.
    for h in 0..n_head {
        let dt = softplus(dt_raw[h] + weights.dt_bias[h]);
        let da = (dt * weights.a[h]).exp();
        let g = h / heads_per_group;
        let b = &b_all[g * d_state..(g + 1) * d_state];
        let c = &c_all[g * d_state..(g + 1) * d_state];
        for d in 0..head_dim {
            let i = h * head_dim + d;
            let x_dt = x[i] * dt;
            let row = &mut state.ssm_state[i * d_state..(i + 1) * d_state];
            let mut acc = 0.0f32;
            for s in 0..d_state {
                let v = row[s] * da + b[s] * x_dt;
                row[s] = v;
                acc += v * c[s];
            }
            y[i] = acc + weights.d_skip[h] * x[i];
        }
    }

    // 3. Gate with silu(z), then grouped RMS norm.
    for (yi, &zi) in y.iter_mut().zip(z) {
        *yi *= silu(zi);
    }
    let group_len = d_inner / n_group;
    for g in 0..n_group {
        let seg = &y[g * group_len..(g + 1) * group_len];
        let mean_sq = seg.iter().map(|v| v * v).sum::<f32>() / group_len as f32;
        let inv = 1.0 / (mean_sq + weights.eps).sqrt();
        for j in 0..group_len {
            let i = g * group_len + j;
            out[i] = y[i] * inv * weights.norm_weight[i];
        }
    }
    Ok(())
}

#[cfg(test)]
mod mamba2_tests {
    use super::*;

    /// One head, one group, head_dim 1, d_state 1, d_conv 1: every step can be worked out by hand.
    #[test]
    fn mamba2_step_matches_the_hand_computed_recurrence() {
        let conv_w = [1.0f32, 1.0, 1.0]; // x, B, C channels, kernel 1
        let w = Mamba2Weights {
            conv_weight: &conv_w,
            conv_bias: None,
            dt_bias: &[0.0],
            a: &[-1.0],
            d_skip: &[0.5],
            norm_weight: &[2.0],
            n_head: 1,
            n_group: 1,
            eps: 0.0,
        };
        let mut st = SsmLayerState::new_mamba2(1, 3, 1, 1).unwrap();
        let mut out = [0.0f32];
        // z = 1, x = 1, B = 1, C = 1, dt_raw = 0
        mamba2_step(&[1.0, 1.0, 1.0, 1.0, 0.0], &w, &mut st, &mut out).unwrap();
        let (xs, dt) = (silu(1.0), softplus(0.0));
        let h1 = xs * xs * dt; // B * x * dt with B = silu(1)
        assert!((st.ssm_state[0] - h1).abs() < 1e-6);
        // y = h1 * C + D * x, gated, then RMS-normed over one value: sign(y) * 2.
        assert!((out[0] - 2.0).abs() < 1e-5);
        // Second step with x = 0: the state decays by exp(dt * A).
        mamba2_step(&[1.0, 0.0, 1.0, 1.0, 0.0], &w, &mut st, &mut out).unwrap();
        assert!((st.ssm_state[0] - h1 * (-dt).exp()).abs() < 1e-6);
    }

    #[test]
    fn mamba2_heads_share_their_group_and_bad_geometry_is_refused() {
        // 2 heads, 1 group, head_dim 1, d_state 2, d_conv 2.
        let (d_inner, n, conv_ch) = (2usize, 2usize, 2 + 2 * 2);
        let conv_w = vec![0.5f32; conv_ch * 2];
        let ones = [1.0f32; 2];
        let w = Mamba2Weights {
            conv_weight: &conv_w,
            conv_bias: None,
            dt_bias: &[0.1, -0.1],
            a: &[-0.5, -2.0],
            d_skip: &[1.0, 1.0],
            norm_weight: &ones,
            n_head: 2,
            n_group: 1,
            eps: 1e-6,
        };
        let mut st = SsmLayerState::new_mamba2(d_inner, conv_ch, 2, n).unwrap();
        let input: Vec<f32> = (0..d_inner + conv_ch + 2).map(|i| 0.1 * i as f32).collect();
        let mut out = [0.0f32; 2];
        mamba2_step(&input, &w, &mut st, &mut out).unwrap();
        assert!(out.iter().all(|v| v.is_finite()));
        assert!(mamba2_step(&input[1..], &w, &mut st, &mut out).is_err());
        let bad = Mamba2Weights { n_group: 3, ..w };
        assert!(mamba2_step(&input, &bad, &mut st, &mut out).is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ssm_step_analytical_zoh_recurrence_and_state_decay() {
        // Minimal 1-channel, d_conv=1, d_state=1, dt_rank=1 analytical check
        let d_inner = 1;
        let d_conv = 1;
        let d_state = 1;
        let dt_rank = 1;

        let conv_weight = [1.0f32];
        let conv_bias = [0.0f32];
        // x_proj: dt_raw = 0.0*x, B = 1.0*x, C = 2.0*x
        let x_proj_weight = [0.0f32, 1.0, 2.0];
        let dt_proj_weight = [1.0f32];
        let dt_proj_bias = [0.0f32]; // softplus(0) = ln(2)
        let a_log = [0.0f32]; // A = -exp(0) = -1.0
        let d_skip = [0.5f32];

        let weights = SsmWeights {
            conv_weight: &conv_weight,
            conv_bias: Some(&conv_bias),
            x_proj_weight: &x_proj_weight,
            dt_proj_weight: &dt_proj_weight,
            dt_proj_bias: Some(&dt_proj_bias),
            a_log: &a_log,
            d_skip: &d_skip,
            dt_rank,
        };

        let mut state = SsmLayerState::new(d_inner, d_conv, d_state).unwrap();
        let mut out = [0.0f32; 1];

        // Step 1: x = 1.0, z = 1.0
        ssm_step(&[1.0], &[1.0], &weights, &mut state, &mut out).unwrap();
        let x_act = silu(1.0);
        let dt = softplus(0.0); // ln(2)
        let a_bar = (-dt).exp(); // 0.5
        let b_val = x_act;
        let c_val = 2.0 * x_act;
        let h1 = dt * b_val * x_act;
        let expected_y1 = (h1 * c_val + 0.5 * x_act) * silu(1.0);

        assert!((state.ssm_state[0] - h1).abs() < 1e-5);
        assert!((out[0] - expected_y1).abs() < 1e-5);

        // Step 2: x = 0.0 -> x_act = 0 -> h2 = a_bar * h1 = 0.5 * h1!
        ssm_step(&[0.0], &[1.0], &weights, &mut state, &mut out).unwrap();
        assert!((state.ssm_state[0] - a_bar * h1).abs() < 1e-5);
        assert!((out[0] - 0.0).abs() < 1e-6); // C=0 and x_act=0
    }

    #[test]
    fn test_ssm_causal_conv_shifts_state_correctly() {
        let d_inner = 2;
        let d_conv = 3;
        let d_state = 2;
        let dt_rank = 1;

        let conv_weight = vec![0.25f32; d_inner * d_conv];
        let x_proj_weight = vec![0.1f32; (dt_rank + 2 * d_state) * d_inner];
        let dt_proj_weight = vec![0.2f32; d_inner * dt_rank];
        let a_log = vec![-0.5f32; d_inner * d_state];
        let d_skip = vec![1.0f32; d_inner];

        let weights = SsmWeights {
            conv_weight: &conv_weight,
            conv_bias: None,
            x_proj_weight: &x_proj_weight,
            dt_proj_weight: &dt_proj_weight,
            dt_proj_bias: None,
            a_log: &a_log,
            d_skip: &d_skip,
            dt_rank,
        };

        let mut state = SsmLayerState::new(d_inner, d_conv, d_state).unwrap();
        let mut out1 = [0.0f32; 2];
        let mut out2 = [0.0f32; 2];
        ssm_step(&[1.0, 2.0], &[0.5, -0.5], &weights, &mut state, &mut out1).unwrap();
        assert_eq!(&state.conv_state[0..3], &[0.0, 0.0, 1.0]);
        assert_eq!(&state.conv_state[3..6], &[0.0, 0.0, 2.0]);

        ssm_step(&[3.0, 4.0], &[0.5, -0.5], &weights, &mut state, &mut out2).unwrap();
        assert_eq!(&state.conv_state[0..3], &[0.0, 1.0, 3.0]);
        assert_eq!(&state.conv_state[3..6], &[0.0, 2.0, 4.0]);
        assert_ne!(out1, out2);
        assert!(out2.iter().all(|v| v.is_finite()));
    }
}
