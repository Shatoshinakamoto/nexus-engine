// =============================================================================
// File: crates/nexus-runtime/src/sd_blocks/par.rs
// @security CWE-20 / CWE-119 / CWE-190 / CWE-400, NIST SP 800-53 SI-10 (detail below)
// Purpose: LTX-E32 (docs/roadmap/LTX-CONCEPTS-PLAN.md). The element-wise layers of the diffusion blocks on every
//          processor core. candle 0.11.1 runs group normalisation, SiLU, the GELU gate, additions and nearest-pixel
//          upsampling on ONE core, one full pass over memory per operation. Once the convolutions were fast, those
//          passes were a quarter of SD-Turbo's step and a third of its decoder.
//          Every function here gives candle's result BIT FOR BIT (tests below): the same operations in the same
//          order on every element, and candle's own summation kernel for the group statistics. Only the number of
//          cores and the number of passes over memory differ, so a picture does not change because of this file.
//          Two exceptions, used only by SD-Turbo's opt-in fast kernels (`fast::build_fast_shared`): `Act::FastSilu`
//          and `geglu_tanh_fast` take a vectorised exponential and differ from candle by float rounding.
//          Used by blocks built inside one of the builders of fast.rs (`build_parallel`, `build_fast`, ..); everything
//          else keeps candle's operations.
// Inputs:  tensors made by the U-Net and the autoencoder themselves; no file or network input arrives here.
// Outputs: tensors of the shape candle would return.
// Security controls:
//   - CWE-119: one `unsafe` call, candle's own `vec_reduce_sum`, given the pointer and the length of one live
//     slice. Everything else is safe slice code.
//   - CWE-20 / CWE-190: shapes are checked before any buffer is made; size products are checked.
//   - CWE-400: each function makes exactly one output buffer; the passes it replaces made up to nine.
//   - Fail safe: a tensor that is not CPU f32 goes through candle's operations instead.
// Dependencies: candle-core / candle-nn, rayon and pulp, all already pinned by this crate. No new crate.
// =============================================================================

use candle_core::cpu::kernels::VecOps;
use candle_core::{bail, DType, Device, Result, Tensor};
use candle_nn as nn;
use candle_nn::Module;
use rayon::prelude::*;

use super::fast::{building_fast_exp, building_parallel, exp_fast, mul, wide, with_f32};

/// Elements handled between two element-wise loops, so a block stays in the first-level cache.
const BLOCK: usize = 2048;

/// True when `x` can take the paths in this file.
fn cpu_f32(x: &Tensor) -> bool {
    x.dtype() == DType::F32 && matches!(x.device(), Device::Cpu)
}

/// candle's sum of a contiguous run (same lanes, same order, so the same rounding).
fn sum(xs: &[f32]) -> f32 {
    let mut total = 0f32;
    // SAFETY: pointer and length come from one live slice; the kernel reads `len` elements and writes one f32.
    unsafe { <f32 as VecOps>::vec_reduce_sum(xs.as_ptr(), &mut total, xs.len()) };
    total
}

/// The activation after a normalisation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    None,
    /// SiLU as candle computes it, bit for bit.
    Silu,
    /// SiLU with the vectorised exponential of fast.rs: the same to about one part in ten million, and several
    /// times faster (LTX-E32, SD-Turbo's opt-in fast kernels).
    FastSilu,
}

impl Act {
    /// The SiLU for a block built right now.
    pub fn silu_now() -> Self {
        if building_fast_exp() {
            Act::FastSilu
        } else {
            Act::Silu
        }
    }
}

/// Group normalisation that can fuse the addition before it and the SiLU after it into the same pass.
#[derive(Debug, Clone)]
pub struct GroupNorm {
    candle: nn::GroupNorm,
    /// Weight and bias per channel, group count and epsilon, when built for the parallel path.
    par: Option<Params>,
}

#[derive(Debug, Clone)]
struct Params {
    weight: Vec<f32>,
    bias: Vec<f32>,
    groups: usize,
    eps: f64,
    /// What `forward_silu` applies.
    silu: Act,
}

/// Drop-in for `candle_nn::group_norm` (same arguments, same errors).
pub fn group_norm(
    groups: usize,
    channels: usize,
    eps: f64,
    vs: nn::VarBuilder,
) -> Result<GroupNorm> {
    if groups == 0 {
        bail!("group norm needs at least one group");
    }
    let weight = vs.get_with_hints(channels, "weight", nn::Init::Const(1.))?;
    let bias = vs.get_with_hints(channels, "bias", nn::Init::Const(0.))?;
    let par = if building_parallel() && cpu_f32(&weight) && cpu_f32(&bias) {
        Some(Params {
            weight: with_f32(&weight, |s| s.to_vec())?,
            bias: with_f32(&bias, |s| s.to_vec())?,
            groups,
            eps,
            silu: Act::silu_now(),
        })
    } else {
        None
    };
    Ok(GroupNorm {
        candle: nn::GroupNorm::new(weight, bias, channels, groups, eps)?,
        par,
    })
}

impl GroupNorm {
    /// `silu(norm(x + add))`, `add` being one value per picture and channel (`[batch, channels]`).
    ///
    /// # Errors
    /// A shape this layer does not accept.
    pub fn forward_silu(&self, x: &Tensor, add: Option<&Tensor>) -> Result<Tensor> {
        if let Some(p) = self.par.as_ref().filter(|_| cpu_f32(x)) {
            return p.run(x, add, p.silu);
        }
        let x = match add {
            Some(t) => x.broadcast_add(&t.unsqueeze(2)?.unsqueeze(3)?)?,
            None => x.clone(),
        };
        nn::ops::silu(&self.candle.forward(&x)?)
    }
}

impl Module for GroupNorm {
    fn forward(&self, x: &Tensor) -> Result<Tensor> {
        match self.par.as_ref().filter(|_| cpu_f32(x)) {
            Some(p) => p.run(x, None, Act::None),
            None => self.candle.forward(x),
        }
    }
}

impl Params {
    /// One task per (picture, group): the group's statistics, then its output.
    fn run(&self, x: &Tensor, add: Option<&Tensor>, act: Act) -> Result<Tensor> {
        let dims = x.dims().to_vec();
        // SECURITY: CWE-20 / CWE-190 - shape checked and sizes multiplied with overflow checks before any buffer.
        if dims.len() < 3 || dims[1] != self.weight.len() || self.bias.len() != dims[1] {
            bail!("group norm: input {dims:?}, {} channels", self.weight.len());
        }
        let (batch, channels) = (dims[0], dims[1]);
        let plane = mul(&dims[2..])?;
        let per_group = channels / self.groups;
        let len = mul(&[per_group, plane])?;
        if len == 0 || batch == 0 {
            return zeros(&dims);
        }
        let shift = match add {
            Some(t) if t.dims() != [batch, channels] => {
                bail!("group norm: shift {:?} for {batch} x {channels}", t.dims())
            }
            Some(t) => Some(with_f32(t, |s| s.to_vec())?),
            None => None,
        };
        let shift = shift.as_deref();
        // candle divides by multiplying with the reciprocal: keep its operations, so the bits stay the same.
        let per = (1.0 / len as f64) as f32;
        let eps = self.eps as f32;
        let arch = pulp::Arch::new();
        let mut out = vec![0f32; mul(&dims)?];
        with_f32(x, |xs| {
            out.par_chunks_mut(len)
                .zip(xs.par_chunks(len))
                .enumerate()
                .for_each(|(i, (o, x))| {
                    let first = (i % self.groups) * per_group;
                    let at = |c: usize| shift.map_or(0.0, |s| s[(i / self.groups) * channels + c]);
                    // Mean, over x + shift when there is one.
                    let total = if shift.is_some() {
                        for (c, (o, x)) in o.chunks_mut(plane).zip(x.chunks(plane)).enumerate() {
                            shift_by(arch, o, x, at(first + c));
                        }
                        sum(o)
                    } else {
                        sum(x)
                    };
                    let mean = total * per + 0.0;
                    // Variance: the squares go through the output buffer, which is overwritten right after.
                    for (c, (o, x)) in o.chunks_mut(plane).zip(x.chunks(plane)).enumerate() {
                        squares(arch, o, x, shift.map(|_| at(first + c)), mean);
                    }
                    let var = sum(o) * per + 0.0;
                    let sd = (var * 1.0 + eps).sqrt();
                    for (c, (o, x)) in o.chunks_mut(plane).zip(x.chunks(plane)).enumerate() {
                        let c = first + c;
                        let by = (mean, sd, self.weight[c], self.bias[c]);
                        normalize(arch, o, x, by, shift.map(|_| at(c)), act);
                    }
                });
        })?;
        Tensor::from_vec(out, dims, x.device())
    }
}

/// Mean and variance of every group of `x` (`[batch, channels, ...]`, `groups` dividing `channels`), each
/// `[batch, groups, 1]`: candle's `mean_keepdim` over the group and over the centred squares, one task per group.
///
/// Memory: each running task holds one group (1/32 of a layer) of centred squares.
///
/// # Errors
/// A shape that does not divide into the groups, or a tensor that is not CPU f32.
pub fn group_stats(x: &Tensor, groups: usize) -> Result<(Tensor, Tensor)> {
    let dims = x.dims().to_vec();
    if dims.len() < 3 || groups == 0 || !dims[1].is_multiple_of(groups) || x.elem_count() == 0 {
        bail!("group statistics: input {dims:?}, {groups} groups");
    }
    let len = x.elem_count() / (dims[0] * groups);
    let per = (1.0 / len as f64) as f32;
    let arch = pulp::Arch::new();
    let both: Vec<(f32, f32)> = with_f32(x, |xs| {
        xs.par_chunks(len)
            .map(|x| {
                let mean = sum(x) * per + 0.0;
                let mut centred = vec![0f32; len];
                squares(arch, &mut centred, x, None, mean);
                (mean, sum(&centred) * per + 0.0)
            })
            .collect()
    })?;
    let (mean, var): (Vec<f32>, Vec<f32>) = both.into_iter().unzip();
    let shape = (dims[0], groups, 1);
    Ok((
        Tensor::from_vec(mean, shape, x.device())?,
        Tensor::from_vec(var, shape, x.device())?,
    ))
}

/// Normalises `x` (`[1, channels, height, width]`, or any band of its rows) with given group statistics:
/// `(x - mean) / sqrt(var + eps) * weight + bias`, then `act`.
///
/// # Errors
/// Shapes that do not fit together, or tensors that are not CPU f32.
pub fn norm_with(
    x: &Tensor,
    (mean, var, eps): (&Tensor, &Tensor, f64),
    (weight, bias): (&Tensor, &Tensor),
    act: Act,
) -> Result<Tensor> {
    let (b, c, h, w) = x.dims4()?;
    let values = |t: &Tensor| with_f32(t, |s| s.to_vec());
    let (mean, var, weight, bias) = (values(mean)?, values(var)?, values(weight)?, values(bias)?);
    let groups = mean.len();
    // SECURITY: CWE-20 - every index used below follows from these equalities.
    if b != 1
        || groups == 0
        || var.len() != groups
        || !c.is_multiple_of(groups)
        || weight.len() != c
        || bias.len() != c
        || x.elem_count() == 0
    {
        bail!("norm: input {:?}, {groups} groups", x.dims());
    }
    let (per_group, plane) = (c / groups, mul(&[h, w])?);
    let arch = pulp::Arch::new();
    let mut out = vec![0f32; x.elem_count()];
    with_f32(x, |xs| {
        out.par_chunks_mut(plane)
            .zip(xs.par_chunks(plane))
            .enumerate()
            .for_each(|(i, (o, x))| {
                let g = i / per_group;
                let sd = (var[g] * 1.0 + eps as f32).sqrt();
                normalize(arch, o, x, (mean[g], sd, weight[i], bias[i]), None, act);
            });
    })?;
    Tensor::from_vec(out, (b, c, h, w), x.device())
}

/// One channel: `(t + x - mean) / sd * w + b`, then `act`, a cache-sized block at a time.
fn normalize(
    arch: pulp::Arch,
    o: &mut [f32],
    x: &[f32],
    by: (f32, f32, f32, f32),
    shift: Option<f32>,
    act: Act,
) {
    for (o, x) in o.chunks_mut(BLOCK).zip(x.chunks(BLOCK)) {
        scale_and_move(arch, o, x, by, shift);
        match act {
            Act::None => {}
            // candle's own operations, one element at a time (the C library's exponential).
            Act::Silu => {
                for o in o.iter_mut() {
                    *o /= 1.0 + (-*o).exp();
                }
            }
            Act::FastSilu => fast_silu(arch, o),
        }
    }
}

wide! {
    /// `o = (t + x - mean) / sd * w + b`; `by` is (mean, sd, w, b).
    fn scale_and_move<'a>(o: &'a mut [f32], x: &'a [f32], by: (f32, f32, f32, f32), shift: Option<f32>) {
        let ((mean, sd, w, b), (t, on)) = (by, (shift.unwrap_or(0.0), shift.is_some()));
        for (o, &x) in o.iter_mut().zip(x) {
            *o = (shifted(x, t, on) - mean) / sd * w + b;
        }
    }
}

wide! {
    /// SiLU in place, with the vectorised exponential.
    fn fast_silu<'a>(o: &'a mut [f32]) {
        for o in o.iter_mut() {
            *o /= 1.0 + exp_fast(-*o);
        }
    }
}

wide! {
    /// `o = t + x`.
    fn shift_by<'a>(o: &'a mut [f32], x: &'a [f32], t: f32) {
        for (o, &x) in o.iter_mut().zip(x) {
            *o = t + x;
        }
    }
}

wide! {
    /// `o = (t + x - mean)^2`.
    fn squares<'a>(o: &'a mut [f32], x: &'a [f32], shift: Option<f32>, mean: f32) {
        let (t, on) = (shift.unwrap_or(0.0), shift.is_some());
        for (o, &x) in o.iter_mut().zip(x) {
            let d = shifted(x, t, on) - mean;
            *o = d * d;
        }
    }
}

wide! {
    /// `o = (a + b) * by`, with candle's operations for a scaled tensor.
    fn scaled_sum<'a>(o: &'a mut [f32], a: &'a [f32], b: &'a [f32], by: f32) {
        for (o, (&a, &b)) in o.iter_mut().zip(a.iter().zip(b)) {
            *o = (a + b) * by + 0.0;
        }
    }
}

wide! {
    /// `o = h * gelu(g)` (the tanh approximation), with the vectorised exponential.
    fn fast_gate<'a>(o: &'a mut [f32], h: &'a [f32], g: &'a [f32]) {
        /// Minus twice sqrt(2 / pi).
        const K: f32 = -1.595_769_2;
        for ((o, &h), &g) in o.iter_mut().zip(h).zip(g) {
            *o = h * g / (1.0 + exp_fast(K * g * (1.0 + 0.044715 * g * g)));
        }
    }
}

/// `t + x`, or `x` untouched without a shift (adding zero would turn -0.0 into 0.0).
#[inline(always)]
fn shifted(x: f32, t: f32, on: bool) -> f32 {
    if on {
        t + x
    } else {
        x
    }
}

/// The empty result for an empty input.
fn zeros(dims: &[usize]) -> Result<Tensor> {
    Tensor::zeros(dims, DType::F32, &Device::Cpu)
}

/// `(a + b) / scale`, as a residual block ends.
///
/// # Errors
/// Different shapes.
pub fn add_scaled(a: &Tensor, b: &Tensor, scale: f64) -> Result<Tensor> {
    if !cpu_f32(a) || !cpu_f32(b) || a.elem_count() == 0 {
        return (a + b)? / scale;
    }
    if a.dims() != b.dims() {
        bail!("add: {:?} and {:?}", a.dims(), b.dims());
    }
    let by = (1.0 / scale) as f32;
    let arch = pulp::Arch::new();
    let mut out = vec![0f32; a.elem_count()];
    with_f32(a, |a| {
        with_f32(b, |b| {
            out.par_chunks_mut(32 * BLOCK)
                .zip(a.par_chunks(32 * BLOCK).zip(b.par_chunks(32 * BLOCK)))
                .for_each(|(o, (a, b))| scaled_sum(arch, o, a, b, by));
        })
    })??;
    Tensor::from_vec(out, a.dims(), a.device())
}

/// GEGLU with candle's `gelu` (the tanh approximation): `x[..., :n] * gelu(x[..., n:])`.
///
/// # Errors
/// An odd last dimension.
pub fn geglu_tanh(x: &Tensor) -> Result<Tensor> {
    /// candle's constant, sqrt(2 / pi).
    const K: f32 = 0.797_884_6;
    super::fast::geglu_with(x, |g| {
        0.5 * g * (1.0 + (K * g * (1.0 + 0.044715 * g * g)).tanh())
    })
}

/// [`geglu_tanh`] with the vectorised exponential of fast.rs (LTX-E32, SD-Turbo's opt-in fast kernels). Uses
/// `(1 + tanh(y)) / 2 = 1 / (1 + exp(-2y))`; the result differs from candle's by float rounding.
///
/// # Errors
/// An odd last dimension, or a tensor that is not CPU f32.
pub fn geglu_tanh_fast(x: &Tensor) -> Result<Tensor> {
    let mut dims = x.dims().to_vec();
    let two_n = dims.last().copied().unwrap_or(0);
    if two_n == 0 || !two_n.is_multiple_of(2) {
        bail!("geglu: last dimension {two_n} is not even");
    }
    let n = two_n / 2;
    let arch = pulp::Arch::new();
    let mut out = vec![0f32; x.elem_count() / 2];
    with_f32(x, |xs| {
        out.par_chunks_mut(n)
            .zip(xs.par_chunks(two_n))
            .for_each(|(o, x)| {
                let (h, g) = x.split_at(n);
                fast_gate(arch, o, h, g);
            });
    })?;
    if let Some(last) = dims.last_mut() {
        *last = n;
    }
    Tensor::from_vec(out, dims, x.device())
}

/// Nearest-pixel upsampling by two in both directions.
///
/// # Errors
/// An input that is not `[batch, channels, height, width]`.
pub fn upsample_2x(x: &Tensor) -> Result<Tensor> {
    let (b, c, h, w) = x.dims4()?;
    if !cpu_f32(x) || x.elem_count() == 0 {
        return x.upsample_nearest2d(2 * h, 2 * w);
    }
    let row = mul(&[2, w])?;
    let mut out = vec![0f32; mul(&[b, c, 2, h, row])?];
    with_f32(x, |xs| {
        // Two equal output rows per source row.
        out.par_chunks_mut(2 * row)
            .zip(xs.par_chunks(w))
            .with_min_len(16)
            .for_each(|(o, s)| {
                let (top, bottom) = o.split_at_mut(row);
                for (o, &v) in top.chunks_exact_mut(2).zip(s) {
                    o[0] = v;
                    o[1] = v;
                }
                bottom.copy_from_slice(top);
            });
    })?;
    Tensor::from_vec(out, (b, c, 2 * h, 2 * w), x.device())
}

#[cfg(test)]
mod tests {
    use super::super::fast::{build_fast, build_fast_shared};
    use super::*;

    /// Every bit equal, -0.0 and 0.0 told apart.
    fn same_bits(a: &Tensor, b: &Tensor) -> bool {
        let v = |t: &Tensor| t.flatten_all().unwrap().to_vec1::<f32>().unwrap();
        a.dims() == b.dims()
            && v(a)
                .iter()
                .zip(v(b))
                .all(|(x, y)| x.to_bits() == y.to_bits())
    }

    fn randn(shape: &[usize], std: f32) -> Tensor {
        Tensor::randn(0.3f32, std, shape, &Device::Cpu).unwrap()
    }

    #[test]
    fn group_norm_is_candles_bit_for_bit_alone_and_fused() {
        for (b, c, groups, h, w) in [
            (1usize, 32usize, 32usize, 7usize, 9usize),
            (2, 64, 32, 5, 3),
            (1, 12, 4, 1, 1),
            (2, 8, 2, 33, 70),
        ] {
            let mut ts = std::collections::HashMap::new();
            ts.insert("weight".to_string(), randn(&[c], 1.0));
            ts.insert("bias".to_string(), randn(&[c], 1.0));
            let vb = || nn::VarBuilder::from_tensors(ts.clone(), DType::F32, &Device::Cpu);
            let theirs = nn::group_norm(groups, c, 1e-6, vb()).unwrap();
            let ours = build_fast(true, || group_norm(groups, c, 1e-6, vb()).unwrap());
            let plain = group_norm(groups, c, 1e-6, vb()).unwrap();
            assert!(ours.par.is_some() && plain.par.is_none());
            let (x, t) = (randn(&[b, c, h, w], 2.0), randn(&[b, c], 1.0));
            let want = theirs.forward(&x).unwrap();
            assert!(same_bits(&ours.forward(&x).unwrap(), &want));
            let want = nn::ops::silu(&want).unwrap();
            assert!(same_bits(&ours.forward_silu(&x, None).unwrap(), &want));
            assert!(same_bits(&plain.forward_silu(&x, None).unwrap(), &want));
            // The way candle's resnet adds the time embedding.
            let moved = t
                .unsqueeze(2)
                .and_then(|t| t.unsqueeze(3))
                .and_then(|t| t.broadcast_add(&x))
                .unwrap();
            let want = nn::ops::silu(&theirs.forward(&moved).unwrap()).unwrap();
            assert!(same_bits(&ours.forward_silu(&x, Some(&t)).unwrap(), &want));
            assert!(same_bits(&plain.forward_silu(&x, Some(&t)).unwrap(), &want));
            // Wrong shapes are refused, not computed.
            assert!(ours.forward(&randn(&[b, c + 1, h, w], 1.0)).is_err());
            assert!(ours
                .forward_silu(&x, Some(&randn(&[b, c + 1], 1.0)))
                .is_err());
        }
        assert!(group_norm(0, 4, 1e-6, nn::VarBuilder::zeros(DType::F32, &Device::Cpu)).is_err());
    }

    /// The banded decoder's two halves: statistics of the whole layer, then the norm of any band of rows.
    #[test]
    fn split_statistics_and_norm_are_candles_bit_for_bit() {
        let (c, groups, h, w) = (64usize, 32usize, 9usize, 21usize);
        let x = randn(&[1, c, h, w], 2.0);
        let (weight, bias) = (randn(&[c], 1.0), randn(&[c], 1.0));
        let xg = x.reshape((1, groups, c / groups * h * w)).unwrap();
        let mean = xg.mean_keepdim(2).unwrap();
        let var = xg
            .broadcast_sub(&mean)
            .and_then(|d| d.sqr())
            .and_then(|d| d.mean_keepdim(2))
            .unwrap();
        let (m, v) = group_stats(&x, groups).unwrap();
        assert!(same_bits(&m, &mean) && same_bits(&v, &var));
        let band = x.narrow(2, 3, 4).unwrap();
        let of = |t: &Tensor| t.reshape((1, c, 1, 1)).unwrap();
        let want = band
            .contiguous()
            .and_then(|b| b.reshape((1, groups, c / groups * 4 * w)))
            .and_then(|b| b.broadcast_sub(&mean))
            .and_then(|b| b.broadcast_div(&(&var + 1e-6)?.sqrt()?))
            .and_then(|b| b.reshape((1, c, 4, w)))
            .and_then(|b| b.broadcast_mul(&of(&weight)))
            .and_then(|b| b.broadcast_add(&of(&bias)))
            .unwrap();
        let got = norm_with(&band, (&m, &v, 1e-6), (&weight, &bias), Act::None).unwrap();
        assert!(same_bits(&got, &want));
        let got = norm_with(&band, (&m, &v, 1e-6), (&weight, &bias), Act::Silu).unwrap();
        assert!(same_bits(&got, &nn::ops::silu(&want).unwrap()));
        assert!(norm_with(&band, (&m, &v, 1e-6), (&weight, &m), Act::Silu).is_err());
        assert!(group_stats(&x, 7).is_err() && group_stats(&x, 0).is_err());
    }

    /// The opt-in activations: the same values to a few parts in ten million of the layer's size, nothing lost at
    /// the ends, NaN still visible.
    #[test]
    fn fast_activations_match_candle() {
        // -120 to 120 in steps of a hundredth.
        let x = Tensor::arange(0f32, 24000.0, &Device::Cpu)
            .and_then(|t| (t * 0.01)? - 120.0)
            .and_then(|t| t.reshape((1, 32, 75, 10)))
            .unwrap();
        let vb = nn::VarBuilder::from_varmap(&nn::VarMap::new(), DType::F32, &Device::Cpu);
        let ours = build_fast_shared(|| group_norm(32, 32, 1e-6, vb).unwrap());
        assert_eq!(ours.par.as_ref().map(|p| p.silu), Some(Act::FastSilu));
        let diff = |a: &Tensor, b: &Tensor| -> f32 {
            assert_eq!(a.dims(), b.dims());
            let d = (a - b).and_then(|d| d.abs()?.max_all()).unwrap();
            d.to_scalar().unwrap()
        };
        let want = nn::ops::silu(&ours.forward(&x).unwrap()).unwrap();
        assert!(diff(&ours.forward_silu(&x, None).unwrap(), &want) < 1e-6);
        // The gate, over the whole range a GELU can meet.
        let ones = x.ones_like().unwrap();
        let both = Tensor::cat(&[&ones, &x], 3).unwrap();
        assert!(diff(&geglu_tanh_fast(&both).unwrap(), &x.gelu().unwrap()) < 2e-5);
        let wide = Tensor::new(&[[1f32, 1.0, 1.0, 1e30, -1e30, f32::NAN]], &Device::Cpu).unwrap();
        let wide = geglu_tanh_fast(&wide).unwrap().to_vec2::<f32>().unwrap();
        assert!(wide[0][0] == 1e30 && wide[0][1].abs() < 1e-6 && wide[0][2].is_nan());
        assert!(geglu_tanh_fast(&randn(&[2, 3], 1.0)).is_err());
    }

    #[test]
    fn additions_gate_and_upsampling_are_candles_bit_for_bit() {
        let (a, b) = (randn(&[2, 3, 65, 40], 1.0), randn(&[2, 3, 65, 40], 1.0));
        for scale in [1.0, std::f64::consts::SQRT_2] {
            let want = ((&a + &b).unwrap() / scale).unwrap();
            assert!(same_bits(&add_scaled(&a, &b, scale).unwrap(), &want));
        }
        // A transposed (not contiguous) operand gives the same sum.
        let t = randn(&[2, 3, 40, 65], 1.0).transpose(2, 3).unwrap();
        assert!(same_bits(
            &add_scaled(&a, &t, 1.0).unwrap(),
            &((&a + &t).unwrap() / 1.0).unwrap()
        ));
        assert!(add_scaled(&a, &randn(&[2, 3, 65, 41], 1.0), 1.0).is_err());

        let x = randn(&[2, 9, 26], 3.0);
        let c = x.chunk(2, candle_core::D::Minus1).unwrap();
        let want = (&c[0] * c[1].gelu().unwrap()).unwrap();
        assert!(same_bits(&geglu_tanh(&x).unwrap(), &want));
        assert!(geglu_tanh(&randn(&[2, 3], 1.0)).is_err());

        let x = randn(&[2, 3, 5, 7], 1.0);
        assert!(same_bits(
            &upsample_2x(&x).unwrap(),
            &x.upsample_nearest2d(10, 14).unwrap()
        ));
        assert!(upsample_2x(&randn(&[3, 5, 7], 1.0)).is_err());
    }
}
