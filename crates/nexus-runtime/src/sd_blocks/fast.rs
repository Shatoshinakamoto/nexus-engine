//! NEXUS fast CPU kernels for the diffusion U-Net blocks (PRC-20 speed work, 2026-12-12).
//!
//! Security references in this file: CWE-119, CWE-787, CWE-190 (cited in the comments below).
//!
//! Purpose: candle 0.11.1's CPU 3x3 convolution copies and re-lays its input and kernel on every call and runs
//! many small matrix products; its attention copies every head out of the `[batch, tokens, heads*dim]` layout and
//! back. On SDXL at 512 px these two cost ~10 s of a ~19 s guided U-Net pass. This file holds two replacements:
//!
//! * [`FastConv2d`]: a 3x3 / stride 1 / padding 1 convolution done as one matrix product per picture
//!   (im2col into a reused buffer, kernel re-laid once at load, bias folded into the product's destination).
//! * [`attention`]: scaled dot-product attention that reads queries, keys and values straight from the
//!   `[batch, tokens, heads*dim]` layout and writes the same layout, one task per (picture, block of query rows),
//!   so the score block stays in cache and no head copies are made.
//!
//! Both run only for blocks built inside [`build_fast`] (the SDXL loader uses it; switch off with
//! `NEXUS_SDXL_FAST_KERNELS=0`). Every other model keeps candle's kernels, so their outputs do not change.
//! The results equal candle's up to float rounding order (tests below and `run_sdxl_parity.sh` check it).
//!
//! LTX-E29 (2026-12-22): [`build_fast_attention`] chooses the attention kernel alone and leaves every
//! convolution with candle. SD-Turbo uses it for its second, opt-in denoiser ("sliced attention"): the attention
//! kernel never builds the tokens x tokens score matrix, which is what makes a large picture need gigabytes,
//! and a convolution that keeps candle's kernel also keeps candle's weight tensor, so the second denoiser shares
//! every weight with the first one instead of holding a re-laid copy of each 3x3 kernel.
//!
//! Inputs: tensors produced by the U-Net itself (no file or network input reaches this code directly).
//! Security: no `unsafe` except the one bounds-checked call into the `gemm` crate (the matrix kernel candle
//! itself uses); every index range it may touch is asserted against the slice lengths first (CWE-119/CWE-787).
//! Shapes are checked and size products use checked arithmetic (CWE-190). Unsupported devices or dtypes fail
//! closed with an error instead of computing something else.
//! Dependencies: candle-core / candle-nn (already used), rayon =1.12.0 and gemm =0.19.0 (already pinned in this
//! crate's Cargo.toml for NNS-10 and OGEC-6c; no new crate).
use std::cell::Cell;

use candle_core::{bail, DType, Device, Result, Storage, Tensor};
use candle_nn as nn;
use candle_nn::Module;
use rayon::prelude::*;

thread_local! {
    // Construction-time switch: blocks built while this is set use the fast kernels. Thread-local so a
    // model loading on another thread (or a test) is never affected.
    static BUILD_FAST: Cell<bool> = const { Cell::new(false) };
    // LTX-E29: with BUILD_FAST set, convolutions built while this is set still take candle's kernel.
    static BUILD_KEEP_CONV: Cell<bool> = const { Cell::new(false) };
}

/// Runs `f` (normally a model constructor) with the fast kernels chosen for every block it builds.
pub fn build_fast<R>(on: bool, f: impl FnOnce() -> R) -> R {
    struct Reset(bool);
    impl Drop for Reset {
        fn drop(&mut self) {
            BUILD_FAST.with(|c| c.set(self.0));
        }
    }
    // The previous value comes back even if `f` panics (drop guard).
    let _reset = Reset(BUILD_FAST.with(|c| c.replace(on)));
    f()
}

/// Whether blocks built right now should use the fast kernels.
pub fn building_fast() -> bool {
    BUILD_FAST.with(|c| c.get())
}

/// LTX-E29: runs `f` (a model constructor) with the fast ATTENTION kernel chosen for every block it builds,
/// while every convolution keeps candle's kernel and therefore candle's weight tensor.
///
/// Use it for a second model over weights that another model already holds: nothing is copied, so the second
/// model costs no weight memory. [`build_fast`] would re-lay every 3x3 kernel into a buffer of its own.
///
/// Both switches go back to what they were when `f` returns or panics (drop guard).
pub fn build_fast_attention<R>(f: impl FnOnce() -> R) -> R {
    struct Reset(bool);
    impl Drop for Reset {
        fn drop(&mut self) {
            BUILD_KEEP_CONV.with(|c| c.set(self.0));
        }
    }
    let _reset = Reset(BUILD_KEEP_CONV.with(|c| c.replace(true)));
    build_fast(true, f)
}

/// Whether a convolution built right now takes the fast kernel (LTX-E29: not inside [`build_fast_attention`]).
fn building_fast_conv() -> bool {
    building_fast() && !BUILD_KEEP_CONV.with(|c| c.get())
}

/// Copies a CPU f32 tensor's elements out in row-major order (no copy beyond `contiguous` when it already is).
/// Fails closed for any other device or dtype.
fn with_f32<R>(t: &Tensor, f: impl FnOnce(&[f32]) -> R) -> Result<R> {
    if t.dtype() != DType::F32 || !matches!(t.device(), Device::Cpu) {
        bail!(
            "fast kernels need CPU f32 tensors, got {:?} on {:?}",
            t.dtype(),
            t.device()
        );
    }
    let t = t.contiguous()?;
    let (storage, layout) = t.storage_and_layout();
    let Storage::Cpu(cpu) = &*storage else {
        bail!("fast kernels need a CPU tensor")
    };
    let data = cpu.as_slice::<f32>()?;
    let (start, end) = layout
        .contiguous_offsets()
        .ok_or_else(|| candle_core::Error::Msg("not contiguous".into()))?;
    // SECURITY: slice range comes from candle's own layout; `get` refuses a range outside the buffer.
    let s = data
        .get(start..end)
        .ok_or_else(|| candle_core::Error::Msg("layout outside storage".into()))?;
    Ok(f(s))
}

/// dst[m x n] (row stride d_rs, column stride 1) = (read_dst ? dst : 0) + beta * lhs[m x k] * rhs[k x n].
/// lhs and rhs take any (row, column) strides. Every index the kernel can touch is checked against the slice
/// lengths before the raw-pointer call, so it cannot read or write out of bounds (CWE-119/CWE-787).
#[allow(clippy::too_many_arguments)]
fn gemm_f32(
    (m, n, k): (usize, usize, usize),
    dst: &mut [f32],
    (d_off, d_rs): (usize, usize),
    read_dst: bool,
    lhs: &[f32],
    (l_off, l_rs, l_cs): (usize, usize, usize),
    rhs: &[f32],
    (r_off, r_rs, r_cs): (usize, usize, usize),
    beta: f32,
    parallel: bool,
) {
    if m == 0 || n == 0 || k == 0 {
        return;
    }
    let last = |off: usize, rows: usize, rs: usize, cols: usize, cs: usize| {
        off + (rows - 1) * rs + (cols - 1) * cs
    };
    // SECURITY: bounds proven before the raw-pointer kernel runs.
    assert!(last(d_off, m, d_rs, n, 1) < dst.len(), "gemm dst bounds");
    assert!(last(l_off, m, l_rs, k, l_cs) < lhs.len(), "gemm lhs bounds");
    assert!(last(r_off, k, r_rs, n, r_cs) < rhs.len(), "gemm rhs bounds");
    let par = if parallel {
        gemm::Parallelism::Rayon(rayon::current_num_threads().max(1))
    } else {
        gemm::Parallelism::None
    };
    // SAFETY: all three operands were bounds-checked above for the exact (rows, cols, strides) passed; `dst` is a
    // distinct `&mut` slice, so it cannot alias `lhs` or `rhs`; all strides fit in isize (they index live slices).
    unsafe {
        gemm::gemm(
            m,
            n,
            k,
            dst.as_mut_ptr().add(d_off),
            1,
            d_rs as isize,
            read_dst,
            lhs.as_ptr().add(l_off),
            l_cs as isize,
            l_rs as isize,
            rhs.as_ptr().add(r_off),
            r_cs as isize,
            r_rs as isize,
            1.0,
            beta,
            false,
            false,
            false,
            par,
        );
    }
}

/// Multiplies sizes, failing on overflow (CWE-190).
fn mul(dims: &[usize]) -> Result<usize> {
    dims.iter()
        .try_fold(1usize, |a, &d| a.checked_mul(d))
        .ok_or_else(|| candle_core::Error::Msg("tensor size overflows".into()))
}

/// Largest im2col band, in floats (64 MiB).
const COLS_BUDGET: usize = 16 << 20;

/// 3x3, stride 1, padding 1 convolution with its kernel re-laid as `[c_out, 9 * c_in]` (tap-major).
#[derive(Debug)]
struct Conv3 {
    wk: Vec<f32>,
    bias: Vec<f32>,
    c_in: usize,
    c_out: usize,
}

impl Conv3 {
    fn from_candle(w: &Tensor, b: Option<&Tensor>) -> Result<Self> {
        let (c_out, c_in, kh, kw) = w.dims4()?;
        if (kh, kw) != (3, 3) {
            bail!("fast conv needs a 3x3 kernel");
        }
        // [c_out, c_in, 3, 3] -> [c_out, 3, 3, c_in]: column index = tap * c_in + channel, matching the im2col rows.
        let wk = with_f32(&w.permute((0, 2, 3, 1))?, |s| s.to_vec())?;
        let bias = match b {
            Some(b) => with_f32(b, |s| s.to_vec())?,
            None => vec![0.0; c_out],
        };
        if bias.len() != c_out {
            bail!("conv bias length {} != {c_out}", bias.len());
        }
        Ok(Self {
            wk,
            bias,
            c_in,
            c_out,
        })
    }

    fn forward(&self, x: &Tensor) -> Result<Tensor> {
        let (n, c, h, w) = x.dims4()?;
        if c != self.c_in {
            bail!("conv input has {c} channels, kernel wants {}", self.c_in);
        }
        let hw = mul(&[h, w])?;
        let k = mul(&[9, c])?;
        let per_out = mul(&[self.c_out, hw])?;
        let mut out = vec![0f32; mul(&[n, per_out])?];
        // Bias goes into the destination first; the product is then accumulated onto it.
        out.par_chunks_mut(hw)
            .enumerate()
            .for_each(|(r, row)| row.fill(self.bias[r % self.c_out]));
        // The im2col buffer covers a band of output rows at a time (at most COLS_BUDGET floats, ~64 MiB), so a
        // large picture (the VAE decoder runs 128 channels at 512 x 512 and more) never needs gigabytes. It is
        // reused for every band and picture. Row (tap, channel) of a band = that channel's plane shifted by the
        // tap, zeros where the 3x3 window leaves the picture.
        let band_h = (COLS_BUDGET / k.max(1) / w.max(1)).clamp(1, h.max(1));
        let mut cols = vec![0f32; mul(&[k, band_h, w])?];
        with_f32(x, |xs| {
            for b in 0..n {
                let plane0 = b * c * hw;
                let mut y0 = 0;
                while y0 < h {
                    let bh = band_h.min(h - y0);
                    let bn = bh * w;
                    cols[..k * bn]
                        .par_chunks_mut(bn)
                        .enumerate()
                        .for_each(|(r, dst)| {
                            let (tap, ch) = (r / c, r % c);
                            let (dy, dx) = (tap / 3, tap % 3);
                            let src = &xs[plane0 + ch * hw..plane0 + (ch + 1) * hw];
                            for yy in 0..bh {
                                let d = &mut dst[yy * w..(yy + 1) * w];
                                // Source row y + dy - 1 (outside the picture -> zeros).
                                let sy = y0 + yy + dy;
                                if sy == 0 || sy > h {
                                    d.fill(0.0);
                                    continue;
                                }
                                let s = &src[(sy - 1) * w..sy * w];
                                match dx {
                                    0 => {
                                        d[0] = 0.0;
                                        d[1..].copy_from_slice(&s[..w - 1]);
                                    }
                                    1 => d.copy_from_slice(s),
                                    _ => {
                                        d[..w - 1].copy_from_slice(&s[1..]);
                                        d[w - 1] = 0.0;
                                    }
                                }
                            }
                        });
                    // out[b, :, y0..y0+bh, :] (row stride hw) += W[c_out x 9c] * cols[9c x bn].
                    gemm_f32(
                        (self.c_out, bn, k),
                        &mut out,
                        (b * per_out + y0 * w, hw),
                        true,
                        &self.wk,
                        (0, k, 1),
                        &cols,
                        (0, bn, 1),
                        1.0,
                        true,
                    );
                    y0 += bh;
                }
            }
        })?;
        Tensor::from_vec(out, (n, self.c_out, h, w), x.device())
    }
}

/// A `Conv2d` that uses [`Conv3`] when built inside [`build_fast`] for a 3x3 / stride 1 / padding 1 kernel, and
/// candle's convolution otherwise. Keeps the `conv2d` tracing span name so profiles stay comparable.
#[derive(Debug)]
pub struct FastConv2d {
    candle: Option<nn::Conv2d>,
    fast: Option<Conv3>,
    span: tracing::Span,
}

impl FastConv2d {
    /// Same arguments as candle's `conv2d`. When the fast path is chosen, candle's copy of the weights is dropped
    /// right after re-laying them, so memory does not double.
    pub fn new(
        in_channels: usize,
        out_channels: usize,
        kernel_size: usize,
        cfg: nn::Conv2dConfig,
        vs: nn::VarBuilder,
    ) -> Result<Self> {
        let span = tracing::span!(tracing::Level::TRACE, "conv2d");
        let conv = nn::conv2d(in_channels, out_channels, kernel_size, cfg, vs)?;
        let simple = kernel_size == 3
            && cfg.stride == 1
            && cfg.padding == 1
            && cfg.dilation == 1
            && cfg.groups == 1;
        if building_fast_conv()
            && simple
            && conv.weight().dtype() == DType::F32
            && conv.weight().device().is_cpu()
        {
            let fast = Conv3::from_candle(conv.weight(), conv.bias())?;
            return Ok(Self {
                candle: None,
                fast: Some(fast),
                span,
            });
        }
        Ok(Self {
            candle: Some(conv),
            fast: None,
            span,
        })
    }
}

impl Module for FastConv2d {
    fn forward(&self, x: &Tensor) -> Result<Tensor> {
        let _enter = self.span.enter();
        match (&self.fast, &self.candle) {
            (Some(f), _) => f.forward(x),
            (None, Some(c)) => c.forward(x),
            (None, None) => bail!("conv has no weights"),
        }
    }
}

/// Drop-in for candle-transformers' `with_tracing::conv2d` (same arguments).
pub fn conv2d(
    in_channels: usize,
    out_channels: usize,
    kernel_size: usize,
    cfg: nn::Conv2dConfig,
    vs: nn::VarBuilder,
) -> Result<FastConv2d> {
    FastConv2d::new(in_channels, out_channels, kernel_size, cfg, vs)
}

/// GEGLU with the exact (erf) GELU: `x[..., :n] * gelu_erf(x[..., n:])` for `x` = the projection output
/// `[..., 2n]`, one parallel pass. Uses candle's own `erf_f32` and operation order, so it equals candle's
/// `chunk` + `gelu_erf` + `mul` bit for bit (candle runs those element-wise ops on one thread).
pub fn geglu_erf(x: &Tensor) -> Result<Tensor> {
    let dims = x.dims().to_vec();
    let Some((&two_n, lead)) = dims.split_last() else {
        bail!("geglu needs at least one dimension")
    };
    if two_n == 0 || two_n % 2 != 0 {
        bail!("geglu last dimension {two_n} is not even");
    }
    let n = two_n / 2;
    let rows = mul(lead)?;
    let mut out = vec![0f32; mul(&[rows, n])?];
    with_f32(x, |xs| {
        out.par_chunks_mut(n)
            .zip(xs.par_chunks(two_n))
            .for_each(|(o, r)| {
                let (h, g) = r.split_at(n);
                for ((o, &h), &g) in o.iter_mut().zip(h).zip(g) {
                    let gate =
                        (candle_core::cpu::erf::erf_f32(g * std::f32::consts::FRAC_1_SQRT_2) + 1.)
                            * 0.5
                            * g;
                    *o = h * gate;
                }
            });
    })?;
    let mut shape = lead.to_vec();
    shape.push(n);
    Tensor::from_vec(out, shape, x.device())
}

/// Query rows per task: the score block (rows x keys) stays within a few hundred KiB.
const ROWS: usize = 64;

/// Scaled dot-product attention on `[batch, tokens, heads * dim]` tensors (queries `[b, s, hd]`, keys and values
/// `[b, kv, hd]`); returns `[b, s, hd]`. Same maths as candle's softmax(q k^T * scale) v, per head.
pub fn attention(q: &Tensor, k: &Tensor, v: &Tensor, heads: usize, scale: f64) -> Result<Tensor> {
    let (b, s, hd) = q.dims3()?;
    let (bk, kv, hdk) = k.dims3()?;
    if (bk, hdk) != (b, hd) || v.dims3()? != (b, kv, hd) || heads == 0 || hd % heads != 0 || kv == 0
    {
        bail!(
            "attention shapes q {:?} k {:?} v {:?} heads {heads}",
            q.dims(),
            k.dims(),
            v.dims()
        );
    }
    let d = hd / heads;
    let mut out = vec![0f32; mul(&[b, s, hd])?];
    let scale = scale as f32;
    // CPU feature detection once per call; the softmax below is compiled for the best instruction set found.
    let arch = pulp::Arch::new();
    with_f32(q, |qs| {
        with_f32(k, |ks| {
            with_f32(v, |vs| {
                // One task per (picture, block of ROWS query rows); each task's output rows are one contiguous run.
                out.par_chunks_mut(s * hd)
                    .enumerate()
                    .for_each(|(bi, pic)| {
                        pic.par_chunks_mut(ROWS * hd)
                            .enumerate()
                            .for_each(|(blk, o)| {
                                let rows = o.len() / hd;
                                block(
                                    arch,
                                    o,
                                    qs,
                                    ks,
                                    vs,
                                    (bi, blk * ROWS, rows),
                                    (s, kv, hd, heads, d),
                                    scale,
                                );
                            });
                    });
            })
        })
    })???;
    Tensor::from_vec(out, (b, s, hd), q.device())
}

/// Row-wise softmax over a `rows x kv` score block, written so the compiler vectorises every loop (16 lanes)
/// inside `pulp`'s runtime CPU-feature dispatch (AVX-512 / AVX2 / scalar), with no `unsafe` here.
struct SoftmaxRows<'a> {
    scores: &'a mut [f32],
    kv: usize,
}

impl pulp::WithSimd for SoftmaxRows<'_> {
    type Output = ();

    #[inline(always)]
    fn with_simd<S: pulp::Simd>(self, _simd: S) {
        for row in self.scores.chunks_mut(self.kv) {
            softmax_row(row);
        }
    }
}

/// In-place softmax over each `kv`-long row of `scores` (vectorised, runtime CPU dispatch).
pub fn softmax_rows(scores: &mut [f32], kv: usize) {
    if kv == 0 {
        return;
    }
    pulp::Arch::new().dispatch(SoftmaxRows { scores, kv });
}

const LANES: usize = 16;

#[inline(always)]
fn softmax_row(row: &mut [f32]) {
    let mut m = [f32::NEG_INFINITY; LANES];
    let mut chunks = row.chunks_exact(LANES);
    for c in &mut chunks {
        for i in 0..LANES {
            m[i] = if c[i] > m[i] { c[i] } else { m[i] };
        }
    }
    let mut max = m.iter().copied().fold(f32::NEG_INFINITY, f32::max);
    for &x in chunks.remainder() {
        max = max.max(x);
    }
    for x in row.iter_mut() {
        *x = exp_neg(*x - max);
    }
    let mut acc = [0f32; LANES];
    let mut chunks = row.chunks_exact(LANES);
    for c in &mut chunks {
        for i in 0..LANES {
            acc[i] += c[i];
        }
    }
    let sum = acc.iter().sum::<f32>() + chunks.remainder().iter().sum::<f32>();
    // sum >= 1 (the max element contributes exp(0) = 1), so the division is always defined.
    let inv = 1.0 / sum;
    for x in row.iter_mut() {
        *x *= inv;
    }
}

/// exp(z) for z <= 0 (Cephes `expf` range reduction and polynomial, ~1 ulp; branch-free so it vectorises).
/// Below -87 the true value is under f32's normal range; it returns 0 there (it cannot change a softmax whose
/// sum is >= 1, and denormals would be very slow).
#[inline(always)]
fn exp_neg(z: f32) -> f32 {
    let zc = if z < -87.0 { -87.0 } else { z };
    let n = (zc * std::f32::consts::LOG2_E + 0.5).floor();
    let r = zc - n * 0.693_359_4 - n * -2.121_944_4e-4;
    let mut p = 1.987_569_1e-4f32;
    p = p * r + 1.398_199_9e-3;
    p = p * r + 8.333_452e-3;
    p = p * r + 4.166_579_6e-2;
    p = p * r + 1.666_666_5e-1;
    p = p * r + 5.000_000_1e-1;
    let e = p * r * r + r + 1.0;
    // n is in [-126, 0] here, so the exponent field (n + 127) is a normal power of two.
    let two_n = f32::from_bits(((n as i32 + 127) as u32) << 23);
    if z < -87.0 {
        0.0
    } else {
        e * two_n
    }
}

/// Attention for query rows `r0..r0 + rows` of picture `bi`, all heads, into `o` (`rows x hd`).
fn block(
    arch: pulp::Arch,
    o: &mut [f32],
    qs: &[f32],
    ks: &[f32],
    vs: &[f32],
    (bi, r0, rows): (usize, usize, usize),
    (s, kv, hd, heads, d): (usize, usize, usize, usize, usize),
    scale: f32,
) {
    let mut scores = vec![0f32; rows * kv];
    for h in 0..heads {
        // scores = scale * Q_h[rows x d] * K_h^T[d x kv]; K_h^T reads K with row stride 1, column stride hd.
        gemm_f32(
            (rows, kv, d),
            &mut scores,
            (0, kv),
            false,
            qs,
            ((bi * s + r0) * hd + h * d, hd, 1),
            ks,
            (bi * kv * hd + h * d, 1, hd),
            scale,
            false,
        );
        arch.dispatch(SoftmaxRows {
            scores: &mut scores,
            kv,
        });
        // O_h[rows x d] = P[rows x kv] * V_h[kv x d], written into this head's columns of the output rows.
        gemm_f32(
            (rows, d, kv),
            o,
            (h * d, hd),
            false,
            &scores,
            (0, kv, 1),
            vs,
            (bi * kv * hd + h * d, hd, 1),
            1.0,
            false,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn maxdiff(a: &Tensor, b: &Tensor) -> f32 {
        (a - b)
            .unwrap()
            .abs()
            .unwrap()
            .max_all()
            .unwrap()
            .to_scalar::<f32>()
            .unwrap()
    }

    #[test]
    fn conv3_matches_candle() {
        let dev = Device::Cpu;
        for &(n, c, co, h, w) in &[
            (2usize, 5usize, 7usize, 9usize, 6usize),
            (1, 3, 4, 1, 1),
            (2, 8, 8, 4, 13),
        ] {
            let x = Tensor::randn(0f32, 1.0, (n, c, h, w), &dev).unwrap();
            let wt = Tensor::randn(0f32, 1.0, (co, c, 3, 3), &dev).unwrap();
            let b = Tensor::randn(0f32, 1.0, co, &dev).unwrap();
            let want = x
                .conv2d(&wt, 1, 1, 1, 1)
                .unwrap()
                .broadcast_add(&b.reshape((1, co, 1, 1)).unwrap())
                .unwrap();
            let got = Conv3::from_candle(&wt, Some(&b))
                .unwrap()
                .forward(&x)
                .unwrap();
            assert_eq!(got.dims(), want.dims());
            assert!(maxdiff(&got, &want) < 1e-4, "conv {:?}", (n, c, co, h, w));
        }
    }

    #[test]
    fn attention_matches_candle() {
        let dev = Device::Cpu;
        // s not a multiple of ROWS (straddling tasks) and a short key length (cross-attention).
        for &(b, s, kv, heads, d) in &[
            (2usize, 70usize, 70usize, 3usize, 8usize),
            (3, 130, 7, 2, 4),
            (1, 1, 1, 1, 1),
        ] {
            let hd = heads * d;
            let q = Tensor::randn(0f32, 1.0, (b, s, hd), &dev).unwrap();
            let k = Tensor::randn(0f32, 1.0, (b, kv, hd), &dev).unwrap();
            let v = Tensor::randn(0f32, 1.0, (b, kv, hd), &dev).unwrap();
            let scale = 1.0 / (d as f64).sqrt();
            let split = |t: &Tensor, n: usize| {
                t.reshape((b, n, heads, d))
                    .unwrap()
                    .transpose(1, 2)
                    .unwrap()
                    .reshape((b * heads, n, d))
                    .unwrap()
            };
            let (qh, kh, vh) = (split(&q, s), split(&k, kv), split(&v, kv));
            let p = candle_nn::ops::softmax_last_dim(
                &qh.matmul(&(kh.t().unwrap() * scale).unwrap()).unwrap(),
            )
            .unwrap();
            let want = p
                .matmul(&vh)
                .unwrap()
                .reshape((b, heads, s, d))
                .unwrap()
                .transpose(1, 2)
                .unwrap()
                .reshape((b, s, hd))
                .unwrap();
            let got = attention(&q, &k, &v, heads, scale).unwrap();
            assert!(
                maxdiff(&got, &want) < 1e-5,
                "attn {:?}",
                (b, s, kv, heads, d)
            );
        }
    }

    #[test]
    fn geglu_is_bit_identical_to_candle() {
        let x = (Tensor::randn(0f32, 1.0, (2, 5, 14), &Device::Cpu).unwrap() * 3.0).unwrap();
        let c = x.chunk(2, candle_core::D::Minus1).unwrap();
        let want = (&c[0] * c[1].gelu_erf().unwrap()).unwrap();
        let got = geglu_erf(&x).unwrap();
        assert_eq!(got.dims(), &[2, 5, 7]);
        assert_eq!(maxdiff(&got, &want), 0.0);
        assert!(geglu_erf(&Tensor::zeros((2, 3), DType::F32, &Device::Cpu).unwrap()).is_err());
    }

    #[test]
    fn exp_matches_std_within_a_few_ulp() {
        let mut worst = 0f32;
        let mut z = 0f32;
        while z > -90.0 {
            let (a, b) = (exp_neg(z), z.exp());
            if z >= -87.0 {
                worst = worst.max(((a - b) / b).abs());
            } else {
                assert_eq!(a, 0.0);
            }
            z -= 0.0137;
        }
        assert!(worst < 4e-7, "worst relative error {worst}");
        assert_eq!(exp_neg(0.0), 1.0);
    }

    #[test]
    fn bad_shapes_fail_closed() {
        let dev = Device::Cpu;
        let q = Tensor::zeros((1, 4, 6), DType::F32, &dev).unwrap();
        let k = Tensor::zeros((1, 4, 5), DType::F32, &dev).unwrap();
        assert!(attention(&q, &k, &k, 2, 1.0).is_err());
        assert!(attention(&q, &q, &q, 4, 1.0).is_err()); // 6 % 4 != 0
        let w = Tensor::zeros((2, 3, 3, 3), DType::F32, &dev).unwrap();
        let x = Tensor::zeros((1, 4, 5, 5), DType::F32, &dev).unwrap();
        assert!(Conv3::from_candle(&w, None).unwrap().forward(&x).is_err());
        let xf16 = Tensor::zeros((1, 3, 5, 5), DType::F16, &dev).unwrap();
        assert!(Conv3::from_candle(&w, None)
            .unwrap()
            .forward(&xf16)
            .is_err());
        assert!(!building_fast());
        assert!(build_fast(true, building_fast));
        assert!(!building_fast());
    }

    /// LTX-E29: inside `build_fast_attention` the attention kernel is on and convolutions stay with candle;
    /// both switches are back afterwards, and a plain `build_fast` nested later is not affected.
    #[test]
    fn attention_only_build_keeps_candle_convolutions() {
        assert!(!building_fast() && !building_fast_conv());
        build_fast_attention(|| {
            assert!(building_fast(), "attention kernel chosen");
            assert!(!building_fast_conv(), "convolutions keep candle's kernel");
        });
        assert!(!building_fast() && !building_fast_conv());
        build_fast(true, || assert!(building_fast() && building_fast_conv()));
        // A 3x3 convolution built inside it holds candle's convolution, not a re-laid kernel.
        let dev = Device::Cpu;
        let mut ts = std::collections::HashMap::new();
        ts.insert(
            "weight".to_string(),
            Tensor::zeros((2, 3, 3, 3), DType::F32, &dev).unwrap(),
        );
        ts.insert(
            "bias".to_string(),
            Tensor::zeros(2, DType::F32, &dev).unwrap(),
        );
        let cfg = nn::Conv2dConfig {
            padding: 1,
            ..Default::default()
        };
        let vb = || nn::VarBuilder::from_tensors(ts.clone(), DType::F32, &dev);
        let kept = build_fast_attention(|| FastConv2d::new(3, 2, 3, cfg, vb()).unwrap());
        assert!(kept.candle.is_some() && kept.fast.is_none());
        let relaid = build_fast(true, || FastConv2d::new(3, 2, 3, cfg, vb()).unwrap());
        assert!(relaid.candle.is_none() && relaid.fast.is_some());
    }
}
