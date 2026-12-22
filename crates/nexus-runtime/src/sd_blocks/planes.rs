// =============================================================================
// File: crates/nexus-runtime/src/sd_blocks/planes.rs
// @security CWE-20 / CWE-119 / CWE-190 / CWE-400, NIST SP 800-53 SI-10 (detail below)
// Purpose: LTX-E31 (docs/roadmap/LTX-CONCEPTS-PLAN.md). The layers of Sana's autoencoder and transformer that a
//          U-Net does not have, on the CPU, for tensors `[1, channels, height, width]`: RMS normalisation over the
//          channels of every pixel, depthwise convolution with a gate, depthwise plus grouped 1x1 convolution, and
//          ReLU linear attention. Each one works plane by plane or band by band, so the data stays in a core's cache
//          and no layer is moved to a channels-last copy and back, which the reference implementation does.
// Inputs:  tensors made by the model itself; weights read by the model loader.
// Outputs: new tensors, or a finished band of rows (`RmsNorm::finish`).
// Security controls:
//   - CWE-119: no `unsafe`. Matrix products go through `fast::gemm_f32`, which checks its index ranges.
//   - CWE-20 / CWE-190: ranks, channel counts and weight sizes are checked before a buffer is made; size products
//     are checked.
//   - CWE-400: each function makes one output buffer plus, per running task, a few planes of scratch.
// Dependencies: candle-core, rayon and pulp, already pinned by this crate; `gemm` through fast.rs. No new crate.
// References: E. Xie et al., "SANA", arXiv:2410.10629 (linear attention, gated depthwise feed-forward); J. Chen et
//          al., "Deep Compression Autoencoder", arXiv:2410.10733; B. Zhang and R. Sennrich, "Root Mean Square Layer
//          Normalization", arXiv:1910.07467. Layer order and constants follow the diffusers implementation
//          (Apache-2.0), which the parity tests compare with.
// =============================================================================

use candle_core::{bail, Result, Tensor};
use rayon::prelude::*;

use super::conv::split_rows;
use super::fast::{exp_fast, gemm_f32, mul, wide, with_f32};

/// Pixels handled together, so one channel's piece stays in the first-level cache.
const BLOCK: usize = 2048;

/// The three trailing sizes of a one-picture tensor.
fn one(x: &Tensor) -> Result<(usize, usize, usize)> {
    match x.dims4()? {
        (1, c, h, w) if c * h * w > 0 => Ok((c, h, w)),
        d => bail!("one picture expected, got {d:?}"),
    }
}

/// The values of a weight, `len` of them.
fn values(t: &Tensor, len: usize) -> Result<Vec<f32>> {
    if t.elem_count() != len {
        bail!("weight has {} values, wanted {len}", t.elem_count());
    }
    with_f32(t, |s| s.to_vec())
}

/// RMS normalisation: at every pixel the vector of channels is divided by its root mean square, then scaled by a
/// weight and moved by a bias per channel.
#[derive(Debug)]
pub struct RmsNorm {
    weight: Vec<f32>,
    bias: Vec<f32>,
    eps: f32,
}

impl RmsNorm {
    /// # Errors
    /// A weight or bias of another length than `channels`, or not CPU f32.
    pub fn new(weight: &Tensor, bias: Option<&Tensor>, channels: usize, eps: f32) -> Result<Self> {
        Ok(Self {
            weight: values(weight, channels)?,
            bias: match bias {
                Some(b) => values(b, channels)?,
                None => vec![0.0; channels],
            },
            eps,
        })
    }

    /// Normalises the rows of `planes` (one slice per channel, the first pixel being number `at` of the plane) in
    /// place and adds the same rows of `add`, a buffer of whole planes of `plane` pixels.
    ///
    /// # Panics
    /// When `planes` or `add` does not fit the number of channels: a fault in the calling layer, not in its input.
    pub(crate) fn finish(&self, planes: &mut [&mut [f32]], at: usize, plane: usize, add: Option<&[f32]>) {
        assert_eq!(planes.len(), self.weight.len(), "one plane per channel");
        let arch = pulp::Arch::new();
        let pixels = planes.first().map_or(0, |p| p.len());
        let share = 1.0 / planes.len() as f32;
        let mut scale = [0f32; BLOCK];
        for from in (0..pixels).step_by(BLOCK) {
            let to = (from + BLOCK).min(pixels);
            let scale = &mut scale[..to - from];
            scale.fill(0.0);
            for p in planes.iter() {
                add_squares(arch, scale, &p[from..to]);
            }
            one_over_root(arch, scale, share, self.eps);
            for (ch, (p, (&w, &b))) in planes.iter_mut().zip(self.weight.iter().zip(&self.bias)).enumerate() {
                let p = &mut p[from..to];
                match add {
                    Some(a) => {
                        let a = &a[ch * plane + at + from..ch * plane + at + to];
                        scale_and_add(arch, p, scale, a, w, b);
                    }
                    None => scale_by(arch, p, scale, w, b),
                }
            }
        }
    }
}

wide! {
    /// `s += x^2`.
    fn add_squares<'a>(s: &'a mut [f32], x: &'a [f32]) {
        for (s, &x) in s.iter_mut().zip(x) {
            *s += x * x;
        }
    }
}

wide! {
    /// `s = 1 / sqrt(s * share + eps)`.
    fn one_over_root<'a>(s: &'a mut [f32], share: f32, eps: f32) {
        for s in s.iter_mut() {
            *s = 1.0 / (*s * share + eps).sqrt();
        }
    }
}

wide! {
    /// `p = p * s * w + b + a`.
    fn scale_and_add<'a>(p: &'a mut [f32], s: &'a [f32], a: &'a [f32], w: f32, b: f32) {
        for (p, (&s, &a)) in p.iter_mut().zip(s.iter().zip(a)) {
            *p = *p * s * w + b + a;
        }
    }
}

wide! {
    /// `p = p * s * w + b`.
    fn scale_by<'a>(p: &'a mut [f32], s: &'a [f32], w: f32, b: f32) {
        for (p, &s) in p.iter_mut().zip(s) {
            *p = *p * s * w + b;
        }
    }
}

/// Beyond this the SiLU's factor `1 / (1 + e^-x)` stays at `4e-18` instead of falling to zero. No result moves by
/// more than a rounding step, and none becomes so small that the next layer computes with subnormal numbers: these
/// layers have no norm before the SiLU, inputs of -3,000 are normal, and the convolution behind it was 10 times
/// slower without this.
const FLAT: f32 = 40.0;

wide! {
    /// SiLU in place, with the vectorised exponential.
    fn silu_in_place<'a>(o: &'a mut [f32]) {
        for o in o.iter_mut() {
            *o /= 1.0 + exp_fast((-*o).min(FLAT));
        }
    }
}

/// SiLU on a finished band: a finishing step for a convolution.
pub(crate) fn silu_finish(planes: &mut [&mut [f32]], _at: usize) {
    let arch = pulp::Arch::new();
    planes.iter_mut().for_each(|p| silu_in_place(arch, p));
}

/// Copies a plane into the middle of a buffer that is `pad` pixels larger on every side; the rim stays as it is
/// (zero).
fn padded(src: &[f32], w: usize, pad: usize, to: &mut [f32]) {
    let row = w + 2 * pad;
    for (s, d) in src.chunks(w).zip(to[pad * row..].chunks_mut(row)) {
        d[pad..pad + w].copy_from_slice(s);
    }
}

/// One plane's convolution with its own `side x side` kernel (3 or 5), from a [`padded`] plane.
fn depthwise(arch: pulp::Arch, out: &mut [f32], src: &[f32], w: usize, kernel: &[f32], bias: f32) {
    let side = if kernel.len() == 9 { 3 } else { 5 };
    let row = w + side - 1;
    for (y, o) in out.chunks_mut(w).enumerate() {
        o.fill(bias);
        for (dy, k) in kernel.chunks(side).enumerate() {
            let s = &src[(y + dy) * row..(y + dy + 1) * row];
            match k {
                &[a, b, c] => add_row_3(arch, o, s, [a, b, c]),
                &[a, b, c, d, e] => add_row_5(arch, o, s, [a, b, c, d, e]),
                _ => {}
            }
        }
    }
}

wide! {
    /// `o[i] += k . s[i..i + 3]`.
    fn add_row_3<'a>(o: &'a mut [f32], s: &'a [f32], k: [f32; 3]) {
        let n = o.len();
        let (s0, s1, s2) = (&s[..n], &s[1..n + 1], &s[2..n + 2]);
        for i in 0..n {
            o[i] += k[0] * s0[i] + k[1] * s1[i] + k[2] * s2[i];
        }
    }
}

wide! {
    /// `o[i] += k . s[i..i + 5]`.
    fn add_row_5<'a>(o: &'a mut [f32], s: &'a [f32], k: [f32; 5]) {
        let n = o.len();
        let (s0, s1, s2, s3, s4) = (&s[..n], &s[1..n + 1], &s[2..n + 2], &s[3..n + 3], &s[4..n + 4]);
        for i in 0..n {
            o[i] += k[0] * s0[i] + k[1] * s1[i] + k[2] * s2[i] + k[3] * s3[i] + k[4] * s4[i];
        }
    }
}

wide! {
    /// `o = h * silu(g)`.
    fn gate<'a>(o: &'a mut [f32], h: &'a [f32], g: &'a [f32]) {
        for (o, (&h, &g)) in o.iter_mut().zip(h.iter().zip(g)) {
            *o = h * g / (1.0 + exp_fast((-g).min(FLAT)));
        }
    }
}

wide! {
    /// `o = max(x, 0)`.
    fn relu<'a>(o: &'a mut [f32], x: &'a [f32]) {
        for (o, &x) in o.iter_mut().zip(x) {
            *o = x.max(0.0);
        }
    }
}

wide! {
    /// `o = o / (by + tiny)`, with the reciprocal taken once per pixel by the caller.
    fn times<'a>(o: &'a mut [f32], by: &'a [f32]) {
        for (o, &by) in o.iter_mut().zip(by) {
            *o *= by;
        }
    }
}

/// The gated depthwise layer of Sana's feed-forward: a 3x3 convolution per channel over `[1, 2m, h, w]`, then the
/// first half of the channels times SiLU of the second half.
#[derive(Debug)]
pub struct GatedDepthwise {
    kernel: Vec<f32>,
    bias: Vec<f32>,
}

impl GatedDepthwise {
    /// `weight` is `[2m, 1, 3, 3]`, `bias` `[2m]`.
    ///
    /// # Errors
    /// Another shape, an odd channel count, or tensors that are not CPU f32.
    pub fn new(weight: &Tensor, bias: &Tensor) -> Result<Self> {
        let c = weight.dim(0)?;
        if weight.dims() != [c, 1, 3, 3] || c == 0 || !c.is_multiple_of(2) {
            bail!("gated depthwise weight {:?}", weight.dims());
        }
        Ok(Self {
            kernel: values(weight, mul(&[c, 9])?)?,
            bias: values(bias, c)?,
        })
    }

    /// # Errors
    /// An input of another channel count, more than one picture, or not CPU f32.
    pub fn forward(&self, x: &Tensor) -> Result<Tensor> {
        let (c, h, w) = one(x)?;
        if c != self.bias.len() {
            bail!("gated depthwise input has {c} channels, wanted {}", self.bias.len());
        }
        let (half, plane) = (c / 2, h * w);
        let arch = pulp::Arch::new();
        let mut out = vec![0f32; mul(&[half, plane])?];
        let room = mul(&[h + 2, w + 2])?;
        with_f32(x, |x| {
            out.par_chunks_mut(plane).enumerate().for_each_init(
                || (vec![0f32; room], vec![0f32; plane], vec![0f32; plane]),
                |(src, a, b), (ch, o)| {
                    for (part, ch) in [(&mut *a, ch), (&mut *b, half + ch)] {
                        padded(&x[ch * plane..(ch + 1) * plane], w, 1, src);
                        depthwise(arch, part, src, w, &self.kernel[9 * ch..9 * ch + 9], self.bias[ch]);
                    }
                    gate(arch, o, a, b);
                },
            );
        })?;
        Tensor::from_vec(out, (1, half, h, w), x.device())
    }
}

/// A 5x5 convolution per channel followed by a 1x1 convolution inside groups of channels, without bias.
#[derive(Debug)]
pub struct Separable {
    depth: Vec<f32>,
    point: Vec<f32>,
    group: usize,
    channels: usize,
}

impl Separable {
    /// `depth` is `[c, 1, 5, 5]`, `point` `[c, group, 1, 1]` with `group` dividing `c`.
    ///
    /// # Errors
    /// Another shape, or tensors that are not CPU f32.
    pub fn new(depth: &Tensor, point: &Tensor) -> Result<Self> {
        let (c, group, one, side) = point.dims4()?;
        if depth.dims() != [c, 1, 5, 5]
            || (one, side) != (1, 1)
            || group == 0
            || c == 0
            || !c.is_multiple_of(group)
        {
            bail!("separable weights {:?} and {:?}", depth.dims(), point.dims());
        }
        Ok(Self {
            depth: values(depth, mul(&[c, 25])?)?,
            point: values(point, mul(&[c, group])?)?,
            group,
            channels: c,
        })
    }

    /// # Errors
    /// An input of another channel count, more than one picture, or not CPU f32.
    pub fn forward(&self, x: &Tensor) -> Result<Tensor> {
        let (c, h, w) = one(x)?;
        if c != self.channels {
            bail!("separable input has {c} channels, wanted {}", self.channels);
        }
        let (g, plane) = (self.group, h * w);
        let arch = pulp::Arch::new();
        let mut out = vec![0f32; mul(&[c, plane])?];
        let room = mul(&[h + 4, w + 4])?;
        with_f32(x, |x| {
            out.par_chunks_mut(g * plane).enumerate().for_each_init(
                || (vec![0f32; room], vec![0f32; g * plane]),
                |(src, mid), (at, o)| {
                    for (i, m) in mid.chunks_mut(plane).enumerate() {
                        let ch = at * g + i;
                        padded(&x[ch * plane..(ch + 1) * plane], w, 2, src);
                        depthwise(arch, m, src, w, &self.depth[25 * ch..25 * ch + 25], 0.0);
                    }
                    let k = &self.point[at * g * g..(at + 1) * g * g];
                    gemm_f32((g, plane, g), o, (0, plane), false, k, (0, g, 1), mid, (0, plane, 1), 1.0, false);
                },
            );
        })?;
        Tensor::from_vec(out, (1, c, h, w), x.device())
    }
}

/// Keeps the division of [`linear_head`] defined where every query is zero (the reference's constant).
const TINY: f32 = 1e-15;

/// One head of ReLU linear attention over `plane` pixels: with `K` and `Q` after ReLU, `o = (V K') Q / (sum(K) Q)`,
/// so the cost grows with the number of pixels, not with its square. `q`, `k`, `v` and `o` hold `dim` planes each;
/// `pos` has room for `dim * BLOCK` numbers, `norm` for `BLOCK`.
fn linear_head(
    arch: pulp::Arch,
    [q, k, v]: [&[f32]; 3],
    o: &mut [f32],
    (dim, plane): (usize, usize),
    (pos, norm): (&mut [f32], &mut [f32]),
) {
    // `V K'` and, per key channel, the sum of `K`.
    let mut scores = vec![0f32; dim * dim];
    let mut sums = vec![0f32; dim];
    let positive = |from: usize, n: usize, x: &[f32], pos: &mut [f32]| {
        for (d, p) in pos.chunks_mut(BLOCK).enumerate() {
            relu(arch, &mut p[..n], &x[d * plane + from..d * plane + from + n]);
        }
    };
    for from in (0..plane).step_by(BLOCK) {
        let n = BLOCK.min(plane - from);
        positive(from, n, k, pos);
        for (sum, p) in sums.iter_mut().zip(pos.chunks(BLOCK)) {
            *sum += p[..n].iter().sum::<f32>();
        }
        gemm_f32((dim, dim, n), &mut scores, (0, dim), true, v, (from, plane, 1), pos, (0, 1, BLOCK), 1.0, false);
    }
    for from in (0..plane).step_by(BLOCK) {
        let n = BLOCK.min(plane - from);
        positive(from, n, q, pos);
        gemm_f32((dim, n, dim), o, (from, plane), false, &scores, (0, dim, 1), pos, (0, BLOCK, 1), 1.0, false);
        gemm_f32((1, n, dim), norm, (0, BLOCK), false, &sums, (0, dim, 1), pos, (0, BLOCK, 1), 1.0, false);
        norm[..n].iter_mut().for_each(|v| *v = 1.0 / (*v + TINY));
        for d in 0..dim {
            times(arch, &mut o[d * plane + from..d * plane + from + n], &norm[..n]);
        }
    }
}

/// ReLU linear attention ([`linear_head`]) where every run of `3 * dim` channels of the inputs is one head: queries,
/// keys, values. Returns `dim` channels per head, the heads of all inputs one after the other.
///
/// # Errors
/// Inputs of different picture sizes, a channel count that is not a multiple of `3 * dim`, or not CPU f32.
pub fn linear_attention(inputs: &[&Tensor], dim: usize) -> Result<Tensor> {
    let Some(first) = inputs.first() else {
        bail!("linear attention without input")
    };
    let (_, h, w) = one(first)?;
    let (plane, run) = (mul(&[h, w])?, mul(&[3, dim])?);
    let mut channels = 0;
    for x in inputs {
        let (c, hi, wi) = one(x)?;
        if dim == 0 || (hi, wi) != (h, w) || !c.is_multiple_of(run) {
            bail!("linear attention input {:?} with heads of {dim}", x.dims());
        }
        channels += c / 3;
    }
    let arch = pulp::Arch::new();
    let mut out = vec![0f32; mul(&[channels, plane])?];
    let mut rest = out.as_mut_slice();
    for x in inputs {
        let (part, after) = rest.split_at_mut(x.elem_count() / 3);
        rest = after;
        with_f32(x, |x| {
            part.par_chunks_mut(dim * plane).zip(x.par_chunks(run * plane)).for_each_init(
                || (vec![0f32; dim * BLOCK], vec![0f32; BLOCK]),
                |(pos, norm), (o, x)| {
                    let (q, kv) = x.split_at(dim * plane);
                    let (k, v) = kv.split_at(dim * plane);
                    linear_head(arch, [q, k, v], o, (dim, plane), (pos, norm));
                },
            );
        })?;
    }
    Tensor::from_vec(out, (1, channels, h, w), first.device())
}

/// As [`linear_attention`], for one input that holds the queries of all heads, then all keys, then all values.
///
/// # Errors
/// A channel count that is not a multiple of `3 * dim`, or not CPU f32.
pub fn linear_attention_grouped(qkv: &Tensor, dim: usize) -> Result<Tensor> {
    let (c, h, w) = one(qkv)?;
    if dim == 0 || !c.is_multiple_of(mul(&[3, dim])?) {
        bail!("linear attention input {:?} with heads of {dim}", qkv.dims());
    }
    let (plane, arch) = (mul(&[h, w])?, pulp::Arch::new());
    let mut out = vec![0f32; mul(&[c / 3, plane])?];
    with_f32(qkv, |x| {
        let (q, kv) = x.split_at(x.len() / 3);
        let (k, v) = kv.split_at(q.len());
        out.par_chunks_mut(dim * plane).enumerate().for_each_init(
            || (vec![0f32; dim * BLOCK], vec![0f32; BLOCK]),
            |(pos, norm), (i, o)| {
                let at = i * dim * plane..(i + 1) * dim * plane;
                linear_head(arch, [&q[at.clone()], &k[at.clone()], &v[at]], o, (dim, plane), (pos, norm));
            },
        );
    })?;
    Tensor::from_vec(out, (1, c / 3, h, w), qkv.device())
}

/// The keys and values a picture attends to, for every head: `[c, tokens]` each. They depend on the text alone, so
/// one set serves every step.
#[derive(Debug)]
pub struct Context {
    keys: Vec<f32>,
    values: Vec<f32>,
    tokens: usize,
}

impl Context {
    /// `keys` and `values` are `[1, c, 1, tokens]`.
    ///
    /// # Errors
    /// Another shape, no token, or tensors that are not CPU f32.
    pub fn new(keys: &Tensor, values_: &Tensor) -> Result<Self> {
        let (c, h, tokens) = one(keys)?;
        if keys.dims() != values_.dims() || h != 1 || tokens == 0 || c == 0 {
            bail!("context of {:?} and {:?}", keys.dims(), values_.dims());
        }
        let n = mul(&[c, tokens])?;
        Ok(Self {
            keys: values(keys, n)?,
            values: values(values_, n)?,
            tokens,
        })
    }

    /// Softmax attention of the pixels' queries `[1, c, h, w]` over the text with `heads` heads:
    /// `softmax(Q' K / sqrt(c / heads)) V'` per head.
    ///
    /// # Errors
    /// Another channel count than the context's, a head count that does not divide it, or not CPU f32.
    pub fn attend(&self, q: &Tensor, heads: usize) -> Result<Tensor> {
        /// Pixels per block: their scores for 300 tokens fit the second-level cache.
        const PIXELS: usize = 256;
        let (c, h, w) = one(q)?;
        if heads == 0 || !c.is_multiple_of(heads) || mul(&[c, self.tokens])? != self.keys.len() {
            bail!("context attention over {:?} with {heads} heads", q.dims());
        }
        let (dim, plane, t) = (c / heads, mul(&[h, w])?, self.tokens);
        let share = 1.0 / (dim as f32).sqrt();
        let arch = pulp::Arch::new();
        let mut out = vec![0f32; mul(&[c, plane])?];
        with_f32(q, |q| {
            out.par_chunks_mut(dim * plane).enumerate().for_each_init(
                || (vec![0f32; t * PIXELS], vec![0f32; PIXELS]),
                |(scores, line), (i, o)| {
                    let q = &q[i * dim * plane..(i + 1) * dim * plane];
                    let at = i * dim * t..(i + 1) * dim * t;
                    let (k, v) = (&self.keys[at.clone()], &self.values[at]);
                    for from in (0..plane).step_by(PIXELS) {
                        let n = PIXELS.min(plane - from);
                        // One row per token, one column per pixel: the softmax runs down the rows, a whole row of
                        // pixels at a time.
                        gemm_f32((t, n, dim), scores, (0, PIXELS), false, k, (0, 1, t), q, (from, plane, 1), share, false);
                        line.fill(f32::NEG_INFINITY);
                        scores.chunks(PIXELS).for_each(|s| largest(arch, line, s));
                        let mut sum = [0f32; PIXELS];
                        scores.chunks_mut(PIXELS).for_each(|s| exp_and_sum(arch, s, line, &mut sum));
                        sum.iter_mut().for_each(|s| *s = 1.0 / *s);
                        scores.chunks_mut(PIXELS).for_each(|s| times(arch, s, &sum));
                        gemm_f32((dim, n, t), o, (from, plane), false, v, (0, t, 1), scores, (0, PIXELS, 1), 1.0, false);
                    }
                },
            );
        })?;
        Tensor::from_vec(out, (1, c, h, w), q.device())
    }
}

wide! {
    /// `o = max(o, x)`.
    fn largest<'a>(o: &'a mut [f32], x: &'a [f32]) {
        for (o, &x) in o.iter_mut().zip(x) {
            *o = o.max(x);
        }
    }
}

wide! {
    /// `x = exp(x - top)`, added to `sum`. No score is above `top`, so nothing overflows, and the lowest exponent
    /// is held at -80, before the results turn subnormal.
    fn exp_and_sum<'a>(x: &'a mut [f32], top: &'a [f32], sum: &'a mut [f32]) {
        for ((x, &top), sum) in x.iter_mut().zip(top).zip(sum) {
            *x = exp_fast((*x - top).max(-80.0));
            *sum += *x;
        }
    }
}

/// Layer norm over the channels of every pixel, without weights of its own, then `* (1 + scale) + shift` per
/// channel: the step-dependent norm of a diffusion transformer.
///
/// # Errors
/// `scale` or `shift` of another length than the channel count, more than one picture, or not CPU f32.
pub fn modulated_norm(x: &Tensor, scale: &[f32], shift: &[f32], eps: f32) -> Result<Tensor> {
    let (c, h, w) = one(x)?;
    if c == 0 || scale.len() != c || shift.len() != c {
        bail!("modulated norm of {c} channels with {} and {} values", scale.len(), shift.len());
    }
    let (plane, arch) = (mul(&[h, w])?, pulp::Arch::new());
    let mut out = vec![0f32; mul(&[c, plane])?];
    let share = 1.0 / c as f32;
    with_f32(x, |x| {
        let bands = split_rows(&mut out, plane, BLOCK);
        bands.into_par_iter().enumerate().for_each(|(i, mut band)| {
            let from = i * BLOCK;
            let n = BLOCK.min(plane - from);
            let row = |ch: usize| &x[ch * plane + from..ch * plane + from + n];
            let (mut mean, mut root) = ([0f32; BLOCK], [0f32; BLOCK]);
            (0..c).for_each(|ch| add(arch, &mut mean[..n], row(ch)));
            mean.iter_mut().for_each(|m| *m *= share);
            (0..c).for_each(|ch| add_square_distance(arch, &mut root[..n], row(ch), &mean));
            one_over_root(arch, &mut root[..n], share, eps);
            for (ch, o) in band.iter_mut().enumerate() {
                normalise(arch, o, row(ch), &mean, &root, 1.0 + scale[ch], shift[ch]);
            }
        });
    })?;
    Tensor::from_vec(out, (1, c, h, w), x.device())
}

wide! {
    /// `o += x`.
    fn add<'a>(o: &'a mut [f32], x: &'a [f32]) {
        for (o, &x) in o.iter_mut().zip(x) {
            *o += x;
        }
    }
}

wide! {
    /// `o += (x - m)^2`.
    fn add_square_distance<'a>(o: &'a mut [f32], x: &'a [f32], m: &'a [f32]) {
        for (o, (&x, &m)) in o.iter_mut().zip(x.iter().zip(m)) {
            *o += (x - m) * (x - m);
        }
    }
}

wide! {
    /// `o = (x - m) * s * a + b`.
    fn normalise<'a>(o: &'a mut [f32], x: &'a [f32], m: &'a [f32], s: &'a [f32], a: f32, b: f32) {
        for (o, ((&x, &m), &s)) in o.iter_mut().zip(x.iter().zip(m).zip(s)) {
            *o = (x - m) * s * a + b;
        }
    }
}

/// A finishing step for a convolution: every channel times its `gate`, plus the same pixels of `residual`
/// (`[c, plane]`). `gate` of `None` is one.
pub(crate) fn gated_residual(planes: &mut [&mut [f32]], at: usize, plane: usize, gate: Option<&[f32]>, residual: &[f32]) {
    let arch = pulp::Arch::new();
    for (ch, p) in planes.iter_mut().enumerate() {
        let r = &residual[ch * plane + at..];
        let g = gate.map_or(1.0, |g| g[ch]);
        scale_and_step(arch, p, r, g);
    }
}

wide! {
    /// `p = p * g + r`.
    fn scale_and_step<'a>(p: &'a mut [f32], r: &'a [f32], g: f32) {
        for (p, &r) in p.iter_mut().zip(r) {
            *p = *p * g + r;
        }
    }
}
