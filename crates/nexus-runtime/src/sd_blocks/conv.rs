// =============================================================================
// File: crates/nexus-runtime/src/sd_blocks/conv.rs
// @security CWE-20 / CWE-119 / CWE-190 / CWE-400, NIST SP 800-53 SI-10 (detail below)
// Purpose: the size-keeping convolutions of the diffusion blocks on the CPU: 3x3 with padding 1 and 1x1, stride 1,
//          three ways:
//            * `whole`    (PRC-20, 2026-12-12): the unfolded input as one matrix product per picture, shared by all
//                         cores. Best for small planes.
//            * `banded`   (LTX-E32, 2026-12-22): the same product cut into bands of rows that fit a core's cache,
//                         one task per band. Same sums in the same order; up to three times faster on the large
//                         planes of a decoder, where `whole` spends its time moving the unfolded input to and from
//                         main memory.
//            * `winograd` (LTX-E32): Winograd's minimal filtering F(2x2, 3x3): 16 multiplications for four output
//                         values instead of 36. Its transforms only add, subtract and halve, so the result differs
//                         from the plain sum by float rounding (a few parts in a million of the layer's size). Only
//                         for 3x3 layers built with `Layout::Shared` (SD-Turbo's opt-in fast kernels).
// Inputs:  tensors made by the U-Net and the autoencoder; the kernel weights read by the model loaders.
// Outputs: a tensor `[batch, c_out, height, width]`.
// Security controls:
//   - CWE-119: no `unsafe` here. Tasks write disjoint slices that the borrow checker split; the matrix products go
//     through `fast::gemm_f32`, which checks every index range before its one raw call.
//   - CWE-20 / CWE-190: ranks, channel counts and weight sizes are checked before any buffer is made, and size
//     products are checked.
//   - CWE-400: a task's scratch is bounded by constants and the channel counts (a few MiB), not by the picture;
//     `winograd` also holds one transformed kernel, 16/9 of the layer's own kernel, while the layer runs.
// Dependencies: candle-core, rayon and pulp, already pinned by this crate; `gemm` through fast.rs. No new crate.
// References: S. Winograd, "Arithmetic Complexity of Computations" (1980); A. Lavin and S. Gray, "Fast Algorithms
//          for Convolutional Neural Networks", arXiv:1509.09308 (the 2-D form). Written from the published formulas.
// =============================================================================

use candle_core::{bail, Result, Tensor};
use rayon::prelude::*;

use super::fast::{gemm_f32, mul, wide, with_f32};

/// Largest unfolded band of the `whole` path, in floats (64 MiB).
const WHOLE_BUDGET: usize = 16 << 20;
/// Unfolded input one `banded` task holds, in floats (2 MiB: a second-level cache).
const TASK_BUDGET: usize = 512 << 10;
/// Fewest output pixels one product of `banded` has; a shorter piece is filled up with zero columns.
/// gemm 0.19 splits the depth differently when both sides of a product are at most 64 (and takes a matrix-vector
/// path for one column), so such a product adds in another order and rounds differently. The height of a band
/// depends on the thread count, so without this the same picture got other last bits on another computer.
const MIN_PRODUCT: usize = 65;
/// Unfolded inputs up to this size (16 MiB) stay with `whole`: they fit the caches of all cores together.
const WHOLE_UP_TO: usize = 4 << 20;
/// Smallest plane, in pixels, for which `winograd` pays for transforming the kernel (measured: even at 32 x 32,
/// ahead from 48 x 48).
const WINOGRAD_FROM: usize = 2048;
/// 2x2 output tiles one `winograd` product handles.
const TILES: usize = 256;

/// A last step on a finished band of output rows: one slice per channel, and the band's first pixel in its plane.
pub(crate) type Finish<'a> = &'a (dyn Fn(&mut [&mut [f32]], usize) + Sync);

/// How the kernel weights are held.
#[derive(Debug)]
enum Weights {
    /// Re-laid once at load as `[c_out, taps, c_in]` (the SDXL layers since 2026-12-12).
    Relaid(Vec<f32>),
    /// The model's own tensor `[c_out, c_in, side, side]`, shared, not copied (LTX-E32).
    Shared(Tensor),
}

/// Which layout a new layer takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Layout {
    /// A re-laid copy and the plain product.
    Relaid,
    /// The model's tensor, and `winograd` for a 3x3 kernel on large planes.
    Shared,
}

/// A stride 1 convolution that keeps the picture's size: 3x3 with padding 1, or 1x1.
#[derive(Debug)]
pub(crate) struct Conv {
    weights: Weights,
    bias: Vec<f32>,
    /// Kernel values per input channel: 9 or 1.
    taps: usize,
    c_in: usize,
    c_out: usize,
}

impl Conv {
    /// Takes the weights `[c_out, c_in, side, side]` (`side` 3 or 1) and the bias `[c_out]` of a candle convolution.
    ///
    /// # Errors
    /// Another kernel size, a bias of another length, or tensors that are not CPU f32.
    pub(crate) fn new(w: &Tensor, b: Option<&Tensor>, layout: Layout) -> Result<Self> {
        let (c_out, c_in, kh, kw) = w.dims4()?;
        let taps = match (kh, kw) {
            (3, 3) => 9,
            (1, 1) => 1,
            _ => bail!("fast conv needs a 3x3 or 1x1 kernel, got {:?}", w.dims()),
        };
        if c_in == 0 || c_out == 0 {
            bail!("fast conv without channels: {:?}", w.dims());
        }
        let bias = match b {
            Some(b) => with_f32(b, |s| s.to_vec())?,
            None => vec![0.0; c_out],
        };
        if bias.len() != c_out {
            bail!("conv bias length {} != {c_out}", bias.len());
        }
        let weights = match layout {
            Layout::Relaid => Weights::Relaid(with_f32(&w.permute((0, 2, 3, 1))?, |s| s.to_vec())?),
            Layout::Shared => {
                // Checked here once: `forward` borrows this tensor's own buffer.
                with_f32(w, |_| ())?;
                Weights::Shared(w.contiguous()?)
            }
        };
        Ok(Self {
            weights,
            bias,
            taps,
            c_in,
            c_out,
        })
    }

    /// The convolution of `x` (`[batch, c_in, height, width]`).
    ///
    /// # Errors
    /// Another channel count, or an input that is not CPU f32.
    pub(crate) fn forward(&self, x: &Tensor) -> Result<Tensor> {
        self.forward_then(x, false, None)
    }

    /// As [`Conv::forward`], with two things joined in so that no picture-sized buffer is needed for them:
    /// `doubled` first makes the input twice as large in both directions (nearest pixel), and `finish` runs on every
    /// band of output rows while the band is still in the cache of the core that made it.
    ///
    /// # Errors
    /// An input that is not CPU f32 `[batch, c_in, height, width]`; more than one picture together with `finish`.
    pub(crate) fn forward_then(
        &self,
        x: &Tensor,
        doubled: bool,
        finish: Option<Finish>,
    ) -> Result<Tensor> {
        let (n, c, h, w) = x.dims4()?;
        if finish.is_some() && n != 1 {
            bail!("a finishing step takes one picture, got {n}");
        }
        if doubled {
            let size = (mul(&[2, h])?, mul(&[2, w])?);
            if self.taps != 9
                || !matches!(self.weights, Weights::Shared(_))
                || mul(&[size.0, size.1])? < WINOGRAD_FROM
            {
                return self.forward_then(&super::par::upsample_2x(x)?, false, finish);
            }
        }
        if c != self.c_in {
            bail!("conv input has {c} channels, kernel wants {}", self.c_in);
        }
        // From here on the size of the output.
        let (h, w) = if doubled { (2 * h, 2 * w) } else { (h, w) };
        let shape = (n, self.c_out, h, w);
        let hw = mul(&[h, w])?;
        let per_in = mul(&[c, hw])?;
        let per_out = mul(&[self.c_out, hw])?;
        // SECURITY: CWE-190 - the largest index any path computes, checked before the first buffer.
        let unfolded = mul(&[self.taps, per_in])?;
        let mut out = vec![0f32; mul(&[n, per_out])?];
        if out.is_empty() {
            return Tensor::from_vec(out, shape, x.device());
        }
        with_f32(x, |xs| -> Result<()> {
            let pictures =
                out.chunks_mut(per_out)
                    .zip(xs.chunks(if doubled { per_in / 4 } else { per_in }));
            match &self.weights {
                Weights::Shared(t) if self.taps == 9 && hw >= WINOGRAD_FROM => with_f32(t, |k| {
                    let k = transform_kernel(k, c, self.c_out);
                    for (o, x) in pictures {
                        self.winograd(&k, x, o, (h, w), doubled, finish);
                    }
                }),
                Weights::Shared(t) => with_f32(t, |k| {
                    for (o, x) in pictures {
                        self.product(k, false, x, o, (h, w), unfolded, finish);
                    }
                }),
                Weights::Relaid(k) => {
                    for (o, x) in pictures {
                        self.product(k, true, x, o, (h, w), unfolded, finish);
                    }
                    Ok(())
                }
            }
        })??;
        Tensor::from_vec(out, shape, x.device())
    }

    /// The plain product, `whole` or `banded` by the size of the unfolded input.
    fn product(
        &self,
        kernel: &[f32],
        by_tap: bool,
        x: &[f32],
        out: &mut [f32],
        (h, w): (usize, usize),
        unfolded: usize,
        finish: Option<Finish>,
    ) {
        if unfolded <= WHOLE_UP_TO {
            self.whole(kernel, by_tap, x, out, (h, w));
            if let Some(finish) = finish {
                let band = (h.div_ceil(4 * rayon::current_num_threads().max(1))) * w;
                split_rows(out, h * w, band)
                    .into_par_iter()
                    .enumerate()
                    .for_each(|(i, mut planes)| finish(&mut planes, i * band));
            }
        } else {
            self.banded(kernel, by_tap, x, out, (h, w), finish);
        }
    }

    /// Unfolded row `r` is (tap, input channel): grouped by tap for the re-laid kernel, by channel for the model's
    /// own layout, so the row order always matches the kernel's column order. A 1x1 kernel only has the middle tap.
    fn row(&self, r: usize, by_tap: bool) -> (usize, usize) {
        if self.taps == 1 {
            (4, r)
        } else if by_tap {
            (r / self.c_in, r % self.c_in)
        } else {
            (r % 9, r / 9)
        }
    }

    /// One product per band of at most [`WHOLE_BUDGET`] floats, all cores inside the product.
    fn whole(
        &self,
        kernel: &[f32],
        by_tap: bool,
        x: &[f32],
        out: &mut [f32],
        (h, w): (usize, usize),
    ) {
        let (k, hw) = (self.taps * self.c_in, h * w);
        // The bias goes into the destination first; the product is accumulated onto it.
        out.par_chunks_mut(hw)
            .zip(&self.bias)
            .for_each(|(row, &b)| row.fill(b));
        let band = (WHOLE_BUDGET / k / w).clamp(1, h);
        let mut cols = vec![0f32; k * band * w];
        let mut y0 = 0;
        while y0 < h {
            let bh = band.min(h - y0);
            let bn = bh * w;
            cols[..k * bn]
                .par_chunks_mut(bn)
                .enumerate()
                .for_each(|(r, dst)| {
                    let (tap, ch) = self.row(r, by_tap);
                    unfold(
                        &x[ch * hw..(ch + 1) * hw],
                        dst,
                        (h, w),
                        (y0, bh),
                        (0, w),
                        tap,
                    );
                });
            gemm_f32(
                (self.c_out, bn, k),
                out,
                (y0 * w, hw),
                true,
                kernel,
                (0, k, 1),
                &cols,
                (0, bn, 1),
                1.0,
                true,
            );
            y0 += bh;
        }
    }

    /// One task per band of rows; a band is unfolded and multiplied on one core, a cache-sized piece at a time.
    fn banded(
        &self,
        kernel: &[f32],
        by_tap: bool,
        x: &[f32],
        out: &mut [f32],
        (h, w): (usize, usize),
        finish: Option<Finish>,
    ) {
        let (k, hw) = (self.taps * self.c_in, h * w);
        let pixels = (TASK_BUDGET / k).max(64);
        // Two bands per core at least, or a picture of few rows leaves cores without work.
        let share = h.div_ceil(2 * rayon::current_num_threads().max(1)).max(1);
        let rows = (pixels / w).clamp(1, share);
        let piece = pixels.min(w);
        split_rows(out, hw, rows * w)
            .into_par_iter()
            .enumerate()
            .for_each_init(
                || {
                    (
                        vec![0f32; k * (rows * piece).max(MIN_PRODUCT)],
                        vec![0f32; self.c_out * (rows * piece).max(MIN_PRODUCT)],
                    )
                },
                |(cols, part), (band, mut planes)| {
                    let y0 = band * rows;
                    let bh = rows.min(h - y0);
                    let mut x0 = 0;
                    while x0 < w {
                        let bw = piece.min(w - x0);
                        let n = bh * bw;
                        // `m` is the width of the product: `n` pixels, then zero columns nobody reads.
                        let m = n.max(MIN_PRODUCT);
                        for (r, dst) in cols[..k * m].chunks_mut(m).enumerate() {
                            let (dst, fill) = dst.split_at_mut(n);
                            fill.fill(0.0);
                            let (tap, ch) = self.row(r, by_tap);
                            unfold(
                                &x[ch * hw..(ch + 1) * hw],
                                dst,
                                (h, w),
                                (y0, bh),
                                (x0, bw),
                                tap,
                            );
                        }
                        let part = &mut part[..self.c_out * m];
                        for (row, &b) in part.chunks_mut(m).zip(&self.bias) {
                            row.fill(b);
                        }
                        gemm_f32(
                            (self.c_out, m, k),
                            part,
                            (0, m),
                            true,
                            kernel,
                            (0, k, 1),
                            cols,
                            (0, m, 1),
                            1.0,
                            false,
                        );
                        for (plane, part) in planes.iter_mut().zip(part.chunks(m)) {
                            for (to, from) in plane.chunks_mut(w).zip(part[..n].chunks(bw)) {
                                to[x0..x0 + bw].copy_from_slice(from);
                            }
                        }
                        x0 += bw;
                    }
                    if let Some(finish) = finish {
                        finish(&mut planes, y0 * w);
                    }
                },
            );
    }

    /// F(2x2, 3x3). `kernel` comes from [`transform_kernel`]. One task per band of tile rows.
    ///
    /// For each 2x2 output tile the 4x4 input patch `d` becomes `B' d B`; its 16 values are 16 independent small
    /// problems, each one a matrix product over all channels; `A' m A` turns the 16 results into 4 pixels.
    ///
    /// `doubled`: `x` has half the height and width, and every tile of 2x2 output pixels sits on one input pixel that
    /// stands for four. Two of the patch's four rows are then equal, and so are two of its four columns, which makes
    /// 7 of the 16 values zero: 9 products are left where the plain way needs 36 multiplications.
    fn winograd(
        &self,
        kernel: &[f32],
        x: &[f32],
        out: &mut [f32],
        (h, w): (usize, usize),
        doubled: bool,
        finish: Option<Finish>,
    ) {
        let (ci, co, hw) = (self.c_in, self.c_out, h * w);
        let (tiles_y, tiles_x) = (h.div_ceil(2), w.div_ceil(2));
        let across = tiles_x.min(TILES);
        // Several tile rows per task on a narrow plane, but at least four tasks per core.
        let most = tiles_y.div_ceil(4 * rayon::current_num_threads().max(1));
        let down = (TILES / tiles_x).clamp(1, most.max(1));
        let arch = pulp::Arch::new();
        split_rows(out, hw, 2 * down * w)
            .into_par_iter()
            .enumerate()
            .for_each_init(
                || Scratch::new(ci, co, down * across, across),
                |s, (band, mut planes)| {
                    let ty = band * down;
                    let rows = down.min(tiles_y - ty);
                    let mut tx = 0;
                    while tx < tiles_x {
                        let cx = across.min(tiles_x - tx);
                        let n = rows * cx;
                        for (ch, plane) in x.chunks(x.len() / ci).enumerate() {
                            for r in 0..rows {
                                if doubled {
                                    s.half_patch(plane, (h / 2, w / 2), (ty + r, tx), cx);
                                    s.half_input(arch, (ch, ci), (n, r * cx, cx));
                                } else {
                                    s.patch(plane, (h, w), (2 * (ty + r), 2 * tx), cx);
                                    s.input(arch, (ch, ci), (n, r * cx, cx));
                                }
                            }
                        }
                        // Doubled: row and column 2 of the 4x4 values are zero, and so are their products.
                        for f in 0..16 {
                            if doubled && (f / 4 == 2 || f % 4 == 2) {
                                s.products[f * co * n..(f + 1) * co * n].fill(0.0);
                                continue;
                            }
                            gemm_f32(
                                (co, n, ci),
                                &mut s.products,
                                (f * co * n, n),
                                false,
                                kernel,
                                (f * ci, 16 * ci, 1),
                                &s.inputs,
                                (f * ci * n, n, 1),
                                1.0,
                                false,
                            );
                        }
                        for (ch, (plane, &b)) in planes.iter_mut().zip(&self.bias).enumerate() {
                            for (r, two) in plane.chunks_mut(2 * w).enumerate() {
                                let (top, bottom) = two.split_at_mut(w);
                                let (from, to) = (2 * tx, (2 * (tx + cx)).min(w));
                                // No second row where a picture of odd height ends.
                                let bottom = match bottom.is_empty() {
                                    true => bottom,
                                    false => &mut bottom[from..to],
                                };
                                let two = (&mut top[from..to], bottom);
                                s.output(arch, (ch, co), (n, r * cx, cx), b, two);
                            }
                        }
                        tx += cx;
                    }
                    if let Some(finish) = finish {
                        finish(&mut planes, 2 * ty * w);
                    }
                },
            );
    }
}

/// Splits `out` (planes of `plane` values) into bands of `band` values: element `i` holds band `i` of every plane.
pub(crate) fn split_rows(out: &mut [f32], plane: usize, band: usize) -> Vec<Vec<&mut [f32]>> {
    let planes = out.len() / plane;
    let mut bands: Vec<Vec<&mut [f32]>> = (0..plane.div_ceil(band))
        .map(|_| Vec::with_capacity(planes))
        .collect();
    for p in out.chunks_mut(plane) {
        for (to, part) in bands.iter_mut().zip(p.chunks_mut(band)) {
            to.push(part);
        }
    }
    bands
}

/// Writes rows `y0..y0 + bh`, columns `x0..x0 + bw` of `src` shifted by kernel tap `tap` (row by row in the 3x3
/// window) into `dst`; zeros where the window leaves the plane.
fn unfold(
    src: &[f32],
    dst: &mut [f32],
    (h, w): (usize, usize),
    (y0, bh): (usize, usize),
    (x0, bw): (usize, usize),
    tap: usize,
) {
    let (dy, dx) = (tap / 3, tap % 3);
    for (yy, d) in dst.chunks_mut(bw).take(bh).enumerate() {
        shifted_row(src, d, (h, w), y0 + yy + dy, x0 + dx);
    }
}

/// `d[i] = src[y - 1][x + i - 1]`, zero outside the `h x w` plane. `y` and `x` count from the row above and the
/// column left of the plane, so they never go below zero.
fn shifted_row(src: &[f32], d: &mut [f32], (h, w): (usize, usize), y: usize, x: usize) {
    if y == 0 || y > h {
        d.fill(0.0);
        return;
    }
    let row = &src[(y - 1) * w..y * w];
    let len = d.len();
    // Leading and trailing positions of `d` that fall outside the row.
    let before = usize::from(x == 0).min(len);
    let end = (w + 1).saturating_sub(x).clamp(before, len);
    d[..before].fill(0.0);
    d[end..].fill(0.0);
    d[before..end].copy_from_slice(&row[x + before - 1..x + end - 1]);
}

/// `G k G'` for every 3x3 kernel of `k` (`[c_out, c_in, 3, 3]`), laid out `[c_out, 16, c_in]`.
fn transform_kernel(k: &[f32], c_in: usize, c_out: usize) -> Vec<f32> {
    /// G applied to three values.
    #[inline(always)]
    fn g(a: f32, b: f32, c: f32) -> [f32; 4] {
        let s = a + c;
        [a, (s + b) * 0.5, (s - b) * 0.5, c]
    }
    let mut out = vec![0f32; 16 * c_in * c_out];
    out.par_chunks_mut(16 * c_in)
        .zip(k.par_chunks(9 * c_in))
        .for_each(|(o, k)| {
            for (i, k) in k.as_chunks::<9>().0.iter().enumerate() {
                let cols = [
                    g(k[0], k[3], k[6]),
                    g(k[1], k[4], k[7]),
                    g(k[2], k[5], k[8]),
                ];
                for a in 0..4 {
                    let row = g(cols[0][a], cols[1][a], cols[2][a]);
                    for (b, v) in row.into_iter().enumerate() {
                        o[(4 * a + b) * c_in + i] = v;
                    }
                }
            }
        });
    out
}

/// One task's buffers for [`Conv::winograd`].
struct Scratch {
    /// Transformed input, `[16, c_in, tiles]`.
    inputs: Vec<f32>,
    /// The 16 matrix products, `[16, c_out, tiles]`.
    products: Vec<f32>,
    /// Four input rows of the current tile row, padded with zeros outside the picture.
    patch: [Vec<f32>; 4],
    /// Work rows.
    rows: [Vec<f32>; 4],
}

impl Scratch {
    fn new(c_in: usize, c_out: usize, tiles: usize, across: usize) -> Self {
        let row = || vec![0f32; 2 * across + 2];
        Self {
            inputs: vec![0f32; 16 * c_in * tiles],
            products: vec![0f32; 16 * c_out * tiles],
            patch: std::array::from_fn(|_| row()),
            rows: std::array::from_fn(|_| row()),
        }
    }

    /// Reads the four input rows of `cx` tiles whose first output pixel is (`y`, `x`).
    fn patch(&mut self, plane: &[f32], size: (usize, usize), (y, x): (usize, usize), cx: usize) {
        for (r, row) in self.patch.iter_mut().enumerate() {
            shifted_row(plane, &mut row[..2 * cx + 2], size, y + r, x);
        }
    }

    /// Reads the three input rows around the `cx` pixels from (`y`, `x`) on, for a doubled input.
    fn half_patch(
        &mut self,
        plane: &[f32],
        size: (usize, usize),
        (y, x): (usize, usize),
        cx: usize,
    ) {
        for (r, row) in self.patch.iter_mut().take(3).enumerate() {
            shifted_row(plane, &mut row[..cx + 2], size, y + r, x);
        }
    }

    /// `B' d B` where every pixel of the patch rows stands for two by two: the nine values that are not zero.
    fn half_input(
        &mut self,
        arch: pulp::Arch,
        (ch, c_in): (usize, usize),
        (n, at, cx): (usize, usize, usize),
    ) {
        let [d0, d1, d2, _] = self
            .patch
            .each_ref()
            .map(|d| d.get(..cx + 2).unwrap_or(&[]));
        let [t0, t1, t3, _] = self.rows.each_mut().map(|t| &mut t[..]);
        half_columns(
            arch,
            [d0, d1, d2],
            [&mut t0[..cx + 2], &mut t1[..cx + 2], &mut t3[..cx + 2]],
        );
        for (a, t) in [0, 1, 3].into_iter().zip(&self.rows) {
            let from = |b: usize| ((4 * a + b) * c_in + ch) * n + at;
            let o = four(&mut self.inputs, [from(0), from(1), from(2), from(3)], cx);
            half_rows(arch, &t[..cx + 2], o);
        }
    }

    /// `B' d B` for `cx` tiles of input channel `ch` of `c_in`, stored from tile `at` of `n`.
    fn input(
        &mut self,
        arch: pulp::Arch,
        (ch, c_in): (usize, usize),
        (n, at, cx): (usize, usize, usize),
    ) {
        let len = 2 * cx + 2;
        let d = self.patch.each_ref().map(|d| &d[..len]);
        down_the_columns(arch, d, self.rows.each_mut().map(|t| &mut t[..len]));
        for (a, t) in self.rows.iter().enumerate() {
            let from = |b: usize| ((4 * a + b) * c_in + ch) * n + at;
            let o = four(&mut self.inputs, [from(0), from(1), from(2), from(3)], cx);
            along_the_rows(arch, &t[..len], o);
        }
    }

    /// `A' m A` plus the bias for `cx` tiles of output channel `ch` of `c_out`, read from tile `at` of `n`, written
    /// to two picture rows. The second one is empty where a picture of odd height ends.
    fn output(
        &mut self,
        arch: pulp::Arch,
        (ch, c_out): (usize, usize),
        (n, at, cx): (usize, usize, usize),
        bias: f32,
        (top, bottom): (&mut [f32], &mut [f32]),
    ) {
        let products = &self.products;
        let m = std::array::from_fn(|f| {
            let from = (f * c_out + ch) * n + at;
            &products[from..from + cx]
        });
        let [p, q, r, s] = self.rows.each_mut().map(|t| &mut t[..cx]);
        to_pixels(arch, m, [&mut *p, &mut *q, &mut *r, &mut *s], bias);
        interleave(arch, top, p, q);
        interleave(arch, bottom, r, s);
    }
}

wide! {
    /// `B'` down the four rows of the patches.
    fn down_the_columns<'a>(d: [&'a [f32]; 4], t: [&'a mut [f32]; 4]) {
        let n = d[0].len();
        let [d0, d1, d2, d3] = d.map(|d| &d[..n]);
        let [t0, t1, t2, t3] = t.map(|t| &mut t[..n]);
        for i in 0..n {
            t0[i] = d0[i] - d2[i];
            t1[i] = d1[i] + d2[i];
            t2[i] = d2[i] - d1[i];
            t3[i] = d1[i] - d3[i];
        }
    }
}

wide! {
    /// `B'` down patches of rows `a, b, b, c`: `a - b`, `2b` and `b - c` (the fourth value is zero).
    fn half_columns<'a>(d: [&'a [f32]; 3], t: [&'a mut [f32]; 3]) {
        let n = d[0].len();
        let [a, b, c] = d.map(|d| &d[..n]);
        let [t0, t1, t3] = t.map(|t| &mut t[..n]);
        for i in 0..n {
            t0[i] = a[i] - b[i];
            t1[i] = b[i] + b[i];
            t3[i] = b[i] - c[i];
        }
    }
}

wide! {
    /// `B` along a row whose inner pixels stand for two. `o[2]` stays zero.
    fn half_rows<'a>(t: &'a [f32], o: [&'a mut [f32]; 4]) {
        let n = o[0].len();
        let [o0, o1, _, o3] = o.map(|o| &mut o[..n]);
        let t = &t[..n + 2];
        for i in 0..n {
            let (a, b, c) = (t[i], t[i + 1], t[i + 2]);
            o0[i] = a - b;
            o1[i] = b + b;
            o3[i] = b - c;
        }
    }
}

wide! {
    /// `B` along one row of patches: values 0, 2, 4, .. start one, and two neighbours share two values.
    fn along_the_rows<'a>(t: &'a [f32], o: [&'a mut [f32]; 4]) {
        let n = o[0].len();
        let [o0, o1, o2, o3] = o.map(|o| &mut o[..n]);
        let t = &t[..2 * n + 2];
        for i in 0..n {
            let (a, b, c, d) = (t[2 * i], t[2 * i + 1], t[2 * i + 2], t[2 * i + 3]);
            o0[i] = a - c;
            o1[i] = b + c;
            o2[i] = c - b;
            o3[i] = b - d;
        }
    }
}

wide! {
    /// `A' m A + bias`: 16 products per tile to the 4 pixels (top left, top right, bottom left, bottom right).
    fn to_pixels<'a>(m: [&'a [f32]; 16], o: [&'a mut [f32]; 4], bias: f32) {
        let n = m[0].len();
        let m = m.map(|m| &m[..n]);
        let [p, q, r, s] = o.map(|o| &mut o[..n]);
        for i in 0..n {
            let m: [f32; 16] = std::array::from_fn(|f| m[f][i]);
            // Down the columns first, then along the rows.
            let u: [f32; 4] = std::array::from_fn(|b| m[b] + m[4 + b] + m[8 + b]);
            let v: [f32; 4] = std::array::from_fn(|b| m[4 + b] - m[8 + b] - m[12 + b]);
            p[i] = u[0] + u[1] + u[2] + bias;
            q[i] = u[1] - u[2] - u[3] + bias;
            r[i] = v[0] + v[1] + v[2] + bias;
            s[i] = v[1] - v[2] - v[3] + bias;
        }
    }
}

wide! {
    /// `out = left[0], right[0], left[1], right[1], ..`, as many values as `out` holds.
    fn interleave<'a>(out: &'a mut [f32], left: &'a [f32], right: &'a [f32]) {
        let pairs = out.len() / 2;
        let (left, right) = (&left[..out.len().div_ceil(2)], &right[..pairs]);
        for i in 0..pairs {
            out[2 * i] = left[i];
            out[2 * i + 1] = right[i];
        }
        if out.len() > 2 * pairs {
            out[2 * pairs] = left[pairs];
        }
    }
}

/// Four disjoint runs of `len` values of `buf`, given in rising order.
fn four(buf: &mut [f32], at: [usize; 4], len: usize) -> [&mut [f32]; 4] {
    let (a, rest) = buf[at[0]..].split_at_mut(at[1] - at[0]);
    let (b, rest) = rest.split_at_mut(at[2] - at[1]);
    let (c, d) = rest.split_at_mut(at[3] - at[2]);
    [&mut a[..len], &mut b[..len], &mut c[..len], &mut d[..len]]
}

#[cfg(test)]
mod tests {
    use super::*;
    use candle_core::{DType, Device};

    /// Input, kernel and bias with values around one.
    fn random(
        (n, c, co, h, w): (usize, usize, usize, usize, usize),
        side: usize,
    ) -> (Tensor, Tensor, Tensor) {
        let dev = Device::Cpu;
        (
            Tensor::randn(0f32, 1.0, (n, c, h, w), &dev).unwrap(),
            Tensor::randn(0f32, 1.0, (co, c, side, side), &dev).unwrap(),
            Tensor::randn(0f32, 1.0, co, &dev).unwrap(),
        )
    }

    fn candle(x: &Tensor, k: &Tensor, b: &Tensor) -> Tensor {
        let b = b.reshape((1, b.elem_count(), 1, 1)).unwrap();
        let padding = k.dims()[3] / 2;
        x.conv2d(k, padding, 1, 1, 1)
            .and_then(|y| y.broadcast_add(&b))
            .unwrap()
    }

    /// Largest difference, relative to the root mean square of `want`.
    fn error(got: &Tensor, want: &Tensor) -> f32 {
        assert_eq!(got.dims(), want.dims());
        let one = |t: Tensor| t.to_scalar::<f32>().unwrap();
        let size = one(want.sqr().unwrap().mean_all().unwrap()).sqrt();
        one((got - want).unwrap().abs().unwrap().max_all().unwrap()) / size.max(1e-6)
    }

    /// Small planes (one product), odd sizes, one-pixel sides, planes past every threshold, more than one picture.
    const SHAPES: [(usize, usize, usize, usize, usize); 9] = [
        (2, 5, 7, 9, 6),
        (1, 3, 4, 1, 1),
        (2, 8, 8, 4, 13),
        (1, 6, 5, 48, 48),
        (2, 3, 4, 47, 61),
        (1, 4, 3, 3000, 1),
        (1, 2, 9, 1, 2500),
        (1, 3, 2, 5, 1201),
        (1, 70, 33, 129, 64),
    ];

    #[test]
    fn both_layouts_match_candle() {
        for (shape, side) in SHAPES.iter().flat_map(|&s| [(s, 3), (s, 1)]) {
            let (x, k, b) = random(shape, side);
            let want = candle(&x, &k, &b);
            for layout in [Layout::Relaid, Layout::Shared] {
                let conv = Conv::new(&k, Some(&b), layout).unwrap();
                let e = error(&conv.forward(&x).unwrap(), &want);
                assert!(e < 2e-5, "{layout:?} {shape:?} {side}x{side}: {e}");
            }
        }
    }

    /// The cache-sized bands change the speed, not one bit of the result (SDXL's pictures stay as they were).
    /// The bands' height follows the thread count, so few and many threads are tried on every computer.
    #[test]
    fn bands_give_the_same_bits_as_one_product() {
        let shapes = [(70, 33, 129, 64), (300, 64, 40, 40), (3, 5, 70, 9000)];
        for ((c, co, h, w), side) in shapes.iter().flat_map(|&s| [(s, 3), (s, 1)]) {
            let (x, k, b) = random((1, c, co, h, w), side);
            let conv = Conv::new(&k, Some(&b), Layout::Relaid).unwrap();
            let Weights::Relaid(kernel) = &conv.weights else {
                panic!("a re-laid kernel was asked for")
            };
            let x = with_f32(&x, |s| s.to_vec()).unwrap();
            let (mut one, mut many) = (vec![0f32; co * h * w], vec![0f32; co * h * w]);
            conv.whole(kernel, true, &x, &mut one, (h, w));
            for threads in [1, 4, 24, 64, 256] {
                let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).build();
                many.fill(0.0);
                pool.unwrap()
                    .install(|| conv.banded(kernel, true, &x, &mut many, (h, w), None));
                let same = one
                    .iter()
                    .zip(&many)
                    .all(|(a, b)| a.to_bits() == b.to_bits());
                assert!(same, "{:?} {side}x{side}, {threads} threads", (c, co, h, w));
            }
        }
    }

    /// A doubled input gives what the convolution of the enlarged input gives, on both paths.
    #[test]
    fn a_doubled_input_matches_the_enlarged_one() {
        for shape in [
            (1, 6, 5, 24, 31),
            (2, 33, 40, 40, 77),
            (1, 3, 4, 5, 7),
            (1, 4, 3, 1, 900),
        ] {
            let (x, k, b) = random(shape, 3);
            let (_, _, _, h, w) = shape;
            let want = candle(&x.upsample_nearest2d(2 * h, 2 * w).unwrap(), &k, &b);
            for layout in [Layout::Relaid, Layout::Shared] {
                let conv = Conv::new(&k, Some(&b), layout).unwrap();
                let e = error(&conv.forward_then(&x, true, None).unwrap(), &want);
                assert!(e < 2e-5, "{layout:?} {shape:?}: {e}");
            }
        }
    }

    /// The finishing step sees every output pixel once, with the right place, on every path.
    #[test]
    fn the_finishing_step_sees_every_pixel_once() {
        for (shape, side) in [
            ((1, 3, 4, 9, 6), 3),
            ((1, 70, 33, 129, 64), 1),
            ((1, 6, 5, 51, 48), 3),
        ] {
            let (x, k, b) = random(shape, side);
            let (_, _, co, h, w) = shape;
            let conv = Conv::new(&k, Some(&b), Layout::Shared).unwrap();
            let want = conv.forward(&x).unwrap();
            let add = |planes: &mut [&mut [f32]], at: usize| {
                for (c, p) in planes.iter_mut().enumerate() {
                    for (i, v) in p.iter_mut().enumerate() {
                        *v += (c * h * w + at + i) as f32;
                    }
                }
            };
            let got = conv.forward_then(&x, false, Some(&add)).unwrap();
            let count = Tensor::arange(0f32, (co * h * w) as f32, &Device::Cpu).unwrap();
            let want = (want + count.reshape((1, co, h, w)).unwrap()).unwrap();
            assert!(error(&got, &want) < 1e-6, "{shape:?}");
        }
        let (x, k, b) = random((2, 3, 4, 9, 6), 3);
        let conv = Conv::new(&k, Some(&b), Layout::Shared).unwrap();
        assert!(conv
            .forward_then(&x, false, Some(&|_: &mut [&mut [f32]], _| {}))
            .is_err());
    }

    /// The model's own tensor is used, not a copy of it.
    #[test]
    fn the_shared_layout_copies_no_weights() {
        let (_, k, b) = random((1, 4, 3, 1, 1), 3);
        let conv = Conv::new(&k, Some(&b), Layout::Shared).unwrap();
        let Weights::Shared(t) = &conv.weights else {
            panic!("the shared layout was asked for")
        };
        let at = |t: &Tensor| with_f32(t, |s| s.as_ptr() as usize).unwrap();
        assert_eq!(at(t), at(&k));
    }

    #[test]
    fn wrong_shapes_and_types_fail_closed() {
        let zeros = |d: &[usize], t| Tensor::zeros(d, t, &Device::Cpu).unwrap();
        let k = zeros(&[2, 3, 3, 3], DType::F32);
        for layout in [Layout::Relaid, Layout::Shared] {
            let conv = Conv::new(&k, None, layout).unwrap();
            assert!(conv.forward(&zeros(&[1, 4, 5, 5], DType::F32)).is_err());
            assert!(conv.forward(&zeros(&[1, 3, 5, 5], DType::F16)).is_err());
            assert!(conv.forward(&zeros(&[3, 5, 5], DType::F32)).is_err());
            let empty = conv.forward(&zeros(&[1, 3, 0, 5], DType::F32)).unwrap();
            assert_eq!(empty.dims(), [1, 2, 0, 5]);
            let long = zeros(&[3], DType::F32);
            assert!(Conv::new(&k, Some(&long), layout).is_err());
            assert!(Conv::new(&zeros(&[2, 3, 5, 5], DType::F32), None, layout).is_err());
            assert!(Conv::new(&zeros(&[2, 3, 3, 1], DType::F32), None, layout).is_err());
            assert!(Conv::new(&zeros(&[2, 3, 3, 3], DType::F16), None, layout).is_err());
        }
    }
}
