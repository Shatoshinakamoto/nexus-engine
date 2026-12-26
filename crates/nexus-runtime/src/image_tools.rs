// =============================================================================
// File: crates/nexus-runtime/src/image_tools.rs
// @security NIST SP 800-53 SC-5 / SI-7 / SI-10, CWE-20 / CWE-190 / CWE-400 / CWE-494 (detail below)
// Purpose: Edit pictures on this computer (DSV-55): make a picture two or four times larger, cut the subject out of its
//          background, and erase a part and fill it from the rest of the same picture.
// Inputs:  decoded pictures (`image_codec::Rgb`, pixels UNTRUSTED), a mask or rectangles, and two model files that
//          `scripts/real/fetch_models.py` put on disk.
// Outputs: a picture, or a picture with a see-through background (`Rgba`), and a PNG writer for the second kind.
// Security controls:
//   - CWE-494 / NIST SI-7: a model file is used only if its SHA-256 is the pinned one, so a changed file never runs.
//     Weights are safetensors (plain numbers), nothing in them is executed.
//   - CWE-400 / NIST SC-5: the size of the input is capped for each tool before any work; large pictures are enlarged
//     in tiles, so the memory does not grow with the picture.
//   - CWE-190 / CWE-129: sizes are checked against the pixels once, at the entry.
// Dependencies: candle (already in the workspace) for the two networks; miniz_oxide for PNG. The networks are written
//   from their papers' descriptions and public model code: SRVGGNetCompact (Real-ESRGAN, BSD-3-Clause) and IS-Net
//   (DIS, Apache-2.0). Filling an erased part follows the patch-based completion of Wexler, Shechtman and Irani (2007)
//   with the random search of PatchMatch (2009): no model, and nothing is copied from another picture.
// =============================================================================

use std::collections::HashMap;
use std::path::Path;

use candle_core::{Device, Tensor};

use crate::image_codec::{resize_rgb, Rgb, MAX_PIXELS};
use crate::media_provenance::{png_chunk, sha256_hex};

/// SHA-256 of `realesr-general-x4v3` as safetensors (`scripts/real/models.lock.json`, `realesr-general-x4v3`).
pub const UPSCALE_SHA256: &str = "4dd83a0397e4440f8614c3ed7c1fea94451c083702cbd71825615c6b2936a9ff";
/// SHA-256 of IS-Net general use as safetensors (`isnet-general-use`).
pub const CUTOUT_SHA256: &str = "31468665a1c188807d53fc0713f8c4fd60afb8458b58e2058a0343d36a057c82";
/// Most pixels a picture may have before it is enlarged: four times each side is then the largest picture we write.
pub const MAX_UPSCALE_INPUT: usize = MAX_PIXELS / 16;
/// Most pixels for erasing.
pub const MAX_ERASE_INPUT: usize = 4_000_000;

/// A picture with a see-through part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rgba {
    pub width: u32,
    pub height: u32,
    /// Four bytes for each pixel: red, green, blue, opacity (255 = solid).
    pub pixels: Vec<u8>,
}

fn check(p: &Rgb, most: usize) -> Result<(usize, usize), String> {
    let (w, h) = (p.width as usize, p.height as usize);
    let n = w.checked_mul(h).ok_or("image-shape-mismatch")?;
    if n == 0 || n.checked_mul(3) != Some(p.pixels.len()) {
        return Err("image-shape-mismatch".into());
    }
    if n > most {
        return Err(format!("image-too-large:{most}-pixels"));
    }
    Ok((w, h))
}

/// Writes a PNG with opacity.
///
/// # Errors
/// `image-shape-mismatch`.
pub fn encode_png_rgba(p: &Rgba) -> Result<Vec<u8>, String> {
    let row = p.width as usize * 4;
    if row == 0 || p.height == 0 || row.checked_mul(p.height as usize) != Some(p.pixels.len()) {
        return Err("image-shape-mismatch".into());
    }
    let mut raw = Vec::with_capacity(p.pixels.len() + p.height as usize);
    for r in p.pixels.chunks(row) {
        // Filter 1 (difference to the pixel on the left) makes photos clearly smaller than no filter.
        raw.push(1);
        raw.extend((0..row).map(|i| r[i].wrapping_sub(if i < 4 { 0 } else { r[i - 4] })));
    }
    let mut out = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    let mut head = Vec::with_capacity(13);
    head.extend_from_slice(&p.width.to_be_bytes());
    head.extend_from_slice(&p.height.to_be_bytes());
    head.extend_from_slice(&[8, 6, 0, 0, 0]); // 8 bit, colour with opacity, deflate, filters, not interlaced
    out.extend(png_chunk(b"IHDR", &head));
    out.extend(png_chunk(
        b"IDAT",
        &miniz_oxide::deflate::compress_to_vec_zlib(&raw, 6),
    ));
    out.extend(png_chunk(b"IEND", &[]));
    Ok(out)
}

/// Named weights of one network.
struct Weights(HashMap<String, Tensor>);

type R<T> = candle_core::Result<T>;

impl Weights {
    /// Reads a model file and compares it with its pin.
    fn load(file: &Path, sha256: &str) -> Result<Self, String> {
        // SECURITY: a size limit before reading (CWE-400); the real files have 5 and 177 MB.
        let len = std::fs::metadata(file)
            .map_err(|_| "model-not-installed")?
            .len();
        if len > 400 << 20 {
            return Err("model-file-changed".into());
        }
        let bytes = std::fs::read(file).map_err(|_| "model-not-installed")?;
        // SECURITY: only the file that was looked at when it was pinned is used (CWE-494, NIST SI-7).
        if sha256_hex(&bytes) != sha256 {
            return Err("model-file-changed".into());
        }
        candle_core::safetensors::load_buffer(&bytes, &Device::Cpu)
            .map(Self)
            .map_err(|_| "weights-invalid".into())
    }

    fn get(&self, name: &str) -> R<&Tensor> {
        self.0
            .get(name)
            .ok_or_else(|| candle_core::Error::Msg(format!("no weight {name}")))
    }

    /// Convolution with bias.
    fn conv(&self, name: &str, x: &Tensor, stride: usize, dilation: usize) -> R<Tensor> {
        let y = x.conv2d(
            self.get(&format!("{name}.weight"))?,
            dilation,
            stride,
            dilation,
            1,
        )?;
        let b = self.get(&format!("{name}.bias"))?;
        y.broadcast_add(&b.reshape((1, b.elem_count(), 1, 1))?)
    }
}

/// Makes pictures larger with `realesr-general-x4v3`.
pub struct Upscaler(Weights);

impl Upscaler {
    /// # Errors
    /// `model-not-installed`, `model-file-changed` or `weights-invalid`.
    pub fn load(file: &Path) -> Result<Self, String> {
        Weights::load(file, UPSCALE_SHA256).map(Self)
    }

    fn net(&self, x: &Tensor) -> R<Tensor> {
        let mut y = self.0.conv("body.0", x, 1, 1)?;
        for i in 0..33 {
            // Even numbers are convolutions, odd ones PReLU: max(x, 0) + slope * min(x, 0).
            let s = self.0.get(&format!("body.{}.weight", 2 * i + 1))?;
            let s = s.reshape((1, s.elem_count(), 1, 1))?;
            let low = y.minimum(0f64)?.broadcast_mul(&s)?;
            y = (y.relu()? + low)?;
            y = self.0.conv(&format!("body.{}", 2 * i + 2), &y, 1, 1)?;
        }
        let (_, _, h, w) = x.dims4()?;
        candle_nn::ops::pixel_shuffle(&y, 4)? + x.upsample_nearest2d(h * 4, w * 4)?
    }

    /// Makes `p` two or four times as large on each side. `go_on` is asked between tiles.
    ///
    /// # Errors
    /// `scale-unsupported:2,4`, `image-too-large:...`, `cancelled` or `model-run-failed`.
    pub fn run(&self, p: &Rgb, scale: u32, go_on: &mut dyn FnMut() -> bool) -> Result<Rgb, String> {
        if !matches!(scale, 2 | 4) {
            return Err("scale-unsupported:2,4".into());
        }
        let (w, h) = check(p, MAX_UPSCALE_INPUT)?;
        // 34 convolutions of width 3 see 34 pixels to each side, so tiles with this border have no seams at all.
        const EDGE: usize = 34;
        const TILE: usize = 192;
        let mut big = vec![0u8; w * h * 48];
        for ty in (0..h).step_by(TILE) {
            for tx in (0..w).step_by(TILE) {
                if !go_on() {
                    return Err("cancelled".into());
                }
                let (x0, y0) = (tx.saturating_sub(EDGE), ty.saturating_sub(EDGE));
                let (x1, y1) = ((tx + TILE + EDGE).min(w), (ty + TILE + EDGE).min(h));
                let (tw, th) = (x1 - x0, y1 - y0);
                let mut v = Vec::with_capacity(tw * th * 3);
                for c in 0..3 {
                    for y in y0..y1 {
                        v.extend((x0..x1).map(|x| p.pixels[(y * w + x) * 3 + c] as f32 / 255.0));
                    }
                }
                let out = Tensor::from_vec(v, (1, 3, th, tw), &Device::Cpu)
                    .and_then(|t| self.net(&t))
                    .and_then(|t| t.flatten_all()?.to_vec1::<f32>())
                    .map_err(|_| "model-run-failed")?;
                let (bw, bh) = (tw * 4, th * 4);
                for y in ty * 4..(ty + TILE).min(h) * 4 {
                    for x in tx * 4..(tx + TILE).min(w) * 4 {
                        let from = (y - y0 * 4) * bw + x - x0 * 4;
                        for c in 0..3 {
                            big[(y * w * 4 + x) * 3 + c] =
                                (out[c * bw * bh + from] * 255.0).round().clamp(0.0, 255.0) as u8;
                        }
                    }
                }
            }
        }
        if scale == 4 {
            return Ok(Rgb {
                width: p.width * 4,
                height: p.height * 4,
                pixels: big,
            });
        }
        // Twice as large: the mean of each 2 x 2 block of the picture that is four times as large.
        let bw = w * 4;
        let mut half = Vec::with_capacity(w * h * 12);
        for y in 0..h * 2 {
            for x in 0..w * 2 {
                for c in 0..3 {
                    let at =
                        |dx: usize, dy: usize| big[((2 * y + dy) * bw + 2 * x + dx) * 3 + c] as u32;
                    half.push(((at(0, 0) + at(1, 0) + at(0, 1) + at(1, 1) + 2) / 4) as u8);
                }
            }
        }
        Ok(Rgb {
            width: p.width * 2,
            height: p.height * 2,
            pixels: half,
        })
    }
}

/// Finds the subject of a picture with IS-Net.
pub struct Cutter(Weights);

impl Cutter {
    /// # Errors
    /// `model-not-installed`, `model-file-changed` or `weights-invalid`.
    pub fn load(file: &Path) -> Result<Self, String> {
        Weights::load(file, CUTOUT_SHA256).map(Self)
    }

    /// Convolution, batch normalisation with the stored numbers, ReLU.
    fn unit(&self, name: &str, x: &Tensor, dilation: usize) -> R<Tensor> {
        let y = self.0.conv(&format!("{name}.conv_s1"), x, 1, dilation)?;
        let of = |k: &str| {
            let t = self.0.get(&format!("{name}.bn_s1.{k}"))?;
            t.reshape((1, t.elem_count(), 1, 1))
        };
        let scale = of("weight")?.div(&(of("running_var")? + 1e-5)?.sqrt()?)?;
        let shift = (of("bias")? - (of("running_mean")? * &scale)?)?;
        y.broadcast_mul(&scale)?.broadcast_add(&shift)?.relu()
    }

    /// A small U-shaped network of `n` levels that is one stage of the large one. The last level looks further with
    /// dilation. With `flat`, all levels keep the size and use dilation instead.
    fn stage(&self, name: &str, x: &Tensor, n: usize, flat: bool) -> R<Tensor> {
        let first = self.unit(&format!("{name}.rebnconvin"), x, 1)?;
        let mut down: Vec<Tensor> = Vec::with_capacity(n);
        for i in 1..=n {
            let y = match down.last() {
                None => first.clone(),
                Some(p) if flat || i == n => p.clone(),
                Some(p) => p.max_pool2d(2)?,
            };
            let d = if flat {
                1 << (i - 1)
            } else {
                1 + (i == n) as usize
            };
            down.push(self.unit(&format!("{name}.rebnconv{i}"), &y, d)?);
        }
        let mut y = down[n - 1].clone();
        for i in (1..n).rev() {
            let side = &down[i - 1];
            let y2 = like(&y, side)?;
            let d = if flat { 1 << (i - 1) } else { 1 };
            y = self.unit(
                &format!("{name}.rebnconv{i}d"),
                &Tensor::cat(&[&y2, side], 1)?,
                d,
            )?;
        }
        y + first
    }

    fn net(&self, x: &Tensor) -> R<Tensor> {
        // (levels, flat) of the six stages.
        const KIND: [(usize, bool); 6] = [
            (7, false),
            (6, false),
            (5, false),
            (4, false),
            (4, true),
            (4, true),
        ];
        let mut down: Vec<Tensor> = Vec::new();
        for (i, (n, flat)) in KIND.iter().enumerate() {
            let y = match down.last() {
                None => self.0.conv("conv_in", x, 2, 1)?,
                Some(p) => p.max_pool2d(2)?,
            };
            down.push(self.stage(&format!("stage{}", i + 1), &y, *n, *flat)?);
        }
        let mut y = down[5].clone();
        for i in (0..5).rev() {
            let both = Tensor::cat(&[&like(&y, &down[i])?, &down[i]], 1)?;
            y = self.stage(&format!("stage{}d", i + 1), &both, KIND[i].0, KIND[i].1)?;
        }
        candle_nn::ops::sigmoid(&like(&self.0.conv("side1", &y, 1, 1)?, x)?)
    }

    /// How much each pixel belongs to the subject, 0 to 255, in the size of the picture.
    ///
    /// # Errors
    /// `image-too-large:...`, `model-run-failed`, or `no-subject-found` when nothing stands out: an empty or random
    /// mask would look like a result.
    pub fn mask(&self, p: &Rgb) -> Result<Vec<u8>, String> {
        check(p, MAX_PIXELS)?;
        // The network was trained on pictures of this size.
        const SIDE: u32 = 1024;
        let small = shrink(p, SIDE)?;
        let n = (SIDE * SIDE) as usize;
        let mut v = Vec::with_capacity(n * 3);
        for c in 0..3 {
            v.extend((0..n).map(|i| small.pixels[i * 3 + c] as f32 / 255.0 - 0.5));
        }
        let side = SIDE as usize;
        let m = Tensor::from_vec(v, (1, 3, side, side), &Device::Cpu)
            .and_then(|t| self.net(&t))
            .and_then(|t| t.flatten_all()?.to_vec1::<f32>())
            .map_err(|_| "model-run-failed")?;
        let (lo, hi) = m
            .iter()
            .fold((1f32, 0f32), |(l, h), x| (l.min(*x), h.max(*x)));
        if !(hi > 0.5) || hi - lo < 0.1 {
            return Err("no-subject-found".into());
        }
        // Back to the size of the picture, through the same resize that pictures use.
        let grey = Rgb {
            width: SIDE,
            height: SIDE,
            pixels: m
                .iter()
                .flat_map(|x| [((x - lo) / (hi - lo) * 255.0).round() as u8; 3])
                .collect(),
        };
        let full = resize_rgb(&grey, p.width, p.height).map_err(str::to_string)?;
        Ok(full.pixels.iter().step_by(3).copied().collect())
    }
}

/// `x` in the height and width of `y` (bilinear, pixel centres).
fn like(x: &Tensor, y: &Tensor) -> R<Tensor> {
    let ((_, _, h, w), (_, _, a, b)) = (y.dims4()?, x.dims4()?);
    if (h, w) == (a, b) {
        return Ok(x.clone());
    }
    x.upsample_bilinear2d(h, w, false)
}

/// Resizes to a square. A large picture is first averaged in whole blocks, because reading single points of it would
/// lose thin parts.
fn shrink(p: &Rgb, side: u32) -> Result<Rgb, String> {
    let (fx, fy) = ((p.width / side).max(1), (p.height / side).max(1));
    if fx == 1 && fy == 1 {
        return resize_rgb(p, side, side).map_err(str::to_string);
    }
    let (w, h) = (p.width / fx, p.height / fy);
    let mut px = Vec::with_capacity((w * h * 3) as usize);
    for y in 0..h {
        for x in 0..w {
            for c in 0..3 {
                let mut s = 0u32;
                for dy in 0..fy {
                    for dx in 0..fx {
                        let at = (y * fy + dy) as usize * p.width as usize + (x * fx + dx) as usize;
                        s += p.pixels[at * 3 + c] as u32;
                    }
                }
                px.push((s / (fx * fy)) as u8);
            }
        }
    }
    let mid = Rgb {
        width: w,
        height: h,
        pixels: px,
    };
    resize_rgb(&mid, side, side).map_err(str::to_string)
}

/// Puts the subject on nothing (`background` = None, see-through) or on one colour.
///
/// # Errors
/// `image-shape-mismatch` or `mask-size-mismatch`.
pub fn cut_out(p: &Rgb, mask: &[u8], background: Option<[u8; 3]>) -> Result<Rgba, String> {
    let (w, h) = check(p, MAX_PIXELS)?;
    if mask.len() != w * h {
        return Err("mask-size-mismatch".into());
    }
    let mut px = Vec::with_capacity(w * h * 4);
    for (c, m) in p.pixels.chunks(3).zip(mask) {
        match background {
            None => px.extend_from_slice(&[c[0], c[1], c[2], *m]),
            Some(b) => {
                let a = *m as u32;
                px.extend(
                    (0..3).map(|i| ((c[i] as u32 * a + b[i] as u32 * (255 - a) + 127) / 255) as u8),
                );
                px.push(255);
            }
        }
    }
    Ok(Rgba {
        width: p.width,
        height: p.height,
        pixels: px,
    })
}

/// Half the width of a compared square, without its middle: squares of 7 x 7 pixels.
const RAD: isize = 3;

/// One size of the picture while an erased part is filled.
struct Level {
    w: usize,
    h: usize,
    px: Vec<[f32; 3]>,
    hole: Vec<bool>,
}

impl Level {
    /// Half the size; a pixel is part of the hole if any of its four parents is, so no erased colour comes back.
    fn half(&self) -> Level {
        let (w, h) = (self.w / 2, self.h / 2);
        let mut l = Level {
            w,
            h,
            px: Vec::with_capacity(w * h),
            hole: Vec::with_capacity(w * h),
        };
        for y in 0..h {
            for x in 0..w {
                let at = [0, 1, self.w, self.w + 1].map(|d| 2 * y * self.w + 2 * x + d);
                l.hole.push(at.iter().any(|i| self.hole[*i]));
                l.px.push([0, 1, 2].map(|c| at.iter().map(|i| self.px[*i][c]).sum::<f32>() / 4.0));
            }
        }
        l
    }

    /// Middles of squares that lie in the picture and touch no erased pixel: what can be copied from.
    fn sources(&self) -> Vec<u32> {
        // Sums over rectangles make this independent of the size of the squares.
        let (w, h) = (self.w, self.h);
        let mut sum = vec![0u32; (w + 1) * (h + 1)];
        for y in 0..h {
            let mut row = 0;
            for x in 0..w {
                row += self.hole[y * w + x] as u32;
                sum[(y + 1) * (w + 1) + x + 1] = sum[y * (w + 1) + x + 1] + row;
            }
        }
        let r = RAD as usize;
        let mut out = Vec::new();
        for y in r..h.saturating_sub(r) {
            for x in r..w.saturating_sub(r) {
                let (a, b) = ((y - r) * (w + 1), (y + r + 1) * (w + 1));
                if sum[b + x + r + 1] + sum[a + x - r] == sum[b + x - r] + sum[a + x + r + 1] {
                    out.push((y * w + x) as u32);
                }
            }
        }
        out
    }

    /// Difference of the square around `t` (may reach over the border) and the one around `s` (never does).
    fn diff(&self, t: usize, s: usize, stop: f32) -> f32 {
        let (tx, ty) = ((t % self.w) as isize, (t / self.w) as isize);
        let (mut d, mut n) = (0.0, 0.0);
        for dy in -RAD..=RAD {
            let y = ty + dy;
            if y < 0 || y >= self.h as isize {
                continue;
            }
            for dx in -RAD..=RAD {
                let x = tx + dx;
                if x < 0 || x >= self.w as isize {
                    continue;
                }
                let a = &self.px[y as usize * self.w + x as usize];
                let b = &self.px[(s as isize + dy * self.w as isize + dx) as usize];
                d += (a[0] - b[0]).powi(2) + (a[1] - b[1]).powi(2) + (a[2] - b[2]).powi(2);
                n += 1.0;
            }
            // A square that is already worse in part is not looked at further.
            if d > stop * 49.0 {
                return f32::MAX;
            }
        }
        d / n
    }
}

/// Erases the pixels where `hole` is true and fills them with squares found in the rest of the picture. `go_on` is
/// asked between the rounds.
///
/// It continues what is around: sky, walls, grass, patterns. It does not know what was behind a thing.
///
/// # Errors
/// `mask-size-mismatch`, `mask-empty`, `mask-too-large:40-percent`, `nothing-to-copy-from`, `image-too-large:...` or
/// `cancelled`.
pub fn erase(p: &Rgb, hole: &[bool], go_on: &mut dyn FnMut() -> bool) -> Result<Rgb, String> {
    let (w, h) = check(p, MAX_ERASE_INPUT)?;
    if hole.len() != w * h {
        return Err("mask-size-mismatch".into());
    }
    let gone = hole.iter().filter(|x| **x).count();
    if gone == 0 {
        return Err("mask-empty".into());
    }
    if gone > w * h * 2 / 5 {
        return Err("mask-too-large:40-percent".into());
    }
    let mut levels = vec![Level {
        w,
        h,
        px: p
            .pixels
            .chunks(3)
            .map(|c| [c[0] as f32, c[1] as f32, c[2] as f32])
            .collect(),
        hole: hole.to_vec(),
    }];
    if levels[0].sources().is_empty() {
        return Err("nothing-to-copy-from".into());
    }
    // Smaller and smaller, as long as there is enough left to copy from.
    while let Some(l) = levels.last() {
        if l.w.min(l.h) < 32 {
            break;
        }
        let s = l.half();
        if s.sources().len() < 64 {
            break;
        }
        levels.push(s);
    }
    // SECURITY: not for secrets. A fixed start makes the same request give the same picture.
    let mut seed = 0x9E37_79B9u32;
    let mut roll = move |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed as usize % n
    };
    // For each pixel near the hole: the middle of the square that looks most like its own.
    let mut best: Vec<u32> = Vec::new();
    let mut before: (usize, usize) = (0, 0);
    for k in (0..levels.len()).rev() {
        let l = &mut levels[k];
        let sources = l.sources();
        let mut usable = vec![false; l.w * l.h];
        sources.iter().for_each(|s| usable[*s as usize] = true);
        let targets: Vec<usize> = (0..l.w * l.h)
            .filter(|i| {
                let (x, y) = ((i % l.w) as isize, (i / l.w) as isize);
                (-RAD..=RAD).any(|dy| {
                    (-RAD..=RAD).any(|dx| {
                        let (a, b) = (x + dx, y + dy);
                        a >= 0
                            && b >= 0
                            && a < l.w as isize
                            && b < l.h as isize
                            && l.hole[b as usize * l.w + a as usize]
                    })
                })
            })
            .collect();
        let mut near = vec![0u32; l.w * l.h];
        for &t in &targets {
            // Start from what the smaller size found, or anywhere.
            let from = best.get({
                let (x, y) = (
                    (t % l.w / 2).min(before.0.max(1) - 1),
                    (t / l.w / 2).min(before.1.max(1) - 1),
                );
                y * before.0 + x
            });
            let up = from.filter(|s| **s != u32::MAX).map(|s| {
                let (x, y) = (*s as usize % before.0, *s as usize / before.0);
                (y * 2 + t / l.w % 2) * l.w + x * 2 + t % l.w % 2
            });
            near[t] = match up {
                Some(s) if usable.get(s) == Some(&true) => s as u32,
                _ => sources[roll(sources.len())],
            };
        }
        if before.0 == 0 {
            spread(l);
        } else {
            vote(l, &targets, &near);
        }
        // The smallest size decides what goes where, so it gets the most rounds.
        let rounds = match k {
            0 => 3,
            _ if before.0 == 0 => 14,
            _ => 5,
        };
        for round in 0..rounds {
            if !go_on() {
                return Err("cancelled".into());
            }
            search(
                l,
                &targets,
                &mut near,
                &usable,
                &sources,
                round % 2 == 1,
                &mut roll,
            );
            vote(l, &targets, &near);
        }
        let mut found = vec![u32::MAX; l.w * l.h];
        targets.iter().for_each(|t| found[*t] = near[*t]);
        best = found;
        before = (l.w, l.h);
    }
    let l = &levels[0];
    let mut out = p.clone();
    for i in (0..w * h).filter(|i| hole[*i]) {
        for c in 0..3 {
            out.pixels[i * 3 + c] = l.px[i][c].round().clamp(0.0, 255.0) as u8;
        }
    }
    Ok(out)
}

/// First guess: colours grow into the hole from its border.
fn spread(l: &mut Level) {
    let mut open: Vec<bool> = l.hole.clone();
    loop {
        let mut set = Vec::new();
        for i in (0..open.len()).filter(|i| open[*i]) {
            let (x, y) = (i % l.w, i / l.w);
            let mut sum = [0f32; 3];
            let mut n = 0.0;
            for (a, b) in [
                (x.wrapping_sub(1), y),
                (x + 1, y),
                (x, y.wrapping_sub(1)),
                (x, y + 1),
            ] {
                if a < l.w && b < l.h && !open[b * l.w + a] {
                    (0..3).for_each(|c| sum[c] += l.px[b * l.w + a][c]);
                    n += 1.0;
                }
            }
            if n > 0.0 {
                set.push((i, sum.map(|v| v / n)));
            }
        }
        if set.is_empty() {
            return;
        }
        for (i, v) in set {
            l.px[i] = v;
            open[i] = false;
        }
    }
}

/// One round of PatchMatch: a pixel tries what its neighbours found, moved by one, and a few random places around
/// its best one.
fn search(
    l: &Level,
    targets: &[usize],
    near: &mut [u32],
    usable: &[bool],
    sources: &[u32],
    back: bool,
    roll: &mut impl FnMut(usize) -> usize,
) {
    let (w, h) = (l.w as isize, l.h as isize);
    let mut is_target = vec![false; usable.len()];
    targets.iter().for_each(|t| is_target[*t] = true);
    let step: isize = if back { 1 } else { -1 };
    for i in 0..targets.len() {
        let t = targets[if back { targets.len() - 1 - i } else { i }];
        let mut s = near[t] as usize;
        let mut d = l.diff(t, s, f32::MAX / 100.0);
        let look = |c: isize, s: &mut usize, d: &mut f32| {
            if c >= 0 && usable.get(c as usize) == Some(&true) && c as usize != *s {
                let e = l.diff(t, c as usize, *d);
                if e < *d {
                    (*s, *d) = (c as usize, e);
                }
            }
        };
        let (x, y) = (t as isize % w, t as isize / w);
        if (0..w).contains(&(x + step)) && is_target[(t as isize + step) as usize] {
            look(
                near[(t as isize + step) as usize] as isize - step,
                &mut s,
                &mut d,
            );
        }
        if (0..h).contains(&(y + step)) && is_target[(t as isize + step * w) as usize] {
            look(
                near[(t as isize + step * w) as usize] as isize - step * w,
                &mut s,
                &mut d,
            );
        }
        let mut reach = w.max(h);
        while reach >= 1 {
            let mut near_by = || roll(2 * reach as usize + 1) as isize - reach;
            let (a, b) = (s as isize % w + near_by(), s as isize / w + near_by());
            if (0..w).contains(&a) && (0..h).contains(&b) {
                look(b * w + a, &mut s, &mut d);
            }
            reach /= 2;
        }
        look(sources[roll(sources.len())] as isize, &mut s, &mut d);
        near[t] = s as u32;
    }
}

/// New colours for the hole: every square that covers a pixel says what it would put there, good matches count more.
fn vote(l: &mut Level, targets: &[usize], near: &[u32]) {
    let diffs: Vec<f32> = targets
        .iter()
        .map(|t| l.diff(*t, near[*t] as usize, f32::MAX / 100.0))
        .collect();
    let mut sorted = diffs.clone();
    sorted.sort_by(f32::total_cmp);
    let usual = sorted[sorted.len() * 3 / 4].max(1.0);
    let mut sum = vec![[0f32; 4]; l.px.len()];
    for (t, d) in targets.iter().zip(diffs) {
        let k = (-d / (2.0 * usual)).exp().max(1e-6);
        let (x, y) = ((t % l.w) as isize, (t / l.w) as isize);
        for dy in -RAD..=RAD {
            for dx in -RAD..=RAD {
                let (a, b) = (x + dx, y + dy);
                if a < 0 || b < 0 || a >= l.w as isize || b >= l.h as isize {
                    continue;
                }
                let i = b as usize * l.w + a as usize;
                if l.hole[i] {
                    let s = l.px[(near[*t] as isize + dy * l.w as isize + dx) as usize];
                    (0..3).for_each(|c| sum[i][c] += k * s[c]);
                    sum[i][3] += k;
                }
            }
        }
    }
    for (p, s) in l.px.iter_mut().zip(sum) {
        if s[3] > 0.0 {
            *p = [s[0] / s[3], s[1] / s[3], s[2] / s[3]];
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image_codec::decode_image_rgb;

    fn picture(w: u32, h: u32, f: impl Fn(u32, u32) -> [u8; 3]) -> Rgb {
        Rgb {
            width: w,
            height: h,
            pixels: (0..h)
                .flat_map(|y| (0..w).map(move |x| (x, y)))
                .flat_map(|(x, y)| f(x, y))
                .collect(),
        }
    }

    #[test]
    fn a_pattern_grows_back_over_an_erased_thing() {
        // Tiles of 8 x 8 with a red ball on them.
        let tile = |x: u32, y: u32| {
            if (x / 8 + y / 8).is_multiple_of(2) {
                [200, 190, 180]
            } else {
                [60, 70, 90]
            }
        };
        let clean = picture(96, 80, tile);
        let ball = |x: u32, y: u32| (x as i32 - 50).pow(2) + (y as i32 - 38).pow(2) < 144;
        let with = picture(
            96,
            80,
            |x, y| if ball(x, y) { [250, 0, 0] } else { tile(x, y) },
        );
        let hole: Vec<bool> = (0..80)
            .flat_map(|y| (0..96).map(move |x| ball(x, y)))
            .collect();
        let out = erase(&with, &hole, &mut || true).unwrap();
        let off: f64 = (0..hole.len())
            .filter(|i| hole[*i])
            .map(|i| {
                (0..3)
                    .map(|c| out.pixels[i * 3 + c].abs_diff(clean.pixels[i * 3 + c]) as f64)
                    .sum::<f64>()
                    / 3.0
            })
            .sum::<f64>()
            / hole.iter().filter(|x| **x).count() as f64;
        assert!(off < 25.0, "{off}");
        // No red is left, and nothing outside the hole changed.
        for i in 0..hole.len() {
            if hole[i] {
                assert!(out.pixels[i * 3] <= out.pixels[i * 3 + 2] + 40);
            } else {
                assert_eq!(out.pixels[i * 3..i * 3 + 3], with.pixels[i * 3..i * 3 + 3]);
            }
        }
        // The same request gives the same picture.
        assert_eq!(out, erase(&with, &hole, &mut || true).unwrap());
        assert_eq!(erase(&with, &hole, &mut || false), Err("cancelled".into()));
    }

    #[test]
    fn hostile_sizes_and_masks_are_refused_by_name() {
        let p = picture(20, 20, |_, _| [9, 9, 9]);
        let go = &mut || true;
        assert_eq!(erase(&p, &[true; 3], go), Err("mask-size-mismatch".into()));
        assert_eq!(erase(&p, &[false; 400], go), Err("mask-empty".into()));
        assert_eq!(
            erase(&p, &[true; 400], go),
            Err("mask-too-large:40-percent".into())
        );
        let thin = picture(6, 100, |_, _| [9, 9, 9]);
        let mut one = vec![false; 600];
        one[300] = true;
        assert_eq!(erase(&thin, &one, go), Err("nothing-to-copy-from".into()));
        let lie = Rgb {
            width: u32::MAX,
            height: u32::MAX,
            pixels: vec![0; 12],
        };
        assert_eq!(erase(&lie, &[], go), Err("image-shape-mismatch".into()));
        assert_eq!(cut_out(&lie, &[], None), Err("image-shape-mismatch".into()));
        assert_eq!(cut_out(&p, &[0; 3], None), Err("mask-size-mismatch".into()));
        // An erased corner reaches over the border of the picture and works.
        let mut corner = vec![false; 400];
        (0..4).for_each(|i| corner[i * 20..i * 20 + 4].fill(true));
        assert_eq!(erase(&p, &corner, go).unwrap(), p);
    }

    #[test]
    fn see_through_pictures_are_correct_png_files() {
        let p = picture(3, 2, |x, y| [x as u8 * 100, y as u8 * 200, 7]);
        let mask = [0, 128, 255, 255, 255, 0];
        let png = encode_png_rgba(&cut_out(&p, &mask, None).unwrap()).unwrap();
        // Our own decoder checks every checksum and puts the picture on white.
        let back = decode_image_rgb(&png).unwrap();
        assert_eq!(back.pixels[..3], [255, 255, 255]);
        assert_eq!(back.pixels[6..9], [200, 0, 7]);
        let on = cut_out(&p, &mask, Some([10, 20, 30])).unwrap();
        assert_eq!(on.pixels[..4], [10, 20, 30, 255]);
        assert!(encode_png_rgba(&Rgba {
            width: 2,
            height: 2,
            pixels: vec![0; 15]
        })
        .is_err());
    }

    #[test]
    fn a_model_file_that_is_not_the_pinned_one_never_runs() {
        let f = std::env::temp_dir().join(format!("nexus-not-a-model-{}", std::process::id()));
        std::fs::write(&f, b"hello").unwrap();
        assert_eq!(Upscaler::load(&f).err(), Some("model-file-changed".into()));
        assert_eq!(Cutter::load(&f).err(), Some("model-file-changed".into()));
        std::fs::remove_file(&f).unwrap();
        assert_eq!(Upscaler::load(&f).err(), Some("model-not-installed".into()));
    }

    /// Compares both networks with the reference pictures that the original PyTorch code made.
    /// `NEXUS_IMAGE_TOOLS_DIR` holds esr.safetensors, isnet.safetensors, in.png, up4.png and mask.png.
    #[test]
    #[ignore = "needs the real models and reference pictures"]
    fn real_models_match_the_reference() {
        let dir = std::path::PathBuf::from(std::env::var("NEXUS_IMAGE_TOOLS_DIR").unwrap());
        let read = |n: &str| decode_image_rgb(&std::fs::read(dir.join(n)).unwrap()).unwrap();
        let far = |a: &[u8], b: &[u8]| {
            assert_eq!(a.len(), b.len());
            let d = a.iter().zip(b).map(|(x, y)| x.abs_diff(*y));
            (
                d.clone().max().unwrap(),
                d.map(f64::from).sum::<f64>() / a.len() as f64,
            )
        };
        let p = read("in.png");
        let t = std::time::Instant::now();
        let up = Upscaler::load(&dir.join("esr.safetensors")).unwrap();
        let big = up.run(&p, 4, &mut || true).unwrap();
        println!("enlarge {}x{}: {:?}", p.width, p.height, t.elapsed());
        let (most, mean) = far(&big.pixels, &read("up4.png").pixels);
        println!("largest difference {most}, mean {mean}");
        assert!(most <= 1);
        let t = std::time::Instant::now();
        let mask = Cutter::load(&dir.join("isnet.safetensors"))
            .unwrap()
            .mask(&p)
            .unwrap();
        println!("cut out: {:?}", t.elapsed());
        let want: Vec<u8> = read("mask.png").pixels.iter().step_by(3).copied().collect();
        let (most, mean) = far(&mask, &want);
        println!("largest difference {most}, mean {mean}");
        assert!(mean < 1.0);
        let cut = cut_out(&p, &mask, None).unwrap();
        std::fs::write(dir.join("out-cut.png"), encode_png_rgba(&cut).unwrap()).unwrap();
        let hole: Vec<bool> = mask.iter().map(|m| *m > 20).collect();
        let t = std::time::Instant::now();
        let e = erase(&p, &hole, &mut || true).unwrap();
        println!("erase: {:?}", t.elapsed());
        let e = Rgba {
            width: e.width,
            height: e.height,
            pixels: e
                .pixels
                .chunks(3)
                .flat_map(|c| [c[0], c[1], c[2], 255])
                .collect(),
        };
        std::fs::write(dir.join("out-erase.png"), encode_png_rgba(&e).unwrap()).unwrap();
    }
}
