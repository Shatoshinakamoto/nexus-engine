//! OGEC-9: video frame loop that re-generates only the parts of a frame that
//! changed (video-to-video on CPU).
//!
//! Where it fits: the Omnimodal Generative Efferent Cortex plan (`OGEC-9`,
//! claim `OGEC-C7` "most pixels are predictable between frames"). A source clip
//! drives the motion. Frame 0 is a keyframe refined whole by an image-to-image
//! model (SD-Turbo in practice). For every later frame the loop
//!
//! 1. estimates block motion between the previous and the current *source*
//!    frame (`estimate_motion`, full search on luma),
//! 2. warps the previous *output* frame with that motion (`warp`),
//! 3. marks the patches the warp cannot predict (`changed_patches`: mean
//!    absolute error of the warped source above `threshold`, motion from
//!    outside the frame, or, since OGEC-9b, more than `outlier_share` of
//!    clearly wrong pixels, which catches the thin strips at the edges of a
//!    moving object that would otherwise stay behind as a trail),
//! 4. refines only the bounding box of those patches (aligned to 64 px, the
//!    size step SD-Turbo accepts) and pastes back only the changed patches;
//!    when too much changed (`max_changed`) the frame becomes a new keyframe.
//!
//! The refine step is a closure, so the loop is tested without a model and the
//! same code drives SD-Turbo in `examples/ogec_video_loop.rs`.
//!
//! Inputs: RGB8 frames of one size (a trust boundary when they come from a
//! file: sizes are checked against `MAX_SIDE` and the buffer length before any
//! indexing). Outputs: RGB8 frames and per-frame reports (counts and times,
//! no pixels or prompts are logged, CWE-532).
//!
//! Security controls:
//! * CWE-20 / CWE-125: `Frame::new` checks side limits and buffer length;
//!   `VideoSpec::validate` bounds block, search radius, patch and thresholds;
//!   every index is clamped inside the frame.
//! * CWE-400: work per frame is bounded (`MAX_SIDE`, `MAX_RADIUS`), the refine
//!   area never exceeds the frame, and a refine result of the wrong size is
//!   refused (`refine-shape`).
//!
//! Dependencies: std only.

use std::time::Instant;

/// Largest frame side accepted (pixels).
pub const MAX_SIDE: usize = 2048;
/// Largest motion search radius (pixels).
pub const MAX_RADIUS: usize = 32;
/// Refine boxes are aligned to this many pixels (SD-Turbo sizes are multiples of 64).
pub const ALIGN: usize = 64;

/// One RGB8 frame.
#[derive(Debug, Clone, PartialEq)]
pub struct Frame {
    pub w: usize,
    pub h: usize,
    pub rgb: Vec<u8>,
}

impl Frame {
    /// Checks the size and the buffer length (CWE-20).
    pub fn new(w: usize, h: usize, rgb: Vec<u8>) -> Result<Self, String> {
        if w == 0 || h == 0 || w > MAX_SIDE || h > MAX_SIDE || rgb.len() != w * h * 3 {
            return Err("frame-shape".into());
        }
        Ok(Frame { w, h, rgb })
    }

    fn luma(&self) -> Vec<f32> {
        self.rgb
            .chunks_exact(3)
            .map(|p| 0.299 * p[0] as f32 + 0.587 * p[1] as f32 + 0.114 * p[2] as f32)
            .collect()
    }

    /// Copies the box `(x, y, w, h)` out as its own frame.
    pub fn crop(&self, x: usize, y: usize, w: usize, h: usize) -> Frame {
        let mut rgb = Vec::with_capacity(w * h * 3);
        for r in y..y + h {
            let s = (r * self.w + x) * 3;
            rgb.extend_from_slice(&self.rgb[s..s + w * 3]);
        }
        Frame { w, h, rgb }
    }
}

/// Loop settings.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VideoSpec {
    /// Motion block side in pixels (4..=64).
    pub block: usize,
    /// Motion search radius in pixels (0..=MAX_RADIUS).
    pub radius: usize,
    /// Patch side for the changed mask (8..=128, divides `ALIGN` or is a multiple of it).
    pub patch: usize,
    /// Mean absolute error (0..255) above which a patch counts as changed.
    pub threshold: f32,
    /// Changed share (0..=1) above which the frame is refined whole (new keyframe).
    pub max_changed: f32,
    /// Smallest refine box side in pixels (a multiple of `ALIGN`; image models
    /// such as SD-Turbo draw poorly on very small pictures).
    pub min_box: usize,
    /// OGEC-9b: a pixel whose warped source differs by more than this (0..=255,
    /// largest channel) is an outlier ...
    pub pixel_threshold: u8,
    /// ... and a patch with more than this share (0..=1) of outliers counts as
    /// changed even when its mean error is low. Thin strips (the edge of a
    /// moving object, a trail behind it) hide inside a patch mean; 1.0 turns
    /// the check off (the OGEC-9 behaviour).
    pub outlier_share: f32,
}

impl Default for VideoSpec {
    fn default() -> Self {
        VideoSpec {
            block: 16,
            radius: 8,
            patch: 32,
            threshold: 12.0,
            max_changed: 0.6,
            min_box: ALIGN,
            pixel_threshold: 40,
            outlier_share: 0.01,
        }
    }
}

impl VideoSpec {
    /// Bounds every field (CWE-20, CWE-400).
    pub fn validate(&self) -> Result<(), String> {
        let patch_ok =
            (8..=128).contains(&self.patch) && (ALIGN % self.patch == 0 || self.patch % ALIGN == 0);
        if !(4..=64).contains(&self.block)
            || self.radius > MAX_RADIUS
            || !patch_ok
            || !(0.0..=255.0).contains(&self.threshold)
            || !(0.0..=1.0).contains(&self.max_changed)
            || self.min_box < ALIGN
            || self.min_box > MAX_SIDE
            || self.min_box % ALIGN != 0
            || !(0.0..=1.0).contains(&self.outlier_share)
        {
            return Err("video-spec-invalid".into());
        }
        Ok(())
    }
}

/// Zero motion wins unless a match is this factor better ...
pub const ZERO_BIAS: f32 = 1.05;
/// ... plus this much absolute luma difference per pixel (sensor-noise level).
pub const ZERO_BIAS_PER_PIXEL: f32 = 1.0;

/// Motion of one block: the source pixel offset in the previous frame.
pub type Motion = (i32, i32);

/// Full-search block matching on luma: for every `block`-sized block of `cur`,
/// the offset within `radius` whose block in `prev` has the least absolute difference.
/// Ties keep the smallest motion (zero first), so static content stays still.
pub fn estimate_motion(prev: &Frame, cur: &Frame, block: usize, radius: usize) -> Vec<Motion> {
    let (w, h) = (cur.w, cur.h);
    let (lp, lc) = (prev.luma(), cur.luma());
    let (bw, bh) = (w.div_ceil(block), h.div_ceil(block));
    let r = radius as i32;
    let mut out = Vec::with_capacity(bw * bh);
    for by in 0..bh {
        for bx in 0..bw {
            let (x0, y0) = (bx * block, by * block);
            let (x1, y1) = ((x0 + block).min(w), (y0 + block).min(h));
            let mut best = (f32::MAX, 0i32, (0i32, 0i32));
            for dy in -r..=r {
                for dx in -r..=r {
                    let mut sad = 0f32;
                    for y in y0..y1 {
                        // SECURITY: source rows and columns clamped inside the frame (CWE-125).
                        let sy = (y as i32 + dy).clamp(0, h as i32 - 1) as usize;
                        for x in x0..x1 {
                            let sx = (x as i32 + dx).clamp(0, w as i32 - 1) as usize;
                            sad += (lc[y * w + x] - lp[sy * w + sx]).abs();
                        }
                        if sad >= best.0 {
                            break;
                        }
                    }
                    let mag = dx.abs() + dy.abs();
                    if sad < best.0 || (sad == best.0 && mag < best.1) {
                        best = (sad, mag, (dx, dy));
                    }
                }
            }
            // Zero-motion bias: noise alone must not move a block (it would
            // shift still content and pull pixels from outside the frame), so a
            // non-zero match must beat staying still by a clear margin.
            let mut zero = 0f32;
            for y in y0..y1 {
                for x in x0..x1 {
                    zero += (lc[y * w + x] - lp[y * w + x]).abs();
                }
            }
            let npix = ((x1 - x0) * (y1 - y0)) as f32;
            if zero <= best.0 * ZERO_BIAS + npix * ZERO_BIAS_PER_PIXEL {
                best.2 = (0, 0);
            }
            out.push(best.2);
        }
    }
    out
}

/// Moves `prev` by per-block motion (each block copies from its offset, clamped).
pub fn warp(prev: &Frame, motion: &[Motion], block: usize) -> Frame {
    let (w, h) = (prev.w, prev.h);
    let bw = w.div_ceil(block);
    let mut rgb = vec![0u8; w * h * 3];
    for y in 0..h {
        for x in 0..w {
            let (dx, dy) = motion[(y / block) * bw + x / block];
            let sx = (x as i32 + dx).clamp(0, w as i32 - 1) as usize;
            let sy = (y as i32 + dy).clamp(0, h as i32 - 1) as usize;
            let (d, s) = ((y * w + x) * 3, (sy * w + sx) * 3);
            rgb[d..d + 3].copy_from_slice(&prev.rgb[s..s + 3]);
        }
    }
    Frame { w, h, rgb }
}

/// Mean absolute error (0..255, over RGB) of each `patch`-sized patch, row-major.
pub fn patch_errors(a: &Frame, b: &Frame, patch: usize) -> Vec<f32> {
    let (w, h) = (a.w, a.h);
    let (pw, ph) = (w.div_ceil(patch), h.div_ceil(patch));
    let mut out = Vec::with_capacity(pw * ph);
    for py in 0..ph {
        for px in 0..pw {
            let (x0, y0) = (px * patch, py * patch);
            let (x1, y1) = ((x0 + patch).min(w), (y0 + patch).min(h));
            let mut sum = 0u64;
            for y in y0..y1 {
                let s = (y * w + x0) * 3;
                let e = (y * w + x1) * 3;
                sum += a.rgb[s..e]
                    .iter()
                    .zip(&b.rgb[s..e])
                    .map(|(p, q)| p.abs_diff(*q) as u64)
                    .sum::<u64>();
            }
            out.push(sum as f32 / ((x1 - x0) * (y1 - y0) * 3) as f32);
        }
    }
    out
}

/// OGEC-9b: per patch, the share of pixels whose largest channel difference
/// exceeds `pixel_threshold` (row-major, same layout as `patch_errors`).
pub fn patch_outliers(a: &Frame, b: &Frame, patch: usize, pixel_threshold: u8) -> Vec<f32> {
    let (w, h) = (a.w, a.h);
    let (pw, ph) = (w.div_ceil(patch), h.div_ceil(patch));
    let mut count = vec![0u32; pw * ph];
    for y in 0..h {
        let row = y * w * 3;
        for x in 0..w {
            let i = row + x * 3;
            let d = (0..3)
                .map(|c| a.rgb[i + c].abs_diff(b.rgb[i + c]))
                .max()
                .unwrap_or(0);
            if d > pixel_threshold {
                count[(y / patch) * pw + x / patch] += 1;
            }
        }
    }
    (0..pw * ph)
        .map(|k| {
            let (px, py) = (k % pw, k / pw);
            let cw = ((px + 1) * patch).min(w) - px * patch;
            let chh = ((py + 1) * patch).min(h) - py * patch;
            count[k] as f32 / (cw * chh) as f32
        })
        .collect()
}

/// PSNR in dB between two frames (infinite when equal).
pub fn psnr(a: &Frame, b: &Frame) -> f64 {
    let mse = a
        .rgb
        .iter()
        .zip(&b.rgb)
        .map(|(p, q)| {
            let d = *p as f64 - *q as f64;
            d * d
        })
        .sum::<f64>()
        / a.rgb.len() as f64;
    if mse == 0.0 {
        f64::INFINITY
    } else {
        10.0 * (255.0f64 * 255.0 / mse).log10()
    }
}

/// How predictable `cur` is from `prev` after warping, per patch (claim `OGEC-C7`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Predictability {
    /// Share of patches whose warp error is at most the threshold.
    pub predictable: f32,
    /// Mean warp error over all patches (0..255).
    pub mean_error: f32,
}

/// A patch with more than this share of pixels warped from outside the frame counts as changed.
pub const OUTSIDE_SHARE: f32 = 0.05;

/// Per patch: the share of pixels whose motion source lies outside the frame.
pub fn outside_share(
    motion: &[Motion],
    w: usize,
    h: usize,
    block: usize,
    patch: usize,
) -> Vec<f32> {
    let bw = w.div_ceil(block);
    let (pw, ph) = (w.div_ceil(patch), h.div_ceil(patch));
    let mut count = vec![0u32; pw * ph];
    let mut total = vec![0u32; pw * ph];
    for y in 0..h {
        for x in 0..w {
            let (dx, dy) = motion[(y / block) * bw + x / block];
            let (sx, sy) = (x as i64 + dx as i64, y as i64 + dy as i64);
            let k = (y / patch) * pw + x / patch;
            total[k] += 1;
            if sx < 0 || sy < 0 || sx >= w as i64 || sy >= h as i64 {
                count[k] += 1;
            }
        }
    }
    count
        .iter()
        .zip(&total)
        .map(|(c, t)| *c as f32 / (*t).max(1) as f32)
        .collect()
}

/// Motion, warp and the changed mask of one source step.
pub fn changed_patches(
    prev: &Frame,
    cur: &Frame,
    spec: &VideoSpec,
) -> (Vec<Motion>, Vec<bool>, Predictability) {
    let motion = estimate_motion(prev, cur, spec.block, spec.radius);
    let warped = warp(prev, &motion, spec.block);
    let errs = patch_errors(&warped, cur, spec.patch);
    // Content entering at the frame edge has no source inside the previous
    // frame (the warp repeats the edge pixel); such patches are new content
    // even when their error is small.
    let outside = outside_share(&motion, cur.w, cur.h, spec.block, spec.patch);
    // OGEC-9b: thin wrong strips (the edge of a moving object, uncovered
    // background) barely move a patch mean, so a patch with a few clearly
    // wrong pixels is changed too; left alone, such strips stay in the output
    // for good as a trail, because later frames predict them perfectly.
    let outliers = if spec.outlier_share < 1.0 {
        patch_outliers(&warped, cur, spec.patch, spec.pixel_threshold)
    } else {
        vec![0.0; errs.len()]
    };
    let changed: Vec<bool> = errs
        .iter()
        .zip(&outside)
        .zip(&outliers)
        .map(|((e, o), q)| *e > spec.threshold || *o > OUTSIDE_SHARE || *q > spec.outlier_share)
        .collect();
    let n = errs.len().max(1) as f32;
    let p = Predictability {
        predictable: changed.iter().filter(|c| !**c).count() as f32 / n,
        mean_error: errs.iter().sum::<f32>() / n,
    };
    (motion, changed, p)
}

/// The smallest box, aligned to `ALIGN` and inside the frame, that holds every
/// changed patch; `None` when nothing changed. Sides are at least `min_box`
/// (grown around the changed area) when the frame allows it.
pub fn refine_box(
    changed: &[bool],
    w: usize,
    h: usize,
    patch: usize,
    min_box: usize,
) -> Option<(usize, usize, usize, usize)> {
    let pw = w.div_ceil(patch);
    let (mut x0, mut y0, mut x1, mut y1) = (usize::MAX, usize::MAX, 0, 0);
    for (i, c) in changed.iter().enumerate() {
        if *c {
            let (px, py) = (i % pw, i / pw);
            x0 = x0.min(px * patch);
            y0 = y0.min(py * patch);
            x1 = x1.max(((px + 1) * patch).min(w));
            y1 = y1.max(((py + 1) * patch).min(h));
        }
    }
    if x0 == usize::MAX {
        return None;
    }
    let align = |lo: usize, hi: usize, side: usize| -> (usize, usize) {
        let lo_a = lo / ALIGN * ALIGN;
        let natural = (hi - lo_a).div_ceil(ALIGN) * ALIGN;
        let cap = (side / ALIGN * ALIGN).max(ALIGN.min(side));
        let len = natural.max(min_box).min(cap);
        // Grow on both sides; the start stays at or before lo_a, so the box
        // still covers [lo_a, lo_a + natural].
        let extra = len.saturating_sub(natural);
        let start = lo_a.saturating_sub(extra / 2 / ALIGN * ALIGN);
        (start.min(side - len), len)
    };
    let (bx, bwid) = align(x0, x1, w);
    let (by, bhei) = align(y0, y1, h);
    Some((bx, by, bwid, bhei))
}

/// One frame's report.
#[derive(Debug, Clone, PartialEq)]
pub struct FrameReport {
    pub index: usize,
    /// Keyframe: refined whole.
    pub key: bool,
    /// Share of the frame's pixels passed to the refine step.
    pub refined_share: f32,
    /// Share of patches marked changed.
    pub changed_share: f32,
    /// Source predictability of this step (frame 0: predictable 0).
    pub predictable: f32,
    pub ms: f64,
}

/// Runs the loop over `source` frames. `refine(init, seed)` returns a frame of
/// the same size as `init` (an image-to-image step). Returns the output frames
/// and one report per frame.
pub fn run_loop(
    source: &[Frame],
    spec: &VideoSpec,
    refine: &mut dyn FnMut(&Frame, usize) -> Result<Frame, String>,
) -> Result<(Vec<Frame>, Vec<FrameReport>), String> {
    spec.validate()?;
    let first = source.first().ok_or("no-frames")?;
    if source.iter().any(|f| f.w != first.w || f.h != first.h) {
        return Err("frame-size-mismatch".into());
    }
    let (w, h) = (first.w, first.h);
    let mut outs: Vec<Frame> = Vec::with_capacity(source.len());
    let mut reports = Vec::with_capacity(source.len());
    for (i, cur) in source.iter().enumerate() {
        let t = Instant::now();
        let (frame, rep) = if i == 0 {
            (checked(refine(cur, i)?, w, h)?, (true, 1.0, 1.0, 0.0))
        } else {
            let (motion, changed, pred) = changed_patches(&source[i - 1], cur, spec);
            let changed_share = 1.0 - pred.predictable;
            if changed_share > spec.max_changed {
                (
                    checked(refine(cur, i)?, w, h)?,
                    (true, 1.0, changed_share, pred.predictable),
                )
            } else {
                let mut next = warp(&outs[i - 1], &motion, spec.block);
                match refine_box(&changed, w, h, spec.patch, spec.min_box) {
                    None => (next, (false, 0.0, 0.0, pred.predictable)),
                    Some((bx, by, bw, bh)) => {
                        // The box is refined from the source itself (like a whole-frame
                        // refine with the same seed would), and only the changed
                        // patches are blended in; the rest stays the warped output.
                        let crop = cur.crop(bx, by, bw, bh);
                        let refined = checked(refine(&crop, i)?, bw, bh)?;
                        let mut full = next.clone();
                        for r in 0..bh {
                            let d = ((by + r) * w + bx) * 3;
                            full.rgb[d..d + bw * 3]
                                .copy_from_slice(&refined.rgb[r * bw * 3..(r + 1) * bw * 3]);
                        }
                        // Soft edges: full weight on changed patches, fading to 0
                        // over half a patch outside them, so no hard seams.
                        blend_feather(&mut next, &full, &changed, spec.patch, (bx, by, bw, bh));
                        let share = (bw * bh) as f32 / (w * h) as f32;
                        (next, (false, share, changed_share, pred.predictable))
                    }
                }
            }
        };
        outs.push(frame);
        reports.push(FrameReport {
            index: i,
            key: rep.0,
            refined_share: rep.1,
            changed_share: rep.2,
            predictable: rep.3,
            ms: t.elapsed().as_secs_f64() * 1000.0,
        });
    }
    Ok((outs, reports))
}

/// Refuses a refine result of another size (CWE-20).
fn checked(f: Frame, w: usize, h: usize) -> Result<Frame, String> {
    if f.w != w || f.h != h || f.rgb.len() != w * h * 3 {
        return Err("refine-shape".into());
    }
    Ok(f)
}

/// Blends `src` into `dst` inside `bx`: weight 1 on changed patches, falling
/// linearly to 0 at `patch / 2` pixels (Chebyshev distance) outside them.
fn blend_feather(
    dst: &mut Frame,
    src: &Frame,
    changed: &[bool],
    patch: usize,
    bx: (usize, usize, usize, usize),
) {
    let w = dst.w;
    let pw = w.div_ceil(patch);
    let feather = (patch / 2).max(1) as f32;
    let rects: Vec<(usize, usize)> = changed
        .iter()
        .enumerate()
        .filter(|(_, c)| **c)
        .map(|(i, _)| ((i % pw) * patch, (i / pw) * patch))
        .collect();
    let (x0, y0, bw, bh) = bx;
    for y in y0..y0 + bh {
        for x in x0..x0 + bw {
            let mut d = f32::MAX;
            for &(rx, ry) in &rects {
                let dx = if x < rx {
                    rx - x
                } else {
                    x.saturating_sub(rx + patch - 1)
                };
                let dy = if y < ry {
                    ry - y
                } else {
                    y.saturating_sub(ry + patch - 1)
                };
                d = d.min(dx.max(dy) as f32);
                if d == 0.0 {
                    break;
                }
            }
            let a = (1.0 - d / feather).clamp(0.0, 1.0);
            if a <= 0.0 {
                continue;
            }
            let i = (y * w + x) * 3;
            for c in 0..3 {
                let v = a * src.rgb[i + c] as f32 + (1.0 - a) * dst.rgb[i + c] as f32;
                dst.rgb[i + c] = v.round() as u8;
            }
        }
    }
}

/// Mean temporal consistency: PSNR between each output frame and the previous
/// output warped by the source motion, over frames 1.. (higher = steadier).
pub fn temporal_psnr(source: &[Frame], outs: &[Frame], spec: &VideoSpec) -> f64 {
    let mut vals = Vec::new();
    for i in 1..outs.len().min(source.len()) {
        let m = estimate_motion(&source[i - 1], &source[i], spec.block, spec.radius);
        let p = psnr(&warp(&outs[i - 1], &m, spec.block), &outs[i]);
        vals.push(p.min(99.0));
    }
    if vals.is_empty() {
        return f64::NAN;
    }
    vals.iter().sum::<f64>() / vals.len() as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pattern(w: usize, h: usize, shift: i32) -> Frame {
        let mut rgb = Vec::with_capacity(w * h * 3);
        for y in 0..h {
            for x in 0..w {
                let xs = (x as i32 + shift) as usize;
                let v = ((xs * 37 + y * 91) ^ (xs * y)) as u8;
                rgb.extend_from_slice(&[v, v.wrapping_mul(3), v.wrapping_add(80)]);
            }
        }
        Frame::new(w, h, rgb).unwrap()
    }

    #[test]
    fn a_pan_is_found_and_warped_exactly_inside_the_frame() {
        let (a, b) = (pattern(128, 128, 0), pattern(128, 128, 3));
        let m = estimate_motion(&a, &b, 16, 8);
        // Every block that is not at the right edge moved by +3 in x.
        let bw = 128 / 16;
        for by in 0..bw {
            for bx in 0..bw - 1 {
                assert_eq!(m[by * bw + bx], (3, 0), "block {bx},{by}");
            }
        }
        let wp = warp(&a, &m, 16);
        let errs = patch_errors(&wp, &b, 32);
        assert!(errs[0] == 0.0);
        let (_, _, p) = changed_patches(&a, &b, &VideoSpec::default());
        assert!(p.predictable >= 0.75, "{p:?}");
    }

    /// OGEC-9b: a square moving over a still background must not leave a
    /// trail. The "model" is a fixed per-pixel style, so a perfect loop equals
    /// the style of every source frame; the outlier check must get far closer
    /// to that than the patch-mean check alone (`outlier_share: 1.0`).
    #[test]
    fn a_moving_object_leaves_no_trail() {
        let (w, h) = (256usize, 256usize);
        let bg = pattern(w, h, 0);
        let clip: Vec<Frame> = (0..10)
            .map(|n| {
                let mut f = bg.clone();
                // 40 px square moving 6 px right and 5 px down per frame.
                let (ox, oy) = (20 + n * 6, 30 + n * 5);
                for y in oy..oy + 40 {
                    for x in ox..ox + 40 {
                        let i = (y * w + x) * 3;
                        let v = ((x - ox) * 6) as u8;
                        f.rgb[i..i + 3].copy_from_slice(&[v, 200, 255 - v]);
                    }
                }
                f
            })
            .collect();
        let style = |f: &Frame| Frame {
            w: f.w,
            h: f.h,
            rgb: f.rgb.iter().map(|v| (255 - v) / 16 * 16 + 8).collect(),
        };
        let score = |spec: VideoSpec| {
            let mut refine = |f: &Frame, _: usize| -> Result<Frame, String> { Ok(style(f)) };
            let (outs, _) = run_loop(&clip, &spec, &mut refine).unwrap();
            let last = outs.len() - 1;
            psnr(&outs[last], &style(&clip[last])).min(99.0)
        };
        let new = score(VideoSpec::default());
        let old = score(VideoSpec {
            outlier_share: 1.0,
            ..VideoSpec::default()
        });
        assert!(new >= 40.0 && new > old + 3.0, "new {new} dB, old {old} dB");
        assert!(VideoSpec {
            outlier_share: 1.5,
            ..Default::default()
        }
        .validate()
        .is_err());
    }

    #[test]
    fn refine_box_is_aligned_and_inside() {
        let mut ch = vec![false; 64]; // 256x256 with 32 px patches
        ch[9] = true; // patch (1,1) -> pixels 32..64
        assert_eq!(refine_box(&ch, 256, 256, 32, 64), Some((0, 0, 64, 64)));
        ch[63] = true; // bottom-right
        assert_eq!(refine_box(&ch, 256, 256, 32, 64), Some((0, 0, 256, 256)));
        assert_eq!(refine_box(&[false; 64], 256, 256, 32, 64), None);
        // A minimum of 128 grows the first box around the change, inside the frame.
        let mut one = vec![false; 64];
        one[27] = true; // patch (3,3) -> pixels 96..128
        assert_eq!(
            refine_box(&one, 256, 256, 32, 128),
            Some((64, 64, 128, 128))
        );
    }

    #[test]
    fn the_loop_refines_only_changed_parts_and_refuses_bad_shapes() {
        let mut src: Vec<Frame> = vec![pattern(256, 256, 0); 3];
        // Frame 2: one 32 px square of new content.
        for y in 100..130 {
            for x in 40..70 {
                let i = (y * 256 + x) * 3;
                src[2].rgb[i..i + 3].copy_from_slice(&[255, 0, 0]);
            }
        }
        let mut calls = Vec::new();
        let mut refine = |f: &Frame, i: usize| -> Result<Frame, String> {
            calls.push((i, f.w, f.h));
            Ok(f.clone())
        };
        let (outs, rep) = run_loop(&src, &VideoSpec::default(), &mut refine).unwrap();
        assert_eq!(outs.len(), 3);
        assert!(rep[0].key && !rep[1].key && !rep[2].key);
        assert_eq!(rep[1].refined_share, 0.0); // static frame: nothing refined
        assert!(
            rep[2].refined_share > 0.0 && rep[2].refined_share <= 0.25,
            "{:?}",
            rep[2]
        );
        assert_eq!(calls.len(), 2);
        // Identity refine: the new square comes from the source; blocks next to it may
        // pick a small wrong motion, so compare with a bar instead of equality.
        let q = psnr(&outs[2], &src[2]);
        assert!(q > 25.0, "psnr {q}");
        // A refine that returns the wrong size is refused.
        let mut bad = |_: &Frame, _: usize| Frame::new(8, 8, vec![0; 192]);
        assert_eq!(
            run_loop(&src, &VideoSpec::default(), &mut bad).unwrap_err(),
            "refine-shape"
        );
        assert!(Frame::new(4, 4, vec![0; 10]).is_err());
        assert!(VideoSpec {
            radius: 99,
            ..Default::default()
        }
        .validate()
        .is_err());
    }
}
