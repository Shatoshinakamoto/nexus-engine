//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
//!
//! OGEC-9: video frame loop that re-generates only the parts of a frame that
//! changed (video-to-video on CPU).
//!
//! Security references in this file: CWE-532, CWE-20, CWE-125, CWE-400 (cited in the comments below).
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
//! OGEC-9c look-ahead plate (`plate_window`): background that a moving object
//! uncovers, or that a pan brings in, is not painted box by box. Small boxes
//! are painted lightly and each in a style of its own, which stays behind as a
//! blurred box and a smear (PRC-29 on the owner's PC, 2026-12-22). Instead the
//! last source frame of a short window is painted whole, once, and every
//! uncovered pixel that is visible there takes that painting. Only what the
//! window's last frame does not show (the moving object itself) still gets a box.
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
//!   area never exceeds the frame, at most one whole-frame plate is painted per
//!   window (`MAX_PLATE_WINDOW` frames at most), and a refine result of the wrong size is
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

/// Longest look-ahead window in frames.
pub const MAX_PLATE_WINDOW: usize = 64;
/// A pixel counts as visible in the plate when no channel differs by more than
/// this from the plate's source (sensor noise passes, a moving object does not).
pub const PLATE_TOLERANCE: u8 = 20;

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
            .as_chunks::<3>()
            .0
            .iter()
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
    /// OGEC-9b background memory: keep the last painting of every steady
    /// patch and paste it back when the same source content is uncovered
    /// again (behind a moving object), instead of painting it anew. An image
    /// model paints the same background differently in another crop, so a
    /// fresh paint leaves a visible swept "trail"; the memory keeps it as it was.
    pub memory: bool,
    /// OGEC-9b settle pass: a patch refined next to a moving object is
    /// refined once more when no changed patch is left within this many
    /// patches (0 turns it off). An image model paints the background beside
    /// an object with traces of the object ("halo"); without the second pass
    /// those traces stay behind as a trail once the object has moved on.
    pub settle_radius: usize,
    /// OGEC-9b painted context: the picture handed to the refine step keeps
    /// the current painting outside the patches being refined (only those
    /// take the raw source). An image model given a small raw crop paints it
    /// in a style of its own, so neighbouring boxes do not match; with the
    /// painting around them it continues that painting instead.
    pub painted_context: bool,
    /// OGEC-9c look-ahead plate: window length in frames (0 = off, at most
    /// `MAX_PLATE_WINDOW`). The loop looks up to this many source frames ahead,
    /// so a live stream is delayed by as much.
    pub plate_window: usize,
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
            // Off by default: no measured gain on the test clips (the
            // background was never seen before it was uncovered), opt-in.
            memory: false,
            settle_radius: 2,
            // Off by default: measured worse with SD-Turbo (re-painting a
            // painting drifts further, plan section 9.15), opt-in.
            painted_context: false,
            plate_window: 8,
        }
    }
}

impl VideoSpec {
    /// Bounds every field (CWE-20, CWE-400).
    pub fn validate(&self) -> Result<(), String> {
        let patch_ok = (8..=128).contains(&self.patch)
            && (ALIGN.is_multiple_of(self.patch) || self.patch.is_multiple_of(ALIGN));
        if !(4..=64).contains(&self.block)
            || self.radius > MAX_RADIUS
            || !patch_ok
            || !(0.0..=255.0).contains(&self.threshold)
            || !(0.0..=1.0).contains(&self.max_changed)
            || self.min_box < ALIGN
            || self.min_box > MAX_SIDE
            || !self.min_box.is_multiple_of(ALIGN)
            || !(0.0..=1.0).contains(&self.outlier_share)
            || self.settle_radius > 8
            || self.plate_window > MAX_PLATE_WINDOW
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
    /// Pixels passed to the refine step as a share of the frame (above 1 when
    /// this frame also paid for the window's plate).
    pub refined_share: f32,
    /// Share of patches marked changed.
    pub changed_share: f32,
    /// Source predictability of this step (frame 0: predictable 0).
    pub predictable: f32,
    /// OGEC-9b: share of patches pasted back from the background memory.
    pub restored_share: f32,
    /// OGEC-9b: share of patches refined a second time by the settle pass.
    pub settled_share: f32,
    /// OGEC-9c: share of patches that were changed and taken from the plate.
    pub plate_share: f32,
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
    let mut memory: Option<Memory> = None;
    // Settle pass: centres (pixels) of patches refined next to motion, moved
    // with the background each step. At most one entry per patch (CWE-400).
    let mut pending: Vec<(i64, i64)> = Vec::new();
    let p = spec.patch;
    let pw = w.div_ceil(p);
    let mut steps = Steps::new(source.len());
    // OGEC-9c: the painted last frame of the current window and its index, and
    // the patches a box painted (or bled into) last frame, which take the
    // plate as soon as their background is free again.
    let mut plate: Option<(usize, Frame)> = None;
    let mut dirty = vec![false; pw * h.div_ceil(p)];
    // Plate pixels seen as free background by an earlier frame of the window
    // that ends at `.0`; only the clip's last frame needs it (see below).
    let mut seen: (usize, Vec<bool>) = (0, Vec::new());
    for (i, cur) in source.iter().enumerate() {
        let t = Instant::now();
        let mut plate_share = 0.0f32;
        let mut plate_cost = 0.0f32;
        let mut restored_share = 0.0f32;
        let mut settled_share = 0.0f32;
        let (frame, rep) = if i == 0 {
            (checked(refine(cur, i)?, w, h)?, (true, 1.0, 1.0, 0.0))
        } else {
            let (motion, mut changed, pred) = steps.get(source, i, spec).clone();
            let changed_share = 1.0 - pred.predictable;
            let mut next = warp(&outs[i - 1], &motion, spec.block);
            // OGEC-9b: paste remembered paintings back where the same source
            // content reappears; those patches need no refine.
            if let Some(mem) = memory.as_mut() {
                mem.shift(dominant_motion(&motion));
                let n = mem.restore(&mut next, cur, &mut changed, spec);
                restored_share = n as f32 / changed.len().max(1) as f32;
            }
            // OGEC-9c: changed patches whose content the window's last frame
            // shows are taken from the plate and need no box.
            let touched = grow(&changed, pw);
            let mut view: Option<PlateView> = None;
            if spec.plate_window > 0 && changed.iter().any(|c| *c) {
                let k = spec.plate_window;
                let end = ((i / k + 1) * k).min(source.len() - 1);
                if seen.0 != end {
                    seen = (end, vec![false; w * h]);
                }
                let v = plate_view(source, &mut steps, i, end, spec, &mut seen.1);
                let ready = plate.as_ref().is_some_and(|(e, _)| *e == end);
                let hits = changed.iter().zip(&v.whole).filter(|(c, f)| **c && **f);
                let hits = hits.count();
                // Painting the plate for the clip's last frame alone would
                // only repaint that frame whole; a box is cheaper there.
                if ready || (hits > 0 && end > i) {
                    if !ready {
                        plate = Some((end, checked(refine(&source[end], end)?, w, h)?));
                        plate_cost = 1.0;
                    }
                    plate_share = hits as f32 / changed.len().max(1) as f32;
                    for (c, f) in changed.iter_mut().zip(&v.whole) {
                        *c &= !*f;
                    }
                    // No settle pass for patches that take the plate.
                    pending.retain(|&(x, y)| {
                        x < 0
                            || y < 0
                            || x >= w as i64
                            || y >= h as i64
                            || !v.whole[(y as usize / p) * pw + x as usize / p]
                    });
                    view = Some(v);
                }
            }
            let left = changed.iter().filter(|c| **c).count() as f32 / changed.len().max(1) as f32;
            // Settle candidates: pending patches with no changed patch nearby.
            let mut settle_mask = vec![false; changed.len()];
            let mut settle_pts: Vec<(i64, i64)> = Vec::new();
            if spec.settle_radius > 0 {
                let d = dominant_motion(&motion);
                let r = spec.settle_radius as i64;
                let ph = h.div_ceil(p) as i64;
                pending = pending
                    .into_iter()
                    .map(|(x, y)| (x - d.0 as i64, y - d.1 as i64))
                    .filter(|&(x, y)| x >= 0 && y >= 0 && x < w as i64 && y < h as i64)
                    .collect();
                pending.retain(|&(x, y)| {
                    let (px, py) = (x / p as i64, y / p as i64);
                    let k = py as usize * pw + px as usize;
                    if changed[k] {
                        return true;
                    }
                    for qy in (py - r).max(0)..=(py + r).min(ph - 1) {
                        for qx in (px - r).max(0)..=(px + r).min(pw as i64 - 1) {
                            if changed[qy as usize * pw + qx as usize] {
                                return true;
                            }
                        }
                    }
                    settle_mask[k] = true;
                    settle_pts.push((x, y));
                    false
                });
            }
            if left > spec.max_changed {
                (
                    checked(refine(cur, i)?, w, h)?,
                    (true, 1.0, changed_share, pred.predictable),
                )
            } else {
                let rep = match refine_box(&changed, w, h, spec.patch, spec.min_box) {
                    None => (false, 0.0, changed_share, pred.predictable),
                    Some((bx, by, bw, bh)) => {
                        // The box is refined from the source itself (like a whole-frame
                        // refine with the same seed would), and only the changed
                        // patches are blended in; the rest stays the warped output.
                        let crop = refine_input(&next, cur, &changed, p, spec.painted_context)
                            .crop(bx, by, bw, bh);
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
                        if spec.settle_radius > 0 {
                            // Patches refined for motion inside the frame (not
                            // content entering at an edge) wait for a settle pass.
                            let outside = outside_share(&motion, w, h, spec.block, p);
                            for (k, c) in changed.iter().enumerate() {
                                let centre =
                                    (((k % pw) * p + p / 2) as i64, ((k / pw) * p + p / 2) as i64);
                                if *c && outside[k] <= OUTSIDE_SHARE && !pending.contains(&centre) {
                                    pending.push(centre);
                                }
                            }
                        }
                        let share = (bw * bh) as f32 / (w * h) as f32;
                        (false, share, changed_share, pred.predictable)
                    }
                };
                // Settle pass in its own box, placed so that it holds no changed
                // patch: the model must not see the moving object again while
                // it repaints the background beside it. With no clean box this
                // step, the patches wait for a later one.
                if !settle_pts.is_empty() {
                    match clean_box(&settle_mask, &changed, w, h, p, spec.min_box) {
                        Some((bx, by, bw, bh)) => {
                            // Settle only the patches inside the box; the rest wait.
                            let inside = |&(x, y): &(i64, i64)| {
                                x >= bx as i64
                                    && y >= by as i64
                                    && x < (bx + bw) as i64
                                    && y < (by + bh) as i64
                            };
                            let mut done = 0usize;
                            for &(x, y) in &settle_pts {
                                let k = (y as usize / p) * pw + x as usize / p;
                                if inside(&(x, y)) {
                                    done += 1;
                                } else {
                                    settle_mask[k] = false;
                                    pending.push((x, y));
                                }
                            }
                            let crop =
                                refine_input(&next, cur, &settle_mask, p, spec.painted_context)
                                    .crop(bx, by, bw, bh);
                            let refined = checked(refine(&crop, i)?, bw, bh)?;
                            let mut full = next.clone();
                            for r in 0..bh {
                                let d = ((by + r) * w + bx) * 3;
                                full.rgb[d..d + bw * 3]
                                    .copy_from_slice(&refined.rgb[r * bw * 3..(r + 1) * bw * 3]);
                            }
                            blend_feather(&mut next, &full, &settle_mask, p, (bx, by, bw, bh));
                            settled_share = done as f32 / changed.len().max(1) as f32;
                        }
                        None => pending.extend(settle_pts),
                    }
                }
                // Last, so no box edge stays on free background: the plate
                // fills every free pixel of the patches touched now or before.
                if let (Some(v), Some((_, paint))) = (&view, &plate) {
                    let mask: Vec<bool> =
                        touched.iter().zip(&dirty).map(|(a, b)| *a || *b).collect();
                    paste_plate(&mut next, paint, v, &mask, p);
                    // Patches still partly covered wait for the next frame.
                    let open: Vec<bool> =
                        mask.iter().zip(&v.whole).map(|(m, f)| *m && !*f).collect();
                    dirty = grow(&open, pw);
                }
                if let Some(mem) = memory.as_mut() {
                    // Remember the patches that were steady this step and moved
                    // with the background; a moving object never qualifies, so
                    // it cannot overwrite the background it covers.
                    let steady = steady_patches(&motion, &changed, w, h, spec);
                    mem.remember(&next, cur, &steady, spec.patch);
                }
                (next, rep)
            }
        };
        if rep.0 {
            pending.clear();
            dirty.fill(false);
        }
        if spec.memory && rep.0 {
            // A keyframe resets the memory to the whole new painting.
            memory = Some(Memory::new(&frame, cur));
        }
        outs.push(frame);
        reports.push(FrameReport {
            index: i,
            key: rep.0,
            refined_share: rep.1 + plate_cost,
            changed_share: rep.2,
            predictable: rep.3,
            restored_share,
            settled_share,
            plate_share,
            ms: t.elapsed().as_secs_f64() * 1000.0,
        });
    }
    Ok((outs, reports))
}

/// What `changed_patches` returns for one source step.
type Step = (Vec<Motion>, Vec<bool>, Predictability);

/// Motion and changed mask of each source step, computed once and kept: the
/// plate looks ahead at steps the loop reaches later.
struct Steps(Vec<Option<Step>>);

impl Steps {
    fn new(n: usize) -> Self {
        Steps((0..n).map(|_| None).collect())
    }

    /// The step from frame `i - 1` to frame `i` (`1 <= i < source.len()`).
    fn get(&mut self, source: &[Frame], i: usize, spec: &VideoSpec) -> &Step {
        self.0[i].get_or_insert_with(|| changed_patches(&source[i - 1], &source[i], spec))
    }
}

/// OGEC-9c: how one frame sees the plate.
struct PlateView {
    /// Pixel offset: `(x, y)` here is `(x - off.0, y - off.1)` in the plate.
    off: (i64, i64),
    /// Weight of the plate per pixel: 1 on free background, fading to 0
    /// towards pixels the plate does not show.
    alpha: Vec<f32>,
    /// Patches the plate shows whole.
    whole: Vec<bool>,
}

/// Compares frame `i` with source frame `end`, moved by the camera motion in
/// between (the dominant block motion of each step). A wrong motion only means
/// fewer matches: a pixel is used only when its source agrees.
///
/// An object overlaps its own later position, and an even surface matches
/// there too. Such islands are cut off from the background by the object's
/// edges, so only large connected areas count as background; `seen` (one flag
/// per plate pixel) collects them. The clip's last frame matches itself
/// everywhere, so there `seen` tells background from object instead.
fn plate_view(
    source: &[Frame],
    steps: &mut Steps,
    i: usize,
    end: usize,
    spec: &VideoSpec,
    seen: &mut [bool],
) -> PlateView {
    let (cur, last) = (&source[i], &source[end]);
    let (w, h, p) = (cur.w, cur.h, spec.patch);
    let mut off = (0i64, 0i64);
    for t in i + 1..=end {
        let d = dominant_motion(&steps.get(source, t, spec).0);
        off = (off.0 + d.0 as i64, off.1 + d.1 as i64);
    }
    let pw = w.div_ceil(p);
    let mut hidden = vec![0f32; w * h];
    for y in 0..h {
        for x in 0..w {
            let (qx, qy) = (x as i64 - off.0, y as i64 - off.1);
            // SECURITY: positions outside the plate count as hidden, never indexed (CWE-125).
            let inside = qx >= 0 && qy >= 0 && qx < w as i64 && qy < h as i64;
            let same = if i == end {
                seen[y * w + x]
            } else if !inside {
                false
            } else {
                let (a, b) = ((y * w + x) * 3, (qy as usize * w + qx as usize) * 3);
                (0..3).all(|c| cur.rgb[a + c].abs_diff(last.rgb[b + c]) <= PLATE_TOLERANCE)
            };
            if !same {
                hidden[y * w + x] = 1.0;
            }
        }
    }
    if i < end {
        drop_islands(&mut hidden, w, h);
        for (k, _) in hidden.iter().enumerate().filter(|(_, v)| **v == 0.0) {
            // Free pixels passed the inside check above, so the index is in range.
            let (qx, qy) = ((k % w) as i64 - off.0, (k / w) as i64 - off.1);
            seen[qy as usize * w + qx as usize] = true;
        }
    }
    let mut wrong = vec![0u32; pw * h.div_ceil(p)];
    for (k, _) in hidden.iter().enumerate().filter(|(_, v)| **v > 0.0) {
        wrong[(k / w / p) * pw + (k % w) / p] += 1;
    }
    let whole = (0..wrong.len())
        .map(|k| {
            let cw = ((k % pw + 1) * p).min(w) - (k % pw) * p;
            let ch = ((k / pw + 1) * p).min(h) - (k / pw) * p;
            wrong[k] as f32 <= spec.outlier_share.min(0.01) * (cw * ch) as f32
        })
        .collect();
    // Keep clear of hidden pixels (an object's soft rim), then fade.
    let grown = slide(&hidden, w, h, 4, true);
    let soft = slide(&grown, w, h, 4, false);
    let alpha = soft.iter().map(|v| 1.0 - v).collect();
    PlateView { off, alpha, whole }
}

/// Marks as hidden every free area (cut off by hidden pixels grown by 4 px)
/// smaller than a quarter of the largest one. Each pixel is visited once.
fn drop_islands(hidden: &mut [f32], w: usize, h: usize) {
    let wall = slide(hidden, w, h, 4, true);
    let mut label = vec![0u32; w * h];
    let mut sizes = vec![0usize];
    let mut stack = Vec::new();
    for start in 0..w * h {
        if wall[start] > 0.0 || label[start] != 0 {
            continue;
        }
        let id = sizes.len() as u32;
        sizes.push(0);
        label[start] = id;
        stack.push(start);
        while let Some(k) = stack.pop() {
            sizes[id as usize] += 1;
            let (x, y) = (k % w, k / w);
            let near = [
                (x > 0).then(|| k - 1),
                (x + 1 < w).then(|| k + 1),
                (y > 0).then(|| k - w),
                (y + 1 < h).then(|| k + w),
            ];
            for q in near.into_iter().flatten() {
                if wall[q] == 0.0 && label[q] == 0 {
                    label[q] = id;
                    stack.push(q);
                }
            }
        }
    }
    let least = sizes.iter().max().copied().unwrap_or(0) / 4;
    for (k, l) in label.iter().enumerate() {
        if *l != 0 && sizes[*l as usize] < least {
            hidden[k] = 1.0;
        }
    }
}

/// Sliding window of `2 * r + 1` pixels over rows, then columns, clamped at
/// the frame edge: the maximum (`max`) or the mean.
fn slide(v: &[f32], w: usize, h: usize, r: usize, max: bool) -> Vec<f32> {
    let one = |get: &dyn Fn(usize) -> f32, at: usize, n: usize| -> f32 {
        let (lo, hi) = (at.saturating_sub(r), (at + r).min(n - 1));
        if max {
            (lo..=hi).map(get).fold(0.0, f32::max)
        } else {
            (lo..=hi).map(get).sum::<f32>() / (hi - lo + 1) as f32
        }
    };
    let mut rows = vec![0f32; w * h];
    for y in 0..h {
        for x in 0..w {
            rows[y * w + x] = one(&|k| v[y * w + k], x, w);
        }
    }
    let mut out = vec![0f32; w * h];
    for y in 0..h {
        for x in 0..w {
            out[y * w + x] = one(&|k| rows[k * w + x], y, h);
        }
    }
    out
}

/// The patches of `mask` and their eight neighbours (`pw` patches per row).
fn grow(mask: &[bool], pw: usize) -> Vec<bool> {
    let ph = mask.len() / pw.max(1);
    let mut out = mask.to_vec();
    for (k, _) in mask.iter().enumerate().filter(|(_, m)| **m) {
        let (x, y) = (k % pw, k / pw);
        for qy in y.saturating_sub(1)..=(y + 1).min(ph - 1) {
            for qx in x.saturating_sub(1)..=(x + 1).min(pw - 1) {
                out[qy * pw + qx] = true;
            }
        }
    }
    out
}

/// Blends the plate's painting into the `mask` patches of `dst` (fading over
/// half a patch outside them), only on pixels the plate shows.
fn paste_plate(dst: &mut Frame, paint: &Frame, view: &PlateView, mask: &[bool], patch: usize) {
    let (w, h) = (dst.w, dst.h);
    let mut full = dst.clone();
    for y in 0..h {
        for x in 0..w {
            let a = view.alpha[y * w + x];
            let (qx, qy) = (x as i64 - view.off.0, y as i64 - view.off.1);
            // SECURITY: the plate is read inside its own bounds only (CWE-125).
            if a <= 0.0 || qx < 0 || qy < 0 || qx >= w as i64 || qy >= h as i64 {
                continue;
            }
            let (d, s) = ((y * w + x) * 3, (qy as usize * w + qx as usize) * 3);
            for c in 0..3 {
                let v = a * paint.rgb[s + c] as f32 + (1.0 - a) * full.rgb[d + c] as f32;
                full.rgb[d + c] = v.round() as u8;
            }
        }
    }
    blend_feather(dst, &full, mask, patch, (0, 0, w, h));
}

/// OGEC-9b: the `min_box`-sided, `ALIGN`-aligned box inside the frame that
/// holds no `avoid` patch and the most `want` patches;
/// ties keep the first found from the top left. `None` when no clean box holds
/// any wanted patch. One box per step keeps the settle pass to one extra
/// refine call (CWE-400).
pub fn clean_box(
    want: &[bool],
    avoid: &[bool],
    w: usize,
    h: usize,
    patch: usize,
    min_box: usize,
) -> Option<(usize, usize, usize, usize)> {
    let pw = w.div_ceil(patch);
    let ph = h.div_ceil(patch);
    let side = |s: usize| min_box.min(s / ALIGN * ALIGN).max(ALIGN.min(s));
    let (bw, bh) = (side(w), side(h));
    let mut best: Option<((usize, usize, usize, usize), usize)> = None;
    let mut by = 0;
    while by + bh <= h {
        let mut bx = 0;
        while bx + bw <= w {
            let (qx0, qy0) = (bx / patch, by / patch);
            let (qx1, qy1) = (
                (bx + bw).div_ceil(patch).min(pw),
                (by + bh).div_ceil(patch).min(ph),
            );
            let hit = (qy0..qy1).any(|qy| (qx0..qx1).any(|qx| avoid[qy * pw + qx]));
            if !hit {
                let n = (qy0..qy1)
                    .map(|qy| (qx0..qx1).filter(|qx| want[qy * pw + qx]).count())
                    .sum::<usize>();
                if n > 0 && best.is_none_or(|(_, b)| n > b) {
                    best = Some(((bx, by, bw, bh), n));
                }
            }
            bx += ALIGN;
        }
        by += ALIGN;
    }
    best.map(|(b, _)| b)
}

/// OGEC-9b: the picture a refine box is cut from. With `painted` it is the
/// current painting with the source pasted into the `mask` patches; without,
/// the source alone (the OGEC-9 behaviour).
fn refine_input(paint: &Frame, cur: &Frame, mask: &[bool], patch: usize, painted: bool) -> Frame {
    if !painted {
        return cur.clone();
    }
    let (w, h) = (cur.w, cur.h);
    let pw = w.div_ceil(patch);
    let mut out = paint.clone();
    for (k, m) in mask.iter().enumerate() {
        if !*m {
            continue;
        }
        let (x0, y0) = ((k % pw) * patch, (k / pw) * patch);
        let x1 = (x0 + patch).min(w);
        for y in y0..(y0 + patch).min(h) {
            let (s, e) = ((y * w + x0) * 3, (y * w + x1) * 3);
            out.rgb[s..e].copy_from_slice(&cur.rgb[s..e]);
        }
    }
    out
}

/// The most common block motion (the camera / background motion); ties keep
/// the first seen, which is block 0 at the top left.
pub fn dominant_motion(motion: &[Motion]) -> Motion {
    let mut counts: Vec<(Motion, usize)> = Vec::new();
    for m in motion {
        match counts.iter_mut().find(|(k, _)| k == m) {
            Some((_, c)) => *c += 1,
            None => counts.push((*m, 1)),
        }
    }
    counts
        .iter()
        .fold(
            ((0, 0), 0),
            |best, (m, c)| if *c > best.1 { (*m, *c) } else { best },
        )
        .0
}

/// Patches whose blocks all moved with the dominant motion and that were not
/// changed this step: safe to remember as background.
fn steady_patches(
    motion: &[Motion],
    changed: &[bool],
    w: usize,
    h: usize,
    spec: &VideoSpec,
) -> Vec<bool> {
    let d = dominant_motion(motion);
    let bw = w.div_ceil(spec.block);
    let pw = w.div_ceil(spec.patch);
    let mut steady: Vec<bool> = changed.iter().map(|c| !c).collect();
    for y in (0..h).step_by(spec.block.min(spec.patch)) {
        for x in (0..w).step_by(spec.block.min(spec.patch)) {
            if motion[(y / spec.block) * bw + x / spec.block] != d {
                steady[(y / spec.patch) * pw + x / spec.patch] = false;
            }
        }
    }
    steady
}

/// OGEC-9b background memory: the last painting of each pixel, the source it
/// was painted from, and whether the pixel holds anything. Moves with the
/// dominant motion so a pan keeps it aligned. Same size as the frames, so its
/// memory is bounded by `MAX_SIDE` (CWE-400).
struct Memory {
    paint: Frame,
    src: Frame,
    ok: Vec<bool>,
}

impl Memory {
    fn new(paint: &Frame, src: &Frame) -> Self {
        Memory {
            paint: paint.clone(),
            src: src.clone(),
            ok: vec![true; paint.w * paint.h],
        }
    }

    /// Moves the memory by one uniform motion; pixels with no source inside
    /// the frame become empty.
    fn shift(&mut self, (dx, dy): Motion) {
        if (dx, dy) == (0, 0) {
            return;
        }
        let (w, h) = (self.paint.w, self.paint.h);
        let mut paint = vec![0u8; w * h * 3];
        let mut src = vec![0u8; w * h * 3];
        let mut ok = vec![false; w * h];
        for y in 0..h {
            for x in 0..w {
                let (sx, sy) = (x as i64 + dx as i64, y as i64 + dy as i64);
                // SECURITY: sources outside the frame are skipped, never indexed (CWE-125).
                if sx < 0 || sy < 0 || sx >= w as i64 || sy >= h as i64 {
                    continue;
                }
                let (k, sk) = (y * w + x, sy as usize * w + sx as usize);
                ok[k] = self.ok[sk];
                paint[k * 3..k * 3 + 3].copy_from_slice(&self.paint.rgb[sk * 3..sk * 3 + 3]);
                src[k * 3..k * 3 + 3].copy_from_slice(&self.src.rgb[sk * 3..sk * 3 + 3]);
            }
        }
        self.paint.rgb = paint;
        self.src.rgb = src;
        self.ok = ok;
    }

    /// For each changed patch whose remembered source matches `cur` (mean
    /// error within `threshold`, outliers within `outlier_share`, every pixel
    /// remembered), pastes the remembered painting into `out` and clears the
    /// patch from `changed`. Returns how many patches were restored.
    fn restore(
        &self,
        out: &mut Frame,
        cur: &Frame,
        changed: &mut [bool],
        spec: &VideoSpec,
    ) -> usize {
        let (w, h, p) = (cur.w, cur.h, spec.patch);
        let pw = w.div_ceil(p);
        let mut n = 0;
        for (k, c) in changed.iter_mut().enumerate() {
            if !*c {
                continue;
            }
            let (x0, y0) = ((k % pw) * p, (k / pw) * p);
            let (x1, y1) = ((x0 + p).min(w), (y0 + p).min(h));
            let (mut sum, mut outl, mut full) = (0u64, 0u32, true);
            'scan: for y in y0..y1 {
                for x in x0..x1 {
                    let q = y * w + x;
                    if !self.ok[q] {
                        full = false;
                        break 'scan;
                    }
                    let mut big = 0u8;
                    for ch in 0..3 {
                        let d = cur.rgb[q * 3 + ch].abs_diff(self.src.rgb[q * 3 + ch]);
                        sum += d as u64;
                        big = big.max(d);
                    }
                    if big > spec.pixel_threshold {
                        outl += 1;
                    }
                }
            }
            let npx = ((x1 - x0) * (y1 - y0)) as f32;
            if !full
                || sum as f32 / (npx * 3.0) > spec.threshold
                || outl as f32 / npx > spec.outlier_share
            {
                continue;
            }
            for y in y0..y1 {
                let s = (y * w + x0) * 3;
                let e = (y * w + x1) * 3;
                out.rgb[s..e].copy_from_slice(&self.paint.rgb[s..e]);
            }
            *c = false;
            n += 1;
        }
        n
    }

    /// Stores the painting and source of the `steady` patches.
    fn remember(&mut self, out: &Frame, cur: &Frame, steady: &[bool], patch: usize) {
        let (w, h) = (cur.w, cur.h);
        let pw = w.div_ceil(patch);
        for y in 0..h {
            for x in 0..w {
                if steady[(y / patch) * pw + x / patch] {
                    let q = y * w + x;
                    self.ok[q] = true;
                    self.paint.rgb[q * 3..q * 3 + 3].copy_from_slice(&out.rgb[q * 3..q * 3 + 3]);
                    self.src.rgb[q * 3..q * 3 + 3].copy_from_slice(&cur.rgb[q * 3..q * 3 + 3]);
                }
            }
        }
    }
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
            rgb: f.rgb.iter().map(|v| v / 64 * 64 + 32).collect(),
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

    /// OGEC-9c (PRC-29): a model that paints a small box differently from a
    /// whole frame must not leave that difference on uncovered background,
    /// also under a moving camera, and one plate per window is all it costs.
    #[test]
    fn uncovered_background_takes_the_plate_not_a_box() {
        let (w, h) = (256usize, 256usize);
        for pan in [0usize, 4] {
            let clip: Vec<Frame> = (0..9)
                .map(|n| {
                    let mut f = pattern(w, h, (n * pan) as i32);
                    // 60 px square, 14 px right and 10 px down per frame.
                    let (ox, oy) = (20 + n * 14, 30 + n * 10);
                    for y in oy..oy + 60 {
                        for x in ox..ox + 60 {
                            let i = (y * w + x) * 3;
                            f.rgb[i..i + 3].copy_from_slice(&[250, 10, (y - oy) as u8 * 4]);
                        }
                    }
                    f
                })
                .collect();
            let run = |plate_window: usize| {
                let mut whole = 0usize;
                let mut refine = |f: &Frame, _: usize| -> Result<Frame, String> {
                    let mut o = f.clone();
                    if (f.w, f.h) == (w, h) {
                        whole += 1;
                    } else {
                        // A box in "a style of its own": 60 levels darker.
                        o.rgb.iter_mut().for_each(|v| *v = v.saturating_sub(60));
                    }
                    Ok(o)
                };
                let spec = VideoSpec {
                    plate_window,
                    ..VideoSpec::default()
                };
                let (outs, reps) = run_loop(&clip, &spec, &mut refine).unwrap();
                // Share of swept background (clear of the object's rim) that is wrong.
                let (mut n, mut bad) = (0usize, 0usize);
                for y in 30..170 {
                    for x in 20..192 {
                        let under = |t: usize| {
                            (20 + t * 14..80 + t * 14).contains(&x)
                                && (30 + t * 10..90 + t * 10).contains(&y)
                        };
                        let near_end = x + 24 >= 132 && y + 24 >= 110;
                        if near_end || !(0..8).any(under) {
                            continue;
                        }
                        let i = (y * w + x) * 3;
                        n += 1;
                        bad += (0..3).any(|c| outs[8].rgb[i + c].abs_diff(clip[8].rgb[i + c]) > 30)
                            as usize;
                    }
                }
                (bad as f64 / n as f64, whole, reps)
            };
            let ((old, _, _), (new, whole, reps)) = (run(0), run(8));
            assert!(new < 0.01 && old > 0.2, "pan {pan}: wrong {new}, was {old}");
            assert_eq!(whole, 2, "one keyframe and one plate");
            assert!(reps.iter().any(|r| r.plate_share > 0.0));
        }
        let too_long = VideoSpec {
            plate_window: MAX_PLATE_WINDOW + 1,
            ..VideoSpec::default()
        };
        assert!(too_long.validate().is_err());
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
