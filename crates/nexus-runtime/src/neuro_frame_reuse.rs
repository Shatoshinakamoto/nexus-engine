// =============================================================================
// File: crates/nexus-runtime/src/neuro_frame_reuse.rs
// Purpose: Neuro-Synaptic plan task NNS-11 (docs/roadmap/NEURO-SYNAPTIC-PLAN.md), video part: near-duplicate frame
//          reuse for the native vision encoders (Gemma 3 SigLIP, SmolVLM idefics3, Qwen2-VL). Neighbouring video
//          frames are often almost the same picture; when a new frame differs from a recently encoded frame of the
//          same size by less than a tolerance in EVERY 32 x 32 pixel patch, its soft tokens are reused instead of
//          running the encoder again. The exact cache of NNS-4 only catches byte-identical pictures; this one has a
//          measured tolerance and changes results slightly (a reused frame gets its neighbour's tokens).
// Inputs/Outputs: decoded RGB8 pictures (already validated and size-capped by `image_codec`), soft tokens from the
//                 engine's encoder. Output: reused tokens or `None`.
// Trust Boundaries: the pictures are client input, but only their pixel statistics are compared here; the stored
//                   value is the encoder's own output (CWE-345). The setting comes from the operator's environment or
//                   an engine call, never from a request.
// Security Controls:
//   - NNS-SR-1: off by default; `NEXUS_NNS_FRAME_REUSE` accepts only a number in 0.5..=32 (CWE-20); anything else
//     leaves it off with one warning (NNS-SR-2).
//   - CWE-400: at most `MAX_FRAMES` frames are kept, each as a 1/16-area thumbnail (4 x 4 pixel averages), plus
//     their tokens; frames above `MAX_TOKEN_BYTES` of tokens are not stored.
//   - CWE-200: thumbnails are low-resolution copies of recent pictures held in RAM only, dropped when reuse is turned
//     off; never written to disk or logs. Stats are counts only.
//   - CWE-208: a reused frame answers faster, which reveals that a similar picture was sent recently; like NNS-4,
//     keep it off on a server shared between users.
// Dependencies: std only.
// =============================================================================

use std::collections::VecDeque;
use std::sync::Arc;

use crate::image_codec::Rgb;

/// Environment variable read when a model loads.
pub const ENV_FRAME_REUSE: &str = "NEXUS_NNS_FRAME_REUSE";
/// Smallest accepted tolerance (mean absolute difference per patch, 0..255 scale).
pub const MIN_TOLERANCE: f32 = 0.5;
/// Largest accepted tolerance.
pub const MAX_TOLERANCE: f32 = 32.0;
/// Recent frames kept for comparison.
pub const MAX_FRAMES: usize = 4;
/// Pixels averaged per thumbnail cell side.
pub const CELL: usize = 4;
/// Thumbnail cells per patch side (patch = `CELL * PATCH_CELLS` = 32 pixels).
pub const PATCH_CELLS: usize = 8;
/// Largest token block stored per frame (bytes), so a huge dynamic-resolution picture cannot pin memory.
pub const MAX_TOKEN_BYTES: usize = 64 << 20;

/// Parses a tolerance: `off`/empty is `None`, else a finite number in `MIN_TOLERANCE..=MAX_TOLERANCE`.
///
/// # Errors
/// Any other text or a value out of range (CWE-20).
pub fn parse_tolerance(text: &str) -> Result<Option<f32>, String> {
    let t = text.trim();
    if t.len() > 16 {
        return Err("frame reuse setting is too long".into());
    }
    if t.is_empty() || t.eq_ignore_ascii_case("off") {
        return Ok(None);
    }
    match t.parse::<f32>() {
        Ok(x) if x.is_finite() && (MIN_TOLERANCE..=MAX_TOLERANCE).contains(&x) => Ok(Some(x)),
        _ => Err(format!(
            "frame reuse tolerance must be off or {MIN_TOLERANCE} to {MAX_TOLERANCE}"
        )),
    }
}

/// Reads [`ENV_FRAME_REUSE`]; an invalid value leaves reuse off with one warning (fail safe, NNS-SR-2). Always off in
/// ephemeral mode, which keeps no picture data between requests (CWE-524).
pub fn tolerance_from_env() -> Option<f32> {
    if crate::fourth_mode_assurance::ephemeral_mode_enabled() {
        return None;
    }
    match std::env::var(ENV_FRAME_REUSE) {
        Ok(v) => parse_tolerance(&v).unwrap_or_else(|e| {
            eprintln!("[nexus-runtime] {ENV_FRAME_REUSE} ignored, frame reuse stays off: {e}");
            None
        }),
        Err(_) => None,
    }
}

/// A 1/16-area thumbnail: per-channel averages of `CELL x CELL` pixel cells (partial edge cells averaged over the
/// pixels they hold).
#[derive(Debug, Clone, PartialEq)]
struct Thumb {
    width: u32,
    height: u32,
    cols: usize,
    rows: usize,
    cells: Vec<f32>,
}

impl Thumb {
    fn of(img: &Rgb) -> Option<Self> {
        let (w, h) = (img.width as usize, img.height as usize);
        // SECURITY: the decoder already capped the size; refuse a pixel buffer that does not match it (CWE-125).
        if w == 0 || h == 0 || img.pixels.len() != w.checked_mul(h)?.checked_mul(3)? {
            return None;
        }
        let (cols, rows) = (w.div_ceil(CELL), h.div_ceil(CELL));
        let mut sum = vec![0f32; cols * rows * 3];
        let mut cnt = vec![0f32; cols * rows];
        for y in 0..h {
            let row = &img.pixels[y * w * 3..(y + 1) * w * 3];
            let cy = y / CELL;
            for x in 0..w {
                let c = cy * cols + x / CELL;
                for k in 0..3 {
                    sum[c * 3 + k] += f32::from(row[x * 3 + k]);
                }
                cnt[c] += 1.0;
            }
        }
        for (c, n) in cnt.iter().enumerate() {
            for k in 0..3 {
                sum[c * 3 + k] /= n;
            }
        }
        Some(Self {
            width: img.width,
            height: img.height,
            cols,
            rows,
            cells: sum,
        })
    }

    /// Largest mean absolute difference over all patches of `PATCH_CELLS x PATCH_CELLS` cells, or `None` when the
    /// sizes differ.
    fn max_patch_diff(&self, other: &Self) -> Option<f32> {
        if (self.width, self.height) != (other.width, other.height) {
            return None;
        }
        let mut worst = 0f32;
        for py in (0..self.rows).step_by(PATCH_CELLS) {
            for px in (0..self.cols).step_by(PATCH_CELLS) {
                let (mut d, mut n) = (0f32, 0f32);
                for cy in py..(py + PATCH_CELLS).min(self.rows) {
                    for cx in px..(px + PATCH_CELLS).min(self.cols) {
                        let i = (cy * self.cols + cx) * 3;
                        for k in 0..3 {
                            d += (self.cells[i + k] - other.cells[i + k]).abs();
                        }
                        n += 3.0;
                    }
                }
                worst = worst.max(d / n);
            }
        }
        Some(worst)
    }
}

/// Counters of the frame reuse (numbers only).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct FrameReuseStats {
    /// Frames whose tokens were reused.
    pub reused: u64,
    /// Frames that ran the encoder.
    pub encoded: u64,
}

/// Near-duplicate frame reuse state for one engine.
#[derive(Debug, Default)]
pub struct FrameReuse {
    tolerance: Option<f32>,
    frames: VecDeque<(Thumb, Arc<Vec<Vec<f32>>>)>,
    stats: FrameReuseStats,
}

impl FrameReuse {
    /// New state with `tolerance` (`None` = off).
    pub fn new(tolerance: Option<f32>) -> Self {
        Self {
            tolerance: tolerance
                .filter(|t| t.is_finite() && (MIN_TOLERANCE..=MAX_TOLERANCE).contains(t)),
            ..Default::default()
        }
    }

    /// Current tolerance (`None` = off).
    pub fn tolerance(&self) -> Option<f32> {
        self.tolerance
    }

    /// Changes the tolerance; turning it off (or an out-of-range value) drops every stored frame (CWE-200).
    pub fn set_tolerance(&mut self, tolerance: Option<f32>) {
        *self = Self {
            stats: self.stats,
            ..Self::new(tolerance)
        };
    }

    /// Counters so far.
    pub fn stats(&self) -> FrameReuseStats {
        self.stats
    }

    /// Tokens of a stored frame of the same size whose every patch is within the tolerance of `img`, the most
    /// similar one first. `None` when off, no frame matches, or the picture is malformed.
    pub fn lookup(&mut self, img: &Rgb) -> Option<Arc<Vec<Vec<f32>>>> {
        let tol = self.tolerance?;
        let thumb = Thumb::of(img)?;
        let best = self
            .frames
            .iter()
            .enumerate()
            .filter_map(|(i, (t, _))| t.max_patch_diff(&thumb).map(|d| (i, d)))
            .filter(|&(_, d)| d < tol)
            .min_by(|a, b| a.1.total_cmp(&b.1))?;
        self.stats.reused += 1;
        // Most recently used goes to the back (kept longest).
        let hit = self.frames.remove(best.0)?;
        let tokens = hit.1.clone();
        self.frames.push_back(hit);
        Some(tokens)
    }

    /// Stores a freshly encoded frame (no-op when off). The oldest frame is dropped beyond `MAX_FRAMES`.
    pub fn store(&mut self, img: &Rgb, tokens: Arc<Vec<Vec<f32>>>) {
        if self.tolerance.is_none() {
            return;
        }
        self.stats.encoded += 1;
        let bytes: usize = tokens.iter().map(|r| r.len() * 4).sum();
        // SECURITY: bounded memory per frame and in total (CWE-400).
        if bytes > MAX_TOKEN_BYTES {
            return;
        }
        if let Some(t) = Thumb::of(img) {
            self.frames.push_back((t, tokens));
            while self.frames.len() > MAX_FRAMES {
                self.frames.pop_front();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn img(w: u32, h: u32, f: impl Fn(usize, usize) -> u8) -> Rgb {
        let mut px = Vec::with_capacity((w * h * 3) as usize);
        for y in 0..h as usize {
            for x in 0..w as usize {
                let v = f(x, y);
                px.extend_from_slice(&[v, v, v]);
            }
        }
        Rgb {
            width: w,
            height: h,
            pixels: px,
        }
    }

    #[test]
    fn parse_accepts_range_and_refuses_the_rest() {
        assert_eq!(parse_tolerance("off").unwrap(), None);
        assert_eq!(parse_tolerance("").unwrap(), None);
        assert_eq!(parse_tolerance(" 4 ").unwrap(), Some(4.0));
        for bad in [
            "0",
            "0.1",
            "33",
            "nan",
            "inf",
            "-1",
            "x",
            "4;rm",
            &"1".repeat(20),
        ] {
            assert!(parse_tolerance(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn reuses_near_duplicates_only() {
        let mut r = FrameReuse::new(Some(4.0));
        let a = img(64, 48, |x, y| ((x + y) % 200) as u8);
        assert!(r.lookup(&a).is_none());
        r.store(&a, Arc::new(vec![vec![1.0; 4]]));
        // Small noise everywhere: reused.
        let noisy = img(64, 48, |x, y| {
            ((x + y) % 200) as u8 + ((x * 7 + y) % 3) as u8
        });
        assert_eq!(r.lookup(&noisy).unwrap()[0][0], 1.0);
        // One 32 x 32 patch changed a lot, the rest identical: the global mean barely moves, but not reused.
        let local = img(64, 48, |x, y| {
            if x < 32 && y < 32 {
                255
            } else {
                ((x + y) % 200) as u8
            }
        });
        assert!(r.lookup(&local).is_none());
        // Another size: never reused.
        assert!(r
            .lookup(&img(48, 64, |x, y| ((x + y) % 200) as u8))
            .is_none());
        assert_eq!(
            r.stats(),
            FrameReuseStats {
                reused: 1,
                encoded: 1
            }
        );
    }

    #[test]
    fn off_stores_nothing_and_turning_off_forgets() {
        let mut r = FrameReuse::new(None);
        let a = img(8, 8, |_, _| 10);
        r.store(&a, Arc::new(vec![vec![0.0]]));
        assert!(r.lookup(&a).is_none());
        let mut r = FrameReuse::new(Some(2.0));
        r.store(&a, Arc::new(vec![vec![0.0]]));
        r.set_tolerance(None);
        r.set_tolerance(Some(2.0));
        assert!(
            r.lookup(&a).is_none(),
            "frames must be dropped when turned off"
        );
        for i in 0..10u8 {
            r.store(
                &img(8, 8, |_, _| i * 20),
                Arc::new(vec![vec![f32::from(i)]]),
            );
        }
        assert!(r.frames.len() <= MAX_FRAMES);
    }
}
