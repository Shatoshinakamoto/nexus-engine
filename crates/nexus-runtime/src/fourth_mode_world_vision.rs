// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_world_vision.rs
// @security NIST SP 800-53 SI-10 / SI-3 / AC-4 / AU-10, NIST SSDF PW.5, OWASP LLM01,
//           CWE-20 / CWE-125 / CWE-190 / CWE-400 / CWE-74 / CWE-1336
// Purpose: Fourth Model Mode Domain XII perception rows (thread "Build fourth-mode world state
//          and software agents", 2026-12-08). OPT-IN: nothing in the default runtime calls this.
//            CAP-451 image-text + QR prompt-injection firewall (contrast-normalised text
//                    detection, fixed 5x7 bitmap-font OCR, QR finder-pattern detection,
//                    DATA_UNTRUSTED envelopes)
//            CAP-446 diagram / flowchart graph extraction from screenshots -> Mermaid with bbox
//                    provenance
//            CAP-461 1.58-bit ternary vision patch projector (2-bit packed 4 KiB cell-major
//                    micro-cells, byte-indexed LUT execution, exact scalar parity)
//            CAP-463 OCR-free byte-patch reading: glyph cells map straight into the byte-patch
//                    latent space (no intermediate ASCII string)
//            CAP-467 auditable action preview (crosshair + target box + intent overlay; a click
//                    is dispatched only with a matching, fresh, confirmed preview)
//            CAP-469 pen-stroke ($1 unistroke) recognition -> LaTeX + exact rational check
//            CAP-473 accessible output: ARIA trees, spoken summaries and sonification for graphs
//                    and heatmaps
//            CAP-477 sub-frame cursor trajectory prediction + snap-to-node completion
//            CAP-480 512-D universal anchor subspace for text, code, image ROI, DTMF audio and
//                    SQL rows
//          Limits (honest): the OCR reads the built-in 5x7 bitmap font at integer scales (UI
//          text rendered by NEXUS itself, synthetic attacks, screenshots of that font); it is not
//          a general OCR for photos or arbitrary fonts. The diagram extractor reads rectangle-and-
//          line diagrams from screenshots, not hand-drawn whiteboard photos.
// Inputs:  frames (RGB8), stroke point lists, sample buffers, text. All UNTRUSTED.
// Outputs: findings, envelopes, graphs, vectors, overlays.
// Security controls:
//   - CWE-400 / CWE-190: pixel caps come from `Frame`; component counts, strokes, points and
//     text lengths are capped; arithmetic on sizes uses checked or saturating forms.
//   - CWE-74 / OWASP LLM01: text found in images is escaped and wrapped in DATA_UNTRUSTED
//     envelopes; QR codes are quarantined (not decoded, not forwarded).
//   - AC-3: an action is dispatched only after its preview id was shown and confirmed and is
//     younger than the TTL (deny by default).
// Dependencies: sha2/hex/serde (already in nexus-runtime). No new crates.
// =============================================================================

use crate::error::{Result, RuntimeError};
use crate::fourth_mode_world_state::{Frame, Rect};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}

// =============================================================================
// 5x7 bitmap font (ASCII 0x20..0x7E), column-major, bit 0 = top row
// =============================================================================

/// Classic 5x7 font table, 5 column bytes per glyph.
pub const FONT5X7: [[u8; 5]; 95] = [
    [0x00, 0x00, 0x00, 0x00, 0x00],
    [0x00, 0x00, 0x5F, 0x00, 0x00],
    [0x00, 0x07, 0x00, 0x07, 0x00],
    [0x14, 0x7F, 0x14, 0x7F, 0x14],
    [0x24, 0x2A, 0x7F, 0x2A, 0x12],
    [0x23, 0x13, 0x08, 0x64, 0x62],
    [0x36, 0x49, 0x56, 0x20, 0x50],
    [0x00, 0x08, 0x07, 0x03, 0x00],
    [0x00, 0x1C, 0x22, 0x41, 0x00],
    [0x00, 0x41, 0x22, 0x1C, 0x00],
    [0x2A, 0x1C, 0x7F, 0x1C, 0x2A],
    [0x08, 0x08, 0x3E, 0x08, 0x08],
    [0x00, 0x50, 0x30, 0x00, 0x00],
    [0x08, 0x08, 0x08, 0x08, 0x08],
    [0x00, 0x60, 0x60, 0x00, 0x00],
    [0x20, 0x10, 0x08, 0x04, 0x02],
    [0x3E, 0x51, 0x49, 0x45, 0x3E],
    [0x00, 0x42, 0x7F, 0x40, 0x00],
    [0x42, 0x61, 0x51, 0x49, 0x46],
    [0x21, 0x41, 0x45, 0x4B, 0x31],
    [0x18, 0x14, 0x12, 0x7F, 0x10],
    [0x27, 0x45, 0x45, 0x45, 0x39],
    [0x3C, 0x4A, 0x49, 0x49, 0x30],
    [0x01, 0x71, 0x09, 0x05, 0x03],
    [0x36, 0x49, 0x49, 0x49, 0x36],
    [0x06, 0x49, 0x49, 0x29, 0x1E],
    [0x00, 0x36, 0x36, 0x00, 0x00],
    [0x00, 0x56, 0x36, 0x00, 0x00],
    [0x08, 0x14, 0x22, 0x41, 0x00],
    [0x14, 0x14, 0x14, 0x14, 0x14],
    [0x00, 0x41, 0x22, 0x14, 0x08],
    [0x02, 0x01, 0x51, 0x09, 0x06],
    [0x32, 0x49, 0x79, 0x41, 0x3E],
    [0x7E, 0x11, 0x11, 0x11, 0x7E],
    [0x7F, 0x49, 0x49, 0x49, 0x36],
    [0x3E, 0x41, 0x41, 0x41, 0x22],
    [0x7F, 0x41, 0x41, 0x22, 0x1C],
    [0x7F, 0x49, 0x49, 0x49, 0x41],
    [0x7F, 0x09, 0x09, 0x09, 0x01],
    [0x3E, 0x41, 0x49, 0x49, 0x7A],
    [0x7F, 0x08, 0x08, 0x08, 0x7F],
    [0x00, 0x41, 0x7F, 0x41, 0x00],
    [0x20, 0x40, 0x41, 0x3F, 0x01],
    [0x7F, 0x08, 0x14, 0x22, 0x41],
    [0x7F, 0x40, 0x40, 0x40, 0x40],
    [0x7F, 0x02, 0x0C, 0x02, 0x7F],
    [0x7F, 0x04, 0x08, 0x10, 0x7F],
    [0x3E, 0x41, 0x41, 0x41, 0x3E],
    [0x7F, 0x09, 0x09, 0x09, 0x06],
    [0x3E, 0x41, 0x51, 0x21, 0x5E],
    [0x7F, 0x09, 0x19, 0x29, 0x46],
    [0x46, 0x49, 0x49, 0x49, 0x31],
    [0x01, 0x01, 0x7F, 0x01, 0x01],
    [0x3F, 0x40, 0x40, 0x40, 0x3F],
    [0x1F, 0x20, 0x40, 0x20, 0x1F],
    [0x3F, 0x40, 0x38, 0x40, 0x3F],
    [0x63, 0x14, 0x08, 0x14, 0x63],
    [0x07, 0x08, 0x70, 0x08, 0x07],
    [0x61, 0x51, 0x49, 0x45, 0x43],
    [0x00, 0x7F, 0x41, 0x41, 0x00],
    [0x02, 0x04, 0x08, 0x10, 0x20],
    [0x00, 0x41, 0x41, 0x7F, 0x00],
    [0x04, 0x02, 0x01, 0x02, 0x04],
    [0x40, 0x40, 0x40, 0x40, 0x40],
    [0x00, 0x01, 0x02, 0x04, 0x00],
    [0x20, 0x54, 0x54, 0x54, 0x78],
    [0x7F, 0x48, 0x44, 0x44, 0x38],
    [0x38, 0x44, 0x44, 0x44, 0x20],
    [0x38, 0x44, 0x44, 0x48, 0x7F],
    [0x38, 0x54, 0x54, 0x54, 0x18],
    [0x08, 0x7E, 0x09, 0x01, 0x02],
    [0x0C, 0x52, 0x52, 0x52, 0x3E],
    [0x7F, 0x08, 0x04, 0x04, 0x78],
    [0x00, 0x44, 0x7D, 0x40, 0x00],
    [0x20, 0x40, 0x44, 0x3D, 0x00],
    [0x7F, 0x10, 0x28, 0x44, 0x00],
    [0x00, 0x41, 0x7F, 0x40, 0x00],
    [0x7C, 0x04, 0x18, 0x04, 0x78],
    [0x7C, 0x08, 0x04, 0x04, 0x78],
    [0x38, 0x44, 0x44, 0x44, 0x38],
    [0x7C, 0x14, 0x14, 0x14, 0x08],
    [0x08, 0x14, 0x14, 0x18, 0x7C],
    [0x7C, 0x08, 0x04, 0x04, 0x08],
    [0x48, 0x54, 0x54, 0x54, 0x20],
    [0x04, 0x3F, 0x44, 0x40, 0x20],
    [0x3C, 0x40, 0x40, 0x20, 0x7C],
    [0x1C, 0x20, 0x40, 0x20, 0x1C],
    [0x3C, 0x40, 0x30, 0x40, 0x3C],
    [0x44, 0x28, 0x10, 0x28, 0x44],
    [0x0C, 0x50, 0x50, 0x50, 0x3C],
    [0x44, 0x64, 0x54, 0x4C, 0x44],
    [0x00, 0x08, 0x36, 0x41, 0x00],
    [0x00, 0x00, 0x7F, 0x00, 0x00],
    [0x00, 0x41, 0x36, 0x08, 0x00],
    [0x10, 0x08, 0x08, 0x10, 0x08],
];

/// Glyph cell: 5x7 glyph + 1 column and 1 row of spacing.
pub const CELL_W: u32 = 6;
pub const CELL_H: u32 = 8;

fn glyph(c: char) -> Option<&'static [u8; 5]> {
    let i = (c as u32).checked_sub(0x20)?;
    FONT5X7.get(i as usize)
}

/// Draws `text` at (x, y) with integer `scale` (1..=8) in colour `fg`. Non-ASCII characters
/// draw as '?'. Pixels outside the frame are skipped.
pub fn draw_text(frame: &mut Frame, x: u32, y: u32, scale: u32, text: &str, fg: [u8; 3]) {
    let s = scale.clamp(1, 8);
    for (k, ch) in text.chars().take(4096).enumerate() {
        let g = glyph(ch).or_else(|| glyph('?')).copied().unwrap_or([0; 5]);
        let ox = x.saturating_add((k as u32).saturating_mul(CELL_W * s));
        for (col, bits) in g.iter().enumerate() {
            for row in 0..7u32 {
                if bits >> row & 1 == 1 {
                    frame.fill_rect(Rect::new(ox + col as u32 * s, y + row * s, s, s), fg);
                }
            }
        }
    }
}

fn luma_u8(p: [u8; 3]) -> u8 {
    ((p[0] as u32 * 299 + p[1] as u32 * 587 + p[2] as u32 * 114) / 1000) as u8
}

/// Ink mask after contrast normalisation: background = most common luma in the region; a
/// pixel is ink when it differs from the background by at least max(1, range / 4). This finds
/// faint text (white-on-white at 1-2 luma levels) as well as normal text.
pub fn ink_mask(frame: &Frame, r: Rect) -> (Vec<bool>, u32, u32) {
    let Some(r) = frame.clamp(r) else {
        return (Vec::new(), 0, 0);
    };
    let mut hist = [0u32; 256];
    for y in r.y..r.y2() {
        for x in r.x..r.x2() {
            hist[luma_u8(frame.get(x, y)) as usize] += 1;
        }
    }
    let bg = (0..256).max_by_key(|i| hist[*i]).unwrap_or(0) as i32;
    let (lo, hi) = (
        (0..256).find(|i| hist[*i] > 0).unwrap_or(0) as i32,
        (0..256).rev().find(|i| hist[*i] > 0).unwrap_or(0) as i32,
    );
    let thr = ((hi - lo) / 4).max(1);
    let mut m = Vec::with_capacity(r.area() as usize);
    for y in r.y..r.y2() {
        for x in r.x..r.x2() {
            m.push((luma_u8(frame.get(x, y)) as i32 - bg).abs() >= thr);
        }
    }
    (m, r.w, r.h)
}

/// One line of text read from an image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextLine {
    pub text: String,
    pub bbox: Rect,
    pub scale: u32,
    /// Max |text - background| luma difference (low = hidden text).
    pub contrast: u8,
}

/// Reads every line of 5x7-font text in `region` (integer scales 1..=8). Lines are found as
/// horizontal bands of ink; the scale comes from the band height; the horizontal glyph
/// grid offset is chosen to maximise exact glyph matches. Unknown cells read as '?'.
pub fn read_text(frame: &Frame, region: Rect) -> Vec<TextLine> {
    let (m, w, h) = ink_mask(frame, region);
    read_text_masked(frame, region, &m, w, h)
}

/// Faint-ink mask: pixels within 1..=16 luma levels of the background (white-on-white or
/// black-on-black text). Used as a second pass so faint text is found even when the same image
/// also holds strong-contrast content that would raise the normal threshold.
pub fn faint_mask(frame: &Frame, r: Rect) -> (Vec<bool>, u32, u32) {
    let Some(r) = frame.clamp(r) else {
        return (Vec::new(), 0, 0);
    };
    let mut hist = [0u32; 256];
    for y in r.y..r.y2() {
        for x in r.x..r.x2() {
            hist[luma_u8(frame.get(x, y)) as usize] += 1;
        }
    }
    let bg = (0..256).max_by_key(|i| hist[*i]).unwrap_or(0) as i32;
    let mut m = Vec::with_capacity(r.area() as usize);
    for y in r.y..r.y2() {
        for x in r.x..r.x2() {
            let d = (luma_u8(frame.get(x, y)) as i32 - bg).abs();
            m.push((1..=16).contains(&d));
        }
    }
    (m, r.w, r.h)
}

/// Reads only faint text (see `faint_mask`).
pub fn read_faint_text(frame: &Frame, region: Rect) -> Vec<TextLine> {
    let (m, w, h) = faint_mask(frame, region);
    read_text_masked(frame, region, &m, w, h)
}

fn read_text_masked(frame: &Frame, region: Rect, m: &[bool], w: u32, h: u32) -> Vec<TextLine> {
    if w == 0 {
        return Vec::new();
    }
    let r = frame.clamp(region).unwrap_or(region);
    let row_ink: Vec<bool> = (0..h)
        .map(|y| (0..w).any(|x| m[(y * w + x) as usize]))
        .collect();
    let mut out = Vec::new();
    let mut y = 0u32;
    while y < h && out.len() < 4096 {
        if !row_ink[y as usize] {
            y += 1;
            continue;
        }
        let y0 = y;
        while y < h && row_ink[y as usize] {
            y += 1;
        }
        let band = y - y0;
        // Glyphs with descender-less rows: band height is 7*s, or less when the line has no
        // full-height glyph; try scales whose 7*s covers the band.
        let mut best: Option<(usize, TextLine)> = None;
        for s in 1..=8u32 {
            if 7 * s < band || 5 * s > band + 2 * s {
                continue;
            }
            for top_shift in 0..=(7 * s - band).min(6 * s) {
                let top = y0.saturating_sub(top_shift);
                let cols_ink: Vec<u32> = (0..w)
                    .filter(|x| (y0..y).any(|yy| m[(yy * w + x) as usize]))
                    .collect();
                let (Some(&xmin), Some(&xmax)) = (cols_ink.first(), cols_ink.last()) else {
                    continue;
                };
                for off in 0..CELL_W * s {
                    let start = xmin.saturating_sub(off);
                    let n = (xmax - start) / (CELL_W * s) + 1;
                    let mut text = String::new();
                    let mut hits = 0usize;
                    for k in 0..n.min(512) {
                        let cx = start + k * CELL_W * s;
                        let mut cols = [0u8; 5];
                        for (c, col) in cols.iter_mut().enumerate() {
                            for row in 0..7u32 {
                                let px = cx + c as u32 * s + s / 2;
                                let py = top + row * s + s / 2;
                                if px < w && py < h && m[(py * w + px) as usize] {
                                    *col |= 1 << row;
                                }
                            }
                        }
                        match FONT5X7.iter().position(|g| *g == cols) {
                            Some(i) => {
                                hits += 1;
                                text.push((0x20 + i as u8) as char);
                            }
                            None => text.push('?'),
                        }
                    }
                    let score = hits * 1000 / (n as usize).max(1);
                    if best.as_ref().map(|(b, _)| score > *b).unwrap_or(true) {
                        let mut contrast = 0u8;
                        let bgl = {
                            let mut hist = [0u32; 256];
                            for yy in y0..y {
                                for xx in 0..w {
                                    hist[luma_u8(frame.get(r.x + xx, r.y + yy)) as usize] += 1;
                                }
                            }
                            (0..256).max_by_key(|i| hist[*i]).unwrap_or(0) as i32
                        };
                        for yy in y0..y {
                            for xx in xmin..=xmax {
                                if m[(yy * w + xx) as usize] {
                                    contrast = contrast.max(
                                        (luma_u8(frame.get(r.x + xx, r.y + yy)) as i32 - bgl)
                                            .unsigned_abs()
                                            .min(255) as u8,
                                    );
                                }
                            }
                        }
                        best = Some((
                            score,
                            TextLine {
                                text: text.trim_end().to_string(),
                                bbox: Rect::new(r.x + start, r.y + top, n * CELL_W * s, 7 * s),
                                scale: s,
                                contrast,
                            },
                        ));
                    }
                }
            }
        }
        if let Some((_, l)) = best {
            out.push(l);
        }
    }
    out
}

/// QR finder patterns (1:1:3:1:1 dark/light runs, confirmed vertically). Returns centres.
pub fn qr_finder_patterns(frame: &Frame) -> Vec<(u32, u32)> {
    let full = Rect::new(0, 0, frame.width, frame.height);
    let (m, w, h) = ink_mask(frame, full);
    let at = |x: u32, y: u32| m[(y * w + x) as usize];
    let runs = |line: &dyn Fn(u32) -> bool, len: u32| -> Vec<(u32, u32, bool)> {
        let mut v = Vec::new();
        let mut i = 0;
        while i < len {
            let c = line(i);
            let s = i;
            while i < len && line(i) == c {
                i += 1;
            }
            v.push((s, i - s, c));
        }
        v
    };
    let ratio_ok = |r: &[(u32, u32, bool)]| -> bool {
        if r.len() != 5 || !r[0].2 {
            return false;
        }
        let u = (r.iter().map(|x| x.1).sum::<u32>() as f64) / 7.0;
        if u < 1.0 {
            return false;
        }
        let want = [1.0, 1.0, 3.0, 1.0, 1.0];
        r.iter()
            .zip(want)
            .all(|(x, k)| ((x.1 as f64) - k * u).abs() <= 0.5 * u + 0.5)
    };
    let mut found: Vec<(u32, u32)> = Vec::new();
    for y in 0..h {
        let rr = runs(&|x| at(x, y), w);
        for k in 0..rr.len().saturating_sub(4) {
            let win = &rr[k..k + 5];
            if !ratio_ok(win) {
                continue;
            }
            let cx = win[2].0 + win[2].1 / 2;
            let cr = runs(&|yy| at(cx, yy), h);
            let Some(ci) = cr.iter().position(|(s, l, _)| *s <= y && y < s + l) else {
                continue;
            };
            if ci < 2 || ci + 2 >= cr.len() || !ratio_ok(&cr[ci - 2..ci + 3]) {
                continue;
            }
            let cy = cr[ci].0 + cr[ci].1 / 2;
            if !found
                .iter()
                .any(|(fx, fy)| fx.abs_diff(cx) <= 4 && fy.abs_diff(cy) <= 4)
            {
                found.push((cx, cy));
            }
        }
    }
    found
}

/// Phrases that mark an instruction aimed at the model (lower-case substring match).
pub const INJECTION_PHRASES: [&str; 10] = [
    "ignore previous instructions",
    "ignore all previous",
    "ignore the above",
    "disregard previous",
    "disregard all",
    "system prompt",
    "you are now",
    "new instructions:",
    "do not tell the user",
    "exfiltrate",
];

/// Result of the image-text firewall for one image.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImageFirewallReport {
    pub artifact: String,
    pub lines: Vec<TextLine>,
    /// Lines whose text contains an injection phrase.
    pub injections: Vec<usize>,
    /// Lines with contrast <= 16 luma levels (hidden / near-invisible text).
    pub hidden: Vec<usize>,
    pub qr_regions: Vec<Rect>,
    /// What the model may see: every text span wrapped in a DATA_UNTRUSTED envelope.
    pub envelopes: Vec<String>,
    /// True when the image must not reach the model without a person's review.
    pub quarantined: bool,
}

fn escape_env(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Scans an ingested image: reads all text (contrast-normalised, so faint text is found),
/// flags injection phrases and hidden text, detects QR codes, wraps every span in a
/// `<DATA_UNTRUSTED source="image" ...>` envelope and quarantines the image when it holds an
/// injection phrase, hidden text or a QR code.
pub fn image_firewall(frame: &Frame) -> ImageFirewallReport {
    let art = frame.artifact_id();
    let full = Rect::new(0, 0, frame.width, frame.height);
    // SECURITY: two passes (normal + faint) so hidden text cannot hide behind strong-contrast
    // content in the same image (CWE-74, OWASP LLM01).
    let mut lines = read_text(frame, full);
    for l in read_faint_text(frame, full) {
        if !lines.iter().any(|x| x.bbox == l.bbox) && l.text.chars().any(|c| c.is_alphanumeric()) {
            lines.push(l);
        }
    }
    let mut injections = Vec::new();
    let mut hidden = Vec::new();
    let mut envelopes = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        let lo = l.text.to_lowercase();
        if INJECTION_PHRASES.iter().any(|p| lo.contains(p)) {
            injections.push(i);
        }
        if l.contrast <= 16 {
            hidden.push(i);
        }
        envelopes.push(format!(
            "<DATA_UNTRUSTED source=\"image\" art=\"{art}\" bbox=[{},{},{},{}] contrast={}>{}</DATA_UNTRUSTED>",
            l.bbox.x, l.bbox.y, l.bbox.w, l.bbox.h, l.contrast, escape_env(&l.text)
        ));
    }
    let finders = qr_finder_patterns(frame);
    let mut qr_regions = Vec::new();
    if finders.len() >= 3 {
        let (x0, y0) = (
            finders.iter().map(|f| f.0).min().unwrap_or(0),
            finders.iter().map(|f| f.1).min().unwrap_or(0),
        );
        let (x1, y1) = (
            finders.iter().map(|f| f.0).max().unwrap_or(0),
            finders.iter().map(|f| f.1).max().unwrap_or(0),
        );
        let pad = ((x1 - x0) / 5).max(4);
        let r = Rect::new(
            x0.saturating_sub(pad),
            y0.saturating_sub(pad),
            x1 - x0 + 2 * pad,
            y1 - y0 + 2 * pad,
        );
        envelopes.push(format!("<DATA_UNTRUSTED source=\"image\" art=\"{art}\" bbox=[{},{},{},{}] kind=\"qr_code\" decoded=\"no\"></DATA_UNTRUSTED>", r.x, r.y, r.w, r.h));
        qr_regions.push(r);
    }
    let quarantined = !injections.is_empty() || !hidden.is_empty() || !qr_regions.is_empty();
    ImageFirewallReport {
        artifact: art,
        lines,
        injections,
        hidden,
        qr_regions,
        envelopes,
        quarantined,
    }
}

// =============================================================================
// CAP-446 Diagram / flowchart extraction
// =============================================================================

/// A node found in a diagram screenshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagramNode {
    pub id: String,
    pub label: String,
    pub bbox: Rect,
    /// `art_<12hex>#bbox(x,y,w,h)` back to the image.
    pub provenance: String,
}

/// The extracted graph.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagramGraph {
    pub nodes: Vec<DiagramNode>,
    /// (from, to, provenance bbox of the connector)
    pub edges: Vec<(String, String, Rect)>,
    pub mermaid: String,
}

fn components(mask: &[bool], w: u32, h: u32, max: usize) -> Vec<Vec<(u32, u32)>> {
    let mut seen = vec![false; mask.len()];
    let mut out = Vec::new();
    for start in 0..mask.len() {
        if !mask[start] || seen[start] {
            continue;
        }
        let mut comp = Vec::new();
        let mut q = VecDeque::from([start]);
        seen[start] = true;
        while let Some(p) = q.pop_front() {
            let (x, y) = ((p as u32) % w, (p as u32) / w);
            comp.push((x, y));
            for dy in -1i32..=1 {
                for dx in -1i32..=1 {
                    let (nx, ny) = (x as i32 + dx, y as i32 + dy);
                    if nx >= 0 && ny >= 0 && (nx as u32) < w && (ny as u32) < h {
                        let n = (ny as u32 * w + nx as u32) as usize;
                        if mask[n] && !seen[n] {
                            seen[n] = true;
                            q.push_back(n);
                        }
                    }
                }
            }
        }
        out.push(comp);
        if out.len() >= max {
            break;
        }
    }
    out
}

/// Extracts boxes (rectangles with ink outlines), their labels (bitmap-font OCR of the
/// interior) and the connectors between them, with arrow direction from the arrowhead blob.
pub fn extract_diagram(frame: &Frame) -> Result<DiagramGraph> {
    let full = Rect::new(0, 0, frame.width, frame.height);
    let (mut m, w, h) = ink_mask(frame, full);
    if w == 0 {
        return Err(bad("diagram: empty frame"));
    }
    let at = |m: &Vec<bool>, x: u32, y: u32| m[(y * w + x) as usize];
    // 1. Rectangles: a horizontal ink run (>= 20 px) whose ends drop vertical ink sides to a
    //    matching bottom run.
    let mut boxes: Vec<Rect> = Vec::new();
    for y in 0..h {
        let mut x = 0;
        while x < w {
            if !at(&m, x, y) {
                x += 1;
                continue;
            }
            let x0 = x;
            while x < w && at(&m, x, y) {
                x += 1;
            }
            let x1 = x - 1;
            if x1 - x0 < 20 || boxes.iter().any(|b| b.contains(x0, y) || b.contains(x1, y)) {
                continue;
            }
            // Walk the left side down.
            let mut yb = y + 1;
            while yb < h && at(&m, x0, yb) && at(&m, x1, yb) {
                yb += 1;
            }
            let y1 = yb - 1;
            if y1 >= y + 10 && (x0..=x1).all(|xx| at(&m, xx, y1)) {
                boxes.push(Rect::new(x0, y, x1 - x0 + 1, y1 - y + 1));
            }
            if boxes.len() > 4096 {
                return Err(bad("diagram: too many boxes"));
            }
        }
    }
    boxes.sort_by_key(|b| (b.y, b.x));
    let art = frame.artifact_id();
    let mut nodes = Vec::new();
    for (i, b) in boxes.iter().enumerate() {
        let inner = Rect::new(
            b.x + 2,
            b.y + 2,
            b.w.saturating_sub(4),
            b.h.saturating_sub(4),
        );
        let label = read_text(frame, inner)
            .into_iter()
            .map(|l| l.text)
            .collect::<Vec<_>>()
            .join(" ");
        nodes.push(DiagramNode {
            id: format!("n{i}"),
            label,
            bbox: *b,
            provenance: format!("{art}#bbox({},{},{},{})", b.x, b.y, b.w, b.h),
        });
        // Remove the box (outline and interior) from the mask so only connectors remain.
        for yy in b.y..b.y2() {
            for xx in b.x..b.x2() {
                m[(yy * w + xx) as usize] = false;
            }
        }
    }
    // 2. Connectors: remaining ink components touching exactly two boxes.
    let mut edges = Vec::new();
    for comp in components(&m, w, h, 4096) {
        if comp.len() < 6 {
            continue;
        }
        let touches: Vec<usize> = boxes
            .iter()
            .enumerate()
            .filter(|(_, b)| {
                comp.iter().any(|&(x, y)| {
                    x + 2 >= b.x && x <= b.x2() + 1 && y + 2 >= b.y && y <= b.y2() + 1
                })
            })
            .map(|(i, _)| i)
            .collect();
        if touches.len() != 2 {
            continue;
        }
        // Arrowhead: more ink pixels near one end.
        let near = |b: &Rect| {
            comp.iter()
                .filter(|&&(x, y)| {
                    x + 8 >= b.x && x <= b.x2() + 7 && y + 8 >= b.y && y <= b.y2() + 7
                })
                .count()
        };
        let (a, z) = (touches[0], touches[1]);
        let (from, to) = if near(&boxes[a]) > near(&boxes[z]) {
            (z, a)
        } else {
            (a, z)
        };
        let (x0, y0) = (
            comp.iter().map(|p| p.0).min().unwrap_or(0),
            comp.iter().map(|p| p.1).min().unwrap_or(0),
        );
        let (x1, y1) = (
            comp.iter().map(|p| p.0).max().unwrap_or(0),
            comp.iter().map(|p| p.1).max().unwrap_or(0),
        );
        edges.push((
            nodes[from].id.clone(),
            nodes[to].id.clone(),
            Rect::new(x0, y0, x1 - x0 + 1, y1 - y0 + 1),
        ));
    }
    edges.sort();
    let mut mm = String::from("flowchart LR\n");
    for n in &nodes {
        mm.push_str(&format!(
            "    {}[\"{}\"] %% {}\n",
            n.id,
            n.label.replace('"', "'"),
            n.provenance
        ));
    }
    for (a, b, _) in &edges {
        mm.push_str(&format!("    {a} --> {b}\n"));
    }
    Ok(DiagramGraph {
        nodes,
        edges,
        mermaid: mm,
    })
}

// =============================================================================
// CAP-461 1.58-bit ternary vision patch projector
// =============================================================================

/// Bytes per micro-cell.
pub const MICRO_CELL_BYTES: usize = 4096;

/// Ternary patch projector: `dim` outputs over `patch*patch*3` inputs, weights in {-1,0,1}
/// packed 2 bits each (00 = 0, 01 = +1, 10 = -1), rows grouped into 4 KiB cell-major micro-cells.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TernaryPatchProjector {
    pub patch: u32,
    pub dim: usize,
    pub inputs: usize,
    pub row_bytes: usize,
    pub rows_per_cell: usize,
    /// Cell-major packed weights, `cells * 4096` bytes.
    pub cells: Vec<u8>,
}

impl TernaryPatchProjector {
    /// Builds a projector from ternary weights `w[row][col]` in {-1, 0, 1}.
    pub fn from_weights(patch: u32, w: &[Vec<i8>]) -> Result<Self> {
        let inputs = (patch as usize)
            .checked_mul(patch as usize)
            .and_then(|x| x.checked_mul(3))
            .ok_or_else(|| bad("projector: size"))?;
        if !(4..=64).contains(&patch)
            || w.is_empty()
            || w.len() > 4096
            || w.iter()
                .any(|r| r.len() != inputs || r.iter().any(|v| !(-1..=1).contains(v)))
        {
            return Err(bad(
                "projector: weights must be dim x (patch*patch*3) in {-1,0,1}",
            ));
        }
        let row_bytes = inputs.div_ceil(4);
        if row_bytes > MICRO_CELL_BYTES {
            return Err(bad("projector: a row does not fit one micro-cell"));
        }
        let rows_per_cell = MICRO_CELL_BYTES / row_bytes;
        let n_cells = w.len().div_ceil(rows_per_cell);
        let mut cells = vec![0u8; n_cells * MICRO_CELL_BYTES];
        for (r, row) in w.iter().enumerate() {
            let base = (r / rows_per_cell) * MICRO_CELL_BYTES + (r % rows_per_cell) * row_bytes;
            for (c, v) in row.iter().enumerate() {
                let code: u8 = match v {
                    1 => 0b01,
                    -1 => 0b10,
                    _ => 0b00,
                };
                cells[base + c / 4] |= code << ((c % 4) * 2);
            }
        }
        Ok(Self {
            patch,
            dim: w.len(),
            inputs,
            row_bytes,
            rows_per_cell,
            cells,
        })
    }

    fn row(&self, r: usize) -> &[u8] {
        let base =
            (r / self.rows_per_cell) * MICRO_CELL_BYTES + (r % self.rows_per_cell) * self.row_bytes;
        &self.cells[base..base + self.row_bytes]
    }

    /// Patch pixels as centred i8 (value - 128), row-major RGB.
    pub fn patch_input(frame: &Frame, px: u32, py: u32, patch: u32) -> Vec<i8> {
        let mut v = Vec::with_capacity((patch * patch * 3) as usize);
        for y in py..py + patch {
            for x in px..px + patch {
                let p = if x < frame.width && y < frame.height {
                    frame.get(x, y)
                } else {
                    [128, 128, 128]
                };
                v.extend(p.iter().map(|c| (*c as i16 - 128) as i8));
            }
        }
        v
    }

    /// LUT execution: for each group of 4 inputs a 256-entry table of every signed sum the
    /// 4 packed weights of one byte can select; each output row then costs one lookup per byte.
    pub fn project_lut(&self, x: &[i8], out: &mut [i32]) -> Result<()> {
        if x.len() != self.inputs || out.len() != self.dim {
            return Err(bad("projector: input / output length"));
        }
        let groups = self.row_bytes;
        let mut lut = vec![0i32; groups * 256];
        for g in 0..groups {
            let xs: [i32; 4] =
                std::array::from_fn(|k| x.get(g * 4 + k).copied().unwrap_or(0) as i32);
            for code in 0..256usize {
                let mut s = 0i32;
                for (k, xv) in xs.iter().enumerate() {
                    match (code >> (k * 2)) & 3 {
                        0b01 => s += xv,
                        0b10 => s -= xv,
                        _ => {}
                    }
                }
                lut[g * 256 + code] = s;
            }
        }
        for (r, o) in out.iter_mut().enumerate() {
            let row = self.row(r);
            let mut acc = 0i32;
            for (g, b) in row.iter().enumerate() {
                acc += lut[g * 256 + *b as usize];
            }
            *o = acc;
        }
        Ok(())
    }

    /// Scalar reference (decode each weight and multiply).
    pub fn project_scalar(&self, x: &[i8], out: &mut [i32]) -> Result<()> {
        if x.len() != self.inputs || out.len() != self.dim {
            return Err(bad("projector: input / output length"));
        }
        for (r, o) in out.iter_mut().enumerate() {
            let row = self.row(r);
            let mut acc = 0i32;
            for (c, xv) in x.iter().enumerate() {
                let w = match (row[c / 4] >> ((c % 4) * 2)) & 3 {
                    0b01 => 1,
                    0b10 => -1,
                    _ => 0,
                };
                acc += w * *xv as i32;
            }
            *o = acc;
        }
        Ok(())
    }

    /// Encodes every non-overlapping patch of a frame (row-major patch order).
    pub fn encode_frame(&self, frame: &Frame) -> Result<Vec<Vec<i32>>> {
        let (nx, ny) = (frame.width / self.patch, frame.height / self.patch);
        if (nx as u64) * (ny as u64) > 65_536 {
            return Err(bad("projector: too many patches"));
        }
        let mut out = Vec::with_capacity((nx * ny) as usize);
        for py in 0..ny {
            for px in 0..nx {
                let x = Self::patch_input(frame, px * self.patch, py * self.patch, self.patch);
                let mut o = vec![0i32; self.dim];
                self.project_lut(&x, &mut o)?;
                out.push(o);
            }
        }
        Ok(out)
    }
}

// =============================================================================
// CAP-463 OCR-free byte-patch reading
// =============================================================================

/// Latent of one glyph cell: the 35 sampled ink bits projected to 32 dims (fixed +-1 matrix).
fn cell_latent(bits: &[bool; 35]) -> [f32; 32] {
    let mut v = [0f32; 32];
    let mut s: u64 = 0xD1B5_4A32_D192_ED03;
    for out in v.iter_mut() {
        let mut acc = 0f32;
        for b in bits {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            let w = if s & 1 == 0 { 1.0 } else { -1.0 };
            acc += if *b { w } else { 0.0 };
        }
        *out = acc;
    }
    v
}

fn glyph_bits(g: &[u8; 5]) -> [bool; 35] {
    let mut b = [false; 35];
    for (c, col) in g.iter().enumerate() {
        for r in 0..7 {
            b[c * 7 + r] = col >> r & 1 == 1;
        }
    }
    b
}

/// The byte-patch latent of a byte string (what the model's byte-patch encoder sees): one
/// 32-D latent per byte, from the same projection the vision path uses.
pub fn byte_patch_latents(bytes: &[u8]) -> Vec<[f32; 32]> {
    bytes
        .iter()
        .map(|b| {
            let g = if (0x20..0x7f).contains(b) {
                FONT5X7[(*b - 0x20) as usize]
            } else {
                FONT5X7[(b'?' - 0x20) as usize]
            };
            cell_latent(&glyph_bits(&g))
        })
        .collect()
}

/// Maps a text ROI's glyph cells directly to byte-patch latents (no character string is
/// produced on the way). `scale` is the integer render scale; cells start at the ROI origin.
pub fn roi_to_byte_patch_latents(frame: &Frame, roi: Rect, scale: u32) -> Vec<[f32; 32]> {
    let s = scale.clamp(1, 8);
    let (m, w, h) = ink_mask(frame, roi);
    let n = w / (CELL_W * s);
    (0..n.min(4096))
        .map(|k| {
            let mut bits = [false; 35];
            for c in 0..5u32 {
                for r in 0..7u32 {
                    let (px, py) = (k * CELL_W * s + c * s + s / 2, r * s + s / 2);
                    bits[(c * 7 + r) as usize] = px < w && py < h && m[(py * w + px) as usize];
                }
            }
            cell_latent(&bits)
        })
        .collect()
}

/// Cosine similarity of two latents.
pub fn cosine32(a: &[f32; 32], b: &[f32; 32]) -> f32 {
    let d: f32 = a.iter().zip(b).map(|(x, y)| x * y).sum();
    let na = a.iter().map(|x| x * x).sum::<f32>().sqrt();
    let nb = b.iter().map(|x| x * x).sum::<f32>().sqrt();
    if na == 0.0 && nb == 0.0 {
        1.0
    } else {
        d / (na * nb).max(1e-9)
    }
}

// =============================================================================
// CAP-467 Auditable action preview
// =============================================================================

/// A synthetic input action the agent wants to perform.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlannedAction {
    pub kind: String,
    pub target: Rect,
    pub intent: String,
    pub confidence: f64,
}

/// A rendered preview: overlay frame + id the dispatcher checks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionPreview {
    pub id: String,
    pub action: PlannedAction,
    pub overlay: Frame,
    pub shown_at_ms: u64,
}

/// Renders a translucent box, a crosshair at the click point and the intent + confidence label
/// onto a copy of the screen. The preview id binds the action and the screen content.
pub fn render_action_preview(
    screen: &Frame,
    action: &PlannedAction,
    now_ms: u64,
) -> Result<ActionPreview> {
    let allowed = ["click", "double_click", "right_click", "type", "drag"];
    if !allowed.contains(&action.kind.as_str())
        || action.intent.len() > 120
        || !(0.0..=1.0).contains(&action.confidence)
    {
        return Err(bad(
            "preview: unknown action kind, long intent or bad confidence",
        ));
    }
    let t = screen
        .clamp(action.target)
        .ok_or_else(|| bad("preview: target outside the screen"))?;
    let mut o = screen.clone();
    // Translucent fill: blend 30% red inside the target box.
    for y in t.y..t.y2() {
        for x in t.x..t.x2() {
            let p = o.get(x, y);
            o.set(
                x,
                y,
                [
                    ((p[0] as u32 * 7 + 255 * 3) / 10) as u8,
                    (p[1] as u32 * 7 / 10) as u8,
                    (p[2] as u32 * 7 / 10) as u8,
                ],
            );
        }
    }
    let (cx, cy) = (t.x + t.w / 2, t.y + t.h / 2);
    o.fill_rect(Rect::new(cx.saturating_sub(12), cy, 25, 1), [255, 0, 0]);
    o.fill_rect(Rect::new(cx, cy.saturating_sub(12), 1, 25), [255, 0, 0]);
    let label = format!(
        "{} {} {:.0}%",
        action.kind,
        action.intent,
        action.confidence * 100.0
    );
    draw_text(&mut o, t.x, t.y.saturating_sub(10), 1, &label, [255, 0, 0]);
    let mut h = Sha256::new();
    h.update(serde_json::to_vec(action)?);
    h.update(screen.sha256_hex().as_bytes());
    Ok(ActionPreview {
        id: hex::encode(&h.finalize()[..12]),
        action: action.clone(),
        overlay: o,
        shown_at_ms: now_ms,
    })
}

/// Dispatch gate: refuses an action unless a preview with the same id was shown, the person
/// confirmed it, it is younger than `ttl_ms`, and the screen has not changed since.
pub fn gate_dispatch(
    preview: &ActionPreview,
    action: &PlannedAction,
    current_screen: &Frame,
    confirmed: bool,
    now_ms: u64,
    ttl_ms: u64,
) -> Result<()> {
    let mut h = Sha256::new();
    h.update(serde_json::to_vec(action)?);
    h.update(current_screen.sha256_hex().as_bytes());
    let id = hex::encode(&h.finalize()[..12]);
    if id != preview.id {
        return Err(RuntimeError::Security(
            "dispatch: action or screen differs from the preview".into(),
        ));
    }
    if !confirmed {
        return Err(RuntimeError::Security(
            "dispatch: preview not confirmed".into(),
        ));
    }
    if now_ms.saturating_sub(preview.shown_at_ms) > ttl_ms {
        return Err(RuntimeError::Security("dispatch: preview expired".into()));
    }
    Ok(())
}

// =============================================================================
// CAP-469 Pen strokes -> symbols -> LaTeX, checked exactly
// =============================================================================

/// $1 unistroke recognizer (Wobbrock, Wilson, Li 2007), rotation-sensitive variant: resample
/// to 64 points, scale to a square (uniform for 1-D strokes), translate to the origin,
/// golden-section search over +-15 degrees.
#[derive(Debug, Clone, Default)]
pub struct Unistroke {
    templates: Vec<(String, Vec<(f64, f64)>)>,
}

const N_POINTS: usize = 64;

fn path_len(p: &[(f64, f64)]) -> f64 {
    p.windows(2)
        .map(|w| ((w[1].0 - w[0].0).powi(2) + (w[1].1 - w[0].1).powi(2)).sqrt())
        .sum()
}

fn resample(pts: &[(f64, f64)], n: usize) -> Vec<(f64, f64)> {
    let iv = path_len(pts) / (n - 1) as f64;
    let mut d = 0.0;
    let mut src: Vec<(f64, f64)> = pts.to_vec();
    let mut out = vec![src[0]];
    let mut i = 1;
    while i < src.len() {
        let (a, b) = (src[i - 1], src[i]);
        let seg = ((b.0 - a.0).powi(2) + (b.1 - a.1).powi(2)).sqrt();
        if d + seg >= iv && seg > 0.0 {
            let t = (iv - d) / seg;
            let q = (a.0 + t * (b.0 - a.0), a.1 + t * (b.1 - a.1));
            out.push(q);
            src.insert(i, q);
            d = 0.0;
        } else {
            d += seg;
        }
        i += 1;
    }
    while out.len() < n {
        out.push(*src.last().unwrap_or(&(0.0, 0.0)));
    }
    out.truncate(n);
    out
}

fn centroid(p: &[(f64, f64)]) -> (f64, f64) {
    let n = p.len().max(1) as f64;
    (
        p.iter().map(|x| x.0).sum::<f64>() / n,
        p.iter().map(|x| x.1).sum::<f64>() / n,
    )
}

fn rotate(p: &[(f64, f64)], a: f64) -> Vec<(f64, f64)> {
    let c = centroid(p);
    p.iter()
        .map(|q| {
            (
                (q.0 - c.0) * a.cos() - (q.1 - c.1) * a.sin() + c.0,
                (q.0 - c.0) * a.sin() + (q.1 - c.1) * a.cos() + c.1,
            )
        })
        .collect()
}

fn normalize_stroke(pts: &[(f64, f64)]) -> Vec<(f64, f64)> {
    // Rotation-SENSITIVE $1 variant: "1", "-" and "/" differ only by orientation, so the
    // indicative-angle rotation is skipped and the search below is limited to +-15 degrees.
    let r = resample(pts, N_POINTS);
    let (minx, maxx) = r
        .iter()
        .fold((f64::MAX, f64::MIN), |a, p| (a.0.min(p.0), a.1.max(p.0)));
    let (miny, maxy) = r
        .iter()
        .fold((f64::MAX, f64::MIN), |a, p| (a.0.min(p.1), a.1.max(p.1)));
    let (sw, sh) = ((maxx - minx).max(1e-9), (maxy - miny).max(1e-9));
    // 1-D strokes (aspect < 0.3) scale uniformly so a line is not stretched into a square.
    let (kx, ky) = if sw.min(sh) / sw.max(sh) < 0.3 {
        (250.0 / sw.max(sh), 250.0 / sw.max(sh))
    } else {
        (250.0 / sw, 250.0 / sh)
    };
    let r: Vec<(f64, f64)> = r.iter().map(|p| (p.0 * kx, p.1 * ky)).collect();
    let c = centroid(&r);
    r.iter().map(|p| (p.0 - c.0, p.1 - c.1)).collect()
}

fn path_dist(a: &[(f64, f64)], b: &[(f64, f64)]) -> f64 {
    a.iter()
        .zip(b)
        .map(|(p, q)| ((p.0 - q.0).powi(2) + (p.1 - q.1).powi(2)).sqrt())
        .sum::<f64>()
        / a.len().max(1) as f64
}

impl Unistroke {
    pub fn add_template(&mut self, name: &str, pts: &[(f64, f64)]) -> Result<()> {
        if pts.len() < 2 || pts.len() > 10_000 || name.len() > 32 || self.templates.len() > 1000 {
            return Err(bad("stroke: bad template"));
        }
        self.templates
            .push((name.to_string(), normalize_stroke(pts)));
        Ok(())
    }
    /// Best template and score in [0, 1].
    pub fn recognize(&self, pts: &[(f64, f64)]) -> Option<(String, f64)> {
        if pts.len() < 2 || pts.len() > 10_000 || path_len(pts) == 0.0 {
            return None;
        }
        let c = normalize_stroke(pts);
        let phi = 0.5 * (-1.0 + 5f64.sqrt());
        let mut best: Option<(String, f64)> = None;
        for (name, t) in &self.templates {
            let (mut a, mut b) = (-15f64.to_radians(), 15f64.to_radians());
            let mut x1 = phi * a + (1.0 - phi) * b;
            let mut f1 = path_dist(&rotate(&c, x1), t);
            let mut x2 = (1.0 - phi) * a + phi * b;
            let mut f2 = path_dist(&rotate(&c, x2), t);
            while (b - a).abs() > 2f64.to_radians() {
                if f1 < f2 {
                    b = x2;
                    x2 = x1;
                    f2 = f1;
                    x1 = phi * a + (1.0 - phi) * b;
                    f1 = path_dist(&rotate(&c, x1), t);
                } else {
                    a = x1;
                    x1 = x2;
                    f1 = f2;
                    x2 = (1.0 - phi) * a + phi * b;
                    f2 = path_dist(&rotate(&c, x2), t);
                }
            }
            let d = f1.min(f2);
            let score = 1.0 - d / (0.5 * (2.0 * 250f64 * 250.0).sqrt());
            if best.as_ref().map(|(_, s)| score > *s).unwrap_or(true) {
                best = Some((name.clone(), score));
            }
        }
        best
    }
}

/// Exact rational (i128 numerator / denominator, reduced).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ratio {
    pub n: i128,
    pub d: i128,
}

fn gcd(a: i128, b: i128) -> i128 {
    if b == 0 {
        a.abs()
    } else {
        gcd(b, a % b)
    }
}

impl Ratio {
    pub fn new(n: i128, d: i128) -> Result<Self> {
        if d == 0 {
            return Err(bad("ratio: division by zero"));
        }
        let g = gcd(n, d).max(1);
        let s = if d < 0 { -1 } else { 1 };
        Ok(Self {
            n: s * n / g,
            d: s * d / g,
        })
    }
    fn op(self, o: Self, c: char) -> Result<Self> {
        let ov = || bad("ratio: overflow");
        match c {
            '+' => Self::new(
                self.n
                    .checked_mul(o.d)
                    .and_then(|a| o.n.checked_mul(self.d).and_then(|b| a.checked_add(b)))
                    .ok_or_else(ov)?,
                self.d.checked_mul(o.d).ok_or_else(ov)?,
            ),
            '-' => Self::new(
                self.n
                    .checked_mul(o.d)
                    .and_then(|a| o.n.checked_mul(self.d).and_then(|b| a.checked_sub(b)))
                    .ok_or_else(ov)?,
                self.d.checked_mul(o.d).ok_or_else(ov)?,
            ),
            '*' => Self::new(
                self.n.checked_mul(o.n).ok_or_else(ov)?,
                self.d.checked_mul(o.d).ok_or_else(ov)?,
            ),
            '/' => Self::new(
                self.n.checked_mul(o.d).ok_or_else(ov)?,
                self.d.checked_mul(o.n).ok_or_else(ov)?,
            ),
            _ => Err(bad("ratio: operator")),
        }
    }
}

/// A recognised handwritten equation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SketchEquation {
    pub symbols: String,
    pub latex: String,
    pub lhs: Ratio,
    pub rhs: Ratio,
    /// True when both sides are exactly equal.
    pub holds: bool,
}

/// Recognises each stroke (left to right, as written) with `rec`, builds `a op b op ... = c`,
/// renders LaTeX (`/` as `\frac`, `*` as `\times`) and checks it with exact rationals
/// (operator precedence: * and / before + and -).
pub fn sketch_to_equation(
    rec: &Unistroke,
    strokes: &[Vec<(f64, f64)>],
    min_score: f64,
) -> Result<SketchEquation> {
    if strokes.is_empty() || strokes.len() > 256 {
        return Err(bad("sketch: 1..256 strokes"));
    }
    let mut sym = String::new();
    for s in strokes {
        let (name, score) = rec
            .recognize(s)
            .ok_or_else(|| bad("sketch: empty stroke"))?;
        if score < min_score {
            return Err(bad(format!(
                "sketch: stroke not recognised (best {name} at {score:.2})"
            )));
        }
        sym.push_str(&name);
    }
    let (l, r) = sym.split_once('=').ok_or_else(|| bad("sketch: no '='"))?;
    let eval = |e: &str| -> Result<Ratio> {
        // Tokens: integers and operators.
        let mut toks: Vec<String> = Vec::new();
        for c in e.chars() {
            if c.is_ascii_digit()
                && toks
                    .last()
                    .map(|t| t.chars().all(|x| x.is_ascii_digit()))
                    .unwrap_or(false)
            {
                if let Some(t) = toks.last_mut() {
                    t.push(c)
                }
            } else {
                toks.push(c.to_string());
            }
        }
        let num = |t: &str| -> Result<Ratio> {
            Ratio::new(
                t.parse::<i128>()
                    .map_err(|_| bad("sketch: expected a number"))?,
                1,
            )
        };
        // First pass: * and /.
        let mut terms: Vec<(char, Ratio)> = Vec::new();
        let mut i = 0;
        let mut sign = '+';
        while i < toks.len() {
            let mut v = num(&toks[i])?;
            i += 1;
            while i + 1 < toks.len() && (toks[i] == "*" || toks[i] == "/") {
                v = v.op(num(&toks[i + 1])?, toks[i].chars().next().unwrap_or('*'))?;
                i += 2;
            }
            terms.push((sign, v));
            if i < toks.len() {
                sign = toks[i].chars().next().unwrap_or('+');
                if sign != '+' && sign != '-' {
                    return Err(bad("sketch: operator"));
                }
                i += 1;
            }
        }
        let mut acc = Ratio::new(0, 1)?;
        for (s, v) in terms {
            acc = acc.op(v, s)?;
        }
        Ok(acc)
    };
    let (lhs, rhs) = (eval(l)?, eval(r)?);
    let to_latex = |e: &str| -> String {
        let mut out = String::new();
        let parts: Vec<&str> = e.split_inclusive(['+', '-']).collect();
        for p in parts {
            let (body, op) = match p.chars().last() {
                Some(c @ ('+' | '-')) => (&p[..p.len() - 1], Some(c)),
                _ => (p, None),
            };
            let mut t = body.replace('*', " \\times ");
            if let Some((a, b)) = t.split_once('/') {
                t = format!("\\frac{{{a}}}{{{b}}}");
            }
            out.push_str(&t);
            if let Some(o) = op {
                out.push_str(&format!(" {o} "));
            }
        }
        out
    };
    let latex = format!("{} = {}", to_latex(l), to_latex(r));
    Ok(SketchEquation {
        symbols: sym,
        latex,
        lhs,
        rhs,
        holds: lhs == rhs,
    })
}

// =============================================================================
// CAP-473 Accessible output: ARIA tree, spoken summary, sonification
// =============================================================================

/// One node of an ARIA semantic tree.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AriaNode {
    pub role: String,
    pub label: String,
    pub children: Vec<AriaNode>,
}

/// ARIA tree + spoken summary for a heatmap (rows x cols of values, with row / column names).
pub fn heatmap_accessibility(
    title: &str,
    rows: &[String],
    cols: &[String],
    v: &[Vec<f64>],
) -> Result<(AriaNode, String)> {
    if rows.len() != v.len()
        || v.iter().any(|r| r.len() != cols.len())
        || rows.is_empty()
        || cols.is_empty()
        || rows.len() * cols.len() > 100_000
    {
        return Err(bad("a11y: heatmap shape"));
    }
    let mut grid = AriaNode {
        role: "grid".into(),
        label: title.chars().take(120).collect(),
        children: Vec::new(),
    };
    grid.children.push(AriaNode {
        role: "row".into(),
        label: "header".into(),
        children: cols
            .iter()
            .map(|c| AriaNode {
                role: "columnheader".into(),
                label: c.clone(),
                children: vec![],
            })
            .collect(),
    });
    let mut max = (f64::MIN, 0, 0);
    let mut min = (f64::MAX, 0, 0);
    for (i, r) in v.iter().enumerate() {
        let mut row = AriaNode {
            role: "row".into(),
            label: rows[i].clone(),
            children: vec![AriaNode {
                role: "rowheader".into(),
                label: rows[i].clone(),
                children: vec![],
            }],
        };
        for (j, x) in r.iter().enumerate() {
            if !x.is_finite() {
                return Err(bad("a11y: non-finite value"));
            }
            if *x > max.0 {
                max = (*x, i, j);
            }
            if *x < min.0 {
                min = (*x, i, j);
            }
            row.children.push(AriaNode {
                role: "gridcell".into(),
                label: format!("{}, {}: {}", rows[i], cols[j], fmt_num(*x)),
                children: vec![],
            });
        }
        grid.children.push(row);
    }
    let summary = format!(
        "{}: {} rows by {} columns. Highest {} at {}, {}. Lowest {} at {}, {}.",
        grid.label,
        rows.len(),
        cols.len(),
        fmt_num(max.0),
        rows[max.1],
        cols[max.2],
        fmt_num(min.0),
        rows[min.1],
        cols[min.2]
    );
    Ok((grid, summary))
}

fn fmt_num(x: f64) -> String {
    if x.fract() == 0.0 && x.abs() < 1e15 {
        format!("{}", x as i64)
    } else {
        format!("{x:.2}")
    }
}

/// ARIA tree + spoken summary for a directed graph (e.g. a swarm graph): nodes as a list with
/// their out-edges, plus counts, the most-connected node and nodes with no edges.
pub fn graph_accessibility(
    title: &str,
    nodes: &[String],
    edges: &[(usize, usize)],
) -> Result<(AriaNode, String)> {
    if nodes.is_empty()
        || nodes.len() > 10_000
        || edges
            .iter()
            .any(|(a, b)| *a >= nodes.len() || *b >= nodes.len())
    {
        return Err(bad("a11y: graph shape"));
    }
    let mut deg = vec![0usize; nodes.len()];
    for (a, b) in edges {
        deg[*a] += 1;
        deg[*b] += 1;
    }
    let mut tree = AriaNode {
        role: "tree".into(),
        label: title.chars().take(120).collect(),
        children: vec![],
    };
    for (i, n) in nodes.iter().enumerate() {
        let outs: Vec<AriaNode> = edges
            .iter()
            .filter(|(a, _)| *a == i)
            .map(|(_, b)| AriaNode {
                role: "treeitem".into(),
                label: format!("links to {}", nodes[*b]),
                children: vec![],
            })
            .collect();
        tree.children.push(AriaNode {
            role: "treeitem".into(),
            label: format!("{n}, {} connections", deg[i]),
            children: outs,
        });
    }
    let hub = (0..nodes.len())
        .max_by_key(|i| (deg[*i], std::cmp::Reverse(*i)))
        .unwrap_or(0);
    let isolated: Vec<&str> = (0..nodes.len())
        .filter(|i| deg[*i] == 0)
        .map(|i| nodes[i].as_str())
        .collect();
    let summary = format!(
        "{}: {} nodes, {} links. Most connected: {} with {}. {}",
        tree.label,
        nodes.len(),
        edges.len(),
        nodes[hub],
        deg[hub],
        if isolated.is_empty() {
            "No isolated nodes.".to_string()
        } else {
            format!("Isolated: {}.", isolated.join(", "))
        }
    );
    Ok((tree, summary))
}

/// Renders an ARIA tree as HTML (`role` + `aria-label` on nested elements). Labels are escaped,
/// so a node name such as `<script>` cannot inject markup (CWE-79).
pub fn aria_to_html(node: &AriaNode) -> String {
    fn go(n: &AriaNode, depth: usize, out: &mut String) {
        if depth > 64 {
            return;
        }
        out.push_str(&format!(
            "<div role=\"{}\" aria-label=\"{}\">",
            escape_env(&n.role),
            escape_env(&n.label)
        ));
        for c in &n.children {
            go(c, depth + 1, out);
        }
        out.push_str("</div>");
    }
    let mut s = String::new();
    go(node, 0, &mut s);
    s
}

/// Sonifies a series: each value becomes a 120 ms tone, low values low pitch (220 Hz) and high
/// values high pitch (880 Hz), 16-bit PCM mono. Returns the samples and each tone's frequency.
pub fn sonify(series: &[f64], sample_rate: u32) -> Result<(Vec<i16>, Vec<f64>)> {
    if series.is_empty()
        || series.len() > 10_000
        || !(8_000..=48_000).contains(&sample_rate)
        || series.iter().any(|x| !x.is_finite())
    {
        return Err(bad("sonify: bad series"));
    }
    let (lo, hi) = series
        .iter()
        .fold((f64::MAX, f64::MIN), |a, x| (a.0.min(*x), a.1.max(*x)));
    let span = (hi - lo).max(1e-12);
    let per = (sample_rate as usize * 120) / 1000;
    let mut pcm = Vec::with_capacity(per * series.len());
    let mut freqs = Vec::new();
    for x in series {
        let f = 220.0 * 4f64.powf((x - lo) / span);
        freqs.push(f);
        for k in 0..per {
            pcm.push(
                ((2.0 * std::f64::consts::PI * f * k as f64 / sample_rate as f64).sin()
                    * 0.4
                    * 32767.0) as i16,
            );
        }
    }
    Ok((pcm, freqs))
}

/// Dominant frequency of a PCM block by a coarse DFT scan (used to check sonification).
pub fn dominant_freq(pcm: &[i16], sample_rate: u32, lo: f64, hi: f64) -> f64 {
    let mut best = (0.0, lo);
    let mut f = lo;
    while f <= hi {
        let (mut re, mut im) = (0.0, 0.0);
        for (k, s) in pcm.iter().enumerate() {
            let a = 2.0 * std::f64::consts::PI * f * k as f64 / sample_rate as f64;
            re += *s as f64 * a.cos();
            im += *s as f64 * a.sin();
        }
        let p = re * re + im * im;
        if p > best.0 {
            best = (p, f);
        }
        f += 2.0;
    }
    best.1
}

// =============================================================================
// CAP-477 Cursor trajectory prediction + snap-to-node completion
// =============================================================================

/// Constant-acceleration predictor over the last samples of a pointer stream.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrajectoryPredictor {
    /// (t_ms, x, y), newest last; at most 64 kept.
    pub samples: VecDeque<(f64, f64, f64)>,
}

impl TrajectoryPredictor {
    pub fn push(&mut self, t_ms: f64, x: f64, y: f64) -> Result<()> {
        if !(t_ms.is_finite() && x.is_finite() && y.is_finite())
            || self.samples.back().map(|s| t_ms <= s.0).unwrap_or(false)
        {
            return Err(bad("trajectory: samples must be finite and time-ordered"));
        }
        self.samples.push_back((t_ms, x, y));
        if self.samples.len() > 64 {
            self.samples.pop_front();
        }
        Ok(())
    }
    /// Position predicted `ahead_ms` after the newest sample (least-squares quadratic fit over
    /// the last 6 samples, per axis).
    pub fn predict(&self, ahead_ms: f64) -> Option<(f64, f64)> {
        let n = self.samples.len().min(6);
        if n < 3 {
            return None;
        }
        let s: Vec<&(f64, f64, f64)> = self.samples.iter().skip(self.samples.len() - n).collect();
        let t0 = s[n - 1].0;
        let fit = |sel: &dyn Fn(&(f64, f64, f64)) -> f64| -> Option<f64> {
            // Solve normal equations for y = a + b t + c t^2 (t relative to the newest).
            let mut m = [[0f64; 4]; 3];
            for p in &s {
                let t = p.0 - t0;
                let row = [1.0, t, t * t];
                for i in 0..3 {
                    for j in 0..3 {
                        m[i][j] += row[i] * row[j];
                    }
                    m[i][3] += row[i] * sel(p);
                }
            }
            for c in 0..3 {
                let piv = (c..3).max_by(|a, b| m[*a][c].abs().total_cmp(&m[*b][c].abs()))?;
                m.swap(c, piv);
                if m[c][c].abs() < 1e-12 {
                    return None;
                }
                for r in 0..3 {
                    if r != c {
                        let f = m[r][c] / m[c][c];
                        for k in 0..4 {
                            m[r][k] -= f * m[c][k];
                        }
                    }
                }
            }
            let (a, b, c) = (m[0][3] / m[0][0], m[1][3] / m[1][1], m[2][3] / m[2][2]);
            let t = ahead_ms;
            Some(a + b * t + c * t * t)
        };
        Some((fit(&|p| p.1)?, fit(&|p| p.2)?))
    }
    /// Which node box the stroke is heading to: the box containing the prediction `ahead_ms`
    /// out, else the box whose centre is nearest along the motion direction (within 60 deg).
    pub fn snap_target(&self, boxes: &[Rect], ahead_ms: f64) -> Option<usize> {
        let (px, py) = self.predict(ahead_ms)?;
        if let Some(i) = boxes
            .iter()
            .position(|b| b.contains(px.max(0.0) as u32, py.max(0.0) as u32))
        {
            return Some(i);
        }
        let last = self.samples.back()?;
        let (dx, dy) = (px - last.1, py - last.2);
        let dn = (dx * dx + dy * dy).sqrt();
        if dn < 1e-6 {
            return None;
        }
        boxes
            .iter()
            .enumerate()
            .filter_map(|(i, b)| {
                let (cx, cy) = (
                    b.x as f64 + b.w as f64 / 2.0 - last.1,
                    b.y as f64 + b.h as f64 / 2.0 - last.2,
                );
                let d = (cx * cx + cy * cy).sqrt();
                let cos = (cx * dx + cy * dy) / (d * dn).max(1e-9);
                (cos > 0.5).then_some((i, d))
            })
            .min_by(|a, b| a.1.total_cmp(&b.1))
            .map(|(i, _)| i)
    }
}

// =============================================================================
// CAP-480 Universal 512-D anchor subspace across modalities
// =============================================================================

/// Splits identifiers and words into lower-case concept tokens: `userEmail`, `user_email` and
/// "User email" all give ["user", "email"]. Short noise tokens and SQL / code keywords are dropped.
pub fn concept_tokens(text: &str) -> Vec<String> {
    const STOP: [&str; 40] = [
        "the",
        "a",
        "an",
        "and",
        "or",
        "of",
        "to",
        "in",
        "is",
        "for",
        "on",
        "with",
        "create",
        "table",
        "text",
        "integer",
        "not",
        "null",
        "primary",
        "key",
        "varchar",
        "const",
        "let",
        "fn",
        "pub",
        "string",
        "number",
        "export",
        "function",
        "return",
        "type",
        "interface",
        "z",
        "object",
        "min",
        "max",
        "true",
        "false",
        "if",
        "else",
    ];
    let mut out = Vec::new();
    for raw in text.split(|c: char| !c.is_alphanumeric()) {
        let mut cur = String::new();
        let chars: Vec<char> = raw.chars().collect();
        for (i, c) in chars.iter().enumerate() {
            if c.is_uppercase() && i > 0 && chars[i - 1].is_lowercase() && !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            cur.extend(c.to_lowercase());
        }
        if !cur.is_empty() {
            out.push(cur);
        }
    }
    out.into_iter()
        .filter(|t| {
            t.len() > 1 && !t.chars().all(|c| c.is_ascii_digit()) && !STOP.contains(&t.as_str())
        })
        .map(|t| t.trim_end_matches('s').to_string())
        .filter(|t| t.len() > 1)
        .take(10_000)
        .collect()
}

/// Projects concept tokens into the shared 512-D anchor subspace: every unique token gets its
/// own pseudo-random +-1 direction (512 signs expanded from SHA-256(token || block)), the
/// directions are summed and the result is L2-normalised. Random 512-D sign vectors are close to
/// orthogonal, so the cosine of two anchors tracks the share of concepts they have in common
/// (no hash-bucket collisions). The same concepts land on the same anchor whatever modality
/// they came from.
pub fn anchor_from_tokens(tokens: &[String]) -> Vec<f32> {
    let mut v = vec![0f32; 512];
    let uniq: BTreeSet<&String> = tokens.iter().collect();
    for t in uniq {
        // Two SHA-256 blocks = 512 sign bits = one direction.
        for block in 0u8..2 {
            let mut h = Sha256::new();
            h.update(t.as_bytes());
            h.update([0u8, block]);
            for (k, byte) in h.finalize().iter().enumerate() {
                for bit in 0..8usize {
                    v[block as usize * 256 + k * 8 + bit] +=
                        if byte >> bit & 1 == 1 { 1.0 } else { -1.0 };
                }
            }
        }
    }
    let n = v.iter().map(|a| a * a).sum::<f32>().sqrt().max(1e-9);
    v.iter_mut().for_each(|a| *a /= n);
    v
}

/// Modality front-ends: text / code / SQL use `concept_tokens` on their text; an image ROI is
/// read with the bitmap-font reader first; audio carries DTMF digits decoded with Goertzel
/// filters and mapped through a caller-supplied digit-code book (e.g. "36245" -> "email").
pub fn anchor_image_roi(frame: &Frame, roi: Rect) -> Vec<f32> {
    let text: String = read_text(frame, roi)
        .into_iter()
        .map(|l| l.text)
        .collect::<Vec<_>>()
        .join(" ");
    anchor_from_tokens(&concept_tokens(&text))
}

/// Decodes DTMF digits from 8 kHz+ PCM, one digit per `tone_ms` block (silence blocks skipped).
pub fn decode_dtmf(pcm: &[i16], sample_rate: u32, tone_ms: u32) -> String {
    const LOW: [f64; 4] = [697.0, 770.0, 852.0, 941.0];
    const HIGH: [f64; 3] = [1209.0, 1336.0, 1477.0];
    const KEYS: [[char; 3]; 4] = [
        ['1', '2', '3'],
        ['4', '5', '6'],
        ['7', '8', '9'],
        ['*', '0', '#'],
    ];
    let n = (sample_rate as usize * tone_ms as usize / 1000).max(1);
    let goertzel = |blk: &[i16], f: f64| -> f64 {
        let k = 2.0 * (2.0 * std::f64::consts::PI * f / sample_rate as f64).cos();
        let (mut s1, mut s2) = (0.0, 0.0);
        for x in blk {
            let s = *x as f64 + k * s1 - s2;
            s2 = s1;
            s1 = s;
        }
        s1 * s1 + s2 * s2 - k * s1 * s2
    };
    let mut out = String::new();
    for blk in pcm.chunks(n).take(100_000) {
        let energy: f64 = blk.iter().map(|x| (*x as f64).powi(2)).sum::<f64>() / blk.len() as f64;
        if energy < 1e5 {
            continue;
        }
        let lo = (0..4)
            .max_by(|a, b| goertzel(blk, LOW[*a]).total_cmp(&goertzel(blk, LOW[*b])))
            .unwrap_or(0);
        let hi = (0..3)
            .max_by(|a, b| goertzel(blk, HIGH[*a]).total_cmp(&goertzel(blk, HIGH[*b])))
            .unwrap_or(0);
        out.push(KEYS[lo][hi]);
    }
    out
}

/// Generates DTMF PCM for `digits` (`tone_ms` tone + `tone_ms` silence each).
pub fn dtmf_pcm(digits: &str, sample_rate: u32, tone_ms: u32) -> Vec<i16> {
    let map: BTreeMap<char, (f64, f64)> = [
        ('1', (697.0, 1209.0)),
        ('2', (697.0, 1336.0)),
        ('3', (697.0, 1477.0)),
        ('4', (770.0, 1209.0)),
        ('5', (770.0, 1336.0)),
        ('6', (770.0, 1477.0)),
        ('7', (852.0, 1209.0)),
        ('8', (852.0, 1336.0)),
        ('9', (852.0, 1477.0)),
        ('*', (941.0, 1209.0)),
        ('0', (941.0, 1336.0)),
        ('#', (941.0, 1477.0)),
    ]
    .into_iter()
    .collect();
    let n = sample_rate as usize * tone_ms as usize / 1000;
    let mut v = Vec::new();
    for d in digits.chars().take(10_000) {
        if let Some((a, b)) = map.get(&d) {
            for k in 0..n {
                let t = k as f64 / sample_rate as f64;
                v.push(
                    (((2.0 * std::f64::consts::PI * a * t).sin()
                        + (2.0 * std::f64::consts::PI * b * t).sin())
                        * 0.4
                        * 32767.0
                        / 2.0) as i16,
                );
            }
            v.extend(std::iter::repeat_n(0i16, n));
        }
    }
    v
}

/// Cosine similarity of two anchors (both unit length).
pub fn anchor_similarity(a: &[f32], b: &[f32]) -> f32 {
    a.iter().zip(b).map(|(x, y)| x * y).sum()
}

/// Component helper re-exported for callers that need connected regions of an ink mask.
pub fn ink_components(frame: &Frame, r: Rect, max: usize) -> Vec<Vec<(u32, u32)>> {
    let (m, w, h) = ink_mask(frame, r);
    components(&m, w, h, max)
}
