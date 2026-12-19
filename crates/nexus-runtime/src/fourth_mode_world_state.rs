// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_world_state.rs
// @security NIST SP 800-53 SI-10 / SI-7 / SC-4 / AC-3 / AC-4 / AU-10, NIST SSDF PW.5,
//           OWASP ASVS L2 V5.1 / V12, CWE-20 / CWE-125 / CWE-190 / CWE-200 / CWE-400 / CWE-770
// Purpose: Fourth Model Mode Domain XII "multimodal world state" pixel, audio and timeline
//          primitives (thread "Build fourth-mode world state and software agents",
//          2026-12-07). OPT-IN: nothing in the default runtime path calls this module.
//          It builds, at unit scale, the deterministic parts of these encyclopedia rows:
//            CAP-442 foveated ROI slicing (`art_<hash12>#bbox(x,y,w,h)`, `<VISION_ROI ...>`)
//            CAP-443 `<OBSERVATION_GAP>` envelope + certainty decay (extends fourth_mode_domains)
//            CAP-444 DOM / accessibility-tree / pixel co-coordinate grounding on [0,1000]^2
//            CAP-445 16x16 macroblock XOR delta frames
//            CAP-447 SSIM visual diff with anomalous bounding boxes
//            CAP-449 20 ms voice-activity barge-in detector
//            CAP-450 ternary dilated causal conv + SSM anomaly encoder, magnitude spectrogram
//            CAP-452 window allow-list privacy masking before ingestion
//            CAP-455 SVG subset raster loopback with overlap / off-canvas / contrast repair
//            CAP-460 one monotonic nanosecond timeline for logs, metrics, packets and frames
//            CAP-462 adaptive resolution pyramid (128 / 512 / 2048)
//            CAP-466 cross-modal contradiction (log says pass, screen is blank)
//            CAP-468 surprise keyframe archive with SHA-256 dedupe + 512-D anchors
//            CAP-471 multi-monitor display topology with DPI scaling
//            CAP-472 shared `pts_us` audio/video stamping and drift
//            CAP-479 golden UI snapshot + generated assertion suite
//          What is NOT here: any neural vision model, OCR, GPU texture sharing, OS sensor
//          permission prompts or desktop UI. Rows that need those stay unticked.
// Inputs:  frames (RGB8), PCM samples, UI node lists, SVG text, tags from model output.
//          All of it is UNTRUSTED.
// Outputs: crops, deltas, masks, verdicts, archives (in memory).
// Security controls:
//   - CWE-190 / CWE-770: every frame size goes through `checked_mul` and a pixel cap
//     (MAX_FRAME_PIXELS); every list and text input has a byte or count cap.
//   - CWE-125: every crop, tile and mask rectangle is clamped to the frame.
//   - CWE-200 / AC-4: privacy masking is default-deny; pixels outside an allowed window and
//     inside a password field are zeroed before anything else can read the frame.
//   - CWE-20: tag parsers are hand-written, anchored, bounded (no regex backtracking).
// Dependencies: sha2/hex (content ids), serde. No new crates.
// =============================================================================

use crate::error::{Result, RuntimeError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}

/// Largest frame accepted anywhere in this module: 8192 x 8192 pixels (CWE-770).
pub const MAX_FRAME_PIXELS: usize = 8192 * 8192;

// =============================================================================
// Frames
// =============================================================================

/// An RGB8 frame, row-major, 3 bytes per pixel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Frame {
    pub width: u32,
    pub height: u32,
    pub rgb: Vec<u8>,
}

/// An axis-aligned rectangle in pixels: x, y, width, height.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

impl Rect {
    pub fn new(x: u32, y: u32, w: u32, h: u32) -> Self {
        Self { x, y, w, h }
    }
    /// Right edge (exclusive), saturating.
    pub fn x2(&self) -> u32 {
        self.x.saturating_add(self.w)
    }
    /// Bottom edge (exclusive), saturating.
    pub fn y2(&self) -> u32 {
        self.y.saturating_add(self.h)
    }
    pub fn area(&self) -> u64 {
        self.w as u64 * self.h as u64
    }
    pub fn contains(&self, px: u32, py: u32) -> bool {
        px >= self.x && px < self.x2() && py >= self.y && py < self.y2()
    }
    pub fn intersect(&self, o: &Rect) -> Option<Rect> {
        let x = self.x.max(o.x);
        let y = self.y.max(o.y);
        let x2 = self.x2().min(o.x2());
        let y2 = self.y2().min(o.y2());
        (x2 > x && y2 > y).then(|| Rect::new(x, y, x2 - x, y2 - y))
    }
    pub fn union(&self, o: &Rect) -> Rect {
        let x = self.x.min(o.x);
        let y = self.y.min(o.y);
        Rect::new(x, y, self.x2().max(o.x2()) - x, self.y2().max(o.y2()) - y)
    }
    /// Intersection over union in [0, 1].
    pub fn iou(&self, o: &Rect) -> f64 {
        let i = self.intersect(o).map(|r| r.area()).unwrap_or(0) as f64;
        let u = self.area() as f64 + o.area() as f64 - i;
        if u <= 0.0 {
            0.0
        } else {
            i / u
        }
    }
}

impl Frame {
    /// Creates a frame filled with one colour.
    ///
    /// # Errors
    /// `InvalidInput` when a side is zero or the pixel count is over [`MAX_FRAME_PIXELS`].
    ///
    /// # Security
    /// `checked_mul` on every size (CWE-190) and a pixel cap (CWE-770).
    pub fn filled(width: u32, height: u32, rgb: [u8; 3]) -> Result<Self> {
        let n = Self::pixel_count(width, height)?;
        let mut v = Vec::with_capacity(n * 3);
        for _ in 0..n {
            v.extend_from_slice(&rgb);
        }
        Ok(Self {
            width,
            height,
            rgb: v,
        })
    }

    /// Wraps raw RGB bytes after checking the length matches the dimensions (CWE-20).
    pub fn from_rgb(width: u32, height: u32, rgb: Vec<u8>) -> Result<Self> {
        let n = Self::pixel_count(width, height)?;
        if rgb.len() != n * 3 {
            return Err(bad("frame: byte length does not match width x height x 3"));
        }
        Ok(Self { width, height, rgb })
    }

    fn pixel_count(width: u32, height: u32) -> Result<usize> {
        // SECURITY: overflow-checked size arithmetic and a hard cap (CWE-190, CWE-770).
        let n = (width as usize)
            .checked_mul(height as usize)
            .ok_or_else(|| bad("frame: size overflow"))?;
        if n == 0 || n > MAX_FRAME_PIXELS {
            return Err(bad("frame: empty or larger than 8192x8192"));
        }
        Ok(n)
    }

    /// Clamps a rectangle to the frame; `None` when nothing is left.
    pub fn clamp(&self, r: Rect) -> Option<Rect> {
        r.intersect(&Rect::new(0, 0, self.width, self.height))
    }

    pub fn get(&self, x: u32, y: u32) -> [u8; 3] {
        let i = (y as usize * self.width as usize + x as usize) * 3;
        [self.rgb[i], self.rgb[i + 1], self.rgb[i + 2]]
    }

    pub fn set(&mut self, x: u32, y: u32, c: [u8; 3]) {
        if x < self.width && y < self.height {
            let i = (y as usize * self.width as usize + x as usize) * 3;
            self.rgb[i..i + 3].copy_from_slice(&c);
        }
    }

    /// Fills a rectangle (clamped to the frame).
    pub fn fill_rect(&mut self, r: Rect, c: [u8; 3]) {
        if let Some(r) = self.clamp(r) {
            for y in r.y..r.y2() {
                for x in r.x..r.x2() {
                    self.set(x, y, c);
                }
            }
        }
    }

    /// BT.601 luma of every pixel, as f32 in [0, 255].
    pub fn luma(&self) -> Vec<f32> {
        self.rgb
            .as_chunks::<3>()
            .0
            .iter()
            .map(|p| 0.299 * p[0] as f32 + 0.587 * p[1] as f32 + 0.114 * p[2] as f32)
            .collect()
    }

    /// SHA-256 of width, height and pixels: the frame's content id.
    pub fn sha256_hex(&self) -> String {
        let mut h = Sha256::new();
        h.update(self.width.to_le_bytes());
        h.update(self.height.to_le_bytes());
        h.update(&self.rgb);
        hex::encode(h.finalize())
    }

    /// Airlock artifact id `art_<first 12 hex of SHA-256>`.
    pub fn artifact_id(&self) -> String {
        format!("art_{}", &self.sha256_hex()[..12])
    }

    /// Copies a clamped crop at native resolution.
    pub fn crop(&self, r: Rect) -> Result<Frame> {
        let r = self
            .clamp(r)
            .ok_or_else(|| bad("crop: rectangle outside the frame"))?;
        let mut out = Vec::with_capacity(r.area() as usize * 3);
        for y in r.y..r.y2() {
            let start = (y as usize * self.width as usize + r.x as usize) * 3;
            out.extend_from_slice(&self.rgb[start..start + r.w as usize * 3]);
        }
        Frame::from_rgb(r.w, r.h, out)
    }

    /// Box-filter downscale so the longer side is at most `max_side` (aspect kept).
    pub fn downscale(&self, max_side: u32) -> Result<Frame> {
        let max_side = max_side.max(1);
        let long = self.width.max(self.height);
        if long <= max_side {
            return Ok(self.clone());
        }
        let nw = ((self.width as u64 * max_side as u64) / long as u64).max(1) as u32;
        let nh = ((self.height as u64 * max_side as u64) / long as u64).max(1) as u32;
        let mut out = Vec::with_capacity(nw as usize * nh as usize * 3);
        for oy in 0..nh {
            let y0 = (oy as u64 * self.height as u64 / nh as u64) as u32;
            let y1 = (((oy + 1) as u64 * self.height as u64 / nh as u64) as u32).max(y0 + 1);
            for ox in 0..nw {
                let x0 = (ox as u64 * self.width as u64 / nw as u64) as u32;
                let x1 = (((ox + 1) as u64 * self.width as u64 / nw as u64) as u32).max(x0 + 1);
                let mut acc = [0u64; 3];
                for y in y0..y1 {
                    for x in x0..x1 {
                        let p = self.get(x, y);
                        for c in 0..3 {
                            acc[c] += p[c] as u64;
                        }
                    }
                }
                let n = ((y1 - y0) as u64 * (x1 - x0) as u64).max(1);
                out.extend(acc.iter().map(|a| (a / n) as u8));
            }
        }
        Frame::from_rgb(nw, nh, out)
    }
}

/// Number of `patch x patch` vision tokens needed to encode a `w x h` image.
pub fn patch_tokens(w: u32, h: u32, patch: u32) -> u64 {
    let p = patch.max(1) as u64;
    (w as u64).div_ceil(p) * (h as u64).div_ceil(p)
}

// =============================================================================
// CAP-442 Foveated ROI slicing
// =============================================================================

/// A parsed `<VISION_ROI artifact="art_<12hex>" bbox=[x,y,w,h] zoom=Nx>` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VisionRoiRequest {
    pub artifact: String,
    pub bbox: Rect,
    pub zoom: u32,
}

fn parse_artifact_id(s: &str) -> Result<String> {
    let ok = s.len() == 16
        && s.starts_with("art_")
        && s[4..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
    if !ok {
        return Err(bad("roi: artifact id must be art_ + 12 lowercase hex"));
    }
    Ok(s.to_string())
}

fn parse_u32_list(s: &str, n: usize) -> Result<Vec<u32>> {
    let v: Vec<u32> = s
        .split(',')
        .map(|p| p.trim().parse::<u32>().map_err(|_| bad("roi: bad number")))
        .collect::<Result<_>>()?;
    if v.len() != n {
        return Err(bad("roi: wrong number of values"));
    }
    Ok(v)
}

/// Parses a `<VISION_ROI ...>` tag emitted by a model.
///
/// # Security
/// The tag is model output (UNTRUSTED): length-capped at 256 bytes, exact attribute order,
/// allow-listed zoom values {1,2,4,8}, no regex (CWE-20, CWE-1333).
pub fn parse_vision_roi_tag(tag: &str) -> Result<VisionRoiRequest> {
    if tag.len() > 256 {
        return Err(bad("roi: tag too long"));
    }
    let body = tag
        .strip_prefix("<VISION_ROI artifact=\"")
        .and_then(|s| s.strip_suffix('>'))
        .ok_or_else(|| bad("roi: not a VISION_ROI tag"))?;
    let (artifact, rest) = body
        .split_once('"')
        .ok_or_else(|| bad("roi: unterminated artifact"))?;
    let rest = rest
        .strip_prefix(" bbox=[")
        .ok_or_else(|| bad("roi: missing bbox"))?;
    let (nums, rest) = rest
        .split_once(']')
        .ok_or_else(|| bad("roi: unterminated bbox"))?;
    let v = parse_u32_list(nums, 4)?;
    let zoom = match rest.strip_prefix(" zoom=") {
        None if rest.is_empty() => 1,
        Some(z) => z
            .strip_suffix('x')
            .and_then(|n| n.parse::<u32>().ok())
            .filter(|z| matches!(z, 1 | 2 | 4 | 8))
            .ok_or_else(|| bad("roi: zoom must be 1x, 2x, 4x or 8x"))?,
        None => return Err(bad("roi: trailing text")),
    };
    if v[2] == 0 || v[3] == 0 {
        return Err(bad("roi: empty bbox"));
    }
    Ok(VisionRoiRequest {
        artifact: parse_artifact_id(artifact)?,
        bbox: Rect::new(v[0], v[1], v[2], v[3]),
        zoom,
    })
}

/// Formats the Airlock ROI reference `art_<hash12>#bbox(x,y,w,h)`.
pub fn roi_reference(artifact: &str, r: Rect) -> String {
    format!("{artifact}#bbox({},{},{},{})", r.x, r.y, r.w, r.h)
}

/// Parses `art_<hash12>#bbox(x,y,w,h)` (bounded, CWE-20).
pub fn parse_roi_reference(s: &str) -> Result<(String, Rect)> {
    if s.len() > 96 {
        return Err(bad("roi ref: too long"));
    }
    let (a, b) = s
        .split_once("#bbox(")
        .ok_or_else(|| bad("roi ref: missing #bbox("))?;
    let nums = b
        .strip_suffix(')')
        .ok_or_else(|| bad("roi ref: missing )"))?;
    let v = parse_u32_list(nums, 4)?;
    Ok((parse_artifact_id(a)?, Rect::new(v[0], v[1], v[2], v[3])))
}

/// The two-pass foveated encoding plan for one frame and one ROI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FoveatedPlan {
    pub thumbnail: Frame,
    pub roi: Frame,
    pub roi_ref: String,
    pub thumbnail_tokens: u64,
    pub roi_tokens: u64,
    pub full_frame_tokens: u64,
    /// 1 - (thumbnail + roi) / full, in [0, 1].
    pub token_savings: f64,
}

/// Builds the plan: a global thumbnail whose longer side is `thumb_side` pixels, then the
/// ROI crop at native resolution. `patch` is the vision patch size in pixels.
///
/// # Errors
/// `InvalidInput` when the request names another artifact or the box is outside the frame.
///
/// # Security
/// The ROI comes from model output: the artifact id must match this frame's content id
/// (no cross-artifact reads, AC-4) and the box is clamped (CWE-125).
pub fn foveated_plan(
    frame: &Frame,
    req: &VisionRoiRequest,
    thumb_side: u32,
    patch: u32,
) -> Result<FoveatedPlan> {
    if req.artifact != frame.artifact_id() {
        return Err(bad("roi: request names a different artifact"));
    }
    let thumbnail = frame.downscale(thumb_side)?;
    let roi_box = frame
        .clamp(req.bbox)
        .ok_or_else(|| bad("roi: bbox outside the frame"))?;
    let roi = frame.crop(roi_box)?;
    let thumbnail_tokens = patch_tokens(thumbnail.width, thumbnail.height, patch);
    let roi_tokens = patch_tokens(roi.width, roi.height, patch);
    let full_frame_tokens = patch_tokens(frame.width, frame.height, patch);
    let token_savings =
        1.0 - (thumbnail_tokens + roi_tokens) as f64 / full_frame_tokens.max(1) as f64;
    Ok(FoveatedPlan {
        roi_ref: roi_reference(&req.artifact, roi_box),
        thumbnail,
        roi,
        thumbnail_tokens,
        roi_tokens,
        full_frame_tokens,
        token_savings: token_savings.max(0.0),
    })
}

// =============================================================================
// CAP-443 <OBSERVATION_GAP> envelope and world-state certainty
// =============================================================================

/// One observation gap: the sensor was blind for `duration_ms`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationGap {
    pub duration_ms: u64,
    /// Allow-listed reason (see [`ObservationGap::new`]).
    pub reason: String,
}

/// Reasons a gap may carry; anything else is refused (CWE-20).
pub const OBSERVATION_GAP_REASONS: [&str; 5] = [
    "frames_dropped",
    "capture_paused",
    "log_truncated",
    "sensor_offline",
    "network_loss",
];

impl ObservationGap {
    pub fn new(duration_ms: u64, reason: &str) -> Result<Self> {
        if !OBSERVATION_GAP_REASONS.contains(&reason) {
            return Err(bad("observation gap: unknown reason"));
        }
        // SECURITY: one day cap keeps the decay arithmetic finite (CWE-190).
        if duration_ms == 0 || duration_ms > 86_400_000 {
            return Err(bad("observation gap: duration must be 1 ms .. 24 h"));
        }
        Ok(Self {
            duration_ms,
            reason: reason.to_string(),
        })
    }
    /// The envelope injected into the event stream.
    pub fn envelope(&self) -> String {
        format!(
            "<OBSERVATION_GAP duration_ms={} reason={}>",
            self.duration_ms, self.reason
        )
    }
    /// Parses an envelope produced by [`Self::envelope`] (strict, bounded).
    pub fn parse(tag: &str) -> Result<Self> {
        if tag.len() > 96 {
            return Err(bad("observation gap: tag too long"));
        }
        let body = tag
            .strip_prefix("<OBSERVATION_GAP duration_ms=")
            .and_then(|s| s.strip_suffix('>'))
            .ok_or_else(|| bad("observation gap: not an envelope"))?;
        let (d, r) = body
            .split_once(" reason=")
            .ok_or_else(|| bad("observation gap: missing reason"))?;
        Self::new(
            d.parse()
                .map_err(|_| bad("observation gap: bad duration"))?,
            r,
        )
    }
}

/// A visual binding (e.g. "submit button at (x,y)") with a certainty that decays over gaps.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VisualBinding {
    pub key: String,
    pub certainty: f64,
    /// Decay rate per second; volatile UI elements decay faster.
    pub decay_per_s: f64,
}

/// World state that tracks bindings, applies gaps and says when a fresh frame is required.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct WorldState {
    pub bindings: BTreeMap<String, VisualBinding>,
    pub gaps: Vec<ObservationGap>,
    /// Certainty below which an action needs a fresh observation.
    pub act_threshold: f64,
}

impl WorldState {
    pub fn new(act_threshold: f64) -> Self {
        Self {
            act_threshold: act_threshold.clamp(0.0, 1.0),
            ..Default::default()
        }
    }
    /// Records a fresh observation (certainty back to 1.0). Bounded to 4096 bindings.
    pub fn observe(&mut self, key: &str, decay_per_s: f64) -> Result<()> {
        if self.bindings.len() >= 4096 && !self.bindings.contains_key(key) {
            return Err(bad("world state: too many bindings"));
        }
        self.bindings.insert(
            key.into(),
            VisualBinding {
                key: key.into(),
                certainty: 1.0,
                decay_per_s: decay_per_s.abs(),
            },
        );
        Ok(())
    }
    /// Applies a gap: certainty *= exp(-rate * seconds) for every binding (O(bindings)).
    pub fn apply_gap(&mut self, gap: ObservationGap) {
        let s = gap.duration_ms as f64 / 1000.0;
        for b in self.bindings.values_mut() {
            b.certainty *= (-b.decay_per_s * s).exp();
        }
        if self.gaps.len() < 4096 {
            self.gaps.push(gap);
        }
    }
    /// True when acting on `key` must wait for a fresh frame (unknown keys always need one).
    pub fn needs_fresh_frame(&self, key: &str) -> bool {
        self.bindings
            .get(key)
            .map(|b| b.certainty < self.act_threshold)
            .unwrap_or(true)
    }
}

// =============================================================================
// CAP-444 DOM / accessibility tree / pixel co-coordinate grounding
// =============================================================================

/// Where a UI element was seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum UiSource {
    Dom,
    Accessibility,
    Pixel,
}

/// One UI element from one source, in physical pixels of its surface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiNode {
    pub id: String,
    pub role: String,
    pub name: String,
    pub bounds_px: Rect,
    pub source: UiSource,
}

/// A fused element in the shared normalized `[0,1000] x [0,1000]` register.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroundedElement {
    pub id: String,
    pub role: String,
    pub name: String,
    /// x, y, w, h in normalized units (0..=1000).
    pub norm: Rect,
    pub sources: BTreeSet<UiSource>,
}

/// Normalizes a pixel rectangle on a `w x h` surface into [0,1000] units (rounded).
pub fn normalize_rect(r: Rect, w: u32, h: u32) -> Rect {
    let nx = |v: u32| ((v as u64 * 1000 + w as u64 / 2) / w.max(1) as u64).min(1000) as u32;
    let ny = |v: u32| ((v as u64 * 1000 + h as u64 / 2) / h.max(1) as u64).min(1000) as u32;
    let x = nx(r.x);
    let y = ny(r.y);
    Rect::new(
        x,
        y,
        nx(r.x2()).saturating_sub(x),
        ny(r.y2()).saturating_sub(y),
    )
}

/// Fuses nodes from all sources: nodes whose normalized boxes overlap with IoU >= `min_iou`
/// and share a role are one element (DOM names win, then accessibility, then pixel).
/// Canvas / WebGL widgets that only the pixel or accessibility source sees are kept.
///
/// # Security
/// Bounded to 20,000 nodes (CWE-400); names truncated to 256 chars before storage.
pub fn ground_ui_nodes(
    nodes: &[UiNode],
    surface_w: u32,
    surface_h: u32,
    min_iou: f64,
) -> Result<Vec<GroundedElement>> {
    if nodes.len() > 20_000 {
        return Err(bad("grounding: too many nodes"));
    }
    let mut sorted: Vec<&UiNode> = nodes.iter().collect();
    sorted.sort_by_key(|n| n.source);
    let mut out: Vec<GroundedElement> = Vec::new();
    for n in sorted {
        let norm = normalize_rect(n.bounds_px, surface_w, surface_h);
        let hit = out
            .iter_mut()
            .find(|e| e.role == n.role && e.norm.iou(&norm) >= min_iou);
        match hit {
            Some(e) => {
                e.sources.insert(n.source);
            }
            None => out.push(GroundedElement {
                id: n.id.clone(),
                role: n.role.clone(),
                name: n.name.chars().take(256).collect(),
                norm,
                sources: [n.source].into_iter().collect(),
            }),
        }
    }
    Ok(out)
}

/// Returns the smallest element containing a normalized point (topmost-most-specific).
pub fn hit_test(elements: &[GroundedElement], nx: u32, ny: u32) -> Option<&GroundedElement> {
    elements
        .iter()
        .filter(|e| e.norm.contains(nx, ny))
        .min_by_key(|e| e.norm.area())
}

/// Converts a normalized point back to physical pixels on a `w x h` surface (centre of unit).
pub fn denormalize_point(nx: u32, ny: u32, w: u32, h: u32) -> (u32, u32) {
    (
        ((nx.min(1000) as u64 * w as u64) / 1000) as u32,
        ((ny.min(1000) as u64 * h as u64) / 1000) as u32,
    )
}

// =============================================================================
// CAP-445 16x16 macroblock XOR delta frames
// =============================================================================

/// One changed tile; `rgb` holds the tile's new pixels (clamped at the frame edge).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaTile {
    pub tx: u32,
    pub ty: u32,
    pub rect: Rect,
    pub rgb: Vec<u8>,
}

/// A `VISUAL_ROI_DELTA`: only the tiles that changed since the reference frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaFrame {
    pub width: u32,
    pub height: u32,
    pub tile: u32,
    pub tiles: Vec<DeltaTile>,
    pub total_tiles: u32,
}

/// Encodes `next` against `reference`: a tile is sent when XOR of any byte is non-zero.
pub fn encode_delta_frame(reference: &Frame, next: &Frame, tile: u32) -> Result<DeltaFrame> {
    if reference.width != next.width || reference.height != next.height {
        return Err(bad("delta: frame sizes differ"));
    }
    let t = tile.clamp(4, 256);
    let (w, h) = (next.width, next.height);
    let mut tiles = Vec::new();
    let mut total = 0u32;
    for ty in 0..h.div_ceil(t) {
        for tx in 0..w.div_ceil(t) {
            total += 1;
            let r = Rect::new(tx * t, ty * t, t.min(w - tx * t), t.min(h - ty * t));
            let mut changed = false;
            'rows: for y in r.y..r.y2() {
                let s = (y as usize * w as usize + r.x as usize) * 3;
                let e = s + r.w as usize * 3;
                for (a, b) in reference.rgb[s..e].iter().zip(&next.rgb[s..e]) {
                    if a ^ b != 0 {
                        changed = true;
                        break 'rows;
                    }
                }
            }
            if changed {
                tiles.push(DeltaTile {
                    tx,
                    ty,
                    rect: r,
                    rgb: next.crop(r)?.rgb,
                });
            }
        }
    }
    Ok(DeltaFrame {
        width: w,
        height: h,
        tile: t,
        tiles,
        total_tiles: total,
    })
}

/// Applies a delta to the reference (in place). Every tile is bounds- and length-checked.
pub fn apply_delta_frame(reference: &mut Frame, d: &DeltaFrame) -> Result<()> {
    if reference.width != d.width || reference.height != d.height {
        return Err(bad("delta: frame sizes differ"));
    }
    for t in &d.tiles {
        // SECURITY: an untrusted delta cannot write outside the frame (CWE-787).
        let r = reference
            .clamp(t.rect)
            .filter(|c| *c == t.rect)
            .ok_or_else(|| bad("delta: tile outside frame"))?;
        if t.rgb.len() as u64 != r.area() * 3 {
            return Err(bad("delta: tile byte length mismatch"));
        }
        for (row, y) in (r.y..r.y2()).enumerate() {
            let s = (y as usize * d.width as usize + r.x as usize) * 3;
            let src = &t.rgb[row * r.w as usize * 3..(row + 1) * r.w as usize * 3];
            reference.rgb[s..s + src.len()].copy_from_slice(src);
        }
    }
    Ok(())
}

// =============================================================================
// CAP-447 Visual diff: SSIM + anomalous boxes
// =============================================================================

/// SSIM (Wang et al. 2004 constants, L = 255) between two equal-length luma windows.
pub fn ssim_window(a: &[f32], b: &[f32]) -> f64 {
    let n = a.len().min(b.len()).max(1) as f64;
    let ma = a.iter().map(|v| *v as f64).sum::<f64>() / n;
    let mb = b.iter().map(|v| *v as f64).sum::<f64>() / n;
    let (mut va, mut vb, mut cov) = (0.0, 0.0, 0.0);
    for (x, y) in a.iter().zip(b) {
        let dx = *x as f64 - ma;
        let dy = *y as f64 - mb;
        va += dx * dx;
        vb += dy * dy;
        cov += dx * dy;
    }
    let d = (n - 1.0).max(1.0);
    let (va, vb, cov) = (va / d, vb / d, cov / d);
    let c1 = (0.01f64 * 255.0).powi(2);
    let c2 = (0.03f64 * 255.0).powi(2);
    ((2.0 * ma * mb + c1) * (2.0 * cov + c2)) / ((ma * ma + mb * mb + c1) * (va + vb + c2))
}

/// The result of comparing an expected UI screenshot with the rendered one.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VisualDiff {
    /// Mean SSIM over all tiles.
    pub ssim: f64,
    /// SSIM per tile, row-major (the heatmap).
    pub heatmap: Vec<f64>,
    pub tiles_x: u32,
    /// Merged boxes around tiles whose SSIM is below the threshold.
    pub anomalies: Vec<Rect>,
}

/// Tile-wise SSIM; tiles under `threshold` are merged into connected boxes.
pub fn visual_diff(
    expected: &Frame,
    actual: &Frame,
    tile: u32,
    threshold: f64,
) -> Result<VisualDiff> {
    if expected.width != actual.width || expected.height != actual.height {
        return Err(bad("visual diff: sizes differ"));
    }
    let t = tile.clamp(4, 256);
    let (la, lb) = (expected.luma(), actual.luma());
    let (w, h) = (expected.width, expected.height);
    let (tx_n, ty_n) = (w.div_ceil(t), h.div_ceil(t));
    let mut heat = Vec::with_capacity((tx_n * ty_n) as usize);
    let mut bad_tiles: Vec<Rect> = Vec::new();
    for ty in 0..ty_n {
        for tx in 0..tx_n {
            let r = Rect::new(tx * t, ty * t, t.min(w - tx * t), t.min(h - ty * t));
            let mut a = Vec::with_capacity(r.area() as usize);
            let mut b = Vec::with_capacity(r.area() as usize);
            for y in r.y..r.y2() {
                let s = y as usize * w as usize + r.x as usize;
                a.extend_from_slice(&la[s..s + r.w as usize]);
                b.extend_from_slice(&lb[s..s + r.w as usize]);
            }
            let s = ssim_window(&a, &b);
            heat.push(s);
            if s < threshold {
                bad_tiles.push(r);
            }
        }
    }
    // Merge touching anomalous tiles into boxes (repeat until stable).
    let mut boxes: Vec<Rect> = Vec::new();
    for r in bad_tiles {
        let grown = Rect::new(
            r.x.saturating_sub(1),
            r.y.saturating_sub(1),
            r.w + 2,
            r.h + 2,
        );
        let mut merged = r;
        boxes.retain(|b| {
            if b.intersect(&grown).is_some() {
                merged = merged.union(b);
                false
            } else {
                true
            }
        });
        boxes.push(merged);
    }
    let mut changed = true;
    while changed {
        changed = false;
        'outer: for i in 0..boxes.len() {
            for j in i + 1..boxes.len() {
                let g = Rect::new(
                    boxes[i].x.saturating_sub(1),
                    boxes[i].y.saturating_sub(1),
                    boxes[i].w + 2,
                    boxes[i].h + 2,
                );
                if g.intersect(&boxes[j]).is_some() {
                    let u = boxes[i].union(&boxes[j]);
                    boxes.remove(j);
                    boxes[i] = u;
                    changed = true;
                    break 'outer;
                }
            }
        }
    }
    let ssim = heat.iter().sum::<f64>() / heat.len().max(1) as f64;
    Ok(VisualDiff {
        ssim,
        heatmap: heat,
        tiles_x: tx_n,
        anomalies: boxes,
    })
}

// =============================================================================
// CAP-449 Full-duplex barge-in detection on 20 ms frames
// =============================================================================

/// Voice-activity barge-in detector: adaptive noise floor, 20 ms frames, onset after
/// `onset_frames` consecutive voiced frames.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BargeInDetector {
    pub sample_rate: u32,
    pub frame_samples: usize,
    /// Voiced when frame RMS dB exceeds noise floor by this margin.
    pub margin_db: f64,
    pub onset_frames: u32,
    noise_floor_db: f64,
    voiced_run: u32,
    frames_seen: u64,
    /// True while the assistant is speaking (only then is a barge-in possible).
    pub assistant_speaking: bool,
}

/// A detected user barge-in.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BargeIn {
    /// Time (from stream start) of the end of the frame that triggered it.
    pub at_ms: u64,
    pub tag: String,
}

impl BargeInDetector {
    /// Frames (20 ms each) used to learn the noise floor before detection starts.
    pub const CALIBRATION_FRAMES: u64 = 5;

    pub fn new(sample_rate: u32) -> Result<Self> {
        if !(8_000..=96_000).contains(&sample_rate) {
            return Err(bad("barge-in: sample rate must be 8..96 kHz"));
        }
        Ok(Self {
            sample_rate,
            frame_samples: (sample_rate / 50) as usize,
            margin_db: 15.0,
            onset_frames: 2,
            noise_floor_db: -90.0,
            voiced_run: 0,
            frames_seen: 0,
            assistant_speaking: false,
        })
    }

    fn rms_db(frame: &[i16]) -> f64 {
        let e = frame
            .iter()
            .map(|s| (*s as f64 / 32768.0).powi(2))
            .sum::<f64>()
            / frame.len().max(1) as f64;
        10.0 * (e + 1e-12).log10()
    }

    /// Feeds one 20 ms frame. Returns `Some(BargeIn)` on the frame that confirms the user
    /// started talking over the assistant; the caller halts generation at once.
    ///
    /// # Errors
    /// `InvalidInput` when the frame is not exactly 20 ms long.
    pub fn push_frame(&mut self, frame: &[i16]) -> Result<Option<BargeIn>> {
        if frame.len() != self.frame_samples {
            return Err(bad("barge-in: frame must be exactly 20 ms"));
        }
        self.frames_seen += 1;
        let db = Self::rms_db(frame);
        // Calibration: the first CALIBRATION_FRAMES frames (100 ms) only learn the room's
        // noise floor (minimum level seen); nothing can be voiced yet. Without this, a fixed
        // starting floor would call ordinary background noise "speech".
        if self.frames_seen <= Self::CALIBRATION_FRAMES {
            self.noise_floor_db = if self.frames_seen == 1 {
                db
            } else {
                self.noise_floor_db.min(db)
            };
            return Ok(None);
        }
        let voiced = db > self.noise_floor_db + self.margin_db;
        if voiced {
            self.voiced_run += 1;
        } else {
            self.voiced_run = 0;
            // Slow upward / fast downward noise-floor tracking.
            self.noise_floor_db = if db < self.noise_floor_db {
                db
            } else {
                0.95 * self.noise_floor_db + 0.05 * db
            };
        }
        if self.assistant_speaking && self.voiced_run >= self.onset_frames {
            self.assistant_speaking = false;
            self.voiced_run = 0;
            let at_ms = self.frames_seen * 20;
            return Ok(Some(BargeIn {
                at_ms,
                tag: format!("<USER_BARGE_IN at_ms={at_ms}>"),
            }));
        }
        Ok(None)
    }
}

// =============================================================================
// CAP-450 Ternary dilated causal encoder + magnitude spectrogram
// =============================================================================

/// A stack of 1.58-bit (ternary {-1,0,+1}) dilated causal 1-D convolutions followed by a
/// diagonal state-space smoother. Raw numeric arrays go in; no number is turned into text.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TernaryDilatedEncoder {
    /// One kernel per layer, each of `kernel` taps in {-1, 0, 1}.
    pub kernels: Vec<Vec<i8>>,
    pub dilations: Vec<usize>,
    /// SSM decay in (0, 1).
    pub ssm_decay: f32,
}

impl TernaryDilatedEncoder {
    /// A difference-detector stack: taps [+1, -1] (a ternary high-pass) at dilations 1, 2, 4, 8.
    pub fn high_pass(ssm_decay: f32) -> Self {
        Self {
            kernels: vec![vec![1, -1]; 4],
            dilations: vec![1, 2, 4, 8],
            ssm_decay: ssm_decay.clamp(0.01, 0.999),
        }
    }

    /// Runs the encoder. Output `t` depends only on inputs `0..=t` (causal).
    pub fn encode(&self, x: &[f32]) -> Result<Vec<f32>> {
        if x.len() > 10_000_000 {
            return Err(bad("encoder: series too long"));
        }
        if self.kernels.len() != self.dilations.len()
            || self.kernels.iter().flatten().any(|w| !(-1..=1).contains(w))
        {
            return Err(bad("encoder: kernels must be ternary and match dilations"));
        }
        let mut cur = x.to_vec();
        for (k, &d) in self.kernels.iter().zip(&self.dilations) {
            let mut next = vec![0f32; cur.len()];
            for t in 0..cur.len() {
                let mut acc = 0f32;
                for (j, &w) in k.iter().enumerate() {
                    // Ternary weight: add, subtract or skip (no multiply needed).
                    if let Some(idx) = t.checked_sub(j * d) {
                        match w {
                            1 => acc += cur[idx],
                            -1 => acc -= cur[idx],
                            _ => {}
                        }
                    }
                }
                next[t] = acc;
            }
            cur = next;
        }
        let mut h = 0f32;
        Ok(cur
            .iter()
            .map(|v| {
                h = self.ssm_decay * h + (1.0 - self.ssm_decay) * v.abs();
                h
            })
            .collect())
    }

    /// Indexes whose encoded energy is more than `z` standard deviations above the mean.
    pub fn anomalies(&self, x: &[f32], z: f32) -> Result<Vec<usize>> {
        let e = self.encode(x)?;
        let n = e.len().max(1) as f32;
        let mean = e.iter().sum::<f32>() / n;
        let sd = (e.iter().map(|v| (v - mean).powi(2)).sum::<f32>() / n)
            .sqrt()
            .max(1e-9);
        Ok(e.iter()
            .enumerate()
            .filter(|(_, v)| (**v - mean) / sd > z)
            .map(|(i, _)| i)
            .collect())
    }
}

/// Magnitude spectrogram: Hann window, hop `hop`, naive DFT of size `win` (win <= 2048).
pub fn magnitude_spectrogram(x: &[f32], win: usize, hop: usize) -> Result<Vec<Vec<f32>>> {
    if !(8..=2048).contains(&win) || hop == 0 || x.len() > 4_000_000 {
        return Err(bad("spectrogram: bad window, hop or length"));
    }
    let hann: Vec<f32> = (0..win)
        .map(|i| 0.5 - 0.5 * (2.0 * std::f32::consts::PI * i as f32 / win as f32).cos())
        .collect();
    let mut out = Vec::new();
    let mut start = 0;
    while start + win <= x.len() {
        let seg: Vec<f32> = x[start..start + win]
            .iter()
            .zip(&hann)
            .map(|(a, b)| a * b)
            .collect();
        let mut col = Vec::with_capacity(win / 2 + 1);
        for k in 0..=win / 2 {
            let (mut re, mut im) = (0f32, 0f32);
            for (n, v) in seg.iter().enumerate() {
                let ang = -2.0 * std::f32::consts::PI * (k * n) as f32 / win as f32;
                re += v * ang.cos();
                im += v * ang.sin();
            }
            col.push((re * re + im * im).sqrt());
        }
        out.push(col);
        start += hop;
    }
    Ok(out)
}

// =============================================================================
// CAP-452 Privacy masking before visual ingestion
// =============================================================================

/// An OS window on the captured surface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedWindow {
    pub handle: u64,
    pub app: String,
    pub bounds: Rect,
    /// Password / secret input fields inside the window (always masked).
    pub secret_fields: Vec<Rect>,
}

/// Allow-list of applications whose windows may be seen. Empty = see nothing (default deny).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyPolicy {
    pub allowed_apps: BTreeSet<String>,
}

/// What masking did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaskReport {
    pub visible_pixels: u64,
    pub masked_pixels: u64,
    pub allowed_windows: Vec<u64>,
}

/// Zeroes every pixel that is not inside an allowed window, and every secret field even
/// inside an allowed window. Windows later in the list are on top (z-order).
///
/// # Security
/// Default deny (AC-3, CWE-200): a pixel is visible only if the topmost window covering it
/// is allowed and it is not in a secret field. Runs on the raw frame before any encoder.
pub fn mask_frame(
    frame: &mut Frame,
    windows: &[CapturedWindow],
    policy: &PrivacyPolicy,
) -> MaskReport {
    let (w, h) = (frame.width, frame.height);
    let mut visible = vec![false; w as usize * h as usize];
    let mut allowed_windows = Vec::new();
    for win in windows {
        let allowed = policy.allowed_apps.contains(&win.app);
        if allowed {
            allowed_windows.push(win.handle);
        }
        if let Some(r) = frame.clamp(win.bounds) {
            for y in r.y..r.y2() {
                for x in r.x..r.x2() {
                    visible[y as usize * w as usize + x as usize] = allowed;
                }
            }
        }
        for s in &win.secret_fields {
            if let Some(r) = frame.clamp(*s) {
                for y in r.y..r.y2() {
                    for x in r.x..r.x2() {
                        visible[y as usize * w as usize + x as usize] = false;
                    }
                }
            }
        }
    }
    let mut masked = 0u64;
    for (i, v) in visible.iter().enumerate() {
        if !v {
            frame.rgb[i * 3..i * 3 + 3].fill(0);
            masked += 1;
        }
    }
    MaskReport {
        visible_pixels: visible.len() as u64 - masked,
        masked_pixels: masked,
        allowed_windows,
    }
}

// =============================================================================
// CAP-455 SVG subset synthesis with raster loopback verification
// =============================================================================

/// A shape from the supported SVG subset (`<rect>` and `<circle>`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SvgShape {
    Rect {
        id: String,
        x: i64,
        y: i64,
        w: i64,
        h: i64,
        fill: [u8; 3],
    },
    Circle {
        id: String,
        cx: i64,
        cy: i64,
        r: i64,
        fill: [u8; 3],
    },
}

impl SvgShape {
    fn bbox(&self) -> (i64, i64, i64, i64) {
        match self {
            SvgShape::Rect { x, y, w, h, .. } => (*x, *y, *w, *h),
            SvgShape::Circle { cx, cy, r, .. } => (cx - r, cy - r, 2 * r, 2 * r),
        }
    }
    fn shift(&mut self, dx: i64, dy: i64) {
        match self {
            SvgShape::Rect { x, y, .. } => {
                *x += dx;
                *y += dy;
            }
            SvgShape::Circle { cx, cy, .. } => {
                *cx += dx;
                *cy += dy;
            }
        }
    }
    fn covers(&self, px: i64, py: i64) -> bool {
        match self {
            SvgShape::Rect { x, y, w, h, .. } => px >= *x && px < x + w && py >= *y && py < y + h,
            SvgShape::Circle { cx, cy, r, .. } => {
                let (dx, dy) = (px * 2 + 1 - cx * 2, py * 2 + 1 - cy * 2);
                dx * dx + dy * dy <= 4 * r * r
            }
        }
    }
    fn fill(&self) -> [u8; 3] {
        match self {
            SvgShape::Rect { fill, .. } | SvgShape::Circle { fill, .. } => *fill,
        }
    }
    pub fn id(&self) -> &str {
        match self {
            SvgShape::Rect { id, .. } | SvgShape::Circle { id, .. } => id,
        }
    }
}

/// A parsed SVG document of the supported subset.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SvgDoc {
    pub width: i64,
    pub height: i64,
    pub background: [u8; 3],
    pub shapes: Vec<SvgShape>,
}

fn attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let key = format!(" {name}=\"");
    let s = tag.find(&key)? + key.len();
    let e = tag[s..].find('"')? + s;
    Some(&tag[s..e])
}

fn parse_hex_colour(s: &str) -> Result<[u8; 3]> {
    let h = s
        .strip_prefix('#')
        .filter(|h| h.len() == 6)
        .ok_or_else(|| bad("svg: fill must be #rrggbb"))?;
    let v = u32::from_str_radix(h, 16).map_err(|_| bad("svg: fill must be #rrggbb"))?;
    Ok([(v >> 16) as u8, (v >> 8) as u8, v as u8])
}

impl SvgDoc {
    /// Parses `<svg width height>` with `<rect>` / `<circle>` children. Anything else
    /// (scripts, `foreignObject`, external references, entities) is refused.
    ///
    /// # Security
    /// Model output is UNTRUSTED: 64 KiB cap, 1,000 shapes, canvas <= 4096 px, no DOCTYPE /
    /// ENTITY (XXE, CWE-611), no `<script>` / `href` (CWE-79).
    pub fn parse(src: &str) -> Result<Self> {
        if src.len() > 65_536 {
            return Err(bad("svg: too large"));
        }
        let lower = src.to_ascii_lowercase();
        // SECURITY: refuse active content and external references outright (XXE, XSS).
        for banned in [
            "<!doctype",
            "<!entity",
            "<script",
            "href",
            "foreignobject",
            "<style",
            "url(",
        ] {
            if lower.contains(banned) {
                return Err(bad("svg: forbidden construct"));
            }
        }
        // SECURITY: refuse every event-handler attribute (` onload=`, ` onclick=`, ...).
        for part in lower.split(|c: char| c.is_ascii_whitespace()).skip(1) {
            if let Some((name, _)) = part.split_once('=') {
                if name.starts_with("on") && name.chars().all(|c| c.is_ascii_alphabetic()) {
                    return Err(bad("svg: event handler attribute"));
                }
            }
        }
        let open = src.find("<svg").ok_or_else(|| bad("svg: no <svg>"))?;
        let end = src[open..].find('>').ok_or_else(|| bad("svg: bad <svg>"))? + open;
        let head = &src[open..end];
        let num = |t: &str, n: &str| -> Result<i64> {
            attr(t, n)
                .ok_or_else(|| bad(format!("svg: missing {n}")))?
                .parse::<i64>()
                .map_err(|_| bad(format!("svg: bad {n}")))
        };
        let width = num(head, "width")?;
        let height = num(head, "height")?;
        if !(1..=4096).contains(&width) || !(1..=4096).contains(&height) {
            return Err(bad("svg: canvas must be 1..4096"));
        }
        let background = attr(head, "data-bg")
            .map(parse_hex_colour)
            .transpose()?
            .unwrap_or([255, 255, 255]);
        let mut shapes = Vec::new();
        let mut rest = &src[end..];
        while let Some(i) = rest.find('<') {
            rest = &rest[i..];
            let e = rest.find('>').ok_or_else(|| bad("svg: unterminated tag"))?;
            let tag = &rest[..e];
            let id = attr(tag, "id")
                .unwrap_or("")
                .chars()
                .take(64)
                .collect::<String>();
            if tag.starts_with("<rect") {
                shapes.push(SvgShape::Rect {
                    id,
                    x: num(tag, "x")?,
                    y: num(tag, "y")?,
                    w: num(tag, "width")?,
                    h: num(tag, "height")?,
                    fill: parse_hex_colour(attr(tag, "fill").unwrap_or("#000000"))?,
                });
            } else if tag.starts_with("<circle") {
                shapes.push(SvgShape::Circle {
                    id,
                    cx: num(tag, "cx")?,
                    cy: num(tag, "cy")?,
                    r: num(tag, "r")?,
                    fill: parse_hex_colour(attr(tag, "fill").unwrap_or("#000000"))?,
                });
            } else if !(tag.starts_with("</") || tag.starts_with("<svg")) {
                return Err(bad("svg: unsupported element"));
            }
            if shapes.len() > 1000 {
                return Err(bad("svg: too many shapes"));
            }
            rest = &rest[e + 1..];
        }
        for s in &shapes {
            let (_, _, w, h) = s.bbox();
            if w <= 0 || h <= 0 || w > 8192 || h > 8192 {
                return Err(bad("svg: shape size out of range"));
            }
        }
        Ok(Self {
            width,
            height,
            background,
            shapes,
        })
    }

    /// Serializes back to the subset.
    pub fn to_svg(&self) -> String {
        let bg = self.background;
        let mut s = format!("<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{}\" height=\"{}\" data-bg=\"#{:02x}{:02x}{:02x}\">", self.width, self.height, bg[0], bg[1], bg[2]);
        for sh in &self.shapes {
            let f = sh.fill();
            let fill = format!("#{:02x}{:02x}{:02x}", f[0], f[1], f[2]);
            match sh {
                SvgShape::Rect { id, x, y, w, h, .. } => s.push_str(&format!("<rect id=\"{id}\" x=\"{x}\" y=\"{y}\" width=\"{w}\" height=\"{h}\" fill=\"{fill}\"/>")),
                SvgShape::Circle { id, cx, cy, r, .. } => s.push_str(&format!("<circle id=\"{id}\" cx=\"{cx}\" cy=\"{cy}\" r=\"{r}\" fill=\"{fill}\"/>")),
            }
        }
        s.push_str("</svg>");
        s
    }

    /// Rasterizes into a frame plus a per-pixel coverage count (how many shapes cover it).
    pub fn rasterize(&self) -> Result<(Frame, Vec<u16>)> {
        let mut f = Frame::filled(self.width as u32, self.height as u32, self.background)?;
        let mut cover = vec![0u16; (self.width * self.height) as usize];
        for s in &self.shapes {
            let (bx, by, bw, bh) = s.bbox();
            for py in by.max(0)..(by + bh).min(self.height) {
                for px in bx.max(0)..(bx + bw).min(self.width) {
                    if s.covers(px, py) {
                        f.set(px as u32, py as u32, s.fill());
                        let c = &mut cover[(py * self.width + px) as usize];
                        *c = c.saturating_add(1);
                    }
                }
            }
        }
        Ok((f, cover))
    }
}

/// WCAG 2.x relative luminance of an sRGB colour.
pub fn relative_luminance(c: [u8; 3]) -> f64 {
    let ch = |v: u8| {
        let s = v as f64 / 255.0;
        if s <= 0.04045 {
            s / 12.92
        } else {
            ((s + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * ch(c[0]) + 0.7152 * ch(c[1]) + 0.0722 * ch(c[2])
}

/// WCAG contrast ratio in [1, 21].
pub fn contrast_ratio(a: [u8; 3], b: [u8; 3]) -> f64 {
    let (la, lb) = (relative_luminance(a), relative_luminance(b));
    (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
}

/// What the loopback check found.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SvgLoopbackReport {
    pub off_canvas: Vec<String>,
    pub overlapping_pixels: u64,
    pub low_contrast: Vec<String>,
}

impl SvgLoopbackReport {
    pub fn clean(&self) -> bool {
        self.off_canvas.is_empty() && self.overlapping_pixels == 0 && self.low_contrast.is_empty()
    }
}

/// Rasterizes the document and reports off-canvas shapes, pixels covered by more than one
/// shape, and shapes under `min_contrast` against the background.
pub fn svg_loopback_check(doc: &SvgDoc, min_contrast: f64) -> Result<SvgLoopbackReport> {
    let (_, cover) = doc.rasterize()?;
    let off_canvas = doc
        .shapes
        .iter()
        .filter(|s| {
            let (x, y, w, h) = s.bbox();
            x < 0 || y < 0 || x + w > doc.width || y + h > doc.height
        })
        .map(|s| s.id().to_string())
        .collect();
    let low_contrast = doc
        .shapes
        .iter()
        .filter(|s| contrast_ratio(s.fill(), doc.background) < min_contrast)
        .map(|s| s.id().to_string())
        .collect();
    Ok(SvgLoopbackReport {
        off_canvas,
        overlapping_pixels: cover.iter().filter(|c| **c > 1).count() as u64,
        low_contrast,
    })
}

/// Self-corrects a layout: clamps shapes into the canvas, moves overlapping shapes onto free
/// space (scan order), and darkens or lightens low-contrast fills. Re-checks by raster
/// loopback; returns an error if it still cannot produce a clean layout.
pub fn svg_self_correct(doc: &SvgDoc, min_contrast: f64) -> Result<(SvgDoc, SvgLoopbackReport)> {
    let mut out = doc.clone();
    out.shapes.clear();
    for s in &doc.shapes {
        let mut s = s.clone();
        let (x, y, w, h) = s.bbox();
        if w > doc.width || h > doc.height {
            return Err(bad("svg: shape larger than the canvas"));
        }
        s.shift(
            (-x).max(0) - (x + w - doc.width).max(0),
            (-y).max(0) - (y + h - doc.height).max(0),
        );
        // Find the first free position (bounding-box disjoint from placed shapes).
        let placed: Vec<(i64, i64, i64, i64)> = out.shapes.iter().map(|p| p.bbox()).collect();
        let disjoint = |b: (i64, i64, i64, i64)| {
            placed.iter().all(|p| {
                b.0 + b.2 <= p.0 || p.0 + p.2 <= b.0 || b.1 + b.3 <= p.1 || p.1 + p.3 <= b.1
            })
        };
        if !disjoint(s.bbox()) {
            let (_, _, w, h) = s.bbox();
            let mut found = false;
            'scan: for ny in (0..=doc.height - h).step_by(2) {
                for nx in (0..=doc.width - w).step_by(2) {
                    let (cx, cy, _, _) = s.bbox();
                    let mut t = s.clone();
                    t.shift(nx - cx, ny - cy);
                    if disjoint(t.bbox()) {
                        s = t;
                        found = true;
                        break 'scan;
                    }
                }
            }
            if !found {
                return Err(bad("svg: no free space for shape"));
            }
        }
        if contrast_ratio(s.fill(), doc.background) < min_contrast {
            let dark = relative_luminance(doc.background) > 0.18;
            let c = if dark { [0, 0, 0] } else { [255, 255, 255] };
            match &mut s {
                SvgShape::Rect { fill, .. } | SvgShape::Circle { fill, .. } => *fill = c,
            }
        }
        out.shapes.push(s);
    }
    let report = svg_loopback_check(&out, min_contrast)?;
    if !report.clean() {
        return Err(bad("svg: self-correction did not converge"));
    }
    Ok((out, report))
}

// =============================================================================
// CAP-460 One monotonic timeline
// =============================================================================

/// Kinds of sensor events placed on the timeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SensorKind {
    Log,
    Metric,
    Network,
    Frame,
    Audio,
}

/// One event on the unified 64-bit nanosecond monotonic clock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineEvent {
    pub t_ns: u64,
    pub kind: SensorKind,
    pub artifact: String,
    pub summary: String,
}

/// Events from several sources, each with its own clock, aligned to one monotonic clock.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Timeline {
    /// Per-source offset (ns) added to that source's local timestamps.
    pub offsets_ns: BTreeMap<String, i128>,
    events: Vec<TimelineEvent>,
}

impl Timeline {
    /// Learns a source's clock offset from one sync point observed by both clocks.
    pub fn sync_source(&mut self, source: &str, local_ns: u64, reference_ns: u64) {
        self.offsets_ns
            .insert(source.into(), reference_ns as i128 - local_ns as i128);
    }
    /// Inserts an event stamped by `source`'s local clock; keeps the list ordered.
    ///
    /// # Errors
    /// Unknown source (no sync point), a negative aligned time, or more than 1,000,000 events.
    pub fn insert(
        &mut self,
        source: &str,
        local_ns: u64,
        kind: SensorKind,
        artifact: &str,
        summary: &str,
    ) -> Result<u64> {
        let off = *self
            .offsets_ns
            .get(source)
            .ok_or_else(|| bad("timeline: source has no sync point"))?;
        let t = local_ns as i128 + off;
        if !(0..=u64::MAX as i128).contains(&t) {
            return Err(bad("timeline: aligned time out of range"));
        }
        if self.events.len() >= 1_000_000 {
            return Err(bad("timeline: full"));
        }
        let ev = TimelineEvent {
            t_ns: t as u64,
            kind,
            artifact: artifact.chars().take(80).collect(),
            summary: summary.chars().take(512).collect(),
        };
        let pos = self.events.partition_point(|e| e.t_ns <= ev.t_ns);
        self.events.insert(pos, ev);
        Ok(t as u64)
    }
    /// `artifact.query(time_window: "T0..T1")`: events with t0 <= t < t1, in clock order.
    pub fn query(&self, t0: u64, t1: u64) -> &[TimelineEvent] {
        let a = self.events.partition_point(|e| e.t_ns < t0);
        let b = self.events.partition_point(|e| e.t_ns < t1);
        &self.events[a..b.max(a)]
    }
    pub fn len(&self) -> usize {
        self.events.len()
    }
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }
}

// =============================================================================
// CAP-462 Adaptive resolution pyramid
// =============================================================================

/// Picks 128, 512 or 2048 px from the request's latency budget and visual uncertainty:
/// tight budgets or low uncertainty get small encodings; only a large budget plus high
/// uncertainty gets 2048.
pub fn choose_resolution(sla_budget_ms: u64, visual_uncertainty: f64) -> u32 {
    let u = visual_uncertainty.clamp(0.0, 1.0);
    if sla_budget_ms < 50 || u < 0.2 {
        128
    } else if sla_budget_ms < 400 || u < 0.6 {
        512
    } else {
        2048
    }
}

/// Builds the 128 / 512 / 2048 levels (each capped at the source size).
pub fn resolution_pyramid(frame: &Frame) -> Result<Vec<Frame>> {
    [128, 512, 2048]
        .iter()
        .map(|s| frame.downscale(*s))
        .collect()
}

// =============================================================================
// CAP-466 Cross-modal contradiction
// =============================================================================

/// A contradiction between what the log claims and what the screen shows.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CrossModalContradiction {
    pub log_claim: String,
    pub visual_fact: String,
}

/// True when the frame carries no information: luma standard deviation under `eps`.
pub fn frame_is_blank(frame: &Frame, eps: f32) -> bool {
    let l = frame.luma();
    let n = l.len().max(1) as f32;
    let m = l.iter().sum::<f32>() / n;
    (l.iter().map(|v| (v - m).powi(2)).sum::<f32>() / n).sqrt() < eps
}

/// Flags the classic case: a test log reports success while the rendered UI is blank, or
/// the log reports a crash while the UI clearly renders. Returns `None` when they agree.
pub fn cross_modal_contradiction(log: &str, frame: &Frame) -> Option<CrossModalContradiction> {
    let l = log.to_ascii_lowercase();
    let success = l.contains("exit code 0")
        || l.contains("exit 0")
        || l.contains("test result: ok")
        || l.contains("passed");
    let failure = l.contains("panicked")
        || l.contains("exit code 1")
        || l.contains("failed")
        || l.contains("crash");
    let blank = frame_is_blank(frame, 2.0);
    if success && !failure && blank {
        return Some(CrossModalContradiction {
            log_claim: "success".into(),
            visual_fact: "blank screen".into(),
        });
    }
    if failure && !success && !blank {
        return Some(CrossModalContradiction {
            log_claim: "failure".into(),
            visual_fact: "UI rendered".into(),
        });
    }
    None
}

// =============================================================================
// CAP-468 Keyframe archive
// =============================================================================

/// One archived keyframe.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Keyframe {
    pub index: u64,
    pub sha256: String,
    pub surprise: f32,
    /// 512-D anchor (seeded random projection of a 16x16 luma thumbnail, L2-normalized).
    pub anchor: Vec<f32>,
}

/// Surprise-driven keyframe archive with content-addressed dedupe.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KeyframeArchive {
    pub threshold: f32,
    pub keyframes: Vec<Keyframe>,
    /// Pixel bytes stored (one copy per distinct SHA-256).
    pub stored: BTreeMap<String, Frame>,
    last: Option<Vec<f32>>,
    seen: u64,
}

fn thumb16(frame: &Frame) -> Result<Vec<f32>> {
    let t = frame.downscale(16)?;
    let mut l = t.luma();
    l.resize(256, 0.0);
    Ok(l)
}

/// Deterministic 512 x 256 projection (xorshift-seeded, entries +-1/16) of a 16x16 thumbnail.
pub fn anchor_512(thumb: &[f32]) -> Vec<f32> {
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut v = vec![0f32; 512];
    for out in v.iter_mut() {
        let mut acc = 0f32;
        for t in thumb.iter().take(256) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            acc += if x & 1 == 0 { *t } else { -*t };
        }
        *out = acc / 16.0;
    }
    let n = v.iter().map(|a| a * a).sum::<f32>().sqrt().max(1e-9);
    v.iter_mut().for_each(|a| *a /= n);
    v
}

impl KeyframeArchive {
    pub fn new(threshold: f32) -> Self {
        Self {
            threshold,
            keyframes: Vec::new(),
            stored: BTreeMap::new(),
            last: None,
            seen: 0,
        }
    }
    /// Offers a frame. Archived only when the mean absolute luma change of its 16x16 thumbnail
    /// against the last keyframe exceeds `threshold` (the first frame is always kept).
    pub fn offer(&mut self, frame: &Frame) -> Result<bool> {
        let idx = self.seen;
        self.seen += 1;
        let th = thumb16(frame)?;
        let surprise = match &self.last {
            None => f32::INFINITY,
            Some(prev) => th.iter().zip(prev).map(|(a, b)| (a - b).abs()).sum::<f32>() / 256.0,
        };
        if surprise < self.threshold {
            return Ok(false);
        }
        let sha = frame.sha256_hex();
        if self.keyframes.len() >= 100_000 {
            return Err(bad("keyframes: archive full"));
        }
        self.stored
            .entry(sha.clone())
            .or_insert_with(|| frame.clone());
        self.keyframes.push(Keyframe {
            index: idx,
            sha256: sha,
            surprise: if surprise.is_finite() {
                surprise
            } else {
                255.0
            },
            anchor: anchor_512(&th),
        });
        self.last = Some(th);
        Ok(true)
    }
}

// =============================================================================
// CAP-471 Multi-monitor display topology
// =============================================================================

/// One display surface: logical origin and size (desktop coordinates) and its DPI scale.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Monitor {
    pub monitor_id: u32,
    pub logical_x: i64,
    pub logical_y: i64,
    pub logical_w: u32,
    pub logical_h: u32,
    pub dpi_scale: f64,
}

/// The typed `DisplayTopology` descriptor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DisplayTopology {
    pub monitors: Vec<Monitor>,
}

impl DisplayTopology {
    /// Validates: 1..=16 monitors, scale 0.5..=4, no overlapping logical bounds, unique ids.
    pub fn new(monitors: Vec<Monitor>) -> Result<Self> {
        if monitors.is_empty() || monitors.len() > 16 {
            return Err(bad("topology: 1..16 monitors"));
        }
        let mut ids = BTreeSet::new();
        for (i, m) in monitors.iter().enumerate() {
            if !(0.5..=4.0).contains(&m.dpi_scale)
                || m.logical_w == 0
                || m.logical_h == 0
                || !ids.insert(m.monitor_id)
            {
                return Err(bad("topology: bad monitor"));
            }
            for o in &monitors[i + 1..] {
                let sep = m.logical_x + m.logical_w as i64 <= o.logical_x
                    || o.logical_x + o.logical_w as i64 <= m.logical_x
                    || m.logical_y + m.logical_h as i64 <= o.logical_y
                    || o.logical_y + o.logical_h as i64 <= m.logical_y;
                if !sep {
                    return Err(bad("topology: monitors overlap"));
                }
            }
        }
        Ok(Self { monitors })
    }
    /// Global logical point -> (monitor id, physical pixel on that monitor).
    pub fn to_physical(&self, gx: i64, gy: i64) -> Option<(u32, u32, u32)> {
        self.monitors.iter().find_map(|m| {
            let (lx, ly) = (gx - m.logical_x, gy - m.logical_y);
            // Map the logical pixel's centre, so the round trip back to logical is exact
            // for scales >= 1 (a plain floor of lx*scale lands on the previous pixel at 1.5x).
            (lx >= 0 && ly >= 0 && lx < m.logical_w as i64 && ly < m.logical_h as i64).then(|| {
                (
                    m.monitor_id,
                    ((lx as f64 + 0.5) * m.dpi_scale).floor() as u32,
                    ((ly as f64 + 0.5) * m.dpi_scale).floor() as u32,
                )
            })
        })
    }
    /// (monitor id, physical pixel) -> global logical point.
    pub fn to_logical(&self, monitor_id: u32, px: u32, py: u32) -> Option<(i64, i64)> {
        let m = self.monitors.iter().find(|m| m.monitor_id == monitor_id)?;
        let (lx, ly) = (
            ((px as f64 + 0.5) / m.dpi_scale).floor() as i64,
            ((py as f64 + 0.5) / m.dpi_scale).floor() as i64,
        );
        (lx < m.logical_w as i64 && ly < m.logical_h as i64)
            .then(|| (m.logical_x + lx, m.logical_y + ly))
    }
}

// =============================================================================
// CAP-472 Shared presentation timestamps
// =============================================================================

/// Stamps audio frames from their sample position, so audio pts never drift.
pub fn audio_pts_us(sample_index: u64, sample_rate: u32) -> u64 {
    // SECURITY: u128 intermediate prevents overflow for long streams (CWE-190).
    ((sample_index as u128 * 1_000_000) / sample_rate.max(1) as u128) as u64
}

/// Stamps video frames from frame index and a rational frame rate (num/den fps).
pub fn video_pts_us(frame_index: u64, fps_num: u32, fps_den: u32) -> u64 {
    ((frame_index as u128 * 1_000_000 * fps_den.max(1) as u128) / fps_num.max(1) as u128) as u64
}

/// The video frame whose pts is nearest to `pts_us` (ties go to the earlier frame).
pub fn nearest_video_frame(pts_us: u64, fps_num: u32, fps_den: u32) -> u64 {
    let period = 1_000_000f64 * fps_den.max(1) as f64 / fps_num.max(1) as f64;
    let i = (pts_us as f64 / period).floor() as u64;
    let a = video_pts_us(i, fps_num, fps_den);
    let b = video_pts_us(i + 1, fps_num, fps_den);
    if pts_us - a <= b.saturating_sub(pts_us) {
        i
    } else {
        i + 1
    }
}

/// Drift between a device clock (wall time it reports) and the sample-derived pts.
pub fn av_drift_us(sample_index: u64, sample_rate: u32, device_clock_us: u64) -> i64 {
    device_clock_us as i64 - audio_pts_us(sample_index, sample_rate) as i64
}

// =============================================================================
// CAP-479 Golden UI snapshot + generated assertions
// =============================================================================

/// One generated assertion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UiAssertion {
    Exists {
        id: String,
    },
    BoundsWithin {
        id: String,
        expected: Rect,
        tolerance: u32,
    },
    HasAccessibleName {
        id: String,
    },
    MinTargetSize {
        id: String,
        px: u32,
    },
}

/// A content-addressed golden snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GoldenSnapshot {
    pub artifact: String,
    pub suite: Vec<UiAssertion>,
}

/// Interactive roles that must meet the WCAG 2.2 minimum target size (24 x 24 CSS px).
const INTERACTIVE: [&str; 5] = ["button", "link", "checkbox", "textbox", "menuitem"];

/// Captures a verified UI state and generates its layout / accessibility suite.
pub fn golden_snapshot(frame: &Frame, nodes: &[UiNode], tolerance: u32) -> GoldenSnapshot {
    let mut suite = Vec::new();
    for n in nodes.iter().take(5000) {
        suite.push(UiAssertion::Exists { id: n.id.clone() });
        suite.push(UiAssertion::BoundsWithin {
            id: n.id.clone(),
            expected: n.bounds_px,
            tolerance,
        });
        if INTERACTIVE.contains(&n.role.as_str()) {
            suite.push(UiAssertion::HasAccessibleName { id: n.id.clone() });
            suite.push(UiAssertion::MinTargetSize {
                id: n.id.clone(),
                px: 24,
            });
        }
    }
    GoldenSnapshot {
        artifact: frame.artifact_id(),
        suite,
    }
}

/// Runs a suite against an actual node list; returns the failed assertions.
pub fn run_golden_suite(suite: &[UiAssertion], actual: &[UiNode]) -> Vec<UiAssertion> {
    let by_id: BTreeMap<&str, &UiNode> = actual.iter().map(|n| (n.id.as_str(), n)).collect();
    suite
        .iter()
        .filter(|a| match a {
            UiAssertion::Exists { id } => !by_id.contains_key(id.as_str()),
            UiAssertion::BoundsWithin {
                id,
                expected,
                tolerance,
            } => by_id
                .get(id.as_str())
                .map(|n| {
                    let d = |a: u32, b: u32| a.abs_diff(b) > *tolerance;
                    d(n.bounds_px.x, expected.x)
                        || d(n.bounds_px.y, expected.y)
                        || d(n.bounds_px.w, expected.w)
                        || d(n.bounds_px.h, expected.h)
                })
                .unwrap_or(true),
            UiAssertion::HasAccessibleName { id } => by_id
                .get(id.as_str())
                .map(|n| n.name.trim().is_empty())
                .unwrap_or(true),
            UiAssertion::MinTargetSize { id, px } => by_id
                .get(id.as_str())
                .map(|n| n.bounds_px.w < *px || n.bounds_px.h < *px)
                .unwrap_or(true),
        })
        .cloned()
        .collect()
}
