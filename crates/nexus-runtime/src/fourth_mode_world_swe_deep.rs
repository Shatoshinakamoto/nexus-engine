//! Fourth mode Domains XII-XIII deep-expansion engines (CAP-12861..CAP-14860).
//!
//! Purpose: the encyclopedia's deep rows are "engine #n x quality column" cells. This module
//! gives each tickable XII-XIII deep topic a real streaming engine that plugs into the shared
//! harness (`fourth_mode_deep_grid`), plus four generic column checks the harness does not
//! have yet (io_uring / IoRing prefetch through the `nexus-fm-sys` ring arena, Airlock >250-token
//! interception, 512-D anchor alignment, 60-FPS telemetry).
//!
//! Engines (domain, topic -> what `run` really does per framed record):
//! * XII 0 Airlock magic-byte & dimension inspector: binary sample through `nexus_airlock`.
//! * XII 1 Foveated ROI slicer: `foveated_plan` on a seeded frame.
//! * XII 2 OBSERVATION_GAP & 16x16 delta video: gap envelopes / certainty decay, delta frames.
//! * XII 3 Accessibility/DOM + pixel grounder: `ground_ui_nodes`.
//! * XIII 0 Fuzz-harness synthesizer: `synthesize_harness`.
//! * XIII 1 Differential scalar-oracle vs SIMD parity: `differential_f32` against an 8-way
//!   unrolled kernel and a real AVX2 kernel (`std::arch`, runtime-detected).
//! * XIII 2 CSR taint-flow + lock-order auditor: `TaintGraph`, lock-order / cancel-safety.
//! * XIII 3 CWE-190 checked-alloc & CWE-362 atomic-file verifier: alloc + TOCTOU audits.
//! * XIII 4 AST comment preservation & git-diff re-sweeper: comment guard + `PostureSweep::resweep`.
//!
//! * XII 4 ANSI 2D PTY grid, ELF/DWARF/PCAP & GPU ingestor (2026-12-12): `pty` records run the PTY +
//!   ELF/DWARF + pcap primitive, `gpu` records upload a frame into a WGPU texture and project it into a
//!   tensor + SEG 6 patch embeddings on the device (`fourth_mode_gpu_texture`, proved bit-exact against
//!   the CPU). GPU work is opt-in (`NEXUS_GPU_CELLS=1`, owner's yes 2026-12-12), so this topic is in
//!   [`WS_DEEP_GPU_TOPICS`], not [`WS_DEEP_TOPICS`], and its cells run on the owner's PC (FM-PC-XII-6).
//!   Not built: Linux DMA-BUF fd / Windows DXGI shared-handle import (wgpu 30 has no portable API).
//!
//! How an engine works: input is a byte stream. A recurrent byte scorer (8 floats of state,
//! 8x8 weights, tanh) runs over every byte and emits one hex "novelty" nibble per byte; the bytes
//! are also scanned for framed records (`0x1E "NXWR" <8 hex length> ":" <JSON>`). When a record
//! completes, its JSON `{"op", "in"}` goes to the real topic primitive and one JSON line with the
//! sequence number, op, novelty and output is emitted. Processing is byte-at-a-time, so a stream
//! split into chunks gives exactly the same output as one pass (the harness's SSM column).
//! `quality` = share of novelty nibbles that match the engine's reference weights on a probe.
//!
//! Trust boundaries: every input byte, record and saved state is untrusted.
//! Security controls:
//! * Record payloads are capped (256 KiB), the frame length is parsed from 8 hex digits only
//!   and garbage is skipped byte by byte (CWE-400, CWE-20). JSON depth is bounded by serde_json.
//! * Unknown ops and unknown differential kernels are refused; nothing from input is executed
//!   (CWE-94). The AVX2 kernel reads only within `chunks_exact(8)` slices (CWE-125).
//! * `load_state` checks magic, version, exact length, finite and bounded floats (CWE-502).
//! * Primitive errors become an `{"error"}` line instead of a panic (fail closed, no internals
//!   beyond the primitive's own message; CWE-209).
//! * Telemetry names are allow-listed by the bus (CWE-117); Airlock archives are lossless and
//!   content-addressed (NIST SI-7).
//!
//! Dependencies: sha2, serde_json, nexus-airlock, nexus-store (workspace crates already used by
//! `fourth_mode_world_swe_profiles`). No new third-party crates.

use crate::error::{Result, RuntimeError};
use crate::fourth_mode_deep_grid::{deep_cap_id, DeepColumn, DeepConfig, DeepEngine, DeepEvidence};
use crate::fourth_mode_swe_audit::SourceMap;
use crate::fourth_mode_world_swe_profiles::{canonical_floats, fixture, run_topic, ProfileTopic};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

fn bad(m: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(m.into())
}
fn sec(m: impl Into<String>) -> RuntimeError {
    RuntimeError::Security(m.into())
}

/// Scorer width (recurrent state floats) and weight count.
pub const D: usize = 8;
/// SECURITY: largest record payload accepted from the stream (CWE-400).
pub const MAX_RECORD: usize = 256 * 1024;
/// Frame marker: ASCII record separator + "NXWR".
pub const MAGIC: &[u8; 5] = b"\x1eNXWR";
const HEADER: usize = 5 + 8 + 1;
const STATE_MAGIC: &[u8; 4] = b"NXWD";
const HEXCH: &[u8; 16] = b"0123456789abcdef";

/// The tickable XII-XIII deep topics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WsDeepTopic {
    XiiAirlockInspector,
    XiiRoiSlicer,
    XiiGapDelta,
    XiiA11yGrounder,
    XiiiFuzzSynth,
    XiiiDifferential,
    XiiiTaintLock,
    XiiiAllocAtomic,
    XiiiCommentResweep,
    /// XII deep topic 4: PTY grid + ELF/DWARF/PCAP + GPU texture ingestor (opt-in GPU).
    XiiPtyGpuIngestor,
    /// XII deep topic 4 with the Linux DMA-BUF import path (`dmabuf` records, opt-in GPU, Linux only).
    XiiPtyDmabufIngestor,
}

/// Deep topics whose records need a GPU (opt-in, owner's PC). Kept out of [`WS_DEEP_TOPICS`] so cloud
/// loops never touch a GPU.
pub const WS_DEEP_GPU_TOPICS: [WsDeepTopic; 2] = [
    WsDeepTopic::XiiPtyGpuIngestor,
    WsDeepTopic::XiiPtyDmabufIngestor,
];

/// All nine, in id order.
pub const WS_DEEP_TOPICS: [WsDeepTopic; 9] = [
    WsDeepTopic::XiiAirlockInspector,
    WsDeepTopic::XiiRoiSlicer,
    WsDeepTopic::XiiGapDelta,
    WsDeepTopic::XiiA11yGrounder,
    WsDeepTopic::XiiiFuzzSynth,
    WsDeepTopic::XiiiDifferential,
    WsDeepTopic::XiiiTaintLock,
    WsDeepTopic::XiiiAllocAtomic,
    WsDeepTopic::XiiiCommentResweep,
];

impl WsDeepTopic {
    /// (domain, deep topic index).
    pub fn domain_topic(self) -> (u8, u8) {
        match self {
            Self::XiiAirlockInspector => (12, 0),
            Self::XiiRoiSlicer => (12, 1),
            Self::XiiGapDelta => (12, 2),
            Self::XiiA11yGrounder => (12, 3),
            Self::XiiiFuzzSynth => (13, 0),
            Self::XiiiDifferential => (13, 1),
            Self::XiiiTaintLock => (13, 2),
            Self::XiiiAllocAtomic => (13, 3),
            Self::XiiiCommentResweep => (13, 4),
            Self::XiiPtyGpuIngestor | Self::XiiPtyDmabufIngestor => (12, 4),
        }
    }
    /// Short slug used in engine names and telemetry topics.
    pub fn slug(self) -> &'static str {
        match self {
            Self::XiiAirlockInspector => "xii_0_airlock",
            Self::XiiRoiSlicer => "xii_1_roi",
            Self::XiiGapDelta => "xii_2_gap_delta",
            Self::XiiA11yGrounder => "xii_3_a11y",
            Self::XiiiFuzzSynth => "xiii_0_fuzz",
            Self::XiiiDifferential => "xiii_1_differential",
            Self::XiiiTaintLock => "xiii_2_taint_lock",
            Self::XiiiAllocAtomic => "xiii_3_alloc_atomic",
            Self::XiiiCommentResweep => "xiii_4_comment_resweep",
            Self::XiiPtyGpuIngestor => "xii_4_pty_gpu",
            Self::XiiPtyDmabufIngestor => "xii_4_pty_dmabuf",
        }
    }
    /// The ops a record of this topic may name, in the order records cycle through them.
    pub fn ops(self) -> &'static [&'static str] {
        match self {
            Self::XiiAirlockInspector => &["airlock"],
            Self::XiiRoiSlicer => &["roi"],
            Self::XiiGapDelta => &["gap", "delta"],
            Self::XiiA11yGrounder => &["a11y"],
            Self::XiiiFuzzSynth => &["fuzz"],
            Self::XiiiDifferential => &["diff"],
            Self::XiiiTaintLock => &["taint", "lock"],
            Self::XiiiAllocAtomic => &["alloc"],
            Self::XiiiCommentResweep => &["comment", "resweep"],
            Self::XiiPtyGpuIngestor => &["pty", "gpu"],
            Self::XiiPtyDmabufIngestor => &["pty", "dmabuf"],
        }
    }
    /// The per-copy configuration: copy #n gets its own seed and numeric parameters, so the
    /// eight copies are eight distinct real configurations.
    pub fn config(self, copy: u8) -> Result<DeepConfig> {
        if !(1..=8).contains(&copy) {
            return Err(bad("deep: copy must be 1..=8"));
        }
        let c = copy as f64;
        let mut p = BTreeMap::new();
        p.insert("gain".to_string(), 0.5 + 0.02 * c);
        p.insert("variant".to_string(), 3.0 * c);
        let extra: &[(&str, f64)] = match self {
            Self::XiiAirlockInspector => &[("w", 40.0 + 12.0 * c), ("h", 24.0 + 6.0 * c)],
            Self::XiiRoiSlicer => &[
                ("w", 256.0 + 16.0 * c),
                ("h", 160.0),
                ("thumb", 48.0 + 8.0 * c),
            ],
            Self::XiiGapDelta => &[
                ("threshold", 0.3 + 0.05 * c),
                ("dw", 112.0 + 16.0 * c),
                ("dh", 96.0),
            ],
            Self::XiiA11yGrounder => &[("iou", 0.3 + 0.05 * c)],
            Self::XiiiFuzzSynth => &[],
            Self::XiiiDifferential => &[("cases", 2.0 + (copy % 3) as f64)],
            Self::XiiiTaintLock => &[],
            Self::XiiiAllocAtomic => &[],
            Self::XiiiCommentResweep => &[("slices", 2.0 + c)],
            // Frame width (multiple of the 16-px patch) and embedding width differ per copy.
            Self::XiiPtyGpuIngestor | Self::XiiPtyDmabufIngestor => {
                &[("gw", 32.0 + 16.0 * c), ("gdim", 8.0 + 4.0 * c)]
            }
        };
        for (k, v) in extra {
            p.insert((*k).to_string(), *v);
        }
        let (d, t) = self.domain_topic();
        Ok(DeepConfig {
            copy,
            seed: (d as u64) << 32 | (t as u64) << 16 | copy as u64,
            params: p,
        })
    }
}

fn param(cfg: &DeepConfig, k: &str) -> Result<f64> {
    cfg.params
        .get(k)
        .copied()
        .ok_or_else(|| bad(format!("deep: config param `{k}` missing")))
}

/// The k-th record (`{"op", "in"}`) an engine with `cfg` is fed in the tests and examples:
/// the profile fixture for the op, with the copy's parameters applied.
pub fn deep_record(topic: WsDeepTopic, cfg: &DeepConfig, k: u64) -> Result<Value> {
    let ops = topic.ops();
    let op = ops[(k as usize) % ops.len()];
    let seed = param(cfg, "variant")? as u64 + k;
    let mut v = match op {
        "airlock" => {
            let mut f = fixture(ProfileTopic::XiiAirlockMagic, seed);
            f["w"] = json!(param(cfg, "w")? as u64 + 4 * k);
            f["h"] = json!(param(cfg, "h")? as u64 + 2 * k);
            f
        }
        "roi" => {
            let mut f = fixture(ProfileTopic::XiiRoiSlicer, k);
            f["w"] = json!(param(cfg, "w")? as u64);
            f["h"] = json!(param(cfg, "h")? as u64);
            f["thumb"] = json!(param(cfg, "thumb")? as u64);
            f["seed"] = json!(seed);
            f
        }
        "gap" => {
            let mut f = fixture(ProfileTopic::XiiObservationGap, k);
            f["threshold"] = json!(param(cfg, "threshold")?);
            f
        }
        "delta" => {
            let mut f = fixture(ProfileTopic::XiiDeltaFrame, seed);
            f["w"] = json!(param(cfg, "dw")? as u64);
            f["h"] = json!(param(cfg, "dh")? as u64);
            f
        }
        "a11y" => {
            let mut f = fixture(ProfileTopic::XiiA11yGrounding, seed);
            f["min_iou"] = json!(param(cfg, "iou")?);
            f
        }
        "pty" => fixture(ProfileTopic::XiiPtyBinary, seed),
        "gpu" | "dmabuf" => {
            let mut f = crate::fourth_mode_gpu_texture::fixture_job(seed);
            f["w"] = json!(param(cfg, "gw")? as u64);
            f["dim"] = json!(param(cfg, "gdim")? as u64);
            f
        }
        "fuzz" => fixture(ProfileTopic::XiiiFuzzHarness, seed),
        "diff" => {
            let mut f = fixture(ProfileTopic::XiiiDifferential, seed);
            f["kernel"] = json!(["unrolled8", "no_tail", "avx2"][(seed % 3) as usize]);
            f["cases"] = json!(param(cfg, "cases")? as u64);
            f
        }
        "taint" => fixture(ProfileTopic::XiiiTaintFlow, seed),
        "lock" => fixture(ProfileTopic::XiiiLockOrder, seed),
        "alloc" => fixture(ProfileTopic::XiiiAllocAtomicLint, seed),
        "comment" => fixture(ProfileTopic::XiiiCommentGuard, seed),
        "resweep" => {
            let before = fixture(ProfileTopic::XiiiPostureSeal, seed % 6)["files"].clone();
            let mut after = before.as_object().cloned().unwrap_or_default();
            // A "git diff": one file fixed, one deleted, one added.
            after.insert("src/m1.rs".into(), json!("fn b1(p: &std::path::Path) -> std::io::Result<std::fs::File> {\n    std::fs::OpenOptions::new().write(true).create_new(true).open(p)\n}\n"));
            after.remove("src/m2.rs");
            after.insert(
                format!("src/new_{seed}.rs"),
                json!(
                    "fn grow(n: usize, k: usize) -> Vec<u8> {\n    Vec::with_capacity(n * k)\n}\n"
                ),
            );
            json!({"before": before, "after": Value::Object(after), "slices": param(cfg, "slices")? as u64})
        }
        _ => return Err(bad("deep: unknown op")),
    };
    if let Value::Object(m) = &mut v {
        m.remove("op");
    }
    Ok(json!({"op": op, "in": v}))
}

/// Frames a record for the stream: `0x1E "NXWR" <8 lower-hex length> ":" <JSON>`.
pub fn frame_record(record: &Value) -> Result<Vec<u8>> {
    let body = serde_json::to_vec(record)?;
    if body.len() > MAX_RECORD {
        return Err(sec("deep: record over cap"));
    }
    let mut v = MAGIC.to_vec();
    v.extend(format!("{:08x}:", body.len()).bytes());
    v.extend(body);
    Ok(v)
}

/// Parses the stream output back into its record lines (the JSON objects).
pub fn output_records(out: &[u8]) -> Vec<Value> {
    out.split(|b| *b == b'\n')
        .filter(|l| l.first() == Some(&b'{'))
        .filter_map(|l| serde_json::from_slice(l).ok())
        .collect()
}

// -----------------------------------------------------------------------------
// Real SIMD candidate for the differential tester (XIII 1)
// -----------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn sumsq_avx2_impl(v: &[f32]) -> f64 {
    use std::arch::x86_64::*;
    let mut acc0 = _mm256_setzero_pd();
    let mut acc1 = _mm256_setzero_pd();
    // chunks_exact keeps the tail via remainder(), which as_chunks would return separately.
    #[allow(clippy::chunks_exact_to_as_chunks)]
    let ch = v.chunks_exact(8);
    let rem = ch.remainder();
    for c in ch {
        // SECURITY: `c` has exactly 8 f32 (chunks_exact), so the unaligned 256-bit load stays
        // in bounds (CWE-125).
        let x = _mm256_loadu_ps(c.as_ptr());
        let lo = _mm256_cvtps_pd(_mm256_castps256_ps128(x));
        let hi = _mm256_cvtps_pd(_mm256_extractf128_ps(x, 1));
        acc0 = _mm256_add_pd(acc0, _mm256_mul_pd(lo, lo));
        acc1 = _mm256_add_pd(acc1, _mm256_mul_pd(hi, hi));
    }
    let mut lanes = [0f64; 4];
    _mm256_storeu_pd(lanes.as_mut_ptr(), _mm256_add_pd(acc0, acc1));
    lanes.iter().sum::<f64>() + rem.iter().map(|x| *x as f64 * *x as f64).sum::<f64>()
}

/// Sum of squares with AVX2 (f32 lanes widened to f64). None when the CPU has no AVX2.
pub fn sumsq_avx2(v: &[f32]) -> Option<f64> {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: the avx2 feature was detected at run time just above.
            return Some(unsafe { sumsq_avx2_impl(v) });
        }
    }
    let _ = v;
    None
}

fn sumsq_ref(v: &[f32]) -> f64 {
    v.iter().map(|x| *x as f64 * *x as f64).sum()
}

/// Runs one record op on the real primitive.
pub fn run_op(op: &str, input: &Value) -> Result<Value> {
    let topic = match op {
        "airlock" => ProfileTopic::XiiAirlockMagic,
        "roi" => ProfileTopic::XiiRoiSlicer,
        "gap" => ProfileTopic::XiiObservationGap,
        "delta" => ProfileTopic::XiiDeltaFrame,
        "a11y" => ProfileTopic::XiiA11yGrounding,
        "fuzz" => ProfileTopic::XiiiFuzzHarness,
        "taint" => ProfileTopic::XiiiTaintFlow,
        "lock" => ProfileTopic::XiiiLockOrder,
        "alloc" => ProfileTopic::XiiiAllocAtomicLint,
        "comment" => ProfileTopic::XiiiCommentGuard,
        "pty" => ProfileTopic::XiiPtyBinary,
        "gpu" => ProfileTopic::XiiGpuTexture,
        "dmabuf" => ProfileTopic::XiiDmabufTexture,
        "diff" if input.get("kernel").and_then(Value::as_str) == Some("avx2") => {
            if sumsq_avx2(&[]).is_none() {
                return Err(bad("differential: AVX2 not available on this CPU"));
            }
            let g = |k: &str| {
                input
                    .get(k)
                    .cloned()
                    .ok_or_else(|| bad(format!("differential: `{k}` missing")))
            };
            let lens: Vec<usize> = serde_json::from_value(g("lens")?)?;
            let (seed, cases, eps): (u64, usize, f64) = (
                serde_json::from_value(g("seed")?)?,
                serde_json::from_value(g("cases")?)?,
                serde_json::from_value(g("eps")?)?,
            );
            let r = crate::fourth_mode_swe_harness::differential_f32(
                seed,
                &lens,
                cases,
                eps,
                sumsq_ref,
                |v| sumsq_avx2(v).unwrap_or(f64::NAN),
            )?;
            return Ok(serde_json::to_value(r)?);
        }
        "diff" => ProfileTopic::XiiiDifferential,
        "resweep" => return resweep(input),
        _ => return Err(bad("deep: unknown op")),
    };
    run_topic(topic, input)
}

/// git-diff re-sweep: full posture sweep of `before`, then the changed paths of `after`
/// (content hash differs, added or deleted) are re-audited; the rest keep their results.
fn resweep(input: &Value) -> Result<Value> {
    use crate::fourth_mode_swe_advisors::PostureSweep;
    let g = |k: &str| {
        input
            .get(k)
            .cloned()
            .ok_or_else(|| bad(format!("resweep: `{k}` missing")))
    };
    let before: SourceMap = serde_json::from_value(g("before")?)?;
    let after: SourceMap = serde_json::from_value(g("after")?)?;
    let slices: usize = serde_json::from_value(g("slices")?)?;
    if before.len() > 4096 || after.len() > 4096 || slices == 0 || slices > 4096 {
        return Err(bad("resweep: at most 4096 files and 1..4096 slices"));
    }
    let mut sw = PostureSweep::plan(&before, slices)?;
    while !sw.done() {
        sw.step(&before, 1)?;
    }
    let root_before = hex::encode(sw.root()?);
    let mut changed: Vec<String> = after
        .iter()
        .filter(|(p, t)| before.get(*p) != Some(*t))
        .map(|(p, _)| p.clone())
        .collect();
    changed.extend(before.keys().filter(|p| !after.contains_key(*p)).cloned());
    changed.sort();
    let reaudited = sw.resweep(&after, &changed)?;
    // Reference: a fresh full sweep of `after` must give the same Merkle root.
    let mut fresh = PostureSweep::plan(&after, slices)?;
    while !fresh.done() {
        fresh.step(&after, 1)?;
    }
    let root_after = hex::encode(sw.root()?);
    Ok(
        json!({"changed": changed, "reaudited": reaudited, "files": after.len(), "root_before": root_before, "root_after": root_after,
              "matches_full_sweep": root_after == hex::encode(fresh.root()?)}),
    )
}

// -----------------------------------------------------------------------------
// The engine
// -----------------------------------------------------------------------------

/// One XII-XIII deep engine copy.
#[derive(Debug, Clone)]
pub struct WsDeepEngine {
    topic: WsDeepTopic,
    cfg: DeepConfig,
    name: String,
    emb: Vec<[f32; D]>,
    w: Vec<f32>,
    w_ref: Vec<f32>,
    h: Vec<f32>,
    records: u64,
    pending: Vec<u8>,
}

fn xorshift(s: &mut u64) -> u64 {
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    *s
}

fn step(w: &[f32], emb: &[[f32; D]], h: &mut [f32], b: u8) -> u8 {
    let mut n = [0f32; D];
    for (i, ni) in n.iter_mut().enumerate() {
        let mut a = emb[b as usize][i];
        for j in 0..D {
            a += w[i * D + j] * h[j];
        }
        *ni = a.tanh();
    }
    h.copy_from_slice(&n);
    ((h[0] + 1.0) * 8.0).clamp(0.0, 15.0) as u8
}

impl WsDeepEngine {
    /// Builds copy `copy` (1..=8) of `topic`.
    pub fn new(topic: WsDeepTopic, copy: u8) -> Result<Self> {
        let cfg = topic.config(copy)?;
        let gain = param(&cfg, "gain")? as f32;
        let mut s = cfg.seed ^ 0x9E37_79B9_7F4A_7C15;
        let w: Vec<f32> = (0..D * D)
            .map(|_| ((xorshift(&mut s) >> 40) as f32 / (1u64 << 24) as f32 - 0.5) * gain)
            .collect();
        let emb = (0..256u16)
            .map(|b| {
                let d = Sha256::digest([cfg.seed.to_le_bytes().as_slice(), &[b as u8]].concat());
                let mut e = [0f32; D];
                for (i, x) in e.iter_mut().enumerate() {
                    *x = d[i] as f32 / 255.0 - 0.5;
                }
                e
            })
            .collect();
        Ok(Self {
            topic,
            name: format!("{} #{copy}", topic.slug()),
            cfg,
            emb,
            w_ref: w.clone(),
            w,
            h: vec![0.0; D],
            records: 0,
            pending: Vec::new(),
        })
    }
    pub fn topic_kind(&self) -> WsDeepTopic {
        self.topic
    }
    /// Records completed so far (part of the state).
    pub fn records(&self) -> u64 {
        self.records
    }

    /// Drops leading bytes until `pending` is a prefix of a frame; returns a complete payload.
    fn try_frame(&mut self) -> Option<Vec<u8>> {
        loop {
            let n = self.pending.len().min(MAGIC.len());
            if self.pending[..n] != MAGIC[..n] {
                self.pending.remove(0);
                continue;
            }
            if self.pending.len() < HEADER {
                return None;
            }
            // SECURITY: the length is exactly 8 hex digits followed by ':' and is capped.
            let len = std::str::from_utf8(&self.pending[5..13])
                .ok()
                .filter(|s| s.bytes().all(|c| c.is_ascii_hexdigit()))
                .and_then(|s| usize::from_str_radix(s, 16).ok());
            match len {
                Some(l) if l <= MAX_RECORD && self.pending[13] == b':' => {
                    if self.pending.len() < HEADER + l {
                        return None;
                    }
                    let payload = self.pending[HEADER..].to_vec();
                    self.pending.clear();
                    return Some(payload);
                }
                _ => {
                    self.pending.remove(0);
                    if self.pending.is_empty() {
                        return None;
                    }
                }
            }
        }
    }

    fn process(&mut self, payload: &[u8], novelty: u8) -> Vec<u8> {
        let seq = self.records;
        self.records += 1;
        let res = (|| -> Result<(String, Value)> {
            let v: Value =
                serde_json::from_slice(payload).map_err(|_| bad("record is not JSON"))?;
            let op = v
                .get("op")
                .and_then(Value::as_str)
                .ok_or_else(|| bad("record has no op"))?
                .to_string();
            // SECURITY: only this topic's ops (allow-list, CWE-20).
            if !self.topic.ops().contains(&op.as_str()) {
                return Err(bad(format!("op `{op}` is not served by this engine")));
            }
            let out = run_op(&op, v.get("in").ok_or_else(|| bad("record has no input"))?)?;
            Ok((op, canonical_floats(out)))
        })();
        let line = match res {
            Ok((op, out)) => json!({"seq": seq, "op": op, "novelty": novelty, "out": out}),
            Err(e) => json!({"seq": seq, "novelty": novelty, "error": e.to_string()}),
        };
        serde_json::to_vec(&line).unwrap_or_default()
    }
}

impl DeepEngine for WsDeepEngine {
    fn domain(&self) -> u8 {
        self.topic.domain_topic().0
    }
    fn topic(&self) -> u8 {
        self.topic.domain_topic().1
    }
    fn name(&self) -> &str {
        &self.name
    }
    fn config(&self) -> &DeepConfig {
        &self.cfg
    }
    fn run(&mut self, input: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(input.len() + 64);
        for &b in input {
            let nib = step(&self.w, &self.emb, &mut self.h, b);
            out.push(HEXCH[nib as usize]);
            self.pending.push(b);
            if let Some(p) = self.try_frame() {
                out.push(b'\n');
                let line = self.process(&p, nib);
                out.extend(line);
                out.push(b'\n');
            }
        }
        Ok(out)
    }
    fn save_state(&self) -> Vec<u8> {
        let mut v = STATE_MAGIC.to_vec();
        v.push(1);
        v.push(D as u8);
        v.extend(self.records.to_le_bytes());
        for x in self.w.iter().chain(&self.h) {
            v.extend(x.to_le_bytes());
        }
        v.extend((self.pending.len() as u32).to_le_bytes());
        v.extend(&self.pending);
        v
    }
    fn load_state(&mut self, s: &[u8]) -> Result<()> {
        let fixed = 4 + 2 + 8 + (D * D + D) * 4 + 4;
        // SECURITY: strict format check before anything is used (CWE-502, CWE-20).
        if s.len() < fixed || &s[..4] != STATE_MAGIC || s[4] != 1 || s[5] != D as u8 {
            return Err(sec("deep state: bad header"));
        }
        let plen =
            u32::from_le_bytes([s[fixed - 4], s[fixed - 3], s[fixed - 2], s[fixed - 1]]) as usize;
        if plen > HEADER + MAX_RECORD || s.len() != fixed + plen {
            return Err(sec("deep state: bad length"));
        }
        let f: Vec<f32> = s[14..fixed - 4]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        if f.iter().any(|x| !x.is_finite() || x.abs() > 1e6) {
            return Err(sec("deep state: non-finite or out-of-range float"));
        }
        self.records = u64::from_le_bytes(s[6..14].try_into().map_err(|_| sec("deep state"))?);
        self.w = f[..D * D].to_vec();
        self.h = f[D * D..].to_vec();
        self.pending = s[fixed..].to_vec();
        Ok(())
    }
    fn quality(&mut self, probe: &[u8]) -> Result<f64> {
        let (mut agree, mut total) = (0usize, 0usize);
        for sample in [
            probe,
            b"calibration: the quick brown fox 0123456789".as_slice(),
        ] {
            let (mut h, mut hr) = (vec![0f32; D], vec![0f32; D]);
            for &b in sample.iter().take(1 << 16) {
                let a = step(&self.w, &self.emb, &mut h, b);
                let r = step(&self.w_ref, &self.emb, &mut hr, b);
                agree += (a == r) as usize;
                total += 1;
            }
        }
        Ok(agree as f64 / total.max(1) as f64)
    }
    fn weights_mut(&mut self) -> Option<&mut Vec<f32>> {
        Some(&mut self.w)
    }
    fn recurrent_state_mut(&mut self) -> Option<&mut Vec<f32>> {
        Some(&mut self.h)
    }
}

/// The framed stream of records `k0..k0+n` for an engine copy.
pub fn deep_stream(topic: WsDeepTopic, cfg: &DeepConfig, k0: u64, n: u64) -> Result<Vec<u8>> {
    let mut v = Vec::new();
    for k in k0..k0 + n {
        v.extend(frame_record(&deep_record(topic, cfg, k)?)?);
    }
    Ok(v)
}

// -----------------------------------------------------------------------------
// Generic columns the shared harness does not cover yet (12, 13, 24)
// -----------------------------------------------------------------------------

fn ev(e: &dyn DeepEngine, col: DeepColumn, detail: String) -> Result<DeepEvidence> {
    let c = e.config();
    c.validate()?;
    Ok(DeepEvidence {
        cap_id: deep_cap_id(e.domain(), e.topic(), c.copy, col)?,
        column: col,
        domain: e.domain(),
        topic: e.topic(),
        copy: c.copy,
        engine: e.name().to_string(),
        config_sha256: c.sha256(),
        detail,
    })
}

fn run_from(e: &mut dyn DeepEngine, s0: &[u8], input: &[u8]) -> Result<Vec<u8>> {
    e.load_state(s0)?;
    if input.len() > crate::fourth_mode_deep_grid::MAX_INPUT {
        return Err(sec("deep: input over cap"));
    }
    e.run(input)
}

/// Column 12: an engine output over 250 tokens is intercepted by the real Airlock, archived
/// losslessly in SQLite (content read back byte-exact) and replaced by a short concept map; a
/// small output passes through unchanged.
pub fn check_airlock_interception(
    e: &mut dyn DeepEngine,
    small: &[u8],
    big: &[u8],
) -> Result<DeepEvidence> {
    use nexus_airlock::{estimate_tokens, Airlock, AirlockOutcome};
    let s0 = e.save_state();
    let (os, ob) = (run_from(e, &s0, small)?, run_from(e, &s0, big)?);
    e.load_state(&s0)?;
    let store = nexus_store::NexusStore::open_in_memory()
        .map_err(|x| bad(format!("airlock store: {x}")))?;
    let air = Airlock::new();
    let tool = crate::telemetry_bus::id_of(e.name());
    let small_tokens = estimate_tokens(&String::from_utf8_lossy(&os));
    match air
        .intercept(&tool, "{}", &os, None, &store)
        .map_err(|x| bad(format!("airlock: {x}")))?
    {
        AirlockOutcome::PassThrough { text, token_count }
            if text.as_bytes() == os.as_slice() && token_count <= 250 => {}
        _ => {
            return Err(bad(format!(
                "airlock: small output ({small_tokens} tokens) was not passed through unchanged"
            )))
        }
    }
    let (id, orig, comp) = match air
        .intercept(&tool, "{}", &ob, None, &store)
        .map_err(|x| bad(format!("airlock: {x}")))?
    {
        AirlockOutcome::Intercepted {
            artifact_id,
            concept_map,
            original_tokens,
            compressed_tokens,
            byte_size,
            ..
        } => {
            if original_tokens <= 250
                || compressed_tokens >= original_tokens
                || concept_map.is_empty()
                || byte_size != ob.len()
            {
                return Err(bad("airlock: interception did not compress"));
            }
            (artifact_id, original_tokens, compressed_tokens)
        }
        _ => return Err(bad("airlock: large output was not intercepted")),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    let art = store
        .get_artifact(&id, now)
        .map_err(|x| bad(format!("airlock store: {x}")))?
        .ok_or_else(|| bad("airlock: artifact missing"))?;
    if art.raw_payload != ob {
        return Err(sec(
            "airlock: archived payload differs from the engine output",
        ));
    }
    ev(e, DeepColumn::AirlockInterception, format!("{small_tokens}-token output passed through; {orig}-token output intercepted to a {comp}-token concept map, archive {} byte-exact", &id[..12.min(id.len())]))
}

/// Column 13: engine outputs are projected into the shared 512-D anchor space
/// (`anchor_from_tokens`): unit norm, identical runs land on the same anchor, the same concepts in
/// another order and multiplicity land on it too, and a different output lands elsewhere.
pub fn check_anchor_alignment(e: &mut dyn DeepEngine, a: &[u8], b: &[u8]) -> Result<DeepEvidence> {
    use crate::fourth_mode_world_vision::{anchor_from_tokens, concept_tokens};
    let s0 = e.save_state();
    let (oa, oa2, ob) = (
        run_from(e, &s0, a)?,
        run_from(e, &s0, a)?,
        run_from(e, &s0, b)?,
    );
    e.load_state(&s0)?;
    let toks = |o: &[u8]| concept_tokens(&String::from_utf8_lossy(o));
    let (ta, tb) = (toks(&oa), toks(&ob));
    let (va, va2, vb) = (
        anchor_from_tokens(&ta),
        anchor_from_tokens(&toks(&oa2)),
        anchor_from_tokens(&tb),
    );
    // Same concepts in another order and multiplicity (reversed, every concept twice).
    let mut other: Vec<String> = ta.iter().rev().cloned().collect();
    other.extend(ta.iter().cloned());
    let vo = anchor_from_tokens(&other);
    let dot = |x: &[f32], y: &[f32]| {
        x.iter()
            .zip(y)
            .map(|(p, q)| (*p as f64) * (*q as f64))
            .sum::<f64>()
    };
    let norm = dot(&va, &va).sqrt();
    let (same, surface, diff) = (dot(&va, &va2), dot(&va, &vo), dot(&va, &vb));
    let sets_differ = ta.iter().collect::<std::collections::BTreeSet<_>>()
        != tb.iter().collect::<std::collections::BTreeSet<_>>();
    if va.len() != 512
        || (norm - 1.0).abs() > 1e-4
        || (same - 1.0).abs() > 1e-5
        || (surface - 1.0).abs() > 1e-4
        || !sets_differ
        || diff > 1.0 - 1e-4
    {
        return Err(bad(format!(
            "anchor: norm {norm:.5}, same {same:.5}, surface {surface:.5}, other {diff:.5}"
        )));
    }
    ev(e, DeepColumn::AnchorAlignment, format!("512-D anchors: identical run cos {same:.4}, reordered concepts cos {surface:.4}, other output cos {diff:.4}"))
}

/// Column 24: each run publishes progress on the shared telemetry bus (the one the SSE route
/// `/v1/nexus/telemetry/stream` serves). The subscriber receives an ordered stream that ends
/// with `done`, delivered events of one job are at least one 60-FPS frame apart, every update is
/// accounted for (delivered + coalesced), and outputs equal plain runs.
pub fn check_telemetry_stream(
    e: &mut dyn DeepEngine,
    inputs: &[Vec<u8>],
    topic: &str,
) -> Result<DeepEvidence> {
    use crate::telemetry_bus::{id_of, publish, subscribe, TelemetryKind};
    if inputs.is_empty() || !crate::telemetry_bus::valid_name(topic) {
        return Err(bad("telemetry: need inputs and a valid topic"));
    }
    let s0 = e.save_state();
    let mut plain = Vec::new();
    for x in inputs {
        plain.push(e.run(x)?);
    }
    e.load_state(&s0)?;
    let id = id_of(&format!(
        "{}-{}-{}",
        e.name(),
        e.config().copy,
        std::process::id()
    ));
    let mut rx = subscribe();
    let n = inputs.len();
    let mut streamed = Vec::new();
    for (k, x) in inputs.iter().enumerate() {
        streamed.push(e.run(x)?);
        publish(
            topic,
            &id,
            TelemetryKind::Progress,
            (k + 1) as f64,
            Some(n as f64),
            k + 1 == n,
        );
    }
    e.load_state(&s0)?;
    let mut got = Vec::new();
    while let Ok(x) = rx.try_recv() {
        if x.topic == topic && x.id == id {
            got.push(x);
        }
    }
    let accounted: u64 = got.iter().map(|x| 1 + x.coalesced).sum();
    let ordered = got
        .windows(2)
        .all(|w| w[0].seq < w[1].seq && w[0].value <= w[1].value);
    let paced = got
        .windows(2)
        .all(|w| w[1].done || w[1].at_unix_ms >= w[0].at_unix_ms + 16);
    let last_ok = got
        .last()
        .is_some_and(|l| l.done && l.value == n as f64 && l.total == Some(n as f64));
    if streamed != plain
        || got.is_empty()
        || !ordered
        || !paced
        || !last_ok
        || accounted != n as u64
    {
        return Err(bad(format!("telemetry: {} events, accounted {accounted}/{n}, ordered {ordered}, paced {paced}, last {last_ok}", got.len())));
    }
    ev(e, DeepColumn::Telemetry, format!("{} of {n} updates delivered on `{topic}` (rest coalesced at 60 FPS); ordered, done-terminated, outputs unchanged", got.len()))
}

/// Column 2: the engine's saved state is written as 4 KiB cells and read back through the
/// double-buffered ring arena of `nexus-fm-sys` (CAP-010: io_uring on Linux, IoRing, the kernel
/// half of DirectStorage, on Windows). Both slots are queued before the engine computes and reaped
/// after it, so the read overlaps compute; the bytes equal the saved state and the engine loaded
/// from the prefetched slot gives the same output. A kernel that refuses io_uring / IoRing fails the
/// check (the arena's reader-thread fallback does not count).
pub fn check_prefetch(
    e: &mut dyn DeepEngine,
    input: &[u8],
    dir: &std::path::Path,
) -> Result<DeepEvidence> {
    use nexus_fm_sys::arena::{Backend, RingArena};
    const CELL: usize = 4096;
    let sys = |x: nexus_fm_sys::SysError| bad(format!("prefetch: {x}"));
    let s0 = e.save_state();
    let cells = s0.len().div_ceil(CELL).max(1);
    if cells > 4096 {
        return Err(sec("prefetch: state over 16 MiB of cells"));
    }
    let path = dir.join(format!("deep_state_{}.cells", &e.config().sha256()[..16]));
    let mut padded = s0.clone();
    padded.resize(cells * CELL, 0);
    std::fs::write(&path, &padded)?;
    let want_backend = if cfg!(windows) {
        Backend::IoRing
    } else {
        Backend::IoUring
    };
    let mut arena = RingArena::new(&path, CELL, cells, want_backend).map_err(sys)?;
    if arena.backend() != want_backend {
        let _ = std::fs::remove_file(&path);
        return Err(bad(format!(
            "prefetch: kernel refused {want_backend:?}; reader-thread fallback does not count"
        )));
    }
    let offsets: Vec<u64> = (0..cells as u64).map(|i| i * CELL as u64).collect();
    arena.begin_load(0, &offsets).map_err(sys)?;
    arena.begin_load(1, &offsets).map_err(sys)?;
    // Compute while both slots are in flight.
    let want = run_from(e, &s0, input)?;
    let got0 = arena.finish_load(0).map_err(sys)?[..s0.len()].to_vec();
    let got1 = arena.finish_load(1).map_err(sys)?[..s0.len()].to_vec();
    drop(arena);
    let _ = std::fs::remove_file(&path);
    if got0 != s0 || got1 != s0 {
        return Err(sec(
            "prefetch: prefetched cells differ from the saved state",
        ));
    }
    let again = run_from(e, &got0, input)?;
    e.load_state(&s0)?;
    if again != want {
        return Err(bad(
            "prefetch: engine loaded from the prefetched slot behaves differently",
        ));
    }
    ev(e, DeepColumn::Prefetch, format!("{cells} state cells x 2 slots queued on {want_backend:?} before compute, reaped after; bytes and output equal"))
}
