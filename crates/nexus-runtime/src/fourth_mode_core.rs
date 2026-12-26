// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_core.rs
// @security NIST SP 800-53 SI-7 / SI-10 / SC-13 / SC-28, NIST SSDF PW.5 / PW.8, OWASP ASVS L2 V5.1 / V6,
//           CWE-20 / CWE-22 / CWE-190 / CWE-345 / CWE-400 / CWE-770
// Purpose: Fourth Model Mode, Domain I core pieces built 2026-12-07 (thread "Build fourth-mode slice
//          swarms and sweeps"). Opt-in: nothing in the default runtime path calls this module; the
//          fourth-mode routes and tests do.
//            - T2_GROUPED 1.58-bit ternary dtype with U8 / F32 companions          (CAP-002)
//            - zero-decompression ternary dot on packed 2-bit codes                 (CAP-018)
//            - per-layer precision elasticity under a bit budget                   (CAP-019)
//            - `.nxdelta` append-only copy-on-write overlay sidecar                (CAP-006)
//            - always-resident hot core trunk planner                               (CAP-008)
//            - Horizon-K lookahead router + prefetch queue                          (CAP-009)
//            - sectioned execution with O(1) SSM state handoff                      (CAP-013)
//            - carved-delta extraction and re-integration into the parent           (CAP-015)
//            - content-addressed micro-cell pool (CAS dedup)                        (CAP-020)
//            - low-rank residual error compensation (power iteration)               (CAP-024)
//            - pre-swizzled AVX2 / AVX-512 / NEON / WGPU row-panel tiles             (CAP-025)
//            - intra-layer streaming FFN under a working-buffer budget              (CAP-030)
//            - active-vocabulary LM-head slicing                                     (CAP-031)
//            - layer schedule interpreter (skip / loop / branch)                     (CAP-032)
//            - deterministic integer accumulator dot                                 (CAP-034)
//            - in-flight slice-size resizing that never overstates coverage          (CAP-037)
//            - software RAID-0 striping across several files                         (CAP-039)
//            - signed, auto-calibrated hardware profile header (Ed25519)            (CAP-040)
// Scope:   unit scale and in-process. Nothing here touches a GPU, opens a device, or reads files
//          other than the ones the caller names (striping). Claims about 600B scale, NVMe queues or
//          wall-clock targets are NOT made by this module; see docs/features/fourth-mode-swarm-sweeps.md.
// Inputs:  caller-supplied tensors, byte buffers and paths (trust boundary: route handlers validate
//          sizes before calling; every function here re-checks its own bounds and fails closed).
// Dependencies: sha2 + hex (digests), ring (Ed25519, already pinned in the workspace), serde.
//          No new crates.
// =============================================================================

use crate::error::{Result, RuntimeError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

/// Hard upper bound on elements any single call here will process (CWE-400 / CWE-770).
pub const MAX_CORE_ELEMENTS: usize = 64 * 1024 * 1024;

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}

fn sha256_hex(parts: &[&[u8]]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    hex::encode(h.finalize())
}

// =============================================================================
// CAP-002 / CAP-018: T2_GROUPED ternary dtype
// =============================================================================

/// 2-bit code for 0 / +1 / -1. `0b11` is never written and is rejected on read (CWE-20).
const T2_ZERO: u8 = 0b00;
const T2_POS: u8 = 0b01;
const T2_NEG: u8 = 0b10;

/// `T2_GROUPED` tensor: four ternary codes per byte plus one f32 absmean scale per group.
///
/// Storage is 2 bits per weight + 32 / `group_size` bits of scale, i.e. ~2.25 bits at G=128,
/// with 1.58 bits of information per weight.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct T2GroupedTensor {
    pub len: usize,
    pub group_size: usize,
    /// Packed codes, little-end first: element `i` lives in byte `i / 4`, bits `2 * (i % 4)`.
    pub codes: Vec<u8>,
    /// One scale per group (`ceil(len / group_size)` entries).
    pub scales: Vec<f32>,
}

impl T2GroupedTensor {
    /// Quantises `w` to ternary with a per-group absmean scale (BitNet b1.58 rule:
    /// `q = clamp(round(w / mean|w|), -1, 1)`).
    ///
    /// # Errors
    /// `group_size` must be 1..=4096 and a multiple of 4; values must be finite; `len` is capped.
    /// # Security
    /// Bounded sizes (CWE-400), finite-only input (CWE-20).
    pub fn encode(w: &[f32], group_size: usize) -> Result<Self> {
        if group_size == 0 || group_size > 4096 || !group_size.is_multiple_of(4) {
            return Err(bad(
                "T2_GROUPED group_size must be a multiple of 4 in 4..=4096",
            ));
        }
        if w.len() > MAX_CORE_ELEMENTS {
            return Err(bad("T2_GROUPED tensor too large"));
        }
        if w.iter().any(|v| !v.is_finite()) {
            return Err(bad("T2_GROUPED input must be finite"));
        }
        let mut codes = vec![0u8; w.len().div_ceil(4)];
        let mut scales = Vec::with_capacity(w.len().div_ceil(group_size));
        for (g, chunk) in w.chunks(group_size).enumerate() {
            let mean_abs = chunk.iter().map(|v| v.abs()).sum::<f32>() / chunk.len() as f32;
            let scale = if mean_abs > 0.0 { mean_abs } else { 1.0 };
            scales.push(scale);
            for (j, &v) in chunk.iter().enumerate() {
                let q = (v / scale).round().clamp(-1.0, 1.0) as i8;
                let i = g * group_size + j;
                let code = match q {
                    1 => T2_POS,
                    -1 => T2_NEG,
                    _ => T2_ZERO,
                };
                codes[i / 4] |= code << (2 * (i % 4));
            }
        }
        Ok(Self {
            len: w.len(),
            group_size,
            codes,
            scales,
        })
    }

    /// Checks the internal lengths and that no reserved `0b11` code is present (CWE-20, CWE-125).
    pub fn validate(&self) -> Result<()> {
        if self.group_size == 0 || !self.group_size.is_multiple_of(4) || self.group_size > 4096 {
            return Err(bad("T2_GROUPED bad group size"));
        }
        if self.codes.len() != self.len.div_ceil(4)
            || self.scales.len() != self.len.div_ceil(self.group_size)
        {
            return Err(bad("T2_GROUPED length mismatch"));
        }
        if self.scales.iter().any(|s| !s.is_finite()) {
            return Err(bad("T2_GROUPED non-finite scale"));
        }
        for i in 0..self.len {
            if (self.codes[i / 4] >> (2 * (i % 4))) & 0b11 == 0b11 {
                return Err(bad("T2_GROUPED reserved code 0b11"));
            }
        }
        Ok(())
    }

    /// Ternary value of element `i` (-1, 0, +1).
    pub fn trit(&self, i: usize) -> i8 {
        match (self.codes[i / 4] >> (2 * (i % 4))) & 0b11 {
            T2_POS => 1,
            T2_NEG => -1,
            _ => 0,
        }
    }

    /// Companion `U8` view for readers without T2 support: one byte per weight, 0 / 1 / 2 for -1 / 0 / +1.
    pub fn companion_u8(&self) -> Vec<u8> {
        (0..self.len).map(|i| (self.trit(i) + 1) as u8).collect()
    }

    /// Companion `F32` fallback: the dequantised tensor (`trit * group scale`).
    pub fn dequantize_f32(&self) -> Vec<f32> {
        (0..self.len)
            .map(|i| self.trit(i) as f32 * self.scales[i / self.group_size])
            .collect()
    }

    /// Bits of storage per weight, scales included.
    pub fn bits_per_weight(&self) -> f64 {
        if self.len == 0 {
            return 0.0;
        }
        ((self.codes.len() * 8 + self.scales.len() * 32) as f64) / self.len as f64
    }

    /// CAP-018: dot product straight from the packed 2-bit codes. No f32 weight buffer is built:
    /// each byte is decoded in registers into add / subtract decisions, and the group scale is applied
    /// once per group.
    pub fn dot_packed(&self, x: &[f32]) -> Result<f32> {
        if x.len() != self.len {
            return Err(bad("T2_GROUPED dot length mismatch"));
        }
        let mut total = 0.0f32;
        for (g, scale) in self.scales.iter().enumerate() {
            let start = g * self.group_size;
            let end = (start + self.group_size).min(self.len);
            let mut acc = 0.0f32;
            let mut i = start;
            while i < end {
                let byte = self.codes[i / 4];
                let lanes = (end - i).min(4 - i % 4);
                for lane in 0..lanes {
                    let code = (byte >> (2 * ((i + lane) % 4))) & 0b11;
                    // SECURITY: only the three valid codes act; 0b11 contributes nothing (validated on load).
                    if code == T2_POS {
                        acc += x[i + lane];
                    } else if code == T2_NEG {
                        acc -= x[i + lane];
                    }
                }
                i += lanes;
            }
            total += acc * scale;
        }
        Ok(total)
    }
}

// =============================================================================
// CAP-019: per-layer precision elasticity
// =============================================================================

/// Storage precision a layer can be assigned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum LayerPrecision {
    Ternary158,
    Q4K,
    Q80,
    F16,
}

impl LayerPrecision {
    /// Effective bits per weight used for budgeting (scales included).
    pub fn bits(self) -> f64 {
        match self {
            Self::Ternary158 => 2.0,
            Self::Q4K => 4.5,
            Self::Q80 => 8.5,
            Self::F16 => 16.0,
        }
    }
    fn next(self) -> Option<Self> {
        match self {
            Self::Ternary158 => Some(Self::Q4K),
            Self::Q4K => Some(Self::Q80),
            Self::Q80 => Some(Self::F16),
            Self::F16 => None,
        }
    }
}

/// Assigns a precision to each layer so the total stays within `budget_bits`, upgrading the most
/// sensitive layers first. Every layer starts at ternary; if even that exceeds the budget, fail closed.
///
/// `layers` is `(parameter_count, sensitivity)`; sensitivity must be finite and >= 0.
pub fn assign_layer_precisions(
    layers: &[(u64, f64)],
    budget_bits: f64,
) -> Result<Vec<LayerPrecision>> {
    if layers.len() > 100_000 || !budget_bits.is_finite() || budget_bits < 0.0 {
        return Err(bad("precision plan: bad layer count or budget"));
    }
    if layers.iter().any(|(_, s)| !s.is_finite() || *s < 0.0) {
        return Err(bad("precision plan: sensitivities must be finite and >= 0"));
    }
    let mut out = vec![LayerPrecision::Ternary158; layers.len()];
    let mut used: f64 = layers.iter().map(|(n, _)| *n as f64 * 2.0).sum();
    if used > budget_bits {
        return Err(bad("precision plan: budget below the ternary floor"));
    }
    // Most sensitive first; ties by index so the plan is deterministic.
    let mut order: Vec<usize> = (0..layers.len()).collect();
    order.sort_by(|&a, &b| layers[b].1.total_cmp(&layers[a].1).then(a.cmp(&b)));
    // Raise precision one level at a time across the sensitivity order until nothing fits; this keeps
    // the plan monotone: a more sensitive layer never ends below a less sensitive one.
    loop {
        let mut changed = false;
        for &i in &order {
            if let Some(next) = out[i].next() {
                let extra = layers[i].0 as f64 * (next.bits() - out[i].bits());
                if used + extra <= budget_bits {
                    used += extra;
                    out[i] = next;
                    changed = true;
                } else {
                    break; // keep monotone: do not let a less sensitive layer overtake
                }
            }
        }
        if !changed {
            break;
        }
    }
    Ok(out)
}

// =============================================================================
// CAP-006: `.nxdelta` copy-on-write overlay sidecar
// =============================================================================

/// One overlay write: replace `bytes.len()` bytes of `tensor` at `offset`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NxDeltaRecord {
    pub tensor: String,
    pub offset: u64,
    #[serde(with = "hex_bytes")]
    pub bytes: Vec<u8>,
    /// Hash of the previous record (or of the base digest for the first record).
    pub prev: String,
    /// SHA-256 over `prev | tensor | offset | bytes`; forms a tamper-evident chain.
    pub hash: String,
}

/// Append-only overlay bound to one base file digest. The base is never rewritten.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NxDeltaOverlay {
    pub format: String,
    pub base_sha256: String,
    pub records: Vec<NxDeltaRecord>,
}

mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(b: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(b))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        hex::decode(s).map_err(serde::de::Error::custom)
    }
}

fn delta_record_hash(prev: &str, tensor: &str, offset: u64, bytes: &[u8]) -> String {
    sha256_hex(&[
        b"NXDELTA_V1:",
        prev.as_bytes(),
        b"|",
        tensor.as_bytes(),
        b"|",
        &offset.to_le_bytes(),
        bytes,
    ])
}

impl NxDeltaOverlay {
    pub const FORMAT: &'static str = "nxdelta/v1";
    const MAX_RECORDS: usize = 1_000_000;

    /// New empty overlay for the base file whose bytes hash to `base_sha256`.
    pub fn new(base_sha256: impl Into<String>) -> Self {
        Self {
            format: Self::FORMAT.into(),
            base_sha256: base_sha256.into(),
            records: Vec::new(),
        }
    }

    /// Appends a write. Tensor names are allow-listed (`[A-Za-z0-9._-]{1,256}`, CWE-20).
    pub fn append(&mut self, tensor: &str, offset: u64, bytes: &[u8]) -> Result<()> {
        if tensor.is_empty()
            || tensor.len() > 256
            || !tensor
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        {
            return Err(bad("nxdelta: tensor name not allowed"));
        }
        if self.records.len() >= Self::MAX_RECORDS || bytes.len() > 64 * 1024 * 1024 {
            return Err(bad("nxdelta: overlay too large"));
        }
        offset
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| bad("nxdelta: offset overflow"))?;
        let prev = self
            .records
            .last()
            .map(|r| r.hash.clone())
            .unwrap_or_else(|| self.base_sha256.clone());
        let hash = delta_record_hash(&prev, tensor, offset, bytes);
        self.records.push(NxDeltaRecord {
            tensor: tensor.into(),
            offset,
            bytes: bytes.to_vec(),
            prev,
            hash,
        });
        Ok(())
    }

    /// Re-checks the whole chain and the base binding (SI-7, CWE-345).
    pub fn verify(&self, base_sha256: &str) -> Result<()> {
        if self.format != Self::FORMAT {
            return Err(bad("nxdelta: unknown format"));
        }
        if self.base_sha256 != base_sha256 {
            return Err(bad("nxdelta: overlay belongs to a different base file"));
        }
        let mut prev = self.base_sha256.clone();
        for r in &self.records {
            if r.prev != prev || r.hash != delta_record_hash(&r.prev, &r.tensor, r.offset, &r.bytes)
            {
                return Err(bad("nxdelta: chain broken (tampered or reordered record)"));
            }
            prev = r.hash.clone();
        }
        Ok(())
    }

    /// Returns `base` with every overlay write for `tensor` applied in order (later writes win).
    /// A write that runs past the tensor end fails closed instead of growing the tensor (CWE-787).
    pub fn read_tensor(&self, tensor: &str, base: &[u8]) -> Result<Vec<u8>> {
        let mut out = base.to_vec();
        for r in self.records.iter().filter(|r| r.tensor == tensor) {
            let start = usize::try_from(r.offset).map_err(|_| bad("nxdelta: offset"))?;
            let end = start
                .checked_add(r.bytes.len())
                .ok_or_else(|| bad("nxdelta: overflow"))?;
            if end > out.len() {
                return Err(bad("nxdelta: write past tensor end"));
            }
            out[start..end].copy_from_slice(&r.bytes);
        }
        Ok(out)
    }

    /// Serialises to the sidecar text form (one JSON document).
    pub fn to_sidecar_bytes(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(self)?)
    }

    /// Parses and verifies a sidecar against the base digest (size-capped, CWE-400).
    pub fn from_sidecar_bytes(bytes: &[u8], base_sha256: &str) -> Result<Self> {
        if bytes.len() > 256 * 1024 * 1024 {
            return Err(bad("nxdelta: sidecar too large"));
        }
        let o: Self = serde_json::from_slice(bytes)?;
        o.verify(base_sha256)?;
        Ok(o)
    }
}

// =============================================================================
// CAP-008: always-resident hot core trunk
// =============================================================================

/// A tensor in the model manifest, as the planner sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TensorFootprint {
    pub name: String,
    pub bytes: u64,
}

/// Residency class, highest pin priority first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum HotCoreClass {
    /// Norms and router / gate tables: tiny and touched every token; always pinned.
    Mandatory,
    /// Token embeddings and the LM head.
    Embedding,
    /// Attention projections (shared trunk).
    Attention,
    /// FFN / expert weights: the streamed part (never pinned by the hot core).
    Streamed,
}

/// Classifies a tensor name into its hot-core class.
pub fn classify_hot_core(name: &str) -> HotCoreClass {
    let n = name.to_ascii_lowercase();
    if n.contains("norm")
        || n.contains("router")
        || n.contains(".gate.weight") && !n.contains("gate_proj")
    {
        HotCoreClass::Mandatory
    } else if n.contains("embed")
        || n.contains("lm_head")
        || n.contains("wte")
        || n.contains("output.weight")
    {
        HotCoreClass::Embedding
    } else if n.contains("attn")
        || n.contains("attention")
        || n.contains("q_proj")
        || n.contains("k_proj")
        || n.contains("v_proj")
        || n.contains("o_proj")
    {
        HotCoreClass::Attention
    } else {
        HotCoreClass::Streamed
    }
}

/// Plan of what stays resident.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HotCorePlan {
    pub pinned: Vec<String>,
    pub streamed: Vec<String>,
    pub pinned_bytes: u64,
    pub budget_min_bytes: u64,
    pub budget_max_bytes: u64,
    /// True when the pinned set reached the lower bound of the target band.
    pub meets_min: bool,
}

/// Default band from the encyclopedia (`~140 MB - 280 MB`).
pub const HOT_CORE_DEFAULT_MIN: u64 = 140 * 1024 * 1024;
pub const HOT_CORE_DEFAULT_MAX: u64 = 280 * 1024 * 1024;

/// Picks the always-resident trunk: every Mandatory tensor, then Embedding, then Attention, each class
/// in manifest order, while the total stays <= `budget_max`. A tensor that does not fit is skipped and
/// lower classes may still fill the gap only if every higher-class tensor that fits was taken.
///
/// # Errors
/// Fails closed when the Mandatory tensors alone exceed `budget_max`, or the manifest is too large.
pub fn plan_hot_core(
    tensors: &[TensorFootprint],
    budget_min: u64,
    budget_max: u64,
) -> Result<HotCorePlan> {
    if tensors.len() > 1_000_000 || budget_min > budget_max {
        return Err(bad("hot core: bad manifest size or budget band"));
    }
    let mut pinned = Vec::new();
    let mut streamed = Vec::new();
    let mut used: u64 = 0;
    for class in [
        HotCoreClass::Mandatory,
        HotCoreClass::Embedding,
        HotCoreClass::Attention,
    ] {
        for t in tensors
            .iter()
            .filter(|t| classify_hot_core(&t.name) == class)
        {
            let next = used
                .checked_add(t.bytes)
                .ok_or_else(|| bad("hot core: size overflow"))?;
            if next <= budget_max {
                used = next;
                pinned.push(t.name.clone());
            } else if class == HotCoreClass::Mandatory {
                return Err(bad(format!(
                    "hot core: mandatory tensor '{}' does not fit the budget",
                    t.name
                )));
            } else {
                streamed.push(t.name.clone());
            }
        }
    }
    for t in tensors
        .iter()
        .filter(|t| classify_hot_core(&t.name) == HotCoreClass::Streamed)
    {
        streamed.push(t.name.clone());
    }
    Ok(HotCorePlan {
        pinned,
        streamed,
        pinned_bytes: used,
        budget_min_bytes: budget_min,
        budget_max_bytes: budget_max,
        meets_min: used >= budget_min,
    })
}

// =============================================================================
// CAP-009: Horizon-K lookahead router and prefetch queue
// =============================================================================

/// One prefetch request: load `cell` of `layer` before the forward pass reaches it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrefetchEntry {
    pub layer: usize,
    pub cell: usize,
    pub score: f32,
}

/// Router holding one centroid per cell per layer (same 64-D centroids the cells carry, CAP-004).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HorizonRouter {
    pub dim: usize,
    /// `centroids[layer][cell]` has length `dim`.
    pub centroids: Vec<Vec<Vec<f32>>>,
}

impl HorizonRouter {
    pub const MAX_HORIZON: usize = 8;

    /// Builds a router; every centroid must have length `dim` and finite values.
    pub fn new(dim: usize, centroids: Vec<Vec<Vec<f32>>>) -> Result<Self> {
        if dim == 0 || dim > 4096 {
            return Err(bad("horizon router: bad dim"));
        }
        for layer in &centroids {
            for c in layer {
                if c.len() != dim || c.iter().any(|v| !v.is_finite()) {
                    return Err(bad("horizon router: centroid shape"));
                }
            }
        }
        Ok(Self { dim, centroids })
    }

    /// Predicts the `top_n` cells of each of the next `k` layers (k in 1..=8) from the current
    /// hidden state, ordered by layer then score, without duplicates. `k` is clamped at the last layer.
    pub fn predict(
        &self,
        hidden: &[f32],
        current_layer: usize,
        k: usize,
        top_n: usize,
    ) -> Result<Vec<PrefetchEntry>> {
        if hidden.len() != self.dim || k == 0 || k > Self::MAX_HORIZON || top_n == 0 {
            return Err(bad("horizon router: hidden size, k (1..=8) or top_n"));
        }
        let mut out = Vec::new();
        for layer in
            (current_layer + 1)..=(current_layer + k).min(self.centroids.len().saturating_sub(1))
        {
            let mut scored: Vec<(usize, f32)> = self.centroids[layer]
                .iter()
                .enumerate()
                .map(|(i, c)| (i, c.iter().zip(hidden).map(|(a, b)| a * b).sum::<f32>()))
                .collect();
            scored.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
            for (cell, score) in scored.into_iter().take(top_n) {
                out.push(PrefetchEntry { layer, cell, score });
            }
        }
        Ok(out)
    }
}

/// Bounded FIFO prefetch queue with hit accounting.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PrefetchQueue {
    pub capacity: usize,
    pub queued: std::collections::VecDeque<(usize, usize)>,
    pub hits: u64,
    pub misses: u64,
}

impl PrefetchQueue {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.clamp(1, 1 << 20),
            ..Default::default()
        }
    }
    /// Enqueues predictions, skipping duplicates and evicting the oldest past capacity (CWE-400).
    pub fn push_all(&mut self, entries: &[PrefetchEntry]) {
        for e in entries {
            let key = (e.layer, e.cell);
            if !self.queued.contains(&key) {
                self.queued.push_back(key);
                while self.queued.len() > self.capacity {
                    self.queued.pop_front();
                }
            }
        }
    }
    /// Records the cells the layer really used; returns how many were already prefetched.
    pub fn observe(&mut self, layer: usize, used: &[usize]) -> usize {
        let mut hit = 0;
        for &c in used {
            if let Some(pos) = self.queued.iter().position(|&k| k == (layer, c)) {
                self.queued.remove(pos);
                hit += 1;
            }
        }
        self.hits += hit as u64;
        self.misses += (used.len() - hit) as u64;
        hit
    }
}

// =============================================================================
// CAP-013: sectioned execution with O(1) SSM state handoff
// =============================================================================

/// Diagonal linear SSM `h_t = a ⊙ h_{t-1} + b ⊙ x_t`, `y_t = Σ c ⊙ h_t` (Mamba-style, real-valued).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagonalSsm {
    pub a: Vec<f32>,
    pub b: Vec<f32>,
    pub c: Vec<f32>,
}

/// Largest state the handoff will serialise (encyclopedia: `< 16 MB`).
pub const SSM_HANDOFF_MAX_BYTES: usize = 16 * 1024 * 1024;

impl DiagonalSsm {
    /// Runs one section of a scalar input stream from `state`, returning outputs; `state` is updated in place.
    pub fn run_section(&self, xs: &[f32], state: &mut [f32]) -> Result<Vec<f32>> {
        let d = self.a.len();
        if self.b.len() != d || self.c.len() != d || state.len() != d {
            return Err(bad("ssm: shape mismatch"));
        }
        let mut ys = Vec::with_capacity(xs.len());
        for &x in xs {
            let mut y = 0.0f32;
            for i in 0..d {
                state[i] = self.a[i] * state[i] + self.b[i] * x;
                y += self.c[i] * state[i];
            }
            ys.push(y);
        }
        Ok(ys)
    }

    /// Serialises the state for handoff to the next section (little-endian f32 + SHA-256 tag).
    pub fn export_state(state: &[f32]) -> Result<Vec<u8>> {
        let len = state
            .len()
            .checked_mul(4)
            .ok_or_else(|| bad("ssm: overflow"))?;
        if len + 32 > SSM_HANDOFF_MAX_BYTES {
            return Err(bad("ssm: state exceeds the 16 MB handoff bound"));
        }
        let mut out = Vec::with_capacity(len + 32);
        for v in state {
            out.extend_from_slice(&v.to_le_bytes());
        }
        let tag = Sha256::digest(&out);
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// Restores a handed-off state; rejects a truncated or altered blob (SI-7, CWE-345).
    pub fn import_state(bytes: &[u8], dim: usize) -> Result<Vec<f32>> {
        if bytes.len() != dim * 4 + 32 || bytes.len() > SSM_HANDOFF_MAX_BYTES {
            return Err(bad("ssm: handoff size mismatch"));
        }
        let (body, tag) = bytes.split_at(dim * 4);
        if Sha256::digest(body).as_slice() != tag {
            return Err(bad("ssm: handoff integrity tag mismatch"));
        }
        Ok(body
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect())
    }
}

// =============================================================================
// CAP-015: carved delta re-integration
// =============================================================================

use nexus_ollama::safetensors_nx::{compute_cells_merkle_root, CellMajorMicroCell};

/// Cells a carved model changed, bound to the parent they were carved from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CarvedDelta {
    pub parent_merkle_root: String,
    pub changed_cells: Vec<CellMajorMicroCell>,
}

/// Compares a carved model's cells against the parent and keeps the ones whose content changed.
/// A carved cell that does not exist in the parent is refused (CWE-20).
pub fn extract_carved_delta(
    parent: &[CellMajorMicroCell],
    carved: &[CellMajorMicroCell],
) -> Result<CarvedDelta> {
    let index: HashMap<(u32, u32), &CellMajorMicroCell> = parent
        .iter()
        .map(|c| ((c.layer_idx, c.cell_id), c))
        .collect();
    let mut changed = Vec::new();
    for c in carved {
        let p = index
            .get(&(c.layer_idx, c.cell_id))
            .ok_or_else(|| bad("carved cell not in parent"))?;
        if p.compute_leaf_digest() != c.compute_leaf_digest() {
            let mut cc = c.clone();
            cc.merkle_leaf_sha256 = cc.compute_leaf_digest();
            changed.push(cc);
        }
    }
    Ok(CarvedDelta {
        parent_merkle_root: hex::encode(compute_cells_merkle_root(parent)),
        changed_cells: changed,
    })
}

/// Writes a carved delta back into the parent. Fails closed if the parent changed since carving
/// (the delta's parent root no longer matches) or a cell's shape differs.
pub fn reintegrate_carved_delta(
    parent: &[CellMajorMicroCell],
    delta: &CarvedDelta,
) -> Result<Vec<CellMajorMicroCell>> {
    if hex::encode(compute_cells_merkle_root(parent)) != delta.parent_merkle_root {
        return Err(bad(
            "merge-delta: parent changed since the carve (root mismatch)",
        ));
    }
    let mut out = parent.to_vec();
    let pos: HashMap<(u32, u32), usize> = out
        .iter()
        .enumerate()
        .map(|(i, c)| ((c.layer_idx, c.cell_id), i))
        .collect();
    for c in &delta.changed_cells {
        let i = *pos
            .get(&(c.layer_idx, c.cell_id))
            .ok_or_else(|| bad("delta cell not in parent"))?;
        let p = &out[i];
        if p.neuron_count != c.neuron_count
            || p.d_model != c.d_model
            || p.neuron_start != c.neuron_start
            || p.gate_packed.len() != c.gate_packed.len()
            || p.up_packed.len() != c.up_packed.len()
            || p.down_transposed_packed.len() != c.down_transposed_packed.len()
        {
            return Err(bad("merge-delta: cell shape differs from parent"));
        }
        let mut nc = c.clone();
        nc.merkle_leaf_sha256 = nc.compute_leaf_digest();
        out[i] = nc;
    }
    Ok(out)
}

// =============================================================================
// CAP-020: content-addressed micro-cell pool
// =============================================================================

/// Global pool storing each distinct cell payload once, keyed by SHA-256, with reference counts.
#[derive(Debug, Clone, Default)]
pub struct CasCellPool {
    blobs: HashMap<String, (Vec<u8>, u64)>,
}

impl CasCellPool {
    pub fn new() -> Self {
        Self::default()
    }
    /// Stores `payload` (or bumps its count) and returns its content address.
    pub fn insert(&mut self, payload: &[u8]) -> String {
        let key = sha256_hex(&[b"NXCAS_V1:", payload]);
        self.blobs
            .entry(key.clone())
            .or_insert_with(|| (payload.to_vec(), 0))
            .1 += 1;
        key
    }
    /// Reads a blob and re-checks its address (detects in-memory corruption, SI-7).
    pub fn get(&self, key: &str) -> Result<&[u8]> {
        let (b, _) = self
            .blobs
            .get(key)
            .ok_or_else(|| bad("cas: unknown cell"))?;
        if sha256_hex(&[b"NXCAS_V1:", b]) != key {
            return Err(bad("cas: content does not match its address"));
        }
        Ok(b)
    }
    /// Drops one reference; frees the blob at zero. Returns whether it was freed.
    pub fn release(&mut self, key: &str) -> bool {
        if let Some(e) = self.blobs.get_mut(key) {
            e.1 -= 1;
            if e.1 == 0 {
                self.blobs.remove(key);
                return true;
            }
        }
        false
    }
    pub fn unique_blobs(&self) -> usize {
        self.blobs.len()
    }
    pub fn stored_bytes(&self) -> usize {
        self.blobs.values().map(|(b, _)| b.len()).sum()
    }
    /// Test hook: overwrite a stored blob in place (simulates bit rot).
    #[doc(hidden)]
    pub fn corrupt_for_test(&mut self, key: &str) {
        if let Some((b, _)) = self.blobs.get_mut(key) {
            if let Some(x) = b.first_mut() {
                *x ^= 0xFF;
            }
        }
    }
}

// =============================================================================
// CAP-024: low-rank residual compensation
// =============================================================================

/// Rank-`r` factors `U (m x r)` and `V (r x n)` approximating a residual matrix.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LowRankResidual {
    pub rows: usize,
    pub cols: usize,
    pub u: Vec<f32>,
    pub v: Vec<f32>,
    pub rank: usize,
}

/// Computes a rank-`r` approximation of the row-major `rows x cols` matrix `m` by power iteration
/// with deflation (deterministic start vector). Used to store the error of a ternary layer
/// (`W - dequant(T2(W))`) as a small float correction.
pub fn low_rank_residual(
    m: &[f32],
    rows: usize,
    cols: usize,
    rank: usize,
    iters: usize,
) -> Result<LowRankResidual> {
    if rows == 0
        || cols == 0
        || rows.checked_mul(cols) != Some(m.len())
        || m.len() > MAX_CORE_ELEMENTS
    {
        return Err(bad("low-rank: shape"));
    }
    if rank == 0 || rank > rows.min(cols) || rank > 64 || iters == 0 || iters > 1000 {
        return Err(bad(
            "low-rank: rank must be 1..=min(rows, cols, 64); iters 1..=1000",
        ));
    }
    let mut r: Vec<f64> = m.iter().map(|&x| x as f64).collect();
    let mut u_all = Vec::with_capacity(rows * rank);
    let mut v_all = vec![0f32; rank * cols];
    for k in 0..rank {
        let mut v: Vec<f64> = (0..cols)
            .map(|j| 1.0 + ((j * 7 + k * 13) % 11) as f64 * 0.1)
            .collect();
        let mut u = vec![0f64; rows];
        let mut sigma = 0.0;
        for _ in 0..iters {
            for i in 0..rows {
                u[i] = (0..cols).map(|j| r[i * cols + j] * v[j]).sum();
            }
            let un = u.iter().map(|x| x * x).sum::<f64>().sqrt();
            if un == 0.0 {
                break;
            }
            u.iter_mut().for_each(|x| *x /= un);
            for j in 0..cols {
                v[j] = (0..rows).map(|i| r[i * cols + j] * u[i]).sum();
            }
            sigma = v.iter().map(|x| x * x).sum::<f64>().sqrt();
            if sigma == 0.0 {
                break;
            }
            v.iter_mut().for_each(|x| *x /= sigma);
        }
        for i in 0..rows {
            for j in 0..cols {
                r[i * cols + j] -= sigma * u[i] * v[j];
            }
        }
        // Store U with sigma folded in so reconstruction is U·V.
        for i in 0..rows {
            u_all.push((u[i] * sigma) as f32);
        }
        for j in 0..cols {
            v_all[k * cols + j] = v[j] as f32;
        }
    }
    // u_all is stored column-by-column (rank-major); transpose to row-major rows x rank.
    let mut u_rm = vec![0f32; rows * rank];
    for k in 0..rank {
        for i in 0..rows {
            u_rm[i * rank + k] = u_all[k * rows + i];
        }
    }
    Ok(LowRankResidual {
        rows,
        cols,
        u: u_rm,
        v: v_all,
        rank,
    })
}

impl LowRankResidual {
    /// Dense reconstruction `U·V` (row-major).
    pub fn reconstruct(&self) -> Vec<f32> {
        let mut out = vec![0f32; self.rows * self.cols];
        for i in 0..self.rows {
            for k in 0..self.rank {
                let uik = self.u[i * self.rank + k];
                for j in 0..self.cols {
                    out[i * self.cols + j] += uik * self.v[k * self.cols + j];
                }
            }
        }
        out
    }
}

// =============================================================================
// CAP-025: pre-swizzled SIMD row-panel tiles
// =============================================================================

/// Target lane width for a pre-swizzled tile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SwizzleProfile {
    /// 8 x f32 per 256-bit register.
    Avx2,
    /// 16 x f32 per 512-bit register.
    Avx512,
    /// 4 x f32 per 128-bit register.
    Neon,
    /// `vec4<f32>` storage-buffer element.
    WgpuVec4,
}

impl SwizzleProfile {
    pub fn lanes(self) -> usize {
        match self {
            Self::Avx2 => 8,
            Self::Avx512 => 16,
            Self::Neon | Self::WgpuVec4 => 4,
        }
    }
}

/// Row-panel layout: rows are grouped in panels of `lanes`; inside a panel the matrix is stored
/// column-major so one register load fetches column `j` of `lanes` consecutive rows. Rows past the
/// end are zero padding.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SwizzledTile {
    pub profile: SwizzleProfile,
    pub rows: usize,
    pub cols: usize,
    pub data: Vec<f32>,
}

/// Swizzles a row-major matrix into the profile's panel layout.
pub fn swizzle_rows(
    m: &[f32],
    rows: usize,
    cols: usize,
    profile: SwizzleProfile,
) -> Result<SwizzledTile> {
    if rows.checked_mul(cols) != Some(m.len()) || m.len() > MAX_CORE_ELEMENTS {
        return Err(bad("swizzle: shape"));
    }
    let l = profile.lanes();
    let panels = rows.div_ceil(l);
    let mut data = vec![0f32; panels * l * cols];
    for p in 0..panels {
        for j in 0..cols {
            for lane in 0..l {
                let r = p * l + lane;
                if r < rows {
                    data[(p * cols + j) * l + lane] = m[r * cols + j];
                }
            }
        }
    }
    Ok(SwizzledTile {
        profile,
        rows,
        cols,
        data,
    })
}

impl SwizzledTile {
    /// Inverse of [`swizzle_rows`].
    pub fn unswizzle(&self) -> Vec<f32> {
        let l = self.profile.lanes();
        let mut out = vec![0f32; self.rows * self.cols];
        for r in 0..self.rows {
            for j in 0..self.cols {
                out[r * self.cols + j] = self.data[((r / l) * self.cols + j) * l + r % l];
            }
        }
        out
    }
    /// Matrix-vector product consuming the panel layout lane-wise (the shape a SIMD kernel uses).
    pub fn matvec(&self, x: &[f32]) -> Result<Vec<f32>> {
        if x.len() != self.cols {
            return Err(bad("swizzle: x length"));
        }
        let l = self.profile.lanes();
        let mut y = vec![0f32; self.rows.div_ceil(l) * l];
        for p in 0..self.rows.div_ceil(l) {
            let mut acc = vec![0f32; l];
            for (j, xj) in x.iter().enumerate() {
                let base = (p * self.cols + j) * l;
                for lane in 0..l {
                    acc[lane] += self.data[base + lane] * xj;
                }
            }
            y[p * l..p * l + l].copy_from_slice(&acc);
        }
        y.truncate(self.rows);
        Ok(y)
    }
}

// =============================================================================
// CAP-030: intra-layer streaming FFN under a working-buffer budget
// =============================================================================

/// Report of a streamed FFN run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StreamedFfnReport {
    pub output: Vec<f32>,
    pub chunk_neurons: usize,
    pub peak_working_bytes: usize,
}

/// SwiGLU FFN `down · (silu(gate·x) ⊙ up·x)` computed `chunk` neurons at a time. Only the current
/// chunk's gate/up/down slices plus the output accumulator are live, so peak working memory is
/// bounded by `budget_bytes`. `gate`, `up` are `d_ff x d` row-major; `down` is `d x d_ff` row-major.
pub fn streamed_swiglu_ffn(
    x: &[f32],
    gate: &[f32],
    up: &[f32],
    down: &[f32],
    d_ff: usize,
    budget_bytes: usize,
) -> Result<StreamedFfnReport> {
    let d = x.len();
    if d == 0
        || d_ff == 0
        || gate.len() != d_ff * d
        || up.len() != d_ff * d
        || down.len() != d * d_ff
    {
        return Err(bad("streamed ffn: shape"));
    }
    // Per neuron: gate row + up row + down column, each d f32.
    let per_neuron = 3 * d * 4;
    let fixed = 2 * d * 4; // x + output accumulator
    if budget_bytes < fixed + per_neuron {
        return Err(bad("streamed ffn: budget below one neuron"));
    }
    let chunk = ((budget_bytes - fixed) / per_neuron).clamp(1, d_ff);
    let mut out = vec![0f32; d];
    let mut down_col = vec![0f32; chunk * d];
    let mut peak = 0usize;
    for start in (0..d_ff).step_by(chunk) {
        let end = (start + chunk).min(d_ff);
        let n = end - start;
        // "Load" the chunk: gate/up rows are contiguous slices; down columns are gathered.
        let g = &gate[start * d..end * d];
        let u = &up[start * d..end * d];
        for k in 0..n {
            for i in 0..d {
                down_col[k * d + i] = down[i * d_ff + start + k];
            }
        }
        peak = peak.max(fixed + n * per_neuron);
        for k in 0..n {
            let gv: f32 = g[k * d..k * d + d].iter().zip(x).map(|(a, b)| a * b).sum();
            let uv: f32 = u[k * d..k * d + d].iter().zip(x).map(|(a, b)| a * b).sum();
            let h = gv / (1.0 + (-gv).exp()) * uv;
            for i in 0..d {
                out[i] += down_col[k * d + i] * h;
            }
        }
    }
    Ok(StreamedFfnReport {
        output: out,
        chunk_neurons: chunk,
        peak_working_bytes: peak,
    })
}

// =============================================================================
// CAP-031: active-vocabulary LM-head slicing
// =============================================================================

/// Logits for `active_ids` only (`lm_head` is `vocab x d` row-major). Ids are validated and
/// de-duplicated; returns `(id, logit)` pairs in ascending id order.
pub fn active_vocab_logits(
    hidden: &[f32],
    lm_head: &[f32],
    vocab: usize,
    active_ids: &[u32],
) -> Result<Vec<(u32, f32)>> {
    let d = hidden.len();
    if d == 0 || lm_head.len() != vocab * d {
        return Err(bad("active vocab: shape"));
    }
    let mut ids: Vec<u32> = active_ids.to_vec();
    ids.sort_unstable();
    ids.dedup();
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        let i = id as usize;
        if i >= vocab {
            return Err(bad("active vocab: id out of range"));
        }
        out.push((
            id,
            lm_head[i * d..i * d + d]
                .iter()
                .zip(hidden)
                .map(|(a, b)| a * b)
                .sum(),
        ));
    }
    Ok(out)
}

// =============================================================================
// CAP-032: topology-agnostic layer schedule
// =============================================================================

/// One step of a layer schedule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum LayerOp {
    Run {
        layer: usize,
    },
    Skip {
        layer: usize,
    },
    Loop {
        layer: usize,
        times: u32,
    },
    /// Runs `then_layer` when the first hidden component is >= `threshold`, else `else_layer`.
    Branch {
        threshold: f32,
        then_layer: usize,
        else_layer: usize,
    },
}

/// Executes a schedule over `layers` (each a function of the hidden state). Total layer
/// executions are capped at `max_steps` (CWE-400: a schedule cannot loop forever).
///
/// Status: called by tests only. The engine runs the layers of a model in their fixed order; no route, command or
/// setting takes a schedule.
pub fn execute_layer_schedule(
    hidden: &mut Vec<f32>,
    schedule: &[LayerOp],
    layers: &[&dyn Fn(&[f32]) -> Vec<f32>],
    max_steps: usize,
) -> Result<Vec<usize>> {
    let mut trace = Vec::new();
    let run = |l: usize, h: &mut Vec<f32>, trace: &mut Vec<usize>| -> Result<()> {
        let f = layers
            .get(l)
            .ok_or_else(|| bad("schedule: layer index out of range"))?;
        if trace.len() >= max_steps {
            return Err(bad("schedule: step cap reached"));
        }
        *h = f(h);
        trace.push(l);
        Ok(())
    };
    for op in schedule {
        match *op {
            LayerOp::Run { layer } => run(layer, hidden, &mut trace)?,
            LayerOp::Skip { layer } => {
                if layer >= layers.len() {
                    return Err(bad("schedule: layer index out of range"));
                }
            }
            LayerOp::Loop { layer, times } => {
                for _ in 0..times {
                    run(layer, hidden, &mut trace)?;
                }
            }
            LayerOp::Branch {
                threshold,
                then_layer,
                else_layer,
            } => {
                let first = hidden.first().copied().unwrap_or(0.0);
                run(
                    if first >= threshold {
                        then_layer
                    } else {
                        else_layer
                    },
                    hidden,
                    &mut trace,
                )?;
            }
        }
    }
    Ok(trace)
}

// =============================================================================
// CAP-034: deterministic integer accumulator
// =============================================================================

/// Exact i8 x i8 dot in i64: integer addition is associative, so any chunking, thread count or
/// summation order gives the same bits on every CPU / OS.
pub fn deterministic_dot_i8(a: &[i8], b: &[i8]) -> Result<i64> {
    if a.len() != b.len() || a.len() > MAX_CORE_ELEMENTS {
        return Err(bad("deterministic dot: length"));
    }
    Ok(a.iter().zip(b).map(|(&x, &y)| x as i64 * y as i64).sum())
}

/// Same dot split into `chunks` partial sums added in reverse order (used to show order independence).
pub fn deterministic_dot_i8_chunked(a: &[i8], b: &[i8], chunks: usize) -> Result<i64> {
    if a.len() != b.len() || chunks == 0 {
        return Err(bad("deterministic dot: length"));
    }
    let size = a.len().div_ceil(chunks).max(1);
    let partial: Vec<i64> = a
        .chunks(size)
        .zip(b.chunks(size))
        .map(|(x, y)| x.iter().zip(y).map(|(&p, &q)| p as i64 * q as i64).sum())
        .collect();
    Ok(partial.into_iter().rev().sum())
}

// =============================================================================
// CAP-037: in-flight slice-size resizing
// =============================================================================

/// Maps a visited bitmap for slices of `old_b` billions onto slices of `new_b` over a model of
/// `total_b`. A new slice counts as visited only when every part of its parameter range was inside
/// visited old slices, so coverage is never overstated.
pub fn remap_visited_on_resize(
    visited_old: &[bool],
    total_b: f64,
    old_b: f64,
    new_b: f64,
) -> Result<Vec<bool>> {
    for v in [total_b, old_b, new_b] {
        if !v.is_finite() || v <= 0.0 {
            return Err(bad("resize: sizes must be positive"));
        }
    }
    let n_old = (total_b / old_b).ceil() as usize;
    let n_new = (total_b / new_b).ceil() as usize;
    if n_old != visited_old.len() || n_new > 1_000_000 {
        return Err(bad("resize: bitmap length does not match the old plan"));
    }
    // Work in integer milli-B units to avoid float boundary drift.
    let unit = |x: f64| (x * 1000.0).round() as u64;
    let total = unit(total_b);
    let (ob, nb) = (unit(old_b), unit(new_b));
    let mut out = vec![false; n_new];
    for (k, slot) in out.iter_mut().enumerate() {
        let lo = k as u64 * nb;
        let hi = ((k as u64 + 1) * nb).min(total);
        let first = (lo / ob) as usize;
        let last = ((hi - 1) / ob) as usize;
        *slot = (first..=last.min(n_old - 1)).all(|i| visited_old[i]);
    }
    Ok(out)
}

// =============================================================================
// CAP-039: software RAID-0 striping across files
// =============================================================================

/// Descriptor written beside the stripes; enough to reassemble and verify the payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StripeDescriptor {
    pub stripe_bytes: usize,
    pub total_bytes: usize,
    pub members: Vec<PathBuf>,
    pub sha256: String,
}

/// Writes `data` round-robin in `stripe_bytes` extents across `members` (one file per drive).
/// Paths are taken as given by the caller (a local admin choice); each file is created fresh.
pub fn stripe_write(
    members: &[PathBuf],
    data: &[u8],
    stripe_bytes: usize,
) -> Result<StripeDescriptor> {
    use std::io::Write;
    if members.is_empty()
        || members.len() > 64
        || stripe_bytes == 0
        || stripe_bytes > 64 * 1024 * 1024
    {
        return Err(bad("stripe: 1..=64 members and a stripe size up to 64 MiB"));
    }
    let mut files = members
        .iter()
        .map(|p| std::fs::File::create(p).map(std::io::BufWriter::new))
        .collect::<std::io::Result<Vec<_>>>()?;
    for (i, chunk) in data.chunks(stripe_bytes).enumerate() {
        files[i % members.len()].write_all(chunk)?;
    }
    for f in files.iter_mut() {
        f.flush()?;
        f.get_ref().sync_all()?;
    }
    Ok(StripeDescriptor {
        stripe_bytes,
        total_bytes: data.len(),
        members: members.to_vec(),
        sha256: sha256_hex(&[data]),
    })
}

/// Reads a striped payload back and verifies its digest.
pub fn stripe_read(desc: &StripeDescriptor) -> Result<Vec<u8>> {
    use std::io::Read;
    if desc.members.is_empty() || desc.stripe_bytes == 0 || desc.total_bytes > 1 << 34 {
        return Err(bad("stripe: bad descriptor"));
    }
    let mut files = desc
        .members
        .iter()
        .map(std::fs::File::open)
        .collect::<std::io::Result<Vec<_>>>()?;
    let mut out = Vec::with_capacity(desc.total_bytes);
    let mut i = 0;
    while out.len() < desc.total_bytes {
        let take = desc.stripe_bytes.min(desc.total_bytes - out.len());
        let mut buf = vec![0u8; take];
        let k = i % files.len();
        files[k].read_exact(&mut buf)?;
        out.extend_from_slice(&buf);
        i += 1;
    }
    if sha256_hex(&[&out]) != desc.sha256 {
        return Err(bad("stripe: payload digest mismatch"));
    }
    Ok(out)
}

/// Per-member byte counts for a plan (used to check balance).
pub fn stripe_member_sizes(total: usize, stripe: usize, members: usize) -> Vec<usize> {
    let mut sizes = vec![0usize; members.max(1)];
    let mut left = total;
    let mut i = 0;
    while left > 0 && stripe > 0 {
        let t = stripe.min(left);
        let k = i % sizes.len();
        sizes[k] += t;
        left -= t;
        i += 1;
    }
    sizes
}

// =============================================================================
// CAP-040: signed, auto-calibrated hardware profile header
// =============================================================================

/// Device envelope measured on this machine and embedded in a manifest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HardwareProfileHeader {
    pub logical_cpus: usize,
    pub memcpy_gib_per_s: f64,
    pub recommended_slice_b: f64,
    pub measured_at_unix: u64,
}

/// Signed header: Ed25519 over the canonical JSON of the profile.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedHardwareProfile {
    pub profile: HardwareProfileHeader,
    pub public_key_hex: String,
    pub signature_hex: String,
}

/// Measures a small memcpy bandwidth sample (bounded: 8 MiB x 8 rounds) and derives a slice-size hint.
/// This is a quick calibration, not a benchmark; it touches only CPU memory.
pub fn calibrate_hardware_profile() -> HardwareProfileHeader {
    let n = 8 * 1024 * 1024;
    let src = vec![1u8; n];
    let mut dst = vec![0u8; n];
    let t = std::time::Instant::now();
    for _ in 0..8 {
        dst.copy_from_slice(&src);
        std::hint::black_box(&dst);
    }
    let secs = t.elapsed().as_secs_f64().max(1e-9);
    let gib = (8.0 * n as f64) / secs / (1024.0 * 1024.0 * 1024.0);
    // Rule of thumb: stream about 1/8 s of bandwidth per slice, in 0.5B steps (1 B params ~ 0.25 GB ternary).
    let slice = ((gib / 8.0 / 0.25) * 2.0).floor().clamp(1.0, 32.0) / 2.0;
    HardwareProfileHeader {
        logical_cpus: std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1),
        memcpy_gib_per_s: gib,
        recommended_slice_b: slice,
        measured_at_unix: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    }
}

/// Signs a profile with an Ed25519 key given as PKCS#8 bytes (caller keeps the key; never logged).
pub fn sign_hardware_profile(
    profile: &HardwareProfileHeader,
    pkcs8: &[u8],
) -> Result<SignedHardwareProfile> {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8)
        .map_err(|_| RuntimeError::Security("bad Ed25519 key".into()))?;
    let body = serde_json::to_vec(profile)?;
    let sig = kp.sign(&[b"NEXUS-HWPROFILE-V1\n".as_slice(), &body].concat());
    Ok(SignedHardwareProfile {
        profile: profile.clone(),
        public_key_hex: hex::encode(kp.public_key().as_ref()),
        signature_hex: hex::encode(sig.as_ref()),
    })
}

/// Verifies a signed profile against the expected public key (fail closed, SC-13 / CWE-347).
pub fn verify_hardware_profile(
    signed: &SignedHardwareProfile,
    expected_public_key_hex: &str,
) -> Result<()> {
    use ring::signature::{UnparsedPublicKey, ED25519};
    if signed.public_key_hex != expected_public_key_hex {
        return Err(RuntimeError::Security(
            "hardware profile signed by an unexpected key".into(),
        ));
    }
    let pk = hex::decode(&signed.public_key_hex).map_err(|_| bad("hex"))?;
    let sig = hex::decode(&signed.signature_hex).map_err(|_| bad("hex"))?;
    let body = serde_json::to_vec(&signed.profile)?;
    UnparsedPublicKey::new(&ED25519, pk)
        .verify(&[b"NEXUS-HWPROFILE-V1\n".as_slice(), &body].concat(), &sig)
        .map_err(|_| RuntimeError::Security("hardware profile signature invalid".into()))
}

/// Generates a fresh Ed25519 PKCS#8 key from the OS CSPRNG (ring SystemRandom).
pub fn generate_ed25519_pkcs8() -> Result<Vec<u8>> {
    let rng = ring::rand::SystemRandom::new();
    ring::signature::Ed25519KeyPair::generate_pkcs8(&rng)
        .map(|d| d.as_ref().to_vec())
        .map_err(|_| RuntimeError::Security("key generation failed".into()))
}

/// Helper: digest of a file's bytes (for binding `.nxdelta` overlays to a base).
pub fn file_sha256(path: &Path) -> Result<String> {
    let bytes = std::fs::read(path)?;
    Ok(sha256_hex(&[&bytes]))
}

/// Helper used by tests and routes: order-stable map of cell keys to digests.
pub fn cell_digest_map(cells: &[CellMajorMicroCell]) -> BTreeMap<(u32, u32), String> {
    cells
        .iter()
        .map(|c| {
            (
                (c.layer_idx, c.cell_id),
                hex::encode(c.compute_leaf_digest()),
            )
        })
        .collect()
}
