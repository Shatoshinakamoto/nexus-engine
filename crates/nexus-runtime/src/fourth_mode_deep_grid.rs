//! Fourth mode deep-expansion grid harness (CAP-1861..CAP-16860), shared by every domain.
//!
//! Security references in this file: CWE-328, NIST SP 800-131A, NIST SI-7, CWE-693, NIST SC-28, CWE-89, CWE-200, CWE-400 (cited in the comments below).
//!
//! Purpose: the encyclopedia's deep-expansion rows are "engine #n x quality" cells. Domain I-XIII
//! each have 5 engines (topics) x 8 instances (copies) x 25 qualities = 1,000 ids; Domain XIV has
//! 10 topics (2,000 ids). This module gives every domain thread one way to verify a cell:
//!
//! * [`deep_cap_id`] maps (domain, topic, copy, column) to the CAP id
//!   (`1861 + (domain-1)*1000 + topic*200 + (copy-1)*25 + column`, XIV from 14861).
//! * An engine implements [`DeepEngine`]: a real, deterministic operation over bytes plus its
//!   serialisable state. Each of the 8 copies is a distinct [`DeepConfig`] (checked by
//!   [`assert_distinct_configs`]), so copy #n ticks only its own id.
//! * One `check_*` function per quality column runs the engine's real operation through the
//!   quality mechanism and asserts the observable effect, returning a [`DeepEvidence`] record.
//!   Generic qualities reuse the shared modules (`tenancy`, `power_budget`, `uncertainty`).
//!
//! Column covered only on the owner's PC: WebGPU/Vulkan co-execution is `fourth_mode_gpu_coexec::check_gpu_coexec`
//! (opt-in, `#[ignore]`d tests, needs a hardware adapter; cloud runs never tick it). io_uring prefetch, Airlock interception and 512-D anchor
//! alignment (columns 2/12/13) are re-exported
//! from `fourth_mode_world_swe_deep`; telemetry (column 24) publishes to the shared telemetry bus.
//! A generic framed-record engine any domain can plug a topic into is in `fourth_mode_deep_record`.
//!
//! Trust boundaries: engine inputs and saved state are untrusted bytes. Saved state crosses a
//! persistence boundary (disk, SQLite, tenant vault) and is verified before it is loaded.
//!
//! Security controls:
//! * Merkle attestation uses SHA-256 with leaf/node domain separation (0x00/0x01 prefixes) so a
//!   node cannot be passed off as a leaf (CWE-328 second-preimage), and an ECDSA P-256 signature
//!   over the root (NIST SP 800-131A approved; `ring`). Tampered pages are refused (NIST SI-7).
//! * Verifier gate refuses execution before the engine is called when the config digest, input
//!   size or state root does not match (fail closed, CWE-693).
//! * Tenant isolation uses `tenancy` (HMAC-derived per-scope AES-256-GCM keys, NIST SC-28).
//! * SQLite persistence uses parameterised statements only (CWE-89) inside transactions.
//! * Outbound scrubbing removes credential and e-mail patterns before data leaves (CWE-200/532).
//! * Every size is capped (CWE-400): state 256 MiB, input 64 MiB, 41 ids per test line.
//! * Attribution log lines are JSON-escaped (CWE-117 log injection).
//!
//! Dependencies: sha2, ring, rusqlite, serde_json (all already in the workspace).

use crate::error::{Result, RuntimeError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}
fn sec(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::Security(msg.into())
}
fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Page size used for layout, Merkle leaves, deltas and attribution.
pub const PAGE: usize = 4096;
/// SECURITY: caps on untrusted sizes (CWE-400).
pub const MAX_STATE: usize = 256 << 20;
pub const MAX_INPUT: usize = 64 << 20;
/// First deep id of Domains I-XIII and of Domain XIV.
pub const DEEP_BASE: u32 = 1861;
pub const XIV_DEEP_BASE: u32 = 14861;

/// The 25 quality columns, in encyclopedia order (offset = position).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum DeepColumn {
    ZeroCopy,
    TernaryLut,
    Prefetch,
    SsmCoupling,
    MerkleAttestation,
    CowOverlay,
    VerifierGate,
    TenantScoping,
    PowerThrottle,
    Savepoint,
    Divergence,
    SqliteAcid,
    AirlockInterception,
    AnchorAlignment,
    CanaryGuard,
    NoveltyScheduling,
    GpuCoExec,
    Bitemporal,
    OutboundScrub,
    QuarantineFloor,
    ProofReceipt,
    SlaGovernor,
    Attribution,
    Tombstone,
    Telemetry,
}

impl DeepColumn {
    pub const ALL: [DeepColumn; 25] = [
        Self::ZeroCopy,
        Self::TernaryLut,
        Self::Prefetch,
        Self::SsmCoupling,
        Self::MerkleAttestation,
        Self::CowOverlay,
        Self::VerifierGate,
        Self::TenantScoping,
        Self::PowerThrottle,
        Self::Savepoint,
        Self::Divergence,
        Self::SqliteAcid,
        Self::AirlockInterception,
        Self::AnchorAlignment,
        Self::CanaryGuard,
        Self::NoveltyScheduling,
        Self::GpuCoExec,
        Self::Bitemporal,
        Self::OutboundScrub,
        Self::QuarantineFloor,
        Self::ProofReceipt,
        Self::SlaGovernor,
        Self::Attribution,
        Self::Tombstone,
        Self::Telemetry,
    ];

    /// Offset of this column inside one engine copy (0..25).
    pub fn offset(self) -> u32 {
        Self::ALL.iter().position(|c| *c == self).unwrap_or(0) as u32
    }

    /// Encyclopedia title of the column.
    pub fn title(self) -> &'static str {
        match self {
            Self::ZeroCopy => "Zero-Copy Page-Aligned Memory Layout",
            Self::TernaryLut => "1.58-Bit Ternary Register LUT Execution",
            Self::Prefetch => "Asynchronous io_uring / DirectStorage Prefetching",
            Self::SsmCoupling => "O(1) Mamba-2 / SSM Recurrent State Coupling",
            Self::MerkleAttestation => "Cryptographic SHA-256 / BLAKE3 Merkle Attestation",
            Self::CowOverlay => "Copy-on-Write .nxdelta Overlay Isolation",
            Self::VerifierGate => "Deterministic Pre-Execution Verifier Gate",
            Self::TenantScoping => "Multi-Tenant Cryptographic Workspace Scoping",
            Self::PowerThrottle => "Hardware Proprioception & Thermal/RAM Throttling",
            Self::Savepoint => "Cognitive Git Fork / Revert Savepoint Binding",
            Self::Divergence => "Epistemic Uncertainty & Divergence Calibration",
            Self::SqliteAcid => "SQLite-NX ACID Transactional Persistence",
            Self::AirlockInterception => "Airlock >250-Token Interception & Concept Mapping",
            Self::AnchorAlignment => "Universal Anchor Subspace (512-D) Latent Alignment",
            Self::CanaryGuard => "Canary Regression & Self-Healing Fallback Guard",
            Self::NoveltyScheduling => "Novelty-First Centroid Priority Scheduling",
            Self::GpuCoExec => "WebGPU / Vulkan Host-Visible Buffer Co-Execution",
            Self::Bitemporal => "Bitemporal Valid-Time & Transaction-Time Versioning",
            Self::OutboundScrub => "Outbound Airlock Secret & PII Scrubbing Filter",
            Self::QuarantineFloor => "Inbound Quarantine Sandbox & Benchmark Floor Gate",
            Self::ProofReceipt => "Proof-Carrying Execution Receipt Generation",
            Self::SlaGovernor => "Per-Request Programmable SLA Contract Governor",
            Self::Attribution => "Neural Stack-Trace & Micro-Cell Attribution Logging",
            Self::Tombstone => "Instant Surgical Unlearning via Merkle Lineage Tombstone",
            Self::Telemetry => "Real-Time 60-FPS Desktop & CLI Telemetry Streaming",
        }
    }
}

/// CAP id of a deep cell. Domains 1..=13 have topics 0..5; Domain 14 has topics 0..10.
pub fn deep_cap_id(domain: u8, topic: u8, copy: u8, col: DeepColumn) -> Result<u32> {
    if !(1..=8).contains(&copy) {
        return Err(bad("deep grid: copy must be 1..=8"));
    }
    let base = match domain {
        1..=13 if topic < 5 => DEEP_BASE + (domain as u32 - 1) * 1000,
        14 if topic < 10 => XIV_DEEP_BASE,
        _ => return Err(bad("deep grid: domain/topic out of range")),
    };
    Ok(base + topic as u32 * 200 + (copy as u32 - 1) * 25 + col.offset())
}

/// One engine instance's configuration. Copies #1..#8 must differ (see [`assert_distinct_configs`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeepConfig {
    pub copy: u8,
    pub seed: u64,
    /// Named numeric parameters (tile size, width, stride, ...). BTreeMap keeps a canonical order.
    pub params: BTreeMap<String, f64>,
}

impl DeepConfig {
    /// Validates ranges (copy 1..=8, at most 64 finite params with short names).
    pub fn validate(&self) -> Result<()> {
        if !(1..=8).contains(&self.copy) || self.params.len() > 64 {
            return Err(bad("deep config: copy 1..=8, <= 64 params"));
        }
        for (k, v) in &self.params {
            if k.is_empty() || k.len() > 64 || !v.is_finite() {
                return Err(bad("deep config: bad param"));
            }
        }
        Ok(())
    }
    /// SHA-256 of the canonical JSON form (hex).
    pub fn sha256(&self) -> String {
        hex(&sha(&serde_json::to_vec(self).unwrap_or_default()))
    }
}

/// A deep-grid engine: a real deterministic operation plus serialisable state.
///
/// Contract: for the same config, state and input, `run` returns the same bytes and leaves the
/// same state; `load_state(save_state())` is the identity; `quality` scores in [0, 1].
pub trait DeepEngine {
    fn domain(&self) -> u8;
    fn topic(&self) -> u8;
    fn name(&self) -> &str;
    fn config(&self) -> &DeepConfig;
    fn run(&mut self, input: &[u8]) -> Result<Vec<u8>>;
    fn save_state(&self) -> Vec<u8>;
    fn load_state(&mut self, state: &[u8]) -> Result<()>;
    fn quality(&mut self, probe: &[u8]) -> Result<f64>;
    /// Weights the ternary LUT column quantises (engines without weights return None).
    fn weights_mut(&mut self) -> Option<&mut Vec<f32>> {
        None
    }
    /// Fixed-size recurrent state for the O(1) SSM column (None when the engine is not streaming).
    fn recurrent_state_mut(&mut self) -> Option<&mut Vec<f32>> {
        None
    }
}

/// What a column check proved for one engine copy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeepEvidence {
    pub cap_id: u32,
    pub column: DeepColumn,
    pub domain: u8,
    pub topic: u8,
    pub copy: u8,
    pub engine: String,
    pub config_sha256: String,
    pub detail: String,
}

pub(crate) fn evidence(
    e: &dyn DeepEngine,
    col: DeepColumn,
    detail: String,
) -> Result<DeepEvidence> {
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

fn checked_state(e: &dyn DeepEngine) -> Result<Vec<u8>> {
    let s = e.save_state();
    if s.len() > MAX_STATE {
        return Err(sec("deep grid: state over cap"));
    }
    Ok(s)
}

fn checked_run(e: &mut dyn DeepEngine, input: &[u8]) -> Result<Vec<u8>> {
    if input.len() > MAX_INPUT {
        return Err(sec("deep grid: input over cap"));
    }
    e.run(input)
}

/// Checks that the 8 copies of one topic are 8 real, distinct configurations.
pub fn assert_distinct_configs(engines: &[&dyn DeepEngine]) -> Result<()> {
    let first = engines.first().ok_or_else(|| bad("no engines"))?;
    let mut copies = BTreeSet::new();
    let mut shas = BTreeSet::new();
    for e in engines {
        e.config().validate()?;
        if e.domain() != first.domain() || e.topic() != first.topic() {
            return Err(bad("deep grid: engines from different topics"));
        }
        if !copies.insert(e.config().copy) || !shas.insert(e.config().sha256()) {
            return Err(bad(
                "deep grid: duplicate copy number or identical configuration",
            ));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// 0. Zero-copy page-aligned layout
// ---------------------------------------------------------------------------------------------

/// A page-aligned region: 64-byte sub-header in page 0, payload starting at a 4096-aligned address.
/// Built with safe code: over-allocate and start at `align_offset(4096)`.
pub struct PageAligned {
    buf: Vec<u8>,
    start: usize,
    len: usize,
}

impl PageAligned {
    /// Lays `payload` out page-aligned behind a 64-byte header (magic, length, SHA-256 prefix).
    pub fn new(payload: &[u8]) -> Result<Self> {
        if payload.len() > MAX_STATE {
            return Err(sec("page layout: over cap"));
        }
        let mut buf = vec![0u8; payload.len() + 3 * PAGE];
        let off = buf.as_ptr().align_offset(PAGE);
        if off == usize::MAX {
            return Err(bad("page layout: cannot align"));
        }
        let start = off + PAGE;
        let mut h = [0u8; 64];
        h[..4].copy_from_slice(b"NXPG");
        h[4..12].copy_from_slice(&(payload.len() as u64).to_le_bytes());
        h[12..44].copy_from_slice(&sha(payload));
        buf[off..off + 64].copy_from_slice(&h);
        buf[start..start + payload.len()].copy_from_slice(payload);
        Ok(Self {
            buf,
            start,
            len: payload.len(),
        })
    }
    /// The page-aligned payload (borrowed, no copy).
    pub fn payload(&self) -> &[u8] {
        &self.buf[self.start..self.start + self.len]
    }
    /// Re-checks the 64-byte sub-header against the payload.
    pub fn verify(&self) -> bool {
        let h = &self.buf[self.start - PAGE..self.start - PAGE + 64];
        &h[..4] == b"NXPG"
            && h[4..12] == (self.len as u64).to_le_bytes()
            && h[12..44] == sha(self.payload())
    }
}

/// Column 0: the engine loads its state from, and runs over, page-aligned borrowed buffers, with
/// the same output as heap copies.
pub fn check_zero_copy(e: &mut dyn DeepEngine, input: &[u8]) -> Result<DeepEvidence> {
    let s0 = checked_state(e)?;
    let want = checked_run(e, input)?;
    let st = PageAligned::new(&s0)?;
    let inp = PageAligned::new(input)?;
    if !(st.payload().as_ptr() as usize).is_multiple_of(PAGE)
        || !(inp.payload().as_ptr() as usize).is_multiple_of(PAGE)
        || !st.verify()
        || !inp.verify()
    {
        return Err(sec("zero-copy: layout not page aligned"));
    }
    e.load_state(st.payload())?;
    let got = checked_run(e, inp.payload())?;
    if got != want {
        return Err(bad("zero-copy: aligned run differs from heap run"));
    }
    e.load_state(&s0)?;
    evidence(
        e,
        DeepColumn::ZeroCopy,
        format!(
            "state {} B and input {} B served from 4096-aligned pages; outputs equal",
            s0.len(),
            input.len()
        ),
    )
}

// ---------------------------------------------------------------------------------------------
// 1. Ternary LUT
// ---------------------------------------------------------------------------------------------

/// Absmean ternary quantisation: returns (trits in {-1,0,1}, scale).
pub fn ternarize(w: &[f32]) -> (Vec<i8>, f32) {
    let scale = (w.iter().map(|x| x.abs() as f64).sum::<f64>() / w.len().max(1) as f64) as f32;
    let s = if scale > 0.0 { scale } else { 1.0 };
    (
        w.iter()
            .map(|x| (x / s).round().clamp(-1.0, 1.0) as i8)
            .collect(),
        s,
    )
}

/// Packs 5 trits per byte (3^5 = 243 codes).
pub fn pack_trits(t: &[i8]) -> Vec<u8> {
    t.chunks(5)
        .map(|c| c.iter().rev().fold(0u8, |acc, &x| acc * 3 + (x + 1) as u8))
        .collect()
}

/// The 243-entry decode table (one register-sized row of 5 trits per code).
pub fn trit_lut() -> Vec<[i8; 5]> {
    (0..243u16)
        .map(|mut c| {
            let mut r = [0i8; 5];
            for v in r.iter_mut() {
                *v = (c % 3) as i8 - 1;
                c /= 3;
            }
            r
        })
        .collect()
}

/// LUT dot product: decodes each packed byte through the table and accumulates.
pub fn lut_dot(packed: &[u8], n: usize, scale: f32, x: &[f32]) -> f32 {
    let lut = trit_lut();
    let mut acc = 0f32;
    for (bi, &b) in packed.iter().enumerate() {
        for (j, &t) in lut[b as usize].iter().enumerate() {
            let i = bi * 5 + j;
            if i < n && i < x.len() {
                acc += t as f32 * x[i];
            }
        }
    }
    acc * scale
}

/// Column 1: the engine's weights are ternarised and packed (1.6 bit/weight), the LUT decode is
/// exact, a LUT dot equals the dense dot on the ternary weights, and the engine runs on them.
pub fn check_ternary_lut(e: &mut dyn DeepEngine, probe: &[u8]) -> Result<DeepEvidence> {
    let s0 = checked_state(e)?;
    let q0 = e.quality(probe)?;
    let w = e
        .weights_mut()
        .ok_or_else(|| bad("ternary: engine has no weights"))?;
    let n = w.len();
    let (t, scale) = ternarize(w);
    let packed = pack_trits(&t);
    let lut = trit_lut();
    let decoded: Vec<i8> = packed
        .iter()
        .flat_map(|b| lut[*b as usize])
        .take(n)
        .collect();
    if decoded != t {
        return Err(bad("ternary: LUT decode mismatch"));
    }
    let x: Vec<f32> = (0..n).map(|i| ((i * 7 + 3) % 11) as f32 - 5.0).collect();
    let dense: f32 = t.iter().zip(&x).map(|(a, b)| *a as f32 * b).sum::<f32>() * scale;
    if (lut_dot(&packed, n, scale, &x) - dense).abs() > 1e-3 * (1.0 + dense.abs()) {
        return Err(bad("ternary: LUT dot differs"));
    }
    for (wi, ti) in w.iter_mut().zip(&t) {
        *wi = *ti as f32 * scale;
    }
    let a = checked_run(e, probe)?;
    let b = {
        let s = e.save_state();
        e.load_state(&s)?;
        checked_run(e, probe)?
    };
    let q1 = e.quality(probe)?;
    e.load_state(&s0)?;
    if a.is_empty() && b.is_empty() && n == 0 {
        return Err(bad("ternary: empty"));
    }
    evidence(e, DeepColumn::TernaryLut, format!("{n} weights -> {} B packed ({:.2} bit/w); quality {q0:.3} -> {q1:.3} on ternary weights", packed.len(), packed.len() as f64 * 8.0 / n.max(1) as f64))
}

// ---------------------------------------------------------------------------------------------
// 3. O(1) recurrent state coupling
// ---------------------------------------------------------------------------------------------

/// Column 3: running the input in two chunks with the recurrent state carried over equals one
/// pass, and the recurrent state has the same size after short and long inputs (O(1) memory).
pub fn check_ssm_coupling(e: &mut dyn DeepEngine, input: &[u8]) -> Result<DeepEvidence> {
    let s0 = checked_state(e)?;
    let d0 = e
        .recurrent_state_mut()
        .ok_or_else(|| bad("ssm: engine is not recurrent"))?
        .len();
    let whole = checked_run(e, input)?;
    let d_long = e.recurrent_state_mut().map(|s| s.len()).unwrap_or(0);
    e.load_state(&s0)?;
    let mid = input.len() / 2;
    let mut split = checked_run(e, &input[..mid])?;
    let d_half = e.recurrent_state_mut().map(|s| s.len()).unwrap_or(0);
    split.extend(checked_run(e, &input[mid..])?);
    e.load_state(&s0)?;
    if split != whole {
        return Err(bad("ssm: chunked run differs from one pass"));
    }
    if d0 != d_long || d0 != d_half || d0 == 0 {
        return Err(bad("ssm: recurrent state size depends on input length"));
    }
    evidence(
        e,
        DeepColumn::SsmCoupling,
        format!(
            "state {d0} floats for {} and {} B inputs; chunked == one pass",
            mid,
            input.len()
        ),
    )
}

/// Column 3 for STREAM engines whose `run` wraps its content in per-call framing (e.g. an AEAD
/// transport that seals each call's bytes into length-prefixed frames with a running nonce): the
/// frames differ when the input is cut, but the carried state must make the CONTENT stream equal.
/// `unframe(state_before, output)` returns the content of one call's output, decoded with the
/// state that call started from (so it also proves the carried counters line up). Passes when
/// content(whole) == content(first half) ++ content(second half), the recurrent state after both
/// paths is bit-identical, and its size does not depend on input length (O(1) memory).
/// Added 2026-12-12 (Domain VI Noise transport); documented in fourth-mode-deep-grid-harness.md.
pub fn check_ssm_coupling_stream(
    e: &mut dyn DeepEngine,
    input: &[u8],
    unframe: &dyn Fn(&[u8], &[u8]) -> Result<Vec<u8>>,
) -> Result<DeepEvidence> {
    let s0 = checked_state(e)?;
    let d0 = e
        .recurrent_state_mut()
        .ok_or_else(|| bad("ssm: engine is not recurrent"))?
        .len();
    let whole = checked_run(e, input)?;
    let h_whole: Vec<u32> = e
        .recurrent_state_mut()
        .map(|s| s.iter().map(|x| x.to_bits()).collect())
        .unwrap_or_default();
    let c_whole = unframe(&s0, &whole)?;
    e.load_state(&s0)?;
    let mid = input.len() / 2;
    let first = checked_run(e, &input[..mid])?;
    let s1 = checked_state(e)?;
    let d_half = e.recurrent_state_mut().map(|s| s.len()).unwrap_or(0);
    let second = checked_run(e, &input[mid..])?;
    let h_split: Vec<u32> = e
        .recurrent_state_mut()
        .map(|s| s.iter().map(|x| x.to_bits()).collect())
        .unwrap_or_default();
    let mut c_split = unframe(&s0, &first)?;
    c_split.extend(unframe(&s1, &second)?);
    e.load_state(&s0)?;
    if c_whole != c_split || c_whole != input {
        return Err(bad("ssm-stream: chunked content differs from one pass"));
    }
    if h_whole != h_split {
        return Err(bad(
            "ssm-stream: recurrent state after chunks differs from one pass",
        ));
    }
    if d0 != h_whole.len() || d0 != d_half || d0 == 0 {
        return Err(bad(
            "ssm-stream: recurrent state size depends on input length",
        ));
    }
    evidence(e, DeepColumn::SsmCoupling, format!("stream content {} B equal for one pass and {mid}+{} B chunks; state {d0} floats bit-identical", input.len(), input.len() - mid))
}

// ---------------------------------------------------------------------------------------------
// 4. Merkle attestation
// ---------------------------------------------------------------------------------------------

fn leaf(page: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0u8]); // SECURITY: leaf domain tag (CWE-328 second preimage)
    h.update(page);
    h.finalize().into()
}
fn node(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([1u8]); // SECURITY: node domain tag
    h.update(l);
    h.update(r);
    h.finalize().into()
}

/// Merkle levels over 4 KiB pages (an odd node is paired with itself). Level 0 = leaves.
pub fn merkle_levels(data: &[u8]) -> Vec<Vec<[u8; 32]>> {
    let mut lv: Vec<[u8; 32]> = if data.is_empty() {
        vec![leaf(&[])]
    } else {
        data.chunks(PAGE).map(leaf).collect()
    };
    let mut out = vec![lv.clone()];
    while lv.len() > 1 {
        lv = lv
            .chunks(2)
            .map(|c| node(&c[0], c.get(1).unwrap_or(&c[0])))
            .collect();
        out.push(lv.clone());
    }
    out
}

/// Inclusion proof for page `i`: sibling hashes bottom-up.
pub fn merkle_proof(levels: &[Vec<[u8; 32]>], mut i: usize) -> Vec<[u8; 32]> {
    let mut p = Vec::new();
    for lv in &levels[..levels.len() - 1] {
        let sib = if i.is_multiple_of(2) {
            (i + 1).min(lv.len() - 1)
        } else {
            i - 1
        };
        p.push(lv[sib]);
        i /= 2;
    }
    p
}

/// Verifies a page against a root with its proof.
pub fn merkle_verify(root: &[u8; 32], page: &[u8], mut i: usize, proof: &[[u8; 32]]) -> bool {
    let mut h = leaf(page);
    for s in proof {
        h = if i.is_multiple_of(2) {
            node(&h, s)
        } else {
            node(s, &h)
        };
        i /= 2;
    }
    &h == root
}

/// A signed Merkle root over an engine state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StateAttestation {
    pub root_hex: String,
    pub pages: usize,
    pub public_key_hex: String,
    pub signature_hex: String,
}

/// Signs the Merkle root of `state` with an ECDSA P-256 PKCS#8 key.
pub fn attest_state(state: &[u8], pkcs8: &[u8]) -> Result<StateAttestation> {
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
    let rng = ring::rand::SystemRandom::new();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8, &rng)
        .map_err(|_| sec("attest: bad key"))?;
    let lv = merkle_levels(state);
    let root = lv.last().map(|l| l[0]).unwrap_or([0; 32]);
    let sig = kp
        .sign(&rng, &root)
        .map_err(|_| sec("attest: sign failed"))?;
    Ok(StateAttestation {
        root_hex: hex(&root),
        pages: lv[0].len(),
        public_key_hex: hex(kp.public_key().as_ref()),
        signature_hex: hex(sig.as_ref()),
    })
}

fn unhex(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) || s.len() > 4096 {
        return Err(bad("bad hex"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| bad("bad hex")))
        .collect()
}

/// Loads `state` into the engine only if its Merkle root matches a signature by `trusted_pk`.
/// SECURITY: verification happens before `load_state` (NIST SI-7, fail closed).
pub fn verified_load(
    e: &mut dyn DeepEngine,
    state: &[u8],
    att: &StateAttestation,
    trusted_pk: &[u8],
) -> Result<()> {
    use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_FIXED};
    if unhex(&att.public_key_hex)? != trusted_pk {
        return Err(sec("attest: untrusted key"));
    }
    let lv = merkle_levels(state);
    let root = lv.last().map(|l| l[0]).unwrap_or([0; 32]);
    if hex(&root) != att.root_hex || lv[0].len() != att.pages {
        return Err(sec("attest: state does not match signed root"));
    }
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, trusted_pk)
        .verify(&root, &unhex(&att.signature_hex)?)
        .map_err(|_| sec("attest: bad signature"))?;
    e.load_state(state)
}

/// Column 4: the state is attested by a signed SHA-256 Merkle root; every page has a valid proof;
/// a flipped byte or a foreign key is refused before load, and the engine output is unchanged.
pub fn check_merkle(e: &mut dyn DeepEngine, input: &[u8]) -> Result<DeepEvidence> {
    use ring::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
    let rng = ring::rand::SystemRandom::new();
    let pk8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .map_err(|_| sec("keygen"))?;
    let s0 = checked_state(e)?;
    let want = checked_run(e, input)?;
    let att = attest_state(&s0, pk8.as_ref())?;
    let pk = unhex(&att.public_key_hex)?;
    let lv = merkle_levels(&s0);
    let root = lv.last().map(|l| l[0]).unwrap_or([0; 32]);
    let pages: Vec<&[u8]> = if s0.is_empty() {
        vec![&[][..]]
    } else {
        s0.chunks(PAGE).collect()
    };
    for (i, p) in pages.iter().enumerate() {
        if !merkle_verify(&root, p, i, &merkle_proof(&lv, i)) {
            return Err(bad("merkle: proof failed"));
        }
    }
    let mut tampered = s0.clone();
    if tampered.is_empty() {
        tampered.push(1);
    } else {
        let k = tampered.len() / 2;
        tampered[k] ^= 0x40;
    }
    if verified_load(e, &tampered, &att, &pk).is_ok() {
        return Err(sec("merkle: tampered state accepted"));
    }
    let other = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .map_err(|_| sec("keygen"))?;
    let foreign = attest_state(&s0, other.as_ref())?;
    if verified_load(e, &s0, &foreign, &pk).is_ok() {
        return Err(sec("merkle: foreign key accepted"));
    }
    verified_load(e, &s0, &att, &pk)?;
    if checked_run(e, input)? != want {
        return Err(bad("merkle: verified state behaves differently"));
    }
    e.load_state(&s0)?;
    evidence(
        e,
        DeepColumn::MerkleAttestation,
        format!(
            "{} pages, root {}, P-256 signed; tamper + foreign key refused",
            att.pages,
            &att.root_hex[..16]
        ),
    )
}

// ---------------------------------------------------------------------------------------------
// 5. Copy-on-write .nxdelta overlay
// ---------------------------------------------------------------------------------------------

/// Page-level delta from a base state (the `.nxdelta` overlay).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NxDelta {
    pub base_sha256: String,
    pub new_len: usize,
    pub pages: Vec<(u32, Vec<u8>)>,
}

/// Records the pages of `new` that differ from `base`.
pub fn make_delta(base: &[u8], new: &[u8]) -> NxDelta {
    let n = new.len().div_ceil(PAGE);
    let pages = (0..n)
        .filter_map(|i| {
            let r = i * PAGE..((i + 1) * PAGE).min(new.len());
            let b = base
                .get(i * PAGE..((i + 1) * PAGE).min(base.len()))
                .unwrap_or(&[]);
            (b != &new[r.clone()]).then(|| (i as u32, new[r].to_vec()))
        })
        .collect();
    NxDelta {
        base_sha256: hex(&sha(base)),
        new_len: new.len(),
        pages,
    }
}

/// Applies a delta to its own base only (the base is never modified; a new buffer is returned).
pub fn apply_delta(base: &[u8], d: &NxDelta) -> Result<Vec<u8>> {
    if hex(&sha(base)) != d.base_sha256 {
        return Err(sec("nxdelta: wrong base"));
    }
    if d.new_len > MAX_STATE {
        return Err(sec("nxdelta: over cap"));
    }
    let mut out = base.to_vec();
    out.resize(d.new_len, 0);
    for (i, p) in &d.pages {
        let at = *i as usize * PAGE;
        if at + p.len() > out.len() || p.len() > PAGE {
            return Err(sec("nxdelta: page out of range"));
        }
        out[at..at + p.len()].copy_from_slice(p);
    }
    Ok(out)
}

/// Column 5: two runs on different inputs produce two overlays on one untouched base; each
/// overlay rebuilds its own state exactly, refuses a foreign base, and discarding them restores
/// the base behaviour.
pub fn check_cow_overlay(e: &mut dyn DeepEngine, a: &[u8], b: &[u8]) -> Result<DeepEvidence> {
    let base = checked_state(e)?;
    let base_sha = sha(&base);
    let first = checked_run(e, a)?;
    let sa = checked_state(e)?;
    e.load_state(&base)?;
    checked_run(e, b)?;
    let sb = checked_state(e)?;
    let (da, db) = (make_delta(&base, &sa), make_delta(&base, &sb));
    if apply_delta(&base, &da)? != sa || apply_delta(&base, &db)? != sb || sha(&base) != base_sha {
        return Err(bad("cow: overlay does not rebuild its branch"));
    }
    if sa != sb && apply_delta(&sa, &db).is_ok() {
        return Err(sec("cow: overlay applied to a foreign base"));
    }
    e.load_state(&base)?;
    if checked_run(e, a)? != first {
        return Err(bad("cow: base changed"));
    }
    e.load_state(&base)?;
    evidence(
        e,
        DeepColumn::CowOverlay,
        format!(
            "overlays {} / {} of {} pages; base sha unchanged",
            da.pages.len(),
            db.pages.len(),
            base.len().div_ceil(PAGE)
        ),
    )
}

// ---------------------------------------------------------------------------------------------
// 6. Pre-execution verifier gate
// ---------------------------------------------------------------------------------------------

/// What must hold before the engine may run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerifierGate {
    pub config_sha256: String,
    pub state_root_hex: String,
    pub max_input: usize,
    /// Input must start with this prefix (e.g. a format magic); empty = any.
    pub required_prefix: Vec<u8>,
}

impl VerifierGate {
    /// Pins the engine's current config and state.
    pub fn pin(e: &dyn DeepEngine, max_input: usize, required_prefix: &[u8]) -> Self {
        let lv = merkle_levels(&e.save_state());
        Self {
            config_sha256: e.config().sha256(),
            state_root_hex: hex(&lv.last().map(|l| l[0]).unwrap_or([0; 32])),
            max_input,
            required_prefix: required_prefix.to_vec(),
        }
    }
    /// Runs the engine only when every check passes. SECURITY: deny by default (CWE-693).
    pub fn run(&self, e: &mut dyn DeepEngine, input: &[u8]) -> Result<Vec<u8>> {
        if e.config().sha256() != self.config_sha256 {
            return Err(sec("gate: config changed"));
        }
        let lv = merkle_levels(&e.save_state());
        if hex(&lv.last().map(|l| l[0]).unwrap_or([0; 32])) != self.state_root_hex {
            return Err(sec("gate: state root changed"));
        }
        if input.len() > self.max_input || !input.starts_with(&self.required_prefix) {
            return Err(sec("gate: input refused"));
        }
        checked_run(e, input)
    }
}

/// Column 6: the gate passes a valid input with the plain run's output, and refuses oversize,
/// wrong-prefix and changed-state cases before the engine runs (state stays untouched).
pub fn check_verifier_gate(e: &mut dyn DeepEngine, input: &[u8]) -> Result<DeepEvidence> {
    let s0 = checked_state(e)?;
    let want = checked_run(e, input)?;
    e.load_state(&s0)?;
    let prefix: Vec<u8> = input.iter().take(2).copied().collect();
    let gate = VerifierGate::pin(e, input.len(), &prefix);
    let mut big = input.to_vec();
    big.push(0);
    let mut wrong = input.to_vec();
    if let Some(x) = wrong.first_mut() {
        *x ^= 0xff;
    } else {
        wrong.push(0xff);
    }
    let mut refused = 0;
    for bad_in in [&big, &wrong] {
        if gate.run(e, bad_in).is_ok() {
            return Err(sec("gate: bad input ran"));
        }
        if e.save_state() != s0 {
            return Err(sec("gate: refused input touched state"));
        }
        refused += 1;
    }
    let got = gate.run(e, input)?;
    if got != want {
        return Err(bad("gate: output differs"));
    }
    // The run above advanced the state (or not); a stale pin must now refuse when state moved.
    let moved = e.save_state() != s0;
    if moved && gate.run(e, input).is_ok() {
        return Err(sec("gate: ran on unpinned state"));
    }
    e.load_state(&s0)?;
    evidence(
        e,
        DeepColumn::VerifierGate,
        format!(
            "{refused} bad inputs refused before execution; stale-state refusal checked: {moved}"
        ),
    )
}

// ---------------------------------------------------------------------------------------------
// 7. Tenant scoping (shared tenancy module)
// ---------------------------------------------------------------------------------------------

/// Column 7: two tenants run the engine on their own inputs; each tenant's state is sealed under
/// its scope key; one tenant cannot open the other's blob; restoring tenant A's state reproduces
/// A's next output exactly.
pub fn check_tenant(
    e: &mut dyn DeepEngine,
    a_in: &[u8],
    b_in: &[u8],
    root: &crate::tenancy::RootKey,
) -> Result<DeepEvidence> {
    use crate::tenancy::{ScopeKeys, TenantScope, TenantVault};
    let s0 = checked_state(e)?;
    let ka = ScopeKeys::derive(root, &TenantScope::new("tenant-a", "ws")?);
    let kb = ScopeKeys::derive(root, &TenantScope::new("tenant-b", "ws")?);
    let mut v = TenantVault::new();
    checked_run(e, a_in)?;
    v.put(&ka, "engine/state", &checked_state(e)?)?;
    let a_next = checked_run(e, a_in)?;
    e.load_state(&s0)?;
    checked_run(e, b_in)?;
    v.put(&kb, "engine/state", &checked_state(e)?)?;
    let (na, nb) = (
        ka.namespaced("engine/state")?,
        kb.namespaced("engine/state")?,
    );
    if na == nb || v.len() != 2 {
        return Err(sec("tenant: keys collide"));
    }
    let blob_a = v.raw(&na).ok_or_else(|| bad("tenant: missing"))?.to_vec();
    if kb.open(&blob_a).is_ok() {
        return Err(sec("tenant: B opened A's state"));
    }
    let sa = v
        .get(&ka, "engine/state")?
        .ok_or_else(|| bad("tenant: missing"))?;
    e.load_state(&sa)?;
    if checked_run(e, a_in)? != a_next {
        return Err(bad("tenant: restored state behaves differently"));
    }
    e.load_state(&s0)?;
    evidence(
        e,
        DeepColumn::TenantScoping,
        "per-tenant AES-256-GCM sealed state; cross-tenant open refused; restore exact".into(),
    )
}

// ---------------------------------------------------------------------------------------------
// 8. Power throttling (shared power_budget module)
// ---------------------------------------------------------------------------------------------

/// Runs `scale.allowed(inputs.len())` inputs through the engine; returns how many ran.
pub fn power_scaled_batch(
    e: &mut dyn DeepEngine,
    inputs: &[Vec<u8>],
    scale: &crate::power_budget::PowerScale,
) -> Result<usize> {
    let n = scale.allowed(inputs.len());
    for x in &inputs[..n] {
        checked_run(e, x)?;
    }
    Ok(n)
}

/// Column 8: for each headroom (read from a sysfs-shaped root), the batch shrinks exactly as the
/// shared policy says and the engine processes exactly that many inputs. `roots` are
/// (root dir, expected width factor).
pub fn check_power(
    e: &mut dyn DeepEngine,
    inputs: &[Vec<u8>],
    roots: &[(std::path::PathBuf, f32)],
) -> Result<DeepEvidence> {
    use crate::power_budget::{read_headroom_from, scale};
    let s0 = checked_state(e)?;
    let mut seen = Vec::new();
    for (root, want) in roots {
        let s = scale(&read_headroom_from(root), 8);
        if (s.width_factor - want).abs() > 1e-6 {
            return Err(bad(format!("power: factor {} != {want}", s.width_factor)));
        }
        e.load_state(&s0)?;
        let ran = power_scaled_batch(e, inputs, &s)?;
        // Reference: the same number of plain runs gives the same state.
        let after = e.save_state();
        e.load_state(&s0)?;
        for x in &inputs[..ran] {
            checked_run(e, x)?;
        }
        if e.save_state() != after
            || ran != ((inputs.len() as f64 * *want as f64).floor() as usize).clamp(1, inputs.len())
        {
            return Err(bad("power: ran a different amount than allowed"));
        }
        seen.push(ran);
    }
    e.load_state(&s0)?;
    evidence(
        e,
        DeepColumn::PowerThrottle,
        format!(
            "batch of {} scaled to {seen:?} under the headroom cases",
            inputs.len()
        ),
    )
}

/// Writes a sysfs-shaped tree for the power check (tests and PC dry runs).
pub fn write_fake_sysfs(
    root: &std::path::Path,
    avail_kb: u64,
    total_kb: u64,
    temp_mc: i64,
    passive_mc: i64,
    battery: Option<(&str, u8)>,
) -> Result<()> {
    std::fs::create_dir_all(root.join("proc"))?;
    std::fs::write(
        root.join("proc/meminfo"),
        format!("MemTotal: {total_kb} kB\nMemAvailable: {avail_kb} kB\n"),
    )?;
    let z = root.join("sys/class/thermal/thermal_zone0");
    std::fs::create_dir_all(&z)?;
    std::fs::write(z.join("temp"), temp_mc.to_string())?;
    std::fs::write(z.join("trip_point_0_type"), "passive")?;
    std::fs::write(z.join("trip_point_0_temp"), passive_mc.to_string())?;
    if let Some((status, pct)) = battery {
        let b = root.join("sys/class/power_supply/BAT0");
        std::fs::create_dir_all(&b)?;
        std::fs::write(b.join("type"), "Battery")?;
        std::fs::write(b.join("status"), status)?;
        std::fs::write(b.join("capacity"), pct.to_string())?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// 9. Savepoints (fork / revert)
// ---------------------------------------------------------------------------------------------

/// Content-addressed savepoint log (commit id = SHA-256 of parent id + state).
#[derive(Debug, Default, Clone)]
pub struct SavepointLog {
    commits: BTreeMap<String, (Option<String>, Vec<u8>)>,
}

impl SavepointLog {
    pub fn commit(&mut self, parent: Option<&str>, state: Vec<u8>) -> Result<String> {
        if let Some(p) = parent {
            if !self.commits.contains_key(p) {
                return Err(bad("savepoint: unknown parent"));
            }
        }
        let mut h = Sha256::new();
        h.update(parent.unwrap_or("").as_bytes());
        h.update(&state);
        let id = hex(&h.finalize());
        self.commits
            .insert(id.clone(), (parent.map(String::from), state));
        Ok(id)
    }
    pub fn revert(&self, e: &mut dyn DeepEngine, id: &str) -> Result<()> {
        let (_, s) = self
            .commits
            .get(id)
            .ok_or_else(|| bad("savepoint: unknown id"))?;
        e.load_state(s)
    }
    pub fn parent(&self, id: &str) -> Option<&str> {
        self.commits.get(id).and_then(|c| c.0.as_deref())
    }
}

/// Column 9: fork two branches from one savepoint, revert to each and replay: outputs match the
/// branch's history exactly; unknown ids are refused.
pub fn check_savepoint(e: &mut dyn DeepEngine, a: &[u8], b: &[u8]) -> Result<DeepEvidence> {
    let s0 = checked_state(e)?;
    let mut log = SavepointLog::default();
    let root = log.commit(None, s0.clone())?;
    checked_run(e, a)?;
    let ca = log.commit(Some(&root), checked_state(e)?)?;
    let a_then_b = checked_run(e, b)?;
    log.revert(e, &root)?;
    checked_run(e, b)?;
    let cb = log.commit(Some(&root), checked_state(e)?)?;
    let b_then_b = checked_run(e, b)?;
    log.revert(e, &ca)?;
    let x = checked_run(e, b)?;
    log.revert(e, &cb)?;
    let y = checked_run(e, b)?;
    if x != a_then_b
        || y != b_then_b
        || log.parent(&ca) != Some(root.as_str())
        || log.revert(e, "00").is_ok()
    {
        return Err(bad("savepoint: revert/replay mismatch"));
    }
    e.load_state(&s0)?;
    evidence(
        e,
        DeepColumn::Savepoint,
        format!(
            "branches {} / {} forked from {}; replay exact",
            &ca[..12],
            &cb[..12],
            &root[..12]
        ),
    )
}

// ---------------------------------------------------------------------------------------------
// 10. Divergence (shared uncertainty module)
// ---------------------------------------------------------------------------------------------

fn as_floats(b: &[u8], d: usize) -> Vec<f32> {
    (0..d)
        .map(|i| b.get(i).copied().unwrap_or(0) as f32 / 255.0)
        .collect()
}

/// Column 10: the engine's outputs over K perturbed probes give an epistemic divergence equal to
/// an independent f64 reference, zero for K identical probes, and larger for stronger perturbation.
pub fn check_divergence(e: &mut dyn DeepEngine, probe: &[u8]) -> Result<DeepEvidence> {
    use crate::uncertainty::vector_divergence;
    let s0 = checked_state(e)?;
    let mut outs = |flip: u8| -> Result<Vec<Vec<f32>>> {
        let mut v = Vec::new();
        for k in 0..6u8 {
            e.load_state(&s0)?;
            let mut p = probe.to_vec();
            if flip > 0 && !p.is_empty() {
                let i = (k as usize * 7) % p.len();
                p[i] ^= flip.wrapping_mul(k);
            }
            let o = checked_run(e, &p)?;
            v.push(o);
        }
        let d = v.iter().map(|o| o.len()).max().unwrap_or(0).clamp(1, 4096);
        Ok(v.iter().map(|o| as_floats(o, d)).collect())
    };
    let same = vector_divergence(&outs(0)?, None)?;
    let weak = outs(1)?;
    let strong = outs(0x7f)?;
    let (uw, us) = (
        vector_divergence(&weak, None)?,
        vector_divergence(&strong, None)?,
    );
    let reference = |st: &[Vec<f32>]| {
        let (k, d) = (st.len() as f64, st[0].len());
        let mut epi = 0f64;
        for j in 0..d {
            let m: f64 = st.iter().map(|s| s[j] as f64).sum::<f64>() / k;
            epi += st.iter().map(|s| (s[j] as f64 - m).powi(2)).sum::<f64>() / k;
        }
        epi / d as f64
    };
    e.load_state(&s0)?;
    if same.epistemic.abs() > 1e-12
        || (us.epistemic - reference(&strong)).abs() > 1e-9
        || (uw.epistemic - reference(&weak)).abs() > 1e-9
    {
        return Err(bad("divergence: mismatch with reference"));
    }
    if us.epistemic <= 0.0 {
        return Err(bad("divergence: engine output ignores its input"));
    }
    evidence(
        e,
        DeepColumn::Divergence,
        format!(
            "epistemic 0 for identical probes, {:.3e} weak, {:.3e} strong perturbation",
            uw.epistemic, us.epistemic
        ),
    )
}

// ---------------------------------------------------------------------------------------------
// 11. SQLite ACID persistence
// ---------------------------------------------------------------------------------------------

/// Column 11: engine state versions are committed to SQLite in transactions; a transaction that
/// fails half-way leaves the last committed version; a reopened database restores it exactly.
pub fn check_sqlite_acid(
    e: &mut dyn DeepEngine,
    inputs: &[Vec<u8>],
    db_path: &std::path::Path,
) -> Result<DeepEvidence> {
    use rusqlite::{params, Connection};
    let sq = |x: rusqlite::Error| bad(format!("sqlite: {x}"));
    let s0 = checked_state(e)?;
    let mut con = Connection::open(db_path).map_err(sq)?;
    con.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS deep_state(version INTEGER PRIMARY KEY, config_sha TEXT NOT NULL, state BLOB NOT NULL, sha TEXT NOT NULL);").map_err(sq)?;
    let cfg = e.config().sha256();
    let mut v = 0i64;
    for x in inputs {
        checked_run(e, x)?;
        let st = checked_state(e)?;
        v += 1;
        let tx = con.transaction().map_err(sq)?;
        // SECURITY: bound parameters only (CWE-89).
        tx.execute(
            "INSERT INTO deep_state(version, config_sha, state, sha) VALUES (?1, ?2, ?3, ?4)",
            params![v, cfg, st, hex(&sha(&st))],
        )
        .map_err(sq)?;
        tx.commit().map_err(sq)?;
    }
    let committed = checked_state(e)?;
    let next = checked_run(e, inputs.last().map(|x| x.as_slice()).unwrap_or(&[]))?;
    {
        // Half-done transaction: insert then fail before commit (dropped -> rolled back).
        let tx = con.transaction().map_err(sq)?;
        tx.execute(
            "INSERT INTO deep_state(version, config_sha, state, sha) VALUES (?1, ?2, ?3, ?4)",
            params![v + 1, cfg, vec![0u8; 3], "x"],
        )
        .map_err(sq)?;
        drop(tx);
    }
    drop(con);
    let con = Connection::open(db_path).map_err(sq)?;
    let (ver, st, sh): (i64, Vec<u8>, String) = con.query_row("SELECT version, state, sha FROM deep_state WHERE config_sha = ?1 ORDER BY version DESC LIMIT 1", params![cfg], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(sq)?;
    if ver != v || st != committed || sh != hex(&sha(&st)) {
        return Err(bad(
            "sqlite: rolled-back write visible or committed state lost",
        ));
    }
    e.load_state(&st)?;
    if checked_run(e, inputs.last().map(|x| x.as_slice()).unwrap_or(&[]))? != next {
        return Err(bad("sqlite: restored state behaves differently"));
    }
    e.load_state(&s0)?;
    evidence(
        e,
        DeepColumn::SqliteAcid,
        format!(
            "{v} committed versions; aborted transaction invisible; reopen restores v{v} exactly"
        ),
    )
}

// ---------------------------------------------------------------------------------------------
// 14. Canary guard
// ---------------------------------------------------------------------------------------------

/// Column 14: corrupting the engine (weights negated/noised, or state bytes flipped) drops the
/// canary quality; the guard detects the drop, falls back to the last good state, and quality
/// is restored exactly.
pub fn check_canary(
    e: &mut dyn DeepEngine,
    probes: &[Vec<u8>],
    tolerance: f64,
) -> Result<DeepEvidence> {
    let good = checked_state(e)?;
    let score = |e: &mut dyn DeepEngine| -> Result<f64> {
        let mut s = 0.0;
        for p in probes {
            s += e.quality(p)?;
        }
        Ok(s / probes.len().max(1) as f64)
    };
    let q0 = score(e)?;
    let corrupted = if let Some(w) = e.weights_mut() {
        for (i, x) in w.iter_mut().enumerate() {
            *x = -*x * 3.0 + if i % 2 == 0 { 1.0 } else { -1.0 };
        }
        true
    } else {
        let mut s = good.clone();
        for b in s.iter_mut() {
            *b ^= 0x5a;
        }
        e.load_state(&s).is_ok()
    };
    let q1 = if corrupted {
        score(e).unwrap_or(0.0)
    } else {
        0.0
    };
    let regressed = q1 < q0 - tolerance;
    if !regressed {
        e.load_state(&good)?;
        return Err(bad(format!(
            "canary: corruption not detectable ({q0:.3} -> {q1:.3})"
        )));
    }
    e.load_state(&good)?; // self-healing fallback
    let q2 = score(e)?;
    if (q2 - q0).abs() > 1e-12 {
        return Err(bad("canary: fallback did not restore quality"));
    }
    evidence(
        e,
        DeepColumn::CanaryGuard,
        format!("canary quality {q0:.3} -> {q1:.3} after corruption -> {q2:.3} after fallback"),
    )
}

// ---------------------------------------------------------------------------------------------
// 15. Novelty-first scheduling
// ---------------------------------------------------------------------------------------------

fn feature(o: &[u8]) -> Vec<f64> {
    let mut h = [0f64; 16];
    for b in o {
        h[(b >> 4) as usize] += 1.0;
    }
    let n = o.len().max(1) as f64;
    h.iter().map(|x| x / n).collect()
}

/// Orders inputs farthest-point first over the engine's output features (most novel first;
/// exact duplicates go last). Returns the order.
pub fn novelty_order(e: &mut dyn DeepEngine, inputs: &[Vec<u8>]) -> Result<Vec<usize>> {
    let s0 = checked_state(e)?;
    let mut feats = Vec::new();
    for x in inputs {
        e.load_state(&s0)?;
        feats.push(feature(&checked_run(e, x)?));
    }
    e.load_state(&s0)?;
    let dist = |a: &[f64], b: &[f64]| a.iter().zip(b).map(|(x, y)| (x - y).powi(2)).sum::<f64>();
    let mut order = vec![0usize];
    let mut left: Vec<usize> = (1..inputs.len()).collect();
    while !left.is_empty() {
        let (pos, _) = left
            .iter()
            .enumerate()
            .map(|(p, &i)| {
                (
                    p,
                    order
                        .iter()
                        .map(|&j| dist(&feats[i], &feats[j]))
                        .fold(f64::INFINITY, f64::min),
                )
            })
            .fold((0, -1.0), |best, c| if c.1 > best.1 { c } else { best });
        order.push(left.remove(pos));
    }
    Ok(order)
}

/// Column 15: inputs that repeat earlier ones are scheduled after every new one.
pub fn check_novelty(e: &mut dyn DeepEngine, distinct: &[Vec<u8>]) -> Result<DeepEvidence> {
    let mut inputs = distinct.to_vec();
    let n = inputs.len();
    inputs.extend(distinct.iter().cloned());
    let order = novelty_order(e, &inputs)?;
    let first_dup = order.iter().position(|&i| i >= n).unwrap_or(order.len());
    let distinct_before = order[..first_dup].len();
    // Distinct outputs: count unique features among originals.
    let s0 = checked_state(e)?;
    let mut uniq = BTreeSet::new();
    for x in distinct {
        e.load_state(&s0)?;
        uniq.insert(checked_run(e, x)?);
    }
    e.load_state(&s0)?;
    if distinct_before < uniq.len().min(n) {
        return Err(bad("novelty: repeated input scheduled before a novel one"));
    }
    evidence(
        e,
        DeepColumn::NoveltyScheduling,
        format!(
            "{} novel inputs scheduled before {n} repeats",
            distinct_before
        ),
    )
}

// ---------------------------------------------------------------------------------------------
// 17. Bitemporal versioning
// ---------------------------------------------------------------------------------------------

/// State versions keyed by (valid time, transaction time).
#[derive(Debug, Default, Clone)]
pub struct BitemporalStore {
    rows: Vec<(u64, u64, Vec<u8>)>,
    tx: u64,
}

impl BitemporalStore {
    /// Records `state` valid from `valid`, at the next transaction time; returns that time.
    pub fn record(&mut self, valid: u64, state: Vec<u8>) -> u64 {
        self.tx += 1;
        self.rows.push((valid, self.tx, state));
        self.tx
    }
    /// The state valid at `valid` as known at transaction time `tx`.
    pub fn as_of(&self, valid: u64, tx: u64) -> Option<&[u8]> {
        self.rows
            .iter()
            .filter(|r| r.0 <= valid && r.1 <= tx)
            .max_by_key(|r| (r.0, r.1))
            .map(|r| r.2.as_slice())
    }
}

/// Column 17: versions recorded at valid times 10/20/30, then a later correction of valid time 20:
/// "as known before the correction" and "as known now" both load the right state and replay
/// their own outputs.
pub fn check_bitemporal(
    e: &mut dyn DeepEngine,
    inputs: &[Vec<u8>; 3],
    probe: &[u8],
) -> Result<DeepEvidence> {
    let s0 = checked_state(e)?;
    let mut st = BitemporalStore::default();
    let mut outs = Vec::new();
    for (k, x) in inputs.iter().enumerate() {
        checked_run(e, x)?;
        let s = checked_state(e)?;
        st.record(10 * (k as u64 + 1), s.clone());
        let back = e.save_state();
        outs.push(checked_run(e, probe)?);
        e.load_state(&back)?;
    }
    // Correction for valid time 20: the state as if inputs[2] had been applied there.
    e.load_state(&s0)?;
    checked_run(e, &inputs[0])?;
    checked_run(e, &inputs[2])?;
    let corrected = checked_state(e)?;
    let fix_tx = st.record(20, corrected.clone());
    let replay = |e: &mut dyn DeepEngine, s: &[u8]| -> Result<Vec<u8>> {
        e.load_state(s)?;
        checked_run(e, probe)
    };
    let before = st
        .as_of(25, fix_tx - 1)
        .ok_or_else(|| bad("bitemporal: missing"))?
        .to_vec();
    let now = st
        .as_of(25, fix_tx)
        .ok_or_else(|| bad("bitemporal: missing"))?
        .to_vec();
    let ok = replay(e, &before)? == outs[1]
        && now == corrected
        && st.as_of(5, fix_tx).is_none()
        && st.as_of(35, fix_tx).map(|s| s.to_vec()) == Some(st.rows[2].2.clone());
    let changed = before != now;
    e.load_state(&s0)?;
    if !ok {
        return Err(bad("bitemporal: as-of query wrong"));
    }
    evidence(e, DeepColumn::Bitemporal, format!("4 rows; correction at tx {fix_tx} visible only from then on (changed state: {changed})"))
}

// ---------------------------------------------------------------------------------------------
// 18. Outbound scrub
// ---------------------------------------------------------------------------------------------

/// Redacts credential-shaped tokens and e-mail addresses from text leaving the engine.
/// SECURITY: CWE-200 / CWE-532; patterns: AWS access key ids, `sk-` API keys, GitHub tokens,
/// PEM private-key blocks, e-mail addresses.
pub fn scrub_outbound(text: &str) -> (String, usize) {
    let mut out = String::with_capacity(text.len());
    let mut n = 0;
    let mut in_pem = false;
    for line in text.split_inclusive('\n') {
        if line.contains("-----BEGIN") && line.contains("PRIVATE KEY") {
            in_pem = true;
        }
        if in_pem {
            if line.contains("-----END") {
                in_pem = false;
                out.push_str("[REDACTED-KEY]\n");
                n += 1;
            }
            continue;
        }
        let words: Vec<&str> = line
            .split_inclusive(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == ',')
            .collect();
        for w in words {
            let core = w
                .trim_end_matches(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == ',');
            let tail = &w[core.len()..];
            let is_aws = core.len() == 20
                && core.starts_with("AKIA")
                && core[4..]
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit());
            let is_sk = core.starts_with("sk-") && core.len() >= 20;
            let is_gh =
                (core.starts_with("ghp_") || core.starts_with("github_pat_")) && core.len() >= 20;
            let is_mail = core
                .split_once('@')
                .is_some_and(|(a, b)| !a.is_empty() && b.contains('.') && !b.starts_with('.'));
            if is_aws || is_sk || is_gh || is_mail {
                out.push_str(if is_mail {
                    "[REDACTED-EMAIL]"
                } else {
                    "[REDACTED-SECRET]"
                });
                n += 1;
            } else {
                out.push_str(core);
            }
            out.push_str(tail);
        }
    }
    (out, n)
}

/// Column 18: the outbound envelope (engine name, output digest, run log quoting the input) is
/// scrubbed: planted credentials and an e-mail never leave; ordinary text and the digest do.
pub fn check_outbound_scrub(e: &mut dyn DeepEngine, input: &[u8]) -> Result<DeepEvidence> {
    let s0 = checked_state(e)?;
    // Fake credentials are assembled at runtime so secret scanners do not flag this source file.
    let fakes = [
        format!("AKIA{}", "ABCDEFGHIJKLMNOP"),
        format!("sk-{}", "test0000000000000000000"),
        "someone@example.com".to_string(),
        format!("ghp_{}", "abcdefghijklmnopqrstuvwx"),
    ];
    let planted = format!(
        "{} key {} token {} mail {} {}",
        String::from_utf8_lossy(input),
        fakes[0],
        fakes[1],
        fakes[2],
        fakes[3]
    );
    let out = checked_run(e, planted.as_bytes())?;
    e.load_state(&s0)?;
    let envelope = serde_json::json!({ "engine": e.name(), "output_sha256": hex(&sha(&out)), "output_text": String::from_utf8_lossy(&out), "log": format!("ran on: {planted}") }).to_string();
    let (clean, n) = scrub_outbound(&envelope);
    for s in &fakes {
        if clean.contains(s.as_str()) {
            return Err(sec("scrub: secret left the airlock"));
        }
    }
    if !clean.contains(&hex(&sha(&out))) || !clean.contains("ran on") || n < 4 {
        return Err(bad("scrub: removed too much / too little"));
    }
    evidence(
        e,
        DeepColumn::OutboundScrub,
        format!("{n} planted secrets redacted from the outbound envelope; digest kept"),
    )
}

// ---------------------------------------------------------------------------------------------
// 19. Quarantine + benchmark floor
// ---------------------------------------------------------------------------------------------

/// Admission result of a candidate state.
#[derive(Debug, Clone, PartialEq)]
pub struct Admission {
    pub admitted: bool,
    pub score: f64,
}

/// Evaluates `candidate` state in quarantine (the engine's live state is restored afterwards
/// whatever happens) and admits it only when the benchmark mean reaches `floor`.
pub fn quarantine_admit(
    e: &mut dyn DeepEngine,
    candidate: &[u8],
    probes: &[Vec<u8>],
    floor: f64,
) -> Result<Admission> {
    let live = checked_state(e)?;
    let res = (|| -> Result<f64> {
        e.load_state(candidate)?;
        let mut s = 0.0;
        for p in probes {
            s += e.quality(p)?;
        }
        Ok(s / probes.len().max(1) as f64)
    })();
    e.load_state(&live)?;
    let score = res.unwrap_or(0.0);
    Ok(Admission {
        admitted: score >= floor,
        score,
    })
}

/// Column 19: the engine's own healthy state passes the floor; a corrupted candidate fails it
/// and never becomes live.
pub fn check_quarantine(
    e: &mut dyn DeepEngine,
    probes: &[Vec<u8>],
    floor: f64,
) -> Result<DeepEvidence> {
    let live = checked_state(e)?;
    let good = quarantine_admit(e, &live, probes, floor)?;
    let mut badst = live.clone();
    if let Some(w) = e.weights_mut() {
        for x in w.iter_mut() {
            *x = -*x * 3.0;
        }
        badst = e.save_state();
        e.load_state(&live)?;
    } else {
        for b in badst.iter_mut() {
            *b ^= 0x5a;
        }
    }
    let poor = quarantine_admit(e, &badst, probes, floor)?;
    if !good.admitted || poor.admitted || e.save_state() != live {
        return Err(bad(format!(
            "quarantine: healthy {:.3} / corrupted {:.3} vs floor {floor}",
            good.score, poor.score
        )));
    }
    evidence(
        e,
        DeepColumn::QuarantineFloor,
        format!(
            "healthy {:.3} admitted, corrupted {:.3} refused (floor {floor})",
            good.score, poor.score
        ),
    )
}

// ---------------------------------------------------------------------------------------------
// 20. Proof-carrying receipt
// ---------------------------------------------------------------------------------------------

/// A signed execution receipt.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExecReceipt {
    pub engine: String,
    pub config_sha256: String,
    pub state_before: String,
    pub input_sha256: String,
    pub output_sha256: String,
    pub state_after: String,
    pub public_key_hex: String,
    pub signature_hex: String,
}

fn receipt_body(r: &ExecReceipt) -> Vec<u8> {
    format!(
        "nx-deep-receipt-v1\n{}\n{}\n{}\n{}\n{}\n{}",
        r.engine, r.config_sha256, r.state_before, r.input_sha256, r.output_sha256, r.state_after
    )
    .into_bytes()
}

/// Runs the engine and returns its output with a signed receipt.
pub fn run_with_receipt(
    e: &mut dyn DeepEngine,
    input: &[u8],
    pkcs8: &[u8],
) -> Result<(Vec<u8>, ExecReceipt)> {
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
    let rng = ring::rand::SystemRandom::new();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8, &rng)
        .map_err(|_| sec("receipt: bad key"))?;
    let before = hex(&sha(&checked_state(e)?));
    let out = checked_run(e, input)?;
    let mut r = ExecReceipt {
        engine: e.name().to_string(),
        config_sha256: e.config().sha256(),
        state_before: before,
        input_sha256: hex(&sha(input)),
        output_sha256: hex(&sha(&out)),
        state_after: hex(&sha(&checked_state(e)?)),
        public_key_hex: hex(kp.public_key().as_ref()),
        signature_hex: String::new(),
    };
    r.signature_hex = hex(kp
        .sign(&rng, &receipt_body(&r))
        .map_err(|_| sec("receipt: sign"))?
        .as_ref());
    Ok((out, r))
}

/// Verifies a receipt's signature and re-executes from `state_before` to check every digest.
pub fn verify_receipt(
    e: &mut dyn DeepEngine,
    r: &ExecReceipt,
    state_before: &[u8],
    input: &[u8],
    output: &[u8],
    trusted_pk: &[u8],
) -> Result<()> {
    use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_FIXED};
    if unhex(&r.public_key_hex)? != trusted_pk {
        return Err(sec("receipt: untrusted key"));
    }
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, trusted_pk)
        .verify(&receipt_body(r), &unhex(&r.signature_hex)?)
        .map_err(|_| sec("receipt: bad signature"))?;
    if hex(&sha(state_before)) != r.state_before
        || hex(&sha(input)) != r.input_sha256
        || hex(&sha(output)) != r.output_sha256
        || e.config().sha256() != r.config_sha256
    {
        return Err(sec("receipt: digest mismatch"));
    }
    let keep = checked_state(e)?;
    e.load_state(state_before)?;
    let again = checked_run(e, input)?;
    let after = hex(&sha(&checked_state(e)?));
    e.load_state(&keep)?;
    if again != output || after != r.state_after {
        return Err(sec("receipt: re-execution differs"));
    }
    Ok(())
}

/// Column 20: a receipt verifies by signature and re-execution; a changed output byte or a
/// changed receipt field is refused.
pub fn check_proof_receipt(e: &mut dyn DeepEngine, input: &[u8]) -> Result<DeepEvidence> {
    use ring::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
    let rng = ring::rand::SystemRandom::new();
    let pk8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .map_err(|_| sec("keygen"))?;
    let s0 = checked_state(e)?;
    let (out, r) = run_with_receipt(e, input, pk8.as_ref())?;
    let pk = unhex(&r.public_key_hex)?;
    verify_receipt(e, &r, &s0, input, &out, &pk)?;
    let mut out2 = out.clone();
    out2.push(1);
    let mut r2 = r.clone();
    r2.state_after = hex(&[0u8; 32]);
    if verify_receipt(e, &r, &s0, input, &out2, &pk).is_ok()
        || verify_receipt(e, &r2, &s0, input, &out, &pk).is_ok()
    {
        return Err(sec("receipt: tampering accepted"));
    }
    e.load_state(&s0)?;
    evidence(e, DeepColumn::ProofReceipt, "P-256 receipt over config/state/input/output digests; re-execution verified; 2 tampers refused".to_string())
}

// ---------------------------------------------------------------------------------------------
// 21. SLA governor
// ---------------------------------------------------------------------------------------------

/// Per-request contract.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SlaContract {
    pub max_latency: Duration,
    pub max_output_bytes: usize,
    pub max_calls: usize,
}

/// Outcome of one governed call.
#[derive(Debug, Clone, PartialEq)]
pub enum SlaOutcome {
    Delivered(Vec<u8>),
    /// Output withheld; state rolled back to before the call.
    Violated(String),
    Refused,
}

/// Governs calls: refuses past `max_calls`; withholds and rolls back outputs that break the
/// latency or size terms.
pub struct SlaGovernor {
    pub contract: SlaContract,
    pub calls: usize,
}

impl SlaGovernor {
    pub fn call(&mut self, e: &mut dyn DeepEngine, input: &[u8]) -> Result<SlaOutcome> {
        if self.calls >= self.contract.max_calls {
            return Ok(SlaOutcome::Refused);
        }
        self.calls += 1;
        let before = checked_state(e)?;
        let t = Instant::now();
        let out = checked_run(e, input)?;
        let dt = t.elapsed();
        if dt > self.contract.max_latency || out.len() > self.contract.max_output_bytes {
            e.load_state(&before)?;
            return Ok(SlaOutcome::Violated(format!(
                "latency {dt:?}, {} B",
                out.len()
            )));
        }
        Ok(SlaOutcome::Delivered(out))
    }
}

/// Column 21: a generous contract delivers the plain output; a size-tight and a zero-latency
/// contract withhold it and leave the state as before; calls beyond the cap are refused.
pub fn check_sla(e: &mut dyn DeepEngine, input: &[u8]) -> Result<DeepEvidence> {
    let s0 = checked_state(e)?;
    let want = checked_run(e, input)?;
    e.load_state(&s0)?;
    let mut g = SlaGovernor {
        contract: SlaContract {
            max_latency: Duration::from_secs(60),
            max_output_bytes: want.len(),
            max_calls: 1,
        },
        calls: 0,
    };
    let ok = g.call(e, input)? == SlaOutcome::Delivered(want.clone())
        && g.call(e, input)? == SlaOutcome::Refused;
    e.load_state(&s0)?;
    let mut tight = SlaGovernor {
        contract: SlaContract {
            max_latency: Duration::from_secs(60),
            max_output_bytes: want.len().saturating_sub(1),
            max_calls: 9,
        },
        calls: 0,
    };
    let size_v = want.is_empty() || matches!(tight.call(e, input)?, SlaOutcome::Violated(_));
    let after_size = e.save_state() == s0;
    let mut zero = SlaGovernor {
        contract: SlaContract {
            max_latency: Duration::ZERO,
            max_output_bytes: usize::MAX,
            max_calls: 9,
        },
        calls: 0,
    };
    let lat_v = matches!(zero.call(e, input)?, SlaOutcome::Violated(_));
    let after_lat = e.save_state() == s0;
    if !(ok && size_v && after_size && lat_v && after_lat) {
        return Err(bad("sla: contract not enforced"));
    }
    evidence(
        e,
        DeepColumn::SlaGovernor,
        "delivery, call cap, size and latency violations enforced with rollback".into(),
    )
}

// ---------------------------------------------------------------------------------------------
// 22. Attribution log
// ---------------------------------------------------------------------------------------------

/// One attribution record: which 4 KiB state cells a run touched and what it produced.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AttributionRecord {
    pub engine: String,
    pub copy: u8,
    pub input_sha256: String,
    pub output_sha256: String,
    pub touched_cells: Vec<u32>,
    pub cell_sha256: Vec<String>,
}

/// Runs the engine and returns (output, JSON log line). SECURITY: serde_json escapes control
/// characters, so a hostile engine name cannot forge extra log lines (CWE-117).
pub fn run_attributed(e: &mut dyn DeepEngine, input: &[u8]) -> Result<(Vec<u8>, String)> {
    let before = checked_state(e)?;
    let out = checked_run(e, input)?;
    let after = checked_state(e)?;
    let d = make_delta(&before, &after);
    let rec = AttributionRecord {
        engine: e.name().to_string(),
        copy: e.config().copy,
        input_sha256: hex(&sha(input)),
        output_sha256: hex(&sha(&out)),
        touched_cells: d.pages.iter().map(|p| p.0).collect(),
        cell_sha256: d.pages.iter().map(|p| hex(&sha(&p.1))).collect(),
    };
    Ok((
        out,
        serde_json::to_string(&rec).map_err(|x| bad(x.to_string()))?,
    ))
}

/// Column 22: the log line names exactly the cells whose bytes changed (checked against an
/// independent byte diff), stays one line, and parses back.
pub fn check_attribution(e: &mut dyn DeepEngine, input: &[u8]) -> Result<DeepEvidence> {
    let s0 = checked_state(e)?;
    let (out, line) = run_attributed(e, input)?;
    let s1 = checked_state(e)?;
    let rec: AttributionRecord = serde_json::from_str(&line).map_err(|x| bad(x.to_string()))?;
    let mut truth = BTreeSet::new();
    for i in 0..s0.len().max(s1.len()) {
        if s0.get(i) != s1.get(i) && i < s1.len() {
            truth.insert((i / PAGE) as u32);
        }
    }
    let got: BTreeSet<u32> = rec.touched_cells.iter().copied().collect();
    if got != truth || line.contains('\n') || rec.output_sha256 != hex(&sha(&out)) {
        return Err(bad("attribution: log does not match the real change"));
    }
    e.load_state(&s0)?;
    evidence(
        e,
        DeepColumn::Attribution,
        format!(
            "{} touched cells of {} attributed; one escaped JSON line",
            got.len(),
            s1.len().div_ceil(PAGE)
        ),
    )
}

// ---------------------------------------------------------------------------------------------
// 23. Tombstone unlearning
// ---------------------------------------------------------------------------------------------

/// Hash-chained lineage of inputs applied to a base state, with checkpoints.
#[derive(Debug, Clone, Default)]
pub struct Lineage {
    pub base: Vec<u8>,
    pub inputs: Vec<Vec<u8>>,
    pub chain: Vec<String>,
    pub checkpoints: Vec<Vec<u8>>,
    pub tombstones: BTreeSet<String>,
}

impl Lineage {
    pub fn new(base: Vec<u8>) -> Self {
        Self {
            base,
            ..Default::default()
        }
    }
    /// Applies an input (refused if tombstoned) and extends the chain.
    pub fn apply(&mut self, e: &mut dyn DeepEngine, input: &[u8]) -> Result<()> {
        let h = hex(&sha(input));
        if self.tombstones.contains(&h) {
            return Err(sec("lineage: input is tombstoned"));
        }
        self.checkpoints.push(checked_state(e)?);
        checked_run(e, input)?;
        let prev = self.chain.last().cloned().unwrap_or_default();
        self.chain.push(hex(&sha(format!("{prev}{h}").as_bytes())));
        self.inputs.push(input.to_vec());
        Ok(())
    }
    /// Unlearns input `i`: rewinds to the checkpoint before it and replays the rest without it.
    pub fn tombstone(&mut self, e: &mut dyn DeepEngine, i: usize) -> Result<usize> {
        if i >= self.inputs.len() {
            return Err(bad("lineage: no such input"));
        }
        let start = self.checkpoints[i].clone();
        e.load_state(&start)?;
        let rest: Vec<Vec<u8>> = self.inputs.drain(i..).collect();
        self.chain.truncate(i);
        self.checkpoints.truncate(i);
        self.tombstones.insert(hex(&sha(&rest[0])));
        let replayed = rest.len() - 1;
        for x in &rest[1..] {
            self.apply(e, x)?;
        }
        Ok(replayed)
    }
}

/// Column 23: after tombstoning input i, the state equals a fresh run that never saw it, only
/// the suffix was replayed, and the tombstoned input is refused afterwards.
pub fn check_tombstone(
    e: &mut dyn DeepEngine,
    inputs: &[Vec<u8>],
    i: usize,
) -> Result<DeepEvidence> {
    let s0 = checked_state(e)?;
    let mut lin = Lineage::new(s0.clone());
    for x in inputs {
        lin.apply(e, x)?;
    }
    let with = checked_state(e)?;
    let replayed = lin.tombstone(e, i)?;
    let unlearned = checked_state(e)?;
    e.load_state(&s0)?;
    for (k, x) in inputs.iter().enumerate() {
        if k != i {
            checked_run(e, x)?;
        }
    }
    let fresh = checked_state(e)?;
    let refused = lin.apply(e, &inputs[i]).is_err();
    e.load_state(&s0)?;
    if unlearned != fresh || !refused || replayed != inputs.len() - i - 1 {
        return Err(bad("tombstone: unlearning not exact"));
    }
    evidence(e, DeepColumn::Tombstone, format!("input {i} of {} unlearned by replaying {replayed}; state changed: {}; re-entry refused", inputs.len(), with != unlearned))
}

// ---------------------------------------------------------------------------------------------
// 24. Real-time telemetry (added 2026-12-08 by the knowledge mesh thread)
// ---------------------------------------------------------------------------------------------

/// Telemetry topic of an engine's deep-grid runs: `deep.d<domain>.t<topic>` (valid bus name).
pub fn telemetry_topic(e: &dyn DeepEngine) -> String {
    format!("deep.d{}.t{}", e.domain(), e.topic())
}

/// Runs each input and publishes the engine's progress to the shared telemetry bus
/// (`crate::telemetry_bus`, read by `/v1/nexus/telemetry/stream`, `/v1/nexus/telemetry/recent`,
/// the desktop Live telemetry tab and `nexus-runtime telemetry tail`): one `progress` event per
/// input (value = inputs done, total = inputs) and a final `done` event; the id is `c<copy>`.
/// Returns the outputs. SECURITY: events carry counts only, never input or output bytes (CWE-200).
pub fn run_with_telemetry(e: &mut dyn DeepEngine, inputs: &[Vec<u8>]) -> Result<Vec<Vec<u8>>> {
    use crate::telemetry_bus::{publish, TelemetryKind};
    let topic = telemetry_topic(e);
    let id = format!("c{}", e.config().copy);
    let n = inputs.len() as f64;
    let mut outs = Vec::with_capacity(inputs.len());
    for (i, x) in inputs.iter().enumerate() {
        outs.push(checked_run(e, x)?);
        let last = i + 1 == inputs.len();
        publish(
            &topic,
            &id,
            TelemetryKind::Progress,
            (i + 1) as f64,
            Some(n),
            last,
        );
    }
    Ok(outs)
}

/// Column 24: a telemetered run produces the same outputs as a plain run; the bus delivers this
/// copy's events in order with the final `done` event (the polling page the desktop tab and the
/// CLI read returns them after a cursor); a burst of 300 updates is limited to 60 per second per
/// id with the rest coalesced and counted.
pub fn check_telemetry(e: &mut dyn DeepEngine, inputs: &[Vec<u8>]) -> Result<DeepEvidence> {
    use crate::telemetry_bus::{publish, since, TelemetryKind, RECENT_MAX};
    if inputs.is_empty() {
        return Err(bad("telemetry: no inputs"));
    }
    let s0 = checked_state(e)?;
    let mut plain = Vec::new();
    for x in inputs {
        plain.push(checked_run(e, x)?);
    }
    e.load_state(&s0)?;
    let topic = telemetry_topic(e);
    let id = format!("c{}", e.config().copy);
    let cursor = since(0, &[], 0).1;
    let outs = run_with_telemetry(e, inputs)?;
    e.load_state(&s0)?;
    if outs != plain {
        return Err(bad("telemetry: telemetered run differs"));
    }
    let filter = vec![topic.clone()];
    let mine: Vec<_> = since(cursor, &filter, RECENT_MAX)
        .0
        .into_iter()
        .filter(|ev| ev.id == id)
        .collect();
    let last = mine
        .last()
        .ok_or_else(|| bad("telemetry: no events delivered"))?;
    if !last.done
        || last.value != inputs.len() as f64
        || last.total != Some(inputs.len() as f64)
        || mine
            .windows(2)
            .any(|w| w[0].seq >= w[1].seq || w[0].value > w[1].value)
    {
        return Err(bad(
            "telemetry: events missing, out of order or without the final done",
        ));
    }
    // 60 Hz limit: a 300-update burst on one id delivers at most one event per frame.
    let burst = format!("{id}-burst");
    let c2 = since(0, &[], 0).1;
    let t0 = Instant::now();
    let mut sent = 0u64;
    for i in 0..300 {
        if publish(
            &topic,
            &burst,
            TelemetryKind::Progress,
            i as f64,
            Some(300.0),
            false,
        ) {
            sent += 1;
        }
    }
    publish(
        &topic,
        &burst,
        TelemetryKind::Progress,
        300.0,
        Some(300.0),
        true,
    );
    let frames = (t0.elapsed().as_secs_f64() * 60.0).ceil() as u64 + 1;
    let got: Vec<_> = since(c2, &filter, RECENT_MAX)
        .0
        .into_iter()
        .filter(|ev| ev.id == burst)
        .collect();
    let coalesced: u64 = got.iter().map(|ev| ev.coalesced).sum();
    if sent > frames || got.len() as u64 != sent + 1 || coalesced + sent + 1 != 301 {
        return Err(bad("telemetry: rate limit / coalescing not enforced"));
    }
    evidence(e, DeepColumn::Telemetry, format!("{} progress events on {topic} ending in done; 300-update burst -> {} delivered, {coalesced} coalesced", mine.len(), sent + 1))
}

// ---------------------------------------------------------------------------------------------
// 2 / 12 / 13. io_uring prefetch, Airlock >250-token interception, 512-D anchor (one implementation)
// ---------------------------------------------------------------------------------------------

/// Column 2 (io_uring / IoRing prefetch), 12 (Airlock interception) and 13 (512-D anchor). The checks are
/// engine-generic and were written by the XII-XIII thread; they are re-exported here so every
/// domain calls the same implementation from the shared harness.
pub use crate::fourth_mode_world_swe_deep::{
    check_airlock_interception, check_anchor_alignment, check_prefetch,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_match_encyclopedia_anchors() {
        assert_eq!(deep_cap_id(3, 0, 1, DeepColumn::ZeroCopy).unwrap(), 3861);
        assert_eq!(deep_cap_id(3, 0, 1, DeepColumn::Telemetry).unwrap(), 3885);
        assert_eq!(deep_cap_id(3, 0, 2, DeepColumn::ZeroCopy).unwrap(), 3886);
        assert_eq!(deep_cap_id(3, 0, 8, DeepColumn::Telemetry).unwrap(), 4060);
        assert_eq!(deep_cap_id(1, 0, 1, DeepColumn::ZeroCopy).unwrap(), 1861);
        assert_eq!(deep_cap_id(13, 4, 8, DeepColumn::Telemetry).unwrap(), 14860);
        assert_eq!(deep_cap_id(14, 9, 8, DeepColumn::Telemetry).unwrap(), 16860);
        assert!(deep_cap_id(3, 5, 1, DeepColumn::ZeroCopy).is_err());
        assert!(deep_cap_id(3, 0, 9, DeepColumn::ZeroCopy).is_err());
    }

    #[test]
    fn trit_pack_roundtrip() {
        let t: Vec<i8> = (0..23).map(|i| (i % 3) as i8 - 1).collect();
        let lut = trit_lut();
        let back: Vec<i8> = pack_trits(&t)
            .iter()
            .flat_map(|b| lut[*b as usize])
            .take(23)
            .collect();
        assert_eq!(back, t);
    }

    #[test]
    fn scrubber_keeps_plain_text() {
        let (c, n) = scrub_outbound("hello world, digest abc");
        assert_eq!((c.as_str(), n), ("hello world, digest abc", 0));
    }
}
