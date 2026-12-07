//! Gateway-signed execution plans (`P2PGPU-PLAN-V1`, protocol-v0.1.md section 5; ADR-005/006 of the C++ runtime).
//!
//! A plan names one split session: model digest and layer count, the stages (peer id, device, half-open layer
//! range), the issuing gateway, a validity window and a nonce. The gateway signs `canonical_bytes` with Ed25519;
//! the encoded form is `canonical_bytes || u32 64 || signature`.
//!
//! Security:
//! - CWE-347: [`decode_plan`] accepts canonical encodings only (it re-encodes and compares), so the signed bytes are
//!   exactly the fields that were parsed; trailing bytes are refused.
//! - CWE-20 / CWE-770: plan size (16 KiB), string lengths, stage count (1..64) and layer count (1..4096) are capped.
//! - NIST AC-3 / CWE-345 / CWE-294: [`authorize_plan`] checks, in the C++ order: structure, trusted gateway, TTL,
//!   not from the future, not expired, signature, model digest allow-list, this peer assigned, device exists, and
//!   last the replay cache (so rejected plans never consume cache slots).
//! - Models are authorized by SHA-256 digest, never by name (the name is metadata only).

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use ring::digest::{digest, SHA256};

use crate::error::{err, ErrorCode, P2pgError, Result};
use crate::keys::Verifier;
use crate::wire::{put_str, put_u16, put_u32, put_u64, to_hex, Reader};

/// Domain tag at the start of every plan.
pub const PLAN_TAG: &str = "P2PGPU-PLAN-V1";
/// Most layers a plan may name.
pub const MAX_LAYERS: u32 = 4096;
/// Most stages in a plan.
pub const MAX_STAGES: usize = 64;
/// Longest id (gateway, peer).
pub const MAX_ID_LEN: usize = 128;
/// Largest encoded plan accepted.
pub const MAX_PLAN_BYTES: usize = 16 * 1024;
/// Largest plan file (base64 of a 16 KiB plan plus line breaks).
pub const MAX_PLAN_FILE_BYTES: usize = 32 * 1024;
/// Signature length.
pub const SIG_LEN: usize = 64;

/// One stage of a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageAssignment {
    /// Position in the plan (must equal its index).
    pub index: u16,
    /// Peer id of the node running this stage.
    pub peer_id: String,
    /// Device index on that node.
    pub device_index: u32,
    /// First layer (inclusive).
    pub layer_begin: u32,
    /// Last layer (exclusive).
    pub layer_end: u32,
}

/// A decoded plan. Untrusted until [`authorize_plan`] succeeds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionPlan {
    /// Plan id.
    pub plan_id: u64,
    /// Session the plan authorizes.
    pub session_id: u64,
    /// Human-readable model name (metadata only).
    pub model_name: String,
    /// SHA-256 of the model file, 64 lowercase hex characters (the integrity identifier).
    pub model_digest: String,
    /// Total transformer blocks.
    pub layer_count: u32,
    /// Stages in order.
    pub stages: Vec<StageAssignment>,
    /// Issuing gateway id.
    pub gateway_id: String,
    /// Issue time, unix seconds.
    pub issued_at_s: i64,
    /// Expiry, unix seconds.
    pub expires_at_s: i64,
    /// Single-use nonce.
    pub nonce: [u8; 16],
    /// Ed25519 signature over [`canonical_bytes`].
    pub signature: Vec<u8>,
}

/// Deterministic, length-prefixed bytes of every signed field.
pub fn canonical_bytes(p: &ExecutionPlan) -> Vec<u8> {
    let mut o = Vec::with_capacity(256);
    put_str(&mut o, PLAN_TAG.as_bytes());
    put_u64(&mut o, p.plan_id);
    put_u64(&mut o, p.session_id);
    put_str(&mut o, p.model_name.as_bytes());
    put_str(&mut o, p.model_digest.as_bytes());
    put_u32(&mut o, p.layer_count);
    put_str(&mut o, p.gateway_id.as_bytes());
    put_u64(&mut o, p.issued_at_s as u64);
    put_u64(&mut o, p.expires_at_s as u64);
    o.extend_from_slice(&p.nonce);
    put_u32(&mut o, p.stages.len() as u32);
    for s in &p.stages {
        put_u16(&mut o, s.index);
        put_str(&mut o, s.peer_id.as_bytes());
        put_u32(&mut o, s.device_index);
        put_u32(&mut o, s.layer_begin);
        put_u32(&mut o, s.layer_end);
    }
    o
}

/// Canonical bytes plus the length-prefixed signature (the form carried in the Open frame and in `plan_b64`).
pub fn encode_plan(p: &ExecutionPlan) -> Vec<u8> {
    let mut o = canonical_bytes(p);
    put_u32(&mut o, p.signature.len() as u32);
    o.extend_from_slice(&p.signature);
    o
}

/// SHA-256 of [`encode_plan`]; binds every stage message to its plan.
pub fn plan_hash(p: &ExecutionPlan) -> [u8; 32] {
    let mut h = [0u8; 32];
    h.copy_from_slice(digest(&SHA256, &encode_plan(p)).as_ref());
    h
}

fn utf8(b: Vec<u8>) -> Result<String> {
    String::from_utf8(b).map_err(|_| P2pgError::new(ErrorCode::InvalidPlan, "string is not UTF-8"))
}

/// Decodes an encoded plan. No signature check (see [`authorize_plan`]).
///
/// # Errors
/// `PayloadTooLarge` past [`MAX_PLAN_BYTES`]; `InvalidPlan` for a wrong tag, bad header, stage or signature
/// length, trailing bytes or a non-canonical encoding.
pub fn decode_plan(b: &[u8]) -> Result<ExecutionPlan> {
    if b.len() > MAX_PLAN_BYTES {
        return err(ErrorCode::PayloadTooLarge, "plan");
    }
    let mut r = Reader::new(b);
    if r.str(32) != PLAN_TAG.as_bytes() {
        return err(ErrorCode::InvalidPlan, "tag");
    }
    let plan_id = r.u64();
    let session_id = r.u64();
    let model_name = r.str(MAX_ID_LEN * 2);
    let model_digest = r.str(64);
    let layer_count = r.u32();
    let gateway_id = r.str(MAX_ID_LEN);
    let issued_at_s = r.u64() as i64;
    let expires_at_s = r.u64() as i64;
    let nonce_v = r.bytes(16);
    let ns = r.u32() as usize;
    // SECURITY: the stage count is capped before the loop that allocates per stage (CWE-770).
    if r.bad || nonce_v.len() != 16 || ns == 0 || ns > MAX_STAGES {
        return err(ErrorCode::InvalidPlan, "header");
    }
    let mut stages = Vec::with_capacity(ns);
    for _ in 0..ns {
        let index = r.u16();
        let peer = r.str(MAX_ID_LEN);
        let device_index = r.u32();
        let layer_begin = r.u32();
        let layer_end = r.u32();
        if r.bad {
            return err(ErrorCode::InvalidPlan, "stage");
        }
        stages.push(StageAssignment {
            index,
            peer_id: utf8(peer)?,
            device_index,
            layer_begin,
            layer_end,
        });
    }
    let sl = r.u32() as usize;
    if r.bad || sl != SIG_LEN {
        return err(ErrorCode::InvalidPlan, "signature length");
    }
    let signature = r.bytes(sl);
    if r.bad || r.off != r.len() {
        return err(ErrorCode::InvalidPlan, "trailing bytes");
    }
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&nonce_v);
    let p = ExecutionPlan {
        plan_id,
        session_id,
        model_name: utf8(model_name)?,
        model_digest: utf8(model_digest)?,
        layer_count,
        stages,
        gateway_id: utf8(gateway_id)?,
        issued_at_s,
        expires_at_s,
        nonce,
        signature,
    };
    // SECURITY: only canonical encodings are accepted, so signed bytes == parsed fields (CWE-347).
    if encode_plan(&p) != b {
        return err(ErrorCode::InvalidPlan, "non-canonical");
    }
    Ok(p)
}

/// Decodes `plan_b64` text: strict standard base64 (padding required; ASCII whitespace between characters is
/// allowed and dropped, nothing else), then [`decode_plan`].
///
/// # Errors
/// `PayloadTooLarge` past [`MAX_PLAN_FILE_BYTES`], `InvalidPlan` for bad base64, else as [`decode_plan`].
pub fn decode_plan_b64(text: &[u8]) -> Result<ExecutionPlan> {
    if text.len() > MAX_PLAN_FILE_BYTES {
        return err(ErrorCode::PayloadTooLarge, "plan file");
    }
    let compact: Vec<u8> = text
        .iter()
        .copied()
        .filter(|c| !matches!(c, b' ' | b'\t' | b'\r' | b'\n'))
        .collect();
    // SECURITY: the STANDARD engine requires canonical padding and refuses every non-alphabet byte (CWE-20).
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(&compact)
        .map_err(|_| P2pgError::new(ErrorCode::InvalidPlan, "plan is not valid base64"))?;
    decode_plan(&bytes)
}

/// True for 64 lowercase hex characters.
pub fn is_hex_digest(d: &str) -> bool {
    d.len() == 64
        && d.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// Structural checks: stages tile `[0, layer_count)` in order with no gap or overlap, ids and window sane.
///
/// # Errors
/// `InvalidPlan` naming the failed rule.
pub fn validate_structure(p: &ExecutionPlan) -> Result<()> {
    if p.layer_count == 0 || p.layer_count > MAX_LAYERS {
        return err(ErrorCode::InvalidPlan, "layer_count");
    }
    if !is_hex_digest(&p.model_digest) {
        return err(ErrorCode::InvalidPlan, "digest format");
    }
    if p.stages.is_empty() || p.stages.len() > MAX_STAGES {
        return err(ErrorCode::InvalidPlan, "stage count");
    }
    if p.gateway_id.is_empty() || p.gateway_id.len() > MAX_ID_LEN {
        return err(ErrorCode::InvalidPlan, "gateway_id");
    }
    if p.expires_at_s <= p.issued_at_s {
        return err(ErrorCode::InvalidPlan, "validity window");
    }
    let mut next = 0u32;
    for (i, s) in p.stages.iter().enumerate() {
        if s.index as usize != i {
            return err(ErrorCode::InvalidPlan, "stage index");
        }
        if s.peer_id.is_empty() || s.peer_id.len() > MAX_ID_LEN {
            return err(ErrorCode::InvalidPlan, "peer_id");
        }
        if s.layer_begin != next || s.layer_end <= s.layer_begin {
            return err(ErrorCode::InvalidPlan, "layer tiling");
        }
        next = s.layer_end;
    }
    if next != p.layer_count {
        return err(ErrorCode::InvalidPlan, "layers not fully covered");
    }
    Ok(())
}

/// A worker's authorization policy.
#[derive(Debug, Clone)]
pub struct WorkerPolicy {
    /// This node's peer id.
    pub local_peer_id: String,
    /// Devices on this node (a stage's device index must be below it).
    pub local_device_count: u32,
    /// Model digests this node serves (by digest, never by name).
    pub allowed_digests: BTreeSet<String>,
    /// Gateways whose plans are accepted (deny by default).
    pub trusted_gateways: BTreeSet<String>,
    /// Longest plan lifetime accepted.
    pub max_plan_ttl_s: i64,
    /// Allowed clock skew for `issued_at`.
    pub clock_skew_s: i64,
}

impl Default for WorkerPolicy {
    fn default() -> Self {
        Self {
            local_peer_id: String::new(),
            local_device_count: 0,
            allowed_digests: BTreeSet::new(),
            trusted_gateways: BTreeSet::new(),
            max_plan_ttl_s: 3600,
            clock_skew_s: 30,
        }
    }
}

/// Replay key: `gateway/plan_id/nonce_hex` (the C++ key, also the ledger's line key).
pub fn replay_key(p: &ExecutionPlan) -> String {
    format!("{}/{}/{}", p.gateway_id, p.plan_id, to_hex(&p.nonce))
}

/// Bounded in-memory replay cache keyed by [`replay_key`]; fails closed when full.
#[derive(Debug)]
pub struct ReplayCache {
    cap: usize,
    seen: BTreeMap<String, i64>,
}

impl ReplayCache {
    /// A cache of at most `cap` unexpired plans.
    pub fn new(cap: usize) -> Self {
        Self {
            cap,
            seen: BTreeMap::new(),
        }
    }

    /// Records `p`, or reports a replay.
    ///
    /// # Errors
    /// `PlanReplay`, or `ResourceExhausted` when `cap` unexpired plans are held (CWE-770).
    pub fn check_and_insert(&mut self, p: &ExecutionPlan, now_s: i64) -> Result<()> {
        self.seen.retain(|_, exp| *exp > now_s);
        let k = replay_key(p);
        if self.seen.contains_key(&k) {
            return err(ErrorCode::PlanReplay, "");
        }
        if self.seen.len() >= self.cap {
            return err(ErrorCode::ResourceExhausted, "replay cache full");
        }
        self.seen.insert(k, p.expires_at_s);
        Ok(())
    }
}

/// Full worker-side authorization; returns this worker's stage.
///
/// # Errors
/// The first failed rule, in the order of the module docs.
pub fn authorize_plan(
    plan: &ExecutionPlan,
    pol: &WorkerPolicy,
    verifier: &Verifier,
    cache: &mut ReplayCache,
    now_s: i64,
) -> Result<StageAssignment> {
    validate_structure(plan)?;
    // SECURITY: only configured gateways may issue plans (deny by default, NIST AC-3).
    if !pol.trusted_gateways.contains(&plan.gateway_id) {
        return err(ErrorCode::UntrustedSigner, "");
    }
    if plan.expires_at_s.saturating_sub(plan.issued_at_s) > pol.max_plan_ttl_s {
        return err(ErrorCode::PlanTtlTooLong, "");
    }
    if plan.issued_at_s > now_s.saturating_add(pol.clock_skew_s) {
        return err(ErrorCode::InvalidPlan, "issued in future");
    }
    if now_s >= plan.expires_at_s {
        return err(ErrorCode::PlanExpired, "");
    }
    // SECURITY: authenticity of every field, including the stage assignment (CWE-345).
    if !verifier.verify(&canonical_bytes(plan), &plan.signature, &plan.gateway_id) {
        return err(ErrorCode::BadSignature, "");
    }
    // SECURITY: models are authorized by digest, never by name.
    if !pol.allowed_digests.contains(&plan.model_digest) {
        return err(ErrorCode::ModelNotAllowed, "");
    }
    let Some(mine) = plan.stages.iter().find(|s| s.peer_id == pol.local_peer_id) else {
        return err(ErrorCode::NotAssigned, "");
    };
    if mine.device_index >= pol.local_device_count {
        return err(ErrorCode::DeviceInvalid, "");
    }
    // Replay check last so rejected plans never consume cache slots.
    cache.check_and_insert(plan, now_s)?;
    Ok(mine.clone())
}
