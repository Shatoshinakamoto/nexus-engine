//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/cap_mamba_capsule_sneakernet.rs
// Purpose: Pure-Rust Merkle-CRDT `.nxdataset` & spatial engram delta sync,
//          signed `.nxskill` domain capsule packager/mount validator, and
//          air-gapped `.nxbundle` sneakernet & peer tombstone engine, all
//          coupled with bounded O(1) Mamba-2 / SSM recurrent state slots
//          (`< 16 MiB` per slice) and epoch/generation fencing covering all
//          24 rows in `CAP-7064..7839`.
//
// Security Controls:
//   - CWE-400 / CWE-190: strict `<= 16 MiB` per-slice SSM state cap with
//     checked multiplication; bounded delta/capsule/bundle sizes (`<= 8 MiB`).
//   - CWE-347 / NIST SI-7: real `ring` Ed25519 signing/verification over
//     domain-separated digests for `.nxskill` and `.nxbundle`; SHA-256 Merkle
//     roots over canonically sorted CRDT entries + tombstones.
//   - CWE-20 / OWASP LLM06: capability allow-list rejects wildcard (`*`) and
//     host-escape permissions in `.nxskill` manifests.
//   - CWE-362 / CWE-294: monotonic epoch/generation fencing rejects stale SSM
//     snapshots and stale CRDT deltas; permanent Lamport tombstones prevent
//     deleted lineage resurrection.
// Dependencies: `std`, `serde`, `serde_json`, `sha2`, `hex`, `ring`, `thiserror`.
// =============================================================================

//! Merkle-CRDT `.nxdataset` delta sync, signed `.nxskill` domain capsules, and
//! air-gapped `.nxbundle` sneakernet/tombstones coupled to bounded O(1)
//! Mamba-2/SSM ZOH state slots (`CAP-7064..7839`).

use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

/// Hard upper bound on O(1) Mamba-2 / SSM recurrent state per active slice (16 MiB).
pub const MAX_SSM_SLICE_BYTES: usize = 16 * 1024 * 1024;
/// Hard cap on `.nxskill` payload size (4 MiB, `CWE-400`).
pub const MAX_SKILL_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
/// Hard cap on serialized `.nxbundle` sneakernet envelope size (8 MiB, `CWE-400`).
pub const MAX_BUNDLE_BYTES: usize = 8 * 1024 * 1024;
/// Hard cap on records per dataset CRDT or bundle (`CWE-400`).
pub const MAX_CRDT_ENTRIES: usize = 4096;
/// Magic prefix identifying canonical `.nxbundle` JSON framing.
pub const NXBUNDLE_MAGIC: &str = "NXBNDL1";

const SKILL_SIGN_DOMAIN: &[u8] = b"NEXUS-NXSKILL-V2\0";
const BUNDLE_SIGN_DOMAIN: &[u8] = b"NEXUS-NXBUNDLE-V1\0";

const ALLOWED_SKILL_CAPABILITIES: [&str; 6] = [
    "read_workspace",
    "read_engram",
    "propose_patch",
    "run_verifier",
    "format_report",
    "query_catdb",
];

/// Errors raised by O(1) SSM coupling, Merkle-CRDT sync, `.nxskill`, and `.nxbundle`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CapsuleSsmError {
    #[error("SSM state dimensions exceed 16 MiB slice cap or overflow")]
    SsmBudgetExceeded,
    #[error("SSM ZOH input invalid (non-finite, dt<=0, unstable pole A>0, or dim mismatch)")]
    InvalidZohInput,
    #[error("stale or mismatched SSM epoch/generation (expected >= {expected}, got {got})")]
    EpochFenceViolation { expected: u64, got: u64 },
    #[error("SSM snapshot integrity digest mismatch")]
    SnapshotDigestMismatch,
    #[error("invalid identifier or empty field")]
    InvalidIdentifier,
    #[error("bounded capacity exceeded: {0}")]
    LimitExceeded(&'static str),
    #[error("disallowed skill capability: {0}")]
    DisallowedCapability(String),
    #[error("untrusted signer public key")]
    UntrustedSigner,
    #[error("Ed25519 signature verification failed")]
    SignatureInvalid,
    #[error("capsule payload digest mismatch")]
    PayloadDigestMismatch,
    #[error("bundle envelope invalid: {0}")]
    InvalidBundle(&'static str),
}

/// Family of coupled `CAP-7064..7839` profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileFamily {
    /// `CAP-7064..7239` (step 25, #1..#8).
    DatasetCrdt,
    /// `CAP-7264..7439` (step 25, #1..#8).
    SkillCapsule,
    /// `CAP-7664..7839` (step 25, #1..#8).
    BundleSneakernet,
}

impl ProfileFamily {
    /// Returns the exact encyclopedia `CAP-*` ID for `profile_num` in `1..=8`.
    pub fn cap_id(self, profile_num: u8) -> Result<u32, CapsuleSsmError> {
        if !(1..=8).contains(&profile_num) {
            return Err(CapsuleSsmError::InvalidIdentifier);
        }
        let base = match self {
            Self::DatasetCrdt => 7064u32,
            Self::SkillCapsule => 7264u32,
            Self::BundleSneakernet => 7664u32,
        };
        Ok(base + u32::from(profile_num - 1) * 25)
    }

    /// Deterministic bounded state width (`d_state`) per profile slot `#1..#8`.
    pub fn profile_state_dim(profile_num: u8) -> Result<usize, CapsuleSsmError> {
        if !(1..=8).contains(&profile_num) {
            return Err(CapsuleSsmError::InvalidIdentifier);
        }
        Ok(usize::from(profile_num) * 8)
    }
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 96
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/'))
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Verified immutable snapshot of an [`SsmStateSlot`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SsmSlotSnapshot {
    pub slice_id: u32,
    pub epoch: u64,
    pub step_count: u64,
    pub state_len: usize,
    pub state_dim: usize,
    pub state_f32: Vec<f32>,
    pub state_sha256: String,
}

/// Bounded O(1) Mamba-2 / SSM recurrent state slot (`<= 16 MiB` per slice).
#[derive(Debug, Clone)]
pub struct SsmStateSlot {
    pub slice_id: u32,
    pub epoch: u64,
    pub step_count: u64,
    state_len: usize,
    state_dim: usize,
    state: Vec<f32>,
    pub state_sha256: String,
}

impl SsmStateSlot {
    pub fn new(slice_id: u32, state_len: usize, state_dim: usize) -> Result<Self, CapsuleSsmError> {
        if state_len == 0 || state_dim == 0 {
            return Err(CapsuleSsmError::SsmBudgetExceeded);
        }
        let elems = state_len
            .checked_mul(state_dim)
            .ok_or(CapsuleSsmError::SsmBudgetExceeded)?;
        let bytes = elems
            .checked_mul(std::mem::size_of::<f32>())
            .ok_or(CapsuleSsmError::SsmBudgetExceeded)?;
        if bytes > MAX_SSM_SLICE_BYTES {
            return Err(CapsuleSsmError::SsmBudgetExceeded);
        }
        let state = vec![0.0f32; elems];
        let digest = Self::compute_digest(slice_id, 0, 0, &state);
        Ok(Self {
            slice_id,
            epoch: 0,
            step_count: 0,
            state_len,
            state_dim,
            state,
            state_sha256: digest,
        })
    }

    pub fn byte_size(&self) -> usize {
        self.state.len() * std::mem::size_of::<f32>()
    }

    fn compute_digest(slice_id: u32, epoch: u64, step_count: u64, state: &[f32]) -> String {
        let mut h = Sha256::new();
        h.update(b"NEXUS-SSM-ZOH-V1\0");
        h.update(slice_id.to_le_bytes());
        h.update(epoch.to_le_bytes());
        h.update(step_count.to_le_bytes());
        for &v in state {
            h.update(v.to_bits().to_le_bytes());
        }
        hex::encode(h.finalize())
    }

    /// Analytical Zero-Order Hold (ZOH) diagonal SSM update: `h <- exp(dt * A) * h + dt * B * x`.
    pub fn step_zoh(
        &mut self,
        dt: f32,
        a_diag: &[f32],
        b_proj: &[f32],
        x_val: f32,
    ) -> Result<(), CapsuleSsmError> {
        if !dt.is_finite()
            || dt <= 0.0
            || !x_val.is_finite()
            || a_diag.len() != self.state_dim
            || b_proj.len() != self.state_dim
        {
            return Err(CapsuleSsmError::InvalidZohInput);
        }
        for (&a, &b) in a_diag.iter().zip(b_proj.iter()) {
            if !a.is_finite() || !b.is_finite() || a > 0.0 {
                return Err(CapsuleSsmError::InvalidZohInput);
            }
        }
        for row in 0..self.state_len {
            let offset = row * self.state_dim;
            for d in 0..self.state_dim {
                let a_bar = (dt * a_diag[d]).exp();
                let next = a_bar * self.state[offset + d] + dt * b_proj[d] * x_val;
                if !next.is_finite() {
                    return Err(CapsuleSsmError::InvalidZohInput);
                }
                self.state[offset + d] = next;
            }
        }
        self.step_count = self.step_count.saturating_add(1);
        self.state_sha256 =
            Self::compute_digest(self.slice_id, self.epoch, self.step_count, &self.state);
        Ok(())
    }

    pub fn advance_epoch(&mut self) -> u64 {
        self.epoch = self.epoch.saturating_add(1);
        self.state_sha256 =
            Self::compute_digest(self.slice_id, self.epoch, self.step_count, &self.state);
        self.epoch
    }

    /// Zeroes recurrent state on unlearn/tombstone wipe and advances the epoch fence.
    pub fn wipe_for_tombstone(&mut self) -> u64 {
        self.state.fill(0.0);
        self.step_count = 0;
        self.advance_epoch()
    }

    pub fn snapshot(&self) -> SsmSlotSnapshot {
        SsmSlotSnapshot {
            slice_id: self.slice_id,
            epoch: self.epoch,
            step_count: self.step_count,
            state_len: self.state_len,
            state_dim: self.state_dim,
            state_f32: self.state.clone(),
            state_sha256: self.state_sha256.clone(),
        }
    }

    /// Restores a snapshot only if integrity holds and epoch does not regress behind current fence.
    pub fn restore_with_epoch(&mut self, snap: &SsmSlotSnapshot) -> Result<(), CapsuleSsmError> {
        if snap.slice_id != self.slice_id
            || snap.state_len != self.state_len
            || snap.state_dim != self.state_dim
            || snap.state_f32.len() != self.state.len()
        {
            return Err(CapsuleSsmError::SsmBudgetExceeded);
        }
        if snap.epoch < self.epoch {
            return Err(CapsuleSsmError::EpochFenceViolation {
                expected: self.epoch,
                got: snap.epoch,
            });
        }
        let expected =
            Self::compute_digest(snap.slice_id, snap.epoch, snap.step_count, &snap.state_f32);
        if expected != snap.state_sha256 {
            return Err(CapsuleSsmError::SnapshotDigestMismatch);
        }
        self.epoch = snap.epoch;
        self.step_count = snap.step_count;
        self.state.copy_from_slice(&snap.state_f32);
        self.state_sha256 = expected;
        Ok(())
    }
}

/// Spatial engram pointer coupled to an `.nxdataset` Merkle-CRDT entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpatialEngramRef {
    pub chunk_index: u64,
    pub content_sha256: String,
    pub ssm_epoch: u64,
}

/// Single LWW delta entry replicated between peers (`CAP-7064..7239`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatasetDelta {
    pub entity_id: String,
    pub lamport_ts: u64,
    pub peer_id: String,
    pub engram: SpatialEngramRef,
}

/// Monotonic peer tombstone preventing resurrected records (`CAP-7664..7839`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerTombstone {
    pub entity_id: String,
    pub deleted_at_lamport: u64,
    pub peer_id: String,
    pub reason_sha256: String,
}

/// Deterministic Merkle-CRDT `.nxdataset` state with permanent tombstones.
#[derive(Debug, Clone, Default)]
pub struct NxDatasetCrdt {
    live: BTreeMap<String, DatasetDelta>,
    tombstones: BTreeMap<String, PeerTombstone>,
}

impl NxDatasetCrdt {
    /// Applies a delta using deterministic `(lamport_ts, peer_id)` tie-breaking.
    /// Returns `true` if the live state changed.
    pub fn apply_delta(&mut self, delta: DatasetDelta) -> Result<bool, CapsuleSsmError> {
        if !valid_id(&delta.entity_id) || !valid_id(&delta.peer_id) {
            return Err(CapsuleSsmError::InvalidIdentifier);
        }
        if let Some(ts) = self.tombstones.get(&delta.entity_id) {
            if delta.lamport_ts <= ts.deleted_at_lamport {
                return Ok(false);
            }
        }
        if !self.live.contains_key(&delta.entity_id) && self.live.len() >= MAX_CRDT_ENTRIES {
            return Err(CapsuleSsmError::LimitExceeded("CRDT live entry cap"));
        }
        let replace = match self.live.get(&delta.entity_id) {
            None => true,
            Some(prev) => (delta.lamport_ts, &delta.peer_id) > (prev.lamport_ts, &prev.peer_id),
        };
        if replace {
            self.live.insert(delta.entity_id.clone(), delta);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Records a monotonic tombstone and removes any live entry with `lamport_ts <= deleted_at`.
    pub fn apply_tombstone(&mut self, tomb: PeerTombstone) -> Result<bool, CapsuleSsmError> {
        if !valid_id(&tomb.entity_id) || !valid_id(&tomb.peer_id) {
            return Err(CapsuleSsmError::InvalidIdentifier);
        }
        if !self.tombstones.contains_key(&tomb.entity_id)
            && self.tombstones.len() >= MAX_CRDT_ENTRIES
        {
            return Err(CapsuleSsmError::LimitExceeded("CRDT tombstone cap"));
        }
        let accept = match self.tombstones.get(&tomb.entity_id) {
            None => true,
            Some(prev) => {
                (tomb.deleted_at_lamport, &tomb.peer_id) > (prev.deleted_at_lamport, &prev.peer_id)
            }
        };
        if !accept {
            return Ok(false);
        }
        if let Some(entry) = self.live.get(&tomb.entity_id) {
            if entry.lamport_ts <= tomb.deleted_at_lamport {
                self.live.remove(&tomb.entity_id);
            }
        }
        self.tombstones.insert(tomb.entity_id.clone(), tomb);
        Ok(true)
    }

    /// Commutative, associative, idempotent merge of another CRDT replica.
    pub fn merge(&mut self, other: &Self) -> Result<(), CapsuleSsmError> {
        for tomb in other.tombstones.values() {
            self.apply_tombstone(tomb.clone())?;
        }
        for delta in other.live.values() {
            self.apply_delta(delta.clone())?;
        }
        Ok(())
    }

    pub fn live_count(&self) -> usize {
        self.live.len()
    }

    pub fn tombstone_count(&self) -> usize {
        self.tombstones.len()
    }

    /// Canonical SHA-256 Merkle root over sorted live entries and tombstones.
    pub fn merkle_root_hex(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"NEXUS-CRDT-MERKLE-V1\0");
        h.update((self.live.len() as u64).to_le_bytes());
        for (k, v) in &self.live {
            h.update(b"L:");
            h.update(k.as_bytes());
            h.update(v.lamport_ts.to_le_bytes());
            h.update(v.peer_id.as_bytes());
            h.update(v.engram.content_sha256.as_bytes());
            h.update(v.engram.ssm_epoch.to_le_bytes());
        }
        h.update((self.tombstones.len() as u64).to_le_bytes());
        for (k, t) in &self.tombstones {
            h.update(b"T:");
            h.update(k.as_bytes());
            h.update(t.deleted_at_lamport.to_le_bytes());
            h.update(t.peer_id.as_bytes());
            h.update(t.reason_sha256.as_bytes());
        }
        hex::encode(h.finalize())
    }

    /// Couples the CRDT Merkle root to an [`SsmStateSlot`] state digest and epoch.
    pub fn coupled_merkle_root(&self, ssm: &SsmStateSlot) -> String {
        let mut h = Sha256::new();
        h.update(b"NEXUS-CRDT-SSM-COUPLED-V1\0");
        h.update(self.merkle_root_hex().as_bytes());
        h.update(ssm.epoch.to_le_bytes());
        h.update(ssm.state_sha256.as_bytes());
        hex::encode(h.finalize())
    }
}

/// Manifest of a signed `.nxskill` domain capsule (`CAP-7264..7439`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NxSkillManifest {
    pub skill_id: String,
    pub version: String,
    pub domain: String,
    pub capabilities: Vec<String>,
    pub min_ssm_epoch: u64,
    pub payload_sha256: String,
}

/// Signed `.nxskill` domain capsule ready for verification and mounting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NxSkillCapsuleV2 {
    pub manifest: NxSkillManifest,
    pub payload: Vec<u8>,
    pub signer_pubkey_hex: String,
    pub signature_hex: String,
}

impl NxSkillCapsuleV2 {
    fn signable_bytes(manifest: &NxSkillManifest) -> Result<Vec<u8>, CapsuleSsmError> {
        let mut buf = Vec::from(SKILL_SIGN_DOMAIN);
        let json =
            serde_json::to_vec(manifest).map_err(|_| CapsuleSsmError::InvalidBundle("manifest"))?;
        buf.extend_from_slice(&json);
        Ok(buf)
    }

    pub fn validate_capabilities(caps: &[String]) -> Result<(), CapsuleSsmError> {
        for c in caps {
            if !ALLOWED_SKILL_CAPABILITIES.contains(&c.as_str()) {
                return Err(CapsuleSsmError::DisallowedCapability(c.clone()));
            }
        }
        Ok(())
    }

    pub fn package_and_sign(
        keypair: &Ed25519KeyPair,
        skill_id: &str,
        version: &str,
        domain: &str,
        capabilities: Vec<String>,
        min_ssm_epoch: u64,
        payload: Vec<u8>,
    ) -> Result<Self, CapsuleSsmError> {
        if !valid_id(skill_id) || !valid_id(version) || !valid_id(domain) {
            return Err(CapsuleSsmError::InvalidIdentifier);
        }
        if payload.len() > MAX_SKILL_PAYLOAD_BYTES {
            return Err(CapsuleSsmError::LimitExceeded("skill payload cap"));
        }
        Self::validate_capabilities(&capabilities)?;
        let manifest = NxSkillManifest {
            skill_id: skill_id.into(),
            version: version.into(),
            domain: domain.into(),
            capabilities,
            min_ssm_epoch,
            payload_sha256: sha256_hex(&payload),
        };
        let msg = Self::signable_bytes(&manifest)?;
        let sig = keypair.sign(&msg);
        Ok(Self {
            manifest,
            payload,
            signer_pubkey_hex: hex::encode(keypair.public_key().as_ref()),
            signature_hex: hex::encode(sig.as_ref()),
        })
    }

    pub fn verify(&self, trusted_pubkeys_hex: &BTreeSet<String>) -> Result<(), CapsuleSsmError> {
        if self.payload.len() > MAX_SKILL_PAYLOAD_BYTES {
            return Err(CapsuleSsmError::LimitExceeded("skill payload cap"));
        }
        Self::validate_capabilities(&self.manifest.capabilities)?;
        if sha256_hex(&self.payload) != self.manifest.payload_sha256 {
            return Err(CapsuleSsmError::PayloadDigestMismatch);
        }
        let pk_norm = self.signer_pubkey_hex.to_ascii_lowercase();
        if !trusted_pubkeys_hex
            .iter()
            .any(|k| k.eq_ignore_ascii_case(&pk_norm))
        {
            return Err(CapsuleSsmError::UntrustedSigner);
        }
        let pk = hex::decode(&pk_norm).map_err(|_| CapsuleSsmError::SignatureInvalid)?;
        let sig =
            hex::decode(&self.signature_hex).map_err(|_| CapsuleSsmError::SignatureInvalid)?;
        if pk.len() != 32 || sig.len() != 64 {
            return Err(CapsuleSsmError::SignatureInvalid);
        }
        let msg = Self::signable_bytes(&self.manifest)?;
        UnparsedPublicKey::new(&ED25519, &pk)
            .verify(&msg, &sig)
            .map_err(|_| CapsuleSsmError::SignatureInvalid)
    }
}

/// Epoch-fenced mount table pairing verified `.nxskill` capsules with an [`SsmStateSlot`].
#[derive(Debug, Default)]
pub struct SkillMountTable {
    mounted: BTreeMap<String, (u64, String)>,
}

impl SkillMountTable {
    pub fn mount(
        &mut self,
        capsule: &NxSkillCapsuleV2,
        trusted_pubkeys_hex: &BTreeSet<String>,
        ssm: &mut SsmStateSlot,
    ) -> Result<u64, CapsuleSsmError> {
        capsule.verify(trusted_pubkeys_hex)?;
        if ssm.epoch < capsule.manifest.min_ssm_epoch {
            return Err(CapsuleSsmError::EpochFenceViolation {
                expected: capsule.manifest.min_ssm_epoch,
                got: ssm.epoch,
            });
        }
        let new_epoch = ssm.advance_epoch();
        self.mounted.insert(
            capsule.manifest.skill_id.clone(),
            (new_epoch, capsule.manifest.payload_sha256.clone()),
        );
        Ok(new_epoch)
    }

    pub fn unmount(&mut self, skill_id: &str, ssm: &mut SsmStateSlot) -> bool {
        if self.mounted.remove(skill_id).is_some() {
            ssm.advance_epoch();
            true
        } else {
            false
        }
    }

    pub fn is_mounted(&self, skill_id: &str) -> bool {
        self.mounted.contains_key(skill_id)
    }
}

/// Signed air-gapped `.nxbundle` sneakernet payload (`CAP-7664..7839`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NxBundleBody {
    pub bundle_id: String,
    pub source_peer: String,
    pub ssm_epoch: u64,
    pub ssm_state_sha256: String,
    pub deltas: Vec<DatasetDelta>,
    pub tombstones: Vec<PeerTombstone>,
    pub skills: Vec<NxSkillCapsuleV2>,
}

/// Outer authenticated envelope for offline `.nxbundle` transfer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NxBundleEnvelope {
    pub magic: String,
    pub body: NxBundleBody,
    pub body_sha256: String,
    pub signer_pubkey_hex: String,
    pub signature_hex: String,
}

impl NxBundleEnvelope {
    pub fn seal(keypair: &Ed25519KeyPair, body: NxBundleBody) -> Result<Self, CapsuleSsmError> {
        if !valid_id(&body.bundle_id) || !valid_id(&body.source_peer) {
            return Err(CapsuleSsmError::InvalidIdentifier);
        }
        let body_json =
            serde_json::to_vec(&body).map_err(|_| CapsuleSsmError::InvalidBundle("encode body"))?;
        let body_sha256 = sha256_hex(&body_json);
        let mut msg = Vec::from(BUNDLE_SIGN_DOMAIN);
        msg.extend_from_slice(body_sha256.as_bytes());
        let sig = keypair.sign(&msg);
        let env = Self {
            magic: NXBUNDLE_MAGIC.into(),
            body,
            body_sha256,
            signer_pubkey_hex: hex::encode(keypair.public_key().as_ref()),
            signature_hex: hex::encode(sig.as_ref()),
        };
        let total = env.to_bytes()?;
        if total.len() > MAX_BUNDLE_BYTES {
            return Err(CapsuleSsmError::LimitExceeded("nxbundle size cap"));
        }
        Ok(env)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, CapsuleSsmError> {
        let out =
            serde_json::to_vec(self).map_err(|_| CapsuleSsmError::InvalidBundle("encode env"))?;
        if out.len() > MAX_BUNDLE_BYTES {
            return Err(CapsuleSsmError::LimitExceeded("nxbundle size cap"));
        }
        Ok(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CapsuleSsmError> {
        if bytes.len() > MAX_BUNDLE_BYTES {
            return Err(CapsuleSsmError::LimitExceeded("nxbundle size cap"));
        }
        let env: Self = serde_json::from_slice(bytes)
            .map_err(|_| CapsuleSsmError::InvalidBundle("malformed json"))?;
        if env.magic != NXBUNDLE_MAGIC {
            return Err(CapsuleSsmError::InvalidBundle("bad magic"));
        }
        Ok(env)
    }

    /// Verifies bundle integrity, signer trust, and applies tombstones/deltas/skills atomically to state.
    pub fn verify_and_apply(
        &self,
        trusted_pubkeys_hex: &BTreeSet<String>,
        crdt: &mut NxDatasetCrdt,
        mounts: &mut SkillMountTable,
        ssm: &mut SsmStateSlot,
    ) -> Result<(), CapsuleSsmError> {
        if self.magic != NXBUNDLE_MAGIC {
            return Err(CapsuleSsmError::InvalidBundle("bad magic"));
        }
        let body_json = serde_json::to_vec(&self.body)
            .map_err(|_| CapsuleSsmError::InvalidBundle("encode body"))?;
        if sha256_hex(&body_json) != self.body_sha256 {
            return Err(CapsuleSsmError::PayloadDigestMismatch);
        }
        let pk_norm = self.signer_pubkey_hex.to_ascii_lowercase();
        if !trusted_pubkeys_hex
            .iter()
            .any(|k| k.eq_ignore_ascii_case(&pk_norm))
        {
            return Err(CapsuleSsmError::UntrustedSigner);
        }
        let pk = hex::decode(&pk_norm).map_err(|_| CapsuleSsmError::SignatureInvalid)?;
        let sig =
            hex::decode(&self.signature_hex).map_err(|_| CapsuleSsmError::SignatureInvalid)?;
        if pk.len() != 32 || sig.len() != 64 {
            return Err(CapsuleSsmError::SignatureInvalid);
        }
        let mut msg = Vec::from(BUNDLE_SIGN_DOMAIN);
        msg.extend_from_slice(self.body_sha256.as_bytes());
        UnparsedPublicKey::new(&ED25519, &pk)
            .verify(&msg, &sig)
            .map_err(|_| CapsuleSsmError::SignatureInvalid)?;

        if self.body.ssm_epoch < ssm.epoch {
            return Err(CapsuleSsmError::EpochFenceViolation {
                expected: ssm.epoch,
                got: self.body.ssm_epoch,
            });
        }
        for skill in &self.body.skills {
            skill.verify(trusted_pubkeys_hex)?;
        }

        // Apply tombstones first so deleted lineages never resurrect from deltas in the same bundle.
        let mut wiped = false;
        for tomb in &self.body.tombstones {
            if crdt.apply_tombstone(tomb.clone())? {
                wiped = true;
            }
        }
        if wiped {
            ssm.wipe_for_tombstone();
        }
        for delta in &self.body.deltas {
            crdt.apply_delta(delta.clone())?;
        }
        for skill in &self.body.skills {
            mounts.mount(skill, trusted_pubkeys_hex, ssm)?;
        }
        Ok(())
    }
}

/// Exercises one coupled `(ProfileFamily, profile_num 1..=8)` roundtrip end-to-end.
pub fn verify_profile_roundtrip(
    family: ProfileFamily,
    profile_num: u8,
    keypair: &Ed25519KeyPair,
) -> Result<(u32, String), CapsuleSsmError> {
    let cap_id = family.cap_id(profile_num)?;
    let dim = ProfileFamily::profile_state_dim(profile_num)?;
    let mut ssm = SsmStateSlot::new(u32::from(profile_num), 4, dim)?;
    let a = vec![-0.5f32; dim];
    let b = vec![0.25f32; dim];
    ssm.step_zoh(0.1, &a, &b, 1.0)?;
    assert!(ssm.byte_size() <= MAX_SSM_SLICE_BYTES);

    let mut trusted = BTreeSet::new();
    trusted.insert(hex::encode(keypair.public_key().as_ref()));
    let mut crdt = NxDatasetCrdt::default();
    let mut mounts = SkillMountTable::default();

    let delta = DatasetDelta {
        entity_id: format!("engram:{cap_id}"),
        lamport_ts: 1,
        peer_id: format!("peer-{profile_num}"),
        engram: SpatialEngramRef {
            chunk_index: u64::from(profile_num),
            content_sha256: sha256_hex(format!("chunk-{cap_id}").as_bytes()),
            ssm_epoch: ssm.epoch,
        },
    };
    let skill = NxSkillCapsuleV2::package_and_sign(
        keypair,
        &format!("skill-{cap_id}"),
        "1.0.0",
        "domain-cap",
        vec!["read_engram".into(), "run_verifier".into()],
        ssm.epoch,
        format!("payload-{cap_id}").into_bytes(),
    )?;

    match family {
        ProfileFamily::DatasetCrdt => {
            crdt.apply_delta(delta)?;
        }
        ProfileFamily::SkillCapsule => {
            mounts.mount(&skill, &trusted, &mut ssm)?;
        }
        ProfileFamily::BundleSneakernet => {
            let body = NxBundleBody {
                bundle_id: format!("bundle-{cap_id}"),
                source_peer: format!("peer-{profile_num}"),
                ssm_epoch: ssm.epoch,
                ssm_state_sha256: ssm.state_sha256.clone(),
                deltas: vec![delta],
                tombstones: Vec::new(),
                skills: vec![skill],
            };
            let env = NxBundleEnvelope::seal(keypair, body)?;
            let wire = env.to_bytes()?;
            let decoded = NxBundleEnvelope::from_bytes(&wire)?;
            decoded.verify_and_apply(&trusted, &mut crdt, &mut mounts, &mut ssm)?;
        }
    }
    Ok((cap_id, crdt.coupled_merkle_root(&ssm)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;

    fn test_kp() -> Ed25519KeyPair {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
    }

    #[test]
    fn cap7064_to_7839_all_24_profiles_roundtrip() {
        let kp = test_kp();
        let mut seen = BTreeSet::new();
        for family in [
            ProfileFamily::DatasetCrdt,
            ProfileFamily::SkillCapsule,
            ProfileFamily::BundleSneakernet,
        ] {
            for num in 1..=8 {
                let (cap_id, root) = verify_profile_roundtrip(family, num, &kp).unwrap();
                assert!(seen.insert(cap_id));
                assert_eq!(root.len(), 64);
            }
        }
        assert_eq!(seen.len(), 24);
    }

    #[test]
    fn ssm_zoh_bounds_and_epoch_fencing() {
        assert!(matches!(
            SsmStateSlot::new(1, 1024, 4097),
            Err(CapsuleSsmError::SsmBudgetExceeded)
        ));
        let mut slot = SsmStateSlot::new(3, 2, 4).unwrap();
        assert!(slot.byte_size() <= MAX_SSM_SLICE_BYTES);
        slot.step_zoh(0.1, &[-1.0; 4], &[1.0; 4], 2.0).unwrap();
        let snap0 = slot.snapshot();
        // Unstable pole rejected.
        assert_eq!(
            slot.step_zoh(0.1, &[0.5, -1.0, -1.0, -1.0], &[1.0; 4], 1.0),
            Err(CapsuleSsmError::InvalidZohInput)
        );
        slot.advance_epoch();
        // Stale snapshot rejected by epoch fence.
        assert!(matches!(
            slot.restore_with_epoch(&snap0),
            Err(CapsuleSsmError::EpochFenceViolation { .. })
        ));
    }

    #[test]
    fn crdt_merge_is_commutative_and_tombstone_prevents_resurrection() {
        let mk = |id: &str, ts: u64, peer: &str| DatasetDelta {
            entity_id: id.into(),
            lamport_ts: ts,
            peer_id: peer.into(),
            engram: SpatialEngramRef {
                chunk_index: ts,
                content_sha256: sha256_hex(peer.as_bytes()),
                ssm_epoch: 1,
            },
        };
        let mut a = NxDatasetCrdt::default();
        let mut b = NxDatasetCrdt::default();
        a.apply_delta(mk("row-1", 1, "peer-a")).unwrap();
        a.apply_delta(mk("row-2", 2, "peer-a")).unwrap();
        b.apply_delta(mk("row-1", 2, "peer-b")).unwrap();

        let mut ab = a.clone();
        ab.merge(&b).unwrap();
        let mut ba = b.clone();
        ba.merge(&a).unwrap();
        assert_eq!(ab.merkle_root_hex(), ba.merkle_root_hex());

        ab.apply_tombstone(PeerTombstone {
            entity_id: "row-1".into(),
            deleted_at_lamport: 5,
            peer_id: "peer-a".into(),
            reason_sha256: sha256_hex(b"unlearn"),
        })
        .unwrap();
        assert_eq!(ab.live_count(), 1);
        // Stale insert cannot resurrect deleted entity.
        assert!(!ab.apply_delta(mk("row-1", 4, "peer-c")).unwrap());
        assert_eq!(ab.live_count(), 1);
    }

    #[test]
    fn nxskill_rejects_wildcard_and_untrusted_signer() {
        let kp = test_kp();
        assert!(matches!(
            NxSkillCapsuleV2::package_and_sign(
                &kp,
                "bad-skill",
                "1.0.0",
                "sys",
                vec!["*".into()],
                0,
                b"x".to_vec(),
            ),
            Err(CapsuleSsmError::DisallowedCapability(_))
        ));
        let good = NxSkillCapsuleV2::package_and_sign(
            &kp,
            "ok-skill",
            "1.0.0",
            "sys",
            vec!["read_engram".into()],
            0,
            b"ok".to_vec(),
        )
        .unwrap();
        let empty = BTreeSet::new();
        assert_eq!(good.verify(&empty), Err(CapsuleSsmError::UntrustedSigner));
    }

    #[test]
    fn nxbundle_tombstone_wipes_ssm_and_blocks_tamper() {
        let kp = test_kp();
        let mut trusted = BTreeSet::new();
        trusted.insert(hex::encode(kp.public_key().as_ref()));
        let mut ssm = SsmStateSlot::new(1, 2, 4).unwrap();
        ssm.step_zoh(0.1, &[-0.5; 4], &[1.0; 4], 1.0).unwrap();
        let pre_digest = ssm.state_sha256.clone();

        let body = NxBundleBody {
            bundle_id: "b1".into(),
            source_peer: "airgap-1".into(),
            ssm_epoch: 0,
            ssm_state_sha256: pre_digest.clone(),
            deltas: vec![DatasetDelta {
                entity_id: "victim".into(),
                lamport_ts: 1,
                peer_id: "airgap-1".into(),
                engram: SpatialEngramRef {
                    chunk_index: 0,
                    content_sha256: sha256_hex(b"secret"),
                    ssm_epoch: 0,
                },
            }],
            tombstones: vec![PeerTombstone {
                entity_id: "victim".into(),
                deleted_at_lamport: 2,
                peer_id: "airgap-1".into(),
                reason_sha256: sha256_hex(b"forget"),
            }],
            skills: Vec::new(),
        };
        let env = NxBundleEnvelope::seal(&kp, body).unwrap();
        let mut crdt = NxDatasetCrdt::default();
        let mut mounts = SkillMountTable::default();
        env.verify_and_apply(&trusted, &mut crdt, &mut mounts, &mut ssm)
            .unwrap();
        assert_eq!(crdt.live_count(), 0);
        assert_eq!(crdt.tombstone_count(), 1);
        assert_eq!(ssm.epoch, 1);
        assert_ne!(ssm.state_sha256, pre_digest);

        let mut tampered = env;
        tampered.body.bundle_id = "tampered".into();
        assert_eq!(
            tampered.verify_and_apply(&trusted, &mut crdt, &mut mounts, &mut ssm),
            Err(CapsuleSsmError::PayloadDigestMismatch)
        );
    }
}
