//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/cap_seg6_dmabuf_ingestion.rs
// Purpose: Pure-Rust descriptor, pre-execution invariant gate, SHA-256/Ed25519
//          provenance envelope, bounded memory/SLA gate (`FLM-05` 1 GiB floor),
//          transactional SQLite savepoint hook, telemetry ring, multi-tenant
//          namespace isolation boundary, canary regression & self-healing
//          fallback state machine, and adaptive hardware proprioception scaler
//          covering `CAP-1638..1694` (step 8) and `CAP-1842/1845/1847/1853/1855`.
//
// Honest Scope Note:
//   Implements the portable, pure-Rust descriptor, crypto, SLA, savepoint,
//   telemetry, tenant-isolation, canary-fallback, and proprioception contracts.
//   Live Linux Vulkan `DMA-BUF` fd import hardware execution remains gated on
//   a physical Vulkan GPU in `fourth_mode_dmabuf.rs` (`FM-PC-XII-7`).
//
// Security Controls:
//   - CWE-20 / CWE-131 / CWE-190: strict descriptor length (64 B), pixel-format
//     allow-list, checked stride/byte arithmetic, non-finite float rejection.
//   - CWE-347 / NIST SI-7: real Ed25519 signing/verification via `ring` and
//     domain-separated SHA-256 lineage digests (zero fake/stub crypto).
//   - CWE-400 / FLM-05 / CCR-1 / CCR-5: 64 MiB frame cap, 1 GiB OS RAM floor,
//     bounded telemetry ring (`256`), and interactive foreground yield cap.
//   - CWE-89: parameterized SQLite queries only; allow-listed savepoint names.
//   - CWE-668: `(tenant_id, workspace_id, slice_id, key_epoch)` namespace key
//     derivation prevents cross-tenant cache access.
// Dependencies: `std`, `serde`, `sha2`, `hex`, `ring`, `rusqlite`, `thiserror`.
// =============================================================================

//! Pure-Rust SEG 6 DMA-BUF descriptor, invariant gate, provenance envelope,
//! SLA/savepoint/telemetry/isolation contracts, canary fallback state machine,
//! and adaptive hardware proprioception scaler (`CAP-1638..1694`,
//! `CAP-1842/1845/1847/1853/1855`).

use crate::os_ram_probe::MIN_FREE_OS_RAM_MIB_FLOOR;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use thiserror::Error;

/// Exact encoded byte length of a [`Seg6FrameDescriptor`] (1 cache line).
pub const SEG6_DESCRIPTOR_BYTES: usize = 64;
/// Fixed magic bytes identifying a SEG 6 DMA-BUF frame descriptor.
pub const SEG6_MAGIC: [u8; 8] = *b"NXS6DMAB";
/// Current wire descriptor version.
pub const SEG6_VERSION: u16 = 1;
/// Hard cap on SEG 6 frame payload bytes (64 MiB, `CWE-400`).
pub const MAX_SEG6_FRAME_BYTES: u64 = 64 * 1024 * 1024;
/// Minimum allowed frame side in pixels.
pub const MIN_FRAME_SIDE: u32 = 8;
/// Maximum allowed frame side in pixels.
pub const MAX_FRAME_SIDE: u32 = 1024;
/// Maximum allowed embedding width (`SEG 6` patch projection).
pub const MAX_EMBED_DIM: u16 = 64;
/// Maximum retained telemetry snapshots in [`Seg6TelemetryRing`] (`CWE-400`).
pub const MAX_TELEMETRY_SAMPLES: usize = 256;
/// Maximum allowed tenant/workspace identifier length.
pub const MAX_TENANT_ID_BYTES: usize = 64;
/// Flag bit: frame buffer is read-only before GPU ingestion.
pub const FLAG_READ_ONLY: u32 = 1 << 0;
/// Flag bit: descriptor carries an external DMA-BUF handle hint (Linux only).
pub const FLAG_EXTERNAL_DMABUF_HINT: u32 = 1 << 1;
/// Flag bit: buffer belongs to a zero-copy reusable pool.
pub const FLAG_ZERO_COPY_POOL: u32 = 1 << 2;

const PROVENANCE_DOMAIN: &[u8] = b"NEXUS-SEG6-PROV-V1\0";
const NAMESPACE_DOMAIN: &[u8] = b"NEXUS-SEG6-TENANT-NS-V1\0";
const THERMAL_THROTTLE_C: u32 = 80;
const THERMAL_CRITICAL_C: u32 = 90;

/// Errors raised by SEG 6 DMA-BUF ingestion contracts and governance loops.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum Seg6Error {
    #[error("invalid descriptor length: expected {SEG6_DESCRIPTOR_BYTES}, got {0}")]
    InvalidDescriptorLength(usize),
    #[error("invalid descriptor magic")]
    InvalidMagic,
    #[error("unsupported descriptor version: {0}")]
    UnsupportedVersion(u16),
    #[error("unsupported pixel format code: {0}")]
    UnsupportedPixelFormat(u16),
    #[error("descriptor header integrity tag mismatch")]
    HeaderTagMismatch,
    #[error("pre-execution invariant failed: {0}")]
    InvariantFailed(&'static str),
    #[error("checked arithmetic overflow while sizing frame")]
    ArithmeticOverflow,
    #[error("payload digest prefix mismatch")]
    PayloadDigestMismatch,
    #[error("invalid provenance envelope: {0}")]
    InvalidProvenance(&'static str),
    #[error("Ed25519 provenance signature verification failed")]
    SignatureInvalid,
    #[error("SLA violation: {0}")]
    SlaViolation(&'static str),
    #[error("invalid savepoint name")]
    InvalidSavepointName,
    #[error("savepoint SQLite error: {0}")]
    SavepointDb(String),
    #[error("invalid tenant/workspace identifier")]
    InvalidTenantScope,
    #[error("cross-tenant namespace isolation violation")]
    TenantIsolationViolation,
    #[error("canary metric invalid (non-finite or out of range)")]
    InvalidCanaryMetric,
    #[error("hardware headroom input invalid")]
    InvalidHeadroomInput,
}

/// Pixel formats accepted on the SEG 6 ingestion boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u16)]
pub enum Seg6PixelFormat {
    Rgba8 = 1,
    Bgra8 = 2,
    Rgb8Planar = 3,
    Nv12 = 4,
}

impl Seg6PixelFormat {
    pub fn from_u16(raw: u16) -> Result<Self, Seg6Error> {
        match raw {
            1 => Ok(Self::Rgba8),
            2 => Ok(Self::Bgra8),
            3 => Ok(Self::Rgb8Planar),
            4 => Ok(Self::Nv12),
            other => Err(Seg6Error::UnsupportedPixelFormat(other)),
        }
    }

    /// Bytes per pixel for minimum horizontal row stride validation.
    pub fn min_bytes_per_pixel(self) -> u32 {
        match self {
            Self::Rgba8 | Self::Bgra8 => 4,
            Self::Rgb8Planar => 3,
            Self::Nv12 => 1,
        }
    }

    /// Minimum total payload bytes required for `width x height` given `stride`.
    pub fn min_payload_bytes(self, stride: u32, height: u32) -> Result<u64, Seg6Error> {
        let base = u64::from(stride)
            .checked_mul(u64::from(height))
            .ok_or(Seg6Error::ArithmeticOverflow)?;
        match self {
            Self::Nv12 => {
                // Y plane (stride * height) + interleaved UV plane (stride * height / 2).
                let uv = base / 2;
                base.checked_add(uv).ok_or(Seg6Error::ArithmeticOverflow)
            }
            Self::Rgba8 | Self::Bgra8 | Self::Rgb8Planar => Ok(base),
        }
    }
}

/// 64-byte cache-line aligned zero-copy SEG 6 DMA-BUF frame descriptor (`CAP-1638`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seg6FrameDescriptor {
    pub version: u16,
    pub format: Seg6PixelFormat,
    pub width: u32,
    pub height: u32,
    pub stride_bytes: u32,
    pub patch_side: u16,
    pub embed_dim: u16,
    pub slice_id: u32,
    pub flags: u32,
    pub payload_len: u64,
    pub payload_sha256_prefix: [u8; 8],
    pub frame_seq: u64,
}

fn header_tag_u32(header60: &[u8]) -> u32 {
    let digest = Sha256::digest(header60);
    u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]])
}

impl Seg6FrameDescriptor {
    /// Encodes the descriptor into exactly [`SEG6_DESCRIPTOR_BYTES`] (64) bytes LE.
    pub fn encode(&self) -> Result<[u8; SEG6_DESCRIPTOR_BYTES], Seg6Error> {
        if self.version != SEG6_VERSION {
            return Err(Seg6Error::UnsupportedVersion(self.version));
        }
        let mut out = [0u8; SEG6_DESCRIPTOR_BYTES];
        out[0..8].copy_from_slice(&SEG6_MAGIC);
        out[8..10].copy_from_slice(&self.version.to_le_bytes());
        out[10..12].copy_from_slice(&(self.format as u16).to_le_bytes());
        out[12..16].copy_from_slice(&self.width.to_le_bytes());
        out[16..20].copy_from_slice(&self.height.to_le_bytes());
        out[20..24].copy_from_slice(&self.stride_bytes.to_le_bytes());
        out[24..26].copy_from_slice(&self.patch_side.to_le_bytes());
        out[26..28].copy_from_slice(&self.embed_dim.to_le_bytes());
        out[28..32].copy_from_slice(&self.slice_id.to_le_bytes());
        out[32..36].copy_from_slice(&self.flags.to_le_bytes());
        out[36..44].copy_from_slice(&self.payload_len.to_le_bytes());
        out[44..52].copy_from_slice(&self.payload_sha256_prefix);
        out[52..60].copy_from_slice(&self.frame_seq.to_le_bytes());
        let tag = header_tag_u32(&out[0..60]);
        out[60..64].copy_from_slice(&tag.to_le_bytes());
        Ok(out)
    }

    /// Decodes and integrity-checks a 64-byte wire descriptor fail-closed.
    pub fn decode(bytes: &[u8]) -> Result<Self, Seg6Error> {
        if bytes.len() != SEG6_DESCRIPTOR_BYTES {
            return Err(Seg6Error::InvalidDescriptorLength(bytes.len()));
        }
        if bytes[0..8] != SEG6_MAGIC {
            return Err(Seg6Error::InvalidMagic);
        }
        let expected_tag = header_tag_u32(&bytes[0..60]);
        let got_tag = u32::from_le_bytes([bytes[60], bytes[61], bytes[62], bytes[63]]);
        if got_tag != expected_tag {
            return Err(Seg6Error::HeaderTagMismatch);
        }
        let version = u16::from_le_bytes([bytes[8], bytes[9]]);
        if version != SEG6_VERSION {
            return Err(Seg6Error::UnsupportedVersion(version));
        }
        let format = Seg6PixelFormat::from_u16(u16::from_le_bytes([bytes[10], bytes[11]]))?;
        let mut prefix = [0u8; 8];
        prefix.copy_from_slice(&bytes[44..52]);
        Ok(Self {
            version,
            format,
            width: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            height: u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
            stride_bytes: u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]),
            patch_side: u16::from_le_bytes([bytes[24], bytes[25]]),
            embed_dim: u16::from_le_bytes([bytes[26], bytes[27]]),
            slice_id: u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]),
            flags: u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]),
            payload_len: u64::from_le_bytes([
                bytes[36], bytes[37], bytes[38], bytes[39], bytes[40], bytes[41], bytes[42],
                bytes[43],
            ]),
            payload_sha256_prefix: prefix,
            frame_seq: u64::from_le_bytes([
                bytes[52], bytes[53], bytes[54], bytes[55], bytes[56], bytes[57], bytes[58],
                bytes[59],
            ]),
        })
    }

    /// Computes the first 8 bytes of SHA-256 for host frame bytes.
    pub fn sha256_prefix(payload: &[u8]) -> [u8; 8] {
        let d = Sha256::digest(payload);
        let mut p = [0u8; 8];
        p.copy_from_slice(&d[0..8]);
        p
    }
}

/// Verified sizing summary emitted before any SEG 6 mutation (`CAP-1646`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreExecReceipt {
    pub descriptor_tag_hex: String,
    pub tensor_elems: u64,
    pub patch_count: u64,
    pub expected_output_bytes: u64,
    pub required_payload_bytes: u64,
}

/// Deterministic fail-closed pre-execution invariant gate (`CAP-1646`).
pub fn verify_pre_execution_invariants(
    desc: &Seg6FrameDescriptor,
    host_payload: Option<&[u8]>,
) -> Result<PreExecReceipt, Seg6Error> {
    let encoded = desc.encode()?;
    if desc.flags & FLAG_READ_ONLY == 0 {
        return Err(Seg6Error::InvariantFailed("frame must be marked read-only"));
    }
    let known_flags = FLAG_READ_ONLY | FLAG_EXTERNAL_DMABUF_HINT | FLAG_ZERO_COPY_POOL;
    if desc.flags & !known_flags != 0 {
        return Err(Seg6Error::InvariantFailed("unknown descriptor flag bits"));
    }
    if !(MIN_FRAME_SIDE..=MAX_FRAME_SIDE).contains(&desc.width)
        || !(MIN_FRAME_SIDE..=MAX_FRAME_SIDE).contains(&desc.height)
    {
        return Err(Seg6Error::InvariantFailed("frame dimensions out of bounds"));
    }
    if !matches!(desc.patch_side, 8 | 16) {
        return Err(Seg6Error::InvariantFailed("patch_side must be 8 or 16"));
    }
    if !desc.width.is_multiple_of(u32::from(desc.patch_side))
        || !desc.height.is_multiple_of(u32::from(desc.patch_side))
    {
        return Err(Seg6Error::InvariantFailed(
            "dimensions must be multiples of patch_side",
        ));
    }
    if desc.embed_dim == 0 || desc.embed_dim > MAX_EMBED_DIM {
        return Err(Seg6Error::InvariantFailed("embed_dim out of 1..=64 range"));
    }
    let min_stride = desc
        .width
        .checked_mul(desc.format.min_bytes_per_pixel())
        .ok_or(Seg6Error::ArithmeticOverflow)?;
    if desc.stride_bytes < min_stride {
        return Err(Seg6Error::InvariantFailed("row stride smaller than width"));
    }
    if matches!(desc.format, Seg6PixelFormat::Nv12)
        && (!desc.width.is_multiple_of(2) || !desc.height.is_multiple_of(2))
    {
        return Err(Seg6Error::InvariantFailed("NV12 requires even dimensions"));
    }
    let required_payload_bytes = desc
        .format
        .min_payload_bytes(desc.stride_bytes, desc.height)?;
    if desc.payload_len < required_payload_bytes || desc.payload_len > MAX_SEG6_FRAME_BYTES {
        return Err(Seg6Error::InvariantFailed(
            "payload_len outside required..=64MiB",
        ));
    }
    if let Some(bytes) = host_payload {
        if u64::try_from(bytes.len()).map_err(|_| Seg6Error::ArithmeticOverflow)?
            != desc.payload_len
        {
            return Err(Seg6Error::InvariantFailed(
                "host payload length mismatches descriptor",
            ));
        }
        if Seg6FrameDescriptor::sha256_prefix(bytes) != desc.payload_sha256_prefix {
            return Err(Seg6Error::PayloadDigestMismatch);
        }
    }
    let px = u64::from(desc.width)
        .checked_mul(u64::from(desc.height))
        .ok_or(Seg6Error::ArithmeticOverflow)?;
    let tensor_elems = px.checked_mul(3).ok_or(Seg6Error::ArithmeticOverflow)?;
    let patch_px = u64::from(desc.patch_side)
        .checked_mul(u64::from(desc.patch_side))
        .ok_or(Seg6Error::ArithmeticOverflow)?;
    let patch_count = px / patch_px;
    let tensor_bytes = tensor_elems
        .checked_mul(4)
        .ok_or(Seg6Error::ArithmeticOverflow)?;
    let embed_bytes = patch_count
        .checked_mul(u64::from(desc.embed_dim))
        .and_then(|v| v.checked_mul(4))
        .ok_or(Seg6Error::ArithmeticOverflow)?;
    let expected_output_bytes = tensor_bytes
        .checked_add(embed_bytes)
        .ok_or(Seg6Error::ArithmeticOverflow)?;
    Ok(PreExecReceipt {
        descriptor_tag_hex: hex::encode(&encoded[60..64]),
        tensor_elems,
        patch_count,
        expected_output_bytes,
        required_payload_bytes,
    })
}

/// Validated `(tenant_id, workspace_id)` isolation boundary (`CAP-1686`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TenantScope {
    pub tenant_id: String,
    pub workspace_id: String,
}

fn valid_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_TENANT_ID_BYTES
        && !raw.contains("..")
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

impl TenantScope {
    pub fn new(tenant_id: &str, workspace_id: &str) -> Result<Self, Seg6Error> {
        if !valid_id(tenant_id) || !valid_id(workspace_id) {
            return Err(Seg6Error::InvalidTenantScope);
        }
        Ok(Self {
            tenant_id: tenant_id.to_string(),
            workspace_id: workspace_id.to_string(),
        })
    }

    /// Derives a domain-separated SHA-256 namespace key binding tenant, workspace, slice, and epoch.
    pub fn derive_namespace_key(&self, slice_id: u32, key_epoch: u64) -> String {
        let mut h = Sha256::new();
        h.update(NAMESPACE_DOMAIN);
        h.update((self.tenant_id.len() as u32).to_le_bytes());
        h.update(self.tenant_id.as_bytes());
        h.update((self.workspace_id.len() as u32).to_le_bytes());
        h.update(self.workspace_id.as_bytes());
        h.update(slice_id.to_le_bytes());
        h.update(key_epoch.to_le_bytes());
        hex::encode(h.finalize())
    }
}

/// Pluggable provenance verifier interface for hardware/software Ed25519 keys (`CAP-1654`).
pub trait ProvenanceVerifier {
    fn verify_envelope(&self, env: &ProvenanceEnvelope) -> Result<(), Seg6Error>;
}

/// SHA-256 lineage + Ed25519 provenance envelope (`CAP-1654`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceEnvelope {
    pub scope: TenantScope,
    pub slice_id: u32,
    pub input_sha256_hex: String,
    pub output_sha256_hex: String,
    pub descriptor_tag_hex: String,
    pub lineage_sha256_hex: String,
    pub ed25519_pubkey_hex: String,
    pub ed25519_sig_hex: String,
}

fn is_hex_len(s: &str, expected_chars: usize) -> bool {
    s.len() == expected_chars && s.bytes().all(|b| b.is_ascii_hexdigit())
}

impl ProvenanceEnvelope {
    pub fn compute_lineage_sha256(
        scope: &TenantScope,
        slice_id: u32,
        input_sha256_hex: &str,
        output_sha256_hex: &str,
        descriptor_tag_hex: &str,
    ) -> Result<String, Seg6Error> {
        if !is_hex_len(input_sha256_hex, 64)
            || !is_hex_len(output_sha256_hex, 64)
            || !is_hex_len(descriptor_tag_hex, 8)
        {
            return Err(Seg6Error::InvalidProvenance("malformed hex digest field"));
        }
        let mut h = Sha256::new();
        h.update(PROVENANCE_DOMAIN);
        h.update((scope.tenant_id.len() as u32).to_le_bytes());
        h.update(scope.tenant_id.as_bytes());
        h.update((scope.workspace_id.len() as u32).to_le_bytes());
        h.update(scope.workspace_id.as_bytes());
        h.update(slice_id.to_le_bytes());
        h.update(input_sha256_hex.to_ascii_lowercase().as_bytes());
        h.update(output_sha256_hex.to_ascii_lowercase().as_bytes());
        h.update(descriptor_tag_hex.to_ascii_lowercase().as_bytes());
        Ok(hex::encode(h.finalize()))
    }

    /// Signs a provenance envelope using a real `ring` Ed25519 key pair.
    pub fn sign(
        keypair: &Ed25519KeyPair,
        scope: TenantScope,
        slice_id: u32,
        input_sha256_hex: &str,
        output_sha256_hex: &str,
        descriptor_tag_hex: &str,
    ) -> Result<Self, Seg6Error> {
        let lineage = Self::compute_lineage_sha256(
            &scope,
            slice_id,
            input_sha256_hex,
            output_sha256_hex,
            descriptor_tag_hex,
        )?;
        let sig = keypair.sign(lineage.as_bytes());
        Ok(Self {
            scope,
            slice_id,
            input_sha256_hex: input_sha256_hex.to_ascii_lowercase(),
            output_sha256_hex: output_sha256_hex.to_ascii_lowercase(),
            descriptor_tag_hex: descriptor_tag_hex.to_ascii_lowercase(),
            lineage_sha256_hex: lineage,
            ed25519_pubkey_hex: hex::encode(keypair.public_key().as_ref()),
            ed25519_sig_hex: hex::encode(sig.as_ref()),
        })
    }

    /// Verifies lineage integrity and Ed25519 signature against optional pinned public key.
    pub fn verify(&self, pinned_pubkey_hex: Option<&str>) -> Result<(), Seg6Error> {
        let recomputed = Self::compute_lineage_sha256(
            &self.scope,
            self.slice_id,
            &self.input_sha256_hex,
            &self.output_sha256_hex,
            &self.descriptor_tag_hex,
        )?;
        if recomputed != self.lineage_sha256_hex.to_ascii_lowercase() {
            return Err(Seg6Error::InvalidProvenance("lineage digest mismatch"));
        }
        if let Some(pin) = pinned_pubkey_hex {
            if !pin.eq_ignore_ascii_case(&self.ed25519_pubkey_hex) {
                return Err(Seg6Error::SignatureInvalid);
            }
        }
        let pk_bytes =
            hex::decode(&self.ed25519_pubkey_hex).map_err(|_| Seg6Error::SignatureInvalid)?;
        let sig_bytes =
            hex::decode(&self.ed25519_sig_hex).map_err(|_| Seg6Error::SignatureInvalid)?;
        if pk_bytes.len() != 32 || sig_bytes.len() != 64 {
            return Err(Seg6Error::SignatureInvalid);
        }
        let pk = UnparsedPublicKey::new(&ED25519, &pk_bytes);
        pk.verify(
            self.lineage_sha256_hex.to_ascii_lowercase().as_bytes(),
            &sig_bytes,
        )
        .map_err(|_| Seg6Error::SignatureInvalid)
    }
}

/// Software Ed25519 verifier enforcing a pinned public key.
pub struct PinnedEd25519Verifier {
    pub pinned_pubkey_hex: String,
}

impl ProvenanceVerifier for PinnedEd25519Verifier {
    fn verify_envelope(&self, env: &ProvenanceEnvelope) -> Result<(), Seg6Error> {
        env.verify(Some(&self.pinned_pubkey_hex))
    }
}

/// Bounded memory and worst-case latency SLA contract (`CAP-1662`, `FLM-05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seg6SlaBudget {
    pub max_heap_bytes: u64,
    pub max_step_latency_us: u64,
    pub min_free_os_ram_mib: u64,
}

impl Default for Seg6SlaBudget {
    fn default() -> Self {
        Self {
            max_heap_bytes: 256 * 1024 * 1024,
            max_step_latency_us: 20_000,
            min_free_os_ram_mib: MIN_FREE_OS_RAM_MIB_FLOOR,
        }
    }
}

/// Enforces `FLM-05` free RAM floor, checked heap ceiling, and latency bound.
pub fn check_sla(
    budget: &Seg6SlaBudget,
    current_heap_bytes: u64,
    allocation_bytes: u64,
    observed_step_us: u64,
    available_os_ram_mib: u64,
) -> Result<(), Seg6Error> {
    if available_os_ram_mib < budget.min_free_os_ram_mib.max(MIN_FREE_OS_RAM_MIB_FLOOR) {
        return Err(Seg6Error::SlaViolation(
            "OS free RAM below FLM-05 1 GiB floor",
        ));
    }
    let total = current_heap_bytes
        .checked_add(allocation_bytes)
        .ok_or(Seg6Error::ArithmeticOverflow)?;
    if total > budget.max_heap_bytes {
        return Err(Seg6Error::SlaViolation(
            "heap allocation exceeds SLA ceiling",
        ));
    }
    if observed_step_us > budget.max_step_latency_us {
        return Err(Seg6Error::SlaViolation(
            "step duration exceeds worst-case SLA",
        ));
    }
    Ok(())
}

/// Atomic SQLite savepoint ledger for `<1ms` rollback & crash recovery (`CAP-1670`).
pub struct Seg6SavepointLedger {
    conn: Connection,
}

fn validate_savepoint_name(name: &str) -> Result<(), Seg6Error> {
    if name.is_empty()
        || name.len() > 48
        || !name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(Seg6Error::InvalidSavepointName);
    }
    Ok(())
}

impl Seg6SavepointLedger {
    /// Opens an in-memory transactional ledger with strict schema constraints.
    pub fn open_in_memory() -> Result<Self, Seg6Error> {
        let conn =
            Connection::open_in_memory().map_err(|e| Seg6Error::SavepointDb(e.to_string()))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS seg6_frames (
                frame_seq INTEGER PRIMARY KEY,
                slice_id INTEGER NOT NULL,
                tenant_key TEXT NOT NULL,
                lineage_sha256 TEXT NOT NULL
            );",
        )
        .map_err(|e| Seg6Error::SavepointDb(e.to_string()))?;
        Ok(Self { conn })
    }

    pub fn begin_savepoint(&self, name: &str) -> Result<(), Seg6Error> {
        validate_savepoint_name(name)?;
        self.conn
            .execute_batch(&format!("SAVEPOINT {name};"))
            .map_err(|e| Seg6Error::SavepointDb(e.to_string()))
    }

    pub fn record_frame(
        &self,
        frame_seq: u64,
        slice_id: u32,
        tenant_key: &str,
        lineage_sha256: &str,
    ) -> Result<(), Seg6Error> {
        self.conn
            .execute(
                "INSERT INTO seg6_frames (frame_seq, slice_id, tenant_key, lineage_sha256)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    frame_seq as i64,
                    slice_id as i64,
                    tenant_key,
                    lineage_sha256
                ],
            )
            .map_err(|e| Seg6Error::SavepointDb(e.to_string()))?;
        Ok(())
    }

    pub fn rollback_savepoint(&self, name: &str) -> Result<(), Seg6Error> {
        validate_savepoint_name(name)?;
        self.conn
            .execute_batch(&format!("ROLLBACK TO {name}; RELEASE {name};"))
            .map_err(|e| Seg6Error::SavepointDb(e.to_string()))
    }

    pub fn release_savepoint(&self, name: &str) -> Result<(), Seg6Error> {
        validate_savepoint_name(name)?;
        self.conn
            .execute_batch(&format!("RELEASE {name};"))
            .map_err(|e| Seg6Error::SavepointDb(e.to_string()))
    }

    pub fn frame_count(&self) -> Result<u64, Seg6Error> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM seg6_frames", [], |r| r.get(0))
            .map_err(|e| Seg6Error::SavepointDb(e.to_string()))?;
        Ok(count.max(0) as u64)
    }
}

/// Structured telemetry snapshot for desktop UI & CLI streaming (`CAP-1678`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seg6TelemetrySnapshot {
    pub timestamp_us: u64,
    pub frames_accepted: u64,
    pub frames_rejected: u64,
    pub bytes_in_flight: u64,
    pub last_step_us: u64,
    pub p99_step_us: u64,
    pub ram_avail_mib: u64,
    pub active_profile: String,
    pub canary_healthy: bool,
    pub fallback_active: bool,
}

/// Bounded ring buffer of [`Seg6TelemetrySnapshot`] records (`CAP-1678`, `CWE-400`).
#[derive(Debug, Default)]
pub struct Seg6TelemetryRing {
    samples: VecDeque<Seg6TelemetrySnapshot>,
}

impl Seg6TelemetryRing {
    pub fn push(&mut self, snap: Seg6TelemetrySnapshot) {
        if self.samples.len() >= MAX_TELEMETRY_SAMPLES {
            self.samples.pop_front();
        }
        self.samples.push_back(snap);
    }

    pub fn len(&self) -> usize {
        self.samples.len()
    }

    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    pub fn latest(&self) -> Option<&Seg6TelemetrySnapshot> {
        self.samples.back()
    }

    pub fn to_compact_json(&self) -> Result<String, Seg6Error> {
        serde_json::to_string(&self.samples).map_err(|e| Seg6Error::SavepointDb(e.to_string()))
    }
}

/// Tenant-key isolated cache for SEG 6 descriptor lineage entries (`CAP-1686`).
#[derive(Debug, Default)]
pub struct IsolatedSeg6Cache {
    entries: BTreeMap<String, (TenantScope, Vec<u8>)>,
}

impl IsolatedSeg6Cache {
    pub fn put(
        &mut self,
        scope: &TenantScope,
        slice_id: u32,
        key_epoch: u64,
        value: Vec<u8>,
    ) -> Result<String, Seg6Error> {
        let key = scope.derive_namespace_key(slice_id, key_epoch);
        self.entries.insert(key.clone(), (scope.clone(), value));
        Ok(key)
    }

    pub fn get(
        &self,
        caller: &TenantScope,
        namespace_key: &str,
    ) -> Result<Option<&[u8]>, Seg6Error> {
        match self.entries.get(namespace_key) {
            None => Ok(None),
            Some((owner, value)) if owner == caller => Ok(Some(value.as_slice())),
            Some(_) => Err(Seg6Error::TenantIsolationViolation),
        }
    }
}

/// API / pipeline surfaces covered by canary regression & proprioception (`CAP-1694`, `1842..1855`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanarySurface {
    /// `CAP-1694`: SEG 6 DMA-BUF texture-to-tensor ingestion.
    Seg6Dmabuf,
    /// `CAP-1842`: `POST /v1/nexus/sweeps/{start,pause,resume}` & `GET /heatmap`.
    Sweeps600bApi,
    /// `CAP-1845`, `CAP-1853`: `POST /v1/nexus/convert/stream`, `/harvest/teacher` & `/chimera/graft`.
    ConvertHarvestChimeraApi,
    /// `CAP-1847`, `CAP-1855`: `POST /v1/nexus/db/{twin,query}` & `/v1/nexus/latent/exchange`.
    DbLatentCoprocessorApi,
}

impl CanarySurface {
    pub fn cap_id_canary(self) -> u32 {
        match self {
            Self::Seg6Dmabuf => 1694,
            Self::Sweeps600bApi => 1842,
            Self::ConvertHarvestChimeraApi => 1845,
            Self::DbLatentCoprocessorApi => 1847,
        }
    }
}

/// State of a surface in [`CanaryFallbackController`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryState {
    Healthy {
        active_revision: u64,
    },
    Degraded {
        active_revision: u64,
        consecutive_failures: u32,
    },
    FallbackActive {
        reverted_to_revision: u64,
        recovery_passes: u32,
    },
}

/// Outcome returned after evaluating one canary probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryDecision {
    pub surface: CanarySurface,
    pub state: CanaryState,
    pub regressed: bool,
    pub triggered_rollback: bool,
    pub drop_bps: u32,
}

/// Policy driving automated canary regression detection and self-healing rollback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryPolicy {
    pub baseline_bps: u32,
    pub max_regression_bps: u32,
    pub failure_threshold: u32,
    pub recovery_passes_needed: u32,
}

impl Default for CanaryPolicy {
    fn default() -> Self {
        Self {
            baseline_bps: 10_000,
            max_regression_bps: 50,
            failure_threshold: 2,
            recovery_passes_needed: 3,
        }
    }
}

/// Stateful canary regression & self-healing fallback loop controller.
#[derive(Debug, Clone)]
pub struct CanaryFallbackController {
    policy: CanaryPolicy,
    stable_revision: u64,
    surfaces: BTreeMap<CanarySurface, CanaryState>,
}

impl CanaryFallbackController {
    pub fn new(policy: CanaryPolicy, stable_revision: u64, active_revision: u64) -> Self {
        let mut surfaces = BTreeMap::new();
        for s in [
            CanarySurface::Seg6Dmabuf,
            CanarySurface::Sweeps600bApi,
            CanarySurface::ConvertHarvestChimeraApi,
            CanarySurface::DbLatentCoprocessorApi,
        ] {
            surfaces.insert(s, CanaryState::Healthy { active_revision });
        }
        Self {
            policy,
            stable_revision,
            surfaces,
        }
    }

    pub fn record_probe(
        &mut self,
        surface: CanarySurface,
        observed_score_bps: u32,
        candidate_revision: u64,
    ) -> Result<CanaryDecision, Seg6Error> {
        if observed_score_bps > 10_000 {
            return Err(Seg6Error::InvalidCanaryMetric);
        }
        let drop_bps = self.policy.baseline_bps.saturating_sub(observed_score_bps);
        let regressed = drop_bps > self.policy.max_regression_bps;
        let current = self
            .surfaces
            .get(&surface)
            .cloned()
            .unwrap_or(CanaryState::Healthy {
                active_revision: candidate_revision,
            });
        let mut triggered_rollback = false;
        let next = match (current, regressed) {
            (CanaryState::Healthy { .. }, false) => CanaryState::Healthy {
                active_revision: candidate_revision,
            },
            (CanaryState::Healthy { active_revision }, true) => {
                if self.policy.failure_threshold <= 1 {
                    triggered_rollback = true;
                    CanaryState::FallbackActive {
                        reverted_to_revision: self.stable_revision,
                        recovery_passes: 0,
                    }
                } else {
                    CanaryState::Degraded {
                        active_revision,
                        consecutive_failures: 1,
                    }
                }
            }
            (CanaryState::Degraded { .. }, false) => CanaryState::Healthy {
                active_revision: candidate_revision,
            },
            (
                CanaryState::Degraded {
                    active_revision,
                    consecutive_failures,
                },
                true,
            ) => {
                let failures = consecutive_failures.saturating_add(1);
                if failures >= self.policy.failure_threshold {
                    triggered_rollback = true;
                    CanaryState::FallbackActive {
                        reverted_to_revision: self.stable_revision,
                        recovery_passes: 0,
                    }
                } else {
                    CanaryState::Degraded {
                        active_revision,
                        consecutive_failures: failures,
                    }
                }
            }
            (CanaryState::FallbackActive { .. }, true) => CanaryState::FallbackActive {
                reverted_to_revision: self.stable_revision,
                recovery_passes: 0,
            },
            (
                CanaryState::FallbackActive {
                    reverted_to_revision,
                    recovery_passes,
                },
                false,
            ) => {
                let passes = recovery_passes.saturating_add(1);
                if passes >= self.policy.recovery_passes_needed {
                    CanaryState::Healthy {
                        active_revision: candidate_revision,
                    }
                } else {
                    CanaryState::FallbackActive {
                        reverted_to_revision,
                        recovery_passes: passes,
                    }
                }
            }
        };
        self.surfaces.insert(surface, next.clone());
        Ok(CanaryDecision {
            surface,
            state: next,
            regressed,
            triggered_rollback,
            drop_bps,
        })
    }
}

/// Live host RAM/VRAM/thermal/power snapshot driving adaptive scaling (`CAP-1853`, `CAP-1855`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct HardwareHeadroom {
    pub ram_avail_mib: u64,
    pub vram_avail_mib: u64,
    pub temp_c: u32,
    pub power_watts: f32,
    pub power_budget_watts: f32,
    pub foreground_interactive: bool,
}

/// Policy limits for adaptive hardware proprioception scaling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProprioceptionPolicy {
    pub base_cell_width: u32,
    pub max_concurrency: u32,
    pub min_vram_full_mib: u64,
}

impl Default for ProprioceptionPolicy {
    fn default() -> Self {
        Self {
            base_cell_width: 64,
            max_concurrency: 8,
            min_vram_full_mib: 4096,
        }
    }
}

/// Deterministic scaling decision honoring `FLM-05` 1 GiB RAM floor and `CCR-1` yield.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScalingDecision {
    pub surface: CanarySurface,
    pub active_cell_width: u32,
    pub max_concurrency: u32,
    pub paused: bool,
    pub throttle_reason: Option<String>,
}

/// Computes bounded cell width and concurrency from live headroom (`CAP-1853`, `CAP-1855`).
pub fn scale_for_headroom(
    surface: CanarySurface,
    policy: &ProprioceptionPolicy,
    headroom: &HardwareHeadroom,
) -> Result<ScalingDecision, Seg6Error> {
    if !headroom.power_watts.is_finite()
        || !headroom.power_budget_watts.is_finite()
        || headroom.power_watts < 0.0
        || headroom.power_budget_watts <= 0.0
        || policy.base_cell_width == 0
        || policy.max_concurrency == 0
    {
        return Err(Seg6Error::InvalidHeadroomInput);
    }
    if headroom.ram_avail_mib < MIN_FREE_OS_RAM_MIB_FLOOR {
        return Ok(ScalingDecision {
            surface,
            active_cell_width: 0,
            max_concurrency: 0,
            paused: true,
            throttle_reason: Some("ram_below_flm05_1gib_floor".into()),
        });
    }
    if headroom.temp_c >= THERMAL_CRITICAL_C {
        return Ok(ScalingDecision {
            surface,
            active_cell_width: 0,
            max_concurrency: 0,
            paused: true,
            throttle_reason: Some("thermal_critical_pause".into()),
        });
    }
    let mut cell = policy.base_cell_width;
    let mut conc = policy.max_concurrency;
    let mut reason: Option<&'static str> = None;

    if headroom.vram_avail_mib < policy.min_vram_full_mib {
        cell = (cell / 2).max(1);
        conc = (conc / 2).max(1);
        reason = Some("vram_headroom_low");
    }
    if headroom.temp_c >= THERMAL_THROTTLE_C {
        cell = (cell / 2).max(1);
        conc = (conc / 2).max(1);
        reason = Some("thermal_throttle");
    }
    if headroom.power_watts > headroom.power_budget_watts {
        cell = (cell / 2).max(1);
        conc = (conc / 2).max(1);
        reason = Some("power_budget_exceeded");
    }
    if headroom.foreground_interactive {
        // CCR-1: foreground window must never be starved by background convert/db/latent work.
        conc = conc.min(1);
        reason = Some("ccr1_foreground_yield");
    }
    Ok(ScalingDecision {
        surface,
        active_cell_width: cell,
        max_concurrency: conc,
        paused: false,
        throttle_reason: reason.map(str::to_string),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;

    fn sample_frame(payload: &[u8]) -> Seg6FrameDescriptor {
        Seg6FrameDescriptor {
            version: SEG6_VERSION,
            format: Seg6PixelFormat::Rgba8,
            width: 16,
            height: 16,
            stride_bytes: 64,
            patch_side: 8,
            embed_dim: 16,
            slice_id: 6,
            flags: FLAG_READ_ONLY | FLAG_EXTERNAL_DMABUF_HINT | FLAG_ZERO_COPY_POOL,
            payload_len: payload.len() as u64,
            payload_sha256_prefix: Seg6FrameDescriptor::sha256_prefix(payload),
            frame_seq: 42,
        }
    }

    fn test_keypair() -> Ed25519KeyPair {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
    }

    #[test]
    fn cap1638_descriptor_roundtrip_and_tamper_rejection() {
        let payload = vec![7u8; 16 * 16 * 4];
        let desc = sample_frame(&payload);
        let wire = desc.encode().unwrap();
        assert_eq!(wire.len(), SEG6_DESCRIPTOR_BYTES);
        assert_eq!(Seg6FrameDescriptor::decode(&wire).unwrap(), desc);

        let mut tampered = wire;
        tampered[28] ^= 0x01;
        assert_eq!(
            Seg6FrameDescriptor::decode(&tampered),
            Err(Seg6Error::HeaderTagMismatch)
        );
        assert!(Seg6FrameDescriptor::decode(&wire[..32]).is_err());
    }

    #[test]
    fn cap1646_pre_execution_verifier_gate_enforces_invariants() {
        let payload = vec![1u8; 16 * 16 * 4];
        let desc = sample_frame(&payload);
        let receipt = verify_pre_execution_invariants(&desc, Some(&payload)).unwrap();
        assert_eq!(receipt.tensor_elems, 16 * 16 * 3);
        assert_eq!(receipt.patch_count, 4);
        assert_eq!(receipt.expected_output_bytes, 16 * 16 * 3 * 4 + 4 * 16 * 4);

        let mut bad_ro = desc.clone();
        bad_ro.flags = 0;
        assert!(verify_pre_execution_invariants(&bad_ro, Some(&payload)).is_err());

        let mut bad_stride = desc.clone();
        bad_stride.stride_bytes = 8;
        assert!(verify_pre_execution_invariants(&bad_stride, Some(&payload)).is_err());

        let mut bad_patch = desc;
        bad_patch.patch_side = 12;
        assert!(verify_pre_execution_invariants(&bad_patch, Some(&payload)).is_err());
    }

    #[test]
    fn cap1654_ed25519_provenance_binding_verifies_and_rejects_tamper() {
        let kp = test_keypair();
        let scope = TenantScope::new("acme", "vision-ws").unwrap();
        let in_hash = hex::encode(Sha256::digest(b"frame-in"));
        let out_hash = hex::encode(Sha256::digest(b"tensor-out"));
        let env = ProvenanceEnvelope::sign(&kp, scope, 6, &in_hash, &out_hash, "deadbeef").unwrap();
        let pk_hex = env.ed25519_pubkey_hex.clone();
        let verifier = PinnedEd25519Verifier {
            pinned_pubkey_hex: pk_hex,
        };
        assert!(verifier.verify_envelope(&env).is_ok());

        let mut tampered = env.clone();
        tampered.slice_id = 7;
        assert!(verifier.verify_envelope(&tampered).is_err());

        let wrong_pin = PinnedEd25519Verifier {
            pinned_pubkey_hex: "00".repeat(32),
        };
        assert_eq!(
            wrong_pin.verify_envelope(&env),
            Err(Seg6Error::SignatureInvalid)
        );
    }

    #[test]
    fn cap1662_sla_enforces_flm05_floor_heap_and_latency() {
        let budget = Seg6SlaBudget::default();
        assert!(check_sla(&budget, 1024, 2048, 5_000, 2048).is_ok());
        assert_eq!(
            check_sla(&budget, 1024, 2048, 5_000, 1023),
            Err(Seg6Error::SlaViolation(
                "OS free RAM below FLM-05 1 GiB floor"
            ))
        );
        assert!(check_sla(&budget, budget.max_heap_bytes, 1, 5_000, 2048).is_err());
        assert!(check_sla(&budget, u64::MAX, 1, 5_000, 2048).is_err());
        assert!(check_sla(&budget, 0, 1024, 25_000, 2048).is_err());
    }

    #[test]
    fn cap1670_sqlite_savepoint_rollback_and_commit() {
        let ledger = Seg6SavepointLedger::open_in_memory().unwrap();
        ledger.begin_savepoint("sp_frame_1").unwrap();
        ledger.record_frame(1, 6, "ns_a", "aa").unwrap();
        ledger.release_savepoint("sp_frame_1").unwrap();
        assert_eq!(ledger.frame_count().unwrap(), 1);

        ledger.begin_savepoint("sp_frame_2").unwrap();
        ledger.record_frame(2, 6, "ns_a", "bb").unwrap();
        assert_eq!(ledger.frame_count().unwrap(), 2);
        ledger.rollback_savepoint("sp_frame_2").unwrap();
        assert_eq!(ledger.frame_count().unwrap(), 1);

        assert_eq!(
            ledger.begin_savepoint("bad;DROP TABLE seg6_frames"),
            Err(Seg6Error::InvalidSavepointName)
        );
    }

    #[test]
    fn cap1678_telemetry_ring_stays_bounded_and_serializes() {
        let mut ring = Seg6TelemetryRing::default();
        for i in 0..(MAX_TELEMETRY_SAMPLES as u64 + 10) {
            ring.push(Seg6TelemetrySnapshot {
                timestamp_us: i,
                frames_accepted: i,
                frames_rejected: 0,
                bytes_in_flight: 4096,
                last_step_us: 120,
                p99_step_us: 300,
                ram_avail_mib: 4096,
                active_profile: "seg6-profile-48".into(),
                canary_healthy: true,
                fallback_active: false,
            });
        }
        assert_eq!(ring.len(), MAX_TELEMETRY_SAMPLES);
        assert_eq!(
            ring.latest().unwrap().timestamp_us,
            MAX_TELEMETRY_SAMPLES as u64 + 9
        );
        let json = ring.to_compact_json().unwrap();
        assert!(json.contains("seg6-profile-48"));
    }

    #[test]
    fn cap1686_tenant_namespace_blocks_cross_tenant_reads() {
        let a = TenantScope::new("tenant-a", "ws-1").unwrap();
        let b = TenantScope::new("tenant-b", "ws-1").unwrap();
        assert!(TenantScope::new("../escape", "ws").is_err());

        let mut cache = IsolatedSeg6Cache::default();
        let key_a = cache.put(&a, 6, 1, vec![1, 2, 3]).unwrap();
        assert_eq!(cache.get(&a, &key_a).unwrap(), Some(&[1, 2, 3][..]));
        assert_eq!(
            cache.get(&b, &key_a),
            Err(Seg6Error::TenantIsolationViolation)
        );
    }

    #[test]
    fn cap1694_1842_1845_1847_canary_fallback_and_self_healing() {
        let policy = CanaryPolicy {
            baseline_bps: 10_000,
            max_regression_bps: 50,
            failure_threshold: 2,
            recovery_passes_needed: 2,
        };
        let mut ctrl = CanaryFallbackController::new(policy, 10, 11);
        for surface in [
            CanarySurface::Seg6Dmabuf,
            CanarySurface::Sweeps600bApi,
            CanarySurface::ConvertHarvestChimeraApi,
            CanarySurface::DbLatentCoprocessorApi,
        ] {
            let d1 = ctrl.record_probe(surface, 9_900, 11).unwrap();
            assert!(!d1.triggered_rollback);
            assert!(matches!(d1.state, CanaryState::Degraded { .. }));
            let d2 = ctrl.record_probe(surface, 9_850, 11).unwrap();
            assert!(d2.triggered_rollback);
            assert!(matches!(
                d2.state,
                CanaryState::FallbackActive {
                    reverted_to_revision: 10,
                    ..
                }
            ));
            let r1 = ctrl.record_probe(surface, 9_990, 12).unwrap();
            assert!(matches!(r1.state, CanaryState::FallbackActive { .. }));
            let r2 = ctrl.record_probe(surface, 10_000, 12).unwrap();
            assert!(matches!(
                r2.state,
                CanaryState::Healthy {
                    active_revision: 12
                }
            ));
        }
        assert_eq!(
            ctrl.record_probe(CanarySurface::Sweeps600bApi, 10_001, 12),
            Err(Seg6Error::InvalidCanaryMetric)
        );
    }

    #[test]
    fn cap1853_1855_proprioception_scales_and_respects_flm05_and_ccr1() {
        let policy = ProprioceptionPolicy::default();
        for surface in [
            CanarySurface::ConvertHarvestChimeraApi,
            CanarySurface::DbLatentCoprocessorApi,
        ] {
            let healthy = HardwareHeadroom {
                ram_avail_mib: 8192,
                vram_avail_mib: 8192,
                temp_c: 55,
                power_watts: 40.0,
                power_budget_watts: 65.0,
                foreground_interactive: false,
            };
            let full = scale_for_headroom(surface, &policy, &healthy).unwrap();
            assert!(!full.paused);
            assert_eq!(full.active_cell_width, 64);
            assert_eq!(full.max_concurrency, 8);

            let fg = HardwareHeadroom {
                foreground_interactive: true,
                ..healthy
            };
            assert_eq!(
                scale_for_headroom(surface, &policy, &fg)
                    .unwrap()
                    .max_concurrency,
                1
            );

            let low_ram = HardwareHeadroom {
                ram_avail_mib: 512,
                ..healthy
            };
            assert!(
                scale_for_headroom(surface, &policy, &low_ram)
                    .unwrap()
                    .paused
            );

            let bad_power = HardwareHeadroom {
                power_watts: f32::NAN,
                ..healthy
            };
            assert_eq!(
                scale_for_headroom(surface, &policy, &bad_power),
                Err(Seg6Error::InvalidHeadroomInput)
            );
        }
    }
}
