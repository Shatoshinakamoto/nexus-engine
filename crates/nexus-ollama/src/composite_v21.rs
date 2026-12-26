// =============================================================================
// File: crates/nexus-ollama/src/composite_v21.rs
// Security: NIST SP 800-53 SI-7 / SI-10, OWASP ASVS L2, FIPS 186-5, CWE-22, CWE-347, CWE-436.
// Purpose: Universal Multi-Modal `.nxm` v2.1 Composite Container & Content-
//          Addressed Component Store (`docs/specs/unx-composite-container-v2-1.md`,
//          `registry/schemas/unx-container-directory.schema.json`, `UNX-P2`:
//          `UNX-CON-02`..`14`, `UNX-CMP-01`..`08`, `UNX-SEC-03`..`05`).
//          Implements:
//          - Dual 128-byte Page 0 Extension Locator Slots (`NXM21LOC`, odd/even
//            generation ping-pong at `512..640` and `1024..1152`),
//          - Identity vs physical-location directory split (`identity_root_sha256`
//            invariant across `relink` and `compact`, `UNX-CON-16`),
//          - Strict non-overlapping `4096`-aligned extent table (`UNX-SR-01`),
//          - Anti-polyglot ZIP EOCD 65,536-byte tail guard & HDF5 `512 * 2^k`
//            superblock offset guard (`UNX-CON-02`, `UNX-SR-02`),
//          - Legacy downgrade detection via `SEG 0` `"nxm_profile": "2.1-composite"`
//            (`UNX-SR-07`),
//          - Content-addressed `ComponentStore` (`sha256/<hh>/<sha256>`) with
//            exclusive sibling temp + `sync_all` + atomic rename (`UNX-SR-14`)
//            and anti-rollback high-water-mark ledger (`UNX-SEC-05`),
//          - FIPS 186-5 ECDSA P-256 signature envelopes (`UNX-SEC-04`),
//          - `create_composite`, `open_composite`, `verify_composite`,
//            `add_component`, `remove_component`, `relink_composite`,
//            `compact_composite`, `rollback_composite`, `replace_component`,
//            `unpack_composite`, the `UNX-CMP-04` one-step imports, and the
//            `UNX-CMP-07` verified resumable downloads.
// Inputs:  Component blobs/files, approved external roots, optional P-256 keys.
// Outputs: Verified `.nxm` v2.1 container files and `OpenedComposite` descriptors.
// Trust boundary: Untrusted `.nxm` v2.1 container files, untrusted linked paths,
//                 and untrusted signature envelopes.
// Security controls:
//   - UNX-SR-01 / CWE-125 / CWE-190: Checked arithmetic + sorted pairwise
//     disjointness across all 8 legacy segments, packed blobs, directory, and
//     signature extents.
//   - UNX-SR-02 / UNX-CON-02: Eliminates ZIP EOCD tail polyglots and HDF5
//     `512 * 2^k` superblock polyglots.
//   - UNX-SR-07: Refuses corrupted locators and detects stripped-locator
//     downgrades via `SEG 0` `"nxm_profile": "2.1-composite"`.
//   - UNX-CON-12: Refuses any v2.1 container with `encrypted_segments_mask != 0`.
//   - UNX-SEC-02 / CWE-22: Confines linked component paths to approved roots
//     with canonicalized no-symlink-escape checks.
//   - UNX-SEC-04 / UNX-SEC-05: FIPS 186-5 ECDSA P-256 verification + monotonic
//     `high_water_marks.json` anti-rollback enforcement.
// Dependencies: `crate::crypto_p256_jcs`, `crate::universal`, `sha2`, `hex`,
//               `serde`, `serde_json`, `std::fs`, `std::io`.
// =============================================================================

use crate::crypto_p256_jcs::{
    build_composite_signature_message, hash_blob_and_rfc6962_tree, p256_ecdsa_sign_sha256,
    p256_ecdsa_verify_sha256, p256_public_key_from_private, parse_strict_jcs_bytes, to_jcs_bytes,
};
use crate::error::{fmt_err, Error, Result};
use crate::safetensors_nx::NXM_V2_MAGIC;
use crate::universal::compute_nxm_segments_root;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

/// Page alignment for all `.nxm` v2.1 extents (`4096` bytes).
pub const PAGE_SIZE: u64 = 4096;
/// Magic bytes for a Page 0 Extension Locator Slot (`NXM21LOC`).
pub const LOCATOR_MAGIC: &[u8; 8] = b"NXM21LOC";
/// Locator slot byte ranges in Page 0 (`UNX-CON-02`).
pub const SLOT_A_OFFSET: usize = 512;
pub const SLOT_B_OFFSET: usize = 1024;
pub const SLOT_BYTE_LEN: usize = 128;
/// Hard ceiling on `.nxm` v2.1 directory byte length (`16 MiB`, `UNX-CON-02`).
pub const MAX_DIRECTORY_BYTES: u64 = 16 * 1024 * 1024;
/// Hard ceiling on `.nxm` v2.1 signature envelope byte length (`64 KiB`).
pub const MAX_SIGNATURE_BYTES: u64 = 65_536;
/// Default RFC 6962 Merkle chunk size (`4 MiB`).
pub const DEFAULT_CHUNK_SIZE_BYTES: u32 = 4_194_304;

/// Locator slot flag bits (`docs/specs/unx-composite-container-v2-1.md` §2.2).
pub const LOCATOR_FLAG_HAS_SIGNATURE: u16 = 1 << 0;
pub const LOCATOR_FLAG_HAS_PACKED_BLOBS: u16 = 1 << 1;
pub const LOCATOR_FLAG_HAS_PARITY: u16 = 1 << 2;

const HDF5_MAGIC: &[u8; 8] = b"\x89HDF\r\n\x1a\n";
const ZIP_EOCD_MAGIC: &[u8; 4] = b"PK\x05\x06";
const ZIP_EOCD64_MAGIC: &[u8; 4] = b"PK\x06\x06";
const ZIP_TAIL_WINDOW: usize = 65_557;
const ZIP_TAIL_GUARD_BYTES: usize = 65_536;

// =============================================================================
// 1. Page 0 Extension Locator Slot (`128` bytes)
// =============================================================================

/// Parsed 128-byte `.nxm` v2.1 Page 0 Extension Locator Slot (`NXM21LOC`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionLocatorSlot {
    pub minor_version: u16,
    pub flags: u16,
    pub generation: u64,
    pub directory_offset: u64,
    pub directory_len: u64,
    pub directory_sha256: [u8; 32],
    pub signature_offset: u64,
    pub signature_len: u64,
    pub logical_eof: u64,
    pub slot_sha256: [u8; 32],
}

impl ExtensionLocatorSlot {
    pub fn compute_slot_sha256(prefix_96: &[u8; 96]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"nxm-locator-v1:");
        h.update(prefix_96);
        h.finalize().into()
    }

    pub fn encode(&self) -> [u8; SLOT_BYTE_LEN] {
        let mut buf = [0u8; SLOT_BYTE_LEN];
        buf[0..8].copy_from_slice(LOCATOR_MAGIC);
        buf[8..10].copy_from_slice(&self.minor_version.to_le_bytes());
        buf[10..12].copy_from_slice(&self.flags.to_le_bytes());
        buf[12..16].copy_from_slice(&0u32.to_le_bytes());
        buf[16..24].copy_from_slice(&self.generation.to_le_bytes());
        buf[24..32].copy_from_slice(&self.directory_offset.to_le_bytes());
        buf[32..40].copy_from_slice(&self.directory_len.to_le_bytes());
        buf[40..72].copy_from_slice(&self.directory_sha256);
        buf[72..80].copy_from_slice(&self.signature_offset.to_le_bytes());
        buf[80..88].copy_from_slice(&self.signature_len.to_le_bytes());
        buf[88..96].copy_from_slice(&self.logical_eof.to_le_bytes());
        let prefix: &[u8; 96] = buf[0..96].try_into().unwrap();
        let digest = Self::compute_slot_sha256(prefix);
        buf[96..128].copy_from_slice(&digest);
        buf
    }

    /// Parses and validates a 128-byte locator slot against `file_len`.
    /// Returns `Ok(None)` if all 128 bytes are zero (unused slot).
    pub fn decode(raw: &[u8; SLOT_BYTE_LEN], file_len: u64) -> Result<Option<Self>> {
        if raw.iter().all(|&b| b == 0) {
            return Ok(None);
        }
        if &raw[0..8] != LOCATOR_MAGIC {
            return fmt_err("non-zero locator slot missing NXM21LOC magic");
        }
        let prefix: &[u8; 96] = raw[0..96].try_into().unwrap();
        let expected_sha = Self::compute_slot_sha256(prefix);
        let slot_sha256: [u8; 32] = raw[96..128].try_into().unwrap();
        if slot_sha256 != expected_sha {
            return fmt_err("locator slot_sha256 checksum mismatch");
        }

        let minor_version = u16::from_le_bytes(raw[8..10].try_into().unwrap());
        if minor_version != 1 {
            return fmt_err(format!(
                "unsupported NXM21LOC minor_version {minor_version}"
            ));
        }
        let flags = u16::from_le_bytes(raw[10..12].try_into().unwrap());
        if (flags & !0b111) != 0 {
            return fmt_err(format!("unknown NXM21LOC flags 0x{flags:04x}"));
        }
        let reserved = u32::from_le_bytes(raw[12..16].try_into().unwrap());
        if reserved != 0 {
            return fmt_err("non-zero reserved field in NXM21LOC");
        }
        let generation = u64::from_le_bytes(raw[16..24].try_into().unwrap());
        if generation == 0 {
            return fmt_err("NXM21LOC generation must be >= 1");
        }
        let directory_offset = u64::from_le_bytes(raw[24..32].try_into().unwrap());
        let directory_len = u64::from_le_bytes(raw[32..40].try_into().unwrap());
        let directory_sha256: [u8; 32] = raw[40..72].try_into().unwrap();
        let signature_offset = u64::from_le_bytes(raw[72..80].try_into().unwrap());
        let signature_len = u64::from_le_bytes(raw[80..88].try_into().unwrap());
        let logical_eof = u64::from_le_bytes(raw[88..96].try_into().unwrap());

        if logical_eof < PAGE_SIZE || logical_eof % PAGE_SIZE != 0 || logical_eof > file_len {
            return fmt_err(format!(
                "invalid logical_eof {logical_eof} for file_len {file_len}"
            ));
        }
        if directory_offset < PAGE_SIZE
            || directory_offset % PAGE_SIZE != 0
            || directory_len == 0
            || directory_len > MAX_DIRECTORY_BYTES
        {
            return fmt_err("invalid directory_offset or directory_len in NXM21LOC");
        }
        let dir_end = directory_offset
            .checked_add(directory_len)
            .ok_or_else(|| Error::Format("directory extent overflow".into()))?;
        if dir_end > logical_eof {
            return fmt_err("directory extent exceeds logical_eof");
        }

        if signature_len > 0 || (flags & LOCATOR_FLAG_HAS_SIGNATURE) != 0 {
            if signature_offset < PAGE_SIZE
                || signature_offset % PAGE_SIZE != 0
                || signature_len == 0
                || signature_len > MAX_SIGNATURE_BYTES
            {
                return fmt_err("invalid signature extent in NXM21LOC");
            }
            let sig_end = signature_offset
                .checked_add(signature_len)
                .ok_or_else(|| Error::Format("signature extent overflow".into()))?;
            if sig_end > logical_eof {
                return fmt_err("signature extent exceeds logical_eof");
            }
        } else if signature_offset != 0 {
            return fmt_err("signature_offset must be 0 when signature_len is 0");
        }

        Ok(Some(Self {
            minor_version,
            flags,
            generation,
            directory_offset,
            directory_len,
            directory_sha256,
            signature_offset,
            signature_len,
            logical_eof,
            slot_sha256,
        }))
    }
}

// =============================================================================
// 2. Schema-Conformant Extension Directory (`unx-container-directory.schema.json`)
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryProfile {
    pub version: String,
    pub min_reader_version: String,
    pub file_uuid: String,
    pub generation: String,
    pub features: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyDigests {
    pub encrypted_segments_mask: u8,
    pub segment_sha256: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileSetMember {
    /// Folder-preserving member path for linked sets (`onnx/model.onnx.data`);
    /// the file name for packed sets.
    pub rel_name: String,
    pub byte_len: String,
    pub sha256: String,
    /// Absolute container offset of this member's bytes in packed mode
    /// (`UNX-CON-14`); `None` in linked mode and until layout assigns it.
    /// Skipped when absent so older identity roots are unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobIdentity {
    pub sha256: String,
    pub byte_len: String,
    pub chunk_size_bytes: u32,
    pub chunk_tree_root_sha256: String,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub members: Option<Vec<FileSetMember>>,
}

/// Logical tensor-prefix sub-view into a shared blob (`UNX-CON-06`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewSpec {
    pub tensor_prefixes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strip_prefix: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompositeComponent {
    pub id: String,
    pub name: String,
    pub role: String,
    pub format: String,
    pub blob_sha256: String,
    #[serde(default)]
    pub required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub view: Option<ViewSpec>,
    #[serde(default)]
    pub props: BTreeMap<String, serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag_record: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompositeBinding {
    pub from_component: String,
    pub to_component: String,
    pub contract: String,
    #[serde(default)]
    pub verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompositePipeline {
    pub id: String,
    pub capability: String,
    pub stages: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompositeDefaults {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub composite: Option<BTreeMap<String, serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub per_component: Option<BTreeMap<String, BTreeMap<String, serde_json::Value>>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentLicense {
    pub component_id: String,
    pub spdx_or_family: String,
    pub flags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryIdentity {
    pub legacy_digests: LegacyDigests,
    pub blobs: Vec<BlobIdentity>,
    pub components: Vec<CompositeComponent>,
    pub bindings: Vec<CompositeBinding>,
    pub pipelines: Vec<CompositePipeline>,
    pub tag_record: serde_json::Value,
    pub defaults: CompositeDefaults,
    pub licenses: Vec<ComponentLicense>,
    pub productions: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyExtent {
    pub offset: String,
    pub byte_len: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobLocation {
    pub sha256: String,
    /// `"linked"` | `"packed"` | `"native-legacy-seg2"`
    pub storage_mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub byte_len: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_alias: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rel_path_hint: Option<String>,
    /// Optional parity section for this packed blob (`UNX-CON-11`): absolute
    /// container offset of the parity bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parity_offset: Option<String>,
    /// Optional parity section length in bytes (`UNX-CON-11`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parity_len: Option<String>,
    /// Data chunks per XOR stripe (`UNX-CON-11`); one damaged chunk per
    /// stripe is repairable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stripe_chunks: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryLocation {
    pub legacy_extents: Vec<LegacyExtent>,
    pub blob_locations: Vec<BlobLocation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub generation: String,
    pub action: String,
    pub summary: String,
    pub identity_root_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prev_directory_offset: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prev_directory_len: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prev_directory_sha256: Option<String>,
    /// What this generation changed in the capability surface, re-derived
    /// from the identity tables (`UNX-DET-08`). `None` on directories written
    /// before the field existed; skipped in JSON so old records are
    /// byte-identical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability_diff: Option<CapabilityDiff>,
    /// The composite licence union after this generation (`UNX-CMP-06`):
    /// the most-restrictive-wins summary plus every flag, stamped on every
    /// ledger entry so the ledger itself displays the aggregate.
    /// `None` on directories written before the field existed; skipped in
    /// JSON so old records are byte-identical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_aggregate: Option<LicenseAggregate>,
}

/// The capability-surface change one generation makes (`UNX-DET-08`): summary
/// lines added or removed, each derived from the identity tables (components,
/// bindings, pipelines), sorted and display-safe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityDiff {
    /// Summary lines present after the change and not before.
    pub added: Vec<String>,
    /// Summary lines present before the change and not after.
    pub removed: Vec<String>,
}

/// Derives the display-safe capability summary of an identity: one line per
/// component, binding and pipeline (`UNX-DET-08`), sorted so diffs are stable.
pub fn derive_capability_summary(identity: &DirectoryIdentity) -> Vec<String> {
    let mut lines = Vec::new();
    for c in &identity.components {
        lines.push(format!(
            "component:{}:{}{}",
            c.id,
            c.role,
            if c.required { "" } else { ":optional" }
        ));
    }
    for b in &identity.bindings {
        lines.push(format!(
            "binding:{}->{}:{}",
            b.from_component, b.to_component, b.contract
        ));
    }
    for p in &identity.pipelines {
        lines.push(format!(
            "pipeline:{}:{}:{}",
            p.id,
            p.capability,
            p.stages.join(",")
        ));
    }
    lines.sort();
    lines
}

/// Diffs two identities' capability summaries (`UNX-DET-08`).
pub fn capability_diff(old: &DirectoryIdentity, new: &DirectoryIdentity) -> CapabilityDiff {
    let before: BTreeSet<String> = derive_capability_summary(old).into_iter().collect();
    let after: BTreeSet<String> = derive_capability_summary(new).into_iter().collect();
    CapabilityDiff {
        added: after.difference(&before).cloned().collect(),
        removed: before.difference(&after).cloned().collect(),
    }
}

/// An identity with empty tables, used as the `before` side of the create
/// generation's capability diff (`UNX-DET-08`).
pub fn empty_directory_identity() -> DirectoryIdentity {
    DirectoryIdentity {
        legacy_digests: LegacyDigests {
            encrypted_segments_mask: 0,
            segment_sha256: Vec::new(),
        },
        blobs: Vec::new(),
        components: Vec::new(),
        bindings: Vec::new(),
        pipelines: Vec::new(),
        tag_record: serde_json::json!({}),
        defaults: CompositeDefaults::default(),
        licenses: Vec::new(),
        productions: Vec::new(),
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryLedger {
    pub entries: Vec<LedgerEntry>,
}

/// Top-level `.nxm` v2.1 Extension Directory matching `unx-container-directory.schema.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NxmV21Directory {
    pub profile: DirectoryProfile,
    pub identity: DirectoryIdentity,
    pub location: DirectoryLocation,
    pub identity_root_sha256: String,
    pub ledger: DirectoryLedger,
}

impl NxmV21Directory {
    /// Computes `SHA-256("nxm-identity-v2.1:" || JCS(identity))` (`UNX-CON-16`).
    pub fn compute_identity_root_bytes(identity: &DirectoryIdentity) -> Result<[u8; 32]> {
        let id_val = serde_json::to_value(identity)?;
        let jcs = to_jcs_bytes(&id_val)?;
        let mut h = Sha256::new();
        h.update(b"nxm-identity-v2.1:");
        h.update(&jcs);
        Ok(h.finalize().into())
    }

    pub fn refresh_identity_root(&mut self) -> Result<[u8; 32]> {
        let digest = Self::compute_identity_root_bytes(&self.identity)?;
        self.identity_root_sha256 = hex::encode(digest);
        Ok(digest)
    }

    pub fn to_canonical_jcs_bytes(&self) -> Result<Vec<u8>> {
        let val = serde_json::to_value(self)?;
        to_jcs_bytes(&val)
    }
}

/// Signature envelope stored in a `.nxm` v2.1 Signature Block (`UNX-SEC-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureEnvelope {
    pub version: String,
    pub algorithm: String,
    pub signer_id: String,
    pub public_key_sec1_hex: String,
    pub file_uuid: String,
    pub generation: String,
    pub identity_root_sha256: String,
    pub signature_rs_hex: String,
}

impl SignatureEnvelope {
    pub fn sign_p256(
        priv_be32: &[u8; 32],
        signer_id: &str,
        file_uuid: &str,
        generation: u64,
        identity_root: &[u8; 32],
    ) -> Result<Self> {
        let pubkey = p256_public_key_from_private(priv_be32)?;
        let msg = build_composite_signature_message(file_uuid, generation, identity_root);
        let sig = p256_ecdsa_sign_sha256(priv_be32, &msg)?;
        Ok(Self {
            version: "1".to_string(),
            algorithm: "ecdsa-p256-sha256".to_string(),
            signer_id: signer_id.to_string(),
            public_key_sec1_hex: hex::encode(pubkey),
            file_uuid: file_uuid.to_string(),
            generation: generation.to_string(),
            identity_root_sha256: hex::encode(identity_root),
            signature_rs_hex: hex::encode(sig),
        })
    }

    pub fn verify_against(
        &self,
        expected_uuid: &str,
        min_generation: u64,
        expected_identity_root: &[u8; 32],
        trusted_pubkeys_hex: Option<&BTreeSet<String>>,
    ) -> Result<()> {
        if self.algorithm != "ecdsa-p256-sha256" {
            return fmt_err(format!(
                "unsupported signature algorithm '{}'",
                self.algorithm
            ));
        }
        if self.file_uuid != expected_uuid {
            return fmt_err("signature file_uuid mismatch");
        }
        let signed_gen: u64 = self
            .generation
            .parse()
            .map_err(|_| Error::Format("invalid generation in SignatureEnvelope".into()))?;
        // Note: `relink` / `compact` bump container locator generation while keeping
        // `identity_root_sha256` identical; verify signed generation >= anti-rollback floor.
        if signed_gen < min_generation {
            return fmt_err(format!(
                "signature generation {signed_gen} below anti-rollback floor {min_generation}"
            ));
        }
        if self.identity_root_sha256 != hex::encode(expected_identity_root) {
            return fmt_err("signature identity_root_sha256 mismatch");
        }
        if let Some(trusted) = trusted_pubkeys_hex {
            if !trusted.contains(&self.public_key_sec1_hex.to_ascii_lowercase()) {
                return fmt_err(format!(
                    "signer '{}' public key is not in trusted keyring",
                    self.signer_id
                ));
            }
        }
        let pub_bytes = hex::decode(&self.public_key_sec1_hex)
            .map_err(|_| Error::Format("invalid hex in public_key_sec1_hex".into()))?;
        let sig_bytes = hex::decode(&self.signature_rs_hex)
            .map_err(|_| Error::Format("invalid hex in signature_rs_hex".into()))?;
        let msg =
            build_composite_signature_message(&self.file_uuid, signed_gen, expected_identity_root);
        if !p256_ecdsa_verify_sha256(&pub_bytes, &msg, &sig_bytes) {
            return fmt_err("FIPS 186-5 ECDSA P-256 signature verification failed");
        }
        Ok(())
    }
}

// =============================================================================
// 3. Content-Addressed Component Store & Anti-Rollback Ledger (`UNX-CMP-01`, `UNX-SEC-05`)
// =============================================================================

/// Content-addressed local component store + approved external roots + anti-rollback ledger.
#[derive(Debug, Clone)]
pub struct ComponentStore {
    store_root: PathBuf,
    approved_roots: BTreeMap<String, PathBuf>,
}

impl ComponentStore {
    /// Reads a blob's leaf sidecar bytes, or refuses when none exists
    /// (`UNX-CON-05`). Blobs ingested after this row automatically get a
    /// sidecar; older blobs must have one persisted explicitly.
    pub fn read_blob_leaves(&self, sha256_hex: &str) -> Result<Vec<u8>> {
        let path = self
            .store_root
            .join("blobs")
            .join("sha256")
            .join(format!("{sha256_hex}.leaves.json"));
        if !path.exists() {
            return fmt_err(format!(
                "no leaf sidecar for blob {sha256_hex}; ranged verification needs one"
            ));
        }
        Ok(fs::read(&path)?)
    }

    /// Persists the leaf digest list for an already-stored blob
    /// (`UNX-CON-05`). The leaves must re-derive the identity's recorded
    /// chunk-tree root before anything is written.
    pub fn persist_blob_leaves(&self, identity: &BlobIdentity, leaves: &[[u8; 32]]) -> Result<()> {
        if hex::encode(crate::crypto_p256_jcs::rfc6962_root_from_leaf_hashes(
            leaves,
        )) != identity.chunk_tree_root_sha256
        {
            return fmt_err(format!(
                "leaves do not re-derive the recorded root for blob {}",
                identity.sha256
            ));
        }
        let file = BlobLeavesFile {
            sha256: identity.sha256.clone(),
            chunk_size_bytes: identity.chunk_size_bytes,
            chunk_tree_root_sha256: identity.chunk_tree_root_sha256.clone(),
            leaves: leaves.iter().map(hex::encode).collect(),
        };
        let dst = self
            .store_root
            .join("blobs")
            .join("sha256")
            .join(format!("{}.leaves.json", identity.sha256));
        let tmp = dst.with_extension(format!("tmp.{}", std::process::id()));
        {
            let mut out = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            out.write_all(&serde_json::to_vec_pretty(&file)?)?;
            out.sync_all()?;
        }
        fs::rename(&tmp, &dst)?;
        Ok(())
    }

    pub fn open(store_root: impl AsRef<Path>) -> Result<Self> {
        let root = store_root.as_ref().to_path_buf();
        fs::create_dir_all(root.join("blobs").join("sha256"))?;
        Ok(Self {
            store_root: root,
            approved_roots: BTreeMap::new(),
        })
    }

    pub fn store_root(&self) -> &Path {
        &self.store_root
    }

    /// Registers an approved external directory under `alias` (`UNX-SEC-02`).
    pub fn register_approved_root(&mut self, alias: &str, dir: impl AsRef<Path>) -> Result<()> {
        if alias.is_empty()
            || alias.len() > 64
            || !alias.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            })
        {
            return fmt_err(format!("invalid root_alias '{alias}'"));
        }
        let canon = fs::canonicalize(dir.as_ref())?;
        if !canon.is_dir() {
            return fmt_err(format!(
                "approved root '{}' is not a directory",
                canon.display()
            ));
        }
        self.approved_roots.insert(alias.to_string(), canon);
        Ok(())
    }

    /// Resolves a confined relative path inside `root_alias`, refusing traversal
    /// or symlink escape (`UNX-SEC-02`, `CWE-22`).
    pub fn resolve_confined_link(&self, root_alias: &str, rel_path: &str) -> Result<PathBuf> {
        let Some(base) = self.approved_roots.get(root_alias) else {
            return fmt_err(format!(
                "unregistered root_alias '{root_alias}' (refusing unapproved external path)"
            ));
        };
        let p = Path::new(rel_path);
        if p.is_absolute() {
            return fmt_err("linked rel_path_hint must be relative");
        }
        for c in p.components() {
            if !matches!(c, Component::Normal(_)) {
                return fmt_err("linked rel_path_hint contains parent '..' or root component");
            }
        }
        let joined = base.join(p);
        let canon = fs::canonicalize(&joined)?;
        // SECURITY (UNX-SEC-02 / CWE-22): Reject symlinks escaping outside `base`.
        if !canon.starts_with(base) {
            return fmt_err("symlink escape outside approved root refused");
        }
        Ok(canon)
    }

    pub fn blob_path(&self, sha256_hex: &str) -> Result<PathBuf> {
        validate_sha256_hex(sha256_hex)?;
        Ok(self
            .store_root
            .join("blobs")
            .join("sha256")
            .join(&sha256_hex[0..2])
            .join(sha256_hex))
    }

    /// Ingests `src_file` into the content-addressed store (deduplicating if
    /// already present) via exclusive sibling temp + `sync_all` + atomic rename
    /// (`UNX-SR-14`), returning a [`BlobIdentity`].
    pub fn ingest_file(&self, src_file: &Path, chunk_size_bytes: u32) -> Result<BlobIdentity> {
        let mut f = File::open(src_file)?;
        let byte_len = f.metadata()?.len();
        let (full_sha, tree_root, leaves) =
            hash_blob_and_rfc6962_tree(&mut f, chunk_size_bytes as usize)?;
        let sha_hex = hex::encode(full_sha);
        let dst = self.blob_path(&sha_hex)?;
        if !dst.exists() {
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            let tmp = dst.with_extension(format!("tmp.{}", std::process::id()));
            {
                let mut src = File::open(src_file)?;
                // DRV-15: the job's drive write guard (floor, slowdown pause, throttle), if it entered one.
                let dir = tmp.parent().map(Path::to_path_buf).unwrap_or_default();
                crate::write_guard::check_scope_floor(&dir, byte_len)?;
                let file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
                let mut out = crate::write_guard::guarded_file(file, &dir);
                let copied = std::io::copy(&mut src, &mut out)
                    .and_then(|_| crate::write_guard::finish_guarded(out))
                    .and_then(|f| f.sync_all());
                if let Err(e) = copied {
                    let _ = fs::remove_file(&tmp);
                    return Err(e.into());
                }
            }
            fs::rename(&tmp, &dst)?;
        }
        let identity = BlobIdentity {
            sha256: sha_hex.clone(),
            byte_len: byte_len.to_string(),
            chunk_size_bytes,
            chunk_tree_root_sha256: hex::encode(tree_root),
            kind: "single-file".to_string(),
            members: None,
        };
        // Persist the leaf sidecar so ranged verification (`UNX-CON-05`) can
        // prove any range later without re-reading the blob. Refusing here
        // keeps every stored blob provable.
        self.persist_blob_leaves(&identity, &leaves)?;
        Ok(identity)
    }

    /// Hashes an in-place file without copying it into the store (used for
    /// zero-duplicate `"linked"` mode, `UNX-CON-03`).
    pub fn describe_linked_file(
        &self,
        root_alias: &str,
        rel_path: &str,
        chunk_size_bytes: u32,
    ) -> Result<(BlobIdentity, BlobLocation)> {
        let canon = self.resolve_confined_link(root_alias, rel_path)?;
        let mut f = File::open(&canon)?;
        let byte_len = f.metadata()?.len();
        let (full_sha, tree_root, _) =
            hash_blob_and_rfc6962_tree(&mut f, chunk_size_bytes as usize)?;
        let sha_hex = hex::encode(full_sha);
        Ok((
            BlobIdentity {
                sha256: sha_hex.clone(),
                byte_len: byte_len.to_string(),
                chunk_size_bytes,
                chunk_tree_root_sha256: hex::encode(tree_root),
                kind: "single-file".to_string(),
                members: None,
            },
            BlobLocation {
                sha256: sha_hex,
                storage_mode: "linked".to_string(),
                offset: None,
                byte_len: Some(byte_len.to_string()),
                root_alias: Some(root_alias.to_string()),
                rel_path_hint: Some(rel_path.to_string()),
                parity_offset: None,
                parity_len: None,
                stripe_chunks: None,
            },
        ))
    }

    /// Ingests several files as one file-set blob (`UNX-CON-14` packed mode):
    /// members are digested individually, then concatenated in canonical
    /// (file-name-sorted) order into a single store blob whose sha256 is the
    /// digest of that concatenation — every existing consumer (verify, prune,
    /// unpack) keeps working unchanged. Duplicate member file names are
    /// refused.
    pub fn ingest_file_set(
        &self,
        files: &[PathBuf],
        chunk_size_bytes: u32,
    ) -> Result<BlobIdentity> {
        if files.is_empty() {
            return fmt_err("file set needs at least one member");
        }
        let mut ordered: Vec<&PathBuf> = files.iter().collect();
        ordered.sort_by(|a, b| {
            let na = a
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let nb = b
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            na.cmp(&nb)
        });
        let mut members: Vec<FileSetMember> = Vec::new();
        let mut seen = BTreeSet::new();
        for f in &ordered {
            let name = f
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if name.is_empty() || name == "." || name == ".." || name.contains('/') {
                return fmt_err(format!("file-set member name '{name}' is not display-safe"));
            }
            if !seen.insert(name.clone()) {
                return fmt_err(format!("duplicate file-set member name '{name}'"));
            }
            let mut file = File::open(f)?;
            let byte_len = file.metadata()?.len();
            let (full_sha, _, _) =
                hash_blob_and_rfc6962_tree(&mut file, chunk_size_bytes as usize)?;
            members.push(FileSetMember {
                rel_name: name,
                byte_len: byte_len.to_string(),
                sha256: hex::encode(full_sha),
                offset: None,
            });
        }
        // Concatenate in canonical member order into the store, hashing as we go.
        let mut hasher = Sha256::new();
        let mut total: u64 = 0;
        let dst_parent = self.store_root.join("blobs").join("sha256");
        fs::create_dir_all(&dst_parent)?;
        let tmp = dst_parent.join(format!(".fileset-tmp.{}", std::process::id()));
        {
            // DRV-15: the job's drive write guard, if it entered one (floor re-checked every 4 GiB).
            crate::write_guard::check_scope_floor(&dst_parent, 0)?;
            let file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            let mut out = crate::write_guard::guarded_file(file, &dst_parent);
            for f in &ordered {
                let mut file = File::open(f)?;
                let mut buf = vec![0u8; 256 * 1024];
                loop {
                    let n = file.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&buf[..n]);
                    out.write_all(&buf[..n])?;
                    total += n as u64;
                }
            }
            crate::write_guard::finish_guarded(out)?.sync_all()?;
        }
        let set_sha = hex::encode(hasher.finalize());
        let dst = self.blob_path(&set_sha)?;
        if !dst.exists() {
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::rename(&tmp, &dst)?;
        } else {
            let _ = fs::remove_file(&tmp);
        }
        // Chunk tree over the concatenated bytes.
        let mut concat = File::open(&dst)?;
        let (_, tree_root, leaves) =
            hash_blob_and_rfc6962_tree(&mut concat, chunk_size_bytes as usize)?;
        let identity = BlobIdentity {
            sha256: set_sha,
            byte_len: total.to_string(),
            chunk_size_bytes,
            chunk_tree_root_sha256: hex::encode(tree_root),
            kind: "file-set".to_string(),
            members: Some(members),
        };
        // Persist the leaf sidecar like any other blob (`UNX-CON-05`).
        self.persist_blob_leaves(&identity, &leaves)?;
        Ok(identity)
    }

    /// Streams the linked members of a file-set blob and returns the digest
    /// of their concatenation (`UNX-CON-14` linked mode). Refuses when a
    /// member file is missing.
    pub fn hash_linked_file_set(
        &self,
        root_alias: &str,
        members: &[FileSetMember],
    ) -> Result<String> {
        let mut hasher = Sha256::new();
        for m in members {
            let canon = self.resolve_confined_link(root_alias, &m.rel_name)?;
            let mut f = File::open(&canon)?;
            let actual_len = f.metadata()?.len();
            let declared: u64 = m.byte_len.parse().map_err(|_| {
                Error::Format(format!(
                    "member '{}' has a non-numeric byte_len",
                    m.rel_name
                ))
            })?;
            if actual_len != declared {
                return fmt_err(format!(
                    "file-set member '{}' is {actual_len} bytes, the directory declares {declared}",
                    m.rel_name
                ));
            }
            let mut buf = vec![0u8; 256 * 1024];
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
        }
        Ok(hex::encode(hasher.finalize()))
    }

    /// Records and enforces monotonic generation high-water marks per `file_uuid`
    /// (`UNX-SEC-05` anti-rollback protection).
    pub fn check_and_record_generation(
        &self,
        file_uuid: &str,
        generation: u64,
        allow_explicit_rollback: bool,
    ) -> Result<()> {
        let hwm_path = self.store_root.join("high_water_marks.json");
        let mut marks: BTreeMap<String, u64> = if hwm_path.is_file() {
            let bytes = fs::read(&hwm_path)?;
            serde_json::from_slice(&bytes).unwrap_or_default()
        } else {
            BTreeMap::new()
        };
        if let Some(&prev_max) = marks.get(file_uuid) {
            if generation < prev_max && !allow_explicit_rollback {
                return fmt_err(format!(
                    "anti-rollback violation for {file_uuid}: generation {generation} < recorded high-water mark {prev_max}"
                ));
            }
        }
        let next = marks.get(file_uuid).copied().unwrap_or(0).max(generation);
        marks.insert(file_uuid.to_string(), next);
        let tmp = hwm_path.with_extension(format!("tmp.{}", std::process::id()));
        {
            let mut f = File::create(&tmp)?;
            f.write_all(&serde_json::to_vec_pretty(&marks)?)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &hwm_path)?;
        Ok(())
    }
}

// =============================================================================
// 4. Composite License Union (`UNX-CMP-06`)
// =============================================================================

/// Computes the composite license union across all component licenses using the
/// pinned `"most-restrictive-wins"` lattice (`UNX-CMP-06`).
pub fn union_component_licenses(licenses: &[ComponentLicense]) -> (String, Vec<String>) {
    if licenses.is_empty() {
        return ("unknown".to_string(), vec!["unknown-license".to_string()]);
    }
    let mut flag_set = BTreeSet::new();
    let mut families = BTreeSet::new();
    for lic in licenses {
        families.insert(lic.spdx_or_family.clone());
        for fl in &lic.flags {
            flag_set.insert(fl.clone());
        }
    }
    // If every component is purely commercial-allowed without non-commercial/unknown,
    // retain commercial-allowed; if ANY component has non-commercial or unknown-license,
    // strip commercial-allowed so restrictive flags always win!
    if flag_set.contains("non-commercial") || flag_set.contains("unknown-license") {
        flag_set.remove("commercial-allowed");
    }
    let summary = if families.len() == 1 {
        families.into_iter().next().unwrap()
    } else {
        format!(
            "composite({})",
            families.into_iter().collect::<Vec<_>>().join(" AND ")
        )
    };
    (summary, flag_set.into_iter().collect())
}

/// The composite licence union as recorded on a ledger entry (`UNX-CMP-06`):
/// the strictest-wins summary expression and the full flag set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicenseAggregate {
    /// The union summary: the single family, or `composite(a AND b ..)`.
    pub summary: String,
    /// Every flag in the union, sorted; restrictive flags always win.
    pub flags: Vec<String>,
}

/// Derives the ledger's licence aggregate from an identity's component
/// licences (`UNX-CMP-06`). An identity without licences reports
/// `unknown` / `unknown-license`, never an empty silent aggregate.
pub fn license_aggregate_of(identity: &DirectoryIdentity) -> LicenseAggregate {
    let (summary, flags) = union_component_licenses(&identity.licenses);
    LicenseAggregate { summary, flags }
}

// =============================================================================
// 4b. Runtime licence manifest (D31 / UNX-CMP-12, NIST AC-3/CM-7, CWE-863/CWE-20)
// =============================================================================

/// Maximum runtime-manifest units emitted from one composite. Bounds evaluation
/// and serialisation work (CWE-770). A composite above this is refused/fail-closed
/// by the existing MAX_COMPONENTS cap, but the manifest stays independently bounded.
pub const MAX_RUNTIME_LICENSE_MANIFEST_UNITS: usize = 256;

/// One runtime-loadable unit's licence record. This is the NEXUS-owned manifest
/// entry that gateways route on (D31): it carries only bounded, non-secret
/// metadata (id/scope/source/declared licence) and never prompt, secret, or file
/// content (NIST AU-2/AU-3, CWE-532).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeLicenseManifestUnit {
    /// Stable component/unit id (bounded by composite validation).
    pub id: String,
    /// Declared SPDX/family expression kept whole as evidence (never rewritten).
    pub declared: String,
    /// Evidence/source class (`nexus-component`, `weight-metadata`, `umd`, `none`).
    /// Unsigned/raw metadata is never upgraded to a stronger class (CWE-345).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
    /// Runtime scope/kind: `model`, `adapter`, `dataset`, `index`,
    /// `merged-component`, or `pool-member`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub scope: String,
    /// Registry-mapped flags for the declared licence (may be empty for unknown).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flags: Vec<String>,
}

/// Bounded runtime licence manifest for one opened composite (D31).
/// Routing/selection is a conjunction: the model/aggregate must be acceptable AND
/// every manifest unit must be acceptable for the requested use. An unknown
/// required unit fails closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeLicenseManifest {
    /// Per-loadable-unit records in component order.
    pub units: Vec<RuntimeLicenseManifestUnit>,
    /// Most-restrictive aggregate across all component licences (UNX-CMP-06).
    pub aggregate: LicenseAggregate,
    /// False when construction had to fail closed (oversize/invalid); callers
    /// must treat incomplete manifests as not routable (CWE-863).
    pub complete: bool,
}

/// Maps a composite component role to the D31 runtime scope. Unknown roles map
/// to `model` only when they are the backbone-like default is wrong; instead we
/// return an empty scope so the gateway labels it generically and policy still
/// evaluates the licence record. Roles are validated on write; unknown roles are
/// read-findings (AG-03) but their licence record must still be carried.
pub fn runtime_scope_for_role(role: &str) -> &'static str {
    match role {
        "backbone" | "draft" | "mm-projector" | "tokenizer" => "model",
        "adapter" => "adapter",
        "data" => "dataset",
        _ => "",
    }
}

/// Builds a bounded runtime licence manifest from a composite identity.
///
/// SECURITY: fail-closed. Missing/unknown licence records are emitted as explicit
/// unknown units (never dropped). An oversize component set yields an incomplete
/// manifest so routing cannot treat it as fully evaluated (CWE-770/CWE-863).
pub fn runtime_license_manifest(identity: &DirectoryIdentity) -> RuntimeLicenseManifest {
    let aggregate = license_aggregate_of(identity);
    if identity.components.len() > MAX_RUNTIME_LICENSE_MANIFEST_UNITS {
        // SECURITY (CWE-770/CWE-863): fail closed. An oversize manifest cannot be
        // fully evaluated, so emit one explicit unknown unit that forces the
        // gateway conjunction to refuse rather than routing on a partial view.
        return RuntimeLicenseManifest {
            units: vec![RuntimeLicenseManifestUnit {
                id: "__manifest__".to_string(),
                declared: "unknown".to_string(),
                source: "none".to_string(),
                scope: String::new(),
                flags: vec!["unknown-license".to_string()],
            }],
            aggregate,
            complete: false,
        };
    }
    let mut units = Vec::with_capacity(identity.components.len());
    for comp in &identity.components {
        let lic = identity.licenses.iter().find(|l| l.component_id == comp.id);
        // SECURITY (D31/UNX-SR-22): an embedded component licence expression
        // is NEVER rewritten by this emitter — the raw string stays as evidence
        // exactly as the composite recorded it (no laundering of a merged part).
        let (declared, source, flags) = match lic {
            Some(l) => {
                let declared = if l.spdx_or_family.trim().is_empty() {
                    "unknown".to_string()
                } else {
                    l.spdx_or_family.clone()
                };
                // Evidence class: a per-component record carried by the composite is a
                // nexus-component record; empty/absent means no evidence.
                let source = "nexus-component".to_string();
                let mut flags = l.flags.clone();
                // Flags are carried as recorded; the gateway resolves the declared
                // expression against the authoritative registry for the routing
                // decision (fail-closed on unknown). Do not invent permissive flags.
                flags.sort();
                flags.dedup();
                (declared, source, flags)
            }
            None => (
                "unknown".to_string(),
                "none".to_string(),
                vec!["unknown-license".to_string()],
            ),
        };
        units.push(RuntimeLicenseManifestUnit {
            id: comp.id.clone(),
            declared,
            source,
            scope: runtime_scope_for_role(&comp.role).to_string(),
            flags,
        });
    }
    RuntimeLicenseManifest {
        units,
        aggregate,
        complete: true,
    }
}

// =============================================================================

#[cfg(test)]
mod runtime_license_manifest_tests {
    use super::*;

    fn empty_identity() -> DirectoryIdentity {
        DirectoryIdentity {
            legacy_digests: LegacyDigests {
                encrypted_segments_mask: 0,
                segment_sha256: vec![],
            },
            blobs: vec![],
            components: vec![],
            bindings: vec![],
            pipelines: vec![],
            tag_record: serde_json::json!({}),
            defaults: CompositeDefaults {
                composite: None,
                per_component: None,
            },
            licenses: vec![],
            productions: vec![],
        }
    }

    fn comp(id: &str, role: &str) -> CompositeComponent {
        CompositeComponent {
            id: id.into(),
            name: id.into(),
            role: role.into(),
            format: "gguf".into(),
            blob_sha256: "0".repeat(64),
            required: true,
            view: None,
            props: BTreeMap::new(),
            tag_record: None,
        }
    }

    #[test]
    fn unknown_unit_fails_closed() {
        // SECURITY (D31, CWE-863): a component with no recorded licence must be
        // represented as an explicit unknown unit, never dropped from the manifest.
        let mut identity = empty_identity();
        identity.components.push(comp("backbone", "backbone"));
        let m = runtime_license_manifest(&identity);
        assert!(m.complete);
        assert_eq!(m.units.len(), 1);
        assert_eq!(m.units[0].id, "backbone");
        assert_eq!(m.units[0].declared, "unknown");
        assert_eq!(m.units[0].source, "none");
        assert_eq!(m.units[0].scope, "model");
        assert!(m.units[0].flags.iter().any(|f| f == "unknown-license"));
        assert!(m.aggregate.flags.iter().any(|f| f == "unknown-license"));
    }

    #[test]
    fn merged_restricted_unit_laundering_prevented() {
        // SECURITY (D31/UNX-CMP-12): a restrictive/NC component must not be
        // laundered by a permissive sibling; the aggregate strips commercial-allowed.
        let mut identity = empty_identity();
        identity.licenses = vec![
            ComponentLicense {
                component_id: "model".into(),
                spdx_or_family: "Apache-2.0".into(),
                flags: vec!["permissive".into(), "commercial-allowed".into()],
            },
            ComponentLicense {
                component_id: "merged".into(),
                spdx_or_family: "CC-BY-NC-4.0".into(),
                flags: vec!["non-commercial".into()],
            },
        ];
        let m = runtime_license_manifest(&identity);
        assert!(m.complete);
        assert!(m.aggregate.flags.iter().any(|f| f == "non-commercial"));
        assert!(!m.aggregate.flags.iter().any(|f| f == "commercial-allowed"));
    }

    #[test]
    fn oversize_manifest_fails_closed() {
        // SECURITY (CWE-770/CWE-863): a manifest larger than the bound is not
        // evaluated in full; it must fail closed with an explicit unknown unit.
        let mut identity = empty_identity();
        for i in 0..(MAX_RUNTIME_LICENSE_MANIFEST_UNITS + 1) {
            identity.components.push(comp(&format!("c{i}"), "backbone"));
        }
        let m = runtime_license_manifest(&identity);
        assert!(!m.complete);
        assert_eq!(m.units.len(), 1);
        assert_eq!(m.units[0].declared, "unknown");
        assert!(m.units[0].flags.iter().any(|f| f == "unknown-license"));
    }

    #[test]
    fn manifest_records_scope_and_declared_licence() {
        // SECURITY (D31): manifest units carry id/scope/source/declared licence so the
        // gateway can make a per-unit conjunction decision; no content is carried.
        let mut identity = empty_identity();
        identity.components.push(comp("adapter-a", "adapter"));
        identity.licenses.push(ComponentLicense {
            component_id: "adapter-a".into(),
            spdx_or_family: "MIT".into(),
            flags: vec!["permissive".into(), "commercial-allowed".into()],
        });
        let m = runtime_license_manifest(&identity);
        assert!(m.complete);
        assert_eq!(m.units.len(), 1);
        assert_eq!(m.units[0].scope, "adapter");
        assert_eq!(m.units[0].declared, "MIT");
        assert_eq!(m.units[0].source, "nexus-component");
        assert!(m.units[0].flags.iter().any(|f| f == "permissive"));
    }

    #[test]
    fn replacement_without_licence_becomes_unknown_not_laundered() {
        // SECURITY (D31, CWE-863): removing/replacing a component's licence record must
        // not preserve the old permissive claim; a component present with no record is an
        // explicit unknown unit (fail-closed) so merge/replace cannot launder.
        let mut identity = empty_identity();
        identity.components.push(comp("backbone", "backbone"));
        identity.licenses.push(ComponentLicense {
            component_id: "backbone".into(),
            spdx_or_family: "Apache-2.0".into(),
            flags: vec!["permissive".into(), "commercial-allowed".into()],
        });
        // Simulate replace/remove path effect: component remains, licence record removed.
        identity.licenses.clear();
        let m = runtime_license_manifest(&identity);
        assert!(m.complete);
        assert_eq!(m.units[0].declared, "unknown");
        assert!(m.units[0].flags.iter().any(|f| f == "unknown-license"));
        assert!(m.aggregate.flags.iter().any(|f| f == "unknown-license"));
        assert!(!m.aggregate.flags.iter().any(|f| f == "commercial-allowed"));
    }

    #[test]
    fn restrictive_added_component_blocks_aggregate() {
        // SECURITY (D31/UNX-CMP-12): adding a restrictive component to a permissive
        // composite must make the aggregate refuse commercial routing (AND/conjunction).
        let mut identity = empty_identity();
        identity.components.push(comp("model", "backbone"));
        identity.components.push(comp("ds", "data"));
        identity.licenses.push(ComponentLicense {
            component_id: "model".into(),
            spdx_or_family: "Apache-2.0".into(),
            flags: vec!["permissive".into(), "commercial-allowed".into()],
        });
        // Newly added dataset carries a restrictive licence record.
        identity.licenses.push(ComponentLicense {
            component_id: "ds".into(),
            spdx_or_family: "CC-BY-NC-4.0".into(),
            flags: vec!["non-commercial".into()],
        });
        let m = runtime_license_manifest(&identity);
        assert_eq!(m.units.len(), 2);
        let ds = m.units.iter().find(|u| u.id == "ds").unwrap();
        assert_eq!(ds.scope, "dataset");
        assert_eq!(ds.declared, "CC-BY-NC-4.0");
        assert!(m.aggregate.flags.iter().any(|f| f == "non-commercial"));
        assert!(!m.aggregate.flags.iter().any(|f| f == "commercial-allowed"));
    }
}
// 5. Composite Container Builder, Reader, Verifier, Mutators (`UNX-CON-02`..`14`)
// =============================================================================

/// Input specification for adding a component into a `.nxm` v2.1 composite.
/// Deserializable so the CLI and the API can take component inputs as JSON.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ComponentAddInput {
    pub id: String,
    pub name: String,
    pub role: String,
    pub format: String,
    pub required: bool,
    pub view: Option<ViewSpec>,
    pub props: BTreeMap<String, serde_json::Value>,
    pub tag_record: Option<serde_json::Value>,
    pub license: Option<ComponentLicense>,
    pub source: ComponentSource,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ComponentSource {
    /// Pack bytes directly inside the `.nxm` v2.1 container (`storage_mode = "packed"`).
    PackedFile(PathBuf),
    /// Reference an external file inside an approved root (`storage_mode = "linked"`).
    LinkedFile {
        root_alias: String,
        rel_path: String,
    },
    /// Several external files inside one approved root become ONE component
    /// with a folder-preserving member list (`UNX-CON-14` linked mode): a
    /// sharded `model-0000X.safetensors` pair or an ONNX model with its
    /// external-data sidecar.
    LinkedFileSet {
        root_alias: String,
        rel_paths: Vec<String>,
    },
    /// Several local files packed into the container as ONE component
    /// (`UNX-CON-14` packed mode): members are concatenated in canonical
    /// (name-sorted) order and the set digest is the digest of that
    /// concatenation, so verification and the store machinery stay uniform.
    PackedFileSet(Vec<PathBuf>),
}

/// Verified `.nxm` v2.1 composite handle returned by [`open_composite`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenedComposite {
    pub active_slot: String,
    pub locator: ExtensionLocatorSlot,
    pub directory: NxmV21Directory,
    pub signature: Option<SignatureEnvelope>,
}

#[derive(Debug, Clone, Default)]
pub struct VerifyOptions {
    pub verify_all_blobs: bool,
    pub trusted_pubkeys_hex: Option<BTreeSet<String>>,
    pub require_signature: bool,
    pub allow_explicit_rollback: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompositeVerifyReport {
    pub valid: bool,
    pub file_uuid: String,
    pub generation: u64,
    pub active_slot: String,
    pub identity_root_sha256: String,
    pub directory_sha256: String,
    pub signature_verified: bool,
    pub verified_blobs: usize,
    pub license_summary: String,
    pub license_flags: Vec<String>,
}

/// Closed vocabulary of component roles a `.nxm` v2.1 composite may declare on
/// **write** (`AG-03`, 2026-11-26). `draft` is an assisted-generation companion
/// (a Medusa-style head or a small drafter model shipped beside the backbone);
/// the other roles name the parts the composite pipelines already bind.
/// Unknown roles on **read** do not fail verification (containers written before
/// this vocabulary must keep verifying); they surface as an
/// `unknown-component-role` finding in the verify report instead, so nothing is
/// silently trusted and nothing old silently breaks.
pub const COMPONENT_ROLES: [&str; 6] = [
    "backbone",
    "draft",
    "adapter",
    "mm-projector",
    "tokenizer",
    "data",
];

/// Fails closed on a role outside [`COMPONENT_ROLES`] when writing a component.
pub fn validate_component_role(role: &str) -> Result<()> {
    if COMPONENT_ROLES.contains(&role) {
        Ok(())
    } else {
        fmt_err(format!(
            "unsupported component role '{role}' (allowed: {})",
            COMPONENT_ROLES.join(", ")
        ))
    }
}

/// Informational findings for roles outside the vocabulary, used by the
/// verifier so older containers verify honestly instead of failing.
pub fn component_role_findings(components: &[CompositeComponent]) -> Vec<String> {
    components
        .iter()
        .filter(|c| !COMPONENT_ROLES.contains(&c.role.as_str()))
        .map(|c| format!("unknown-component-role:{}:{}", c.id, c.role))
        .collect()
}

// Creates a brand-new `.nxm` v2.1 composite container (`generation = 1`, `Slot A`).
// ============================================================================
// `UNX-CMP-01`: store garbage collection. Removal of a component never deletes
// a store blob (the bytes stay in the file until compaction, page 05 §6.4);
// pruning is an explicit pass whose live set the caller computes from every
// composite that still exists, so a blob shared between composites survives.
// ============================================================================

/// Report of one store prune pass (`UNX-CMP-01`).
#[derive(Debug, Clone, Serialize)]
pub struct PruneReport {
    /// Digests present in the store but absent from the live set.
    pub candidates: Vec<String>,
    /// Digests actually deleted (empty on a dry run).
    pub deleted: Vec<String>,
    /// Number of digests the caller declared live.
    pub kept: usize,
}

impl ComponentStore {
    /// Deletes store blobs that no live composite references (`UNX-CMP-01`).
    ///
    /// `live_shas` holds every digest the caller's composites still reference.
    /// With `dry_run` the pass only reports; without it, candidate blobs are
    /// removed. A blob shared by two composites is deleted only when neither
    /// is in the live set, and `remove_component` itself never touches the
    /// store, so "removal never deletes a shared blob" holds by construction.
    pub fn prune_unreferenced(
        &self,
        live_shas: &BTreeSet<String>,
        dry_run: bool,
    ) -> Result<PruneReport> {
        let blobs_dir = self.store_root.join("blobs").join("sha256");
        let mut candidates: Vec<String> = Vec::new();
        if blobs_dir.is_dir() {
            for shard in fs::read_dir(&blobs_dir)? {
                let shard = shard?;
                if !shard.file_type()?.is_dir() {
                    continue;
                }
                for blob in fs::read_dir(shard.path())? {
                    let blob = blob?;
                    if !blob.file_type()?.is_file() {
                        continue;
                    }
                    let name = blob.file_name().to_string_lossy().to_string();
                    // Blob files are named by their sha256 hex; sibling temp
                    // files (`*.tmp.<pid>`) are never candidates.
                    if name.len() != 64 || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
                        continue;
                    }
                    if !live_shas.contains(&name) {
                        candidates.push(name);
                    }
                }
            }
        }
        candidates.sort();
        let mut deleted = Vec::new();
        if !dry_run {
            for sha in &candidates {
                fs::remove_file(self.blob_path(sha)?)?;
                deleted.push(sha.clone());
            }
        }
        Ok(PruneReport {
            kept: live_shas.len(),
            candidates,
            deleted,
        })
    }
}

// ============================================================================
// `UNX-CMP-03`: binding and pipeline tables validated against role contracts.
// Page 03 §6: every role has a short contract — what it takes, what it gives,
// and what must match its neighbours. An invalid binding is refused with a
// reason at write time (`create_composite`) and on import (`import_pipelines`).
// ============================================================================

/// What a role takes and gives, for binding validation (`UNX-TAX-03`).
#[derive(Debug, Clone, Copy)]
pub struct RoleContract {
    /// Media the role produces.
    pub gives: &'static [&'static str],
    /// Media the role consumes.
    pub takes: &'static [&'static str],
}

/// Role contracts for the roles composites bind into pipelines (page 03 §6).
/// The `AG-03` write vocabulary (`COMPONENT_ROLES`) gates which roles a
/// composite may declare at all, so only contracts for those six (plus the
/// read-legacy page-03 roles for older containers) are meaningful here; roles
/// outside this table have no contract and are refused on bindings.
pub const ROLE_CONTRACTS: &[(&str, RoleContract)] = &[
    (
        "backbone",
        RoleContract {
            gives: &["text"],
            takes: &["embeddings", "tokens"],
        },
    ),
    (
        "draft",
        RoleContract {
            gives: &["tokens"],
            takes: &["tokens"],
        },
    ),
    (
        "llm",
        RoleContract {
            gives: &["text"],
            takes: &["embeddings", "tokens"],
        },
    ),
    (
        "draft-model",
        RoleContract {
            gives: &["tokens"],
            takes: &["tokens"],
        },
    ),
    (
        "tokenizer",
        RoleContract {
            gives: &["tokens"],
            takes: &["text"],
        },
    ),
    (
        "text-encoder",
        RoleContract {
            gives: &["text-conditioning"],
            takes: &["text"],
        },
    ),
    (
        "embedder",
        RoleContract {
            gives: &["embeddings"],
            takes: &["text", "tokens"],
        },
    ),
    (
        "reranker",
        RoleContract {
            gives: &["text"],
            takes: &["text", "tokens"],
        },
    ),
    (
        "classifier",
        RoleContract {
            gives: &["text"],
            takes: &["text", "tokens"],
        },
    ),
    (
        "vision-encoder",
        RoleContract {
            gives: &["vision-features"],
            takes: &["pixels"],
        },
    ),
    (
        "mm-projector",
        RoleContract {
            gives: &["embeddings"],
            takes: &["vision-features"],
        },
    ),
    (
        "denoiser-unet",
        RoleContract {
            gives: &["latents"],
            takes: &["text-conditioning", "latents"],
        },
    ),
    (
        "denoiser-dit",
        RoleContract {
            gives: &["latents"],
            takes: &["text-conditioning", "latents"],
        },
    ),
    (
        "controlnet",
        RoleContract {
            gives: &["text-conditioning", "latents"],
            takes: &["text-conditioning", "latents"],
        },
    ),
    (
        "ip-adapter",
        RoleContract {
            gives: &["text-conditioning"],
            takes: &["vision-features"],
        },
    ),
    (
        "lora",
        RoleContract {
            gives: &["latents", "text-conditioning"],
            takes: &["latents", "text-conditioning"],
        },
    ),
    (
        "vae",
        RoleContract {
            gives: &["pixels"],
            takes: &["latents"],
        },
    ),
    (
        "vae-tiny",
        RoleContract {
            gives: &["pixels"],
            takes: &["latents"],
        },
    ),
    (
        "upscaler",
        RoleContract {
            gives: &["pixels"],
            takes: &["pixels"],
        },
    ),
    (
        "face-restorer",
        RoleContract {
            gives: &["pixels"],
            takes: &["pixels"],
        },
    ),
    (
        "safety-checker",
        RoleContract {
            gives: &["text"],
            takes: &["pixels"],
        },
    ),
    (
        "scheduler-config",
        RoleContract {
            gives: &["latents"],
            takes: &["latents"],
        },
    ),
    (
        "asr",
        RoleContract {
            gives: &["text"],
            takes: &["audio"],
        },
    ),
    (
        "vocoder",
        RoleContract {
            gives: &["audio"],
            takes: &["mel"],
        },
    ),
    (
        "audio-codec",
        RoleContract {
            gives: &["audio"],
            takes: &["audio"],
        },
    ),
    (
        "tts-acoustic",
        RoleContract {
            gives: &["mel"],
            takes: &["text"],
        },
    ),
    (
        "tts-end-to-end",
        RoleContract {
            gives: &["audio"],
            takes: &["text"],
        },
    ),
    (
        "voice-converter",
        RoleContract {
            gives: &["audio"],
            takes: &["audio"],
        },
    ),
    (
        "audio-encoder",
        RoleContract {
            gives: &["embeddings"],
            takes: &["audio"],
        },
    ),
    (
        "vad",
        RoleContract {
            gives: &["audio"],
            takes: &["audio"],
        },
    ),
    (
        "router",
        RoleContract {
            gives: &["text", "tokens"],
            takes: &["text", "tokens"],
        },
    ),
    // `adapter` doubles as the vision-encoder producer inside the `AG-03`
    // write vocabulary: the write gate refuses page-03 roles like
    // `vision-encoder`, so a writable role must be able to give the medium a
    // `mm-projector` takes (the compose tests bind adapter -> projector).
    (
        "adapter",
        RoleContract {
            gives: &["latents", "text-conditioning", "vision-features"],
            takes: &["latents", "text-conditioning"],
        },
    ),
];

/// Production inputs are never bound into a run pipeline (page 03 §6); they
/// are inputs of a production job and appear in its record.
pub const PRODUCTION_INPUT_ROLES: &[&str] = &[
    "training-set",
    "calibration-set",
    "importance-matrix",
    "production-recipe",
    "optimizer-state",
];

fn role_contract(role: &str) -> Option<&'static RoleContract> {
    ROLE_CONTRACTS
        .iter()
        .find(|(r, _)| *r == role)
        .map(|(_, c)| c)
}

fn is_production_input(role: &str) -> bool {
    PRODUCTION_INPUT_ROLES.contains(&role)
}

/// One binding endpoint pair: `contract` must name a medium the `from` role
/// gives and the `to` role takes (`UNX-CMP-03`).
fn validate_binding(components: &[CompositeComponent], binding: &CompositeBinding) -> Result<()> {
    if binding.contract.trim().is_empty() {
        return fmt_err(format!(
            "binding {} -> {} carries no contract",
            binding.from_component, binding.to_component
        ));
    }
    let find = |id: &str| components.iter().find(|c| c.id == id);
    let Some(from) = find(&binding.from_component) else {
        return fmt_err(format!(
            "binding references unknown component '{}' (the binding is invalid and was refused)",
            binding.from_component
        ));
    };
    let Some(to) = find(&binding.to_component) else {
        return fmt_err(format!(
            "binding references unknown component '{}'",
            binding.to_component
        ));
    };
    for role in [from.role.as_str(), to.role.as_str()] {
        if is_production_input(role) {
            return fmt_err(format!(
                "production-input role '{role}' is never bound into a run pipeline"
            ));
        }
    }
    let Some(from_c) = role_contract(&from.role) else {
        return fmt_err(format!(
            "role '{}' has no contract in the registry; refusing binding {} -> {}",
            from.role, binding.from_component, binding.to_component
        ));
    };
    let Some(to_c) = role_contract(&to.role) else {
        return fmt_err(format!(
            "role '{}' has no contract in the registry; refusing binding {} -> {}",
            to.role, binding.from_component, binding.to_component
        ));
    };
    let contract = binding.contract.trim();
    if !from_c.gives.contains(&contract) {
        return fmt_err(format!(
            "invalid binding {} -> {}: '{}' gives {:?} but the binding contract names '{}'",
            binding.from_component, binding.to_component, from.role, from_c.gives, contract
        ));
    }
    if !to_c.takes.contains(&contract) {
        return fmt_err(format!(
            "invalid binding {} -> {}: '{}' takes {:?} but the binding contract names '{}'",
            binding.from_component, binding.to_component, to.role, to_c.takes, contract
        ));
    }
    Ok(())
}

/// Two pipeline stages connect when one's role gives a medium the next's role
/// takes (`UNX-CMP-03`).
fn stages_connect(from: &CompositeComponent, to: &CompositeComponent) -> Result<()> {
    for role in [from.role.as_str(), to.role.as_str()] {
        if is_production_input(role) {
            return fmt_err(format!(
                "production-input role '{role}' is never bound into a run pipeline"
            ));
        }
    }
    let (Some(a), Some(b)) = (role_contract(&from.role), role_contract(&to.role)) else {
        return fmt_err(format!(
            "pipeline stage '{}' (role '{}') or '{}' (role '{}') has no contract in the registry",
            from.id, from.role, to.id, to.role
        ));
    };
    let connects = a.gives.iter().any(|g| b.takes.contains(g));
    if !connects {
        return fmt_err(format!(
            "pipeline breaks between '{}' ({} gives {:?}) and '{}' ({} takes {:?}): no medium connects them",
            from.id, from.role, a.gives, to.id, to.role, b.takes
        ));
    }
    Ok(())
}

/// Validates the binding and pipeline tables against the role contracts
/// (`UNX-CMP-03`): every endpoint exists, every role either has a contract or
/// is refused, production-input roles never enter a run pipeline, and every
/// binding contract names a medium the endpoints actually exchange.
pub fn validate_composite_tables(
    components: &[CompositeComponent],
    bindings: &[CompositeBinding],
    pipelines: &[CompositePipeline],
) -> Result<()> {
    for binding in bindings {
        validate_binding(components, binding)?;
    }
    for pipeline in pipelines {
        if pipeline.id.trim().is_empty() {
            return fmt_err("a pipeline must carry a non-empty id");
        }
        if pipeline.capability.trim().is_empty() {
            return fmt_err(format!("pipeline '{}' carries no capability", pipeline.id));
        }
        if pipeline.stages.is_empty() {
            return fmt_err(format!("pipeline '{}' has no stages", pipeline.id));
        }
        for stage in &pipeline.stages {
            if !components.iter().any(|c| &c.id == stage) {
                return fmt_err(format!(
                    "pipeline '{}' references unknown component '{}'",
                    pipeline.id, stage
                ));
            }
        }
        for pair in pipeline.stages.windows(2) {
            let from = components.iter().find(|c| c.id == pair[0]).unwrap();
            let to = components.iter().find(|c| c.id == pair[1]).unwrap();
            stages_connect(from, to)?;
        }
    }
    Ok(())
}

// ============================================================================
// `UNX-CMP-10`: prompt-help pipelines as pipeline data. A composite that
// holds the components a pipeline needs OFFERS that pipeline - as real
// pipeline data (the same `CompositePipeline` rows the export/import
// machinery of `UNX-CMP-03`/`UNX-CMP-08` carries), never as prose. One
// that lacks a component does not offer the pipeline that needs it.
// The offered stages are component ids in a chain that passes the same
// `validate_composite_tables` rules the write path enforces.
// ============================================================================

/// The pipeline id of the improve-a-prompt offer.
pub const PROMPT_HELP_IMPROVE: &str = "prompt-help-improve-a-prompt";
/// The pipeline id of the describe-an-image offer.
pub const PROMPT_HELP_DESCRIBE: &str = "prompt-help-describe-an-image";
/// The capability every prompt-help pipeline carries.
pub const PROMPT_HELP_CAPABILITY: &str = "prompt-help";

/// The prompt-help pipelines the composite offers (`UNX-CMP-10`):
///
/// - `prompt-help-improve-a-prompt` - offered when the composite holds a
///   language model (role `llm`); the tokenizer joins the head of the
///   chain when the composite holds one.
/// - `prompt-help-describe-an-image` - offered when the composite holds
///   the vision path: a `vision-encoder` (takes pixels), an
///   `mm-projector` (vision-features to embeddings) and the `llm` that
///   answers with text.
///
/// Every offered pipeline passes [`validate_composite_tables`] against
/// the same components (contract-connected stages, non-empty id,
/// capability and stages), so the offer can be written straight into a
/// composite generation or exported and imported as data.
pub fn offer_prompt_help(components: &[CompositeComponent]) -> Vec<CompositePipeline> {
    let find = |role: &str| {
        components
            .iter()
            .find(|c| c.role == role)
            .map(|c| c.id.clone())
    };
    let llm = find("llm");
    let mut offered = Vec::new();
    if let Some(llm) = llm.clone() {
        let mut stages = Vec::new();
        if let Some(tokenizer) = find("tokenizer") {
            stages.push(tokenizer);
        }
        stages.push(llm);
        offered.push(CompositePipeline {
            id: PROMPT_HELP_IMPROVE.to_string(),
            capability: PROMPT_HELP_CAPABILITY.to_string(),
            stages,
        });
    }
    if let (Some(vision), Some(projector), Some(llm)) =
        (find("vision-encoder"), find("mm-projector"), llm)
    {
        offered.push(CompositePipeline {
            id: PROMPT_HELP_DESCRIBE.to_string(),
            capability: PROMPT_HELP_CAPABILITY.to_string(),
            stages: vec![vision, projector, llm],
        });
    }
    offered
}

/// Why a prompt-help pipeline is not offered, for the honest answer
/// (`UNX-CMP-10`): the composite lacks a component the pipeline needs.
pub fn prompt_help_refusals(components: &[CompositeComponent]) -> Vec<(String, String)> {
    let has = |role: &str| components.iter().any(|c| c.role == role);
    let mut refusals = Vec::new();
    if !has("llm") {
        refusals.push((
            PROMPT_HELP_IMPROVE.to_string(),
            "not-offered:the composite holds no component with role 'llm' (a language model is required)".to_string(),
        ));
    }
    if !has("vision-encoder") || !has("mm-projector") || !has("llm") {
        refusals.push((
            PROMPT_HELP_DESCRIBE.to_string(),
            "not-offered:the composite holds no complete vision path (a 'vision-encoder', an 'mm-projector' and the 'llm' are required)".to_string(),
        ));
    }
    refusals
}

// ============================================================================
// `UNX-CMP-05`: detection of changed linked files and a user acceptance step.
// A swapped file reports `changed` and blocks its capabilities until the user
// records acceptance in the store; the directory still holds the old digest,
// so the acceptance is visible state, never a silent re-trust.
// ============================================================================

/// Status of one linked component against the bytes on disk (`UNX-CMP-05`).
#[derive(Debug, Clone, Serialize)]
pub struct LinkedComponentStatus {
    pub component_id: String,
    /// The digest the (signed) directory records.
    pub expected_sha256: String,
    /// `verified` | `missing` | `changed`.
    pub state: String,
    /// The digest of the bytes actually on disk, when readable.
    pub actual_sha256: Option<String>,
    /// True while a `changed` file has not been accepted (or a required
    /// component is `missing`): nothing loads from it.
    pub capabilities_blocked: bool,
    /// True when the user has accepted the changed bytes in the store.
    pub accepted: bool,
}

impl ComponentStore {
    fn acceptance_path(&self) -> std::path::PathBuf {
        self.store_root.join("accepted_components.json")
    }

    /// Records the user's acceptance of a changed linked file (`UNX-CMP-05`).
    /// Keyed by composite uuid, component id and the *actual* digest, so an
    /// acceptance never covers a later, different change.
    pub fn accept_changed_component(
        &self,
        file_uuid: &str,
        component_id: &str,
        actual_sha256: &str,
    ) -> Result<()> {
        let mut accepted: BTreeMap<String, String> = if self.acceptance_path().is_file() {
            serde_json::from_slice(&fs::read(self.acceptance_path())?).unwrap_or_default()
        } else {
            BTreeMap::new()
        };
        accepted.insert(
            format!("{file_uuid}/{component_id}/{actual_sha256}"),
            format!("accepted generation record, digest {actual_sha256}"),
        );
        let tmp = self
            .acceptance_path()
            .with_extension(format!("tmp.{}", std::process::id()));
        {
            let mut out = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            out.write_all(&serde_json::to_vec_pretty(&accepted)?)?;
            out.sync_all()?;
        }
        fs::rename(&tmp, self.acceptance_path())?;
        Ok(())
    }

    /// Whether a given (uuid, component, digest) change was accepted.
    pub fn is_accepted(&self, file_uuid: &str, component_id: &str, actual_sha256: &str) -> bool {
        if !self.acceptance_path().is_file() {
            return false;
        }
        let accepted: BTreeMap<String, String> =
            serde_json::from_slice(&fs::read(self.acceptance_path()).unwrap_or_default())
                .unwrap_or_default();
        accepted.contains_key(&format!("{file_uuid}/{component_id}/{actual_sha256}"))
    }
}

/// Checks every linked component of the composite at `path` against the bytes
/// on disk (`UNX-CMP-05`). Packed components verify through the container
/// digest path and are not listed here; a linked file that moved is `missing`,
/// one whose bytes differ is `changed` and blocks its capabilities until
/// [`ComponentStore::accept_changed_component`] records acceptance.
pub fn check_linked_components(
    path: &Path,
    store: &ComponentStore,
) -> Result<Vec<LinkedComponentStatus>> {
    let opened = open_composite(path)?;
    let file_uuid = opened.directory.profile.file_uuid.clone();
    let mut statuses = Vec::new();
    for component in &opened.directory.identity.components {
        let Some(loc) = opened
            .directory
            .location
            .blob_locations
            .iter()
            .find(|l| l.sha256 == component.blob_sha256)
        else {
            continue;
        };
        if loc.storage_mode != "linked" {
            continue;
        }
        let expected = component.blob_sha256.clone();
        // `UNX-CON-14`: a linked file-set is verified member by member; a
        // missing or changed member changes the whole set's state.
        let identity = opened
            .directory
            .identity
            .blobs
            .iter()
            .find(|b| b.sha256 == expected);
        if let (Some(alias), Some(members), Some(id)) = (
            loc.root_alias.as_deref(),
            identity.and_then(|b| b.members.as_deref()),
            identity,
        ) {
            if id.kind == "file-set" {
                let mut missing = false;
                let mut changed = false;
                for m in members {
                    match store.resolve_confined_link(alias, &m.rel_name) {
                        Err(_) => missing = true,
                        Ok(mp) => match File::open(&mp) {
                            Err(_) => missing = true,
                            Ok(mut mf) => {
                                let (sha, _, _) = hash_blob_and_rfc6962_tree(
                                    &mut mf,
                                    DEFAULT_CHUNK_SIZE_BYTES as usize,
                                )?;
                                if hex::encode(sha) != m.sha256 {
                                    changed = true;
                                }
                            }
                        },
                    }
                }
                let actual = store.hash_linked_file_set(alias, members).ok();
                let state = if missing {
                    "missing"
                } else if changed {
                    "changed"
                } else {
                    "verified"
                };
                let accepted = state == "changed"
                    && actual
                        .as_deref()
                        .map(|a| store.is_accepted(&file_uuid, &component.id, a))
                        .unwrap_or(false);
                let capabilities_blocked = match state {
                    "verified" => false,
                    "missing" => component.required,
                    _ => !accepted,
                };
                statuses.push(LinkedComponentStatus {
                    component_id: component.id.clone(),
                    expected_sha256: expected,
                    state: state.to_string(),
                    actual_sha256: actual,
                    capabilities_blocked,
                    accepted,
                });
                continue;
            }
        }
        let linked = match (loc.root_alias.as_deref(), loc.rel_path_hint.as_deref()) {
            (Some(alias), Some(rel)) => store.resolve_confined_link(alias, rel).ok(),
            _ => None,
        };
        let mut status = LinkedComponentStatus {
            component_id: component.id.clone(),
            expected_sha256: expected.clone(),
            state: "missing".to_string(),
            actual_sha256: None,
            capabilities_blocked: component.required,
            accepted: false,
        };
        if let Some(linked_path) = linked {
            match File::open(&linked_path) {
                Err(_) => {}
                Ok(mut lf) => {
                    let (sha, _, _) = hash_blob_and_rfc6962_tree(&mut lf, 1024 * 1024)?;
                    let actual = hex::encode(sha);
                    if actual == expected {
                        status.state = "verified".to_string();
                        status.capabilities_blocked = false;
                    } else {
                        status.state = "changed".to_string();
                        status.accepted = store.is_accepted(&file_uuid, &component.id, &actual);
                        status.capabilities_blocked = !status.accepted;
                        status.actual_sha256 = Some(actual);
                    }
                }
            }
        }
        statuses.push(status);
    }
    Ok(statuses)
}

// ============================================================================
// `UNX-CMP-08`: pipelines exported and imported as data. A pipeline moves
// between composites: export reads the tables of one composite, import
// validates them against another composite's components and appends them as a
// new generation — nothing is patched in place.
// ============================================================================

/// The data form of a composite's binding and pipeline tables (`UNX-CMP-08`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelineExport {
    /// Export schema marker.
    pub schema: String,
    /// Composite the tables were exported from.
    pub file_uuid: String,
    /// Generation the tables were read at.
    pub generation: u64,
    pub bindings: Vec<CompositeBinding>,
    pub pipelines: Vec<CompositePipeline>,
}

/// Exports the binding and pipeline tables of a composite as data
/// (`UNX-CMP-08`).
pub fn export_pipelines(path: &Path) -> Result<PipelineExport> {
    let opened = open_composite(path)?;
    Ok(PipelineExport {
        schema: "nexus-pipeline-export-v1".to_string(),
        file_uuid: opened.directory.profile.file_uuid.clone(),
        generation: opened.locator.generation,
        bindings: opened.directory.identity.bindings.clone(),
        pipelines: opened.directory.identity.pipelines.clone(),
    })
}

/// Imports a [`PipelineExport`] into the composite at `path` as a new
/// generation (`UNX-CMP-08`). The tables are validated against the *target's*
/// components with the same rules as [`create_composite`]; an invalid table is
/// refused with a reason and nothing is appended.
pub fn import_pipelines(
    path: &Path,
    export: &PipelineExport,
    store: &ComponentStore,
    signing_key: Option<(&[u8; 32], &str)>,
) -> Result<OpenedComposite> {
    if export.schema != "nexus-pipeline-export-v1" {
        return fmt_err(format!(
            "unsupported pipeline export schema '{}'",
            export.schema
        ));
    }
    let opened = open_composite(path)?;
    validate_composite_tables(
        &opened.directory.identity.components,
        &export.bindings,
        &export.pipelines,
    )?;
    let next_gen: u64 = opened.locator.generation + 1;
    let mut new_dir = opened.directory.clone();
    new_dir.profile.generation = next_gen.to_string();
    new_dir.identity.bindings = export.bindings.clone();
    new_dir.identity.pipelines = export.pipelines.clone();
    new_dir.profile.features =
        infer_features(&new_dir.location.blob_locations, signing_key.is_some());
    let id_root = new_dir.refresh_identity_root()?;
    new_dir.ledger.entries.push(LedgerEntry {
        generation: next_gen.to_string(),
        action: "import-pipelines".to_string(),
        summary: format!(
            "Imported {} binding(s) and {} pipeline(s) from composite {} at generation {}",
            export.bindings.len(),
            export.pipelines.len(),
            export.file_uuid,
            export.generation
        ),
        identity_root_sha256: hex::encode(id_root),
        prev_directory_offset: Some(opened.locator.directory_offset.to_string()),
        prev_directory_len: Some(opened.locator.directory_len.to_string()),
        prev_directory_sha256: Some(hex::encode(opened.locator.directory_sha256)),
        capability_diff: None,
        license_aggregate: Some(license_aggregate_of(&new_dir.identity)),
    });
    append_generation_in_place(path, &opened, &mut new_dir, None, signing_key)?;
    store.check_and_record_generation(&new_dir.profile.file_uuid, next_gen, false)?;
    open_composite(path)
}

#[allow(clippy::too_many_arguments)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
pub fn create_composite(
    output_path: &Path,
    file_uuid: &str,
    components: Vec<ComponentAddInput>,
    bindings: Vec<CompositeBinding>,
    pipelines: Vec<CompositePipeline>,
    composite_tag_record: serde_json::Value,
    store: &ComponentStore,
    signing_key: Option<(&[u8; 32], &str)>,
) -> Result<OpenedComposite> {
    validate_uuid(file_uuid)?;
    let seg0_manifest = serde_json::json!({
        "format": "nxm-v2",
        "nxm_profile": "2.1-composite",
        "file_uuid": file_uuid,
        "note": "Universal Multi-Modal .nxm v2.1 composite container (see Page 0 NXM21LOC)"
    });
    let seg0_bytes = serde_json::to_vec(&seg0_manifest)?;
    let seg0_sha = hex::encode(Sha256::digest(&seg0_bytes));
    let empty_sha = hex::encode(Sha256::digest(b""));

    let mut segment_sha256 = vec![empty_sha; 8];
    segment_sha256[0] = seg0_sha;

    let mut legacy_extents = vec![
        LegacyExtent {
            offset: "0".to_string(),
            byte_len: "0".to_string(),
        };
        8
    ];
    legacy_extents[0] = LegacyExtent {
        offset: PAGE_SIZE.to_string(),
        byte_len: seg0_bytes.len().to_string(),
    };

    let mut blobs: Vec<BlobIdentity> = Vec::new();
    let mut blob_locs: Vec<BlobLocation> = Vec::new();
    let mut packed_sources: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut comp_entries: Vec<CompositeComponent> = Vec::new();
    let mut licenses: Vec<ComponentLicense> = Vec::new();

    for item in components {
        validate_component_role(&item.role)?;
        let (mut blob_id, mut blob_loc) =
            resolve_component_source(&item.source, store, &mut packed_sources)?;
        blob_loc.sha256 = blob_id.sha256.clone();
        if blob_id.kind == "file-set" && blob_loc.storage_mode == "linked" {
            // Linked file-sets have no whole-blob chunk tree (members are
            // verified individually); keep the record honest.
            blob_id.chunk_tree_root_sha256 = String::new();
        }
        if !blobs.iter().any(|b| b.sha256 == blob_id.sha256) {
            blobs.push(blob_id.clone());
            blob_locs.push(blob_loc);
        }
        if let Some(lic) = item.license {
            licenses.push(lic);
        }
        comp_entries.push(CompositeComponent {
            id: item.id,
            name: item.name,
            role: item.role,
            format: item.format,
            blob_sha256: blob_id.sha256,
            required: item.required,
            view: item.view,
            props: item.props,
            tag_record: item.tag_record,
        });
    }

    // `UNX-CMP-03`: an invalid binding or pipeline is refused at write time
    // with a reason, never written into a directory.
    validate_composite_tables(&comp_entries, &bindings, &pipelines)?;

    let mut dir = NxmV21Directory {
        profile: DirectoryProfile {
            version: "2.1".to_string(),
            min_reader_version: "2.1".to_string(),
            file_uuid: file_uuid.to_string(),
            generation: "1".to_string(),
            features: infer_features(&blob_locs, signing_key.is_some()),
        },
        identity: DirectoryIdentity {
            legacy_digests: LegacyDigests {
                encrypted_segments_mask: 0,
                segment_sha256,
            },
            blobs,
            components: comp_entries,
            bindings,
            pipelines,
            tag_record: composite_tag_record,
            defaults: CompositeDefaults::default(),
            licenses,
            productions: Vec::new(),
        },
        location: DirectoryLocation {
            legacy_extents,
            blob_locations: blob_locs,
        },
        identity_root_sha256: String::new(),
        ledger: DirectoryLedger {
            entries: Vec::new(),
        },
    };
    let id_root = dir.refresh_identity_root()?;
    dir.ledger.entries.push(LedgerEntry {
        generation: "1".to_string(),
        action: "create".to_string(),
        summary: format!(
            "Created composite with {} component(s)",
            dir.identity.components.len()
        ),
        identity_root_sha256: hex::encode(id_root),
        prev_directory_offset: None,
        prev_directory_len: None,
        prev_directory_sha256: None,
        capability_diff: Some(capability_diff(&empty_directory_identity(), &dir.identity)),
        license_aggregate: Some(license_aggregate_of(&dir.identity)),
    });

    write_fresh_composite_file(
        output_path,
        &seg0_bytes,
        &mut dir,
        &packed_sources,
        signing_key,
    )?;
    store.check_and_record_generation(file_uuid, 1, false)?;
    open_composite(output_path)
}

/// Opens and validates a `.nxm` v2.1 composite container's Page 0, active locator
/// slot, legacy segment Merkle root, strict JCS directory, `identity_root_sha256`,
/// and non-overlapping extent table (`UNX-CON-02`, `UNX-SR-01`, `UNX-SR-07`).
/// Parses and validates the directory superblock JSON (`UNX-CON-09`).
///
/// The schema is versioned by `profile.version`/`profile.min_reader_version`
/// (`"2.1"` today): keys this reader does not know are ignored (additive keys
/// keep older readers working), values of known keys keep their meaning, and
/// a version this reader does not implement refuses with the version named —
/// never a silent reinterpretation.
pub fn parse_directory_superblock(dir_bytes: &[u8]) -> Result<NxmV21Directory> {
    let dir_val = parse_strict_jcs_bytes(dir_bytes)?;
    let directory: NxmV21Directory = serde_json::from_value(dir_val)?;
    if directory.profile.version != "2.1" || directory.profile.min_reader_version != "2.1" {
        return fmt_err(format!(
            "unsupported directory schema version '{}' (min reader '{}'); this reader implements 2.1",
            directory.profile.version, directory.profile.min_reader_version
        ));
    }
    if directory.profile.generation.parse::<u64>().is_err() {
        return fmt_err("invalid profile.generation");
    }
    Ok(directory)
}

/// The format name of an `.nxm` file for lists: `nxm-v2.1` when Page 0 holds a v2.1 locator slot, else `nxm-v2`. Both
/// kinds have the same magic, so the magic alone cannot tell them apart.
///
/// This is a label and no check: it reads only the start of the file. [`open_composite`] and [`verify_composite`]
/// decide whether the composite is valid. A file that cannot be read keeps the general name.
pub fn nxm_format_name(path: &Path) -> &'static str {
    let mut head = [0u8; SLOT_B_OFFSET + LOCATOR_MAGIC.len()];
    let read = File::open(path).and_then(|mut file| file.read_exact(&mut head));
    let locator_at = |at: usize| head[at..at + LOCATOR_MAGIC.len()] == LOCATOR_MAGIC[..];
    if read.is_ok() && (locator_at(SLOT_A_OFFSET) || locator_at(SLOT_B_OFFSET)) {
        "nxm-v2.1"
    } else {
        "nxm-v2"
    }
}

#[allow(clippy::needless_range_loop)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
pub fn open_composite(path: &Path) -> Result<OpenedComposite> {
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    if file_len < PAGE_SIZE * 2 {
        return fmt_err("file shorter than minimum 8192-byte .nxm v2.1 container");
    }

    let mut page0 = [0u8; PAGE_SIZE as usize];
    file.read_exact(&mut page0)?;
    if page0[0..8] != NXM_V2_MAGIC {
        return fmt_err("missing NXM v2 magic in Page 0");
    }
    // SECURITY (UNX-CON-12): v2.1 forbids legacy per-segment encryption.
    if page0[8] != 0 {
        return fmt_err("encrypted_segments_mask != 0 is forbidden in .nxm v2.1");
    }
    if page0[9..16].iter().any(|&b| b != 0)
        || page0[176..512].iter().any(|&b| b != 0)
        || page0[640..1024].iter().any(|&b| b != 0)
        || page0[1152..4096].iter().any(|&b| b != 0)
    {
        return fmt_err("non-zero reserved bytes in Page 0");
    }

    // Parse legacy segment table (`48..176`) and check downgrade marker in SEG 0 (`UNX-SR-07`).
    let expected_legacy_merkle: [u8; 32] = page0[16..48].try_into().unwrap();
    let mut seg_table = [(0u64, 0u64); 8];
    for idx in 0..8 {
        let base = 48 + idx * 16;
        let off = u64::from_le_bytes(page0[base..base + 8].try_into().unwrap());
        let len = u64::from_le_bytes(page0[base + 8..base + 16].try_into().unwrap());
        seg_table[idx] = (off, len);
    }

    let raw_a: &[u8; SLOT_BYTE_LEN] = page0[SLOT_A_OFFSET..SLOT_A_OFFSET + SLOT_BYTE_LEN]
        .try_into()
        .unwrap();
    let raw_b: &[u8; SLOT_BYTE_LEN] = page0[SLOT_B_OFFSET..SLOT_B_OFFSET + SLOT_BYTE_LEN]
        .try_into()
        .unwrap();

    let slot_a = ExtensionLocatorSlot::decode(raw_a, file_len);
    let slot_b = ExtensionLocatorSlot::decode(raw_b, file_len);

    let (active_slot, locator) = match (slot_a, slot_b) {
        (Ok(Some(a)), Ok(Some(b))) => {
            if a.generation == b.generation {
                return fmt_err(
                    "corrupted v2.1 Page 0: Slot A and Slot B have identical generation",
                );
            } else if a.generation > b.generation {
                ("A".to_string(), a)
            } else {
                ("B".to_string(), b)
            }
        }
        (Ok(Some(a)), _) => ("A".to_string(), a),
        (_, Ok(Some(b))) => ("B".to_string(), b),
        (Err(ea), Err(eb)) => {
            return fmt_err(format!(
                "both NXM21LOC slots corrupted (Slot A: {ea}; Slot B: {eb})"
            ));
        }
        (Err(ea), Ok(None)) => return Err(ea),
        (Ok(None), Err(eb)) => return Err(eb),
        (Ok(None), Ok(None)) => {
            // SECURITY (UNX-SR-07): Check SEG 0 for `"nxm_profile": "2.1-composite"`
            // to catch stripped-locator downgrade attacks!
            if seg_table[0].1 > 0 && seg_table[0].1 <= 1_048_576 {
                let mut seg0 = vec![0u8; seg_table[0].1 as usize];
                file.seek(SeekFrom::Start(seg_table[0].0))?;
                file.read_exact(&mut seg0)?;
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&seg0) {
                    if v.get("nxm_profile").and_then(|x| x.as_str()) == Some("2.1-composite") {
                        return fmt_err(
                            "extension lost — SEG 0 declares 2.1-composite but both Page 0 locator slots are empty",
                        );
                    }
                }
            }
            return fmt_err("not a .nxm v2.1 composite container (no active NXM21LOC slot)");
        }
    };

    // Verify legacy segment Merkle root (`16..48`).
    let mut seg_sha = [[0u8; 32]; 8];
    for (idx, &(off, len)) in seg_table.iter().enumerate() {
        if len == 0 {
            seg_sha[idx] = Sha256::digest(b"").into();
        } else {
            let end = off
                .checked_add(len)
                .ok_or_else(|| Error::Format("legacy segment overflow".into()))?;
            if off < PAGE_SIZE || end > locator.logical_eof {
                return fmt_err(format!("legacy segment {idx} out of container bounds"));
            }
            file.seek(SeekFrom::Start(off))?;
            seg_sha[idx] = sha256_bounded(&mut file, len)?;
        }
    }
    if compute_nxm_segments_root(&seg_sha, page0[8]) != expected_legacy_merkle {
        return fmt_err("legacy Page 0 global_merkle_root mismatch");
    }

    // Read and strictly validate JCS Extension Directory.
    file.seek(SeekFrom::Start(locator.directory_offset))?;
    let mut dir_bytes = vec![0u8; locator.directory_len as usize];
    file.read_exact(&mut dir_bytes)?;
    let actual_dir_sha: [u8; 32] = Sha256::digest(&dir_bytes).into();
    if actual_dir_sha != locator.directory_sha256 {
        return fmt_err("directory_sha256 mismatch against locator slot");
    }
    let directory = parse_directory_superblock(&dir_bytes)?;
    let dir_gen: u64 = directory
        .profile
        .generation
        .parse()
        .map_err(|_| Error::Format("invalid profile.generation".into()))?;
    if dir_gen != locator.generation {
        return fmt_err("directory profile.generation does not match active locator generation");
    }

    let computed_id_root = NxmV21Directory::compute_identity_root_bytes(&directory.identity)?;
    if hex::encode(computed_id_root) != directory.identity_root_sha256 {
        return fmt_err("identity_root_sha256 mismatch against JCS(identity)");
    }

    // Validate pairwise non-overlapping extents (`UNX-SR-01`).
    validate_non_overlapping_extents(&seg_table, &directory, &locator)?;

    // Parse optional Signature Block.
    let signature = if locator.signature_len > 0 {
        file.seek(SeekFrom::Start(locator.signature_offset))?;
        let mut sig_bytes = vec![0u8; locator.signature_len as usize];
        file.read_exact(&mut sig_bytes)?;
        // SECURITY (`UNX-SEC-05`): an altered or unparseable signature block
        // presents as unsigned (`None`), so signature-required policies fail
        // closed without trusting corrupted bytes.
        parse_strict_jcs_bytes(&sig_bytes)
            .ok()
            .and_then(|v| serde_json::from_value::<SignatureEnvelope>(v).ok())
    } else {
        None
    };

    Ok(OpenedComposite {
        active_slot,
        locator,
        directory,
        signature,
    })
}

/// The one packed `.nexus` v1 text model of a composite, or `None` when it holds none (RRB-013).
///
/// Linked models do not count: their bytes are not in the file, so this file alone cannot run them.
///
/// # Errors
/// [`Error::Format`] when the composite packs more than one: which one a person means is not guessed (CWE-754).
pub fn runnable_component(
    opened: &OpenedComposite,
) -> Result<Option<(&CompositeComponent, &BlobLocation)>> {
    let locations = &opened.directory.location.blob_locations;
    let mut found = opened
        .directory
        .identity
        .components
        .iter()
        .filter(|c| c.format == "nexus-v1")
        .filter_map(|c| {
            let l = locations.iter().find(|l| l.sha256 == c.blob_sha256)?;
            (l.storage_mode == "packed").then_some((c, l))
        });
    let first = found.next();
    if first.is_some() && found.next().is_some() {
        return fmt_err(
            "this composite packs more than one `.nexus` model; unpack the one to run with `nexus-ollama composite-unpack`",
        );
    }
    Ok(first)
}

/// Opens the text model packed in a `.nxm` v2.1 composite in place, without unpacking it (RRB-013).
///
/// `check` = `true` hashes the packed bytes against the component's recorded SHA-256 first. Answers `None` when the
/// composite holds no packed `.nexus` v1 model.
///
/// # Errors
/// A malformed composite, several packed models, an offset or length that does not fit the file, bytes that do not
/// match their digest, or a packed `.nexus` file that is malformed or has bytes after its payload.
///
/// # Security
/// The file is untrusted. [`open_composite`] checks the directory digest and that no two extents overlap; the packed
/// range is bounds-checked again when mapped (CWE-125, CWE-190); the hash and the map use one file handle, so the
/// file is not looked up again between them (CWE-367); trailing bytes are refused as in a file of its own (CWE-345).
pub fn open_runnable_component(path: &Path, check: bool) -> Result<Option<crate::NexusFile>> {
    let opened = open_composite(path)?;
    let Some((component, location)) = runnable_component(&opened)? else {
        return Ok(None);
    };
    let number = |v: &Option<String>| -> Result<u64> {
        v.as_deref()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| Error::Format("packed model has no valid offset or length".into()))
    };
    let (offset, len) = (number(&location.offset)?, number(&location.byte_len)?);
    let mut file = File::open(path)?;
    if check {
        file.seek(SeekFrom::Start(offset))?;
        let actual = hex::encode(sha256_bounded(&mut file, len)?);
        if actual != component.blob_sha256 {
            return Err(Error::Digest {
                what: format!("component {}", component.id),
                expected: component.blob_sha256.clone(),
                actual,
            });
        }
    }
    let len_usize = usize::try_from(len)
        .map_err(|_| Error::Format("packed model length exceeds address space".into()))?;
    let model =
        crate::NexusFile::open_range_from_handle(path.to_path_buf(), &file, offset, len_usize)?;
    let end = (model.header().payload_offset as u64).saturating_add(model.header().payload_len);
    if end != len {
        return fmt_err("the packed `.nexus` model has unexpected bytes after its payload");
    }
    Ok(Some(model))
}

/// Performs deep verification of a `.nxm` v2.1 composite container, optionally
/// hashing every packed/linked blob + RFC 6962 Merkle root, checking signatures,
/// and enforcing the `ComponentStore` anti-rollback ledger (`UNX-CMP-07`,
/// `UNX-SEC-04`, `UNX-SEC-05`).
pub fn verify_composite(
    path: &Path,
    store: &ComponentStore,
    opts: &VerifyOptions,
) -> Result<CompositeVerifyReport> {
    let opened = open_composite(path)?;
    let id_root_bytes: [u8; 32] = hex::decode(&opened.directory.identity_root_sha256)
        .map_err(|_| Error::Format("invalid identity_root_sha256 hex".into()))?
        .try_into()
        .map_err(|_| Error::Format("identity_root_sha256 must be 32 bytes".into()))?;

    store.check_and_record_generation(
        &opened.directory.profile.file_uuid,
        opened.locator.generation,
        opts.allow_explicit_rollback,
    )?;

    let mut sig_verified = false;
    if let Some(sig) = &opened.signature {
        sig.verify_against(
            &opened.directory.profile.file_uuid,
            1,
            &id_root_bytes,
            opts.trusted_pubkeys_hex.as_ref(),
        )?;
        sig_verified = true;
    } else if opts.require_signature {
        return fmt_err("signature required by policy but container is unsigned");
    }

    // Check anti-polyglot tail invariant (`UNX-SR-02`).
    {
        let mut f = File::open(path)?;
        let eof = opened.locator.logical_eof;
        let win = (ZIP_TAIL_WINDOW as u64).min(eof);
        f.seek(SeekFrom::Start(eof - win))?;
        let mut tail = vec![0u8; win as usize];
        f.read_exact(&mut tail)?;
        if contains_zip_eocd(&tail) {
            return fmt_err("ZIP End-Of-Central-Directory polyglot signature found in tail");
        }
    }

    let mut verified_blobs = 0usize;
    let mut all_blobs_valid = true;
    if opts.verify_all_blobs {
        let mut container_file = File::open(path)?;
        for blob in &opened.directory.identity.blobs {
            let loc = opened
                .directory
                .location
                .blob_locations
                .iter()
                .find(|l| l.sha256 == blob.sha256)
                .ok_or_else(|| {
                    Error::Format(format!("missing blob_location for {}", blob.sha256))
                })?;
            let expected_len: u64 = blob
                .byte_len
                .parse()
                .map_err(|_| Error::Format("invalid blob.byte_len".into()))?;
            match loc.storage_mode.as_str() {
                "packed" => {
                    let off: u64 = loc
                        .offset
                        .as_deref()
                        .ok_or_else(|| Error::Format("packed blob missing offset".into()))?
                        .parse()
                        .map_err(|_| Error::Format("invalid packed blob offset".into()))?;
                    container_file.seek(SeekFrom::Start(off))?;
                    let mut take = (&mut container_file).take(expected_len);
                    let (sha, tree_root, _) =
                        hash_blob_and_rfc6962_tree(&mut take, blob.chunk_size_bytes as usize)?;
                    if hex::encode(sha) != blob.sha256
                        || hex::encode(tree_root) != blob.chunk_tree_root_sha256
                    {
                        all_blobs_valid = false;
                        continue;
                    }
                }
                "linked" => {
                    let alias = loc
                        .root_alias
                        .as_deref()
                        .ok_or_else(|| Error::Format("linked blob missing root_alias".into()))?;
                    if blob.kind == "file-set" {
                        let members = blob.members.as_deref().ok_or_else(|| {
                            Error::Format("linked file-set blob missing members".into())
                        })?;
                        let actual_sha = store.hash_linked_file_set(alias, members)?;
                        if actual_sha != blob.sha256 {
                            return fmt_err("linked file-set digest mismatch");
                        }
                    } else {
                        let rel = loc.rel_path_hint.as_deref().ok_or_else(|| {
                            Error::Format("linked blob missing rel_path_hint".into())
                        })?;
                        let linked_path = store.resolve_confined_link(alias, rel)?;
                        let mut lf = File::open(&linked_path)?;
                        if lf.metadata()?.len() != expected_len {
                            return fmt_err("linked blob length mismatch");
                        }
                        let (sha, tree_root, _) =
                            hash_blob_and_rfc6962_tree(&mut lf, blob.chunk_size_bytes as usize)?;
                        if hex::encode(sha) != blob.sha256
                            || hex::encode(tree_root) != blob.chunk_tree_root_sha256
                        {
                            return fmt_err("linked blob digest mismatch");
                        }
                    }
                }
                other => return fmt_err(format!("unsupported storage_mode '{other}'")),
            }
            verified_blobs += 1;
        }
    }

    let (license_summary, mut license_flags) =
        union_component_licenses(&opened.directory.identity.licenses);
    // Roles outside the vocabulary are informational findings, not failures
    // (`AG-03`): old containers keep verifying, nothing is silently trusted.
    license_flags.extend(component_role_findings(
        &opened.directory.identity.components,
    ));

    Ok(CompositeVerifyReport {
        valid: all_blobs_valid,
        file_uuid: opened.directory.profile.file_uuid,
        generation: opened.locator.generation,
        active_slot: opened.active_slot,
        identity_root_sha256: opened.directory.identity_root_sha256,
        directory_sha256: hex::encode(opened.locator.directory_sha256),
        signature_verified: sig_verified,
        verified_blobs,
        license_summary,
        license_flags,
    })
}

#[allow(unused_assignments)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
/// Appends a new component generation non-destructively using the alternate
/// Page 0 locator slot (`UNX-CON-02`, `UNX-CMP-03`), preserving rollback to the
/// prior generation (`UNX-CON-07`).
pub fn add_component(
    container_path: &Path,
    component: ComponentAddInput,
    updated_composite_tag_record: Option<serde_json::Value>,
    store: &ComponentStore,
    signing_key: Option<(&[u8; 32], &str)>,
) -> Result<OpenedComposite> {
    validate_component_role(&component.role)?;
    // `UNX-DET-16`: a remote model's bytes were never inspected and its
    // Tag Record facts are provider-declared, so it can never make a local
    // composite `available`. A *required* remote component would do exactly
    // that, so it is refused; add it as optional or download it first.
    if component.required {
        let is_remote = component
            .tag_record
            .as_ref()
            .and_then(|tr| tr.get("subject")?.get("location")?.as_str())
            .is_some_and(|loc| loc == "remote");
        if is_remote {
            return fmt_err(format!(
                "component '{}' carries subject.location=remote and can never make this composite available; download it first or add it as optional",
                component.id
            ));
        }
    }
    let opened = open_composite(container_path)?;
    if opened
        .directory
        .identity
        .components
        .iter()
        .any(|c| c.id == component.id)
    {
        return fmt_err(format!("component id '{}' already exists", component.id));
    }
    let next_gen = opened.locator.generation + 1;
    let mut new_dir = opened.directory.clone();
    new_dir.profile.generation = next_gen.to_string();
    if let Some(tr) = updated_composite_tag_record {
        new_dir.identity.tag_record = tr;
    }

    let mut packed_to_append: Option<(String, PathBuf)> = None;
    let mut packed_map = BTreeMap::new();
    let (blob_id, mut blob_loc) =
        resolve_component_source(&component.source, store, &mut packed_map)?;
    let already_present = new_dir
        .identity
        .blobs
        .iter()
        .any(|b| b.sha256 == blob_id.sha256);

    let mut append_cursor = align_up(opened.locator.logical_eof, PAGE_SIZE)?;
    if !already_present {
        if blob_loc.storage_mode == "packed" {
            let src = packed_map.remove(&blob_id.sha256).unwrap();
            let first8 = read_first8(&src)?;
            if &first8 == HDF5_MAGIC && is_hdf5_power_of_two_offset(append_cursor) {
                append_cursor = append_cursor.checked_add(PAGE_SIZE).unwrap();
            }
            blob_loc.offset = Some(append_cursor.to_string());
            let blen: u64 = blob_id.byte_len.parse().unwrap();
            append_cursor = align_up(append_cursor.checked_add(blen).unwrap(), PAGE_SIZE)?;
            packed_to_append = Some((blob_id.sha256.clone(), src));
        }
        new_dir.identity.blobs.push(blob_id.clone());
        new_dir.location.blob_locations.push(blob_loc);
    }
    if let Some(lic) = component.license {
        new_dir.identity.licenses.push(lic);
    }
    new_dir.identity.components.push(CompositeComponent {
        id: component.id.clone(),
        name: component.name,
        role: component.role,
        format: component.format,
        blob_sha256: blob_id.sha256,
        required: component.required,
        view: component.view,
        props: component.props,
        tag_record: component.tag_record,
    });
    new_dir.profile.features =
        infer_features(&new_dir.location.blob_locations, signing_key.is_some());

    let id_root = new_dir.refresh_identity_root()?;
    new_dir.ledger.entries.push(LedgerEntry {
        generation: next_gen.to_string(),
        action: "add-component".to_string(),
        summary: format!("Added component '{}'", component.id),
        identity_root_sha256: hex::encode(id_root),
        prev_directory_offset: Some(opened.locator.directory_offset.to_string()),
        prev_directory_len: Some(opened.locator.directory_len.to_string()),
        prev_directory_sha256: Some(hex::encode(opened.locator.directory_sha256)),
        capability_diff: None,
        license_aggregate: Some(license_aggregate_of(&new_dir.identity)),
    });

    append_generation_in_place(
        container_path,
        &opened,
        &mut new_dir,
        packed_to_append,
        signing_key,
    )?;
    store.check_and_record_generation(&new_dir.profile.file_uuid, next_gen, false)?;
    open_composite(container_path)
}

/// Removes a component non-destructively (appending a new directory generation
/// without deleting dead packed bytes until `compact_composite`, `UNX-CMP-03`,
/// `UNX-CON-07`).
pub fn remove_component(
    container_path: &Path,
    component_id: &str,
    updated_composite_tag_record: Option<serde_json::Value>,
    store: &ComponentStore,
    signing_key: Option<(&[u8; 32], &str)>,
) -> Result<OpenedComposite> {
    let opened = open_composite(container_path)?;
    let before = opened.directory.identity.components.len();
    let mut new_dir = opened.directory.clone();
    new_dir.identity.components.retain(|c| c.id != component_id);
    if new_dir.identity.components.len() == before {
        return fmt_err(format!("component '{component_id}' not found"));
    }
    new_dir
        .identity
        .bindings
        .retain(|b| b.from_component != component_id && b.to_component != component_id);
    new_dir
        .identity
        .licenses
        .retain(|l| l.component_id != component_id);

    // Prune unreferenced blobs from active directory (dead bytes stay safely on disk
    // for rollback until `compact_composite` runs).
    let referenced: BTreeSet<String> = new_dir
        .identity
        .components
        .iter()
        .map(|c| c.blob_sha256.clone())
        .collect();
    new_dir
        .identity
        .blobs
        .retain(|b| referenced.contains(&b.sha256));
    new_dir
        .location
        .blob_locations
        .retain(|l| referenced.contains(&l.sha256));

    if let Some(tr) = updated_composite_tag_record {
        new_dir.identity.tag_record = tr;
    }
    let next_gen = opened.locator.generation + 1;
    new_dir.profile.generation = next_gen.to_string();
    new_dir.profile.features =
        infer_features(&new_dir.location.blob_locations, signing_key.is_some());

    // `UNX-CON-07`: the removal wording says what actually happens to the
    // bytes - a packed blob remains in the deduplicating store until a prune
    // or compact reclaims it, a linked file is never touched.
    let removed_component = opened
        .directory
        .identity
        .components
        .iter()
        .find(|c| c.id == component_id);
    let blob_note = match removed_component {
        Some(c) => {
            let mode = opened
                .directory
                .location
                .blob_locations
                .iter()
                .find(|l| l.sha256 == c.blob_sha256)
                .map(|l| l.storage_mode.as_str());
            match mode {
                Some("linked") => "linked file left untouched on disk".to_string(),
                _ => {
                    let kept = store
                        .blob_path(&c.blob_sha256)
                        .map(|p| p.exists())
                        .unwrap_or(false);
                    if kept {
                        format!(
                            "packed blob {}.. remains in the store until pruned or compacted",
                            &c.blob_sha256[..12.min(c.blob_sha256.len())]
                        )
                    } else {
                        "packed blob no longer in the store".to_string()
                    }
                }
            }
        }
        None => "component had no blob".to_string(),
    };
    let id_root = new_dir.refresh_identity_root()?;
    new_dir.ledger.entries.push(LedgerEntry {
        generation: next_gen.to_string(),
        action: "remove-component".to_string(),
        summary: format!("Removed component '{component_id}' ({blob_note})"),
        identity_root_sha256: hex::encode(id_root),
        prev_directory_offset: Some(opened.locator.directory_offset.to_string()),
        prev_directory_len: Some(opened.locator.directory_len.to_string()),
        prev_directory_sha256: Some(hex::encode(opened.locator.directory_sha256)),
        capability_diff: None,
        license_aggregate: Some(license_aggregate_of(&new_dir.identity)),
    });

    append_generation_in_place(container_path, &opened, &mut new_dir, None, signing_key)?;
    store.check_and_record_generation(&new_dir.profile.file_uuid, next_gen, false)?;
    open_composite(container_path)
}

#[allow(unused_assignments)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
/// Replaces a component with a removal plus an addition in **one** generation
/// (`UNX-CMP-02`, page 05 §6.4: "Replacing is a removal plus an addition in one
/// generation"). The old component, its bindings and its licence leave the
/// tables; the replacement enters through the same checks as
/// [`add_component`]; the resulting binding and pipeline tables are validated
/// against the role contracts (`UNX-CMP-03`) and refused with a reason when the
/// replacement breaks an existing binding. Dead packed bytes stay on disk for
/// rollback until [`compact_composite`].
pub fn replace_component(
    container_path: &Path,
    component_id: &str,
    replacement: ComponentAddInput,
    updated_composite_tag_record: Option<serde_json::Value>,
    store: &ComponentStore,
    signing_key: Option<(&[u8; 32], &str)>,
) -> Result<OpenedComposite> {
    validate_component_role(&replacement.role)?;
    let opened = open_composite(container_path)?;
    if !opened
        .directory
        .identity
        .components
        .iter()
        .any(|c| c.id == component_id)
    {
        return fmt_err(format!("component '{component_id}' not found"));
    }
    let next_gen = opened.locator.generation + 1;
    let mut new_dir = opened.directory.clone();
    new_dir.profile.generation = next_gen.to_string();
    if let Some(tr) = updated_composite_tag_record {
        new_dir.identity.tag_record = tr;
    }

    // The removal half (one generation): drop the component, its bindings and
    // its licence, then prune blobs the remaining components no longer name.
    new_dir.identity.components.retain(|c| c.id != component_id);
    new_dir
        .identity
        .bindings
        .retain(|b| b.from_component != component_id && b.to_component != component_id);
    new_dir
        .identity
        .licenses
        .retain(|l| l.component_id != component_id);
    let still_referenced: BTreeSet<String> = new_dir
        .identity
        .components
        .iter()
        .map(|c| c.blob_sha256.clone())
        .collect();
    new_dir
        .identity
        .blobs
        .retain(|b| still_referenced.contains(&b.sha256));
    new_dir
        .location
        .blob_locations
        .retain(|l| still_referenced.contains(&l.sha256));

    // The addition half: same checks and layout rules as `add_component`.
    let mut packed_to_append: Option<(String, PathBuf)> = None;
    let mut packed_map = BTreeMap::new();
    let (blob_id, mut blob_loc) =
        resolve_component_source(&replacement.source, store, &mut packed_map)?;
    let already_present = new_dir
        .identity
        .blobs
        .iter()
        .any(|b| b.sha256 == blob_id.sha256);
    let mut append_cursor = align_up(opened.locator.logical_eof, PAGE_SIZE)?;
    if !already_present {
        if blob_loc.storage_mode == "packed" {
            let src = packed_map.remove(&blob_id.sha256).unwrap();
            let first8 = read_first8(&src)?;
            if &first8 == HDF5_MAGIC && is_hdf5_power_of_two_offset(append_cursor) {
                append_cursor = append_cursor.checked_add(PAGE_SIZE).unwrap();
            }
            blob_loc.offset = Some(append_cursor.to_string());
            let blen: u64 = blob_id.byte_len.parse().unwrap();
            append_cursor = align_up(append_cursor.checked_add(blen).unwrap(), PAGE_SIZE)?;
            packed_to_append = Some((blob_id.sha256.clone(), src));
        }
        new_dir.identity.blobs.push(blob_id.clone());
        new_dir.location.blob_locations.push(blob_loc);
    }
    if let Some(lic) = replacement.license {
        new_dir.identity.licenses.push(lic);
    }
    new_dir.identity.components.push(CompositeComponent {
        id: replacement.id.clone(),
        name: replacement.name,
        role: replacement.role,
        format: replacement.format,
        blob_sha256: blob_id.sha256,
        required: replacement.required,
        view: replacement.view,
        props: replacement.props,
        tag_record: replacement.tag_record,
    });

    // `UNX-CMP-03`: the resulting tables must satisfy the role contracts; a
    // replacement that breaks an existing binding is refused with a reason.
    validate_composite_tables(
        &new_dir.identity.components,
        &new_dir.identity.bindings,
        &new_dir.identity.pipelines,
    )?;

    new_dir.profile.features =
        infer_features(&new_dir.location.blob_locations, signing_key.is_some());
    let id_root = new_dir.refresh_identity_root()?;
    new_dir.ledger.entries.push(LedgerEntry {
        generation: next_gen.to_string(),
        action: "replace-component".to_string(),
        summary: format!(
            "Replaced component '{component_id}' with '{}'",
            replacement.id
        ),
        identity_root_sha256: hex::encode(id_root),
        prev_directory_offset: Some(opened.locator.directory_offset.to_string()),
        prev_directory_len: Some(opened.locator.directory_len.to_string()),
        prev_directory_sha256: Some(hex::encode(opened.locator.directory_sha256)),
        capability_diff: None,
        license_aggregate: Some(license_aggregate_of(&new_dir.identity)),
    });
    append_generation_in_place(
        container_path,
        &opened,
        &mut new_dir,
        packed_to_append,
        signing_key,
    )?;
    store.check_and_record_generation(&new_dir.profile.file_uuid, next_gen, false)?;
    open_composite(container_path)
}

/// One component written back out by [`unpack_composite`].
#[derive(Debug, Clone, Serialize)]
pub struct UnpackedComponent {
    pub component_id: String,
    pub path: String,
    pub sha256: String,
    pub byte_len: u64,
}

/// Report of [`unpack_composite`] (`UNX-CMP-02`, the no-lock-in commitment of
/// page 05 §9: "unpack writes any packed passthrough component back out with
/// its original digest").
#[derive(Debug, Clone, Serialize)]
pub struct UnpackReport {
    /// Packed passthrough components written back out, digest-verified.
    pub written: Vec<UnpackedComponent>,
    /// Components whose bytes were never taken in (linked); there is nothing
    /// to unpack for them.
    pub skipped_linked: Vec<String>,
}

/// Writes every packed passthrough component of the composite back out with
/// its original bytes and verifies each written file against the directory
/// digest (`UNX-CMP-02`). A mismatch aborts the unpack and removes the bad
/// file. Linked components are skipped: a linked component was never taken
/// in (page 05 §9).
pub fn unpack_composite(
    container_path: &Path,
    output_dir: &Path,
    store: &ComponentStore,
) -> Result<UnpackReport> {
    let _ = store;
    let opened = open_composite(container_path)?;
    fs::create_dir_all(output_dir)?;
    let mut container = File::open(container_path)?;
    let mut written = Vec::new();
    let mut skipped_linked = Vec::new();
    for component in &opened.directory.identity.components {
        let Some(loc) = opened
            .directory
            .location
            .blob_locations
            .iter()
            .find(|l| l.sha256 == component.blob_sha256)
        else {
            continue;
        };
        if loc.storage_mode != "packed" {
            skipped_linked.push(component.id.clone());
            continue;
        }
        let off: u64 = loc
            .offset
            .as_deref()
            .ok_or_else(|| Error::Format("packed blob missing offset".into()))?
            .parse()
            .map_err(|_| Error::Format("invalid packed blob offset".into()))?;
        let len: u64 = loc
            .byte_len
            .as_deref()
            .ok_or_else(|| Error::Format("packed blob missing byte_len".into()))?
            .parse()
            .map_err(|_| Error::Format("invalid packed blob byte_len".into()))?;
        let ext = match component.format.as_str() {
            "gguf" => "gguf",
            "safetensors" => "safetensors",
            "nexus-v1" => "nexus",
            "json" => "json",
            _ => "bin",
        };
        let out_path = output_dir.join(format!("{}.{}", component.id, ext));
        let tmp = output_dir.join(format!(
            ".{}.unpack-tmp.{}",
            component.id,
            std::process::id()
        ));
        {
            // DRV-15: the job's drive write guard, if it entered one.
            crate::write_guard::check_scope_floor(output_dir, len)?;
            let file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            let mut out = crate::write_guard::guarded_file(file, output_dir);
            container.seek(SeekFrom::Start(off))?;
            let mut take = (&mut container).take(len);
            std::io::copy(&mut take, &mut out)?;
            crate::write_guard::finish_guarded(out)?.sync_all()?;
        }
        // Verify the written bytes against the digest the (signed) directory
        // records; a mismatch aborts the unpack (fail closed).
        let mut rf = File::open(&tmp)?;
        let (sha, _, _) = hash_blob_and_rfc6962_tree(&mut rf, DEFAULT_CHUNK_SIZE_BYTES as usize)?;
        let sha_hex = hex::encode(sha);
        if sha_hex != component.blob_sha256 {
            fs::remove_file(&tmp)?;
            return fmt_err(format!(
                "unpacked bytes for component '{}' do not match the directory digest; unpack aborted",
                component.id
            ));
        }
        fs::rename(&tmp, &out_path)?;
        written.push(UnpackedComponent {
            component_id: component.id.clone(),
            path: out_path.display().to_string(),
            sha256: sha_hex,
            byte_len: len,
        });
    }
    Ok(UnpackReport {
        written,
        skipped_linked,
    })
}

// ============================================================================
// `UNX-CMP-07`: verified, resumable downloads into the component store. An
// interrupted download resumes from the persisted partial file; a wrong byte
// is caught at resume (prefix re-hash) or at finalize (full digest), and the
// partial is discarded instead of being ingested (page 05 §9).
// ============================================================================

/// Persisted progress for one [`ComponentStore`] download session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadSession {
    /// Expected full sha256 of the complete download (lowercase hex).
    pub expected_sha256: String,
    /// Expected total byte length.
    pub expected_len: u64,
    /// Bytes appended so far.
    pub bytes_written: u64,
    /// sha256 of the partial file as of the last successful append; a resume
    /// re-hashes the partial and refuses when it no longer matches.
    pub prefix_sha256: String,
}

/// Result of a finished, verified download.
#[derive(Debug, Clone, Serialize)]
pub struct DownloadReport {
    /// Verified sha256 (equal to the expected digest).
    pub sha256: String,
    /// Verified byte length.
    pub byte_len: u64,
    /// `true` when the blob already existed in the store and no copy happened.
    pub already_stored: bool,
}

impl ComponentStore {
    /// Directory holding in-progress `.part` files and their state.
    pub fn downloads_dir(&self) -> PathBuf {
        self.store_root.join("downloads")
    }

    /// Begins (or resumes) a verified download into the store (`UNX-CMP-07`).
    ///
    /// When a partial file and a state file for `expected_sha256` already
    /// exist, the partial is re-hashed: a prefix that no longer matches the
    /// recorded digest refuses the resume and discards the partial (fail
    /// closed) instead of appending to unverified bytes. A partial that does
    /// verify resumes at its recorded length.
    pub fn begin_download(
        &self,
        expected_sha256: &str,
        expected_len: u64,
    ) -> Result<DownloadSession> {
        if expected_sha256.len() != 64
            || !expected_sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return fmt_err(format!("invalid lowercase sha256 '{expected_sha256}'"));
        }
        let part = self.downloads_dir().join(format!("{expected_sha256}.part"));
        let state_path = self
            .downloads_dir()
            .join(format!("{expected_sha256}.part.state"));
        fs::create_dir_all(self.downloads_dir())?;
        if part.exists() && state_path.exists() {
            let state: DownloadSession = serde_json::from_slice(&fs::read(&state_path)?)
                .map_err(|e| Error::Format(format!("corrupt download state: {e}")))?;
            if state.expected_sha256 != expected_sha256 || state.expected_len != expected_len {
                // Contradictory manifest: discard and start over.
                let _ = fs::remove_file(&part);
                let _ = fs::remove_file(&state_path);
            } else {
                let actual_len = fs::metadata(&part)?.len();
                if actual_len != state.bytes_written {
                    let _ = fs::remove_file(&part);
                    let _ = fs::remove_file(&state_path);
                    return fmt_err(
                        "resumed partial does not match its recorded prefix digest; partial discarded",
                    );
                } else {
                    let mut f = File::open(&part)?;
                    let mut hasher = Sha256::new();
                    std::io::copy(&mut f, &mut hasher)?;
                    let prefix = hex::encode(hasher.finalize());
                    if prefix != state.prefix_sha256 {
                        let _ = fs::remove_file(&part);
                        let _ = fs::remove_file(&state_path);
                        return fmt_err(
                            "resumed partial does not match its recorded prefix digest; partial discarded",
                        );
                    }
                    return Ok(state);
                }
            }
        }
        Ok(DownloadSession {
            expected_sha256: expected_sha256.to_string(),
            expected_len,
            bytes_written: 0,
            prefix_sha256: hex::encode(Sha256::digest(b"")),
        })
    }

    /// Appends one chunk to an in-progress download and persists the progress
    /// state (atomic write + `sync_all` on the state file).
    pub fn append_download_chunk(
        &self,
        session: &mut DownloadSession,
        chunk: &[u8],
    ) -> Result<u64> {
        if session.bytes_written + chunk.len() as u64 > session.expected_len {
            return fmt_err(format!(
                "chunk overruns the expected length ({} + {} > {})",
                session.bytes_written,
                chunk.len(),
                session.expected_len
            ));
        }
        let part = self
            .downloads_dir()
            .join(format!("{}.part", session.expected_sha256));
        let state_path = self
            .downloads_dir()
            .join(format!("{}.part.state", session.expected_sha256));
        {
            let mut out = OpenOptions::new().create(true).append(true).open(&part)?;
            out.write_all(chunk)?;
            out.sync_all()?;
        }
        session.bytes_written += chunk.len() as u64;
        // The prefix digest chains by re-hashing the whole partial (bounded by
        // the expected length); it is the resume-time integrity anchor.
        let mut f = File::open(&part)?;
        let mut hasher = Sha256::new();
        std::io::copy(&mut f, &mut hasher)?;
        session.prefix_sha256 = hex::encode(hasher.finalize());
        let tmp = state_path.with_extension(format!("tmp.{}", std::process::id()));
        {
            let mut out = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            out.write_all(&serde_json::to_vec(session)?)?;
            out.sync_all()?;
        }
        fs::rename(&tmp, &state_path)?;
        Ok(session.bytes_written)
    }

    /// Finishes a download: the complete bytes must hash to the expected
    /// digest, then the blob lands in the store under its digest. A mismatch
    /// (a wrong byte anywhere) refuses the ingest and discards the partial.
    pub fn finish_download(&self, session: &mut DownloadSession) -> Result<DownloadReport> {
        let part = self
            .downloads_dir()
            .join(format!("{}.part", session.expected_sha256));
        let state_path = self
            .downloads_dir()
            .join(format!("{}.part.state", session.expected_sha256));
        if session.bytes_written != session.expected_len {
            return fmt_err(format!(
                "download incomplete ({} of {} bytes)",
                session.bytes_written, session.expected_len
            ));
        }
        let mut f = File::open(&part)?;
        let mut hasher = Sha256::new();
        std::io::copy(&mut f, &mut hasher)?;
        let actual = hex::encode(hasher.finalize());
        if actual != session.expected_sha256 {
            let _ = fs::remove_file(&part);
            let _ = fs::remove_file(&state_path);
            return fmt_err(format!(
                "downloaded bytes do not match the expected digest ({actual}); partial discarded"
            ));
        }
        let mut f = File::open(&part)?;
        let byte_len = f.metadata()?.len();
        let (full_sha, _tree_root, _leaves) =
            hash_blob_and_rfc6962_tree(&mut f, DEFAULT_CHUNK_SIZE_BYTES as usize)?;
        let sha_hex = hex::encode(full_sha);
        if sha_hex != session.expected_sha256 {
            let _ = fs::remove_file(&part);
            let _ = fs::remove_file(&state_path);
            return fmt_err(format!(
                "downloaded bytes do not match the expected digest ({sha_hex}); partial discarded"
            ));
        }
        let dst = self.blob_path(&sha_hex)?;
        let already_stored = dst.exists();
        if !already_stored {
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::rename(&part, &dst)?;
        } else {
            let _ = fs::remove_file(&part);
        }
        let _ = fs::remove_file(&state_path);
        *session = DownloadSession {
            expected_sha256: session.expected_sha256.clone(),
            expected_len: session.expected_len,
            bytes_written: session.bytes_written,
            prefix_sha256: session.prefix_sha256.clone(),
        };
        Ok(DownloadReport {
            sha256: sha_hex,
            byte_len,
            already_stored,
        })
    }

    /// Aborts a download and discards the partial bytes.
    pub fn abort_download(&self, session: &DownloadSession) -> Result<()> {
        let _ = fs::remove_file(
            self.downloads_dir()
                .join(format!("{}.part", session.expected_sha256)),
        );
        let _ = fs::remove_file(
            self.downloads_dir()
                .join(format!("{}.part.state", session.expected_sha256)),
        );
        Ok(())
    }
}

// ============================================================================
// `UNX-CON-06`: views onto parts of a blob. A ViewSpec names tensor prefixes
// inside a `.safetensors` blob; the parts are derived from the blob's own
// header as byte ranges of the SAME file - an all-in-one checkpoint appears
// as its parts with no copy.
// ============================================================================

/// One derived part of a blob view (`UNX-CON-06`): a byte range of the blob,
/// never a copy.
#[derive(Debug, Clone, Serialize)]
pub struct BlobViewPart {
    /// The prefix that selected this part (stripped when `strip_prefix` set).
    pub name: String,
    /// Tensors in this part, in header order (names stripped when set).
    pub tensors: Vec<String>,
    /// First byte of the part inside the blob (absolute blob offset).
    pub byte_offset: u64,
    /// Contiguous span from the first to the last matching tensor byte.
    pub byte_len: u64,
}

/// The derived views of one blob (`UNX-CON-06`).
#[derive(Debug, Clone, Serialize)]
pub struct BlobViewReport {
    /// sha256 of the viewed blob file.
    pub blob_sha256: String,
    /// Always `shared-blob-no-copy`: parts are ranges of the same file.
    pub storage: String,
    /// One entry per tensor prefix, in the order the prefixes were given.
    pub parts: Vec<BlobViewPart>,
}

#[allow(clippy::unnecessary_sort_by)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
/// Derives the parts of an all-in-one checkpoint named by a `ViewSpec`
/// (`UNX-CON-06`). The blob must be a `.safetensors` file (single or
/// sharded); its header is the only thing read beyond the digest. Every
/// tensor joins the longest matching prefix; a prefix matching no tensor is
/// refused with the prefix named, and nothing is copied - parts are byte
/// ranges of the blob itself.
pub fn derive_blob_views(blob_path: &Path, view: &ViewSpec) -> Result<BlobViewReport> {
    if view.tensor_prefixes.is_empty() {
        return fmt_err("view needs at least one tensor prefix");
    }
    let model = crate::safetensors::SafetensorsModel::open(blob_path)?;
    let mut file = File::open(blob_path)?;
    let (full_sha, _, _) =
        hash_blob_and_rfc6962_tree(&mut file, DEFAULT_CHUNK_SIZE_BYTES as usize)?;
    let mut prefixes: Vec<&String> = view.tensor_prefixes.iter().collect();
    prefixes.sort_by(|a, b| b.len().cmp(&a.len()));
    let mut parts: Vec<BlobViewPart> = Vec::new();
    for prefix in view.tensor_prefixes.iter() {
        let mut tensors: Vec<(u64, u64, &crate::safetensors::SafetensorsTensorInfo)> = Vec::new();
        for t in &model.tensors {
            // Longest-prefix match, ties broken by the caller's order (the
            // sort is stable): a tensor joins exactly one part.
            let chosen = prefixes.iter().find(|p| t.name.starts_with(p.as_str()));
            if chosen.map(|cp| std::ptr::eq(*cp, prefix)).unwrap_or(false) {
                tensors.push((t.abs_offset as u64, (t.abs_offset + t.byte_len) as u64, t));
            }
        }
        if tensors.is_empty() {
            return fmt_err(format!(
                "view prefix '{prefix}' matches no tensor in the blob"
            ));
        }
        let start = tensors.iter().map(|t| t.0).min().unwrap();
        let end = tensors.iter().map(|t| t.1).max().unwrap();
        let names = tensors
            .iter()
            .map(|t| {
                let name = &t.2.name;
                match &view.strip_prefix {
                    Some(sp) => name.strip_prefix(sp.as_str()).unwrap_or(name).to_string(),
                    None => name.clone(),
                }
            })
            .collect();
        parts.push(BlobViewPart {
            name: match &view.strip_prefix {
                Some(sp) => prefix
                    .strip_prefix(sp.as_str())
                    .unwrap_or(prefix)
                    .to_string(),
                None => prefix.clone(),
            },
            tensors: names,
            byte_offset: start,
            byte_len: end - start,
        });
    }
    Ok(BlobViewReport {
        blob_sha256: hex::encode(full_sha),
        storage: "shared-blob-no-copy".to_string(),
        parts,
    })
}

// ============================================================================
// `UNX-CON-11`: an optional parity section per packed blob. Chunks are
// grouped into stripes of `PARITY_STRIPE_CHUNKS` with one XOR parity chunk
// per stripe, written once into the container and recorded on the blob's
// location. Any single damaged chunk per stripe can be repaired from the
// parity and the intact neighbours; more damage is refused, never guessed.
// ============================================================================

/// Data chunks per XOR parity stripe (`UNX-CON-11`).
pub const PARITY_STRIPE_CHUNKS: u64 = 4;

/// Result of a parity check over one packed blob (`UNX-CON-11`).
#[derive(Debug, Clone, Serialize)]
pub struct ParityCheckReport {
    /// sha256 of the checked blob.
    pub blob_sha256: String,
    /// Number of stripes the blob is grouped into.
    pub stripes: usize,
    /// Data chunks per stripe.
    pub stripe_chunks: usize,
    /// Global indexes of chunks whose bytes no longer match the recorded
    /// RFC 6962 leaf digest.
    pub damaged_chunks: Vec<usize>,
    /// True when every stripe holds at most one damaged chunk - the XOR
    /// parity can restore each of them.
    pub repairable: bool,
}

/// Result of a parity repair (`UNX-CON-11`).
#[derive(Debug, Clone, Serialize)]
pub struct ParityRepairReport {
    /// sha256 of the repaired blob.
    pub blob_sha256: String,
    /// Chunk indexes that were rewritten from parity.
    pub repaired_chunks: Vec<usize>,
    /// True when a new generation was appended (damage existed and was
    /// repaired); false for an honest no-op on an intact blob.
    pub generation_advanced: bool,
    /// Ledger generation after the repair (unchanged for the no-op).
    pub generation: String,
}

fn parity_fields(loc: &BlobLocation) -> Result<(u64, u64, u64)> {
    let off = loc
        .parity_offset
        .as_deref()
        .ok_or_else(|| fmt_err_us("blob has no parity section"))?;
    let len = loc
        .parity_len
        .as_deref()
        .ok_or_else(|| fmt_err_us("blob has no parity section"))?;
    let stripes_per = loc
        .stripe_chunks
        .as_deref()
        .ok_or_else(|| fmt_err_us("blob has no parity section"))?;
    let off: u64 = off
        .parse()
        .map_err(|_| fmt_err_us("parity offset is not numeric"))?;
    let len: u64 = len
        .parse()
        .map_err(|_| fmt_err_us("parity length is not numeric"))?;
    let per: u64 = stripes_per
        .parse()
        .map_err(|_| fmt_err_us("stripe chunk count is not numeric"))?;
    Ok((off, len, per))
}

fn fmt_err_us(msg: &str) -> Error {
    Error::Format(msg.to_string())
}

/// Reads the packed bytes of `identity` out of the container (`UNX-CON-11`).
fn read_packed_extent(f: &mut File, loc: &BlobLocation, byte_len: u64) -> Result<Vec<u8>> {
    let off: u64 = loc
        .offset
        .as_deref()
        .ok_or_else(|| fmt_err_us("packed blob missing offset"))?
        .parse()
        .map_err(|_| fmt_err_us("invalid packed blob offset"))?;
    f.seek(SeekFrom::Start(off))?;
    let mut buf = vec![0u8; byte_len as usize];
    f.read_exact(&mut buf)?;
    Ok(buf)
}

/// Chunks `bytes` at `chunk_size` (the last chunk may be shorter).
fn split_chunks(bytes: &[u8], chunk_size: u64) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let end = (i + chunk_size as usize).min(bytes.len());
        out.push(&bytes[i..end]);
        i = end;
    }
    out
}

/// XOR-parity bytes for one stripe of `chunks`, zero-padded to `chunk_size`.
fn stripe_parity(chunks: &[&[u8]], chunk_size: usize) -> Vec<u8> {
    let mut parity = vec![0u8; chunk_size];
    for c in chunks {
        for (i, b) in c.iter().enumerate() {
            parity[i] ^= b;
        }
    }
    parity
}

/// Enables the parity section for one packed blob (`UNX-CON-11`): verifies
/// the blob is intact first (every chunk must match its recorded leaf
/// digest), then appends one XOR parity chunk per stripe of
/// `PARITY_STRIPE_CHUNKS` chunks as a new extent and records
/// `parity_offset`/`parity_len`/`stripe_chunks` on the blob location in a new
/// generation. The capability surface is unchanged, so the ledger entry
/// records an empty diff; the signature, when present, is preserved.
pub fn enable_blob_parity(
    container_path: &Path,
    blob_sha256: &str,
    store: &ComponentStore,
) -> Result<OpenedComposite> {
    let opened = open_composite(container_path)?;
    let identity = opened
        .directory
        .identity
        .blobs
        .iter()
        .find(|b| b.sha256 == blob_sha256)
        .ok_or_else(|| fmt_err_us("blob not found in composite"))?;
    let loc = opened
        .directory
        .location
        .blob_locations
        .iter()
        .find(|l| l.sha256 == blob_sha256)
        .ok_or_else(|| fmt_err_us("blob has no location record"))?;
    if loc.storage_mode != "packed" {
        return fmt_err(format!(
            "parity applies to packed blobs only (this one is '{}')",
            loc.storage_mode
        ));
    }
    if loc.parity_offset.is_some() {
        return Err(fmt_err_us("blob already has a parity section"));
    }
    let chunk_size = identity.chunk_size_bytes as u64;
    let byte_len: u64 = identity
        .byte_len
        .parse()
        .map_err(|_| fmt_err_us("blob byte_len is not numeric"))?;

    // Refuse to write parity over damage: the blob must be intact right now.
    let mut container = File::open(container_path)?;
    let bytes = read_packed_extent(&mut container, loc, byte_len)?;
    drop(container);
    let (sha, _, leaves) =
        hash_blob_and_rfc6962_tree(&mut std::io::Cursor::new(&bytes), chunk_size as usize)?;
    if hex::encode(sha) != blob_sha256 {
        return Err(fmt_err_us("refusing to write parity over a damaged blob"));
    }
    let recorded = load_blob_leaves(store, identity)?;
    if recorded != leaves {
        return Err(fmt_err_us(
            "leaf sidecar does not match the blob bytes; refusing",
        ));
    }

    let chunks = split_chunks(&bytes, chunk_size);
    let stripes = chunks.chunks(PARITY_STRIPE_CHUNKS as usize);
    let mut parity_bytes = Vec::new();
    let stripe_count = stripes.len();
    for stripe in chunks.chunks(PARITY_STRIPE_CHUNKS as usize) {
        parity_bytes.extend_from_slice(&stripe_parity(stripe, chunk_size as usize));
    }

    let mut new_dir = opened.directory.clone();
    let next_gen = opened.locator.generation + 1;
    new_dir.profile.generation = next_gen.to_string();
    let parity_off = align_up(opened.locator.logical_eof, PAGE_SIZE)?;
    let parity_len = parity_bytes.len() as u64;
    for l in &mut new_dir.location.blob_locations {
        if l.sha256 == blob_sha256 {
            l.parity_offset = Some(parity_off.to_string());
            l.parity_len = Some(parity_len.to_string());
            l.stripe_chunks = Some(PARITY_STRIPE_CHUNKS.to_string());
        }
    }
    new_dir.profile.features =
        infer_features(&new_dir.location.blob_locations, opened.signature.is_some());

    // Parity never touches the capability surface: assert the identity root
    // is strictly unchanged (`UNX-CON-16`), like relink.
    let prev_id_root = new_dir.identity_root_sha256.clone();
    let recomputed = hex::encode(NxmV21Directory::compute_identity_root_bytes(
        &new_dir.identity,
    )?);
    if recomputed != prev_id_root {
        return Err(fmt_err_us(
            "internal invariant failure: parity enable mutated identity_root_sha256",
        ));
    }

    let id_root = new_dir.refresh_identity_root()?;
    new_dir.ledger.entries.push(LedgerEntry {
        generation: next_gen.to_string(),
        action: "enable-parity".to_string(),
        summary: format!(
            "Parity enabled for blob {}..: {stripe_count} stripe(s) of {PARITY_STRIPE_CHUNKS} chunks, one XOR parity chunk each (repairs any single damaged chunk per stripe)",
            &blob_sha256[..12.min(blob_sha256.len())]
        ),
        identity_root_sha256: hex::encode(id_root),
        prev_directory_offset: Some(opened.locator.directory_offset.to_string()),
        prev_directory_len: Some(opened.locator.directory_len.to_string()),
        prev_directory_sha256: Some(hex::encode(opened.locator.directory_sha256)),
        capability_diff: Some(CapabilityDiff {
            added: Vec::new(),
            removed: Vec::new(),
        }),
        license_aggregate: Some(license_aggregate_of(&new_dir.identity)),
    });

    append_parity_generation(container_path, &opened, &new_dir, &parity_bytes)?;
    store.check_and_record_generation(&new_dir.profile.file_uuid, next_gen, false)?;
    open_composite(container_path)
}

/// Appends a generation that carries the parity extent before the new
/// directory (`UNX-CON-11`); modeled on `append_generation_raw` with the
/// existing signature preserved.
fn append_parity_generation(
    container_path: &Path,
    opened: &OpenedComposite,
    new_dir: &NxmV21Directory,
    parity_bytes: &[u8],
) -> Result<()> {
    let next_gen: u64 = new_dir.profile.generation.parse().unwrap();
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(container_path)?;
    let mut cursor = align_up(opened.locator.logical_eof, PAGE_SIZE)?;

    let parity_off = cursor;
    write_at_padded(&mut f, parity_off, parity_bytes)?;
    cursor = align_up(parity_off + parity_bytes.len() as u64, PAGE_SIZE)?;

    let dir_bytes = new_dir.to_canonical_jcs_bytes()?;
    let dir_sha: [u8; 32] = Sha256::digest(&dir_bytes).into();
    let dir_off = cursor;
    let dir_len = dir_bytes.len() as u64;
    write_at_padded(&mut f, dir_off, &dir_bytes)?;
    cursor = align_up(dir_off + dir_len, PAGE_SIZE)?;

    let (sig_off, sig_len) = if let Some(env) = opened.signature.as_ref() {
        let sb = to_jcs_bytes(&serde_json::to_value(env)?)?;
        let so = cursor;
        let sl = sb.len() as u64;
        write_at_padded(&mut f, so, &sb)?;
        cursor = align_up(so + sl, PAGE_SIZE)?;
        (so, sl)
    } else {
        (0u64, 0u64)
    };

    pad_file_to(&mut f, cursor)?;
    cursor = enforce_zip_tail_guard(&mut f, cursor)?;
    f.sync_all()?; // fsync appended payload BEFORE updating Page 0 ping-pong slot (`UNX-CON-02`)!

    let mut flags = 0u16;
    if sig_len > 0 {
        flags |= LOCATOR_FLAG_HAS_SIGNATURE;
    }
    if new_dir
        .location
        .blob_locations
        .iter()
        .any(|l| l.storage_mode == "packed")
    {
        flags |= LOCATOR_FLAG_HAS_PACKED_BLOBS;
    }

    let slot = ExtensionLocatorSlot {
        minor_version: 1,
        flags,
        generation: next_gen,
        directory_offset: dir_off,
        directory_len: dir_len,
        directory_sha256: dir_sha,
        signature_offset: sig_off,
        signature_len: sig_len,
        logical_eof: cursor,
        slot_sha256: [0u8; 32],
    };
    let encoded = slot.encode();
    let target_slot_off = if next_gen % 2 == 1 {
        SLOT_A_OFFSET as u64
    } else {
        SLOT_B_OFFSET as u64
    };
    f.seek(SeekFrom::Start(target_slot_off))?;
    f.write_all(&encoded)?;
    f.sync_all()?;
    Ok(())
}

/// Checks the parity of one packed blob against the recorded leaf digests
/// (`UNX-CON-11`) without changing anything: reports which chunks are
/// damaged and whether the XOR parity can repair them (at most one damaged
/// chunk per stripe).
pub fn check_blob_parity(
    container_path: &Path,
    blob_sha256: &str,
    store: &ComponentStore,
) -> Result<ParityCheckReport> {
    let opened = open_composite(container_path)?;
    let identity = opened
        .directory
        .identity
        .blobs
        .iter()
        .find(|b| b.sha256 == blob_sha256)
        .ok_or_else(|| fmt_err_us("blob not found in composite"))?;
    let loc = opened
        .directory
        .location
        .blob_locations
        .iter()
        .find(|l| l.sha256 == blob_sha256)
        .ok_or_else(|| fmt_err_us("blob has no location record"))?;
    let (parity_off, parity_len, per) = parity_fields(loc)?;
    let chunk_size = identity.chunk_size_bytes as u64;
    let byte_len: u64 = identity
        .byte_len
        .parse()
        .map_err(|_| fmt_err_us("blob byte_len is not numeric"))?;

    let mut container = File::open(container_path)?;
    let bytes = read_packed_extent(&mut container, loc, byte_len)?;
    container.seek(SeekFrom::Start(parity_off))?;
    let mut parity_buf = vec![0u8; parity_len as usize];
    container.read_exact(&mut parity_buf)?;
    drop(container);

    let leaves = load_blob_leaves(store, identity)?;
    let chunks = split_chunks(&bytes, chunk_size);
    if chunks.len() > leaves.len() {
        return Err(fmt_err_us(
            "leaf sidecar has fewer leaves than the blob has chunks",
        ));
    }
    // Parity layout sanity: the section must cover exactly one parity chunk
    // per stripe, each chunk-sized.
    let stripe_count = chunks.len().div_ceil(per as usize);
    let expected_parity_len = stripe_count as u64 * chunk_size;
    if parity_len != expected_parity_len {
        return fmt_err(format!(
            "parity section length {parity_len} does not match {stripe_count} stripes of chunk size {chunk_size}"
        ));
    }

    let mut damaged = Vec::new();
    let mut damaged_per_stripe: Vec<usize> = vec![0; stripe_count];
    for (idx, chunk) in chunks.iter().enumerate() {
        let leaf = crate::crypto_p256_jcs::rfc6962_leaf_hash(chunk);
        if leaf != leaves[idx] {
            damaged.push(idx);
            damaged_per_stripe[idx / per as usize] += 1;
        }
    }
    let repairable = damaged_per_stripe.iter().all(|&n| n <= 1);
    Ok(ParityCheckReport {
        blob_sha256: blob_sha256.to_string(),
        stripes: stripe_count,
        stripe_chunks: per as usize,
        damaged_chunks: damaged,
        repairable,
    })
}

/// Repairs the damaged chunks of one packed blob from its parity section
/// (`UNX-CON-11`): at most one damaged chunk per stripe is allowed, each is
/// rewritten in place (same offsets, same lengths), the rewritten chunk must
/// re-derive its recorded leaf digest, and the whole blob must re-derive its
/// full sha256 before the repair is accepted. A repair advances the
/// generation with a ledger entry; repairing an intact blob is an honest
/// no-op.
pub fn repair_blob_from_parity(
    container_path: &Path,
    blob_sha256: &str,
    store: &ComponentStore,
) -> Result<ParityRepairReport> {
    let report = check_blob_parity(container_path, blob_sha256, store)?;
    if report.damaged_chunks.is_empty() {
        let opened = open_composite(container_path)?;
        return Ok(ParityRepairReport {
            blob_sha256: blob_sha256.to_string(),
            repaired_chunks: Vec::new(),
            generation_advanced: false,
            generation: opened.locator.generation.to_string(),
        });
    }
    if !report.repairable {
        return fmt_err(format!(
            "parity cannot repair blob {blob_sha256}: stripes hold more than one damaged chunk (damaged: {:?}); restore from a verified copy instead",
            report.damaged_chunks
        ));
    }

    let opened = open_composite(container_path)?;
    let identity = opened
        .directory
        .identity
        .blobs
        .iter()
        .find(|b| b.sha256 == blob_sha256)
        .ok_or_else(|| fmt_err_us("blob not found in composite"))?;
    let loc = opened
        .directory
        .location
        .blob_locations
        .iter()
        .find(|l| l.sha256 == blob_sha256)
        .ok_or_else(|| fmt_err_us("blob has no location record"))?;
    let (parity_off, _parity_len, per) = parity_fields(loc)?;
    let chunk_size = identity.chunk_size_bytes as u64;
    let byte_len: u64 = identity
        .byte_len
        .parse()
        .map_err(|_| fmt_err_us("blob byte_len is not numeric"))?;

    let mut container = OpenOptions::new()
        .read(true)
        .write(true)
        .open(container_path)?;
    let bytes = read_packed_extent(&mut container, loc, byte_len)?;
    container.seek(SeekFrom::Start(parity_off))?;
    let mut parity_buf = vec![0u8; parity_fields(loc)?.1 as usize];
    container.read_exact(&mut parity_buf)?;

    let chunks = split_chunks(&bytes, chunk_size);
    let blob_off: u64 = loc
        .offset
        .as_deref()
        .ok_or_else(|| fmt_err_us("packed blob missing offset"))?
        .parse()
        .map_err(|_| fmt_err_us("invalid packed blob offset"))?;
    let leaves = load_blob_leaves(store, identity)?;

    let mut repaired = Vec::new();
    for &idx in &report.damaged_chunks {
        let stripe_idx = idx / per as usize;
        let stripe_start = stripe_idx * per as usize;
        let stripe_end = (stripe_start + per as usize).min(chunks.len());
        // Recompute the damaged chunk from the parity and the intact
        // neighbours; the parity chunk is zero-padded to the full chunk size.
        let mut parity = vec![0u8; chunk_size as usize];
        parity.copy_from_slice(
            &parity_buf[stripe_idx * chunk_size as usize..(stripe_idx + 1) * chunk_size as usize],
        );
        let mut recovered = parity;
        for (k, chunk) in chunks
            .iter()
            .enumerate()
            .skip(stripe_start)
            .take(stripe_end - stripe_start)
        {
            if k == idx {
                continue;
            }
            for (i, b) in chunk.iter().enumerate() {
                recovered[i] ^= b;
            }
        }
        // Trim to this chunk's actual length and demand the recorded leaf.
        let chunk_len = chunks[idx].len();
        let candidate = &recovered[..chunk_len];
        if crate::crypto_p256_jcs::rfc6962_leaf_hash(candidate) != leaves[idx] {
            return fmt_err(format!(
                "repair of chunk {idx} did not restore its recorded leaf digest; refusing to write"
            ));
        }
        let write_off = blob_off + idx as u64 * chunk_size;
        container.seek(SeekFrom::Start(write_off))?;
        container.write_all(candidate)?;
        repaired.push(idx);
    }
    container.sync_all()?;
    drop(container);

    // Final gate: the whole blob must re-derive its full sha256.
    let mut verify = File::open(container_path)?;
    let bytes = read_packed_extent(&mut verify, loc, byte_len)?;
    drop(verify);
    let (sha, _, _) =
        hash_blob_and_rfc6962_tree(&mut std::io::Cursor::new(&bytes), chunk_size as usize)?;
    if hex::encode(sha) != blob_sha256 {
        return Err(fmt_err_us("post-repair digest mismatch; refusing"));
    }

    // The repair is a real event: record it in the ledger. The capability
    // surface is unchanged, so the diff is empty and honest.
    let mut new_dir = opened.directory.clone();
    let next_gen = opened.locator.generation + 1;
    new_dir.profile.generation = next_gen.to_string();
    let prev_id_root = new_dir.identity_root_sha256.clone();
    let recomputed = hex::encode(NxmV21Directory::compute_identity_root_bytes(
        &new_dir.identity,
    )?);
    if recomputed != prev_id_root {
        return Err(fmt_err_us(
            "internal invariant failure: repair mutated identity_root_sha256",
        ));
    }
    let id_root = new_dir.refresh_identity_root()?;
    let joined = repaired
        .iter()
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    new_dir.ledger.entries.push(LedgerEntry {
        generation: next_gen.to_string(),
        action: "repair-blob".to_string(),
        summary: format!(
            "Repaired damaged chunk(s) [{joined}] of blob {}.. from parity",
            &blob_sha256[..12.min(blob_sha256.len())]
        ),
        identity_root_sha256: hex::encode(id_root),
        prev_directory_offset: Some(opened.locator.directory_offset.to_string()),
        prev_directory_len: Some(opened.locator.directory_len.to_string()),
        prev_directory_sha256: Some(hex::encode(opened.locator.directory_sha256)),
        capability_diff: Some(CapabilityDiff {
            added: Vec::new(),
            removed: Vec::new(),
        }),
        license_aggregate: Some(license_aggregate_of(&new_dir.identity)),
    });
    append_generation_preserved_sig(container_path, &opened, &mut new_dir)?;
    store.check_and_record_generation(&new_dir.profile.file_uuid, next_gen, false)?;
    Ok(ParityRepairReport {
        blob_sha256: blob_sha256.to_string(),
        repaired_chunks: repaired,
        generation_advanced: true,
        generation: next_gen.to_string(),
    })
}

// ============================================================================
// `UNX-CON-04` / `UNX-CON-05`: integrity state for every container kind and
// ranged verification over a blob's RFC 6962 chunk tree. A flipped bit
// anywhere inside a composite is detected by the full verify; a range
// verifies by hashing only the chunks that cover it, against persisted leaf
// digests whose recomputed root must equal the directory's recorded root.
// ============================================================================

/// Persisted leaf digests for one stored blob (`UNX-CON-05`).
///
/// The sidecar lives next to the blob in the store and is not trusted on its
/// own: loading re-derives the RFC 6962 root from the leaves and refuses
/// unless it equals the root recorded in the (signed) directory identity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlobLeavesFile {
    /// Blob digest this sidecar belongs to.
    pub sha256: String,
    /// Chunk size the leaves were computed with.
    pub chunk_size_bytes: u32,
    /// Root over `leaves`; must equal the directory's value.
    pub chunk_tree_root_sha256: String,
    /// Hex leaf hashes, one per chunk, in order.
    pub leaves: Vec<String>,
}

/// Result of a ranged verification (`UNX-CON-05`): which chunks were checked,
/// how many passed, and how few bytes were actually hashed.
#[derive(Debug, Clone, Serialize)]
pub struct RangeVerifyReport {
    /// Blob digest verified against.
    pub sha256: String,
    /// Requested byte range.
    pub range_offset: u64,
    pub range_len: u64,
    /// Chunk size of the tree.
    pub chunk_size_bytes: u32,
    /// Chunks the range touches.
    pub chunks_checked: usize,
    /// Chunks whose inclusion proof verified.
    pub chunks_verified: usize,
    /// Indices of chunks that failed.
    pub failed_chunks: Vec<usize>,
    /// Bytes actually hashed (never the whole blob unless asked for).
    pub bytes_hashed: u64,
    /// `true` when the range spans every chunk.
    pub covered_whole_blob: bool,
}

/// Closed-vocabulary integrity state of one container file (`UNX-CON-04`):
/// `covered-verified` (a composite whose locator, directory and blobs all
/// verify), `covered-failed` (a composite that refuses verification) or
/// `not-covered` (a legacy `.nexus` v1 file or anything else with no
/// composite root over its bytes — reported, never guessed).
#[derive(Debug, Clone, Serialize)]
pub struct FileIntegrityState {
    /// Display-safe file name (never the full local path).
    pub file_name: String,
    /// `covered-verified` | `covered-failed` | `not-covered`.
    pub state: String,
    /// `nexus-v2.1-composite` | `nexus-v1` | `unrecognised`.
    pub kind: String,
    /// Plain-language detail; for failures this names the stage only.
    pub detail: String,
    /// Verified blob count for composites, otherwise 0.
    pub verified_blobs: usize,
}

/// Reads the leaf sidecar for `identity` and refuses unless the sidecar's
/// leaves re-derive exactly the root recorded in the directory identity
/// (`UNX-CON-05`, fail closed on tampered sidecars).
pub fn load_blob_leaves(store: &ComponentStore, identity: &BlobIdentity) -> Result<Vec<[u8; 32]>> {
    let raw = store.read_blob_leaves(&identity.sha256)?;
    let file: BlobLeavesFile = serde_json::from_slice(raw.as_slice())
        .map_err(|e| Error::Format(format!("corrupt leaf sidecar for {}: {e}", identity.sha256)))?;
    if file.sha256 != identity.sha256
        || file.chunk_size_bytes != identity.chunk_size_bytes
        || file.chunk_tree_root_sha256 != identity.chunk_tree_root_sha256
    {
        return fmt_err(format!(
            "leaf sidecar for {} does not match the directory identity",
            identity.sha256
        ));
    }
    let mut leaves = Vec::with_capacity(file.leaves.len());
    for l in &file.leaves {
        let bytes = hex::decode(l).map_err(|_| {
            Error::Format(format!(
                "leaf sidecar for {} has non-hex leaves",
                identity.sha256
            ))
        })?;
        let arr: [u8; 32] = bytes.try_into().map_err(|_| {
            Error::Format(format!(
                "leaf sidecar for {} has a wrong leaf length",
                identity.sha256
            ))
        })?;
        leaves.push(arr);
    }
    let recomputed = crate::crypto_p256_jcs::rfc6962_root_from_leaf_hashes(&leaves);
    if hex::encode(recomputed) != identity.chunk_tree_root_sha256 {
        return fmt_err(format!(
            "leaf sidecar for {} does not re-derive the recorded chunk tree root",
            identity.sha256
        ));
    }
    Ok(leaves)
}

/// Verifies a byte range of a blob without hashing the whole blob
/// (`UNX-CON-05`).
///
/// `reader` must read the blob's bytes starting at offset 0 (a linked file
/// opened at its start, or the composite container seeked to the packed
/// blob's offset). Only the chunks covering `[range_offset, range_offset +
/// range_len)` are read and hashed; each is proven against the recorded
/// chunk-tree root with an RFC 6962 inclusion proof built from the persisted
/// leaf sidecar. The sidecar root check happens before any byte is read, so
/// a tampered sidecar refuses the whole call.
pub fn verify_blob_range<R: Read + Seek>(
    reader: &mut R,
    store: &ComponentStore,
    identity: &BlobIdentity,
    range_offset: u64,
    range_len: u64,
) -> Result<RangeVerifyReport> {
    let total: u64 = identity.byte_len.parse().map_err(|_| {
        Error::Format(format!(
            "blob {} has a non-numeric byte_len",
            identity.sha256
        ))
    })?;
    if range_len == 0 {
        return fmt_err("range_len must be positive");
    }
    if range_offset + range_len > total {
        return fmt_err(format!(
            "range {}..{} exceeds blob length {total}",
            range_offset,
            range_offset + range_len
        ));
    }
    let chunk = identity.chunk_size_bytes as u64;
    let leaves = load_blob_leaves(store, identity)?;
    let n_chunks = total.div_ceil(chunk) as usize;
    let first = (range_offset / chunk) as usize;
    let last = ((range_offset + range_len - 1) / chunk) as usize;
    let root = hex::decode(&identity.chunk_tree_root_sha256)
        .map_err(|_| Error::Format("non-hex chunk tree root".into()))?
        .try_into()
        .map_err(|_| Error::Format("chunk tree root must be 32 bytes".into()))?;

    let blob_base = reader
        .stream_position()
        .map_err(|e| Error::Format(format!("blob position failed: {e}")))?;
    let mut report = RangeVerifyReport {
        sha256: identity.sha256.clone(),
        range_offset,
        range_len,
        chunk_size_bytes: identity.chunk_size_bytes,
        chunks_checked: last - first + 1,
        chunks_verified: 0,
        failed_chunks: Vec::new(),
        bytes_hashed: 0,
        covered_whole_blob: first == 0 && last + 1 == n_chunks,
    };
    for idx in first..=last {
        let start = idx as u64 * chunk;
        let take = ((idx as u64 + 1) * chunk).min(total) - start;
        let abs_start = blob_base
            .checked_add(start)
            .ok_or_else(|| Error::Format("blob range offset overflow".into()))?;
        reader
            .seek(SeekFrom::Start(abs_start))
            .map_err(|e| Error::Format(format!("blob seek failed: {e}")))?;
        let mut buf = vec![0u8; take as usize];
        reader
            .read_exact(&mut buf)
            .map_err(|e| Error::Format(format!("blob read failed: {e}")))?;
        report.bytes_hashed += take;
        let proof = crate::crypto_p256_jcs::rfc6962_build_inclusion_proof(&leaves, idx)?;
        if crate::crypto_p256_jcs::rfc6962_verify_inclusion_proof(&buf, &proof, &root) {
            report.chunks_verified += 1;
        } else {
            report.failed_chunks.push(idx);
        }
    }
    let _ = reader.seek(SeekFrom::Start(blob_base));
    Ok(report)
}

/// Container passthrough report (`UNX-CON-10`): how a recognized container
/// format is stored, with no in-place rewriting ever implied.
#[derive(Debug, Clone, Serialize)]
pub struct ContainerPassthroughReport {
    /// Display-safe file name (never the full local path).
    pub file_name: String,
    /// `nexus-v2.1-composite` | `nexus-v1` | `unrecognised`.
    pub format: String,
    /// True when every byte of the file is stored unchanged (v1 passthrough).
    pub stored_bit_for_bit: bool,
    /// Plain-language storage rule for this format.
    pub detail: String,
}

/// Reports how a container format is stored (`UNX-CON-10`). Legacy `.nexus`
/// v1 files pass through unchanged - stored bit-for-bit, openable by the v1
/// reader, never rewritten in place; composites are structured containers
/// whose packed blobs are themselves stored bit-for-bit.
pub fn container_passthrough_report(path: &Path) -> Result<ContainerPassthroughReport> {
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "unnamed".to_string());
    let first8 = read_first8(path)?;
    if first8 == NXM_V2_MAGIC || first8 == *LOCATOR_MAGIC {
        return Ok(ContainerPassthroughReport {
            file_name,
            format: "nexus-v2.1-composite".to_string(),
            stored_bit_for_bit: false,
            detail: "structured composite container; packed blobs are stored bit-for-bit inside it"
                .to_string(),
        });
    }
    if first8 == crate::nexus_format::NEXUS_MAGIC {
        return Ok(ContainerPassthroughReport {
            file_name,
            format: "nexus-v1".to_string(),
            stored_bit_for_bit: true,
            detail: "legacy v1 passthrough: every byte stored unchanged, openable by the v1 reader, never rewritten in place"
                .to_string(),
        });
    }
    Ok(ContainerPassthroughReport {
        file_name,
        format: "unrecognised".to_string(),
        stored_bit_for_bit: false,
        detail: "no container magic recognized; bytes treated as an opaque foreign artifact"
            .to_string(),
    })
}

/// Adds a legacy `.nexus` v1 file to a composite as a **passthrough**
/// component (`UNX-CON-10`): the bytes are stored bit-for-bit inside the
/// composite, never transcoded or rewritten, and unpack writes them back out
/// unchanged with the `.nexus` extension so the v1 reader opens the result
/// exactly as before. A file without the v1 magic is refused by name.
pub fn add_v1_passthrough(
    container_path: &Path,
    v1_file: &Path,
    component_id: &str,
    store: &ComponentStore,
    signing_key: Option<(&[u8; 32], &str)>,
) -> Result<OpenedComposite> {
    let first8 = read_first8(v1_file)?;
    if first8 != crate::nexus_format::NEXUS_MAGIC {
        return fmt_err(format!(
            "'{}' is not a `.nexus` v1 file (missing the NEXUS magic); refusing to wrap it as a v1 passthrough component",
            v1_file.display()
        ));
    }
    let mut props = BTreeMap::new();
    props.insert("passthrough".to_string(), serde_json::json!("nexus-v1"));
    let component = ComponentAddInput {
        id: component_id.to_string(),
        name: component_id.to_string(),
        role: "data".to_string(),
        format: "nexus-v1".to_string(),
        required: false,
        view: None,
        props,
        tag_record: None,
        license: None,
        source: ComponentSource::PackedFile(v1_file.to_path_buf()),
    };
    add_component(container_path, component, None, store, signing_key)
}

/// Reports the integrity state of any container file (`UNX-CON-04`).
///
/// Composites run the full verify (locator chain, directory digest, and every
/// packed blob) — a flipped bit anywhere yields `covered-failed`. Legacy
/// `.nexus` v1 files and unrecognised bytes report `not-covered`: no
/// composite root covers them, and the report says so instead of guessing.
pub fn file_integrity_state(path: &Path, store: &ComponentStore) -> Result<FileIntegrityState> {
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "unnamed".to_string());
    let first8 = read_first8(path)?;
    if first8 == NXM_V2_MAGIC || first8 == *LOCATOR_MAGIC {
        let opts = VerifyOptions {
            verify_all_blobs: true,
            trusted_pubkeys_hex: None,
            require_signature: false,
            allow_explicit_rollback: false,
        };
        return match verify_composite(path, store, &opts) {
            Ok(report) if report.valid => Ok(FileIntegrityState {
                file_name,
                state: "covered-verified".to_string(),
                kind: "nexus-v2.1-composite".to_string(),
                detail: format!(
                    "locator, directory and {} packed blobs verified",
                    report.verified_blobs
                ),
                verified_blobs: report.verified_blobs,
            }),
            Ok(report) => Ok(FileIntegrityState {
                file_name,
                state: "covered-failed".to_string(),
                kind: "nexus-v2.1-composite".to_string(),
                detail: "integrity verification failed at the directory or blob stage".to_string(),
                verified_blobs: report.verified_blobs,
            }),
            Err(e) => Ok(FileIntegrityState {
                file_name,
                state: "covered-failed".to_string(),
                kind: "nexus-v2.1-composite".to_string(),
                detail: format!("integrity verification refused: {e}"),
                verified_blobs: 0,
            }),
        };
    }
    if first8 == crate::nexus_format::NEXUS_MAGIC {
        return Ok(FileIntegrityState {
            file_name,
            state: "not-covered".to_string(),
            kind: "nexus-v1".to_string(),
            detail: "legacy .nexus v1 file: no composite integrity root covers its bytes"
                .to_string(),
            verified_blobs: 0,
        });
    }
    Ok(FileIntegrityState {
        file_name,
        state: "not-covered".to_string(),
        kind: "unrecognised".to_string(),
        detail: "no composite integrity root covers this file".to_string(),
        verified_blobs: 0,
    })
}

// ============================================================================
// `UNX-CMP-04`: one-step import of a Hub repository, a Diffusers folder or an
// Ollama model as a composite. The folder layout becomes components and
// bindings; custom code and refuse-class layouts are refused (page 04 4.2).
// ============================================================================

/// Outcome report for the [`UNX-CMP-04`](crate::composite_v21) one-step
/// imports (file names and roles only - never local absolute paths).
#[derive(Debug, Clone, Serialize)]
pub struct ImportReport {
    /// Where the composite came from (`folder-layout:transformers-repo` or
    /// `ollama:<model ref>`).
    pub imported_from: String,
    /// Component ids written, in order.
    pub components_imported: Vec<String>,
    /// Files or layers seen but deliberately not imported, with the reason.
    pub skipped: Vec<String>,
    /// Bindings synthesized from the layout, as `from->to:medium`.
    pub bindings: Vec<String>,
    /// Licence family kept from the source, when one could be identified.
    pub licence_family: Option<String>,
}

/// Most top-level files one folder import will look at.
pub const MAX_IMPORT_ENTRIES: usize = 256;

/// Lower-cases ASCII and maps every other character to `-` (component ids are
/// display-safe strings, not paths).
fn sanitize_component_id(raw: &str) -> String {
    let s: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    if s.is_empty() {
        "component".to_string()
    } else {
        s
    }
}

/// Appends `-2`, `-3`, ... until the id is unused.
fn unique_component_id(base: &str, used: &mut BTreeSet<String>) -> String {
    let mut id = base.to_string();
    let mut n = 2;
    while !used.insert(id.clone()) {
        id = format!("{base}-{n}");
        n += 1;
    }
    id
}

/// Extension without the dot, lower-cased, or `bin`.
/// Largest top-level JSON file imported as a `data` component (`RRB-W2-05b`, CWE-400).
const MAX_IMPORTED_JSON_BYTES: u64 = 1024 * 1024;

fn format_from_extension(name: &str) -> String {
    std::path::Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .filter(|e| !e.is_empty())
        .unwrap_or_else(|| "bin".to_string())
}

/// One-step import of a Hub repository, a Diffusers folder or a
/// Sentence-Transformers folder as a composite (`UNX-CMP-04`).
///
/// Top-level file names are classified by `nexus_detect::folders`; a matched
/// layout's weight and tokenizer files become components, and a fixed
/// connection table synthesizes bindings between the roles present. Weight
/// files are packed into the component store (deduplicated, `UNX-CMP-01`);
/// the registry's `link-passthrough` default action can still be done
/// manually with [`ComponentSource::LinkedFile`] afterwards.
///
/// # Refusals (nothing is written)
/// - custom code (a `.py` file or `auto_map` in a config JSON, page 04 4.2);
/// - no known folder layout;
/// - a registry layout whose `default_action` is `refuse-with-guidance`;
/// - no importable weight or tokenizer files.
pub fn import_folder_as_composite(
    folder: &Path,
    output: &Path,
    file_uuid: &str,
    composite_tag_record: serde_json::Value,
    store: &ComponentStore,
    signing_key: Option<(&[u8; 32], &str)>,
) -> Result<(OpenedComposite, ImportReport)> {
    use nexus_detect::acquire::{ApprovedRoot, Limits};
    use nexus_detect::folders::{
        build_report, classify_names, read_config_json, FrontMatter, JsonDeclared, NameClass,
    };

    // Top-level regular files only (sub-folders are component groups in the
    // registry's model, not import evidence).
    let mut entries: Vec<(PathBuf, u64)> = Vec::new();
    let mut dir = fs::read_dir(folder).map_err(|e| {
        Error::Format(format!(
            "folder '{}' is not readable: {e}",
            folder.display()
        ))
    })?;
    for e in dir.by_ref() {
        let e = e.map_err(|e| Error::Format(format!("folder read failed: {e}")))?;
        if entries.len() >= MAX_IMPORT_ENTRIES {
            return fmt_err(format!(
                "folder import refused: more than {MAX_IMPORT_ENTRIES} top-level entries"
            ));
        }
        let meta = e
            .metadata()
            .map_err(|e| Error::Format(format!("folder metadata failed: {e}")))?;
        if !meta.is_file() {
            continue;
        }
        let name = e.file_name().to_string_lossy().into_owned();
        entries.push((PathBuf::from(name), meta.len()));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let files = classify_names(&entries);

    // `auto_map` is custom-code evidence but lives inside the config JSON, so
    // the declared metadata is read through the confined root first.
    let root = ApprovedRoot::new(folder).map_err(|e| {
        Error::Format(format!(
            "folder '{}' is not an approvable root: {e}",
            folder.display()
        ))
    })?;
    let limits = Limits::default();
    let mut json_facts: BTreeMap<String, JsonDeclared> = BTreeMap::new();
    for f in files.iter().filter(|f| f.class == NameClass::ConfigJson) {
        if json_facts.len() >= 4 {
            break;
        }
        if let Ok(mut cf) = root.open(&f.relative, &limits) {
            if let Ok(j) = read_config_json(&mut cf, &limits) {
                json_facts.insert(f.relative.display().to_string(), j);
            }
        }
    }
    let report = build_report(
        &files,
        nexus_detect::registry::FormatRegistry::builtin(),
        json_facts,
        None,
        FrontMatter::default(),
    );
    if report.custom_code {
        let codes: Vec<&str> = report.findings.iter().map(|f| f.code.as_str()).collect();
        return fmt_err(format!(
            "folder import refused: custom code present ({})",
            codes.join(", ")
        ));
    }
    let layout = match &report.layout {
        Some(l) => l.clone(),
        None => return fmt_err("folder import refused: no known folder layout"),
    };
    if let Some(entry) = nexus_detect::registry::FormatRegistry::builtin().get(&layout) {
        if entry.default_action == "refuse-with-guidance" {
            let guidance = entry
                .guidance
                .clone()
                .map(|g| format!(": {g}"))
                .unwrap_or_default();
            return fmt_err(format!(
                "folder import refused: layout '{layout}' default action refuse-with-guidance{guidance}"
            ));
        }
    }

    // Files become components; the role comes from the file name within the
    // writable `AG-03` vocabulary.
    let mut used: BTreeSet<String> = BTreeSet::new();
    let mut comps: Vec<ComponentAddInput> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    let mut roles_present: BTreeSet<String> = BTreeSet::new();
    for f in &files {
        let name = f.relative.display().to_string();
        match f.class {
            NameClass::Weights | NameClass::Tokenizer => {
                let lower = name.to_ascii_lowercase();
                let role = if f.class == NameClass::Tokenizer {
                    "tokenizer"
                } else if lower.contains("adapter_model") {
                    "adapter"
                } else if lower.contains("draft") {
                    "draft"
                } else if lower.contains("mmproj") {
                    "mm-projector"
                } else {
                    "backbone"
                };
                let stem = std::path::Path::new(&name)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("component");
                let id = unique_component_id(&sanitize_component_id(stem), &mut used);
                comps.push(ComponentAddInput {
                    id: id.clone(),
                    name: name.clone(),
                    role: role.to_string(),
                    format: format_from_extension(&name),
                    required: true,
                    view: None,
                    props: BTreeMap::new(),
                    tag_record: None,
                    license: None,
                    source: ComponentSource::PackedFile(folder.join(&f.relative)),
                });
                roles_present.insert(role.to_string());
            }
            NameClass::ConfigJson | NameClass::Marker | NameClass::Other
                if name.to_ascii_lowercase().ends_with(".json")
                    && !name.starts_with('.')
                    && !name.contains('/')
                    && !name.contains('\\')
                    && f.len <= MAX_IMPORTED_JSON_BYTES =>
            {
                // RRB-W2-05b: the folder's small top-level JSON files (config.json,
                // generation_config.json, tokenizer_config.json, special_tokens_map.json)
                // are kept as `data` components so unpack gives the folder back and the
                // weights can be compiled again (the head count lives in config.json).
                // SECURITY: size-capped (CWE-400), top-level only (CWE-22); custom code
                // (`auto_map`) was refused above.
                let stem = std::path::Path::new(&name)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("data");
                let id = unique_component_id(&sanitize_component_id(stem), &mut used);
                comps.push(ComponentAddInput {
                    id,
                    name: name.clone(),
                    role: "data".to_string(),
                    format: "json".to_string(),
                    required: false,
                    view: None,
                    props: BTreeMap::new(),
                    tag_record: None,
                    license: None,
                    source: ComponentSource::PackedFile(folder.join(&f.relative)),
                });
            }
            NameClass::ConfigJson | NameClass::ModelCard => {
                skipped.push(format!("{name} (declared metadata, not a component)"));
            }
            NameClass::Marker | NameClass::Other | NameClass::Python => {
                skipped.push(format!("{name} (not importable)"));
            }
        }
    }
    if comps.is_empty() {
        return fmt_err("folder import refused: no importable weight or tokenizer files");
    }

    let (bindings, bind_desc, pipelines) =
        synthesize_import_tables(&comps, &roles_present, &format!("folder-import:{layout}"));

    let mut tag = composite_tag_record;
    if let Some(obj) = tag.as_object_mut() {
        obj.insert(
            "imported_from".into(),
            serde_json::json!(format!("folder-layout:{layout}")),
        );
    } else {
        tag = serde_json::json!({ "imported_from": format!("folder-layout:{layout}") });
    }

    let opened = create_composite(
        output,
        file_uuid,
        comps,
        bindings,
        pipelines,
        tag,
        store,
        signing_key,
    )?;
    let imported = opened
        .directory
        .identity
        .components
        .iter()
        .map(|c| c.id.clone())
        .collect();
    Ok((
        opened,
        ImportReport {
            imported_from: format!("folder-layout:{layout}"),
            components_imported: imported,
            skipped,
            bindings: bind_desc,
            licence_family: None,
        },
    ))
}

/// One-step import of an Ollama model as a composite (`UNX-CMP-04` over the
/// `UNX-FMT-06` store reader). The manifest's model, projector and adapter
/// layers become components (roles mapped into the writable `AG-03`
/// vocabulary), the licence text blob becomes a component licence with the
/// detected SPDX family, and a projector-model pair is bound over
/// `embeddings`.
///
/// # Refusals (nothing is written)
/// - the model ref is not in the scanned store;
/// - a blob's size or sha256 does not match the manifest (fail closed);
/// - no importable model layers.
pub fn import_ollama_model_as_composite(
    store_root: &Path,
    model_ref: &str,
    output: &Path,
    file_uuid: &str,
    composite_tag_record: serde_json::Value,
    store: &ComponentStore,
    signing_key: Option<(&[u8; 32], &str)>,
) -> Result<(OpenedComposite, ImportReport)> {
    use nexus_detect::acquire::{ApprovedRoot, Limits};
    use nexus_detect::ollama_store::scan_ollama_store;

    let root = ApprovedRoot::new(store_root).map_err(|e| {
        Error::Format(format!(
            "'{}' is not an approvable Ollama store root: {e}",
            store_root.display()
        ))
    })?;
    let detected = scan_ollama_store(&root, &Limits::default())
        .map_err(|e| Error::Format(format!("ollama store scan failed: {e}")))?;
    let model = detected
        .iter()
        .find(|m| m.model_ref == model_ref)
        .ok_or_else(|| {
            Error::Format(format!(
                "ollama import refused: model '{model_ref}' not found in the store"
            ))
        })?
        .clone();

    let base = sanitize_component_id(model_ref);
    let mut used: BTreeSet<String> = BTreeSet::new();
    let mut skipped: Vec<String> = Vec::new();
    let mut licence_family: Option<String> = None;
    struct LayerPlan {
        role: &'static str,
        blob: PathBuf,
    }
    let mut plans: Vec<LayerPlan> = Vec::new();
    for layer in &model.layers {
        let role = if layer.media_type.ends_with(".model") {
            "backbone"
        } else if layer.media_type.ends_with(".projector") {
            "mm-projector"
        } else if layer.media_type.ends_with(".adapter") {
            "adapter"
        } else if layer.media_type.ends_with(".license") {
            // Licence text: kept as a component licence below (bounded read).
            if layer.declared_size <= nexus_detect::ollama_store::MAX_OLLAMA_TEXT_BLOB_BYTES {
                let blob = root.canonical().join(&layer.relative_blob);
                match fs::read(&blob) {
                    Ok(bytes) => {
                        let text = String::from_utf8_lossy(&bytes).into_owned();
                        licence_family =
                            nexus_detect::ollama_store::detect_spdx_in_license_text(&text);
                    }
                    Err(_) => skipped.push("licence blob unreadable".to_string()),
                }
            } else {
                skipped.push("licence blob over the 64 KiB text cap".to_string());
            }
            continue;
        } else {
            skipped.push(format!(
                "{} (template or params text layer)",
                layer.media_type
            ));
            continue;
        };
        let blob = root.canonical().join(&layer.relative_blob);
        // Fail closed on size or digest mismatch with the manifest.
        let actual_len = fs::metadata(&blob)
            .map_err(|e| {
                Error::Format(format!(
                    "ollama blob '{}' unreadable: {e}",
                    layer.relative_blob.display()
                ))
            })?
            .len();
        if actual_len != layer.declared_size {
            return fmt_err(format!(
                "ollama import refused: blob '{}' is {actual_len} bytes, manifest declares {}",
                layer.relative_blob.display(),
                layer.declared_size
            ));
        }
        let mut file = File::open(&blob).map_err(|e| {
            Error::Format(format!(
                "ollama blob '{}' unreadable: {e}",
                layer.relative_blob.display()
            ))
        })?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = file.read(&mut buf).map_err(|e| {
                Error::Format(format!(
                    "ollama blob '{}' read failed: {e}",
                    layer.relative_blob.display()
                ))
            })?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let actual = hex::encode(hasher.finalize());
        let declared = layer
            .digest
            .strip_prefix("sha256:")
            .unwrap_or(&layer.digest);
        if actual != declared {
            return fmt_err(format!(
                "ollama import refused: blob '{}' digest mismatch (manifest declares {})",
                layer.relative_blob.display(),
                declared
            ));
        }
        plans.push(LayerPlan { role, blob });
    }
    if plans.is_empty() {
        return fmt_err("ollama import refused: no importable model layers in the manifest");
    }

    let mut comps: Vec<ComponentAddInput> = Vec::new();
    let mut roles_present: BTreeSet<String> = BTreeSet::new();
    for p in &plans {
        let id = unique_component_id(&format!("{base}-{}", p.role), &mut used);
        comps.push(ComponentAddInput {
            id: id.clone(),
            name: format!("{model_ref} {}", p.role),
            role: p.role.to_string(),
            format: "gguf".to_string(),
            required: true,
            view: None,
            props: BTreeMap::new(),
            tag_record: None,
            license: None,
            source: ComponentSource::PackedFile(p.blob.clone()),
        });
        roles_present.insert(p.role.to_string());
    }
    if let Some(family) = &licence_family {
        if let Some(backbone) = comps.iter_mut().find(|c| c.role == "backbone") {
            backbone.license = Some(ComponentLicense {
                component_id: backbone.id.clone(),
                spdx_or_family: family.clone(),
                flags: Vec::new(),
            });
        }
    }

    let (bindings, bind_desc, pipelines) = synthesize_import_tables(
        &comps,
        &roles_present,
        &format!("ollama-import:{model_ref}"),
    );

    let mut tag = composite_tag_record;
    if let Some(obj) = tag.as_object_mut() {
        obj.insert(
            "imported_from".into(),
            serde_json::json!(format!("ollama:{model_ref}")),
        );
        obj.insert(
            "dropped_tags".into(),
            serde_json::json!(model.dropped_tags.len()),
        );
    } else {
        tag = serde_json::json!({
            "imported_from": format!("ollama:{model_ref}"),
            "dropped_tags": model.dropped_tags.len(),
        });
    }

    let opened = create_composite(
        output,
        file_uuid,
        comps,
        bindings,
        pipelines,
        tag,
        store,
        signing_key,
    )?;
    let imported = opened
        .directory
        .identity
        .components
        .iter()
        .map(|c| c.id.clone())
        .collect();
    Ok((
        opened,
        ImportReport {
            imported_from: format!("ollama:{model_ref}"),
            components_imported: imported,
            skipped,
            bindings: bind_desc,
            licence_family,
        },
    ))
}

/// The fixed connection table shared by both importers: which role pairs get
/// a binding, and which stage chain becomes the `imported-chain` pipeline.
/// Only pairs whose endpoints both exist and whose medium connects under
/// [`ROLE_CONTRACTS`] are emitted; `create_composite` re-validates every
/// table before anything is appended.
fn synthesize_import_tables(
    comps: &[ComponentAddInput],
    roles_present: &BTreeSet<String>,
    capability: &str,
) -> (Vec<CompositeBinding>, Vec<String>, Vec<CompositePipeline>) {
    let id_with_role = |role: &str| comps.iter().find(|c| c.role == role).map(|c| c.id.clone());
    let mut bindings = Vec::new();
    let mut bind_desc = Vec::new();
    for (from_role, to_role, medium) in [
        ("tokenizer", "backbone", "tokens"),
        ("mm-projector", "backbone", "embeddings"),
        ("draft", "backbone", "tokens"),
    ] {
        if let (Some(from), Some(to)) = (id_with_role(from_role), id_with_role(to_role)) {
            bindings.push(CompositeBinding {
                from_component: from.clone(),
                to_component: to.clone(),
                contract: medium.to_string(),
                verified: false,
            });
            bind_desc.push(format!("{from}->{to}:{medium}"));
        }
    }
    let chain: [&str; 2] = if roles_present.contains("mm-projector") {
        ["mm-projector", "backbone"]
    } else if roles_present.contains("tokenizer") {
        ["tokenizer", "backbone"]
    } else {
        return (bindings, bind_desc, Vec::new());
    };
    let pipelines = if id_with_role(chain[0]).is_some() && id_with_role(chain[1]).is_some() {
        vec![CompositePipeline {
            id: "imported-chain".to_string(),
            capability: capability.to_string(),
            stages: vec![
                id_with_role(chain[0]).unwrap(),
                id_with_role(chain[1]).unwrap(),
            ],
        }]
    } else {
        Vec::new()
    };
    (bindings, bind_desc, pipelines)
}

/// Relinks a `"linked"` blob (or converts `"linked"` <-> `"packed"`) WITHOUT
/// changing `identity_root_sha256` (`UNX-CON-16` — existing ECDSA P-256
/// signature over `identity_root_sha256` remains valid!).
pub fn relink_composite(
    container_path: &Path,
    blob_sha256: &str,
    new_root_alias: &str,
    new_rel_path: &str,
    store: &ComponentStore,
) -> Result<OpenedComposite> {
    let opened = open_composite(container_path)?;
    let blob = opened
        .directory
        .identity
        .blobs
        .iter()
        .find(|b| b.sha256 == blob_sha256)
        .ok_or_else(|| Error::Format(format!("blob {blob_sha256} not found in composite")))?;

    let (verified_id, new_loc) =
        store.describe_linked_file(new_root_alias, new_rel_path, blob.chunk_size_bytes)?;
    if verified_id.sha256 != blob.sha256 {
        return fmt_err(format!(
            "relink target sha256 {} does not match required {}",
            verified_id.sha256, blob.sha256
        ));
    }

    let mut new_dir = opened.directory.clone();
    let next_gen = opened.locator.generation + 1;
    new_dir.profile.generation = next_gen.to_string();
    for loc in &mut new_dir.location.blob_locations {
        if loc.sha256 == blob_sha256 {
            *loc = new_loc.clone();
        }
    }
    new_dir.profile.features =
        infer_features(&new_dir.location.blob_locations, opened.signature.is_some());

    // Assert `identity_root_sha256` is strictly unchanged (`UNX-CON-16`)!
    let prev_id_root = new_dir.identity_root_sha256.clone();
    let recomputed = hex::encode(NxmV21Directory::compute_identity_root_bytes(
        &new_dir.identity,
    )?);
    if recomputed != prev_id_root {
        return fmt_err("internal invariant failure: relink mutated identity_root_sha256");
    }
    new_dir.ledger.entries.push(LedgerEntry {
        generation: next_gen.to_string(),
        action: "relink".to_string(),
        summary: format!("Relinked blob {blob_sha256} to {new_root_alias}:{new_rel_path}"),
        identity_root_sha256: prev_id_root,
        prev_directory_offset: Some(opened.locator.directory_offset.to_string()),
        prev_directory_len: Some(opened.locator.directory_len.to_string()),
        prev_directory_sha256: Some(hex::encode(opened.locator.directory_sha256)),
        capability_diff: Some(CapabilityDiff {
            added: Vec::new(),
            removed: Vec::new(),
        }),
        license_aggregate: Some(license_aggregate_of(&new_dir.identity)),
    });

    append_generation_preserved_sig(container_path, &opened, &mut new_dir)?;
    store.check_and_record_generation(&new_dir.profile.file_uuid, next_gen, false)?;
    open_composite(container_path)
}

/// Rolls a `.nxm` v2.1 container back to the previous generation recorded in
/// its ledger by writing a new higher generation (`generation + 1`) that
/// restores the prior directory's `identity` and `location` (`UNX-CON-07` —
/// safe with monotonic anti-rollback counters!).
pub fn rollback_composite(
    container_path: &Path,
    store: &ComponentStore,
    signing_key: Option<(&[u8; 32], &str)>,
) -> Result<OpenedComposite> {
    let opened = open_composite(container_path)?;
    let last_entry = opened
        .directory
        .ledger
        .entries
        .last()
        .ok_or_else(|| Error::Format("composite ledger is empty".into()))?;
    let prev_off: u64 = last_entry
        .prev_directory_offset
        .as_deref()
        .ok_or_else(|| Error::Format("no previous generation available to roll back to".into()))?
        .parse()
        .map_err(|_| Error::Format("invalid prev_directory_offset".into()))?;
    let prev_len: u64 = last_entry
        .prev_directory_len
        .as_deref()
        .ok_or_else(|| Error::Format("missing prev_directory_len".into()))?
        .parse()
        .map_err(|_| Error::Format("invalid prev_directory_len".into()))?;
    let prev_sha_hex = last_entry
        .prev_directory_sha256
        .as_deref()
        .ok_or_else(|| Error::Format("missing prev_directory_sha256".into()))?;

    let mut f = File::open(container_path)?;
    if prev_off < PAGE_SIZE || prev_off.saturating_add(prev_len) > opened.locator.logical_eof {
        return fmt_err(
            "previous directory extent is no longer present (was container compacted?)",
        );
    }
    f.seek(SeekFrom::Start(prev_off))?;
    let mut prev_bytes = vec![0u8; prev_len as usize];
    f.read_exact(&mut prev_bytes)?;
    if hex::encode(Sha256::digest(&prev_bytes)) != prev_sha_hex {
        return fmt_err("previous directory sha256 mismatch (cannot roll back)");
    }
    let prev_val = parse_strict_jcs_bytes(&prev_bytes)?;
    let prev_dir: NxmV21Directory = serde_json::from_value(prev_val)?;

    let next_gen = opened.locator.generation + 1;
    let mut restored = prev_dir;
    restored.profile.generation = next_gen.to_string();
    let id_root = restored.refresh_identity_root()?;
    restored.ledger = opened.directory.ledger.clone();
    restored.ledger.entries.push(LedgerEntry {
        generation: next_gen.to_string(),
        action: "rollback".to_string(),
        summary: "Rolled back to previous directory snapshot".to_string(),
        identity_root_sha256: hex::encode(id_root),
        prev_directory_offset: Some(opened.locator.directory_offset.to_string()),
        prev_directory_len: Some(opened.locator.directory_len.to_string()),
        prev_directory_sha256: Some(hex::encode(opened.locator.directory_sha256)),
        capability_diff: None,
        license_aggregate: Some(license_aggregate_of(&restored.identity)),
    });

    append_generation_in_place(container_path, &opened, &mut restored, None, signing_key)?;
    store.check_and_record_generation(&restored.profile.file_uuid, next_gen, true)?;
    open_composite(container_path)
}

/// Rewrites `container_path` into a freshly compacted sibling file and
/// atomically renames it into place, reclaiming unreferenced dead packed bytes
/// while preserving `identity_root_sha256` and any existing ECDSA P-256
/// signature (`UNX-CON-08`, `UNX-CON-16`).
pub fn compact_composite(container_path: &Path, store: &ComponentStore) -> Result<OpenedComposite> {
    let opened = open_composite(container_path)?;
    let mut src_file = File::open(container_path)?;

    // Read SEG 0 bytes.
    let seg0_off: u64 = opened.directory.location.legacy_extents[0]
        .offset
        .parse()
        .unwrap_or(0);
    let seg0_len: u64 = opened.directory.location.legacy_extents[0]
        .byte_len
        .parse()
        .unwrap_or(0);
    let mut seg0_bytes = vec![0u8; seg0_len as usize];
    if seg0_len > 0 {
        src_file.seek(SeekFrom::Start(seg0_off))?;
        src_file.read_exact(&mut seg0_bytes)?;
    }

    // Materialise active packed blobs into temp files inside `store` so we can
    // write a compact sibling container without dead space.
    let mut packed_sources: BTreeMap<String, PathBuf> = BTreeMap::new();
    for blob in &opened.directory.identity.blobs {
        let Some(loc) = opened
            .directory
            .location
            .blob_locations
            .iter()
            .find(|l| l.sha256 == blob.sha256)
        else {
            continue;
        };
        if loc.storage_mode == "packed" {
            let store_blob = store.blob_path(&blob.sha256)?;
            if !store_blob.exists() {
                if let Some(parent) = store_blob.parent() {
                    fs::create_dir_all(parent)?;
                }
                let off: u64 = loc.offset.as_deref().unwrap_or("0").parse().unwrap_or(0);
                let len: u64 = blob.byte_len.parse().unwrap_or(0);
                src_file.seek(SeekFrom::Start(off))?;
                let mut take = (&mut src_file).take(len);
                let tmp = store_blob.with_extension(format!("compact.{}", std::process::id()));
                {
                    // DRV-15: the job's drive write guard, if it entered one.
                    let dir = tmp.parent().map(Path::to_path_buf).unwrap_or_default();
                    crate::write_guard::check_scope_floor(&dir, len)?;
                    let mut out = crate::write_guard::guarded_file(File::create(&tmp)?, &dir);
                    std::io::copy(&mut take, &mut out)?;
                    crate::write_guard::finish_guarded(out)?.sync_all()?;
                }
                fs::rename(&tmp, &store_blob)?;
            }
            packed_sources.insert(blob.sha256.clone(), store_blob);
        }
    }

    let next_gen = opened.locator.generation + 1;
    let mut new_dir = opened.directory.clone();
    new_dir.profile.generation = next_gen.to_string();
    let id_root = new_dir.refresh_identity_root()?;
    if hex::encode(id_root) != opened.directory.identity_root_sha256 {
        return fmt_err("internal invariant failure: compaction altered identity_root_sha256");
    }
    // Clear stale pre-compaction directory offsets from ledger since dead bytes are reclaimed.
    for entry in &mut new_dir.ledger.entries {
        entry.prev_directory_offset = None;
        entry.prev_directory_len = None;
        entry.prev_directory_sha256 = None;
    }
    new_dir.ledger.entries.push(LedgerEntry {
        generation: next_gen.to_string(),
        action: "compact".to_string(),
        summary: "Compacted container and reclaimed unreferenced extents".to_string(),
        identity_root_sha256: hex::encode(id_root),
        prev_directory_offset: None,
        prev_directory_len: None,
        prev_directory_sha256: None,
        capability_diff: Some(capability_diff(
            &opened.directory.identity,
            &new_dir.identity,
        )),
        license_aggregate: Some(license_aggregate_of(&new_dir.identity)),
    });

    let tmp_out = container_path.with_extension(format!("nxm.compact.{}", std::process::id()));
    write_compacted_file(
        &tmp_out,
        &seg0_bytes,
        &mut new_dir,
        &packed_sources,
        opened.signature.as_ref(),
    )?;
    fs::rename(&tmp_out, container_path)?;
    store.check_and_record_generation(&new_dir.profile.file_uuid, next_gen, false)?;
    open_composite(container_path)
}

// =============================================================================
// Internal Binary Layout & Validation Helpers
// =============================================================================

fn resolve_component_source(
    source: &ComponentSource,
    store: &ComponentStore,
    packed_sources: &mut BTreeMap<String, PathBuf>,
) -> Result<(BlobIdentity, BlobLocation)> {
    match source {
        ComponentSource::PackedFile(path) => {
            let blob_id = store.ingest_file(path, DEFAULT_CHUNK_SIZE_BYTES)?;
            let store_path = store.blob_path(&blob_id.sha256)?;
            packed_sources.insert(blob_id.sha256.clone(), store_path);
            let loc = BlobLocation {
                sha256: blob_id.sha256.clone(),
                storage_mode: "packed".to_string(),
                offset: Some("0".to_string()), // filled during file layout
                byte_len: Some(blob_id.byte_len.clone()),
                root_alias: None,
                rel_path_hint: None,
                parity_offset: None,
                parity_len: None,
                stripe_chunks: None,
            };
            Ok((blob_id, loc))
        }
        ComponentSource::LinkedFile {
            root_alias,
            rel_path,
        } => store.describe_linked_file(root_alias, rel_path, DEFAULT_CHUNK_SIZE_BYTES),
        ComponentSource::LinkedFileSet {
            root_alias,
            rel_paths,
        } => {
            if rel_paths.is_empty() {
                return fmt_err("linked file set needs at least one member");
            }
            let mut ordered = rel_paths.clone();
            ordered.sort();
            if ordered.windows(2).any(|w| w[0] == w[1]) {
                return fmt_err("linked file set has duplicate member paths");
            }
            let mut members = Vec::new();
            for rel in ordered {
                let canon = store.resolve_confined_link(root_alias, &rel)?;
                let mut f = File::open(&canon)?;
                let byte_len = f.metadata()?.len();
                let (full_sha, _, _) =
                    hash_blob_and_rfc6962_tree(&mut f, DEFAULT_CHUNK_SIZE_BYTES as usize)?;
                members.push(FileSetMember {
                    rel_name: rel.clone(),
                    byte_len: byte_len.to_string(),
                    sha256: hex::encode(full_sha),
                    offset: None,
                });
            }
            let set_sha = store.hash_linked_file_set(root_alias, &members)?;
            let total: u64 = members
                .iter()
                .map(|m| m.byte_len.parse::<u64>().unwrap_or(0))
                .sum();
            Ok((
                BlobIdentity {
                    sha256: set_sha,
                    byte_len: total.to_string(),
                    chunk_size_bytes: DEFAULT_CHUNK_SIZE_BYTES,
                    chunk_tree_root_sha256: String::new(),
                    kind: "file-set".to_string(),
                    members: Some(members),
                },
                BlobLocation {
                    sha256: String::new(),
                    storage_mode: "linked".to_string(),
                    offset: None,
                    byte_len: Some(total.to_string()),
                    root_alias: Some(root_alias.clone()),
                    rel_path_hint: None,
                    parity_offset: None,
                    parity_len: None,
                    stripe_chunks: None,
                },
            ))
        }
        ComponentSource::PackedFileSet(files) => {
            let identity = store.ingest_file_set(files, DEFAULT_CHUNK_SIZE_BYTES)?;
            let loc = BlobLocation {
                sha256: String::new(),
                storage_mode: "packed".to_string(),
                offset: Some("0".to_string()), // filled during file layout
                byte_len: Some(identity.byte_len.clone()),
                root_alias: None,
                rel_path_hint: None,
                parity_offset: None,
                parity_len: None,
                stripe_chunks: None,
            };
            let store_path = store.blob_path(&identity.sha256)?;
            packed_sources.insert(identity.sha256.clone(), store_path);
            Ok((identity, loc))
        }
    }
}

fn infer_features(locs: &[BlobLocation], signed: bool) -> Vec<String> {
    let mut feats = BTreeSet::new();
    feats.insert("composite-v2.1".to_string());
    if locs.iter().any(|l| l.storage_mode == "packed") {
        feats.insert("packed-blobs".to_string());
    }
    if locs.iter().any(|l| l.storage_mode == "linked") {
        feats.insert("linked-blobs".to_string());
    }
    if signed {
        feats.insert("ecdsa-p256".to_string());
    }
    feats.into_iter().collect()
}

fn write_fresh_composite_file(
    output_path: &Path,
    seg0_bytes: &[u8],
    dir: &mut NxmV21Directory,
    packed_sources: &BTreeMap<String, PathBuf>,
    signing_key: Option<(&[u8; 32], &str)>,
) -> Result<()> {
    let generation: u64 = dir.profile.generation.parse().unwrap_or(1);
    let id_root = dir.refresh_identity_root()?;
    let sig_env = if let Some((priv_key, signer_id)) = signing_key {
        Some(SignatureEnvelope::sign_p256(
            priv_key,
            signer_id,
            &dir.profile.file_uuid,
            generation,
            &id_root,
        )?)
    } else {
        None
    };
    write_compacted_file(
        output_path,
        seg0_bytes,
        dir,
        packed_sources,
        sig_env.as_ref(),
    )
}

#[allow(clippy::needless_range_loop)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
fn write_compacted_file(
    output_path: &Path,
    seg0_bytes: &[u8],
    dir: &mut NxmV21Directory,
    packed_sources: &BTreeMap<String, PathBuf>,
    sig_env: Option<&SignatureEnvelope>,
) -> Result<()> {
    let generation: u64 = dir.profile.generation.parse().unwrap_or(1);
    let mut cursor = PAGE_SIZE;

    // 1. Place SEG 0 at 4096.
    let seg0_off = cursor;
    let seg0_len = seg0_bytes.len() as u64;
    dir.location.legacy_extents[0] = LegacyExtent {
        offset: seg0_off.to_string(),
        byte_len: seg0_len.to_string(),
    };
    cursor = align_up(cursor + seg0_len.max(1), PAGE_SIZE)?;

    // 2. Place packed blobs (`4096`-aligned, avoiding HDF5 `512 * 2^k` superblock offsets).
    let mut planned_blobs: Vec<(u64, PathBuf)> = Vec::new();
    let mut updated_member_offsets = false;
    for loc in &mut dir.location.blob_locations {
        if loc.storage_mode == "packed" {
            let src = packed_sources.get(&loc.sha256).ok_or_else(|| {
                Error::Format(format!("missing packed source for {}", loc.sha256))
            })?;
            let first8 = read_first8(src)?;
            if &first8 == HDF5_MAGIC && is_hdf5_power_of_two_offset(cursor) {
                cursor += PAGE_SIZE;
            }
            let blen = fs::metadata(src)?.len();
            loc.offset = Some(cursor.to_string());
            loc.byte_len = Some(blen.to_string());
            // `UNX-CON-14`: record each member's absolute offset in packed
            // mode so a set's parts are addressable without copying.
            if let Some(identity) = dir
                .identity
                .blobs
                .iter_mut()
                .find(|b| b.sha256 == loc.sha256 && b.kind == "file-set")
            {
                let mut member_cursor = cursor;
                if let Some(members) = identity.members.as_mut() {
                    for m in members.iter_mut() {
                        m.offset = Some(member_cursor.to_string());
                        updated_member_offsets = true;
                        member_cursor = member_cursor
                            .checked_add(m.byte_len.parse().unwrap_or(0))
                            .ok_or_else(|| Error::Format("member offset overflow".into()))?;
                    }
                }
            }
            planned_blobs.push((cursor, src.clone()));
            cursor = align_up(cursor + blen.max(1), PAGE_SIZE)?;
        }
    }
    if updated_member_offsets {
        let new_root = dir.refresh_identity_root()?;
        if let Some(last) = dir.ledger.entries.last_mut() {
            last.identity_root_sha256 = hex::encode(new_root);
        }
    }

    // 3. Serialize JCS directory.
    let dir_bytes = dir.to_canonical_jcs_bytes()?;
    let dir_sha: [u8; 32] = Sha256::digest(&dir_bytes).into();
    let dir_off = cursor;
    let dir_len = dir_bytes.len() as u64;
    cursor = align_up(cursor + dir_len, PAGE_SIZE)?;

    // 4. Optional signature block.
    let (sig_off, sig_len, sig_bytes_opt) = if let Some(env) = sig_env {
        let sb = to_jcs_bytes(&serde_json::to_value(env)?)?;
        let so = cursor;
        let sl = sb.len() as u64;
        cursor = align_up(cursor + sl, PAGE_SIZE)?;
        (so, sl, Some(sb))
    } else {
        (0u64, 0u64, None)
    };

    // 5. Write file via sibling temp + fsync + rename (`UNX-SR-14`).
    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp = output_path.with_extension(format!("nxm.tmp.{}", std::process::id()));
    // Open read+write so `enforce_zip_tail_guard` can read back the tail before rename on Windows (OS error 5 on write-only).
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)?;
    f.write_all(&[0u8; PAGE_SIZE as usize])?; // Page 0 placeholder

    write_at_padded(&mut f, seg0_off, seg0_bytes)?;
    for (boff, bpath) in &planned_blobs {
        f.seek(SeekFrom::Start(*boff))?;
        let mut bf = File::open(bpath)?;
        std::io::copy(&mut bf, &mut f)?;
    }
    write_at_padded(&mut f, dir_off, &dir_bytes)?;
    if let Some(sb) = &sig_bytes_opt {
        write_at_padded(&mut f, sig_off, sb)?;
    }

    // Pad up to `cursor` and run ZIP EOCD tail guard (`UNX-SR-02`).
    pad_file_to(&mut f, cursor)?;
    cursor = enforce_zip_tail_guard(&mut f, cursor)?;

    // Build Page 0 (`NXM\x00\x02` + legacy Merkle + active locator slot).
    let mut seg_sha = [[0u8; 32]; 8];
    for idx in 0..8 {
        seg_sha[idx] = Sha256::digest(b"").into();
    }
    seg_sha[0] = Sha256::digest(seg0_bytes).into();
    let legacy_merkle = compute_nxm_segments_root(&seg_sha, 0);

    let mut flags = 0u16;
    if sig_len > 0 {
        flags |= LOCATOR_FLAG_HAS_SIGNATURE;
    }
    if !planned_blobs.is_empty() {
        flags |= LOCATOR_FLAG_HAS_PACKED_BLOBS;
    }

    let slot = ExtensionLocatorSlot {
        minor_version: 1,
        flags,
        generation,
        directory_offset: dir_off,
        directory_len: dir_len,
        directory_sha256: dir_sha,
        signature_offset: sig_off,
        signature_len: sig_len,
        logical_eof: cursor,
        slot_sha256: [0u8; 32],
    };
    let encoded_slot = slot.encode();

    let mut page0 = [0u8; PAGE_SIZE as usize];
    page0[0..8].copy_from_slice(&NXM_V2_MAGIC);
    page0[8] = 0;
    page0[16..48].copy_from_slice(&legacy_merkle);
    page0[48..56].copy_from_slice(&seg0_off.to_le_bytes());
    page0[56..64].copy_from_slice(&seg0_len.to_le_bytes());

    let slot_off = if generation % 2 == 1 {
        SLOT_A_OFFSET
    } else {
        SLOT_B_OFFSET
    };
    page0[slot_off..slot_off + SLOT_BYTE_LEN].copy_from_slice(&encoded_slot);

    f.seek(SeekFrom::Start(0))?;
    f.write_all(&page0)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, output_path)?;
    Ok(())
}

fn append_generation_in_place(
    container_path: &Path,
    opened: &OpenedComposite,
    new_dir: &mut NxmV21Directory,
    packed_to_append: Option<(String, PathBuf)>,
    signing_key: Option<(&[u8; 32], &str)>,
) -> Result<()> {
    // `UNX-DET-08`: every composite change re-derives the capability surface
    // and records the diff on its ledger entry - the re-derivation trigger.
    let diff = capability_diff(&opened.directory.identity, &new_dir.identity);
    if let Some(last) = new_dir.ledger.entries.last_mut() {
        if last.capability_diff.is_none() {
            last.capability_diff = Some(diff);
        }
    }
    let next_gen: u64 = new_dir.profile.generation.parse().unwrap();
    let id_root = NxmV21Directory::compute_identity_root_bytes(&new_dir.identity)?;
    let sig_env = if let Some((priv_key, signer_id)) = signing_key {
        Some(SignatureEnvelope::sign_p256(
            priv_key,
            signer_id,
            &new_dir.profile.file_uuid,
            next_gen,
            &id_root,
        )?)
    } else {
        None
    };
    append_generation_raw(
        container_path,
        opened,
        new_dir,
        packed_to_append,
        sig_env.as_ref(),
    )
}

fn append_generation_preserved_sig(
    container_path: &Path,
    opened: &OpenedComposite,
    new_dir: &mut NxmV21Directory,
) -> Result<()> {
    let diff = capability_diff(&opened.directory.identity, &new_dir.identity);
    if let Some(last) = new_dir.ledger.entries.last_mut() {
        if last.capability_diff.is_none() {
            last.capability_diff = Some(diff);
        }
    }
    append_generation_raw(
        container_path,
        opened,
        new_dir,
        None,
        opened.signature.as_ref(),
    )
}

fn append_generation_raw(
    container_path: &Path,
    opened: &OpenedComposite,
    new_dir: &NxmV21Directory,
    packed_to_append: Option<(String, PathBuf)>,
    sig_env: Option<&SignatureEnvelope>,
) -> Result<()> {
    let next_gen: u64 = new_dir.profile.generation.parse().unwrap();
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(container_path)?;
    let mut cursor = align_up(opened.locator.logical_eof, PAGE_SIZE)?;

    if let Some((sha, src_path)) = packed_to_append {
        let loc = new_dir
            .location
            .blob_locations
            .iter()
            .find(|l| l.sha256 == sha)
            .unwrap();
        let off: u64 = loc.offset.as_deref().unwrap().parse().unwrap();
        pad_file_to(&mut f, off)?;
        f.seek(SeekFrom::Start(off))?;
        let mut src = File::open(src_path)?;
        let written = std::io::copy(&mut src, &mut f)?;
        cursor = align_up(off + written.max(1), PAGE_SIZE)?;
    }

    let dir_bytes = new_dir.to_canonical_jcs_bytes()?;
    let dir_sha: [u8; 32] = Sha256::digest(&dir_bytes).into();
    let dir_off = cursor;
    let dir_len = dir_bytes.len() as u64;
    write_at_padded(&mut f, dir_off, &dir_bytes)?;
    cursor = align_up(dir_off + dir_len, PAGE_SIZE)?;

    let (sig_off, sig_len) = if let Some(env) = sig_env {
        let sb = to_jcs_bytes(&serde_json::to_value(env)?)?;
        let so = cursor;
        let sl = sb.len() as u64;
        write_at_padded(&mut f, so, &sb)?;
        cursor = align_up(so + sl, PAGE_SIZE)?;
        (so, sl)
    } else {
        (0u64, 0u64)
    };

    pad_file_to(&mut f, cursor)?;
    cursor = enforce_zip_tail_guard(&mut f, cursor)?;
    f.sync_all()?; // fsync appended payload BEFORE updating Page 0 ping-pong slot (`UNX-CON-02`)!

    let mut flags = 0u16;
    if sig_len > 0 {
        flags |= LOCATOR_FLAG_HAS_SIGNATURE;
    }
    if new_dir
        .location
        .blob_locations
        .iter()
        .any(|l| l.storage_mode == "packed")
    {
        flags |= LOCATOR_FLAG_HAS_PACKED_BLOBS;
    }

    let slot = ExtensionLocatorSlot {
        minor_version: 1,
        flags,
        generation: next_gen,
        directory_offset: dir_off,
        directory_len: dir_len,
        directory_sha256: dir_sha,
        signature_offset: sig_off,
        signature_len: sig_len,
        logical_eof: cursor,
        slot_sha256: [0u8; 32],
    };
    let encoded = slot.encode();
    let target_slot_off = if next_gen % 2 == 1 {
        SLOT_A_OFFSET as u64
    } else {
        SLOT_B_OFFSET as u64
    };
    f.seek(SeekFrom::Start(target_slot_off))?;
    f.write_all(&encoded)?;
    f.sync_all()?;
    Ok(())
}

fn validate_non_overlapping_extents(
    seg_table: &[(u64, u64); 8],
    dir: &NxmV21Directory,
    locator: &ExtensionLocatorSlot,
) -> Result<()> {
    let mut extents: Vec<(u64, u64, String)> = Vec::new();
    extents.push((0, PAGE_SIZE, "page0".to_string()));
    for (i, &(off, len)) in seg_table.iter().enumerate() {
        if len > 0 {
            let end = off
                .checked_add(len)
                .ok_or_else(|| Error::Format("legacy segment overflow".into()))?;
            extents.push((off, end, format!("seg{i}")));
        }
    }
    for loc in &dir.location.blob_locations {
        if loc.storage_mode == "packed" {
            let off: u64 = loc
                .offset
                .as_deref()
                .ok_or_else(|| Error::Format("packed blob missing offset".into()))?
                .parse()
                .map_err(|_| Error::Format("invalid packed blob offset".into()))?;
            let len: u64 = loc
                .byte_len
                .as_deref()
                .ok_or_else(|| Error::Format("packed blob missing byte_len".into()))?
                .parse()
                .map_err(|_| Error::Format("invalid packed blob byte_len".into()))?;
            if off < PAGE_SIZE || !off.is_multiple_of(PAGE_SIZE) {
                return fmt_err("packed blob offset must be >= 4096 and 4096-aligned");
            }
            if len > 0 {
                let end = off
                    .checked_add(len)
                    .ok_or_else(|| Error::Format("packed blob overflow".into()))?;
                extents.push((off, end, format!("blob:{}", loc.sha256)));
            }
        }
    }
    extents.push((
        locator.directory_offset,
        locator.directory_offset + locator.directory_len,
        "directory".to_string(),
    ));
    if locator.signature_len > 0 {
        extents.push((
            locator.signature_offset,
            locator.signature_offset + locator.signature_len,
            "signature".to_string(),
        ));
    }

    extents.sort_by_key(|e| e.0);
    for pair in extents.windows(2) {
        let (a_start, a_end, ref a_name) = pair[0];
        let (b_start, b_end, ref b_name) = pair[1];
        if a_end > locator.logical_eof || b_end > locator.logical_eof {
            return fmt_err("extent exceeds logical_eof");
        }
        if a_end > b_start {
            return fmt_err(format!(
                "overlapping container extents '{a_name}' [{a_start}..{a_end}) and '{b_name}' [{b_start}..{b_end})"
            ));
        }
    }
    Ok(())
}

fn align_up(val: u64, align: u64) -> Result<u64> {
    let rem = val % align;
    if rem == 0 {
        Ok(val)
    } else {
        val.checked_add(align - rem)
            .ok_or_else(|| Error::Format("offset alignment overflow".into()))
    }
}

fn is_hdf5_power_of_two_offset(offset: u64) -> bool {
    // HDF5 scans superblocks at 0, 512, 1024, 2048, 4096, 8192, ... (`512 * 2^k`).
    if offset < 512 || !offset.is_multiple_of(512) {
        return false;
    }
    let q = offset / 512;
    q.is_power_of_two()
}

fn read_first8(path: &Path) -> Result<[u8; 8]> {
    let mut f = File::open(path)?;
    let mut buf = [0u8; 8];
    let _ = f.read(&mut buf)?;
    Ok(buf)
}

fn contains_zip_eocd(buf: &[u8]) -> bool {
    buf.windows(4)
        .any(|w| w == ZIP_EOCD_MAGIC || w == ZIP_EOCD64_MAGIC)
}

fn enforce_zip_tail_guard(f: &mut File, logical_eof: u64) -> Result<u64> {
    let win = (ZIP_TAIL_WINDOW as u64).min(logical_eof);
    f.seek(SeekFrom::Start(logical_eof - win))?;
    let mut tail = vec![0u8; win as usize];
    f.read_exact(&mut tail)?;
    if contains_zip_eocd(&tail) {
        let next = logical_eof + ZIP_TAIL_GUARD_BYTES as u64;
        pad_file_to(f, next)?;
        Ok(next)
    } else {
        Ok(logical_eof)
    }
}

fn write_at_padded(f: &mut File, offset: u64, data: &[u8]) -> Result<()> {
    pad_file_to(f, offset)?;
    f.seek(SeekFrom::Start(offset))?;
    f.write_all(data)?;
    Ok(())
}

fn pad_file_to(f: &mut File, target_len: u64) -> Result<()> {
    let cur = f.metadata()?.len();
    if cur < target_len {
        f.seek(SeekFrom::Start(cur))?;
        let mut rem = target_len - cur;
        let zeros = [0u8; 4096];
        while rem > 0 {
            let chunk = rem.min(zeros.len() as u64) as usize;
            f.write_all(&zeros[..chunk])?;
            rem -= chunk as u64;
        }
    }
    Ok(())
}

fn sha256_bounded<R: Read>(r: &mut R, byte_len: u64) -> Result<[u8; 32]> {
    let mut h = Sha256::new();
    let mut take = r.take(byte_len);
    let mut buf = [0u8; 65_536];
    let mut total = 0u64;
    loop {
        let n = take.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        total += n as u64;
    }
    if total != byte_len {
        return fmt_err("unexpected EOF while hashing bounded extent");
    }
    Ok(h.finalize().into())
}

fn validate_sha256_hex(s: &str) -> Result<()> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return fmt_err(format!("invalid lowercase 64-hex sha256 '{s}'"));
    }
    Ok(())
}

fn validate_uuid(u: &str) -> Result<()> {
    if u.len() != 36
        || !u
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase() || b == b'-')
    {
        return fmt_err(format!("invalid lowercase UUID '{u}'"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn cmp10_a_composite_offers_exactly_the_prompt_help_it_can_serve() {
        let comp = |id: &str, role: &str| CompositeComponent {
            id: id.to_string(),
            name: id.to_string(),
            role: role.to_string(),
            format: "gguf".to_string(),
            blob_sha256: "0".repeat(64),
            required: true,
            view: None,
            props: Default::default(),
            tag_record: None,
        };
        // Both the language model and the vision path: both offers.
        let both = vec![
            comp("chat", "llm"),
            comp("tok", "tokenizer"),
            comp("eye", "vision-encoder"),
            comp("bridge", "mm-projector"),
        ];
        let offered = offer_prompt_help(&both);
        assert_eq!(offered.len(), 2, "{offered:?}");
        assert_eq!(offered[0].id, PROMPT_HELP_IMPROVE);
        assert_eq!(
            offered[0].stages,
            vec!["tok".to_string(), "chat".to_string()]
        );
        assert_eq!(offered[1].id, PROMPT_HELP_DESCRIBE);
        assert_eq!(
            offered[1].stages,
            vec!["eye".to_string(), "bridge".to_string(), "chat".to_string()]
        );
        for p in &offered {
            assert_eq!(p.capability, PROMPT_HELP_CAPABILITY);
        }
        // Every offer passes the same table validation the write path
        // enforces (contract-connected stages).
        validate_composite_tables(&both, &[], &offered).expect("the offers validate");
        // Only the language model: no describe offer, honest refusal.
        let lm_only = vec![comp("chat", "llm")];
        let offered = offer_prompt_help(&lm_only);
        assert_eq!(offered.len(), 1);
        assert_eq!(offered[0].id, PROMPT_HELP_IMPROVE);
        assert!(prompt_help_refusals(&lm_only)
            .iter()
            .any(|(id, r)| id == PROMPT_HELP_DESCRIBE && r.contains("no complete vision path")));
        // The vision path without the llm: neither offer (describe needs
        // the llm for the text; improve needs the llm).
        let vision_only = vec![
            comp("eye", "vision-encoder"),
            comp("bridge", "mm-projector"),
        ];
        assert!(offer_prompt_help(&vision_only).is_empty());
        assert_eq!(prompt_help_refusals(&vision_only).len(), 2);
        // Neither: nothing offered, both refusals named.
        let none = vec![comp("embed", "embedder")];
        assert!(offer_prompt_help(&none).is_empty());
        assert_eq!(prompt_help_refusals(&none).len(), 2);
        // The offers ride the export shape as data (the CMP-03 rows).
        let export = PipelineExport {
            schema: "nexus-pipeline-export-v1".to_string(),
            file_uuid: "u".to_string(),
            generation: 1,
            bindings: vec![],
            pipelines: offer_prompt_help(&both),
        };
        assert_eq!(export.pipelines.len(), 2);
    }

    use super::*;

    #[test]
    fn component_role_write_validation_accepts_only_the_vocabulary() {
        for role in COMPONENT_ROLES {
            assert!(
                validate_component_role(role).is_ok(),
                "role '{role}' must be accepted"
            );
        }
        // Assisted-generation companions are first-class (`AG-03`).
        assert!(COMPONENT_ROLES.contains(&"draft"));
        for bad in ["spaceship", "Backbone", "", "draft-head", "training-set"] {
            let e = validate_component_role(bad).unwrap_err().to_string();
            assert!(e.contains("unsupported component role"), "'{bad}' -> {e}");
            assert!(e.contains("backbone"), "error must name the allowed roles");
        }
    }

    #[test]
    fn component_role_findings_name_every_unknown_role_without_failing() {
        let mk = |id: &str, role: &str| CompositeComponent {
            id: id.to_string(),
            name: id.to_string(),
            role: role.to_string(),
            format: "gguf".to_string(),
            blob_sha256: "0".repeat(64),
            required: false,
            view: None,
            props: BTreeMap::new(),
            tag_record: None,
        };
        let comps = vec![
            mk("base", "backbone"),
            mk("md1", "medusa-head"),
            mk("d", "draft"),
        ];
        let findings = component_role_findings(&comps);
        assert_eq!(
            findings,
            vec!["unknown-component-role:md1:medusa-head".to_string()]
        );
        // A container written entirely with known roles has no findings.
        assert!(component_role_findings(&comps[..1]).is_empty());
    }
}
