// =============================================================================
// @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
// File: crates/nexus-runtime/src/nxn.rs
// Purpose: The `.nxn` Neuro-Synaptic profile container, v1 (plan task NNS-6, layout in
//          docs/roadmap/NEURO-SYNAPTIC-PLAN.md section 5). A small, signed, data-only sidecar that stores what was
//          measured about ONE exact base model: today the calibrated per-layer gate keeps (NNS-1c) and a suggested
//          gate level with the perplexities it was measured at. It names the base weights by SHA-256 and never
//          holds weights (decision NNS-D1). A profile only SUGGESTS: loading it never turns a gate on (NNS-D3).
// Inputs:  For writing: a `GateProfile`, the base digest, an optional suggestion, and this installation's
//          update-signing key. For reading: the bytes of a `.nxn` file (UNTRUSTED: may come from anywhere), the
//          digest of the base model the caller has loaded, and the set of signing-key ids the caller trusts.
// Outputs: `.nxn` bytes; or a verified `NxnProfile`; or a `Refusal` with a fixed, machine-readable code.
// Layout (little endian):
//   0x00  8  magic "NXN\x01\0\0\0\0"        0x08 2 version_major (1)   0x0A 2 version_minor (0)
//   0x0C  4  flags (bit 0: gate thresholds present; other bits must be 0)
//   0x10 32  base_sha256 (raw)              0x30 16 profile_uuid (random lineage id)
//   0x40  4  section_count (2..=16, includes the signature)
//   0x44  4  header_crc32 (IEEE, over the header with this field zero; corruption check only)
//   0x48 56  reserved, must be zero
//   0x80     section table: section_count x 56 B { kind u32, reserved u32 (0), offset u64, length u64, sha256 [32] }
//   then the sections, each starting on a 64-byte boundary, in table order, zero padding between them, no bytes
//   after the last one. The last section is the signature (kind 6): Ed25519 public key (32) || signature (64) over
//   "NEXUS-NXN-V1\n" || header || every other section's table entry (which carries that section's SHA-256).
// Section kinds: 1 modality map, 2 thresholds, 3 predictors, 4 fast-path tables, 5 expert hot/cold statistics,
//   6 signature, 7 efferent profile (OGEC-13, a generator component's measured numbers; `ogec_profile.rs`).
//   v1 implements 2, 6 and 7; 1, 3, 4 and 5 are reserved and refused until they are implemented; any other kind is
//   refused as unknown. Each kind may appear at most once. Flag bit 0 marks a thresholds section, bit 1 an
//   efferent section; a set bit without its section (or the reverse, for bit 1) is refused. A gate profile file
//   carries thresholds; an efferent file carries the efferent record and names the component (not a text model)
//   in base_sha256.
// Security controls:
//   - CWE-345 / CWE-347 / NIST SI-7: Ed25519 (`ring`, via `media_signing`) over a domain-separated message; every
//     section is bound by its SHA-256 in the signed table, so no byte of the file can change unnoticed. The key
//     must be in the caller's trusted set (deny by default: an empty set trusts nothing, NIST AC-3).
//   - Base binding: `base_sha256` must equal the payload digest of the loaded model, so a profile measured on one
//     model can never configure another.
//   - CWE-400 / CWE-770: whole-file cap (4 MiB) and section count cap checked before any parsing; layer count cap.
//   - CWE-125 / CWE-190 / CWE-787: every offset and length is checked with checked arithmetic against the buffer
//     before it is sliced; sections must be aligned, ordered, non-overlapping and cover the file exactly.
//   - CWE-20 / NIST SI-10: reserved fields must be zero, unknown flags and kinds are refused (never skipped), every
//     number is range-checked (`GateProfile::validate`, suggestion ranges).
//   - CWE-502 / CWE-94: plain numbers copied into owned structs; no pointer casts on untrusted bytes, no names,
//     paths, code or templates anywhere in the format.
//   - CWE-209 / CWE-532: refusals are fixed codes; they never echo file content.
// Dependencies: `ring` (CSPRNG for the lineage id), `sha2`, `hex`, and `media_signing` (Ed25519 sign / verify);
//   all already in this crate. No new crate.
// =============================================================================

use std::collections::BTreeSet;

use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};

use crate::media_signing::{MarkSignature, SigningKey};
use crate::neuro_gate::{GateProfile, LayerKeep, MAX_PROFILE_LAYERS, MIN_KEEP};

/// File magic (8 bytes).
pub const MAGIC: [u8; 8] = *b"NXN\x01\0\0\0\0";
/// Header size in bytes.
pub const HEADER_LEN: usize = 128;
/// One section-table entry in bytes.
pub const ENTRY_LEN: usize = 56;
/// Section alignment.
pub const ALIGN: usize = 64;
/// Largest `.nxn` file accepted (checked before parsing, CWE-400).
pub const MAX_FILE_BYTES: usize = 4 << 20;
/// Most sections in one file.
pub const MAX_SECTIONS: usize = 16;
/// Domain-separation prefix of the signed message.
const SIG_PREFIX: &[u8] = b"NEXUS-NXN-V1\n";
/// Section kinds.
pub const KIND_MODALITY: u32 = 1;
pub const KIND_THRESHOLDS: u32 = 2;
pub const KIND_PREDICTORS: u32 = 3;
pub const KIND_FAST_PATH: u32 = 4;
pub const KIND_EXPERT_STATS: u32 = 5;
pub const KIND_SIGNATURE: u32 = 6;
/// OGEC-13: the efferent profile record of a generator component (bytes owned by `ogec_profile`).
pub const KIND_EFFERENT: u32 = 7;
/// Header flag: a thresholds section is present.
pub const FLAG_GATE: u32 = 1;
/// Header flag: an efferent profile section is present (OGEC-13).
pub const FLAG_EFFERENT: u32 = 2;
/// Fixed part of the thresholds section before the per-layer rows.
const THRESH_FIXED: usize = 36;
/// One per-layer row of the thresholds section.
const THRESH_ROW: usize = 12;

/// Why a `.nxn` file was refused. The code is stable and never contains file content (CWE-209).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    TooLarge,
    Malformed,
    BadMagic,
    VersionUnsupported,
    FlagsInvalid,
    ReservedNotZero,
    HeaderCorrupt,
    SectionCount,
    SectionBounds,
    SectionDigest,
    KindUnknown,
    KindUnsupported,
    KindRepeated,
    SignatureMissing,
    SignatureInvalid,
    KeyNotTrusted,
    BaseMismatch,
    ThresholdsInvalid,
    SuggestionInvalid,
    EfferentInvalid,
}

impl Refusal {
    /// The fixed machine-readable code.
    pub fn code(self) -> &'static str {
        match self {
            Self::TooLarge => "nxn-too-large",
            Self::Malformed => "nxn-malformed",
            Self::BadMagic => "nxn-bad-magic",
            Self::VersionUnsupported => "nxn-version-unsupported",
            Self::FlagsInvalid => "nxn-flags-invalid",
            Self::ReservedNotZero => "nxn-reserved-not-zero",
            Self::HeaderCorrupt => "nxn-header-corrupt",
            Self::SectionCount => "nxn-section-count",
            Self::SectionBounds => "nxn-section-bounds",
            Self::SectionDigest => "nxn-section-digest",
            Self::KindUnknown => "nxn-kind-unknown",
            Self::KindUnsupported => "nxn-kind-unsupported",
            Self::KindRepeated => "nxn-kind-repeated",
            Self::SignatureMissing => "nxn-signature-missing",
            Self::SignatureInvalid => "nxn-signature-invalid",
            Self::KeyNotTrusted => "nxn-key-not-trusted",
            Self::BaseMismatch => "nxn-base-mismatch",
            Self::ThresholdsInvalid => "nxn-thresholds-invalid",
            Self::SuggestionInvalid => "nxn-suggestion-invalid",
            Self::EfferentInvalid => "nxn-efferent-invalid",
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

/// A gate level the profile suggests (the user still decides whether to turn it on, NNS-D3).
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize)]
#[serde(tag = "mode", rename_all = "lowercase")]
pub enum Suggestion {
    /// No suggestion: keep the gate off.
    None,
    /// `sdown=<keep>`.
    Sdown { keep: f32 },
    /// `sffn=<keep>`.
    Sffn { keep: f32 },
    /// `profile` (use the per-layer keeps of this file).
    Profile,
}

impl Suggestion {
    /// The `NEXUS_NNS_GATE` string for this suggestion (`off` for none).
    pub fn gate_setting(&self) -> String {
        match self {
            Self::None => "off".into(),
            Self::Sdown { keep } => format!("sdown={keep}"),
            Self::Sffn { keep } => format!("sffn={keep}"),
            Self::Profile => "profile".into(),
        }
    }
}

/// The content of a verified `.nxn` file.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct NxnProfile {
    /// Base model payload digest (lowercase hex) the profile was measured on.
    pub base_sha256: String,
    /// Random lineage id (hex), so later `.nxu` overlays can name the profile they extend.
    pub profile_uuid: String,
    /// Id of the key that signed it (first 16 hex characters of SHA-256 of the public key).
    pub key_id: String,
    /// Calibrated per-layer keeps.
    pub gate: GateProfile,
    /// Suggested gate level.
    pub suggestion: Suggestion,
    /// Perplexity with the gate off when the profile was measured (`None` = not measured).
    pub ppl_off: Option<f32>,
    /// Perplexity at the suggested level (`None` = not measured).
    pub ppl_suggested: Option<f32>,
}

// ---------------------------------------------------------------------------------------------------------------
// Little-endian helpers over a slice already checked to be long enough.
// ---------------------------------------------------------------------------------------------------------------

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn u64_at(b: &[u8], o: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(a)
}
fn f32_at(b: &[u8], o: usize) -> f32 {
    f32::from_bits(u32_at(b, o))
}

/// CRC-32 (IEEE 802.3, reflected, polynomial 0xEDB88320). A corruption check only: the signature is the
/// security control, so a plain bitwise implementation is enough and avoids a new dependency.
fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &byte in data {
        c ^= u32::from(byte);
        for _ in 0..8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
        }
    }
    !c
}

fn align_up(x: usize) -> Option<usize> {
    x.checked_add(ALIGN - 1).map(|v| v / ALIGN * ALIGN)
}

/// The milli-unit encoding of an optional perplexity (0 = not measured). Values are clamped to the u32 range.
fn ppl_to_milli(p: Option<f32>) -> u32 {
    match p {
        Some(v) if v.is_finite() && v > 0.0 => {
            (v as f64 * 1000.0).round().clamp(1.0, u32::MAX as f64) as u32
        }
        _ => 0,
    }
}
fn milli_to_ppl(m: u32) -> Option<f32> {
    (m > 0).then(|| (m as f64 / 1000.0) as f32)
}

// ---------------------------------------------------------------------------------------------------------------
// Thresholds section
// ---------------------------------------------------------------------------------------------------------------

fn encode_thresholds(
    gate: &GateProfile,
    suggestion: Suggestion,
    ppl_off: Option<f32>,
    ppl_suggested: Option<f32>,
) -> Result<Vec<u8>, Refusal> {
    gate.validate().map_err(|_| Refusal::ThresholdsInvalid)?;
    check_suggestion(suggestion)?;
    let mut s = Vec::with_capacity(THRESH_FIXED + THRESH_ROW * gate.layers.len());
    s.extend_from_slice(&gate.version.to_le_bytes());
    s.extend_from_slice(&gate.eps.to_le_bytes());
    s.extend_from_slice(&gate.percentile.to_le_bytes());
    s.extend_from_slice(&u32::try_from(gate.tokens).unwrap_or(u32::MAX).to_le_bytes());
    let (mode, keep) = match suggestion {
        Suggestion::None => (0u8, 0.0f32),
        Suggestion::Sdown { keep } => (1, keep),
        Suggestion::Sffn { keep } => (2, keep),
        Suggestion::Profile => (3, 0.0),
    };
    s.extend_from_slice(&[mode, 0, 0, 0]);
    s.extend_from_slice(&keep.to_le_bytes());
    s.extend_from_slice(&ppl_to_milli(ppl_off).to_le_bytes());
    s.extend_from_slice(&ppl_to_milli(ppl_suggested).to_le_bytes());
    s.extend_from_slice(&(gate.layers.len() as u32).to_le_bytes());
    for l in &gate.layers {
        let index = u32::try_from(l.index).map_err(|_| Refusal::ThresholdsInvalid)?;
        s.extend_from_slice(&index.to_le_bytes());
        s.extend_from_slice(&l.in_keep.to_le_bytes());
        s.extend_from_slice(&l.down_keep.to_le_bytes());
    }
    Ok(s)
}

fn check_suggestion(s: Suggestion) -> Result<(), Refusal> {
    let ok = |k: f32| k.is_finite() && (MIN_KEEP..=1.0).contains(&k);
    match s {
        Suggestion::Sdown { keep } | Suggestion::Sffn { keep } if !ok(keep) => {
            Err(Refusal::SuggestionInvalid)
        }
        _ => Ok(()),
    }
}

type Thresholds = (GateProfile, Suggestion, Option<f32>, Option<f32>);

/// Parses the thresholds section. `b` is exactly the section's bytes.
///
/// # Security
/// The length must equal the fixed part plus `layer_count` rows exactly; the layer count is capped before any
/// allocation (CWE-400); every value goes through `GateProfile::validate` and the suggestion range check (CWE-20).
fn decode_thresholds(b: &[u8]) -> Result<Thresholds, Refusal> {
    if b.len() < THRESH_FIXED {
        return Err(Refusal::ThresholdsInvalid);
    }
    let n = u32_at(b, 32) as usize;
    if n > MAX_PROFILE_LAYERS || b.len() != THRESH_FIXED + n * THRESH_ROW {
        return Err(Refusal::ThresholdsInvalid);
    }
    if b[17..20] != [0, 0, 0] {
        return Err(Refusal::ReservedNotZero);
    }
    let keep = f32_at(b, 20);
    let suggestion = match b[16] {
        0 if keep == 0.0 => Suggestion::None,
        1 => Suggestion::Sdown { keep },
        2 => Suggestion::Sffn { keep },
        3 if keep == 0.0 => Suggestion::Profile,
        _ => return Err(Refusal::SuggestionInvalid),
    };
    check_suggestion(suggestion)?;
    let layers = (0..n)
        .map(|i| {
            let o = THRESH_FIXED + i * THRESH_ROW;
            LayerKeep {
                index: u32_at(b, o) as usize,
                in_keep: f32_at(b, o + 4),
                down_keep: f32_at(b, o + 8),
            }
        })
        .collect();
    let gate = GateProfile {
        version: u32_at(b, 0),
        eps: f32_at(b, 4),
        percentile: f32_at(b, 8),
        tokens: u32_at(b, 12) as usize,
        layers,
    };
    gate.validate().map_err(|_| Refusal::ThresholdsInvalid)?;
    Ok((
        gate,
        suggestion,
        milli_to_ppl(u32_at(b, 24)),
        milli_to_ppl(u32_at(b, 28)),
    ))
}

// ---------------------------------------------------------------------------------------------------------------
// Writer
// ---------------------------------------------------------------------------------------------------------------

/// Parses a lowercase or uppercase 64-character hex SHA-256 into raw bytes.
pub fn parse_sha256_hex(s: &str) -> Option<[u8; 32]> {
    let v = hex::decode(s).ok()?;
    v.try_into().ok()
}

/// Builds and signs a `.nxn` v1 file for the base model with payload digest `base_sha256`.
///
/// # Errors
/// The gate profile or the suggestion is out of range (the writer refuses what the reader would refuse), or the
/// system random source failed.
///
/// # Security
/// Signs with the installation's update-signing key (Ed25519, NIST FIPS 186-5); the message is domain-separated
/// and covers the header and every section digest.
pub fn build(
    base_sha256: [u8; 32],
    gate: &GateProfile,
    suggestion: Suggestion,
    ppl_off: Option<f32>,
    ppl_suggested: Option<f32>,
    key: &SigningKey,
) -> Result<Vec<u8>, Refusal> {
    let thresholds = encode_thresholds(gate, suggestion, ppl_off, ppl_suggested)?;
    build_sections(
        base_sha256,
        FLAG_GATE,
        &[(KIND_THRESHOLDS, thresholds)],
        key,
    )
}

/// Builds a signed efferent profile file (OGEC-13) for the generator component whose SHA-256 is `component_sha256`.
///
/// # Errors
/// The record is out of range (`EfferentInvalid`), or the random source failed.
///
/// # Security
/// Same signature and layout rules as [`build`]; the record is validated before it is written.
pub fn build_efferent(
    component_sha256: [u8; 32],
    record: &crate::ogec_profile::EfferentProfile,
    key: &SigningKey,
) -> Result<Vec<u8>, Refusal> {
    let bytes = record.encode().map_err(|_| Refusal::EfferentInvalid)?;
    build_sections(
        component_sha256,
        FLAG_EFFERENT,
        &[(KIND_EFFERENT, bytes)],
        key,
    )
}

/// Writes header, the given content sections in order, and the signature section over the header and every
/// content section's table entry.
///
/// Public for tests and the `fuzz_nxn` target: it signs whatever section bytes it is given, so hostile content can
/// reach the checks that run after the signature. The typed writers [`build`] and [`build_efferent`] validate first.
///
/// # Errors
/// Fewer than one or more than `MAX_SECTIONS - 1` content sections, a file over `MAX_FILE_BYTES`, or a failed
/// random source.
///
/// # Security
/// Writing is not a trust boundary: every reader re-checks layout, digests, signature, trusted key and content
/// (CWE-20, CWE-345), so a file signed here is only accepted where its key is trusted.
pub fn build_sections(
    base_sha256: [u8; 32],
    flags: u32,
    content: &[(u32, Vec<u8>)],
    key: &SigningKey,
) -> Result<Vec<u8>, Refusal> {
    let count = content.len() + 1;
    if !(2..=MAX_SECTIONS).contains(&count) {
        return Err(Refusal::SectionCount);
    }
    let table_end = HEADER_LEN + count * ENTRY_LEN;
    let mut offs = Vec::with_capacity(content.len());
    let mut cur = table_end;
    for (_, b) in content {
        let o = align_up(cur).ok_or(Refusal::Malformed)?;
        offs.push(o);
        cur = o.checked_add(b.len()).ok_or(Refusal::Malformed)?;
    }
    let s_off = align_up(cur).ok_or(Refusal::Malformed)?;
    let file_len = s_off + 96;
    if file_len > MAX_FILE_BYTES {
        return Err(Refusal::TooLarge);
    }
    let mut out = vec![0u8; file_len];
    // Header.
    out[0..8].copy_from_slice(&MAGIC);
    out[8..10].copy_from_slice(&1u16.to_le_bytes());
    out[10..12].copy_from_slice(&0u16.to_le_bytes());
    out[12..16].copy_from_slice(&flags.to_le_bytes());
    out[16..48].copy_from_slice(&base_sha256);
    let mut uuid = [0u8; 16];
    // SECURITY: the lineage id comes from the OS CSPRNG (not a security secret, but never predictable).
    SystemRandom::new()
        .fill(&mut uuid)
        .map_err(|_| Refusal::Malformed)?;
    out[48..64].copy_from_slice(&uuid);
    out[64..68].copy_from_slice(&(count as u32).to_le_bytes());
    // Section table: the content sections, then the signature.
    let entry = |out: &mut [u8], i: usize, kind: u32, off: usize, len: usize, digest: &[u8]| {
        let o = HEADER_LEN + i * ENTRY_LEN;
        out[o..o + 4].copy_from_slice(&kind.to_le_bytes());
        out[o + 8..o + 16].copy_from_slice(&(off as u64).to_le_bytes());
        out[o + 16..o + 24].copy_from_slice(&(len as u64).to_le_bytes());
        out[o + 24..o + 56].copy_from_slice(digest);
    };
    for (i, ((kind, b), off)) in content.iter().zip(&offs).enumerate() {
        entry(&mut out, i, *kind, *off, b.len(), &Sha256::digest(b));
        out[*off..*off + b.len()].copy_from_slice(b);
    }
    let crc = crc32(&out[..HEADER_LEN]);
    out[68..72].copy_from_slice(&crc.to_le_bytes());
    // Sign the header and every content entry, then write the signature section and its entry.
    let msg = signed_message(
        &out[..HEADER_LEN],
        &out[HEADER_LEN..HEADER_LEN + content.len() * ENTRY_LEN],
    );
    let sig = key.sign(&msg);
    let mut sig_bytes = hex::decode(&sig.public_key).map_err(|_| Refusal::Malformed)?;
    sig_bytes.extend(hex::decode(&sig.sig).map_err(|_| Refusal::Malformed)?);
    if sig_bytes.len() != 96 {
        return Err(Refusal::Malformed);
    }
    out[s_off..s_off + 96].copy_from_slice(&sig_bytes);
    entry(
        &mut out,
        content.len(),
        KIND_SIGNATURE,
        s_off,
        96,
        &Sha256::digest(&sig_bytes),
    );
    Ok(out)
}

fn signed_message(header: &[u8], entries: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(SIG_PREFIX.len() + header.len() + entries.len());
    m.extend_from_slice(SIG_PREFIX);
    m.extend_from_slice(header);
    m.extend_from_slice(entries);
    m
}

// ---------------------------------------------------------------------------------------------------------------
// Reader
// ---------------------------------------------------------------------------------------------------------------

/// Parses, authenticates and validates a `.nxn` file.
///
/// `expected_base` is the payload digest of the model the caller has loaded; `trusted_keys` holds the key ids
/// (16 hex characters) whose signatures are accepted. An empty set accepts nothing.
///
/// # Errors
/// A [`Refusal`] for the first problem found; nothing is returned from a file that fails any check.
///
/// # Security
/// Order of checks: size cap, header shape and reserved fields, header CRC, section table bounds and layout,
/// every section digest, the signature and the trusted key, the base digest, and only then the section content.
pub fn parse_and_verify(
    bytes: &[u8],
    expected_base: &[u8; 32],
    trusted_keys: &BTreeSet<String>,
) -> Result<NxnProfile, Refusal> {
    let (flags, sections, key_id) = verify_container(bytes, expected_base, trusted_keys)?;
    let h = &bytes[..HEADER_LEN];
    let &(_, t_off, t_len) = sections
        .iter()
        .find(|s| s.0 == KIND_THRESHOLDS)
        .ok_or(Refusal::ThresholdsInvalid)?;
    if flags & FLAG_GATE == 0 {
        return Err(Refusal::FlagsInvalid);
    }
    let (gate, suggestion, ppl_off, ppl_suggested) =
        decode_thresholds(&bytes[t_off..t_off + t_len])?;
    Ok(NxnProfile {
        base_sha256: hex::encode(&h[16..48]),
        profile_uuid: hex::encode(&h[48..64]),
        key_id,
        gate,
        suggestion,
        ppl_off,
        ppl_suggested,
    })
}

/// A verified efferent profile (OGEC-13).
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct NxnEfferent {
    /// Component digest (lowercase hex) the numbers were measured on.
    pub component_sha256: String,
    /// Random lineage id (hex).
    pub profile_uuid: String,
    /// Id of the key that signed it.
    pub key_id: String,
    /// The measured numbers.
    pub profile: crate::ogec_profile::EfferentProfile,
}

/// Parses, authenticates and validates an efferent profile file (same container checks as [`parse_and_verify`],
/// with `expected_component` in place of the base model digest).
///
/// # Errors
/// A [`Refusal`]; `EfferentInvalid` when the record is missing or out of range.
pub fn parse_efferent(
    bytes: &[u8],
    expected_component: &[u8; 32],
    trusted_keys: &BTreeSet<String>,
) -> Result<NxnEfferent, Refusal> {
    let (flags, sections, key_id) = verify_container(bytes, expected_component, trusted_keys)?;
    let h = &bytes[..HEADER_LEN];
    let &(_, off, len) = sections
        .iter()
        .find(|s| s.0 == KIND_EFFERENT)
        .ok_or(Refusal::EfferentInvalid)?;
    if flags & FLAG_EFFERENT == 0 {
        return Err(Refusal::FlagsInvalid);
    }
    // SECURITY: the record is range-checked even though it is signed (a trusted signer can still err, CWE-20).
    let profile = crate::ogec_profile::EfferentProfile::decode(&bytes[off..off + len])
        .map_err(|_| Refusal::EfferentInvalid)?;
    Ok(NxnEfferent {
        component_sha256: hex::encode(&h[16..48]),
        profile_uuid: hex::encode(&h[48..64]),
        key_id,
        profile,
    })
}

/// The container checks shared by every reader: size, header, table, digests, signature, trusted key, base digest.
/// Returns the header flags, the sections (kind, offset, length) and the signing key id.
fn verify_container(
    bytes: &[u8],
    expected_base: &[u8; 32],
    trusted_keys: &BTreeSet<String>,
) -> Result<(u32, Vec<(u32, usize, usize)>, String), Refusal> {
    // SECURITY: size cap before any parsing (CWE-400).
    if bytes.len() > MAX_FILE_BYTES {
        return Err(Refusal::TooLarge);
    }
    if bytes.len() < HEADER_LEN {
        return Err(Refusal::Malformed);
    }
    let h = &bytes[..HEADER_LEN];
    if h[0..8] != MAGIC {
        return Err(Refusal::BadMagic);
    }
    if u16_at(h, 8) != 1 {
        return Err(Refusal::VersionUnsupported);
    }
    let flags = u32_at(h, 12);
    if flags & !(FLAG_GATE | FLAG_EFFERENT) != 0 {
        return Err(Refusal::FlagsInvalid);
    }
    // SECURITY: reserved bytes must be zero, so no hidden data rides along unsigned (CWE-20).
    if h[72..128].iter().any(|&b| b != 0) {
        return Err(Refusal::ReservedNotZero);
    }
    let mut zeroed = h.to_vec();
    zeroed[68..72].fill(0);
    if crc32(&zeroed) != u32_at(h, 68) {
        return Err(Refusal::HeaderCorrupt);
    }
    let count = u32_at(h, 64) as usize;
    if !(2..=MAX_SECTIONS).contains(&count) {
        return Err(Refusal::SectionCount);
    }
    let table_end = HEADER_LEN + count * ENTRY_LEN;
    if bytes.len() < table_end {
        return Err(Refusal::SectionBounds);
    }
    // Walk the table: aligned, ordered, non-overlapping, zero padding, ending exactly at the file end.
    let mut cursor = table_end;
    let mut kinds = BTreeSet::new();
    let mut sections: Vec<(u32, usize, usize)> = Vec::with_capacity(count);
    for i in 0..count {
        let e = &bytes[HEADER_LEN + i * ENTRY_LEN..HEADER_LEN + (i + 1) * ENTRY_LEN];
        let kind = u32_at(e, 0);
        if u32_at(e, 4) != 0 {
            return Err(Refusal::ReservedNotZero);
        }
        match kind {
            KIND_THRESHOLDS | KIND_SIGNATURE | KIND_EFFERENT => {}
            KIND_MODALITY | KIND_PREDICTORS | KIND_FAST_PATH | KIND_EXPERT_STATS => {
                return Err(Refusal::KindUnsupported)
            }
            _ => return Err(Refusal::KindUnknown),
        }
        if !kinds.insert(kind) {
            return Err(Refusal::KindRepeated);
        }
        // SECURITY: offsets and lengths from the file are checked with checked arithmetic before slicing
        // (CWE-125, CWE-190).
        let off = usize::try_from(u64_at(e, 8)).map_err(|_| Refusal::SectionBounds)?;
        let len = usize::try_from(u64_at(e, 16)).map_err(|_| Refusal::SectionBounds)?;
        let end = off.checked_add(len).ok_or(Refusal::SectionBounds)?;
        if off % ALIGN != 0 || off < cursor || end > bytes.len() || len == 0 {
            return Err(Refusal::SectionBounds);
        }
        if bytes[cursor..off].iter().any(|&b| b != 0) {
            return Err(Refusal::ReservedNotZero);
        }
        if Sha256::digest(&bytes[off..end]).as_slice() != &e[24..56] {
            return Err(Refusal::SectionDigest);
        }
        sections.push((kind, off, len));
        cursor = end;
    }
    if cursor != bytes.len() {
        return Err(Refusal::SectionBounds);
    }
    // The signature must be the last section and 96 bytes long.
    let &(last_kind, s_off, s_len) = sections.last().ok_or(Refusal::SignatureMissing)?;
    if last_kind != KIND_SIGNATURE {
        return Err(Refusal::SignatureMissing);
    }
    if s_len != 96 {
        return Err(Refusal::SignatureInvalid);
    }
    let public = &bytes[s_off..s_off + 32];
    let sig = MarkSignature {
        alg: "ed25519".into(),
        key_id: hex::encode(Sha256::digest(public))[..16].to_string(),
        public_key: hex::encode(public),
        sig: hex::encode(&bytes[s_off + 32..s_off + 96]),
    };
    let msg = signed_message(h, &bytes[HEADER_LEN..HEADER_LEN + (count - 1) * ENTRY_LEN]);
    let key_id = crate::media_signing::verify(&sig, &msg).map_err(|_| Refusal::SignatureInvalid)?;
    // SECURITY: deny by default; only keys the caller trusts are accepted (NIST AC-3, CWE-345).
    if !trusted_keys.contains(&key_id) {
        return Err(Refusal::KeyNotTrusted);
    }
    // SECURITY: a profile only ever applies to the exact model it was measured on.
    if &h[16..48] != expected_base.as_slice() {
        return Err(Refusal::BaseMismatch);
    }
    // SECURITY: the efferent flag and section come together or not at all (CWE-20).
    let has_efferent = sections.iter().any(|s| s.0 == KIND_EFFERENT);
    if has_efferent != (flags & FLAG_EFFERENT != 0) {
        return Err(Refusal::FlagsInvalid);
    }
    Ok((flags, sections, key_id))
}

// ---------------------------------------------------------------------------------------------------------------
// Measuring a model (used by `nexus-runtime nxn profile`)
// ---------------------------------------------------------------------------------------------------------------

/// Perplexity of `ids` under the engine's current gate setting, token by token on a fresh state (the gated path).
///
/// # Errors
/// Fewer than 2 tokens, or an engine error.
pub fn perplexity(engine: &crate::engine::NexusEngine, ids: &[u32]) -> crate::error::Result<f64> {
    if ids.len() < 2 {
        return Err(crate::error::RuntimeError::InvalidInput(
            "need at least 2 tokens".into(),
        ));
    }
    let mut st = engine.new_state()?;
    let mut nll = 0.0f64;
    for (p, &t) in ids.iter().enumerate() {
        let l = engine.forward_token(t, p, &mut st)?;
        if let Some(&next) = ids.get(p + 1) {
            let m = l.iter().cloned().fold(f32::NEG_INFINITY, f32::max);
            let lse = m as f64 + l.iter().map(|v| ((v - m) as f64).exp()).sum::<f64>().ln();
            let lt = *l.get(next as usize).ok_or_else(|| {
                crate::error::RuntimeError::InvalidInput("token id outside the vocabulary".into())
            })?;
            nll += lse - lt as f64;
        }
    }
    Ok((nll / (ids.len() - 1) as f64).exp())
}

/// One measured setting.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Measured {
    pub setting: String,
    pub perplexity: f64,
    pub ms_per_token: f64,
}

/// The result of profiling a model: the per-layer profile, the chosen suggestion and every measurement.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ProfileReport {
    pub gate: GateProfile,
    pub suggestion: Suggestion,
    pub ppl_off: f64,
    pub ppl_suggested: Option<f64>,
    pub measured: Vec<Measured>,
}

/// Measures a model and picks the safe suggestion (NNS-6): perplexity with the gate off, a calibrated per-layer
/// profile (NNS-1c) and `sffn` levels from 0.9 down to 0.5, all on `eval_ids`. The suggestion is the lowest `sffn`
/// keep whose perplexity stays within `max_rise` (e.g. 0.03 = 3 %) of gate-off, else the profile if it passes,
/// else none. The gate is restored to off afterwards.
///
/// # Errors
/// Engine errors, or `max_rise` outside `0..=1`.
pub fn profile_model(
    engine: &crate::engine::NexusEngine,
    calibration_ids: &[u32],
    eval_ids: &[u32],
    eps: f32,
    percentile: f32,
    max_rise: f64,
) -> crate::error::Result<ProfileReport> {
    use crate::neuro_gate::{ActivationGate, GateMode};
    if !(0.0..=1.0).contains(&max_rise) {
        return Err(crate::error::RuntimeError::InvalidInput(
            "max_rise must be in 0..=1".into(),
        ));
    }
    let run = |label: String, measured: &mut Vec<Measured>| -> crate::error::Result<f64> {
        let t = std::time::Instant::now();
        let ppl = perplexity(engine, eval_ids)?;
        let ms = t.elapsed().as_secs_f64() * 1000.0 / eval_ids.len() as f64;
        measured.push(Measured {
            setting: label,
            perplexity: ppl,
            ms_per_token: ms,
        });
        Ok(ppl)
    };
    let mut measured = Vec::new();
    engine.set_activation_gate(ActivationGate::default());
    let ppl_off = run("off".into(), &mut measured)?;
    let limit = ppl_off * (1.0 + max_rise);
    let gate = engine.calibrate_gate(calibration_ids, eps, percentile)?;
    let result = (|| -> crate::error::Result<(Suggestion, Option<f64>)> {
        let mut best: Option<(Suggestion, f64)> = None;
        for keep in [0.9f32, 0.8, 0.75, 0.7, 0.6, 0.5] {
            engine.set_activation_gate(ActivationGate {
                mode: GateMode::SparseFfn(keep),
                profile: false,
            });
            let ppl = run(format!("sffn={keep}"), &mut measured)?;
            if ppl <= limit {
                best = Some((Suggestion::Sffn { keep }, ppl));
            }
        }
        engine.set_gate_profile(Some(gate.clone()));
        engine.set_activation_gate(ActivationGate {
            mode: GateMode::Profile,
            profile: false,
        });
        let ppl = run(format!("profile eps={eps}"), &mut measured)?;
        if best.is_none() && ppl <= limit {
            best = Some((Suggestion::Profile, ppl));
        }
        Ok(best.map_or((Suggestion::None, None), |(s, p)| (s, Some(p))))
    })();
    // The gate always ends off, whatever happened above (NNS-D3).
    engine.set_activation_gate(ActivationGate::default());
    let (suggestion, ppl_suggested) = result?;
    Ok(ProfileReport {
        gate,
        suggestion,
        ppl_off,
        ppl_suggested,
        measured,
    })
}

// -----------------------------------------------------------------------------
// Auto-loading at model load (NNS-6 follow-up). Opt-in through environment variables; never turns the gate on.
// -----------------------------------------------------------------------------

/// Environment variable naming the `.nxn` file to load with a model: unset, empty or `off` = none (default),
/// `auto` = the sidecar `nxn profile` writes next to the model (`<model file name>.nxn`, e.g. `q.nexus.nxn`),
/// anything else = that path.
pub const ENV_NXN: &str = "NEXUS_NNS_NXN";
/// Environment variable with extra trusted signer key ids for auto-loading, comma-separated, 16 lowercase hex each.
pub const ENV_NXN_TRUST: &str = "NEXUS_NNS_NXN_TRUST";

/// Which `.nxn` file `NEXUS_NNS_NXN` asks for, given the model's path. `None` when auto-loading is off.
pub fn autoload_path(setting: Option<&str>, model: &std::path::Path) -> Option<std::path::PathBuf> {
    match setting.map(str::trim) {
        None | Some("") | Some("off") | Some("0") => None,
        Some("auto") => {
            let mut name = model.as_os_str().to_os_string();
            name.push(".nxn");
            Some(std::path::PathBuf::from(name))
        }
        Some(p) => Some(std::path::PathBuf::from(p)),
    }
}

/// Parses `NEXUS_NNS_NXN_TRUST`. Every entry must be a 16-character lowercase hex key id; one bad entry refuses the
/// whole list (fail closed: a typo never widens trust by accident, CWE-20).
pub fn parse_trust_list(setting: Option<&str>) -> Result<BTreeSet<String>, String> {
    let mut out = BTreeSet::new();
    for t in setting
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        // SECURITY: allow-list format for key ids (CWE-20).
        if t.len() != 16
            || !t
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(format!(
                "{ENV_NXN_TRUST} entries must be 16 lowercase hex characters"
            ));
        }
        out.insert(t.to_string());
    }
    Ok(out)
}

/// Reads a `.nxn` file with the size cap applied before and during the read (CWE-400): a file that grows past
/// [`MAX_FILE_BYTES`] between the size check and the read is still refused.
pub fn read_capped(path: &std::path::Path) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let f = std::fs::File::open(path).map_err(|e| format!("cannot open: {}", e.kind()))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("cannot stat: {}", e.kind()))?;
    // SECURITY: only a regular file (not a device or pipe that never ends) is read (CWE-400).
    if !meta.is_file() {
        return Err("not a regular file".into());
    }
    let len = meta.len();
    if len > MAX_FILE_BYTES as u64 {
        return Err(Refusal::TooLarge.code().into());
    }
    let mut bytes = Vec::with_capacity(len as usize);
    f.take(MAX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read: {}", e.kind()))?;
    if bytes.len() > MAX_FILE_BYTES {
        return Err(Refusal::TooLarge.code().into());
    }
    Ok(bytes)
}

/// Trusted signer set for auto-loading: this installation's update key (only if its key file already exists; it is
/// never created here) plus the ids in `NEXUS_NNS_NXN_TRUST`.
pub fn autoload_trusted_keys() -> Result<BTreeSet<String>, String> {
    let mut trusted = parse_trust_list(std::env::var(ENV_NXN_TRUST).ok().as_deref())?;
    if let Some(kp) = crate::nxu::default_key_path() {
        if kp.is_file() {
            trusted.insert(SigningKey::load_or_create_at(&kp)?.key_id());
        }
    }
    Ok(trusted)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> (SigningKey, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "nxn_key_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let k = SigningKey::load_or_create_at(&dir.join("ed25519.pk8")).unwrap();
        (k, dir)
    }

    fn profile() -> GateProfile {
        GateProfile {
            version: 1,
            eps: 0.05,
            percentile: 0.9,
            tokens: 170,
            layers: (0..4)
                .map(|i| LayerKeep {
                    index: i,
                    in_keep: 0.7,
                    down_keep: 0.6 + i as f32 * 0.05,
                })
                .collect(),
        }
    }

    const BASE: [u8; 32] = [7u8; 32];

    fn sample() -> (Vec<u8>, BTreeSet<String>, std::path::PathBuf) {
        let (k, dir) = key();
        let bytes = build(
            BASE,
            &profile(),
            Suggestion::Sffn { keep: 0.75 },
            Some(13.79),
            Some(14.8),
            &k,
        )
        .unwrap();
        (bytes, BTreeSet::from([k.key_id()]), dir)
    }

    /// Recomputes the header CRC after a deliberate header edit, so a test reaches the later checks.
    fn fix_crc(b: &mut [u8]) {
        b[68..72].fill(0);
        let c = crc32(&b[..HEADER_LEN]);
        b[68..72].copy_from_slice(&c.to_le_bytes());
    }

    #[test]
    fn efferent_profile_round_trip_and_refusals() {
        use crate::ogec_profile::EfferentProfile;
        let (k, dir) = key();
        let trusted = BTreeSet::from([k.key_id()]);
        let rec = EfferentProfile::sd_turbo_measured();
        let bytes = build_efferent(BASE, &rec, &k).unwrap();
        let e = parse_efferent(&bytes, &BASE, &trusted).unwrap();
        assert_eq!(e.profile, rec);
        assert_eq!(e.component_sha256, hex::encode(BASE));
        // Another component, an untrusted key, a flipped record byte: refused.
        assert_eq!(
            parse_efferent(&bytes, &[8u8; 32], &trusted),
            Err(Refusal::BaseMismatch)
        );
        assert_eq!(
            parse_efferent(&bytes, &BASE, &BTreeSet::new()),
            Err(Refusal::KeyNotTrusted)
        );
        let mut t = bytes.clone();
        let off = u64_at(&t, HEADER_LEN + 8) as usize;
        t[off + 4] ^= 1;
        assert_eq!(
            parse_efferent(&t, &BASE, &trusted),
            Err(Refusal::SectionDigest)
        );
        // Every single flipped byte anywhere in the file is refused (format rule for a new kind).
        for i in 0..bytes.len() {
            let mut f = bytes.clone();
            f[i] ^= 0x5a;
            assert!(parse_efferent(&f, &BASE, &trusted).is_err(), "byte {i}");
        }
        // A gate reader refuses an efferent file and the other way round.
        assert_eq!(
            parse_and_verify(&bytes, &BASE, &trusted),
            Err(Refusal::ThresholdsInvalid)
        );
        let (gate_file, _, gdir) = sample();
        assert_eq!(
            parse_efferent(&gate_file, &BASE, &trusted),
            Err(Refusal::EfferentInvalid)
        );
        // The efferent flag without its section is refused.
        let mut f = gate_file.clone();
        f[12] |= FLAG_EFFERENT as u8;
        fix_crc(&mut f);
        assert!(parse_and_verify(&f, &BASE, &trusted).is_err());
        // An out-of-range record is never written.
        assert_eq!(
            build_efferent(
                BASE,
                &EfferentProfile {
                    steps_default: 99,
                    ..rec
                },
                &k
            ),
            Err(Refusal::EfferentInvalid)
        );
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(gdir);
    }

    #[test]
    fn crc32_matches_the_standard_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn round_trip_keeps_every_value() {
        let (bytes, trusted, dir) = sample();
        let p = parse_and_verify(&bytes, &BASE, &trusted).unwrap();
        assert_eq!(p.gate, profile());
        assert_eq!(p.suggestion, Suggestion::Sffn { keep: 0.75 });
        assert_eq!(p.suggestion.gate_setting(), "sffn=0.75");
        assert_eq!((p.ppl_off, p.ppl_suggested), (Some(13.79), Some(14.8)));
        assert_eq!(p.base_sha256, hex::encode(BASE));
        assert_eq!(p.profile_uuid.len(), 32);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn trust_and_base_are_enforced() {
        let (bytes, trusted, dir) = sample();
        assert_eq!(
            parse_and_verify(&bytes, &BASE, &BTreeSet::new()),
            Err(Refusal::KeyNotTrusted)
        );
        assert_eq!(
            parse_and_verify(
                &bytes,
                &BASE,
                &BTreeSet::from(["0123456789abcdef".to_string()])
            ),
            Err(Refusal::KeyNotTrusted)
        );
        assert_eq!(
            parse_and_verify(&bytes, &[8u8; 32], &trusted),
            Err(Refusal::BaseMismatch)
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn every_single_byte_flip_is_refused() {
        let (bytes, trusted, dir) = sample();
        for i in 0..bytes.len() {
            let mut b = bytes.clone();
            b[i] ^= 0x01;
            assert!(
                parse_and_verify(&b, &BASE, &trusted).is_err(),
                "byte {i} flipped was accepted"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn truncation_extension_and_size_cap_are_refused() {
        let (bytes, trusted, dir) = sample();
        for n in [0, 10, HEADER_LEN, bytes.len() - 1] {
            assert!(parse_and_verify(&bytes[..n], &BASE, &trusted).is_err());
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(
            parse_and_verify(&longer, &BASE, &trusted),
            Err(Refusal::SectionBounds)
        );
        assert_eq!(
            parse_and_verify(&vec![0u8; MAX_FILE_BYTES + 1], &BASE, &trusted),
            Err(Refusal::TooLarge)
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn hostile_tables_are_refused_by_name() {
        let (bytes, trusted, dir) = sample();
        // Section count out of range.
        let mut b = bytes.clone();
        b[64..68].copy_from_slice(&1000u32.to_le_bytes());
        fix_crc(&mut b);
        assert_eq!(
            parse_and_verify(&b, &BASE, &trusted),
            Err(Refusal::SectionCount)
        );
        // A reserved kind and an unknown kind in the first entry.
        for (kind, want) in [
            (KIND_PREDICTORS, Refusal::KindUnsupported),
            (99, Refusal::KindUnknown),
        ] {
            let mut b = bytes.clone();
            b[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&kind.to_le_bytes());
            assert_eq!(parse_and_verify(&b, &BASE, &trusted), Err(want));
        }
        // An offset that points past the end, and one that wraps.
        for off in [u64::MAX - 8, 1 << 40] {
            let mut b = bytes.clone();
            b[HEADER_LEN + 8..HEADER_LEN + 16].copy_from_slice(&off.to_le_bytes());
            assert_eq!(
                parse_and_verify(&b, &BASE, &trusted),
                Err(Refusal::SectionBounds)
            );
        }
        // An unknown flag bit (bit 1 became the efferent flag with OGEC-13, so bit 2 is the unknown one now).
        let mut b = bytes.clone();
        b[12..16].copy_from_slice(&5u32.to_le_bytes());
        fix_crc(&mut b);
        assert_eq!(
            parse_and_verify(&b, &BASE, &trusted),
            Err(Refusal::FlagsInvalid)
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_writer_refuses_what_the_reader_would_refuse() {
        let (k, dir) = key();
        let mut bad = profile();
        bad.layers[0].in_keep = 0.01;
        assert_eq!(
            build(BASE, &bad, Suggestion::None, None, None, &k),
            Err(Refusal::ThresholdsInvalid)
        );
        assert_eq!(
            build(
                BASE,
                &profile(),
                Suggestion::Sdown { keep: 2.0 },
                None,
                None,
                &k
            ),
            Err(Refusal::SuggestionInvalid)
        );
        let mut nan = profile();
        nan.eps = f32::NAN;
        assert_eq!(
            build(BASE, &nan, Suggestion::None, None, None, &k),
            Err(Refusal::ThresholdsInvalid)
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn deterministic_pseudo_random_inputs_never_panic() {
        // A small built-in fuzz pass (the cargo-fuzz target is a follow-up): random buffers and random edits of a
        // valid file must always end in a refusal or a valid profile, never a panic.
        let (bytes, trusted, dir) = sample();
        let mut s = 0x9E37_79B9u32;
        let mut next = || {
            s ^= s << 13;
            s ^= s >> 17;
            s ^= s << 5;
            s
        };
        for _ in 0..2000 {
            let len = (next() as usize) % 600;
            let buf: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            let _ = parse_and_verify(&buf, &BASE, &trusted);
            let mut b = bytes.clone();
            for _ in 0..1 + next() % 4 {
                let i = next() as usize % b.len();
                b[i] = next() as u8;
            }
            let _ = parse_and_verify(&b, &BASE, &trusted);
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn autoload_setting_is_off_unless_set() {
        let m = std::path::Path::new("/models/q.nexus");
        for off in [None, Some(""), Some("off"), Some("0"), Some("  ")] {
            assert_eq!(autoload_path(off, m), None, "{off:?}");
        }
        assert_eq!(
            autoload_path(Some("auto"), m),
            Some(std::path::PathBuf::from("/models/q.nexus.nxn"))
        );
        assert_eq!(
            autoload_path(Some("/p/x.nxn"), m),
            Some(std::path::PathBuf::from("/p/x.nxn"))
        );
    }

    #[test]
    fn trust_list_is_all_or_nothing() {
        assert!(parse_trust_list(None).unwrap().is_empty());
        let ok = parse_trust_list(Some("0123456789abcdef, fedcba9876543210")).unwrap();
        assert_eq!(ok.len(), 2);
        for bad in [
            "0123456789ABCDEF",
            "0123456789abcde",
            "0123456789abcdef,xyz",
            "0123456789abcdeg",
        ] {
            assert!(parse_trust_list(Some(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn capped_read_refuses_large_files_and_directories() {
        let dir = std::env::temp_dir().join(format!("nxn_cap_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let big = dir.join("big.nxn");
        std::fs::write(&big, vec![0u8; MAX_FILE_BYTES + 1]).unwrap();
        assert_eq!(read_capped(&big).unwrap_err(), "nxn-too-large");
        assert!(read_capped(&dir).is_err(), "a directory is not read");
        assert!(read_capped(&dir.join("missing.nxn")).is_err());
        let small = dir.join("small.nxn");
        std::fs::write(&small, b"abc").unwrap();
        assert_eq!(read_capped(&small).unwrap(), b"abc");
        let _ = std::fs::remove_dir_all(dir);
    }
}
