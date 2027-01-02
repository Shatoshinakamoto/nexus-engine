//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-ollama/src/nxm_segment_crypto.rs
// @security NIST SP 800-53 SC-28 / SC-13 / SC-12 / SI-7, FIPS 197 (AES), SP 800-38D (GCM),
//           SP 800-56C / RFC 5869 (HKDF), CWE-311, CWE-327, CWE-323, CWE-345, CWE-190, CWE-400
// Purpose: fourth mode `CAP-028` "Encrypted-at-Rest Per-Segment Envelopes (Selective Segment
//          Encryption)" for `.nxm` v2 containers ([`crate::safetensors_nx::NxmV2Container`]).
//          Chosen segments (for example SEG 4 engrams and SEG 7 adapters) are encrypted page by
//          page while the base weights (SEG 2) and the readable superblock/DAG (SEG 0/1) stay
//          plain, and any single 4096-byte page can be decrypted on its own without touching the
//          rest of the segment (random access, no whole-file decrypt before mapping).
// Inputs:  a 32-byte master key held by the caller (never stored in the container), segment
//          bytes, and untrusted envelope bytes read back from disk.
// Outputs: envelope bytes (header + authenticated pages) and decrypted pages.
// Trust boundaries: envelope bytes are untrusted; every header field is bounds checked and
//          every page is authenticated before any plaintext is returned (fail closed).
// Envelope format (all integers little-endian):
//   magic "NXSEGv1\0" (8) | salt (32, random per encryption) | plaintext_len u64 | page_count u64
//   then page_count records of (ciphertext of <= 4096 plaintext bytes || 16-byte GCM tag).
// Crypto design:
//   - Per-envelope key = HKDF-SHA256(salt, master, info = "NXM_V2_SEG_KEY_V1:" || segment index).
//     A fresh random salt per encryption gives a fresh key, so the page-index nonce below is
//     never reused under one key (CWE-323).
//   - AES-256-GCM per page, nonce = 4 zero bytes || page index (u64 big-endian).
//   - AAD = "NXSE1" || segment index || page index || plaintext_len || page_count, so pages
//     cannot be swapped between positions or segments and the header cannot be edited.
//   - Deviation from the encyclopedia text (which names AES-256-XTS or ChaCha20): XTS has no
//     authentication, and this project's rules prefer AES-GCM, so GCM is used; the cost is
//     16 bytes per 4096-byte page (0.39 %).
// Dependencies: `ring` 0.17.14 (already pinned in the workspace for Ed25519; provides AES-GCM,
//          HKDF and the system CSPRNG; vetted library, no home-made crypto, CWE-327).
// =============================================================================

use crate::error::{Error, Result};
use crate::safetensors_nx::NxmV2Container;
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::hkdf::{Salt, HKDF_SHA256};
use ring::rand::{SecureRandom, SystemRandom};

/// Magic bytes at the start of every encrypted segment envelope.
pub const NXSE_MAGIC: &[u8; 8] = b"NXSEGv1\0";
/// Plaintext bytes per encrypted page (one OS page, matching `SAFETENSORS_NX_PAGE_ALIGNMENT`).
pub const NXSE_PAGE: usize = 4096;
/// AES-GCM tag bytes appended to each page.
pub const NXSE_TAG: usize = 16;
/// Random salt bytes per envelope.
pub const NXSE_SALT: usize = 32;
/// Envelope header bytes: magic, salt, plaintext length, page count.
pub const NXSE_HEADER: usize = 8 + NXSE_SALT + 8 + 8;
/// Segments that may be encrypted: SEG 2..=7. SEG 0 (superblock JSON) and SEG 1 (execution DAG)
/// stay readable so a loader can learn the layout without the key.
pub const NXSE_ENCRYPTABLE_MASK: u8 = 0b1111_1100;
/// Largest segment accepted for encryption (64 GiB): bounds page counts and allocations (CWE-400).
pub const NXSE_MAX_SEGMENT_BYTES: u64 = 64 << 30;

/// A 32-byte master key for segment encryption.
///
/// # Security
/// The bytes are overwritten when the key is dropped and are never printed by `Debug`
/// (CWE-532, NIST SC-12). The key is never written into the container.
pub struct SegmentMasterKey([u8; 32]);

impl SegmentMasterKey {
    /// Wraps caller-provided key bytes. Refuses anything that is not exactly 32 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| Error::Security("segment master key must be exactly 32 bytes".into()))?;
        Ok(Self(arr))
    }

    /// Generates a fresh key from the operating system CSPRNG (NIST SC-13, never `rand()`).
    pub fn generate() -> Result<Self> {
        let mut k = [0u8; 32];
        SystemRandom::new()
            .fill(&mut k)
            .map_err(|_| Error::Security("system random generator unavailable".into()))?;
        Ok(Self(k))
    }
}

impl Drop for SegmentMasterKey {
    fn drop(&mut self) {
        // SECURITY: wipe key material on drop; volatile writes keep the compiler from removing
        // the "dead" stores (CWE-226 / CWE-244).
        for b in self.0.iter_mut() {
            // SAFETY: `b` is a valid, aligned, exclusive reference into our own array.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

impl std::fmt::Debug for SegmentMasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // SECURITY: never print key bytes (CWE-532).
        f.write_str("SegmentMasterKey(<redacted>)")
    }
}

/// Parsed, bounds-checked envelope header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EnvelopeHeader {
    salt: [u8; NXSE_SALT],
    plaintext_len: u64,
    page_count: u64,
}

/// Number of pages a plaintext of `len` bytes needs (an empty segment still has zero pages).
fn pages_for(len: u64) -> u64 {
    len.div_ceil(NXSE_PAGE as u64)
}

/// Exact envelope length for a plaintext length, with checked arithmetic (CWE-190).
fn envelope_len(plaintext_len: u64) -> Result<usize> {
    let pages = pages_for(plaintext_len);
    let total = (NXSE_HEADER as u64)
        .checked_add(plaintext_len)
        .and_then(|v| v.checked_add(pages.checked_mul(NXSE_TAG as u64)?))
        .ok_or_else(|| Error::Format("segment envelope size overflows".into()))?;
    usize::try_from(total).map_err(|_| Error::Format("segment envelope too large".into()))
}

fn parse_header(envelope: &[u8]) -> Result<EnvelopeHeader> {
    // SECURITY: every field is validated before any page is read (CWE-125, CWE-20).
    if envelope.len() < NXSE_HEADER || &envelope[..8] != NXSE_MAGIC {
        return Err(Error::Format(
            "not an encrypted .nxm v2 segment envelope".into(),
        ));
    }
    let mut salt = [0u8; NXSE_SALT];
    salt.copy_from_slice(&envelope[8..8 + NXSE_SALT]);
    let o = 8 + NXSE_SALT;
    let plaintext_len = u64::from_le_bytes(envelope[o..o + 8].try_into().expect("8 bytes"));
    let page_count = u64::from_le_bytes(envelope[o + 8..o + 16].try_into().expect("8 bytes"));
    if plaintext_len > NXSE_MAX_SEGMENT_BYTES || page_count != pages_for(plaintext_len) {
        return Err(Error::Format(
            "segment envelope header is inconsistent".into(),
        ));
    }
    if envelope.len() != envelope_len(plaintext_len)? {
        // SECURITY: truncated or extended envelopes are refused outright (CWE-345).
        return Err(Error::Format(
            "segment envelope length does not match its header".into(),
        ));
    }
    Ok(EnvelopeHeader {
        salt,
        plaintext_len,
        page_count,
    })
}

/// Derives the per-envelope AES-256-GCM key with HKDF-SHA256 (RFC 5869, NIST SP 800-56C).
fn derive_key(master: &SegmentMasterKey, salt: &[u8; NXSE_SALT], seg_idx: u8) -> LessSafeKey {
    let prk = Salt::new(HKDF_SHA256, salt).extract(&master.0);
    let idx = [seg_idx];
    let info: [&[u8]; 2] = [b"NXM_V2_SEG_KEY_V1:", &idx];
    // The output length is fixed by the AES_256_GCM algorithm (32 bytes), far below HKDF's
    // 255 * 32 limit, so `expand` cannot fail here.
    let okm = prk
        .expand(&info, &AES_256_GCM)
        .expect("HKDF output length is valid");
    LessSafeKey::new(UnboundKey::from(okm))
}

fn page_nonce(page_idx: u64) -> Nonce {
    let mut n = [0u8; aead::NONCE_LEN];
    n[4..].copy_from_slice(&page_idx.to_be_bytes());
    Nonce::assume_unique_for_key(n)
}

fn page_aad(seg_idx: u8, page_idx: u64, h: &EnvelopeHeader) -> [u8; 5 + 1 + 24] {
    let mut a = [0u8; 30];
    a[..5].copy_from_slice(b"NXSE1");
    a[5] = seg_idx;
    a[6..14].copy_from_slice(&page_idx.to_le_bytes());
    a[14..22].copy_from_slice(&h.plaintext_len.to_le_bytes());
    a[22..30].copy_from_slice(&h.page_count.to_le_bytes());
    a
}

/// Encrypts one segment into an envelope, page by page.
///
/// * `seg_idx` - segment index 2..=7 (bound into every page's AAD).
/// * `plaintext` - segment bytes, at most [`NXSE_MAX_SEGMENT_BYTES`].
///
/// # Security
/// A fresh random salt (and therefore key) per call prevents nonce reuse (CWE-323); every page is
/// authenticated (NIST SC-28, SC-13).
pub fn encrypt_segment(
    master: &SegmentMasterKey,
    seg_idx: u8,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    if seg_idx > 7 || (NXSE_ENCRYPTABLE_MASK >> seg_idx) & 1 == 0 {
        return Err(Error::Security(format!(
            "segment {seg_idx} cannot be encrypted (only SEG 2..7)"
        )));
    }
    let plaintext_len = plaintext.len() as u64;
    if plaintext_len > NXSE_MAX_SEGMENT_BYTES {
        return Err(Error::Security("segment too large to encrypt".into()));
    }
    let mut salt = [0u8; NXSE_SALT];
    SystemRandom::new()
        .fill(&mut salt)
        .map_err(|_| Error::Security("system random generator unavailable".into()))?;
    let h = EnvelopeHeader {
        salt,
        plaintext_len,
        page_count: pages_for(plaintext_len),
    };
    let key = derive_key(master, &salt, seg_idx);
    let mut out = Vec::with_capacity(envelope_len(plaintext_len)?);
    out.extend_from_slice(NXSE_MAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&h.plaintext_len.to_le_bytes());
    out.extend_from_slice(&h.page_count.to_le_bytes());
    for (i, chunk) in plaintext.chunks(NXSE_PAGE).enumerate() {
        let page_idx = i as u64;
        let mut buf = chunk.to_vec();
        key.seal_in_place_append_tag(
            page_nonce(page_idx),
            Aad::from(page_aad(seg_idx, page_idx, &h)),
            &mut buf,
        )
        .map_err(|_| Error::Security("segment page encryption failed".into()))?;
        out.extend_from_slice(&buf);
    }
    Ok(out)
}

/// Number of pages in an envelope (after full header validation).
pub fn envelope_page_count(envelope: &[u8]) -> Result<u64> {
    Ok(parse_header(envelope)?.page_count)
}

/// Decrypts and authenticates a single page of an envelope without touching any other page.
///
/// # Errors
/// `Error::Format` for a malformed envelope or out-of-range page; `Error::Security` when the
/// page fails authentication (wrong key, tampered bytes, moved page). No plaintext is returned
/// on failure (fail closed, CWE-345).
pub fn decrypt_segment_page(
    master: &SegmentMasterKey,
    seg_idx: u8,
    envelope: &[u8],
    page_idx: u64,
) -> Result<Vec<u8>> {
    let h = parse_header(envelope)?;
    if page_idx >= h.page_count {
        return Err(Error::Format(format!(
            "page {page_idx} is outside the segment ({} pages)",
            h.page_count
        )));
    }
    // Page offsets are computed with checked arithmetic; every full page is NXSE_PAGE + tag.
    let rec = (NXSE_PAGE + NXSE_TAG) as u64;
    let start = (NXSE_HEADER as u64)
        .checked_add(
            page_idx
                .checked_mul(rec)
                .ok_or_else(|| Error::Format("page offset overflows".into()))?,
        )
        .ok_or_else(|| Error::Format("page offset overflows".into()))?;
    let plain_len = if page_idx + 1 == h.page_count {
        h.plaintext_len - page_idx * NXSE_PAGE as u64
    } else {
        NXSE_PAGE as u64
    };
    let start =
        usize::try_from(start).map_err(|_| Error::Format("page offset too large".into()))?;
    let end = start + plain_len as usize + NXSE_TAG;
    let mut buf = envelope
        .get(start..end)
        .ok_or_else(|| Error::Format("page lies outside the envelope".into()))?
        .to_vec();
    let key = derive_key(master, &h.salt, seg_idx);
    let plain = key
        .open_in_place(
            page_nonce(page_idx),
            Aad::from(page_aad(seg_idx, page_idx, &h)),
            &mut buf,
        )
        .map_err(|_| Error::Security("segment page failed authentication".into()))?;
    Ok(plain.to_vec())
}

/// Decrypts a whole envelope (every page authenticated).
pub fn decrypt_segment(master: &SegmentMasterKey, seg_idx: u8, envelope: &[u8]) -> Result<Vec<u8>> {
    let h = parse_header(envelope)?;
    let mut out = Vec::with_capacity(h.plaintext_len as usize);
    for p in 0..h.page_count {
        out.extend_from_slice(&decrypt_segment_page(master, seg_idx, envelope, p)?);
    }
    Ok(out)
}

fn segment_mut(c: &mut NxmV2Container, idx: u8) -> &mut Vec<u8> {
    match idx {
        2 => &mut c.seg2_tiled_weights,
        3 => &mut c.seg3_ssm_state_templates,
        4 => &mut c.seg4_spatial_engram_index,
        5 => &mut c.seg5_verifier_grammar_contracts,
        6 => &mut c.seg6_multimodal_codecs,
        _ => &mut c.seg7_cow_episodic_adapter_ring,
    }
}

fn segment_ref(c: &NxmV2Container, idx: u8) -> &[u8] {
    match idx {
        2 => &c.seg2_tiled_weights,
        3 => &c.seg3_ssm_state_templates,
        4 => &c.seg4_spatial_engram_index,
        5 => &c.seg5_verifier_grammar_contracts,
        6 => &c.seg6_multimodal_codecs,
        _ => &c.seg7_cow_episodic_adapter_ring,
    }
}

impl NxmV2Container {
    /// Encrypts the segments named in `mask` (bit i = SEG i) and records them in
    /// `encrypted_segments_mask`, then re-seals the global Merkle root (computed over the
    /// ciphertext, so integrity can be checked without the key).
    ///
    /// Refuses SEG 0/1 and segments that are already encrypted.
    pub fn encrypt_segments(&mut self, master: &SegmentMasterKey, mask: u8) -> Result<()> {
        if mask & !NXSE_ENCRYPTABLE_MASK != 0 {
            return Err(Error::Security("SEG 0 and SEG 1 must stay readable".into()));
        }
        if mask & self.encrypted_segments_mask != 0 {
            return Err(Error::Security(
                "a segment in the mask is already encrypted".into(),
            ));
        }
        // Encrypt into a staging list first so a failure leaves the container unchanged.
        let mut staged = Vec::new();
        for idx in 2u8..=7 {
            if (mask >> idx) & 1 == 1 {
                staged.push((idx, encrypt_segment(master, idx, segment_ref(self, idx))?));
            }
        }
        for (idx, env) in staged {
            *segment_mut(self, idx) = env;
        }
        self.encrypted_segments_mask |= mask;
        self.global_merkle_root = self.compute_global_merkle_root();
        Ok(())
    }

    /// Decrypts one page of an encrypted segment (random access, `CAP-028`).
    pub fn decrypt_segment_page(
        &self,
        master: &SegmentMasterKey,
        idx: u8,
        page: u64,
    ) -> Result<Vec<u8>> {
        self.require_encrypted(idx)?;
        decrypt_segment_page(master, idx, segment_ref(self, idx), page)
    }

    /// Decrypts a whole encrypted segment.
    pub fn decrypt_segment(&self, master: &SegmentMasterKey, idx: u8) -> Result<Vec<u8>> {
        self.require_encrypted(idx)?;
        decrypt_segment(master, idx, segment_ref(self, idx))
    }

    fn require_encrypted(&self, idx: u8) -> Result<()> {
        if idx > 7 || (self.encrypted_segments_mask >> idx) & 1 == 0 {
            return Err(Error::Format(format!("segment {idx} is not encrypted")));
        }
        Ok(())
    }
}
