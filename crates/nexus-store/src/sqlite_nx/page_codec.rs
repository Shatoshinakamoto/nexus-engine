// =============================================================================
// File: crates/nexus-store/src/sqlite_nx/page_codec.rs
// Purpose: SQLCipher-style page codec for SQLite-NX (related to CAP-280): every SQLite
//          page of the database image is sealed separately with AES-256-GCM, a fresh
//          random 96-bit nonce per page, and associated data binding the page to its index
//          and to the image header (page size, page count, database id). Swapping, dropping,
//          truncating, reordering or editing any page or the header fails authentication.
//          `SqliteNx::export_encrypted` / `SqliteNx::open_encrypted` move a whole database
//          in and out of this format (the decrypted image lives only in memory).
// Keys:    come from the caller. The TPM-sealed key source (the "hardware" part of CAP-280)
//          is `nexus_mesh::hwdb` (2026-12-19), verified on the PC (FM-PC-VII-3).
// Inputs:  a database image or an encrypted blob, a 32-byte key from the caller.
// Outputs: encrypted blob / decrypted in-memory database.
// Security controls: NIST SC-28 (data at rest), SC-13 / FIPS 197 + SP 800-38D (AES-GCM via
//          ring, CWE-327), CWE-345 (authenticated pages + header), CWE-330 (nonces from
//          ring::rand::SystemRandom, a CSPRNG), CWE-400 (size limits checked before alloc).
// Dependencies: ring 0.17.14 (workspace pin).
// =============================================================================

use super::SqliteNx;
use crate::StoreError;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::Connection;

pub const MAGIC: &[u8; 6] = b"NXPC1\0";
/// magic(6) + page_size(4) + page_count(4) + db_id(16)
pub const HEADER_LEN: usize = 30;
pub const TAG_LEN: usize = 16;
/// Largest image accepted (CWE-400): 4 GiB worth of pages is far above any agent DB.
pub const MAX_PAGES: u32 = 1 << 20;

fn key(k: &[u8; 32]) -> Result<LessSafeKey, StoreError> {
    UnboundKey::new(&AES_256_GCM, k)
        .map(LessSafeKey::new)
        .map_err(|_| StoreError::Validation("bad key".into()))
}

fn aad(header: &[u8], index: u32) -> Vec<u8> {
    let mut a = Vec::with_capacity(HEADER_LEN + 4);
    a.extend_from_slice(header);
    a.extend_from_slice(&index.to_le_bytes());
    a
}

/// Page size from a SQLite header (bytes 16..18, big-endian; 1 means 65536).
pub fn sqlite_page_size(image: &[u8]) -> Result<usize, StoreError> {
    if image.len() < 100 || &image[..16] != b"SQLite format 3\0" {
        return Err(StoreError::Validation("not a SQLite database image".into()));
    }
    let raw = u16::from_be_bytes([image[16], image[17]]) as usize;
    let ps = if raw == 1 { 65536 } else { raw };
    if !(512..=65536).contains(&ps) || !ps.is_power_of_two() || !image.len().is_multiple_of(ps) {
        return Err(StoreError::Validation(
            "bad page size or truncated image".into(),
        ));
    }
    Ok(ps)
}

/// Encrypts a SQLite image page by page.
pub fn encrypt_image(image: &[u8], k: &[u8; 32], db_id: &[u8; 16]) -> Result<Vec<u8>, StoreError> {
    let ps = sqlite_page_size(image)?;
    let pages = (image.len() / ps) as u32;
    if pages > MAX_PAGES {
        return Err(StoreError::Validation("image too large".into()));
    }
    let lk = key(k)?;
    let rng = SystemRandom::new();
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(MAGIC);
    header.extend_from_slice(&(ps as u32).to_le_bytes());
    header.extend_from_slice(&pages.to_le_bytes());
    header.extend_from_slice(db_id);
    let mut out = Vec::with_capacity(HEADER_LEN + pages as usize * (NONCE_LEN + ps + TAG_LEN));
    out.extend_from_slice(&header);
    for (i, page) in image.chunks(ps).enumerate() {
        let mut nonce = [0u8; NONCE_LEN];
        // SECURITY: fresh CSPRNG nonce per page write (never reused with this key, CWE-323).
        rng.fill(&mut nonce)
            .map_err(|_| StoreError::Validation("rng failure".into()))?;
        let mut buf = page.to_vec();
        lk.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad(&header, i as u32)),
            &mut buf,
        )
        .map_err(|_| StoreError::Validation("encrypt failure".into()))?;
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&buf);
    }
    Ok(out)
}

/// Decrypts and authenticates every page; any failure returns an error and no data.
pub fn decrypt_image(blob: &[u8], k: &[u8; 32]) -> Result<Vec<u8>, StoreError> {
    let bad = || StoreError::Validation("encrypted database failed authentication".into());
    if blob.len() < HEADER_LEN || &blob[..6] != MAGIC {
        return Err(bad());
    }
    let header = &blob[..HEADER_LEN];
    let ps = u32::from_le_bytes([header[6], header[7], header[8], header[9]]) as usize;
    let pages = u32::from_le_bytes([header[10], header[11], header[12], header[13]]);
    if !(512..=65536).contains(&ps) || !ps.is_power_of_two() || pages == 0 || pages > MAX_PAGES {
        return Err(bad());
    }
    let rec = NONCE_LEN + ps + TAG_LEN;
    // SECURITY: exact length check before any allocation sized from the header (CWE-400).
    if blob.len() != HEADER_LEN + pages as usize * rec {
        return Err(bad());
    }
    let lk = key(k)?;
    let mut out = Vec::with_capacity(pages as usize * ps);
    for i in 0..pages as usize {
        let r = &blob[HEADER_LEN + i * rec..HEADER_LEN + (i + 1) * rec];
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&r[..NONCE_LEN]);
        let mut buf = r[NONCE_LEN..].to_vec();
        let plain = lk
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad(header, i as u32)),
                &mut buf,
            )
            .map_err(|_| bad())?;
        out.extend_from_slice(plain);
    }
    sqlite_page_size(&out)?;
    Ok(out)
}

impl SqliteNx {
    /// Exports the whole database as a page-encrypted blob.
    ///
    /// # Security
    /// The key is borrowed, never stored or logged (CWE-532).
    pub fn export_encrypted(&self, k: &[u8; 32], db_id: &[u8; 16]) -> Result<Vec<u8>, StoreError> {
        let mut conn = self.lock();
        let data = conn.serialize("main")?;
        let mut image = data.to_vec();
        drop(data);
        // Mark the image as rollback-journal so it can be opened from memory.
        image[18] = 1;
        image[19] = 1;
        encrypt_image(&image, k, db_id)
    }

    /// Opens a page-encrypted blob as an in-memory SQLite-NX database.
    pub fn open_encrypted(blob: &[u8], k: &[u8; 32], seal_key: &[u8]) -> Result<Self, StoreError> {
        let image = decrypt_image(blob, k)?;
        let mut conn = Connection::open_in_memory()?;
        let n = image.len();
        conn.deserialize_read_exact("main", &image[..], n, false)?;
        Self::from_connection(conn, seal_key)
    }
}
