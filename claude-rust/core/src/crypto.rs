//! File: claude-rust/core/src/crypto.rs
//!
//! Purpose: AES-256-GCM sealing and opening for the app's encrypted files (vault slots in crate::vault, key-store
//! values in crate::secrets), with the slot or key name bound as additional authenticated data.
//! Inputs: a 256-bit key from crate::keystore, the AAD chosen by the caller, data to seal or a stored envelope.
//! Outputs: (IV, ciphertext‖tag) pairs; plaintext only when the tag verifies.
//! Security:
//!  - AES-256-GCM (NIST SP 800-38D, FIPS 197) from the RustCrypto `aes-gcm` crate; never a home-made cipher.
//!  - A fresh random 96-bit IV from the OS CSPRNG for every seal, so an IV is never reused with a key
//!    (SP 800-38D section 8.2.2 random construction; CWE-323, CWE-329). Files are written rarely enough that the
//!    2^32 random-IV limit per key is out of reach.
//!  - The 128-bit tag is checked before any plaintext is returned, so any change to a file is detected
//!    (CWE-353, NIST SC-28); failures carry no detail (CWE-209).
//!  - The AAD binds each ciphertext to its slot or key name and format version, so a file or value copied into
//!    another slot does not open (CWE-345).
//!
//! Dependencies: aes-gcm 0.11 (RustCrypto), crate::rng.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::Aes256Gcm;

use crate::rng::random_bytes;

/// AES-GCM IV length (96 bits, the recommended size).
pub const IV_BYTES: usize = 12;
/// AES-GCM tag length (128 bits).
pub const TAG_BYTES: usize = 16;

/// Encrypts `plain` with `key`, binding `aad`.
/// @returns the random IV and the ciphertext with the tag appended, or Err when the OS gave no random bytes.
pub fn seal(
    key: &[u8; 32],
    aad: &[u8],
    plain: &[u8],
) -> Result<([u8; IV_BYTES], Vec<u8>), &'static str> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "invalid key length")?;
    // SECURITY: fresh random IV for every message (SP 800-38D 8.2.2, CWE-329).
    let iv = random_bytes::<IV_BYTES>()?;
    let ct = cipher
        .encrypt(&iv.into(), Payload { msg: plain, aad })
        .map_err(|_| "encryption failed")?;
    Ok((iv, ct))
}

/// Decrypts and verifies `data` (ciphertext‖tag) sealed with [`seal`].
/// @returns None for any wrong key, wrong AAD, wrong IV length, truncated data or changed byte.
pub fn open(key: &[u8; 32], aad: &[u8], iv: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    if iv.len() != IV_BYTES || data.len() < TAG_BYTES {
        return None;
    }
    let cipher = Aes256Gcm::new_from_slice(key).ok()?;
    let mut nonce = [0u8; IV_BYTES];
    nonce.copy_from_slice(iv);
    // SECURITY: the tag is verified before any plaintext is returned (CWE-353).
    cipher
        .decrypt(&nonce.into(), Payload { msg: data, aad })
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_tamper_detection() {
        let key = [7u8; 32];
        let (iv, ct) = seal(&key, b"nexus-vault/v1/ledger", b"{\"a\":1}").unwrap();
        assert_eq!(ct.len(), 7 + TAG_BYTES);
        assert_eq!(
            open(&key, b"nexus-vault/v1/ledger", &iv, &ct).unwrap(),
            b"{\"a\":1}"
        );
        // Another slot, another key, a changed byte or a short IV all fail.
        assert!(open(&key, b"nexus-vault/v1/prompts", &iv, &ct).is_none());
        assert!(open(&[8u8; 32], b"nexus-vault/v1/ledger", &iv, &ct).is_none());
        let mut bad = ct.clone();
        bad[0] ^= 1;
        assert!(open(&key, b"nexus-vault/v1/ledger", &iv, &bad).is_none());
        assert!(open(&key, b"nexus-vault/v1/ledger", &iv[..11], &ct).is_none());
        // Two seals of the same text never share an IV.
        let (iv2, _) = seal(&key, b"x", b"y").unwrap();
        assert_ne!(iv, iv2);
    }
}
