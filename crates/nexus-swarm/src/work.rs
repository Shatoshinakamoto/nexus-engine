//! File: crates/nexus-swarm/src/work.rs
//!
//! Purpose: optional proof-of-work stamps for node identities (roadmap NT-10, public-mode Sybil controls). A stamp is
//! a nonce such that SHA-256(`NEXUS-SWARM-WORK-V1\n` || node key || nonce as 8 little-endian bytes) starts with at
//! least `bits` zero bits. It is bound to the key, not to one advert, so an honest node pays once per identity while
//! someone minting thousands of throw-away keys pays for every one of them. A node carries its stamp in the optional
//! `work` field of its adverts ([`crate::advert`]); a node that sets `min_peer_work_bits` ignores adverts below it.
//!
//! Off by default (0 bits to mint, 0 bits required). Proof-of-work only raises the cost of new identities; it does
//! not replace the training inbox's Sybil controls (new-signer caps and standing, `network_training.rs`).
//!
//! Security controls:
//! - Domain-separated hash input so a stamp cannot be reused for anything else (CWE-345).
//! - [`MAX_WORK_BITS`] caps both what a node mints and what it may demand, so a setting cannot make start-up or
//!   checking unbounded (CWE-400); checking a stamp is one hash.
//! - Minting stops after a fixed number of tries and reports failure instead of looping forever (CWE-835).
//!
//! Dependencies: sha2 (already a crate dependency).

use sha2::{Digest, Sha256};

/// Domain-separation prefix of the stamp hash.
pub const WORK_PREFIX: &[u8] = b"NEXUS-SWARM-WORK-V1\n";
/// Most bits a node may mint or demand (2^28 hashes is roughly a minute on one desktop core).
pub const MAX_WORK_BITS: u8 = 28;

/// Leading zero bits of the stamp hash for `key` and `nonce`.
pub fn stamp_bits(key: &[u8; 32], nonce: u64) -> u32 {
    let mut h = Sha256::new();
    h.update(WORK_PREFIX);
    h.update(key);
    h.update(nonce.to_le_bytes());
    let d = h.finalize();
    let mut bits = 0u32;
    for b in d.iter() {
        if *b == 0 {
            bits += 8;
        } else {
            bits += b.leading_zeros();
            break;
        }
    }
    bits
}

/// Find a nonce with at least `bits` leading zero bits for `key`, trying at most `max_tries` nonces.
///
/// Returns `None` when `bits` is above [`MAX_WORK_BITS`] or no nonce was found in time.
pub fn mint(key: &[u8; 32], bits: u8, max_tries: u64) -> Option<u64> {
    if bits > MAX_WORK_BITS {
        return None;
    }
    (0..max_tries).find(|n| stamp_bits(key, *n) >= u32::from(bits))
}

/// Tries [`mint`] allows by default: 64 times the expected count, so failure is practically impossible while a
/// runaway is still bounded.
pub fn default_tries(bits: u8) -> u64 {
    64u64 << u32::from(bits.min(MAX_WORK_BITS))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_minted_stamp_checks_and_is_bound_to_its_key() {
        let key = [3u8; 32];
        let n = mint(&key, 12, default_tries(12)).unwrap();
        assert!(stamp_bits(&key, n) >= 12);
        // SECURITY: another key does not inherit the work (same nonce, almost surely fewer bits).
        let other = [4u8; 32];
        let n_other = mint(&other, 12, default_tries(12)).unwrap();
        assert!(stamp_bits(&other, n_other) >= 12);
        assert!(
            (0..8u8).any(|k| stamp_bits(&[k; 32], n) < 12),
            "a stamp is not valid for every key"
        );
    }

    #[test]
    fn limits_are_enforced() {
        assert!(mint(&[1u8; 32], MAX_WORK_BITS + 1, u64::MAX).is_none());
        // Zero bits: the first nonce always works.
        assert_eq!(mint(&[1u8; 32], 0, 1), Some(0));
        // A tiny try budget gives up instead of looping.
        assert!(mint(&[1u8; 32], 24, 4).is_none() || stamp_bits(&[1u8; 32], 0) >= 24);
    }
}
