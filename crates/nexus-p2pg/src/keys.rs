//! Ed25519 node identity and the pinned trust store (gateway and peer public keys).
//!
//! Security:
//! - CWE-327 / NIST SC-13: Ed25519 from `ring` only.
//! - CWE-226: the seed is only held inside `ring`'s key pair; callers wipe their copies (see `files`).
//! - CWE-345: verification is by a key pinned for a signer id; an unknown signer never verifies (deny by default).
//! - CWE-770: the store holds at most [`MAX_KEYS`] keys; a duplicate id is refused, so the store is never
//!   ambiguous.

use std::collections::HashMap;

use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};

use crate::error::{err, ErrorCode, Result};

/// Most keys a trust store holds.
pub const MAX_KEYS: usize = 4096;

/// This node's signing key.
pub struct Identity {
    pair: Ed25519KeyPair,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // SECURITY: never print key material (CWE-532).
        f.write_str("Identity(<ed25519>)")
    }
}

impl Identity {
    /// The identity for a 32-byte Ed25519 seed.
    ///
    /// # Errors
    /// `InvalidArgument` if `ring` refuses the seed.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self> {
        let pair = Ed25519KeyPair::from_seed_unchecked(seed).map_err(|_| {
            crate::P2pgError::new(ErrorCode::InvalidArgument, "invalid identity seed")
        })?;
        Ok(Self { pair })
    }

    /// The 32-byte public key.
    pub fn public_key(&self) -> [u8; 32] {
        let mut k = [0u8; 32];
        k.copy_from_slice(self.pair.public_key().as_ref());
        k
    }

    /// Ed25519 signature over `msg`.
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        let mut s = [0u8; 64];
        s.copy_from_slice(self.pair.sign(msg).as_ref());
        s
    }
}

/// Pinned Ed25519 public keys by signer id.
#[derive(Debug, Default, Clone)]
pub struct Verifier {
    keys: HashMap<String, [u8; 32]>,
}

impl Verifier {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Pins `key` for `id`.
    ///
    /// # Errors
    /// `InvalidArgument` for a duplicate id, `ResourceExhausted` past [`MAX_KEYS`].
    pub fn add(&mut self, id: &str, key: [u8; 32]) -> Result<()> {
        if self.keys.contains_key(id) {
            // SECURITY: a signer listed twice makes the store ambiguous; fail closed.
            return err(ErrorCode::InvalidArgument, "duplicate signer id");
        }
        if self.keys.len() >= MAX_KEYS {
            return err(ErrorCode::ResourceExhausted, "too many keys");
        }
        self.keys.insert(id.to_owned(), key);
        Ok(())
    }

    /// True when a key is pinned for `id`.
    pub fn has_key(&self, id: &str) -> bool {
        self.keys.contains_key(id)
    }

    /// Number of pinned keys.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// True when no key is pinned.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// True only when `sig` is a valid signature by `id`'s pinned key over `msg`. Unknown signers and malformed
    /// signatures are false (deny by default).
    pub fn verify(&self, msg: &[u8], sig: &[u8], id: &str) -> bool {
        let Some(k) = self.keys.get(id) else {
            return false;
        };
        if sig.len() != 64 {
            return false;
        }
        UnparsedPublicKey::new(&ED25519, k).verify(msg, sig).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_and_deny_by_default() {
        let id = Identity::from_seed(&[7u8; 32]).unwrap();
        let mut v = Verifier::new();
        v.add("a", id.public_key()).unwrap();
        let s = id.sign(b"m");
        assert!(v.verify(b"m", &s, "a"));
        assert!(!v.verify(b"n", &s, "a"));
        assert!(!v.verify(b"m", &s, "b"));
        assert!(!v.verify(b"m", &s[..63], "a"));
        assert_eq!(
            v.add("a", [0; 32]).unwrap_err().code,
            ErrorCode::InvalidArgument
        );
    }
}
