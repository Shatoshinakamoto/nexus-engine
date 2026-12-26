//! File: crates/nexus-mesh/src/namespace.rs
//!
//! Purpose: cryptographic namespace isolation (`CAP-203`). Each namespace gets its own
//! AES-256-GCM key, derived with HKDF-SHA256 from one 32-byte master key, so a row sealed in
//! `team-security-core` can never be opened with the key of `project-billing`, and access is
//! also limited by the namespace's peer allow-list in `nexus-mesh.toml`.
//!
//! Sealed record layout: `nonce (12 bytes) || ciphertext || tag (16 bytes)`. The associated data
//! is `namespace || record_id`, so a ciphertext moved to another namespace or another row id
//! fails authentication (CWE-345).
//!
//! Inputs: the master key (environment `NEXUS_MESH_MASTER_KEY` as 64 hex, or a 0600 key file);
//! never from `nexus-mesh.toml`.
//!
//! Security controls: AES-256-GCM and HKDF-SHA256 from `ring` (FIPS 140-3 approved algorithms,
//! NIST SC-13, SC-28 encryption at rest, SP 800-108-style key derivation with a fixed salt and
//! the namespace as info); random 96-bit nonces from the OS CSPRNG (never reused by design,
//! SP 800-38D 8.2.2 bound far above the per-key volume here); key bytes are never logged.
//!
//! Dependencies: ring.

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use ring::hkdf::{Salt, HKDF_SHA256};
use ring::rand::{SecureRandom, SystemRandom};

use crate::{MeshError, Result};

/// HKDF salt (domain separation for namespace keys).
const SALT: &[u8] = b"NEXUS-MESH-NS-V1";

/// Per-namespace AEAD keys derived from the master key.
pub struct Keyring {
    master: Option<[u8; 32]>,
    /// Single-namespace keys handed out by an admin to nodes that must not hold the master key.
    ns_keys: std::collections::BTreeMap<String, [u8; 32]>,
}

impl std::fmt::Debug for Keyring {
    // SECURITY: never print key bytes (CWE-532).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Keyring(..)")
    }
}

impl Keyring {
    /// Builds a keyring from a 32-byte master key.
    pub fn new(master: [u8; 32]) -> Self {
        Self {
            master: Some(master),
            ns_keys: Default::default(),
        }
    }

    /// The master key, when this node holds one. SECURITY: secret; only for the `.nxbrain` backup.
    pub fn master_key(&self) -> Option<[u8; 32]> {
        self.master
    }

    /// A keyring holding only the given namespace keys (least privilege: a guest-like node gets
    /// exactly the namespaces it may read, NIST AC-6).
    pub fn with_namespace_keys(keys: std::collections::BTreeMap<String, [u8; 32]>) -> Self {
        Self {
            master: None,
            ns_keys: keys,
        }
    }

    /// The 32-byte root key of one namespace (what an admin hands to a single-namespace node).
    /// Errors: `no_namespace_key`.
    pub fn namespace_key(&self, namespace: &str) -> Result<[u8; 32]> {
        crate::config::validate_namespace_name(namespace)?;
        if let Some(k) = self.ns_keys.get(namespace) {
            return Ok(*k);
        }
        let master = self.master.ok_or(MeshError("no_namespace_key"))?;
        let prk = Salt::new(HKDF_SHA256, SALT).extract(&master);
        let info = [namespace.as_bytes()];
        let okm = prk.expand(&info, Len32).map_err(|_| MeshError("kdf"))?;
        let mut out = [0u8; 32];
        okm.fill(&mut out).map_err(|_| MeshError("kdf"))?;
        Ok(out)
    }

    /// HMAC key for blind indexes of claim fields in one namespace (lets the store find
    /// conflicting claims without keeping subject / predicate in plaintext).
    pub fn index_key(&self, namespace: &str) -> Result<ring::hmac::Key> {
        let root = self.namespace_key(namespace)?;
        let prk = Salt::new(HKDF_SHA256, SALT).extract(&root);
        let info = [b"blind-index".as_slice()];
        let okm = prk.expand(&info, Len32).map_err(|_| MeshError("kdf"))?;
        let mut k = [0u8; 32];
        okm.fill(&mut k).map_err(|_| MeshError("kdf"))?;
        Ok(ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &k))
    }

    /// Loads the master key: env `NEXUS_MESH_MASTER_KEY` (64 hex) first, else `key_file`
    /// (created with 32 CSPRNG bytes, owner-only, when missing).
    ///
    /// SECURITY-WARNING: a key file next to the store protects against copying the database
    /// alone, not against copying the whole folder. Sealing the key in a TPM / FIDO2 token is
    /// `CAP-236` and needs the owner's PC (listed in docs/qa/single-pc-pass-2026-12.md).
    pub fn load(key_file: &std::path::Path) -> Result<Self> {
        if let Ok(v) = std::env::var("NEXUS_MESH_MASTER_KEY") {
            return Ok(Self::new(
                crate::parse_hex(v.trim()).map_err(|_| MeshError("bad_master_key"))?,
            ));
        }
        match std::fs::read(key_file) {
            Ok(b) if b.len() == 32 => {
                let mut k = [0u8; 32];
                k.copy_from_slice(&b);
                Ok(Self::new(k))
            }
            Ok(_) => Err(MeshError("bad_master_key")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut k = [0u8; 32];
                SystemRandom::new()
                    .fill(&mut k)
                    .map_err(|_| MeshError("rng"))?;
                crate::write_private(key_file, &k)?;
                Ok(Self::new(k))
            }
            Err(_) => Err(MeshError("master_key_unreadable")),
        }
    }

    fn key(&self, namespace: &str) -> Result<LessSafeKey> {
        let root = self.namespace_key(namespace)?;
        let prk = Salt::new(HKDF_SHA256, SALT).extract(&root);
        let info = [b"aead".as_slice()];
        let okm = prk
            .expand(&info, &AES_256_GCM)
            .map_err(|_| MeshError("kdf"))?;
        Ok(LessSafeKey::new(UnboundKey::from(okm)))
    }

    /// A short public fingerprint of a namespace key (for audit and UI; reveals nothing usable).
    pub fn fingerprint(&self, namespace: &str) -> Result<String> {
        let root = self.namespace_key(namespace)?;
        let prk = Salt::new(HKDF_SHA256, SALT).extract(&root);
        let info = [b"fingerprint".as_slice()];
        let okm = prk.expand(&info, Len32).map_err(|_| MeshError("kdf"))?;
        let mut out = [0u8; 32];
        okm.fill(&mut out).map_err(|_| MeshError("kdf"))?;
        Ok(hex::encode(&out[..8]))
    }

    /// Seals `plaintext` for (`namespace`, `record_id`).
    pub fn seal(&self, namespace: &str, record_id: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
        let key = self.key(namespace)?;
        let mut nonce = [0u8; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| MeshError("rng"))?;
        let mut buf = plaintext.to_vec();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad(namespace, record_id)),
            &mut buf,
        )
        .map_err(|_| MeshError("seal"))?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&buf);
        Ok(out)
    }

    /// Opens a sealed record. Errors with `open` on any mismatch (wrong namespace, row id, key or
    /// tampering); the reason is deliberately not more specific (CWE-209).
    pub fn open(&self, namespace: &str, record_id: &str, sealed: &[u8]) -> Result<Vec<u8>> {
        if sealed.len() < NONCE_LEN + 16 {
            return Err(MeshError("open"));
        }
        let key = self.key(namespace)?;
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&sealed[..NONCE_LEN]);
        let mut buf = sealed[NONCE_LEN..].to_vec();
        let pt = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad(namespace, record_id)),
                &mut buf,
            )
            .map_err(|_| MeshError("open"))?;
        Ok(pt.to_vec())
    }
}

/// HKDF output length marker for 32-byte keys.
struct Len32;
impl ring::hkdf::KeyType for Len32 {
    fn len(&self) -> usize {
        32
    }
}

fn aad(namespace: &str, record_id: &str) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&(namespace.len() as u32).to_le_bytes());
    v.extend_from_slice(namespace.as_bytes());
    v.extend_from_slice(record_id.as_bytes());
    v
}
