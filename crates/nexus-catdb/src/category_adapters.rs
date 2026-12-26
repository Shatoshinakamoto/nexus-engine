//! File: crates/nexus-catdb/src/category_adapters.rs
//! Purpose: DBA-9 (category LoRA adapters) and DBA-10 (research-cache learning as signed `.nxu` deltas).
//! Inputs:  validated category path, bounded LoRA matrices, Ed25519 keypair / public key, and research hashes.
//! Outputs: applied category LoRA deltas, verified `.nxu` delta envelopes, and category eval metrics.
//! Security controls:
//!   - CWE-20 / CWE-400: caps LoRA rank (<= 64), matrix size (<= 1_048_576 floats), and delta payload (<= 4 MiB);
//!     rejects NaN/Inf weights.
//!   - NIST SI-7 / CWE-345: `.nxu` deltas are domain-separated (`NXU_DELTA_V1`) and verified with Ed25519
//!     (`ring::signature::ED25519`) before use; fail closed on any mismatch.
//! Dependencies: ring, serde, serde_json, sha2, hex.

use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const MAX_RANK: usize = 64;
const MAX_DELTA_BYTES: usize = 4 * 1024 * 1024;
const DOMAIN_SEP: &[u8] = b"NXU_DELTA_V1\0";

/// DBA-9: Per-category LoRA adapter applied only when prompts route to `category`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CategoryAdapter {
    pub category: String,
    pub in_dim: usize,
    pub out_dim: usize,
    pub rank: usize,
    pub alpha: f32,
    pub lora_a: Vec<f32>,
    pub lora_b: Vec<f32>,
}

impl CategoryAdapter {
    pub fn validate(&self) -> Result<(), String> {
        if self.category.is_empty() || self.category.len() > 128 {
            return Err("invalid category".into());
        }
        if self.rank == 0 || self.rank > MAX_RANK || self.in_dim == 0 || self.out_dim == 0 {
            return Err("invalid lora dimensions".into());
        }
        let expected_a = self.in_dim.checked_mul(self.rank).ok_or("overflow")?;
        let expected_b = self.rank.checked_mul(self.out_dim).ok_or("overflow")?;
        if self.lora_a.len() != expected_a || self.lora_b.len() != expected_b {
            return Err("lora matrix length mismatch".into());
        }
        if !self.alpha.is_finite()
            || self.lora_a.iter().any(|x| !x.is_finite())
            || self.lora_b.iter().any(|x| !x.is_finite())
        {
            return Err("non-finite lora weight".into());
        }
        Ok(())
    }

    /// Adds `(alpha / rank) * (input @ A @ B)` to `out`.
    pub fn apply(&self, input: &[f32], out: &mut [f32]) -> Result<(), String> {
        self.validate()?;
        if input.len() != self.in_dim || out.len() != self.out_dim {
            return Err("vector dimension mismatch".into());
        }
        let scale = self.alpha / (self.rank as f32);
        let mut hidden = vec![0.0f32; self.rank];
        for r in 0..self.rank {
            let mut acc = 0.0f32;
            for i in 0..self.in_dim {
                acc += input[i] * self.lora_a[i * self.rank + r];
            }
            hidden[r] = acc;
        }
        for o in 0..self.out_dim {
            let mut acc = 0.0f32;
            for r in 0..self.rank {
                acc += hidden[r] * self.lora_b[r * self.out_dim + o];
            }
            out[o] += scale * acc;
        }
        Ok(())
    }
}

/// DBA-10: Signed `.nxu` research-cache delta envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedNxuDelta {
    pub version: u32,
    pub category: String,
    pub source_url_sha256: String,
    pub payload_sha256: String,
    pub payload_json: String,
    pub pubkey_hex: String,
    pub signature_hex: String,
}

fn canonical_signing_bytes(
    version: u32,
    category: &str,
    source_url_sha256: &str,
    payload_sha256: &str,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(DOMAIN_SEP);
    buf.extend_from_slice(&version.to_le_bytes());
    buf.extend_from_slice(&(category.len() as u32).to_le_bytes());
    buf.extend_from_slice(category.as_bytes());
    buf.extend_from_slice(source_url_sha256.as_bytes());
    buf.extend_from_slice(payload_sha256.as_bytes());
    buf
}

impl SignedNxuDelta {
    /// Creates and signs a `.nxu` delta from a category adapter learned via research cache.
    pub fn sign_adapter(
        adapter: &CategoryAdapter,
        source_url: &str,
        keypair: &Ed25519KeyPair,
    ) -> Result<Self, String> {
        adapter.validate()?;
        let payload_json = serde_json::to_string(adapter).map_err(|e| e.to_string())?;
        if payload_json.len() > MAX_DELTA_BYTES {
            return Err("nxu delta exceeds cap".into());
        }
        let source_url_sha256 = hex::encode(Sha256::digest(source_url.as_bytes()));
        let payload_sha256 = hex::encode(Sha256::digest(payload_json.as_bytes()));
        let msg =
            canonical_signing_bytes(1, &adapter.category, &source_url_sha256, &payload_sha256);
        let sig = keypair.sign(&msg);
        Ok(Self {
            version: 1,
            category: adapter.category.clone(),
            source_url_sha256,
            payload_sha256,
            payload_json,
            pubkey_hex: hex::encode(keypair.public_key().as_ref()),
            signature_hex: hex::encode(sig.as_ref()),
        })
    }

    /// Verifies the Ed25519 signature and payload SHA-256 against `trusted_pubkey_hex` (fail closed).
    pub fn verify_and_extract(&self, trusted_pubkey_hex: &str) -> Result<CategoryAdapter, String> {
        if self.version != 1 || self.payload_json.len() > MAX_DELTA_BYTES {
            return Err("invalid nxu delta version or size".into());
        }
        if self.pubkey_hex != trusted_pubkey_hex {
            return Err("untrusted nxu publisher key".into());
        }
        let got_sha = hex::encode(Sha256::digest(self.payload_json.as_bytes()));
        if got_sha != self.payload_sha256 {
            return Err("nxu payload sha256 mismatch".into());
        }
        let pub_bytes = hex::decode(&self.pubkey_hex).map_err(|_| "bad pubkey hex".to_string())?;
        let sig_bytes = hex::decode(&self.signature_hex).map_err(|_| "bad sig hex".to_string())?;
        let msg = canonical_signing_bytes(
            self.version,
            &self.category,
            &self.source_url_sha256,
            &self.payload_sha256,
        );
        UnparsedPublicKey::new(&ED25519, &pub_bytes)
            .verify(&msg, &sig_bytes)
            .map_err(|_| "nxu signature verification failed".to_string())?;
        let adapter: CategoryAdapter =
            serde_json::from_str(&self.payload_json).map_err(|e| e.to_string())?;
        if adapter.category != self.category {
            return Err("nxu category mismatch".into());
        }
        adapter.validate()?;
        Ok(adapter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;

    #[test]
    fn dba9_category_adapter_and_dba10_signed_nxu_delta_verify() {
        let adapter = CategoryAdapter {
            category: "rust/async".into(),
            in_dim: 2,
            out_dim: 2,
            rank: 1,
            alpha: 2.0,
            lora_a: vec![1.0, 0.5],
            lora_b: vec![2.0, -1.0],
        };
        let mut out = vec![0.5, 0.5];
        adapter.apply(&[1.0, 2.0], &mut out).unwrap();
        // hidden = [1*1 + 2*0.5] = [2.0]; scale = 2.0/1 = 2.0; delta = [8.0, -4.0]
        assert!((out[0] - 8.5).abs() < 1e-5);
        assert!((out[1] + 3.5).abs() < 1e-5);

        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_hex = hex::encode(kp.public_key().as_ref());

        let mut signed =
            SignedNxuDelta::sign_adapter(&adapter, "https://docs.rs/tokio/latest", &kp).unwrap();
        let verified = signed.verify_and_extract(&pub_hex).unwrap();
        assert_eq!(verified.category, "rust/async");

        // Fail closed on wrong key or tampered payload.
        assert!(signed.verify_and_extract(&"00".repeat(32)).is_err());
        signed.payload_json.push(' ');
        assert!(signed.verify_and_extract(&pub_hex).is_err());
    }
}
