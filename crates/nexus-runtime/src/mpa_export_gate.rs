// =============================================================================
// File: crates/nexus-runtime/src/mpa_export_gate.rs
// Purpose: Multi-Party Authorization (MPA) k-of-n (k >= 2) Ed25519 export gate
//          separating `weights`, `code`, `adapter`, and `trust_list` asset
//          classes (RAND SL3-SL4; Google Dec 24-25 2026 Form 8-K lesson).
//          Uses `ring::signature::ED25519` (already pinned in workspace).
// Security controls:
//   - CWE-287 / CWE-347: rejects duplicate approver IDs/keys, single-signer
//     policy, expired/overlong windows, and malformed/tampered signatures.
//   - CWE-345: domain-separated canonical message (`NEXUS-MPA-EXPORT-V1`).
// Dependencies: `ring`, `hex`, `serde`, `thiserror` (workspace pins only).
// =============================================================================

//! Multi-Party Authorization (`k-of-n`) Ed25519 export gate (`RAND SL3–SL4`).

use std::collections::{BTreeMap, BTreeSet};

use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Domain prefix separating MPA signatures from all other signing contexts.
pub const MPA_DOMAIN_PREFIX: &str = "NEXUS-MPA-EXPORT-V1";
/// Maximum ticket validity window in seconds (24 hours).
pub const MAX_WINDOW_SECS: i64 = 86_400;
/// Maximum approvers permitted in a quorum ring.
pub const MAX_APPROVERS: usize = 32;

/// Errors returned for malformed MPA requests.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MpaError {
    #[error("invalid export authorization request: {0}")]
    InvalidRequest(&'static str),
}

/// Explicitly separated Tier-1 asset classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MpaAssetClass {
    Weights,
    Code,
    Adapter,
    TrustList,
}

impl MpaAssetClass {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Weights => "weights",
            Self::Code => "code",
            Self::Adapter => "adapter",
            Self::TrustList => "trust_list",
        }
    }
}

/// One operator-owned Ed25519 signer entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MpaApprover {
    pub id: String,
    pub public_key_hex: String,
}

/// One submitted detached Ed25519 signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MpaSignature {
    pub approver_id: String,
    pub signature_hex: String,
}

/// Export authorization verification request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MpaVerifyRequest {
    pub action: String,
    pub asset_class: MpaAssetClass,
    pub asset_sha256: String,
    pub nonce: String,
    pub expires_unix: i64,
    pub now_unix: i64,
    pub required_count: usize,
    pub approvers: Vec<MpaApprover>,
    pub signatures: Vec<MpaSignature>,
}

/// Quorum verification decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MpaVerifyResult {
    pub authorized: bool,
    pub required_count: usize,
    pub valid_approver_ids: Vec<String>,
    pub rejected_count: usize,
    pub reason: String,
}

fn safe_token(s: &str, max_len: usize) -> bool {
    let t = s.trim();
    !t.is_empty() && t.len() <= max_len && !t.chars().any(char::is_control)
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Builds the exact domain-separated bytes signed by every approver.
pub fn canonical_mpa_payload(
    action: &str,
    asset_class: MpaAssetClass,
    asset_sha256: &str,
    nonce: &str,
    expires_unix: i64,
) -> Result<Vec<u8>, MpaError> {
    let sha = asset_sha256.to_ascii_lowercase();
    if !safe_token(action, 64)
        || !is_lower_hex(&sha, 64)
        || !safe_token(nonce, 128)
        || expires_unix <= 0
    {
        return Err(MpaError::InvalidRequest(
            "malformed action, digest, nonce, or expiry",
        ));
    }
    let msg = format!(
        "{MPA_DOMAIN_PREFIX}\n{}\n{}\n{sha}\n{expires_unix}\n{}",
        action.trim(),
        asset_class.as_str(),
        nonce.trim()
    );
    Ok(msg.into_bytes())
}

/// Verifies whether at least `required_count` (>= 2) distinct trusted approvers
/// signed the export payload within a valid 24h window.
pub fn verify_mpa_export(req: &MpaVerifyRequest) -> Result<MpaVerifyResult, MpaError> {
    let payload = canonical_mpa_payload(
        &req.action,
        req.asset_class,
        &req.asset_sha256,
        &req.nonce,
        req.expires_unix,
    )?;
    if req.now_unix <= 0 {
        return Err(MpaError::InvalidRequest("now_unix must be positive"));
    }
    if req.required_count < 2 {
        return Err(MpaError::InvalidRequest("required_count must be >= 2"));
    }
    if req.approvers.len() < req.required_count || req.approvers.len() > MAX_APPROVERS {
        return Err(MpaError::InvalidRequest("approver ring size invalid"));
    }
    if req.now_unix > req.expires_unix {
        return Ok(MpaVerifyResult {
            authorized: false,
            required_count: req.required_count,
            valid_approver_ids: vec![],
            rejected_count: 0,
            reason: "approval_window_expired".to_string(),
        });
    }
    if req.expires_unix.saturating_sub(req.now_unix) > MAX_WINDOW_SECS {
        return Err(MpaError::InvalidRequest("approval window exceeds 24h"));
    }

    let mut ring: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut seen_pub: BTreeSet<String> = BTreeSet::new();
    for approver in &req.approvers {
        let id = approver.id.trim().to_string();
        let pk_hex = approver.public_key_hex.trim().to_ascii_lowercase();
        if !safe_token(&id, 64) || !is_lower_hex(&pk_hex, 64) {
            return Err(MpaError::InvalidRequest("invalid approver entry"));
        }
        if ring.contains_key(&id) || !seen_pub.insert(pk_hex.clone()) {
            return Err(MpaError::InvalidRequest(
                "duplicate approver id or public key",
            ));
        }
        let raw_pk =
            hex::decode(&pk_hex).map_err(|_| MpaError::InvalidRequest("bad public key hex"))?;
        ring.insert(id, raw_pk);
    }

    let mut used = BTreeSet::new();
    let mut valid_approver_ids = Vec::new();
    let mut rejected_count = 0usize;
    for sig in &req.signatures {
        let id = sig.approver_id.trim();
        let Some(pk) = ring.get(id) else {
            rejected_count += 1;
            continue;
        };
        if used.contains(id) {
            rejected_count += 1;
            continue;
        }
        let sig_hex = sig.signature_hex.trim().to_ascii_lowercase();
        if !is_lower_hex(&sig_hex, 128) {
            rejected_count += 1;
            continue;
        }
        let Ok(sig_bytes) = hex::decode(&sig_hex) else {
            rejected_count += 1;
            continue;
        };
        let verifier = UnparsedPublicKey::new(&ED25519, pk);
        if verifier.verify(&payload, &sig_bytes).is_ok() {
            used.insert(id.to_string());
            valid_approver_ids.push(id.to_string());
        } else {
            rejected_count += 1;
        }
    }

    let authorized = valid_approver_ids.len() >= req.required_count;
    Ok(MpaVerifyResult {
        authorized,
        required_count: req.required_count,
        valid_approver_ids,
        rejected_count,
        reason: if authorized {
            "quorum_met"
        } else {
            "insufficient_valid_approvals"
        }
        .to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn make_key() -> Ed25519KeyPair {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
    }

    #[test]
    fn enforces_quorum_dedup_and_asset_class_separation() {
        let k1 = make_key();
        let k2 = make_key();
        let digest = "a".repeat(64);
        let now = 1_766_620_800i64;
        let exp = now + 3600;
        let payload =
            canonical_mpa_payload("export-model", MpaAssetClass::Code, &digest, "n-1", exp)
                .unwrap();
        let s1 = hex::encode(k1.sign(&payload).as_ref());
        let s2 = hex::encode(k2.sign(&payload).as_ref());
        let approvers = vec![
            MpaApprover {
                id: "alice".into(),
                public_key_hex: hex::encode(k1.public_key().as_ref()),
            },
            MpaApprover {
                id: "bob".into(),
                public_key_hex: hex::encode(k2.public_key().as_ref()),
            },
        ];

        let ok = verify_mpa_export(&MpaVerifyRequest {
            action: "export-model".into(),
            asset_class: MpaAssetClass::Code,
            asset_sha256: digest.clone(),
            nonce: "n-1".into(),
            expires_unix: exp,
            now_unix: now,
            required_count: 2,
            approvers: approvers.clone(),
            signatures: vec![
                MpaSignature {
                    approver_id: "alice".into(),
                    signature_hex: s1.clone(),
                },
                MpaSignature {
                    approver_id: "bob".into(),
                    signature_hex: s2.clone(),
                },
            ],
        })
        .unwrap();
        assert!(ok.authorized);

        // Cross-class replay (Code signature submitted for Weights) MUST fail.
        let replay = verify_mpa_export(&MpaVerifyRequest {
            action: "export-model".into(),
            asset_class: MpaAssetClass::Weights,
            asset_sha256: digest,
            nonce: "n-1".into(),
            expires_unix: exp,
            now_unix: now,
            required_count: 2,
            approvers,
            signatures: vec![
                MpaSignature {
                    approver_id: "alice".into(),
                    signature_hex: s1,
                },
                MpaSignature {
                    approver_id: "bob".into(),
                    signature_hex: s2,
                },
            ],
        })
        .unwrap();
        assert!(!replay.authorized);
        assert_eq!(replay.rejected_count, 2);
    }
}
