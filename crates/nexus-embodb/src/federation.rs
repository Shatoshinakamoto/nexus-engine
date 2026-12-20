//! File: crates/nexus-embodb/src/federation.rs
//!
//! Purpose: Local-side cryptographic envelopes, k-anonymity gates, receipt transparency Merkle log,
//!          and revocable consent verification for the Embodied AI Network (`EMB-40`..`EMB-47`,
//!          `docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md`). This crate remains 100% network-free
//!          (CWE-918): it produces and verifies the exact signed structures exchanged over P2P-AI
//!          gateways and federation hubs.
//!
//! Security Controls:
//!   - FIPS 186-5 Ed25519 (`ring::signature`) for pack, replay, receipt, and consent verification.
//!   - FIPS 180-4 SHA-256 (`sha2`) for the append-only receipt transparency Merkle log (`EMB-46`).
//!   - CWE-20 / CWE-345: fail-closed validation of k-anonymity thresholds, irreversible-step
//!     refusal on remote hands (`EMB-43`), vault-handle-only rehearsal inputs (`EMB-44`), and
//!     revocation-list checks on every consent use (`EMB-47`).
//!   - CWE-200: receipt transparency log stores SHA-256 digests only, never raw receipt bodies.

use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

/// Minimum distinct contributing nodes required before publishing aggregate warnings or recipes.
pub const DEFAULT_K_ANONYMITY: usize = 5;

/// Maximum per-node replay votes counted toward one pack's reputation (Sybil cap, `EMB-41`).
pub const MAX_REPLAYS_PER_NODE: u32 = 3;

/// `EMB-40`: Signed skill/atlas commons pack envelope (zero screen/text content, no re-share).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommonsPackEnvelope {
    pub pack_id: String,
    pub app_id: String,
    pub app_version: String,
    pub payload_sha256: String,
    pub contains_raw_text_or_pixels: bool,
    pub reshare_allowed: bool,
    pub publisher_pubkey_hex: String,
    pub signature_hex: String,
}

impl CommonsPackEnvelope {
    /// Canonical byte message covered by the publisher's Ed25519 signature.
    pub fn signing_bytes(&self) -> Vec<u8> {
        format!(
            "emb40|{}|{}|{}|{}|{}",
            self.pack_id, self.app_id, self.app_version, self.payload_sha256, self.reshare_allowed
        )
        .into_bytes()
    }

    /// Validates privacy invariants and verifies the Ed25519 signature fail-closed (`EMB-40`).
    pub fn verify(&self) -> Result<(), String> {
        // SECURITY: EMB-40 forbids raw screen text/pixels and forbids re-sharing across peers.
        if self.contains_raw_text_or_pixels {
            return Err("EMB-40 refused: pack must not contain raw text or screen pixels".into());
        }
        if self.reshare_allowed {
            return Err("EMB-40 refused: commons packs must set reshare_allowed=false".into());
        }
        verify_ed25519_hex(
            &self.publisher_pubkey_hex,
            &self.signing_bytes(),
            &self.signature_hex,
        )
    }
}

/// `EMB-41`: Signed replay attestation from one peer node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayVote {
    pub pack_id: String,
    pub node_id: String,
    pub succeeded: bool,
    pub node_pubkey_hex: String,
    pub signature_hex: String,
}

/// Aggregates Sybil-capped replay reputation scores for a pack (`EMB-41`).
pub fn score_pack_reputation(votes: &[ReplayVote]) -> (u64, u64) {
    let mut per_node: HashMap<&str, u32> = HashMap::new();
    let mut ok_count = 0u64;
    let mut total_count = 0u64;

    for v in votes {
        let msg = format!("emb41|{}|{}|{}", v.pack_id, v.node_id, v.succeeded);
        if verify_ed25519_hex(&v.node_pubkey_hex, msg.as_bytes(), &v.signature_hex).is_err() {
            continue;
        }
        let used = per_node.entry(v.node_id.as_str()).or_insert(0);
        if *used >= MAX_REPLAYS_PER_NODE {
            continue;
        }
        *used += 1;
        total_count += 1;
        if v.succeeded {
            ok_count += 1;
        }
    }
    (ok_count, total_count)
}

/// `EMB-42`: Federated app-update early warning signal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AppUpdateWarning {
    pub app_id: String,
    pub app_version: String,
    pub distinct_nodes: usize,
    pub failure_rate: f64,
    pub switch_to_fallback: bool,
}

/// Computes an app-update early warning only when `distinct_nodes >= k_min` (`EMB-42`).
pub fn evaluate_app_update_warning(
    app_id: &str,
    app_version: &str,
    node_outcomes: &[(&str, bool)],
    k_min: usize,
    failure_threshold: f64,
) -> Option<AppUpdateWarning> {
    let mut unique_nodes = HashSet::new();
    let mut failures = 0usize;
    for (node, ok) in node_outcomes {
        unique_nodes.insert(*node);
        if !ok {
            failures += 1;
        }
    }
    // SECURITY: enforce k-anonymity floor before publishing any federated warning (EMB-42).
    if unique_nodes.len() < k_min || node_outcomes.is_empty() {
        return None;
    }
    let rate = failures as f64 / node_outcomes.len() as f64;
    Some(AppUpdateWarning {
        app_id: app_id.to_string(),
        app_version: app_version.to_string(),
        distinct_nodes: unique_nodes.len(),
        failure_rate: rate,
        switch_to_fallback: rate >= failure_threshold,
    })
}

/// `EMB-43`: Remote hands scoped sandboxed task contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteHandsTask {
    pub task_id: String,
    pub capability: String,
    pub sandbox_only: bool,
    pub owner_opt_in: bool,
    pub has_irreversible_step: bool,
}

/// Validates a remote-hands task contract fail-closed (`EMB-43`).
pub fn validate_remote_hands_task(task: &RemoteHandsTask) -> Result<(), String> {
    if !task.owner_opt_in {
        return Err("EMB-43 refused: owner opt-in required per capability".into());
    }
    if !task.sandbox_only {
        return Err("EMB-43 refused: remote hands must execute in sandbox_only mode".into());
    }
    if task.has_irreversible_step {
        return Err("EMB-43 refused: irreversible steps are never allowed on remote hands".into());
    }
    Ok(())
}

/// `EMB-44`: Validates that rehearsal inputs contain vault handles (`vault://...`) only, never PII.
pub fn validate_rehearsal_inputs(inputs: &HashMap<String, String>) -> Result<(), String> {
    for (k, v) in inputs {
        if !v.starts_with("vault://") {
            return Err(format!(
                "EMB-44 refused: rehearsal input '{k}' must use a vault:// handle, never raw personal data"
            ));
        }
    }
    Ok(())
}

/// `EMB-45`: Errand recipe commons entry with k-anonymity & zero-values check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrandRecipe {
    pub recipe_id: String,
    pub steps: Vec<String>,
    pub values_stripped: bool,
    pub contributor_count: usize,
}

impl ErrandRecipe {
    pub fn can_publish(&self, k_min: usize) -> Result<(), String> {
        if !self.values_stripped {
            return Err("EMB-45 refused: errand recipe must strip all personal values".into());
        }
        if self.contributor_count < k_min {
            return Err(format!(
                "EMB-45 refused: contributor_count {} below k-anonymity floor {}",
                self.contributor_count, k_min
            ));
        }
        Ok(())
    }
}

/// `EMB-46`: Append-only SHA-256 Receipt Transparency Merkle Log (hashes only, never bodies).
#[derive(Debug, Default, Clone)]
pub struct ReceiptTransparencyLog {
    leaves: Vec<[u8; 32]>,
}

impl ReceiptTransparencyLog {
    pub fn append_receipt_body(&mut self, receipt_body: &[u8]) -> [u8; 32] {
        // SECURITY: hash immediately and store only the 32-byte digest (CWE-200, EMB-46).
        let digest: [u8; 32] = Sha256::digest(receipt_body).into();
        self.leaves.push(digest);
        digest
    }

    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// Computes the binary SHA-256 Merkle root over all logged receipt hashes.
    pub fn merkle_root(&self) -> [u8; 32] {
        if self.leaves.is_empty() {
            return [0u8; 32];
        }
        let mut level = self.leaves.clone();
        while level.len() > 1 {
            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            for chunk in level.chunks(2) {
                let mut h = Sha256::new();
                h.update(chunk[0]);
                h.update(if chunk.len() == 2 { chunk[1] } else { chunk[0] });
                next.push(h.finalize().into());
            }
            level = next;
        }
        level[0]
    }
}

/// `EMB-47`: Revocable network consent & universal identity check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkConsent {
    pub consent_id: String,
    pub subject_id: String,
    pub scope: String,
    pub expires_epoch_s: u64,
    pub pubkey_hex: String,
    pub signature_hex: String,
}

impl NetworkConsent {
    pub fn signing_bytes(&self) -> Vec<u8> {
        format!(
            "emb47|{}|{}|{}|{}",
            self.consent_id, self.subject_id, self.scope, self.expires_epoch_s
        )
        .into_bytes()
    }

    /// Checks revocation list, expiry, and Ed25519 signature on every use (`EMB-47`).
    pub fn verify_active(
        &self,
        revoked_ids: &HashSet<String>,
        now_epoch_s: u64,
    ) -> Result<(), String> {
        if revoked_ids.contains(&self.consent_id) {
            return Err("EMB-47 refused: consent has been revoked".into());
        }
        if now_epoch_s >= self.expires_epoch_s {
            return Err("EMB-47 refused: consent has expired".into());
        }
        verify_ed25519_hex(&self.pubkey_hex, &self.signing_bytes(), &self.signature_hex)
    }
}

fn verify_ed25519_hex(pubkey_hex: &str, msg: &[u8], sig_hex: &str) -> Result<(), String> {
    let pk = hex::decode(pubkey_hex).map_err(|_| "invalid pubkey hex".to_string())?;
    let sig = hex::decode(sig_hex).map_err(|_| "invalid signature hex".to_string())?;
    let key = UnparsedPublicKey::new(&ED25519, &pk);
    key.verify(msg, &sig)
        .map_err(|_| "Ed25519 signature verification failed".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn fresh_keypair() -> (Ed25519KeyPair, String) {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pk_hex = hex::encode(kp.public_key().as_ref());
        (kp, pk_hex)
    }

    #[test]
    fn emb40_to_emb47_end_to_end_security_contracts() {
        let (kp, pk_hex) = fresh_keypair();

        // EMB-40: Commons pack
        let mut pack = CommonsPackEnvelope {
            pack_id: "pack-1".into(),
            app_id: "excel".into(),
            app_version: "16.0".into(),
            payload_sha256: "ab".repeat(32),
            contains_raw_text_or_pixels: false,
            reshare_allowed: false,
            publisher_pubkey_hex: pk_hex.clone(),
            signature_hex: String::new(),
        };
        pack.signature_hex = hex::encode(kp.sign(&pack.signing_bytes()).as_ref());
        assert!(pack.verify().is_ok());
        let mut bad_pack = pack.clone();
        bad_pack.contains_raw_text_or_pixels = true;
        assert!(bad_pack.verify().is_err());

        // EMB-41: Sybil-capped replay votes (4 votes from same node -> capped at 3)
        let mut votes = Vec::new();
        for _ in 0..4 {
            let msg = "emb41|pack-1|node-a|true";
            votes.push(ReplayVote {
                pack_id: "pack-1".into(),
                node_id: "node-a".into(),
                succeeded: true,
                node_pubkey_hex: pk_hex.clone(),
                signature_hex: hex::encode(kp.sign(msg.as_bytes()).as_ref()),
            });
        }
        assert_eq!(score_pack_reputation(&votes), (3, 3));

        // EMB-42: App-update early warning k-anonymity
        let outcomes = vec![
            ("n1", false),
            ("n2", false),
            ("n3", false),
            ("n4", false),
            ("n5", true),
        ];
        let warn =
            evaluate_app_update_warning("excel", "16.1", &outcomes, DEFAULT_K_ANONYMITY, 0.5)
                .unwrap();
        assert!(warn.switch_to_fallback);
        assert!(evaluate_app_update_warning(
            "excel",
            "16.1",
            &outcomes[..3],
            DEFAULT_K_ANONYMITY,
            0.5
        )
        .is_none());

        // EMB-43: Remote hands refuses irreversible steps
        let safe_task = RemoteHandsTask {
            task_id: "t1".into(),
            capability: "windows+excel".into(),
            sandbox_only: true,
            owner_opt_in: true,
            has_irreversible_step: false,
        };
        assert!(validate_remote_hands_task(&safe_task).is_ok());
        let mut risky = safe_task;
        risky.has_irreversible_step = true;
        assert!(validate_remote_hands_task(&risky).is_err());

        // EMB-44: Rehearsal vault handles only
        let mut ok_in = HashMap::new();
        ok_in.insert("token".into(), "vault://acct/demo".into());
        assert!(validate_rehearsal_inputs(&ok_in).is_ok());
        ok_in.insert("email".into(), "alice@example.com".into());
        assert!(validate_rehearsal_inputs(&ok_in).is_err());

        // EMB-45: Errand recipe k-anonymity
        let recipe = ErrandRecipe {
            recipe_id: "renew-licence".into(),
            steps: vec!["open portal".into(), "attach form".into()],
            values_stripped: true,
            contributor_count: 5,
        };
        assert!(recipe.can_publish(DEFAULT_K_ANONYMITY).is_ok());

        // EMB-46: Receipt transparency Merkle log (hashes only)
        let mut log = ReceiptTransparencyLog::default();
        let h1 = log.append_receipt_body(b"receipt-1");
        let h2 = log.append_receipt_body(b"receipt-2");
        assert_eq!(log.len(), 2);
        assert_ne!(log.merkle_root(), [0u8; 32]);
        assert_ne!(h1, h2);

        // EMB-47: Revocable network consent
        let mut consent = NetworkConsent {
            consent_id: "c-1".into(),
            subject_id: "user-1".into(),
            scope: "remote-hands:excel".into(),
            expires_epoch_s: 2_000_000_000,
            pubkey_hex: pk_hex,
            signature_hex: String::new(),
        };
        consent.signature_hex = hex::encode(kp.sign(&consent.signing_bytes()).as_ref());
        let mut revoked = HashSet::new();
        assert!(consent.verify_active(&revoked, 1_900_000_000).is_ok());
        revoked.insert("c-1".into());
        assert!(consent.verify_active(&revoked, 1_900_000_000).is_err());
    }
}
