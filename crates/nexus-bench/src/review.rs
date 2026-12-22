// =============================================================================
// File: crates/nexus-bench/src/review.rs
// Purpose: reader for the master's signed benchmark import review list (plan row NBS-23; the queue itself lives in
//          nexus-p2p-private master/registry/src/bench_reviews.ts). Lets `nexus-bench` drop imports a reviewer
//          rejected, or count only approved imports (`--reviewed-only`). Several reviewers with a quorum:
//          review_trust.rs (NBS-37), which reuses the parsing and signature steps here.
// Security: CWE-347 / NIST SC-13 (Ed25519 over a domain-separated prefix, key pinned by the caller), CWE-20 /
//          CWE-400 (strict canonical shape, size caps, allow-listed reasons), fail closed (CWE-636): a list that does
//          not verify stops the run instead of silently counting everything.
// Inputs / trust boundaries: the list file is UNTRUSTED (fetched from the master over the network) until its
//          signature verifies against the pinned key; the key comes from the operator (command line).
// Dependencies: ring (Ed25519, the workspace pin), serde_json, sha2, hex, nexus-share canonical JSON.
// =============================================================================

//! Signed import review list (NBS-23).
//!
//! File: `{"list": "<canonical JSON>", "sig": "<128 hex>"}`; list =
//! `{"approved":[digest...],"issued_at":<ms>,"rejected":[{"digest","reason"}...],"v":1}`; sig = Ed25519 over
//! `"NEXUS-BENCH-IMPORT-REVIEWS-V1\n" + list`. A digest is the SHA-256 of an import record's canonical text.

use std::collections::{BTreeMap, BTreeSet};

use ring::signature::{UnparsedPublicKey, ED25519};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use nexus_share::canonical::canonical;

use crate::record::hex_ok;

/// Domain prefix of the signed list (must match bench_reviews.ts).
pub const REVIEWS_PREFIX: &str = "NEXUS-BENCH-IMPORT-REVIEWS-V1\n";
/// Reject reasons a reviewer can give (must match bench_reviews.ts REVIEW_REASONS without "ok").
pub const REJECT_REASONS: &[&str] = &[
    "wrong_model",
    "wrong_version",
    "wrong_benchmark",
    "wrong_config",
    "wrong_value",
    "bad_source",
    "duplicate",
    "other",
];
/// Largest list file read (the master caps its queue at 10,000 entries; ~1.2 MB of list).
pub const MAX_REVIEWS_FILE: usize = 4 << 20;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    list: String,
    sig: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rejected {
    digest: String,
    reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct List {
    approved: Vec<String>,
    issued_at: i64,
    rejected: Vec<Rejected>,
    v: u32,
}

/// A verified review list.
#[derive(Debug, Clone)]
pub struct Reviews {
    approved: BTreeSet<String>,
    rejected: BTreeMap<String, String>,
    /// Unix milliseconds the master signed the list (readers keep the newest they have seen).
    pub issued_at: i64,
}

/// What a review list says about one import record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Approved,
    Rejected(String),
    NotReviewed,
}

impl Reviews {
    /// Verifies a list file against the pinned master key (64 hex).
    ///
    /// # Errors
    /// `bad_key`, `too_big`, `bad_json`, `bad_signature`, `not_canonical`, `bad_list`.
    ///
    /// Security: the signature is checked over the exact list text before the list is parsed (CWE-347); only the
    /// canonical list text is accepted (one text per signature); digests and reasons are allow-listed (CWE-20).
    pub fn verify(file: &[u8], key_hex: &str) -> Result<Reviews, &'static str> {
        if !hex_ok(key_hex, 64) {
            return Err("bad_key");
        }
        let key = hex::decode(key_hex).map_err(|_| "bad_key")?;
        let signed = SignedList::parse(file)?;
        if !signed.signed_by(&key) {
            return Err("bad_signature");
        }
        signed.decode()
    }

    /// The verdict for an import record's canonical bytes.
    pub fn verdict(&self, record: &[u8]) -> Verdict {
        self.verdict_digest(&record_digest(record))
    }

    /// The verdict for a record digest (64 hex, from [`record_digest`]).
    pub(crate) fn verdict_digest(&self, d: &str) -> Verdict {
        if self.approved.contains(d) {
            Verdict::Approved
        } else if let Some(r) = self.rejected.get(d) {
            Verdict::Rejected(r.clone())
        } else {
            Verdict::NotReviewed
        }
    }

    /// Every digest the list decides (approved first, then rejected; no digest twice).
    pub(crate) fn digests(&self) -> impl Iterator<Item = &String> {
        self.approved.iter().chain(self.rejected.keys())
    }

    /// Merges a second list of the SAME reviewer with the SAME `issued_at`: rejected when either list rejects,
    /// approved only when both approve. The result does not depend on the order of the merges.
    ///
    /// Security: a reviewer that signs two different lists for one instant cannot use the difference to approve
    /// anything (CWE-345); the doubtful digests fall back to rejected or not reviewed (fail closed, CWE-636).
    pub(crate) fn merge_same_time(&mut self, other: Reviews) {
        for (d, reason) in other.rejected {
            // Two reasons for one digest: keep the alphabetically first, so the order of files does not matter.
            let e = self.rejected.entry(d).or_insert_with(|| reason.clone());
            if reason < *e {
                *e = reason;
            }
        }
        let rejected = &self.rejected;
        self.approved
            .retain(|d| other.approved.contains(d) && !rejected.contains_key(d));
    }

    /// Counts (approved, rejected).
    pub fn counts(&self) -> (usize, usize) {
        (self.approved.len(), self.rejected.len())
    }
}

/// The digest review lists use for an import record: SHA-256 (hex) of its canonical bytes.
pub(crate) fn record_digest(record: &[u8]) -> String {
    hex::encode(Sha256::digest(record))
}

/// A list file whose shape is checked but whose signature is not yet (still UNTRUSTED).
pub(crate) struct SignedList {
    /// The domain-separated text the signature covers.
    msg: Vec<u8>,
    sig: Vec<u8>,
}

impl SignedList {
    /// Reads the envelope of a list file.
    ///
    /// # Errors
    /// `too_big`, `bad_json`, `bad_signature` (not 128 hex).
    pub(crate) fn parse(file: &[u8]) -> Result<SignedList, &'static str> {
        // SECURITY: size cap before parsing (CWE-400).
        if file.len() > MAX_REVIEWS_FILE {
            return Err("too_big");
        }
        let env: Envelope = serde_json::from_slice(file).map_err(|_| "bad_json")?;
        if !hex_ok(&env.sig, 128) {
            return Err("bad_signature");
        }
        let sig = hex::decode(&env.sig).map_err(|_| "bad_signature")?;
        let mut msg = Vec::with_capacity(REVIEWS_PREFIX.len() + env.list.len());
        msg.extend_from_slice(REVIEWS_PREFIX.as_bytes());
        msg.extend_from_slice(env.list.as_bytes());
        Ok(SignedList { msg, sig })
    }

    /// True when `key` (raw Ed25519 public key) signed this list.
    pub(crate) fn signed_by(&self, key: &[u8]) -> bool {
        // SECURITY: Ed25519 (RFC 8032) over the domain-separated text, key pinned by the operator (NIST SC-13).
        UnparsedPublicKey::new(&ED25519, key)
            .verify(&self.msg, &self.sig)
            .is_ok()
    }

    /// Parses the list text. Call only after [`SignedList::signed_by`] returned true.
    ///
    /// # Errors
    /// `bad_json`, `not_canonical`, `bad_list`.
    pub(crate) fn decode(&self) -> Result<Reviews, &'static str> {
        let list = &self.msg[REVIEWS_PREFIX.len()..];
        let v: serde_json::Value = serde_json::from_slice(list).map_err(|_| "bad_json")?;
        if canonical(&v).map_err(|_| "not_canonical")? != list {
            return Err("not_canonical");
        }
        let l: List = serde_json::from_value(v).map_err(|_| "bad_list")?;
        if l.v != 1 || l.issued_at < 0 {
            return Err("bad_list");
        }
        let mut approved = BTreeSet::new();
        for d in l.approved {
            if !hex_ok(&d, 64) {
                return Err("bad_list");
            }
            approved.insert(d);
        }
        let mut rejected = BTreeMap::new();
        for r in l.rejected {
            // SECURITY: one decision per digest; a digest both approved and rejected is a broken list (CWE-20).
            if !hex_ok(&r.digest, 64)
                || !REJECT_REASONS.contains(&r.reason.as_str())
                || approved.contains(&r.digest)
                || rejected.insert(r.digest, r.reason).is_some()
            {
                return Err("bad_list");
            }
        }
        Ok(Reviews {
            approved,
            rejected,
            issued_at: l.issued_at,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn sign(seed: u8, list: &str) -> (String, Vec<u8>) {
        let k = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
        let sig = k.sign(format!("{REVIEWS_PREFIX}{list}").as_bytes());
        let file = serde_json::json!({"list": list, "sig": hex::encode(sig.as_ref())});
        (
            hex::encode(k.public_key().as_ref()),
            serde_json::to_vec(&file).unwrap(),
        )
    }

    #[test]
    fn verifies_and_decides() {
        let rec = b"{\"format\":\"nexus-bench-import-v1\"}";
        let d = hex::encode(Sha256::digest(rec));
        let list = format!(
            "{{\"approved\":[],\"issued_at\":5,\"rejected\":[{{\"digest\":\"{d}\",\"reason\":\"wrong_config\"}}],\"v\":1}}"
        );
        let (pk, file) = sign(0x6c, &list);
        let r = Reviews::verify(&file, &pk).unwrap();
        assert_eq!(r.verdict(rec), Verdict::Rejected("wrong_config".into()));
        assert_eq!(r.verdict(b"{}"), Verdict::NotReviewed);
        assert_eq!(r.counts(), (0, 1));
        // SECURITY: another key, a changed list and a non-canonical list are refused.
        let (other, _) = sign(0x01, &list);
        assert_eq!(Reviews::verify(&file, &other).unwrap_err(), "bad_signature");
        let tampered = String::from_utf8(file.clone())
            .unwrap()
            .replace("wrong_config", "duplicate");
        assert_eq!(
            Reviews::verify(tampered.as_bytes(), &pk).unwrap_err(),
            "bad_signature"
        );
        let (pk2, spaced) = sign(0x6c, &list.replace(",\"v\"", ", \"v\""));
        assert_eq!(Reviews::verify(&spaced, &pk2).unwrap_err(), "not_canonical");
        let (pk3, bad) = sign(0x6c, &list.replace("wrong_config", "ok"));
        assert_eq!(Reviews::verify(&bad, &pk3).unwrap_err(), "bad_list");
        assert_eq!(Reviews::verify(&file, "zz").unwrap_err(), "bad_key");
    }

    #[test]
    fn master_vector_verifies() {
        // Cross-language vector: output of master/registry bench_reviews.ts signBenchReviews with seed 0x6c
        // (GatewayKey(Buffer.alloc(32, 0x6c))), approved [b.., a..], rejected [{c.., duplicate}], issued_at 5.
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let c = "c".repeat(64);
        let list = format!("{{\"approved\":[\"{a}\",\"{b}\"],\"issued_at\":5,\"rejected\":[{{\"digest\":\"{c}\",\"reason\":\"duplicate\"}}],\"v\":1}}");
        let sig = "388f3d4e4854d26f2f368395490adb7f9690bd9e006cf36336dd40681faf18bb85e6080dec8804f27b05eb97194779858afb061825cd1b48bd8dbdef7859d202";
        let pk = "6d44f939f829d43598bcdedda90de01db69faa50caa33e8c6c328a4b900d4dac";
        let file = serde_json::to_vec(&serde_json::json!({"list": list, "sig": sig})).unwrap();
        let r = Reviews::verify(&file, pk).unwrap();
        assert_eq!(r.counts(), (2, 1));
        assert_eq!(r.issued_at, 5);
        assert_eq!(sign(0x6c, &list).0, pk);
    }
}
