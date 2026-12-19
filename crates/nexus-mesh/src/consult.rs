// =============================================================================
// File: crates/nexus-mesh/src/consult.rs
// Purpose: Federated epistemic consultation (encyclopedia CAP-217 "ask a teammate's node
//          without copying their private DB"): node A sends a signed, scoped, zero-retention
//          query to node B over the Noise channel; B answers with at most 20 matching claims,
//          each with a citation digest (the claim's content id), signed by B. B's raw rows and
//          the rest of its corpus never leave B, and B keeps no copy of the query text.
// Inputs:  a [`ConsultQuery`] from a verified peer; the local store.
// Outputs: a signed [`ConsultAnswer`]; [`verify_answer`] on the asking side.
// Trust boundary: the query is attacker-influenced text (needle) from an authenticated peer;
//          the answer is untrusted data until its signature and every citation are checked.
// Security controls: Ed25519 signatures with domain separation (Purpose::Consult, NIST SC-13);
//          freshness window (TTL <= 5 min, CWE-294); namespace membership and honey-token
//          checks through `Store::peer_query_cited` (AC-3, CAP-233); zero retention: the audit
//          log records only a SHA-256 of the query, never the needle (NIST AU-9 minimisation,
//          CWE-359); answer size capped (CWE-400).
// Dependencies: ring (via identity.rs), serde.
// =============================================================================

use serde::{Deserialize, Serialize};

use crate::identity::{verify, MeshIdentity, Purpose};
use crate::store::{item_id, Claim, ItemType, Store};
use crate::{parse_hex, MeshError, Result};

/// Largest number of claims in one answer.
pub const MAX_ANSWER_CLAIMS: usize = 20;
/// Longest query lifetime.
pub const MAX_TTL_MS: u64 = 5 * 60 * 1000;

/// A scoped consultation query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsultQuery {
    /// Namespace to search (the asker must be a member).
    pub namespace: String,
    /// Search text (1..=256 bytes).
    pub needle: String,
    /// 16 random bytes (hex).
    pub nonce: String,
    /// Issue time.
    pub issued_ms: u64,
    /// Lifetime.
    pub ttl_ms: u64,
    /// The responder must not keep the query text (always honoured; kept explicit on the wire).
    pub zero_retention: bool,
    /// Asker signature (hex).
    pub sig: String,
}

fn query_body(q: &ConsultQuery) -> Vec<u8> {
    let mut v = Vec::new();
    for f in [
        q.namespace.as_bytes(),
        q.needle.as_bytes(),
        q.nonce.as_bytes(),
    ] {
        v.extend_from_slice(&(f.len() as u64).to_le_bytes());
        v.extend_from_slice(f);
    }
    v.extend_from_slice(&q.issued_ms.to_le_bytes());
    v.extend_from_slice(&q.ttl_ms.to_le_bytes());
    v.push(q.zero_retention as u8);
    v
}

/// SHA-256 of the query (what the answer and the audit log refer to).
pub fn query_hash(q: &ConsultQuery) -> String {
    hex::encode(crate::sha256(&[b"consult-query", &query_body(q)]))
}

impl ConsultQuery {
    /// Builds and signs a query.
    pub fn new(
        asker: &MeshIdentity,
        ns: &str,
        needle: &str,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<Self> {
        let mut n = [0u8; 16];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut n)
            .map_err(|_| MeshError("rng"))?;
        let mut q = ConsultQuery {
            namespace: ns.into(),
            needle: needle.into(),
            nonce: hex::encode(n),
            issued_ms: now_ms,
            ttl_ms,
            zero_retention: true,
            sig: String::new(),
        };
        q.sig = hex::encode(asker.sign(Purpose::Consult, &query_body(&q)));
        Ok(q)
    }
}

/// One cited claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cited {
    /// Content id of the claim (re-derivable from `claim`).
    pub citation: String,
    /// The claim.
    pub claim: Claim,
}

/// The responder's signed answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsultAnswer {
    /// [`query_hash`] of the question.
    pub query_hash: String,
    /// Matching claims.
    pub claims: Vec<Cited>,
    /// Responder key (hex).
    pub responder: String,
    /// Responder signature (hex).
    pub sig: String,
}

fn answer_body(a: &ConsultAnswer) -> Result<Vec<u8>> {
    let mut v = a.query_hash.as_bytes().to_vec();
    v.push(0);
    v.extend_from_slice(a.responder.as_bytes());
    v.push(0);
    v.extend_from_slice(&serde_json::to_vec(&a.claims).map_err(|_| MeshError("encode"))?);
    Ok(v)
}

/// Answers a query from `asker` (the channel's verified peer key).
///
/// Errors: `query_sig`, `query_expired`, `bad_ttl`, `bad_query`, plus the store's
/// `peer_not_allowed`, `revoked`, `peer_quarantined` (honey token).
pub fn answer(store: &mut Store, asker: &[u8; 32], q: &ConsultQuery) -> Result<ConsultAnswer> {
    let _: [u8; 16] = parse_hex(&q.nonce).map_err(|_| MeshError("bad_query"))?;
    let sig = hex::decode(&q.sig).map_err(|_| MeshError("query_sig"))?;
    if !verify(asker, Purpose::Consult, &query_body(q), &sig) {
        return Err(MeshError("query_sig"));
    }
    if q.ttl_ms == 0 || q.ttl_ms > MAX_TTL_MS {
        return Err(MeshError("bad_ttl"));
    }
    let now = crate::now_ms();
    // SECURITY: freshness window bounds replay of a captured query (CWE-294).
    if now > q.issued_ms.saturating_add(q.ttl_ms) || q.issued_ms > now + 60_000 {
        return Err(MeshError("query_expired"));
    }
    let asker_hex = hex::encode(asker);
    let qh = query_hash(q);
    let hits = store.peer_query_cited(&asker_hex, &q.namespace, &q.needle)?;
    let claims: Vec<Cited> = hits
        .into_iter()
        .take(MAX_ANSWER_CLAIMS)
        .map(|(id, c)| Cited {
            citation: id,
            claim: c,
        })
        .collect();
    // SECURITY: zero retention: only the hash and a count are logged, never the needle (CWE-359).
    store.audit(
        "consult_answered",
        &asker_hex,
        &q.namespace,
        serde_json::json!({"query": qh, "claims": claims.len()}),
    )?;
    let mut a = ConsultAnswer {
        query_hash: qh,
        claims,
        responder: store.identity().public_hex(),
        sig: String::new(),
    };
    a.sig = hex::encode(store.identity().sign(Purpose::Consult, &answer_body(&a)?));
    Ok(a)
}

/// Checks an answer on the asking side: signature by the expected responder, the query hash,
/// and that every citation equals the content id of its claim (no invented citations).
///
/// Errors: `answer_sig`, `answer_query`, `citation`, `answer_too_large`.
pub fn verify_answer(a: &ConsultAnswer, q: &ConsultQuery, responder: &[u8; 32]) -> Result<()> {
    if a.claims.len() > MAX_ANSWER_CLAIMS {
        return Err(MeshError("answer_too_large"));
    }
    if a.responder != hex::encode(responder) {
        return Err(MeshError("answer_sig"));
    }
    let sig = hex::decode(&a.sig).map_err(|_| MeshError("answer_sig"))?;
    if !verify(responder, Purpose::Consult, &answer_body(a)?, &sig) {
        return Err(MeshError("answer_sig"));
    }
    if a.query_hash != query_hash(q) {
        return Err(MeshError("answer_query"));
    }
    for c in &a.claims {
        let pt = serde_json::to_vec(&c.claim).map_err(|_| MeshError("encode"))?;
        if item_id(ItemType::Claim, &q.namespace, &pt) != c.citation {
            return Err(MeshError("citation"));
        }
    }
    Ok(())
}
