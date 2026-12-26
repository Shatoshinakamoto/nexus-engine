//! File: crates/nexus-swarm/src/grant.rs
//!
//! Purpose: swarm grants (ADR-038 E10 / E9d in P2P-AI, `docs/features/nexus-swarm-grants.md` there; NEXUS side
//! `docs/features/swarm-grants.md`). A grant is a short-lived, signed statement from an issuer the user pinned (a
//! P2P-AI gateway's node-command key) that names the members of one inference swarm or one training topic. While a
//! grant is valid, its members are trusted **only** there: for `run.cube.stage` on that swarm id, or for the `.nxu`
//! topic of that base model. Peers outside the grant are refused there even with scope `all`.
//!
//! Wire form (sent by the local P2P-AI node to `POST /nexus/p2p/swarm/grant`):
//! `{"grant":"<canonical JSON text>","sig":"<128 hex Ed25519 signature>"}`. The signature covers
//! `P2P-AI-NEXUS-GRANT-V1\n` followed by the exact grant bytes. The grant text must already be canonical (keys
//! sorted, no spaces, allow-listed string values that need no escaping), so the issuer and NEXUS agree on one form.
//!
//! Inputs/outputs and trust boundaries: the envelope comes over the loopback p2p profile from the local node (bearer
//! token) but is treated as untrusted bytes; the issuer keys and the accept switch come from the user's
//! `swarm.json`. Output: a [`Grant`] in the [`GrantStore`] and per-request [`Rule`] answers.
//!
//! Security controls:
//! - CWE-347: Ed25519 (ring) over a domain-separated message; only issuer keys the user pinned (at most
//!   [`MAX_ISSUERS`]); domain `P2P-AI-NEXUS-GRANT-V1` differs from NEXUS's own `NEXUS-SWARM-V1`, so neither network's
//!   signatures can be replayed as the other's (`SWM-D2`).
//! - CWE-294 / CWE-613: validity window at most 1 h (inference) or 24 h (training), 60 s clock skew, `grant_id`
//!   replay list until expiry, single-use inference grants end when their stage closes, revoke route.
//! - CWE-20 / CWE-400: envelope and grant size caps, `deny_unknown_fields`, hex and character allow-lists, 2-16
//!   members with unique keys, layer ranges contiguous from 0, at most [`MAX_ACTIVE`] grants held.
//! - CWE-269: a grant never widens global trust; [`GrantStore::stage_rule`] / [`GrantStore::topic_rule`] answer for
//!   one swarm or topic only.
//! - CWE-209: errors are fixed codes ([`GrantError`]) that never echo input.
//! - Separation (`SWM-D1`): this module reads no P2P-AI file, key or list; the user pins the issuer key in
//!   `swarm.json` and the grant arrives as bytes.
//!
//! Dependencies: ring (Ed25519 verify), serde / serde_json (strict parse), hex; crate::topic for topic ids.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use serde::Deserialize;

/// Signature domain for grants (followed by the grant bytes).
pub const GRANT_DOMAIN: &[u8] = b"P2P-AI-NEXUS-GRANT-V1\n";
/// Largest grant text.
pub const MAX_GRANT_BYTES: usize = 8 * 1024;
/// Largest envelope (grant text escaped inside JSON plus Ed25519 + optional ML-DSA-65 hybrid signature).
pub const MAX_ENVELOPE_BYTES: usize = 24 * 1024;
/// Hybrid signature domain label for v2 grants (`NTI-106` part 2, `nexus_pq_sign::hybrid`).
pub const GRANT_HYBRID_DOMAIN: &str = "p2p-ai-nexus-grant";
/// Most members in a grant.
pub const MAX_MEMBERS: usize = 16;
/// Fewest members in a grant.
pub const MIN_MEMBERS: usize = 2;
/// Most pinned issuer keys.
pub const MAX_ISSUERS: usize = 4;
/// Most grants held at once.
pub const MAX_ACTIVE: usize = 64;
/// Most grant ids remembered for replay protection.
pub const MAX_SEEN: usize = 4096;
/// Longest inference grant (seconds).
pub const MAX_INFERENCE_SECS: i64 = 3600;
/// Longest training grant (seconds).
pub const MAX_TRAINING_SECS: i64 = 24 * 3600;
/// Clock skew allowed on `not_before` and `expires`.
pub const CLOCK_SKEW_SECS: i64 = 60;

/// Why a grant was refused (fixed codes, CWE-209).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GrantError {
    #[error("grant-too-large")]
    TooLarge,
    #[error("grant-malformed")]
    Malformed,
    #[error("grant-not-canonical")]
    NotCanonical,
    #[error("grant-issuer-not-pinned")]
    IssuerNotPinned,
    #[error("grant-bad-signature")]
    BadSignature,
    #[error("grant-bad-members")]
    BadMembers,
    #[error("grant-not-a-member")]
    NotMember,
    #[error("grant-not-valid-now")]
    NotValidNow,
    #[error("grant-window-too-long")]
    WindowTooLong,
    #[error("grant-replayed")]
    Replayed,
    #[error("grant-store-full")]
    Full,
    #[error("grants-not-accepted")]
    NotAccepted,
    #[error("grant-model-not-here")]
    ModelNotHere,
    #[error("grant-pq-required")]
    PqRequired,
    #[error("grant-pq-issuer-not-pinned")]
    PqIssuerNotPinned,
}

/// Inference swarm or training topic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantKind {
    Inference,
    Training,
}

impl GrantKind {
    /// Wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            GrantKind::Inference => "inference",
            GrantKind::Training => "training",
        }
    }
}

/// A member's role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Keeps the embedding, sampler and output head; opens the stages.
    Head,
    /// Runs a layer range for the head.
    Stage,
    /// Training topic peer.
    Peer,
}

impl Role {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "head" => Some(Role::Head),
            "stage" => Some(Role::Stage),
            "peer" => Some(Role::Peer),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Role::Head => "head",
            Role::Stage => "stage",
            Role::Peer => "peer",
        }
    }
}

/// One member of a grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub key: [u8; 32],
    pub role: Role,
    /// Layer range `[start, end)` for head and stage members of an inference grant.
    pub layers: Option<(u32, u32)>,
}

/// A verified grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub kind: GrantKind,
    pub grant_id: [u8; 16],
    pub gateway_id: String,
    pub issuer: [u8; 32],
    pub model_sha256: [u8; 32],
    /// The NEXUS swarm id (inference only).
    pub swarm_id: Option<[u8; 32]>,
    pub members: Vec<Member>,
    pub trust: String,
    pub not_before: i64,
    pub expires: i64,
    pub nonce: [u8; 16],
    pub single_use: bool,
}

impl Grant {
    /// The member entry of `key`, if any.
    pub fn member(&self, key: &[u8; 32]) -> Option<&Member> {
        self.members.iter().find(|m| m.key == *key)
    }

    /// Whether the grant is valid at `now` (with clock skew).
    pub fn live(&self, now: i64) -> bool {
        now + CLOCK_SKEW_SECS >= self.not_before && now <= self.expires + CLOCK_SKEW_SECS
    }

    /// The topic this grant opens (training only): the `.nxu` topic of `model_sha256`.
    pub fn topic(&self) -> Option<[u8; 32]> {
        (self.kind == GrantKind::Training).then(|| crate::topic::topic_id(&self.model_sha256))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvelopeJson {
    grant: String,
    sig: String,
    #[serde(default)]
    pq_alg: Option<String>,
    #[serde(default)]
    pq_issuer_key: Option<String>,
    #[serde(default)]
    pq_sig: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MemberJson {
    key: String,
    role: String,
    #[serde(default)]
    layers: Option<[u32; 2]>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantJson {
    v: u32,
    kind: String,
    grant_id: String,
    gateway_id: String,
    issuer_key: String,
    model_sha256: String,
    #[serde(default)]
    swarm_id: Option<String>,
    members: Vec<MemberJson>,
    trust: String,
    not_before: i64,
    expires: i64,
    nonce: String,
    single_use: bool,
}

/// `n` bytes as lowercase hex, or `None`.
fn hex_n<const N: usize>(s: &str) -> Option<[u8; N]> {
    // SECURITY: lowercase only, exact length (one canonical spelling, CWE-20).
    if s.len() != 2 * N
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(s, &mut out).ok()?;
    Some(out)
}

/// Gateway id: 1-128 of `[A-Za-z0-9._:-]` (needs no JSON escaping).
fn gateway_id_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// Trust level: 1-32 of `[a-z_]`.
fn trust_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

/// The canonical text of a grant: keys sorted, no spaces. Every string is allow-listed, so nothing needs escaping.
///
/// # Security
/// Issuer and verifier must agree on one byte form; the verifier refuses any other spelling (CWE-347).
pub fn canonical(g: &Grant) -> String {
    let mut s = String::with_capacity(512);
    s.push_str(&format!("{{\"expires\":{},\"gateway_id\":\"{}\",\"grant_id\":\"{}\",\"issuer_key\":\"{}\",\"kind\":\"{}\",\"members\":[", g.expires, g.gateway_id, hex::encode(g.grant_id), hex::encode(g.issuer), g.kind.as_str()));
    for (i, m) in g.members.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&format!("{{\"key\":\"{}\"", hex::encode(m.key)));
        if let Some((a, b)) = m.layers {
            s.push_str(&format!(",\"layers\":[{a},{b}]"));
        }
        s.push_str(&format!(",\"role\":\"{}\"}}", m.role.as_str()));
    }
    s.push_str(&format!(
        "],\"model_sha256\":\"{}\",\"nonce\":\"{}\",\"not_before\":{},\"single_use\":{}",
        hex::encode(g.model_sha256),
        hex::encode(g.nonce),
        g.not_before,
        g.single_use
    ));
    if let Some(sw) = g.swarm_id {
        s.push_str(&format!(",\"swarm_id\":\"{}\"", hex::encode(sw)));
    }
    s.push_str(&format!(",\"trust\":\"{}\",\"v\":1}}", g.trust));
    s
}

/// Parse grant text strictly (no signature check).
fn parse_grant(text: &str) -> Result<Grant, GrantError> {
    let j: GrantJson = serde_json::from_str(text).map_err(|_| GrantError::Malformed)?;
    if j.v != 1 {
        return Err(GrantError::Malformed);
    }
    let kind = match j.kind.as_str() {
        "inference" => GrantKind::Inference,
        "training" => GrantKind::Training,
        _ => return Err(GrantError::Malformed),
    };
    // SECURITY: allow-lists on every field (CWE-20).
    if !gateway_id_ok(&j.gateway_id) || !trust_ok(&j.trust) {
        return Err(GrantError::Malformed);
    }
    let grant_id = hex_n::<16>(&j.grant_id).ok_or(GrantError::Malformed)?;
    let issuer = hex_n::<32>(&j.issuer_key).ok_or(GrantError::Malformed)?;
    let model_sha256 = hex_n::<32>(&j.model_sha256).ok_or(GrantError::Malformed)?;
    let nonce = hex_n::<16>(&j.nonce).ok_or(GrantError::Malformed)?;
    let swarm_id = match (&j.swarm_id, kind) {
        (Some(s), GrantKind::Inference) => Some(hex_n::<32>(s).ok_or(GrantError::Malformed)?),
        (None, GrantKind::Training) => None,
        _ => return Err(GrantError::Malformed),
    };
    if j.members.len() < MIN_MEMBERS || j.members.len() > MAX_MEMBERS {
        return Err(GrantError::BadMembers);
    }
    let mut members = Vec::with_capacity(j.members.len());
    let mut keys = HashSet::new();
    for m in &j.members {
        let key = hex_n::<32>(&m.key).ok_or(GrantError::BadMembers)?;
        let role = Role::parse(&m.role).ok_or(GrantError::BadMembers)?;
        // SECURITY: unique member keys (CWE-20).
        if !keys.insert(key) {
            return Err(GrantError::BadMembers);
        }
        members.push(Member {
            key,
            role,
            layers: m.layers.map(|[a, b]| (a, b)),
        });
    }
    check_members(kind, &members)?;
    // Sanity on the window; the time itself is checked against the clock in `verify`.
    if j.expires <= j.not_before {
        return Err(GrantError::NotValidNow);
    }
    let max = if kind == GrantKind::Inference {
        MAX_INFERENCE_SECS
    } else {
        MAX_TRAINING_SECS
    };
    if j.expires - j.not_before > max {
        return Err(GrantError::WindowTooLong);
    }
    if kind == GrantKind::Inference && !j.single_use {
        return Err(GrantError::Malformed);
    }
    Ok(Grant {
        kind,
        grant_id,
        gateway_id: j.gateway_id,
        issuer,
        model_sha256,
        swarm_id,
        members,
        trust: j.trust,
        not_before: j.not_before,
        expires: j.expires,
        nonce,
        single_use: j.single_use,
    })
}

/// Role and layer rules: inference has exactly one head, the rest are stages, every head/stage range is non-empty
/// and together they are contiguous from layer 0 without overlap; training members are all `peer` without layers.
fn check_members(kind: GrantKind, members: &[Member]) -> Result<(), GrantError> {
    match kind {
        GrantKind::Training => {
            if members
                .iter()
                .any(|m| m.role != Role::Peer || m.layers.is_some())
            {
                return Err(GrantError::BadMembers);
            }
        }
        GrantKind::Inference => {
            if members.iter().filter(|m| m.role == Role::Head).count() != 1
                || members.iter().any(|m| m.role == Role::Peer)
            {
                return Err(GrantError::BadMembers);
            }
            if members
                .iter()
                .any(|m| m.role == Role::Stage && m.layers.is_none())
            {
                return Err(GrantError::BadMembers);
            }
            let mut ranges: Vec<(u32, u32)> = members.iter().filter_map(|m| m.layers).collect();
            if ranges.iter().any(|(a, b)| b <= a) {
                return Err(GrantError::BadMembers);
            }
            ranges.sort_unstable();
            // SECURITY: one contiguous plan from layer 0, no overlap, so a grant cannot hand one layer to two peers.
            let mut at = 0u32;
            for (a, b) in ranges {
                if a != at {
                    return Err(GrantError::BadMembers);
                }
                at = b;
            }
        }
    }
    Ok(())
}

/// Verify an envelope using `Policy::from_env()` (`NEXUS_REQUIRE_PQ`) and no ML-DSA pin list.
///
/// # Errors
/// A fixed [`GrantError`]. With `NEXUS_REQUIRE_PQ` on, this function refuses every grant, because it has no pinned
/// ML-DSA key: use [`verify_with_policy`] with the pin list there.
///
/// # Security
/// The issuer key must be one the user pinned; the signature is checked before any field is trusted for a decision
/// (CWE-347); the grant must name this node (CWE-863).
pub fn verify(
    envelope: &[u8],
    issuers: &[[u8; 32]],
    own_key: &[u8; 32],
    now: i64,
) -> Result<Grant, GrantError> {
    verify_with_policy(
        envelope,
        issuers,
        &[],
        own_key,
        now,
        nexus_pq_sign::Policy::from_env(),
    )
}

/// Verify a v1 (Ed25519) or v2 (hybrid Ed25519 + ML-DSA-65, `NTI-106` part 2) grant envelope with explicit
/// post-quantum policy and optional pinned ML-DSA-65 issuer key ids (16 lowercase hex chars).
///
/// # Security
/// - Pinning any entry in `pq_issuers` implies `require_pq = true` so a classical v1 envelope cannot bypass the pin
///   (CWE-636).
/// - With `require_pq` the ML-DSA key must be a pinned one, and an empty `pq_issuers` list pins none, so every grant
///   is refused ([`GrantError::PqIssuerNotPinned`] for v2, [`GrantError::PqRequired`] for v1). The envelope carries
///   its own ML-DSA key: without a pin, whoever can forge the Ed25519 signature could add a key of their own, and
///   the second signature would prove nothing (CWE-295, NIST IA-5).
/// - Without `require_pq` and without a pin, a v2 envelope is worth as much as its Ed25519 signature.
/// - In v2, both Ed25519 and ML-DSA-65 verify over the same domain-separated message binding both public keys
///   (`nexus_pq_sign::hybrid::verify`, CWE-347); stripping pq fields breaks the v2 Ed25519 signature.
pub fn verify_with_policy(
    envelope: &[u8],
    issuers: &[[u8; 32]],
    pq_issuers: &[String],
    own_key: &[u8; 32],
    now: i64,
    policy: nexus_pq_sign::Policy,
) -> Result<Grant, GrantError> {
    // SECURITY: size caps before parsing (CWE-400).
    if envelope.len() > MAX_ENVELOPE_BYTES {
        return Err(GrantError::TooLarge);
    }
    let env: EnvelopeJson = serde_json::from_slice(envelope).map_err(|_| GrantError::Malformed)?;
    if env.grant.len() > MAX_GRANT_BYTES {
        return Err(GrantError::TooLarge);
    }
    // Preserve exact canonical lowercase hex check for Ed25519 signatures (CWE-20).
    let _ = hex_n::<64>(&env.sig).ok_or(GrantError::Malformed)?;
    let g = parse_grant(&env.grant)?;
    if !issuers.contains(&g.issuer) {
        return Err(GrantError::IssuerNotPinned);
    }
    let effective_policy = nexus_pq_sign::Policy {
        require_pq: policy.require_pq || !pq_issuers.is_empty(),
    };
    let ed_pk_hex = hex::encode(g.issuer);
    // Reject partial PQ fields as Malformed and enforce pinned ML-DSA-65 key ids before expensive crypto.
    match (&env.pq_alg, &env.pq_issuer_key, &env.pq_sig) {
        (None, None, None) => {}
        (Some(_), Some(pq_pk), Some(_)) => {
            if !nexus_pq_sign::mldsa::is_public_key_hex(pq_pk) {
                return Err(GrantError::Malformed);
            }
            // SECURITY: `require_pq` accepts only a pinned ML-DSA key; an empty pin list pins none, so the grant is
            // refused instead of trusting the key that the envelope itself brings (CWE-295, CWE-636).
            if effective_policy.require_pq {
                let kid = nexus_pq_sign::mldsa::key_id_hex(pq_pk);
                if !pq_issuers.contains(&kid) {
                    return Err(GrantError::PqIssuerNotPinned);
                }
            }
        }
        _ => return Err(GrantError::Malformed),
    }
    let mut msg = Vec::with_capacity(GRANT_DOMAIN.len() + env.grant.len());
    msg.extend_from_slice(GRANT_DOMAIN);
    msg.extend_from_slice(env.grant.as_bytes());
    let presented = nexus_pq_sign::Presented {
        public_key: &ed_pk_hex,
        signature: &env.sig,
        pq_alg: env.pq_alg.as_deref(),
        pq_public_key: env.pq_issuer_key.as_deref(),
        pq_signature: env.pq_sig.as_deref(),
    };
    nexus_pq_sign::hybrid::verify(GRANT_HYBRID_DOMAIN, presented, &msg, effective_policy).map_err(
        |r| match r {
            nexus_pq_sign::Refusal::Malformed => GrantError::Malformed,
            nexus_pq_sign::Refusal::BadSignature => GrantError::BadSignature,
            nexus_pq_sign::Refusal::PqRequired => GrantError::PqRequired,
        },
    )?;
    // SECURITY: one byte form only, so the issuer's and our reading of the grant cannot differ (CWE-347).
    if canonical(&g) != env.grant {
        return Err(GrantError::NotCanonical);
    }
    if g.member(own_key).is_none() {
        return Err(GrantError::NotMember);
    }
    if !g.live(now) {
        return Err(GrantError::NotValidNow);
    }
    Ok(g)
}

/// Sign a canonical grant string as a v2 hybrid envelope (Ed25519 + ML-DSA-65, `NTI-106` part 2).
pub fn sign_envelope_v2(
    ed: &ring::signature::Ed25519KeyPair,
    pq: &nexus_pq_sign::PqSigningKey,
    text: &str,
) -> Result<Vec<u8>, GrantError> {
    if text.len() > MAX_GRANT_BYTES {
        return Err(GrantError::TooLarge);
    }
    let mut msg = Vec::with_capacity(GRANT_DOMAIN.len() + text.len());
    msg.extend_from_slice(GRANT_DOMAIN);
    msg.extend_from_slice(text.as_bytes());
    let s = nexus_pq_sign::hybrid::sign(GRANT_HYBRID_DOMAIN, ed, Some(pq), &msg)
        .map_err(|_| GrantError::BadSignature)?;
    let out = serde_json::to_vec(&serde_json::json!({
        "grant": text,
        "sig": s.signature,
        "pq_alg": s.pq_alg,
        "pq_issuer_key": s.pq_public_key,
        "pq_sig": s.pq_signature,
    }))
    .map_err(|_| GrantError::Malformed)?;
    if out.len() > MAX_ENVELOPE_BYTES {
        return Err(GrantError::TooLarge);
    }
    Ok(out)
}

/// What a grant says about one peer for one swarm or topic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// No live grant covers this swarm or topic: the user's normal scope applies.
    NoGrant,
    /// A live grant names the peer.
    Allow,
    /// A live grant covers it and does not name the peer: refused even with scope `all`.
    Deny,
}

/// A grant as shown on the status route (no member keys, CWE-200).
#[derive(Debug, Clone, serde::Serialize)]
pub struct GrantSummary {
    pub grant_id: String,
    pub kind: &'static str,
    pub members: usize,
    pub expires: i64,
}

#[derive(Default)]
struct StoreInner {
    active: HashMap<[u8; 16], Grant>,
    /// Grant ids seen (accepted or revoked) with the time they can be forgotten.
    seen: HashMap<[u8; 16], i64>,
}

impl StoreInner {
    fn prune(&mut self, now: i64) {
        self.active
            .retain(|_, g| now <= g.expires + CLOCK_SKEW_SECS);
        self.seen.retain(|_, exp| now <= *exp + CLOCK_SKEW_SECS);
    }
}

/// The grants this node holds.
#[derive(Default)]
pub struct GrantStore {
    inner: Mutex<StoreInner>,
}

impl std::fmt::Debug for GrantStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GrantStore")
    }
}

impl GrantStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, StoreInner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Hold a verified grant.
    ///
    /// # Errors
    /// [`GrantError::Replayed`] for a grant id seen before, [`GrantError::Full`] past the caps.
    ///
    /// # Security
    /// Replay list until expiry (CWE-294); bounded (CWE-770).
    pub fn accept(&self, g: Grant, now: i64) -> Result<(), GrantError> {
        let mut st = self.lock();
        st.prune(now);
        if st.seen.contains_key(&g.grant_id) {
            return Err(GrantError::Replayed);
        }
        if st.active.len() >= MAX_ACTIVE || st.seen.len() >= MAX_SEEN {
            return Err(GrantError::Full);
        }
        st.seen.insert(g.grant_id, g.expires);
        st.active.insert(g.grant_id, g);
        Ok(())
    }

    /// End a grant early. Returns whether it was held. The id stays on the replay list.
    pub fn revoke(&self, grant_id: &[u8; 16]) -> bool {
        self.lock().active.remove(grant_id).is_some()
    }

    /// Rule for `peer` on stages of `swarm`.
    pub fn stage_rule(&self, swarm: &[u8; 32], peer: &[u8; 32], now: i64) -> Rule {
        let st = self.lock();
        let mut covered = false;
        for g in st
            .active
            .values()
            .filter(|g| g.swarm_id.as_ref() == Some(swarm) && g.live(now))
        {
            covered = true;
            // SECURITY: only the head opens and runs stages on a stage member (the head is the grant's requester).
            if g.member(peer).is_some_and(|m| m.role == Role::Head) {
                return Rule::Allow;
            }
        }
        if covered {
            Rule::Deny
        } else {
            Rule::NoGrant
        }
    }

    /// Rule for `peer` on the `.nxu` topic `topic`.
    pub fn topic_rule(&self, topic: &[u8; 32], peer: &[u8; 32], now: i64) -> Rule {
        let st = self.lock();
        let mut covered = false;
        for g in st
            .active
            .values()
            .filter(|g| g.topic().as_ref() == Some(topic) && g.live(now))
        {
            covered = true;
            if g.member(peer).is_some() {
                return Rule::Allow;
            }
        }
        if covered {
            Rule::Deny
        } else {
            Rule::NoGrant
        }
    }

    /// For the head: the stage members of a live grant on `swarm` that names `own` as head, preferring those whose
    /// layer range is exactly `layers`. `None` when no such grant exists (the normal peer choice applies).
    pub fn head_peers(
        &self,
        swarm: &[u8; 32],
        own: &[u8; 32],
        layers: (u32, u32),
        now: i64,
    ) -> Option<HashSet<[u8; 32]>> {
        let st = self.lock();
        let g = st.active.values().find(|g| {
            g.swarm_id.as_ref() == Some(swarm)
                && g.live(now)
                && g.member(own).is_some_and(|m| m.role == Role::Head)
        })?;
        let stages: Vec<&Member> = g.members.iter().filter(|m| m.role == Role::Stage).collect();
        let exact: HashSet<[u8; 32]> = stages
            .iter()
            .filter(|m| m.layers == Some(layers))
            .map(|m| m.key)
            .collect();
        Some(if exact.is_empty() {
            stages.iter().map(|m| m.key).collect()
        } else {
            exact
        })
    }

    /// End single-use grants on `swarm` whose head is `peer` (its stage session closed).
    pub fn end_single_use(&self, swarm: &[u8; 32], peer: &[u8; 32]) {
        self.lock().active.retain(|_, g| {
            !(g.single_use
                && g.swarm_id.as_ref() == Some(swarm)
                && g.member(peer).is_some_and(|m| m.role == Role::Head))
        });
    }

    /// Live grants for the status route.
    pub fn summary(&self, now: i64) -> Vec<GrantSummary> {
        let mut st = self.lock();
        st.prune(now);
        let mut v: Vec<GrantSummary> = st
            .active
            .values()
            .map(|g| GrantSummary {
                grant_id: hex::encode(g.grant_id),
                kind: g.kind.as_str(),
                members: g.members.len(),
                expires: g.expires,
            })
            .collect();
        v.sort_by(|a, b| a.grant_id.cmp(&b.grant_id));
        v
    }
}

/// Parse a 32-hex grant id.
pub fn parse_grant_id(s: &str) -> Option<[u8; 16]> {
    hex_n::<16>(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    pub(crate) fn key(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
    }

    fn pk(k: &Ed25519KeyPair) -> [u8; 32] {
        k.public_key().as_ref().try_into().unwrap()
    }

    fn inference(issuer: [u8; 32], head: [u8; 32], stage: [u8; 32]) -> Grant {
        Grant {
            kind: GrantKind::Inference,
            grant_id: [1; 16],
            gateway_id: "gw-1".into(),
            issuer,
            model_sha256: [2; 32],
            swarm_id: Some([3; 32]),
            members: vec![
                Member {
                    key: head,
                    role: Role::Head,
                    layers: Some((0, 12)),
                },
                Member {
                    key: stage,
                    role: Role::Stage,
                    layers: Some((12, 24)),
                },
            ],
            trust: "public".into(),
            not_before: 1_000,
            expires: 2_000,
            nonce: [4; 16],
            single_use: true,
        }
    }

    fn envelope(k: &Ed25519KeyPair, text: &str) -> Vec<u8> {
        let mut msg = GRANT_DOMAIN.to_vec();
        msg.extend_from_slice(text.as_bytes());
        serde_json::to_vec(
            &serde_json::json!({"grant": text, "sig": hex::encode(k.sign(&msg).as_ref())}),
        )
        .unwrap()
    }

    #[test]
    fn valid_grant_verifies_and_round_trips() {
        let (iss, head, stage) = (key(1), key(2), key(3));
        let g = inference(pk(&iss), pk(&head), pk(&stage));
        let env = envelope(&iss, &canonical(&g));
        assert_eq!(verify(&env, &[pk(&iss)], &pk(&stage), 1_500).unwrap(), g);
    }

    #[test]
    fn shared_vector_matches_go_issuer() {
        // Shared test vector with the P2P-AI gateway (nexus_swarm_grant_test.go): fixed keys, fixed fields.
        let (iss, head, stage) = (key(1), key(2), key(3));
        let g = inference(pk(&iss), pk(&head), pk(&stage));
        let text = canonical(&g);
        assert_eq!(text, format!(
            "{{\"expires\":2000,\"gateway_id\":\"gw-1\",\"grant_id\":\"{}\",\"issuer_key\":\"{}\",\"kind\":\"inference\",\"members\":[{{\"key\":\"{}\",\"layers\":[0,12],\"role\":\"head\"}},{{\"key\":\"{}\",\"layers\":[12,24],\"role\":\"stage\"}}],\"model_sha256\":\"{}\",\"nonce\":\"{}\",\"not_before\":1000,\"single_use\":true,\"swarm_id\":\"{}\",\"trust\":\"public\",\"v\":1}}",
            "01".repeat(16), hex::encode(pk(&iss)), hex::encode(pk(&head)), hex::encode(pk(&stage)), "02".repeat(32), "04".repeat(16), "03".repeat(32)
        ));
    }

    #[test]
    fn refusals() {
        let (iss, head, stage, other) = (key(1), key(2), key(3), key(9));
        let g = inference(pk(&iss), pk(&head), pk(&stage));
        let text = canonical(&g);
        let env = envelope(&iss, &text);
        // Issuer not pinned.
        assert_eq!(
            verify(&env, &[pk(&other)], &pk(&stage), 1_500),
            Err(GrantError::IssuerNotPinned)
        );
        // Not a member.
        assert_eq!(
            verify(&env, &[pk(&iss)], &pk(&other), 1_500),
            Err(GrantError::NotMember)
        );
        // Outside the window (beyond skew).
        assert_eq!(
            verify(&env, &[pk(&iss)], &pk(&stage), 2_061),
            Err(GrantError::NotValidNow)
        );
        assert_eq!(
            verify(&env, &[pk(&iss)], &pk(&stage), 939),
            Err(GrantError::NotValidNow)
        );
        // Signed by someone else with the pinned issuer named.
        assert_eq!(
            verify(&envelope(&other, &text), &[pk(&iss)], &pk(&stage), 1_500),
            Err(GrantError::BadSignature)
        );
        // Wrong domain.
        let sig = hex::encode(
            iss.sign(format!("NEXUS-SWARM-V1\n{text}").as_bytes())
                .as_ref(),
        );
        let bad = serde_json::to_vec(&serde_json::json!({"grant": text, "sig": sig})).unwrap();
        assert_eq!(
            verify(&bad, &[pk(&iss)], &pk(&stage), 1_500),
            Err(GrantError::BadSignature)
        );
        // Non-canonical spelling (a space) even when correctly signed.
        let spaced = text.replacen("{\"expires\":", "{\"expires\": ", 1);
        assert_eq!(
            verify(&envelope(&iss, &spaced), &[pk(&iss)], &pk(&stage), 1_500),
            Err(GrantError::NotCanonical)
        );
        // Unknown field.
        let extra = text.replacen("\"v\":1}", "\"v\":1,\"x\":1}", 1);
        assert_eq!(
            verify(&envelope(&iss, &extra), &[pk(&iss)], &pk(&stage), 1_500),
            Err(GrantError::Malformed)
        );
        // Too large.
        assert_eq!(
            verify(
                &vec![b' '; MAX_ENVELOPE_BYTES + 1],
                &[pk(&iss)],
                &pk(&stage),
                1_500
            ),
            Err(GrantError::TooLarge)
        );
    }

    #[test]
    fn member_rules() {
        let (iss, head, stage) = (key(1), key(2), key(3));
        let mut g = inference(pk(&iss), pk(&head), pk(&stage));
        // Gap in the plan.
        g.members[1].layers = Some((13, 24));
        assert_eq!(
            check_members(g.kind, &g.members),
            Err(GrantError::BadMembers)
        );
        // Overlap.
        g.members[1].layers = Some((11, 24));
        assert_eq!(
            check_members(g.kind, &g.members),
            Err(GrantError::BadMembers)
        );
        // Two heads.
        g.members[1] = Member {
            key: pk(&stage),
            role: Role::Head,
            layers: Some((12, 24)),
        };
        assert_eq!(
            check_members(g.kind, &g.members),
            Err(GrantError::BadMembers)
        );
        // Training with layers.
        let t = vec![
            Member {
                key: [1; 32],
                role: Role::Peer,
                layers: Some((0, 1)),
            },
            Member {
                key: [2; 32],
                role: Role::Peer,
                layers: None,
            },
        ];
        assert_eq!(
            check_members(GrantKind::Training, &t),
            Err(GrantError::BadMembers)
        );
        // Window too long.
        let mut g = inference(pk(&iss), pk(&head), pk(&stage));
        g.expires = g.not_before + MAX_INFERENCE_SECS + 1;
        assert_eq!(
            verify(
                &envelope(&iss, &canonical(&g)),
                &[pk(&iss)],
                &pk(&stage),
                1_500
            ),
            Err(GrantError::WindowTooLong)
        );
        // Duplicate member.
        let mut g = inference(pk(&iss), pk(&head), pk(&stage));
        g.members[1].key = pk(&head);
        assert_eq!(
            verify(
                &envelope(&iss, &canonical(&g)),
                &[pk(&iss)],
                &pk(&stage),
                1_500
            ),
            Err(GrantError::BadMembers)
        );
    }

    #[test]
    fn store_rules_replay_and_revoke() {
        let (iss, head, stage, other) = (key(1), key(2), key(3), key(9));
        let g = inference(pk(&iss), pk(&head), pk(&stage));
        let s = GrantStore::new();
        assert_eq!(s.stage_rule(&[3; 32], &pk(&head), 1_500), Rule::NoGrant);
        s.accept(g.clone(), 1_500).unwrap();
        assert_eq!(s.accept(g.clone(), 1_500), Err(GrantError::Replayed));
        assert_eq!(s.stage_rule(&[3; 32], &pk(&head), 1_500), Rule::Allow);
        // A stage member may not open stages on another stage member; outsiders are refused.
        assert_eq!(s.stage_rule(&[3; 32], &pk(&stage), 1_500), Rule::Deny);
        assert_eq!(s.stage_rule(&[3; 32], &pk(&other), 1_500), Rule::Deny);
        // Other swarms are untouched.
        assert_eq!(s.stage_rule(&[7; 32], &pk(&other), 1_500), Rule::NoGrant);
        // After expiry the grant no longer applies.
        assert_eq!(s.stage_rule(&[3; 32], &pk(&head), 2_100), Rule::NoGrant);
        assert_eq!(
            s.head_peers(&[3; 32], &pk(&head), (12, 24), 1_500),
            Some([pk(&stage)].into_iter().collect())
        );
        assert_eq!(s.summary(1_500).len(), 1);
        assert!(s.revoke(&g.grant_id));
        assert_eq!(s.stage_rule(&[3; 32], &pk(&head), 1_500), Rule::NoGrant);
        // Revoked ids stay on the replay list.
        assert_eq!(s.accept(g, 1_500), Err(GrantError::Replayed));
    }

    #[test]
    fn single_use_ends_and_training_topic_rule() {
        let (iss, head, stage) = (key(1), key(2), key(3));
        let s = GrantStore::new();
        s.accept(inference(pk(&iss), pk(&head), pk(&stage)), 1_500)
            .unwrap();
        s.end_single_use(&[3; 32], &pk(&head));
        assert_eq!(s.stage_rule(&[3; 32], &pk(&head), 1_500), Rule::NoGrant);
        let t = Grant {
            kind: GrantKind::Training,
            grant_id: [5; 16],
            gateway_id: "gw-1".into(),
            issuer: pk(&iss),
            model_sha256: [6; 32],
            swarm_id: None,
            members: vec![
                Member {
                    key: pk(&head),
                    role: Role::Peer,
                    layers: None,
                },
                Member {
                    key: pk(&stage),
                    role: Role::Peer,
                    layers: None,
                },
            ],
            trust: "trusted".into(),
            not_before: 1_000,
            expires: 1_000 + MAX_TRAINING_SECS,
            nonce: [7; 16],
            single_use: false,
        };
        let env = envelope(&iss, &canonical(&t));
        let v = verify(&env, &[pk(&iss)], &pk(&head), 1_500).unwrap();
        s.accept(v, 1_500).unwrap();
        let topic = crate::topic::topic_id(&[6; 32]);
        assert_eq!(s.topic_rule(&topic, &pk(&stage), 1_500), Rule::Allow);
        assert_eq!(s.topic_rule(&topic, &[9; 32], 1_500), Rule::Deny);
        assert_eq!(
            s.topic_rule(&crate::topic::topic_id(&[8; 32]), &[9; 32], 1_500),
            Rule::NoGrant
        );
    }

    #[test]
    fn hostile_inputs_never_panic() {
        let iss = key(1);
        for bad in [
            &b""[..],
            b"{}",
            b"[]",
            b"{\"grant\":1,\"sig\":2}",
            b"{\"grant\":\"{}\",\"sig\":\"zz\"}",
            &[0xff; 64][..],
        ] {
            assert!(verify(bad, &[pk(&iss)], &[0; 32], 0).is_err());
        }
    }

    #[test]
    fn hybrid_v2_grant_verifies_and_blocks_downgrade_and_unpinned_pq() {
        let (iss, head, stage) = (key(1), key(2), key(3));
        let pq_iss = nexus_pq_sign::PqSigningKey::generate().unwrap();
        let pq_other = nexus_pq_sign::PqSigningKey::generate().unwrap();
        let g = inference(pk(&iss), pk(&head), pk(&stage));
        let text = canonical(&g);
        let env_v2 = sign_envelope_v2(&iss, &pq_iss, &text).unwrap();
        assert!(env_v2.len() <= MAX_ENVELOPE_BYTES);

        let require_pq = nexus_pq_sign::Policy { require_pq: true };
        let pinned_pq = vec![pq_iss.key_id()];
        assert_eq!(
            verify_with_policy(
                &env_v2,
                &[pk(&iss)],
                &pinned_pq,
                &pk(&stage),
                1_500,
                require_pq,
            )
            .unwrap(),
            g
        );
        // Unpinned ML-DSA-65 issuer key id refused even when Ed25519 issuer matches.
        assert_eq!(
            verify_with_policy(
                &env_v2,
                &[pk(&iss)],
                &[pq_other.key_id()],
                &pk(&stage),
                1_500,
                nexus_pq_sign::Policy::default(),
            ),
            Err(GrantError::PqIssuerNotPinned)
        );
        // `require_pq` without any pinned ML-DSA key trusts no key at all: a valid v2 envelope is refused too, because
        // its ML-DSA key is one that the envelope itself brought.
        assert_eq!(
            verify_with_policy(&env_v2, &[pk(&iss)], &[], &pk(&stage), 1_500, require_pq),
            Err(GrantError::PqIssuerNotPinned)
        );
        // The same Ed25519 issuer with somebody else's ML-DSA key: refused in the same way.
        let env_own_pq = sign_envelope_v2(&iss, &pq_other, &text).unwrap();
        let no_pins: &[String] = &[];
        for pins in [no_pins, pinned_pq.as_slice()] {
            assert_eq!(
                verify_with_policy(
                    &env_own_pq,
                    &[pk(&iss)],
                    pins,
                    &pk(&stage),
                    1_500,
                    require_pq,
                ),
                Err(GrantError::PqIssuerNotPinned)
            );
        }
        // Without the requirement and without a pin, a v2 envelope passes on its pinned Ed25519 issuer, as before.
        assert_eq!(
            verify_with_policy(
                &env_v2,
                &[pk(&iss)],
                &[],
                &pk(&stage),
                1_500,
                nexus_pq_sign::Policy::default(),
            )
            .unwrap(),
            g
        );
        // v1 envelope refused when require_pq is set or pq_issuers is non-empty.
        let env_v1 = envelope(&iss, &text);
        assert_eq!(
            verify_with_policy(&env_v1, &[pk(&iss)], &[], &pk(&stage), 1_500, require_pq,),
            Err(GrantError::PqRequired)
        );
        assert_eq!(
            verify_with_policy(
                &env_v1,
                &[pk(&iss)],
                &pinned_pq,
                &pk(&stage),
                1_500,
                nexus_pq_sign::Policy::default(),
            ),
            Err(GrantError::PqRequired)
        );
        // Stripping PQ fields from a v2 envelope fails signature verification (no silent downgrade).
        let mut v: serde_json::Value = serde_json::from_slice(&env_v2).unwrap();
        let obj = v.as_object_mut().unwrap();
        obj.remove("pq_alg");
        obj.remove("pq_issuer_key");
        obj.remove("pq_sig");
        let stripped = serde_json::to_vec(&v).unwrap();
        assert_eq!(
            verify_with_policy(
                &stripped,
                &[pk(&iss)],
                &[],
                &pk(&stage),
                1_500,
                nexus_pq_sign::Policy::default(),
            ),
            Err(GrantError::BadSignature)
        );
        // Partial PQ fields are Malformed.
        let mut partial: serde_json::Value = serde_json::from_slice(&env_v2).unwrap();
        partial.as_object_mut().unwrap().remove("pq_sig");
        assert_eq!(
            verify_with_policy(
                &serde_json::to_vec(&partial).unwrap(),
                &[pk(&iss)],
                &[],
                &pk(&stage),
                1_500,
                nexus_pq_sign::Policy::default(),
            ),
            Err(GrantError::Malformed)
        );
    }
}
