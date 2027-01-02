//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/pq_artifact_envelope.rs
// Purpose: Pure-Rust hybrid post-quantum artifact signature envelope and
//          handshake capability-negotiation validator (`NTI-54`, `NTI-93`,
//          `NTI-106`):
//            - Versioned `Ed25519 + ML-DSA-65` envelope delegating ALL real
//              signing/verification to `nexus_pq_sign::hybrid` (aws-lc-rs FIPS
//              204 + ring RFC 8032), plus explicitly labelled non-cryptographic
//              simulated stubs that can NEVER pass verified or pinned checks.
//            - Hybrid `X25519 + ML-KEM-768` (`X25519MLKEM768`) TLS handshake
//              capability-negotiation & anti-downgrade validator (validation
//              logic only — never performs or fakes KEM cryptography).
// Inputs / Trust Boundaries:
//   Serialized envelopes, payload bytes, and peer handshake offers are
//   untrusted inputs validated fail-closed before acceptance.
// Security Controls:
//   - CWE-327 / NIST FIPS 204 / RFC 8032: delegates real crypto solely to
//     `nexus_pq_sign::hybrid`; zero homemade or simulated crypto masquerading
//     as verified.
//   - CWE-295: supports optional Ed25519 key and ML-DSA key-id pinning.
//   - CWE-347 / CWE-757: prevents silent downgrade from v2 hybrid to v1 or
//     from `X25519MLKEM768` to classical `X25519` when both peers support it.
//   - CWE-400: bounded payload, domain, note, and offered-group list sizes.
// Dependencies: `std`, `serde`, `thiserror`, `sha2`, `hex`, `ring`,
//               `nexus-pq-sign`.
// =============================================================================

//! Versioned hybrid `Ed25519 + ML-DSA-65` artifact signature envelope and
//! `X25519 + ML-KEM-768` handshake capability-negotiation validator (`NTI-54`,
//! `NTI-93`, `NTI-106`).

use nexus_pq_sign::hybrid::{self, Policy, Presented, Refusal};
use nexus_pq_sign::PqSigningKey;
use ring::signature::Ed25519KeyPair;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use thiserror::Error;

/// Canonical TLS 1.3 hybrid post-quantum group name used by `nexus-tls`.
pub const HYBRID_KEM_GROUP: &str = "X25519MLKEM768";
/// Canonical classical fallback group name.
pub const CLASSICAL_KEM_GROUP: &str = "X25519";
/// Hard cap on payload bytes hashed/verified in one envelope (`CWE-400`).
pub const MAX_ENVELOPE_PAYLOAD_BYTES: usize = 64 * 1024 * 1024;
/// Hard cap on provenance note length (`CWE-400`).
pub const MAX_NOTE_BYTES: usize = 128;
/// Hard cap on KEM groups accepted per handshake offer (`CWE-400`).
pub const MAX_OFFERED_GROUPS: usize = 16;
/// Explicit placeholder string stored in simulated stub envelopes (not hex).
pub const STUB_PLACEHOLDER: &str = "stub-unverified";

/// Errors returned by hybrid signature-envelope and handshake validators.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PqEnvelopeError {
    #[error("payload exceeds MAX_ENVELOPE_PAYLOAD_BYTES")]
    PayloadTooLarge,
    #[error("envelope domain mismatch or invalid")]
    InvalidDomain,
    #[error("payload SHA-256 digest mismatch")]
    PayloadDigestMismatch,
    #[error("unsupported or inconsistent envelope version")]
    InvalidVersion,
    #[error("simulated stub envelope rejected by verification policy")]
    SimulatedStubRejected,
    #[error("signature verification refused: {0}")]
    SignatureRefused(&'static str),
    #[error("signing failed: {0}")]
    SignFailed(String),
    #[error("verified signer key is not pinned by policy")]
    KeyNotPinned,
    #[error("invalid handshake offer: {0}")]
    InvalidHandshakeOffer(&'static str),
    #[error("TLS 1.3 is required by policy")]
    TlsVersionRejected,
    #[error("mutual authentication is required by policy")]
    MutualAuthRequired,
    #[error("hybrid X25519+ML-KEM-768 is required by policy")]
    HybridKemRequired,
    #[error("no compatible KEM group between local and peer offers")]
    NoCompatibleKemGroup,
    #[error("classical downgrade detected despite mutual X25519MLKEM768 support")]
    HybridDowngradeDetected,
}

/// Supported signature envelope schema versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum EnvelopeVersion {
    ClassicalV1 = 1,
    HybridV2 = 2,
}

/// Explicit provenance distinguishing real cryptography from simulated stubs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureProvenance {
    RealCrypto,
    SimulatedStub,
}

/// Honest verification outcome for an [`ArtifactSignatureEnvelope`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationStatus {
    VerifiedHybridV2,
    VerifiedClassicalV1,
    SimulatedStubUnverified,
}

/// Versioned hybrid signature envelope binding domain, payload SHA-256, and provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactSignatureEnvelope {
    pub version: u8,
    pub domain: String,
    pub payload_sha256: String,
    pub provenance: SignatureProvenance,
    pub public_key: String,
    pub signature: String,
    pub pq_alg: Option<String>,
    pub pq_public_key: Option<String>,
    pub pq_signature: Option<String>,
    pub note: Option<String>,
}

/// Verification policy for [`verify_artifact_envelope`]. Fails closed by default
/// against simulated stubs and supports optional Ed25519 / ML-DSA key pinning.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvelopePolicy {
    /// Refuse classical-only v1 envelopes (`NEXUS_REQUIRE_PQ` equivalent).
    pub require_pq: bool,
    /// Permit explicitly labelled simulated stub envelopes (ALWAYS reports unverified).
    pub allow_simulated_stub: bool,
    /// Optional allow-list of lowercase Ed25519 public key hex strings (`CWE-295`).
    pub pinned_ed25519_keys: BTreeSet<String>,
    /// Optional allow-list of lowercase ML-DSA-65 key IDs (16 hex chars, `CWE-295`).
    pub pinned_pq_key_ids: BTreeSet<String>,
}

impl EnvelopePolicy {
    /// Strict post-quantum verification policy refusing v1 and simulated stubs.
    pub fn strict_pq() -> Self {
        Self {
            require_pq: true,
            allow_simulated_stub: false,
            ..Self::default()
        }
    }
}

/// Verified or explicitly-unverified summary returned by [`verify_artifact_envelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvelopeVerificationReport {
    pub status: VerificationStatus,
    pub version: u8,
    pub domain: String,
    pub payload_sha256: String,
    pub ed25519_public_key: Option<String>,
    pub pq_key_id: Option<String>,
    pub cryptographically_verified: bool,
    pub pq_protected: bool,
    pub warning: Option<String>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

fn sanitize_note(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(MAX_NOTE_BYTES)
        .collect::<String>()
        .trim()
        .to_string()
}

fn domain_ok(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 64
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
}

/// Signs `payload` using real `Ed25519` (v1) or hybrid `Ed25519 + ML-DSA-65`
/// (v2) via `nexus_pq_sign::hybrid::sign`.
pub fn sign_hybrid_envelope(
    domain: &str,
    ed: &Ed25519KeyPair,
    pq: Option<&PqSigningKey>,
    payload: &[u8],
) -> Result<ArtifactSignatureEnvelope, PqEnvelopeError> {
    if payload.len() > MAX_ENVELOPE_PAYLOAD_BYTES {
        return Err(PqEnvelopeError::PayloadTooLarge);
    }
    if !domain_ok(domain) {
        return Err(PqEnvelopeError::InvalidDomain);
    }
    let sigs = hybrid::sign(domain, ed, pq, payload).map_err(PqEnvelopeError::SignFailed)?;
    let version = if pq.is_some() {
        EnvelopeVersion::HybridV2 as u8
    } else {
        EnvelopeVersion::ClassicalV1 as u8
    };
    Ok(ArtifactSignatureEnvelope {
        version,
        domain: domain.to_string(),
        payload_sha256: sha256_hex(payload),
        provenance: SignatureProvenance::RealCrypto,
        public_key: sigs.public_key,
        signature: sigs.signature,
        pq_alg: sigs.pq_alg,
        pq_public_key: sigs.pq_public_key,
        pq_signature: sigs.pq_signature,
        note: None,
    })
}

/// Builds an explicitly non-cryptographic placeholder envelope for dry-runs or
/// offline fixtures. Contains no fake keys or hex signatures and can never
/// satisfy verified or pinned policies.
pub fn build_simulated_stub_envelope(
    domain: &str,
    payload: &[u8],
    reason: &str,
) -> Result<ArtifactSignatureEnvelope, PqEnvelopeError> {
    if payload.len() > MAX_ENVELOPE_PAYLOAD_BYTES {
        return Err(PqEnvelopeError::PayloadTooLarge);
    }
    if !domain_ok(domain) {
        return Err(PqEnvelopeError::InvalidDomain);
    }
    let cleaned = sanitize_note(reason);
    let note = if cleaned.is_empty() {
        "simulated stub: no cryptographic signing performed".to_string()
    } else {
        cleaned
    };
    Ok(ArtifactSignatureEnvelope {
        version: EnvelopeVersion::HybridV2 as u8,
        domain: domain.to_string(),
        payload_sha256: sha256_hex(payload),
        provenance: SignatureProvenance::SimulatedStub,
        public_key: STUB_PLACEHOLDER.to_string(),
        signature: STUB_PLACEHOLDER.to_string(),
        pq_alg: Some("ml-dsa-65-stub".to_string()),
        pq_public_key: None,
        pq_signature: None,
        note: Some(note),
    })
}

/// Verifies an [`ArtifactSignatureEnvelope`] against `expected_domain`,
/// `payload`, and `policy`. Real envelopes delegate to `nexus_pq_sign::hybrid::verify`;
/// simulated stubs fail closed unless explicitly allowed and never report verified.
pub fn verify_artifact_envelope(
    envelope: &ArtifactSignatureEnvelope,
    expected_domain: &str,
    payload: &[u8],
    policy: &EnvelopePolicy,
) -> Result<EnvelopeVerificationReport, PqEnvelopeError> {
    if payload.len() > MAX_ENVELOPE_PAYLOAD_BYTES {
        return Err(PqEnvelopeError::PayloadTooLarge);
    }
    if !domain_ok(expected_domain) || envelope.domain != expected_domain {
        return Err(PqEnvelopeError::InvalidDomain);
    }
    let actual_digest = sha256_hex(payload);
    if envelope.payload_sha256 != actual_digest {
        return Err(PqEnvelopeError::PayloadDigestMismatch);
    }

    match envelope.provenance {
        SignatureProvenance::SimulatedStub => {
            if !policy.allow_simulated_stub
                || !policy.pinned_ed25519_keys.is_empty()
                || !policy.pinned_pq_key_ids.is_empty()
            {
                return Err(PqEnvelopeError::SimulatedStubRejected);
            }
            Ok(EnvelopeVerificationReport {
                status: VerificationStatus::SimulatedStubUnverified,
                version: envelope.version,
                domain: envelope.domain.clone(),
                payload_sha256: actual_digest,
                ed25519_public_key: None,
                pq_key_id: None,
                cryptographically_verified: false,
                pq_protected: false,
                warning: Some(
                    "simulated stub envelope: no cryptographic verification was performed".into(),
                ),
            })
        }
        SignatureProvenance::RealCrypto => {
            let has_any_pq = envelope.pq_alg.is_some()
                || envelope.pq_public_key.is_some()
                || envelope.pq_signature.is_some();
            let has_all_pq = envelope.pq_alg.is_some()
                && envelope.pq_public_key.is_some()
                && envelope.pq_signature.is_some();
            match envelope.version {
                1 if has_any_pq => return Err(PqEnvelopeError::InvalidVersion),
                2 if !has_all_pq => return Err(PqEnvelopeError::InvalidVersion),
                1 | 2 => {}
                _ => return Err(PqEnvelopeError::InvalidVersion),
            }

            let checked = hybrid::verify(
                expected_domain,
                Presented {
                    public_key: &envelope.public_key,
                    signature: &envelope.signature,
                    pq_alg: envelope.pq_alg.as_deref(),
                    pq_public_key: envelope.pq_public_key.as_deref(),
                    pq_signature: envelope.pq_signature.as_deref(),
                },
                payload,
                Policy {
                    require_pq: policy.require_pq,
                },
            )
            .map_err(|r: Refusal| PqEnvelopeError::SignatureRefused(r.code()))?;

            if !policy.pinned_ed25519_keys.is_empty()
                && !policy.pinned_ed25519_keys.contains(&checked.public_key)
            {
                return Err(PqEnvelopeError::KeyNotPinned);
            }
            if !policy.pinned_pq_key_ids.is_empty() {
                let Some(ref pq_id) = checked.pq_key_id else {
                    return Err(PqEnvelopeError::KeyNotPinned);
                };
                if !policy.pinned_pq_key_ids.contains(pq_id) {
                    return Err(PqEnvelopeError::KeyNotPinned);
                }
            }

            let (status, pq_protected, warning) = if checked.pq_key_id.is_some() {
                (VerificationStatus::VerifiedHybridV2, true, None)
            } else {
                (
                    VerificationStatus::VerifiedClassicalV1,
                    false,
                    Some("classical Ed25519 v1 only: not post-quantum protected".into()),
                )
            };

            Ok(EnvelopeVerificationReport {
                status,
                version: envelope.version,
                domain: envelope.domain.clone(),
                payload_sha256: actual_digest,
                ed25519_public_key: Some(checked.public_key),
                pq_key_id: checked.pq_key_id,
                cryptographically_verified: true,
                pq_protected,
                warning,
            })
        }
    }
}

// =============================================================================
// X25519 + ML-KEM-768 handshake capability-negotiation validator (`NTI-54`, `NTI-93`)
// =============================================================================

/// Normalized KEM / key-exchange group classifications (negotiation metadata only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KemGroup {
    X25519MlKem768,
    X25519,
    Secp256r1,
    Unknown,
}

/// Parses an advertised TLS key-exchange group identifier into [`KemGroup`].
pub fn parse_kem_group(raw: &str) -> KemGroup {
    let norm: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !matches!(c, '-' | '_' | '+' | ' '))
        .collect();
    match norm.as_str() {
        "x25519mlkem768" => KemGroup::X25519MlKem768,
        "x25519" => KemGroup::X25519,
        "secp256r1" | "p256" => KemGroup::Secp256r1,
        _ => KemGroup::Unknown,
    }
}

/// Handshake capabilities advertised by one endpoint (never contains key material).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandshakeOffer {
    pub tls_version: String,
    pub offered_groups: Vec<String>,
    pub mutual_auth: bool,
}

/// Policy controlling hybrid `X25519MLKEM768` handshake negotiation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandshakePolicy {
    pub require_hybrid_kem: bool,
    pub allow_classical_fallback: bool,
    pub min_tls_1_3: bool,
    pub require_mutual_auth: bool,
}

impl Default for HandshakePolicy {
    fn default() -> Self {
        Self {
            require_hybrid_kem: false,
            allow_classical_fallback: true,
            min_tls_1_3: true,
            require_mutual_auth: true,
        }
    }
}

impl HandshakePolicy {
    /// Strict policy requiring `X25519MLKEM768`, TLS 1.3, and mutual auth.
    pub fn hybrid_required() -> Self {
        Self {
            require_hybrid_kem: true,
            allow_classical_fallback: false,
            min_tls_1_3: true,
            require_mutual_auth: true,
        }
    }
}

/// Capability-negotiation decision (`negotiation_only` is always `true`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandshakeDecision {
    pub selected_group: String,
    pub pq_hybrid: bool,
    pub downgraded_to_classical: bool,
    pub negotiation_only: bool,
    pub warning: Option<String>,
}

fn check_offer_shape(offer: &HandshakeOffer) -> Result<BTreeSet<KemGroup>, PqEnvelopeError> {
    if offer.offered_groups.is_empty() {
        return Err(PqEnvelopeError::InvalidHandshakeOffer(
            "offered_groups is empty",
        ));
    }
    if offer.offered_groups.len() > MAX_OFFERED_GROUPS {
        return Err(PqEnvelopeError::InvalidHandshakeOffer(
            "offered_groups exceeds MAX_OFFERED_GROUPS",
        ));
    }
    Ok(offer
        .offered_groups
        .iter()
        .map(|g| parse_kem_group(g))
        .collect())
}

fn check_tls_and_auth(
    local: &HandshakeOffer,
    peer: &HandshakeOffer,
    policy: &HandshakePolicy,
) -> Result<(), PqEnvelopeError> {
    if policy.min_tls_1_3 && (local.tls_version.trim() != "1.3" || peer.tls_version.trim() != "1.3")
    {
        return Err(PqEnvelopeError::TlsVersionRejected);
    }
    if policy.require_mutual_auth && (!local.mutual_auth || !peer.mutual_auth) {
        return Err(PqEnvelopeError::MutualAuthRequired);
    }
    Ok(())
}

/// Computes the preferred key-exchange group between `local` and `peer` offers,
/// always prioritizing `X25519MLKEM768` over classical `X25519`.
///
/// NOTE: Capability-negotiation validation only; performs no key exchange crypto.
pub fn negotiate_hybrid_handshake(
    local: &HandshakeOffer,
    peer: &HandshakeOffer,
    policy: &HandshakePolicy,
) -> Result<HandshakeDecision, PqEnvelopeError> {
    check_tls_and_auth(local, peer, policy)?;
    let local_set = check_offer_shape(local)?;
    let peer_set = check_offer_shape(peer)?;

    let local_has_hybrid = local_set.contains(&KemGroup::X25519MlKem768);
    let peer_has_hybrid = peer_set.contains(&KemGroup::X25519MlKem768);

    if local_has_hybrid && peer_has_hybrid {
        return Ok(HandshakeDecision {
            selected_group: HYBRID_KEM_GROUP.to_string(),
            pq_hybrid: true,
            downgraded_to_classical: false,
            negotiation_only: true,
            warning: None,
        });
    }
    if policy.require_hybrid_kem {
        return Err(PqEnvelopeError::HybridKemRequired);
    }
    if policy.allow_classical_fallback
        && local_set.contains(&KemGroup::X25519)
        && peer_set.contains(&KemGroup::X25519)
    {
        let warning = if local_has_hybrid || peer_has_hybrid {
            "one endpoint offered X25519MLKEM768, fell back to classical X25519".to_string()
        } else {
            "both endpoints negotiated classical X25519 without PQ hybrid".to_string()
        };
        return Ok(HandshakeDecision {
            selected_group: CLASSICAL_KEM_GROUP.to_string(),
            pq_hybrid: false,
            downgraded_to_classical: local_has_hybrid || peer_has_hybrid,
            negotiation_only: true,
            warning: Some(warning),
        });
    }
    Err(PqEnvelopeError::NoCompatibleKemGroup)
}

/// Validates an already-selected group against both peers' offers and refuses
/// classical selection whenever both peers offered `X25519MLKEM768`.
pub fn validate_negotiated_group(
    local: &HandshakeOffer,
    peer: &HandshakeOffer,
    selected_group: &str,
    policy: &HandshakePolicy,
) -> Result<HandshakeDecision, PqEnvelopeError> {
    check_tls_and_auth(local, peer, policy)?;
    let local_set = check_offer_shape(local)?;
    let peer_set = check_offer_shape(peer)?;
    let selected = parse_kem_group(selected_group);

    if !local_set.contains(&selected) || !peer_set.contains(&selected) {
        return Err(PqEnvelopeError::NoCompatibleKemGroup);
    }
    let both_hybrid = local_set.contains(&KemGroup::X25519MlKem768)
        && peer_set.contains(&KemGroup::X25519MlKem768);
    if both_hybrid && selected != KemGroup::X25519MlKem768 {
        return Err(PqEnvelopeError::HybridDowngradeDetected);
    }
    match selected {
        KemGroup::X25519MlKem768 => Ok(HandshakeDecision {
            selected_group: HYBRID_KEM_GROUP.to_string(),
            pq_hybrid: true,
            downgraded_to_classical: false,
            negotiation_only: true,
            warning: None,
        }),
        KemGroup::X25519 => {
            if policy.require_hybrid_kem || !policy.allow_classical_fallback {
                return Err(PqEnvelopeError::HybridKemRequired);
            }
            let downgraded = local_set.contains(&KemGroup::X25519MlKem768)
                || peer_set.contains(&KemGroup::X25519MlKem768);
            Ok(HandshakeDecision {
                selected_group: CLASSICAL_KEM_GROUP.to_string(),
                pq_hybrid: false,
                downgraded_to_classical: downgraded,
                negotiation_only: true,
                warning: Some("classical X25519 negotiated; not post-quantum protected".into()),
            })
        }
        KemGroup::Secp256r1 | KemGroup::Unknown => Err(PqEnvelopeError::NoCompatibleKemGroup),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;

    fn test_ed() -> Ed25519KeyPair {
        let pk8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Ed25519KeyPair::from_pkcs8(pk8.as_ref()).unwrap()
    }

    #[test]
    fn real_hybrid_v2_envelope_verifies_and_enforces_pinning() {
        let ed = test_ed();
        let pq = PqSigningKey::generate().unwrap();
        let payload = b"nexus-artifact-payload";
        let env = sign_hybrid_envelope("nexus-test-artifact", &ed, Some(&pq), payload).unwrap();
        assert_eq!(env.version, 2);
        assert_eq!(env.provenance, SignatureProvenance::RealCrypto);

        let report = verify_artifact_envelope(
            &env,
            "nexus-test-artifact",
            payload,
            &EnvelopePolicy::strict_pq(),
        )
        .unwrap();
        assert_eq!(report.status, VerificationStatus::VerifiedHybridV2);
        assert!(report.cryptographically_verified);
        assert!(report.pq_protected);

        // Pinning rejects unknown ML-DSA key id.
        let mut bad_pin = EnvelopePolicy::strict_pq();
        bad_pin.pinned_pq_key_ids.insert("0000000000000000".into());
        assert_eq!(
            verify_artifact_envelope(&env, "nexus-test-artifact", payload, &bad_pin),
            Err(PqEnvelopeError::KeyNotPinned)
        );
        // Pinning accepts exact ML-DSA key id.
        let mut good_pin = EnvelopePolicy::strict_pq();
        good_pin.pinned_pq_key_ids.insert(pq.key_id());
        assert!(verify_artifact_envelope(&env, "nexus-test-artifact", payload, &good_pin).is_ok());
    }

    #[test]
    fn real_v1_rejected_under_strict_pq_and_digest_tamper_rejected() {
        let ed = test_ed();
        let payload = b"artifact-v1";
        let env = sign_hybrid_envelope("nexus-test-artifact", &ed, None, payload).unwrap();
        assert_eq!(
            verify_artifact_envelope(
                &env,
                "nexus-test-artifact",
                payload,
                &EnvelopePolicy::strict_pq()
            ),
            Err(PqEnvelopeError::SignatureRefused("pq_required"))
        );
        let ok = verify_artifact_envelope(
            &env,
            "nexus-test-artifact",
            payload,
            &EnvelopePolicy::default(),
        )
        .unwrap();
        assert_eq!(ok.status, VerificationStatus::VerifiedClassicalV1);
        assert!(!ok.pq_protected);
        assert_eq!(
            verify_artifact_envelope(
                &env,
                "nexus-test-artifact",
                b"tampered",
                &EnvelopePolicy::default()
            ),
            Err(PqEnvelopeError::PayloadDigestMismatch)
        );
    }

    #[test]
    fn simulated_stub_never_reports_verified_and_fails_closed_by_default() {
        let payload = b"dry-run";
        let stub =
            build_simulated_stub_envelope("nexus-test-stub", payload, "offline fixture\u{0007}")
                .unwrap();
        assert_eq!(stub.provenance, SignatureProvenance::SimulatedStub);
        assert_eq!(stub.public_key, STUB_PLACEHOLDER);
        assert!(!stub.note.as_deref().unwrap().contains('\u{0007}'));

        assert_eq!(
            verify_artifact_envelope(
                &stub,
                "nexus-test-stub",
                payload,
                &EnvelopePolicy::default()
            ),
            Err(PqEnvelopeError::SimulatedStubRejected)
        );
        let opt_in = EnvelopePolicy {
            allow_simulated_stub: true,
            ..EnvelopePolicy::default()
        };
        let report = verify_artifact_envelope(&stub, "nexus-test-stub", payload, &opt_in).unwrap();
        assert_eq!(report.status, VerificationStatus::SimulatedStubUnverified);
        assert!(!report.cryptographically_verified);
        assert!(!report.pq_protected);
        assert!(report.warning.is_some());
    }

    #[test]
    fn handshake_prefers_hybrid_and_blocks_classical_downgrade() {
        let both = HandshakeOffer {
            tls_version: "1.3".into(),
            offered_groups: vec!["X25519".into(), "x25519+ml-kem-768".into()],
            mutual_auth: true,
        };
        let decision =
            negotiate_hybrid_handshake(&both, &both, &HandshakePolicy::hybrid_required()).unwrap();
        assert_eq!(decision.selected_group, HYBRID_KEM_GROUP);
        assert!(decision.pq_hybrid);
        assert!(decision.negotiation_only);

        // Even under permissive policy, selecting X25519 when both offered hybrid is refused.
        assert_eq!(
            validate_negotiated_group(&both, &both, "X25519", &HandshakePolicy::default()),
            Err(PqEnvelopeError::HybridDowngradeDetected)
        );

        let classical_only = HandshakeOffer {
            tls_version: "1.3".into(),
            offered_groups: vec!["X25519".into()],
            mutual_auth: true,
        };
        assert_eq!(
            negotiate_hybrid_handshake(&both, &classical_only, &HandshakePolicy::hybrid_required()),
            Err(PqEnvelopeError::HybridKemRequired)
        );
        let fallback =
            negotiate_hybrid_handshake(&both, &classical_only, &HandshakePolicy::default())
                .unwrap();
        assert_eq!(fallback.selected_group, CLASSICAL_KEM_GROUP);
        assert!(fallback.downgraded_to_classical);
    }

    #[test]
    fn handshake_rejects_tls12_and_missing_mtls() {
        let tls12 = HandshakeOffer {
            tls_version: "1.2".into(),
            offered_groups: vec!["X25519MLKEM768".into()],
            mutual_auth: true,
        };
        let ok = HandshakeOffer {
            tls_version: "1.3".into(),
            offered_groups: vec!["X25519MLKEM768".into()],
            mutual_auth: true,
        };
        assert_eq!(
            negotiate_hybrid_handshake(&tls12, &ok, &HandshakePolicy::default()),
            Err(PqEnvelopeError::TlsVersionRejected)
        );
        let no_mtls = HandshakeOffer {
            tls_version: "1.3".into(),
            offered_groups: vec!["X25519MLKEM768".into()],
            mutual_auth: false,
        };
        assert_eq!(
            negotiate_hybrid_handshake(&no_mtls, &ok, &HandshakePolicy::default()),
            Err(PqEnvelopeError::MutualAuthRequired)
        );
    }
}
