// =============================================================================
// File: crates/nexus-pq-sign/src/hybrid.rs
// Purpose: the shared hybrid signature envelope (NTI-106). Every JSON-envelope format NEXUS signs (catdb lesson
//          bundles and partition archives, site bundles, embodied packs) carries `public_key` + `signature`
//          (Ed25519). Version 2 of each envelope adds three fields, `pq_alg`, `pq_public_key` and `pq_signature`
//          (ML-DSA-65), and then BOTH signatures cover one domain-separated message:
//
//              "NEXUS-HYBRID-SIG-V2\n" + domain + "\n" + ed25519 public key hex + "\n" + pq_alg + "\n"
//              + ML-DSA-65 public key hex + "\n" + payload bytes
//
//          Version 1 envelopes (no pq fields) keep their old meaning: Ed25519 over the payload bytes alone.
// Inputs / trust boundaries: payload bytes and envelope fields read from files or peers (UNTRUSTED); the signer's
//          own keys (trusted, loaded by the caller). Outputs: the fields to write, or the checked publisher key.
// Security controls:
//   - CWE-347 / NIST SI-7, SC-13: in v2 both signatures must verify; either one failing refuses the file. A flaw
//     in the new ML-DSA code still leaves the classical signature standing.
//   - SECURITY-WARNING (CWE-295): this module checks that both signatures are good, not whose ML-DSA key it is. The
//     envelope brings that key. Someone who can forge Ed25519 can put a key of their own there, so the second
//     signature stops them only where the caller also pins the ML-DSA key id (swarm grants do:
//     `nexus_swarm::grant::verify_with_policy`). A caller that trusts only the Ed25519 key has no such protection.
//   - Key binding (no key substitution): the message holds both public keys, so each signature vouches for the
//     other key; an attacker cannot pair a victim's existing Ed25519 signature with the attacker's ML-DSA key.
//   - Downgrade: stripping the pq fields from a v2 file does NOT give a valid v1 file, because the v2 Ed25519
//     signature is over the prefixed message, not the bare payload. A fresh v1 file still needs a classical
//     forgery; [`Policy::require_pq`] (env `NEXUS_REQUIRE_PQ`) refuses v1 files.
//   - Cross-format replay: the `domain` (one fixed label per format) is inside the signed message (CWE-347).
//   - CWE-20 / CWE-400: exact lengths and lowercase hex are checked before any decoding or library call; a
//     half-present pq field set is malformed, never "v1".
//   - CWE-209 / CWE-532: fixed refusal codes; no key or signature bytes in errors.
// Dependencies: ring (Ed25519, RFC 8032), crate::mldsa (aws-lc-rs ML-DSA-65, FIPS 204).
// =============================================================================

//! Hybrid Ed25519 + ML-DSA-65 envelope signatures shared by NEXUS artifact formats.

use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};

use crate::mldsa::{self, PqSigningKey};

/// First line of every hybrid-signed message (scheme version 2; version 1 signs the bare payload).
pub const MESSAGE_PREFIX: &[u8] = b"NEXUS-HYBRID-SIG-V2\n";
/// Environment switch that makes every verifier refuse classical-only (v1) signatures.
pub const REQUIRE_PQ_ENV: &str = "NEXUS_REQUIRE_PQ";

/// The signature fields a signer writes into its envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signatures {
    /// Ed25519 public key, 64 lowercase hex characters.
    pub public_key: String,
    /// Ed25519 signature, 128 lowercase hex characters.
    pub signature: String,
    /// `Some("ml-dsa-65")` in v2, `None` in v1.
    pub pq_alg: Option<String>,
    /// ML-DSA-65 public key (3,904 lowercase hex characters) in v2.
    pub pq_public_key: Option<String>,
    /// ML-DSA-65 signature (6,618 lowercase hex characters) in v2.
    pub pq_signature: Option<String>,
}

/// The signature fields as read from an envelope (all untrusted).
#[derive(Debug, Clone, Copy)]
pub struct Presented<'a> {
    pub public_key: &'a str,
    pub signature: &'a str,
    pub pq_alg: Option<&'a str>,
    pub pq_public_key: Option<&'a str>,
    pub pq_signature: Option<&'a str>,
}

/// What a verifier accepts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Policy {
    /// Refuse v1 (Ed25519-only) signatures (`pq_required`). Off by default so every existing file keeps verifying.
    pub require_pq: bool,
}

impl Policy {
    /// The person's choice from the environment: `NEXUS_REQUIRE_PQ`.
    ///
    /// Unset, empty, `0`, `false`, `no` and `off` mean off; `1`, `true`, `yes` and `on` mean on.
    ///
    /// # Security
    /// Any other value counts as ON (fail closed, CWE-636): a mistyped switch must not silently leave the
    /// downgrade path open.
    pub fn from_env() -> Self {
        let v = std::env::var(REQUIRE_PQ_ENV).unwrap_or_default();
        let off = matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "" | "0" | "false" | "no" | "off"
        );
        Self { require_pq: !off }
    }
}

/// A checked signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    /// The Ed25519 publisher key, lowercase hex (what trust lists name).
    pub public_key: String,
    /// Key id of the ML-DSA-65 key (first 16 hex of its SHA-256) when the envelope is v2.
    pub pq_key_id: Option<String>,
}

/// Why a signature was refused. Callers map these to their own fixed error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Wrong lengths, non-hex text, an unknown `pq_alg`, or only some pq fields present.
    Malformed,
    /// A signature does not verify.
    BadSignature,
    /// The policy asks for post-quantum signatures and the envelope is v1.
    PqRequired,
}

impl Refusal {
    /// Fixed, log-safe code.
    pub fn code(self) -> &'static str {
        match self {
            Refusal::Malformed => "malformed_signature",
            Refusal::BadSignature => "bad_signature",
            Refusal::PqRequired => "pq_required",
        }
    }
}

/// True when `s` is lowercase hex of exactly `len` characters.
fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A format's domain label must be short printable ASCII without a newline (it is a line of the message).
fn domain_ok(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 64
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
}

/// The exact bytes both v2 signatures cover.
///
/// Callers pass their format's fixed label as `domain`; [`sign`] and [`verify`] refuse a label that is not short
/// ASCII without spaces or newlines, so a label can never forge an extra line of the message.
pub fn message(domain: &str, ed_public_hex: &str, pq_public_hex: &str, payload: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(
        MESSAGE_PREFIX.len()
            + domain.len()
            + ed_public_hex.len()
            + pq_public_hex.len()
            + payload.len()
            + 16,
    );
    m.extend_from_slice(MESSAGE_PREFIX);
    m.extend_from_slice(domain.as_bytes());
    m.push(b'\n');
    m.extend_from_slice(ed_public_hex.as_bytes());
    m.push(b'\n');
    m.extend_from_slice(mldsa::ALG.as_bytes());
    m.push(b'\n');
    m.extend_from_slice(pq_public_hex.as_bytes());
    m.push(b'\n');
    m.extend_from_slice(payload);
    m
}

/// Signs `payload` for the format named by `domain`.
///
/// With `pq = Some(key)` the result is v2 (both signatures over [`message`]); with `None` it is v1 (Ed25519 over the
/// bare payload, byte-for-byte what the formats wrote before NTI-106).
///
/// # Errors
/// `bad_domain` for a label that is not short ASCII, `pq-sign-failed` when the ML-DSA library refuses.
pub fn sign(
    domain: &str,
    ed: &Ed25519KeyPair,
    pq: Option<&PqSigningKey>,
    payload: &[u8],
) -> Result<Signatures, String> {
    if !domain_ok(domain) {
        return Err("bad_domain".into());
    }
    let ed_pk = hex::encode(ed.public_key().as_ref());
    let Some(pq) = pq else {
        return Ok(Signatures {
            signature: hex::encode(ed.sign(payload).as_ref()),
            public_key: ed_pk,
            pq_alg: None,
            pq_public_key: None,
            pq_signature: None,
        });
    };
    let pq_pk = pq.public_key_hex();
    let msg = message(domain, &ed_pk, &pq_pk, payload);
    // SECURITY: both signatures over the same bytes, which name both keys (key binding, CWE-347).
    let ed_sig = hex::encode(ed.sign(&msg).as_ref());
    let pq_sig = pq.sign_hex(&msg)?;
    Ok(Signatures {
        public_key: ed_pk,
        signature: ed_sig,
        pq_alg: Some(mldsa::ALG.to_string()),
        pq_public_key: Some(pq_pk),
        pq_signature: Some(pq_sig),
    })
}

/// Verifies an envelope's signatures over `payload`.
///
/// v1 (no pq fields): Ed25519 over `payload`; refused with [`Refusal::PqRequired`] when `policy.require_pq`.
/// v2 (all three pq fields): `pq_alg` must be `ml-dsa-65`, every value lowercase hex of the exact length, and both
/// signatures must verify over [`message`]. Anything in between is [`Refusal::Malformed`].
///
/// Trust (which publisher keys are accepted) stays with the caller, on [`Checked::public_key`].
///
/// # Errors
/// See [`Refusal`]. Fails closed on every library error.
pub fn verify(
    domain: &str,
    p: Presented<'_>,
    payload: &[u8],
    policy: Policy,
) -> Result<Checked, Refusal> {
    if !domain_ok(domain) {
        return Err(Refusal::Malformed);
    }
    // SECURITY: shape checks before decoding (CWE-20, CWE-400). Ed25519 hex may be either case in v1 (older
    // writers and hand-made test files); it must be lowercase in v2 because it is part of the signed message.
    if p.public_key.len() != 64 || p.signature.len() != 128 {
        return Err(Refusal::Malformed);
    }
    let ed_pk = hex::decode(p.public_key).map_err(|_| Refusal::Malformed)?;
    let ed_sig = hex::decode(p.signature).map_err(|_| Refusal::Malformed)?;
    let ed_key = UnparsedPublicKey::new(&ED25519, &ed_pk);
    match (p.pq_alg, p.pq_public_key, p.pq_signature) {
        (None, None, None) => {
            // SECURITY: the person's downgrade switch is checked before any signature work (fail closed).
            if policy.require_pq {
                return Err(Refusal::PqRequired);
            }
            ed_key
                .verify(payload, &ed_sig)
                .map_err(|_| Refusal::BadSignature)?;
            Ok(Checked {
                public_key: p.public_key.to_ascii_lowercase(),
                pq_key_id: None,
            })
        }
        (Some(alg), Some(pq_pk), Some(pq_sig)) => {
            if alg != mldsa::ALG
                || !is_lower_hex(p.public_key, 64)
                || !is_lower_hex(p.signature, 128)
                || !mldsa::is_public_key_hex(pq_pk)
                || !mldsa::is_signature_hex(pq_sig)
            {
                return Err(Refusal::Malformed);
            }
            let msg = message(domain, p.public_key, pq_pk, payload);
            // SECURITY: BOTH must verify (hybrid AND, CWE-347); the cheap classical check runs first.
            ed_key
                .verify(&msg, &ed_sig)
                .map_err(|_| Refusal::BadSignature)?;
            if !mldsa::verify_hex(pq_pk, &msg, pq_sig) {
                return Err(Refusal::BadSignature);
            }
            Ok(Checked {
                public_key: p.public_key.to_string(),
                pq_key_id: Some(mldsa::key_id_hex(pq_pk)),
            })
        }
        // SECURITY: a partial set is never read as v1 (that would be a silent downgrade).
        _ => Err(Refusal::Malformed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;

    fn ed() -> Ed25519KeyPair {
        let pk8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Ed25519KeyPair::from_pkcs8(pk8.as_ref()).unwrap()
    }

    fn presented(s: &Signatures) -> Presented<'_> {
        Presented {
            public_key: &s.public_key,
            signature: &s.signature,
            pq_alg: s.pq_alg.as_deref(),
            pq_public_key: s.pq_public_key.as_deref(),
            pq_signature: s.pq_signature.as_deref(),
        }
    }

    const D: &str = "nexus-test-format";
    const ON: Policy = Policy { require_pq: true };

    #[test]
    fn v2_round_trip_and_both_signatures_required() {
        let (e, q) = (ed(), PqSigningKey::generate().unwrap());
        let s = sign(D, &e, Some(&q), b"payload").unwrap();
        let c = verify(D, presented(&s), b"payload", ON).unwrap();
        assert_eq!(c.public_key, hex::encode(e.public_key().as_ref()));
        assert_eq!(c.pq_key_id.as_deref(), Some(q.key_id().as_str()));
        // Changed payload, other domain: refused.
        assert_eq!(
            verify(D, presented(&s), b"payloaD", ON),
            Err(Refusal::BadSignature)
        );
        assert_eq!(
            verify("nexus-other", presented(&s), b"payload", ON),
            Err(Refusal::BadSignature)
        );
        // A broken ML-DSA signature alone refuses the file (the Ed25519 one is still good).
        let mut t = s.clone();
        let mut b = t.pq_signature.take().unwrap().into_bytes();
        b[40] = if b[40] == b'0' { b'1' } else { b'0' };
        t.pq_signature = Some(String::from_utf8(b).unwrap());
        assert_eq!(
            verify(D, presented(&t), b"payload", Policy::default()),
            Err(Refusal::BadSignature)
        );
        // A broken Ed25519 signature alone refuses it too.
        let mut t = s.clone();
        let mut b = t.signature.into_bytes();
        b[3] = if b[3] == b'0' { b'1' } else { b'0' };
        t.signature = String::from_utf8(b).unwrap();
        assert_eq!(
            verify(D, presented(&t), b"payload", Policy::default()),
            Err(Refusal::BadSignature)
        );
    }

    #[test]
    fn key_substitution_and_stripping_are_refused() {
        let (e, q) = (ed(), PqSigningKey::generate().unwrap());
        let s = sign(D, &e, Some(&q), b"payload").unwrap();
        // Attacker keeps the victim's Ed25519 signature and pairs it with their own ML-DSA key + signature.
        let mallory = PqSigningKey::generate().unwrap();
        let mut t = s.clone();
        t.pq_public_key = Some(mallory.public_key_hex());
        let msg = message(
            D,
            &t.public_key,
            t.pq_public_key.as_deref().unwrap(),
            b"payload",
        );
        t.pq_signature = Some(mallory.sign_hex(&msg).unwrap());
        assert_eq!(
            verify(D, presented(&t), b"payload", Policy::default()),
            Err(Refusal::BadSignature)
        );
        // Stripping all pq fields: the Ed25519 signature was over the prefixed message, so v1 fails.
        let mut t = s.clone();
        (t.pq_alg, t.pq_public_key, t.pq_signature) = (None, None, None);
        assert_eq!(
            verify(D, presented(&t), b"payload", Policy::default()),
            Err(Refusal::BadSignature)
        );
        // Stripping only some fields is malformed, never v1.
        let mut t = s.clone();
        t.pq_signature = None;
        assert_eq!(
            verify(D, presented(&t), b"payload", Policy::default()),
            Err(Refusal::Malformed)
        );
    }

    #[test]
    fn v1_still_verifies_unless_pq_is_required() {
        let e = ed();
        let s = sign(D, &e, None, b"payload").unwrap();
        // v1 is exactly Ed25519 over the bare payload (what every format wrote before NTI-106).
        let raw = hex::encode(e.sign(b"payload").as_ref());
        assert_eq!(s.signature, raw);
        assert!(verify(D, presented(&s), b"payload", Policy::default()).is_ok());
        assert_eq!(
            verify(D, presented(&s), b"payload", ON),
            Err(Refusal::PqRequired)
        );
        // Upper-case v1 hex (older hand-made files) still verifies; the checked key is lowercase.
        let up = Signatures {
            public_key: s.public_key.to_uppercase(),
            signature: s.signature.to_uppercase(),
            ..s.clone()
        };
        assert_eq!(
            verify(D, presented(&up), b"payload", Policy::default())
                .unwrap()
                .public_key,
            s.public_key
        );
    }

    #[test]
    fn malformed_shapes_never_reach_the_libraries() {
        let (e, q) = (ed(), PqSigningKey::generate().unwrap());
        let s = sign(D, &e, Some(&q), b"p").unwrap();
        let mut t = s.clone();
        t.pq_alg = Some("ml-dsa-87".into());
        assert_eq!(
            verify(D, presented(&t), b"p", Policy::default()),
            Err(Refusal::Malformed)
        );
        let mut t = s.clone();
        t.public_key = t.public_key.to_uppercase();
        assert_eq!(
            verify(D, presented(&t), b"p", Policy::default()),
            Err(Refusal::Malformed)
        );
        let mut t = s.clone();
        t.pq_public_key = Some(t.pq_public_key.unwrap()[..100].to_string());
        assert_eq!(
            verify(D, presented(&t), b"p", Policy::default()),
            Err(Refusal::Malformed)
        );
        let mut t = s.clone();
        t.signature.push('0');
        assert_eq!(
            verify(D, presented(&t), b"p", Policy::default()),
            Err(Refusal::Malformed)
        );
        assert_eq!(
            verify("bad\ndomain", presented(&s), b"p", Policy::default()),
            Err(Refusal::Malformed)
        );
        assert!(sign("bad domain", &e, Some(&q), b"p").is_err());
    }

    #[test]
    fn env_switch_fails_closed() {
        // Only this test touches the variable in this crate's test binary.
        for (v, on) in [
            ("", false),
            ("0", false),
            ("off", false),
            ("FALSE", false),
            ("1", true),
            ("yes", true),
            ("On", true),
            ("maybe", true),
        ] {
            std::env::set_var(REQUIRE_PQ_ENV, v);
            assert_eq!(Policy::from_env().require_pq, on, "value {v:?}");
        }
        std::env::remove_var(REQUIRE_PQ_ENV);
        assert!(!Policy::from_env().require_pq);
    }
}
