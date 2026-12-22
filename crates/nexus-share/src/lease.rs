// =============================================================================
// File: crates/nexus-share/src/lease.rs
// Purpose: temporary provider leases and availability (plan row CSH-13, section 7.4): a provider signs "I will
//          serve this package from <from> until <until>" (default 14 days, plan decision CSH-D4, at most 30), so
//          readers can see how many independent peers keep an item alive, and the app can recruit more seeders when
//          the count drops (for example while the publisher is away).
// Inputs / trust boundaries: lease records from peers and hubs (UNTRUSTED until verified); the local key pair when
//          signing; the current time from the caller.
// Outputs: verified leases; an availability summary per package.
// Security controls:
//   - CWE-347 / NIST SC-13: Ed25519 (+ optional ML-DSA-65) via nexus-pq-sign over the canonical record without
//     `sig`, domain `nexus-share-lease-v1` (cannot be replayed as a manifest or snapshot signature).
//   - CWE-613: leases are only counted between `from` and `until`; at most 30 days long; a lease that starts more
//     than 10 minutes in the future is refused.
//   - Sybil limits (OWASP API6 abuse of flows): availability counts distinct provider keys, one lease per key per
//     package (newest wins); the count is a hint for recruiting seeders, never a trust signal for content, which is
//     always verified by CID.
//   - CWE-20 / CWE-400: canonical bytes only, 16 KiB cap (a hybrid lease is ~11 KB), strict struct.
// Dependencies: serde/serde_json, ring, nexus-pq-sign, crate::canonical, crate::cid, crate::manifest (SigFields).
// =============================================================================

//! Signed provider leases and availability counts.

use std::collections::HashMap;

use ring::signature::Ed25519KeyPair;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use nexus_pq_sign::hybrid::{self, Policy, Presented};
use nexus_pq_sign::mldsa::PqSigningKey;

use crate::canonical::canonical;
use crate::cid::Cid;
use crate::manifest::SigFields;

/// Format id.
pub const FORMAT: &str = "nexus-share-lease-v1";
/// Signature domain.
pub const SIG_DOMAIN: &str = "nexus-share-lease-v1";
/// Default lease length (CSH-D4).
pub const DEFAULT_DAYS: u64 = 14;
/// Longest lease.
pub const MAX_DAYS: u64 = 30;
/// Largest lease record. A hybrid (Ed25519 + ML-DSA-65) lease is about 11 KB because of the post-quantum key and
/// signature hex, so the cap is 16 KiB (it was 4 KiB, which refused every hybrid lease; found by the Go reader's
/// cross-language test, 2026-12-22).
pub const MAX_BYTES: usize = 16 * 1024;
/// Providers wanted per package before the app stops recruiting.
pub const TARGET_PROVIDERS: usize = 3;

/// A provider lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lease {
    pub format: String,
    /// The manifest CID the provider serves (the listing).
    pub manifest_cid: String,
    /// The content root it serves (from that manifest).
    pub root_cid: String,
    /// Swarm node key (64 hex) to dial, when the provider is a swarm node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// Unix seconds.
    pub from: u64,
    pub until: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<SigFields>,
}

/// A verified lease and its signer.
#[derive(Debug, Clone)]
pub struct VerifiedLease {
    pub lease: Lease,
    pub provider_key: String,
}

fn hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Lease {
    /// A new unsigned lease of `days` (clamped to 1..=30) starting `now`.
    pub fn new(
        manifest_cid: &Cid,
        root_cid: &Cid,
        node: Option<String>,
        now: u64,
        days: u64,
    ) -> Lease {
        Lease {
            format: FORMAT.into(),
            manifest_cid: manifest_cid.to_string(),
            root_cid: root_cid.to_string(),
            node,
            from: now,
            until: now + days.clamp(1, MAX_DAYS) * 86_400,
            sig: None,
        }
    }

    fn check(&self, now: u64) -> Result<(), String> {
        if self.format != FORMAT {
            return Err("bad_format".into());
        }
        Cid::parse(&self.manifest_cid).map_err(|_| "bad_cid")?;
        Cid::parse(&self.root_cid).map_err(|_| "bad_cid")?;
        if self.node.as_deref().is_some_and(|n| !hex64(n)) {
            return Err("bad_node".into());
        }
        // SECURITY: bounded lifetime, no post-dated leases (CWE-613).
        if self.until <= self.from || self.until - self.from > MAX_DAYS * 86_400 {
            return Err("bad_period".into());
        }
        if self.from > now + 600 {
            return Err("post_dated".into());
        }
        Ok(())
    }

    fn payload(&self) -> Result<Vec<u8>, String> {
        let mut v = serde_json::to_value(self).map_err(|_| "encode_failed")?;
        if let Value::Object(m) = &mut v {
            m.remove("sig");
        }
        canonical(&v).map_err(String::from)
    }

    /// Signs the lease and returns its canonical bytes.
    ///
    /// # Errors
    /// Check codes, signing errors.
    pub fn sign(
        &mut self,
        ed: &Ed25519KeyPair,
        pq: Option<&PqSigningKey>,
        now: u64,
    ) -> Result<Vec<u8>, String> {
        self.sig = None;
        self.check(now)?;
        let s = hybrid::sign(SIG_DOMAIN, ed, pq, &self.payload()?)?;
        self.sig = Some(SigFields {
            public_key: s.public_key,
            signature: s.signature,
            pq_alg: s.pq_alg,
            pq_public_key: s.pq_public_key,
            pq_signature: s.pq_signature,
        });
        canonical(&serde_json::to_value(&*self).map_err(|_| "encode_failed")?).map_err(String::from)
    }

    /// True while the lease is in force.
    pub fn active(&self, now: u64) -> bool {
        self.from <= now && now < self.until
    }
}

/// Parses and verifies a lease record.
///
/// # Errors
/// `too_big`, `bad_json`, `not_canonical`, `unsigned`, check codes, hybrid refusal codes.
pub fn verify(bytes: &[u8], policy: Policy, now: u64) -> Result<VerifiedLease, String> {
    if bytes.len() > MAX_BYTES {
        return Err("too_big".into());
    }
    let v: Value = serde_json::from_slice(bytes).map_err(|_| "bad_json")?;
    if canonical(&v).map_err(String::from)? != bytes {
        return Err("not_canonical".into());
    }
    let l: Lease = serde_json::from_value(v).map_err(|_| "bad_json")?;
    let sig = l.sig.clone().ok_or("unsigned")?;
    l.check(now)?;
    let c = hybrid::verify(
        SIG_DOMAIN,
        Presented {
            public_key: &sig.public_key,
            signature: &sig.signature,
            pq_alg: sig.pq_alg.as_deref(),
            pq_public_key: sig.pq_public_key.as_deref(),
            pq_signature: sig.pq_signature.as_deref(),
        },
        &l.payload()?,
        policy,
    )
    .map_err(|r| r.code().to_string())?;
    Ok(VerifiedLease {
        lease: l,
        provider_key: c.public_key,
    })
}

/// How available a package is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Availability {
    /// Distinct provider keys with a lease in force.
    pub providers: usize,
    /// The publisher itself is among them.
    pub publisher_online: bool,
    /// Latest `until` among active leases (unix seconds), 0 if none.
    pub covered_until: u64,
    /// `healthy` (>= TARGET_PROVIDERS), `fragile` (1..TARGET), `unavailable` (0).
    pub state: &'static str,
    /// The app should ask willing seeders to take a lease (publisher-away mode included).
    pub recruit: bool,
}

/// Counts providers for one package from verified leases (one per key, newest `until` wins).
pub fn availability(leases: &[VerifiedLease], publisher_key: &str, now: u64) -> Availability {
    let mut best: HashMap<&str, &Lease> = HashMap::new();
    for v in leases {
        let e = best.entry(v.provider_key.as_str()).or_insert(&v.lease);
        if v.lease.until > e.until {
            *e = &v.lease;
        }
    }
    let active: Vec<(&str, &Lease)> = best.into_iter().filter(|(_, l)| l.active(now)).collect();
    let providers = active.len();
    let publisher_online = active.iter().any(|(k, _)| *k == publisher_key);
    let covered_until = active.iter().map(|(_, l)| l.until).max().unwrap_or(0);
    let state = match providers {
        0 => "unavailable",
        n if n < TARGET_PROVIDERS => "fragile",
        _ => "healthy",
    };
    // Recruit when below target, or when everything ends within 2 days (leases are temporary by design).
    let recruit = providers < TARGET_PROVIDERS || covered_until < now + 2 * 86_400;
    Availability {
        providers,
        publisher_online,
        covered_until,
        state,
        recruit,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cid::CODEC_RAW;
    use crate::manifest::tests::key;

    const NOW: u64 = 1_800_000_000;

    fn lease(k: &Ed25519KeyPair, days: u64, now: u64) -> Vec<u8> {
        let m = Cid::of(CODEC_RAW, b"m");
        let r = Cid::of(CODEC_RAW, b"r");
        Lease::new(&m, &r, None, now, days)
            .sign(k, None, NOW)
            .unwrap()
    }

    #[test]
    fn sign_verify_and_refusals() {
        let k = key();
        let b = lease(&k, 14, NOW);
        let v = verify(&b, Policy::default(), NOW).unwrap();
        assert_eq!(v.lease.until - v.lease.from, 14 * 86_400);
        assert!(v.lease.active(NOW) && !v.lease.active(NOW + 15 * 86_400));
        // Clamped to 30 days.
        let v = verify(&lease(&k, 400, NOW), Policy::default(), NOW).unwrap();
        assert_eq!(v.lease.until - v.lease.from, MAX_DAYS * 86_400);
        // Tamper.
        let mut t = b.clone();
        let i = t.windows(5).position(|w| w == b"until").unwrap() + 7;
        t[i] = if t[i] == b'9' { b'8' } else { b'9' };
        assert!(verify(&t, Policy::default(), NOW).is_err());
        // Post-dated.
        let m = Cid::of(CODEC_RAW, b"m");
        let mut l = Lease::new(&m, &m, None, NOW + 3_600, 1);
        assert_eq!(l.sign(&k, None, NOW).unwrap_err(), "post_dated");
        let mut l = Lease::new(&m, &m, Some("xyz".into()), NOW, 1);
        assert_eq!(l.sign(&k, None, NOW).unwrap_err(), "bad_node");
        // Not a manifest signature.
        assert!(crate::manifest::verify_bytes(&b, Policy::default()).is_err());
    }

    #[test]
    fn hybrid_lease_verifies() {
        let k = key();
        let pq = PqSigningKey::generate().unwrap();
        let m = Cid::of(CODEC_RAW, b"m");
        let b = Lease::new(&m, &m, None, NOW, 14)
            .sign(&k, Some(&pq), NOW)
            .unwrap();
        assert!(b.len() > 4096 && b.len() <= MAX_BYTES, "{}", b.len());
        let v = verify(&b, Policy { require_pq: true }, NOW).unwrap();
        assert_eq!(v.lease.until - v.lease.from, 14 * 86_400);
    }

    #[test]
    fn availability_counts_distinct_keys() {
        let (a, b, c) = (key(), key(), key());
        let vs = |bytes: Vec<u8>| verify(&bytes, Policy::default(), NOW).unwrap();
        let la = vs(lease(&a, 14, NOW));
        let la2 = vs(lease(&a, 20, NOW));
        let lb = vs(lease(&b, 1, NOW));
        let pubkey = la.provider_key.clone();
        let av = availability(&[la.clone(), la2, lb.clone()], &pubkey, NOW);
        assert_eq!(
            (av.providers, av.publisher_online, av.state, av.recruit),
            (2, true, "fragile", true)
        );
        let lc = vs(lease(&c, 14, NOW));
        let av = availability(&[la.clone(), lb.clone(), lc.clone()], "00", NOW);
        assert_eq!(
            (av.providers, av.publisher_online, av.state, av.recruit),
            (3, false, "healthy", false)
        );
        // A day later b's lease has ended.
        let av = availability(&[la, lb, lc], "00", NOW + 86_400 + 1);
        assert_eq!((av.providers, av.state, av.recruit), (2, "fragile", true));
        assert_eq!(availability(&[], "00", NOW).state, "unavailable");
    }
}
