// =============================================================================
// File: crates/nexus-share/src/recruit.rs
// Purpose: the recruit action and publisher-away mode (plan row CSH-13, section 7.4). A node with seeding on
//          decides which followed items to take a lease on when they fall below the provider target, within its
//          spare quota; a publisher who is going offline signs an "away" request (`nexus-share-away-v1`, at most
//          30 days, at most 500 of its own listings) that makes willing seeders treat those items as followed.
// Inputs / trust boundaries: verified manifests and leases (from crate::manifest / crate::lease), away requests
//          (UNTRUSTED until verified here), the node's own budget (local).
// Outputs: verified away requests; a bounded, ordered list of items to seed.
// Security controls:
//   - CWE-345 / CWE-347 / NIST SC-13: away requests are canonical (RFC 8785) and signed (Ed25519, or hybrid
//     Ed25519 + ML-DSA-65; NEXUS_REQUIRE_PQ honoured); an away request only counts for listings whose manifest is
//     signed by the SAME publisher key, so nobody can make others host someone else's items.
//   - CWE-400 / CWE-770: picks are capped by the caller's free bytes, per-item size and item count; away requests
//     are capped (16 KiB, 500 items, 30 days, no post-dating).
//   - Licence (CSH-22): only items the caller marked seedable (licence::may_seed passed) can be picked.
//   - Recruiting is a hint for what to host, never a trust signal for content (the content is verified on fetch).
// Dependencies: serde/serde_json, ring + nexus-pq-sign (through crate::manifest SigFields), crate::lease.
// =============================================================================

//! Recruit picks and publisher-away requests.

use ring::signature::Ed25519KeyPair;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use nexus_pq_sign::hybrid::{self, Policy, Presented};
use nexus_pq_sign::mldsa::PqSigningKey;

use crate::canonical::canonical;
use crate::cid::Cid;
use crate::lease::{availability, Availability, VerifiedLease, MAX_DAYS};
use crate::manifest::SigFields;

/// Format id and signature domain of an away request.
pub const AWAY_FORMAT: &str = "nexus-share-away-v1";
/// Largest away request.
pub const AWAY_MAX_BYTES: usize = 16 * 1024;
/// Most listings in one away request.
pub const AWAY_MAX_ITEMS: usize = 500;

/// A publisher's "keep my items up while I am away" request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Away {
    pub format: String,
    /// Manifest CIDs of the publisher's own listings (sorted, no duplicates).
    pub items: Vec<String>,
    /// Unix seconds.
    pub from: u64,
    pub until: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<SigFields>,
}

/// A verified away request and its signer.
#[derive(Debug, Clone)]
pub struct VerifiedAway {
    pub away: Away,
    pub publisher_key: String,
}

impl Away {
    /// A new unsigned request for `items` lasting `days` (clamped to 1..=30) from `now`.
    pub fn new(items: &[Cid], now: u64, days: u64) -> Away {
        let mut v: Vec<String> = items.iter().map(Cid::to_string).collect();
        v.sort();
        v.dedup();
        Away {
            format: AWAY_FORMAT.into(),
            items: v,
            from: now,
            until: now + days.clamp(1, MAX_DAYS) * 86_400,
            sig: None,
        }
    }

    fn check(&self, now: u64) -> Result<(), String> {
        if self.format != AWAY_FORMAT {
            return Err("bad_format".into());
        }
        if self.items.is_empty() || self.items.len() > AWAY_MAX_ITEMS {
            return Err("bad_items".into());
        }
        // SECURITY: canonical CIDs, sorted and unique, so one request has one byte form (CWE-20).
        for w in self.items.windows(2) {
            if w[0] >= w[1] {
                return Err("bad_items".into());
            }
        }
        for c in &self.items {
            if Cid::parse(c).map(|x| x.to_string()).as_deref() != Ok(c.as_str()) {
                return Err("bad_cid".into());
            }
        }
        // SECURITY: bounded lifetime, no post-dated requests (CWE-613).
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

    /// Signs the request and returns its canonical bytes.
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
        let s = hybrid::sign(AWAY_FORMAT, ed, pq, &self.payload()?)?;
        self.sig = Some(SigFields {
            public_key: s.public_key,
            signature: s.signature,
            pq_alg: s.pq_alg,
            pq_public_key: s.pq_public_key,
            pq_signature: s.pq_signature,
        });
        canonical(&serde_json::to_value(&*self).map_err(|_| "encode_failed")?).map_err(String::from)
    }

    /// True while the request is in force.
    pub fn active(&self, now: u64) -> bool {
        self.from <= now && now < self.until
    }
}

/// Parses and verifies an away request.
///
/// # Errors
/// `too_big`, `bad_json`, `not_canonical`, `unsigned`, check codes, hybrid refusal codes.
pub fn verify_away(bytes: &[u8], policy: Policy, now: u64) -> Result<VerifiedAway, String> {
    if bytes.len() > AWAY_MAX_BYTES {
        return Err("too_big".into());
    }
    let v: Value = serde_json::from_slice(bytes).map_err(|_| "bad_json")?;
    if canonical(&v).map_err(String::from)? != bytes {
        return Err("not_canonical".into());
    }
    let a: Away = serde_json::from_value(v).map_err(|_| "bad_json")?;
    let sig = a.sig.clone().ok_or("unsigned")?;
    a.check(now)?;
    let c = hybrid::verify(
        AWAY_FORMAT,
        Presented {
            public_key: &sig.public_key,
            signature: &sig.signature,
            pq_alg: sig.pq_alg.as_deref(),
            pq_public_key: sig.pq_public_key.as_deref(),
            pq_signature: sig.pq_signature.as_deref(),
        },
        &a.payload()?,
        policy,
    )
    .map_err(|r| r.code().to_string())?;
    Ok(VerifiedAway {
        away: a,
        publisher_key: c.public_key,
    })
}

/// One listing the node could host.
#[derive(Debug, Clone)]
pub struct Candidate {
    pub manifest_cid: String,
    pub publisher_key: String,
    /// Total file bytes from the signed manifest.
    pub bytes: u64,
    /// `licence::may_seed` passed (not pointer-only, licence allows copies).
    pub seedable: bool,
    /// The person follows this item (or it is in their library).
    pub followed: bool,
    /// This node already seeds it.
    pub seeding: bool,
    /// Verified leases for exactly this listing.
    pub leases: Vec<VerifiedLease>,
}

/// What this node may spend on recruited items.
#[derive(Debug, Clone, Copy)]
pub struct Budget {
    pub free_bytes: u64,
    pub max_item_bytes: u64,
    pub max_items: usize,
}

/// One chosen item.
#[derive(Debug, Clone, Serialize)]
pub struct Pick {
    pub manifest_cid: String,
    pub bytes: u64,
    /// `followed` or `publisher_away`.
    pub reason: &'static str,
    pub availability: Availability,
}

/// Chooses which items to take a lease on: followed (or covered by a verified away request from the item's own
/// publisher), seedable, not yet seeded here, below target availability; fewest providers first, then soonest
/// end, then smallest; within the budget.
pub fn pick(cands: &[Candidate], away: &[VerifiedAway], b: Budget, now: u64) -> Vec<Pick> {
    let mut want: Vec<Pick> = Vec::new();
    for c in cands {
        if !c.seedable || c.seeding || c.bytes > b.max_item_bytes {
            continue;
        }
        // SECURITY: an away request counts only for that publisher's own listings (CWE-345).
        let by_away = away.iter().any(|a| {
            a.publisher_key == c.publisher_key
                && a.away.active(now)
                && a.away.items.binary_search(&c.manifest_cid).is_ok()
        });
        if !c.followed && !by_away {
            continue;
        }
        let av = availability(&c.leases, &c.publisher_key, now);
        if !av.recruit {
            continue;
        }
        want.push(Pick {
            manifest_cid: c.manifest_cid.clone(),
            bytes: c.bytes,
            reason: if c.followed {
                "followed"
            } else {
                "publisher_away"
            },
            availability: av,
        });
    }
    want.sort_by(|x, y| {
        (
            x.availability.providers,
            x.availability.covered_until,
            x.bytes,
        )
            .cmp(&(
                y.availability.providers,
                y.availability.covered_until,
                y.bytes,
            ))
            .then_with(|| x.manifest_cid.cmp(&y.manifest_cid))
    });
    let mut used = 0u64;
    let mut out = Vec::new();
    for p in want {
        if out.len() >= b.max_items {
            break;
        }
        // SECURITY: never past the node's free quota (CWE-400).
        if used.saturating_add(p.bytes) > b.free_bytes {
            continue;
        }
        used += p.bytes;
        out.push(p);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lease::Lease;
    use ring::rand::SystemRandom;

    const NOW: u64 = 1_800_000_000;

    fn key() -> Ed25519KeyPair {
        let pk = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Ed25519KeyPair::from_pkcs8(pk.as_ref()).unwrap()
    }

    fn cid(n: u8) -> Cid {
        Cid::of(crate::cid::CODEC_RAW, &[n])
    }

    fn lease(k: &Ed25519KeyPair, m: &Cid, days: u64) -> VerifiedLease {
        let b = Lease::new(m, &cid(200), None, NOW, days)
            .sign(k, None, NOW)
            .unwrap();
        crate::lease::verify(&b, Policy::default(), NOW).unwrap()
    }

    #[test]
    fn away_round_trip_and_checks() {
        let k = key();
        let b = Away::new(&[cid(2), cid(1), cid(1)], NOW, 45)
            .sign(&k, None, NOW)
            .unwrap();
        let v = verify_away(&b, Policy::default(), NOW).unwrap();
        assert_eq!(v.away.items.len(), 2);
        assert_eq!(
            v.away.until - v.away.from,
            30 * 86_400,
            "clamped to 30 days"
        );
        let mut t = b.clone();
        let n = t.len();
        t[n - 3] ^= 1;
        assert!(verify_away(&t, Policy::default(), NOW).is_err());
        assert_eq!(
            Away::new(&[cid(1)], NOW + 3600, 1)
                .sign(&k, None, NOW)
                .unwrap_err(),
            "post_dated"
        );
        assert_eq!(
            Away::new(&[], NOW, 1).sign(&k, None, NOW).unwrap_err(),
            "bad_items"
        );
    }

    #[test]
    fn picks_follow_rules_and_budget() {
        let publisher = key();
        let pk = hex::encode(ring::signature::KeyPair::public_key(&publisher).as_ref());
        let others: Vec<_> = (0..3).map(|_| key()).collect();
        let cand = |n: u8, bytes: u64, followed: bool, providers: usize| Candidate {
            manifest_cid: cid(n).to_string(),
            publisher_key: pk.clone(),
            bytes,
            seedable: true,
            followed,
            seeding: false,
            leases: others[..providers]
                .iter()
                .map(|k| lease(k, &cid(n), 14))
                .collect(),
        };
        let budget = Budget {
            free_bytes: 1000,
            max_item_bytes: 600,
            max_items: 5,
        };
        let mut cs = vec![
            cand(1, 100, true, 3), // healthy: skipped
            cand(2, 100, true, 1),
            cand(3, 100, true, 0),
            cand(4, 700, true, 0),  // over max item size
            cand(5, 500, false, 0), // not followed, no away
            cand(6, 500, true, 2),
        ];
        cs.push(Candidate {
            seedable: false,
            ..cand(7, 10, true, 0)
        });
        let p = pick(&cs, &[], budget, NOW);
        let ids: Vec<_> = p.iter().map(|x| x.manifest_cid.clone()).collect();
        assert_eq!(
            ids,
            vec![cid(3).to_string(), cid(2).to_string(), cid(6).to_string()]
        );
        // Publisher-away makes item 5 wanted; budget then drops item 6 (100+100+500+500 > 1000).
        let away = verify_away(
            &Away::new(&[cid(5)], NOW, 30)
                .sign(&publisher, None, NOW)
                .unwrap(),
            Policy::default(),
            NOW,
        )
        .unwrap();
        let p = pick(&cs, std::slice::from_ref(&away), budget, NOW);
        let got: Vec<_> = p
            .iter()
            .map(|x| (x.manifest_cid.clone(), x.reason))
            .collect();
        assert_eq!(
            got,
            vec![
                (cid(3).to_string(), "followed"),
                (cid(5).to_string(), "publisher_away"),
                (cid(2).to_string(), "followed"),
            ]
        );
        // An away request from another key does not count.
        let stranger = verify_away(
            &Away::new(&[cid(5)], NOW, 30)
                .sign(&others[0], None, NOW)
                .unwrap(),
            Policy::default(),
            NOW,
        )
        .unwrap();
        assert!(pick(&cs, &[stranger], budget, NOW)
            .iter()
            .all(|x| x.manifest_cid != cid(5).to_string()));
    }
}
