// =============================================================================
// File: crates/nexus-share/src/snapshot.rs
// Purpose: signed index snapshots (plan row CSH-8, section 6): a page of listings that a gateway, federation hub
//          or peer hands out so other nodes can search items they have not seen yet. A snapshot is only a
//          carrier: every entry inside is a complete signed `nexus-share-v1` manifest that is verified again on
//          its own before it reaches the local index.
// Inputs / trust boundaries: snapshot bytes from any node (UNTRUSTED); the issuer's key pair when exporting
//          (trusted, loaded by the caller).
// Outputs: canonical snapshot bytes (export) or the issuer key plus the raw manifest entries (verify).
// Security controls:
//   - CWE-347 / NIST SI-7, SC-13: Ed25519 (RFC 8032), optionally hybrid with ML-DSA-65 (FIPS 204), through
//     nexus-pq-sign; domain label `nexus-share-index-v1` keeps manifest and snapshot signatures apart.
//   - CWE-345: the snapshot signature says who curated the page, never that the entries are genuine; each entry
//     is re-verified with `manifest::verify_bytes` (see `index::Index::merge_snapshot`).
//   - CWE-20 / CWE-400: canonical bytes only, 1 MiB cap (the canonical-form cap), at most `MAX_ENTRIES` entries,
//     strict struct with `deny_unknown_fields`, checked before any signature work.
// Dependencies: serde/serde_json, ring, nexus-pq-sign, crate::canonical, crate::manifest.
// =============================================================================

//! Signed index snapshots: pages of signed manifests that spread search listings between nodes.

use ring::signature::Ed25519KeyPair;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use nexus_pq_sign::hybrid::{self, Policy, Presented};
use nexus_pq_sign::mldsa::PqSigningKey;

use crate::canonical::{canonical, MAX_BYTES};
use crate::manifest::SigFields;

/// Format id of a snapshot page.
pub const FORMAT: &str = "nexus-share-index-v1";
/// Signature domain label (differs from the manifest's so signatures cannot be swapped).
pub const SIG_DOMAIN: &str = "nexus-share-index-v1";
/// Most entries on one page.
pub const MAX_ENTRIES: usize = 1_000;
/// Page budget the exporter fills up to, below the 1 MiB canonical cap so the signature always fits.
pub const PAGE_BUDGET: usize = 900 * 1024;

/// One snapshot page.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub format: String,
    /// `YYYY-MM-DDTHH:MM:SSZ`.
    pub created_at: String,
    /// 1-based page number and page count of this export.
    pub page: u32,
    pub pages: u32,
    /// Signed manifests, each exactly as its publisher signed it (canonical JSON objects).
    pub entries: Vec<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<SigFields>,
}

/// A snapshot whose shape and signature passed.
#[derive(Debug, Clone)]
pub struct VerifiedSnapshot {
    /// Ed25519 issuer key, lowercase hex. Trusting it is the caller's choice.
    pub issuer_key: String,
    pub pq_key_id: Option<String>,
    pub snapshot: Snapshot,
}

fn time_ok(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 20
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            10 => *c == b'T',
            13 | 16 => *c == b':',
            19 => *c == b'Z',
            _ => c.is_ascii_digit(),
        })
}

impl Snapshot {
    fn check(&self) -> Result<(), String> {
        if self.format != FORMAT {
            return Err("bad_format".into());
        }
        if !time_ok(&self.created_at) {
            return Err("bad_created_at".into());
        }
        // SECURITY: page numbers bounded and consistent (CWE-20).
        if self.page == 0 || self.pages == 0 || self.page > self.pages || self.pages > 10_000 {
            return Err("bad_page".into());
        }
        if self.entries.len() > MAX_ENTRIES {
            return Err("too_many_entries".into());
        }
        if self.entries.iter().any(|e| !e.is_object()) {
            return Err("bad_entry".into());
        }
        Ok(())
    }

    fn signed_payload(&self) -> Result<Vec<u8>, String> {
        let mut v = serde_json::to_value(self).map_err(|_| "encode_failed")?;
        if let Value::Object(m) = &mut v {
            m.remove("sig");
        }
        canonical(&v).map_err(String::from)
    }

    /// Signs the page and returns its canonical bytes.
    ///
    /// # Errors
    /// Shape errors from the check, canonical-form errors (`too_big`), signing failures.
    pub fn sign(
        &mut self,
        ed: &Ed25519KeyPair,
        pq: Option<&PqSigningKey>,
    ) -> Result<Vec<u8>, String> {
        self.sig = None;
        self.check()?;
        let payload = self.signed_payload()?;
        let s = hybrid::sign(SIG_DOMAIN, ed, pq, &payload)?;
        self.sig = Some(SigFields {
            public_key: s.public_key,
            signature: s.signature,
            pq_alg: s.pq_alg,
            pq_public_key: s.pq_public_key,
            pq_signature: s.pq_signature,
        });
        let v = serde_json::to_value(&*self).map_err(|_| "encode_failed")?;
        canonical(&v).map_err(String::from)
    }
}

/// Builds signed pages from canonical manifest bytes, filling each page up to [`PAGE_BUDGET`].
///
/// # Errors
/// `bad_entry` when an input is not JSON, signing errors.
pub fn export(
    manifests: &[Vec<u8>],
    created_at: &str,
    ed: &Ed25519KeyPair,
    pq: Option<&PqSigningKey>,
) -> Result<Vec<Vec<u8>>, String> {
    // Group first (page count must be known before signing any page).
    let mut groups: Vec<Vec<Value>> = vec![Vec::new()];
    let mut used = 0usize;
    for m in manifests {
        let v: Value = serde_json::from_slice(m).map_err(|_| "bad_entry")?;
        let last = groups.last_mut().ok_or("bad_entry")?;
        if !last.is_empty() && (used + m.len() + 1 > PAGE_BUDGET || last.len() >= MAX_ENTRIES) {
            groups.push(Vec::new());
            used = 0;
        }
        used += m.len() + 1;
        groups.last_mut().ok_or("bad_entry")?.push(v);
    }
    let pages = u32::try_from(groups.len()).map_err(|_| "too_many_pages")?;
    let mut out = Vec::with_capacity(groups.len());
    for (i, entries) in groups.into_iter().enumerate() {
        let mut s = Snapshot {
            format: FORMAT.into(),
            created_at: created_at.into(),
            page: u32::try_from(i + 1).map_err(|_| "too_many_pages")?,
            pages,
            entries,
            sig: None,
        };
        out.push(s.sign(ed, pq)?);
    }
    Ok(out)
}

/// Parses and verifies one snapshot page. The entries are NOT yet verified.
///
/// # Errors
/// `too_big`, `bad_json`, `not_canonical`, `unsigned`, shape codes, hybrid refusal codes.
pub fn verify(bytes: &[u8], policy: Policy) -> Result<VerifiedSnapshot, String> {
    // SECURITY: size cap before parsing (CWE-400).
    if bytes.len() > MAX_BYTES {
        return Err("too_big".into());
    }
    let v: Value = serde_json::from_slice(bytes).map_err(|_| "bad_json")?;
    if canonical(&v).map_err(String::from)? != bytes {
        return Err("not_canonical".into());
    }
    let s: Snapshot = serde_json::from_value(v).map_err(|_| "bad_json")?;
    let sig = s.sig.clone().ok_or("unsigned")?;
    s.check()?;
    let payload = s.signed_payload()?;
    let checked = hybrid::verify(
        SIG_DOMAIN,
        Presented {
            public_key: &sig.public_key,
            signature: &sig.signature,
            pq_alg: sig.pq_alg.as_deref(),
            pq_public_key: sig.pq_public_key.as_deref(),
            pq_signature: sig.pq_signature.as_deref(),
        },
        &payload,
        policy,
    )
    .map_err(|r| r.code().to_string())?;
    Ok(VerifiedSnapshot {
        issuer_key: checked.public_key,
        pq_key_id: checked.pq_key_id,
        snapshot: s,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::tests::{key, sample};

    #[test]
    fn export_verify_round_trip_and_tamper() {
        let k = key();
        let mut a = sample();
        let mb = a.sign(&k, None).unwrap();
        let pages = export(std::slice::from_ref(&mb), "2026-12-21T07:00:00Z", &k, None).unwrap();
        assert_eq!(pages.len(), 1);
        let vs = verify(&pages[0], Policy::default()).unwrap();
        assert_eq!(vs.snapshot.entries.len(), 1);
        // The entry re-canonicalises to the exact signed manifest bytes.
        assert_eq!(canonical(&vs.snapshot.entries[0]).unwrap(), mb);
        // Any byte change breaks the page.
        let mut bad = pages[0].clone();
        let i = bad.windows(7).position(|w| w == b"2026-12").unwrap();
        bad[i + 3] = b'7';
        assert!(verify(&bad, Policy::default()).is_err());
        // A manifest signature is not a snapshot signature (domain separation).
        assert!(verify(&mb, Policy::default()).is_err());
    }

    #[test]
    fn pages_split_by_budget() {
        let k = key();
        let mut many = Vec::new();
        for i in 0..1_200u32 {
            let mut m = sample();
            m.name = format!("item-{i}");
            many.push(m.sign(&k, None).unwrap());
        }
        let pages = export(&many, "2026-12-21T07:00:00Z", &k, None).unwrap();
        assert!(pages.len() >= 2);
        let mut n = 0;
        for p in &pages {
            assert!(p.len() <= MAX_BYTES);
            let v = verify(p, Policy::default()).unwrap();
            assert_eq!(v.snapshot.pages as usize, pages.len());
            n += v.snapshot.entries.len();
        }
        assert_eq!(n, 1_200);
    }

    #[test]
    fn shape_refusals() {
        let k = key();
        let mut s = Snapshot {
            format: FORMAT.into(),
            created_at: "2026-12-21T07:00:00Z".into(),
            page: 2,
            pages: 1,
            entries: vec![],
            sig: None,
        };
        assert_eq!(s.sign(&k, None).unwrap_err(), "bad_page");
        s.page = 1;
        s.entries = vec![Value::from(3)];
        assert_eq!(s.sign(&k, None).unwrap_err(), "bad_entry");
        s.entries = vec![];
        s.created_at = "yesterday".into();
        assert_eq!(s.sign(&k, None).unwrap_err(), "bad_created_at");
    }
}
