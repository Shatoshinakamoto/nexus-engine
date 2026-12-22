// =============================================================================
// File: crates/nexus-share/src/vote.rs
// Purpose: signed votes and "works with" reports for community items (plan row CSH-25, section 6 "Reported
//          working"): a user signs "this item (one manifest CID = one item version) works / is broken", optionally
//          "... with <target>" (a model, runtime or app it was tried with). Readers tally them one per key and
//          target, newest wins, and rank with the Wilson score lower bound, like the embodied and NXDB pack
//          commons' replay votes.
// Inputs / trust boundaries: vote records from peers and hubs (UNTRUSTED until verified); the local key pair when
//          signing; the current time from the caller; the publisher key from a verified manifest.
// Outputs: verified votes; a tally per target.
// Security controls:
//   - CWE-347 / NIST SC-13: Ed25519 (+ optional ML-DSA-65) via nexus-pq-sign over the canonical record without
//     `sig`, domain `nexus-share-vote-v1` (cannot be replayed as a manifest, lease or snapshot signature).
//   - Vote stuffing (OWASP API6, plan section 9 "Spam, Sybil, vote stuffing"): one vote per key per item version
//     and target (newest `at` wins); the publisher's own key never counts; Wilson lower bound so a few votes cannot
//     outrank many. Votes are a hint for people, never a trust signal for content (content is always checked by CID,
//     and the runtime's load check is the final word on "works with").
//   - CWE-20 / CWE-117 / CWE-400: canonical bytes only, 16 KiB cap, strict struct, allow-listed `with` label,
//     short `note` without control characters; post-dated votes (more than 10 minutes ahead) refused (CWE-613).
// Dependencies: serde/serde_json, ring, nexus-pq-sign, crate::canonical, crate::cid, crate::manifest (SigFields).
// =============================================================================

//! Signed votes and "works with" reports, and their Wilson-score tally.

use std::collections::{BTreeMap, HashMap};

use ring::signature::Ed25519KeyPair;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use nexus_pq_sign::hybrid::{self, Policy, Presented};
use nexus_pq_sign::mldsa::PqSigningKey;

use crate::canonical::canonical;
use crate::cid::Cid;
use crate::manifest::SigFields;

/// Format id.
pub const FORMAT: &str = "nexus-share-vote-v1";
/// Signature domain.
pub const SIG_DOMAIN: &str = "nexus-share-vote-v1";
/// Largest vote record (a hybrid vote is about 11 KB, like a hybrid lease).
pub const MAX_BYTES: usize = 16 * 1024;
/// Longest `with` label.
pub const MAX_WITH: usize = 160;
/// Longest `note`, in characters.
pub const MAX_NOTE: usize = 280;
/// How far ahead of the reader's clock a vote may be dated (clock skew).
pub const MAX_SKEW_SECS: u64 = 600;

/// A vote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vote {
    pub format: String,
    /// The manifest CID voted on (one item version).
    pub manifest_cid: String,
    /// `works` or `broken`.
    pub verdict: String,
    /// What it was tried with, for example `Qwen/Qwen2.5-0.5B-Instruct`, `gguf:sha256:<hex>` or `nexus-runtime@1.4`.
    /// Absent: a vote on the item itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub with: Option<String>,
    /// Optional short note (plain text, shown as text).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Unix seconds; a newer vote from the same key and target replaces the older one.
    pub at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<SigFields>,
}

/// A verified vote and its signer.
#[derive(Debug, Clone)]
pub struct VerifiedVote {
    pub vote: Vote,
    pub voter_key: String,
}

/// True when `s` is an allowed `with` label: 1..=160 bytes of `A-Z a-z 0-9 . _ - : / @ +`.
pub fn with_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_WITH
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-:/@+".contains(&b))
}

fn note_ok(s: &str) -> bool {
    // SECURITY: no control characters (log and terminal injection, CWE-117), bounded length (CWE-400).
    !s.is_empty() && s.chars().count() <= MAX_NOTE && !s.chars().any(char::is_control)
}

impl Vote {
    /// A new unsigned vote.
    pub fn new(
        manifest_cid: &Cid,
        works: bool,
        with: Option<String>,
        note: Option<String>,
        now: u64,
    ) -> Vote {
        Vote {
            format: FORMAT.into(),
            manifest_cid: manifest_cid.to_string(),
            verdict: if works { "works" } else { "broken" }.into(),
            with,
            note,
            at: now,
            sig: None,
        }
    }

    /// True for a `works` vote.
    pub fn works(&self) -> bool {
        self.verdict == "works"
    }

    fn check(&self, now: u64) -> Result<(), String> {
        if self.format != FORMAT {
            return Err("bad_format".into());
        }
        Cid::parse(&self.manifest_cid).map_err(|_| "bad_cid")?;
        if self.verdict != "works" && self.verdict != "broken" {
            return Err("bad_verdict".into());
        }
        if self.with.as_deref().is_some_and(|w| !with_ok(w)) {
            return Err("bad_with".into());
        }
        if self.note.as_deref().is_some_and(|n| !note_ok(n)) {
            return Err("bad_note".into());
        }
        // SECURITY: no post-dated votes, so a vote cannot stay "newest" forever (CWE-613).
        if self.at > now + MAX_SKEW_SECS {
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

    /// Signs the vote and returns its canonical bytes.
    ///
    /// # Errors
    /// Check codes (`bad_cid`, `bad_with`, `bad_note`, `post_dated`, ...), signing errors.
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
}

/// Parses and verifies a vote record.
///
/// # Errors
/// `too_big`, `bad_json`, `not_canonical`, `unsigned`, check codes, hybrid refusal codes.
pub fn verify(bytes: &[u8], policy: Policy, now: u64) -> Result<VerifiedVote, String> {
    // SECURITY: size cap before parsing (CWE-400).
    if bytes.len() > MAX_BYTES {
        return Err("too_big".into());
    }
    let v: Value = serde_json::from_slice(bytes).map_err(|_| "bad_json")?;
    // SECURITY: one byte form per vote, so the signed bytes are the stored bytes (CWE-347).
    if canonical(&v).map_err(String::from)? != bytes {
        return Err("not_canonical".into());
    }
    let vote: Vote = serde_json::from_value(v).map_err(|_| "bad_json")?;
    let sig = vote.sig.clone().ok_or("unsigned")?;
    vote.check(now)?;
    let c = hybrid::verify(
        SIG_DOMAIN,
        Presented {
            public_key: &sig.public_key,
            signature: &sig.signature,
            pq_alg: sig.pq_alg.as_deref(),
            pq_public_key: sig.pq_public_key.as_deref(),
            pq_signature: sig.pq_signature.as_deref(),
        },
        &vote.payload()?,
        policy,
    )
    .map_err(|r| r.code().to_string())?;
    Ok(VerifiedVote {
        vote,
        voter_key: c.public_key,
    })
}

/// Wilson score lower bound (95 %, z = 1.96) of `works` out of `works + broken`; 0 with no votes.
pub fn wilson_lower(works: u64, broken: u64) -> f64 {
    let n = (works + broken) as f64;
    if n == 0.0 {
        return 0.0;
    }
    let z = 1.96_f64;
    let p = works as f64 / n;
    let z2 = z * z;
    let centre = p + z2 / (2.0 * n);
    let margin = z * ((p * (1.0 - p) + z2 / (4.0 * n)) / n).sqrt();
    ((centre - margin) / (1.0 + z2 / n)).max(0.0)
}

/// The tally for one target (`with` absent = the item itself).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Tally {
    pub with: Option<String>,
    pub works: u64,
    pub broken: u64,
    /// Wilson lower bound, rounded to 3 decimals.
    pub score: f64,
}

/// Tallies verified votes for exactly `manifest_cid`: one per voter key and target (newest `at` wins; on a tie
/// `broken` wins, the cautious answer), the publisher's own key left out. Sorted by score, then votes, then target.
pub fn tally(votes: &[VerifiedVote], manifest_cid: &str, publisher_key: &str) -> Vec<Tally> {
    let mut best: HashMap<(&str, Option<&str>), &Vote> = HashMap::new();
    for v in votes {
        // SECURITY: only votes for this exact item version; the publisher cannot vote for itself.
        if v.vote.manifest_cid != manifest_cid || v.voter_key == publisher_key {
            continue;
        }
        let k = (v.voter_key.as_str(), v.vote.with.as_deref());
        match best.get(&k) {
            Some(old) if old.at > v.vote.at || (old.at == v.vote.at && !old.works()) => {}
            _ => {
                best.insert(k, &v.vote);
            }
        }
    }
    let mut per: BTreeMap<Option<&str>, (u64, u64)> = BTreeMap::new();
    for ((_, with), vote) in best {
        let e = per.entry(with).or_default();
        if vote.works() {
            e.0 += 1;
        } else {
            e.1 += 1;
        }
    }
    let mut out: Vec<Tally> = per
        .into_iter()
        .map(|(with, (works, broken))| Tally {
            with: with.map(str::to_string),
            works,
            broken,
            score: (wilson_lower(works, broken) * 1000.0).round() / 1000.0,
        })
        .collect();
    out.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then((b.works + b.broken).cmp(&(a.works + a.broken)))
            .then(a.with.cmp(&b.with))
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cid::CODEC_RAW;
    use crate::manifest::tests::key;

    const NOW: u64 = 1_800_000_000;

    fn vote(k: &Ed25519KeyPair, works: bool, with: Option<&str>, at: u64) -> VerifiedVote {
        let m = Cid::of(CODEC_RAW, b"m");
        let b = Vote::new(&m, works, with.map(str::to_string), None, at)
            .sign(k, None, NOW)
            .unwrap();
        verify(&b, Policy::default(), NOW).unwrap()
    }

    #[test]
    fn sign_verify_and_refusals() {
        let k = key();
        let m = Cid::of(CODEC_RAW, b"m");
        let b = Vote::new(
            &m,
            true,
            Some("Qwen/Qwen2.5-0.5B-Instruct".into()),
            Some("loads and answers".into()),
            NOW,
        )
        .sign(&k, None, NOW)
        .unwrap();
        let v = verify(&b, Policy::default(), NOW).unwrap();
        assert!(v.vote.works());
        // Tamper: flip the verdict.
        let t = String::from_utf8(b.clone())
            .unwrap()
            .replace("\"works\"", "\"broken\"");
        assert!(verify(t.as_bytes(), Policy::default(), NOW).is_err());
        // Bad inputs refused at signing.
        let bad = |with: Option<&str>, note: Option<&str>, at: u64| {
            Vote::new(&m, true, with.map(Into::into), note.map(Into::into), at)
                .sign(&k, None, NOW)
                .unwrap_err()
        };
        assert_eq!(bad(Some("a b"), None, NOW), "bad_with");
        assert_eq!(bad(Some(&"x".repeat(161)), None, NOW), "bad_with");
        assert_eq!(bad(None, Some("line\nbreak"), NOW), "bad_note");
        assert_eq!(bad(None, None, NOW + 3_600), "post_dated");
        // Not a lease or manifest signature, and a lease is not a vote.
        assert!(crate::manifest::verify_bytes(&b, Policy::default()).is_err());
        assert!(crate::lease::verify(&b, Policy::default(), NOW).is_err());
        let l = crate::lease::Lease::new(&m, &m, None, NOW, 1)
            .sign(&k, None, NOW)
            .unwrap();
        assert!(verify(&l, Policy::default(), NOW).is_err());
        // Not canonical (extra space).
        let mut s = b.clone();
        s.insert(1, b' ');
        assert_eq!(
            verify(&s, Policy::default(), NOW).unwrap_err(),
            "not_canonical"
        );
    }

    #[test]
    fn hybrid_vote_verifies() {
        let k = key();
        let pq = PqSigningKey::generate().unwrap();
        let m = Cid::of(CODEC_RAW, b"m");
        let b = Vote::new(&m, false, None, None, NOW)
            .sign(&k, Some(&pq), NOW)
            .unwrap();
        assert!(b.len() <= MAX_BYTES, "{}", b.len());
        assert!(!verify(&b, Policy { require_pq: true }, NOW)
            .unwrap()
            .vote
            .works());
    }

    #[test]
    fn wilson_bound() {
        assert_eq!(wilson_lower(0, 0), 0.0);
        // 1/1 must rank below 90/100.
        assert!(wilson_lower(1, 0) < wilson_lower(90, 10));
        let w = wilson_lower(90, 10);
        assert!((0.82..0.86).contains(&w), "{w}");
        assert!(wilson_lower(0, 5) < 1e-9);
    }

    #[test]
    fn tally_one_per_key_target_newest_wins_publisher_left_out() {
        let (p, a, b, c) = (key(), key(), key(), key());
        let publisher = vote(&p, true, None, NOW).voter_key;
        let m = Cid::of(CODEC_RAW, b"m").to_string();
        let votes = vec![
            vote(&p, true, None, NOW),                  // publisher: ignored
            vote(&a, true, None, NOW - 100),            // replaced below
            vote(&a, false, None, NOW),                 // a: broken
            vote(&a, true, Some("qwen2.5-0.5b"), NOW),  // a: works with qwen
            vote(&b, true, None, NOW),                  // b: works
            vote(&b, true, Some("qwen2.5-0.5b"), NOW),  // b: works with qwen
            vote(&c, true, Some("qwen2.5-0.5b"), NOW),  // c: works with qwen
            vote(&c, false, Some("llama-3.2-1b"), NOW), // c: broken with llama
        ];
        let t = tally(&votes, &m, &publisher);
        let get = |w: Option<&str>| t.iter().find(|x| x.with.as_deref() == w).unwrap();
        assert_eq!((get(None).works, get(None).broken), (1, 1));
        assert_eq!(
            (
                get(Some("qwen2.5-0.5b")).works,
                get(Some("qwen2.5-0.5b")).broken
            ),
            (3, 0)
        );
        assert_eq!(get(Some("llama-3.2-1b")).broken, 1);
        assert_eq!(t[0].with.as_deref(), Some("qwen2.5-0.5b"));
        // Another item's votes never count.
        assert!(tally(
            &votes,
            &Cid::of(CODEC_RAW, b"other").to_string(),
            &publisher
        )
        .is_empty());
    }
}
