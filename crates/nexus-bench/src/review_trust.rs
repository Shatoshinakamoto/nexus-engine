// =============================================================================
// File: crates/nexus-bench/src/review_trust.rs
// Purpose: reviewer trust lists (plan row NBS-37, section 8.7): the client brings several signed import review lists
//          and its own file of reviewer keys and quorums, so no single hub key decides which imported scores count.
// Security: CWE-347 / NIST SC-13 (every list verified against the pinned keys only), CWE-345 (one vote per trusted
//          key, newest list of a reviewer only, unknown keys never counted), CWE-636 / NIST SC-24 (fail closed:
//          rejection wins, a bad list or a quorum that cannot be reached stops the run), CWE-20 / CWE-400 (strict
//          JSON, unknown and repeated fields refused, caps on file size, reviewers and lists), CWE-117 (names).
// Inputs / trust boundaries: the trust file is the client's own configuration (trusted, still strictly checked); the
//          list files are UNTRUSTED (from any peer, relay or master) until a pinned key verifies them.
// Outputs: a `Verdict` per import record and a JSON summary. No network, no file access here.
// Dependencies: serde, serde_json, hex (workspace pins); list parsing and Ed25519 from review.rs. Nothing new.
// =============================================================================

//! Reviewer trust set with quorums (NBS-37).
//!
//! Trust file: `{"format":"nexus-bench-review-trust-v1","reviewers":[{"key":"<64 hex>","name":"..."}],
//! "approve_quorum":N,"reject_quorum":M}`. The signed list format is the one of [`crate::review`], unchanged.
//!
//! Rule for one import record, over the newest list of each trusted reviewer:
//! 1. at least `reject_quorum` reviewers reject it: **rejected**, whatever the approvals;
//! 2. else at least `approve_quorum` approve it and approvals outnumber rejections: **approved**;
//! 3. else **not reviewed** (refused with `--reviewed-only`).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

use crate::record::hex_ok;
use crate::review::{record_digest, Reviews, SignedList, Verdict};

/// Format tag of the trust file.
pub const TRUST_FORMAT: &str = "nexus-bench-review-trust-v1";
/// Largest trust file read.
pub const MAX_TRUST_FILE: usize = 64 << 10;
/// Most reviewers in one trust file. Every list is tried against every key, so this bounds signature work (CWE-400).
pub const MAX_REVIEWERS: usize = 32;
/// Most list files in one run (CWE-400).
pub const MAX_LISTS: usize = 64;
/// Longest reviewer name, in characters.
pub const MAX_NAME: usize = 64;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustFile {
    format: String,
    reviewers: Vec<ReviewerEntry>,
    approve_quorum: usize,
    reject_quorum: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReviewerEntry {
    key: String,
    #[serde(default)]
    name: Option<String>,
}

/// One pinned reviewer.
#[derive(Debug, Clone)]
struct Reviewer {
    key_hex: String,
    key: Vec<u8>,
    name: Option<String>,
}

/// The client's checked trust file.
#[derive(Debug, Clone)]
pub struct TrustSet {
    reviewers: Vec<Reviewer>,
    approve_quorum: usize,
    reject_quorum: usize,
}

impl TrustSet {
    /// Parses and checks a trust file.
    ///
    /// # Errors
    /// `too_big`, `bad_json` (also unknown, missing or repeated fields), `bad_format`, `no_reviewers`,
    /// `too_many_reviewers`, `bad_key`, `duplicate_key`, `bad_name`, `bad_quorum` (0), `quorum_unreachable` (more
    /// than the number of reviewers).
    ///
    /// Security: nothing is defaulted; a quorum the client did not state, or one that could never be met, is an
    /// error and not a silent "count everything" (CWE-636, CWE-1188).
    pub fn parse(file: &[u8]) -> Result<TrustSet, &'static str> {
        // SECURITY: size cap before parsing (CWE-400).
        if file.len() > MAX_TRUST_FILE {
            return Err("too_big");
        }
        let t: TrustFile = serde_json::from_slice(file).map_err(|_| "bad_json")?;
        if t.format != TRUST_FORMAT {
            return Err("bad_format");
        }
        if t.reviewers.is_empty() {
            return Err("no_reviewers");
        }
        if t.reviewers.len() > MAX_REVIEWERS {
            return Err("too_many_reviewers");
        }
        let mut seen = BTreeSet::new();
        let mut reviewers = Vec::with_capacity(t.reviewers.len());
        for r in t.reviewers {
            // SECURITY: lowercase hex only, so one key has one spelling and cannot be listed twice (CWE-20).
            if !hex_ok(&r.key, 64) {
                return Err("bad_key");
            }
            // SECURITY: a repeated key would give one reviewer two votes (CWE-345).
            if !seen.insert(r.key.clone()) {
                return Err("duplicate_key");
            }
            // SECURITY: names are printed; printable ASCII only, so no control or text-direction tricks (CWE-117).
            if let Some(n) = &r.name {
                if n.is_empty()
                    || n.len() > MAX_NAME
                    || !n.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
                {
                    return Err("bad_name");
                }
            }
            reviewers.push(Reviewer {
                key: hex::decode(&r.key).map_err(|_| "bad_key")?,
                key_hex: r.key,
                name: r.name,
            });
        }
        // SECURITY: 0 would approve or reject everything; more than the set can never be met (CWE-636).
        if t.approve_quorum == 0 || t.reject_quorum == 0 {
            return Err("bad_quorum");
        }
        if t.approve_quorum.max(t.reject_quorum) > reviewers.len() {
            return Err("quorum_unreachable");
        }
        Ok(TrustSet {
            reviewers,
            approve_quorum: t.approve_quorum,
            reject_quorum: t.reject_quorum,
        })
    }
}

/// The newest verified list of every trusted reviewer that sent one.
#[derive(Debug, Clone)]
pub struct TrustedReviews {
    trust: TrustSet,
    /// Reviewer position in the trust file -> that reviewer's newest list. One entry per reviewer = one vote.
    lists: BTreeMap<usize, Reviews>,
}

impl TrustedReviews {
    /// Starts with no lists.
    pub fn new(trust: TrustSet) -> TrustedReviews {
        TrustedReviews {
            trust,
            lists: BTreeMap::new(),
        }
    }

    /// Verifies one list file and keeps it when it is its reviewer's newest so far.
    ///
    /// A newer list replaces an older one completely (lists are full snapshots, so a reviewer can take a decision
    /// back). Two lists with the same `issued_at` are merged fail-closed: rejected if either rejects, approved only
    /// if both approve.
    ///
    /// # Errors
    /// `too_big`, `bad_json`, `bad_signature`, `not_trusted_or_changed` (no trusted key signed exactly this text),
    /// `not_canonical`, `bad_list`. The caller must stop: skipping a list could drop a rejection.
    ///
    /// Security: the envelope names no signer, so an unknown reviewer's list and a tampered list of a trusted one
    /// look the same; both are refused aloud, never counted and never silently dropped (CWE-347, CWE-636).
    pub fn add(&mut self, file: &[u8]) -> Result<(), &'static str> {
        let signed = SignedList::parse(file)?;
        let who = self
            .trust
            .reviewers
            .iter()
            .position(|r| signed.signed_by(&r.key))
            .ok_or("not_trusted_or_changed")?;
        // SECURITY: the list text is parsed only after a pinned key verified it (CWE-347).
        let new = signed.decode()?;
        match self.lists.get_mut(&who) {
            Some(old) if old.issued_at > new.issued_at => {}
            Some(old) if old.issued_at == new.issued_at => old.merge_same_time(new),
            _ => {
                self.lists.insert(who, new);
            }
        }
        Ok(())
    }

    /// Checks that enough different reviewers sent a list for both quorums to be possible.
    ///
    /// # Errors
    /// `quorum_unreachable`.
    ///
    /// Security: with fewer lists than `reject_quorum` nothing could ever be rejected, which would look like a clean
    /// result; that is a configuration error (fail closed, CWE-636).
    pub fn check_quorums(&self) -> Result<(), &'static str> {
        if self.lists.len() < self.trust.approve_quorum.max(self.trust.reject_quorum) {
            return Err("quorum_unreachable");
        }
        Ok(())
    }

    /// Trusted reviewers without a list in this run.
    pub fn missing(&self) -> usize {
        self.trust.reviewers.len() - self.lists.len()
    }

    /// The verdict for an import record's canonical bytes (rule in the module text).
    pub fn verdict(&self, record: &[u8]) -> Verdict {
        self.verdict_digest(&record_digest(record))
    }

    fn verdict_digest(&self, digest: &str) -> Verdict {
        let mut approvals = 0usize;
        let mut reasons: BTreeMap<String, usize> = BTreeMap::new();
        for l in self.lists.values() {
            match l.verdict_digest(digest) {
                Verdict::Approved => approvals += 1,
                Verdict::Rejected(why) => *reasons.entry(why).or_default() += 1,
                Verdict::NotReviewed => {}
            }
        }
        let rejections: usize = reasons.values().sum();
        // SECURITY: rejection is checked first, so a record that meets both quorums is refused (CWE-636).
        if rejections >= self.trust.reject_quorum {
            // The reason most reviewers gave; on a tie the alphabetically first, so every client prints the same.
            let why = reasons
                .into_iter()
                .max_by_key(|(why, n)| (*n, Reverse(why.clone())))
                .map(|(why, _)| why)
                .unwrap_or_default();
            return Verdict::Rejected(why);
        }
        // SECURITY: a split vote is not an approval, even when the approve quorum is met (CWE-636).
        if approvals >= self.trust.approve_quorum && approvals > rejections {
            return Verdict::Approved;
        }
        Verdict::NotReviewed
    }

    /// What `nexus-bench reviews ... --reviews-trust` prints: quorums, how many digests are approved, rejected or
    /// undecided under the rule, and each reviewer's list (`issued_at` null = no list, so a withheld or old list is
    /// visible).
    pub fn summary(&self) -> serde_json::Value {
        let digests: BTreeSet<&String> = self.lists.values().flat_map(Reviews::digests).collect();
        let (mut approved, mut rejected, mut undecided) = (0usize, 0usize, 0usize);
        for d in digests {
            match self.verdict_digest(d) {
                Verdict::Approved => approved += 1,
                Verdict::Rejected(_) => rejected += 1,
                Verdict::NotReviewed => undecided += 1,
            }
        }
        let reviewers: Vec<_> = self
            .trust
            .reviewers
            .iter()
            .enumerate()
            .map(|(i, r)| {
                let l = self.lists.get(&i);
                serde_json::json!({
                    "key": r.key_hex,
                    "name": r.name,
                    "issued_at": l.map(|l| l.issued_at),
                    "approved": l.map(|l| l.counts().0),
                    "rejected": l.map(|l| l.counts().1),
                })
            })
            .collect();
        serde_json::json!({
            "ok": true,
            "approve_quorum": self.trust.approve_quorum,
            "reject_quorum": self.trust.reject_quorum,
            "approved": approved,
            "rejected": rejected,
            "undecided": undecided,
            "reviewers": reviewers,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::review::REVIEWS_PREFIX;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn pair(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
    }

    fn key(seed: u8) -> String {
        hex::encode(pair(seed).public_key().as_ref())
    }

    fn sign_text(seed: u8, list: &str) -> Vec<u8> {
        let sig = pair(seed).sign(format!("{REVIEWS_PREFIX}{list}").as_bytes());
        serde_json::to_vec(&serde_json::json!({"list": list, "sig": hex::encode(sig.as_ref())}))
            .unwrap()
    }

    /// A signed list over records (approved) and (record, reason) pairs (rejected).
    fn list(seed: u8, at: i64, ok: &[&[u8]], bad: &[(&[u8], &str)]) -> Vec<u8> {
        let mut a: Vec<String> = ok.iter().map(|r| record_digest(r)).collect();
        a.sort();
        let r: Vec<_> = bad
            .iter()
            .map(|(r, why)| serde_json::json!({"digest": record_digest(r), "reason": why}))
            .collect();
        let v = serde_json::json!({"approved": a, "issued_at": at, "rejected": r, "v": 1});
        let text = String::from_utf8(nexus_share::canonical::canonical(&v).unwrap()).unwrap();
        sign_text(seed, &text)
    }

    fn trust_json(seeds: &[u8], approve: usize, reject: usize) -> serde_json::Value {
        let rs: Vec<_> = seeds
            .iter()
            .map(|s| serde_json::json!({"key": key(*s), "name": format!("reviewer {s}")}))
            .collect();
        serde_json::json!({"format": TRUST_FORMAT, "reviewers": rs, "approve_quorum": approve,
                           "reject_quorum": reject})
    }

    fn parse(v: &serde_json::Value) -> Result<TrustSet, &'static str> {
        TrustSet::parse(&serde_json::to_vec(v).unwrap())
    }

    fn with(seeds: &[u8], approve: usize, reject: usize, lists: &[Vec<u8>]) -> TrustedReviews {
        let mut t = TrustedReviews::new(parse(&trust_json(seeds, approve, reject)).unwrap());
        for l in lists {
            t.add(l).unwrap();
        }
        t
    }

    const R: &[u8] = b"{\"record\":1}";
    const S: &[u8] = b"{\"record\":2}";

    fn rejected(why: &str) -> Verdict {
        Verdict::Rejected(why.into())
    }

    #[test]
    fn hostile_trust_files_are_refused() {
        let good = trust_json(&[1, 2, 3], 2, 1);
        assert!(parse(&good).is_ok());
        let change = |f: &dyn Fn(&mut serde_json::Value)| {
            let mut v = good.clone();
            f(&mut v);
            parse(&v).unwrap_err()
        };
        assert_eq!(change(&|v| v["format"] = "x".into()), "bad_format");
        assert_eq!(
            change(&|v| v["reviewers"] = serde_json::json!([])),
            "no_reviewers"
        );
        assert_eq!(change(&|v| v["surprise"] = 1.into()), "bad_json");
        assert_eq!(
            change(&|v| v["reviewers"][0]["admin"] = true.into()),
            "bad_json"
        );
        // Quorums: stated, whole, at least 1, at most the number of reviewers.
        for q in ["approve_quorum", "reject_quorum"] {
            assert_eq!(change(&|v| v[q] = 0.into()), "bad_quorum");
            assert_eq!(change(&|v| v[q] = 4.into()), "quorum_unreachable");
            assert_eq!(change(&|v| v[q] = u64::MAX.into()), "quorum_unreachable");
            assert_eq!(change(&|v| v[q] = (-1).into()), "bad_json");
            assert_eq!(change(&|v| v[q] = 1.5.into()), "bad_json");
            assert_eq!(change(&|v| v[q] = "1".into()), "bad_json");
            assert_eq!(
                change(&|v| drop(v.as_object_mut().unwrap().remove(q))),
                "bad_json"
            );
        }
        // Keys: exact lowercase hex, never twice (one reviewer, one vote).
        assert_eq!(
            change(&|v| v["reviewers"][0]["key"] = "ab".into()),
            "bad_key"
        );
        assert_eq!(
            change(&|v| v["reviewers"][0]["key"] = key(1).to_uppercase().into()),
            "bad_key"
        );
        assert_eq!(
            change(&|v| v["reviewers"][1]["key"] = key(1).into()),
            "duplicate_key"
        );
        for n in ["", "a\nb", "a\u{202e}b", "\u{1b}[2J", &"n".repeat(65)] {
            assert_eq!(
                change(&|v| v["reviewers"][0]["name"] = n.into()),
                "bad_name"
            );
        }
        let many: Vec<u8> = (1..=33).collect();
        assert_eq!(
            parse(&trust_json(&many, 1, 1)).unwrap_err(),
            "too_many_reviewers"
        );
        assert!(parse(&trust_json(&many[..32], 32, 32)).is_ok());
        // A repeated JSON field must not let the last one win.
        let text = serde_json::to_string(&good).unwrap();
        let twice = text.replacen('{', "{\"reject_quorum\":3,", 1);
        assert_eq!(TrustSet::parse(twice.as_bytes()).unwrap_err(), "bad_json");
        assert_eq!(TrustSet::parse(b"").unwrap_err(), "bad_json");
        assert_eq!(
            TrustSet::parse(&vec![b' '; MAX_TRUST_FILE + 1]).unwrap_err(),
            "too_big"
        );
    }

    #[test]
    fn unknown_tampered_and_malformed_lists_are_never_counted() {
        let mut t = with(&[1, 2], 1, 1, &[]);
        // A stranger's list, valid under its own key.
        assert_eq!(
            t.add(&list(9, 5, &[R], &[])).unwrap_err(),
            "not_trusted_or_changed"
        );
        // A trusted reviewer's list with one word changed, and with another list's signature.
        let good = list(1, 5, &[], &[(R, "wrong_value")]);
        let changed = String::from_utf8(good.clone())
            .unwrap()
            .replace("wrong_value", "duplicate");
        assert_eq!(
            t.add(changed.as_bytes()).unwrap_err(),
            "not_trusted_or_changed"
        );
        let mut mixed: serde_json::Value = serde_json::from_slice(&good).unwrap();
        let other: serde_json::Value = serde_json::from_slice(&list(1, 6, &[R], &[])).unwrap();
        mixed["sig"] = other["sig"].clone();
        assert_eq!(
            t.add(&serde_json::to_vec(&mixed).unwrap()).unwrap_err(),
            "not_trusted_or_changed"
        );
        mixed["sig"] = "00".into();
        assert_eq!(
            t.add(&serde_json::to_vec(&mixed).unwrap()).unwrap_err(),
            "bad_signature"
        );
        assert_eq!(t.add(b"not json").unwrap_err(), "bad_json");
        // A signature without the domain prefix is not a review.
        let text = "{\"approved\":[],\"issued_at\":5,\"rejected\":[],\"v\":1}";
        let sig = hex::encode(pair(1).sign(text.as_bytes()).as_ref());
        let bare = serde_json::to_vec(&serde_json::json!({"list": text, "sig": sig})).unwrap();
        assert_eq!(t.add(&bare).unwrap_err(), "not_trusted_or_changed");
        // Signed by a trusted key but malformed.
        assert_eq!(
            t.add(&sign_text(1, &text.replace(":5", ": 5")))
                .unwrap_err(),
            "not_canonical"
        );
        assert_eq!(
            t.add(&sign_text(1, &text.replace(":5", ":-5")))
                .unwrap_err(),
            "bad_list"
        );
        // Nothing above left a trace.
        assert_eq!(t.missing(), 2);
        assert_eq!(t.verdict(R), Verdict::NotReviewed);
        assert_eq!(t.check_quorums().unwrap_err(), "quorum_unreachable");
    }

    #[test]
    fn one_reviewer_counts_once_and_the_newest_list_wins() {
        let old = list(1, 5, &[R], &[]);
        let newer = list(1, 7, &[S], &[(R, "bad_source")]);
        for lists in [
            [old.clone(), newer.clone(), old.clone()],
            [newer.clone(), old.clone(), newer.clone()],
        ] {
            let t = with(&[1, 2], 1, 1, &lists);
            assert_eq!(t.missing(), 1);
            assert_eq!(t.verdict(R), rejected("bad_source"));
            assert_eq!(t.verdict(S), Verdict::Approved);
        }
        // Many lists of one key never meet a quorum of two.
        let t = with(&[1, 2], 2, 1, &[old.clone(), list(1, 6, &[R], &[]), newer]);
        assert_eq!(t.check_quorums().unwrap_err(), "quorum_unreachable");
        assert_eq!(t.verdict(S), Verdict::NotReviewed);
        // A newer list without the digest takes the old decision back.
        let t = with(&[1], 1, 1, &[old, list(1, 9, &[], &[])]);
        assert_eq!(t.verdict(R), Verdict::NotReviewed);
    }

    #[test]
    fn two_lists_for_one_instant_merge_fail_closed_in_any_order() {
        let a = list(1, 5, &[R, S], &[]);
        let b = list(1, 5, &[], &[(R, "wrong_value")]);
        let c = list(1, 5, &[R], &[(S, "duplicate")]);
        let d = list(1, 5, &[], &[(R, "bad_source")]);
        let t = with(&[1], 1, 1, &[a.clone(), b.clone()]);
        assert_eq!(t.verdict(R), rejected("wrong_value"));
        // S is approved in one list and absent from the other: not an approval.
        assert_eq!(t.verdict(S), Verdict::NotReviewed);
        for l in [
            [a.clone(), b.clone(), c.clone(), d.clone()],
            [d.clone(), c.clone(), b.clone(), a.clone()],
            [c, a.clone(), d, b],
        ] {
            let t = with(&[1], 1, 1, &l);
            assert_eq!(t.verdict(R), rejected("bad_source"));
            assert_eq!(t.verdict(S), rejected("duplicate"));
        }
        // The same list twice changes nothing.
        assert_eq!(
            with(&[1], 1, 1, &[a.clone(), a]).verdict(S),
            Verdict::Approved
        );
    }

    #[test]
    fn quorum_edges_and_conflicts() {
        let yes = |s: u8| list(s, 5, &[R], &[]);
        let no = |s: u8, why: &str| list(s, 5, &[], &[(R, why)]);
        let none = |s: u8| list(s, 5, &[], &[]);
        // approve_quorum: one short, then met.
        assert_eq!(
            with(&[1, 2, 3], 2, 2, &[yes(1), none(2), none(3)]).verdict(R),
            Verdict::NotReviewed
        );
        assert_eq!(
            with(&[1, 2, 3], 2, 2, &[yes(1), yes(2), none(3)]).verdict(R),
            Verdict::Approved
        );
        // One rejection below the quorum is no veto; at the quorum it wins over any number of approvals.
        let split = [yes(1), yes(2), no(3, "other")];
        assert_eq!(with(&[1, 2, 3], 2, 2, &split).verdict(R), Verdict::Approved);
        assert_eq!(with(&[1, 2, 3], 2, 1, &split).verdict(R), rejected("other"));
        // Both quorums met: rejected. Neither rejected nor outvoted (a tie): not approved.
        let tie = [yes(1), yes(2), no(3, "other"), no(4, "other"), none(5)];
        assert_eq!(
            with(&[1, 2, 3, 4, 5], 2, 2, &tie).verdict(R),
            rejected("other")
        );
        assert_eq!(
            with(&[1, 2, 3, 4, 5], 2, 3, &tie).verdict(R),
            Verdict::NotReviewed
        );
        // The reason most reviewers gave, then the alphabetically first.
        let why = [
            no(1, "wrong_value"),
            no(2, "duplicate"),
            no(3, "wrong_value"),
        ];
        assert_eq!(
            with(&[1, 2, 3], 1, 1, &why).verdict(R),
            rejected("wrong_value")
        );
        assert_eq!(
            with(&[1, 2, 3], 1, 1, &why[..2]).verdict(R),
            rejected("duplicate")
        );
        // Fewer lists than a quorum needs is an error, exactly enough is not.
        assert!(with(&[1, 2, 3], 1, 2, &[yes(1)]).check_quorums().is_err());
        assert!(with(&[1, 2, 3], 2, 1, &[yes(1)]).check_quorums().is_err());
        assert!(with(&[1, 2, 3], 1, 2, &[yes(1), none(2)])
            .check_quorums()
            .is_ok());
    }

    #[test]
    fn one_trusted_key_with_quorum_one_equals_the_single_key_reader() {
        let f = list(1, 5, &[R], &[(S, "duplicate")]);
        let single = Reviews::verify(&f, &key(1)).unwrap();
        let t = with(&[1], 1, 1, &[f]);
        for r in [R, S, b"{}".as_slice()] {
            assert_eq!(t.verdict(r), single.verdict(r));
        }
    }

    #[test]
    fn summary_counts_the_quorum_result_and_shows_missing_reviewers() {
        let t = with(
            &[1, 2, 3],
            2,
            1,
            &[list(1, 5, &[R, S], &[]), list(2, 8, &[R], &[])],
        );
        let s = t.summary();
        assert_eq!(
            (&s["approved"], &s["rejected"], &s["undecided"]),
            (&1.into(), &0.into(), &1.into())
        );
        assert_eq!(s["reviewers"][1]["issued_at"], 8);
        assert_eq!(s["reviewers"][2]["issued_at"], serde_json::Value::Null);
        assert_eq!(s["reviewers"][0]["name"], "reviewer 1");
    }
}
