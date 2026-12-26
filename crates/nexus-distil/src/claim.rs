// =============================================================================
// File: crates/nexus-distil/src/claim.rs
// Purpose: what follows a LoRA job record (plan section 6.3, rows LTS-3 and LTS-4): a provider's claim
//          (`nexus-lora-claim-v1`), what its training did (`nexus-lora-result-v1`), the requester's own verdict
//          (`nexus-lora-verdict-v1`), and the choice of one provider among several claims. Records live in the same
//          signed chains as every other record of this crate (see `record`, `ledger`).
// Inputs / trust boundaries: records from other machines (UNTRUSTED: signatures and shape are checked by
//          `record::open`; that they belong together is checked here).
// Outputs: decisions and fixed codes. No files, no network.
// Security controls: CWE-862 / NIST AC-3 (a claim counts only from a machine the job allows), CWE-345 (a result must
//          come from the key that claimed, a verdict from the key that asked; `kept` and `accepted` must follow from
//          the signed numbers), CWE-20 / CWE-400 (shape checks, caps), NIST AU-10. The choice goes by proven history
//          first, so new keys never pass a provider with accepted work.
// Dependencies: serde, nexus-bench (time, rendezvous rank), nexus-share (Wilson bound).
// =============================================================================

//! Claims, results and verdicts of LoRA jobs.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use nexus_bench::decentral::{claim_rank, unix_secs, SKEW_SECS};
use nexus_share::vote::wilson_lower;

use crate::ledger::Ledger;
use crate::record::{answers_ok, cid_ok, code_ok, ensure, gate, loss_ok, text_ok, Answers};
use crate::record::{Body, Entry};
use crate::replay::{states, Repeated};
use crate::service::LoraJob;

/// Longest time between a claim and the moment the data must have arrived: seven days.
pub const MAX_CLAIM_SECS: i64 = 7 * 86_400;
/// Most claims one choice looks at.
pub const MAX_CLAIMS: usize = 10_000;

/// Mean loss on held-out rows without and with the adapter, in millionths of a nat.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Loss {
    pub before_micro: i64,
    pub after_micro: i64,
}

impl Loss {
    fn ok(&self) -> bool {
        loss_ok(self.before_micro) && loss_ok(self.after_micro)
    }
}

/// `nexus-lora-claim-v1`: "I will train this job if its data reaches me in time".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoraClaim {
    pub job_cid: String,
    /// CID of the provider's `nexus-lora-datakey-v1` statement the data must be sealed to.
    pub data_key: String,
    /// The provider starts only when the data is there before this moment.
    pub valid_until: String,
    /// CID of the provider's `nexus-bench-host-v1` card, when the job asks for a proven score.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_card: Option<String>,
}

impl LoraClaim {
    /// Checks every field.
    ///
    /// # Errors
    /// A short code naming the first bad field.
    pub fn check(&self) -> Result<(), String> {
        ensure(cid_ok(&self.job_cid), "bad_job_cid")?;
        ensure(cid_ok(&self.data_key), "bad_data_key")?;
        ensure(
            self.host_card.as_deref().is_none_or(cid_ok),
            "bad_host_card",
        )?;
        ensure(unix_secs(&self.valid_until).is_some(), "bad_valid_until")
    }
}

/// `nexus-lora-result-v1`: what the provider's training did. Every claimed job whose data arrived gets one, also when
/// training failed, so the requester never waits for nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoraResult {
    pub job_cid: String,
    pub claim_cid: String,
    /// Loss on the job's held-out rows; absent when training did not finish.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loss: Option<Loss>,
    pub kept: bool,
    /// `kept`, or why there is no adapter.
    pub reason: String,
    /// CID (raw) of the signed `.nxu` file; only when kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adapter_cid: Option<String>,
    /// CID (raw) of the `.nxr` replay receipt; only when kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_cid: Option<String>,
    /// The provider's word that its copies of the data are removed. Nobody else can check it.
    pub data_wiped: bool,
    pub hardware: String,
    pub wall_ms: u64,
}

impl LoraResult {
    /// Checks every field; `kept` must follow from the signed numbers.
    ///
    /// # Errors
    /// A short code naming the first problem.
    pub fn check(&self) -> Result<(), String> {
        ensure(cid_ok(&self.job_cid), "bad_job_cid")?;
        ensure(cid_ok(&self.claim_cid), "bad_claim_cid")?;
        ensure(self.loss.is_none_or(|l| l.ok()), "bad_loss")?;
        ensure(code_ok(&self.reason), "bad_reason")?;
        ensure(text_ok(&self.hardware, 200), "bad_hardware")?;
        // SECURITY: nobody can sign "kept" over numbers that fail the gate, or without numbers (CWE-345).
        ensure(!self.kept || passes(self.loss, None), "gate_not_passed")?;
        ensure(
            self.kept == (self.reason == "kept")
                && self.adapter_cid.is_some() == self.kept
                && self.receipt_cid.is_some() == self.kept,
            "bad_kept",
        )?;
        ensure(
            self.adapter_cid.as_deref().is_none_or(cid_ok),
            "bad_adapter_cid",
        )?;
        ensure(
            self.receipt_cid.as_deref().is_none_or(cid_ok),
            "bad_receipt_cid",
        )?;
        ensure(self.wall_ms < 1 << 53, "bad_wall_ms")
    }
}

/// `nexus-lora-verdict-v1`: the requester measured the adapter on rows the provider never saw.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoraVerdict {
    pub result_cid: String,
    /// Rows the requester measured on; 0 when the adapter was refused before measuring.
    pub heldout_rows: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loss: Option<Loss>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answers: Option<Answers>,
    pub accepted: bool,
    /// `accepted`, or why not.
    pub reason: String,
}

impl LoraVerdict {
    /// Checks every field; `accepted` must follow from the signed numbers.
    ///
    /// # Errors
    /// A short code naming the first problem.
    pub fn check(&self) -> Result<(), String> {
        ensure(cid_ok(&self.result_cid), "bad_result_cid")?;
        ensure(self.loss.is_none_or(|l| l.ok()), "bad_loss")?;
        ensure(answers_ok(self.answers.as_ref()), "bad_answers")?;
        ensure(code_ok(&self.reason), "bad_reason")?;
        ensure(
            self.heldout_rows < 1 << 53 && (self.heldout_rows > 0) == self.loss.is_some(),
            "bad_rows",
        )?;
        // SECURITY: credits and a provider's standing hang on this word, so it must follow from the numbers (CWE-345).
        ensure(
            !self.accepted || passes(self.loss, self.answers.as_ref()),
            "gate_not_passed",
        )?;
        ensure(self.accepted == (self.reason == "accepted"), "bad_accepted")
    }
}

/// The gate of `record::gate` on an optional loss; no numbers never pass.
pub fn passes(loss: Option<Loss>, answers: Option<&Answers>) -> bool {
    loss.is_some_and(|l| gate(l.before_micro, l.after_micro, answers))
}

/// Checks that `claim` may be answered with the data of `job` at `now` (unix seconds).
///
/// # Errors
/// `not_a_job`, `not_a_claim`, `other_job`, `claim_not_live`, and the codes of `LoraJob::may_train`.
///
/// # Security
/// Run by the requester before it seals the data, and by the provider before it trains (CWE-862).
pub fn claim_holds(job: &Entry, claim: &Entry, now: i64) -> Result<(), String> {
    let j = job_of(job)?;
    let Body::Claim(c) = &claim.body else {
        return Err("not_a_claim".into());
    };
    ensure(c.job_cid == job.cid, "other_job")?;
    // SECURITY: the claim's signer is the machine that would get the data; the signed job names who may (AC-3).
    j.may_train(&job.key, &claim.key, now)?;
    ensure(claim_live(claim, now), "claim_not_live")
}

/// Whether the data of a claim may still arrive at `now`.
pub fn claim_live(claim: &Entry, now: i64) -> bool {
    let Body::Claim(c) = &claim.body else {
        return false;
    };
    match (
        unix_secs(&claim.chain.created_at),
        unix_secs(&c.valid_until),
    ) {
        // SECURITY: a claim from the future or one that would hold a job for weeks is worth nothing (CWE-613).
        (Some(a), Some(x)) => {
            a <= now.saturating_add(SKEW_SECS) && now < x && x.saturating_sub(a) <= MAX_CLAIM_SECS
        }
        _ => false,
    }
}

/// The job inside a verified record.
///
/// # Errors
/// `not_a_job`.
pub fn job_of(e: &Entry) -> Result<&LoraJob, String> {
    match &e.body {
        Body::Job(j) => Ok(j),
        _ => Err("not_a_job".into()),
    }
}

/// Checks that a result answers this job and comes from the machine that claimed it.
///
/// # Errors
/// `not_a_job`, `not_a_claim`, `not_a_result`, `other_job`, `other_claim`, `not_named` and the other codes of
/// `LoraJob::may_train` except the expiry: a job may finish after its last moment to start.
pub fn result_fits<'a>(
    job: &Entry,
    claim: &Entry,
    result: &'a Entry,
) -> Result<&'a LoraResult, String> {
    let j = job_of(job)?;
    let Body::Claim(c) = &claim.body else {
        return Err("not_a_claim".into());
    };
    let Body::Trained(r) = &result.body else {
        return Err("not_a_result".into());
    };
    ensure(c.job_cid == job.cid && r.job_cid == job.cid, "other_job")?;
    // SECURITY: the key that promised is the key that answers; anybody else's file is not this job's result (CWE-345).
    ensure(
        r.claim_cid == claim.cid && result.key == claim.key,
        "other_claim",
    )?;
    // Who may train, judged at the moment of the claim: the job's expiry limits the start, not the end.
    let at = unix_secs(&claim.chain.created_at).ok_or("bad_created_at")?;
    j.may_train(&job.key, &claim.key, at)?;
    Ok(r)
}

/// How a provider's earlier jobs ended, as their requesters measured it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct Standing {
    pub accepted: u64,
    pub rejected: u64,
    /// Accepted at first, but a second machine got another adapter from the same training (`replay`).
    pub disputed: u64,
}

impl Standing {
    /// Wilson 95 % lower bound of the share of accepted jobs, in millionths; 0 without any job.
    pub fn bound_micro(&self) -> i64 {
        (wilson_lower(self.accepted, self.rejected) * 1e6) as i64
    }
}

/// Counts the verdicts on `provider`'s results. Only requesters in `believed` count, each for its own jobs, and one
/// verdict per result. An accepted result whose repeat disagrees counts neither for nor against the provider: nobody
/// knows which of the two machines was wrong.
///
/// # Security
/// Keys are free: without `believed` a provider could ask itself for jobs and accept them all (Sybil, CWE-345).
pub fn standing(l: &Ledger, provider: &str, believed: &BTreeSet<String>) -> Standing {
    let mut seen = BTreeSet::new();
    let mut s = Standing::default();
    let repeats = states(l, believed);
    for e in l.counted() {
        let Body::Verdict(v) = &e.body else { continue };
        if !believed.contains(&e.key) || e.key == provider {
            continue;
        }
        // A provider sends one requester its records about that requester's job, not its whole chain, so a gap is normal
        // here. A provider that contradicted itself is not `held` and has no standing at all.
        let Some(result) = l.held(&v.result_cid) else {
            continue;
        };
        let Body::Trained(r) = &result.body else {
            continue;
        };
        // The verdict must come from the one who asked for the job.
        let asked = l.held(&r.job_cid).is_some_and(|j| j.key == e.key);
        if result.key == provider && asked && seen.insert(&v.result_cid) {
            match (v.accepted, repeats.get(v.result_cid.as_str())) {
                (false, _) => s.rejected += 1,
                (true, Some(Repeated::Disputed)) => s.disputed += 1,
                (true, _) => s.accepted += 1,
            }
        }
    }
    s
}

/// The provider a requester should give its data to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Pick {
    pub claim_cid: String,
    pub provider: String,
    pub standing: Standing,
    /// Claims that also held.
    pub others: usize,
}

/// Picks one of `claims` for `job` at `now`: the provider whose earlier jobs were accepted most reliably.
///
/// Order: Wilson bound of the accepted share, then fewer rejected or disputed results (a new provider goes before one
/// that only ever failed), then the rendezvous rank of `nexus-bench`, which follows from the job's id and the key, so every reader gets
/// the same answer. `proven` are the keys that showed the score a job asks for (`nexus_bench::host::check_host`); it is
/// only read when the job asks for one. `admitted` limits an open job to keys the requester lets in.
///
/// # Errors
/// `not_a_job`, `too_many_claims`, `no_claim_holds`.
///
/// # Security
/// Among providers without any history the rank decides, and somebody can make keys until one ranks first (Sybil). The
/// defences are the order (history first), `admitted`, and the job's own rule that a stranger only gets public data.
#[allow(clippy::too_many_arguments)] // every list is a separate decision of the requester
pub fn pick_claim(
    job: &Entry,
    claims: &[Entry],
    ledger: &Ledger,
    believed: &BTreeSet<String>,
    proven: &BTreeSet<String>,
    admitted: Option<&BTreeSet<String>>,
    now: i64,
) -> Result<Pick, String> {
    let needs_score = job_of(job)?.needs.min_score.is_some();
    ensure(claims.len() <= MAX_CLAIMS, "too_many_claims")?;
    let mut good: Vec<(&Entry, Standing)> = claims
        .iter()
        .filter(|c| claim_holds(job, c, now).is_ok())
        // SECURITY: a job that asks for a score never goes to a machine that did not show it (CWE-636).
        .filter(|c| !needs_score || proven.contains(&c.key))
        .filter(|c| admitted.is_none_or(|a| a.contains(&c.key)))
        .map(|c| (c, standing(ledger, &c.key, believed)))
        .collect();
    good.sort_by_cached_key(|(c, s)| {
        (
            -s.bound_micro(),
            s.rejected + s.disputed,
            claim_rank(&job.cid, 0, "primary", &c.key),
            c.cid.clone(),
        )
    });
    let providers: BTreeSet<&str> = good.iter().map(|(c, _)| c.key.as_str()).collect();
    let (first, s) = good.first().ok_or("no_claim_holds")?;
    Ok(Pick {
        claim_cid: first.cid.clone(),
        provider: first.key.clone(),
        standing: *s,
        others: providers.len() - 1,
    })
}

/// Splits training data into the rows to train on and the last `heldout` rows, which only judge the result. Blank lines
/// do not count as rows. The first part keeps its bytes exactly, so its SHA-256 can be computed again by anyone who has
/// the job's data.
///
/// # Errors
/// `rows_differ` when the text does not hold `rows` rows, `no_heldout_rows`, `no_training_rows`.
pub fn split_rows(text: &str, rows: u64, heldout: u64) -> Result<(&str, &str), String> {
    let starts: Vec<usize> = text
        .split_inclusive('\n')
        .scan(0usize, |at, line| {
            let start = *at;
            *at += line.len();
            Some((start, line))
        })
        .filter(|(_, line)| !line.trim().is_empty())
        .map(|(start, _)| start)
        .collect();
    // SECURITY: the signed job says how many rows there are; other data is not this job's data (CWE-345).
    ensure(starts.len() as u64 == rows, "rows_differ")?;
    ensure(heldout > 0, "no_heldout_rows")?;
    ensure(heldout < rows, "no_training_rows")?;
    // In range: 0 < heldout < rows = starts.len().
    Ok(text.split_at(starts[starts.len() - heldout as usize]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::Added;
    use crate::record::tests::link;
    use crate::record::{open, seal, Link};
    use crate::select::tests::{cid, key};
    use crate::service::{tests::job, DataClass, Placement, ScoreNeed};
    use nexus_pq_sign::hybrid::Policy;
    use ring::signature::KeyPair;

    const NOW: &str = "2026-12-22T12:00:00Z";

    fn now() -> i64 {
        unix_secs(NOW).unwrap()
    }

    fn hex_key(k: u8) -> String {
        hex::encode(key(k).public_key().as_ref())
    }

    fn signed(body: Body, l: Link, k: u8) -> Entry {
        open(&seal(&body, l, &key(k), None).unwrap(), Policy::default()).unwrap()
    }

    fn claim(job: &Entry) -> LoraClaim {
        LoraClaim {
            job_cid: job.cid.clone(),
            data_key: cid("data key"),
            valid_until: "2026-12-22T20:00:00Z".into(),
            host_card: None,
        }
    }

    fn trained(job: &Entry, claim: &Entry) -> LoraResult {
        LoraResult {
            job_cid: job.cid.clone(),
            claim_cid: claim.cid.clone(),
            loss: Some(Loss {
                before_micro: 2_000_000,
                after_micro: 1_500_000,
            }),
            kept: true,
            reason: "kept".into(),
            adapter_cid: Some(cid("adapter")),
            receipt_cid: Some(cid("receipt")),
            data_wiped: true,
            hardware: "test cpu".into(),
            wall_ms: 1000,
        }
    }

    fn verdict(result: &Entry, accepted: bool) -> LoraVerdict {
        LoraVerdict {
            result_cid: result.cid.clone(),
            heldout_rows: 40,
            loss: Some(Loss {
                before_micro: 2_000_000,
                after_micro: if accepted { 1_500_000 } else { 1_999_999 },
            }),
            answers: None,
            accepted,
            reason: if accepted {
                "accepted"
            } else {
                "loss_gain_too_small"
            }
            .into(),
        }
    }

    /// An open job of key 9.
    fn asked() -> Entry {
        signed(
            Body::Job(job(DataClass::Public, Placement::Open)),
            link(0, None),
            9,
        )
    }

    #[test]
    fn a_result_or_verdict_cannot_contradict_its_numbers() {
        let j = asked();
        let c = signed(Body::Claim(claim(&j)), link(0, None), 1);
        let good = trained(&j, &c);
        good.check().unwrap();
        let bad: [(&str, fn(&mut LoraResult)); 8] = [
            ("gate_not_passed", |r| r.loss = None),
            ("gate_not_passed", |r| {
                r.loss = Some(Loss {
                    before_micro: 1_000_000,
                    after_micro: 990_001,
                })
            }),
            ("bad_kept", |r| r.adapter_cid = None),
            ("bad_kept", |r| r.receipt_cid = None),
            ("bad_kept", |r| r.reason = "fine".into()),
            ("bad_kept", |r| r.kept = false),
            ("bad_reason", |r| r.reason = "kept\n".into()),
            ("bad_hardware", |r| r.hardware = "a\u{1b}[2J".into()),
        ];
        for (code, edit) in bad {
            let mut r = good.clone();
            edit(&mut r);
            assert_eq!(r.check().unwrap_err(), code);
        }
        let r = signed(Body::Trained(good), link(1, Some(c.cid.clone())), 1);
        let good = verdict(&r, true);
        good.check().unwrap();
        verdict(&r, false).check().unwrap();
        let bad: [(&str, fn(&mut LoraVerdict)); 5] = [
            ("gate_not_passed", |v| {
                v.loss.as_mut().unwrap().after_micro = 1_999_999
            }),
            ("bad_rows", |v| v.loss = None),
            ("bad_rows", |v| v.heldout_rows = 0),
            ("bad_accepted", |v| v.accepted = false),
            // SECURITY: lost answers beyond chance cannot be signed away.
            ("gate_not_passed", |v| {
                v.answers = Some(Answers {
                    n: 20,
                    before: 12,
                    after: 8,
                    wins: Some(0),
                    losses: Some(4),
                })
            }),
        ];
        for (code, edit) in bad {
            let mut v = good.clone();
            edit(&mut v);
            assert_eq!(v.check().unwrap_err(), code);
        }
    }

    #[test]
    fn only_a_live_claim_of_an_allowed_machine_holds() {
        let j = asked();
        let good = signed(Body::Claim(claim(&j)), link(0, None), 1);
        claim_holds(&j, &good, now()).unwrap();
        let late = unix_secs("2026-12-22T20:00:00Z").unwrap();
        assert_eq!(claim_holds(&j, &good, late).unwrap_err(), "claim_not_live");
        // A claim that would block a job for more than a week.
        let long = LoraClaim {
            valid_until: "2027-01-22T20:00:00Z".into(),
            ..claim(&j)
        };
        let long = signed(Body::Claim(long), link(0, None), 1);
        assert_eq!(claim_holds(&j, &long, now()).unwrap_err(), "claim_not_live");
        // Another job, and a record that is no claim.
        let mut other = claim(&j);
        other.job_cid = cid("other");
        let other = signed(Body::Claim(other), link(0, None), 1);
        assert_eq!(claim_holds(&j, &other, now()).unwrap_err(), "other_job");
        assert_eq!(claim_holds(&j, &j, now()).unwrap_err(), "not_a_claim");
        assert_eq!(claim_holds(&good, &good, now()).unwrap_err(), "not_a_job");
        // A trusted job takes no claim of a machine it does not name.
        let mut t = job(DataClass::Trusted, Placement::Trusted);
        t.providers = vec![hex_key(1)];
        let t = signed(Body::Job(t), link(0, None), 9);
        let named = signed(Body::Claim(claim(&t)), link(0, None), 1);
        claim_holds(&t, &named, now()).unwrap();
        let stranger = signed(Body::Claim(claim(&t)), link(0, None), 2);
        assert_eq!(claim_holds(&t, &stranger, now()).unwrap_err(), "not_named");
    }

    #[test]
    fn a_result_must_come_from_the_machine_that_claimed() {
        let j = asked();
        let c = signed(Body::Claim(claim(&j)), link(0, None), 1);
        let r = trained(&j, &c);
        let own = signed(Body::Trained(r.clone()), link(1, Some(c.cid.clone())), 1);
        result_fits(&j, &c, &own).unwrap();
        // SECURITY: somebody else signs the same words.
        let thief = signed(Body::Trained(r.clone()), link(0, None), 2);
        assert_eq!(result_fits(&j, &c, &thief).unwrap_err(), "other_claim");
        let c2 = signed(Body::Claim(claim(&j)), link(0, None), 2);
        assert_eq!(result_fits(&j, &c2, &own).unwrap_err(), "other_claim");
        let mut other = r;
        other.job_cid = cid("other");
        let other = signed(Body::Trained(other), link(1, Some(c.cid.clone())), 1);
        assert_eq!(result_fits(&j, &c, &other).unwrap_err(), "other_job");
        assert_eq!(result_fits(&j, &c, &j).unwrap_err(), "not_a_result");
    }

    /// Adds to `l` one job of key 9 that provider `k` trained and key 9 judged. `n` tells jobs apart, `at` holds the
    /// chain heads by key.
    fn history(
        l: &mut Ledger,
        at: &mut std::collections::BTreeMap<u8, (u64, Option<String>)>,
        k: u8,
        n: u64,
        accepted: bool,
    ) {
        let mut put = |body: Body, k: u8| -> Entry {
            let h = at.entry(k).or_default();
            let e = signed(body, link(h.0, h.1.clone()), k);
            *h = (h.0 + 1, Some(e.cid.clone()));
            assert_eq!(l.add(e.clone()).unwrap(), Added::New);
            e
        };
        let mut j = job(DataClass::Public, Placement::Open);
        j.data.bytes = 10_000 + n;
        let j = put(Body::Job(j), 9);
        let c = put(Body::Claim(claim(&j)), k);
        let r = put(Body::Trained(trained(&j, &c)), k);
        put(Body::Verdict(verdict(&r, accepted)), 9);
    }

    #[test]
    fn the_provider_with_the_best_record_gets_the_job() {
        let (mut l, mut at) = (Ledger::default(), Default::default());
        for n in 0..6 {
            history(&mut l, &mut at, 1, n, true);
        }
        for n in 6..9 {
            history(&mut l, &mut at, 2, n, n > 6);
        }
        history(&mut l, &mut at, 3, 9, false);
        let me = BTreeSet::from([hex_key(9)]);
        let s = standing(&l, &hex_key(1), &me);
        assert_eq!((s.accepted, s.rejected), (6, 0));
        let s2 = standing(&l, &hex_key(2), &me);
        assert_eq!((s2.accepted, s2.rejected), (2, 1));
        assert!(s.bound_micro() > s2.bound_micro() && s2.bound_micro() > 0);
        // SECURITY: verdicts of keys the reader does not believe count nothing (Sybil).
        assert_eq!(
            standing(&l, &hex_key(1), &BTreeSet::new()),
            Standing::default()
        );

        let j = asked();
        let claims: Vec<Entry> = (1..=5)
            .map(|k| signed(Body::Claim(claim(&j)), link(0, None), k))
            .collect();
        let none = BTreeSet::new();
        let pick = |c: &[Entry], admitted: Option<&BTreeSet<String>>| {
            pick_claim(&j, c, &l, &me, &none, admitted, now())
        };
        let p = pick(&claims, None).unwrap();
        assert_eq!((p.provider, p.others), (hex_key(1), 4));
        assert_eq!(pick(&claims[1..], None).unwrap().provider, hex_key(2));
        // Newcomers (4, 5) go before the provider that only failed (3), in an order everybody can recompute.
        let p = pick(&claims[2..], None).unwrap();
        assert_ne!(p.provider, hex_key(3));
        let mut turned = claims[2..].to_vec();
        turned.reverse();
        assert_eq!(pick(&turned, None).unwrap(), p);
        // Only admitted keys, when the requester has a list.
        let only = BTreeSet::from([hex_key(3)]);
        assert_eq!(pick(&claims, Some(&only)).unwrap().provider, hex_key(3));
        assert_eq!(pick(&claims, Some(&none)).unwrap_err(), "no_claim_holds");
        assert_eq!(pick(&[], None).unwrap_err(), "no_claim_holds");
    }

    #[test]
    fn a_job_with_a_score_only_goes_to_a_machine_that_showed_it() {
        let mut j = job(DataClass::Public, Placement::Open);
        j.needs.min_score = Some(ScoreNeed {
            benchmark: "gsm8k".into(),
            limit_micro: 400_000,
            min_items: 100,
            max_age_days: 30,
            confirmed_by: 1,
        });
        let j = signed(Body::Job(j), link(0, None), 9);
        let claims: Vec<Entry> = (1..=2)
            .map(|k| signed(Body::Claim(claim(&j)), link(0, None), k))
            .collect();
        let none = BTreeSet::new();
        let pick = |proven: &BTreeSet<String>| {
            pick_claim(&j, &claims, &Ledger::default(), &none, proven, None, now())
        };
        assert_eq!(pick(&none).unwrap_err(), "no_claim_holds");
        assert_eq!(
            pick(&BTreeSet::from([hex_key(2)])).unwrap().provider,
            hex_key(2)
        );
    }

    #[test]
    fn the_last_rows_are_held_out_and_the_first_keep_their_bytes() {
        let text = "a\r\n\n b\nc\n  \nd";
        assert_eq!(split_rows(text, 4, 1).unwrap(), ("a\r\n\n b\nc\n  \n", "d"));
        assert_eq!(split_rows(text, 4, 3).unwrap(), ("a\r\n\n", " b\nc\n  \nd"));
        assert_eq!(split_rows(text, 5, 1).unwrap_err(), "rows_differ");
        assert_eq!(split_rows(text, 4, 0).unwrap_err(), "no_heldout_rows");
        assert_eq!(split_rows(text, 4, 4).unwrap_err(), "no_training_rows");
        assert_eq!(split_rows("", 0, 1).unwrap_err(), "no_training_rows");
    }
}
