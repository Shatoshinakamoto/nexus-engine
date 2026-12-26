// =============================================================================
// File: crates/nexus-bench/src/tally.rs
// Purpose: local verdicts and each peer's own reputation tally for decentralized benchmarking (plan section 8.7,
//          row NBS-33). No server hands out verdicts or strikes: every peer computes them from the same public,
//          signed records (jobs, claims, part records, results), so no node decides alone.
// Security controls: CWE-345 (a re-run counts only from a key the peer admits, never from the result's producer
//          or the job's submitter; one key has one vote per result; a rejection or a strike needs at least two
//          admitted keys whose runs match), CWE-347 / NIST SI-7 (a `verify` vote needs a winning signed draw for
//          exactly that result; every input record was signature-checked by its `verify_*` function), CWE-20 /
//          CWE-400 (record counts and votes per result are capped, time windows are bounded, arithmetic is
//          checked or saturating).
// Inputs / trust boundaries: verified records from untrusted peers and relays; the caller's own admitted keys and
//          tolerance. Outputs: one finding per result and one standing per key, in a fixed order. No I/O.
// Dependencies: only this crate (decentral.rs rules `draw_wins` and `agree`, host.rs `HostResult`, parts.rs `Index`).
// =============================================================================

//! Local verdicts and reputation tally (NBS-33).
//!
//! **Votes.** A vote on a result `P` is a re-run by another key for a known job whose model and benchmark `P` has:
//! the same model, benchmark, benchmark version, item set and settings with the same number of item scores. Two
//! records can say that a result is such a re-run:
//!
//! - a part record (`nexus-bench-part-v1`, NBS-36) with role `verify` or `tiebreak` whose `checks` names `P`. In a
//!   job of several shards `P` must have its own primary part record for the same shard. The re-run can't be older
//!   than `P`. Looked at first, because it names the shard and is kept as long as the result.
//! - a claim with one of these roles that names `P`, for a one-shard job; the key's result must have been made inside
//!   the claim's time. A claim can't tell the shards of a larger job apart, so it is no vote there.
//!
//! Clocks may differ by 5 minutes. A `verify` vote needs a winning draw at the job's `verify_permille`. The vote is
//! "for" when the item scores agree (same rule as [`agree`]) and "against" otherwise. A key votes once per result:
//! its earliest usable record of the first kind, else of the second. Tiebreak votes count only when a verify re-run
//! disagreed.
//!
//! **Verdict** (the gateway's rule of NBS-18, for any number of re-runs). `P`'s side is the re-runs that agree
//! with it, plus `P` itself when its producer is an admitted key. The challenger is the largest group of
//! disagreeing re-runs that all agree with one of them, its centre.
//!
//! - `unchecked`: no verify re-run counted.
//! - `confirmed`: no re-run disagrees, or `P`'s side is larger than all disagreeing re-runs together.
//! - `rejected`: the challenger has at least two runs and is larger than `P`'s side. The centre's record
//!   replaces `P`.
//! - `disputed`: anything else, for example re-runs that disagree with `P` and with each other. Nobody is struck.
//!
//! **Strikes.** After `confirmed` or `rejected` one group stands (`P`'s side, or the challenger). A run outside
//! it is struck when at least two runs of that group disagree with it and more of them disagree than agree. So
//! nobody is struck, and nothing is rejected, by one key alone.
//!
//! Every peer derives this from the records it holds and its own admitted list, like votes in the community
//! sharing hub. Two admitted keys that collude can still get a third struck: admit keys with care.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::decentral::{
    agree, draw_wins, unix_secs, ClaimRecord, JobRecord, PartRecord, Verified, SKEW_SECS,
};
use crate::host::HostResult;
use crate::parts::Index;

/// Most records of each kind looked at; more is refused, so a flood can't make a peer spend unbounded time.
pub const MAX_RECORDS: usize = 100_000;
/// Most verify re-runs, and most tiebreak re-runs, counted for one result (the earliest claims). Comparing the
/// re-runs with each other costs the square of this number, so it is bounded (CWE-400).
pub const MAX_VOTES: usize = 32;
/// Default share of items that must be equal for two runs to agree, in permille (same as the gateway, NBS-18).
pub const DEFAULT_TOLERANCE: u32 = 950;

/// The caller's own choices.
#[derive(Debug, Clone, Copy)]
pub struct TallyRules<'a> {
    /// Keys whose re-runs count as votes, and whose own results count as a voice for themselves. `None` counts
    /// every key, which is only safe in a closed test: fresh keys are free, so on an open network pass the keys
    /// you trust (CWE-345).
    pub admitted: Option<&'a [String]>,
    /// Items that must be equal, in permille (0..=1000).
    pub tol_permille: u32,
}

/// What this peer concludes about one result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Nobody admitted re-ran it as a verifier.
    Unchecked,
    /// Re-runs agree with it, and its side outnumbers the re-runs that disagree.
    Confirmed,
    /// At least two re-runs that agree with each other outnumber its side.
    Rejected,
    /// Re-runs disagree and neither side has the numbers: another tiebreak re-run is needed.
    Disputed,
}

/// One result with its votes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub result_cid: String,
    pub producer: String,
    pub model_cid: String,
    pub benchmark: String,
    pub verdict: Verdict,
    /// Keys whose re-run agrees, sorted.
    pub votes_for: Vec<String>,
    /// Keys whose re-run disagrees, sorted.
    pub votes_against: Vec<String>,
    /// Keys struck by this finding, sorted.
    pub strikes: Vec<String>,
    /// When rejected: the re-run record that stands instead (the challenger's centre).
    pub replaced_by: Option<String>,
}

/// One key's record as this peer sees it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Standing {
    /// Own results that were confirmed, rejected, disputed, or never checked.
    pub confirmed: u32,
    pub rejected: u32,
    pub disputed: u32,
    pub unchecked: u32,
    /// Re-runs of other keys' results that ended in the group that stands.
    pub checks: u32,
    /// Own results and re-runs that at least two matching runs of the standing group contradict.
    pub strikes: u32,
}

/// The whole tally.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Tally {
    /// Sorted by result CID. Results that only served as re-runs are not listed.
    pub findings: Vec<Finding>,
    /// Sorted by key.
    pub keys: BTreeMap<String, Standing>,
    /// Re-run claims that could not be used (unknown or sharded job, wrong model, no draw, not admitted, no
    /// comparable result in the claim's time, the key voted already, or more than [`MAX_VOTES`] for one result).
    pub unused_claims: usize,
    /// Part records that could not be used: they don't fit their job or result (see [`Index`]), or they are a re-run
    /// that can't vote, for the same reasons as a claim.
    pub unused_parts: usize,
}

impl Tally {
    /// CIDs of the results that this tally rejects.
    pub fn rejected(&self) -> BTreeSet<&str> {
        self.findings
            .iter()
            .filter(|f| f.verdict == Verdict::Rejected)
            .map(|f| f.result_cid.as_str())
            .collect()
    }
}

struct Vote<'a> {
    key: &'a str,
    tiebreak: bool,
    /// Agrees with the result under check.
    agrees: bool,
    rerun: &'a HostResult,
}

fn items(r: &HostResult) -> &[i64] {
    &r.result.record.item_scores_micro
}

/// Whether `q` is a run of the same items of the same test as `p`, with the same settings. Another number of items or
/// another seed is another selection.
///
/// Security: a run with other settings may honestly score other items right, so it is no evidence against `p`
/// (CWE-345). `p` then stays unchecked instead of being rejected.
fn same_test(p: &HostResult, q: &HostResult) -> bool {
    let (p, q) = (&p.result.record, &q.result.record);
    q.model_cid == p.model_cid
        && q.benchmark == p.benchmark
        && q.benchmark_version == p.benchmark_version
        && q.data_sha256 == p.data_sha256
        && q.config == p.config
        && q.item_scores_micro.len() == p.item_scores_micro.len()
}

/// The votes counted so far.
struct Votes<'a> {
    rules: TallyRules<'a>,
    by_target: BTreeMap<&'a str, Vec<Vote<'a>>>,
    voted: BTreeSet<(&'a str, &'a str)>,
    per_role: BTreeMap<(&'a str, bool), usize>,
    /// Results that are somebody's re-run.
    reruns: BTreeSet<&'a str>,
}

impl<'a> Votes<'a> {
    /// Whether `key` may still vote on `target` with this role and draw.
    fn open(
        &self,
        job: &Verified<JobRecord>,
        target: &'a HostResult,
        key: &'a str,
        role: &str,
        ticket: Option<&str>,
    ) -> bool {
        let p = &target.result.record;
        let admitted = self
            .rules
            .admitted
            .is_none_or(|a| a.iter().any(|k| k == key));
        // SECURITY: the producer and the submitter never check their own work, and only admitted keys count; a
        // result without item scores can't be compared at all (CWE-345).
        if key == target.result.producer_key
            || key == job.key
            || !admitted
            || p.model_cid != job.record.model_cid
            || p.benchmark != job.record.benchmark
            || p.item_scores_micro.is_empty()
        {
            return false;
        }
        // SECURITY: a verify vote needs this key's winning draw for exactly this result (CWE-347).
        if role == "verify"
            && !ticket.is_some_and(|t| draw_wins(key, &target.cid, t, job.record.verify_permille))
        {
            return false;
        }
        let cid = target.cid.as_str();
        // SECURITY: one key, one vote: the earlier record stands. Bounded work per result: the earliest records of
        // each kind are the ones used (CWE-400).
        !self.voted.contains(&(cid, key))
            && self
                .per_role
                .get(&(cid, role == "tiebreak"))
                .is_none_or(|n| *n < MAX_VOTES)
    }

    /// Counts the vote. The caller has asked [`Votes::open`] and [`same_test`].
    fn add(&mut self, target: &'a HostResult, key: &'a str, role: &str, rerun: &'a HostResult) {
        let (cid, tiebreak) = (target.cid.as_str(), role == "tiebreak");
        self.voted.insert((cid, key));
        *self.per_role.entry((cid, tiebreak)).or_default() += 1;
        self.reruns.insert(rerun.cid.as_str());
        self.by_target.entry(cid).or_default().push(Vote {
            key,
            tiebreak,
            agrees: agree(items(target), items(rerun), self.rules.tol_permille),
            rerun,
        });
    }
}

/// Computes verdicts and standings from verified records.
///
/// # Errors
/// `too_many_records` above [`MAX_RECORDS`] of any kind, `bad_tolerance` above 1000.
///
/// # Security
/// Pure and deterministic: peers with the same records and rules get the same answer. Records must come from the
/// crate's `verify_*` functions; this function trusts their signatures and re-checks only what links them.
pub fn tally(
    jobs: &[Verified<JobRecord>],
    claims: &[Verified<ClaimRecord>],
    parts: &[Verified<PartRecord>],
    results: &[HostResult],
    rules: &TallyRules<'_>,
) -> Result<Tally, &'static str> {
    if claims.len() > MAX_RECORDS {
        return Err("too_many_records");
    }
    if rules.tol_permille > 1000 {
        return Err("bad_tolerance");
    }
    let tol = rules.tol_permille;
    let index = Index::build(jobs, parts, results)?;
    let mut votes = Votes {
        rules: *rules,
        by_target: BTreeMap::new(),
        voted: BTreeSet::new(),
        per_role: BTreeMap::new(),
        reruns: BTreeSet::new(),
    };
    let unused_parts = index.unused + part_votes(&index, &mut votes);
    let unused_claims = claim_votes(&index, claims, results, &mut votes);
    let admits = |k: &String| rules.admitted.is_none_or(|a| a.contains(k));

    let mut findings = Vec::new();
    let mut keys: BTreeMap<String, Standing> = BTreeMap::new();
    for (cid, r) in &index.results {
        let vs = votes
            .by_target
            .get(cid)
            .map(Vec::as_slice)
            .unwrap_or_default();
        if vs.is_empty() && votes.reruns.contains(cid) {
            continue; // a re-run is evidence about another result, not a result waiting for a check
        }
        let verify_against = vs.iter().any(|v| !v.tiebreak && !v.agrees);
        let has_verify = vs.iter().any(|v| !v.tiebreak);
        // Tiebreak votes join only when a verify re-run disagreed: without a dispute there is nothing to break.
        let (sup, obj): (Vec<&Vote<'_>>, Vec<&Vote<'_>>) = vs
            .iter()
            .filter(|v| !v.tiebreak || verify_against)
            .partition(|v| v.agrees);
        let producer = r.result.producer_key.clone();
        // SECURITY: the producer's own run is a voice for its result only when the peer admits that key. A
        // fresh key is free, so otherwise one admitted helper could outvote an honest verifier (CWE-345).
        let producer_counts = admits(&producer);
        let side = sup.len() + usize::from(producer_counts);
        // The challenger: the largest group of objectors whose re-runs agree with one of them (its centre).
        // Ties go to the centre with the lower record CID, so every peer picks the same one.
        let mut centre: Option<usize> = None;
        let mut group: Vec<usize> = Vec::new();
        for (i, a) in obj.iter().enumerate() {
            let g: Vec<usize> = (0..obj.len())
                .filter(|&k| k == i || agree(items(a.rerun), items(obj[k].rerun), tol))
                .collect();
            let better = centre.is_none_or(|c| {
                g.len() > group.len() || (g.len() == group.len() && a.rerun.cid < obj[c].rerun.cid)
            });
            if better {
                centre = Some(i);
                group = g;
            }
        }
        let verdict = if !has_verify {
            Verdict::Unchecked
        } else if obj.is_empty() || side > obj.len() {
            Verdict::Confirmed
        } else if group.len() >= 2 && group.len() > side {
            // SECURITY: one key alone can never get a result rejected: it takes two re-runs that agree with
            // each other, not just two that disagree with the result (CWE-345).
            Verdict::Rejected
        } else {
            Verdict::Disputed
        };
        // The group that stands (its item scores), the runs outside it, and the re-runners to credit.
        let mut standing: Vec<&[i64]> = Vec::new();
        let mut outside: Vec<(&str, &[i64])> = Vec::new();
        let mut winners: Vec<&str> = Vec::new();
        let mut replaced_by = None;
        let own = keys.entry(producer.clone()).or_default();
        match verdict {
            Verdict::Unchecked => own.unchecked += 1,
            Verdict::Disputed => own.disputed += 1,
            Verdict::Confirmed => {
                own.confirmed += 1;
                if producer_counts {
                    standing.push(items(r));
                }
                standing.extend(sup.iter().map(|v| items(v.rerun)));
                outside.extend(obj.iter().map(|v| (v.key, items(v.rerun))));
                winners.extend(sup.iter().map(|v| v.key));
            }
            Verdict::Rejected => {
                own.rejected += 1;
                standing.extend(group.iter().map(|&k| items(obj[k].rerun)));
                outside.push((producer.as_str(), items(r)));
                outside.extend(sup.iter().map(|v| (v.key, items(v.rerun))));
                outside.extend(
                    (0..obj.len())
                        .filter(|k| !group.contains(k))
                        .map(|k| (obj[k].key, items(obj[k].rerun))),
                );
                winners.extend(group.iter().map(|&k| obj[k].key));
                replaced_by = centre.map(|c| obj[c].rerun.cid.clone());
            }
        }
        // SECURITY: a strike needs two runs of the standing group against the run, and more of them against it
        // than with it, so a run inside the tolerance of most of the group is left alone (CWE-345).
        let mut strikes: Vec<String> = outside
            .iter()
            .filter(|(_, it)| {
                let against = standing.iter().filter(|s| !agree(s, it, tol)).count();
                against >= 2 && against * 2 > standing.len()
            })
            .map(|(k, _)| (*k).to_string())
            .collect();
        strikes.sort();
        for k in winners {
            keys.entry(k.to_string()).or_default().checks += 1;
        }
        for k in &strikes {
            keys.entry(k.clone()).or_default().strikes += 1;
        }
        let sorted = |v: &[&Vote<'_>]| {
            let mut out: Vec<String> = v.iter().map(|x| x.key.to_string()).collect();
            out.sort();
            out
        };
        findings.push(Finding {
            result_cid: (*cid).to_string(),
            producer,
            model_cid: r.result.record.model_cid.clone(),
            benchmark: r.result.record.benchmark.clone(),
            verdict,
            votes_for: sorted(&sup),
            votes_against: sorted(&obj),
            strikes,
            replaced_by,
        });
    }
    Ok(Tally {
        findings,
        keys,
        unused_claims,
        unused_parts,
    })
}

/// Counts the re-runs filed in part records, earliest first. Returns how many could not be used.
fn part_votes<'a>(index: &Index<'a>, votes: &mut Votes<'a>) -> usize {
    let mut filed: Vec<&'a Verified<PartRecord>> = index
        .statements()
        .filter(|p| p.record.checks.is_some())
        .collect();
    // Times are one fixed text form (`time_ok`), so text order is time order.
    filed.sort_by(|a, b| (&a.record.created_at, &a.cid).cmp(&(&b.record.created_at, &b.cid)));
    let mut unused = 0usize;
    for s in filed {
        let r = &s.record;
        let vote = (|| {
            let job = index.jobs.get(r.job_cid.as_str())?;
            let target = *index.results.get(r.checks.as_deref()?)?;
            let rerun = *index.results.get(r.result_cid.as_str())?;
            // SECURITY: in a job of several shards both producers must say that this is the shard they ran, or an
            // honest run of another shard could be used against the result (CWE-345).
            if job.record.shards != 1 {
                let t = index.statement(&r.job_cid, &target.cid)?;
                if t.record.role != "primary" || t.record.shard != r.shard {
                    return None;
                }
            }
            // SECURITY: a check can't be older than what it checks (CWE-345).
            let (made, checked) = (
                unix_secs(&rerun.result.record.created_at)?,
                unix_secs(&target.result.record.created_at)?,
            );
            if made.saturating_add(SKEW_SECS) < checked || !same_test(target, rerun) {
                return None;
            }
            votes
                .open(job, target, &s.key, &r.role, r.ticket.as_deref())
                .then_some((target, rerun))
        })();
        match vote {
            Some((target, rerun)) => votes.add(target, &s.key, &r.role, rerun),
            None => unused += 1,
        }
    }
    unused
}

/// Counts the re-runs of one-shard jobs that were claimed and then made in the claim's time, earliest claim first.
/// Returns how many claims could not be used.
fn claim_votes<'a>(
    index: &Index<'a>,
    claims: &'a [Verified<ClaimRecord>],
    results: &'a [HostResult],
    votes: &mut Votes<'a>,
) -> usize {
    // Results per producer, earliest first, so "the earliest fitting result" is one scan.
    let mut by_producer: BTreeMap<&str, Vec<(i64, &HostResult)>> = BTreeMap::new();
    for r in results {
        if let Some(t) = unix_secs(&r.result.record.created_at) {
            by_producer
                .entry(r.result.producer_key.as_str())
                .or_default()
                .push((t, r));
        }
    }
    for v in by_producer.values_mut() {
        v.sort_by(|a, b| (a.0, &a.1.cid).cmp(&(b.0, &b.1.cid)));
    }
    // Re-run claims, earliest first: a key's first usable claim for a result is its vote.
    let mut reruns: Vec<(i64, &Verified<ClaimRecord>)> = claims
        .iter()
        .filter(|c| c.record.role != "primary")
        .filter_map(|c| unix_secs(&c.record.claimed_at).map(|t| (t, c)))
        .collect();
    reruns.sort_by(|a, b| (a.0, &a.1.cid).cmp(&(b.0, &b.1.cid)));
    let mut unused = 0usize;
    for (start, c) in reruns {
        let r = &c.record;
        let vote = (|| {
            let target = *index.results.get(r.result_cid.as_deref()?)?;
            let job = index.jobs.get(r.job_cid.as_str())?;
            // SECURITY: the claim's signer is the re-runner: no voting in another key's name (CWE-345). A claim
            // does not say which of several shards the key's result is, so only a part record can do that.
            if c.key != r.node_key || job.record.shards != 1 {
                return None;
            }
            // SECURITY: a claim that names a result can't be older than that result (CWE-345: no claim made
            // early to stand first in line).
            if start.saturating_add(SKEW_SECS) < unix_secs(&target.result.record.created_at)? {
                return None;
            }
            if !votes.open(job, target, &c.key, &r.role, r.ticket.as_deref()) {
                return None;
            }
            let end = unix_secs(&r.expires_at)?.saturating_add(SKEW_SECS);
            let from = start.saturating_sub(SKEW_SECS);
            let (_, rerun) = by_producer
                .get(r.node_key.as_str())?
                .iter()
                .find(|(t, x)| {
                    *t >= from && *t <= end && x.cid != target.cid && same_test(target, x)
                })?;
            Some((target, *rerun))
        })();
        match vote {
            Some((target, rerun)) => votes.add(target, &c.key, &r.role, rerun),
            None => unused += 1,
        }
    }
    unused
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decentral::{
        draw, verify_claim, verify_job, verify_part, Needs, CLAIM_FORMAT, JOB_FORMAT, PART_FORMAT,
    };
    use crate::record::{ResultRecord, RunConfig, RESULT_FORMAT};
    use nexus_pq_sign::hybrid::Policy;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    const MODEL: &str = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
    /// The tally from claims alone (the tests with part records call `super::tally`).
    fn tally(
        jobs: &[Verified<JobRecord>],
        claims: &[Verified<ClaimRecord>],
        results: &[HostResult],
        rules: &TallyRules<'_>,
    ) -> Result<Tally, &'static str> {
        super::tally(jobs, claims, &[], results, rules)
    }

    // Keys: 1 submitter, 2 producer, 3..6 re-runners, 9 a stranger.
    fn key(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
    }
    fn hexkey(seed: u8) -> String {
        hex::encode(key(seed).public_key().as_ref())
    }

    fn job(permille: u32) -> Verified<JobRecord> {
        job_shards(permille, 1)
    }

    fn job_shards(permille: u32, shards: u32) -> Verified<JobRecord> {
        let mut j = JobRecord {
            format: JOB_FORMAT.into(),
            model_cid: MODEL.into(),
            pack_cid: MODEL.into(),
            benchmark: "gsm8k".into(),
            tier: "quick".into(),
            shards,
            needs: Needs {
                disk_mb: 1,
                ram_mb: 1,
                vram_mb: 0,
                modality: "text".into(),
            },
            verify_permille: permille,
            posted_at: "2026-12-22T08:00:00Z".into(),
            listing_cid: None,
            sig: None,
        };
        verify_job(&j.sign(&key(1), None).unwrap(), Policy::default()).unwrap()
    }

    /// A signed result with `ok` right answers out of 100, the first `ok` items.
    fn result(seed: u8, ok: usize, at: &str, f: &dyn Fn(&mut ResultRecord)) -> HostResult {
        let mut r = ResultRecord {
            format: RESULT_FORMAT.into(),
            model_cid: MODEL.into(),
            model_name: "m".into(),
            benchmark: "gsm8k".into(),
            benchmark_version: "1".into(),
            data_sha256: "a".repeat(64),
            config: RunConfig {
                shots: 0,
                chain_of_thought: true,
                tools: false,
                thinking: "off".into(),
                temperature_milli: 0,
                seed: 1,
                harness: "h".into(),
                harness_version: "1".into(),
            },
            value_micro: ok as i64 * 10_000,
            ci_low_micro: None,
            ci_high_micro: None,
            n_items: 100,
            item_scores_micro: (0..100)
                .map(|i| if i < ok { 1_000_000 } else { 0 })
                .collect(),
            hardware: "cpu".into(),
            created_at: at.into(),
            usage: None,
            sig: None,
        };
        f(&mut r);
        HostResult::verify(&r.sign(&key(seed), None).unwrap(), Policy::default()).unwrap()
    }

    fn claim(job: &str, seed: u8, role: &str, target: &str, at: &str) -> Verified<ClaimRecord> {
        claim_as(job, seed, seed, role, target, at)
    }

    /// A claim naming `node`'s key, signed by `signer`.
    fn claim_as(
        job: &str,
        signer: u8,
        node: u8,
        role: &str,
        target: &str,
        at: &str,
    ) -> Verified<ClaimRecord> {
        let mut c = ClaimRecord {
            format: CLAIM_FORMAT.into(),
            job_cid: job.into(),
            shard: 0,
            role: role.into(),
            node_key: hexkey(node),
            claimed_at: at.into(),
            // One hour long, whatever hour the test picks.
            expires_at: at.replace("T09:", "T10:").replace("T08:", "T09:"),
            result_cid: Some(target.into()),
            ticket: (role == "verify").then(|| draw(&key(node), target)),
            sig: None,
        };
        verify_claim(&c.sign(&key(signer), None).unwrap(), Policy::default()).unwrap()
    }

    const T0: &str = "2026-12-22T08:30:00Z";
    const T1: &str = "2026-12-22T09:00:00Z";
    const T2: &str = "2026-12-22T09:20:00Z";
    const ALL: TallyRules<'static> = TallyRules {
        admitted: None,
        tol_permille: DEFAULT_TOLERANCE,
    };

    fn one<'t>(t: &'t Tally, cid: &str) -> &'t Finding {
        t.findings.iter().find(|f| f.result_cid == cid).unwrap()
    }

    #[test]
    fn unchecked_confirmed_and_tolerance() {
        let j = job(1000);
        let p = result(2, 60, T0, &|_| {});
        // Nobody re-ran it.
        let t = tally(
            std::slice::from_ref(&j),
            &[],
            std::slice::from_ref(&p),
            &ALL,
        )
        .unwrap();
        assert_eq!(one(&t, &p.cid).verdict, Verdict::Unchecked);
        assert_eq!(t.keys[&hexkey(2)].unchecked, 1);
        // A verifier's re-run differs in 4 of 100 items: inside the 95 % tolerance.
        let r = result(3, 56, T2, &|_| {});
        let c = claim(&j.cid, 3, "verify", &p.cid, T1);
        let t = tally(
            std::slice::from_ref(&j),
            std::slice::from_ref(&c),
            &[p.clone(), r.clone()],
            &ALL,
        )
        .unwrap();
        let f = one(&t, &p.cid);
        assert_eq!(
            (f.verdict, &f.votes_for, f.strikes.len()),
            (Verdict::Confirmed, &vec![hexkey(3)], 0)
        );
        assert_eq!(
            t.findings.len(),
            1,
            "the re-run is evidence, not a result of its own"
        );
        assert_eq!(
            (t.keys[&hexkey(2)].confirmed, t.keys[&hexkey(3)].checks),
            (1, 1)
        );
        // 6 of 100 differ: outside. One objector alone strikes nobody.
        let r = result(3, 54, T2, &|_| {});
        let t = tally(std::slice::from_ref(&j), &[c], &[p.clone(), r], &ALL).unwrap();
        let f = one(&t, &p.cid);
        assert_eq!((f.verdict, f.strikes.len()), (Verdict::Disputed, 0));
        assert_eq!(t.keys[&hexkey(2)].disputed, 1);
        assert!(t.keys.values().all(|s| s.strikes == 0));
        // A stricter peer sees the first re-run as a disagreement too.
        let strict = TallyRules {
            admitted: None,
            tol_permille: 1000,
        };
        let r = result(3, 56, T2, &|_| {});
        let c = claim(&j.cid, 3, "verify", &p.cid, T1);
        assert_eq!(
            one(
                &tally(&[j], &[c], &[p.clone(), r], &strict).unwrap(),
                &p.cid
            )
            .verdict,
            Verdict::Disputed
        );
        assert_eq!(
            tally(
                &[],
                &[],
                &[],
                &TallyRules {
                    admitted: None,
                    tol_permille: 1001
                }
            ),
            Err("bad_tolerance")
        );
    }

    #[test]
    fn tiebreak_decides_and_strikes_the_losing_side() {
        let j = job(1000);
        let p = result(2, 60, T0, &|_| {});
        let bad = result(3, 20, T2, &|_| {});
        let v = claim(&j.cid, 3, "verify", &p.cid, T1);
        // The tiebreak agrees with the producer: confirmed, the objector is struck.
        let tb = claim(&j.cid, 4, "tiebreak", &p.cid, T1);
        let agree_p = result(4, 60, T2, &|_| {});
        let t = tally(
            std::slice::from_ref(&j),
            &[v.clone(), tb.clone()],
            &[p.clone(), bad.clone(), agree_p],
            &ALL,
        )
        .unwrap();
        let f = one(&t, &p.cid);
        assert_eq!(
            (f.verdict, &f.strikes),
            (Verdict::Confirmed, &vec![hexkey(3)])
        );
        assert_eq!(
            (
                t.keys[&hexkey(3)].strikes,
                t.keys[&hexkey(4)].checks,
                t.keys[&hexkey(2)].strikes
            ),
            (1, 1, 0)
        );
        // The tiebreak agrees with the objector: rejected, the producer is struck, both checkers are credited.
        let against = result(4, 20, T2, &|_| {});
        let t = tally(
            std::slice::from_ref(&j),
            &[v.clone(), tb.clone()],
            &[p.clone(), bad.clone(), against],
            &ALL,
        )
        .unwrap();
        let f = one(&t, &p.cid);
        assert_eq!(
            (f.verdict, &f.strikes),
            (Verdict::Rejected, &vec![hexkey(2)])
        );
        assert_eq!(
            (t.keys[&hexkey(2)].rejected, t.keys[&hexkey(2)].strikes),
            (1, 1)
        );
        assert_eq!(
            (t.keys[&hexkey(3)].checks, t.keys[&hexkey(4)].checks),
            (1, 1)
        );
        // Two verifiers, one for and one against: producer and supporter outnumber the objector.
        let v2 = claim(&j.cid, 5, "verify", &p.cid, T1);
        let ok = result(5, 60, T2, &|_| {});
        let t = tally(
            std::slice::from_ref(&j),
            &[v.clone(), v2.clone()],
            &[p.clone(), bad.clone(), ok.clone()],
            &ALL,
        )
        .unwrap();
        assert_eq!(
            (one(&t, &p.cid).verdict, &one(&t, &p.cid).strikes),
            (Verdict::Confirmed, &vec![hexkey(3)])
        );
        // Two against, one for: two voices each. Nobody is struck until another tiebreak arrives.
        let tb_bad = result(4, 20, T2, &|_| {});
        let t = tally(
            std::slice::from_ref(&j),
            &[v.clone(), v2, tb.clone()],
            &[p.clone(), bad, ok, tb_bad],
            &ALL,
        )
        .unwrap();
        assert_eq!(
            (one(&t, &p.cid).verdict, one(&t, &p.cid).strikes.len()),
            (Verdict::Disputed, 0)
        );
        // A tiebreak without any dispute is not a vote: the result stays unchecked.
        let lone = result(4, 20, T2, &|_| {});
        let t = tally(&[j], &[tb], &[p.clone(), lone], &ALL).unwrap();
        assert_eq!(one(&t, &p.cid).verdict, Verdict::Unchecked);
    }

    /// A result whose right answers are the items `from..to` (so tests can make runs that differ from each other).
    fn result_range(seed: u8, from: usize, to: usize, at: &str) -> HostResult {
        result(seed, 0, at, &|r| {
            r.item_scores_micro = (0..100)
                .map(|i| if i >= from && i < to { 1_000_000 } else { 0 })
                .collect();
            r.value_micro = (to - from) as i64 * 10_000;
        })
    }

    #[test]
    fn a_rejection_needs_reruns_that_agree_with_each_other() {
        let j = job(1000);
        let p = result(2, 60, T0, &|_| {});
        let v = claim(&j.cid, 3, "verify", &p.cid, T1);
        let tb = claim(&j.cid, 4, "tiebreak", &p.cid, T1);
        // Two re-runs disagree with the result and with each other (the gateway's "needs attention"): nothing
        // is reproduced, so nobody is struck however many such re-runs arrive.
        let a = result(3, 20, T2, &|_| {});
        let b = result_range(4, 40, 80, T2);
        let c5 = claim(&j.cid, 5, "tiebreak", &p.cid, T1);
        let c = result_range(5, 70, 100, T2);
        let t = tally(
            std::slice::from_ref(&j),
            &[v.clone(), tb.clone(), c5],
            &[p.clone(), a.clone(), b, c],
            &ALL,
        )
        .unwrap();
        let f = one(&t, &p.cid);
        assert_eq!(
            (
                f.verdict,
                f.votes_against.len(),
                f.strikes.len(),
                &f.replaced_by
            ),
            (Verdict::Disputed, 3, 0, &None)
        );
        // The tiebreak is inside the tolerance of both the result (3 items off) and the objector (3 items off):
        // the result is confirmed and the objector is not struck (the gateway's "verified" without a strike).
        let near = result(3, 54, T2, &|_| {});
        let mid = result(4, 57, T2, &|_| {});
        let t = tally(
            std::slice::from_ref(&j),
            &[v.clone(), tb.clone()],
            &[p.clone(), near, mid],
            &ALL,
        )
        .unwrap();
        let f = one(&t, &p.cid);
        assert_eq!(
            (f.verdict, &f.votes_for, &f.votes_against, f.strikes.len()),
            (Verdict::Confirmed, &vec![hexkey(4)], &vec![hexkey(3)], 0)
        );
        assert!(t.keys.values().all(|s| s.strikes == 0));
        // Three matching re-runs against the result and one helper for it: rejected, the centre's record stands,
        // and the helper that "reproduced" the wrong result is struck with the producer.
        let b = result(4, 20, T2, &|_| {});
        let c6 = claim(&j.cid, 6, "tiebreak", &p.cid, T1);
        let c = result(6, 20, T2, &|_| {});
        let c5 = claim(&j.cid, 5, "tiebreak", &p.cid, T1);
        let helper = result(5, 60, T2, &|_| {});
        let t = tally(
            &[j],
            &[v, tb, c5, c6],
            &[p.clone(), a.clone(), b.clone(), c.clone(), helper],
            &ALL,
        )
        .unwrap();
        let f = one(&t, &p.cid);
        let mut struck = vec![hexkey(2), hexkey(5)];
        struck.sort();
        let lowest = [&a.cid, &b.cid, &c.cid].into_iter().min().unwrap().clone();
        assert_eq!(
            (f.verdict, &f.strikes, &f.replaced_by),
            (Verdict::Rejected, &struck, &Some(lowest))
        );
        assert_eq!(
            (
                t.keys[&hexkey(3)].checks,
                t.keys[&hexkey(5)].checks,
                t.keys[&hexkey(5)].strikes
            ),
            (1, 0, 1)
        );
    }

    #[test]
    fn a_producer_the_peer_does_not_admit_is_no_voice_for_itself() {
        let j = job(1000);
        let p = result(2, 60, T0, &|_| {});
        let honest = result(3, 20, T2, &|_| {});
        let helper = result(4, 60, T2, &|_| {});
        let claims = [
            claim(&j.cid, 3, "verify", &p.cid, T1),
            claim(&j.cid, 4, "tiebreak", &p.cid, T1),
        ];
        let results = [p.clone(), honest, helper];
        let run = |adm: &[String], claims: &[Verified<ClaimRecord>], results: &[HostResult]| {
            let t = tally(
                std::slice::from_ref(&j),
                claims,
                results,
                &TallyRules {
                    admitted: Some(adm),
                    tol_permille: DEFAULT_TOLERANCE,
                },
            )
            .unwrap();
            let f = one(&t, &p.cid);
            (f.verdict, f.strikes.clone())
        };
        // A free producer key plus one admitted helper must not get an honest verifier struck.
        assert_eq!(
            run(&[hexkey(3), hexkey(4)], &claims, &results),
            (Verdict::Disputed, vec![])
        );
        // An admitted producer has a voice: two admitted keys now stand against the objector.
        assert_eq!(
            run(&[hexkey(2), hexkey(3), hexkey(4)], &claims, &results),
            (Verdict::Confirmed, vec![hexkey(3)])
        );
        // Without the producer's voice it takes two admitted supporters.
        let mut claims = claims.to_vec();
        claims.push(claim(&j.cid, 5, "tiebreak", &p.cid, T1));
        let mut results = results.to_vec();
        results.push(result(5, 60, T2, &|_| {}));
        assert_eq!(
            run(&[hexkey(3), hexkey(4), hexkey(5)], &claims, &results),
            (Verdict::Confirmed, vec![hexkey(3)])
        );
    }

    #[test]
    fn claims_that_cannot_be_paired_or_come_too_many() {
        let p = result(2, 60, T0, &|_| {});
        let r3 = result(3, 60, T2, &|_| {});
        let verdict = |jobs: &[Verified<JobRecord>],
                       claims: &[Verified<ClaimRecord>],
                       results: &[HostResult]| {
            let t = tally(jobs, claims, results, &ALL).unwrap();
            (one(&t, &p.cid).verdict, t.unused_claims)
        };
        // A sharded job: a result does not say which shard it holds, so no re-run is paired with it.
        let sharded = job_shards(1000, 2);
        assert_eq!(
            verdict(
                std::slice::from_ref(&sharded),
                &[claim(&sharded.cid, 3, "verify", &p.cid, T1)],
                &[p.clone(), r3.clone()]
            ),
            (Verdict::Unchecked, 1)
        );
        let j = job(1000);
        let jobs = std::slice::from_ref(&j);
        // A claim dated before the result it names existed.
        let early = result(3, 60, "2026-12-22T08:20:00Z", &|_| {});
        assert_eq!(
            verdict(
                jobs,
                &[claim(&j.cid, 3, "verify", &p.cid, "2026-12-22T08:10:00Z")],
                &[p.clone(), early]
            ),
            (Verdict::Unchecked, 1)
        );
        // A re-run with another number of items, and one without item scores, compare with nothing.
        let c3 = claim(&j.cid, 3, "verify", &p.cid, T1);
        let half = result(3, 30, T2, &|r| {
            r.item_scores_micro.truncate(50);
            r.n_items = 50;
        });
        let bare = result(3, 60, T2, &|r| r.item_scores_micro.clear());
        assert_eq!(
            verdict(jobs, std::slice::from_ref(&c3), &[p.clone(), half, bare]),
            (Verdict::Unchecked, 1)
        );
        // A result without item scores can't be checked by anyone.
        let blind = result(2, 60, T0, &|r| r.item_scores_micro.clear());
        let t = tally(
            jobs,
            &[claim(&j.cid, 3, "verify", &blind.cid, T1)],
            &[blind.clone(), r3],
            &ALL,
        )
        .unwrap();
        assert_eq!(
            (one(&t, &blind.cid).verdict, t.unused_claims),
            (Verdict::Unchecked, 1)
        );
        // More verify re-runs than the cap: the earliest MAX_VOTES count, the rest is reported as unused.
        let n = MAX_VOTES + 3;
        let mut claims = Vec::new();
        let mut results = vec![p.clone()];
        for i in 0..n {
            let seed = 20 + i as u8;
            claims.push(claim(&j.cid, seed, "verify", &p.cid, T1));
            results.push(result(seed, 60, T2, &|_| {}));
        }
        let t = tally(jobs, &claims, &results, &ALL).unwrap();
        let f = one(&t, &p.cid);
        assert_eq!(
            (f.verdict, f.votes_for.len(), t.unused_claims),
            (Verdict::Confirmed, MAX_VOTES, 3)
        );
    }

    /// A part record by `signer` for `r`; `checks` = (role, result CID it checks, key that draws the ticket).
    fn part(
        signer: u8,
        job: &str,
        shard: u32,
        r: &HostResult,
        checks: Option<(&str, &str, u8)>,
    ) -> Verified<PartRecord> {
        let mut p = PartRecord {
            format: PART_FORMAT.into(),
            job_cid: job.into(),
            shard,
            role: checks.map_or("primary", |c| c.0).into(),
            result_cid: r.cid.clone(),
            created_at: T2.into(),
            checks: checks.map(|c| c.1.into()),
            ticket: checks
                .filter(|c| c.0 == "verify")
                .map(|c| draw(&key(c.2), c.1)),
            sig: None,
        };
        verify_part(&p.sign(&key(signer), None).unwrap(), Policy::default()).unwrap()
    }

    #[test]
    fn part_records_let_one_shard_be_checked() {
        let j = job_shards(1000, 2);
        let jobs = std::slice::from_ref(&j);
        // Shard 0 by key 2 (a lie), shard 1 by key 7.
        let (p0, p1) = (result(2, 60, T0, &|_| {}), result(7, 30, T0, &|_| {}));
        let own = [part(2, &j.cid, 0, &p0, None), part(7, &j.cid, 1, &p1, None)];
        let r3 = result(3, 20, T2, &|_| {});
        let r4 = result(4, 20, T2, &|_| {});
        let v = part(3, &j.cid, 0, &r3, Some(("verify", &p0.cid, 3)));
        let tb = part(4, &j.cid, 0, &r4, Some(("tiebreak", &p0.cid, 4)));
        let run = |more: &[Verified<PartRecord>], results: &[HostResult]| {
            let mut ps = own.to_vec();
            ps.extend_from_slice(more);
            let mut rs = vec![p0.clone(), p1.clone()];
            rs.extend_from_slice(results);
            super::tally(jobs, &[], &ps, &rs, &ALL).unwrap()
        };
        let t = run(&[v.clone(), tb], &[r3.clone(), r4]);
        let f = one(&t, &p0.cid);
        assert_eq!(
            (f.verdict, &f.strikes),
            (Verdict::Rejected, &vec![hexkey(2)])
        );
        // The other shard is untouched, the re-runs are no results of their own, and nothing is left over.
        assert_eq!(one(&t, &p1.cid).verdict, Verdict::Unchecked);
        assert_eq!((t.findings.len(), t.unused_parts), (2, 0));
        // An honest run of shard 1 labelled as a check of shard 0's result, and one labelled as shard 1.
        let wrong_shard = part(3, &j.cid, 1, &r3, Some(("verify", &p0.cid, 3)));
        let t = run(&[wrong_shard], std::slice::from_ref(&r3));
        assert_eq!(
            (one(&t, &p0.cid).verdict, t.unused_parts),
            (Verdict::Unchecked, 1)
        );
        // Without the first producer's own statement nobody knows which shard its result is.
        let t = super::tally(jobs, &[], &[v], &[p0.clone(), r3], &ALL).unwrap();
        assert_eq!(
            (one(&t, &p0.cid).verdict, t.unused_parts),
            (Verdict::Unchecked, 1)
        );
    }

    #[test]
    fn part_records_that_must_not_vote() {
        let j = job(1000);
        let p = result(2, 60, T0, &|_| {});
        let r3 = result(3, 60, T2, &|_| {});
        let run = |claims: &[Verified<ClaimRecord>],
                   parts: &[Verified<PartRecord>],
                   more: &[HostResult],
                   rules: &TallyRules<'_>| {
            let mut rs = vec![p.clone()];
            rs.extend_from_slice(more);
            let t = super::tally(std::slice::from_ref(&j), claims, parts, &rs, rules).unwrap();
            let f = one(&t, &p.cid);
            (
                f.verdict,
                f.votes_for.len() + f.votes_against.len(),
                t.unused_parts,
                t.unused_claims,
            )
        };
        let one_part = |x: Verified<PartRecord>, r: &HostResult, rules: &TallyRules<'_>| {
            run(&[], &[x], std::slice::from_ref(r), rules)
        };
        let check = |who: u8, r: &HostResult| {
            part(who, &j.cid, 0, r, Some(("verify", p.cid.as_str(), who)))
        };
        let no = (Verdict::Unchecked, 0, 1, 0);
        // A one-shard job needs no statement by the first producer.
        let yes = (Verdict::Confirmed, 1, 0, 0);
        assert_eq!(one_part(check(3, &r3), &r3, &ALL), yes);
        // Signed by another key than the result; a ticket drawn by another key; a key the peer does not admit.
        let foreign = part(9, &j.cid, 0, &r3, Some(("verify", &p.cid, 9)));
        assert_eq!(one_part(foreign, &r3, &ALL), no);
        let borrowed = part(3, &j.cid, 0, &r3, Some(("verify", &p.cid, 4)));
        assert_eq!(one_part(borrowed, &r3, &ALL), no);
        let nobody = TallyRules {
            admitted: Some(&[]),
            tol_permille: 950,
        };
        assert_eq!(one_part(check(3, &r3), &r3, &nobody), no);
        // The producer checks itself; the submitter checks its own job.
        let own = result(2, 60, T2, &|r| r.hardware = "other".into());
        assert_eq!(one_part(check(2, &own), &own, &ALL), no);
        let sub = result(1, 60, T2, &|_| {});
        assert_eq!(one_part(check(1, &sub), &sub, &ALL), no);
        // A run older than the result it is said to check; one with another harness version of the benchmark.
        let old = result(3, 60, "2026-12-22T08:20:00Z", &|_| {});
        assert_eq!(one_part(check(3, &old), &old, &ALL), no);
        let other = result(3, 60, T2, &|r| r.benchmark_version = "2".into());
        assert_eq!(one_part(check(3, &other), &other, &ALL), no);
        // One key, one vote: a second statement and a claim by the same key add nothing.
        let flip = result(3, 10, "2026-12-22T09:30:00Z", &|_| {});
        let c3 = claim(&j.cid, 3, "verify", &p.cid, T1);
        let both = [check(3, &r3), check(3, &flip)];
        let (_, n, unused_parts, unused_claims) = run(&[c3], &both, &[r3.clone(), flip], &ALL);
        assert_eq!((n, unused_parts, unused_claims), (1, 1, 1));
    }

    #[test]
    fn votes_that_must_not_count() {
        let j = job(1000);
        let p = result(2, 60, T0, &|_| {});
        let check = |claims: &[Verified<ClaimRecord>],
                     extra: &[HostResult],
                     rules: &TallyRules<'_>,
                     jobs: &[Verified<JobRecord>]| {
            let mut rs = vec![p.clone()];
            rs.extend_from_slice(extra);
            let t = tally(jobs, claims, &rs, rules).unwrap();
            (one(&t, &p.cid).verdict, t.unused_claims)
        };
        let jobs = [j.clone()];
        // The producer "verifying" itself, and the submitter verifying its own job.
        let own = result(2, 60, T2, &|r| r.hardware = "other".into());
        assert_eq!(
            check(
                &[claim(&j.cid, 2, "verify", &p.cid, T1)],
                &[own],
                &ALL,
                &jobs
            ),
            (Verdict::Unchecked, 1)
        );
        let sub = result(1, 60, T2, &|_| {});
        assert_eq!(
            check(
                &[claim(&j.cid, 1, "verify", &p.cid, T1)],
                &[sub],
                &ALL,
                &jobs
            ),
            (Verdict::Unchecked, 1)
        );
        // A claim that names key 3 but is signed by key 9.
        let r3 = result(3, 60, T2, &|_| {});
        assert_eq!(
            check(
                &[claim_as(&j.cid, 9, 3, "verify", &p.cid, T1)],
                std::slice::from_ref(&r3),
                &ALL,
                &jobs
            ),
            (Verdict::Unchecked, 1)
        );
        // A key the peer does not admit; then the same vote once it is admitted.
        let c3 = claim(&j.cid, 3, "verify", &p.cid, T1);
        let none = TallyRules {
            admitted: Some(&[]),
            tol_permille: 950,
        };
        assert_eq!(
            check(
                std::slice::from_ref(&c3),
                std::slice::from_ref(&r3),
                &none,
                &jobs
            ),
            (Verdict::Unchecked, 1)
        );
        let adm = [hexkey(3)];
        let some = TallyRules {
            admitted: Some(&adm),
            tol_permille: 950,
        };
        assert_eq!(
            check(
                std::slice::from_ref(&c3),
                std::slice::from_ref(&r3),
                &some,
                &jobs
            ),
            (Verdict::Confirmed, 0)
        );
        // The job asks for no verification: no draw can win.
        assert_eq!(
            check(
                std::slice::from_ref(&c3),
                std::slice::from_ref(&r3),
                &ALL,
                &[job(0)]
            )
            .0,
            Verdict::Unchecked
        );
        // Unknown job; a re-run made before the claim; one on other items; one for another benchmark version.
        assert_eq!(
            check(
                std::slice::from_ref(&c3),
                std::slice::from_ref(&r3),
                &ALL,
                &[]
            ),
            (Verdict::Unchecked, 1)
        );
        let early = result(3, 60, "2026-12-22T08:40:00Z", &|_| {});
        assert_eq!(
            check(std::slice::from_ref(&c3), &[early], &ALL, &jobs),
            (Verdict::Unchecked, 1)
        );
        let other_items = result(3, 60, T2, &|r| r.data_sha256 = "b".repeat(64));
        assert_eq!(
            check(std::slice::from_ref(&c3), &[other_items], &ALL, &jobs),
            (Verdict::Unchecked, 1)
        );
        let other_version = result(3, 60, T2, &|r| r.benchmark_version = "2".into());
        assert_eq!(
            check(std::slice::from_ref(&c3), &[other_version], &ALL, &jobs),
            (Verdict::Unchecked, 1)
        );
        // A ticket drawn for another result.
        let mut wrong = c3.record.clone();
        wrong.ticket = Some(draw(&key(3), MODEL));
        let wrong = verify_claim(&wrong.sign(&key(3), None).unwrap(), Policy::default()).unwrap();
        assert_eq!(
            check(&[wrong], std::slice::from_ref(&r3), &ALL, &jobs),
            (Verdict::Unchecked, 1)
        );
        // One key, one vote: a second claim and a second, disagreeing re-run by the same key change nothing.
        let again = claim(&j.cid, 3, "verify", &p.cid, "2026-12-22T09:05:00Z");
        let flip = result(3, 10, "2026-12-22T09:30:00Z", &|_| {});
        assert_eq!(
            check(&[c3, again], &[r3, flip], &ALL, &jobs),
            (Verdict::Confirmed, 1)
        );
    }

    #[test]
    fn same_records_in_any_order_give_the_same_tally() {
        let j = job(1000);
        let p = result(2, 60, T0, &|_| {});
        let q = result(6, 30, T0, &|_| {});
        let claims = vec![
            claim(&j.cid, 3, "verify", &p.cid, T1),
            claim(&j.cid, 4, "tiebreak", &p.cid, T1),
            claim(&j.cid, 5, "verify", &q.cid, T1),
            claim(&j.cid, 4, "verify", &q.cid, T1),
        ];
        let results = vec![
            p.clone(),
            q.clone(),
            result(3, 20, T2, &|_| {}),
            result(4, 60, T2, &|_| {}),
            result(5, 30, T2, &|_| {}),
        ];
        let a = tally(std::slice::from_ref(&j), &claims, &results, &ALL).unwrap();
        let (mut c2, mut r2) = (claims, results);
        c2.reverse();
        r2.reverse();
        assert_eq!(a, tally(&[j], &c2, &r2, &ALL).unwrap());
        assert_eq!(one(&a, &p.cid).verdict, Verdict::Confirmed);
        // Key 4's one result fits both claims' windows: it agrees with p (60) and disagrees with q (30).
        assert_eq!(
            (one(&a, &q.cid).verdict, &one(&a, &q.cid).strikes),
            (Verdict::Confirmed, &vec![hexkey(4)])
        );
        assert_eq!(
            (a.keys[&hexkey(4)].checks, a.keys[&hexkey(4)].strikes),
            (1, 1)
        );
        let json = serde_json::to_string(&a).unwrap();
        assert!(
            json.contains("\"verdict\":\"confirmed\"") && json.contains("\"unused_claims\":0"),
            "{json}"
        );
    }
}
