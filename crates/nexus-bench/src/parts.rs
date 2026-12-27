// =============================================================================
// File: crates/nexus-bench/src/parts.rs
// Purpose: puts the shards of a benchmark job together without a server (plan section 8.7, row NBS-36). A large job
//          is split into shards that different providers run. Each provider signs its result and a small
//          `nexus-bench-part-v1` record that says which shard of which job the result is (decentral.rs). From those
//          records every peer computes the same thing: which run counts for each shard, and the score of the whole job.
// Security controls: CWE-345 / NIST SI-7 (a statement counts only when its signer produced the result, the result is
//          about the job's model and benchmark, and the submitter did not run its own job; a producer that says two
//          different things about one result is not believed at all; runs by keys the reader trusts come before runs
//          by strangers, whose keys cost nothing), CWE-20 (shard sizes must fit one item set, all shards must share
//          data, version and settings, and a shard's value must be the mean of its item scores),
//          CWE-400 (record counts are capped, the work is linear apart from sorting), CWE-190 (sums in i128),
//          CWE-617 / CWE-755 (no panics on untrusted numbers).
// Inputs / trust boundaries: verified records from untrusted peers. A record being verified proves who signed it, not
//          that its number is true; for that see tally.rs. Outputs: one score per job, in a fixed order. No I/O.
// Dependencies: this crate (decentral.rs rules `claim_rank` and `agree`, host.rs `HostResult`) and canonical JSON from
//          nexus-share.
// =============================================================================

//! Shards of a job, put together by any peer (NBS-36).
//!
//! **Items.** Shard `s` of `N` holds the items `s, s+N, s+2N, ...` of the job's item list, as the adapters cut it, so
//! the shards never overlap and together are the whole list. Some shards alone are still a fair sample of it.
//!
//! **Which run counts for a shard.** Among the usable primary runs with equal settings: the producer with the lowest
//! claim rank ([`claim_rank`]), the same order that decides who may run the shard. A producer can't improve its place
//! by dating its result earlier. Of several runs by one producer its latest counts. A run that the tally rejected is
//! replaced by the re-run that stands instead, or left out. With a list of trusted keys, their runs come first: a
//! stranger can make keys until one has the lowest rank, so its run only fills a shard that no trusted key ran.
//!
//! **Score.** The mean over the items of all shards that are there. `complete` says whether that is every shard.

use std::collections::{BTreeMap, BTreeSet};

use nexus_share::canonical::canonical;
use serde::Serialize;

use crate::decentral::{agree, claim_rank, JobRecord, PartRecord, Verified};
use crate::host::HostResult;
use crate::record::{RunConfig, UsageFacts, VerifiedResult};
use crate::tally::{Tally, Verdict, MAX_RECORDS};

/// One right answer in millionths.
const ONE: i64 = 1_000_000;

/// What the producers say about their results, checked against the jobs and the results themselves.
#[derive(Debug)]
pub struct Index<'a> {
    pub(crate) jobs: BTreeMap<&'a str, &'a Verified<JobRecord>>,
    pub(crate) results: BTreeMap<&'a str, &'a HostResult>,
    /// (job, result) -> what the result's producer says about it.
    said: BTreeMap<(&'a str, &'a str), &'a Verified<PartRecord>>,
    /// Statements that could not be used: unknown job or result, another signer than the producer, another model or
    /// benchmark, a shard the job does not have, the submitter's own run, or two different statements about one result.
    pub unused: usize,
}

impl<'a> Index<'a> {
    /// Links statements, jobs and results.
    ///
    /// # Errors
    /// `too_many_records` above [`MAX_RECORDS`] of any kind.
    ///
    /// # Security
    /// The records must come from the crate's `verify_*` functions; this checks what links them (CWE-345).
    pub fn build(
        jobs: &'a [Verified<JobRecord>],
        parts: &'a [Verified<PartRecord>],
        results: &'a [HostResult],
    ) -> Result<Index<'a>, &'static str> {
        // SECURITY: bounded work for records anyone can publish (CWE-400).
        if jobs.len() > MAX_RECORDS || parts.len() > MAX_RECORDS || results.len() > MAX_RECORDS {
            return Err("too_many_records");
        }
        let jobs: BTreeMap<&str, _> = jobs.iter().map(|j| (j.cid.as_str(), j)).collect();
        let results: BTreeMap<&str, _> = results.iter().map(|r| (r.cid.as_str(), r)).collect();
        let mut said: BTreeMap<(&str, &str), &Verified<PartRecord>> = BTreeMap::new();
        let mut contradicted = BTreeSet::new();
        let mut unused = 0usize;
        for p in parts {
            let r = &p.record;
            let fits = match (
                jobs.get(r.job_cid.as_str()),
                results.get(r.result_cid.as_str()),
            ) {
                // SECURITY: only the producer can say what its result is, and only about a job for that model and
                // benchmark; the submitter's own run never counts (CWE-345).
                (Some(j), Some(x)) => {
                    p.key == x.result.producer_key
                        && p.key != j.key
                        && r.shard < j.record.shards
                        && x.result.record.model_cid == j.record.model_cid
                        && x.result.record.benchmark == j.record.benchmark
                }
                _ => false,
            };
            if !fits {
                unused += 1;
                continue;
            }
            let k = (r.job_cid.as_str(), r.result_cid.as_str());
            let old = said.entry(k).or_insert(p);
            let o = &old.record;
            if (o.shard, &o.role, &o.checks) != (r.shard, &r.role, &r.checks) {
                contradicted.insert(k);
            }
        }
        // SECURITY: one result can't be two shards of a job, or both a first run and a check (CWE-345).
        for k in contradicted {
            said.remove(&k);
            unused += 1;
        }
        Ok(Index {
            jobs,
            results,
            said,
            unused,
        })
    }

    /// What the producer of `result_cid` says it is in `job_cid`.
    pub fn statement(&self, job_cid: &str, result_cid: &str) -> Option<&'a Verified<PartRecord>> {
        self.said.get(&(job_cid, result_cid)).copied()
    }

    /// Every usable statement, by job and then by result.
    pub fn statements(&self) -> impl Iterator<Item = &'a Verified<PartRecord>> + '_ {
        self.said.values().copied()
    }
}

/// Speed and usage of a job: the sums over its shards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JobUsage {
    /// The hardware class that ran every shard.
    pub hardware: String,
    #[serde(flatten)]
    pub facts: UsageFacts,
}

/// The score of a job made of the shards that are there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JobScore {
    pub job_cid: String,
    pub model_cid: String,
    /// The model's name in the record of the first shard.
    pub model_name: String,
    pub benchmark: String,
    pub benchmark_version: String,
    pub data_sha256: String,
    /// The settings that every shard in the score was run with.
    pub config: RunConfig,
    /// Shards of the job.
    pub shards: u32,
    /// Shards that are in the score, ascending.
    pub have: Vec<u32>,
    pub complete: bool,
    pub n_items: u32,
    pub value_micro: i64,
    /// 95 % interval: Wilson for right/wrong items (as in the adapters), else from the spread of the item scores.
    pub ci_low_micro: i64,
    pub ci_high_micro: i64,
    /// Producers of the shards in the score, sorted.
    pub producers: Vec<String>,
    /// The records used, in the order of `have`.
    pub results: Vec<String>,
    /// Every shard in the score was run again by another key, and the runs agree.
    pub reproduced: bool,
    /// Time of the newest record used.
    pub created_at: String,
    /// Only when every shard in the score carried usage facts and ran on one hardware class.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<JobUsage>,
    /// Item scores: in the order of the job's item list when `complete`, else shard after shard.
    #[serde(skip)]
    pub item_scores_micro: Vec<i64>,
}

/// What [`combine`] found.
#[derive(Debug, Clone, Default)]
pub struct Combined {
    /// One entry per sharded job with at least one usable shard, by job CID.
    pub scores: Vec<JobScore>,
    /// Results that belong to one of those jobs (used or not, re-runs included). They are not results for the whole
    /// item set, so a caller must not count them as such.
    pub members: BTreeSet<String>,
}

/// The item scores of a run of a whole item list, whoever ran it.
#[derive(Debug, Clone, Copy)]
pub struct ItemRun<'a> {
    pub model_cid: &'a str,
    pub benchmark: &'a str,
    pub data_sha256: &'a str,
    /// The seed that chose the items (`config.seed`).
    pub seed: u64,
    pub n_items: u32,
    pub items: &'a [i64],
}

/// The item lists in `results` (which must not hold shards, see [`Combined::members`]) and in the complete `jobs`.
/// A job with a missing shard is left out: its item scores have no fixed place in the list.
pub fn item_runs<'a>(
    results: &'a [VerifiedResult],
    jobs: &'a [JobScore],
) -> impl Iterator<Item = ItemRun<'a>> {
    let whole = results.iter().map(|v| ItemRun {
        model_cid: &v.record.model_cid,
        benchmark: &v.record.benchmark,
        data_sha256: &v.record.data_sha256,
        seed: v.record.config.seed,
        n_items: v.record.n_items,
        items: &v.record.item_scores_micro,
    });
    whole.chain(jobs.iter().filter(|j| j.complete).map(|j| ItemRun {
        model_cid: &j.model_cid,
        benchmark: &j.benchmark,
        data_sha256: &j.data_sha256,
        seed: j.config.seed,
        n_items: j.n_items,
        items: &j.item_scores_micro,
    }))
}

/// The mean of the item scores, rounded; `None` without items.
fn mean(items: &[i64]) -> Option<i64> {
    let n = i128::try_from(items.len()).ok().filter(|n| *n > 0)?;
    let sum: i128 = items.iter().map(|v| i128::from(*v)).sum();
    // Rounds halves away from zero, for negative scores too.
    let half = if sum < 0 { -n } else { n };
    i64::try_from((2 * sum + half) / (2 * n)).ok()
}

/// 95 % interval of the mean of `items` around `value`, in millionths.
fn interval(items: &[i64], value: i64) -> (i64, i64) {
    let n = items.len() as f64;
    let z = 1.96_f64;
    let (lo, hi) = if items.iter().all(|v| *v == 0 || *v == ONE) {
        // The adapters' own formula (nbs_adapters.py `wilson`), so a job in parts gets the interval of a job in one.
        let p = items.iter().filter(|v| **v == ONE).count() as f64 / n;
        let d = 1.0 + z * z / n;
        let c = (p + z * z / (2.0 * n)) / d;
        let h = z * (p * (1.0 - p) / n + z * z / (4.0 * n * n)).sqrt() / d;
        ((c - h).max(0.0) * 1e6, (c + h).min(1.0) * 1e6)
    } else {
        let m = value as f64;
        let var = items.iter().map(|v| (*v as f64 - m).powi(2)).sum::<f64>() / n;
        let h = z * (var / n).sqrt();
        (m - h, m + h)
    };
    // SECURITY: the interval always contains the value, whatever the rounding does (CWE-20).
    (
        (lo.round() as i64).min(value),
        (hi.round() as i64).max(value),
    )
}

/// The item count `n` of the whole list that fits the most shards, given each run's shard and item count.
/// Shard `s` of `shards` has `k` items exactly when `n` is in `shards*(k-1)+s+1 ..= shards*k+s`. For one shard these
/// ranges never overlap, so counting open ranges counts shards. Ties go to the larger `n`.
fn list_size(shards: u32, sizes: &BTreeSet<(u32, u32)>) -> Option<u64> {
    let n = u64::from(shards);
    let mut events: Vec<(u64, i64)> = Vec::with_capacity(sizes.len() * 2);
    for (s, k) in sizes {
        let (s, k) = (u64::from(*s), u64::from(*k));
        events.push((n * k.saturating_sub(1) + s + 1, 1));
        events.push((n * k + s + 1, -1));
    }
    events.sort_unstable();
    let (mut open, mut best, mut at) = (0i64, 0i64, None);
    let mut i = 0;
    while i < events.len() {
        let here = events[i].0;
        while i < events.len() && events[i].0 == here {
            open += events[i].1;
            i += 1;
        }
        if open > 0 && open >= best {
            best = open;
            at = Some(here);
        }
    }
    at
}

/// Items of shard `s` when `n` items are dealt to `shards` shards in turns.
fn shard_len(n: u64, shards: u32, s: u32) -> u64 {
    let (shards, s) = (u64::from(shards), u64::from(s));
    if n <= s {
        0
    } else {
        (n - s).div_ceil(shards)
    }
}

/// Puts the shards of every sharded job together.
///
/// `tally` removes runs that this peer rejected (their replacement takes the place); `trusted` lists the keys whose
/// runs come before anybody else's and whose second runs count as a reproduction (`None`: all keys alike);
/// `tol_permille` is the share of equal items at which a second run counts as the same (see
/// [`crate::tally::DEFAULT_TOLERANCE`]).
///
/// # Security
/// Pure and deterministic: peers with the same records get the same scores. Every number comes from item scores that
/// a producer signed; a run whose value is not the mean of its items is left out (CWE-20, CWE-345).
pub fn combine(
    index: &Index<'_>,
    tally: Option<&Tally>,
    trusted: Option<&[String]>,
    tol_permille: u32,
) -> Combined {
    let rejected: BTreeMap<&str, Option<&str>> = tally
        .map(|t| {
            t.findings
                .iter()
                .filter(|f| f.verdict == Verdict::Rejected)
                .map(|f| (f.result_cid.as_str(), f.replaced_by.as_deref()))
                .collect()
        })
        .unwrap_or_default();
    let mut by_job: BTreeMap<&str, Vec<&Verified<PartRecord>>> = BTreeMap::new();
    for p in index.statements() {
        by_job.entry(p.record.job_cid.as_str()).or_default().push(p);
    }
    let mut out = Combined::default();
    for (job_cid, parts) in by_job {
        let Some(job) = index.jobs.get(job_cid) else {
            continue;
        };
        if job.record.shards < 2 {
            continue; // the result of a one-shard job is a result for the whole list already
        }
        if let Some(score) = combine_job(index, job, &parts, &rejected, trusted, tol_permille) {
            out.members
                .extend(parts.iter().map(|p| p.record.result_cid.clone()));
            out.scores.push(score);
        }
    }
    out
}

/// A run that may stand for a shard.
#[derive(Clone, Copy)]
struct Run<'a> {
    shard: u32,
    result: &'a HostResult,
    /// Made by a key the reader trusts.
    trusted: bool,
}

/// One job of [`combine`]; `None` when no shard is usable.
fn combine_job(
    index: &Index<'_>,
    job: &Verified<JobRecord>,
    parts: &[&Verified<PartRecord>],
    rejected: &BTreeMap<&str, Option<&str>>,
    trusted: Option<&[String]>,
    tol_permille: u32,
) -> Option<JobScore> {
    let trusts = |r: &HostResult| trusted.is_none_or(|t| t.contains(&r.result.producer_key));
    let usable = |r: &HostResult| {
        let x = &r.result.record;
        // SECURITY: the value must follow from the signed item scores, or adding shards up means nothing: a corpus
        // metric is no mean, and a claimed value that contradicts its own items is false (CWE-20, CWE-345).
        mean(&x.item_scores_micro).is_some_and(|m| m.abs_diff(x.value_micro) <= 1)
    };
    // Runs per setting: shards run with other data, another harness version or other settings are another test.
    type Setting = (String, String, String);
    let setting = |r: &HostResult| -> Setting {
        let x = &r.result.record;
        (
            x.benchmark_version.clone(),
            x.data_sha256.clone(),
            config_text(&x.config),
        )
    };
    let mut groups: BTreeMap<Setting, Vec<Run<'_>>> = BTreeMap::new();
    for p in parts.iter().filter(|p| p.record.role == "primary") {
        let cid = p.record.result_cid.as_str();
        let stands = match rejected.get(cid) {
            None => cid,
            Some(Some(other)) => other,
            Some(None) => continue,
        };
        let Some(r) = index.results.get(stands).copied().filter(|r| usable(r)) else {
            continue;
        };
        groups.entry(setting(r)).or_default().push(Run {
            shard: p.record.shard,
            result: r,
            trusted: trusts(r),
        });
    }
    // The setting with the most shards by trusted keys; then the most shards; then the most items; then the smaller
    // text, so every peer picks the same.
    // SECURITY: strangers can't move the job to a setting of their own by filing all its shards (CWE-345).
    let mut best: Option<BTreeMap<u32, &HostResult>> = None;
    let size = |c: &BTreeMap<u32, &HostResult>| {
        let known = c.values().filter(|r| trusts(r)).count();
        (known, c.len(), items_of(c))
    };
    for runs in groups.values() {
        let chosen = choose(job, runs);
        let better = best.as_ref().is_none_or(|b| size(&chosen) > size(b));
        if better && !chosen.is_empty() {
            best = Some(chosen);
        }
    }
    let chosen = best?;
    let first = chosen.values().next()?;
    let x = &first.result.record;
    let complete = chosen.len() == job.record.shards as usize;
    let lists: Vec<&[i64]> = chosen
        .values()
        .map(|r| r.result.record.item_scores_micro.as_slice())
        .collect();
    let items = if complete {
        interleave(&lists)
    } else {
        lists.concat()
    };
    let value = mean(&items)?;
    let (lo, hi) = interval(&items, value);
    let mut producers: Vec<String> = chosen
        .values()
        .map(|r| r.result.producer_key.clone())
        .collect();
    producers.sort();
    producers.dedup();
    // Another key ran the same shard with the same settings, and the item scores agree.
    let again = |shard: u32, r: &HostResult| {
        parts.iter().any(|p| {
            p.record.shard == shard
                && index
                    .results
                    .get(p.record.result_cid.as_str())
                    .is_some_and(|o| {
                        // SECURITY: a stranger can't confirm its own run with a second key (CWE-345).
                        trusts(o)
                            && o.result.producer_key != r.result.producer_key
                            && setting(o) == setting(r)
                            && agree(
                                &r.result.record.item_scores_micro,
                                &o.result.record.item_scores_micro,
                                tol_permille,
                            )
                    })
        })
    };
    Some(JobScore {
        job_cid: job.cid.clone(),
        model_cid: x.model_cid.clone(),
        model_name: x.model_name.clone(),
        benchmark: x.benchmark.clone(),
        benchmark_version: x.benchmark_version.clone(),
        data_sha256: x.data_sha256.clone(),
        config: x.config.clone(),
        shards: job.record.shards,
        have: chosen.keys().copied().collect(),
        complete,
        n_items: u32::try_from(items.len()).ok()?,
        value_micro: value,
        ci_low_micro: lo,
        ci_high_micro: hi,
        producers,
        results: chosen.values().map(|r| r.cid.clone()).collect(),
        reproduced: chosen.iter().all(|(s, r)| again(*s, r)),
        created_at: chosen
            .values()
            .map(|r| r.result.record.created_at.clone())
            .max()?,
        usage: usage_of(chosen.values().copied()),
        item_scores_micro: items,
    })
}

/// The run that counts for each shard: only runs whose item count fits one common list (the list of the trusted runs
/// when there are any), then a trusted producer, then the lowest claim rank, then the producer's latest run.
fn choose<'a>(job: &Verified<JobRecord>, runs: &[Run<'a>]) -> BTreeMap<u32, &'a HostResult> {
    let len = |r: &HostResult| u64::from(r.result.record.n_items);
    let any_trusted = runs.iter().any(|r| r.trusted);
    let sizes: BTreeSet<(u32, u32)> = runs
        .iter()
        .filter(|r| r.trusted || !any_trusted)
        .map(|r| (r.shard, r.result.result.record.n_items))
        .collect();
    let mut out: BTreeMap<u32, ((bool, String), &HostResult)> = BTreeMap::new();
    let Some(n) = list_size(job.record.shards, &sizes) else {
        return BTreeMap::new();
    };
    for r in runs {
        if len(r.result) != shard_len(n, job.record.shards, r.shard) {
            continue;
        }
        let x = &r.result.result;
        let rank = (
            !r.trusted,
            claim_rank(&job.cid, r.shard, "primary", &x.producer_key),
        );
        let better = out.get(&r.shard).is_none_or(|(old, o)| {
            let y = &o.result;
            rank < *old
                || (rank == *old
                    && (&x.record.created_at, &r.result.cid) > (&y.record.created_at, &o.cid))
        });
        if better {
            out.insert(r.shard, (rank, r.result));
        }
    }
    out.into_iter().map(|(s, (_, r))| (s, r)).collect()
}

/// The usage facts of the runs added up; `None` when one has none or ran on other hardware.
fn usage_of<'a>(mut runs: impl Iterator<Item = &'a HostResult>) -> Option<JobUsage> {
    let first = &runs.next()?.result.record;
    let mut sum = first.usage.clone()?;
    sum.first_token_ms_p50 = None; // medians can't be added up
    for r in runs {
        let r = &r.result.record;
        let u = r.usage.as_ref().filter(|_| r.hardware == first.hardware)?;
        sum.wall_ms = sum.wall_ms.saturating_add(u.wall_ms);
        sum.prompt_tokens = sum.prompt_tokens.saturating_add(u.prompt_tokens);
        sum.completion_tokens = sum.completion_tokens.saturating_add(u.completion_tokens);
        sum.peak_memory_mib = sum
            .peak_memory_mib
            .zip(u.peak_memory_mib)
            .map(|(a, b)| a.max(b));
    }
    Some(JobUsage {
        hardware: first.hardware.clone(),
        facts: sum,
    })
}

fn items_of(chosen: &BTreeMap<u32, &HostResult>) -> u64 {
    chosen
        .values()
        .map(|r| u64::from(r.result.record.n_items))
        .sum()
}

/// Deals the items of all shards back into the order of the whole list.
fn interleave(shards: &[&[i64]]) -> Vec<i64> {
    let longest = shards.iter().map(|s| s.len()).max().unwrap_or(0);
    let mut out = Vec::with_capacity(shards.iter().map(|s| s.len()).sum());
    for i in 0..longest {
        out.extend(shards.iter().filter_map(|s| s.get(i)));
    }
    out
}

/// The settings as canonical JSON, so runs can be grouped by them. The Go reader has the same text, so both pick the
/// same group when two are equally large.
fn config_text(c: &RunConfig) -> String {
    serde_json::to_value(c)
        .ok()
        .and_then(|v| canonical(&v).ok())
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decentral::{draw, verify_job, verify_part, Needs, JOB_FORMAT, PART_FORMAT};
    use crate::record::{ResultRecord, RESULT_FORMAT};
    use crate::tally::{tally, TallyRules, DEFAULT_TOLERANCE};
    use nexus_pq_sign::hybrid::Policy;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    const MODEL: &str = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
    const N: u32 = 4;

    fn key(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
    }
    fn hexkey(seed: u8) -> String {
        hex::encode(key(seed).public_key().as_ref())
    }

    /// A job of `shards` shards, signed by key 1.
    fn job(shards: u32) -> Verified<JobRecord> {
        let mut j = JobRecord {
            format: JOB_FORMAT.into(),
            model_cid: MODEL.into(),
            pack_cid: MODEL.into(),
            benchmark: "gsm8k".into(),
            tier: "standard".into(),
            shards,
            needs: Needs {
                disk_mb: 1,
                ram_mb: 1,
                vram_mb: 0,
                modality: "text".into(),
            },
            verify_permille: 1000,
            posted_at: "2026-12-26T08:00:00Z".into(),
            listing_cid: None,
            sig: None,
        };
        verify_job(&j.sign(&key(1), None).unwrap(), Policy::default()).unwrap()
    }

    /// A signed result with these item scores.
    fn result(seed: u8, items: &[i64], at: &str, f: &dyn Fn(&mut ResultRecord)) -> HostResult {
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
            value_micro: mean(items).unwrap(),
            ci_low_micro: None,
            ci_high_micro: None,
            n_items: items.len() as u32,
            item_scores_micro: items.to_vec(),
            hardware: "cpu".into(),
            created_at: at.into(),
            usage: None,
            sig: None,
        };
        f(&mut r);
        HostResult::verify(&r.sign(&key(seed), None).unwrap(), Policy::default()).unwrap()
    }

    fn part_by(
        signer: u8,
        job: &str,
        shard: u32,
        r: &HostResult,
        checks: Option<(&str, &str)>,
    ) -> Verified<PartRecord> {
        let mut p = PartRecord {
            format: PART_FORMAT.into(),
            job_cid: job.into(),
            shard,
            role: checks.map_or("primary", |c| c.0).into(),
            result_cid: r.cid.clone(),
            created_at: "2026-12-26T10:00:00Z".into(),
            checks: checks.map(|c| c.1.into()),
            ticket: checks
                .filter(|c| c.0 == "verify")
                .map(|c| draw(&key(signer), c.1)),
            sig: None,
        };
        verify_part(&p.sign(&key(signer), None).unwrap(), Policy::default()).unwrap()
    }

    /// 103 items (so the shards differ in size), right wherever the index is not a multiple of 3.
    fn list() -> Vec<i64> {
        (0..103i64).map(|i| i64::from(i % 3 != 0) * ONE).collect()
    }
    fn shard_items(s: u32) -> Vec<i64> {
        list()
            .into_iter()
            .skip(s as usize)
            .step_by(N as usize)
            .collect()
    }

    const T: &str = "2026-12-26T09:00:00Z";
    const LATER: &str = "2026-12-26T09:30:00Z";

    /// Shards run by keys 2, 3, 4, 5.
    fn all_shards(j: &str) -> (Vec<HostResult>, Vec<Verified<PartRecord>>) {
        let results: Vec<HostResult> = (0..N)
            .map(|s| result(2 + s as u8, &shard_items(s), T, &|_| {}))
            .collect();
        let parts = (0..N)
            .map(|s| part_by(2 + s as u8, j, s, &results[s as usize], None))
            .collect();
        (results, parts)
    }

    fn run(
        jobs: &[Verified<JobRecord>],
        parts: &[Verified<PartRecord>],
        results: &[HostResult],
    ) -> Combined {
        combine(
            &Index::build(jobs, parts, results).unwrap(),
            None,
            None,
            DEFAULT_TOLERANCE,
        )
    }

    #[test]
    fn all_shards_together_are_the_whole_list() {
        let j = job(N);
        let (results, parts) = all_shards(&j.cid);
        let c = run(std::slice::from_ref(&j), &parts, &results);
        assert_eq!((c.scores.len(), c.members.len()), (1, 4));
        let s = &c.scores[0];
        assert_eq!(s.item_scores_micro, list(), "the items are back in order");
        // The same numbers as one run of the whole list (68 right of 103, Wilson as in the adapters).
        assert_eq!((s.n_items, s.value_micro), (103, 660_194));
        assert_eq!((s.ci_low_micro, s.ci_high_micro), (564_437, 744_431));
        assert!(s.complete && !s.reproduced);
        assert_eq!(
            (s.have.as_slice(), s.producers.len()),
            (&[0, 1, 2, 3][..], 4)
        );
        assert_eq!(s.results[2], results[2].cid);
        let whole = item_runs(&[], &c.scores).next().unwrap();
        assert_eq!((whole.items, whole.seed), (list().as_slice(), 1));
        // The order in which records arrive changes nothing.
        let (mut p2, mut r2) = (parts.clone(), results.clone());
        p2.reverse();
        r2.reverse();
        assert_eq!(run(&[j], &p2, &r2).scores, c.scores);
    }

    #[test]
    fn usage_is_added_up_only_when_it_can_be_compared() {
        let j = job(2);
        let facts = |wall_ms: u64, peak: Option<u64>| UsageFacts {
            wall_ms,
            prompt_tokens: 10,
            completion_tokens: 100,
            first_token_ms_p50: Some(5),
            peak_memory_mib: peak,
        };
        let usage = |b: &dyn Fn(&mut ResultRecord)| {
            let r = [
                result(2, &[ONE, 0], T, &|r| r.usage = Some(facts(2000, Some(700)))),
                result(3, &[ONE, 0], T, b),
            ];
            let p = [
                part_by(2, &j.cid, 0, &r[0], None),
                part_by(3, &j.cid, 1, &r[1], None),
            ];
            run(std::slice::from_ref(&j), &p, &r).scores.remove(0).usage
        };
        let both = usage(&|r| r.usage = Some(facts(4000, Some(900)))).unwrap();
        let f = &both.facts;
        assert_eq!(
            (both.hardware.as_str(), f.wall_ms, f.completion_tokens),
            ("cpu", 6000, 200)
        );
        assert_eq!((f.first_token_ms_p50, f.peak_memory_mib), (None, Some(900)));
        let no_peak = usage(&|r| r.usage = Some(facts(4000, None))).unwrap();
        assert_eq!(no_peak.facts.peak_memory_mib, None);
        assert_eq!(usage(&|r| r.usage = None), None);
        let gpu = usage(&|r| {
            r.usage = Some(facts(4000, None));
            r.hardware = "gpu".into();
        });
        assert_eq!(gpu, None);
    }

    #[test]
    fn missing_shards_give_a_smaller_sample_and_say_so() {
        let j = job(N);
        let (results, parts) = all_shards(&j.cid);
        let c = run(&[j], &parts[1..3], &results);
        let s = &c.scores[0];
        assert!(!s.complete);
        assert_eq!((s.have.as_slice(), s.n_items), (&[1, 2][..], 52));
        assert_eq!(item_runs(&[], &c.scores).count(), 0, "no whole list");
        assert_eq!(c.members.len(), 2, "the other results stay on their own");
    }

    #[test]
    fn a_statement_counts_only_from_the_producer_and_only_once() {
        let j = job(N);
        let (results, parts) = all_shards(&j.cid);
        let jobs = std::slice::from_ref(&j);
        let used = |p: &[Verified<PartRecord>], r: &[HostResult]| {
            let i = Index::build(jobs, p, r).unwrap();
            (i.statements().count(), i.unused)
        };
        // Another key labels the result of key 2.
        assert_eq!(
            used(&[part_by(9, &j.cid, 0, &results[0], None)], &results),
            (0, 1)
        );
        // A shard the job does not have, and a job nobody knows.
        assert_eq!(
            used(&[part_by(2, &j.cid, 4, &results[0], None)], &results),
            (0, 1)
        );
        assert_eq!(
            used(&[part_by(2, MODEL, 0, &results[0], None)], &results),
            (0, 1)
        );
        // The submitter runs its own job; a result for another benchmark.
        let own = result(1, &shard_items(0), T, &|_| {});
        assert_eq!(used(&[part_by(1, &j.cid, 0, &own, None)], &[own]), (0, 1));
        let other = result(2, &shard_items(0), T, &|r| r.benchmark = "mmlu".into());
        assert_eq!(
            used(&[part_by(2, &j.cid, 0, &other, None)], &[other]),
            (0, 1)
        );
        // One result as two shards: neither statement is believed. The same statement twice is one statement.
        let two = [parts[0].clone(), part_by(2, &j.cid, 1, &results[0], None)];
        assert_eq!(used(&two, &results), (0, 1));
        assert_eq!(
            used(&[parts[0].clone(), parts[0].clone()], &results),
            (1, 0)
        );
    }

    #[test]
    fn the_run_that_counts_does_not_depend_on_its_date() {
        let j = job(N);
        let (mut results, mut parts) = all_shards(&j.cid);
        // Key 6 also ran shard 0 and got everything wrong; it dates its record a day earlier.
        let wrong = vec![0; shard_items(0).len()];
        let rival = result(6, &wrong, "2026-12-25T09:00:00Z", &|_| {});
        parts.push(part_by(6, &j.cid, 0, &rival, None));
        results.push(rival.clone());
        let c = run(std::slice::from_ref(&j), &parts, &results);
        let rank = |k: u8| claim_rank(&j.cid, 0, "primary", &hexkey(k));
        let want = if rank(6) < rank(2) {
            &rival.cid
        } else {
            &results[0].cid
        };
        assert_eq!(&c.scores[0].results[0], want);
        assert_eq!(
            c.members.len(),
            5,
            "the run that lost is no result of its own either"
        );
        // Of two runs by one key, the later one counts.
        let redo = result(3, &shard_items(1), LATER, &|r| r.hardware = "gpu".into());
        parts.push(part_by(3, &j.cid, 1, &redo, None));
        results.push(redo.clone());
        let c = run(&[j], &parts, &results);
        assert_eq!(c.scores[0].results[1], redo.cid);
    }

    #[test]
    fn shards_that_do_not_belong_together_are_left_out() {
        let j = job(N);
        let (results, parts) = all_shards(&j.cid);
        let jobs = std::slice::from_ref(&j);
        let swap = |bad: HostResult| {
            let mut r = results.clone();
            let mut p = parts.clone();
            p[3] = part_by(5, &j.cid, 3, &bad, None);
            r[3] = bad;
            run(jobs, &p, &r).scores[0].have.clone()
        };
        let items = shard_items(3);
        assert_eq!(swap(result(5, &items, T, &|_| {})), [0, 1, 2, 3]);
        // Another harness version, other data, another number of items.
        let other = result(5, &items, T, &|r| r.config.harness_version = "2".into());
        assert_eq!(swap(other), [0, 1, 2]);
        let data = result(5, &items, T, &|r| r.data_sha256 = "b".repeat(64));
        assert_eq!(swap(data), [0, 1, 2]);
        assert_eq!(swap(result(5, &items[..5], T, &|_| {})), [0, 1, 2]);
        // A value that is not the mean of its items, and a result without items.
        let lie = result(5, &items, T, &|r| r.value_micro = 999_999);
        assert_eq!(swap(lie), [0, 1, 2]);
        let bare = result(5, &items, T, &|r| r.item_scores_micro.clear());
        assert_eq!(swap(bare), [0, 1, 2]);
    }

    #[test]
    fn a_wrong_size_with_the_best_rank_does_not_take_the_shard() {
        let j = job(N);
        let (mut results, mut parts) = all_shards(&j.cid);
        // Some key ranks before key 2 for shard 0; it ran only five items.
        let best = (10..=250u8)
            .find(|k| {
                claim_rank(&j.cid, 0, "primary", &hexkey(*k))
                    < claim_rank(&j.cid, 0, "primary", &hexkey(2))
            })
            .unwrap();
        let short = result(best, &shard_items(0)[..5], T, &|_| {});
        parts.push(part_by(best, &j.cid, 0, &short, None));
        results.push(short);
        let c = run(&[j], &parts, &results);
        assert!(c.scores[0].complete);
        assert_eq!(c.scores[0].results[0], results[0].cid);
    }

    #[test]
    fn a_job_in_one_piece_is_left_alone() {
        let j = job(1);
        let r = result(2, &list(), T, &|_| {});
        let p = part_by(2, &j.cid, 0, &r, None);
        let c = run(&[j], &[p], &[r]);
        assert!(c.scores.is_empty() && c.members.is_empty());
    }

    #[test]
    fn reproduced_needs_a_second_run_of_every_shard() {
        let j = job(N);
        let (mut results, mut parts) = all_shards(&j.cid);
        let mut again = |s: u32, items: &[i64], seed: u8| {
            let r = result(seed, items, LATER, &|_| {});
            let first = results[s as usize].cid.clone();
            parts.push(part_by(seed, &j.cid, s, &r, Some(("verify", &first))));
            results.push(r);
            let c = run(std::slice::from_ref(&j), &parts, &results);
            c.scores[0].reproduced
        };
        assert!(!again(0, &shard_items(0), 6));
        assert!(!again(1, &shard_items(1), 6));
        assert!(!again(2, &shard_items(2), 7));
        // The last check disagrees; then one that agrees arrives.
        assert!(!again(3, &vec![0; shard_items(3).len()], 7));
        assert!(again(3, &shard_items(3), 8));
    }

    #[test]
    fn a_rejected_run_is_replaced_by_the_run_that_stands() {
        let j = job(N);
        let (mut results, mut parts) = all_shards(&j.cid);
        // Key 2 lied about shard 0; two re-runs agree with each other against it.
        let lie = result(2, &vec![ONE; shard_items(0).len()], T, &|_| {});
        parts[0] = part_by(2, &j.cid, 0, &lie, None);
        results[0] = lie.clone();
        for (seed, role) in [(6, "verify"), (7, "tiebreak")] {
            let r = result(seed, &shard_items(0), LATER, &|_| {});
            parts.push(part_by(seed, &j.cid, 0, &r, Some((role, &lie.cid))));
            results.push(r);
        }
        let jobs = [j];
        let index = Index::build(&jobs, &parts, &results).unwrap();
        let believed = combine(&index, None, None, DEFAULT_TOLERANCE);
        assert_eq!(believed.scores[0].results[0], lie.cid);
        let rules = TallyRules {
            admitted: None,
            tol_permille: DEFAULT_TOLERANCE,
        };
        let t = tally(&jobs, &[], &parts, &results, &rules).unwrap();
        let c = combine(&index, Some(&t), None, DEFAULT_TOLERANCE);
        let s = &c.scores[0];
        assert_eq!(s.item_scores_micro, list());
        assert!(s.results[0] == results[4].cid || s.results[0] == results[5].cid);
        assert_eq!(c.members.len(), 6);
    }

    #[test]
    fn strangers_only_fill_gaps() {
        let j = job(N);
        let (mut results, mut parts) = all_shards(&j.cid);
        let trusted: Vec<String> = (2..=4).map(hexkey).collect(); // key 5, which ran shard 3, is a stranger too
                                                                  // Strangers file every shard: all wrong, in a setting of their own, and under keys made to rank first.
        let false_items = |s: u32| vec![0; shard_items(s).len()];
        for s in 0..N {
            let first = claim_rank(&j.cid, s, "primary", &hexkey(2 + s as u8));
            // Another key for each shard: two shards of one key with equal answers would be one record.
            let seed = (20 + 55 * s as u8..=255)
                .find(|k| claim_rank(&j.cid, s, "primary", &hexkey(*k)) < first)
                .unwrap();
            let same = result(seed, &false_items(s), T, &|_| {});
            let own = result(seed, &false_items(s), T, &|r| r.config.seed = 7);
            for r in [same, own] {
                parts.push(part_by(seed, &j.cid, s, &r, None));
                results.push(r);
            }
        }
        let jobs = [j];
        let index = Index::build(&jobs, &parts, &results).unwrap();
        // Without a list all keys are alike, and the made-up ranks win.
        let open = combine(&index, None, None, DEFAULT_TOLERANCE)
            .scores
            .remove(0);
        assert_eq!(open.value_micro, 0);
        // With it, the runs of the trusted keys count, and a stranger's run only where they have none.
        let s = combine(&index, None, Some(&trusted), DEFAULT_TOLERANCE)
            .scores
            .remove(0);
        let cids: Vec<String> = results[..3].iter().map(|r| r.cid.clone()).collect();
        assert_eq!((&s.results[..3], s.config.seed), (&cids[..], 1));
        assert!(s.complete && !s.reproduced);
        // A stranger's second run reproduces nothing; a trusted key's second run does.
        let by = |seed: u8| {
            let j2 = job(2);
            let (a, b) = (
                result(2, &shard_items(0), T, &|_| {}),
                result(3, &shard_items(1), T, &|_| {}),
            );
            let (c, d) = (
                result(seed, &shard_items(0), LATER, &|_| {}),
                result(seed, &shard_items(1), LATER, &|_| {}),
            );
            let p = [
                part_by(2, &j2.cid, 0, &a, None),
                part_by(3, &j2.cid, 1, &b, None),
                part_by(seed, &j2.cid, 0, &c, Some(("verify", &a.cid))),
                part_by(seed, &j2.cid, 1, &d, Some(("verify", &b.cid))),
            ];
            let (jobs, results) = ([j2], [a, b, c, d]);
            let index = Index::build(&jobs, &p, &results).unwrap();
            combine(&index, None, Some(&trusted), DEFAULT_TOLERANCE).scores[0].reproduced
        };
        assert!(by(4) && !by(30));
    }

    #[test]
    fn list_sizes_and_shard_lengths_agree() {
        for shards in [1u32, 2, 3, 7, 256] {
            for n in [1u64, 2, 5, 255, 256, 257, 1319] {
                let sizes: BTreeSet<(u32, u32)> = (0..shards)
                    .map(|s| (s, shard_len(n, shards, s) as u32))
                    .filter(|(_, k)| *k > 0)
                    .collect();
                let sum: u64 = sizes.iter().map(|(_, k)| u64::from(*k)).sum();
                assert_eq!(sum, n);
                let got = list_size(shards, &sizes).unwrap();
                for (s, k) in &sizes {
                    assert_eq!(shard_len(got, shards, *s), u64::from(*k), "{shards} {n}");
                }
            }
        }
        assert_eq!(list_size(4, &BTreeSet::new()), None);
        // Two shards of a list of about 100 against three of one of about 1000: the larger group wins.
        let mixed = BTreeSet::from([(0, 25), (1, 25), (1, 250), (2, 250), (3, 250)]);
        assert_eq!(shard_len(list_size(4, &mixed).unwrap(), 4, 2), 250);
    }

    #[test]
    fn means_round_and_never_overflow() {
        assert_eq!(mean(&[]), None);
        assert_eq!(mean(&[1, 2]), Some(2));
        assert_eq!(mean(&[-1, -2]), Some(-2));
        assert_eq!(mean(&[i64::MAX, i64::MAX]), Some(i64::MAX));
        let (lo, hi) = interval(&[0, 500_000, ONE], 500_000);
        assert!(lo < 500_000 && 500_000 < hi);
        assert_eq!(interval(&[ONE; 10], ONE).1, ONE);
    }

    #[test]
    fn too_many_records_are_refused() {
        let j = job(1);
        let many = vec![j; MAX_RECORDS + 1];
        assert_eq!(
            Index::build(&many, &[], &[]).err(),
            Some("too_many_records")
        );
    }
}
