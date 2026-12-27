// =============================================================================
// File: crates/nexus-bench/src/score.rs
// Purpose: the scorer (plan row NBS-3, sections 6.3-6.6 and 7.1): turns verified result and import records into
//          per-benchmark gap-closed values, axis scores, type scores per model signature and the NEXUS Universal
//          Score U, with coverage, provisional flags, provenance shares, discrepancy flags and a deterministic
//          bootstrap confidence interval.
// Inputs / trust boundaries: only records that passed `record::verify_result` / `record::verify_import` (signature
//          and shape checks) reach this file; the registry and profiles are compiled in. Values are still
//          finite-checked here because they are untrusted numbers from the network (CWE-20).
// Outputs: a `Report` per model, serialisable to JSON with integer scores (0..1000) so the published text is stable.
// Security controls: CWE-20 / CWE-369 (no NaN, no division by zero: every denominator is checked), CWE-400 (bounded
//          bootstrap rounds and observation counts), CWE-345 (community claims, tier I3, are shown but never scored;
//          a network run always wins over an imported number for the same benchmark), NIST AU-10 / SI-7 (pure,
//          deterministic: the bootstrap is seeded from SHA-256 of the inputs, so anyone can recompute a score).
// Dependencies: sha2 (seed), serde (report).
// =============================================================================

//! Axis, type and universal scores.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::host::HostResult;
use crate::normalize::gap_closed;
use crate::parts::{Combined, JobScore};
use crate::profile::Profiles;
use crate::record::{from_micro, ImportTier, UsageFacts, VerifiedImport, VerifiedResult};
use crate::registry::{Benchmark, MetricKind, Registry};
use crate::tally::Tally;

/// Most observations one model may bring to one scoring run (CWE-400).
pub const MAX_OBSERVATIONS: usize = 10_000;
/// Default and largest bootstrap rounds.
pub const DEFAULT_ROUNDS: u32 = 200;
pub const MAX_ROUNDS: u32 = 2_000;
/// Two values closer than this in gap-closed units agree when either side has no interval.
pub const POINT_TOLERANCE: f64 = 0.02;
/// Least coverage of a type's weighted axes for a non-provisional type score (plan 6.4).
pub const MIN_COVERAGE: f64 = 0.6;
/// Least benchmarks behind a non-provisional type score (plan 6.6).
pub const MIN_BENCHMARKS: usize = 3;
/// Least known items behind a non-provisional type score when every item count is known (plan 6.6).
pub const MIN_ITEMS: u64 = 300;

/// Provenance of one observation (plan section 7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Provenance {
    /// Network run reproduced by a second independent provider within tolerance.
    N2,
    /// Network run, one provider.
    N1,
    /// Independent third party.
    I1,
    /// Vendor or author self-report.
    I2,
    /// Community claim (shown, never scored).
    I3,
}

impl Provenance {
    /// Trust weight that multiplies q_b; `None` = never scored.
    pub fn trust(self) -> Option<f64> {
        match self {
            Provenance::N2 => Some(1.0),
            Provenance::N1 => Some(0.9),
            Provenance::I1 => Some(0.85),
            Provenance::I2 => Some(0.6),
            Provenance::I3 => None,
        }
    }
    pub fn is_network(self) -> bool {
        matches!(self, Provenance::N2 | Provenance::N1)
    }
    /// Badge text shown next to the number.
    pub fn badge(self) -> &'static str {
        match self {
            Provenance::N2 => "Verified (network)",
            Provenance::N1 => "Network",
            Provenance::I1 => "Imported, independent",
            Provenance::I2 => "Imported, self-reported",
            Provenance::I3 => "Unverified claim",
        }
    }
}

/// Which evidence a report counts (plan 7.1 "two published views").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum View {
    AllEvidence,
    NetworkOnly,
}

/// One number for one benchmark, ready for scoring.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Observation {
    pub benchmark: String,
    /// Raw value in the registry unit.
    pub value: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ci: Option<(f64, f64)>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub n_items: Option<u32>,
    /// Per-item scores in the raw unit (network runs of accuracy-type benchmarks).
    #[serde(skip)]
    pub items: Vec<f64>,
    pub provenance: Provenance,
    /// Where it came from: `result:<producer key prefix>`, `job:<job CID>` (put together from the job's shards) or
    /// the import's citation.
    pub source: String,
    /// The model's name as this record states it (shown, so a reader sees which names were joined).
    pub model_name: String,
    /// Speed and usage of the run (network results that carried them; NBS-12). Never used in any score.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<UsageView>,
}

/// Speed and usage of one run, as shown beside a score (plan section 6.9). Never part of U (owner triangle rule).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct UsageView {
    /// Hardware class the provider advertised for the run.
    pub hardware: String,
    pub wall_seconds: f64,
    pub completion_tokens: u64,
    /// Generated tokens per wall-clock second over the whole run.
    pub tokens_per_second: f64,
    /// Generated tokens per item.
    pub tokens_per_item: f64,
    /// Generated tokens per solved item (`None` when the benchmark has no per-item 0/1 scores or nothing was solved).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tokens_per_solved: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_token_ms_p50: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peak_memory_mib: Option<u64>,
}

impl UsageView {
    /// Derives the shown numbers from checked facts.
    ///
    /// `n_items` must be above zero and `facts.wall_ms` above zero (both guaranteed by the record checks); the
    /// guards below repeat that so no division by zero is possible here either (CWE-369).
    /// `solved` is the sum of per-item scores when the record carried them.
    #[must_use]
    pub fn new(
        facts: &UsageFacts,
        hardware: &str,
        n_items: u32,
        solved: Option<f64>,
    ) -> Option<Self> {
        if facts.wall_ms == 0 || n_items == 0 {
            return None;
        }
        // Token counts are capped at 1e12 by the record check, so the f64 conversion is exact enough.
        #[allow(clippy::cast_precision_loss)]
        let toks = facts.completion_tokens as f64;
        #[allow(clippy::cast_precision_loss)]
        let secs = facts.wall_ms as f64 / 1000.0;
        Some(Self {
            hardware: hardware.to_string(),
            wall_seconds: secs,
            completion_tokens: facts.completion_tokens,
            tokens_per_second: toks / secs,
            tokens_per_item: toks / f64::from(n_items),
            tokens_per_solved: solved
                .filter(|s| s.is_finite() && *s >= 1.0)
                .map(|s| toks / s),
            first_token_ms_p50: facts.first_token_ms_p50,
            peak_memory_mib: facts.peak_memory_mib,
        })
    }
}

/// Something the collector or scorer set aside or wants shown.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Note {
    pub model: String,
    pub benchmark: String,
    pub code: String,
}

/// Name key for models without a CID (NBS-24): lowercase letters and digits only, so the same name written
/// differently by different sources joins (`gpt-6.3-astra_max` = `GPT-6.3 Astra (Max)`), while any real difference
/// (another date, size or effort setting) keeps them apart. Empty when the name has no letter or digit.
pub fn name_key(name: &str) -> String {
    name.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Key that groups records of one model: the artefact CID, or `name:<name key>` for models without one.
pub fn model_key_result(r: &VerifiedResult) -> String {
    r.record.model_cid.clone()
}

/// See [`model_key_result`].
pub fn model_key_import(i: &VerifiedImport) -> String {
    match &i.record.model_cid {
        Some(c) => c.clone(),
        // NBS-24: publisher-org owners dropped and reviewed aliases applied (see aliases.rs).
        None => match crate::aliases::Aliases::builtin().key(&i.record.model_id) {
            k if k.is_empty() => format!("id:{}", i.record.model_id),
            k => format!("name:{k}"),
        },
    }
}

fn finite_ci(lo: Option<i64>, hi: Option<i64>) -> Option<(f64, f64)> {
    match (lo, hi) {
        (Some(l), Some(h)) => Some((from_micro(l), from_micro(h))),
        _ => None,
    }
}

/// Two observations agree when their gap-closed intervals overlap (or, without intervals, lie within
/// [`POINT_TOLERANCE`]).
fn agree(reg: &Registry, a: &Observation, b: &Observation) -> bool {
    let Some(bench) = reg.get(&a.benchmark) else {
        return false;
    };
    let span = |o: &Observation| {
        let g = gap_closed(bench, o.value);
        match o.ci {
            Some((l, h)) => {
                let (x, y) = (gap_closed(bench, l), gap_closed(bench, h));
                (x.min(y).min(g), x.max(y).max(g))
            }
            None => (g - POINT_TOLERANCE / 2.0, g + POINT_TOLERANCE / 2.0),
        }
    };
    let (al, ah) = span(a);
    let (bl, bh) = span(b);
    al <= bh && bl <= ah
}

/// One network number for a benchmark, with the keys behind it.
struct Run<'a> {
    producers: Vec<&'a str>,
    /// Known to be reproduced already: every shard of the job was run again by another key.
    reproduced: bool,
    obs: Observation,
}

/// Runs that can be compared with each other: (model, benchmark, item data digest) -> runs.
type Runs<'a> = BTreeMap<(String, String, String), Vec<Run<'a>>>;

/// The registry's benchmark for a network run, or the reason why the run can't be scored.
fn benchmark_of<'r>(
    reg: &'r Registry,
    id: &str,
    version: &str,
) -> Result<&'r Benchmark, &'static str> {
    let b = reg.get(id).ok_or("unknown_benchmark")?;
    if b.version != version {
        return Err("version_mismatch");
    }
    Ok(b)
}

/// The per-item scores in the raw unit, for benchmarks whose score is the share of right items.
fn unit_items(b: &Benchmark, items_micro: &[i64]) -> Vec<f64> {
    if matches!(b.metric, MetricKind::Accuracy) {
        items_micro.iter().map(|v| from_micro(*v)).collect()
    } else {
        Vec::new()
    }
}

/// Usage of a run as shown beside its score; `items` are the scores of [`unit_items`].
fn usage_view(
    facts: Option<&UsageFacts>,
    hardware: &str,
    n: u32,
    items: &[f64],
) -> Option<UsageView> {
    let solved = (!items.is_empty()).then(|| items.iter().sum::<f64>());
    UsageView::new(facts?, hardware, n, solved)
}

/// Groups verified records by model and turns them into observations.
///
/// - Results whose benchmark is unknown or whose version differs from the registry are set aside (`unknown_benchmark`,
///   `version_mismatch`): a different version has different items, so its number is not comparable.
/// - A result becomes N2 when another producer key ran the same model, benchmark, version and data digest and the
///   two agree; otherwise N1. One producer counts once per benchmark (its latest run).
/// - Imports keep their tier; an import naming a different benchmark version gets a `version_differs` note but is kept
///   (sources rarely state versions; the badge and citation say what was imported).
///
/// A result that is one shard of a job counts here as a run of its own; [`collect_queue`] puts shards together.
pub fn collect(
    reg: &Registry,
    results: &[VerifiedResult],
    imports: &[VerifiedImport],
) -> (BTreeMap<String, Vec<Observation>>, Vec<Note>) {
    gather(reg, results.iter(), &[], imports, Vec::new())
}

/// [`collect`] for records that came with their queue records (NBS-36).
///
/// - Results that belong to a sharded job (`jobs`, from [`crate::parts::combine`]) don't count on their own; the job
///   counts as one run. It becomes N2 when every shard was run again by another key and agrees, or when a run by
///   other producers agrees with it. A job with missing shards counts with the items it has (`job_incomplete`).
/// - Results that this peer's own `tally` rejected are set aside (`rejected_by_reruns`); the re-runs count.
pub fn collect_queue(
    reg: &Registry,
    results: &[HostResult],
    imports: &[VerifiedImport],
    jobs: &Combined,
    tally: Option<&Tally>,
) -> (BTreeMap<String, Vec<Observation>>, Vec<Note>) {
    let rejected = tally.map(Tally::rejected).unwrap_or_default();
    let mut notes = Vec::new();
    let whole = results.iter().filter(|r| !jobs.members.contains(&r.cid));
    let (out_of, counted): (Vec<_>, Vec<_>) =
        whole.partition(|r| rejected.contains(r.cid.as_str()));
    for r in out_of {
        notes.push(Note {
            model: model_key_result(&r.result),
            benchmark: r.result.record.benchmark.clone(),
            code: "rejected_by_reruns".into(),
        });
    }
    let counted = counted.into_iter().map(|r| &r.result);
    gather(reg, counted, &jobs.scores, imports, notes)
}

/// The body of [`collect`] and [`collect_queue`].
fn gather<'a>(
    reg: &Registry,
    results: impl Iterator<Item = &'a VerifiedResult>,
    jobs: &'a [JobScore],
    imports: &[VerifiedImport],
    mut notes: Vec<Note>,
) -> (BTreeMap<String, Vec<Observation>>, Vec<Note>) {
    let mut out: BTreeMap<String, Vec<Observation>> = BTreeMap::new();
    let mut runs: Runs<'a> = BTreeMap::new();

    // (model, benchmark, data digest, producer) -> latest result
    let mut latest: BTreeMap<(String, &str, &str, &str), &VerifiedResult> = BTreeMap::new();
    for r in results {
        let model = model_key_result(r);
        let rec = &r.record;
        if let Err(code) = benchmark_of(reg, &rec.benchmark, &rec.benchmark_version) {
            notes.push(Note {
                model,
                benchmark: rec.benchmark.clone(),
                code: code.into(),
            });
            continue;
        }
        // SECURITY: one vote per producer key; a provider cannot "reproduce" its own run (CWE-345).
        let slot = latest
            .entry((model, &rec.benchmark, &rec.data_sha256, &r.producer_key))
            .or_insert(r);
        if rec.created_at > slot.record.created_at {
            *slot = r;
        }
    }
    for ((model, bench, data, key), r) in latest {
        let (rec, Some(b)) = (&r.record, reg.get(bench)) else {
            continue;
        };
        let items = unit_items(b, &rec.item_scores_micro);
        let usage = usage_view(rec.usage.as_ref(), &rec.hardware, rec.n_items, &items);
        runs.entry((model, bench.into(), data.into()))
            .or_default()
            .push(Run {
                producers: vec![key],
                reproduced: false,
                obs: Observation {
                    benchmark: bench.into(),
                    value: from_micro(rec.value_micro),
                    ci: finite_ci(rec.ci_low_micro, rec.ci_high_micro),
                    n_items: Some(rec.n_items),
                    items,
                    provenance: Provenance::N1,
                    source: format!("result:{}", &key[..key.len().min(16)]),
                    model_name: rec.model_name.clone(),
                    usage,
                },
            });
    }

    // Jobs put together from their shards: one per group of producers, the one with the most items, then the newest.
    let mut best: BTreeMap<(&str, &str, &str, &[String]), &JobScore> = BTreeMap::new();
    for j in jobs {
        let mut note = |code: &str| {
            notes.push(Note {
                model: j.model_cid.clone(),
                benchmark: j.benchmark.clone(),
                code: code.into(),
            });
        };
        if let Err(code) = benchmark_of(reg, &j.benchmark, &j.benchmark_version) {
            note(code);
            continue;
        }
        if !j.complete {
            note("job_incomplete");
        }
        // SECURITY: a provider cannot fill a model's page with jobs that it posted under fresh keys (CWE-345).
        let slot = best
            .entry((&j.model_cid, &j.benchmark, &j.data_sha256, &j.producers))
            .or_insert(j);
        let rank = |x: &JobScore| (x.n_items, x.created_at.clone(), x.job_cid.clone());
        if rank(j) > rank(slot) {
            *slot = j;
        }
    }
    for ((model, bench, data, producers), j) in best {
        let Some(b) = reg.get(bench) else {
            continue;
        };
        let items = unit_items(b, &j.item_scores_micro);
        let usage = j
            .usage
            .as_ref()
            .and_then(|u| usage_view(Some(&u.facts), &u.hardware, j.n_items, &items));
        runs.entry((model.into(), bench.into(), data.into()))
            .or_default()
            .push(Run {
                producers: producers.iter().map(String::as_str).collect(),
                reproduced: j.reproduced,
                obs: Observation {
                    benchmark: bench.into(),
                    value: from_micro(j.value_micro),
                    ci: Some((from_micro(j.ci_low_micro), from_micro(j.ci_high_micro))),
                    n_items: Some(j.n_items),
                    items,
                    provenance: Provenance::N1,
                    source: format!("job:{}", j.job_cid),
                    model_name: j.model_name.clone(),
                    usage,
                },
            });
    }
    for ((model, _, _), group) in runs {
        for r in &group {
            // SECURITY: only runs without a common producer confirm each other (CWE-345).
            let confirmed = r.reproduced
                || group.iter().any(|o| {
                    o.producers.iter().all(|k| !r.producers.contains(k))
                        && agree(reg, &r.obs, &o.obs)
                });
            let mut o = r.obs.clone();
            if confirmed {
                o.provenance = Provenance::N2;
            }
            out.entry(model.clone()).or_default().push(o);
        }
    }

    for i in imports {
        let model = model_key_import(i);
        let rec = &i.record;
        let Some(b) = reg.get(&rec.benchmark) else {
            notes.push(Note {
                model,
                benchmark: rec.benchmark.clone(),
                code: "unknown_benchmark".into(),
            });
            continue;
        };
        if rec.benchmark_version != b.version {
            notes.push(Note {
                model: model.clone(),
                benchmark: rec.benchmark.clone(),
                code: "version_differs".into(),
            });
        }
        out.entry(model).or_default().push(Observation {
            benchmark: rec.benchmark.clone(),
            value: from_micro(rec.value_micro),
            ci: finite_ci(rec.ci_low_micro, rec.ci_high_micro),
            n_items: rec.n_items,
            items: Vec::new(),
            provenance: match rec.tier {
                ImportTier::I1 => Provenance::I1,
                ImportTier::I2 => Provenance::I2,
                ImportTier::I3 => Provenance::I3,
            },
            source: rec.citation(),
            model_name: rec.model_id.clone(),
            usage: None,
        });
    }
    (out, notes)
}

/// The observation chosen for one benchmark.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BenchmarkScore {
    pub benchmark: String,
    pub axis: String,
    pub value: f64,
    /// Gap closed, 0..1.
    pub g: f64,
    /// q_b * trust.
    pub weight: f64,
    pub provenance: Provenance,
    pub source: String,
    /// Other scorable observations for this benchmark disagree with the chosen one (plan 7.1 discrepancy flag).
    pub differs_from: Vec<String>,
    /// Number of observations not counted (lower trust, or I3).
    pub not_counted: usize,
    /// Speed and usage of the chosen run, when it carried them (NBS-12). Shown, never scored.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<UsageView>,
}

/// One type (signature) score.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TypeScore {
    pub signature: String,
    pub family: String,
    /// 0..1000.
    pub score: u32,
    pub ci_low: u32,
    pub ci_high: u32,
    /// Share of the type's weighted axes present, in thousandths.
    pub coverage_milli: u32,
    pub provisional: bool,
    pub benchmarks: usize,
    /// Axis -> 0..1000.
    pub axes: BTreeMap<String, u32>,
    #[serde(skip)]
    pub raw: f64,
}

/// A model's full score report.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Report {
    pub model: String,
    /// Every name the model's records use (more than one when sources were joined by name key).
    pub names: Vec<String>,
    pub scoring_version: String,
    pub view: View,
    pub benchmarks: Vec<BenchmarkScore>,
    pub types: Vec<TypeScore>,
    /// Quality Q in thousandths.
    pub quality_milli: u32,
    /// Breadth B in thousandths.
    pub breadth_milli: u32,
    /// NEXUS Universal Score 0..1000; `None` until one type score is not provisional (plan 6.6).
    pub universal: Option<u32>,
    pub universal_ci: Option<(u32, u32)>,
    /// Peak view (beta = 0) = 1000 * Q.
    pub peak: Option<u32>,
    /// Share of counted weight that is imported, in thousandths ("62 % imported").
    pub imported_milli: u32,
    pub bootstrap_rounds: u32,
    /// Value view (NBS-12, plan 6.9 and 10): score per GiB of memory and speed, from the counted runs that carried
    /// usage facts. Shown and sortable, never part of any score.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<ValueView>,
}

/// Score set against what it costs to run (plan 6.9: "a value view divides type score by memory or by cost").
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ValueView {
    /// The type score used: the best firm (non-provisional) type, else the best type.
    pub signature: String,
    pub score: u32,
    /// Hardware classes of the runs (speed is only comparable within one class).
    pub hardware: Vec<String>,
    /// Largest peak memory among the runs, MiB.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peak_memory_mib: Option<u64>,
    /// Type score points per GiB of that peak memory, one decimal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score_per_gib: Option<f64>,
    /// Median generated tokens per second over the runs.
    pub tokens_per_second: f64,
    /// Median generated tokens per solved item over the runs that report it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tokens_per_solved: Option<f64>,
}

fn median(v: &mut [f64]) -> Option<f64> {
    if v.is_empty() {
        return None;
    }
    v.sort_by(f64::total_cmp);
    let n = v.len();
    Some(if n % 2 == 1 {
        v[n / 2]
    } else {
        (v[n / 2 - 1] + v[n / 2]) / 2.0
    })
}

/// Builds the value view from the chosen benchmarks' usage; `None` without any usage or type score.
fn value_view(benchmarks: &[BenchmarkScore], types: &[TypeScore]) -> Option<ValueView> {
    let used: Vec<&UsageView> = benchmarks.iter().filter_map(|b| b.usage.as_ref()).collect();
    if used.is_empty() {
        return None;
    }
    let t = types
        .iter()
        .filter(|t| !t.provisional)
        .max_by_key(|t| t.score)
        .or_else(|| types.iter().max_by_key(|t| t.score))?;
    let peak = used.iter().filter_map(|u| u.peak_memory_mib).max();
    // SECURITY: peak memory is checked > 0 by the record checks; guard the division again (CWE-369).
    let per_gib = peak
        .filter(|m| *m > 0)
        .map(|m| (f64::from(t.score) / (m as f64 / 1024.0) * 10.0).round() / 10.0);
    let mut tps: Vec<f64> = used.iter().map(|u| u.tokens_per_second).collect();
    let mut solved: Vec<f64> = used.iter().filter_map(|u| u.tokens_per_solved).collect();
    let hardware: BTreeSet<String> = used.iter().map(|u| u.hardware.clone()).collect();
    Some(ValueView {
        signature: t.signature.clone(),
        score: t.score,
        hardware: hardware.into_iter().collect(),
        peak_memory_mib: peak,
        score_per_gib: per_gib,
        tokens_per_second: median(&mut tps)?,
        tokens_per_solved: median(&mut solved),
    })
}

/// Picks the observation that counts for each benchmark: highest trust, then most items, then the smallest source
/// text (deterministic). I3 and, in the network view, imports are never picked.
fn choose<'a>(
    reg: &Registry,
    obs: &'a [Observation],
    view: View,
) -> BTreeMap<String, (&'a Observation, Vec<&'a Observation>)> {
    let mut by: BTreeMap<String, Vec<&Observation>> = BTreeMap::new();
    for o in obs {
        if reg.get(&o.benchmark).is_some() && o.value.is_finite() {
            by.entry(o.benchmark.clone()).or_default().push(o);
        }
    }
    let mut out = BTreeMap::new();
    for (b, mut list) in by {
        list.sort_by(|x, y| {
            x.provenance
                .cmp(&y.provenance)
                .then(y.n_items.unwrap_or(0).cmp(&x.n_items.unwrap_or(0)))
                .then(x.source.cmp(&y.source))
        });
        let pick = list.iter().copied().find(|o| {
            o.provenance.trust().is_some()
                && (view == View::AllEvidence || o.provenance.is_network())
        });
        if let Some(p) = pick {
            out.insert(b, (p, list));
        }
    }
    out
}

fn power_mean(pairs: &[(f64, f64)], p: f64) -> Option<f64> {
    let wsum: f64 = pairs.iter().map(|(w, _)| *w).sum();
    if wsum <= 0.0 || pairs.is_empty() {
        return None;
    }
    let s: f64 = pairs
        .iter()
        .map(|(w, x)| w * x.max(0.0).powf(p))
        .sum::<f64>()
        / wsum;
    Some(s.powf(1.0 / p))
}

fn milli(x: f64) -> u32 {
    if x.is_finite() {
        (x.clamp(0.0, 1.0) * 1000.0).round() as u32
    } else {
        0
    }
}

/// Q, B, U and peak from type scores (plan 6.5). `types` = (signature, score 0..1).
/// Signatures of the cross-modal family count in Q (as their own entry) but not in B.
pub fn universal(prof: &Profiles, types: &[(String, f64)]) -> Option<(f64, f64, f64, f64)> {
    if types.is_empty() {
        return None;
    }
    // Equal family weights d_f = 1 (the demand-weighted switch is a later row).
    let q = power_mean(
        &types.iter().map(|(_, t)| (1.0, *t)).collect::<Vec<_>>(),
        prof.p(),
    )?;
    let mut best: BTreeMap<&str, f64> = BTreeMap::new();
    for (s, t) in types {
        if let Some(sp) = prof.signatures.get(s) {
            let e = best.entry(sp.family.as_str()).or_insert(0.0);
            *e = e.max(*t);
        }
    }
    let n = prof.families.len() as f64;
    let b = prof
        .families
        .iter()
        .map(|f| (best.get(f.as_str()).copied().unwrap_or(0.0) / prof.tau()).min(1.0))
        .sum::<f64>()
        / n;
    let u = q.powf(1.0 - prof.beta()) * b.powf(prof.beta());
    Some((q, b, u, q))
}

struct TypeRaw {
    score: f64,
    coverage: f64,
    benchmarks: usize,
    items_known: Option<u64>,
    axes: BTreeMap<String, f64>,
}

/// Type score of signature `sig` from chosen (benchmark -> (g, weight)) values.
fn type_score(
    reg: &Registry,
    prof: &Profiles,
    sig: &str,
    chosen: &BTreeMap<String, (f64, f64, Option<u32>)>,
) -> Option<TypeRaw> {
    let sp = prof.signatures.get(sig)?;
    let mut axis_acc: BTreeMap<String, (f64, f64)> = BTreeMap::new();
    let mut n = 0usize;
    let mut items: Option<u64> = Some(0);
    for (b, (g, w, ni)) in chosen {
        let Some(bench) = reg.get(b) else { continue };
        if !bench.signatures.iter().any(|s| s == sig)
            || sp.axes.get(&bench.axis).copied().unwrap_or(0) == 0
        {
            continue;
        }
        let e = axis_acc.entry(bench.axis.clone()).or_insert((0.0, 0.0));
        e.0 += w * g;
        e.1 += w;
        n += 1;
        items = match (items, ni) {
            (Some(a), Some(k)) => Some(a + u64::from(*k)),
            _ => None,
        };
    }
    let mut axes = BTreeMap::new();
    let mut pairs = Vec::new();
    let mut present_w = 0.0;
    let total_w: f64 = sp.axes.values().map(|w| f64::from(*w)).sum();
    for (a, (num, den)) in axis_acc {
        if den <= 0.0 {
            continue;
        }
        let w = f64::from(sp.axes[&a]);
        let v = num / den;
        present_w += w;
        pairs.push((w, v));
        axes.insert(a, v);
    }
    let score = power_mean(&pairs, prof.p())?;
    Some(TypeRaw {
        score,
        coverage: if total_w > 0.0 {
            present_w / total_w
        } else {
            0.0
        },
        benchmarks: n,
        items_known: items,
        axes,
    })
}

/// SplitMix64: tiny, fast, deterministic; seeded from SHA-256 (not used for anything secret).
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
    fn normal(&mut self) -> f64 {
        let u1 = self.unit().max(1e-12);
        let u2 = self.unit();
        (-2.0 * u1.ln()).sqrt() * (std::f64::consts::TAU * u2).cos()
    }
}

fn percentile(sorted: &[f64], q: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let i = ((sorted.len() - 1) as f64 * q).round() as usize;
    sorted[i.min(sorted.len() - 1)]
}

/// Scores one model.
///
/// `rounds` bootstrap rounds (0 = no interval; capped at [`MAX_ROUNDS`]). Each round resamples the benchmarks behind
/// every type score and, inside a benchmark, its items (network accuracy runs) or a normal draw inside its stated
/// interval; the 2.5 % and 97.5 % points give the 95 % interval (plan 6.6).
///
/// # Errors
/// `too_many_observations`.
pub fn score_model(
    reg: &Registry,
    prof: &Profiles,
    model: &str,
    obs: &[Observation],
    view: View,
    rounds: u32,
) -> Result<Report, String> {
    // SECURITY: bound the work one caller can ask for (CWE-400).
    if obs.len() > MAX_OBSERVATIONS {
        return Err("too_many_observations".into());
    }
    let rounds = rounds.min(MAX_ROUNDS);
    let picked = choose(reg, obs, view);
    let mut benchmarks = Vec::new();
    let mut chosen: BTreeMap<String, (f64, f64, Option<u32>)> = BTreeMap::new();
    let mut imported_w = 0.0;
    let mut total_w = 0.0;
    for (b, (o, all)) in &picked {
        let bench = reg.get(b).expect("chosen benchmarks exist");
        let g = gap_closed(bench, o.value);
        let w = f64::from(bench.quality_milli) / 1000.0 * o.provenance.trust().unwrap_or(0.0);
        let differs_from = all
            .iter()
            .filter(|x| {
                !std::ptr::eq(**x, *o) && x.provenance.trust().is_some() && !agree(reg, o, x)
            })
            .map(|x| format!("{:?}: {}", x.provenance, x.source))
            .collect();
        let not_counted = all.len() - 1;
        chosen.insert(b.clone(), (g, w, o.n_items));
        total_w += w;
        if !o.provenance.is_network() {
            imported_w += w;
        }
        benchmarks.push(BenchmarkScore {
            benchmark: b.clone(),
            axis: bench.axis.clone(),
            value: o.value,
            g,
            weight: w,
            provenance: o.provenance,
            source: o.source.clone(),
            differs_from,
            not_counted,
            usage: o.usage.clone(),
        });
    }

    let sigs: BTreeSet<&String> = prof.signatures.keys().collect();
    let mut types = Vec::new();
    for s in &sigs {
        let Some(t) = type_score(reg, prof, s, &chosen) else {
            continue;
        };
        let provisional = t.coverage < MIN_COVERAGE
            || t.benchmarks < MIN_BENCHMARKS
            || t.items_known.is_some_and(|n| n < MIN_ITEMS);
        types.push(TypeScore {
            signature: (*s).clone(),
            family: prof.signatures[*s].family.clone(),
            score: milli(t.score),
            ci_low: milli(t.score),
            ci_high: milli(t.score),
            coverage_milli: milli(t.coverage),
            provisional,
            benchmarks: t.benchmarks,
            axes: t.axes.iter().map(|(a, v)| (a.clone(), milli(*v))).collect(),
            raw: t.score,
        });
    }

    let pairs: Vec<(String, f64)> = types.iter().map(|t| (t.signature.clone(), t.raw)).collect();
    let u = universal(prof, &pairs);
    let any_firm = types.iter().any(|t| !t.provisional);
    let (q, b, uval, peak) = u.unwrap_or((0.0, 0.0, 0.0, 0.0));

    // Deterministic bootstrap.
    let mut universal_ci = None;
    if rounds > 0 && !chosen.is_empty() {
        let mut h = Sha256::new();
        h.update(reg.scoring_version.as_bytes());
        h.update([0]);
        h.update(model.as_bytes());
        for (b, (g, w, _)) in &chosen {
            h.update([0]);
            h.update(b.as_bytes());
            h.update(g.to_bits().to_le_bytes());
            h.update(w.to_bits().to_le_bytes());
        }
        let d = h.finalize();
        let mut rng = Rng(u64::from_le_bytes(d[..8].try_into().expect("8 bytes")));
        let keys: Vec<&String> = chosen.keys().collect();
        let mut per_type: BTreeMap<String, Vec<f64>> = BTreeMap::new();
        let mut us = Vec::new();
        for _ in 0..rounds {
            // Resample benchmarks with replacement; duplicates add weight like the classic bootstrap.
            let mut sample: BTreeMap<String, (f64, f64, Option<u32>)> = BTreeMap::new();
            for k in 0..keys.len() {
                let name = keys[rng.below(keys.len())];
                let (o, _) = &picked[name];
                let bench = reg.get(name).expect("exists");
                let v = if o.items.len() >= 2 {
                    let n = o.items.len();
                    (0..n).map(|_| o.items[rng.below(n)]).sum::<f64>() / n as f64
                } else if let Some((l, hi)) = o.ci {
                    o.value + rng.normal() * (hi - l) / 3.92
                } else {
                    o.value
                };
                let (_, w, ni) = chosen[name];
                let e = sample
                    .entry(format!("{name}#{k}"))
                    .or_insert((0.0, 0.0, ni));
                e.0 = gap_closed(bench, v);
                e.1 = w;
            }
            // Map the suffixed names back to benchmark ids for the type scorer.
            let mut pairs = Vec::new();
            for s in &sigs {
                let mut acc: BTreeMap<String, (f64, f64, Option<u32>)> = BTreeMap::new();
                for (k, v) in &sample {
                    let id = k.split('#').next().unwrap_or(k);
                    let e = acc.entry(id.to_string()).or_insert((0.0, 0.0, v.2));
                    // Weighted mean of duplicate draws, weight summed.
                    let tw = e.1 + v.1;
                    if tw > 0.0 {
                        e.0 = (e.0 * e.1 + v.0 * v.1) / tw;
                    }
                    e.1 = tw;
                }
                if let Some(t) = type_score(reg, prof, s, &acc) {
                    per_type.entry((*s).clone()).or_default().push(t.score);
                    pairs.push(((*s).clone(), t.score));
                }
            }
            if let Some((_, _, uu, _)) = universal(prof, &pairs) {
                us.push(uu);
            }
        }
        for t in &mut types {
            if let Some(v) = per_type.get_mut(&t.signature) {
                v.sort_by(f64::total_cmp);
                t.ci_low = milli(percentile(v, 0.025)).min(t.score);
                t.ci_high = milli(percentile(v, 0.975)).max(t.score);
            }
        }
        if any_firm && !us.is_empty() {
            us.sort_by(f64::total_cmp);
            let uu = milli(uval);
            universal_ci = Some((
                milli(percentile(&us, 0.025)).min(uu),
                milli(percentile(&us, 0.975)).max(uu),
            ));
        }
    }

    let names: BTreeSet<String> = obs.iter().map(|o| o.model_name.clone()).collect();
    let value = value_view(&benchmarks, &types);
    Ok(Report {
        model: model.to_string(),
        names: names.into_iter().collect(),
        scoring_version: reg.scoring_version.clone(),
        view,
        benchmarks,
        types,
        quality_milli: milli(q),
        breadth_milli: milli(b),
        universal: (any_firm && u.is_some()).then(|| milli(uval)),
        universal_ci,
        peak: (any_firm && u.is_some()).then(|| milli(peak)),
        imported_milli: if total_w > 0.0 {
            milli(imported_w / total_w)
        } else {
            0
        },
        bootstrap_rounds: rounds,
        value,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u_of(types: &[(&str, f64)]) -> u32 {
        let p = Profiles::builtin();
        let t: Vec<(String, f64)> = types.iter().map(|(s, v)| ((*s).to_string(), *v)).collect();
        milli(universal(&p, &t).unwrap().2)
    }

    #[test]
    fn worked_examples_from_the_plan() {
        // Plan section 6.5 table.
        assert_eq!(u_of(&[("t2t", 0.90)]), 549);
        assert_eq!(u_of(&[("t2i", 0.85)]), 526);
        assert_eq!(
            u_of(&[
                ("t2t", 0.80),
                ("it2t", 0.75),
                ("a2t", 0.70),
                ("t2a", 0.60),
                ("t2i", 0.55)
            ]),
            663
        );
        assert_eq!(
            u_of(&[
                ("t2t", 0.30),
                ("it2t", 0.30),
                ("a2t", 0.30),
                ("t2a", 0.30),
                ("t2i", 0.30)
            ]),
            317
        );
    }

    #[test]
    fn same_family_counts_once_in_breadth() {
        let p = Profiles::builtin();
        let (_, b, _, _) = universal(&p, &[("t2i".into(), 0.9), ("it2i".into(), 0.9)]).unwrap();
        assert!((b - 0.125).abs() < 1e-12);
        // Cross-modal adds to Q but not to B.
        let (_, b2, _, _) = universal(&p, &[("t2t".into(), 0.9), ("xmodal".into(), 0.9)]).unwrap();
        assert!((b2 - 0.125).abs() < 1e-12);
    }

    fn obs(b: &str, v: f64, p: Provenance, src: &str) -> Observation {
        Observation {
            benchmark: b.into(),
            value: v,
            ci: None,
            n_items: Some(500),
            items: Vec::new(),
            provenance: p,
            source: src.into(),
            model_name: "m".into(),
            usage: None,
        }
    }

    #[test]
    fn name_keys_join_spelling_not_versions() {
        assert_eq!(
            name_key("gpt-6.3-astra_max"),
            name_key("GPT-6.3 Astra (Max)")
        );
        assert_eq!(
            name_key("Claude 3.5 Sonnet (20241022)"),
            name_key("claude-3-5-sonnet-20241022")
        );
        assert_ne!(
            name_key("claude-3-5-sonnet-20240620"),
            name_key("claude-3-5-sonnet-20241022")
        );
        assert_ne!(name_key("model_high"), name_key("model_low"));
        assert_eq!(name_key("---"), "");
    }

    const MICRO: i64 = 1_000_000;

    /// A result as the collector gets it: `ok` right answers of `n`. The signature is not looked at here.
    fn host_result(cid: &str, key: &str, ok: usize, n: usize) -> HostResult {
        HostResult {
            cid: cid.into(),
            result: VerifiedResult {
                record: crate::record::ResultRecord {
                    format: crate::record::RESULT_FORMAT.into(),
                    model_cid: "model".into(),
                    model_name: "m".into(),
                    benchmark: "gsm8k".into(),
                    benchmark_version: "1".into(),
                    data_sha256: "a".repeat(64),
                    config: config(),
                    value_micro: ok as i64 * MICRO / n as i64,
                    ci_low_micro: None,
                    ci_high_micro: None,
                    n_items: n as u32,
                    item_scores_micro: (0..n).map(|i| i64::from(i < ok) * MICRO).collect(),
                    hardware: "cpu".into(),
                    created_at: "2026-12-26T09:00:00Z".into(),
                    usage: None,
                    sig: None,
                },
                producer_key: key.into(),
            },
        }
    }

    fn config() -> crate::record::RunConfig {
        crate::record::RunConfig {
            shots: 0,
            chain_of_thought: true,
            tools: false,
            thinking: "off".into(),
            temperature_milli: 0,
            seed: 0,
            harness: "h".into(),
            harness_version: "1".into(),
        }
    }

    /// A job of four shards with 60 % right answers, put together from runs by these keys.
    fn job_score(cid: &str, producers: &[&str], have: u32) -> JobScore {
        let n = have * 25;
        JobScore {
            job_cid: cid.into(),
            model_cid: "model".into(),
            model_name: "m".into(),
            benchmark: "gsm8k".into(),
            benchmark_version: "1".into(),
            data_sha256: "a".repeat(64),
            config: config(),
            shards: 4,
            have: (0..have).collect(),
            complete: have == 4,
            n_items: n,
            value_micro: 600_000,
            ci_low_micro: 500_000,
            ci_high_micro: 690_000,
            producers: producers.iter().map(|p| (*p).to_string()).collect(),
            results: Vec::new(),
            reproduced: false,
            created_at: "2026-12-26T10:00:00Z".into(),
            usage: None,
            item_scores_micro: (0..n).map(|i| i64::from(i % 5 < 3) * MICRO).collect(),
        }
    }

    /// (source, provenance, items) of every observation, and the note codes.
    fn collected(
        results: &[HostResult],
        jobs: Vec<JobScore>,
        members: &[&str],
        tally: Option<&Tally>,
    ) -> (Vec<(String, Provenance, usize)>, Vec<String>) {
        let jobs = Combined {
            scores: jobs,
            members: members.iter().map(|m| (*m).to_string()).collect(),
        };
        let (by, notes) = collect_queue(&Registry::builtin(), results, &[], &jobs, tally);
        let obs = by.get("model").into_iter().flatten();
        (
            obs.map(|o| (o.source.clone(), o.provenance, o.items.len()))
                .collect(),
            notes.into_iter().map(|n| n.code).collect(),
        )
    }

    #[test]
    fn a_job_in_shards_counts_as_one_run() {
        use Provenance::{N1, N2};
        // The two shard results are part of the job, so only the job counts.
        let shards = [
            host_result("r0", "a", 15, 25),
            host_result("r1", "b", 15, 25),
        ];
        let (obs, notes) = collected(
            &shards,
            vec![job_score("j", &["a", "b"], 4)],
            &["r0", "r1"],
            None,
        );
        assert_eq!(obs, [("job:j".to_string(), N1, 100)]);
        assert!(notes.is_empty());
        // Without the queue records each result stands alone, as before.
        let (plain, _) = collect(&Registry::builtin(), &shards.map(|r| r.result), &[]);
        assert_eq!(plain["model"].len(), 2);
        // A job with missing shards counts with what it has and says so.
        let (obs, notes) = collected(&[], vec![job_score("j", &["a"], 1)], &[], None);
        assert_eq!((obs[0].2, notes), (25, vec!["job_incomplete".to_string()]));
        // Every shard run again by another key: reproduced without any other run.
        let mut again = job_score("j", &["a", "b"], 4);
        again.reproduced = true;
        assert_eq!(collected(&[], vec![again], &[], None).0[0].1, N2);
    }

    #[test]
    fn only_runs_without_a_common_producer_confirm_a_job() {
        use Provenance::{N1, N2};
        let job = || vec![job_score("j", &["a", "b"], 4)];
        // A whole run by key c agrees: both are reproduced. The same run by key b proves nothing new.
        let by_c = [host_result("r", "c", 60, 100)];
        let trust = |r: &[HostResult]| -> Vec<Provenance> {
            collected(r, job(), &[], None)
                .0
                .iter()
                .map(|o| o.1)
                .collect()
        };
        assert_eq!(trust(&by_c), [N2, N2]);
        assert_eq!(trust(&[host_result("r", "b", 60, 100)]), [N1, N1]);
        // A run by key c that disagrees: nobody is confirmed.
        assert_eq!(trust(&[host_result("r", "c", 10, 100)]), [N1, N1]);
        // Another job by the same producers adds nothing: the larger one counts.
        let two = vec![
            job_score("j", &["a", "b"], 2),
            job_score("k", &["a", "b"], 4),
        ];
        let (obs, _) = collected(&[], two, &[], None);
        assert_eq!(obs, [("job:k".to_string(), N1, 100)]);
    }

    #[test]
    fn results_that_reruns_rejected_and_jobs_of_other_versions_do_not_count() {
        let results = [
            host_result("bad", "a", 90, 100),
            host_result("ok", "b", 60, 100),
        ];
        let finding = |cid: &str, verdict| crate::tally::Finding {
            result_cid: cid.into(),
            producer: "a".into(),
            model_cid: "model".into(),
            benchmark: "gsm8k".into(),
            verdict,
            votes_for: vec![],
            votes_against: vec![],
            strikes: vec![],
            replaced_by: None,
        };
        use crate::tally::Verdict;
        let t = Tally {
            findings: vec![
                finding("bad", Verdict::Rejected),
                finding("ok", Verdict::Disputed),
            ],
            keys: BTreeMap::new(),
            unused_claims: 0,
            unused_parts: 0,
        };
        let (obs, notes) = collected(&results, vec![], &[], Some(&t));
        assert_eq!((obs.len(), obs[0].0.as_str()), (1, "result:b"));
        assert_eq!(notes, ["rejected_by_reruns"]);
        assert_eq!(collected(&results, vec![], &[], None).0.len(), 2);
        let (mut old, mut odd) = (job_score("j", &["a"], 4), job_score("k", &["a"], 4));
        old.benchmark_version = "0".into();
        odd.benchmark = "no-such-benchmark".into();
        let (obs, notes) = collected(&[], vec![old, odd], &[], None);
        assert!(obs.is_empty());
        assert_eq!(notes, ["version_mismatch", "unknown_benchmark"]);
    }

    fn text_suite(p: Provenance) -> Vec<Observation> {
        vec![
            obs("mmlu-pro", 0.70, p, "a"),
            obs("gpqa-diamond", 0.60, p, "a"),
            obs("bbeh", 0.40, p, "a"),
            obs("aime", 0.50, p, "a"),
            obs("livecodebench", 0.45, p, "a"),
            obs("bfcl", 0.60, p, "a"),
            obs("ifeval", 0.85, p, "a"),
            obs("ruler", 0.70, p, "a"),
        ]
    }

    #[test]
    fn full_report_for_a_text_model() {
        let reg = Registry::builtin();
        let prof = Profiles::builtin();
        let r = score_model(
            &reg,
            &prof,
            "m",
            &text_suite(Provenance::N1),
            View::AllEvidence,
            100,
        )
        .unwrap();
        let t = r.types.iter().find(|t| t.signature == "t2t").unwrap();
        assert!(!t.provisional, "{t:?}");
        assert!(t.score > 400 && t.score < 700, "{}", t.score);
        assert!(t.ci_low <= t.score && t.score <= t.ci_high);
        assert!(r.universal.is_some() && r.peak.is_some());
        assert_eq!(r.imported_milli, 0);
        // Deterministic: the same inputs give the same report.
        let r2 = score_model(
            &reg,
            &prof,
            "m",
            &text_suite(Provenance::N1),
            View::AllEvidence,
            100,
        )
        .unwrap();
        assert_eq!(r, r2);
    }

    #[test]
    fn imports_count_in_default_view_only_and_i3_never() {
        let reg = Registry::builtin();
        let prof = Profiles::builtin();
        let r = score_model(
            &reg,
            &prof,
            "m",
            &text_suite(Provenance::I2),
            View::AllEvidence,
            0,
        )
        .unwrap();
        assert_eq!(r.imported_milli, 1000);
        assert!(r.universal.is_some());
        let n = score_model(
            &reg,
            &prof,
            "m",
            &text_suite(Provenance::I2),
            View::NetworkOnly,
            0,
        )
        .unwrap();
        assert!(n.benchmarks.is_empty() && n.universal.is_none());
        let c = score_model(
            &reg,
            &prof,
            "m",
            &text_suite(Provenance::I3),
            View::AllEvidence,
            0,
        )
        .unwrap();
        assert!(c.benchmarks.is_empty() && c.types.is_empty());
    }

    #[test]
    fn network_wins_and_disagreement_is_flagged() {
        let reg = Registry::builtin();
        let prof = Profiles::builtin();
        let o = vec![
            obs("gpqa-diamond", 0.80, Provenance::I2, "vendor card"),
            obs("gpqa-diamond", 0.55, Provenance::N1, "result:x"),
        ];
        let r = score_model(&reg, &prof, "m", &o, View::AllEvidence, 0).unwrap();
        assert_eq!(r.benchmarks.len(), 1);
        let b = &r.benchmarks[0];
        assert_eq!(b.provenance, Provenance::N1);
        assert_eq!(b.differs_from.len(), 1);
        assert!(b.differs_from[0].contains("vendor card"));
        // Agreeing numbers are not flagged.
        let o2 = vec![
            obs("gpqa-diamond", 0.556, Provenance::I2, "v"),
            obs("gpqa-diamond", 0.55, Provenance::N1, "r"),
        ];
        let r2 = score_model(&reg, &prof, "m", &o2, View::AllEvidence, 0).unwrap();
        assert!(r2.benchmarks[0].differs_from.is_empty());
    }

    #[test]
    fn thin_evidence_is_provisional_and_gives_no_universal() {
        let reg = Registry::builtin();
        let prof = Profiles::builtin();
        let o = vec![obs("mmlu-pro", 0.7, Provenance::N1, "a")];
        let r = score_model(&reg, &prof, "m", &o, View::AllEvidence, 50).unwrap();
        assert!(r.types[0].provisional);
        assert!(r.universal.is_none() && r.universal_ci.is_none());
    }

    #[test]
    fn non_finite_and_unknown_values_are_ignored() {
        let reg = Registry::builtin();
        let prof = Profiles::builtin();
        let o = vec![
            obs("mmlu-pro", f64::NAN, Provenance::N1, "a"),
            obs("no-such-bench", 0.5, Provenance::N1, "a"),
        ];
        let r = score_model(&reg, &prof, "m", &o, View::AllEvidence, 10).unwrap();
        assert!(r.benchmarks.is_empty());
        let many = vec![obs("mmlu", 0.5, Provenance::N1, "a"); MAX_OBSERVATIONS + 1];
        assert_eq!(
            score_model(&reg, &prof, "m", &many, View::AllEvidence, 0).unwrap_err(),
            "too_many_observations"
        );
    }

    #[test]
    fn items_drive_the_interval() {
        let reg = Registry::builtin();
        let prof = Profiles::builtin();
        let mut o = text_suite(Provenance::N1);
        for x in &mut o {
            // 0/1 items whose mean is the value.
            let n = 200;
            let k = (x.value * n as f64).round() as usize;
            x.items = (0..n).map(|i| if i < k { 1.0 } else { 0.0 }).collect();
        }
        let r = score_model(&reg, &prof, "m", &o, View::AllEvidence, 200).unwrap();
        let t = r.types.iter().find(|t| t.signature == "t2t").unwrap();
        assert!(t.ci_high > t.ci_low);
        let (lo, hi) = r.universal_ci.unwrap();
        assert!(lo <= r.universal.unwrap() && r.universal.unwrap() <= hi);
    }

    #[test]
    fn provenance_order_and_trust() {
        assert!(Provenance::N2 < Provenance::N1 && Provenance::N1 < Provenance::I1);
        assert_eq!(Provenance::I3.trust(), None);
        assert_eq!(Provenance::I2.badge(), "Imported, self-reported");
    }
}
