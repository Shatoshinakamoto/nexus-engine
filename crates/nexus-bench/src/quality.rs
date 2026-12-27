// =============================================================================
// File: crates/nexus-bench/src/quality.rs
// Security (summary): CWE-345, CWE-20, CWE-400, CWE-369; NIST CM-3 (no automatic score change), SI-10.
// Purpose: NBS-28 (plan docs/roadmap/NETWORK-BENCHMARK-SCORING-PLAN.md sections 6.2 and 6.7): the benchmark quality
//          review that feeds each new scoring version. For every benchmark it measures saturation (the top 10 % of
//          scored models all past g = 0.95), how well results separate models (spread of g, and the mean item
//          discrimination when an IRT fit is given), and contamination signals: a model scoring much better on a
//          pack's public items than on its sealed share, or much better on items dated before its release than
//          after (dated windows). It proposes a new quality factor `q_b` per benchmark with the reasons, and lists
//          per-model contamination flags. Nothing is applied automatically: the registry is compiled in, and a new
//          scoring version is a reviewed data change (decision NBS-D7: quarterly, old versions kept and labelled).
// Inputs / trust boundaries: score reports and verified result records (signatures already checked); verified pack
//          manifests; pack item files (UNTRUSTED text: read line by line with a line cap, only `id` and an
//          optional `date` are used); a model-dates file (UNTRUSTED: strict fields, date format checked).
// Outputs: an `nexus-bench-quality-v1` review (JSON, printed; values as numbers for people to read; it is not a
//          signed record).
// Security controls: CWE-20 / CWE-400 (line and item caps, strict date format, bounded maps), CWE-369 (every
//          division guarded; a statistic needs a minimum sample), CWE-345 (only verified records and packs count;
//          flags name their evidence so a reviewer can check them), no automatic change to scores (NIST CM-3:
//          changes to the scoring data go through review).
// Dependencies: serde / serde_json, sha2 + hex (seeded item order identical to scripts/bench/nbs_adapters.py).
// =============================================================================

//! Benchmark quality review: saturation, discrimination, sealed and dated contamination signals, proposed q_b.

use std::collections::{BTreeMap, BTreeSet};
use std::io::BufRead;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::irt::IrtFile;
use crate::pack::{VerifiedPack, MAX_LINE, MAX_PACK_ITEMS};
use crate::parts::{item_runs, JobScore};
use crate::record::VerifiedResult;
use crate::registry::Registry;
use crate::score::Report;

/// Format tag of the review.
pub const QUALITY_FORMAT: &str = "nexus-bench-quality-v1";
/// Format tag of the model-dates file.
pub const MODEL_DATES_FORMAT: &str = "nexus-bench-model-dates-v1";
/// Saturation: the top 10 % of scored models all at or above this gap-closed value (plan 6.2).
pub const SATURATION_G: f64 = 0.95;
/// Fewest scored models before saturation or spread are judged.
pub const DEFAULT_MIN_MODELS: usize = 10;
/// A gap (public minus sealed, or before minus after the model's date) must be at least this large ...
pub const GAP_MIN: f64 = 0.05;
/// ... and this many standard errors (two-sided 1 %) before it is flagged.
pub const GAP_Z: f64 = 2.576;
/// Fewest items on each side of a gap test.
pub const GAP_MIN_ITEMS: usize = 20;
/// Lowest q_b a proposal may give (registry range).
pub const Q_MIN: u32 = 250;
/// Most models in a model-dates file.
const MAX_MODEL_DATES: usize = 100_000;

/// `YYYY-MM-DD` with plausible ranges (string order = date order).
pub fn date_ok(d: &str) -> bool {
    let b = d.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
        && (b"1990".as_slice()..=b"2999".as_slice()).contains(&&b[..4])
        && (b"01".as_slice()..=b"12".as_slice()).contains(&&b[5..7])
        && (b"01".as_slice()..=b"31".as_slice()).contains(&&b[8..10])
}

/// A model-dates file: model key -> release date or stated training cut-off (`YYYY-MM-DD`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelDates {
    pub format: String,
    pub models: BTreeMap<String, String>,
}

impl ModelDates {
    /// Strict checks (UNTRUSTED file).
    ///
    /// # Errors
    /// `bad_model_dates`.
    pub fn check(&self) -> Result<(), String> {
        if self.format != MODEL_DATES_FORMAT
            || self.models.len() > MAX_MODEL_DATES
            || self
                .models
                .iter()
                .any(|(k, d)| k.is_empty() || k.len() > 512 || !date_ok(d))
        {
            return Err("bad_model_dates".into());
        }
        Ok(())
    }
}

/// One pack's item list as the reviewer needs it: ids and optional dates, in pack order.
#[derive(Debug, Clone)]
pub struct PackItems {
    pub benchmark: String,
    pub public_sha256: String,
    pub sealed_sha256: Option<String>,
    pub ids: Vec<String>,
    pub dates: Vec<Option<String>>,
}

/// Reads `items.jsonl` of a verified pack: only `id` and an optional `date` (`YYYY-MM-DD`; anything else = none).
///
/// Security: line cap and item cap (CWE-400); each line is parsed as JSON on its own; text is never executed or
/// used as a path (CWE-20). The caller checked the file against the manifest digest first (`pack verify`).
///
/// # Errors
/// `line_too_long`, `bad_item`, `too_many_items`, `unreadable`.
pub fn read_pack_items<R: BufRead>(pack: &VerifiedPack, r: R) -> Result<PackItems, String> {
    let m = &pack.manifest;
    let mut ids = Vec::new();
    let mut dates = Vec::new();
    for line in r.split(b'\n') {
        let line = line.map_err(|_| "unreadable")?;
        if line.is_empty() {
            continue;
        }
        if line.len() > MAX_LINE {
            return Err("line_too_long".into());
        }
        let v: serde_json::Value = serde_json::from_slice(&line).map_err(|_| "bad_item")?;
        let id = v.get("id").and_then(|x| x.as_str()).ok_or("bad_item")?;
        ids.push(id.to_string());
        dates.push(
            v.get("date")
                .and_then(|x| x.as_str())
                .filter(|d| date_ok(d))
                .map(str::to_string),
        );
        if ids.len() as u64 > MAX_PACK_ITEMS {
            return Err("too_many_items".into());
        }
    }
    Ok(PackItems {
        benchmark: m.benchmark.clone(),
        public_sha256: m.items.sha256.clone(),
        sealed_sha256: m.sealed.as_ref().map(|s| s.sha256.clone()),
        ids,
        dates,
    })
}

/// The item positions a run used, exactly as `scripts/bench/nbs_adapters.py select` picks them: all items in pack
/// order when `limit` is 0 or covers the pack, else the `limit` items first in SHA-256("seed:id") order, sorted by id.
pub fn run_order(ids: &[String], limit: usize, seed: u64) -> Vec<usize> {
    if limit == 0 || limit >= ids.len() {
        return (0..ids.len()).collect();
    }
    let mut keyed: Vec<(Vec<u8>, usize)> = ids
        .iter()
        .enumerate()
        .map(|(i, id)| {
            (
                Sha256::digest(format!("{seed}:{id}").as_bytes()).to_vec(),
                i,
            )
        })
        .collect();
    keyed.sort();
    let mut pick: Vec<usize> = keyed[..limit].iter().map(|(_, i)| *i).collect();
    pick.sort_by(|a, b| ids[*a].cmp(&ids[*b]));
    pick
}

/// Mean and standard error of item scores (0..1).
fn mean_se(v: &[f64]) -> (f64, f64) {
    let n = v.len() as f64;
    let m = v.iter().sum::<f64>() / n;
    let var = v.iter().map(|x| (x - m).powi(2)).sum::<f64>() / (n - 1.0).max(1.0);
    (m, (var / n).sqrt())
}

/// A gap between two groups of item scores, flagged when it is both large and clear.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Gap {
    pub model: String,
    pub benchmark: String,
    /// `sealed_gap` (public minus sealed) or `dated_gap` (before minus after the model's date).
    pub kind: String,
    pub first_mean: f64,
    pub second_mean: f64,
    pub first_items: usize,
    pub second_items: usize,
    pub z: f64,
    pub flagged: bool,
    /// For dated gaps: the model's date that split the items.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub split_date: Option<String>,
}

fn gap(
    model: &str,
    bench: &str,
    kind: &str,
    a: &[f64],
    b: &[f64],
    split: Option<String>,
) -> Option<Gap> {
    if a.len() < GAP_MIN_ITEMS || b.len() < GAP_MIN_ITEMS {
        return None;
    }
    let ((ma, sa), (mb, sb)) = (mean_se(a), mean_se(b));
    let se = (sa * sa + sb * sb).sqrt();
    // A zero standard error (every item the same on both sides) gives z = 0 unless the means differ.
    let z = if se > 0.0 {
        (ma - mb) / se
    } else if ma > mb {
        f64::INFINITY
    } else {
        0.0
    };
    Some(Gap {
        model: model.to_string(),
        benchmark: bench.to_string(),
        kind: kind.to_string(),
        first_mean: ma,
        second_mean: mb,
        first_items: a.len(),
        second_items: b.len(),
        z: if z.is_finite() { z } else { 99.0 },
        flagged: ma - mb >= GAP_MIN && z >= GAP_Z,
        split_date: split,
    })
}

/// One benchmark's review line.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BenchmarkReview {
    pub benchmark: String,
    pub scored_models: usize,
    /// Lowest g among the top 10 % of scored models (at least one model).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub top_decile_min_g: Option<f64>,
    pub saturated: bool,
    /// Standard deviation of g across scored models.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub g_spread: Option<f64>,
    /// Mean item discrimination (alpha) from the IRT fit, when the benchmark is in it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub irt_mean_alpha: Option<f64>,
    pub low_discrimination: bool,
    pub contamination_checks: usize,
    pub contamination_flags: usize,
    pub current_quality_milli: u32,
    pub proposed_quality_milli: u32,
    /// `legacy_next_version` when saturated (plan 6.7).
    pub status: String,
    pub reasons: Vec<String>,
}

/// The whole review.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Review {
    pub format: String,
    pub scoring_version: String,
    pub benchmarks: Vec<BenchmarkReview>,
    pub gaps: Vec<Gap>,
}

/// Review options.
#[derive(Debug, Clone)]
pub struct ReviewOptions {
    pub min_models: usize,
}

impl Default for ReviewOptions {
    fn default() -> Self {
        ReviewOptions {
            min_models: DEFAULT_MIN_MODELS,
        }
    }
}

/// Builds the review.
///
/// * `reports`: version-1 score reports (the chosen observation per model and benchmark gives g).
/// * `results`: verified network results (item scores for the gap tests); no shards of a job, whose items would be
///   looked up at the wrong places of the list (see [`crate::parts::Combined::members`]).
/// * `jobs`: jobs put together from their shards; the complete ones count like a result.
/// * `packs`: item lists of verified packs (public / sealed digests, ids, dates).
/// * `dates`: model key -> release or cut-off date.
/// * `irt`: an optional IRT fit (mean item discrimination).
pub fn review(
    reg: &Registry,
    reports: &[Report],
    results: &[VerifiedResult],
    jobs: &[JobScore],
    packs: &[PackItems],
    dates: &BTreeMap<String, String>,
    irt: Option<&IrtFile>,
    opt: &ReviewOptions,
) -> Review {
    // g per benchmark across models.
    let mut gs: BTreeMap<&str, Vec<f64>> = BTreeMap::new();
    for r in reports {
        for b in &r.benchmarks {
            gs.entry(b.benchmark.as_str()).or_default().push(b.g);
        }
    }
    // Gap tests from item-level records.
    let mut gaps = Vec::new();
    let by_public: BTreeMap<&str, &PackItems> = packs
        .iter()
        .map(|p| (p.public_sha256.as_str(), p))
        .collect();
    let by_sealed: BTreeMap<&str, &PackItems> = packs
        .iter()
        .filter_map(|p| p.sealed_sha256.as_deref().map(|s| (s, p)))
        .collect();
    // model -> benchmark -> (public items, sealed items), pooled over that model's records.
    let mut pooled: BTreeMap<(String, String), (Vec<f64>, Vec<f64>)> = BTreeMap::new();
    for r in item_runs(results, jobs) {
        if r.items.is_empty() {
            continue;
        }
        let ys: Vec<f64> = r
            .items
            .iter()
            .map(|x| (*x as f64 / 1e6).clamp(0.0, 1.0))
            .collect();
        let model = r.model_cid.to_string();
        if let Some(p) = by_public
            .get(r.data_sha256)
            .filter(|p| p.benchmark == r.benchmark)
        {
            pooled
                .entry((model.clone(), r.benchmark.to_string()))
                .or_default()
                .0
                .extend(&ys);
            // Dated window: items in the order this run used them (same selection as the adapters).
            if let Some(d) = dates.get(&model) {
                let limit = if r.n_items as usize == p.ids.len() {
                    0
                } else {
                    r.n_items as usize
                };
                let order = run_order(&p.ids, limit, r.seed);
                if order.len() == ys.len() {
                    let (mut before, mut after) = (Vec::new(), Vec::new());
                    for (pos, y) in order.iter().zip(&ys) {
                        match &p.dates[*pos] {
                            Some(id) if id.as_str() <= d.as_str() => before.push(*y),
                            Some(_) => after.push(*y),
                            None => {}
                        }
                    }
                    gaps.extend(gap(
                        &model,
                        r.benchmark,
                        "dated_gap",
                        &before,
                        &after,
                        Some(d.clone()),
                    ));
                }
            }
        } else if by_sealed
            .get(r.data_sha256)
            .is_some_and(|p| p.benchmark == r.benchmark)
        {
            pooled
                .entry((model, r.benchmark.to_string()))
                .or_default()
                .1
                .extend(&ys);
        }
    }
    for ((model, bench), (public, sealed)) in &pooled {
        gaps.extend(gap(model, bench, "sealed_gap", public, sealed, None));
    }
    // IRT discrimination per benchmark.
    let mut alpha: BTreeMap<&str, (f64, usize)> = BTreeMap::new();
    if let Some(f) = irt {
        for s in f.axes.iter().flat_map(|a| &a.item_sets) {
            let e = alpha.entry(s.set.benchmark.as_str()).or_default();
            e.0 += s.alpha_micro.iter().map(|x| *x as f64 / 1e6).sum::<f64>();
            e.1 += s.alpha_micro.len();
        }
    }
    let names: BTreeSet<&str> = gs
        .keys()
        .copied()
        .chain(gaps.iter().map(|g| g.benchmark.as_str()))
        .chain(alpha.keys().copied())
        .collect();
    let mut out = Vec::new();
    for name in names {
        let Some(bench) = reg.get(name) else { continue };
        let mut g = gs.get(name).cloned().unwrap_or_default();
        g.sort_by(|a, b| b.total_cmp(a));
        let n = g.len();
        let judged = n >= opt.min_models.max(1);
        let top = judged.then(|| {
            g[..n.div_ceil(10)]
                .iter()
                .copied()
                .fold(f64::INFINITY, f64::min)
        });
        let saturated = top.is_some_and(|t| t >= SATURATION_G);
        let spread = judged.then(|| {
            let m = g.iter().sum::<f64>() / n as f64;
            (g.iter().map(|x| (x - m).powi(2)).sum::<f64>() / n as f64).sqrt()
        });
        let mean_alpha = alpha
            .get(name)
            .filter(|(_, c)| *c > 0)
            .map(|(s, c)| s / *c as f64);
        let low_disc = mean_alpha.is_some_and(|a| a < 0.5) || spread.is_some_and(|s| s < 0.03);
        let mine: Vec<&Gap> = gaps.iter().filter(|x| x.benchmark == name).collect();
        let flagged = mine.iter().filter(|x| x.flagged).count();
        let mut q = 1.0f64;
        let mut reasons = Vec::new();
        if saturated {
            q *= 0.5;
            reasons.push(format!(
                "saturated: top 10 % of {n} models all at g >= {SATURATION_G}"
            ));
        }
        if low_disc {
            q *= 0.75;
            reasons.push("low discrimination (IRT mean alpha < 0.5 or spread of g < 0.03)".into());
        }
        // Contamination lowers q only when it is common (at least 3 checks and a fifth of them flagged); single
        // flags stay per-model notes.
        if mine.len() >= 3 && flagged * 5 >= mine.len() {
            q *= 0.75;
            reasons.push(format!(
                "contamination signals on {flagged} of {} checks",
                mine.len()
            ));
        }
        if !judged {
            reasons.push(format!(
                "only {n} scored models: saturation and spread not judged (need {})",
                opt.min_models
            ));
        }
        // Factors multiply the registry's reviewed value; never below Q_MIN and never above the current value.
        let cur = bench.quality_milli;
        let proposed = ((f64::from(cur) * q).round() as u32).clamp(Q_MIN.min(cur), cur);
        out.push(BenchmarkReview {
            benchmark: name.to_string(),
            scored_models: n,
            top_decile_min_g: top,
            saturated,
            g_spread: spread,
            irt_mean_alpha: mean_alpha,
            low_discrimination: low_disc,
            contamination_checks: mine.len(),
            contamination_flags: flagged,
            current_quality_milli: bench.quality_milli,
            // Never raise q above the registry's reviewed value automatically; only lower it with reasons.
            proposed_quality_milli: proposed,
            status: if saturated {
                "legacy_next_version".into()
            } else {
                "active".into()
            },
            reasons,
        });
    }
    Review {
        format: QUALITY_FORMAT.into(),
        scoring_version: reg.scoring_version.clone(),
        benchmarks: out,
        gaps,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::{ResultRecord, RunConfig, RESULT_FORMAT};

    fn ids(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("i{i:04}")).collect()
    }

    fn rec(model: &str, bench: &str, data: &str, ys: &[u8], seed: u64) -> VerifiedResult {
        VerifiedResult {
            record: ResultRecord {
                format: RESULT_FORMAT.into(),
                model_cid: model.into(),
                model_name: model.into(),
                benchmark: bench.into(),
                benchmark_version: "1".into(),
                data_sha256: data.into(),
                config: RunConfig {
                    shots: 0,
                    chain_of_thought: true,
                    tools: false,
                    thinking: "off".into(),
                    temperature_milli: 0,
                    seed,
                    harness: "t".into(),
                    harness_version: "1".into(),
                },
                value_micro: 0,
                ci_low_micro: None,
                ci_high_micro: None,
                n_items: ys.len() as u32,
                item_scores_micro: ys.iter().map(|y| i64::from(*y) * 1_000_000).collect(),
                hardware: "cpu".into(),
                created_at: "2026-12-22T00:00:00Z".into(),
                usage: None,
                sig: None,
            },
            producer_key: "k".into(),
        }
    }

    fn pack(n: usize, dated: bool) -> PackItems {
        PackItems {
            benchmark: "gsm8k".into(),
            public_sha256: "aa".repeat(32),
            sealed_sha256: Some("bb".repeat(32)),
            ids: ids(n),
            dates: (0..n)
                .map(|i| {
                    dated.then(|| {
                        if i < n / 2 {
                            "2025-01-01".to_string()
                        } else {
                            "2026-06-01".to_string()
                        }
                    })
                })
                .collect(),
        }
    }

    #[test]
    fn run_order_matches_the_python_adapter() {
        // Same rule as nbs_adapters.select: full list = pack order; subset = first `limit` by SHA-256("seed:id"),
        // then sorted by id. Expected values computed with that Python function.
        let ids = ids(10);
        assert_eq!(run_order(&ids, 0, 7), (0..10).collect::<Vec<_>>());
        let got = run_order(&ids, 4, 1);
        let mut keyed: Vec<(String, usize)> = ids
            .iter()
            .enumerate()
            .map(|(i, id)| (hex::encode(Sha256::digest(format!("1:{id}"))), i))
            .collect();
        keyed.sort();
        let mut want: Vec<usize> = keyed[..4].iter().map(|x| x.1).collect();
        want.sort_unstable();
        assert_eq!(got, want);
        assert_eq!(got, vec![1, 2, 7, 9], "python: select(items, 4, 1)");
    }

    #[test]
    fn sealed_gap_is_flagged_only_when_large_and_clear() {
        let reg = Registry::builtin();
        let p = pack(200, false);
        // Contaminated model: 90 % on public items, 40 % on sealed; honest model: same on both.
        let public_hi: Vec<u8> = (0..200).map(|i| u8::from(i % 10 != 0)).collect();
        let sealed_lo: Vec<u8> = (0..60).map(|i| u8::from(i % 5 < 2)).collect();
        let even: Vec<u8> = (0..60).map(|i| u8::from(i % 10 != 0)).collect();
        let rs = vec![
            rec("m-bad", "gsm8k", &"aa".repeat(32), &public_hi, 0),
            rec("m-bad", "gsm8k", &"bb".repeat(32), &sealed_lo, 0),
            rec("m-ok", "gsm8k", &"aa".repeat(32), &public_hi, 0),
            rec("m-ok", "gsm8k", &"bb".repeat(32), &even, 0),
        ];
        let r = review(
            &reg,
            &[],
            &rs,
            &[],
            &[p],
            &BTreeMap::new(),
            None,
            &ReviewOptions::default(),
        );
        let bad = r.gaps.iter().find(|g| g.model == "m-bad").unwrap();
        let ok = r.gaps.iter().find(|g| g.model == "m-ok").unwrap();
        assert!(
            bad.flagged && bad.kind == "sealed_gap" && bad.z > GAP_Z,
            "{bad:?}"
        );
        assert!(!ok.flagged, "{ok:?}");
        let b = &r.benchmarks[0];
        assert_eq!((b.contamination_checks, b.contamination_flags), (2, 1));
        // Fewer than 3 checks: q is not lowered for contamination.
        assert_eq!(b.proposed_quality_milli, b.current_quality_milli);
    }

    #[test]
    fn dated_window_splits_items_by_the_models_date() {
        let reg = Registry::builtin();
        let p = pack(200, true);
        // Items 0..99 dated 2025-01-01 (before the model), 100..199 dated 2026-06-01 (after): 95 % vs 50 %.
        let ys: Vec<u8> = (0..200)
            .map(|i| {
                if i < 100 {
                    u8::from(i % 20 != 0)
                } else {
                    u8::from(i % 2 == 0)
                }
            })
            .collect();
        let rs = vec![rec("m", "gsm8k", &"aa".repeat(32), &ys, 0)];
        let dates = BTreeMap::from([("m".to_string(), "2025-12-01".to_string())]);
        let r = review(
            &reg,
            &[],
            &rs,
            &[],
            &[p],
            &dates,
            None,
            &ReviewOptions::default(),
        );
        let g = r.gaps.iter().find(|g| g.kind == "dated_gap").unwrap();
        assert_eq!((g.first_items, g.second_items), (100, 100));
        assert!(
            g.flagged && (g.first_mean - 0.95).abs() < 1e-9 && (g.second_mean - 0.5).abs() < 1e-9
        );
        assert_eq!(g.split_date.as_deref(), Some("2025-12-01"));
        // No date for the model: no dated check.
        let r = review(
            &reg,
            &[],
            &rs,
            &[],
            &[pack(200, true)],
            &BTreeMap::new(),
            None,
            &ReviewOptions::default(),
        );
        assert!(r.gaps.iter().all(|g| g.kind != "dated_gap"));
    }

    #[test]
    fn saturation_lowers_q_and_marks_legacy() {
        use crate::score::{BenchmarkScore, Provenance, View};
        let reg = Registry::builtin();
        let report = |m: &str, g: f64| Report {
            model: m.into(),
            names: vec![],
            scoring_version: "1".into(),
            view: View::AllEvidence,
            benchmarks: vec![BenchmarkScore {
                benchmark: "gsm8k".into(),
                axis: "math".into(),
                value: g,
                g,
                weight: 1.0,
                provenance: Provenance::N1,
                source: String::new(),
                differs_from: vec![],
                not_counted: 0,
                usage: None,
            }],
            types: vec![],
            quality_milli: 0,
            breadth_milli: 0,
            universal: None,
            universal_ci: None,
            peak: None,
            imported_milli: 0,
            bootstrap_rounds: 0,
            value: None,
        };
        let sat: Vec<Report> = (0..20)
            .map(|i| report(&format!("m{i}"), 0.5 + f64::from(i) * 0.025))
            .collect();
        let r = review(
            &reg,
            &sat,
            &[],
            &[],
            &[],
            &BTreeMap::new(),
            None,
            &ReviewOptions::default(),
        );
        let b = &r.benchmarks[0];
        assert!(b.saturated && b.status == "legacy_next_version", "{b:?}");
        assert_eq!(
            b.proposed_quality_milli,
            (b.current_quality_milli / 2).max(Q_MIN)
        );
        // Too few models: not judged.
        let r = review(
            &reg,
            &sat[..5],
            &[],
            &[],
            &[],
            &BTreeMap::new(),
            None,
            &ReviewOptions::default(),
        );
        assert!(!r.benchmarks[0].saturated && r.benchmarks[0].top_decile_min_g.is_none());
    }

    #[test]
    fn hostile_inputs() {
        assert!(date_ok("2026-12-22"));
        for bad in [
            "2026-13-01",
            "2026-12-32",
            "26-12-22",
            "2026/12/22",
            "1900-01-01",
            "2026-12-2x",
        ] {
            assert!(!date_ok(bad), "{bad}");
        }
        let md = ModelDates {
            format: MODEL_DATES_FORMAT.into(),
            models: BTreeMap::from([("m".into(), "x".into())]),
        };
        assert!(md.check().is_err());
    }
}
