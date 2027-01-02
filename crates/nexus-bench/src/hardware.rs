// =============================================================================
// File: crates/nexus-bench/src/hardware.rs
// Security summary: CWE-345, CWE-20, CWE-400, CWE-613; NIST SI-10 (strict format both ways).
// Purpose: what providers measured for a model on each hardware class, as one `nexus-bench-hardware-v1` file for
//          catalog pages (plan section 8.9; asked by the community hub, row CSH-31: "show the score and speed on
//          hardware like mine"). It is a second export beside `nexus-bench-scores-v1` (export.rs), in its own
//          file, because readers of the scores file refuse unknown fields.
// Inputs / trust boundaries: verified results and host cards from untrusted providers (the caller verifies them);
//          the caller's own admitted keys, age limit, item limit and clock. The output is a derived, unsigned
//          summary: a consumer must only accept it from a trusted local producer, or run the export again.
// Outputs: `HardwareFile` (serde), checked by `HardwareFile::parse` on read; `LeftOut` counts for the operator.
// Security controls: CWE-345 (one voice per signer key and benchmark: its newest result, at the same second the
//          worse one; the middle host decides a row, and of two middle hosts the worse; optional admitted list,
//          because fresh keys are free; optional "only results a live host card lists"; a newest result with
//          too few items counts for nobody), CWE-613 (a newest result that is too old or dated in the future
//          counts for nobody), CWE-20 / CWE-400 (strict fields, unknown fields refused, caps on records, models
//          and classes; the writer runs the reader's checks).
// Dependencies: serde, serde_json; this crate's registry, result records and host cards.
// =============================================================================

//! `nexus-bench-hardware-v1`: per-model summary of provider results for each hardware class.
//!
//! Every number here is what providers **say** they measured. Accuracy can be re-run by anyone (see `tally.rs`
//! and `host::check_host`); speed and memory can't, so they are shown, never used to choose a peer.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::decentral::{unix_secs, Verified, SKEW_SECS};
use crate::host::{HostCard, HostResult};
use crate::normalize::gap_closed;
use crate::record::{cid_ok, from_micro, MAX_MICRO};
use crate::registry::{id_ok, MetricKind, Registry};

/// Format id.
pub const HARDWARE_FORMAT: &str = "nexus-bench-hardware-v1";
/// Most models in one file (CWE-400).
pub const MAX_MODELS: usize = 200_000;
/// Most hardware classes kept for one model: the classes with the most hosts (CWE-400). The class text is the
/// provider's own, so without a cap one signer could fill a page with made-up classes.
pub const MAX_CLASSES: usize = 64;
/// Most results, and most cards, looked at in one build (CWE-400).
pub const MAX_RECORDS: usize = 1_000_000;
/// Default age limit in days: the same as `host check` and `host pick` use.
pub const DEFAULT_MAX_AGE_DAYS: u32 = 30;
/// Largest age limit in days.
pub const MAX_AGE_DAYS: u32 = 3_650;
/// Default for the fewest items a counted result must have: the same as `host check` and `host pick` use.
pub const DEFAULT_MIN_ITEMS: u32 = 100;
/// Most items one result can have (the record rule).
const MAX_ITEMS_PER_RESULT: u32 = 10_000_000;
/// Largest speed a checked usage record can state: 1e12 tokens in one millisecond.
const MAX_SPEED: f64 = 1e15;
/// Largest peak memory a checked usage record can state, MiB (64 TiB).
const MAX_PEAK_MIB: u64 = 64 * 1024 * 1024;

/// One benchmark on one hardware class.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BenchRow {
    /// Registry id.
    pub benchmark: String,
    /// Registry title, for display.
    pub title: String,
    /// Unit of the raw value (`fraction`, `FID`, ...).
    pub unit: String,
    /// True for error metrics (WER, FID): a smaller value is the better one.
    pub lower_is_better: bool,
    /// Different signer keys whose newest result counts.
    pub hosts: u32,
    /// The middle host's value in millionths of the unit; with an even number of hosts, the worse middle one.
    pub value_micro: i64,
    /// That value on the registry's scale from floor (0) to ceiling (1000), where more is always better: the
    /// "gap closed" every score starts from (plan 6.2). One bar scale for every kind of metric.
    pub gap_milli: u32,
    /// The worst host value.
    pub worst_micro: i64,
    /// The best host value.
    pub best_micro: i64,
    /// Fewest items any counted result has.
    pub min_items: u32,
    /// Time of the newest counted result, `YYYY-MM-DDTHH:MM:SSZ`.
    pub newest: String,
    /// Generated tokens per wall-clock second of the middle host among those that signed usage facts; of two
    /// middle hosts the slower. Three decimals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens_per_second: Option<f64>,
    /// How many of the hosts signed usage facts for this benchmark.
    pub speed_hosts: u32,
}

/// One hardware class of one model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassRow {
    /// The hardware text of the results (`cpu-avx2-32g`, `gpu-24g`). Providers choose it; match it as text.
    pub class: String,
    /// Different signer keys with at least one counted result on this class.
    pub hosts: u32,
    /// Of those, keys with a live host card for this model and class that lists a counted result.
    pub hosts_with_card: u32,
    /// Peak memory of the middle host among those that reported one (each host's largest over its counted
    /// results); of two middle hosts the larger. MiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peak_memory_mib: Option<u64>,
    /// How many of the hosts reported a peak memory.
    pub memory_hosts: u32,
    /// Sorted by benchmark id.
    pub benchmarks: Vec<BenchRow>,
}

/// One model's hardware classes, the class with the most hosts first (ties by class text).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelHardware {
    /// Model CID, as in the results.
    pub model: String,
    pub hardware: Vec<ClassRow>,
}

/// The whole export.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardwareFile {
    pub format: String,
    pub scoring_version: String,
    /// `YYYY-MM-DDTHH:MM:SSZ`: the clock the ages were measured against.
    pub created_at: String,
    /// A newest result older than this counted for nobody.
    pub max_age_days: u32,
    /// A newest result with fewer items than this counted for nobody.
    pub min_items: u32,
    /// True when only keys on the producer's admitted list were counted.
    pub admitted_only: bool,
    /// True when only results listed on a live host card of their signer were counted.
    pub cards_only: bool,
    /// Sorted by model CID.
    pub models: Vec<ModelHardware>,
}

/// The caller's own choices.
#[derive(Debug, Clone, Copy)]
pub struct HardwareRules<'a> {
    /// Signer keys that count (lower-case hex). `None` counts every key, which lets anyone with fresh keys add
    /// hosts and move the middle value (CWE-345).
    pub admitted: Option<&'a [String]>,
    /// 1..=[`MAX_AGE_DAYS`].
    pub max_age_days: u32,
    /// Fewest items a counted result must have, 1..=10,000,000. Small runs are noise (CWE-345: four easy items
    /// must not put "100 %" on a page).
    pub min_items: u32,
    /// Count a result only when a live host card of its signer, for the same model and class, lists it.
    pub cards_only: bool,
}

/// Why verified results did not count. For the operator; never part of the file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct LeftOut {
    /// The registry does not know the benchmark.
    pub unknown_benchmark: usize,
    /// Run on another version of the benchmark than the registry's.
    pub other_version: usize,
    /// Signed by a key that is not on the admitted list.
    pub not_admitted: usize,
    /// An older result of a key that has a newer one for the same model, class and benchmark.
    pub superseded: usize,
    /// A key's newest result that is too old or dated in the future.
    pub stale: usize,
    /// A key's newest result with fewer items than the rules ask for.
    pub too_few_items: usize,
    /// With `cards_only`: a key's newest result that no live card of that key lists.
    pub not_on_card: usize,
    /// Hardware classes dropped because a model had more than [`MAX_CLASSES`] (those with the fewest hosts).
    pub classes_cut: usize,
}

/// A key's counting result for one benchmark.
struct Voice<'r> {
    key: &'r str,
    at: i64,
    result: &'r HostResult,
    on_card: bool,
}

/// Order of one key's results for the same model, class and benchmark: the largest one counts.
///
/// SECURITY: one voice per key: its newest run, at the same second the worse one, then the CID, so a lucky older
/// or same-second run can't be picked and the input order never matters (CWE-345). The same order as
/// `host::check_host` uses.
fn rank(lower_is_better: bool, at: i64, h: &HostResult) -> (i64, i64, &str) {
    let v = h.result.record.value_micro;
    let badness = if lower_is_better {
        v
    } else {
        v.saturating_neg()
    };
    (at, badness, h.cid.as_str())
}

/// The middle element of a sorted slice; of two middle elements the first (callers sort the worse one first).
fn middle<T: Copy>(sorted: &[T]) -> Option<T> {
    sorted.get(sorted.len().checked_sub(1)? / 2).copied()
}

/// Three decimals, so the file does not pretend to more precision than a provider's claim has.
fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

/// A count as the file stores it.
fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// Display text: not empty, bounded, no control characters (CWE-20, CWE-117).
fn text_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.chars().count() <= max && !s.chars().any(char::is_control)
}

impl HardwareFile {
    /// Builds the summary from verified results and host cards.
    ///
    /// Which results count: a benchmark the registry knows, run on the registry's version of it, signed by an
    /// admitted key when a list is given. Of one key's results for the same model, class and benchmark only the
    /// newest counts, and at the same second the worse one. That newest result must be dated no later than
    /// `created_at` (5 minutes of clock difference allowed), be no older than the age limit and have at least
    /// `min_items` items, or the key does not count for that benchmark at all. With `cards_only` a live card of
    /// the key must also list it.
    ///
    /// # Errors
    /// `bad_created_at`, `bad_max_age`, `bad_min_items`, `too_many_records`, `too_many_models`,
    /// `bad_registry_text`, and the codes of [`HardwareFile::parse`] if the result would not pass its own reader.
    ///
    /// Security: pure and ordered, so the same inputs in any order give the same file. Records must come from
    /// the crate's `verify_*` functions; this function trusts their signer keys.
    pub fn build(
        reg: &Registry,
        results: &[HostResult],
        cards: &[Verified<HostCard>],
        rules: &HardwareRules<'_>,
        created_at: &str,
    ) -> Result<(Self, LeftOut), String> {
        let now = unix_secs(created_at).ok_or("bad_created_at")?;
        if rules.max_age_days == 0 || rules.max_age_days > MAX_AGE_DAYS {
            return Err("bad_max_age".into());
        }
        if rules.min_items == 0 || rules.min_items > MAX_ITEMS_PER_RESULT {
            return Err("bad_min_items".into());
        }
        if results.len() > MAX_RECORDS || cards.len() > MAX_RECORDS {
            return Err("too_many_records".into());
        }
        let max_age = i64::from(rules.max_age_days) * 86_400;
        let admitted: Option<BTreeSet<&str>> = rules
            .admitted
            .map(|a| a.iter().map(String::as_str).collect());
        let mut left = LeftOut::default();

        // Step 1: each key's newest result for (model, class, benchmark).
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        let mut newest: BTreeMap<(&str, &str, &str, &str), (i64, &HostResult)> = BTreeMap::new();
        for r in results {
            // The same record twice (two copies of one file) is one record.
            if !seen.insert(r.cid.as_str()) {
                continue;
            }
            let x = &r.result.record;
            let key = r.result.producer_key.as_str();
            let Some(b) = reg.get(&x.benchmark) else {
                left.unknown_benchmark += 1;
                continue;
            };
            // Another version of a benchmark is another test: its values don't belong in the same row.
            if x.benchmark_version != b.version {
                left.other_version += 1;
                continue;
            }
            // SECURITY: fresh keys are free, so with a list only the caller's own choice of keys counts (CWE-345).
            if admitted.as_ref().is_some_and(|a| !a.contains(key)) {
                left.not_admitted += 1;
                continue;
            }
            // A well-formed time that is no real date (30 February) has no age, so it can't count (CWE-613).
            let Some(at) = unix_secs(&x.created_at) else {
                left.stale += 1;
                continue;
            };
            let lower = b.metric == MetricKind::Error;
            match newest.entry((
                x.model_cid.as_str(),
                x.hardware.as_str(),
                x.benchmark.as_str(),
                key,
            )) {
                Entry::Vacant(e) => {
                    e.insert((at, r));
                }
                Entry::Occupied(mut e) => {
                    left.superseded += 1;
                    let (old_at, old) = *e.get();
                    if rank(lower, at, r) > rank(lower, old_at, old) {
                        e.insert((at, r));
                    }
                }
            }
        }

        // Live cards by (signer, model, class): the result CIDs they list.
        let mut carded: BTreeMap<(&str, &str, &str), BTreeSet<&str>> = BTreeMap::new();
        for c in cards {
            let k = &c.record;
            // The same liveness rule as `host::check_host`.
            let live = matches!(
                (unix_secs(&k.issued_at), unix_secs(&k.expires_at)),
                (Some(a), Some(x)) if a <= now.saturating_add(SKEW_SECS) && now < x
            );
            // SECURITY: a card speaks only for the key that signed it (CWE-345); `verify_host` checks the same.
            if live && c.key == k.node_key {
                carded
                    .entry((
                        k.node_key.as_str(),
                        k.model_cid.as_str(),
                        k.hardware.as_str(),
                    ))
                    .or_default()
                    .extend(k.results.iter().map(String::as_str));
            }
        }

        // Step 2: the newest result must be usable, or its key does not count for that benchmark.
        let mut groups: BTreeMap<(&str, &str), BTreeMap<&str, Vec<Voice<'_>>>> = BTreeMap::new();
        for ((model, class, bench, key), (at, result)) in newest {
            // SECURITY: a result dated in the future would never age, and an old machine's numbers must fade
            // out. No older result steps in for it (CWE-613).
            if at > now.saturating_add(SKEW_SECS) || now.saturating_sub(at) > max_age {
                left.stale += 1;
                continue;
            }
            // SECURITY: a handful of items proves nothing, and a newer small run must not be skipped in favour
            // of an older large one either: the newest decides or nobody does (CWE-345).
            if result.result.record.n_items < rules.min_items {
                left.too_few_items += 1;
                continue;
            }
            let on_card = carded
                .get(&(key, model, class))
                .is_some_and(|l| l.contains(result.cid.as_str()));
            if rules.cards_only && !on_card {
                left.not_on_card += 1;
                continue;
            }
            groups
                .entry((model, class))
                .or_default()
                .entry(bench)
                .or_default()
                .push(Voice {
                    key,
                    at,
                    result,
                    on_card,
                });
        }

        // Step 3: rows.
        let mut models: BTreeMap<&str, Vec<ClassRow>> = BTreeMap::new();
        for ((model, class), by_bench) in &groups {
            let mut hosts: BTreeSet<&str> = BTreeSet::new();
            let mut with_card: BTreeSet<&str> = BTreeSet::new();
            // Per host: the largest peak memory over its counted results on this class.
            let mut peak: BTreeMap<&str, u64> = BTreeMap::new();
            let mut rows = Vec::with_capacity(by_bench.len());
            for (bench, voices) in by_bench {
                let Some(b) = reg.get(bench) else { continue };
                if !text_ok(&b.title, 200) || !text_ok(&b.unit, 32) {
                    return Err("bad_registry_text".into());
                }
                let lower = b.metric == MetricKind::Error;
                // Worst first, so `middle` picks the worse of two middle hosts.
                let mut values: Vec<i64> = voices
                    .iter()
                    .map(|v| v.result.result.record.value_micro)
                    .collect();
                values.sort_by(|a, b| if lower { b.cmp(a) } else { a.cmp(b) });
                // Slowest first.
                let mut speeds: Vec<f64> = Vec::new();
                for v in voices {
                    hosts.insert(v.key);
                    if v.on_card {
                        with_card.insert(v.key);
                    }
                    if let Some(u) = &v.result.result.record.usage {
                        // `UsageFacts::check` guarantees 0 < wall_ms and bounded counts, so this is finite. The
                        // same definition as `score::UsageView::tokens_per_second`.
                        #[allow(clippy::cast_precision_loss)]
                        if !u.repeated_prompt() {
                            speeds.push(u.completion_tokens as f64 * 1000.0 / u.wall_ms as f64);
                        }
                        if let Some(m) = u.peak_memory_mib {
                            let p = peak.entry(v.key).or_default();
                            *p = (*p).max(m);
                        }
                    }
                }
                speeds.sort_by(f64::total_cmp);
                let (Some(value), Some(worst), Some(best), Some(newest)) = (
                    middle(&values),
                    values.first().copied(),
                    values.last().copied(),
                    voices
                        .iter()
                        .map(|v| (v.at, v.result.result.record.created_at.as_str()))
                        .max(),
                ) else {
                    continue; // unreachable: a group is never empty
                };
                rows.push(BenchRow {
                    benchmark: (*bench).to_string(),
                    title: b.title.clone(),
                    unit: b.unit.clone(),
                    lower_is_better: lower,
                    hosts: count(voices.len()),
                    value_micro: value,
                    // 0..=1 by `gap_closed`, so the cast can't wrap.
                    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    gap_milli: (gap_closed(b, from_micro(value)) * 1000.0).round() as u32,
                    worst_micro: worst,
                    best_micro: best,
                    min_items: voices
                        .iter()
                        .map(|v| v.result.result.record.n_items)
                        .min()
                        .unwrap_or(0),
                    newest: newest.1.to_string(),
                    tokens_per_second: middle(&speeds).map(round3),
                    speed_hosts: count(speeds.len()),
                });
            }
            // Largest first, so `middle` picks the larger of two middle hosts.
            let mut peaks: Vec<u64> = peak.values().copied().collect();
            peaks.sort_by(|a, b| b.cmp(a));
            models.entry(model).or_default().push(ClassRow {
                class: (*class).to_string(),
                hosts: count(hosts.len()),
                hosts_with_card: count(with_card.len()),
                peak_memory_mib: middle(&peaks),
                memory_hosts: count(peaks.len()),
                benchmarks: rows,
            });
        }
        if models.len() > MAX_MODELS {
            return Err("too_many_models".into());
        }
        let models = models
            .into_iter()
            .map(|(model, mut hardware)| {
                // SECURITY: the classes with the most hosts stay, so made-up class texts can't push them out
                // unless they also bring more keys (CWE-400).
                hardware.sort_by(|a, b| (b.hosts, &a.class).cmp(&(a.hosts, &b.class)));
                left.classes_cut += hardware.len().saturating_sub(MAX_CLASSES);
                hardware.truncate(MAX_CLASSES);
                ModelHardware {
                    model: model.to_string(),
                    hardware,
                }
            })
            .collect();
        let file = Self {
            format: HARDWARE_FORMAT.into(),
            scoring_version: reg.scoring_version.clone(),
            created_at: created_at.to_string(),
            max_age_days: rules.max_age_days,
            min_items: rules.min_items,
            admitted_only: admitted.is_some(),
            cards_only: rules.cards_only,
            models,
        };
        // SECURITY: the writer never hands out a file its own reader would refuse (CWE-20).
        file.check()?;
        Ok((file, left))
    }

    /// Parses and checks an export (for consumers that read it back).
    ///
    /// # Errors
    /// `bad_hardware_file` (not this JSON shape, or an unknown field), `bad_hardware_format`,
    /// `bad_hardware_entry`.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let f: HardwareFile = serde_json::from_slice(bytes).map_err(|_| "bad_hardware_file")?;
        f.check()?;
        Ok(f)
    }

    /// The reader's checks: every field is range-checked and every list ordered before a consumer indexes or
    /// displays it (CWE-20, CWE-400).
    fn check(&self) -> Result<(), String> {
        let Some(now) = unix_secs(&self.created_at) else {
            return Err("bad_hardware_format".into());
        };
        if self.format != HARDWARE_FORMAT
            || !text_ok(&self.scoring_version, 32)
            || self.max_age_days == 0
            || self.max_age_days > MAX_AGE_DAYS
            || self.min_items == 0
            || self.min_items > MAX_ITEMS_PER_RESULT
        {
            return Err("bad_hardware_format".into());
        }
        let value = |v: i64| (-MAX_MICRO..=MAX_MICRO).contains(&v);
        let row_ok = |r: &BenchRow, class_hosts: u32| {
            // Low and high end of the raw values, whatever direction is the better one.
            let (lo, hi) = if r.lower_is_better {
                (r.best_micro, r.worst_micro)
            } else {
                (r.worst_micro, r.best_micro)
            };
            id_ok(&r.benchmark, 64)
                && text_ok(&r.title, 200)
                && text_ok(&r.unit, 32)
                && (1..=class_hosts).contains(&r.hosts)
                && value(lo)
                && value(hi)
                && lo <= r.value_micro
                && r.value_micro <= hi
                && r.gap_milli <= 1000
                && (self.min_items..=MAX_ITEMS_PER_RESULT).contains(&r.min_items)
                // SECURITY: a row can't be newer than the clock of the file that holds it (CWE-613).
                && unix_secs(&r.newest).is_some_and(|t| t <= now.saturating_add(SKEW_SECS))
                && r.speed_hosts <= r.hosts
                && r.tokens_per_second.is_some() == (r.speed_hosts > 0)
                && r
                    .tokens_per_second
                    .is_none_or(|v| v.is_finite() && (0.0..=MAX_SPEED).contains(&v))
        };
        let class_ok = |c: &ClassRow| {
            id_ok(&c.class, 48)
                && c.hosts >= 1
                && c.hosts_with_card <= c.hosts
                && (!self.cards_only || c.hosts_with_card == c.hosts)
                && c.memory_hosts <= c.hosts
                && c.peak_memory_mib.is_some() == (c.memory_hosts > 0)
                && c.peak_memory_mib
                    .is_none_or(|m| (1..=MAX_PEAK_MIB).contains(&m))
                && !c.benchmarks.is_empty()
                && c.benchmarks.len() <= crate::registry::MAX_BENCHMARKS
                && c.benchmarks
                    .windows(2)
                    .all(|w| w[0].benchmark < w[1].benchmark)
                && c.benchmarks.iter().all(|r| row_ok(r, c.hosts))
        };
        let model_ok = |m: &ModelHardware| {
            cid_ok(&m.model)
                && !m.hardware.is_empty()
                && m.hardware.len() <= MAX_CLASSES
                // Most hosts first, then the class text: also proves that no class comes twice.
                && m.hardware.windows(2).all(|w| {
                    (w[1].hosts, &w[0].class) < (w[0].hosts, &w[1].class)
                })
                && m.hardware.iter().all(class_ok)
        };
        if self.models.len() > MAX_MODELS
            || !self.models.windows(2).all(|w| w[0].model < w[1].model)
            || !self.models.iter().all(model_ok)
        {
            return Err("bad_hardware_entry".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::{verify_host, HOST_FORMAT};
    use crate::record::{ResultRecord, RunConfig, UsageFacts, RESULT_FORMAT};
    use nexus_pq_sign::hybrid::Policy;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    const CID_A: &str = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
    const NOW: &str = "2026-12-22T12:00:00Z";
    const AT: &str = "2026-12-21T00:00:00Z";

    fn key(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
    }
    fn hexkey(seed: u8) -> String {
        hex::encode(key(seed).public_key().as_ref())
    }

    /// A signed 100-item gsm8k result on `gpu-24g` with `ok` right answers.
    fn result(seed: u8, ok: usize, at: &str, f: &dyn Fn(&mut ResultRecord)) -> HostResult {
        let mut r = ResultRecord {
            format: RESULT_FORMAT.into(),
            model_cid: CID_A.into(),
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
            hardware: "gpu-24g".into(),
            created_at: at.into(),
            usage: None,
            sig: None,
        };
        f(&mut r);
        HostResult::verify(&r.sign(&key(seed), None).unwrap(), Policy::default()).unwrap()
    }
    fn plain(seed: u8, ok: usize) -> HostResult {
        result(seed, ok, AT, &|_| {})
    }
    fn usage(wall_ms: u64, tokens: u64, peak: Option<u64>) -> Option<UsageFacts> {
        Some(UsageFacts {
            wall_ms,
            prompt_tokens: 10,
            completion_tokens: tokens,
            first_token_ms_p50: None,
            peak_memory_mib: peak,
            run_state: None,
            cached_prompt_tokens: None,
            min_free_memory_mib: None,
        })
    }
    fn card(seed: u8, class: &str, expires: &str, rs: &[&HostResult]) -> Verified<HostCard> {
        let mut results: Vec<String> = rs.iter().map(|r| r.cid.clone()).collect();
        results.sort();
        let mut c = HostCard {
            format: HOST_FORMAT.into(),
            node_key: hexkey(seed),
            model_cid: CID_A.into(),
            hardware: class.into(),
            results,
            issued_at: "2026-12-20T00:00:00Z".into(),
            expires_at: expires.into(),
            sig: None,
        };
        verify_host(&c.sign(&key(seed), None).unwrap(), Policy::default()).unwrap()
    }
    fn rules<'a>() -> HardwareRules<'a> {
        HardwareRules {
            admitted: None,
            max_age_days: 30,
            min_items: 100,
            cards_only: false,
        }
    }
    fn build(
        rs: &[HostResult],
        cs: &[Verified<HostCard>],
        r: &HardwareRules<'_>,
    ) -> (HardwareFile, LeftOut) {
        HardwareFile::build(&Registry::builtin(), rs, cs, r, NOW).unwrap()
    }
    fn row(f: &HardwareFile) -> &BenchRow {
        &f.models[0].hardware[0].benchmarks[0]
    }

    #[test]
    fn one_voice_per_key_and_the_newest_decides() {
        // An older lucky run, a newer worse one, and at the newer second a still worse one.
        let rs = [
            result(1, 90, "2026-12-20T00:00:00Z", &|_| {}),
            result(1, 60, AT, &|_| {}),
            result(1, 55, AT, &|_| {}),
        ];
        let (f, left) = build(&rs, &[], &rules());
        let r = row(&f);
        assert_eq!((r.hosts, r.value_micro, r.gap_milli), (1, 550_000, 550));
        assert_eq!((r.worst_micro, r.best_micro), (550_000, 550_000));
        assert_eq!((r.min_items, r.newest.as_str()), (100, AT));
        assert_eq!((r.title.as_str(), r.unit.as_str()), ("GSM8K", "fraction"));
        assert!(!r.lower_is_better && r.tokens_per_second.is_none() && r.speed_hosts == 0);
        assert_eq!(left.superseded, 2);
        assert_eq!(f.models[0].model, CID_A);
        let c = &f.models[0].hardware[0];
        assert_eq!(
            (c.class.as_str(), c.hosts, c.hosts_with_card),
            ("gpu-24g", 1, 0)
        );
        assert_eq!((c.peak_memory_mib, c.memory_hosts), (None, 0));
        assert!(!f.admitted_only && !f.cards_only && f.max_age_days == 30 && f.min_items == 100);
    }

    #[test]
    fn small_runs_count_for_nobody() {
        // Key 1: a full run, then a newer run on 4 easy items. The small one is the newest, so key 1 does not
        // count: neither "100 %" from four items nor the older full run. Key 2: a full run.
        let small = |seed: u8, at: &'static str| {
            result(seed, 0, at, &|r| {
                r.n_items = 4;
                r.value_micro = 1_000_000;
                r.item_scores_micro = vec![1_000_000; 4];
            })
        };
        let rs = [plain(1, 60), small(1, "2026-12-22T00:00:00Z"), plain(2, 70)];
        let (f, left) = build(&rs, &[], &rules());
        assert_eq!((row(&f).hosts, row(&f).value_micro), (1, 700_000));
        assert_eq!((left.too_few_items, left.superseded), (1, 1));
        // A caller that allows four items gets them, and the row says how small its smallest run is.
        let four = HardwareRules {
            min_items: 4,
            ..rules()
        };
        let (f, left) = build(&rs, &[], &four);
        assert_eq!(
            (row(&f).hosts, row(&f).value_micro, row(&f).min_items),
            (2, 700_000, 4)
        );
        assert_eq!((f.min_items, left.too_few_items), (4, 0));
        assert_eq!(row(&f).best_micro, 1_000_000);
        HardwareFile::parse(&serde_json::to_vec(&f).unwrap()).unwrap();
    }

    #[test]
    fn the_middle_host_decides_and_of_two_the_worse() {
        let three = [plain(1, 50), plain(2, 70), plain(3, 90)];
        let r = row(&build(&three, &[], &rules()).0).clone();
        assert_eq!(
            (r.hosts, r.value_micro, r.worst_micro, r.best_micro),
            (3, 700_000, 500_000, 900_000)
        );
        let four = [plain(1, 50), plain(2, 60), plain(3, 80), plain(4, 90)];
        assert_eq!(row(&build(&four, &[], &rules()).0).value_micro, 600_000);

        // An error metric: smaller is better, so of two hosts the larger value is the worse one.
        let reg = Registry::builtin();
        let wer = reg.get("librispeech-clean-wer").unwrap();
        assert_eq!(wer.metric, MetricKind::Error);
        let v = wer.version.clone();
        let w = |seed: u8, micro: i64| {
            result(seed, 0, AT, &|r| {
                r.benchmark = "librispeech-clean-wer".into();
                r.benchmark_version = v.clone();
                r.value_micro = micro;
                r.item_scores_micro = vec![];
            })
        };
        let two = [w(1, 50_000), w(2, 100_000)];
        let r = row(&build(&two, &[], &rules()).0).clone();
        assert!(r.lower_is_better);
        // The scale turns an error round: the bar is the registry's own "gap closed" of the worse value.
        let gap = (gap_closed(wer, 0.1) * 1000.0).round() as u32;
        assert!(gap > 0 && gap < 1000 && r.gap_milli == gap);
        assert_eq!(
            (r.value_micro, r.worst_micro, r.best_micro),
            (100_000, 100_000, 50_000)
        );
        // At the same second the larger error counts for one key.
        let same = [w(1, 50_000), w(1, 80_000)];
        assert_eq!(row(&build(&same, &[], &rules()).0).value_micro, 80_000);
    }

    #[test]
    fn stale_future_other_version_and_unknown_results_do_not_count() {
        // Key 1: the newest result is dated in the future, so key 1 does not count; the older run does not
        // step in. Key 2: too old. Key 3: fine. Key 4: another version only. Key 5: unknown benchmark.
        let rs = [
            result(1, 90, AT, &|_| {}),
            result(1, 95, "2026-12-22T12:05:01Z", &|_| {}),
            result(2, 80, "2026-11-22T11:59:59Z", &|_| {}),
            result(3, 70, "2026-12-22T12:05:00Z", &|_| {}),
            result(4, 99, AT, &|r| r.benchmark_version = "0".into()),
            result(5, 99, AT, &|r| r.benchmark = "not-in-the-registry".into()),
        ];
        let (f, left) = build(&rs, &[], &rules());
        let r = row(&f);
        assert_eq!((r.hosts, r.value_micro), (1, 700_000));
        assert_eq!(r.newest, "2026-12-22T12:05:00Z");
        assert_eq!(
            left,
            LeftOut {
                unknown_benchmark: 1,
                other_version: 1,
                not_admitted: 0,
                superseded: 1,
                stale: 2,
                too_few_items: 0,
                not_on_card: 0,
                classes_cut: 0
            }
        );
        // A time that is well formed but no real date has no age and counts for nobody.
        let (f, left) = build(
            &[result(3, 70, "2026-02-30T00:00:00Z", &|_| {})],
            &[],
            &rules(),
        );
        assert!(f.models.is_empty() && left.stale == 1);
        // Exactly at the age limit still counts.
        let edge = [result(2, 80, "2026-11-22T12:00:00Z", &|_| {})];
        assert_eq!(row(&build(&edge, &[], &rules()).0).value_micro, 800_000);
        // Another version does not hide the right version of the same key.
        let both = [
            result(4, 40, AT, &|_| {}),
            result(4, 99, "2026-12-21T06:00:00Z", &|r| {
                r.benchmark_version = "0".into()
            }),
        ];
        assert_eq!(row(&build(&both, &[], &rules()).0).value_micro, 400_000);
        // Nothing usable gives an empty, valid file.
        let (f, _) = build(&rs[4..], &[], &rules());
        assert!(f.models.is_empty());
        HardwareFile::parse(&serde_json::to_vec(&f).unwrap()).unwrap();
    }

    #[test]
    fn admitted_keys_and_cards() {
        let (a, b, c) = (plain(1, 50), plain(2, 70), plain(3, 90));
        let old_b = result(2, 99, "2026-12-20T00:00:00Z", &|_| {});
        let rs = [a.clone(), b.clone(), c.clone(), old_b.clone()];
        let adm = vec![hexkey(1), hexkey(2)];
        let (f, left) = build(
            &rs,
            &[],
            &HardwareRules {
                admitted: Some(&adm),
                ..rules()
            },
        );
        assert!(f.admitted_only);
        assert_eq!((row(&f).hosts, row(&f).value_micro), (2, 500_000));
        assert_eq!((left.not_admitted, left.superseded), (1, 1));
        // An empty admitted list counts nobody.
        let none: Vec<String> = vec![];
        let (f, _) = build(
            &rs,
            &[],
            &HardwareRules {
                admitted: Some(&none),
                ..rules()
            },
        );
        assert!(f.models.is_empty() && f.admitted_only);

        // Cards: key 1 lists its result; key 2 lists only its lucky older run; key 3's card has expired; a card
        // for another class and a card signed for results of another key give nothing.
        let cards = [
            card(1, "gpu-24g", "2026-12-29T00:00:00Z", &[&a]),
            card(2, "gpu-24g", "2026-12-29T00:00:00Z", &[&old_b]),
            card(3, "gpu-24g", "2026-12-22T12:00:00Z", &[&c]),
            card(3, "cpu-generic", "2026-12-29T00:00:00Z", &[&c]),
            card(4, "gpu-24g", "2026-12-29T00:00:00Z", &[&b, &c]),
        ];
        let (f, _) = build(&rs, &cards, &rules());
        let cl = &f.models[0].hardware[0];
        assert_eq!((cl.hosts, cl.hosts_with_card), (3, 1));
        let (f, left) = build(
            &rs,
            &cards,
            &HardwareRules {
                cards_only: true,
                ..rules()
            },
        );
        let cl = &f.models[0].hardware[0];
        assert!(f.cards_only);
        assert_eq!((cl.hosts, cl.hosts_with_card), (1, 1));
        assert_eq!(cl.benchmarks[0].value_micro, 500_000);
        assert_eq!(left.not_on_card, 2);
        HardwareFile::parse(&serde_json::to_vec(&f).unwrap()).unwrap();
    }

    #[test]
    fn classes_speed_and_memory() {
        let on = |seed: u8, ok: usize, class: &'static str, u: Option<UsageFacts>| {
            result(seed, ok, AT, &move |r| {
                r.hardware = class.into();
                r.usage = u.clone();
            })
        };
        let rs = [
            // gpu-24g: three hosts, two with usage (40 and 20 tokens a second), one of them with memory.
            on(1, 70, "gpu-24g", usage(1_000, 40, Some(9_000))),
            on(2, 70, "gpu-24g", usage(3_000, 60, None)),
            on(3, 70, "gpu-24g", None),
            // cpu-generic: two hosts; a second benchmark of host 4 with a larger peak.
            on(4, 60, "cpu-generic", usage(7_000, 30, Some(5_000))),
            on(5, 60, "cpu-generic", usage(10_000, 31, Some(4_000))),
            result(4, 60, AT, &|r| {
                r.hardware = "cpu-generic".into();
                r.benchmark = "mmlu".into();
                r.usage = usage(1_000, 1, Some(6_000));
            }),
            // One host on a third class.
            on(6, 60, "cpu-avx2-16g", None),
        ];
        let (f, _) = build(&rs, &[], &rules());
        let h = &f.models[0].hardware;
        let names: Vec<_> = h.iter().map(|c| (c.class.as_str(), c.hosts)).collect();
        assert_eq!(
            names,
            [("gpu-24g", 3), ("cpu-generic", 2), ("cpu-avx2-16g", 1)]
        );
        // The slower of the two hosts that signed usage facts.
        assert_eq!(h[0].benchmarks[0].tokens_per_second, Some(20.0));
        assert_eq!(h[0].benchmarks[0].speed_hosts, 2);
        assert_eq!((h[0].peak_memory_mib, h[0].memory_hosts), (Some(9_000), 1));
        // cpu-generic: host 4's largest peak is 6,000, host 5's 4,000; of two the larger.
        assert_eq!((h[1].peak_memory_mib, h[1].memory_hosts), (Some(6_000), 2));
        let ids: Vec<_> = h[1]
            .benchmarks
            .iter()
            .map(|b| b.benchmark.as_str())
            .collect();
        assert_eq!(ids, ["gsm8k", "mmlu"]);
        assert_eq!(h[1].benchmarks[0].tokens_per_second, Some(3.1));
        assert_eq!(h[1].benchmarks[1].hosts, 1);
        assert_eq!(h[1].benchmarks[1].tokens_per_second, Some(1.0));
        assert_eq!((h[2].peak_memory_mib, h[2].memory_hosts), (None, 0));
        // 30 tokens in 7 seconds: three decimals.
        let one = [on(4, 60, "cpu-generic", usage(7_000, 30, None))];
        assert_eq!(
            row(&build(&one, &[], &rules()).0).tokens_per_second,
            Some(4.286)
        );
        HardwareFile::parse(&serde_json::to_vec(&f).unwrap()).unwrap();
    }

    #[test]
    fn only_the_classes_with_the_most_hosts_are_kept() {
        // One real class with two hosts, and more made-up classes with one host each than the cap holds.
        let mut rs = vec![plain(1, 70), plain(2, 70)];
        for i in 0..=MAX_CLASSES {
            rs.push(result(3, 70, AT, &|r| {
                r.hardware = format!("made-up-{i:03}")
            }));
        }
        let (f, left) = build(&rs, &[], &rules());
        let h = &f.models[0].hardware;
        assert_eq!((h.len(), left.classes_cut), (MAX_CLASSES, 2));
        assert_eq!((h[0].class.as_str(), h[0].hosts), ("gpu-24g", 2));
        assert_eq!(h[1].class, "made-up-000");
        assert!(h
            .iter()
            .all(|c| c.class != format!("made-up-{:03}", MAX_CLASSES)));
        HardwareFile::parse(&serde_json::to_vec(&f).unwrap()).unwrap();
    }

    #[test]
    fn the_same_records_in_any_order_give_the_same_file() {
        let a = result(1, 50, AT, &|r| r.usage = usage(2_000, 10, Some(1_000)));
        let rs = vec![
            a.clone(),
            plain(2, 70),
            plain(3, 90),
            result(2, 10, "2026-12-20T00:00:00Z", &|_| {}),
            result(4, 60, AT, &|r| r.hardware = "cpu-generic".into()),
        ];
        let cards = vec![
            card(1, "gpu-24g", "2026-12-29T00:00:00Z", &[&a]),
            card(1, "gpu-24g", "2026-12-28T00:00:00Z", &[&a]),
        ];
        let first = build(&rs, &cards, &rules());
        let mut back = rs.clone();
        back.reverse();
        // The same record twice is one record.
        back.push(a.clone());
        let mut cards_back = cards.clone();
        cards_back.reverse();
        let second = build(&back, &cards_back, &rules());
        assert_eq!(first, second);
        assert_eq!(
            serde_json::to_vec(&first.0).unwrap(),
            serde_json::to_vec(&second.0).unwrap()
        );
        assert_eq!(first.0.models[0].hardware[0].hosts_with_card, 1);
    }

    #[test]
    fn bad_rules_are_refused() {
        let reg = Registry::builtin();
        let b = |r: &HardwareRules<'_>, at: &str| HardwareFile::build(&reg, &[], &[], r, at);
        assert_eq!(
            b(&rules(), "2026-12-22 12:00").unwrap_err(),
            "bad_created_at"
        );
        for days in [0, MAX_AGE_DAYS + 1] {
            let r = HardwareRules {
                max_age_days: days,
                ..rules()
            };
            assert_eq!(b(&r, NOW).unwrap_err(), "bad_max_age");
        }
        for items in [0, 10_000_001] {
            let r = HardwareRules {
                min_items: items,
                ..rules()
            };
            assert_eq!(b(&r, NOW).unwrap_err(), "bad_min_items");
        }
        let r = HardwareRules {
            max_age_days: MAX_AGE_DAYS,
            min_items: 10_000_000,
            ..rules()
        };
        assert!(b(&r, NOW).unwrap().0.models.is_empty());
    }

    #[test]
    fn the_reader_refuses_what_it_can_not_trust() {
        let a = result(1, 50, AT, &|r| r.usage = usage(2_000, 10, Some(1_000)));
        let rs = [
            a.clone(),
            plain(2, 70),
            result(3, 60, AT, &|r| r.hardware = "cpu-generic".into()),
        ];
        let cards = [card(1, "gpu-24g", "2026-12-29T00:00:00Z", &[&a])];
        let (good, _) = build(&rs, &cards, &rules());
        let bytes = serde_json::to_vec(&good).unwrap();
        assert_eq!(HardwareFile::parse(&bytes).unwrap(), good);
        // Pretty-printed is the same file.
        assert_eq!(
            HardwareFile::parse(&serde_json::to_vec_pretty(&good).unwrap()).unwrap(),
            good
        );

        let refuse = |code: &str, f: &dyn Fn(&mut serde_json::Value)| {
            let mut v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            f(&mut v);
            let got = HardwareFile::parse(&serde_json::to_vec(&v).unwrap()).unwrap_err();
            assert_eq!(got, code);
        };
        let class = |v: &mut serde_json::Value| v["models"][0]["hardware"][0].take();
        let set_class = |v: &mut serde_json::Value, c: serde_json::Value| {
            v["models"][0]["hardware"][0] = c;
        };
        // Shape.
        refuse("bad_hardware_file", &|v| v["extra"] = 1.into());
        refuse("bad_hardware_file", &|v| {
            v["models"][0]["hardware"][0]["extra"] = 1.into()
        });
        refuse("bad_hardware_file", &|v| {
            v["models"][0]["hardware"][0]["benchmarks"][0]["extra"] = 1.into()
        });
        refuse("bad_hardware_file", &|v| {
            v.as_object_mut().unwrap().remove("cards_only");
        });
        assert_eq!(HardwareFile::parse(b"[]").unwrap_err(), "bad_hardware_file");
        // Header.
        refuse("bad_hardware_format", &|v| {
            v["format"] = "nexus-bench-scores-v1".into()
        });
        refuse("bad_hardware_format", &|v| v["created_at"] = "today".into());
        refuse("bad_hardware_format", &|v| v["max_age_days"] = 0.into());
        refuse("bad_hardware_format", &|v| v["min_items"] = 0.into());
        // A row with fewer items than the file says it allows.
        refuse("bad_hardware_entry", &|v| v["min_items"] = 101.into());
        refuse("bad_hardware_format", &|v| v["scoring_version"] = "".into());
        // Entries.
        let entry = |f: &dyn Fn(&mut serde_json::Value)| refuse("bad_hardware_entry", f);
        entry(&|v| v["models"][0]["model"] = "not-a-cid".into());
        entry(&|v| {
            let m = v["models"][0].clone();
            v["models"].as_array_mut().unwrap().push(m); // the same model twice
        });
        entry(&|v| v["models"][0]["hardware"] = serde_json::json!([]));
        entry(&|v| {
            v["models"][0]["hardware"].as_array_mut().unwrap().reverse(); // fewer hosts first
        });
        entry(&|v| {
            let mut c = class(v);
            c["class"] = "GPU 24G".into();
            set_class(v, c);
        });
        entry(&|v| {
            let c = v["models"][0]["hardware"][1].clone();
            v["models"][0]["hardware"].as_array_mut().unwrap().push(c); // the same class twice
        });
        entry(&|v| v["models"][0]["hardware"][0]["hosts_with_card"] = 3.into());
        entry(&|v| v["models"][0]["hardware"][0]["memory_hosts"] = 0.into());
        entry(&|v| v["models"][0]["hardware"][0]["peak_memory_mib"] = 0.into());
        entry(&|v| v["models"][0]["hardware"][0]["benchmarks"] = serde_json::json!([]));
        // The file says "cards only" but a class counts a host without a card.
        entry(&|v| v["cards_only"] = true.into());
        let row = |f: &dyn Fn(&mut serde_json::Value)| {
            entry(&|v| f(&mut v["models"][0]["hardware"][0]["benchmarks"][0]));
        };
        row(&|r| r["benchmark"] = "GSM8K".into());
        row(&|r| r["title"] = "line\nbreak".into());
        row(&|r| r["unit"] = "".into());
        row(&|r| r["hosts"] = 3.into()); // more than the class has
        row(&|r| r["hosts"] = 0.into());
        row(&|r| r["value_micro"] = 400_000.into()); // below the worst value
        row(&|r| r["value_micro"] = 800_000.into()); // above the best value
        row(&|r| r["lower_is_better"] = true.into()); // worst and best change places
        row(&|r| r["best_micro"] = (MAX_MICRO + 1).into());
        row(&|r| r["gap_milli"] = 1001.into());
        row(&|r| r["min_items"] = 0.into());
        row(&|r| r["newest"] = "2026-12-22T12:05:01Z".into()); // newer than the file
        row(&|r| r["newest"] = "yesterday".into());
        row(&|r| r["speed_hosts"] = 0.into()); // a speed nobody measured
        row(&|r| r["speed_hosts"] = 3.into());
        row(&|r| r["tokens_per_second"] = (-1.0).into());
        row(&|r| r["tokens_per_second"] = 1e16.into());
        row(&|r| {
            r.as_object_mut().unwrap().remove("tokens_per_second"); // hosts without a speed
        });
        entry(&|v| {
            let b = v["models"][0]["hardware"][0]["benchmarks"][0].clone();
            v["models"][0]["hardware"][0]["benchmarks"]
                .as_array_mut()
                .unwrap()
                .push(b); // the same benchmark twice
        });
    }
}
