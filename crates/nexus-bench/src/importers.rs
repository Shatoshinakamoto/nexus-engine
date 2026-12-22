// =============================================================================
// File: crates/nexus-bench/src/importers.rs
// Security summary: CWE-20, CWE-22, CWE-117, CWE-400, CWE-918; NIST SI-10, SA-9 (details below).
// Purpose: importers for published benchmark scores (plan rows NBS-21 and NBS-24): turn already-downloaded source
//          files into unsigned `nexus-bench-import-v1` records with full citations, using the reviewed source map in
//          data/source-map-v1.json (source benchmark name -> registry id). Sources built here:
//            - Epoch AI Benchmarking Hub data (CC BY 4.0): the unzipped benchmark_data.zip folder. Epoch's own runs
//              are tier I1; rows Epoch collected from elsewhere are I1 only when the stated source is on the map's
//              list of independent leaderboards, otherwise I2 (self-reported), the cautious default.
//            - Hugging Face model eval results (`expand[]=evalResults`): open pull requests are I3 (never scored),
//              verified entries I1, other card claims I2.
//            - LMArena leaderboard dataset (CC BY 4.0): row pages from the Hugging Face datasets-server rows API,
//              saved as `<config>__<split>__<offset>.json`; tier I1 (independent human votes).
//          Artificial Analysis is deliberately absent until its terms are checked (owner/coordinator rule).
// Inputs / trust boundaries: downloaded files (UNTRUSTED): size-capped, parsed with bounded parsers, every value
//          finite-checked, every text field cleaned and length-capped before it enters a record; records are then
//          checked by `ImportRecord::check` before signing.
// Outputs: `Batch` of unsigned records + counters of what was skipped and why.
// Security controls: CWE-20 / CWE-400 (bounded files, rows and fields; NaN and out-of-range refused), CWE-117 (no
//          control characters in record text), CWE-22 (only plain file names inside the given folder are opened; no
//          path from the data is followed), CWE-918 (no network access: fetching is done by
//          scripts/research/nbs_fetch_sources.py), NIST SI-10, SA-9 (licence and attribution kept per record).
// Dependencies: serde_json, sha2.
// =============================================================================

//! Published-score importers (Epoch AI, LMArena, Hugging Face eval results).

use std::collections::BTreeMap;
use std::path::Path;

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::csv;
use crate::record::{to_micro, ImportRecord, ImportTier, Source, StatedConfig, IMPORT_FORMAT};

/// Source map format id.
pub const MAP_FORMAT: &str = "nexus-bench-source-map-v1";
/// Largest source file read (CWE-400).
pub const MAX_SOURCE_FILE: u64 = 32 * 1024 * 1024;
/// Most records one import run produces.
pub const MAX_BATCH: usize = 100_000;

const BUILTIN_MAP: &str = include_str!("../data/source-map-v1.json");

/// One reviewed mapping from a source's benchmark name to a registry id.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MappedBenchmark {
    pub name: String,
    pub benchmark: String,
    pub version: String,
}

/// One source's citation facts and mappings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceEntry {
    pub publisher: String,
    pub title: String,
    pub url: String,
    pub licence: String,
    /// Names or links of independent leaderboards (their rows are I1; everything else collected second-hand is I2).
    pub independent: Vec<String>,
    pub benchmarks: Vec<MappedBenchmark>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceMap {
    pub format: String,
    pub sources: BTreeMap<String, SourceEntry>,
}

impl SourceMap {
    /// The compiled-in map, checked against the registry by the unit tests.
    ///
    /// # Panics
    /// Never in a released build: the unit tests load the same text.
    pub fn builtin() -> Self {
        let m: SourceMap =
            serde_json::from_str(BUILTIN_MAP).expect("built-in source map is valid JSON");
        assert_eq!(m.format, MAP_FORMAT);
        m
    }

    fn source(&self, id: &str) -> Result<&SourceEntry, String> {
        self.sources
            .get(id)
            .ok_or_else(|| format!("unknown_source:{id}"))
    }
}

/// What an import run produced.
#[derive(Debug, Default)]
pub struct Batch {
    pub records: Vec<ImportRecord>,
    /// Reason -> count of rows or files set aside.
    pub skipped: BTreeMap<String, usize>,
}

impl Batch {
    pub(crate) fn skip(&mut self, why: &str) {
        *self.skipped.entry(why.to_string()).or_insert(0) += 1;
    }
}

/// Cleans text for a record: control characters become spaces, runs of spaces collapse, trimmed, cut to `max` chars.
pub fn clean(s: &str, max: usize) -> String {
    // SECURITY: record text is printed in terminals and Markdown; no control characters (CWE-117).
    let mut out = String::new();
    let mut space = false;
    for c in s.chars() {
        let c = if c.is_control() { ' ' } else { c };
        if c == ' ' {
            if !space && !out.is_empty() {
                out.push(' ');
            }
            space = true;
        } else {
            out.push(c);
            space = false;
        }
    }
    let t: String = out.trim().chars().take(max).collect();
    t.trim().to_string()
}

fn sha256_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

/// Reads one plain file from `dir` by name (no separators, no `..`), size-capped.
fn read_in(dir: &Path, name: &str) -> Result<Vec<u8>, String> {
    // SECURITY: names come from the source's own metadata; only plain names are opened (CWE-22).
    if name.is_empty()
        || name.contains(['/', '\\'])
        || name == "."
        || name == ".."
        || name.starts_with('.')
    {
        return Err("bad_file_name".into());
    }
    let p = dir.join(name);
    let m = std::fs::symlink_metadata(&p).map_err(|_| "missing_file")?;
    if !m.is_file() {
        return Err("not_a_file".into());
    }
    if m.len() > MAX_SOURCE_FILE {
        return Err("file_too_big".into());
    }
    std::fs::read(&p).map_err(|_| "unreadable".into())
}

fn parse_num(s: &str) -> Option<f64> {
    let v: f64 = s.trim().parse().ok()?;
    v.is_finite().then_some(v)
}

/// Thinking / effort suffix of an Epoch model version (`gpt-x_high` -> `high`).
fn effort_suffix(model: &str) -> Option<String> {
    let (_, s) = model.rsplit_once('_')?;
    matches!(
        s,
        "minimal" | "low" | "medium" | "high" | "xhigh" | "max" | "none"
    )
    .then(|| s.to_string())
}

fn base_record(
    src: &SourceEntry,
    model_id: String,
    source_benchmark: &str,
    m: &MappedBenchmark,
    value: f64,
    retrieved_at: &str,
) -> Result<ImportRecord, String> {
    Ok(ImportRecord {
        format: IMPORT_FORMAT.into(),
        model_id,
        model_cid: None,
        source_benchmark: clean(source_benchmark, 120),
        benchmark: m.benchmark.clone(),
        benchmark_version: m.version.clone(),
        value_micro: to_micro(value)?,
        ci_low_micro: None,
        ci_high_micro: None,
        n_items: None,
        config: StatedConfig::default(),
        source: Source {
            url: src.url.clone(),
            publisher: clean(&src.publisher, 120),
            title: clean(&src.title, 300),
            published: None,
            retrieved_at: retrieved_at.to_string(),
            sha256: String::new(),
            locator: String::new(),
            licence: src.licence.clone(),
        },
        tier: ImportTier::I1,
        created_at: retrieved_at.to_string(),
        sig: None,
    })
}

/// Sets an interval `value ± half` when both ends convert.
fn set_interval(r: &mut ImportRecord, value: f64, half: f64) {
    if half.is_finite() && half > 0.0 {
        if let (Ok(l), Ok(h)) = (to_micro(value - half), to_micro(value + half)) {
            if l <= r.value_micro && r.value_micro <= h {
                r.ci_low_micro = Some(l);
                r.ci_high_micro = Some(h);
            }
        }
    }
}

/// Imports the unzipped Epoch AI `benchmark_data` folder.
///
/// Reads `benchmark_metadata.csv` (benchmark, source_file, score_column, scale), then each mapped benchmark's file.
/// Per model and benchmark it keeps Epoch's latest own run (by `Started at`) or the first external row.
///
/// # Errors
/// `unknown_source:epoch`, metadata read or parse errors, `batch_too_big`.
pub fn import_epoch(map: &SourceMap, dir: &Path, retrieved_at: &str) -> Result<Batch, String> {
    let src = map.source("epoch")?;
    let meta_bytes = read_in(dir, "benchmark_metadata.csv")?;
    let (h, rows) = csv::records(&meta_bytes)?;
    let col = |name: &str| {
        h.iter()
            .position(|x| x == name)
            .ok_or_else(|| format!("missing_column:{name}"))
    };
    let (cb, cf, cs, cx) = (
        col("benchmark")?,
        col("source_file")?,
        col("score_column")?,
        col("scale")?,
    );
    let mut batch = Batch::default();
    let mut keep: BTreeMap<(String, String), (String, ImportRecord)> = BTreeMap::new();

    for meta in &rows {
        let Some(m) = src.benchmarks.iter().find(|b| b.name == meta[cb]) else {
            batch.skip("benchmark_not_mapped");
            continue;
        };
        let file = meta[cf].trim();
        let Some(scale) = parse_num(&meta[cx]).filter(|s| *s > 0.0) else {
            batch.skip("bad_scale");
            continue;
        };
        let bytes = match read_in(dir, file) {
            Ok(b) => b,
            Err(e) => {
                batch.skip(&format!("file_{e}"));
                continue;
            }
        };
        let digest = sha256_hex(&bytes);
        let (fh, frows) = match csv::records(&bytes) {
            Ok(x) => x,
            Err(e) => {
                batch.skip(&format!("csv_{e}"));
                continue;
            }
        };
        let fcol = |name: &str| fh.iter().position(|x| x == name);
        let (Some(c_model), Some(c_score)) = (fcol("Model version"), fcol(meta[cs].trim())) else {
            batch.skip("missing_columns");
            continue;
        };
        let internal = !file.ends_with("_external.csv");
        let (c_id, c_org, c_stderr, c_started) = (
            fcol("id"),
            fcol("Organization"),
            fcol("stderr"),
            fcol("Started at"),
        );
        let (c_shots, c_source, c_link) = (fcol("Shots"), fcol("Source"), fcol("Source link"));
        let c_name = fcol("Name");

        for row in &frows {
            // Some external rows leave `Model version` empty and name the model only in `Name`.
            let mut model = clean(&row[c_model], 200);
            if model.is_empty() {
                model = c_name.map(|i| clean(&row[i], 200)).unwrap_or_default();
            }
            let Some(raw) = parse_num(&row[c_score]) else {
                batch.skip("no_score");
                continue;
            };
            if model.is_empty() {
                batch.skip("no_model");
                continue;
            }
            let value = raw * scale;
            // SECURITY: a fraction outside [0, 1] after scaling means a wrong column or scale; refuse (CWE-20).
            if !(0.0..=1.0).contains(&value) {
                batch.skip("value_out_of_range");
                continue;
            }
            let mut r = match base_record(src, model.clone(), &meta[cb], m, value, retrieved_at) {
                Ok(r) => r,
                Err(_) => {
                    batch.skip("bad_value");
                    continue;
                }
            };
            let row_id = c_id.map(|i| clean(&row[i], 40)).unwrap_or_default();
            r.source.sha256 = digest.clone();
            r.source.locator = clean(
                &format!("{file}, row id {row_id}, column \"{}\"", meta[cs].trim()),
                300,
            );
            let mut notes = Vec::new();
            if let Some(o) = c_org.map(|i| clean(&row[i], 60)).filter(|o| !o.is_empty()) {
                notes.push(format!("organization {o}"));
            }
            r.config.thinking = effort_suffix(&model);
            r.config.shots = c_shots
                .and_then(|i| row[i].trim().parse::<u32>().ok())
                .filter(|s| *s <= 1000);
            // SECURITY/clarity: initialise at the point of use via an if-expression
            // (clippy::needless_late_init) so the binding is never read before set (CWE-457).
            let order_key = if internal {
                notes.push("Epoch AI's own run".into());
                if let Some(se) = c_stderr.and_then(|i| parse_num(&row[i])) {
                    set_interval(&mut r, value, 1.96 * se * scale);
                }
                let started = c_started.map(|i| row[i].clone()).unwrap_or_default();
                if started.len() >= 10 && started.as_bytes()[4] == b'-' {
                    r.source.published = Some(started[..10].to_string());
                }
                started
            } else {
                let stated = c_source.map(|i| clean(&row[i], 200)).unwrap_or_default();
                let link = c_link
                    .map(|i| row[i].trim().to_string())
                    .unwrap_or_default();
                let independent = src.independent.iter().any(|x| x == &stated || x == &link);
                r.tier = if independent {
                    ImportTier::I1
                } else {
                    ImportTier::I2
                };
                if nexus_share::manifest::https_url_ok(&link) && link.len() <= 400 {
                    r.source.url = link;
                } else if nexus_share::manifest::https_url_ok(&stated) && stated.len() <= 400 {
                    r.source.url = stated.clone();
                }
                let from = if stated.is_empty() {
                    "source not stated".to_string()
                } else {
                    stated
                };
                r.source.title = clean(&format!("{} (collected from: {from})", src.title), 300);
                notes.push(if independent {
                    "independent leaderboard".into()
                } else {
                    "collected second-hand; treated as self-reported".to_string()
                });
                // External rows keep the first occurrence: empty order key sorts first and is never replaced.
                String::new()
            };
            r.config.notes = Some(clean(&notes.join("; "), 300));
            if r.check().is_err() {
                batch.skip("record_check_failed");
                continue;
            }
            let k = (model, m.benchmark.clone());
            match keep.get(&k) {
                None => {
                    keep.insert(k, (order_key, r));
                }
                // Epoch's own runs: the latest run replaces an older one; external rows keep the first.
                Some((old, _)) => {
                    if internal && old < &order_key {
                        keep.insert(k, (order_key, r));
                    }
                    batch.skip("duplicate_row");
                }
            }
            // SECURITY: bound the batch (CWE-400).
            if keep.len() > MAX_BATCH {
                return Err("batch_too_big".into());
            }
        }
    }
    batch.records = keep.into_values().map(|(_, r)| r).collect();
    Ok(batch)
}

#[derive(Deserialize)]
struct RowsPage {
    rows: Vec<RowWrap>,
}

#[derive(Deserialize)]
struct RowWrap {
    row_idx: u64,
    row: serde_json::Value,
}

/// Imports LMArena leaderboard pages saved from the datasets-server rows API as `<config>__<split>__<offset>.json`.
/// Only `category == "overall"` rows of mapped configs are imported; tier I1; interval = `rating_lower..upper`;
/// items = votes.
///
/// # Errors
/// `unknown_source:lmarena`, `unreadable`, `batch_too_big`.
pub fn import_lmarena(map: &SourceMap, dir: &Path, retrieved_at: &str) -> Result<Batch, String> {
    let src = map.source("lmarena")?;
    let mut batch = Batch::default();
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .map_err(|_| "unreadable")?
        .filter_map(|e| e.ok().and_then(|e| e.file_name().into_string().ok()))
        .filter(|n| n.ends_with(".json"))
        .collect();
    names.sort();
    let mut keep: BTreeMap<(String, String), (String, ImportRecord)> = BTreeMap::new();
    for name in names {
        let stem = name.trim_end_matches(".json");
        let parts: Vec<&str> = stem.split("__").collect();
        let [config, split, _offset] = parts[..] else {
            batch.skip("bad_page_name");
            continue;
        };
        let Some(m) = src.benchmarks.iter().find(|b| b.name == config) else {
            batch.skip("config_not_mapped");
            continue;
        };
        let bytes = match read_in(dir, &name) {
            Ok(b) => b,
            Err(e) => {
                batch.skip(&format!("file_{e}"));
                continue;
            }
        };
        let digest = sha256_hex(&bytes);
        let Ok(page) = serde_json::from_slice::<RowsPage>(&bytes) else {
            batch.skip("bad_page_json");
            continue;
        };
        for w in page.rows {
            let row = &w.row;
            let s = |k: &str| {
                row.get(k)
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string()
            };
            let f = |k: &str| {
                row.get(k)
                    .and_then(serde_json::Value::as_f64)
                    .filter(|v| v.is_finite())
            };
            if s("category") != "overall" {
                batch.skip("not_overall");
                continue;
            }
            let model = clean(&s("model_name"), 200);
            let Some(rating) = f("rating").filter(|r| (0.0..=5000.0).contains(r)) else {
                batch.skip("no_rating");
                continue;
            };
            if model.is_empty() {
                batch.skip("no_model");
                continue;
            }
            let mut r = match base_record(src, model.clone(), config, m, rating, retrieved_at) {
                Ok(r) => r,
                Err(_) => {
                    batch.skip("bad_value");
                    continue;
                }
            };
            if let (Some(lo), Some(hi)) = (f("rating_lower"), f("rating_upper")) {
                if let (Ok(l), Ok(h)) = (to_micro(lo), to_micro(hi)) {
                    if l <= r.value_micro && r.value_micro <= h {
                        r.ci_low_micro = Some(l);
                        r.ci_high_micro = Some(h);
                    }
                }
            }
            r.n_items = f("vote_count")
                .filter(|v| *v >= 1.0 && *v <= 1e9)
                .map(|v| v as u32);
            let date = clean(&s("leaderboard_publish_date"), 10);
            if date.len() == 10 {
                r.source.published = Some(date.clone());
            }
            r.source.sha256 = digest.clone();
            r.source.locator = clean(
                &format!(
                    "config {config}, split {split}, row {}, category overall",
                    w.row_idx
                ),
                300,
            );
            let org = clean(&s("organization"), 60);
            r.config.notes = Some(clean(
                &format!("human preference votes; organization {org}"),
                300,
            ));
            if r.check().is_err() {
                batch.skip("record_check_failed");
                continue;
            }
            let k = (model, m.benchmark.clone());
            match keep.get(&k) {
                None => {
                    keep.insert(k, (date, r));
                }
                Some((old, _)) => {
                    if old < &date {
                        keep.insert(k, (date, r));
                    }
                    batch.skip("duplicate_row");
                }
            }
            if keep.len() > MAX_BATCH {
                return Err("batch_too_big".into());
            }
        }
    }
    batch.records = keep.into_values().map(|(_, r)| r).collect();
    Ok(batch)
}

/// A Hugging Face repo id `owner/name` (letters, digits, `.`, `_`, `-`; at most 96 bytes).
fn repo_ok(id: &str) -> bool {
    let mut parts = id.split('/');
    let ok = |p: &str| {
        !p.is_empty()
            && !p.starts_with('.')
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    id.len() <= 96
        && matches!((parts.next(), parts.next(), parts.next()), (Some(a), Some(b), None) if ok(a) && ok(b))
}

#[derive(Deserialize)]
struct HfModel {
    id: String,
    #[serde(default, rename = "evalResults")]
    eval_results: Vec<serde_json::Value>,
    /// Parsed card metadata (`expand[]=cardData`); its `model-index` holds the card's own results (NBS-21).
    #[serde(default, rename = "cardData")]
    card_data: Option<serde_json::Value>,
}

/// Best record per (repo, benchmark): the most trusted tier, then the newest date.
type Keep = BTreeMap<(String, String), ((ImportTier, std::cmp::Reverse<String>), ImportRecord)>;

fn keep_best(
    keep: &mut Keep,
    batch: &mut Batch,
    repo: &str,
    r: ImportRecord,
    date: String,
) -> Result<(), String> {
    let rank = (r.tier, std::cmp::Reverse(date));
    let k = (repo.to_string(), r.benchmark.clone());
    match keep.get(&k) {
        None => {
            keep.insert(k, (rank, r));
        }
        Some((old, _)) => {
            if rank < *old {
                keep.insert(k, (rank, r));
            }
            batch.skip("duplicate_row");
        }
    }
    if keep.len() > MAX_BATCH {
        return Err("batch_too_big".into());
    }
    Ok(())
}

/// Most `model-index` results read from one card (CWE-400).
const MAX_CARD_RESULTS: usize = 5_000;

/// Reads the card's `model-index` (NBS-21): each result's dataset `type|config|split|metric type` is looked up as
/// `mi:<key>` in the source map. Tier I1 for metrics the Hub marks `verified`, else I2 (the repo owner's claim).
/// Values of fraction units above 1 are percent; values at or below 1 are skipped as `ambiguous_scale`, because
/// cards write both 3.4 (%) and 0.034 for the same WER and a wrong guess would be off by 100x.
#[allow(clippy::too_many_arguments)]
fn import_model_index(
    src: &SourceEntry,
    reg: &crate::registry::Registry,
    model: &HfModel,
    digest: &str,
    retrieved_at: &str,
    keep: &mut Keep,
    batch: &mut Batch,
) -> Result<(), String> {
    let Some(mi) = model
        .card_data
        .as_ref()
        .and_then(|c| c.get("model-index"))
        .and_then(serde_json::Value::as_array)
    else {
        return Ok(());
    };
    let mut seen = 0usize;
    let st = |v: Option<&serde_json::Value>| match v {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Number(n)) => n.to_string(),
        _ => String::new(),
    };
    for entry in mi.iter().take(64) {
        let Some(results) = entry.get("results").and_then(serde_json::Value::as_array) else {
            continue;
        };
        for res in results {
            let ds = res.get("dataset");
            let Some(metrics) = res.get("metrics").and_then(serde_json::Value::as_array) else {
                continue;
            };
            for mt in metrics {
                seen += 1;
                if seen > MAX_CARD_RESULTS {
                    batch.skip("card_results_capped");
                    return Ok(());
                }
                let key = format!(
                    "mi:{}|{}|{}|{}",
                    st(ds.and_then(|d| d.get("type"))),
                    st(ds.and_then(|d| d.get("config"))),
                    st(ds.and_then(|d| d.get("split"))),
                    st(mt.get("type"))
                );
                let Some(m) = src.benchmarks.iter().find(|b| b.name == key) else {
                    batch.skip("benchmark_not_mapped");
                    continue;
                };
                let Some(bench) = reg.get(&m.benchmark) else {
                    batch.skip("benchmark_not_mapped");
                    continue;
                };
                // Values are numbers or numeric strings; anything else is refused (CWE-20).
                let v = match mt.get("value") {
                    Some(serde_json::Value::Number(n)) => n.as_f64(),
                    Some(serde_json::Value::String(t)) => parse_num(t),
                    _ => None,
                };
                let Some(mut v) = v.filter(|v| v.is_finite()) else {
                    batch.skip("no_score");
                    continue;
                };
                if bench.unit.starts_with("fraction") {
                    if v > 1.0 && v <= 100.0 {
                        v /= 100.0;
                    } else {
                        // SECURITY: never guess between percent and fraction (CWE-20).
                        batch.skip("ambiguous_scale");
                        continue;
                    }
                }
                let Ok(mut r) = base_record(src, model.id.clone(), &key, m, v, retrieved_at) else {
                    batch.skip("bad_value");
                    continue;
                };
                r.tier = if mt.get("verified").and_then(serde_json::Value::as_bool) == Some(true) {
                    ImportTier::I1
                } else {
                    ImportTier::I2
                };
                r.source.url = format!("https://huggingface.co/{}", model.id);
                r.source.publisher = clean(&format!("{} ({})", src.publisher, model.id), 120);
                r.source.title = clean(&format!("{}: model card model-index", model.id), 300);
                r.source.sha256 = digest.to_string();
                let name = clean(&st(ds.and_then(|d| d.get("name"))), 80);
                r.source.locator = clean(&format!("README.md model-index {key} ({name})"), 300);
                if r.check().is_err() {
                    batch.skip("record_check_failed");
                    continue;
                }
                keep_best(keep, batch, &model.id, r, String::new())?;
            }
        }
    }
    Ok(())
}

/// Imports Hugging Face model eval results saved from `api/models/<repo>?expand[]=evalResults`, one JSON file per
/// repo. Tiers: an entry from an open pull request = I3 (shown, never scored); `verified` = I1 (run on Hugging Face
/// infrastructure); otherwise I2 (the repo owner's own claim). Percent values of fraction benchmarks are scaled to
/// fractions. Per repo and benchmark the most trusted, then newest, entry is kept.
///
/// # Errors
/// `unknown_source:huggingface`, `unreadable`, `batch_too_big`.
pub fn import_huggingface(
    map: &SourceMap,
    dir: &Path,
    retrieved_at: &str,
) -> Result<Batch, String> {
    let src = map.source("huggingface")?;
    let reg = crate::registry::Registry::builtin();
    let mut batch = Batch::default();
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .map_err(|_| "unreadable")?
        .filter_map(|e| e.ok().and_then(|e| e.file_name().into_string().ok()))
        .filter(|n| n.ends_with(".json"))
        .collect();
    names.sort();
    let mut keep: Keep = BTreeMap::new();
    for name in names {
        let bytes = match read_in(dir, &name) {
            Ok(b) => b,
            Err(e) => {
                batch.skip(&format!("file_{e}"));
                continue;
            }
        };
        let digest = sha256_hex(&bytes);
        let Ok(model) = serde_json::from_slice::<HfModel>(&bytes) else {
            batch.skip("bad_model_json");
            continue;
        };
        // SECURITY: the repo id builds the fallback citation URL; strict pattern (CWE-20).
        if !repo_ok(&model.id) {
            batch.skip("bad_repo_id");
            continue;
        }
        for e in &model.eval_results {
            let Some(data) = e.get("data") else {
                batch.skip("no_data");
                continue;
            };
            let st = |v: Option<&serde_json::Value>| {
                v.and_then(|x| x.as_str()).unwrap_or_default().to_string()
            };
            let key = format!(
                "{}#{}",
                st(data.pointer("/dataset/id")),
                st(data.pointer("/dataset/task_id"))
            );
            let Some(m) = src.benchmarks.iter().find(|b| b.name == key) else {
                batch.skip("benchmark_not_mapped");
                continue;
            };
            let Some(bench) = reg.get(&m.benchmark) else {
                batch.skip("benchmark_not_mapped");
                continue;
            };
            let Some(mut v) = data
                .get("value")
                .and_then(serde_json::Value::as_f64)
                .filter(|v| v.is_finite())
            else {
                batch.skip("no_score");
                continue;
            };
            if bench.unit == "fraction" {
                // Cards write percent or fraction; above 1 it can only be percent.
                if v > 1.0 && v <= 100.0 {
                    v /= 100.0;
                }
                if !(0.0..=1.0).contains(&v) {
                    batch.skip("value_out_of_range");
                    continue;
                }
            }
            let mut r = match base_record(src, model.id.clone(), &key, m, v, retrieved_at) {
                Ok(r) => r,
                Err(_) => {
                    batch.skip("bad_value");
                    continue;
                }
            };
            let file = st(e.get("filename"));
            let file_ok = file.starts_with(".eval_results/")
                && file.len() <= 160
                && file
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
                && !file.contains("..");
            let pr = e.get("pullRequest").and_then(serde_json::Value::as_u64);
            let verified = e.get("verified").and_then(serde_json::Value::as_bool) == Some(true);
            r.tier = if pr.is_some() {
                ImportTier::I3
            } else if verified {
                ImportTier::I1
            } else {
                ImportTier::I2
            };
            let surl = st(data.pointer("/source/url"));
            r.source.url = if nexus_share::manifest::https_url_ok(&surl) && surl.len() <= 400 {
                surl
            } else if file_ok {
                format!("https://huggingface.co/{}/blob/main/{file}", model.id)
            } else {
                format!("https://huggingface.co/{}", model.id)
            };
            let sname = clean(&st(data.pointer("/source/name")), 80);
            let suser = clean(&st(data.pointer("/source/user")), 40);
            r.source.publisher = clean(
                &match (sname.is_empty(), suser.is_empty()) {
                    (true, _) => format!("{} ({})", src.publisher, model.id),
                    (false, true) => sname,
                    (false, false) => format!("{sname} (user {suser})"),
                },
                120,
            );
            r.source.title = clean(
                &format!(
                    "{}: {}",
                    model.id,
                    if file_ok { &file } else { "eval results" }
                ),
                300,
            );
            let date = clean(&st(data.get("date")), 10);
            if date.len() == 10 && date.as_bytes()[4] == b'-' && date.as_bytes()[7] == b'-' {
                r.source.published = Some(date.clone());
            }
            r.source.sha256 = digest.clone();
            let pr_text = pr
                .map(|n| format!(", open pull request #{n}"))
                .unwrap_or_default();
            r.source.locator = clean(
                &format!(
                    "{} {key}{pr_text}",
                    if file_ok { &file } else { "evalResults" }
                ),
                300,
            );
            let notes = clean(&st(data.get("notes")), 300);
            r.config.notes = (!notes.is_empty()).then_some(notes);
            if r.check().is_err() {
                batch.skip("record_check_failed");
                continue;
            }
            keep_best(&mut keep, &mut batch, &model.id, r, date)?;
        }
        import_model_index(
            src,
            &reg,
            &model,
            &digest,
            retrieved_at,
            &mut keep,
            &mut batch,
        )?;
    }
    batch.records = keep.into_values().map(|(_, r)| r).collect();
    Ok(batch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::Registry;

    const T: &str = "2026-12-21T09:00:00Z";

    fn tmp(tag: &str) -> std::path::PathBuf {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let d = std::env::temp_dir().join(format!(
            "nbs-imp-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn source_map_points_at_registry_entries() {
        let reg = Registry::builtin();
        let m = SourceMap::builtin();
        for (id, s) in &m.sources {
            assert!(nexus_share::manifest::https_url_ok(&s.url), "{id}");
            for b in &s.benchmarks {
                let e = reg
                    .get(&b.benchmark)
                    .unwrap_or_else(|| panic!("{id}: {}", b.benchmark));
                assert_eq!(e.version, b.version, "{id}: {}", b.benchmark);
            }
        }
        assert!(
            !m.sources.contains_key("artificialanalysis"),
            "terms not checked yet"
        );
    }

    #[test]
    fn epoch_internal_and_external_rows() {
        let d = tmp("epoch");
        std::fs::write(
            d.join("benchmark_metadata.csv"),
            "benchmark,in_eci,source_file,score_column,scale,random_baseline\n\
             GPQA diamond,True,gpqa_diamond.csv,Best score (across scorers),1.0,0.25\n\
             MMLU,True,mmlu_external.csv,EM,1.0,0.25\n\
             Aider polyglot,True,aider_polyglot_external.csv,Percent correct,0.01,0\n\
             Unmapped,True,x.csv,Score,1.0,0\n\
             Evil,True,../etc/passwd,Score,1.0,0\n",
        )
        .unwrap();
        std::fs::write(
            d.join("gpqa_diamond.csv"),
            "Model version,Best score (across scorers),Organization,stderr,Started at,id\n\
             model-a_high,0.80,Org A,0.02,2026-12-01T00:00:00.000Z,r1\n\
             model-a_high,0.85,Org A,0.02,2026-12-10T00:00:00.000Z,r2\n\
             model-b,1.7,Org B,,2026-12-10T00:00:00.000Z,r3\n\
             model-c,NaN,Org C,,2026-12-10T00:00:00.000Z,r4\n",
        )
        .unwrap();
        std::fs::write(
            d.join("mmlu_external.csv"),
            "Model version,EM,Organization,Shots,Source,Source link,id\n\
             model-a_high,0.9,Org A,5,Stanford CRFM Leaderboard,https://crfm.stanford.edu/helm/,x1\n\
             model-d,0.7,Org D,5,Org D Technical Report,,x2\n",
        )
        .unwrap();
        std::fs::write(
            d.join("aider_polyglot_external.csv"),
            "Model version,Percent correct,Organization,Source,Source link,id\n\"model-e\",\"41.8\",\"Org\nE\",Aider LLM Leaderboards,,y1\n",
        )
        .unwrap();
        let b = import_epoch(&SourceMap::builtin(), &d, T).unwrap();
        let by: BTreeMap<(String, String), &ImportRecord> = b
            .records
            .iter()
            .map(|r| ((r.model_id.clone(), r.benchmark.clone()), r))
            .collect();
        let a = by[&("model-a_high".into(), "gpqa-diamond".into())];
        assert_eq!(a.value_micro, 850_000, "latest own run kept");
        assert_eq!(a.tier, ImportTier::I1);
        assert_eq!(a.config.thinking.as_deref(), Some("high"));
        assert_eq!(a.source.published.as_deref(), Some("2026-12-10"));
        assert_eq!(a.ci_low_micro, Some(850_000 - 39_200));
        assert_eq!(a.source.sha256.len(), 64);
        let helm = by[&("model-a_high".into(), "mmlu".into())];
        assert_eq!(helm.tier, ImportTier::I1);
        assert_eq!(helm.config.shots, Some(5));
        assert_eq!(helm.source.url, "https://crfm.stanford.edu/helm/");
        let vendor = by[&("model-d".into(), "mmlu".into())];
        assert_eq!(
            vendor.tier,
            ImportTier::I2,
            "vendor report is self-reported"
        );
        let aider = by[&("model-e".into(), "aider-polyglot".into())];
        assert_eq!(aider.value_micro, 418_000, "percent scaled to a fraction");
        assert!(aider
            .config
            .notes
            .as_deref()
            .unwrap()
            .contains("organization Org E"));
        assert_eq!(b.skipped["value_out_of_range"], 1);
        assert_eq!(b.skipped["no_score"], 1);
        assert_eq!(b.skipped["duplicate_row"], 1);
        assert_eq!(b.skipped["benchmark_not_mapped"], 2);
        assert_eq!(b.records.len(), 4);
        for r in &b.records {
            r.check().unwrap();
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn epoch_refuses_paths_from_metadata() {
        let d = tmp("epoch-path");
        std::fs::write(
            d.join("benchmark_metadata.csv"),
            "benchmark,source_file,score_column,scale\nGPQA diamond,../gpqa_diamond.csv,Score,1.0\n",
        )
        .unwrap();
        let b = import_epoch(&SourceMap::builtin(), &d, T).unwrap();
        assert_eq!(b.skipped["file_bad_file_name"], 1);
        assert!(b.records.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn lmarena_pages() {
        let d = tmp("arena");
        let page = serde_json::json!({"rows": [
            {"row_idx": 0, "row": {"model_name": "Model X (High)", "organization": "org", "rating": 1545.25,
              "rating_lower": 1534.2, "rating_upper": 1556.3, "vote_count": 4143.0, "category": "overall",
              "leaderboard_publish_date": "2026-12-18"}},
            {"row_idx": 1, "row": {"model_name": "Model X (High)", "rating": 1500.0, "category": "coding",
              "leaderboard_publish_date": "2026-12-18"}},
            {"row_idx": 2, "row": {"model_name": "Model Y", "rating": null, "category": "overall"}},
            {"row_idx": 3, "row": {"model_name": "Bad\u{7}Name", "rating": 1200.0, "category": "overall",
              "leaderboard_publish_date": "2026-12-18"}}
        ]});
        std::fs::write(
            d.join("text__latest__0.json"),
            serde_json::to_vec(&page).unwrap(),
        )
        .unwrap();
        std::fs::write(
            d.join("webdev__latest__0.json"),
            serde_json::to_vec(&page).unwrap(),
        )
        .unwrap();
        std::fs::write(d.join("junk.json"), b"{}").unwrap();
        let b = import_lmarena(&SourceMap::builtin(), &d, T).unwrap();
        assert_eq!(b.records.len(), 2);
        let x = b
            .records
            .iter()
            .find(|r| r.model_id == "Model X (High)")
            .unwrap();
        assert_eq!(x.benchmark, "lmarena-text");
        assert_eq!(x.value_micro, 1_545_250_000);
        assert_eq!(x.n_items, Some(4143));
        assert_eq!(
            (x.ci_low_micro, x.ci_high_micro),
            (Some(1_534_200_000), Some(1_556_300_000))
        );
        assert_eq!(x.tier, ImportTier::I1);
        assert!(
            b.records.iter().any(|r| r.model_id == "Bad Name"),
            "control character cleaned"
        );
        assert_eq!(b.skipped["config_not_mapped"], 1);
        assert_eq!(b.skipped["bad_page_name"], 1);
        assert_eq!(b.skipped["not_overall"], 1);
        assert_eq!(b.skipped["no_rating"], 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn huggingface_eval_results() {
        let d = tmp("hf");
        let m = serde_json::json!({"id": "org/model-1", "evalResults": [
            {"filename": ".eval_results/gpqa.yaml", "verified": false,
             "data": {"dataset": {"id": "Idavidrein/gpqa", "task_id": "diamond"}, "value": 82.4,
                      "source": {"url": "https://arxiv.org/abs/1", "name": "Paper (Table 2)"}, "date": "2026-11-02T14:21:17.000Z"}},
            {"filename": ".eval_results/gpqa.yaml", "verified": false, "pullRequest": 7,
             "data": {"dataset": {"id": "Idavidrein/gpqa", "task_id": "diamond"}, "value": 99.0}},
            {"filename": ".eval_results/hle.yaml", "verified": false, "pullRequest": 9,
             "data": {"dataset": {"id": "cais/hle", "task_id": "hle"}, "value": 0.408, "notes": "no tools"}},
            {"filename": ".eval_results/x.yaml", "verified": true,
             "data": {"dataset": {"id": "TIGER-Lab/MMLU-Pro", "task_id": "mmlu_pro"}, "value": 0.85}},
            {"filename": ".eval_results/bad.yaml",
             "data": {"dataset": {"id": "TIGER-Lab/MMLU-Pro", "task_id": "mmlu_pro"}, "value": 850}},
            {"filename": ".eval_results/u.yaml",
             "data": {"dataset": {"id": "mteb/arguana", "task_id": "ArguAna"}, "value": 50.1}},
            {"filename": ".eval_results/n.yaml"}
        ]});
        std::fs::write(d.join("org__model-1.json"), serde_json::to_vec(&m).unwrap()).unwrap();
        std::fs::write(d.join("evil.json"), br#"{"id":"../../x","evalResults":[]}"#).unwrap();
        let b = import_huggingface(&SourceMap::builtin(), &d, T).unwrap();
        let by: BTreeMap<&str, &ImportRecord> = b
            .records
            .iter()
            .map(|r| (r.benchmark.as_str(), r))
            .collect();
        let g = by["gpqa-diamond"];
        assert_eq!(
            g.tier,
            ImportTier::I2,
            "merged card claim beats the open pull request"
        );
        assert_eq!(g.value_micro, 824_000, "percent scaled to a fraction");
        assert_eq!(g.source.url, "https://arxiv.org/abs/1");
        assert_eq!(g.source.published.as_deref(), Some("2026-11-02"));
        assert_eq!(by["hle"].tier, ImportTier::I3);
        assert!(by["hle"].source.locator.contains("open pull request #9"));
        assert_eq!(by["mmlu-pro"].tier, ImportTier::I1);
        assert_eq!(b.skipped["value_out_of_range"], 1);
        assert_eq!(b.skipped["benchmark_not_mapped"], 1);
        assert_eq!(b.skipped["no_data"], 1);
        assert_eq!(b.skipped["bad_repo_id"], 1);
        assert_eq!(b.skipped["duplicate_row"], 1);
        for r in &b.records {
            r.check().unwrap();
        }
        assert!(repo_ok("a/b") && !repo_ok("a/b/c") && !repo_ok("a/.git") && !repo_ok("a"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn huggingface_card_model_index() {
        let d = tmp("hfmi");
        let ls = |config: &str, metric: serde_json::Value| {
            serde_json::json!({"task": {"type": "automatic-speech-recognition"},
              "dataset": {"type": "librispeech_asr", "name": "LibriSpeech", "config": config, "split": "test"},
              "metrics": [metric]})
        };
        let m = serde_json::json!({"id": "openai/asr-x", "evalResults": [], "cardData": {"model-index": [
        {"name": "asr-x", "results": [
            ls("clean", serde_json::json!({"type": "wer", "value": 3.43})),
            ls("other", serde_json::json!({"type": "wer", "value": "7.6", "verified": true})),
            ls("clean", serde_json::json!({"type": "wer", "value": 0.9})),
            ls("clean", serde_json::json!({"type": "cer", "value": 1.2})),
            ls("other", serde_json::json!({"type": "wer", "value": "bad"})),
            {"dataset": {"type": "mteb/arguana"}, "metrics": [{"type": "ndcg_at_10", "value": 50}]},
            {"metrics": "not a list"}
        ]}]}});
        std::fs::write(
            d.join("openai__asr-x.json"),
            serde_json::to_vec(&m).unwrap(),
        )
        .unwrap();
        let b = import_huggingface(&SourceMap::builtin(), &d, T).unwrap();
        let by: BTreeMap<&str, &ImportRecord> = b
            .records
            .iter()
            .map(|r| (r.benchmark.as_str(), r))
            .collect();
        let c = by["librispeech-clean-wer"];
        assert_eq!(
            (c.value_micro, c.tier),
            (34_300, ImportTier::I2),
            "percent WER as a fraction"
        );
        assert!(c
            .source
            .locator
            .contains("mi:librispeech_asr|clean|test|wer"));
        assert_eq!(c.source.url, "https://huggingface.co/openai/asr-x");
        let o = by["librispeech-other-wer"];
        assert_eq!(
            (o.value_micro, o.tier),
            (76_000, ImportTier::I1),
            "verified metric"
        );
        assert_eq!(
            b.skipped["ambiguous_scale"], 1,
            "0.9 could be 0.9 % or 90 %"
        );
        assert_eq!(
            b.skipped["benchmark_not_mapped"], 2,
            "cer and MTEB single task"
        );
        assert_eq!(b.skipped["no_score"], 1);
        assert_eq!(b.records.len(), 2);
        for r in &b.records {
            r.check().unwrap();
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn clean_text() {
        assert_eq!(clean("  a\n\tb   c  ", 100), "a b c");
        assert_eq!(clean("abcdef", 3), "abc");
    }
}
