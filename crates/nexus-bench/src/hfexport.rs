// =============================================================================
// File: crates/nexus-bench/src/hfexport.rs
// Purpose: Hugging Face `.eval_results/*.yaml` export of NEXUS network results (plan row NBS-25, section 9,
//          decision NBS-D8 opt-in). A publisher can open a pull request on their own Hugging Face repo with the
//          numbers the network measured for their exact model artefact, each pointing at the signed run.
// Security: CWE-345 (only signature-verified network results for the one requested model CID are exported;
//          imported numbers are never re-exported as if measured), CWE-116 / CWE-94 (every YAML string is a
//          JSON-quoted scalar, so a hostile model name or harness string cannot add keys, anchors or tags),
//          CWE-601 / CWE-20 (the source URL must pass `nexus_share::manifest::https_url_ok`), CWE-400 (entry cap).
//          No `verifyToken` is ever written: that badge belongs to Hugging Face's own runner. NIST SI-10, SI-7.
// Inputs / trust boundaries: verified result records (signed by providers), jobs put together from such records
//          (parts.rs), the reviewed source map
//          (data/source-map-v1.json, `huggingface` entries name `dataset#task_id`), a source URL from the person.
// Outputs: YAML text in the format documented at https://huggingface.co/docs/hub/eval-results (list of
//          `dataset{id,task_id}`, `value`, `date`, `source{url,name}`, `notes`), plus skipped reasons.
// Dependencies: crate::record, crate::registry, crate::importers::SourceMap, nexus_share::manifest::https_url_ok;
//          serde_json for string quoting (no YAML library needed for writing).
// =============================================================================

//! Hugging Face `.eval_results` export of network results.

use std::collections::BTreeMap;

use crate::importers::SourceMap;
use crate::parts::JobScore;
use crate::record::{RunConfig, VerifiedResult};
use crate::registry::Registry;

/// Most entries in one export file.
pub const MAX_ENTRIES: usize = 500;

/// One exported line, before it is written as YAML.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub dataset_id: String,
    pub task_id: String,
    /// Value in the registry's fraction unit (0..1).
    pub value: f64,
    pub date: String,
    pub notes: String,
}

/// Result of an export: the entries and the reasons other records were left out.
#[derive(Debug, Clone, Default)]
pub struct Export {
    pub entries: Vec<Entry>,
    pub skipped: BTreeMap<String, usize>,
}

/// What one line needs from a run: a single result, or a complete job.
struct Line<'a> {
    benchmark: &'a str,
    value_micro: i64,
    created_at: &'a str,
    n_items: u32,
    config: &'a RunConfig,
    data_sha256: &'a str,
    /// Which run it was and who signed it, in words.
    run: String,
    signed_by: String,
}

/// Builds the entries for one model: per mapped benchmark, the newest verified network run for `model_cid`.
///
/// `results` must hold no shards (see [`crate::parts::Combined::members`]); `jobs` are the jobs put together from
/// their shards, of which only complete ones are exported.
///
/// # Errors
/// `bad_source_url` (not an allowed https URL), `no_results` (nothing exportable).
///
/// # Security
/// Only records already verified by the caller (`record::verify_result`) are accepted by type; benchmarks are
/// exported only through the reviewed source-map entries, so no name from a record reaches `dataset.id`.
pub fn build(
    reg: &Registry,
    map: &SourceMap,
    results: &[VerifiedResult],
    jobs: &[JobScore],
    model_cid: &str,
    source_url: &str,
) -> Result<Export, String> {
    // SECURITY: https only, no credentials, no private hosts (CWE-601, CWE-918 via the shared check).
    if source_url.len() > 400 || !nexus_share::manifest::https_url_ok(source_url) {
        return Err("bad_source_url".into());
    }
    // Reverse map registry id -> (dataset id, task id), from the reviewed Hugging Face entries only.
    let mut hf: BTreeMap<&str, (&str, &str)> = BTreeMap::new();
    if let Some(src) = map.sources.get("huggingface") {
        for b in &src.benchmarks {
            if let Some((d, t)) = b.name.split_once('#') {
                if !b.name.starts_with("mi:") {
                    hf.entry(b.benchmark.as_str()).or_insert((d, t));
                }
            }
        }
    }
    let mut out = Export::default();
    let mut skip = |why: &str| *out.skipped.entry(why.into()).or_default() += 1;
    let mut lines = Vec::new();
    for v in results {
        let r = &v.record;
        if r.model_cid != model_cid {
            skip("other_model");
            continue;
        }
        lines.push(Line {
            benchmark: &r.benchmark,
            value_micro: r.value_micro,
            created_at: &r.created_at,
            n_items: r.n_items,
            config: &r.config,
            data_sha256: &r.data_sha256,
            run: format!("hardware {}", r.hardware),
            signed_by: format!("signed by provider key {}", v.producer_key),
        });
    }
    for j in jobs {
        if j.model_cid != model_cid {
            skip("other_model");
            continue;
        }
        if !j.complete {
            skip("job_incomplete");
            continue;
        }
        lines.push(Line {
            benchmark: &j.benchmark,
            value_micro: j.value_micro,
            created_at: &j.created_at,
            n_items: j.n_items,
            config: &j.config,
            data_sha256: &j.data_sha256,
            run: format!("run in {} parts, job {}", j.shards, j.job_cid),
            signed_by: format!("parts signed by {} provider keys", j.producers.len()),
        });
    }
    let mut newest: BTreeMap<&str, Line<'_>> = BTreeMap::new();
    for l in lines {
        if !hf.contains_key(l.benchmark) {
            skip("benchmark_not_on_hugging_face");
            continue;
        }
        if reg.get(l.benchmark).is_none_or(|b| b.unit != "fraction") {
            skip("unit_not_fraction");
            continue;
        }
        if newest
            .get(l.benchmark)
            .is_none_or(|old| l.created_at > old.created_at)
        {
            newest.insert(l.benchmark, l);
        }
    }
    for (bench, l) in newest {
        let (d, t) = hf[bench];
        let c = l.config;
        // The setup, so a reader can tell this number from a full-set or differently prompted one.
        let notes = format!(
            "NEXUS network run (nexus-bench-result-v1), model CID {model_cid}; {} items scored (compare only with runs on the same item data, sha256 below); {}-shot, chain of thought {}, \
             tools {}, thinking {}, temperature {}; harness {} {}; {}; item data sha256 {}; {}",
            l.n_items,
            c.shots,
            if c.chain_of_thought { "on" } else { "off" },
            if c.tools { "on" } else { "off" },
            c.thinking,
            f64::from(c.temperature_milli) / 1000.0,
            c.harness,
            c.harness_version,
            l.run,
            l.data_sha256,
            l.signed_by
        );
        out.entries.push(Entry {
            dataset_id: d.to_string(),
            task_id: t.to_string(),
            value: l.value_micro as f64 / 1_000_000.0,
            date: l.created_at.get(..10).unwrap_or_default().to_string(),
            notes,
        });
        if out.entries.len() >= MAX_ENTRIES {
            break;
        }
    }
    if out.entries.is_empty() {
        return Err("no_results".into());
    }
    Ok(out)
}

/// JSON-quoted string: a valid YAML double-quoted scalar that cannot open a new key, anchor or tag.
fn q(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into())
}

/// Writes the entries as `.eval_results` YAML.
pub fn to_yaml(x: &Export, source_url: &str) -> String {
    let mut s = String::from(
        "# Generated by nexus-bench hf-eval-results from signed NEXUS network records (opt-in export).\n",
    );
    for e in &x.entries {
        s.push_str(&format!(
            "- dataset:\n    id: {}\n    task_id: {}\n  value: {}\n  date: {}\n  source:\n    url: {}\n    name: {}\n  notes: {}\n",
            q(&e.dataset_id),
            q(&e.task_id),
            // Fraction with at most six decimals; the record stores millionths, so nothing is lost.
            format!("{:.6}", e.value).trim_end_matches('0').trim_end_matches('.'),
            q(&e.date),
            q(source_url),
            q("NEXUS network signed run"),
            q(&e.notes)
        ));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::{ResultRecord, RunConfig};

    fn rec(bench: &str, cid: &str, at: &str, v: i64) -> VerifiedResult {
        VerifiedResult {
            record: ResultRecord {
                format: crate::record::RESULT_FORMAT.into(),
                model_cid: cid.into(),
                model_name: "m\"\n- evil: 1".into(),
                benchmark: bench.into(),
                benchmark_version: "1".into(),
                data_sha256: "a".repeat(64),
                config: RunConfig {
                    shots: 0,
                    chain_of_thought: true,
                    tools: false,
                    thinking: "off\n  injected: x".into(),
                    temperature_milli: 0,
                    seed: 1,
                    harness: "nexus-bench-adapters".into(),
                    harness_version: "2".into(),
                },
                value_micro: v,
                ci_low_micro: None,
                ci_high_micro: None,
                n_items: 60,
                item_scores_micro: vec![],
                hardware: "cpu-cloud".into(),
                created_at: at.into(),
                usage: None,
                sig: None,
            },
            producer_key: "b".repeat(64),
        }
    }

    #[test]
    fn exports_newest_mapped_network_results_only() {
        let reg = Registry::builtin();
        let map = SourceMap::builtin();
        let url = "https://example.org/nexus/run";
        let rs = vec![
            rec("mmlu-pro", "bafyA", "2026-12-20T00:00:00Z", 100_000),
            rec("mmlu-pro", "bafyA", "2026-12-21T00:00:00Z", 116_667),
            rec("gsm8k", "bafyA", "2026-12-21T00:00:00Z", 510_000),
            rec("mmlu-pro", "bafyB", "2026-12-21T00:00:00Z", 900_000),
        ];
        let x = build(&reg, &map, &rs, &[], "bafyA", url).unwrap();
        assert_eq!(x.entries.len(), 1);
        assert_eq!(x.skipped["benchmark_not_on_hugging_face"], 1);
        assert_eq!(x.skipped["other_model"], 1);
        let y = to_yaml(&x, url);
        assert!(y.contains(
            "    id: \"TIGER-Lab/MMLU-Pro\"\n    task_id: \"mmlu_pro\"\n  value: 0.116667\n"
        ));
        assert!(y.contains("date: \"2026-12-21\""));
        // Hostile text stays inside one quoted scalar: no new top-level or nested key appears.
        assert!(!y.contains("\n  injected:") && !y.contains("\n- evil"));
        assert!(!y.contains("verifyToken"));
        // Bad URL and nothing to export fail closed.
        assert_eq!(
            build(&reg, &map, &rs, &[], "bafyA", "http://x.org").unwrap_err(),
            "bad_source_url"
        );
        assert_eq!(
            build(&reg, &map, &rs, &[], "bafyZ", url).unwrap_err(),
            "no_results"
        );
    }
}
