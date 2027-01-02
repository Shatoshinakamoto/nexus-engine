// =============================================================================
// File: crates/nexus-bench/src/export.rs
// Security summary: CWE-20, CWE-400, CWE-345; NIST SI-10 (strict format both ways).
// Purpose: scores export for catalog search (plan rows NBS-26 / section 10). `nexus-bench export` scores every model
//          in both views (all evidence, network-verified only) and writes one `nexus-bench-scores-v1` file: per
//          model key the Universal Score, peak, quality / breadth, imported share, each type score with coverage
//          and provisional flag, and the value view figures. The community hub index (nexus-share, CSH-8) reads this
//          file to fill its score columns and filters; it never re-scores.
// Inputs / trust boundaries: verified records only (the caller loads and verifies them); the output is a derived,
//          unsigned summary, so a consumer must only accept it from a trusted local producer (or re-run export).
// Outputs: `ScoresFile` (serde), checked by `ScoresFile::check` on read.
// Security controls: CWE-20 / CWE-400 (strict fields, unknown fields refused, caps on models, types and text
//          lengths, scores 0..1000), NIST SI-10.
// Dependencies: serde, serde_json.
// =============================================================================

//! `nexus-bench-scores-v1`: per-model score summary for catalog search and filters.

use serde::{Deserialize, Serialize};

use crate::profile::Profiles;
use crate::registry::Registry;
use crate::score::{score_model, Observation, View};

/// Format id.
pub const SCORES_FORMAT: &str = "nexus-bench-scores-v1";
/// Most models in one file (CWE-400).
pub const MAX_MODELS: usize = 200_000;
const MAX_TYPES: usize = 32;

/// One type score in the export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeEntry {
    pub signature: String,
    /// 0..1000.
    pub score: u32,
    pub coverage_milli: u32,
    pub provisional: bool,
}

/// One model's summary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelScores {
    /// Artefact CID, or `name:<key>` / `id:<id>` for imported models without one.
    pub model: String,
    pub names: Vec<String>,
    /// All-evidence Universal Score (0..1000) when not provisional.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub universal: Option<u32>,
    /// Network-verified-only Universal Score.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub universal_network: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peak: Option<u32>,
    pub quality_milli: u32,
    pub breadth_milli: u32,
    /// Share of counted evidence that is imported, thousandths.
    pub imported_milli: u32,
    /// Benchmarks counted (all-evidence view).
    pub benchmarks: u32,
    pub types: Vec<TypeEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score_per_gib: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens_per_second: Option<f64>,
}

/// The whole export.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScoresFile {
    pub format: String,
    pub scoring_version: String,
    /// `YYYY-MM-DDTHH:MM:SSZ`.
    pub created_at: String,
    pub models: Vec<ModelScores>,
}

fn text_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.chars().count() <= max && !s.chars().any(char::is_control)
}

impl ScoresFile {
    /// Scores every model in both views. `by_model` comes from `score::collect` on verified records.
    ///
    /// # Errors
    /// Scoring errors, `too_many_models`.
    pub fn build(
        reg: &Registry,
        prof: &Profiles,
        by_model: &std::collections::BTreeMap<String, Vec<Observation>>,
        rounds: u32,
        created_at: &str,
    ) -> Result<Self, String> {
        if by_model.len() > MAX_MODELS {
            return Err("too_many_models".into());
        }
        let mut models = Vec::with_capacity(by_model.len());
        for (m, obs) in by_model {
            let all = score_model(reg, prof, m, obs, View::AllEvidence, rounds)?;
            let net = score_model(reg, prof, m, obs, View::NetworkOnly, 0)?;
            models.push(ModelScores {
                model: all.model.clone(),
                names: all.names.iter().take(16).cloned().collect(),
                universal: all.universal,
                universal_network: net.universal,
                peak: all.peak,
                quality_milli: all.quality_milli,
                breadth_milli: all.breadth_milli,
                imported_milli: all.imported_milli,
                benchmarks: u32::try_from(all.benchmarks.len()).unwrap_or(u32::MAX),
                types: all
                    .types
                    .iter()
                    .take(MAX_TYPES)
                    .map(|t| TypeEntry {
                        signature: t.signature.clone(),
                        score: t.score,
                        coverage_milli: t.coverage_milli,
                        provisional: t.provisional,
                    })
                    .collect(),
                score_per_gib: all.value.as_ref().and_then(|v| v.score_per_gib),
                tokens_per_second: all.value.as_ref().and_then(|v| v.tokens_per_second),
            });
        }
        Ok(Self {
            format: SCORES_FORMAT.into(),
            scoring_version: reg.scoring_version.clone(),
            created_at: created_at.into(),
            models,
        })
    }

    /// Parses and checks an export (for consumers that read it back).
    ///
    /// # Errors
    /// `bad_scores_file`, `bad_scores_format`, `bad_scores_entry`.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let f: ScoresFile = serde_json::from_slice(bytes).map_err(|_| "bad_scores_file")?;
        if f.format != SCORES_FORMAT
            || !text_ok(&f.scoring_version, 32)
            || !crate::record::time_ok(&f.created_at)
        {
            return Err("bad_scores_format".into());
        }
        if f.models.len() > MAX_MODELS {
            return Err("bad_scores_entry".into());
        }
        let milli = |v: u32| v <= 1000;
        let fin = |v: Option<f64>| v.is_none_or(|x| x.is_finite() && x >= 0.0);
        for m in &f.models {
            // SECURITY: every field is range-checked before a consumer indexes or displays it (CWE-20).
            let ok = text_ok(&m.model, 200)
                && m.names.len() <= 16
                && m.names.iter().all(|n| text_ok(n, 200))
                && m.universal.is_none_or(milli)
                && m.universal_network.is_none_or(milli)
                && m.peak.is_none_or(milli)
                && milli(m.quality_milli)
                && milli(m.breadth_milli)
                && milli(m.imported_milli)
                && m.types.len() <= MAX_TYPES
                && m.types.iter().all(|t| {
                    text_ok(&t.signature, 16) && milli(t.score) && milli(t.coverage_milli)
                })
                && fin(m.score_per_gib)
                && fin(m.tokens_per_second);
            if !ok {
                return Err("bad_scores_entry".into());
            }
        }
        Ok(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::score::Provenance;

    fn obs(b: &str, v: f64, p: Provenance) -> Observation {
        Observation {
            benchmark: b.into(),
            value: v,
            ci: None,
            n_items: Some(100),
            items: vec![],
            provenance: p,
            source: "s".into(),
            model_name: "m".into(),
            usage: None,
        }
    }

    #[test]
    fn export_round_trips_and_separates_views() {
        let reg = Registry::builtin();
        let prof = Profiles::builtin();
        let mut by = std::collections::BTreeMap::new();
        by.insert(
            "name:m".to_string(),
            vec![
                obs("gsm8k", 0.8, Provenance::I2),
                obs("mmlu-pro", 0.6, Provenance::N1),
            ],
        );
        let f = ScoresFile::build(&reg, &prof, &by, 0, "2026-12-22T05:00:00Z").unwrap();
        assert_eq!(f.models.len(), 1);
        let m = &f.models[0];
        assert_eq!(m.benchmarks, 2);
        assert!(m.imported_milli > 0 && m.imported_milli < 1000);
        assert_eq!(m.types[0].signature, "t2t");
        let bytes = serde_json::to_vec(&f).unwrap();
        assert_eq!(ScoresFile::parse(&bytes).unwrap(), f);
        // Hostile values are refused.
        let mut bad = f.clone();
        bad.models[0].quality_milli = 5000;
        assert_eq!(
            ScoresFile::parse(&serde_json::to_vec(&bad).unwrap()).unwrap_err(),
            "bad_scores_entry"
        );
        let mut bad = f.clone();
        bad.models[0].model = "x\u{1b}[31m".into();
        assert!(ScoresFile::parse(&serde_json::to_vec(&bad).unwrap()).is_err());
        let txt = String::from_utf8(bytes)
            .unwrap()
            .replace("\"format\"", "\"format\":\"x\",\"extra\"");
        assert!(ScoresFile::parse(txt.as_bytes()).is_err());
    }
}
