// =============================================================================
// File: crates/nexus-runtime/src/modification_record.rs
// @security CWE-200 / NIST SP 800-53 AU-10 / AU-11: EU AI Act modification provenance record (facts only).
// Purpose: Modification record on every export of a produced model
//          (`UNX-SEC-21`, P9, `UNX-D16`): what changed, from which base,
//          with which data, and the Commission's indicative one-third
//          compute criterion shown beside it; a legal read added to
//          `UNX-SEC-15`.
// Inputs:  A produced model's output digest, the modification kind, the
//          base component digest, the dataset digests, the tool and its
//          version.
// Outputs: A `ModificationRecord` for each produced model, with the
//          one-third compute criterion shown as quoted text with its
//          source and date.
// Trust boundary: The record is technical provenance. NEXUS records what
//          was modified and shows the Commission's indicative criterion as
//          quoted text; it does **not** decide who is a provider, compute
//          no ratio and show no pass or fail, and gives no legal advice
//          (`UNX-SEC-21`, `UNX-D16`).
// Security controls:
//   - UNX-D16: every export of a produced model carries a modification
//     record naming what changed, the base, the data and the tool.
//   - UNX-SEC-21: the Commission's one-third compute criterion is shown
//     as quoted text with its source and date; NEXUS computes no ratio and
//     shows no pass or fail, and the record makes no compliance claim.
// Dependencies: `serde`, `std::collections`.
// =============================================================================

//! `UNX-SEC-21`: the modification record on every export of a produced
//! model (`UNX-D16`) - what changed, from which base, with which data, and
//! the Commission's indicative one-third compute criterion shown beside it
//! as quoted text with its source and date. NEXUS computes no ratio and
//! shows no pass or fail, and the record makes no compliance claim.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The Commission's indicative one-third compute criterion, shown as
/// **quoted text** (page 08, section 8).
pub const COMPUTE_CRITERION_QUOTE: &str =
    "modification compute greater than one third of the original model's training compute";

/// The source of the criterion.
pub const COMPUTE_CRITERION_SOURCE: &str =
    "https://digital-strategy.ec.europa.eu/en/faqs/general-purpose-ai-models-ai-act-questions-answers";

/// The source page's last-updated date.
pub const COMPUTE_CRITERION_SOURCE_DATE: &str = "2025-09-09";

/// The date the source was read.
pub const COMPUTE_CRITERION_READ_DATE: &str = "2026-11-24";

/// What a produced model changed, relative to its base.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ModificationKind {
    /// Fine-tuned a base.
    FineTune,
    /// Added an adapter (PEFT/LoRA).
    Adapter,
    /// Quantised to a smaller format.
    Quantized,
    /// Merged several ingredients.
    Merge,
    /// Distilled from a larger model.
    Distilled,
    /// Converted to a container format.
    Converted,
}

impl ModificationKind {
    /// The stable string the record carries.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FineTune => "fine-tune",
            Self::Adapter => "adapter",
            Self::Quantized => "quantized",
            Self::Merge => "merge",
            Self::Distilled => "distilled",
            Self::Converted => "converted",
        }
    }
}

/// The one-third compute criterion as shown: quoted text, its source and
/// its date. NEXUS computes no ratio and shows no pass or fail.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComputeCriterion {
    /// The criterion, quoted verbatim.
    pub quote: String,
    /// The source of the criterion.
    pub source: String,
    /// The source page's last-updated date.
    pub source_date: String,
    /// The date the source was read.
    pub read_date: String,
    /// NEXUS computes no ratio: the criterion is shown, not applied.
    pub computes_ratio: bool,
    /// No pass or fail is shown: the criterion is not a verdict.
    pub verdict: String,
}

impl ComputeCriterion {
    /// The criterion as shown on every record.
    pub fn shown() -> Self {
        Self {
            quote: COMPUTE_CRITERION_QUOTE.to_string(),
            source: COMPUTE_CRITERION_SOURCE.to_string(),
            source_date: COMPUTE_CRITERION_SOURCE_DATE.to_string(),
            read_date: COMPUTE_CRITERION_READ_DATE.to_string(),
            computes_ratio: false,
            verdict: "none".to_string(),
        }
    }
}

/// The modification record on the export of one produced model
/// (`UNX-D16`, `UNX-SEC-21`). It records what changed, from which base,
/// with which data, and the tool; it makes no compliance claim.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModificationRecord {
    /// The record kind.
    pub document_kind: String,
    /// The produced model's output digest.
    pub output_component_digest: String,
    /// What changed.
    pub modification: ModificationKind,
    /// The base the model was modified from, by content digest.
    pub base_component_digest: String,
    /// The datasets the modification used, by content digest.
    pub dataset_digests: Vec<String>,
    /// The tool that produced it (id and version).
    pub tool_id: String,
    pub tool_version: String,
    /// The criterion, shown as quoted text with its source and date.
    pub compute_criterion: ComputeCriterion,
    /// The record makes no compliance claim.
    pub makes_no_compliance_claim: bool,
    /// The disclaimer: technical provenance, not legal advice.
    pub disclaimer: String,
}

impl ModificationRecord {
    /// Validates a record: the digests are sha256 hex, the modification
    /// names what changed, and the criterion is shown (quoted, no ratio,
    /// no verdict).
    pub fn validate(&self) -> Result<(), String> {
        if self.document_kind.is_empty() {
            return Err("modification-record-kind-required".to_string());
        }
        if !is_sha256_hex(&self.output_component_digest) {
            return Err(format!(
                "modification-record-output-digest-invalid:{}",
                self.output_component_digest
            ));
        }
        if !is_sha256_hex(&self.base_component_digest) {
            return Err(format!(
                "modification-record-base-digest-invalid:{}",
                self.base_component_digest
            ));
        }
        for d in &self.dataset_digests {
            if !is_sha256_hex(d) {
                return Err(format!("modification-record-dataset-digest-invalid:{d}"));
            }
        }
        if self.tool_id.is_empty() || self.tool_version.is_empty() {
            return Err("modification-record-tool-required".to_string());
        }
        // The criterion must be shown as quoted text, with no ratio and no
        // verdict.
        if self.compute_criterion.computes_ratio {
            return Err("modification-record-must-not-compute-ratio".to_string());
        }
        if self.compute_criterion.verdict != "none" {
            return Err(format!(
                "modification-record-must-not-show-verdict:{}",
                self.compute_criterion.verdict
            ));
        }
        if self.compute_criterion.quote.is_empty()
            || self.compute_criterion.source.is_empty()
            || self.compute_criterion.source_date.is_empty()
        {
            return Err("modification-record-criterion-incomplete".to_string());
        }
        Ok(())
    }
}

/// Builds the modification record for one produced model (`UNX-D16`).
/// The criterion is the shown one; the record makes no compliance claim.
pub fn build_modification_record(
    output_component_digest: &str,
    modification: ModificationKind,
    base_component_digest: &str,
    dataset_digests: &[String],
    tool_id: &str,
    tool_version: &str,
) -> Result<ModificationRecord, String> {
    let record = ModificationRecord {
        document_kind: "nxm-modification-record-v1".to_string(),
        output_component_digest: output_component_digest.to_string(),
        modification,
        base_component_digest: base_component_digest.to_string(),
        dataset_digests: dataset_digests.to_vec(),
        tool_id: tool_id.to_string(),
        tool_version: tool_version.to_string(),
        compute_criterion: ComputeCriterion::shown(),
        makes_no_compliance_claim: true,
        disclaimer: "Technical provenance record recorded automatically by NEXUS; it makes no compliance claim and is not legal advice.".to_string(),
    };
    record.validate()?;
    Ok(record)
}

/// True for a sha256 content digest (64 hex chars).
pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The modification records for the produced models, one per output
/// digest (`UNX-SEC-21`); bounded, in memory only.
#[derive(Debug, Clone, Default)]
pub struct ModificationRecordStore {
    records: BTreeMap<String, ModificationRecord>,
}

impl ModificationRecordStore {
    /// The maximum stored records.
    pub const MAX_RECORDS: usize = 256;

    /// Records one modification record for one produced model; a
    /// duplicate output digest is refused (one record per model).
    pub fn record(&mut self, record: ModificationRecord) -> Result<(), String> {
        record.validate()?;
        if self.records.len() >= Self::MAX_RECORDS {
            return Err(format!(
                "modification-records-cap-hit:{}>{}",
                self.records.len(),
                Self::MAX_RECORDS
            ));
        }
        if self.records.contains_key(&record.output_component_digest) {
            return Err(format!(
                "modification-record-duplicate:{}",
                record.output_component_digest
            ));
        }
        self.records
            .insert(record.output_component_digest.clone(), record);
        Ok(())
    }

    /// The record for one produced model.
    pub fn get(&self, output_component_digest: &str) -> Option<&ModificationRecord> {
        self.records.get(output_component_digest)
    }

    /// All the stored records.
    pub fn all(&self) -> &BTreeMap<String, ModificationRecord> {
        &self.records
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_record_is_generated_for_each_produced_model() {
        // The acceptance: the record is generated for each produced model.
        let out = "1".repeat(64);
        let base = "2".repeat(64);
        let ds = ["3".repeat(64)].to_vec();
        let record = build_modification_record(
            &out,
            ModificationKind::Adapter,
            &base,
            &ds,
            "peft",
            "0.15.0",
        )
        .unwrap();
        assert_eq!(record.document_kind, "nxm-modification-record-v1");
        assert_eq!(record.output_component_digest, out);
        assert_eq!(record.modification, ModificationKind::Adapter);
        assert_eq!(record.base_component_digest, base);
        assert_eq!(record.dataset_digests, ds);
        assert_eq!(record.tool_id, "peft");
        assert_eq!(record.tool_version, "0.15.0");
        record.validate().unwrap();
    }

    #[test]
    fn the_criterion_is_quoted_text_with_source_and_date() {
        // The acceptance: the criterion is shown as quoted text with its
        // source and date.
        let criterion = ComputeCriterion::shown();
        assert_eq!(criterion.quote, COMPUTE_CRITERION_QUOTE);
        assert!(criterion.quote.contains("one third"));
        assert_eq!(criterion.source, COMPUTE_CRITERION_SOURCE);
        assert_eq!(criterion.source_date, COMPUTE_CRITERION_SOURCE_DATE);
        assert_eq!(criterion.read_date, COMPUTE_CRITERION_READ_DATE);
    }

    #[test]
    fn nexus_computes_no_ratio_and_shows_no_pass_or_fail() {
        // The acceptance: NEXUS computes no ratio and shows no pass or
        // fail.
        let criterion = ComputeCriterion::shown();
        assert_eq!(criterion.computes_ratio, false);
        assert_eq!(criterion.verdict, "none");

        let out = "4".repeat(64);
        let record = build_modification_record(
            &out,
            ModificationKind::FineTune,
            &"5".repeat(64),
            &[],
            "trl",
            "0.15.0",
        )
        .unwrap();
        assert_eq!(record.compute_criterion.computes_ratio, false);
        assert_eq!(record.compute_criterion.verdict, "none");
        // The record makes no compliance claim.
        assert!(record.makes_no_compliance_claim);
    }

    #[test]
    fn a_record_that_computes_a_ratio_is_refused() {
        // NEXUS computes no ratio: a record that does is invalid.
        let out = "6".repeat(64);
        let mut record = build_modification_record(
            &out,
            ModificationKind::Merge,
            &"7".repeat(64),
            &[],
            "mergekit",
            "0.0.5.1",
        )
        .unwrap();
        record.compute_criterion.computes_ratio = true;
        assert_eq!(
            record.validate().unwrap_err(),
            "modification-record-must-not-compute-ratio"
        );

        let mut record2 = build_modification_record(
            &out,
            ModificationKind::Merge,
            &"7".repeat(64),
            &[],
            "mergekit",
            "0.0.5.1",
        )
        .unwrap();
        record2.compute_criterion.verdict = "pass".to_string();
        assert_eq!(
            record2.validate().unwrap_err(),
            "modification-record-must-not-show-verdict:pass"
        );
    }

    #[test]
    fn the_store_keeps_one_record_per_model() {
        let mut store = ModificationRecordStore::default();
        let out = "8".repeat(64);
        let record = build_modification_record(
            &out,
            ModificationKind::Quantized,
            &"9".repeat(64),
            &[],
            "nexus-ollama",
            "0.1.0",
        )
        .unwrap();
        store.record(record).unwrap();
        assert!(store.get(&out).is_some());
        // A duplicate output digest is refused.
        let again = build_modification_record(
            &out,
            ModificationKind::Quantized,
            &"9".repeat(64),
            &[],
            "nexus-ollama",
            "0.1.0",
        )
        .unwrap();
        assert_eq!(
            store.record(again).unwrap_err(),
            format!("modification-record-duplicate:{out}")
        );
    }

    #[test]
    fn an_invalid_digest_is_refused() {
        let err = build_modification_record(
            "not-a-digest",
            ModificationKind::Converted,
            &"a".repeat(64),
            &[],
            "llama-cpp",
            "6d8a8886",
        )
        .unwrap_err();
        assert!(
            err.starts_with("modification-record-output-digest-invalid:"),
            "{err}"
        );
    }

    #[test]
    fn every_modification_kind_is_named() {
        for kind in [
            ModificationKind::FineTune,
            ModificationKind::Adapter,
            ModificationKind::Quantized,
            ModificationKind::Merge,
            ModificationKind::Distilled,
            ModificationKind::Converted,
        ] {
            assert!(!kind.as_str().is_empty());
        }
    }
}
