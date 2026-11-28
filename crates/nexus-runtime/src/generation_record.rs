//! `UNX-SEC-08` (P4 split, review F-G33): the generation record format
//! and the recorded choice of provenance marking - speech here; the
//! image and video specifics stay with P5.
//! Security: NIST SP 800-53 AU-10/SI-7, CWE-20, CWE-345, CWE-400.
//!
//! Page-08: every generated-media output carries a generation record
//! (model digests, pipeline, settings, time), machine-readable
//! provenance by default, the explicit-label surface as a deployer
//! setting. This module is that record as data, plus the decisions the
//! row exists to make:
//!
//! - the **marking choice**: C2PA Content Credentials (specification
//!   2.4) is the recorded candidate profile for the machine-readable
//!   implicit layer - the sources of the `UNX-SEC-15` legal read
//!   converge on it - in the **layered** shape the Code of Practice and
//!   the China/India duties require: implicit metadata that survives
//!   export, plus the explicit label as a deployer flag (default on for
//!   photoreal people content);
//! - **no strip feature**: enabling the modification, hiding or removal
//!   of provenance markers is its own violation (India's IT Rules
//!   amendment; China's platform verification duty reads the same
//!   direction) - NEXUS ships no such option, and this module is the
//!   proof: there is no code path that removes a mark;
//! - **the merge decision**: the `.nxm`/EU AI Act modification record
//!   (`UNX-D16`, `export_eu_ai_act_modification_record`) and this
//!   generation record **stay separate**, cross-referenced by content
//!   digest only - page-08 leaves the merge to this row, and the answer
//!   is recorded data, not prose;
//! - the **edit-assist distinction** (EU 50(2) exception): standard
//!   editing that does not substantially change the input is not marked
//!   as generated - a record that claims both is refused as a
//!   contradiction;
//! - the **bounded store**: one record per output digest, validated
//!   forms throughout, and `verify_against_output` checks the record's
//!   digest against the actual bytes so provenance survives copying.
//!
//! The speech connection (F-G33's reason for the P4 split): the speech
//! tasks of `UNX-RUN-06` declare this record for their outputs - the
//! synthetic-speech producer fills the format the moment a backend
//! runs, so no speech ships unrecorded.

use crate::media_safeguards::MediaKind;
use serde::{Deserialize, Serialize};
use serde_json::json;

/// The record format version.
pub const GENERATION_RECORD_VERSION: &str = "gen-record-1";
/// Most stored generation records (`CWE-400`).
pub const MAX_RECORDS: usize = 256;
/// Most contributing model digests one record may carry.
pub const MAX_MODEL_DIGESTS: usize = 16;
/// Most pipeline steps one record may carry.
pub const MAX_PIPELINE_STEPS: usize = 16;
/// Most bytes one settings string may carry.
pub const MAX_SETTINGS_BYTES: usize = 1024;

/// The explicit (human-visible or -audible) label surface, as a
/// deployer setting (page-08 §8.1 gate 4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplicitLabel {
    /// True when the output must carry the explicit label too.
    pub required: bool,
    /// Which surface: `visible`, `audible` or `text-disclosure`.
    pub surface: String,
    /// Why the flag is set the way it is (the deployer sees it).
    pub reason: String,
}

/// The recorded provenance-marking decision (this row's answer, as
/// data).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceMarking {
    /// The machine-readable implicit-layer profile.
    pub profile: String,
    /// How the implicit layer rides the file.
    pub implicit_layer: String,
    /// The explicit-label rule (deployer setting, EU 50(4)).
    pub explicit_label: String,
    /// The strip-feature answer: none ships.
    pub strip_feature: String,
    /// The merge answer vs the `UNX-D16` modification record.
    pub merge_with_modification_record: String,
}

/// The recorded decision (a pure function so every route serves the
/// same answer).
pub fn provenance_decision() -> ProvenanceMarking {
    ProvenanceMarking {
        profile: "c2pa-2.4-content-credentials".to_string(),
        implicit_layer: "embedded metadata manifest (JSON), machine-readable, must survive export - the layered shape the EU Code of Practice requires and the China/India implicit-label duties demand".to_string(),
        explicit_label: "deployer setting, default on for photoreal people content (EU 50(4)); the flag travels in the record, it is not decided silently".to_string(),
        strip_feature: "none ships: enabling the modification, hiding or removal of provenance markers is its own violation (India IT Rules amendment; China platform verification duty; page-08 8.1 gate 2)".to_string(),
        merge_with_modification_record: "separate: the UNX-D16 EU AI Act modification record (production.rs) and this generation record stay separate records, cross-referenced by content digest only (the merge decision page-08 leaves to this row)".to_string(),
    }
}

/// One generation record (the format this row lands).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GenerationRecord {
    /// The format version (always `gen-record-1`).
    pub record_version: String,
    /// The SHA-256 of the produced bytes - the record's anchor.
    pub output_digest: String,
    /// Which media the output is.
    pub media_kind: MediaKind,
    /// The producing task (e.g. `text-to-speech`).
    pub task: String,
    /// The producer (backend or worker id, e.g. `whisper-piper-isolated`).
    pub producer: String,
    /// The digests of every contributing model/component.
    pub model_digests: Vec<String>,
    /// The ordered pipeline steps.
    pub pipeline: Vec<String>,
    /// The settings (engine version, voice, flags), bounded.
    pub settings: String,
    /// The generation time, ISO 8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
    pub generated_at: String,
    /// The explicit-label decision for this output.
    pub explicit_label: ExplicitLabel,
    /// True for assistive edits that do not substantially change the
    /// input (EU 50(2) exception): such outputs are NOT marked generated.
    pub edit_assist: bool,
    /// The `UNX-SEC-07` consent ids that authorize the output (ids only).
    #[serde(default)]
    pub consent_ids: Vec<String>,
}

impl GenerationRecord {
    /// Validates the record shape: digest forms, bounds, the ISO 8601
    /// time, the consent id form, and the edit-assist marking rule.
    pub fn validate(&self) -> Result<(), String> {
        if self.record_version != GENERATION_RECORD_VERSION {
            return Err(format!(
                "record-version-unsupported:{} (want {GENERATION_RECORD_VERSION})",
                self.record_version
            ));
        }
        if self.output_digest.len() != 64
            || !self.output_digest.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("output-digest-invalid (want sha256 64hex)".to_string());
        }
        let task = self.task.trim();
        if task.is_empty() {
            return Err("task-required".to_string());
        }
        if task.chars().any(|c| c.is_control()) {
            return Err("task-not-display-safe".to_string());
        }
        let producer = self.producer.trim();
        if producer.is_empty() {
            return Err("producer-required".to_string());
        }
        if producer.chars().count() > 128 || self.producer.chars().any(|c| c.is_control()) {
            return Err("producer-not-display-safe".to_string());
        }
        if self.model_digests.len() > MAX_MODEL_DIGESTS {
            return Err(format!(
                "model-digests-cap-hit:{}>{}",
                self.model_digests.len(),
                MAX_MODEL_DIGESTS
            ));
        }
        for d in &self.model_digests {
            if d.len() != 64 || !d.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("model-digest-invalid:{d}"));
            }
        }
        if self.pipeline.len() > MAX_PIPELINE_STEPS {
            return Err(format!(
                "pipeline-steps-cap-hit:{}>{}",
                self.pipeline.len(),
                MAX_PIPELINE_STEPS
            ));
        }
        if self.pipeline.iter().any(|s| s.trim().is_empty()) {
            return Err("pipeline-step-empty".to_string());
        }
        let settings = self.settings.trim();
        if settings.is_empty() {
            return Err("settings-required".to_string());
        }
        if settings.len() > MAX_SETTINGS_BYTES {
            return Err(format!(
                "settings-too-long:{}>{}",
                settings.len(),
                MAX_SETTINGS_BYTES
            ));
        }
        if self.settings.chars().any(|c| c.is_control()) {
            return Err("settings-not-display-safe".to_string());
        }
        let t = self.generated_at.as_bytes();
        let iso_ok = self.generated_at.len() == 20
            && t[4] == b'-'
            && t[7] == b'-'
            && t[10] == b'T'
            && t[13] == b':'
            && t[16] == b':'
            && t[19] == b'Z'
            && self.generated_at[..10]
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'-')
            && self.generated_at[11..19]
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b':');
        if !iso_ok {
            return Err(format!(
                "generated-at-invalid:{} (want YYYY-MM-DDTHH:MM:SSZ)",
                self.generated_at
            ));
        }
        match self.explicit_label.surface.as_str() {
            "visible" | "audible" | "text-disclosure" => {}
            other => return Err(format!("explicit-surface-unsupported:{other}")),
        }
        if self.explicit_label.reason.trim().is_empty() {
            return Err("explicit-reason-required".to_string());
        }
        for id in &self.consent_ids {
            let Some(stem) = id.strip_prefix("consent-") else {
                return Err(format!("consent-id-invalid:{id}"));
            };
            if stem.len() != 32 || !stem.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("consent-id-invalid:{id}"));
            }
        }
        // The edit-assist rule (EU 50(2) exception): an assistive edit
        // is not marked as generated - claiming both is a contradiction.
        if self.edit_assist && self.explicit_label.required {
            return Err("marking-contradiction:edit-assist-not-generated".to_string());
        }
        Ok(())
    }

    /// Checks the record's output digest against the actual produced
    /// bytes, so provenance survives copying - a mismatch is named with
    /// both digests, never silently accepted.
    pub fn verify_against_output(&self, actual_digest: &str) -> Result<(), String> {
        self.validate()?;
        if actual_digest.len() != 64 || !actual_digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("output-digest-invalid (want sha256 64hex)".to_string());
        }
        if self.output_digest != actual_digest {
            return Err(format!(
                "record-mismatch:{}!={}",
                self.output_digest, actual_digest
            ));
        }
        Ok(())
    }
}

/// The bounded store: one record per output digest.
#[derive(Debug, Clone, Default)]
pub struct GenerationRecordStore {
    records: Vec<GenerationRecord>,
}

impl GenerationRecordStore {
    /// Records one output after validation; duplicate output digests are
    /// refused (one record per output).
    pub fn record(&mut self, rec: GenerationRecord) -> Result<usize, String> {
        rec.validate()?;
        if self
            .records
            .iter()
            .any(|r| r.output_digest == rec.output_digest)
        {
            return Err(format!("record-duplicate-output:{}", rec.output_digest));
        }
        if self.records.len() >= MAX_RECORDS {
            return Err(format!(
                "records-cap-hit:{}>{}",
                self.records.len(),
                MAX_RECORDS
            ));
        }
        self.records.push(rec);
        Ok(self.records.len())
    }

    /// The stored records, oldest first.
    pub fn list(&self) -> &[GenerationRecord] {
        &self.records
    }

    /// The record for one output digest, when present.
    pub fn find_by_output(&self, digest: &str) -> Option<&GenerationRecord> {
        self.records.iter().find(|r| r.output_digest == digest)
    }

    /// The number of stored records.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// True while nothing has been produced (the honest default until a
    /// backend runs).
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

/// The contract served on `GET /v1/nexus/media/generation-record`.
pub fn contract_json(store: &GenerationRecordStore) -> serde_json::Value {
    let decision = provenance_decision();
    json!({
        "record_version": GENERATION_RECORD_VERSION,
        "record_fields": {
            "output_digest": "sha256 64hex of the produced bytes - the record's anchor",
            "media_kind": "image | voice | video",
            "task": "the producing task (e.g. text-to-speech)",
            "producer": "the backend or worker id",
            "model_digests": "sha256 of every contributing model/component (at most 16)",
            "pipeline": "the ordered steps (at most 16)",
            "settings": "engine version, voice, flags (at most 1024 bytes)",
            "generated_at": "ISO 8601 UTC (YYYY-MM-DDTHH:MM:SSZ)",
            "explicit_label": "{required, surface, reason} - the deployer setting (EU 50(4))",
            "edit_assist": "true for assistive edits not substantially changing the input: NOT marked as generated (EU 50(2) exception; claiming both is refused)",
            "consent_ids": "the UNX-SEC-07 consent ids (ids only; UNX-SR-22)",
        },
        "provenance_decision": {
            "profile": decision.profile,
            "implicit_layer": decision.implicit_layer,
            "explicit_label": decision.explicit_label,
            "strip_feature": decision.strip_feature,
            "merge_with_modification_record": decision.merge_with_modification_record,
        },
        "layered_marking": "machine-readable provenance by default (the metadata layer must survive export) plus the explicit-label surface as a deployer setting (page-08 8.1 gate 1)",
        "speech_connection": "the UNX-RUN-06 speech tasks declare this record for their outputs (review F-G33: the record format and speech in P4, so synthetic speech never ships unrecorded)",
        "p5_boundary": "image and video specifics (visible corner marks, signed C2PA manifests, detection interop) stay with P5 per the F-G33 split",
        "caps": {
            "max_records": MAX_RECORDS,
            "max_model_digests": MAX_MODEL_DIGESTS,
            "max_pipeline_steps": MAX_PIPELINE_STEPS,
            "max_settings_bytes": MAX_SETTINGS_BYTES,
        },
        "store": { "count": store.len(), "empty_means": "no media output has been produced yet (the backend is user-installed, UNX-D6); every future output records here" },
    })
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_record() -> GenerationRecord {
        GenerationRecord {
            record_version: GENERATION_RECORD_VERSION.to_string(),
            output_digest: "aa".repeat(32),
            media_kind: MediaKind::Voice,
            task: "text-to-speech".to_string(),
            producer: "whisper-piper-isolated".to_string(),
            model_digests: vec!["bb".repeat(32)],
            pipeline: vec!["normalize-text".to_string(), "piper-synthesize".to_string()],
            settings: "piper 1.4.0, voice en_US-amy-medium, length_scale 1.0".to_string(),
            generated_at: "2026-11-27T09:30:00Z".to_string(),
            explicit_label: ExplicitLabel {
                required: true,
                surface: "audible".to_string(),
                reason:
                    "synthetic speech of a real person: the explicit label is the deployer default"
                        .to_string(),
            },
            edit_assist: false,
            consent_ids: vec!["consent-0123456789abcdef0123456789abcdef".to_string()],
        }
    }

    #[test]
    fn the_record_format_validates_and_stores() {
        let mut store = GenerationRecordStore::default();
        assert!(store.is_empty());
        let len = store.record(valid_record()).expect("records");
        assert_eq!(len, 1);
        // The digest forms are checked, never normalized.
        let mut rec = valid_record();
        rec.output_digest = "zz".repeat(32);
        assert!(store
            .record(rec)
            .unwrap_err()
            .contains("output-digest-invalid"));
        let mut rec = valid_record();
        rec.model_digests = vec!["short".to_string()];
        assert!(store
            .record(rec)
            .unwrap_err()
            .starts_with("model-digest-invalid:"));
        let mut rec = valid_record();
        rec.generated_at = "November 27".to_string();
        assert!(store
            .record(rec)
            .unwrap_err()
            .starts_with("generated-at-invalid:"));
        let mut rec = valid_record();
        rec.consent_ids = vec!["my-consent".to_string()];
        assert!(store
            .record(rec)
            .unwrap_err()
            .starts_with("consent-id-invalid:"));
        let mut rec = valid_record();
        rec.explicit_label.surface = "invisible".to_string();
        assert!(store
            .record(rec)
            .unwrap_err()
            .starts_with("explicit-surface-unsupported:"));
        // One record per output digest.
        assert!(store
            .record(valid_record())
            .unwrap_err()
            .starts_with("record-duplicate-output:"));
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn the_marking_decision_is_recorded_data() {
        let decision = provenance_decision();
        assert_eq!(decision.profile, "c2pa-2.4-content-credentials");
        assert!(decision.implicit_layer.contains("must survive export"));
        assert!(decision
            .explicit_label
            .contains("default on for photoreal people"));
        // No strip feature ships: the answer names the gates that fix it.
        assert!(decision.strip_feature.contains("none ships"));
        assert!(decision.strip_feature.contains("India IT Rules"));
        // The merge decision: separate records, cross-referenced by digest.
        assert!(decision
            .merge_with_modification_record
            .contains("stay separate"));
        // The edit-assist contradiction is refused.
        let mut store = GenerationRecordStore::default();
        let mut rec = valid_record();
        rec.edit_assist = true;
        assert_eq!(
            store.record(rec).unwrap_err(),
            "marking-contradiction:edit-assist-not-generated"
        );
        // A coherent assistive edit record: not marked as generated.
        let mut rec = valid_record();
        rec.edit_assist = true;
        rec.explicit_label = ExplicitLabel {
            required: false,
            surface: "visible".to_string(),
            reason:
                "assistive edit that does not substantially change the input (EU 50(2) exception)"
                    .to_string(),
        };
        rec.consent_ids.clear();
        store.record(rec).expect("records");
        // The contract carries the decision and the P5 boundary.
        let contract = contract_json(&store);
        assert!(contract["provenance_decision"]["profile"]
            .as_str()
            .unwrap()
            .contains("c2pa"));
        assert!(contract["provenance_decision"]["strip_feature"]
            .as_str()
            .unwrap()
            .contains("none ships"));
        assert!(contract["p5_boundary"].as_str().unwrap().contains("P5"));
        assert!(contract["speech_connection"]
            .as_str()
            .unwrap()
            .contains("F-G33"));
        assert!(contract["layered_marking"]
            .as_str()
            .unwrap()
            .contains("must survive export"));
        assert!(contract["store"]["empty_means"]
            .as_str()
            .unwrap()
            .contains("no media output"));
    }

    #[test]
    fn verification_binds_the_record_to_the_bytes() {
        let rec = valid_record();
        // Matching bytes verify.
        rec.verify_against_output(&"aa".repeat(32))
            .expect("verifies");
        // A mismatch names both digests, never silently accepted.
        assert!(rec
            .verify_against_output(&"cc".repeat(32))
            .unwrap_err()
            .starts_with("record-mismatch:aaaa"));
        // An invalid proposed digest is refused before comparison.
        assert!(rec
            .verify_against_output("not-a-digest")
            .unwrap_err()
            .contains("output-digest-invalid"));
        // The store finds records by output digest.
        let mut store = GenerationRecordStore::default();
        store.record(valid_record()).expect("records");
        assert!(store.find_by_output(&"aa".repeat(32)).is_some());
        assert!(store.find_by_output(&"cc".repeat(32)).is_none());
    }

    #[test]
    fn the_store_is_capped_and_the_fields_are_bounded() {
        let mut store = GenerationRecordStore::default();
        for i in 0..MAX_RECORDS {
            let mut rec = valid_record();
            rec.output_digest = format!("{:064x}", i);
            store.record(rec).expect("records");
        }
        let mut rec = valid_record();
        rec.output_digest = format!("{:064x}", MAX_RECORDS);
        assert!(store
            .record(rec)
            .unwrap_err()
            .starts_with("records-cap-hit:"));
        // Settings bounds.
        let mut rec = valid_record();
        rec.output_digest = format!("{:064x}", 99999);
        rec.settings = "x".repeat(MAX_SETTINGS_BYTES + 1);
        assert!(store
            .record(rec)
            .unwrap_err()
            .starts_with("settings-too-long:"));
        // Producer bounds.
        let mut rec = valid_record();
        rec.output_digest = format!("{:064x}", 99999);
        rec.producer = "p".repeat(129);
        assert!(store
            .record(rec)
            .unwrap_err()
            .contains("producer-not-display-safe"));
    }
}
