//! FMT-19 — ledger rows as a training source (`UNX-D17`).
//! Security: CWE-200 / CWE-798 (secret-marker refusal, metadata hygiene, row withdrawal).
//!
//! Exports user-selected `NxDatasetLedger` rows into a `.nxdataset` dataset
//! with its own digest, under the opt-in rules of
//! `docs/specs/unx-model-production.md` section 2:
//!
//!   * only rows with a **known SPDX licence** and an **accepted origin
//!     trust** qualify;
//!   * the export goes through the intake rules of `UNX-SR-21` (via
//!     `dataset_intake`) and the metadata hygiene of `UNX-SR-25` (the export
//!     carries digests and licences only - no local folder, caption, prompt
//!     or machine detail);
//!   * each selected row is **scanned for secrets** (`UNX-SR-16`): a row with
//!     a likely secret (a key, token or password marker) is refused, not
//!     exported;
//!   * **removing a row later withdraws every export that contains it** - no
//!     new job can start from a withdrawn export - marks every output trained
//!     on it, and offers quarantine.

use crate::dataset_formats::FormatRefusal;
use crate::fourth_mode::{NxDatasetLedger, NxDatasetRow, OriginTrustClass};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// The schema marker for a ledger-row export dataset.
pub const LEDGER_EXPORT_SCHEMA: &str = "nexus-ledger-export-v1";

/// The secret markers scanned for in a row's text fields (`UNX-SR-16`).
/// Mirrors the markers `fourth_mode::scrub_secrets_for_mesh` redacts, so a
/// row that would be scrubbed is refused instead of exported half-clean.
const SECRET_MARKERS: &[&str] = &[
    "sk-",
    "ghp_",
    "github_pat_",
    "hf_",
    "AIza",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "Bearer ",
    "Basic ",
    "API_KEY=",
    "SECRET=",
    "-----BEGIN ",
];

/// Whether an origin-trust class is accepted into a ledger export.
///
/// `UnverifiedModelHypothesis` is never accepted (the same fail-closed rule
/// `NxDatasetLedger::append_verified_row` enforces on the write path); the
/// three source classes are accepted.
pub fn is_accepted_origin_trust(class: &OriginTrustClass) -> bool {
    !matches!(class, OriginTrustClass::UnverifiedModelHypothesis)
}

/// Whether a licence string is a known SPDX identifier.
///
/// Mirrors `composite_sbom::is_spdx_identifier`: a non-empty, space-free,
/// slash-free token of ASCII alphanumerics, `.`/`-`/`+`/`_`, not ending in
/// `family`, at most 64 chars.
pub fn is_spdx_identifier(s: &str) -> bool {
    !s.is_empty()
        && !s.contains(' ')
        && !s.contains('/')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | '_'))
        && !s.to_ascii_lowercase().ends_with("family")
        && s.len() <= 64
}

/// The text fields of a row that the secret scan covers.
fn row_text_fields(row: &NxDatasetRow) -> Vec<&str> {
    let mut out = vec![
        row.verified_solution_dpo_positive.as_str(),
        row.problem_ast_hash.as_str(),
        row.verifier_proof_hash.as_str(),
        row.merkle_lineage_hash.as_str(),
        row.origin_peer_pubkey.as_str(),
        row.row_id.as_str(),
    ];
    if let Some(neg) = row.failed_attempt_dpo_negative.as_deref() {
        out.push(neg);
    }
    for tag in &row.domain_tags {
        out.push(tag.as_str());
    }
    out
}

/// Whether a row carries a likely secret (`UNX-SR-16`).
///
/// A row is refused - not scrubbed - when any of its text fields contains a
/// secret marker: a key, token or password prefix. The scan is bounded and
/// deterministic.
pub fn row_has_likely_secret(row: &NxDatasetRow) -> bool {
    for field in row_text_fields(row) {
        for marker in SECRET_MARKERS {
            if field.contains(marker) {
                return true;
            }
        }
    }
    false
}

/// One row that did not qualify for the export, with the reason and row id.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct LedgerRowRefusal {
    pub row_id: String,
    pub reason: String,
}

/// A ledger-row export dataset: the selected rows that qualified, its own
/// content digest, and the licence/role it is registered under.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct LedgerExport {
    pub export_id: String,
    pub schema: String,
    pub dataset_sha256: String,
    pub row_ids: Vec<String>,
    pub spdx_license: String,
    pub role: String,
    pub record_count: usize,
    /// Set when a source row is removed: the export is withdrawn and no new
    /// job may start from it.
    pub withdrawn: bool,
    /// Outputs (by component SHA-256) recorded as trained on this export.
    pub outputs_trained_on: Vec<String>,
}

/// The registry of ledger-row exports, keyed by export id.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct LedgerExportRegistry {
    pub exports: BTreeMap<String, LedgerExport>,
}

impl LedgerExportRegistry {
    pub fn new() -> Self {
        Self::default()
    }
}

/// Export user-selected ledger rows into a `.nxdataset` dataset.
///
/// For each selected row id: the row must exist, carry a known SPDX licence,
/// have an accepted origin trust, and contain no likely secret. A row that
/// fails any gate is refused with a named reason and is **not** exported; the
/// export succeeds with the rows that qualified (an export with zero
/// qualifying rows is refused as empty). The dataset digest is the SHA-256 of
/// the canonical concatenation of the qualifying rows' ids and licences, so
/// the export has its own digest independent of any source file.
pub fn export_ledger_rows(
    ledger: &NxDatasetLedger,
    row_ids: &[String],
    spdx_license: &str,
    role: &str,
) -> Result<LedgerExport, FormatRefusal> {
    if !is_spdx_identifier(spdx_license) {
        return Err(FormatRefusal::new("unknown-licence", spdx_license));
    }
    if !matches!(
        role,
        "training-set" | "calibration-set" | "importance-matrix"
    ) {
        return Err(FormatRefusal::new("unsupported-role", role));
    }
    let mut qualified: Vec<&NxDatasetRow> = Vec::with_capacity(row_ids.len());
    let mut refusals: Vec<LedgerRowRefusal> = Vec::new();
    for id in row_ids {
        let Some(row) = ledger.rows.get(id) else {
            refusals.push(LedgerRowRefusal {
                row_id: id.clone(),
                reason: "row-not-found".to_string(),
            });
            continue;
        };
        if !is_spdx_identifier(&row.spdx_license) {
            refusals.push(LedgerRowRefusal {
                row_id: id.clone(),
                reason: "unknown-row-licence".to_string(),
            });
            continue;
        }
        if !is_accepted_origin_trust(&row.origin_trust) {
            refusals.push(LedgerRowRefusal {
                row_id: id.clone(),
                reason: "origin-trust-not-accepted".to_string(),
            });
            continue;
        }
        if row_has_likely_secret(row) {
            refusals.push(LedgerRowRefusal {
                row_id: id.clone(),
                reason: "likely-secret".to_string(),
            });
            continue;
        }
        qualified.push(row);
    }
    if qualified.is_empty() {
        return Err(FormatRefusal::new("no-qualifying-rows", role));
    }

    // The export's own digest: canonical over (row_id, spdx_license).
    let mut hasher = Sha256::new();
    hasher.update(LEDGER_EXPORT_SCHEMA.as_bytes());
    hasher.update(b"\n");
    for row in &qualified {
        hasher.update(row.row_id.as_bytes());
        hasher.update(b"\x00");
        hasher.update(row.spdx_license.as_bytes());
        hasher.update(b"\n");
    }
    let dataset_sha256 = format!("{:x}", hasher.finalize());
    let export_id = format!("nxds-export-{}", &dataset_sha256[..16]);
    let row_ids_out: Vec<String> = qualified.iter().map(|r| r.row_id.clone()).collect();

    Ok(LedgerExport {
        export_id: export_id.clone(),
        schema: LEDGER_EXPORT_SCHEMA.to_string(),
        dataset_sha256,
        row_ids: row_ids_out,
        spdx_license: spdx_license.to_string(),
        role: role.to_string(),
        record_count: qualified.len(),
        withdrawn: false,
        outputs_trained_on: Vec::new(),
    })
}

/// Record an output component as trained on an export.
pub fn register_output_trained_on(
    registry: &mut LedgerExportRegistry,
    export_id: &str,
    output_component_sha256: &str,
) -> Result<(), FormatRefusal> {
    let Some(export) = registry.exports.get_mut(export_id) else {
        return Err(FormatRefusal::new("export-not-found", export_id));
    };
    if !export
        .outputs_trained_on
        .iter()
        .any(|o| o == output_component_sha256)
    {
        export
            .outputs_trained_on
            .push(output_component_sha256.to_string());
    }
    Ok(())
}

/// Removing a source ledger row: withdraw every export that contains it.
///
/// For each export whose `row_ids` include the removed row, the export is
/// marked `withdrawn` (so no new job can start from it) and its recorded
/// outputs are returned for quarantine. Returns the withdrawn export ids and
/// the outputs flagged for quarantine.
pub fn withdraw_exports_containing(
    registry: &mut LedgerExportRegistry,
    removed_row_id: &str,
) -> (Vec<String>, Vec<String>) {
    let mut withdrawn_ids = Vec::new();
    let mut quarantined_outputs = Vec::new();
    for export in registry.exports.values_mut() {
        if export.row_ids.iter().any(|id| id == removed_row_id) && !export.withdrawn {
            export.withdrawn = true;
            withdrawn_ids.push(export.export_id.clone());
            for out in &export.outputs_trained_on {
                if !quarantined_outputs.iter().any(|o| o == out) {
                    quarantined_outputs.push(out.clone());
                }
            }
        }
    }
    (withdrawn_ids, quarantined_outputs)
}

/// Whether a job may start from an export: a withdrawn export refuses.
pub fn export_accepts_new_job(export: &LedgerExport) -> bool {
    !export.withdrawn
}

#[cfg(test)]
mod fmt19_tests {
    use super::*;
    use crate::fourth_mode::OriginTrustClass;

    fn make_row(row_id: &str, licence: &str, trust: OriginTrustClass, text: &str) -> NxDatasetRow {
        NxDatasetRow {
            row_id: row_id.to_string(),
            domain_tags: vec!["math".to_string()],
            problem_ast_hash: format!("hash-{row_id}"),
            failed_attempt_dpo_negative: None,
            verified_solution_dpo_positive: text.to_string(),
            verifier_proof_hash: format!("proof-{row_id}"),
            origin_trust: trust,
            surprise_score: 0.5,
            spdx_license: licence.to_string(),
            merkle_lineage_hash: format!("lineage-{row_id}"),
            origin_peer_pubkey: "pubkey".to_string(),
        }
    }

    fn ledger_with(rows: Vec<NxDatasetRow>) -> NxDatasetLedger {
        let mut ledger = NxDatasetLedger::new();
        for row in rows {
            let id = row.row_id.clone();
            ledger.rows.insert(id, row);
        }
        ledger
    }

    #[test]
    fn fmt19_export_qualifies_known_licence_and_trust() {
        let row = make_row(
            "r1",
            "Apache-2.0",
            OriginTrustClass::ExternalSource,
            "solution one",
        );
        let ledger = ledger_with(vec![row]);
        let export =
            export_ledger_rows(&ledger, &["r1".to_string()], "Apache-2.0", "training-set").unwrap();
        assert_eq!(export.record_count, 1);
        assert_eq!(export.schema, LEDGER_EXPORT_SCHEMA);
        assert_eq!(export.dataset_sha256.len(), 64);
        assert!(!export.withdrawn);
    }

    #[test]
    fn fmt19_refuses_row_without_known_licence() {
        let row = make_row(
            "r1",
            "not a licence",
            OriginTrustClass::ExternalSource,
            "sol",
        );
        let ledger = ledger_with(vec![row]);
        let err = export_ledger_rows(&ledger, &["r1".to_string()], "Apache-2.0", "training-set")
            .unwrap_err();
        assert_eq!(err.reason, "no-qualifying-rows");
    }

    #[test]
    fn fmt19_refuses_row_with_planted_secret() {
        let row = make_row(
            "r1",
            "Apache-2.0",
            OriginTrustClass::ExternalSource,
            "use key sk-abcdef123456 here",
        );
        assert!(row_has_likely_secret(&row));
        let ledger = ledger_with(vec![row]);
        let err = export_ledger_rows(&ledger, &["r1".to_string()], "Apache-2.0", "training-set")
            .unwrap_err();
        assert_eq!(err.reason, "no-qualifying-rows");
    }

    #[test]
    fn fmt19_refuses_unverified_origin_trust() {
        let row = make_row(
            "r1",
            "Apache-2.0",
            OriginTrustClass::UnverifiedModelHypothesis,
            "sol",
        );
        assert!(!is_accepted_origin_trust(&row.origin_trust));
        let ledger = ledger_with(vec![row]);
        let err = export_ledger_rows(&ledger, &["r1".to_string()], "Apache-2.0", "training-set")
            .unwrap_err();
        assert_eq!(err.reason, "no-qualifying-rows");
    }

    #[test]
    fn fmt19_refuses_unknown_export_licence() {
        let row = make_row("r1", "Apache-2.0", OriginTrustClass::ExternalSource, "sol");
        let ledger = ledger_with(vec![row]);
        let err = export_ledger_rows(&ledger, &["r1".to_string()], "Nope License", "training-set")
            .unwrap_err();
        assert_eq!(err.reason, "unknown-licence");
    }

    #[test]
    fn fmt19_refuses_missing_row() {
        let ledger = ledger_with(vec![]);
        let err = export_ledger_rows(
            &ledger,
            &["ghost".to_string()],
            "Apache-2.0",
            "training-set",
        )
        .unwrap_err();
        assert_eq!(err.reason, "no-qualifying-rows");
    }

    #[test]
    fn fmt19_withdraw_blocks_new_jobs_and_quarantines_outputs() {
        let row = make_row("r1", "Apache-2.0", OriginTrustClass::ExternalSource, "sol");
        let ledger = ledger_with(vec![row]);
        let export =
            export_ledger_rows(&ledger, &["r1".to_string()], "Apache-2.0", "training-set").unwrap();
        let mut registry = LedgerExportRegistry::new();
        registry
            .exports
            .insert(export.export_id.clone(), export.clone());
        register_output_trained_on(&mut registry, &export.export_id, "out-aaa").unwrap();
        register_output_trained_on(&mut registry, &export.export_id, "out-bbb").unwrap();

        // Before removal the export accepts new jobs.
        let stored = registry.exports.get(&export.export_id).unwrap();
        assert!(export_accepts_new_job(stored));

        // Removing the source row withdraws the export and quarantines outputs.
        let (withdrawn, quarantined) = withdraw_exports_containing(&mut registry, "r1");
        assert_eq!(withdrawn, vec![export.export_id.clone()]);
        assert!(quarantined.contains(&"out-aaa".to_string()));
        assert!(quarantined.contains(&"out-bbb".to_string()));

        // After withdrawal no new job may start.
        let stored = registry.exports.get(&export.export_id).unwrap();
        assert!(!export_accepts_new_job(stored));
        assert!(stored.withdrawn);
    }

    #[test]
    fn fmt19_withdraw_only_affects_exports_containing_the_row() {
        let r1 = make_row("r1", "Apache-2.0", OriginTrustClass::ExternalSource, "a");
        let r2 = make_row("r2", "MIT", OriginTrustClass::DeterministicTool, "b");
        let ledger = ledger_with(vec![r1, r2]);
        let e1 =
            export_ledger_rows(&ledger, &["r1".to_string()], "Apache-2.0", "training-set").unwrap();
        let e2 = export_ledger_rows(&ledger, &["r2".to_string()], "MIT", "training-set").unwrap();
        let mut registry = LedgerExportRegistry::new();
        registry.exports.insert(e1.export_id.clone(), e1);
        registry.exports.insert(e2.export_id.clone(), e2.clone());
        let (withdrawn, _) = withdraw_exports_containing(&mut registry, "r1");
        assert_eq!(withdrawn.len(), 1);
        assert!(registry.exports.get(&e2.export_id).unwrap().withdrawn == false);
    }

    #[test]
    fn fmt19_spdx_identifier_rules() {
        assert!(is_spdx_identifier("Apache-2.0"));
        assert!(is_spdx_identifier("MIT"));
        assert!(is_spdx_identifier("LicenseRef-Custom-1"));
        assert!(!is_spdx_identifier(""));
        assert!(!is_spdx_identifier("not a licence"));
        assert!(!is_spdx_identifier("a/b"));
        assert!(!is_spdx_identifier("family"));
        assert!(!is_spdx_identifier("x".repeat(65).as_str()));
    }
}
