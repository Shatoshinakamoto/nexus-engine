// =============================================================================
// File: crates/nexus-runtime/src/production.rs
// Security: NIST SP 800-53 SI-7 / SI-10, OWASP ASVS L2, CWE-22, CWE-502, CWE-798.
// Purpose: Universal Multi-Modal `.nxm` Phase `UNX-P9` Model Production,
//          `.nxdataset` v1 Importers, Consent & PII Screening, Inherited
//          License Lattice, Schema-Exact `ProductionRecordV1` Provenance
//          Ledger, and EU AI Act Article 53 Downstream Modification Record
//          Export (`docs/specs/unx-model-production.md`,
//          `registry/schemas/unx-production-record.schema.json`).
// Inputs:  JSONL / image+caption / audio+transcript dataset folders, parent
//          model + dataset license descriptors, consent records, evaluation
//          summaries, and production tool descriptors.
// Outputs: `.nxdataset` v1 manifests, schema-valid `ProductionRecordV1` JSON,
//          and EU AI Act Article 53 modification record JSON.
// Trust boundary: Untrusted local dataset files, untrusted recipe configs, and
//                 voice/likeness training requests.
// Security & Governance controls:
//   - UNX-DAT-05 / UNX-ETH-04: Local datasets default to `private_data: true`,
//     inject `"private-personal-data"` into inherited license flags, and run
//     bounded PII pattern screening.
//   - UNX-ETH-02: Voice cloning / likeness fine-tuning jobs are refused unless
//     explicit `consent-<id>` records are supplied and bound into the ledger.
//   - UNX-LEG-01 / UNX-LEG-02: Restrictive license flags (`non-commercial`,
//     `copyleft`, `share-alike`, `output-cannot-train-competing`) propagate
//     automatically across every production step; copyleft tools require
//     `user-installed-isolated` execution.
//   - UNX-PRO-09: Evaluation summary always populates `not_measured` (`minItems: 1`)
//     and separates `weight_cosine_diagnostic` from task quality metrics.
// Dependencies: `serde`, `serde_json`, `sha2`, `hex`, `std::fs`, `std::path`.
// =============================================================================

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path};

// =============================================================================
// 1. `.nxdataset` v1 Manifest & Importers (`UNX-DAT-01`..`05`, `UNX-ETH-04`)
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NxDatasetEntry {
    pub rel_path: String,
    pub sha256: String,
    pub byte_len: u64,
    pub kind: String,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PiiScanSummary {
    pub scanned_records: usize,
    pub email_like_hits: usize,
    pub phone_or_ssn_like_hits: usize,
    pub secret_key_like_hits: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NxDatasetManifestV1 {
    pub dataset_manifest_version: u32,
    pub dataset_sha256: String,
    pub modality: String,
    /// `"training-set"` | `"calibration-set"` | `"importance-matrix"`
    pub role: String,
    pub spdx_license: String,
    /// Defaults to `true` (`UNX-DAT-05`) so private local corpora carry export warnings.
    pub private_data: bool,
    pub record_count: usize,
    pub entries: Vec<NxDatasetEntry>,
    pub pii_scan: PiiScanSummary,
    pub consent_record_ids: Vec<String>,
}

/// Imports a JSONL text/chat dataset file into a `.nxdataset` v1 manifest (`UNX-DAT-02`),
/// validating UTF-8 + JSON lines and running bounded PII/secret heuristics (`UNX-ETH-04`).
pub fn import_jsonl_dataset(
    jsonl_path: &Path,
    role: &str,
    spdx_license: &str,
    private_data: Option<bool>,
) -> Result<NxDatasetManifestV1, String> {
    if !matches!(
        role,
        "training-set" | "calibration-set" | "importance-matrix"
    ) {
        return Err(format!("unsupported dataset role '{role}'"));
    }
    let raw = fs::read(jsonl_path).map_err(|e| format!("failed to read dataset: {e}"))?;
    let text =
        std::str::from_utf8(&raw).map_err(|_| "JSONL dataset must be valid UTF-8".to_string())?;
    let sha_hex = hex::encode(Sha256::digest(&raw));

    let mut record_count = 0usize;
    let mut pii = PiiScanSummary {
        scanned_records: 0,
        email_like_hits: 0,
        phone_or_ssn_like_hits: 0,
        secret_key_like_hits: 0,
    };

    for (line_no, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: serde_json::Value = serde_json::from_str(trimmed)
            .map_err(|e| format!("invalid JSON on JSONL line {}: {e}", line_no + 1))?;
        if !val.is_object() {
            return Err(format!("JSONL line {} must be a JSON object", line_no + 1));
        }
        record_count += 1;
        pii.scanned_records += 1;
        scan_text_for_pii_heuristics(trimmed, &mut pii);
    }
    if record_count == 0 {
        return Err("JSONL dataset contains 0 records".to_string());
    }

    let file_name = jsonl_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("dataset.jsonl")
        .to_string();

    Ok(NxDatasetManifestV1 {
        dataset_manifest_version: 1,
        dataset_sha256: sha_hex.clone(),
        modality: "text".to_string(),
        role: role.to_string(),
        spdx_license: spdx_license.to_string(),
        private_data: private_data.unwrap_or(true),
        record_count,
        entries: vec![NxDatasetEntry {
            rel_path: file_name,
            sha256: sha_hex,
            byte_len: raw.len() as u64,
            kind: "jsonl".to_string(),
        }],
        pii_scan: pii,
        consent_record_ids: Vec::new(),
    })
}

/// Imports a paired media + text folder (`image+caption` `.png`/`.jpg` + `.txt`
/// or `audio+transcript` `.wav`/`.flac` + `.txt`, `UNX-DAT-03`, `UNX-DAT-04`)
/// while confining all entries strictly inside `folder`.
pub fn import_paired_media_dataset(
    folder: &Path,
    modality: &str,
    spdx_license: &str,
    consent_record_ids: Vec<String>,
) -> Result<NxDatasetManifestV1, String> {
    if !matches!(modality, "image" | "speech") {
        return Err(format!("unsupported paired media modality '{modality}'"));
    }
    let canon_root = fs::canonicalize(folder).map_err(|e| e.to_string())?;
    let mut entries = Vec::new();
    let mut pii = PiiScanSummary {
        scanned_records: 0,
        email_like_hits: 0,
        phone_or_ssn_like_hits: 0,
        secret_key_like_hits: 0,
    };
    let mut pair_count = 0usize;

    let mut dir_items: Vec<_> = fs::read_dir(&canon_root)
        .map_err(|e| e.to_string())?
        .filter_map(|e| e.ok())
        .collect();
    dir_items.sort_by_key(|e| e.file_name());

    for entry in dir_items {
        let p = entry.path();
        let canon = fs::canonicalize(&p).map_err(|e| e.to_string())?;
        if !canon.starts_with(&canon_root) || !canon.is_file() {
            continue;
        }
        let rel = canon.strip_prefix(&canon_root).map_err(|e| e.to_string())?;
        if rel.components().any(|c| !matches!(c, Component::Normal(_))) {
            continue;
        }
        let ext = canon
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let is_media = if modality == "image" {
            matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "webp")
        } else {
            matches!(ext.as_str(), "wav" | "flac" | "ogg")
        };
        if !is_media {
            continue;
        }
        let txt_sidecar = canon.with_extension("txt");
        if !txt_sidecar.is_file() {
            continue;
        }
        let media_bytes = fs::read(&canon).map_err(|e| e.to_string())?;
        let caption_bytes = fs::read(&txt_sidecar).map_err(|e| e.to_string())?;
        let caption_str = std::str::from_utf8(&caption_bytes)
            .map_err(|_| format!("non-UTF8 sidecar '{}'", txt_sidecar.display()))?;
        pii.scanned_records += 1;
        scan_text_for_pii_heuristics(caption_str, &mut pii);

        entries.push(NxDatasetEntry {
            rel_path: rel.to_string_lossy().to_string(),
            sha256: hex::encode(Sha256::digest(&media_bytes)),
            byte_len: media_bytes.len() as u64,
            kind: ext,
        });
        entries.push(NxDatasetEntry {
            rel_path: txt_sidecar
                .strip_prefix(&canon_root)
                .unwrap_or(&txt_sidecar)
                .to_string_lossy()
                .to_string(),
            sha256: hex::encode(Sha256::digest(&caption_bytes)),
            byte_len: caption_bytes.len() as u64,
            kind: "txt".to_string(),
        });
        pair_count += 1;
    }

    if pair_count == 0 {
        return Err(format!("no paired {modality}+.txt records found in folder"));
    }

    let mut tree_hasher = Sha256::new();
    tree_hasher.update(b"nxdataset-v1:");
    for e in &entries {
        tree_hasher.update(e.rel_path.as_bytes());
        tree_hasher.update(b":");
        tree_hasher.update(e.sha256.as_bytes());
        tree_hasher.update(b"\n");
    }

    Ok(NxDatasetManifestV1 {
        dataset_manifest_version: 1,
        dataset_sha256: hex::encode(tree_hasher.finalize()),
        modality: modality.to_string(),
        role: "training-set".to_string(),
        spdx_license: spdx_license.to_string(),
        private_data: true,
        record_count: pair_count,
        entries,
        pii_scan: pii,
        consent_record_ids,
    })
}

pub fn scan_text_for_pii_heuristics(line: &str, out: &mut PiiScanSummary) {
    if line.contains('@')
        && (line.contains(".com") || line.contains(".org") || line.contains(".net"))
    {
        out.email_like_hits += 1;
    }
    // Simple non-backtracking digit-group check (`NNN-NN-NNNN` SSN-like).
    let bytes = line.as_bytes();
    for w in bytes.windows(11) {
        if w[3] == b'-'
            && w[6] == b'-'
            && w[0..3].iter().all(|c| c.is_ascii_digit())
            && w[4..6].iter().all(|c| c.is_ascii_digit())
            && w[7..11].iter().all(|c| c.is_ascii_digit())
        {
            out.phone_or_ssn_like_hits += 1;
            break;
        }
    }
    if line.contains("sk-") || line.contains("AKIA") || line.contains("BEGIN PRIVATE KEY") {
        out.secret_key_like_hits += 1;
    }
}

// =============================================================================
// 2. Schema-Exact `ProductionRecordV1` (`unx-production-record.schema.json`)
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProductionToolRef {
    pub id: String,
    pub version: String,
    pub spdx_license: String,
    /// `"bundled-permissive-native"` | `"user-installed-isolated"`
    pub connection_mode: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProductionParentRef {
    pub sha256: String,
    /// `"finetune"` | `"adapter"` | `"quantized"` | `"merge"` | `"distilled"` | `"converted"` | `"extracted"`
    /// | `"grow"` | `"fused"` | `"bundled"` | `"self-trained"` (`MBT-4`)
    pub relation: String,
    pub spdx_license: String,
}

/// Maps NEXUS-specific lineage relations to the four Hugging Face model-card base_model_relation values (`MBT-4`).
pub fn hf_export_relation(relation: &str) -> &'static str {
    match relation {
        "finetune" | "self-trained" => "finetune",
        "adapter" | "distilled" | "extracted" => "adapter",
        "quantized" | "converted" => "quantized",
        _ => "merge",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProductionDatasetRef {
    pub sha256: String,
    /// `"training-set"` | `"calibration-set"` | `"importance-matrix"`
    pub role: String,
    pub spdx_license: String,
    pub private_data: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvaluationSummary {
    pub suite_id: String,
    pub primary_metric: String,
    pub base_score: f64,
    pub output_score: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub weight_cosine_diagnostic: Option<f64>,
    pub passed_threshold: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_accepted_below_threshold: Option<bool>,
    pub not_measured: Vec<String>,
}

/// Exact Rust representation of `registry/schemas/unx-production-record.schema.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProductionRecordV1 {
    pub production_record_version: u32,
    pub output_component_sha256: String,
    pub ledger_generation: String,
    pub job_kind: String,
    pub modality: String,
    pub tool: ProductionToolRef,
    pub recipe_blob_sha256: String,
    pub parents: Vec<ProductionParentRef>,
    pub datasets: Vec<ProductionDatasetRef>,
    pub inherited_license_flags: Vec<String>,
    pub consent_record_ids: Vec<String>,
    pub evaluation_report_blob_sha256: String,
    pub evaluation_summary: EvaluationSummary,
    pub created_at: String,
}

#[allow(clippy::too_many_arguments)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
/// Builds and validates a `ProductionRecordV1`, enforcing:
/// - voice/likeness consent gates (`UNX-ETH-02`),
/// - copyleft tool isolation (`UNX-LEG-02`),
/// - inherited restrictive license propagation (`UNX-LEG-01`),
/// - threshold gate (`passed_threshold || user_accepted_below_threshold == Some(true)`), and
/// - non-empty `not_measured` disclosure (`UNX-PRO-09`).
pub fn build_validated_production_record(
    output_component_sha256: String,
    ledger_generation: u64,
    job_kind: &str,
    modality: &str,
    requires_voice_or_likeness_consent: bool,
    tool: ProductionToolRef,
    recipe_blob_sha256: String,
    parents: Vec<(ProductionParentRef, Vec<String>)>,
    datasets: Vec<(ProductionDatasetRef, Vec<String>)>,
    consent_record_ids: Vec<String>,
    evaluation_report_blob_sha256: String,
    mut evaluation_summary: EvaluationSummary,
    created_at_utc: String,
) -> Result<ProductionRecordV1, String> {
    if parents.is_empty() {
        return Err("production record requires at least 1 parent model".to_string());
    }
    // Consent gate (`UNX-ETH-02`): voice fine-tuning / cloning or likeness LoRA MUST supply consent.
    if ((modality == "speech" && matches!(job_kind, "train" | "fine-tune" | "adapter"))
        || requires_voice_or_likeness_consent)
        && consent_record_ids.is_empty()
    {
        return Err(
                "UNX-ETH-02: voice/likeness production requires at least one explicit consent-<id> record".to_string(),
            );
    }
    for cid in &consent_record_ids {
        if !cid.starts_with("consent-") || cid.len() < 16 {
            return Err(format!(
                "invalid consent_record_id '{cid}' (must match ^consent-[a-z0-9_-]{{8,64}}$)"
            ));
        }
    }

    // Copyleft tool isolation check (`UNX-LEG-02`).
    let tool_lic = tool.spdx_license.to_ascii_uppercase();
    if (tool_lic.contains("GPL") || tool_lic.contains("AGPL"))
        && tool.connection_mode != "user-installed-isolated"
    {
        return Err(format!(
            "UNX-LEG-02: copyleft tool '{}' ({}) must execute in user-installed-isolated mode",
            tool.id, tool.spdx_license
        ));
    }

    // Quality gate (`UNX-PRO-09`): refuse below-threshold promotion unless explicitly accepted!
    if !evaluation_summary.passed_threshold
        && evaluation_summary.user_accepted_below_threshold != Some(true)
    {
        return Err(
            "UNX-PRO-09: output_score fell below promotion threshold and user_accepted_below_threshold is not true"
                .to_string(),
        );
    }
    if evaluation_summary.not_measured.is_empty() {
        evaluation_summary
            .not_measured
            .push("open-ended-human-safety-and-adversarial-robustness".to_string());
    }

    // Inherited license union (`UNX-LEG-01`).
    let mut flags = BTreeSet::new();
    let mut parent_refs = Vec::new();
    for (p, pflags) in parents {
        for fl in pflags {
            flags.insert(fl);
        }
        infer_flags_from_spdx(&p.spdx_license, &mut flags);
        parent_refs.push(p);
    }
    let mut dataset_refs = Vec::new();
    for (d, dflags) in datasets {
        for fl in dflags {
            flags.insert(fl);
        }
        infer_flags_from_spdx(&d.spdx_license, &mut flags);
        if d.private_data {
            flags.insert("private-personal-data".to_string());
        }
        dataset_refs.push(d);
    }
    if flags.contains("non-commercial") || flags.contains("unknown-license") {
        flags.remove("commercial-allowed");
    }
    if flags.is_empty() {
        flags.insert("unknown-license".to_string());
    }

    Ok(ProductionRecordV1 {
        production_record_version: 1,
        output_component_sha256,
        ledger_generation: ledger_generation.to_string(),
        job_kind: job_kind.to_string(),
        modality: modality.to_string(),
        tool,
        recipe_blob_sha256,
        parents: parent_refs,
        datasets: dataset_refs,
        inherited_license_flags: flags.into_iter().collect(),
        consent_record_ids,
        evaluation_report_blob_sha256,
        evaluation_summary,
        created_at: created_at_utc,
    })
}

fn infer_flags_from_spdx(spdx: &str, flags: &mut BTreeSet<String>) {
    let low = spdx.to_ascii_lowercase();
    if low.contains("nc") || low.contains("non-commercial") {
        flags.insert("non-commercial".to_string());
    } else if matches!(low.as_str(), "apache-2.0" | "mit" | "bsd-3-clause") {
        flags.insert("commercial-allowed".to_string());
        flags.insert("attribution-required".to_string());
    } else if low.contains("llama") || low.contains("gemma") || low.contains("rail") {
        flags.insert("custom-acceptable-use".to_string());
    }
}

/// Exports an **EU AI Act Article 53 Downstream Modification Record**
/// (`UNX-LEG-04`), cleanly separating machine-verified provenance facts from
/// operator/legal-counsel fields.
pub fn export_eu_ai_act_modification_record(rec: &ProductionRecordV1) -> serde_json::Value {
    serde_json::json!({
        "document_kind": "eu-ai-act-article-53-downstream-modification-record-v1",
        "disclaimer": "Technical provenance facts recorded automatically by NEXUS; legal classification and regulatory obligations must be completed by the deployer/counsel.",
        "recorded_technical_facts": {
            "output_component_sha256": rec.output_component_sha256,
            "job_kind": rec.job_kind,
            "modality": rec.modality,
            "created_at": rec.created_at,
            "tool": rec.tool,
            "parents": rec.parents,
            "datasets": rec.datasets,
            "inherited_license_flags": rec.inherited_license_flags,
            "consent_record_ids": rec.consent_record_ids,
            "evaluation_summary": rec.evaluation_summary,
        },
        "counsel_completion_required": {
            "modifier_legal_entity_name": null,
            "eu_authorized_representative": null,
            "substantial_modification_assessment": null,
            "copyright_directive_opt_out_compliance_attestation": null
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn voice_finetune_requires_consent_and_propagates_private_and_nc_flags() {
        let tool = ProductionToolRef {
            id: "piper-trainer".to_string(),
            version: "1.2.0".to_string(),
            spdx_license: "MIT".to_string(),
            connection_mode: "user-installed-isolated".to_string(),
        };
        let parent = (
            ProductionParentRef {
                sha256: "a".repeat(64),
                relation: "finetune".to_string(),
                spdx_license: "Apache-2.0".to_string(),
            },
            vec!["commercial-allowed".to_string()],
        );
        let ds = (
            ProductionDatasetRef {
                sha256: "b".repeat(64),
                role: "training-set".to_string(),
                spdx_license: "CC-BY-NC-4.0".to_string(),
                private_data: true,
            },
            vec!["non-commercial".to_string()],
        );
        let eval = EvaluationSummary {
            suite_id: "speech-wer-v1".to_string(),
            primary_metric: "word_error_rate".to_string(),
            base_score: 0.11,
            output_score: 0.08,
            weight_cosine_diagnostic: Some(0.994),
            passed_threshold: true,
            user_accepted_below_threshold: None,
            not_measured: vec!["adversarial-spoofing-resistance".to_string()],
        };

        // Missing consent -> refused (`UNX-ETH-02`)!
        assert!(build_validated_production_record(
            "c".repeat(64),
            2,
            "fine-tune",
            "speech",
            true,
            tool.clone(),
            "d".repeat(64),
            vec![parent.clone()],
            vec![ds.clone()],
            vec![],
            "e".repeat(64),
            eval.clone(),
            "2026-11-26T12:00:00Z".to_string(),
        )
        .is_err());

        // With consent -> succeeds & strips `commercial-allowed`!
        let rec = build_validated_production_record(
            "c".repeat(64),
            2,
            "fine-tune",
            "speech",
            true,
            tool,
            "d".repeat(64),
            vec![parent],
            vec![ds],
            vec!["consent-speaker01_2026".to_string()],
            "e".repeat(64),
            eval,
            "2026-11-26T12:00:00Z".to_string(),
        )
        .unwrap();
        assert!(rec
            .inherited_license_flags
            .contains(&"non-commercial".to_string()));
        assert!(rec
            .inherited_license_flags
            .contains(&"private-personal-data".to_string()));
        assert!(!rec
            .inherited_license_flags
            .contains(&"commercial-allowed".to_string()));
    }

    #[test]
    fn hf_export_relation_maps_mbt4_relations_to_hf_four() {
        assert_eq!(hf_export_relation("grow"), "merge");
        assert_eq!(hf_export_relation("fused"), "merge");
        assert_eq!(hf_export_relation("bundled"), "merge");
        assert_eq!(hf_export_relation("self-trained"), "finetune");
        assert_eq!(hf_export_relation("quantized"), "quantized");
        assert_eq!(hf_export_relation("adapter"), "adapter");
    }
}
