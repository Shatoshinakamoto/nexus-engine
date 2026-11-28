//! CMP-12 — produced outputs enter the store as new components (`UNX-SR-22`).
//!
//! A produced output (a validated [`ProductionRecordV1`]) is registered into
//! the content-addressed [`ComponentStore`] as a **new component** with:
//!
//!   * **its own digest** - the ingested output blob's SHA-256, which must
//!     match the record's declared `output_component_sha256`;
//!   * **provenance `local-production`** - the component is a locally produced
//!     artefact, not an external or linked component;
//!   * **no inherited trust or signature** - a produced component carries no
//!     trust class and no signature; it is a fresh local component, never a
//!     carrier of a parent's trust or signature;
//!   * **the union of every input's restriction flags** - the strict set
//!     union of all `parents[]` and `datasets[]` restriction flags, taken
//!     from the record's `inherited_license_flags`;
//!   * **export gated by `UNX-SR-22`** - `.nxm` export is blocked while the
//!     input licences conflict or any is unknown, until the user records an
//!     explicit operator decision.
//!
//! Security: NIST SP 800-53 AU-10/SI-7, CWE-345 (insufficient verification),
//! CWE-400. The licence union and conflict gate are the `UNX-SR-22` control
//! that stops an unlabelled non-commercial derivative from being exported as
//! permissive.

use crate::dataset_formats::FormatRefusal;
use crate::production::ProductionRecordV1;
use nexus_ollama::composite_v21::{BlobIdentity, ComponentStore};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

/// The schema marker for a produced-component registry entry.
pub const PRODUCED_COMPONENT_SCHEMA: &str = "nexus-produced-component-v1";
/// The provenance of a produced output: a locally produced artefact.
pub const PRODUCED_COMPONENT_PROVENANCE: &str = "local-production";
/// Most produced components the in-memory registry holds (`CWE-400`).
pub const MAX_PRODUCED_COMPONENTS: usize = 512;

/// A produced output registered in the store as a new component.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProducedComponent {
    pub component_id: String,
    /// The component's own digest: the ingested output blob's SHA-256.
    pub blob_sha256: String,
    /// Always `local-production`: a locally produced artefact.
    pub provenance: String,
    /// The strict union of every input's restriction flags.
    pub inherited_license_flags: Vec<String>,
    /// A produced component inherits no trust class (always `false`).
    pub has_trust: bool,
    /// A produced component inherits no signature (always `false`).
    pub has_signature: bool,
    /// The explicit operator decision that unblocks export (`UNX-SR-22`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub export_decision: Option<bool>,
    pub job_kind: String,
    pub modality: String,
}

/// The bounded registry of produced components, keyed by component id.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProducedComponentRegistry {
    pub components: BTreeMap<String, ProducedComponent>,
}

impl ProducedComponentRegistry {
    pub fn new() -> Self {
        Self::default()
    }
}

/// Registers a produced output into the store as a new component.
///
/// Ingests `output_path` into the [`ComponentStore`] (its own digest), and
/// refuses when the ingested blob's SHA-256 does not match the record's
/// declared `output_component_sha256`. The component is created with
/// provenance `local-production`, no inherited trust or signature, and the
/// record's licence-flag union. The registry is bounded.
pub fn register_produced_component(
    registry: &mut ProducedComponentRegistry,
    store: &ComponentStore,
    record: &ProductionRecordV1,
    output_path: &Path,
    component_id: &str,
    chunk_size_bytes: u32,
) -> Result<ProducedComponent, FormatRefusal> {
    if component_id.is_empty() || component_id.len() > 128 {
        return Err(FormatRefusal::new("invalid-component-id", component_id));
    }
    if registry.components.len() >= MAX_PRODUCED_COMPONENTS {
        return Err(FormatRefusal::new("registry-full", component_id));
    }
    if registry.components.contains_key(component_id) {
        return Err(FormatRefusal::new("component-exists", component_id));
    }
    let blob: BlobIdentity = store
        .ingest_file(output_path, chunk_size_bytes)
        .map_err(|e| FormatRefusal::new("ingest-failed", format!("{component_id}: {e}")))?;
    // The component's own digest must equal the record's declared output digest.
    if !blob
        .sha256
        .eq_ignore_ascii_case(&record.output_component_sha256)
    {
        return Err(FormatRefusal::new("output-digest-mismatch", component_id));
    }
    let component = ProducedComponent {
        component_id: component_id.to_string(),
        blob_sha256: blob.sha256,
        provenance: PRODUCED_COMPONENT_PROVENANCE.to_string(),
        inherited_license_flags: record.inherited_license_flags.clone(),
        has_trust: false,
        has_signature: false,
        export_decision: None,
        job_kind: record.job_kind.clone(),
        modality: record.modality.clone(),
    };
    registry
        .components
        .insert(component_id.to_string(), component.clone());
    Ok(component)
}

/// The `UNX-SR-22` export block reason for a produced component, or `None`
/// when export is permitted.
///
/// Export is blocked while:
///   * any input licence is **unknown** (`unknown-license` in the union); or
///   * the input licences **conflict** (the union carries both
///     `commercial-allowed` and `non-commercial`, which are mutually
///     exclusive).
///
/// The block is lifted once the user records an explicit operator decision.
pub fn export_block_reason(component: &ProducedComponent) -> Option<&'static str> {
    if component.export_decision == Some(true) {
        return None;
    }
    let flags = &component.inherited_license_flags;
    if flags.iter().any(|f| f == "unknown-license") {
        return Some("unknown-licence");
    }
    let has_commercial = flags.iter().any(|f| f == "commercial-allowed");
    let has_non_commercial = flags.iter().any(|f| f == "non-commercial");
    if has_commercial && has_non_commercial {
        return Some("licence-conflict");
    }
    None
}

/// Whether `.nxm` export is permitted for a produced component.
pub fn export_allowed(component: &ProducedComponent) -> bool {
    export_block_reason(component).is_none()
}

/// Records the explicit operator decision that unblocks (or re-blocks)
/// export of a produced component (`UNX-SR-22`).
pub fn record_export_decision(
    registry: &mut ProducedComponentRegistry,
    component_id: &str,
    decision: bool,
) -> Result<(), FormatRefusal> {
    let Some(component) = registry.components.get_mut(component_id) else {
        return Err(FormatRefusal::new("component-not-found", component_id));
    };
    component.export_decision = Some(decision);
    Ok(())
}

#[cfg(test)]
mod cmp12_tests {
    use super::*;
    use crate::production::{
        EvaluationSummary, ProductionDatasetRef, ProductionParentRef, ProductionToolRef,
    };

    fn tool() -> ProductionToolRef {
        ProductionToolRef {
            id: "trl-peft".to_string(),
            version: "0.15.2".to_string(),
            spdx_license: "Apache-2.0".to_string(),
            connection_mode: "user-installed-isolated".to_string(),
        }
    }

    fn eval_ok() -> EvaluationSummary {
        EvaluationSummary {
            suite_id: "heldout-perplexity".to_string(),
            primary_metric: "perplexity".to_string(),
            base_score: 8.42,
            output_score: 7.91,
            weight_cosine_diagnostic: None,
            passed_threshold: true,
            user_accepted_below_threshold: None,
            not_measured: vec!["adversarial-robustness".to_string()],
        }
    }

    fn record(output_sha: &str, flags: Vec<String>) -> ProductionRecordV1 {
        ProductionRecordV1 {
            production_record_version: 1,
            output_component_sha256: output_sha.to_string(),
            ledger_generation: "3".to_string(),
            job_kind: "adapter".to_string(),
            modality: "text".to_string(),
            tool: tool(),
            recipe_blob_sha256: "r".repeat(64),
            parents: vec![ProductionParentRef {
                sha256: "a".repeat(64),
                relation: "finetune".to_string(),
                spdx_license: "Apache-2.0".to_string(),
            }],
            datasets: vec![ProductionDatasetRef {
                sha256: "b".repeat(64),
                role: "training-set".to_string(),
                spdx_license: "Apache-2.0".to_string(),
                private_data: false,
            }],
            inherited_license_flags: flags,
            consent_record_ids: vec![],
            evaluation_report_blob_sha256: "e".repeat(64),
            evaluation_summary: eval_ok(),
            created_at: "2026-11-27T00:00:00Z".to_string(),
        }
    }

    fn write_blob(dir: &std::path::Path, name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, bytes).unwrap();
        p
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        format!("{:x}", Sha256::digest(bytes))
    }

    #[test]
    fn cmp12_component_has_own_digest_local_provenance_and_no_inherited_trust() {
        let dir = std::env::temp_dir().join(format!("cmp12_a_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let bytes = b"lora-adapter-bytes";
        let sha = sha256_hex(bytes);
        let out = write_blob(&dir, "adapter.bin", bytes);
        let store = ComponentStore::open(dir.join(".store")).unwrap();
        let rec = record(&sha, vec!["commercial-allowed".to_string()]);
        let mut registry = ProducedComponentRegistry::new();
        let comp = register_produced_component(
            &mut registry,
            &store,
            &rec,
            &out,
            "comp-1",
            nexus_ollama::composite_v21::DEFAULT_CHUNK_SIZE_BYTES,
        )
        .unwrap();

        assert_eq!(comp.blob_sha256, sha);
        assert_eq!(comp.provenance, PRODUCED_COMPONENT_PROVENANCE);
        assert!(!comp.has_trust);
        assert!(!comp.has_signature);
        assert_eq!(
            comp.inherited_license_flags,
            vec!["commercial-allowed".to_string()]
        );
        assert!(export_allowed(&comp));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cmp12_non_commercial_base_stays_non_commercial() {
        let dir = std::env::temp_dir().join(format!("cmp12_b_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let bytes = b"lora-on-nc-base";
        let sha = sha256_hex(bytes);
        let out = write_blob(&dir, "nc.bin", bytes);
        let store = ComponentStore::open(dir.join(".store")).unwrap();
        // A LoRA on a non-commercial base: the union carries non-commercial.
        let rec = record(
            &sha,
            vec![
                "non-commercial".to_string(),
                "attribution-required".to_string(),
            ],
        );
        let mut registry = ProducedComponentRegistry::new();
        let comp = register_produced_component(
            &mut registry,
            &store,
            &rec,
            &out,
            "comp-nc",
            nexus_ollama::composite_v21::DEFAULT_CHUNK_SIZE_BYTES,
        )
        .unwrap();
        // Stays non-commercial: the flag is present and commercial-allowed is not.
        assert!(comp
            .inherited_license_flags
            .contains(&"non-commercial".to_string()));
        assert!(!comp
            .inherited_license_flags
            .contains(&"commercial-allowed".to_string()));
        // A non-commercial-only union is not a conflict -> export permitted.
        assert!(export_allowed(&comp));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cmp12_unknown_dataset_licence_blocks_export() {
        let dir = std::env::temp_dir().join(format!("cmp12_c_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let bytes = b"lora-unknown-ds";
        let sha = sha256_hex(bytes);
        let out = write_blob(&dir, "u.bin", bytes);
        let store = ComponentStore::open(dir.join(".store")).unwrap();
        let rec = record(&sha, vec!["unknown-license".to_string()]);
        let mut registry = ProducedComponentRegistry::new();
        let comp = register_produced_component(
            &mut registry,
            &store,
            &rec,
            &out,
            "comp-u",
            nexus_ollama::composite_v21::DEFAULT_CHUNK_SIZE_BYTES,
        )
        .unwrap();
        assert_eq!(export_block_reason(&comp), Some("unknown-licence"));
        assert!(!export_allowed(&comp));
        // Recording the operator decision unblocks export.
        record_export_decision(&mut registry, "comp-u", true).unwrap();
        let comp = registry.components.get("comp-u").unwrap();
        assert!(export_allowed(&comp));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cmp12_conflicting_licences_block_export() {
        let dir = std::env::temp_dir().join(format!("cmp12_d_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let bytes = b"lora-conflict";
        let sha = sha256_hex(bytes);
        let out = write_blob(&dir, "c.bin", bytes);
        let store = ComponentStore::open(dir.join(".store")).unwrap();
        // One input commercial-allowed, another non-commercial: a conflict.
        let rec = record(
            &sha,
            vec![
                "commercial-allowed".to_string(),
                "non-commercial".to_string(),
            ],
        );
        let mut registry = ProducedComponentRegistry::new();
        let comp = register_produced_component(
            &mut registry,
            &store,
            &rec,
            &out,
            "comp-cf",
            nexus_ollama::composite_v21::DEFAULT_CHUNK_SIZE_BYTES,
        )
        .unwrap();
        assert_eq!(export_block_reason(&comp), Some("licence-conflict"));
        assert!(!export_allowed(&comp));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cmp12_output_digest_mismatch_is_refused() {
        let dir = std::env::temp_dir().join(format!("cmp12_e_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let bytes = b"actual-bytes";
        let out = write_blob(&dir, "m.bin", bytes);
        let store = ComponentStore::open(dir.join(".store")).unwrap();
        // Declared digest does not match the ingested blob.
        let rec = record(&"f".repeat(64), vec!["commercial-allowed".to_string()]);
        let mut registry = ProducedComponentRegistry::new();
        let err = register_produced_component(
            &mut registry,
            &store,
            &rec,
            &out,
            "comp-m",
            nexus_ollama::composite_v21::DEFAULT_CHUNK_SIZE_BYTES,
        )
        .unwrap_err();
        assert_eq!(err.reason, "output-digest-mismatch");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cmp12_duplicate_component_id_is_refused() {
        let dir = std::env::temp_dir().join(format!("cmp12_f_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let bytes = b"dup";
        let sha = sha256_hex(bytes);
        let out = write_blob(&dir, "d.bin", bytes);
        let store = ComponentStore::open(dir.join(".store")).unwrap();
        let rec = record(&sha, vec!["commercial-allowed".to_string()]);
        let mut registry = ProducedComponentRegistry::new();
        register_produced_component(
            &mut registry,
            &store,
            &rec,
            &out,
            "dup",
            nexus_ollama::composite_v21::DEFAULT_CHUNK_SIZE_BYTES,
        )
        .unwrap();
        let err = register_produced_component(
            &mut registry,
            &store,
            &rec,
            &out,
            "dup",
            nexus_ollama::composite_v21::DEFAULT_CHUNK_SIZE_BYTES,
        )
        .unwrap_err();
        assert_eq!(err.reason, "component-exists");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cmp12_decision_on_missing_component_is_refused() {
        let mut registry = ProducedComponentRegistry::new();
        let err = record_export_decision(&mut registry, "ghost", true).unwrap_err();
        assert_eq!(err.reason, "component-not-found");
    }
}
