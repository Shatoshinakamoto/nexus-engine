//! CMP-13 — adapter lifecycle in a composite (`UNX-RUN-15`, `UNX-CMP-03`).
//!
//! An adapter component is **bound to its base by digest**, then **merged
//! into a new component** that carries its own production record. The
//! **unmerged pair is kept until the user removes it**: merging never
//! modifies the base or the adapter, and both stay bound after the merge -
//! the pair is only discarded on an explicit user removal.
//!
//! This is the composite/store-level lifecycle that complements
//! [`crate::adapters`] (`UNX-RUN-15`): the in-memory engine swap is the
//! hot-apply path, and this module is the persistent store-side record of
//! which adapter is bound to which base and what a merge produced.
//!
//! Security: NIST SP 800-53 AU-10/SI-7, CWE-345, CWE-400. The digest binding
//! is the integrity fact: an adapter is bound to exactly one base by
//! content digest, and a merge writes a new component whose digest is
//! verified against its production record.

use crate::dataset_formats::FormatRefusal;
use crate::production::ProductionRecordV1;
use nexus_ollama::composite_v21::{BlobIdentity, ComponentStore};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

/// The schema marker for an adapter-lifecycle registry.
pub const ADAPTER_LIFECYCLE_SCHEMA: &str = "nexus-adapter-lifecycle-v1";
/// Most adapter bindings the in-memory registry holds (`CWE-400`).
pub const MAX_ADAPTER_BINDINGS: usize = 256;
/// The binding is live and may be merged.
pub const BINDING_BOUND: &str = "bound";
/// The adapter has been merged into a new component; the pair is kept.
pub const BINDING_MERGED: &str = "merged";

/// One adapter bound to its base by digest, with its lifecycle state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterBinding {
    pub binding_id: String,
    /// The base component's content digest.
    pub base_sha256: String,
    /// The adapter component's content digest.
    pub adapter_sha256: String,
    pub base_component_id: String,
    pub adapter_component_id: String,
    /// `bound` | `merged`.
    pub status: String,
    /// The merged component's digest, once merged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub merged_component_sha256: Option<String>,
    pub created_at: String,
}

/// The result of a merge: the new component and its production record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MergedAdapter {
    pub binding_id: String,
    pub merged_component_sha256: String,
    pub base_sha256: String,
    pub adapter_sha256: String,
    pub record: ProductionRecordV1,
}

/// The bounded registry of adapter bindings, keyed by binding id.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AdapterLifecycleRegistry {
    pub bindings: BTreeMap<String, AdapterBinding>,
}

impl AdapterLifecycleRegistry {
    pub fn new() -> Self {
        Self::default()
    }
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Binds an adapter to its base by digest.
///
/// Both digests must be valid SHA-256 hex. The binding is created in the
/// `bound` state and may later be merged. The pair is not merged here - it
/// is only a binding.
pub fn bind_adapter_to_base(
    registry: &mut AdapterLifecycleRegistry,
    base_sha256: &str,
    adapter_sha256: &str,
    base_component_id: &str,
    adapter_component_id: &str,
    created_at: &str,
) -> Result<AdapterBinding, FormatRefusal> {
    if !is_valid_sha256_hex(base_sha256) {
        return Err(FormatRefusal::new("invalid-base-digest", base_sha256));
    }
    if !is_valid_sha256_hex(adapter_sha256) {
        return Err(FormatRefusal::new("invalid-adapter-digest", adapter_sha256));
    }
    if base_sha256 == adapter_sha256 {
        return Err(FormatRefusal::new("adapter-equals-base", adapter_sha256));
    }
    if registry.bindings.len() >= MAX_ADAPTER_BINDINGS {
        return Err(FormatRefusal::new("registry-full", base_component_id));
    }
    let binding_digest: String = sha2_digest(format!("{base_sha256}:{adapter_sha256}").as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let binding_id = format!("adbind_{}", &binding_digest[..16]);
    if registry.bindings.contains_key(&binding_id) {
        return Err(FormatRefusal::new("binding-exists", binding_id));
    }
    let binding = AdapterBinding {
        binding_id: binding_id.clone(),
        base_sha256: base_sha256.to_string(),
        adapter_sha256: adapter_sha256.to_string(),
        base_component_id: base_component_id.to_string(),
        adapter_component_id: adapter_component_id.to_string(),
        status: BINDING_BOUND.to_string(),
        merged_component_sha256: None,
        created_at: created_at.to_string(),
    };
    registry.bindings.insert(binding_id, binding.clone());
    Ok(binding)
}

/// Merges a bound adapter into a new component, writing a production record.
///
/// Ingests `output_path` into the [`ComponentStore`] and refuses when the
/// ingested blob's SHA-256 does not match the record's declared
/// `output_component_sha256`. The binding is marked `merged` and the merged
/// component digest is recorded. **The base and the adapter are unchanged
/// and stay bound** - the pair is kept until [`remove_adapter_binding`].
pub fn merge_adapter(
    registry: &mut AdapterLifecycleRegistry,
    store: &ComponentStore,
    binding_id: &str,
    output_path: &Path,
    record: &ProductionRecordV1,
    chunk_size_bytes: u32,
) -> Result<MergedAdapter, FormatRefusal> {
    let Some(binding) = registry.bindings.get(binding_id).cloned() else {
        return Err(FormatRefusal::new("binding-not-found", binding_id));
    };
    if binding.status != BINDING_BOUND {
        return Err(FormatRefusal::new("binding-not-bound", binding_id));
    }
    let blob: BlobIdentity = store
        .ingest_file(output_path, chunk_size_bytes)
        .map_err(|e| FormatRefusal::new("ingest-failed", format!("{binding_id}: {e}")))?;
    if !blob
        .sha256
        .eq_ignore_ascii_case(&record.output_component_sha256)
    {
        return Err(FormatRefusal::new("output-digest-mismatch", binding_id));
    }
    // Mark merged; the base and adapter digests are untouched and the pair
    // stays bound (the binding remains in the registry).
    let entry = registry.bindings.get_mut(binding_id).unwrap();
    entry.status = BINDING_MERGED.to_string();
    entry.merged_component_sha256 = Some(blob.sha256.clone());

    Ok(MergedAdapter {
        binding_id: binding_id.to_string(),
        merged_component_sha256: blob.sha256,
        base_sha256: binding.base_sha256.clone(),
        adapter_sha256: binding.adapter_sha256.clone(),
        record: record.clone(),
    })
}

/// Removes an adapter binding - the explicit user action that discards the
/// (possibly merged) pair. The base and adapter components themselves are
/// store blobs and are not deleted here; only the binding is removed.
pub fn remove_adapter_binding(
    registry: &mut AdapterLifecycleRegistry,
    binding_id: &str,
) -> Result<(), FormatRefusal> {
    if registry.bindings.remove(binding_id).is_none() {
        return Err(FormatRefusal::new("binding-not-found", binding_id));
    }
    Ok(())
}

/// Whether the base/adapter pair is still kept (bound or merged) - i.e. the
/// user has not removed it. The pair is kept after a merge until removal.
pub fn is_pair_kept(registry: &AdapterLifecycleRegistry, binding_id: &str) -> bool {
    registry.bindings.contains_key(binding_id)
}

fn sha2_digest(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

#[cfg(test)]
mod cmp13_tests {
    use super::*;
    use crate::production::{
        EvaluationSummary, ProductionDatasetRef, ProductionParentRef, ProductionToolRef,
    };

    fn sha(s: &str) -> String {
        use sha2::{Digest, Sha256};
        format!("{:x}", Sha256::digest(s.as_bytes()))
    }

    fn tool() -> ProductionToolRef {
        ProductionToolRef {
            id: "mergekit".to_string(),
            version: "0.0.5.1".to_string(),
            spdx_license: "LGPL-3.0-only".to_string(),
            connection_mode: "user-installed-isolated".to_string(),
        }
    }

    fn eval_ok() -> EvaluationSummary {
        EvaluationSummary {
            suite_id: "heldout-perplexity".to_string(),
            primary_metric: "perplexity".to_string(),
            base_score: 8.42,
            output_score: 8.01,
            weight_cosine_diagnostic: Some(0.99),
            passed_threshold: true,
            user_accepted_below_threshold: None,
            not_measured: vec!["adversarial-robustness".to_string()],
        }
    }

    fn record(output_sha: &str) -> ProductionRecordV1 {
        ProductionRecordV1 {
            production_record_version: 1,
            output_component_sha256: output_sha.to_string(),
            ledger_generation: "4".to_string(),
            job_kind: "merge".to_string(),
            modality: "text".to_string(),
            tool: tool(),
            recipe_blob_sha256: "r".repeat(64),
            parents: vec![
                ProductionParentRef {
                    sha256: sha("base"),
                    relation: "finetune".to_string(),
                    spdx_license: "Apache-2.0".to_string(),
                },
                ProductionParentRef {
                    sha256: sha("adapter"),
                    relation: "adapter".to_string(),
                    spdx_license: "Apache-2.0".to_string(),
                },
            ],
            datasets: vec![ProductionDatasetRef {
                sha256: "b".repeat(64),
                role: "calibration-set".to_string(),
                spdx_license: "Apache-2.0".to_string(),
                private_data: false,
            }],
            inherited_license_flags: vec!["commercial-allowed".to_string()],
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

    #[test]
    fn cmp13_bind_merge_keeps_pair_until_removal() {
        let dir = std::env::temp_dir().join(format!("cmp13_a_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let base_sha = sha("base-model");
        let adapter_sha = sha("adapter-model");
        let out_bytes = b"merged-model-bytes";
        let out_sha = sha2_hex(out_bytes);
        let out = write_blob(&dir, "merged.bin", out_bytes);
        let store = ComponentStore::open(dir.join(".store")).unwrap();

        let mut registry = AdapterLifecycleRegistry::new();
        let binding = bind_adapter_to_base(
            &mut registry,
            &base_sha,
            &adapter_sha,
            "base-comp",
            "adapter-comp",
            "2026-11-27T00:00:00Z",
        )
        .unwrap();
        assert_eq!(binding.status, BINDING_BOUND);
        assert!(is_pair_kept(&registry, &binding.binding_id));

        // Merge: writes a new component with a production record.
        let rec = record(&out_sha);
        let merged = merge_adapter(
            &mut registry,
            &store,
            &binding.binding_id,
            &out,
            &rec,
            nexus_ollama::composite_v21::DEFAULT_CHUNK_SIZE_BYTES,
        )
        .unwrap();
        assert_eq!(merged.merged_component_sha256, out_sha);
        assert_eq!(merged.record.job_kind, "merge");
        // The base and adapter are unchanged and still bound.
        let b = registry.bindings.get(&binding.binding_id).unwrap();
        assert_eq!(b.status, BINDING_MERGED);
        assert_eq!(b.base_sha256, base_sha);
        assert_eq!(b.adapter_sha256, adapter_sha);
        assert!(is_pair_kept(&registry, &binding.binding_id));

        // Removal discards the pair.
        remove_adapter_binding(&mut registry, &binding.binding_id).unwrap();
        assert!(!is_pair_kept(&registry, &binding.binding_id));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cmp13_bind_refuses_invalid_digests() {
        let mut registry = AdapterLifecycleRegistry::new();
        let err = bind_adapter_to_base(
            &mut registry,
            "not-a-digest",
            &sha("adapter"),
            "base",
            "adapter",
            "t",
        )
        .unwrap_err();
        assert_eq!(err.reason, "invalid-base-digest");
        let err = bind_adapter_to_base(
            &mut registry,
            &sha("base"),
            &sha("base"),
            "base",
            "adapter",
            "t",
        )
        .unwrap_err();
        assert_eq!(err.reason, "adapter-equals-base");
    }

    #[test]
    fn cmp13_merge_refuses_unbound_and_digest_mismatch() {
        let dir = std::env::temp_dir().join(format!("cmp13_b_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let base_sha = sha("base");
        let adapter_sha = sha("adapter");
        let out = write_blob(&dir, "m.bin", b"actual-merged");
        let store = ComponentStore::open(dir.join(".store")).unwrap();
        let mut registry = AdapterLifecycleRegistry::new();
        let binding = bind_adapter_to_base(
            &mut registry,
            &base_sha,
            &adapter_sha,
            "base",
            "adapter",
            "t",
        )
        .unwrap();

        // Digest mismatch.
        let bad = record(&"f".repeat(64));
        let err = merge_adapter(
            &mut registry,
            &store,
            &binding.binding_id,
            &out,
            &bad,
            nexus_ollama::composite_v21::DEFAULT_CHUNK_SIZE_BYTES,
        )
        .unwrap_err();
        assert_eq!(err.reason, "output-digest-mismatch");

        // Merge the correct one, then a second merge is refused (not bound).
        let out_sha = sha2_hex(b"actual-merged");
        let rec = record(&out_sha);
        merge_adapter(
            &mut registry,
            &store,
            &binding.binding_id,
            &out,
            &rec,
            nexus_ollama::composite_v21::DEFAULT_CHUNK_SIZE_BYTES,
        )
        .unwrap();
        let err = merge_adapter(
            &mut registry,
            &store,
            &binding.binding_id,
            &out,
            &rec,
            nexus_ollama::composite_v21::DEFAULT_CHUNK_SIZE_BYTES,
        )
        .unwrap_err();
        assert_eq!(err.reason, "binding-not-bound");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cmp13_merge_and_remove_missing_binding_refused() {
        let dir = std::env::temp_dir().join(format!("cmp13_c_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = ComponentStore::open(dir.join(".store")).unwrap();
        let mut registry = AdapterLifecycleRegistry::new();
        let err = merge_adapter(
            &mut registry,
            &store,
            "ghost",
            std::path::Path::new("x"),
            &record(&sha("x")),
            4096,
        )
        .unwrap_err();
        assert_eq!(err.reason, "binding-not-found");
        let err = remove_adapter_binding(&mut registry, "ghost").unwrap_err();
        assert_eq!(err.reason, "binding-not-found");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn sha2_hex(bytes: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        format!("{:x}", Sha256::digest(bytes))
    }
}
