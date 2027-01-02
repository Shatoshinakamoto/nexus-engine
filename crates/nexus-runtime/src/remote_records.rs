// =============================================================================
// File: crates/nexus-runtime/src/remote_records.rs
// Security: NIST SP 800-53 SC-7, SI-10, CWE-20, CWE-200, CWE-400 (schema-validated remote records, fail-safe offline hiding).
// Purpose: Provider-declared Tag Records for models whose bytes are not on
//          disk (`UNX-DET-16`), and their hiding on the runtime list routes
//          when Offline Mode is on (`DR-28`, `UNX-SEC-13`).
//          The DET-16 done-when left open after the 2026-11-26 landing was
//          exactly this: "hidden in offline mode ... belongs to the runtime
//          list routes, which carry no offline state yet." This module closes
//          it: the runtime now carries a bounded, in-memory registry of
//          provider-declared `remote` records, a `/v1/nexus/records/remote`
//          route pair to inspect and register them, and the list routes
//          (`/nexus/models/list`, `/nexus/models/stores`, `/v1/models`,
//          `/api/tags`) hide every remote entry while offline mode is on.
// Inputs:  A full `TagRecord` (schema-validated) whose `subject.location` is
//          `remote`, plus an optional display-safe source note.
// Outputs: Registry entries served on the list routes only while online; each
//          served item is marked `provider_declared` so no client can mistake
//          it for bytes on disk.
// Trust boundary: The record body is provider/registry metadata supplied by a
//          client; nothing in it is engine-proven. `validate_record` enforces
//          the fail-closed rules (unknown fields refused, off-list location
//          refused, the remote trust ceiling), and this module adds the
//          `remote`-only rule: the local inspect/explain routes remain the
//          only path that produces records for bytes on disk.
// Security controls:
//   - CWE-20: full `validate_record` at the gate; anything unexpected fails.
//   - CWE-400: the registry is bounded (`MAX_REMOTE_RECORDS`) and the source
//     note is display-safe, path-free and length-capped.
//   - CWE-200: served items carry no local paths (records never hold any).
//   - Offline hiding is fail-safe: with `offline_mode` on, remote entries are
//     absent from every list and the hidden count is reported instead.
// Dependencies: `nexus-detect` (record, sniff, safetensors, text), std only.
// =============================================================================

//! Provider-declared remote records and offline hiding (`UNX-DET-16`, `DR-28`).

use std::collections::BTreeMap;
use std::sync::RwLock;
use std::time::SystemTime;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

use nexus_detect::record::{utc_timestamp, validate_record, TagRecord, Vocabulary};

/// Most provider-declared records the registry holds at once (`CWE-400`).
pub const MAX_REMOTE_RECORDS: usize = 512;

/// Longest accepted source note, in bytes after sanitising.
const MAX_SOURCE_BYTES: usize = 128;

/// One provider-declared remote entry: the record, where the client says it
/// came from, and when this install accepted it.
#[derive(Debug, Clone, Serialize)]
pub struct ProviderRemoteEntry {
    /// The schema-validated record; `subject.location` is `remote`.
    pub record: TagRecord,
    /// Display-safe source note (`"HF registry"`, `"operator import"`, ...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// UTC timestamp of acceptance on this install.
    pub registered_at: String,
}

/// Bounded in-memory registry of provider-declared remote records.
///
/// Records live for the process lifetime only: they describe registry entries,
/// not bytes, so re-fetching them after a restart is the honest path. Nothing
/// here is ever written to disk.
#[derive(Debug, Default)]
pub struct RemoteRecordStore {
    inner: RwLock<BTreeMap<String, ProviderRemoteEntry>>,
}

impl RemoteRecordStore {
    /// Empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Validates and stores a provider-declared record.
    ///
    /// Errors are fixed strings: they are safe to serve and never echo the
    /// record body (which can carry attacker-controlled strings).
    pub fn insert(
        &self,
        record: TagRecord,
        source: Option<String>,
    ) -> Result<ProviderRemoteEntry, &'static str> {
        let vocab = Vocabulary::builtin();
        if validate_record(&record, vocab).is_err() {
            return Err("record failed validation: schema, path rules or the provider-declared trust ceiling");
        }
        // This endpoint is for registry entries only. A record of bytes on
        // disk (location absent = local) must go through the inspect/explain
        // routes, which derive their facts from bounded header reads.
        if record.subject.location.as_deref() != Some("remote") {
            return Err(
                "only provider-declared records with subject.location \"remote\" are accepted here",
            );
        }
        // Sanity on the key even though `validate_record` checks it: the map
        // key must equal the subject id (`CWE-20` defence in depth).
        if !record.subject.id.starts_with("sha256:") || record.subject.id.len() != 7 + 64 {
            return Err("record subject id must be a sha256 digest");
        }
        let source = source.and_then(|s| {
            let (safe, _) = nexus_detect::text::display_safe(&s);
            let trimmed = safe.trim();
            if trimmed.is_empty() || nexus_detect::record::looks_local(trimmed) {
                None
            } else {
                Some(trimmed.chars().take(MAX_SOURCE_BYTES).collect())
            }
        });
        let mut map = self
            .inner
            .write()
            .map_err(|_| "remote record registry is unavailable")?;
        if map.len() >= MAX_REMOTE_RECORDS && !map.contains_key(&record.subject.id) {
            return Err("remote record registry is full");
        }
        let entry = ProviderRemoteEntry {
            record,
            source,
            registered_at: utc_timestamp(SystemTime::now()),
        };
        map.insert(entry.record.subject.id.clone(), entry.clone());
        Ok(entry)
    }

    /// Number of entries currently held (hidden or not).
    pub fn len(&self) -> usize {
        self.inner.read().map(|m| m.len()).unwrap_or(0)
    }

    /// True when nothing is held.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Snapshot of every entry, in subject-id order.
    pub fn list(&self) -> Vec<ProviderRemoteEntry> {
        self.inner
            .read()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }
}

// -----------------------------------------------------------------------------
// Handlers: `GET|POST /v1/nexus/records/remote` (`UNX-DET-16`).
// -----------------------------------------------------------------------------

/// Body of the register route.
#[derive(Debug, serde::Deserialize)]
pub struct ImportRemoteRequest {
    /// The full provider-declared record.
    pub record: TagRecord,
    /// Optional display-safe note about where it came from.
    #[serde(default)]
    pub source: Option<String>,
}

fn err(status: StatusCode, msg: &'static str) -> Response {
    (status, Json(serde_json::json!({ "error": msg }))).into_response()
}

/// `GET /v1/nexus/records/remote` — lists provider-declared entries. While
/// Offline Mode is on the list is empty and `hidden_offline` reports how many
/// entries are withheld (fail-safe hiding, `DR-28`).
pub async fn handle_v1_nexus_records_remote_get(
    State(state): State<std::sync::Arc<crate::server::RuntimeAppState>>,
) -> Json<serde_json::Value> {
    let offline = offline_mode(&state).await;
    let entries = state.remote_records.list();
    let hidden = if offline { entries.len() } else { 0 };
    let records: Vec<_> = if offline { Vec::new() } else { entries };
    Json(serde_json::json!({
        "offline": offline,
        "count": records.len(),
        "hidden_offline": hidden,
        "records": records,
    }))
}

/// `POST /v1/nexus/records/remote` — registers one provider-declared record.
/// Registering is a local, user-driven write, so it stays available offline;
/// serving the entry is what Offline Mode gates.
pub async fn handle_v1_nexus_records_remote_post(
    State(state): State<std::sync::Arc<crate::server::RuntimeAppState>>,
    Json(req): Json<ImportRemoteRequest>,
) -> Response {
    match state.remote_records.insert(req.record, req.source) {
        Ok(entry) => {
            crate::security_events::record(
                crate::security_events::EventKind::ExposureChange,
                "records-remote",
                "provider-declared-record-registered",
                &entry.record.subject.id,
            );
            Json(serde_json::json!({
                "registered": true,
                "subject_id": entry.record.subject.id,
                "registered_at": entry.registered_at,
            }))
            .into_response()
        }
        Err(msg) => err(StatusCode::BAD_REQUEST, msg),
    }
}

/// True while the safeguard switch "Strict Offline Mode" is on.
///
/// The switch is saved with the runtime state, so it is still on after a restart.
pub async fn strict_offline(state: &std::sync::Arc<crate::server::RuntimeAppState>) -> bool {
    state
        .safeguards
        .read()
        .await
        .is_enabled(crate::fourth_mode_safeguards::STRICT_OFFLINE_ID)
}

/// The Offline Mode policy in force: the stored one, or full Offline Mode while Strict Offline Mode is on.
///
/// SECURITY: every network gate reads the policy through this function or [`offline_mode`], so the strict switch
/// counts at once, and also when the stored policy was changed some other way (NIST SC-7, CWE-693).
pub async fn offline_policy(
    state: &std::sync::Arc<crate::server::RuntimeAppState>,
) -> crate::backend_protocol::OfflinePolicyState {
    // One lock after the other, never both, so this cannot deadlock with a switch that is being changed.
    let stored = state.offline_policy.read().await.clone();
    if !stored.offline_mode && strict_offline(state).await {
        return crate::backend_protocol::OfflinePolicyState::new(true, false);
    }
    stored
}

/// Reads the Offline Mode flag in force (`DR-28`): the runtime policy, or Strict Offline Mode.
pub async fn offline_mode(state: &std::sync::Arc<crate::server::RuntimeAppState>) -> bool {
    let stored = state.offline_policy.read().await.offline_mode;
    stored || strict_offline(state).await
}

/// Stores Offline Mode as on when Strict Offline Mode was just switched on; does nothing while it is off.
///
/// Without this, Offline Mode would fall back to off when Strict Offline Mode is switched off later. Going online
/// must be a choice of its own (fail safe, NIST SC-7).
pub async fn keep_offline_when_strict(state: &std::sync::Arc<crate::server::RuntimeAppState>) {
    if !strict_offline(state).await {
        return;
    }
    let mut policy = state.offline_policy.write().await;
    if policy.offline_mode {
        return;
    }
    *policy = crate::backend_protocol::OfflinePolicyState::new(true, false);
    drop(policy);
    crate::security_events::record(
        crate::security_events::EventKind::ExposureChange,
        "offline",
        "policy-updated",
        "offline=true; allow_lan_p2p=false; cause=strict-offline",
    );
}

// -----------------------------------------------------------------------------
// List-route items. Each builder marks its items so no client can confuse a
// provider-declared registry entry with bytes on disk.
// -----------------------------------------------------------------------------

fn safety_label(record: &TagRecord) -> String {
    format!("{:?}", record.format.safety_class)
}

/// One item for `/nexus/models/list` (`provider_declared_models`).
pub fn list_item(entry: &ProviderRemoteEntry) -> serde_json::Value {
    let r = &entry.record;
    serde_json::json!({
        "name": r.subject.display_name,
        "location": "remote",
        "provider_declared": true,
        "subject_id": r.subject.id,
        "container": r.format.container,
        "arch": r.architecture.arch,
        "tasks": r.tasks.iter().map(|t| t.id.clone()).collect::<Vec<_>>(),
        "safety_class": safety_label(r),
        "license": r.governance.license,
        "size_bytes": r.resources.as_ref().and_then(|res| res.total_bytes),
        "source": entry.source,
        "registered_at": entry.registered_at,
    })
}

/// Items for `/nexus/models/list`: visible only while online.
pub fn list_items(store: &RemoteRecordStore) -> Vec<serde_json::Value> {
    store.list().iter().map(list_item).collect()
}

/// One item for `/v1/models` (OpenAI-style listing).
pub fn v1_models_item(entry: &ProviderRemoteEntry, created: u64) -> serde_json::Value {
    serde_json::json!({
        "id": entry.record.subject.display_name,
        "object": "model",
        "created": created,
        "owned_by": "provider-declared",
        "location": "remote",
        "provider_declared": true,
    })
}

/// One item for `/api/tags` (Ollama-style listing).
pub fn api_tags_item(entry: &ProviderRemoteEntry) -> serde_json::Value {
    let r = &entry.record;
    serde_json::json!({
        "name": r.subject.display_name,
        "model": r.subject.display_name,
        "size": r.resources.as_ref().and_then(|res| res.total_bytes).unwrap_or(0),
        "digest": r.subject.id,
        "details": {
            "format": r.format.container,
            "family": r.architecture.arch,
            "quantization_level": "provider-declared",
        },
        "provider_declared": true,
        "location": "remote",
    })
}

/// One record entry for `/nexus/models/stores` (`provider_declared_records`).
pub fn stores_item(entry: &ProviderRemoteEntry) -> serde_json::Value {
    serde_json::json!({
        "subject_id": entry.record.subject.id,
        "display_name": entry.record.subject.display_name,
        "location": "remote",
        "container": entry.record.format.container,
        "safety_class": safety_label(&entry.record),
        "license": entry.record.governance.license,
        "provider_declared": true,
        "source": entry.source,
        "registered_at": entry.registered_at,
    })
}

// -----------------------------------------------------------------------------
// Tests. The fixture mirrors the `UNX-DET-16` record tests in `nexus-detect`:
// a real `build_record` run (so the schema is exercised end to end) with the
// location set to `remote` and every tag trust forced to `Declared`, which is
// what a registry entry is: metadata the provider asserts, never engine-proof.
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_detect::record::{build_record, Provenance, RecordInput, SubjectKind, Trust};
    use nexus_detect::registry::SafetyClass;
    use nexus_detect::safetensors::{SafetensorsDeclared, SafetensorsHeader, TensorDesc};
    use nexus_detect::sniff::SniffReport;
    use std::collections::BTreeMap;

    const ID: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";

    fn sniff_report() -> SniffReport {
        SniffReport {
            format: Some("safetensors".into()),
            format_version: None,
            trust: Some(nexus_detect::sniff::Trust::Derived),
            safety_class: Some(SafetyClass::S0),
            default_action: None,
            guidance: None,
            matches: Vec::new(),
            extension: Some(".safetensors".into()),
            extension_claims: vec!["safetensors".into()],
            extension_mismatch: false,
            polyglot: false,
            findings: Vec::new(),
        }
    }

    fn st_header() -> SafetensorsHeader {
        SafetensorsHeader {
            header_len: 0,
            data_len: 0,
            tensors: vec![TensorDesc {
                name: "model.weight".into(),
                dtype: "F16".into(),
                shape: vec![4, 4],
                data_offsets: [0, 0],
            }],
            metadata: BTreeMap::new(),
            declared: SafetensorsDeclared {
                title: Some("registry/meta-llama/Test".into()),
                license: Some("Apache-2.0".into()),
                architecture: Some("llama".into()),
                ..SafetensorsDeclared::default()
            },
            findings: Vec::new(),
        }
    }

    /// A valid provider-declared record: built by the real pipeline, location
    /// `remote`, every task/feature/role trust forced to `Declared`.
    fn remote_record() -> TagRecord {
        let sniff = sniff_report();
        let header = st_header();
        let input = RecordInput {
            kind: SubjectKind::Component,
            subject_id: ID,
            display_name: Some("registry/meta-llama/Test"),
            sniff: &sniff,
            gguf: None,
            gguf_tensors: &[],
            safetensors: Some(&header),
            rules: None,
            integrity: nexus_detect::record::Integrity::DigestPending,
            provenance: Provenance::Imported,
            total_bytes: None,
            location: Some("remote"),
            generated_at: SystemTime::now(),
        };
        let (mut record, _) = build_record(&input, Vocabulary::builtin()).expect("fixture builds");
        for t in record.tasks.iter_mut() {
            t.trust = Trust::Declared;
        }
        for f in record.features.iter_mut() {
            f.trust = Trust::Declared;
        }
        for ro in record.roles.iter_mut() {
            ro.trust = Trust::Declared;
        }
        for df in record.architecture.derived_from.iter_mut() {
            df.trust = Trust::Declared;
        }
        record
    }

    #[test]
    fn insert_accepts_a_valid_provider_declared_record() {
        let store = RemoteRecordStore::new();
        let entry = store
            .insert(remote_record(), Some("HF registry".into()))
            .expect("inserts");
        assert_eq!(entry.record.subject.location.as_deref(), Some("remote"));
        assert_eq!(entry.source.as_deref(), Some("HF registry"));
        assert_eq!(store.len(), 1);
        let items = list_items(&store);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["provider_declared"], true);
        assert_eq!(items[0]["location"], "remote");
    }

    #[test]
    fn insert_refuses_local_and_upstream_local_records() {
        let store = RemoteRecordStore::new();
        let mut local = remote_record();
        local.subject.location = None;
        assert!(
            store.insert(local, None).is_err(),
            "absent location is local: refused"
        );
        let mut upstream = remote_record();
        upstream.subject.location = Some("upstream-local".into());
        assert!(
            store.insert(upstream, None).is_err(),
            "upstream-local is not remote: refused"
        );
        assert!(store.is_empty());
    }

    #[test]
    fn insert_refuses_a_remote_record_carrying_derived_trust() {
        let store = RemoteRecordStore::new();
        let mut record = remote_record();
        if let Some(t) = record.tasks.first_mut() {
            t.trust = Trust::Derived;
        } else {
            record.tasks.push(nexus_detect::record::TaskTag {
                id: "text-generation".into(),
                subtask: None,
                trust: Trust::Derived,
                confidence: None,
                completeness: None,
                missing_roles: None,
                evidence: Vec::new(),
            });
        }
        let err = store.insert(record, None).unwrap_err();
        assert!(err.contains("trust ceiling"), "{err}");
        assert!(store.is_empty());
    }

    #[test]
    fn insert_rejects_a_bad_subject_key_and_sanitises_sources() {
        let store = RemoteRecordStore::new();
        let mut record = remote_record();
        record.subject.id = "sha256:short".into();
        assert!(store.insert(record, None).is_err());

        let store2 = RemoteRecordStore::new();
        let dropped = store2
            .insert(remote_record(), Some("/home/alice/notes".into()))
            .expect("inserts");
        assert_eq!(dropped.source, None, "local-path source is dropped");

        let long = "x".repeat(MAX_SOURCE_BYTES + 64);
        let store3 = RemoteRecordStore::new();
        let capped = store3.insert(remote_record(), Some(long)).expect("inserts");
        assert_eq!(
            capped.source.as_deref().map(str::len),
            Some(MAX_SOURCE_BYTES)
        );
    }

    #[test]
    fn registry_is_bounded() {
        let store = RemoteRecordStore::new();
        let mut inserted = 0usize;
        for i in 0..(MAX_REMOTE_RECORDS + 8) {
            let mut record = remote_record();
            // Distinct digests; the fixture hex is all 2s, so vary the tail.
            let tail = format!("{:064x}", i);
            record.subject.id = format!("sha256:{tail}");
            match store.insert(record, None) {
                Ok(_) => inserted += 1,
                Err(e) => {
                    assert_eq!(e, "remote record registry is full");
                    break;
                }
            }
        }
        assert_eq!(inserted, MAX_REMOTE_RECORDS);
        assert_eq!(store.len(), MAX_REMOTE_RECORDS);
    }

    #[test]
    fn items_carry_no_paths_and_mark_provider_declared() {
        let store = RemoteRecordStore::new();
        store
            .insert(remote_record(), Some("registry import".into()))
            .expect("inserts");
        let entry = &store.list()[0];
        let rendered =
            serde_json::to_string(&[list_item(entry), api_tags_item(entry), stores_item(entry)])
                .unwrap();
        assert!(rendered.contains("provider_declared"), "{rendered}");
        assert!(!rendered.contains("/home/"), "{rendered}");
        assert!(!rendered.contains("models_dir"), "{rendered}");
    }
}
