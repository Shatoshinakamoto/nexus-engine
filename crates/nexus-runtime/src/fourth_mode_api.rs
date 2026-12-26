// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_api.rs
// @security NIST SP 800-53 AC-3 / SI-7 / SI-10 / SC-8 / SC-13 / AU-10, OWASP API Security Top 10 (API4 resource
//           consumption, API8 misconfiguration), OWASP ASVS L2 V5.1 / V13, CWE-20 / CWE-345 / CWE-347 / CWE-400 / CWE-770
// Purpose: Fourth Model Mode Domain XIV routes built 2026-12-07 (thread "Build fourth-mode slice swarms and
//          sweeps"). Registered in `server.rs` next to the existing `/v1/nexus/sweeps/*` routes:
//            POST /v1/nexus/models/carve                          (CAP-522)
//            POST /v1/nexus/models/merge-delta                    (CAP-523)
//            POST /v1/nexus/sweeps/{id}/{pause|resume|export|import} (CAP-525)
//            GET  /v1/nexus/sweeps/{id}/heatmap   (SSE)            (CAP-526)
//          CAP-521 (/slices/configure) and CAP-524 (/sweeps/start) already live in server.rs.
// Trust boundary: HTTP callers. Every route is a management route: POSTs and the heatmap GET sit behind
//          `management_guard_middleware` (token when configured, cross-origin and foreign-Host refusal).
//          Inputs are size-capped before any work (CWE-400); ids are allow-listed (CWE-20).
// Migration trust: an imported sweep must be signed by this runtime's own per-process Ed25519 key or by a
//          key listed in `NEXUS_SWEEP_TRUSTED_KEYS` (comma-separated hex). Request bodies cannot add keys.
// Dependencies: axum (workspace), ring via fourth_mode_sweep_engine, nexus-ollama cell-major structures.
// =============================================================================

use crate::error::RuntimeError;
use crate::fourth_mode_sweep_engine::{
    export_migration_bundle, import_migration_bundle, validate_sweep_id, SweepMigrationBundle,
};
use crate::server::{ApiError, RuntimeAppState};
use axum::extract::{Path as AxPath, Query, State};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::Extension;
use axum::Json;
use nexus_ollama::safetensors_nx::{
    carve_submodel_cells, compile_ffn_to_cell_major, compute_cells_merkle_root, CellMajorMicroCell,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, OnceLock};

type ApiResult<T> = std::result::Result<T, ApiError>;

fn bad(msg: impl Into<String>) -> ApiError {
    ApiError(RuntimeError::InvalidInput(msg.into()))
}

/// Largest FFN (d_model * d_ff) the carve route compiles in-request.
const CARVE_MAX_ELEMENTS: usize = 1 << 20;
/// Most carve records kept in memory (oldest dropped first).
const CARVE_MAX_RECORDS: usize = 64;

struct CarveRecord {
    parent: Vec<CellMajorMicroCell>,
    order: u64,
}

fn carves() -> &'static Mutex<HashMap<String, CarveRecord>> {
    static C: OnceLock<Mutex<HashMap<String, CarveRecord>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(HashMap::new()))
}

fn paused() -> &'static Mutex<BTreeSet<String>> {
    static P: OnceLock<Mutex<BTreeSet<String>>> = OnceLock::new();
    P.get_or_init(|| Mutex::new(BTreeSet::new()))
}

/// Pauses a sweep from inside the runtime (CAP-062: a saturated sweep stops itself); `/resume` clears it.
pub fn pause_sweep(sweep_id: &str) {
    if let Ok(mut p) = paused().lock() {
        p.insert(sweep_id.to_string());
    }
}

/// True when `/sweeps/{id}/pause` was called and not resumed. The step route refuses paused sweeps.
pub fn is_paused(sweep_id: &str) -> bool {
    paused()
        .lock()
        .map(|p| p.contains(sweep_id))
        .unwrap_or(true)
}

/// This runtime's migration signing key (per process, from the OS CSPRNG; never written to disk or logged).
pub(crate) fn runtime_key() -> &'static Vec<u8> {
    static K: OnceLock<Vec<u8>> = OnceLock::new();
    K.get_or_init(|| {
        crate::fourth_mode_core::generate_ed25519_pkcs8().expect("Ed25519 key generation")
    })
}

/// Public key (hex) of this runtime's migration key; included in every export.
pub fn runtime_public_key_hex() -> String {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    Ed25519KeyPair::from_pkcs8(runtime_key())
        .map(|k| hex::encode(k.public_key().as_ref()))
        .unwrap_or_default()
}

pub(crate) fn trusted_keys() -> Vec<String> {
    let mut v = vec![runtime_public_key_hex()];
    if let Ok(s) = std::env::var("NEXUS_SWEEP_TRUSTED_KEYS") {
        // SECURITY: only well-formed 32-byte hex keys are accepted from the environment (CWE-20).
        v.extend(
            s.split(',')
                .map(str::trim)
                .filter(|k| k.len() == 64 && k.bytes().all(|c| c.is_ascii_hexdigit()))
                .map(str::to_lowercase),
        );
    }
    v
}

// ----------------------------------------------------------------------------- CAP-522 carve

#[derive(Debug, Deserialize)]
pub(crate) struct CarveRequest {
    d_model: usize,
    d_ff: usize,
    neurons_per_cell: usize,
    gate: Vec<f32>,
    up: Vec<f32>,
    down: Vec<f32>,
    /// 64-D domain query matched against the cells' concept centroids.
    domain_query: Vec<f32>,
    budget_cells: usize,
}

/// `POST /v1/nexus/models/carve`: compiles the given FFN to cell-major micro-cells, keeps the parent
/// in memory under a new `carve_id`, and returns the `budget_cells` cells closest to the domain query
/// as a standalone miniature model.
pub(crate) async fn handle_models_carve(
    ep: Option<Extension<crate::xiv_layer::EpistemicSlot>>,
    Json(req): Json<CarveRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    let n = req
        .d_model
        .checked_mul(req.d_ff)
        .ok_or_else(|| bad("size overflow"))?;
    if n == 0
        || n > CARVE_MAX_ELEMENTS
        || req.gate.len() != n
        || req.up.len() != n
        || req.down.len() != n
    {
        return Err(bad(
            "gate/up/down must each hold d_model * d_ff values (at most 1,048,576)",
        ));
    }
    if req.domain_query.len() != 64 || req.domain_query.iter().any(|v| !v.is_finite()) {
        return Err(bad("domain_query must be 64 finite values"));
    }
    if req.budget_cells == 0 || req.budget_cells > 4096 {
        return Err(bad("budget_cells must be 1..=4096"));
    }
    let parent = compile_ffn_to_cell_major(
        0,
        req.d_model,
        req.d_ff,
        req.neurons_per_cell,
        &req.gate,
        &req.up,
        &req.down,
        "carve-route",
        "unknown",
    )?;
    // Profile row 1849: under proprioception backpressure (`x-nexus-backpressure: 1`) the carved model's active cell width
    // follows the live headroom: floor(budget_cells * width factor), at least one cell. Without the header the factor is 1.
    let factor = crate::xiv_engine::width_factor().clamp(0.0, 1.0) as f64;
    let granted = ((req.budget_cells as f64 * factor).floor() as usize).clamp(1, req.budget_cells);
    let carved = carve_submodel_cells(&parent, &req.domain_query, granted);
    // Profile row 1857: with `x-nexus-epistemic: 1` the carve reports what the carved model loses against its parent
    // (Monte Carlo truncation gap) and the parent's quantization residual, on a blocking thread (bounded work).
    if let Some(Extension(slot)) = ep {
        let idx: Vec<usize> = carved
            .iter()
            .filter_map(|c| parent.iter().position(|p| p.cell_id == c.cell_id))
            .collect();
        let (pc, g, u, d, dm, df) = (
            parent.clone(),
            req.gate.clone(),
            req.up.clone(),
            req.down.clone(),
            req.d_model,
            req.d_ff,
        );
        if let Ok(Some(h)) = tokio::task::spawn_blocking(move || {
            crate::xiv_epistemic::carve_hop(&pc, &idx, &g, &u, &d, dm, df)
        })
        .await
        {
            slot.record(h);
        }
    }
    let root = hex::encode(compute_cells_merkle_root(&parent));
    let carve_id = format!(
        "nxcarve_{}",
        &hex::encode(ring::digest::digest(
            &ring::digest::SHA256,
            format!("{root}:{:?}", std::time::SystemTime::now()).as_bytes()
        ))[..24]
    );
    {
        let mut m = carves()
            .lock()
            .map_err(|_| bad("carve registry unavailable"))?;
        let order = m.values().map(|r| r.order).max().unwrap_or(0) + 1;
        while m.len() >= CARVE_MAX_RECORDS {
            let oldest = m
                .iter()
                .min_by_key(|(_, r)| r.order)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => m.remove(&k),
                None => break,
            };
        }
        m.insert(
            carve_id.clone(),
            CarveRecord {
                parent: parent.clone(),
                order,
            },
        );
    }
    Ok(Json(serde_json::json!({
        "carve_id": carve_id,
        "budget_cells_requested": req.budget_cells,
        "budget_cells_granted": granted,
        "parent_merkle_root": root,
        "parent_cells": parent.len(),
        "carved_cell_ids": carved.iter().map(|c| c.cell_id).collect::<Vec<_>>(),
        "carved_merkle_root": hex::encode(compute_cells_merkle_root(&carved)),
        "carved_cells": carved,
    })))
}

// ----------------------------------------------------------------------------- CAP-523 merge-delta

#[derive(Debug, Deserialize)]
pub(crate) struct MergeDeltaRequest {
    carve_id: String,
    /// The `parent_merkle_root` the carve returned: binds the delta to the parent it was carved from.
    parent_merkle_root: String,
    carved_cells: Vec<CellMajorMicroCell>,
}

/// `POST /v1/nexus/models/merge-delta`: writes the cells a carved model changed back into its parent.
/// Refused when the parent changed since the carve or a cell shape differs.
pub(crate) async fn handle_models_merge_delta(
    Json(req): Json<MergeDeltaRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    if req.carved_cells.len() > 4096 {
        return Err(bad("too many cells"));
    }
    let mut m = carves()
        .lock()
        .map_err(|_| bad("carve registry unavailable"))?;
    let rec = m
        .get_mut(&req.carve_id)
        .ok_or_else(|| ApiError(RuntimeError::ModelNotFound("unknown carve_id".into())))?;
    // SECURITY: refuse a delta carved from an older parent (lost-update / stale merge, CWE-367).
    if hex::encode(compute_cells_merkle_root(&rec.parent)) != req.parent_merkle_root {
        return Err(bad(
            "parent changed since this carve (parent_merkle_root mismatch); carve again",
        ));
    }
    let delta = crate::fourth_mode_core::extract_carved_delta(&rec.parent, &req.carved_cells)?;
    let merged = crate::fourth_mode_core::reintegrate_carved_delta(&rec.parent, &delta)?;
    let changed: Vec<u32> = delta.changed_cells.iter().map(|c| c.cell_id).collect();
    rec.parent = merged;
    Ok(Json(serde_json::json!({
        "carve_id": req.carve_id,
        "previous_parent_merkle_root": delta.parent_merkle_root,
        "parent_merkle_root": hex::encode(compute_cells_merkle_root(&rec.parent)),
        "changed_cell_ids": changed,
    })))
}

// ----------------------------------------------------------------------------- CAP-525 lifecycle

/// `POST /v1/nexus/sweeps/{id}/{action}` with action `pause`, `resume`, `export` or `import`.
/// `import` takes a signed migration bundle as the body and registers it under `{id}`.
pub(crate) async fn handle_sweep_lifecycle(
    State(state): State<Arc<RuntimeAppState>>,
    AxPath((id, action)): AxPath<(String, String)>,
    scope: Option<Extension<crate::xiv_layer::TenantScope>>,
    ep: Option<Extension<crate::xiv_layer::EpistemicSlot>>,
    body: Option<Json<serde_json::Value>>,
) -> ApiResult<Json<serde_json::Value>> {
    validate_sweep_id(&id)?;
    // Profile row 1834: a tenant's path id is scoped to its (tenant, workspace) namespace (set by the quality layer).
    let id = match &scope {
        Some(Extension(t)) => t.scope(&id),
        None => id,
    };
    match action.as_str() {
        "pause" | "resume" => {
            match state.active_sweeps.read().await.get(&id) {
                None => return Err(ApiError(RuntimeError::ModelNotFound(format!("sweep '{id}' not found")))),
                // Profile row 1858: the sweep's finding-rate uncertainty when the caller asked for it (x-nexus-epistemic).
                Some(c) => record_sweep_hop(ep.as_ref(), c),
            }
            let mut p = paused().lock().map_err(|_| bad("pause registry unavailable"))?;
            if action == "pause" {
                p.insert(id.clone());
            } else {
                p.remove(&id);
            }
            Ok(Json(serde_json::json!({ "sweep_id": id, "paused": action == "pause" })))
        }
        "export" | "export-checkpoint" => {
            let sweeps = state.active_sweeps.read().await;
            let c = sweeps.get(&id).ok_or_else(|| ApiError(RuntimeError::ModelNotFound(format!("sweep '{id}' not found"))))?;
            let bundle = export_migration_bundle(c, runtime_key())?;
            Ok(Json(serde_json::json!({ "sweep_id": id, "bundle": bundle, "paused": is_paused(&id) })))
        }
        "import" | "import-checkpoint" => {
            let Json(v) = body.ok_or_else(|| bad("import needs a migration bundle body"))?;
            let bundle: SweepMigrationBundle = serde_json::from_value(v.get("bundle").cloned().unwrap_or(v)).map_err(|_| bad("body is not a migration bundle"))?;
            if bundle.checkpoint.sweep_id != id {
                return Err(bad("bundle sweep id does not match the path"));
            }
            let cycler = import_migration_bundle(&bundle, &trusted_keys())?;
            let coverage = cycler.coverage_ratio();
            let mut sweeps = state.active_sweeps.write().await;
            if !sweeps.contains_key(&id) && sweeps.len() >= 128 {
                return Err(bad("active sweep limit reached"));
            }
            sweeps.insert(id.clone(), cycler);
            drop(sweeps);
            let _ = state.persist_fourth_mode_state().await;
            Ok(Json(serde_json::json!({ "sweep_id": id, "imported": true, "coverage_ratio": coverage })))
        }
        // Domain XIV grid: interactive re-ranking. `{"slices":[i,...]}` (at most 4096 indices) makes the first
        // listed slice that is still unvisited the next one mounted; visited slices are not re-queued.
        "steer" => {
            let Json(v) = body.ok_or_else(|| bad("steer needs {\"slices\": [...]}"))?;
            let want: Vec<usize> = serde_json::from_value(v.get("slices").cloned().unwrap_or_default()).map_err(|_| bad("slices must be an array of slice indices"))?;
            if want.is_empty() || want.len() > 4096 {
                return Err(bad("slices must hold 1..=4096 indices"));
            }
            let mut sweeps = state.active_sweeps.write().await;
            let c = sweeps.get_mut(&id).ok_or_else(|| ApiError(RuntimeError::ModelNotFound(format!("sweep '{id}' not found"))))?;
            let n = c.visited_bitmap.len();
            // SECURITY: indices are caller input; out-of-range values are refused, not wrapped (CWE-129).
            if want.iter().any(|i| *i >= n) {
                return Err(bad("a slice index is outside this sweep"));
            }
            let next = want.iter().copied().find(|i| !c.visited_bitmap[*i]);
            if let Some(i) = next {
                c.cursor_position = i;
            }
            Ok(Json(serde_json::json!({ "sweep_id": id, "cursor_position": c.cursor_position, "steered": next.is_some(), "already_visited": want.iter().filter(|i| c.visited_bitmap[**i]).count() })))
        }
        // CAP-051/052: the findings ledger of this sweep, with the duplicate and contradiction pass on request.
        // Body (optional): {"slice": n, "consolidate": true}.
        "findings" => {
            let v = body.map(|Json(v)| v).unwrap_or_default();
            let slice = v.get("slice").and_then(|s| s.as_u64()).map(|s| s as usize);
            let consolidate = v.get("consolidate").and_then(|c| c.as_bool()).unwrap_or(false);
            let dir = state.models_dir.clone();
            let sid = id.clone();
            let report = tokio::task::spawn_blocking(move || crate::fourth_mode_live::findings_report(&dir, &sid, slice, consolidate))
                .await
                .map_err(|_| bad("ledger task failed"))??;
            Ok(Json(serde_json::to_value(report).map_err(|_| bad("report not serialisable"))?))
        }
        // CAP-068: what changed between an earlier sweep and this one. Body: {"previous": "<sweep id>"}.
        "drift" => {
            let Json(v) = body.ok_or_else(|| bad("drift needs {\"previous\": \"<sweep id>\"}"))?;
            let prev = v.get("previous").and_then(|p| p.as_str()).ok_or_else(|| bad("previous must be a sweep id"))?.to_string();
            let dir = state.models_dir.clone();
            let cur = id.clone();
            let drift = tokio::task::spawn_blocking(move || crate::fourth_mode_live::drift_report(&dir, &prev, &cur))
                .await
                .map_err(|_| bad("ledger task failed"))??;
            Ok(Json(serde_json::json!({ "sweep_id": id, "drift": drift })))
        }
        // CAP-041: bring a sweep back from the SQLite cursor after a restart. Body: {"config": SliceSwarmConfig}.
        "restore" => {
            let Json(v) = body.ok_or_else(|| bad("restore needs {\"config\": {...}}"))?;
            let cfg: crate::fourth_mode::SliceSwarmConfig = serde_json::from_value(v.get("config").cloned().unwrap_or_default()).map_err(|_| bad("config is not a slice configuration"))?;
            let dir = state.models_dir.clone();
            let sid = id.clone();
            let cycler = tokio::task::spawn_blocking(move || crate::fourth_mode_live::restore_cursor(&dir, &sid, cfg))
                .await
                .map_err(|_| bad("cursor task failed"))??
                .ok_or_else(|| ApiError(RuntimeError::ModelNotFound(format!("no saved cursor for sweep '{id}'"))))?;
            let coverage = cycler.coverage_ratio();
            let mut sweeps = state.active_sweeps.write().await;
            if !sweeps.contains_key(&id) && sweeps.len() >= 128 {
                return Err(bad("active sweep limit reached"));
            }
            sweeps.insert(id.clone(), cycler);
            drop(sweeps);
            crate::fourth_mode_live::reset_saturation(&id);
            let _ = state.persist_fourth_mode_state().await;
            Ok(Json(serde_json::json!({ "sweep_id": id, "restored": true, "coverage_ratio": coverage })))
        }
        _ => Err(bad("action must be pause, resume, export, import, export-checkpoint, import-checkpoint, steer, findings, drift or restore")),
    }
}

/// `GET /v1/nexus/sweeps/presets`: the saved slice presets (CAP-074).
pub(crate) async fn handle_sweep_presets_get(
    State(state): State<Arc<RuntimeAppState>>,
) -> ApiResult<Json<serde_json::Value>> {
    let dir = state.models_dir.clone();
    let book = tokio::task::spawn_blocking(move || crate::fourth_mode_live::presets_load(&dir))
        .await
        .map_err(|_| bad("preset task failed"))??;
    Ok(Json(serde_json::json!({ "presets": book.presets })))
}

/// `POST /v1/nexus/sweeps/presets` with `{"name": "...", "config": {...}}`: saves a named `M x #B` combination.
pub(crate) async fn handle_sweep_presets_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<crate::fourth_mode_live::PresetRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    let dir = state.models_dir.clone();
    let book = tokio::task::spawn_blocking(move || {
        crate::fourth_mode_live::presets_add(&dir, &req.name, req.config)
    })
    .await
    .map_err(|_| bad("preset task failed"))??;
    Ok(Json(serde_json::json!({ "presets": book.presets })))
}

/// `GET /v1/nexus/sweeps/{id}/certificate?codebase_merkle_root=<hex>`: the structured proof-of-coverage certificate
/// (`CAP-071`) for the sweep as it stands now. The root defaults to the sweep id's checkpoint findings root.
pub(crate) async fn handle_sweep_certificate(
    State(state): State<Arc<RuntimeAppState>>,
    AxPath(id): AxPath<String>,
    Query(q): Query<std::collections::HashMap<String, String>>,
    scope: Option<Extension<crate::xiv_layer::TenantScope>>,
) -> ApiResult<Json<serde_json::Value>> {
    validate_sweep_id(&id)?;
    // Profile row 1834: a tenant's path id is scoped to its (tenant, workspace) namespace (set by the quality layer).
    let id = match &scope {
        Some(Extension(t)) => t.scope(&id),
        None => id,
    };
    let root = q
        .get("codebase_merkle_root")
        .cloned()
        .unwrap_or_else(|| "merkle_root_default".into());
    // SECURITY: the root is echoed into a hash and a JSON field, so it is length- and charset-bounded (CWE-20).
    if root.len() > 128
        || !root
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(bad(
            "codebase_merkle_root must be 1..=128 chars of [A-Za-z0-9_-]",
        ));
    }
    let sweeps = state.active_sweeps.read().await;
    let c = sweeps.get(&id).ok_or_else(|| {
        ApiError(RuntimeError::ModelNotFound(format!(
            "sweep '{id}' not found"
        )))
    })?;
    Ok(Json(
        serde_json::to_value(c.build_proof_of_coverage_certificate(&root))
            .map_err(|_| bad("certificate not serialisable"))?,
    ))
}

// ----------------------------------------------------------------------------- Domain XIV grid: manifest + verify

fn carve_id_ok(id: &str) -> ApiResult<()> {
    // SECURITY: ids are caller input used as map keys (CWE-20).
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(bad("carve_id must be 1..=128 chars of [A-Za-z0-9._-]"));
    }
    Ok(())
}

/// `GET /v1/nexus/models/manifest?carve_id=...`: the cell manifest of a carved model's parent: per-cell leaf digest
/// and shape plus the Merkle root over them (inspection only; no weights leave the process).
pub(crate) async fn handle_models_manifest(
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> ApiResult<Json<serde_json::Value>> {
    let id = q.get("carve_id").cloned().unwrap_or_default();
    carve_id_ok(&id)?;
    let m = carves()
        .lock()
        .map_err(|_| bad("carve registry unavailable"))?;
    let rec = m
        .get(&id)
        .ok_or_else(|| ApiError(RuntimeError::ModelNotFound("unknown carve_id".into())))?;
    let cells: Vec<_> = rec
        .parent
        .iter()
        .map(|c| serde_json::json!({"layer_idx": c.layer_idx, "cell_id": c.cell_id, "neuron_start": c.neuron_start, "neuron_count": c.neuron_count, "d_model": c.d_model, "leaf_sha256": hex::encode(c.merkle_leaf_sha256), "spdx_license": c.spdx_license, "generation": c.generation}))
        .collect();
    Ok(Json(
        serde_json::json!({"carve_id": id, "cells": cells, "cell_count": rec.parent.len(), "merkle_root": hex::encode(compute_cells_merkle_root(&rec.parent))}),
    ))
}

#[derive(Debug, Deserialize)]
pub(crate) struct VerifyMerkleRequest {
    carve_id: String,
    /// Optional root the caller expects.
    #[serde(default)]
    expected_root: Option<String>,
}

/// `POST /v1/nexus/models/verify-merkle`: recomputes every cell's leaf digest from its payload and the Merkle root,
/// and reports the cells whose payload no longer matches their stored digest (tamper / bit-rot detection).
pub(crate) async fn handle_models_verify_merkle(
    Json(req): Json<VerifyMerkleRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    carve_id_ok(&req.carve_id)?;
    let m = carves()
        .lock()
        .map_err(|_| bad("carve registry unavailable"))?;
    let rec = m
        .get(&req.carve_id)
        .ok_or_else(|| ApiError(RuntimeError::ModelNotFound("unknown carve_id".into())))?;
    let corrupt: Vec<u32> = rec
        .parent
        .iter()
        .filter(|c| !c.verify_integrity())
        .map(|c| c.cell_id)
        .collect();
    let root = hex::encode(compute_cells_merkle_root(&rec.parent));
    let matches = req
        .expected_root
        .as_ref()
        .map(|e| e.eq_ignore_ascii_case(&root));
    Ok(Json(
        serde_json::json!({"carve_id": req.carve_id, "verified": corrupt.is_empty() && matches != Some(false), "cells_checked": rec.parent.len(), "corrupt_cell_ids": corrupt, "merkle_root": root, "root_matches_expected": matches}),
    ))
}

// ----------------------------------------------------------------------------- CAP-526 heatmap SSE

#[derive(Debug, Deserialize)]
pub(crate) struct HeatmapQuery {
    #[serde(default)]
    max_events: Option<usize>,
    #[serde(default)]
    interval_ms: Option<u64>,
}

/// Packs a visited bitmap into hex (bit i = slice i, little-endian within each byte).
pub fn pack_bitmap_hex(bits: &[bool]) -> String {
    let mut bytes = vec![0u8; bits.len().div_ceil(8)];
    for (i, b) in bits.iter().enumerate() {
        if *b {
            bytes[i / 8] |= 1 << (i % 8);
        }
    }
    hex::encode(bytes)
}

/// One frame of the cortical coverage heatmap bit-vector stream (CAP-526 SSE and CAP-903 telemetry).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HeatmapFrame {
    pub bitmap_hex: String,
    pub visited: usize,
    pub total: usize,
    pub coverage_ratio: f64,
    pub cursor_position: usize,
    pub findings: usize,
}

/// Builds a heatmap frame from a sweep and publishes its coverage on the shared telemetry stream
/// (`sweep.heatmap`, CAP-903) so the desktop and CLI see the same numbers as the per-sweep SSE route.
/// Only counts and the sanitised sweep id are published, never the bitmap or findings (CWE-200).
/// Records the sweep group's hop (profile row 1858) when the layer asked for it.
pub fn record_sweep_hop(
    ep: Option<&Extension<crate::xiv_layer::EpistemicSlot>>,
    c: &crate::fourth_mode::ProgressiveModelCycler,
) {
    if let Some(Extension(slot)) = ep {
        let visited = c.visited_bitmap.iter().filter(|b| **b).count();
        slot.record(crate::xiv_epistemic::sweep_hop(
            visited,
            c.visited_bitmap.len(),
            c.findings.len(),
        ));
    }
}

pub fn heatmap_frame(c: &crate::fourth_mode::ProgressiveModelCycler) -> HeatmapFrame {
    let visited = c.visited_bitmap.iter().filter(|b| **b).count();
    let total = c.visited_bitmap.len();
    crate::telemetry_bus::publish(
        "sweep.heatmap",
        &crate::telemetry_bus::id_of(&c.sweep_id),
        crate::telemetry_bus::TelemetryKind::Coverage,
        visited as f64,
        Some(total as f64),
        visited == total,
    );
    HeatmapFrame {
        bitmap_hex: pack_bitmap_hex(&c.visited_bitmap),
        visited,
        total,
        coverage_ratio: c.coverage_ratio(),
        cursor_position: c.cursor_position,
        findings: c.findings.len(),
    }
}

/// `GET /v1/nexus/sweeps/{id}/heatmap`: Server-Sent Events. The first `heatmap` event is sent at once;
/// further events are sent only when coverage or findings change, polled every `interval_ms`
/// (50..=5000, default 500), until `max_events` (1..=200, default 1) or the sweep disappears.
pub(crate) async fn handle_sweep_heatmap(
    State(state): State<Arc<RuntimeAppState>>,
    AxPath(id): AxPath<String>,
    Query(q): Query<HeatmapQuery>,
    scope: Option<Extension<crate::xiv_layer::TenantScope>>,
    ep: Option<Extension<crate::xiv_layer::EpistemicSlot>>,
) -> ApiResult<Response> {
    validate_sweep_id(&id)?;
    // Profile row 1834: a tenant's path id is scoped to its (tenant, workspace) namespace (set by the quality layer).
    let id = match &scope {
        Some(Extension(t)) => t.scope(&id),
        None => id,
    };
    let max_events = q.max_events.unwrap_or(1).clamp(1, 200);
    let interval = std::time::Duration::from_millis(q.interval_ms.unwrap_or(500).clamp(50, 5000));
    match state.active_sweeps.read().await.get(&id) {
        None => {
            return Err(ApiError(RuntimeError::ModelNotFound(format!(
                "sweep '{id}' not found"
            ))))
        }
        // Profile row 1858: uncertainty as of the first heatmap frame (the stream itself is not buffered).
        Some(c) => record_sweep_hop(ep.as_ref(), c),
    }
    let (tx, rx) =
        tokio::sync::mpsc::channel::<std::result::Result<Event, std::convert::Infallible>>(8);
    tokio::spawn(async move {
        let mut last: Option<(String, usize)> = None;
        let mut sent = 0usize;
        // SECURITY: hard wall-clock bound so an idle stream cannot hold a task forever (CWE-400).
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(600);
        while sent < max_events && tokio::time::Instant::now() < deadline {
            let snap = {
                let sweeps = state.active_sweeps.read().await;
                sweeps.get(&id).map(heatmap_frame)
            };
            let Some(frame) = snap else {
                let _ = tx
                    .send(Ok(Event::default()
                        .event("end")
                        .data(r#"{"reason":"sweep removed"}"#)))
                    .await;
                return;
            };
            let bits = frame.bitmap_hex.clone();
            let findings = frame.findings;
            if last.as_ref() != Some(&(bits.clone(), findings)) {
                let data = serde_json::json!({
                    "sweep_id": id, "bitmap_hex": bits, "visited": frame.visited, "total": frame.total,
                    "coverage_ratio": frame.coverage_ratio, "cursor_position": frame.cursor_position, "findings": findings,
                    "paused": is_paused(&id),
                });
                if tx
                    .send(Ok(Event::default().event("heatmap").data(data.to_string())))
                    .await
                    .is_err()
                {
                    return;
                }
                sent += 1;
                last = Some((bits, findings));
            }
            tokio::time::sleep(interval).await;
        }
        let _ = tx
            .send(Ok(Event::default()
                .event("end")
                .data(r#"{"reason":"done"}"#)))
            .await;
    });
    let stream = tokio_stream_from(rx);
    Ok(Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response())
}

fn tokio_stream_from<T: Send + 'static>(
    mut rx: tokio::sync::mpsc::Receiver<T>,
) -> impl futures_util::Stream<Item = T> {
    futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx))
}
