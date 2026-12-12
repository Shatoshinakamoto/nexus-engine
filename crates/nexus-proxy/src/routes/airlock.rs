// =============================================================================
// File: crates/nexus-proxy/src/routes/airlock.rs
// Purpose: Direct Data Airlock ingestion endpoint (Track 1 - Feature F-05).
// Security Controls:
//   - CWE-400: Lossless offloading of heavy payloads > 250 tokens to SQLite.
//   - FIPS 180-4: SHA-256 deterministic artifact hashing.
// =============================================================================

use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use axum::Json;
use nexus_airlock::{AirlockError, AirlockOutcome};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::cache::{canonicalize_json_str, now_epoch_ms};
use crate::error::ProxyError;
use crate::server::AppState;

#[derive(Debug, Default, Deserialize)]
pub struct ArtifactsListQuery {
    pub limit: Option<usize>,
}

/// Request payload for `POST /nexus/airlock/query`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AirlockQueryRequest {
    pub artifact_id: String,
    pub query: String,
}

/// Request payload for `POST /nexus/airlock/ingest`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AirlockIngestRequest {
    pub tool_name: String,
    pub payload: String,
    pub args: Option<Value>,
    pub args_json: Option<String>,
    pub ttl: Option<i64>,
}

/// `POST /nexus/airlock/ingest` handler.
pub async fn airlock_ingest_handler(
    State(state): State<AppState>,
    Json(req): Json<AirlockIngestRequest>,
) -> Result<impl IntoResponse, ProxyError> {
    if req.tool_name.trim().is_empty() {
        return Err(ProxyError::BadRequest("Missing tool_name".to_string()));
    }

    let args_str = if let Some(ref json_str) = req.args_json {
        json_str.clone()
    } else if let Some(ref args_val) = req.args {
        canonicalize_json_str(&args_val.to_string())
    } else {
        "{}".to_string()
    };

    let tuning = state.current_tuning().await;
    let dynamic_airlock = nexus_airlock::Airlock::with_threshold(tuning.airlock_threshold);
    let outcome = dynamic_airlock
        .intercept(
            &req.tool_name,
            &args_str,
            req.payload.as_bytes(),
            req.ttl,
            &state.store,
        )
        .map_err(|_| ProxyError::Internal("Airlock archival failed".to_string()))?;

    let resp = match outcome {
        AirlockOutcome::PassThrough { text, token_count } => json!({
            "outcome": "PassThrough",
            "intercepted": false,
            "artifact_id": Value::Null,
            "text": text,
            "payload": text,
            "summary": text,
            "token_count": token_count,
        }),
        AirlockOutcome::Intercepted {
            artifact_id,
            concept_map,
            structure_map,
            byte_size,
            original_tokens,
            compressed_tokens,
        } => json!({
            "outcome": "Intercepted",
            "intercepted": true,
            "artifact_id": artifact_id,
            "concept_map": concept_map,
            "summary": concept_map,
            "structure_map": structure_map,
            "byte_size": byte_size,
            "original_tokens": original_tokens,
            "compressed_tokens": compressed_tokens,
        }),
    };
    // Live event: the artifact id only; this route has no session, so the event's session is empty.
    if let Some(id) = resp.get("artifact_id").and_then(Value::as_str) {
        crate::events::airlock_captured("", "ingest", id);
    }

    Ok(Json(resp))
}

/// `GET /nexus/artifacts` handler returning lightweight metadata rows without raw BLOBs (`CWE-400`).
pub async fn artifacts_list_handler(
    State(state): State<AppState>,
    Query(query): Query<ArtifactsListQuery>,
) -> Result<impl IntoResponse, ProxyError> {
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let artifacts = state.store.list_artifacts_metadata(limit)?;
    Ok(Json(json!({
        "count": artifacts.len(),
        "artifacts": artifacts,
    })))
}

/// `POST /nexus/airlock/query` handler executing bounded structural slices (`lines:`, `jsonpath:`, `section:`, `regex:`).
pub async fn airlock_query_handler(
    State(state): State<AppState>,
    Json(req): Json<AirlockQueryRequest>,
) -> Result<impl IntoResponse, ProxyError> {
    let now_ms = now_epoch_ms();
    let res = state
        .airlock
        .query(&state.store, &req.artifact_id, &req.query, now_ms)
        .map_err(|err| match err {
            AirlockError::NotFound(msg) => ProxyError::NotFound(msg),
            AirlockError::Expired(msg) | AirlockError::InvalidQuery(msg) => {
                ProxyError::BadRequest(msg)
            }
            AirlockError::Store(e) => ProxyError::Store(e),
        })?;
    Ok(Json(res))
}

/// Query string for `GET /v1/nexus/artifacts/{id}/slice?q=<query>` (fourth mode `CAP-541`).
#[derive(Debug, Deserialize)]
pub struct ArtifactSliceQuery {
    /// One structural query: `lines:`, `head:`, `tail:`, `bbox:`, `jsonpath:`, `section:`,
    /// `regex:`, `bytes:` or `<COPY_SPAN start end>`.
    pub q: String,
}

/// `GET /v1/nexus/artifacts/{id}/slice` (also `/nexus/artifacts/{id}/slice`): resolves one
/// structural slice or byte pointer against an archived Airlock artifact without re-running the
/// tool (fourth mode `CAP-541`). Same engine, bounds and error mapping as
/// `POST /nexus/airlock/query`.
///
/// # Security
/// The id and query are untrusted: the query length is capped at 2 KiB before parsing
/// (`CWE-400`) and every mode is bounds-checked in `nexus_airlock` (`CWE-20`, `CWE-125`,
/// `CWE-1333`). Errors carry no internals.
pub async fn artifact_slice_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(query): Query<ArtifactSliceQuery>,
) -> Result<impl IntoResponse, ProxyError> {
    // SECURITY: bound untrusted input sizes before any work (CWE-400).
    if id.len() > 128 || query.q.len() > 2048 {
        return Err(ProxyError::BadRequest(
            "artifact id or query too long".to_string(),
        ));
    }
    let now_ms = now_epoch_ms();
    let res = state
        .airlock
        .query(&state.store, &id, &query.q, now_ms)
        .map_err(|err| match err {
            AirlockError::NotFound(msg) => ProxyError::NotFound(msg),
            AirlockError::Expired(msg) | AirlockError::InvalidQuery(msg) => {
                ProxyError::BadRequest(msg)
            }
            AirlockError::Store(e) => ProxyError::Store(e),
        })?;
    Ok(Json(res))
}

/// `GET /v1/nexus/artifacts/{id}/exists` (Domain XIV grid): zero-BLOB existence check of an archived artifact
/// (live and not expired); never reads or returns the payload.
///
/// # Security
/// The id is bounded (CWE-400); only a boolean and the id leave the store; no internals in errors.
pub async fn artifact_exists_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ProxyError> {
    if id.is_empty() || id.len() > 128 {
        return Err(ProxyError::BadRequest(
            "artifact id must be 1..=128 bytes".to_string(),
        ));
    }
    let exists = state
        .store
        .artifact_exists(&id, now_epoch_ms())
        .map_err(ProxyError::Store)?;
    Ok(Json(
        serde_json::json!({"artifact_id": id, "exists": exists}),
    ))
}

/// Largest body `POST /v1/nexus/airlock/ingest` accepts (16 MiB, CWE-400).
pub const RAW_INGEST_MAX_BYTES: usize = 16 * 1024 * 1024;

/// Query string for `POST /v1/nexus/airlock/ingest` (fourth mode `CAP-556`).
#[derive(Debug, Default, Deserialize)]
pub struct RawIngestQuery {
    /// Label stored as the artifact's tool name (default `ingest`); 1..=64 of `[A-Za-z0-9_.:-]`.
    pub source: Option<String>,
    /// Optional time-to-live in milliseconds (1..=31 days).
    pub ttl_ms: Option<i64>,
}

/// `POST /v1/nexus/airlock/ingest`: direct lossless archival of ANY payload (fourth mode
/// `CAP-556`, 2026-12-07).
///
/// The request body is the payload itself, as raw bytes (text, JSON, logs, images, any binary);
/// no JSON wrapper and no base64. Unlike the MCP path, small payloads are archived too (the
/// caller asked for archival), so every successful call returns an `artifact_id` (64-hex
/// SHA-256 based id), the compact concept map, its token count, and structural headers sniffed
/// from the bytes (`mime:...`, `dimensions:WxH`, JSON keys, line counts). The stored bytes are
/// exactly the body (`sha256` in the response is over the body, so a caller can check the copy
/// it reads back through `/v1/nexus/artifacts/{id}/slice?q=bytes:...`).
///
/// Errors: 400 on an empty body, a bad `source` or `ttl_ms`; 413 above 16 MiB (route body
/// limit); 500 with a fixed message if the store write fails.
///
/// Security: body size capped (CWE-400); `source` allow-listed (CWE-20, NIST SI-10); the store
/// write is a parameterized query inside nexus-store (CWE-89); the payload is never echoed back
/// or logged, only ids and sizes (CWE-532); the declared Content-Type is not trusted, the
/// headers come from magic-byte sniffing (CWE-434 spirit).
pub async fn airlock_raw_ingest_handler(
    State(state): State<AppState>,
    Query(q): Query<RawIngestQuery>,
    body: axum::body::Bytes,
) -> Result<impl IntoResponse, ProxyError> {
    use sha2::{Digest, Sha256};

    if body.is_empty() {
        return Err(ProxyError::BadRequest("Empty payload".to_string()));
    }
    let source = q.source.unwrap_or_else(|| "ingest".to_string());
    // SECURITY: allow-list the label stored with the artifact (CWE-20).
    if source.is_empty()
        || source.len() > 64
        || !source
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
    {
        return Err(ProxyError::BadRequest("Invalid source".to_string()));
    }
    if let Some(ttl) = q.ttl_ms {
        if !(1..=31 * 24 * 3600 * 1000).contains(&ttl) {
            return Err(ProxyError::BadRequest("ttl_ms out of range".to_string()));
        }
    }
    let sha256 = hex::encode(Sha256::digest(&body));
    // Threshold 0: every non-empty payload is archived, never passed through.
    let airlock = nexus_airlock::Airlock::with_threshold(0);
    let outcome = airlock
        .intercept(&source, "{}", &body, q.ttl_ms, &state.store)
        .map_err(|_| ProxyError::Internal("Airlock archival failed".to_string()))?;
    let AirlockOutcome::Intercepted {
        artifact_id,
        concept_map,
        structure_map,
        byte_size,
        original_tokens,
        compressed_tokens,
    } = outcome
    else {
        // Unreachable with threshold 0 and a non-empty body; fail closed rather than echo it.
        return Err(ProxyError::Internal("Airlock archival failed".to_string()));
    };
    crate::events::airlock_captured("", "ingest", &artifact_id);
    Ok(Json(json!({
        "artifact_id": artifact_id,
        "sha256": sha256,
        "byte_size": byte_size,
        "kind": structure_map.kind,
        "headers": structure_map.headers,
        "json_keys": structure_map.json_keys,
        "line_count": structure_map.line_count,
        "concept_map": concept_map,
        "concept_map_tokens": compressed_tokens,
        "original_tokens": original_tokens,
        "slice_url": format!("/v1/nexus/artifacts/{artifact_id}/slice"),
    })))
}
