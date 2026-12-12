// =============================================================================
// fit_route_http.rs — read-only `GET /v1/nexus/fit` (fit prediction for one listed model)
// =============================================================================
//
// Purpose: the P2P-AI-IDE context ring (HX-13) shows whether a model fits this machine ("fits" / "tight" /
//          "wont-fit"). Until 2026-12-08 that answer existed only in the `nexus-fit` CLI. This route returns the
//          same header-only facts (`fit_facts::model_facts`, equal to the engine's own numbers on 9/9 GGUF files,
//          RTM-2) and a verdict against the RAM available right now.
//
// Request: `GET /v1/nexus/fit?model=NAME[&ctx=N]` — `NAME` is a server model name (a direct-load listing entry or a
//          `.nexus` / `.nxm` file in the models folder); `ctx` 1..=1,048,576, default 4096.
// Response: `{ model, source, basis, facts|null, fit }`; `basis` is `gguf-header`, `safetensors-header` or
//          `nexus-manifest` (resident and KV bytes read from the header, RTM-2) or `file-size` (no header facts: the file or folder size stands in for resident bytes, KV 0).
//
// Opt-in: off unless `NEXUS_FIT_ROUTE=1` (or `true` / `on`); when off the route answers 404 like an unknown route.
//
// Security controls:
//   - CWE-22 / CWE-59: the name is validated and resolved only through the server's own listing
//     (`direct_load::resolve_direct_name`, canonicalised and contained) or `resolve_model_path` (contained in the
//     models folder). No path from the request is ever opened.
//   - CWE-200: the response carries no paths; facts name the file by its base name only (the listed name).
//   - CWE-20 / CWE-400: `ctx` range-checked; the header reader is bounded and byte-budgeted; the parse runs on a
//     blocking thread so it cannot stall the async runtime.
//   - Read-only: nothing is loaded, written or cached; the route sits behind the server's normal auth layer.
// Dependencies: axum, serde (already in the crate). Removal: delete this file, its `pub mod` line and the route.
// =============================================================================

use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;

use crate::fit_facts::{self, RuntimeLayout};
use crate::server::{resolve_model_path, validate_model_name, RuntimeAppState};

/// Largest accepted context length for the KV estimate.
pub const MAX_FIT_CTX: u64 = 1 << 20;
/// Default context length when `ctx` is absent.
pub const DEFAULT_FIT_CTX: u64 = 4096;

static FORCED_ON: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Turns the route on for this process (embedders and tests; same effect as `NEXUS_FIT_ROUTE=1`).
pub fn enable() {
    FORCED_ON.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// True when [`enable`] was called or `NEXUS_FIT_ROUTE` turns the route on.
pub fn enabled() -> bool {
    FORCED_ON.load(std::sync::atomic::Ordering::SeqCst)
        || matches!(
            std::env::var("NEXUS_FIT_ROUTE")
                .ok()
                .as_deref()
                .map(str::trim),
            Some("1") | Some("true") | Some("on")
        )
}

#[derive(Debug, Deserialize)]
pub struct FitQuery {
    model: String,
    #[serde(default)]
    ctx: Option<u64>,
}

fn err(code: StatusCode, msg: &str) -> Response {
    (code, Json(serde_json::json!({ "error": msg }))).into_response()
}

/// Handler for `GET /v1/nexus/fit`.
///
/// # Security
/// See the module header: listed names only, contained paths, no paths in the answer, bounded parse.
pub async fn handle_fit_get(
    State(state): State<Arc<RuntimeAppState>>,
    Query(q): Query<FitQuery>,
) -> Response {
    if !enabled() {
        return StatusCode::NOT_FOUND.into_response();
    }
    // SECURITY: allow-listed name characters and length (CWE-20, CWE-22).
    let Ok(name) = validate_model_name(&q.model) else {
        return err(StatusCode::BAD_REQUEST, "invalid model name");
    };
    let ctx = q.ctx.unwrap_or(DEFAULT_FIT_CTX);
    if ctx == 0 || ctx > MAX_FIT_CTX {
        return err(StatusCode::BAD_REQUEST, "ctx must be 1..=1048576");
    }
    let models_dir = state.models_dir.clone();
    let raw = q.model.trim().to_string();
    let work = tokio::task::spawn_blocking(move || -> Option<serde_json::Value> {
        // Direct-load listing first (GGUF, Ollama, LM Studio, safetensors), then native containers.
        let (source, path, size) = match crate::direct_load::resolve_direct_name(&models_dir, &raw)
        {
            Some(m) => (
                format!("{:?}", m.source).to_ascii_lowercase(),
                m.path,
                m.size_bytes,
            ),
            None => {
                let p = resolve_model_path(&models_dir, &raw).ok()?;
                let size = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                ("native".to_string(), p, size)
            }
        };
        let avail = crate::hardware::HardwareProfile::probe_cached().available_ram_bytes;
        // RTM-2 (2026-12-12): GGUF files, safetensors files/folders and `.nexus` files all get header facts; the
        // path is the server's own contained resolution, never request text (CWE-22).
        let facts = if path.is_file() || path.is_dir() {
            fit_facts::model_facts(&path, RuntimeLayout::Nexus).ok()
        } else {
            None
        };
        let header_basis = fit_facts::facts_basis(&path);
        let (basis, fit, facts_json) = match &facts {
            Some(f) => (
                header_basis,
                fit_facts::verdict(f.resident_bytes, f.kv_bytes_per_token, ctx, avail),
                serde_json::json!({
                    "arch": f.arch,
                    "params": f.params,
                    "resident_bytes": f.resident_bytes,
                    "active_bytes_per_token": f.active_bytes_per_token,
                    "kv_bytes_per_token": f.kv_bytes_per_token,
                    "moe_used_of_total": f.moe.map(|(u, e)| format!("{u}/{e}")),
                }),
            ),
            None => (
                "file-size",
                fit_facts::verdict(size, 0, ctx, avail),
                serde_json::Value::Null,
            ),
        };
        Some(serde_json::json!({
            "model": raw,
            "source": source,
            "basis": basis,
            "facts": facts_json,
            "fit": fit,
        }))
    })
    .await;
    match work {
        Ok(Some(v)) => Json(v).into_response(),
        Ok(None) => err(
            StatusCode::NOT_FOUND,
            &format!("model '{name}' is not listed"),
        ),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "fit check failed"),
    }
}
