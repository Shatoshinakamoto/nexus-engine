// =============================================================================
// File: crates/nexus-runtime/src/batch634_routes.rs
// Purpose: Management-token-gated Axum HTTP routes for batch634 + batch635:
//   - POST /v1/nexus/grants/recompute      (Octopus-SI-OS pure narrowing grant)
//   - POST /v1/nexus/model-yaml/validate   (NTI-117 open model.yaml parser)
//   - POST /v1/nexus/prompts/frame         (NTI-111 / NTI-144 prompt framing)
//   - GET  /v1/nexus/storage/audit-policy  (read-only symlink-refusing policy)
//   - POST /v1/nexus/black-hole/self-cost  (Whitepaper v5 stock/flow, MTTDL, I(B,T))
//   - POST /v1/nexus/fair-economics/check  (Whitepaper v6 corridor & HHI)
//   - GET  /v1/nexus/kv-umfs/consent       (atomic bounded consent read)
//   - POST /v1/nexus/kv-umfs/consent       (atomic bounded consent write)
// Security: CWE-20, CWE-22, CWE-59, CWE-306, CWE-400, CWE-918;
//           NIST SP 800-53 AC-3/AC-6/SI-10.
// =============================================================================

//! Management-gated HTTP routes for `batch634` and `batch635`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::black_hole_cost::{
    batch_kv_roofline, estimate_mttdl, estimate_stock_flow, BatchKvIntensityRequest, MttdlRequest,
    SelfCostRequest,
};
use crate::fair_econ::{
    check_economic_corridor, compute_concentration_hhi, compute_unit_cost_per_1m,
    EconomicCorridorRequest, UnitCostRequest,
};
use crate::octopus_grant_audit::{
    recompute_effective_grant, RecomputeGrantRequest, MAX_AUDIT_ENTRIES,
};
use crate::open_model_yaml::{assess_model_yaml, ModelYamlInput};
use crate::prompt_framing::{frame_agent_prompt, PromptFrameRequest};
use crate::server::RuntimeAppState;

/// Hard `16 KiB` body cap for `batch635` JSON endpoints (`CWE-400`).
pub const MAX_BATCH635_BODY_BYTES: usize = 16 * 1024;
/// Fixed consent filename written inside the runtime data dir (no caller path input, `CWE-22`).
pub const KV_UMFS_CONSENT_FILE: &str = "kv-umfs-consent.json";
/// Schema tag for persisted KV/UMFS/Heretic consent files.
pub const KV_UMFS_CONSENT_SCHEMA: &str = "nexus.kv-umfs-consent.v1";

const VALID_DISK_TTLS: &[&str] = &["off", "15m", "1h", "6h", "24h"];
const VALID_DISK_SIZES: &[&str] = &["0", "4g", "11g", "32g", "64g"];
const VALID_LOOP_K_POOLS: &[&str] = &["auto", "1", "2", "3", "4"];

fn parse_bounded_json<T: DeserializeOwned>(body: &Bytes) -> Result<T, Response> {
    if body.len() > MAX_BATCH635_BODY_BYTES {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({
                "ok": false,
                "error": format!("request body exceeds {} B cap", MAX_BATCH635_BODY_BYTES),
            })),
        )
            .into_response());
    }
    serde_json::from_slice::<T>(body).map_err(|err| {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": format!("invalid JSON request: {err}") })),
        )
            .into_response()
    })
}

/// `POST /v1/nexus/grants/recompute`: recomputes effective capability grants deterministically.
pub async fn handle_grants_recompute(Json(body): Json<RecomputeGrantRequest>) -> Response {
    let eff = recompute_effective_grant(&body);
    Json(json!({ "ok": true, "effective_grant": eff })).into_response()
}

/// `POST /v1/nexus/model-yaml/validate`: validates open `model.yaml` without fetching remote hubs.
pub async fn handle_model_yaml_validate(Json(body): Json<ModelYamlInput>) -> Response {
    match assess_model_yaml(&body) {
        Ok(assessment) => Json(json!({ "ok": true, "assessment": assessment })).into_response(),
        Err(err) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "ok": false, "error": err })),
        )
            .into_response(),
    }
}

/// `POST /v1/nexus/prompts/frame`: applies NTI-111 / NTI-144 framing (unless `lcb_verbatim`).
pub async fn handle_prompts_frame(Json(body): Json<PromptFrameRequest>) -> Response {
    match frame_agent_prompt(&body) {
        Ok(framed) => Json(json!({ "ok": true, "framed": framed })).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err })),
        )
            .into_response(),
    }
}

/// `GET /v1/nexus/storage/audit-policy`: reports read-only offline storage audit guardrails.
pub async fn handle_storage_audit_policy() -> Response {
    Json(json!({
        "ok": true,
        "read_only": true,
        "follows_symlinks": false,
        "max_audit_entries": MAX_AUDIT_ENTRIES,
        "byte_encoding": "decimal_string",
    }))
    .into_response()
}

/// Bounded request body for `POST /v1/nexus/black-hole/self-cost`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlackHoleSelfCostBody {
    pub self_cost: SelfCostRequest,
    #[serde(default)]
    pub mttdl: Option<MttdlRequest>,
    #[serde(default)]
    pub batch_kv: Option<BatchKvIntensityRequest>,
}

/// `POST /v1/nexus/black-hole/self-cost`: computes dimensionally sound stock/flow,
/// plus optional `MTTDL` and `I(B, T)` roofline checks (zero network, `<= 16 KiB`).
pub async fn handle_black_hole_self_cost(body: Bytes) -> Response {
    let req: BlackHoleSelfCostBody = match parse_bounded_json(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let budget = match estimate_stock_flow(&req.self_cost) {
        Ok(b) => b,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": err })),
            )
                .into_response()
        }
    };
    let mttdl = match req.mttdl {
        Some(m) => match estimate_mttdl(
            m.data_shards,
            m.parity_shards,
            m.mttf_days,
            m.mttr_days,
            m.num_stripes,
        ) {
            Ok(res) => Some(res),
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": err })),
                )
                    .into_response()
            }
        },
        None => None,
    };
    let roofline = match req.batch_kv {
        Some(b) => match batch_kv_roofline(&b) {
            Ok(res) => Some(res),
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": err })),
                )
                    .into_response()
            }
        },
        None => None,
    };
    Json(json!({
        "ok": true,
        "budget": budget,
        "mttdl": mttdl,
        "roofline": roofline,
    }))
    .into_response()
}

/// Bounded request body for `POST /v1/nexus/fair-economics/check`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FairEconomicsCheckBody {
    #[serde(default)]
    pub unit_cost_usd_per_1m: Option<f64>,
    #[serde(default)]
    pub unit_cost_inputs: Option<UnitCostRequest>,
    pub price_usd_per_1m: f64,
    pub fee_bps: u32,
    pub overage_pct: f64,
    pub always_free_core: bool,
    pub refundable_unused_deposit: bool,
    pub soft_throttle_on_quota: bool,
    #[serde(default)]
    pub operator_shares: Option<Vec<f64>>,
}

/// `POST /v1/nexus/fair-economics/check`: checks Whitepaper v6.0 corridor and optional `HHI`.
pub async fn handle_fair_economics_check(body: Bytes) -> Response {
    let req: FairEconomicsCheckBody = match parse_bounded_json(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let unit_cost = match (req.unit_cost_usd_per_1m, req.unit_cost_inputs.as_ref()) {
        (Some(c), None) => c,
        (None, Some(inputs)) => match compute_unit_cost_per_1m(inputs) {
            Ok(c) => c,
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": err })),
                )
                    .into_response()
            }
        },
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "ok": false,
                    "error": "provide either unit_cost_usd_per_1m or unit_cost_inputs, not both or neither",
                })),
            )
                .into_response()
        }
    };
    let corridor = match check_economic_corridor(&EconomicCorridorRequest {
        unit_cost_usd_per_1m: unit_cost,
        price_usd_per_1m: req.price_usd_per_1m,
        fee_bps: req.fee_bps,
        overage_pct: req.overage_pct,
        always_free_core: req.always_free_core,
        refundable_unused_deposit: req.refundable_unused_deposit,
        soft_throttle_on_quota: req.soft_throttle_on_quota,
    }) {
        Ok(c) => c,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": err })),
            )
                .into_response()
        }
    };
    let concentration = match req.operator_shares.as_deref() {
        Some(shares) => match compute_concentration_hhi(shares) {
            Ok(h) => Some(h),
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": err })),
                )
                    .into_response()
            }
        },
        None => None,
    };
    Json(json!({
        "ok": true,
        "unit_cost_usd_per_1m": unit_cost,
        "corridor": corridor,
        "concentration": concentration,
    }))
    .into_response()
}

fn default_schema() -> String {
    KV_UMFS_CONSENT_SCHEMA.to_string()
}

fn default_disk_ttl() -> String {
    "off".to_string()
}

fn default_disk_size() -> String {
    "0".to_string()
}

fn default_loop_k_pool() -> String {
    "auto".to_string()
}

fn default_true() -> bool {
    true
}

/// Persisted consent state matching `KvUmfsConsentCard.tsx` (`default_enabled: false`, `Always-Free Core` unpaywalled).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KvUmfsConsent {
    #[serde(default = "default_schema")]
    pub schema: String,
    #[serde(default)]
    pub default_enabled: bool,
    #[serde(default = "default_disk_ttl")]
    pub disk_ttl: String,
    #[serde(default = "default_disk_size")]
    pub disk_size: String,
    #[serde(default = "default_loop_k_pool")]
    pub loop_k_pool: String,
    #[serde(default = "default_true")]
    pub require_umfs_v1: bool,
    #[serde(default)]
    pub heretic_cli_opt_in: bool,
    #[serde(default = "default_true")]
    pub always_free_core: bool,
}

impl Default for KvUmfsConsent {
    fn default() -> Self {
        Self {
            schema: KV_UMFS_CONSENT_SCHEMA.to_string(),
            default_enabled: false,
            disk_ttl: "off".to_string(),
            disk_size: "0".to_string(),
            loop_k_pool: "auto".to_string(),
            require_umfs_v1: true,
            heretic_cli_opt_in: false,
            always_free_core: true,
        }
    }
}

/// Validates consent invariants before persisting or returning loaded records (`CWE-20`).
pub fn validate_kv_umfs_consent(consent: &KvUmfsConsent) -> Result<(), String> {
    if consent.schema != KV_UMFS_CONSENT_SCHEMA {
        return Err(format!("schema must be {KV_UMFS_CONSENT_SCHEMA}"));
    }
    if consent.default_enabled {
        return Err("default_enabled must remain false (opt-in only)".into());
    }
    if !consent.always_free_core {
        return Err("always_free_core cannot be disabled".into());
    }
    if !VALID_DISK_TTLS.contains(&consent.disk_ttl.as_str()) {
        return Err("invalid disk_ttl selection".into());
    }
    if !VALID_DISK_SIZES.contains(&consent.disk_size.as_str()) {
        return Err("invalid disk_size selection".into());
    }
    if !VALID_LOOP_K_POOLS.contains(&consent.loop_k_pool.as_str()) {
        return Err("invalid loop_k_pool selection".into());
    }
    Ok(())
}

fn check_safe_data_dir(dir: &Path) -> Result<PathBuf, String> {
    if dir.as_os_str().is_empty() {
        return Err("data directory is empty".into());
    }
    // SECURITY: refuse parent traversal segments (`CWE-22`).
    if dir.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("data directory must not contain '..' segments".into());
    }
    if let Ok(meta) = fs::symlink_metadata(dir) {
        // SECURITY: refuse symlink data directories (`CWE-59`).
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err("data directory must be a real non-symlink directory".into());
        }
    }
    Ok(dir.join(KV_UMFS_CONSENT_FILE))
}

/// Loads `kv-umfs-consent.json` from `dir` without following symlinks (`CWE-22`, `CWE-59`, `CWE-400`).
pub fn load_kv_umfs_consent(dir: &Path) -> Result<(KvUmfsConsent, bool), String> {
    let path = check_safe_data_dir(dir)?;
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok((KvUmfsConsent::default(), false));
        }
        Err(err) => return Err(format!("stat consent file: {err}")),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("consent target is not a regular non-symlink file".into());
    }
    if meta.len() > MAX_BATCH635_BODY_BYTES as u64 {
        return Err("consent file exceeds 16 KiB cap".into());
    }
    let bytes = fs::read(&path).map_err(|err| format!("read consent file: {err}"))?;
    if bytes.len() > MAX_BATCH635_BODY_BYTES {
        return Err("consent file exceeds 16 KiB cap".into());
    }
    let consent: KvUmfsConsent =
        serde_json::from_slice(&bytes).map_err(|err| format!("decode consent file: {err}"))?;
    validate_kv_umfs_consent(&consent)?;
    Ok((consent, true))
}

/// Atomically persists `kv-umfs-consent.json` inside `dir` with symlink refusal (`CWE-22`, `CWE-59`).
pub fn save_kv_umfs_consent(dir: &Path, consent: &KvUmfsConsent) -> Result<(), String> {
    validate_kv_umfs_consent(consent)?;
    let path = check_safe_data_dir(dir)?;
    fs::create_dir_all(dir).map_err(|err| format!("create data dir: {err}"))?;
    // Re-verify directory immediately after create_dir_all.
    let dir_meta = fs::symlink_metadata(dir).map_err(|err| format!("stat data dir: {err}"))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err("data directory must be a real non-symlink directory".into());
    }
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err("consent target is not a regular non-symlink file".into());
        }
    }
    let encoded =
        serde_json::to_vec_pretty(consent).map_err(|err| format!("encode consent file: {err}"))?;
    if encoded.len() > MAX_BATCH635_BODY_BYTES {
        return Err("consent file exceeds 16 KiB cap".into());
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = dir.join(format!(
        ".{KV_UMFS_CONSENT_FILE}.tmp.{}.{nanos}",
        std::process::id()
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|err| format!("create consent temp file: {err}"))?;
    let write_res = (|| {
        file.write_all(&encoded)
            .map_err(|err| format!("write consent temp file: {err}"))?;
        file.sync_all()
            .map_err(|err| format!("sync consent temp file: {err}"))?;
        Ok::<(), String>(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, &path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("rename consent temp file: {err}"));
    }
    Ok(())
}

fn consent_data_dir(state: &RuntimeAppState) -> Option<&Path> {
    state.state_file.as_deref().and_then(|p| p.parent())
}

/// `GET /v1/nexus/kv-umfs/consent`: returns persisted KV/UMFS/Heretic consent (or defaults).
pub async fn handle_kv_umfs_consent_get(State(state): State<Arc<RuntimeAppState>>) -> Response {
    let Some(dir) = consent_data_dir(&state) else {
        return Json(json!({
            "ok": true,
            "persisted": false,
            "consent": KvUmfsConsent::default(),
        }))
        .into_response();
    };
    match load_kv_umfs_consent(dir) {
        Ok((consent, persisted)) => Json(json!({
            "ok": true,
            "persisted": persisted,
            "consent": consent,
        }))
        .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": err })),
        )
            .into_response(),
    }
}

/// `POST /v1/nexus/kv-umfs/consent`: validates and atomically persists consent (`<= 16 KiB`).
pub async fn handle_kv_umfs_consent_post(
    State(state): State<Arc<RuntimeAppState>>,
    body: Bytes,
) -> Response {
    let consent: KvUmfsConsent = match parse_bounded_json(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if let Err(err) = validate_kv_umfs_consent(&consent) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err })),
        )
            .into_response();
    }
    let Some(dir) = consent_data_dir(&state) else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "ok": false,
                "error": "runtime data directory not configured (state_file unset)",
            })),
        )
            .into_response();
    };
    match save_kv_umfs_consent(dir, &consent) {
        Ok(()) => Json(json!({
            "ok": true,
            "persisted": true,
            "consent": consent,
        }))
        .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": err })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::build_router_with_limit;
    use axum::body::Body;
    use axum::http::{header, Method, Request};
    use tower::ServiceExt;

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "nexus_batch635_{tag}_{}_{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn test_state_with_token(dir: &Path, token: &str) -> Arc<RuntimeAppState> {
        let mut state = RuntimeAppState::with_persistence(
            dir,
            Some(1024),
            Some(dir.join("runtime-state.json")),
        );
        state.management_token = Some(token.to_string());
        Arc::new(state)
    }

    #[tokio::test]
    async fn batch634_route_handlers_behave_expectedly() {
        assert_eq!(handle_storage_audit_policy().await.status(), StatusCode::OK);
        assert_eq!(
            handle_model_yaml_validate(Json(ModelYamlInput {
                id: "bad".into(),
                source_url: "http://insecure.example/m".into(),
                license_spdx: None,
                context_length: None,
                temperature: None,
                top_p: None,
            }))
            .await
            .status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }

    #[tokio::test]
    async fn batch635_routes_enforce_auth_bounds_and_roundtrip_persistence() {
        let dir = temp_dir("router");
        let token = "test-mgmt-token-batch635";
        let state = test_state_with_token(&dir, token);
        let app = build_router_with_limit(state, 1024 * 1024);

        // 1. Unauthenticated requests rejected with 401 on GET and POST.
        for (method, uri, body) in [
            (Method::GET, "/v1/nexus/kv-umfs/consent", ""),
            (Method::POST, "/v1/nexus/kv-umfs/consent", "{}"),
            (Method::POST, "/v1/nexus/black-hole/self-cost", "{}"),
            (Method::POST, "/v1/nexus/fair-economics/check", "{}"),
        ] {
            let req = Request::builder()
                .method(method)
                .uri(uri)
                .header(header::HOST, "127.0.0.1:11436")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "uri={uri}");
        }

        // 2. Oversized (> 16 KiB) body rejected with 413.
        let big = format!(
            "{{\"pad\":\"{}\"}}",
            "x".repeat(MAX_BATCH635_BODY_BYTES + 16)
        );
        for uri in [
            "/v1/nexus/black-hole/self-cost",
            "/v1/nexus/fair-economics/check",
            "/v1/nexus/kv-umfs/consent",
        ] {
            let req = Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header(header::HOST, "127.0.0.1:11436")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(big.clone()))
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE, "uri={uri}");
        }

        // 3. Invalid JSON / domain inputs rejected with 400.
        let bad_sc = Request::builder()
            .method(Method::POST)
            .uri("/v1/nexus/black-hole/self-cost")
            .header(header::HOST, "127.0.0.1:11436")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"self_cost":{"model_size_gb":-1,"peer_count":10,"data_shards":8,"parity_shards":4,"daily_churn_rate":0.05,"heartbeat_bytes_per_peer_day":100,"ledger_growth_gb_per_peer_day":0.0,"epoch_days":30,"horizon_days":30,"global_index_gb":1.0}}"#,
            ))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(bad_sc).await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );

        let bad_fe = Request::builder()
            .method(Method::POST)
            .uri("/v1/nexus/fair-economics/check")
            .header(header::HOST, "127.0.0.1:11436")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"price_usd_per_1m":0.35,"fee_bps":500,"overage_pct":100,"always_free_core":true,"refundable_unused_deposit":true,"soft_throttle_on_quota":true}"#,
            ))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(bad_fe).await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );

        // 4. Valid black-hole/self-cost & fair-economics/check return 200 OK.
        let ok_sc = Request::builder()
            .method(Method::POST)
            .uri("/v1/nexus/black-hole/self-cost")
            .header(header::HOST, "127.0.0.1:11436")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"self_cost":{"model_size_gb":510,"peer_count":1000,"data_shards":8,"parity_shards":4,"daily_churn_rate":0.05,"repair_batch_t":2,"heartbeat_bytes_per_peer_day":1500,"ledger_growth_gb_per_peer_day":0.0001,"epoch_days":30,"horizon_days":365,"global_index_gb":106},"mttdl":{"data_shards":8,"parity_shards":4,"mttf_days":180,"mttr_days":1,"num_stripes":1000},"batch_kv":{"active_params_b":4.4,"weight_bytes_per_param":0.5,"batch_size":1,"hot_kv_bytes_per_seq_gb":0.052,"peak_tflops":82.6,"mem_bw_gbps":1008}}"#,
            ))
            .unwrap();
        let ok_sc_resp = app.clone().oneshot(ok_sc).await.unwrap();
        assert_eq!(ok_sc_resp.status(), StatusCode::OK);
        let ok_sc_bytes = axum::body::to_bytes(ok_sc_resp.into_body(), 16 * 1024)
            .await
            .unwrap();
        let ok_sc_json: serde_json::Value = serde_json::from_slice(&ok_sc_bytes).unwrap();
        assert_eq!(ok_sc_json["ok"], true);
        assert_eq!(ok_sc_json["budget"]["origin_storage_gb"], 1020.0);
        assert_eq!(ok_sc_json["mttdl"]["verdict"], "pass");
        assert_eq!(ok_sc_json["roofline"]["bound"], "memory_bandwidth");

        let ok_fe = Request::builder()
            .method(Method::POST)
            .uri("/v1/nexus/fair-economics/check")
            .header(header::HOST, "127.0.0.1:11436")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"unit_cost_usd_per_1m":0.25,"price_usd_per_1m":0.35,"fee_bps":500,"overage_pct":100,"always_free_core":true,"refundable_unused_deposit":true,"soft_throttle_on_quota":true,"operator_shares":[10,10,10,10,10,10,10,10,10,10]}"#,
            ))
            .unwrap();
        let ok_fe_resp = app.clone().oneshot(ok_fe).await.unwrap();
        assert_eq!(ok_fe_resp.status(), StatusCode::OK);
        let ok_fe_bytes = axum::body::to_bytes(ok_fe_resp.into_body(), 16 * 1024)
            .await
            .unwrap();
        let ok_fe_json: serde_json::Value = serde_json::from_slice(&ok_fe_bytes).unwrap();
        assert_eq!(ok_fe_json["corridor"]["in_viable_corridor"], true);
        assert_eq!(ok_fe_json["concentration"]["status"], "competitive");

        // 5. Consent defaults to off & Always-Free Core, refuses disabling Always-Free Core or default_enabled=true, and roundtrips atomically.
        let get_default = Request::builder()
            .method(Method::GET)
            .uri("/v1/nexus/kv-umfs/consent")
            .header(header::HOST, "127.0.0.1:11436")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let gd_resp = app.clone().oneshot(get_default).await.unwrap();
        assert_eq!(gd_resp.status(), StatusCode::OK);
        let gd_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(gd_resp.into_body(), 16 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(gd_json["persisted"], false);
        assert_eq!(gd_json["consent"]["default_enabled"], false);
        assert_eq!(gd_json["consent"]["always_free_core"], true);
        assert_eq!(gd_json["consent"]["heretic_cli_opt_in"], false);

        for bad_consent in [
            r#"{"always_free_core":false}"#,
            r#"{"default_enabled":true}"#,
            r#"{"disk_ttl":"99y"}"#,
            r#"{"unknown_field":1}"#,
        ] {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/v1/nexus/kv-umfs/consent")
                .header(header::HOST, "127.0.0.1:11436")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(bad_consent))
                .unwrap();
            assert_eq!(
                app.clone().oneshot(req).await.unwrap().status(),
                StatusCode::BAD_REQUEST,
                "bad_consent={bad_consent}"
            );
        }

        let post_ok = Request::builder()
            .method(Method::POST)
            .uri("/v1/nexus/kv-umfs/consent")
            .header(header::HOST, "127.0.0.1:11436")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"disk_ttl":"1h","disk_size":"11g","loop_k_pool":"2","require_umfs_v1":true,"heretic_cli_opt_in":false,"always_free_core":true}"#,
            ))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(post_ok).await.unwrap().status(),
            StatusCode::OK
        );

        let get_saved = Request::builder()
            .method(Method::GET)
            .uri("/v1/nexus/kv-umfs/consent")
            .header(header::HOST, "127.0.0.1:11436")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let gs_resp = app.clone().oneshot(get_saved).await.unwrap();
        assert_eq!(gs_resp.status(), StatusCode::OK);
        let gs_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(gs_resp.into_body(), 16 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(gs_json["persisted"], true);
        assert_eq!(gs_json["consent"]["disk_ttl"], "1h");
        assert_eq!(gs_json["consent"]["disk_size"], "11g");
        assert_eq!(gs_json["consent"]["loop_k_pool"], "2");
        assert_eq!(gs_json["consent"]["default_enabled"], false);
        assert_eq!(gs_json["consent"]["always_free_core"], true);

        // Traversal guard check.
        assert!(load_kv_umfs_consent(Path::new("../escape")).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn consent_persistence_rejects_oversize_and_bad_schema() {
        let dir = temp_dir("consent_fs");
        let path = dir.join(KV_UMFS_CONSENT_FILE);
        fs::write(&path, "x".repeat(MAX_BATCH635_BODY_BYTES + 1)).unwrap();
        assert!(load_kv_umfs_consent(&dir).is_err());

        fs::write(&path, r#"{"schema":"wrong.v0"}"#).unwrap();
        assert!(load_kv_umfs_consent(&dir).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
