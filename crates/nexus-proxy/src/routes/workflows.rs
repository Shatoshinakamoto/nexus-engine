// =============================================================================
// File: crates/nexus-proxy/src/routes/workflows.rs
// Purpose: Declarative workflow execution, including guarded Gateway dispatch.
// Security: Caller risk/approval fields are ignored; each step uses trusted
//          ToolCard/operator policy and Gateway-backed external calls. A step's
//          `approval_id` is only passed on: the gateway decides whether it fits
//          the call. A step that the gateway holds pauses the run (CWE-862).
// Security references: CWE-862 (missing authorization), CWE-20 (input validation).
// =============================================================================

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use nexus_store::TaskNode;
use serde::Deserialize;
use std::time::{SystemTime, UNIX_EPOCH};

use super::tools::{execute_gateway_tool, is_virtual_tool, APPROVAL_REQUIRED};
use crate::error::ProxyError;
use crate::executor::{execute_tool_pipeline_tuned, ToolExecuteRequest, ToolExecuteResponse};
use crate::server::AppState;
use crate::verifier::{trusted_side_effect_level, trusted_tool_grant};
use crate::workflows::{
    execute_workflow_pipeline_tuned, next_workflow_run_id, WorkflowRequest, WorkflowResponse,
};

/// Checks an operator token without accepting caller-supplied tenant identity as authentication.
fn has_management_token(headers: &HeaderMap, expected: &str) -> bool {
    if expected.is_empty() {
        return false;
    }
    let supplied = extract_token(headers);
    crate::server::token_eq(expected.as_bytes(), supplied.as_bytes())
}

fn extract_token(headers: &HeaderMap) -> &str {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .or_else(|| {
            headers
                .get("x-nexus-management-token")
                .and_then(|value| value.to_str().ok())
        })
        .unwrap_or("")
}

/// WFR-4: Authenticated principal bound to an explicit allow-list of tenants.
/// WFR-4: Authenticated principal bound to an explicit allow-list of tenants (and optional
/// project / policy-snapshot allow-lists), supporting SHA-256 token digests (`token_sha256`),
/// explicit `revoked` flags, and Unix-ms `expires_at_ms` TTLs.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowPrincipal {
    pub principal: String,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub token_sha256: Option<String>,
    pub tenants: Vec<String>,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default)]
    pub expires_at_ms: Option<i64>,
    #[serde(default)]
    pub projects: Vec<String>,
    #[serde(default)]
    pub policy_snapshots: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthSubject {
    Operator,
    Principal(String),
}

/// WFR-4: Authorizes workflow ingress/status/events against `NEXUS_WORKFLOW_PRINCIPALS` (JSON array of
/// `{principal, token, tenants}`) or falls back to `NEXUS_MANAGEMENT_TOKEN` (cluster operator).
/// Malformed `NEXUS_WORKFLOW_PRINCIPALS` fails closed (denies all requests).
pub fn authorize_workflow_tenant(
    headers: &HeaderMap,
    mgmt_token: &str,
    principals_json: Option<&str>,
    requested_tenant: &str,
    requested_owner: Option<&str>,
) -> Result<AuthSubject, StatusCode> {
    if let Some(origin) = headers.get(header::ORIGIN) {
        if !origin
            .to_str()
            .is_ok_and(crate::server::is_allowed_localhost_origin)
        {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    let supplied = extract_token(headers);
    if supplied.is_empty() {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if !mgmt_token.is_empty() && crate::server::token_eq(mgmt_token.as_bytes(), supplied.as_bytes())
    {
        return Ok(AuthSubject::Operator);
    }
    if let Some(raw) = principals_json {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let Ok(principals) = serde_json::from_str::<Vec<WorkflowPrincipal>>(trimmed) else {
                return Err(StatusCode::UNAUTHORIZED);
            };
            // Constant-time scan: evaluate every entry without early return on token mismatch.
            let mut matched: Option<&WorkflowPrincipal> = None;
            for p in &principals {
                if !p.token.is_empty()
                    && crate::server::token_eq(p.token.as_bytes(), supplied.as_bytes())
                {
                    matched = Some(p);
                }
            }
            if let Some(p) = matched {
                if !p.tenants.iter().any(|t| t == requested_tenant) {
                    return Err(StatusCode::FORBIDDEN);
                }
                if let Some(owner) = requested_owner {
                    if owner != p.principal {
                        return Err(StatusCode::FORBIDDEN);
                    }
                }
                return Ok(AuthSubject::Principal(p.principal.clone()));
            }
        }
    }
    Err(StatusCode::UNAUTHORIZED)
}

fn operator_auth_error(headers: &HeaderMap, expected: &str) -> Option<StatusCode> {
    if !has_management_token(headers, expected) {
        return Some(StatusCode::UNAUTHORIZED);
    }
    if let Some(origin) = headers.get(header::ORIGIN) {
        if !origin
            .to_str()
            .is_ok_and(crate::server::is_allowed_localhost_origin)
        {
            return Some(StatusCode::FORBIDDEN);
        }
    }
    None
}

fn operator_auth_failure(status: StatusCode) -> Response {
    let message = if status == StatusCode::FORBIDDEN {
        "cross-origin workflow ingress refused"
    } else {
        "management token required"
    };
    (status, Json(serde_json::json!({"error": message}))).into_response()
}

#[derive(Debug, Deserialize)]
pub struct WorkflowTenantQuery {
    tenant_id: String,
}

#[derive(Debug, Deserialize)]
pub struct WorkflowEventsQuery {
    tenant_id: String,
    after_sequence: Option<i64>,
    limit: Option<usize>,
}

/// `POST /v1/nexus/workflows`: validates and durably queues a workflow-v1 contract.
///
/// This is an operator-only ingress endpoint, not a worker dispatch endpoint. The cluster-wide
/// management token is required and must not be exposed to untrusted clients. Tenant/owner fields
/// are operator-selected until a first-class authenticated tenant principal mapper is available.
/// The transaction stores the immutable contract, DAG, and initial `job.queued` event together.
pub async fn workflow_contract_submit_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let expected = std::env::var("NEXUS_MANAGEMENT_TOKEN").unwrap_or_default();
    let principals = std::env::var("NEXUS_WORKFLOW_PRINCIPALS").ok();
    // Pre-check token/origin/revocation/expiry before reading body; tenant/owner/project/policy binding is checked after parsing.
    if authorize_workflow_scope_extended(
        &headers,
        &expected,
        principals.as_deref(),
        "",
        None,
        None,
        None,
    ) == Err(StatusCode::UNAUTHORIZED)
    {
        return operator_auth_failure(StatusCode::UNAUTHORIZED);
    }
    if let Some(origin) = headers.get(header::ORIGIN) {
        if !origin
            .to_str()
            .is_ok_and(crate::server::is_allowed_localhost_origin)
        {
            return operator_auth_failure(StatusCode::FORBIDDEN);
        }
    }
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if !content_type
        .split(';')
        .next()
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"))
    {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Json(serde_json::json!({"error": "application/json required"})),
        )
            .into_response();
    }
    let raw = match std::str::from_utf8(&body) {
        Ok(raw) => raw,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "workflow contract must be UTF-8 JSON"})),
            )
                .into_response();
        }
    };
    let job = match crate::workflow_contract::parse_job_strict(raw) {
        Ok(job) => job,
        Err(error) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": error})),
            )
                .into_response();
        }
    };
    if let Err(error) = crate::workflow_contract::validate_job(&job) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": error})),
        )
            .into_response();
    }
    if let Err(status) = authorize_workflow_scope_extended(
        &headers,
        &expected,
        principals.as_deref(),
        &job.tenant_id,
        Some(&job.owner_id),
        Some(&job.project_id),
        Some(&job.policy_snapshot_id),
    ) {
        return operator_auth_failure(status);
    }
    if state
        .store
        .count_active_tenant_runs(&job.tenant_id)
        .unwrap_or(0)
        >= nexus_store::workflow::MAX_ACTIVE_RUNS_PER_TENANT
    {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({"error": "tenant active workflow quota exceeded"})),
        )
            .into_response();
    }
    match state
        .store
        .get_workflow_run_version(&job.tenant_id, &job.job_id)
    {
        Ok(Some(_)) => {
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({"error": "workflow job_id already exists"})),
            )
                .into_response();
        }
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "workflow store unavailable"})),
            )
                .into_response();
        }
        Ok(None) => {}
    }
    let now_ms = match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(value) => match i64::try_from(value.as_millis()) {
            Ok(value) => value,
            Err(_) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({"error": "system clock outside supported range"})),
                )
                    .into_response();
            }
        },
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "system clock unavailable"})),
            )
                .into_response();
        }
    };
    let task_count = job.tasks.len();
    let job_id = job.job_id.clone();
    let tenant_id = job.tenant_id.clone();
    if let Err(error) = crate::workflow_contract::persist_validated_job(&job, &state.store, now_ms)
    {
        let (status, message) = match error {
            crate::workflow_contract::WorkflowPersistError::Conflict => {
                (StatusCode::CONFLICT, "workflow job_id already exists")
            }
            crate::workflow_contract::WorkflowPersistError::Validation(_) => (
                StatusCode::BAD_REQUEST,
                "workflow contract validation failed",
            ),
            crate::workflow_contract::WorkflowPersistError::Storage => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "workflow persistence failed",
            ),
        };
        return (status, Json(serde_json::json!({"error": message}))).into_response();
    }
    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "job_id": job_id,
            "tenant_id": tenant_id,
            "status": "queued",
            "event_sequence": 1,
            "task_count": task_count,
            "execution": "persisted_only"
        })),
    )
        .into_response()
}

/// `GET /v1/nexus/workflows/:job_id`: operator-only durable run status.
pub async fn workflow_status_handler(
    State(state): State<AppState>,
    Path(job_id): Path<String>,
    Query(query): Query<WorkflowTenantQuery>,
    headers: HeaderMap,
) -> Response {
    let expected = std::env::var("NEXUS_MANAGEMENT_TOKEN").unwrap_or_default();
    let principals = std::env::var("NEXUS_WORKFLOW_PRINCIPALS").ok();
    if query.tenant_id.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "tenant_id is required"})),
        )
            .into_response();
    }
    if let Err(status) = authorize_workflow_scope_extended(
        &headers,
        &expected,
        principals.as_deref(),
        &query.tenant_id,
        None,
        None,
        None,
    ) {
        return operator_auth_failure(status);
    }
    match state
        .store
        .get_workflow_run_version(&query.tenant_id, &job_id)
    {
        Ok(Some(run)) => Json(serde_json::json!({
            "job_id": job_id,
            "tenant_id": query.tenant_id,
            "status": run.status,
            "version": run.version
        }))
        .into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "workflow job not found"})),
        )
            .into_response(),
        Err(_) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid workflow identity"})),
        )
            .into_response(),
    }
}

/// `GET /v1/nexus/workflows/:job_id/events`: bounded replay after a sequence cursor.
pub async fn workflow_events_handler(
    State(state): State<AppState>,
    Path(job_id): Path<String>,
    Query(query): Query<WorkflowEventsQuery>,
    headers: HeaderMap,
) -> Response {
    let expected = std::env::var("NEXUS_MANAGEMENT_TOKEN").unwrap_or_default();
    let principals = std::env::var("NEXUS_WORKFLOW_PRINCIPALS").ok();
    if query.tenant_id.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "tenant_id is required"})),
        )
            .into_response();
    }
    if let Err(status) = authorize_workflow_scope_extended(
        &headers,
        &expected,
        principals.as_deref(),
        &query.tenant_id,
        None,
        None,
        None,
    ) {
        return operator_auth_failure(status);
    }
    let after_sequence = query.after_sequence.unwrap_or(0);
    let limit = query.limit.unwrap_or(100);
    match state
        .store
        .list_workflow_events(&query.tenant_id, &job_id, after_sequence, limit)
    {
        Ok(events) => {
            let next_after_sequence = events
                .last()
                .map(|event| event.sequence)
                .unwrap_or(after_sequence);
            Json(serde_json::json!({
                "job_id": job_id,
                "tenant_id": query.tenant_id,
                "events": events,
                "next_after_sequence": next_after_sequence
            }))
            .into_response()
        }
        Err(_) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid workflow event replay request"})),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct WorkflowClaimRequest {
    tenant_id: String,
    attempt_id: String,
    worker_id: String,
    lease_id: String,
    lease_ttl_ms: Option<i64>,
    event_id: String,
}

#[derive(Debug, Deserialize)]
pub struct WorkflowRenewRequest {
    tenant_id: String,
    attempt_id: String,
    worker_id: String,
    lease_id: String,
    lease_ttl_ms: Option<i64>,
    event_id: String,
}

#[derive(Debug, Deserialize)]
pub struct WorkflowCompleteRequest {
    tenant_id: String,
    attempt_id: String,
    worker_id: String,
    lease_id: String,
    succeeded: bool,
    error_code: Option<String>,
    event_id: String,
}

fn current_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// WFR-6: `POST /v1/nexus/workflows/:job_id/tasks/:task_id/claim`.
pub async fn workflow_task_claim_handler(
    State(state): State<AppState>,
    Path((job_id, task_id)): Path<(String, String)>,
    headers: HeaderMap,
    Json(req): Json<WorkflowClaimRequest>,
) -> Response {
    if let Err(r) = authorize_job_route(&headers, &state.store, &job_id, Some(&req.tenant_id)) {
        return r;
    }
    let now_ms = current_epoch_ms();
    let ttl_ms = req.lease_ttl_ms.unwrap_or(60_000).clamp(1_000, 3_600_000);
    match state.store.claim_workflow_task(
        &req.tenant_id,
        &job_id,
        &task_id,
        &req.attempt_id,
        &req.worker_id,
        &req.lease_id,
        now_ms,
        now_ms.saturating_add(ttl_ms),
        &req.event_id,
    ) {
        Ok(Some(att)) => Json(serde_json::json!({
            "job_id": att.job_id,
            "task_id": att.task_id,
            "attempt_id": att.attempt_id,
            "worker_id": att.worker_id,
            "lease_id": att.lease_id,
            "lease_expires_at_ms": att.lease_expires_at_ms,
            "status": att.status,
        }))
        .into_response(),
        Ok(None) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "task not ready or not owned by tenant"})),
        )
            .into_response(),
        Err(_) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid workflow claim request"})),
        )
            .into_response(),
    }
}

/// WFR-6: `POST /v1/nexus/workflows/:job_id/tasks/:task_id/renew`.
pub async fn workflow_lease_renew_handler(
    State(state): State<AppState>,
    Path((job_id, task_id)): Path<(String, String)>,
    headers: HeaderMap,
    Json(req): Json<WorkflowRenewRequest>,
) -> Response {
    if let Err(r) = authorize_job_route(&headers, &state.store, &job_id, Some(&req.tenant_id)) {
        return r;
    }
    let now_ms = current_epoch_ms();
    let ttl_ms = req.lease_ttl_ms.unwrap_or(60_000).clamp(1_000, 3_600_000);
    let new_exp = now_ms.saturating_add(ttl_ms);
    match state.store.renew_workflow_lease(
        &req.tenant_id,
        &job_id,
        &task_id,
        &req.attempt_id,
        &req.worker_id,
        &req.lease_id,
        now_ms,
        new_exp,
        &req.event_id,
    ) {
        Ok(true) => Json(serde_json::json!({
            "renewed": true,
            "lease_expires_at_ms": new_exp,
        }))
        .into_response(),
        Ok(false) => (
            StatusCode::CONFLICT,
            Json(
                serde_json::json!({"error": "lease expired, unknown, or owned by another worker"}),
            ),
        )
            .into_response(),
        Err(_) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid workflow lease renewal request"})),
        )
            .into_response(),
    }
}

/// WFR-6: `POST /v1/nexus/workflows/:job_id/tasks/:task_id/complete`.
pub async fn workflow_attempt_complete_handler(
    State(state): State<AppState>,
    Path((job_id, task_id)): Path<(String, String)>,
    headers: HeaderMap,
    Json(req): Json<WorkflowCompleteRequest>,
) -> Response {
    if let Err(r) = authorize_job_route(&headers, &state.store, &job_id, Some(&req.tenant_id)) {
        return r;
    }
    let now_ms = current_epoch_ms();
    match state.store.complete_workflow_attempt(
        &req.tenant_id,
        &job_id,
        &task_id,
        &req.attempt_id,
        &req.worker_id,
        &req.lease_id,
        req.succeeded,
        req.error_code.as_deref(),
        now_ms,
        &req.event_id,
    ) {
        Ok(true) => Json(serde_json::json!({
            "completed": true,
            "succeeded": req.succeeded,
        }))
        .into_response(),
        Ok(false) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "attempt not active or lease mismatch"})),
        )
            .into_response(),
        Err(_) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid workflow attempt completion request"})),
        )
            .into_response(),
    }
}

/// WFR-6: `POST /v1/nexus/workflows/leases/expire`.
pub async fn workflow_leases_expire_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let expected = std::env::var("NEXUS_MANAGEMENT_TOKEN").unwrap_or_default();
    if let Some(status) = operator_auth_error(&headers, &expected) {
        return operator_auth_failure(status);
    }
    let now_ms = current_epoch_ms();
    match state.store.expire_stale_workflow_leases(now_ms) {
        Ok(expired_count) => Json(serde_json::json!({
            "expired_count": expired_count,
        }))
        .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "failed to expire workflow leases"})),
        )
            .into_response(),
    }
}

fn current_unix_ms() -> Result<i64, Response> {
    let dur = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "system clock unavailable"})),
        )
            .into_response()
    })?;
    i64::try_from(dur.as_millis()).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "system clock outside supported range"})),
        )
            .into_response()
    })
}

fn workflow_principal_matches(p: &WorkflowPrincipal, supplied: &str, now_ms: i64) -> bool {
    if p.principal.trim().is_empty()
        || p.revoked
        || p.expires_at_ms.is_some_and(|exp| exp <= now_ms)
    {
        return false;
    }
    if let Some(expected_sha) = p.token_sha256.as_deref().map(str::trim) {
        if expected_sha.len() != 64 || !expected_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        use sha2::{Digest, Sha256};
        let actual_sha = hex::encode(Sha256::digest(supplied.as_bytes()));
        return crate::server::token_eq(
            expected_sha.to_ascii_lowercase().as_bytes(),
            actual_sha.as_bytes(),
        );
    }
    !p.token.is_empty() && crate::server::token_eq(p.token.as_bytes(), supplied.as_bytes())
}

/// WFR-4: Authorizes an ingress or job route against SHA-256 or literal principals with revocation,
/// expiry, tenant, owner, project, and policy-snapshot bindings; falls back cleanly to `NEXUS_MANAGEMENT_TOKEN`
/// only when `NEXUS_WORKFLOW_PRINCIPALS` is unset.
pub fn authorize_workflow_scope_extended(
    headers: &HeaderMap,
    management_token: &str,
    principals_json: Option<&str>,
    tenant_id: &str,
    owner_id: Option<&str>,
    project_id: Option<&str>,
    policy_snapshot_id: Option<&str>,
) -> Result<String, StatusCode> {
    if let Some(origin) = headers.get(header::ORIGIN) {
        if !origin
            .to_str()
            .is_ok_and(crate::server::is_allowed_localhost_origin)
        {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0);
    if let Some(raw) = principals_json {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let Ok(principals) = serde_json::from_str::<Vec<WorkflowPrincipal>>(trimmed) else {
                return Err(StatusCode::UNAUTHORIZED);
            };
            let supplied = extract_token(headers);
            if supplied.is_empty() {
                return Err(StatusCode::UNAUTHORIZED);
            }
            let matched = principals
                .iter()
                .find(|p| workflow_principal_matches(p, supplied, now_ms))
                .ok_or(StatusCode::UNAUTHORIZED)?;
            if !tenant_id.is_empty() && !matched.tenants.iter().any(|t| t == tenant_id) {
                return Err(StatusCode::FORBIDDEN);
            }
            if let Some(owner) = owner_id {
                if matched.principal != owner {
                    return Err(StatusCode::FORBIDDEN);
                }
            }
            if let Some(proj) = project_id {
                if !matched.projects.is_empty() && !matched.projects.iter().any(|p| p == proj) {
                    return Err(StatusCode::FORBIDDEN);
                }
            }
            if let Some(pol) = policy_snapshot_id {
                if !matched.policy_snapshots.is_empty()
                    && !matched.policy_snapshots.iter().any(|s| s == pol)
                {
                    return Err(StatusCode::FORBIDDEN);
                }
            }
            return Ok(matched.principal.clone());
        }
    }
    if has_management_token(headers, management_token) {
        Ok("operator:management".into())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

fn authorize_job_route(
    headers: &HeaderMap,
    store: &nexus_store::NexusStore,
    job_id: &str,
    expected_tenant: Option<&str>,
) -> Result<(String, String), Response> {
    let expected = std::env::var("NEXUS_MANAGEMENT_TOKEN").unwrap_or_default();
    let principals = std::env::var("NEXUS_WORKFLOW_PRINCIPALS").ok();
    // Authenticate caller before querying the store so unknown job IDs do not leak as 404 to unauthenticated probes.
    authorize_workflow_scope_extended(
        headers,
        &expected,
        principals.as_deref(),
        expected_tenant.unwrap_or(""),
        None,
        None,
        None,
    )
    .map_err(operator_auth_failure)?;
    let owner_tenant = store
        .get_workflow_run_tenant_for_operator(job_id)
        .map_err(|_| operator_auth_failure(StatusCode::BAD_REQUEST))?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "workflow job not found"})),
            )
                .into_response()
        })?;
    if let Some(req_t) = expected_tenant {
        if req_t != owner_tenant {
            return Err(operator_auth_failure(StatusCode::FORBIDDEN));
        }
    }
    let actor = authorize_workflow_scope_extended(
        headers,
        &expected,
        principals.as_deref(),
        &owner_tenant,
        None,
        None,
        None,
    )
    .map_err(operator_auth_failure)?;
    Ok((owner_tenant, actor))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowCancelRequest {
    pub tenant_id: Option<String>,
    pub event_id: String,
}

/// WFR-6: `POST /v1/nexus/workflows/:job_id/cancel` — atomically cancels a non-terminal workflow.
pub async fn workflow_cancel_handler(
    State(state): State<AppState>,
    Path(job_id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<WorkflowCancelRequest>,
) -> Response {
    let (tenant_id, actor) =
        match authorize_job_route(&headers, &state.store, &job_id, req.tenant_id.as_deref()) {
            Ok(v) => v,
            Err(r) => return r,
        };
    let now_ms = match current_unix_ms() {
        Ok(t) => t,
        Err(r) => return r,
    };
    match state
        .store
        .cancel_workflow_run(&tenant_id, &job_id, &req.event_id, &actor, now_ms)
    {
        Ok(Some(v)) => (
            StatusCode::OK,
            Json(serde_json::json!({"job_id": job_id, "status": v.status, "version": v.version})),
        )
            .into_response(),
        Ok(None) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "workflow already in terminal state"})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowRevokeLeaseRequest {
    pub tenant_id: Option<String>,
    pub attempt_id: String,
    pub event_id: String,
}

/// WFR-5: `POST /v1/nexus/workflows/:job_id/tasks/:task_id/revoke` — explicitly revokes an active lease.
pub async fn workflow_lease_revoke_handler(
    State(state): State<AppState>,
    Path((job_id, task_id)): Path<(String, String)>,
    headers: HeaderMap,
    Json(req): Json<WorkflowRevokeLeaseRequest>,
) -> Response {
    let (tenant_id, actor) =
        match authorize_job_route(&headers, &state.store, &job_id, req.tenant_id.as_deref()) {
            Ok(v) => v,
            Err(r) => return r,
        };
    let now_ms = match current_unix_ms() {
        Ok(t) => t,
        Err(r) => return r,
    };
    match state.store.revoke_workflow_lease(
        &tenant_id,
        &job_id,
        &task_id,
        &req.attempt_id,
        &req.event_id,
        &actor,
        now_ms,
    ) {
        Ok(true) => (
            StatusCode::OK,
            Json(serde_json::json!({"revoked": true, "task_id": task_id})),
        )
            .into_response(),
        Ok(false) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "active lease not found"})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowArtifactUploadRequest {
    pub tenant_id: Option<String>,
    pub artifact_id: String,
    pub produced_by_task_id: String,
    pub filename: String,
    pub payload_hex: String,
    pub sha256_hex: String,
    pub ttl_ms: i64,
    pub event_id: String,
}

/// WFR-7: `POST /v1/nexus/workflows/:job_id/artifacts` — tenant-isolated artifact upload with digest check.
pub async fn workflow_artifact_upload_handler(
    State(state): State<AppState>,
    Path(job_id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<WorkflowArtifactUploadRequest>,
) -> Response {
    let (tenant_id, actor) =
        match authorize_job_route(&headers, &state.store, &job_id, req.tenant_id.as_deref()) {
            Ok(v) => v,
            Err(r) => return r,
        };
    if req.ttl_ms <= 0
        || req.payload_hex.len() > 2 * nexus_store::workflow::MAX_WORKFLOW_ARTIFACT_BYTES
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid artifact ttl or oversized hex payload"})),
        )
            .into_response();
    }
    let Ok(data) = hex::decode(req.payload_hex.trim()) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "payload_hex must be valid hex"})),
        )
            .into_response();
    };
    let now_ms = match current_unix_ms() {
        Ok(t) => t,
        Err(r) => return r,
    };
    let expires_at_ms = now_ms.saturating_add(req.ttl_ms);
    match state.store.put_workflow_artifact(
        &tenant_id,
        &job_id,
        &req.artifact_id,
        &req.produced_by_task_id,
        &req.filename,
        &data,
        &req.sha256_hex,
        expires_at_ms,
        now_ms,
        &req.event_id,
        &actor,
    ) {
        Ok(meta) => (
            StatusCode::CREATED,
            Json(serde_json::json!({"artifact": meta})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

/// WFR-7: `GET /v1/nexus/workflows/:job_id/artifacts/:artifact_id` — tenant-isolated artifact download.
pub async fn workflow_artifact_download_handler(
    State(state): State<AppState>,
    Path((job_id, artifact_id)): Path<(String, String)>,
    headers: HeaderMap,
    Query(q): Query<WorkflowTenantQuery>,
) -> Response {
    let expected_t = (!q.tenant_id.is_empty()).then_some(q.tenant_id.as_str());
    let (tenant_id, _actor) = match authorize_job_route(&headers, &state.store, &job_id, expected_t)
    {
        Ok(v) => v,
        Err(r) => return r,
    };
    let now_ms = match current_unix_ms() {
        Ok(t) => t,
        Err(r) => return r,
    };
    match state
        .store
        .get_workflow_artifact(&tenant_id, &job_id, &artifact_id, now_ms)
    {
        Ok(Some((meta, data))) => (
            StatusCode::OK,
            Json(serde_json::json!({"artifact": meta, "payload_hex": hex::encode(data)})),
        )
            .into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "workflow artifact not found or expired"})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

/// WFR-7: `POST /v1/nexus/workflows/artifacts/purge` — sweeps expired workflow artifacts.
pub async fn workflow_artifacts_purge_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let expected = std::env::var("NEXUS_MANAGEMENT_TOKEN").unwrap_or_default();
    if let Some(status) = operator_auth_error(&headers, &expected) {
        return operator_auth_failure(status);
    }
    let now_ms = match current_unix_ms() {
        Ok(t) => t,
        Err(r) => return r,
    };
    match state.store.purge_expired_workflow_artifacts(now_ms) {
        Ok(purged) => (
            StatusCode::OK,
            Json(serde_json::json!({"purged_count": purged})),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "failed to purge expired workflow artifacts"})),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowApprovalGrantRequest {
    pub tenant_id: Option<String>,
    pub approval_id: String,
    pub operation: String,
    pub args_digest_hex: String,
    pub target: String,
    pub ttl_ms: i64,
    pub event_id: String,
}

/// WFR-9: `POST /v1/nexus/workflows/:job_id/approvals` — records a strictly bound operator approval.
pub async fn workflow_approval_grant_handler(
    State(state): State<AppState>,
    Path(job_id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<WorkflowApprovalGrantRequest>,
) -> Response {
    let (tenant_id, actor) =
        match authorize_job_route(&headers, &state.store, &job_id, req.tenant_id.as_deref()) {
            Ok(v) => v,
            Err(r) => return r,
        };
    if req.ttl_ms <= 0 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "ttl_ms must be positive"})),
        )
            .into_response();
    }
    let now_ms = match current_unix_ms() {
        Ok(t) => t,
        Err(r) => return r,
    };
    let expires_at_ms = now_ms.saturating_add(req.ttl_ms);
    match state.store.record_workflow_approval(
        &tenant_id,
        &job_id,
        &req.approval_id,
        &req.operation,
        &req.args_digest_hex,
        &req.target,
        &actor,
        expires_at_ms,
        now_ms,
        &req.event_id,
    ) {
        Ok(()) => (
            StatusCode::CREATED,
            Json(
                serde_json::json!({"approval_id": req.approval_id, "expires_at_ms": expires_at_ms}),
            ),
        )
            .into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowVerificationRequest {
    pub tenant_id: Option<String>,
    pub verification_id: String,
    pub task_id: Option<String>,
    pub outcome: String,
    pub summary: String,
    pub evidence_sha256: Option<String>,
    pub event_id: String,
}

/// WFR-9: `POST /v1/nexus/workflows/:job_id/verify` — records an independent verification verdict.
pub async fn workflow_verify_handler(
    State(state): State<AppState>,
    Path(job_id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<WorkflowVerificationRequest>,
) -> Response {
    let (tenant_id, actor) =
        match authorize_job_route(&headers, &state.store, &job_id, req.tenant_id.as_deref()) {
            Ok(v) => v,
            Err(r) => return r,
        };
    let now_ms = match current_unix_ms() {
        Ok(t) => t,
        Err(r) => return r,
    };
    match state.store.record_workflow_verification(
        &tenant_id,
        &job_id,
        &req.verification_id,
        req.task_id.as_deref(),
        &req.outcome,
        &req.summary,
        req.evidence_sha256.as_deref(),
        &actor,
        &req.event_id,
        now_ms,
    ) {
        Ok(()) => (
            StatusCode::CREATED,
            Json(
                serde_json::json!({"verification_id": req.verification_id, "outcome": req.outcome}),
            ),
        )
            .into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

/// `POST /nexus/workflows/execute` handler.
pub async fn workflows_execute_handler(
    State(state): State<AppState>,
    Json(req): Json<WorkflowRequest>,
) -> Result<impl IntoResponse, ProxyError> {
    let tuning = state.current_tuning().await;
    let resp = if state.mcp_gateway.is_some() {
        execute_gateway_workflow(req, &state).await
    } else {
        execute_workflow_pipeline_tuned(
            req,
            &state.store,
            &state.airlock,
            &state.cache,
            &state.failure_memory,
            &state.verifier,
            &tuning,
        )
    };
    Ok(Json(resp))
}

async fn execute_gateway_workflow(req: WorkflowRequest, state: &AppState) -> WorkflowResponse {
    let workflow_run_id = next_workflow_run_id();
    let sandboxed = req.sandboxed;
    let mut persistence_warnings: Vec<String> = Vec::new();
    let tuning = state.current_tuning().await;
    let session_id = req.session_id.unwrap_or_else(|| "wf-session".to_string());
    let steps = req.steps;
    let mut results = Vec::with_capacity(steps.len());

    for (idx, step) in steps.iter().enumerate() {
        let tool_name = step.tool_name.trim();
        if step.ambiguous.unwrap_or(false) || step.args.to_string().contains("<AMBIGUOUS>") {
            return WorkflowResponse {
                workflow_run_id,
                status: "paused".to_string(),
                completed_steps: idx,
                paused_at_step: Some(idx),
                results,
                error: Some(format!("Workflow paused on ambiguous step {idx}")),
                persistence_warnings,
                sandboxed,
            };
        }

        let virtual_tool = is_virtual_tool(tool_name);
        let card = if virtual_tool {
            None
        } else {
            state.store.get_tool_card(tool_name).ok().flatten()
        };
        if !virtual_tool
            && !matches!(card.as_ref(), Some(registered) if registered.id.as_str() == tool_name)
        {
            return WorkflowResponse {
                workflow_run_id,
                status: "failed".to_string(),
                completed_steps: idx,
                paused_at_step: Some(idx),
                results,
                error: Some(format!(
                    "Step {idx} is not an exact registered Gateway tool ID"
                )),
                persistence_warnings,
                sandboxed,
            };
        }

        let policy_name = card
            .as_ref()
            .map(|registered| registered.id.as_str())
            .unwrap_or(tool_name);
        let side_effect_level = trusted_side_effect_level(policy_name, &state.store);
        if (!trusted_tool_grant(policy_name, &side_effect_level) || sandboxed)
            && side_effect_level != "readonly"
        {
            return WorkflowResponse {
                workflow_run_id,
                status: "paused".to_string(),
                completed_steps: idx,
                paused_at_step: Some(idx),
                results,
                error: Some(format!(
                    "Workflow paused: {} policy has not granted {} execution for {}",
                    if sandboxed { "sandbox" } else { "server" },
                    side_effect_level,
                    policy_name
                )),
                persistence_warnings,
                sandboxed,
            };
        }

        let tool_req = ToolExecuteRequest {
            tool_call_id: Some(format!("wf-step-{workflow_run_id}-{idx}")),
            session_id: Some(session_id.clone()),
            tool_name: tool_name.to_string(),
            args: step.args.clone(),
            // Caller-provided side-effect/approved/mock fields are intentionally omitted.
            side_effect_level: None,
            idempotency_key: step.idempotency_key.clone(),
            server_version: step.server_version.clone(),
            approved: None,
            allow_write: if sandboxed { Some(false) } else { None },
            allow_destructive: if sandboxed { Some(false) } else { None },
            ttl: step.ttl,
            mock_output: None,
            simulate_failure: None,
            // Checked for its format and sent on to the gateway, which alone decides whether it fits this call.
            approval_id: step.approval_id.clone(),
            ask: None,
        };
        let step_resp = if virtual_tool {
            execute_tool_pipeline_tuned(
                tool_req,
                &state.store,
                &state.airlock,
                &state.cache,
                &state.failure_memory,
                &state.verifier,
                &tuning,
            )
        } else {
            match execute_gateway_tool(tool_req, card.expect("validated registered tool"), state)
                .await
            {
                Ok(response) => response,
                Err(error) => {
                    let message = error.to_string();
                    ToolExecuteResponse {
                        tool_call_id: format!("wf-step-{workflow_run_id}-{idx}"),
                        success: false,
                        summary: message.clone(),
                        extracted_facts: vec![],
                        error: Some(message),
                        raw_artifact_id: None,
                        next_capabilities: vec![],
                        cache_hit: false,
                        deduplicated: None,
                        approval_id: None,
                    }
                }
            }
        };

        // The gateway holds this step for the owner's yes: nothing ran and nothing failed, so the run is paused
        // there. The step's result carries the approval id; the caller sends the remaining steps again with it.
        let held = step_resp.error.as_deref() == Some(APPROVAL_REQUIRED);
        let status = if step_resp.success {
            "completed"
        } else if held {
            "pending"
        } else {
            "failed"
        };
        if let Err(store_err) = state.store.upsert_task_node(&TaskNode {
            id: format!("wf-node-{workflow_run_id}-{idx}"),
            session_id: session_id.clone(),
            node_type: "ToolCall".to_string(),
            status: status.to_string(),
            summary: format!("Workflow step {idx}: {} ({})", tool_name, step_resp.summary),
            provenance_id: step_resp.raw_artifact_id.clone(),
        }) {
            persistence_warnings.push(format!(
                "step {idx} task_node persistence warning: {store_err}"
            ));
        }

        if !step_resp.success {
            let error = step_resp
                .error
                .clone()
                .unwrap_or_else(|| format!("Workflow step {idx} failed"));
            results.push(step_resp);
            return WorkflowResponse {
                workflow_run_id,
                status: if held { "paused" } else { "failed" }.to_string(),
                completed_steps: idx,
                paused_at_step: Some(idx),
                results,
                error: Some(error),
                persistence_warnings,
                sandboxed,
            };
        }
        results.push(step_resp);
    }

    WorkflowResponse {
        workflow_run_id,
        status: "completed".to_string(),
        completed_steps: steps.len(),
        paused_at_step: None,
        results,
        error: None,
        persistence_warnings,
        sandboxed,
    }
}

#[cfg(test)]
mod workflow_ingress_auth_tests {
    use super::*;

    #[test]
    fn management_token_is_required_and_compared_exactly() {
        let mut headers = HeaderMap::new();
        assert!(!has_management_token(&headers, "secret"));
        assert!(!has_management_token(&headers, ""));
        headers.insert(header::AUTHORIZATION, "Bearer secret".parse().unwrap());
        assert!(has_management_token(&headers, "secret"));
        assert!(!has_management_token(&headers, "Secret"));
        headers.insert("x-nexus-management-token", "secret".parse().unwrap());
        headers.remove(header::AUTHORIZATION);
        assert!(has_management_token(&headers, "secret"));
        assert_eq!(operator_auth_error(&headers, "secret"), None);
        headers.insert(
            header::ORIGIN,
            axum::http::HeaderValue::from_bytes(&[0xff]).unwrap(),
        );
        assert_eq!(
            operator_auth_error(&headers, "secret"),
            Some(StatusCode::FORBIDDEN)
        );
    }

    #[test]
    fn wfr6_dispatch_lifecycle_enforces_claim_renew_and_complete() {
        let store = nexus_store::NexusStore::open_in_memory().unwrap();
        let run = nexus_store::workflow::NewWorkflowRun {
            job_id: "job-wfr6".into(),
            tenant_id: "tenant-1".into(),
            owner_id: "owner-1".into(),
            project_id: "proj-1".into(),
            policy_snapshot_id: "pol-1".into(),
            contract_json: r#"{"schema_version":"1.0"}"#.into(),
            created_at_ms: 100,
            tasks: vec![nexus_store::workflow::NewWorkflowTask {
                task_id: "step-1".into(),
                kind: "read".into(),
                initial_status: "ready".into(),
                depends_on_json: "[]".into(),
                task_json: r#"{"task_id":"step-1"}"#.into(),
            }],
        };
        store.create_workflow_run(&run).unwrap();
        let att = store
            .claim_workflow_task(
                "tenant-1", "job-wfr6", "step-1", "a1", "w1", "l1", 100, 200, "e1",
            )
            .unwrap()
            .unwrap();
        assert_eq!(att.status, "leased");
        assert!(store
            .claim_workflow_task("tenant-1", "job-wfr6", "step-1", "a2", "w2", "l2", 110, 210, "e2")
            .unwrap()
            .is_none());
        assert!(store
            .renew_workflow_lease(
                "tenant-1", "job-wfr6", "step-1", "a1", "w1", "l1", 150, 300, "e3"
            )
            .unwrap());
        assert!(store
            .complete_workflow_attempt(
                "tenant-1", "job-wfr6", "step-1", "a1", "w1", "l1", true, None, 200, "e4"
            )
            .unwrap());
    }

    #[test]
    fn wfr4_principal_enforces_tenant_and_owner_isolation() {
        let principals = r#"[{"principal":"alice","token":"tok-alice","tenants":["tenant-a"]}]"#;
        let mut headers = HeaderMap::new();
        assert_eq!(
            authorize_workflow_tenant(&headers, "", Some(principals), "tenant-a", Some("alice")),
            Err(StatusCode::UNAUTHORIZED)
        );
        headers.insert(header::AUTHORIZATION, "Bearer tok-alice".parse().unwrap());
        assert_eq!(
            authorize_workflow_tenant(&headers, "", Some(principals), "tenant-a", Some("alice")),
            Ok(AuthSubject::Principal("alice".into()))
        );
        assert_eq!(
            authorize_workflow_tenant(&headers, "", Some(principals), "tenant-b", Some("alice")),
            Err(StatusCode::FORBIDDEN)
        );
        assert_eq!(
            authorize_workflow_tenant(&headers, "", Some(principals), "tenant-a", Some("bob")),
            Err(StatusCode::FORBIDDEN)
        );
        // Malformed principals JSON fails closed.
        assert_eq!(
            authorize_workflow_tenant(&headers, "", Some("{bad"), "tenant-a", Some("alice")),
            Err(StatusCode::UNAUTHORIZED)
        );
    }
}
