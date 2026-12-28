// =============================================================================
// File: crates/nexus-proxy/src/routes/workflows.rs
// Purpose: Declarative workflow execution, including guarded Gateway dispatch.
// Security: Caller risk/approval fields are ignored; each step uses trusted
//          ToolCard/operator policy and Gateway-backed external calls. A step's
//          `approval_id` is only passed on: the gateway decides whether it fits
//          the call. A step that the gateway holds pauses the run (CWE-862).
//          With NEXUS_MCP_NX_EXEC=1 each step also asks the proxy's own approval
//          gate, and the route needs the management token like a single call.
//          The `/v1/nexus/workflows` routes (workflow-v1) only keep a job's records: no program in NEXUS
//          carries out its tasks. Every one of them compares the caller with tenant, project and policy
//          snapshot of the stored job; cancelling, revoking a lease and approving also need the job's owner or
//          the operator. The rules for leases, approvals and verdicts are in nexus-store/src/workflow.rs.
// Security references: CWE-862 (missing authorization), CWE-639 (a key that the caller chooses),
//          CWE-20 (input validation), NIST SP 800-53 AC-3 / AC-5.
// =============================================================================

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use nexus_store::workflow::{WorkflowActor, WorkflowClaim, WorkflowClaimOutcome};
use nexus_store::TaskNode;
use serde::Deserialize;
use std::time::{SystemTime, UNIX_EPOCH};

use super::tools::{execute_gateway_tool, is_virtual_tool};
use crate::error::ProxyError;
use crate::executor::{
    execute_tool_pipeline_tuned, ToolExecuteRequest, ToolExecuteResponse, APPROVAL_REQUIRED,
};
use crate::server::AppState;
use crate::verifier::{trusted_side_effect_level, trusted_tool_grant};
use crate::workflows::{
    execute_workflow_pipeline_tuned, next_workflow_run_id, step_node_status, WorkflowRequest,
    WorkflowResponse,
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

/// Name of the holder of the management token in events and approvals.
const OPERATOR_NAME: &str = "operator:management";

/// The authenticated caller of a workflow-v1 route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowCaller {
    /// `principal` of the matching entry, or [`OPERATOR_NAME`].
    pub name: String,
    /// True only for the management token.
    pub operator: bool,
}

impl WorkflowCaller {
    /// The form that the ledger takes.
    fn as_actor(&self) -> WorkflowActor<'_> {
        WorkflowActor {
            id: &self.name,
            operator: self.operator,
        }
    }
}

/// What a caller wants to touch. `None` means "not known yet": the check is then repeated with the stored job.
#[derive(Debug, Clone, Copy, Default)]
pub struct WorkflowScope<'a> {
    pub tenant_id: Option<&'a str>,
    /// Set where only the owner of the job (or the operator) may act.
    pub owner_id: Option<&'a str>,
    pub project_id: Option<&'a str>,
    pub policy_snapshot_id: Option<&'a str>,
}

/// Why a workflow-v1 route turned a caller away. Each reason has its own text, so that a caller whose token lacks a
/// tenant is not sent looking for a web page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// No token, or none that is known and in force.
    Token,
    /// The request comes from a web page of another origin (CWE-346).
    Origin,
    /// The token is known, but its entry does not allow this tenant, owner, project or policy snapshot (CWE-863).
    Scope,
}

impl Refusal {
    fn status(self) -> StatusCode {
        match self {
            Refusal::Token => StatusCode::UNAUTHORIZED,
            Refusal::Origin | Refusal::Scope => StatusCode::FORBIDDEN,
        }
    }

    /// SECURITY: says which kind of check failed, never which of the caller's values or what would be allowed (CWE-209).
    fn message(self) -> &'static str {
        match self {
            Refusal::Token => "management token required",
            Refusal::Origin => "cross-origin workflow ingress refused",
            Refusal::Scope => {
                "this token is not allowed for that tenant, owner, project or policy snapshot"
            }
        }
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        (
            self.status(),
            Json(serde_json::json!({"error": self.message()})),
        )
            .into_response()
    }
}

fn operator_auth_error(headers: &HeaderMap, expected: &str) -> Option<Refusal> {
    if !has_management_token(headers, expected) {
        return Some(Refusal::Token);
    }
    if let Some(origin) = headers.get(header::ORIGIN) {
        if !origin
            .to_str()
            .is_ok_and(crate::server::is_allowed_localhost_origin)
        {
            return Some(Refusal::Origin);
        }
    }
    None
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
/// The job is only stored: nothing in NEXUS carries out its tasks, workers have to claim them. The caller is the
/// operator (management token) or a principal of `NEXUS_WORKFLOW_PRINCIPALS`, whose tenant, name, project and
/// policy snapshot must fit the contract. Neither token may be given to untrusted clients.
/// The transaction stores the immutable contract, DAG, and initial `job.queued` event together.
pub async fn workflow_contract_submit_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let expected = std::env::var("NEXUS_MANAGEMENT_TOKEN").unwrap_or_default();
    let principals = std::env::var("NEXUS_WORKFLOW_PRINCIPALS").ok();
    // Pre-check token/origin/revocation/expiry before reading body; tenant/owner/project/policy binding is checked after parsing.
    if let Err(refusal) = authorize_workflow_scope(
        &headers,
        &expected,
        principals.as_deref(),
        WorkflowScope::default(),
    ) {
        return refusal.into_response();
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
    if let Err(refusal) = authorize_workflow_scope(
        &headers,
        &expected,
        principals.as_deref(),
        WorkflowScope {
            tenant_id: Some(&job.tenant_id),
            owner_id: Some(&job.owner_id),
            project_id: Some(&job.project_id),
            policy_snapshot_id: Some(&job.policy_snapshot_id),
        },
    ) {
        return refusal.into_response();
    }
    // SECURITY: a count that cannot be read counts as "full", so the quota never opens on an error (CWE-636).
    if state
        .store
        .count_active_tenant_runs(&job.tenant_id)
        .unwrap_or(i64::MAX)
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

/// `GET /v1/nexus/workflows/:job_id`: durable run status, and per task what a person needs to approve it.
pub async fn workflow_status_handler(
    State(state): State<AppState>,
    Path(job_id): Path<String>,
    Query(query): Query<WorkflowTenantQuery>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = require_tenant(&query.tenant_id) {
        return r;
    }
    let (tenant_id, _) = match authorize_job_route(
        &headers,
        &state.store,
        &job_id,
        Some(&query.tenant_id),
        JobRight::Member,
    ) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let run = state.store.get_workflow_run_version(&tenant_id, &job_id);
    let tasks = state.store.list_workflow_tasks(&tenant_id, &job_id);
    match (run, tasks) {
        (Ok(Some(run)), Ok(tasks)) => Json(serde_json::json!({
            "job_id": job_id,
            "tenant_id": tenant_id,
            "status": run.status,
            "version": run.version,
            "tasks": tasks
        }))
        .into_response(),
        (Ok(None), _) => job_not_found(),
        _ => (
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
    if let Err(r) = require_tenant(&query.tenant_id) {
        return r;
    }
    let (tenant_id, _) = match authorize_job_route(
        &headers,
        &state.store,
        &job_id,
        Some(&query.tenant_id),
        JobRight::Member,
    ) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let after_sequence = query.after_sequence.unwrap_or(0);
    let limit = query.limit.unwrap_or(100);
    match state
        .store
        .list_workflow_events(&tenant_id, &job_id, after_sequence, limit)
    {
        Ok(events) => {
            let next_after_sequence = events
                .last()
                .map(|event| event.sequence)
                .unwrap_or(after_sequence);
            Json(serde_json::json!({
                "job_id": job_id,
                "tenant_id": tenant_id,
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
    /// The worker's own label. The lease is bound to the authenticated caller, not to this.
    worker_id: String,
    lease_id: String,
    lease_ttl_ms: Option<i64>,
    /// Capabilities the worker declares it has. WFR-6: the ledger refuses a claim the job's own
    /// `required_capabilities` do not support, and a lease that outlives the task's wall clock.
    #[serde(default)]
    worker_capabilities: Vec<String>,
    /// Approval to use up. Needed for every task that is not declared `read_only`.
    approval_id: Option<String>,
    event_id: String,
}

#[derive(Debug, Deserialize)]
pub struct WorkflowRenewRequest {
    tenant_id: String,
    attempt_id: String,
    worker_id: String,
    lease_id: String,
    // WFR-5 lease proof (hex HMAC-SHA256) that came back with the claim. It is what makes a read-only id
    // insufficient: a worker that was never given the claim answer cannot renew (CWE-353).
    lease_proof: String,
    lease_ttl_ms: Option<i64>,
    event_id: String,
}

#[derive(Debug, Deserialize)]
pub struct WorkflowCompleteRequest {
    tenant_id: String,
    attempt_id: String,
    worker_id: String,
    lease_id: String,
    // WFR-5 lease proof as issued by the claim (same rules as renew, see there).
    lease_proof: String,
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
///
/// Answers 409 when the task cannot be taken now, and 403 when it needs an approval that the claim does not bring
/// or that does not fit. SECURITY: the approval check is in the ledger, in the same transaction as the claim.
pub async fn workflow_task_claim_handler(
    State(state): State<AppState>,
    Path((job_id, task_id)): Path<(String, String)>,
    headers: HeaderMap,
    Json(req): Json<WorkflowClaimRequest>,
) -> Response {
    let (tenant_id, caller) = match authorize_job_route(
        &headers,
        &state.store,
        &job_id,
        Some(&req.tenant_id),
        JobRight::Member,
    ) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let now_ms = current_epoch_ms();
    let ttl_ms = req.lease_ttl_ms.unwrap_or(60_000).clamp(1_000, 3_600_000);
    let refused = |status: StatusCode, message: &str| {
        (status, Json(serde_json::json!({ "error": message }))).into_response()
    };
    match state.store.claim_workflow_task(
        caller.as_actor(),
        &WorkflowClaim {
            tenant_id: &tenant_id,
            job_id: &job_id,
            task_id: &task_id,
            attempt_id: &req.attempt_id,
            worker_id: &req.worker_id,
            worker_capabilities: &req.worker_capabilities,
            lease_id: &req.lease_id,
            approval_id: req.approval_id.as_deref(),
            now_ms,
            lease_expires_at_ms: now_ms.saturating_add(ttl_ms),
            event_id: &req.event_id,
        },
    ) {
        Ok(WorkflowClaimOutcome::Claimed(att)) => Json(serde_json::json!({
            "job_id": att.job_id,
            "task_id": att.task_id,
            "attempt_id": att.attempt_id,
            "worker_id": att.worker_id,
            "lease_id": att.lease_id,
            "lease_expires_at_ms": att.lease_expires_at_ms,
            "status": att.status,
            // WFR-5: the claimer gets the proof back in this answer so one round trip renews or finishes the
            // attempt. It is never written to an event or logged; it is only useful with the authenticated
            // principal that owns the lease, so a replay needs that principal as well.
            "lease_proof": att.lease_proof,
        }))
        .into_response(),
        Ok(WorkflowClaimOutcome::NotAvailable) => refused(
            StatusCode::CONFLICT,
            "task not ready or not owned by tenant",
        ),
        Ok(WorkflowClaimOutcome::ApprovalRequired) => refused(
            StatusCode::FORBIDDEN,
            "this task is not declared read_only: it needs an approval, name it in approval_id",
        ),
        Ok(WorkflowClaimOutcome::ApprovalRefused) => refused(
            StatusCode::FORBIDDEN,
            "the approval does not fit this task, is used or expired, or was given by this worker",
        ),
        Ok(WorkflowClaimOutcome::CapabilityMissing(missing)) => refused(
            StatusCode::FORBIDDEN,
            &format!(
                "the worker lacks required capabilities or its lease outlasts the task deadline: {}",
                missing.join(", ")
            ),
        ),
        Err(_) => refused(StatusCode::BAD_REQUEST, "invalid workflow claim request"),
    }
}

/// WFR-6: the scheduler's dispatch request. The scheduler owns the ids and asks the ledger for a lease; it
/// cannot mint one, only the ledger can, so a compromised scheduler still needs the ledger's key material
/// (in nexus-store) to make a proof and the authenticated principal to be bound to.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchedulerClaimRequest {
    tenant_id: String,
    task_id: String,
    attempt_id: String,
    worker_id: String,
    /// Worker instance, so a retry on another host is not mistaken for the same worker.
    worker_instance: Option<String>,
    lease_id: String,
    lease_ttl_ms: Option<i64>,
    /// When re-dispatching an attempt that was already leased to this worker, the attempt id it used.
    retry_of: Option<String>,
    /// Capabilities the worker declares it has. WFR-6: the ledger refuses a dispatch the job's own
    /// `required_capabilities` do not support, or whose lease outlasts the task's wall clock.
    #[serde(default)]
    worker_capabilities: Vec<String>,
    event_id: String,
}

/// WFR-6: `POST /v1/nexus/workflows/:job_id/scheduler/claim`.
///
/// The dispatch loop's one primitive: lease one ready task, or answer 409 when there is nothing to take
/// right now. 409 is a normal answer ("wait, try again"), not an error; the ledger has already committed
/// the lease or changed nothing, so re-sending the same request with the same ids is idempotent.
pub async fn workflow_scheduler_claim_handler(
    State(state): State<AppState>,
    Path(job_id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<SchedulerClaimRequest>,
) -> Response {
    let (tenant_id, caller) = match authorize_job_route(
        &headers,
        &state.store,
        &job_id,
        Some(&req.tenant_id),
        JobRight::Member,
    ) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let now_ms = current_epoch_ms();
    let ttl_ms = req.lease_ttl_ms.unwrap_or(60_000).clamp(1_000, 3_600_000);
    let refused = |status: StatusCode, message: &str| {
        (status, Json(serde_json::json!({ "error": message }))).into_response()
    };
    match state.store.scheduler_claim_ready_task(
        caller.as_actor(),
        &tenant_id,
        &job_id,
        &req.task_id,
        &req.attempt_id,
        &req.worker_id,
        req.worker_instance.as_deref().unwrap_or(""),
        &req.lease_id,
        ttl_ms,
        &req.worker_capabilities,
        req.retry_of.as_deref(),
        now_ms,
        &req.event_id,
    ) {
        Ok(nexus_store::workflow::SchedulerClaim::Leased {
            attempt_id,
            lease_id,
            lease_proof,
            lease_expires_at_ms,
            retried,
        }) => Json(serde_json::json!({
            "leased": true,
            "job_id": job_id,
            "attempt_id": attempt_id,
            "lease_id": lease_id,
            "lease_expires_at_ms": lease_expires_at_ms,
            "retried": retried,
            // WFR-6: the proof is returned to the caller that holds the lease, exactly as the HTTP claim
            // path returns it. It is not written to an event or logged.
            "lease_proof": lease_proof,
        }))
        .into_response(),
        Ok(nexus_store::workflow::SchedulerClaim::NotAvailable) => refused(
            StatusCode::CONFLICT,
            "nothing to dispatch right now (not ready, leased elsewhere, run over, or needs an approval)",
        ),
        Err(_) => refused(StatusCode::BAD_REQUEST, "invalid scheduler claim request"),
    }
}

/// WFR-6: `GET /v1/nexus/workflows/:job_id/scheduler/queue`.
///
/// A snapshot for a dispatch loop: the run status, the ready task ids in a stable order, how many tasks are
/// in flight in this job and how many of the tenant's runs are active (for the backpressure check).
pub async fn workflow_scheduler_queue_handler(
    State(state): State<AppState>,
    Path(job_id): Path<String>,
    headers: HeaderMap,
    Query(req): Query<SchedulerQueueQuery>,
) -> Response {
    let (tenant_id, _) = match authorize_job_route(
        &headers,
        &state.store,
        &job_id,
        req.tenant_id.as_deref(),
        JobRight::Member,
    ) {
        Ok(v) => v,
        Err(r) => return r,
    };
    match state.store.scheduler_queue(&tenant_id, &job_id) {
        Ok(q) => Json(serde_json::json!({
            "job_id": job_id,
            "run_status": q.run_status,
            "ready": q.ready,
            "in_progress": q.in_progress,
            "active_runs": q.active_runs,
        }))
        .into_response(),
        Err(_) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid workflow queue request"})),
        )
            .into_response(),
    }
}

/// Query object for the queue snapshot: the tenant is optional because the path already carried the job.
#[derive(Debug, Deserialize)]
pub struct SchedulerQueueQuery {
    #[serde(default)]
    pub tenant_id: Option<String>,
}

/// WFR-6: `POST /v1/nexus/workflows/:job_id/tasks/:task_id/renew`.
pub async fn workflow_lease_renew_handler(
    State(state): State<AppState>,
    Path((job_id, task_id)): Path<(String, String)>,
    headers: HeaderMap,
    Json(req): Json<WorkflowRenewRequest>,
) -> Response {
    let (tenant_id, caller) = match authorize_job_route(
        &headers,
        &state.store,
        &job_id,
        Some(&req.tenant_id),
        JobRight::Member,
    ) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let now_ms = current_epoch_ms();
    let ttl_ms = req.lease_ttl_ms.unwrap_or(60_000).clamp(1_000, 3_600_000);
    let new_exp = now_ms.saturating_add(ttl_ms);
    match state.store.renew_workflow_lease(
        &caller.name,
        &tenant_id,
        &job_id,
        &task_id,
        &req.attempt_id,
        &req.worker_id,
        &req.lease_id,
        &req.lease_proof,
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
    let (tenant_id, caller) = match authorize_job_route(
        &headers,
        &state.store,
        &job_id,
        Some(&req.tenant_id),
        JobRight::Member,
    ) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let now_ms = current_epoch_ms();
    match state.store.complete_workflow_attempt(
        &caller.name,
        &tenant_id,
        &job_id,
        &task_id,
        &req.attempt_id,
        &req.worker_id,
        &req.lease_id,
        &req.lease_proof,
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
            Json(
                serde_json::json!({"error": "attempt not active, lease expired, or owned by another worker"}),
            ),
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
    if let Some(refusal) = operator_auth_error(&headers, &expected) {
        return refusal.into_response();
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

/// True when `supplied` is the token of this entry and the entry is in force.
/// SECURITY: a name that starts with `operator:` or `system:` never matches, so no entry can look like the
/// operator or the ledger itself in the event log (CWE-290).
fn workflow_principal_matches(p: &WorkflowPrincipal, supplied: &str, now_ms: i64) -> bool {
    if p.principal.trim().is_empty()
        || p.principal.starts_with("operator:")
        || p.principal.starts_with("system:")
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

/// WFR-4: Authenticates the caller of a workflow-v1 route and checks what it may touch.
///
/// The management token is looked at first and may do everything, whether `NEXUS_WORKFLOW_PRINCIPALS` is set or
/// not. Any other token must belong to an entry that is in force and that allows tenant, owner, project and
/// policy snapshot of `scope` (an empty project or policy list allows all of the entry's tenants).
///
/// Errors: 403 for a foreign origin or a scope that is not allowed, 401 for everything else.
/// SECURITY: deny by default; an unreadable principal list lets nobody in but the operator (CWE-863, NIST AC-3).
pub fn authorize_workflow_scope(
    headers: &HeaderMap,
    management_token: &str,
    principals_json: Option<&str>,
    scope: WorkflowScope<'_>,
) -> Result<WorkflowCaller, Refusal> {
    if let Some(origin) = headers.get(header::ORIGIN) {
        if !origin
            .to_str()
            .is_ok_and(crate::server::is_allowed_localhost_origin)
        {
            return Err(Refusal::Origin);
        }
    }
    if has_management_token(headers, management_token) {
        return Ok(WorkflowCaller {
            name: OPERATOR_NAME.into(),
            operator: true,
        });
    }
    let supplied = extract_token(headers);
    let raw = principals_json.map(str::trim).unwrap_or("");
    if supplied.is_empty() || raw.is_empty() {
        return Err(Refusal::Token);
    }
    let Ok(principals) = serde_json::from_str::<Vec<WorkflowPrincipal>>(raw) else {
        return Err(Refusal::Token);
    };
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        // SECURITY: without a clock no entry with an expiry is in force (CWE-613).
        .unwrap_or(i64::MAX);
    let matched = principals
        .iter()
        .find(|p| workflow_principal_matches(p, supplied, now_ms))
        .ok_or(Refusal::Token)?;
    let listed_or_open = |list: &[String], wanted: Option<&str>| {
        list.is_empty() || wanted.is_none_or(|w| list.iter().any(|x| x == w))
    };
    let allowed = scope
        .tenant_id
        .is_none_or(|t| matched.tenants.iter().any(|x| x == t))
        && scope.owner_id.is_none_or(|o| matched.principal == o)
        && listed_or_open(&matched.projects, scope.project_id)
        && listed_or_open(&matched.policy_snapshots, scope.policy_snapshot_id);
    if !allowed {
        return Err(Refusal::Scope);
    }
    Ok(WorkflowCaller {
        name: matched.principal.clone(),
        operator: false,
    })
}

/// How close a caller has to be to a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JobRight {
    /// Tenant, project and policy snapshot of the job are on the caller's lists: read, work, store files, judge.
    Member,
    /// The job is the caller's own (or the caller is the operator): cancel, revoke a lease, approve a task.
    Owner,
}

fn job_not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({"error": "workflow job not found"})),
    )
        .into_response()
}

fn require_tenant(tenant_id: &str) -> Result<(), Response> {
    if tenant_id.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "tenant_id is required"})),
        )
            .into_response());
    }
    Ok(())
}

/// Authorizes one call on a stored job. Returns the job's tenant and the caller.
///
/// SECURITY: the caller is authenticated before the store is asked, so an unknown job id tells nothing to a
/// stranger; then the check is made again with tenant, project and policy snapshot of the STORED job, never with
/// what the request says about them (CWE-639, OWASP API1 broken object level authorization).
fn authorize_job_route(
    headers: &HeaderMap,
    store: &nexus_store::NexusStore,
    job_id: &str,
    expected_tenant: Option<&str>,
    right: JobRight,
) -> Result<(String, WorkflowCaller), Response> {
    let expected = std::env::var("NEXUS_MANAGEMENT_TOKEN").unwrap_or_default();
    let principals = std::env::var("NEXUS_WORKFLOW_PRINCIPALS").ok();
    let check = |scope: WorkflowScope<'_>| {
        authorize_workflow_scope(headers, &expected, principals.as_deref(), scope)
            .map_err(Refusal::into_response)
    };
    check(WorkflowScope {
        tenant_id: expected_tenant,
        ..WorkflowScope::default()
    })?;
    let job = store
        .get_workflow_run_scope(job_id)
        .map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid workflow identity"})),
            )
                .into_response()
        })?
        .ok_or_else(job_not_found)?;
    if expected_tenant.is_some_and(|t| t != job.tenant_id) {
        return Err(Refusal::Scope.into_response());
    }
    let caller = check(WorkflowScope {
        tenant_id: Some(&job.tenant_id),
        owner_id: (right == JobRight::Owner).then_some(job.owner_id.as_str()),
        project_id: Some(&job.project_id),
        policy_snapshot_id: Some(&job.policy_snapshot_id),
    })?;
    Ok((job.tenant_id, caller))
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
    let (tenant_id, caller) = match authorize_job_route(
        &headers,
        &state.store,
        &job_id,
        req.tenant_id.as_deref(),
        JobRight::Owner,
    ) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let now_ms = match current_unix_ms() {
        Ok(t) => t,
        Err(r) => return r,
    };
    match state
        .store
        .cancel_workflow_run(&tenant_id, &job_id, &req.event_id, &caller.name, now_ms)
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
    let (tenant_id, caller) = match authorize_job_route(
        &headers,
        &state.store,
        &job_id,
        req.tenant_id.as_deref(),
        JobRight::Owner,
    ) {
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
        &caller.name,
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
    let (tenant_id, caller) = match authorize_job_route(
        &headers,
        &state.store,
        &job_id,
        req.tenant_id.as_deref(),
        JobRight::Member,
    ) {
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
        &caller.name,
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
    let (tenant_id, _) = match authorize_job_route(
        &headers,
        &state.store,
        &job_id,
        expected_t,
        JobRight::Member,
    ) {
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
    if let Some(refusal) = operator_auth_error(&headers, &expected) {
        return refusal.into_response();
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

/// WFR-9: `POST /v1/nexus/workflows/:job_id/approvals`: the owner of the job (or the operator) approves one task.
/// `operation`, `target` and `args_digest_hex` are `kind`, `task_id` and `task_sha256` of the status route.
pub async fn workflow_approval_grant_handler(
    State(state): State<AppState>,
    Path(job_id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<WorkflowApprovalGrantRequest>,
) -> Response {
    let (tenant_id, caller) = match authorize_job_route(
        &headers,
        &state.store,
        &job_id,
        req.tenant_id.as_deref(),
        JobRight::Owner,
    ) {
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
        &caller.name,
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

/// WFR-9: `POST /v1/nexus/workflows/:job_id/verify`: records a verdict. `passed` and `failed` are refused from a
/// caller that worked on the task, and `passed` without evidence that is stored in the job.
pub async fn workflow_verify_handler(
    State(state): State<AppState>,
    Path(job_id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<WorkflowVerificationRequest>,
) -> Response {
    let (tenant_id, caller) = match authorize_job_route(
        &headers,
        &state.store,
        &job_id,
        req.tenant_id.as_deref(),
        JobRight::Member,
    ) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let now_ms = match current_unix_ms() {
        Ok(t) => t,
        Err(r) => return r,
    };
    match state.store.record_workflow_verification(
        caller.as_actor(),
        &tenant_id,
        &job_id,
        &req.verification_id,
        req.task_id.as_deref(),
        &req.outcome,
        &req.summary,
        req.evidence_sha256.as_deref(),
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
///
/// SECURITY: with the approval gate on (`NEXUS_MCP_NX_EXEC=1`) it asks for the same Origin and management token as
/// `POST /nexus/tools/execute`, and every step that writes or deletes asks the gate (CWE-862, NIST AC-3).
pub async fn workflows_execute_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<WorkflowRequest>,
) -> Result<Response, ProxyError> {
    if crate::mcp_nx::exec_gate::enabled() {
        if let Some(refusal) = super::mcp_nx::guard(&headers) {
            return Ok(refusal);
        }
    }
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
    Ok(Json(resp).into_response())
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

        // SECURITY: the proxy's own approval gate asks here as for a single call, so a one-step workflow is no way
        // around it (CWE-862).
        let call_id = format!("wf-step-{workflow_run_id}-{idx}");
        let stopped = crate::mcp_nx::exec_gate::stop_step(
            &session_id,
            policy_name,
            &side_effect_level,
            &step.args,
            step.mcp_nx_approval.as_ref(),
            &call_id,
        );

        let tool_req = ToolExecuteRequest {
            tool_call_id: Some(call_id),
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
        let step_resp = if let Some(answer) = stopped {
            answer
        } else if virtual_tool {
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

        // The gateway or the proxy's gate holds this step for a person's yes: nothing ran and nothing failed, so the
        // run is paused there. The step's result carries the approval id; the caller sends the remaining steps again
        // with it.
        let held = step_resp.error.as_deref() == Some(APPROVAL_REQUIRED);
        if let Err(store_err) = state.store.upsert_task_node(&TaskNode {
            id: format!("wf-node-{workflow_run_id}-{idx}"),
            session_id: session_id.clone(),
            node_type: "ToolCall".to_string(),
            status: step_node_status(&step_resp).to_string(),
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
            Some(Refusal::Origin)
        );
    }

    /// What NEXUS Desktop sends (tested against the same file in claude-rust/core/src/endpoints.rs) is what these
    /// routes accept; every request type refuses unknown and missing fields.
    #[test]
    fn desktop_calls_fit_the_request_types() {
        let example: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../registry/examples/workflow-v1/desktop-calls.example.json"
        ))
        .unwrap();
        let body = |action: &str| example[action]["body"].clone();
        serde_json::from_value::<WorkflowCancelRequest>(body("workflowV1Cancel")).unwrap();
        serde_json::from_value::<WorkflowApprovalGrantRequest>(body("workflowV1Approve")).unwrap();
        serde_json::from_value::<WorkflowVerificationRequest>(body("workflowV1Verify")).unwrap();
        assert_eq!(example.as_object().unwrap().len(), 3);
    }

    /// The rules for tenant, owner, project, policy snapshot, reserved names and the operator, on one list.
    #[test]
    fn principals_reach_only_their_own_scope_and_the_operator_reaches_all() {
        let principals = r#"[
            {"principal":"alice","token":"tok-alice","tenants":["tenant-a"],"projects":["p1"],"policy_snapshots":["v1"]},
            {"principal":"operator:management","token":"tok-fake","tenants":["tenant-a"]},
            {"principal":"old","token":"tok-old","tenants":["tenant-a"],"expires_at_ms":1000}
        ]"#;
        let scope = |tenant, owner, project, policy| WorkflowScope {
            tenant_id: tenant,
            owner_id: owner,
            project_id: project,
            policy_snapshot_id: policy,
        };
        let ask = |token: &str, principals: Option<&str>, wanted: WorkflowScope<'_>| {
            let mut headers = HeaderMap::new();
            if !token.is_empty() {
                headers.insert(
                    header::AUTHORIZATION,
                    format!("Bearer {token}").parse().unwrap(),
                );
            }
            authorize_workflow_scope(&headers, "tok-op", principals, wanted).map(|c| c.operator)
        };
        let own = scope(Some("tenant-a"), Some("alice"), Some("p1"), Some("v1"));
        assert_eq!(ask("tok-alice", Some(principals), own), Ok(false));
        for foreign in [
            scope(Some("tenant-b"), None, None, None),
            scope(Some("tenant-a"), Some("bob"), None, None),
            scope(Some("tenant-a"), None, Some("p2"), None),
            scope(Some("tenant-a"), None, Some("p1"), Some("v2")),
        ] {
            assert_eq!(
                ask("tok-alice", Some(principals), foreign),
                Err(Refusal::Scope),
                "{foreign:?}"
            );
        }
        // Nobody, a wrong token, a reserved name, an expired entry, and a list that cannot be read.
        for token in ["", "nope", "tok-fake", "tok-old"] {
            assert_eq!(
                ask(token, Some(principals), own),
                Err(Refusal::Token),
                "{token}"
            );
        }
        assert_eq!(ask("tok-alice", Some("{bad"), own), Err(Refusal::Token));
        // Each reason has its own text; a foreign tenant is not called a foreign web page.
        assert_eq!(
            [Refusal::Token, Refusal::Origin, Refusal::Scope].map(|r| r.status().as_u16()),
            [401, 403, 403]
        );
        assert!(!Refusal::Scope.message().contains("origin"));
        // The operator gets in with and without a list, also when the list cannot be read.
        for list in [None, Some(principals), Some("{bad")] {
            assert_eq!(ask("tok-op", list, own), Ok(true), "{list:?}");
        }
    }
}
