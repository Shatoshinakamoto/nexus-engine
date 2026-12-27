// =============================================================================
// File: crates/nexus-proxy/src/workflows.rs
// Purpose: Declarative Multi-Step Workflow Executor (Track 1 - Feature F-15).
// Inputs/Outputs: Executes sequential tool workflows, pausing on destructive/write
//                 boundaries, schema errors, ambiguity, or failure memory blocks.
// Security Controls:
//   - NIST SP 800-53 SC-7 (Boundary Protection)
//   - OWASP ASVS L2 V5.1 (Fail-Closed Execution)
//   - CWE-345 (Provenance Chain Recording in SQLite Task Graph)
//   - CWE-862 (each step asks the approval gate of `mcp_nx::exec_gate`, like a single call)
// =============================================================================

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use nexus_airlock::Airlock;
use nexus_store::{NexusStore, TaskNode};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::cache::{compute_canonical_args_hash, ToolCache};
use crate::executor::{ToolExecuteRequest, ToolExecuteResponse, APPROVAL_REQUIRED};
use crate::failure_memory::FailureMemory;
use crate::verifier::{trusted_side_effect_level, trusted_tool_grant, Verifier};

static WORKFLOW_RUN_SEQ: AtomicU64 = AtomicU64::new(1);

/// Generates a collision-free `workflow_run_id` combining nanosecond wall-clock
/// time with a process-wide monotonic sequence (`D4`, `CWE-345`).
pub fn next_workflow_run_id() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = WORKFLOW_RUN_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("wf-run-{nanos:x}-{seq:x}")
}

/// A single step in a declarative workflow request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowStep {
    pub tool_name: String,
    #[serde(default)]
    pub args: Value,
    pub side_effect_level: Option<String>,
    pub mock_output: Option<String>,
    pub approved: Option<bool>,
    pub ambiguous: Option<bool>,
    pub idempotency_key: Option<String>,
    pub server_version: Option<String>,
    pub ttl: Option<i64>,
    /// Owner approval id from the MCP gateway, sent again with a step that the gateway held (see
    /// [`ToolExecuteRequest::approval_id`]). SECURITY: it grants nothing here; the gateway spends it only for exactly
    /// the call the owner approved (CWE-345). Ignored for local tools.
    #[serde(default)]
    pub approval_id: Option<String>,
    /// Approval of the proxy's own gate (`NEXUS_MCP_NX_EXEC=1`), sent again with a step that the gate held:
    /// `{"id": "<approval_id of the held step>"}`. SECURITY: it grants nothing by itself; the gate spends it once and
    /// only for exactly the call that the holder of the approver token released (CWE-294, CWE-345).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_nx_approval: Option<Value>,
}

/// Request body for `POST /nexus/workflows/execute`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowRequest {
    pub session_id: Option<String>,
    #[serde(default)]
    pub steps: Vec<WorkflowStep>,
    pub approved: Option<bool>,
    pub allow_write: Option<bool>,
    pub allow_destructive: Option<bool>,
    /// PRC-67: run read-only workflow steps only (`allow_write=false`, `allow_destructive=false`). This is a rule
    /// of this proxy and not a sandbox: a read-only tool still runs with the rights of the person.
    #[serde(default)]
    pub sandboxed: bool,
}

/// Response returned by `POST /nexus/workflows/execute`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowResponse {
    pub workflow_run_id: String,
    pub status: String,
    pub completed_steps: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paused_at_step: Option<usize>,
    pub results: Vec<ToolExecuteResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub persistence_warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sandboxed: bool,
}

/// The status under which a step is written to the task graph.
///
/// A step that waits for a person's yes did not run and did not fail. It stays `active`: the task graph knows only
/// `active`, `completed`, `pruned` and `failed` (`nexus-store`), and refuses to store any other word.
pub(crate) fn step_node_status(step: &ToolExecuteResponse) -> &'static str {
    if step.success {
        "completed"
    } else if step.error.as_deref() == Some(APPROVAL_REQUIRED) {
        "active"
    } else {
        "failed"
    }
}

/// Executes a declarative multi-step workflow using default tuning.
pub fn execute_workflow_pipeline(
    req: WorkflowRequest,
    store: &Arc<NexusStore>,
    airlock: &Arc<Airlock>,
    cache: &Arc<ToolCache>,
    failure_memory: &Arc<FailureMemory>,
    verifier: &Arc<Verifier>,
) -> WorkflowResponse {
    execute_workflow_pipeline_tuned(
        req,
        store,
        airlock,
        cache,
        failure_memory,
        verifier,
        &crate::ProxyRuntimeTuning::default(),
    )
}

/// Executes a declarative multi-step workflow honoring live [`crate::ProxyRuntimeTuning`].
pub fn execute_workflow_pipeline_tuned(
    req: WorkflowRequest,
    store: &Arc<NexusStore>,
    airlock: &Arc<Airlock>,
    cache: &Arc<ToolCache>,
    failure_memory: &Arc<FailureMemory>,
    verifier: &Arc<Verifier>,
    tuning: &crate::ProxyRuntimeTuning,
) -> WorkflowResponse {
    let workflow_run_id = next_workflow_run_id();
    let sandboxed = req.sandboxed;
    let mut persistence_warnings: Vec<String> = Vec::new();
    let session_id = req
        .session_id
        .clone()
        .unwrap_or_else(|| "wf-session".to_string());

    if req.steps.is_empty() {
        return WorkflowResponse {
            workflow_run_id,
            status: "completed".to_string(),
            completed_steps: 0,
            paused_at_step: None,
            results: vec![],
            error: None,
            persistence_warnings,
            sandboxed,
        };
    }

    let mut results: Vec<ToolExecuteResponse> = Vec::new();

    for (idx, step) in req.steps.iter().enumerate() {
        // 1. Ambiguity Detection
        let is_ambiguous =
            step.ambiguous.unwrap_or(false) || step.args.to_string().contains("<AMBIGUOUS>");

        if is_ambiguous {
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

        // 2. Side-effect classification and grants are server-owned. Request-level
        // risk/approval fields are retained only for wire compatibility and ignored.
        let side_effect_level = trusted_side_effect_level(&step.tool_name, store);
        if (!trusted_tool_grant(&step.tool_name, &side_effect_level) || sandboxed)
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
                    if sandboxed { "read-only run" } else { "server" },
                    side_effect_level,
                    step.tool_name
                )),
                persistence_warnings,
                sandboxed,
            };
        }

        // 3. Schema Pre-Validation via Verifier
        if let Ok(Some(card)) = store.get_tool_card(&step.tool_name) {
            if let Err(e) =
                verifier.validate_args_against_schema(&step.args, &card.full_schema_json)
            {
                return WorkflowResponse {
                    workflow_run_id,
                    status: "failed".to_string(),
                    completed_steps: idx,
                    paused_at_step: Some(idx),
                    results,
                    error: Some(format!("Schema validation failed at step {idx}: {e}")),
                    persistence_warnings,
                    sandboxed,
                };
            }
        }

        // 4. Failure Memory Check
        let args_hash = compute_canonical_args_hash(&step.args);
        if tuning.failure_loop_guard
            && failure_memory.is_blocked(&session_id, &step.tool_name, &args_hash)
        {
            return WorkflowResponse {
                workflow_run_id,
                status: "failed".to_string(),
                completed_steps: idx,
                paused_at_step: Some(idx),
                results,
                error: Some(format!(
                    "Step {idx} blocked by Failure Memory for tool '{}'",
                    step.tool_name
                )),
                persistence_warnings,
                sandboxed,
            };
        }

        // 5. Approval gate. SECURITY: the same question as for a single call, so a one-step workflow is no way around
        // it (CWE-862). It comes after the checks above, so nobody is asked about a step that cannot run.
        let call_id = format!("wf-step-{workflow_run_id}-{idx}");
        let stopped = crate::mcp_nx::exec_gate::stop_step(
            &session_id,
            step.tool_name.trim(),
            &side_effect_level,
            &step.args,
            step.mcp_nx_approval.as_ref(),
            &call_id,
        );

        // 6. Execute Step Pipeline
        let tool_req = ToolExecuteRequest {
            tool_call_id: Some(call_id),
            session_id: Some(session_id.clone()),
            tool_name: step.tool_name.clone(),
            args: step.args.clone(),
            side_effect_level: Some(side_effect_level.clone()),
            idempotency_key: step.idempotency_key.clone(),
            server_version: step.server_version.clone(),
            approved: None,
            allow_write: if sandboxed { Some(false) } else { None },
            allow_destructive: if sandboxed { Some(false) } else { None },
            ttl: step.ttl,
            mock_output: step.mock_output.clone(),
            simulate_failure: None,
            approval_id: None,
            ask: None,
        };

        let step_resp = match stopped {
            Some(answer) => answer,
            None => crate::executor::execute_tool_pipeline_tuned(
                tool_req,
                store,
                airlock,
                cache,
                failure_memory,
                verifier,
                tuning,
            ),
        };

        // A held step did not run and did not fail: the run is paused there, and the step's result carries the id.
        let held = step_resp.error.as_deref() == Some(APPROVAL_REQUIRED);

        // Record execution node into task_nodes with collision-free workflow_run_id (`D4`).
        let node_id = format!("wf-node-{workflow_run_id}-{idx}");
        if let Err(store_err) = store.upsert_task_node(&TaskNode {
            id: node_id,
            session_id: session_id.clone(),
            node_type: "ToolCall".to_string(),
            status: step_node_status(&step_resp).to_string(),
            summary: format!(
                "Workflow step {idx}: {} ({})",
                step.tool_name, step_resp.summary
            ),
            provenance_id: step_resp.raw_artifact_id.clone(),
        }) {
            persistence_warnings.push(format!(
                "step {idx} task_node persistence warning: {store_err}"
            ));
        }

        if !step_resp.success {
            results.push(step_resp);
            return WorkflowResponse {
                workflow_run_id,
                status: if held { "paused" } else { "failed" }.to_string(),
                completed_steps: idx,
                paused_at_step: Some(idx),
                results,
                error: Some(if held {
                    APPROVAL_REQUIRED.to_string()
                } else {
                    format!("Workflow step {idx} execution failed")
                }),
                persistence_warnings,
                sandboxed,
            };
        }

        results.push(step_resp);
    }

    WorkflowResponse {
        workflow_run_id,
        status: "completed".to_string(),
        completed_steps: req.steps.len(),
        paused_at_step: None,
        results,
        error: None,
        persistence_warnings,
        sandboxed,
    }
}
