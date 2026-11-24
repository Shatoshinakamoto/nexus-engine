// =============================================================================
// File: crates/nexus-proxy/src/workflows.rs
// Purpose: Declarative Multi-Step Workflow Executor (Track 1 - Feature F-15).
// Inputs/Outputs: Executes sequential tool workflows, pausing on destructive/write
//                 boundaries, schema errors, ambiguity, or failure memory blocks.
// Security Controls:
//   - NIST SP 800-53 SC-7 (Boundary Protection)
//   - OWASP ASVS L2 V5.1 (Fail-Closed Execution)
//   - CWE-345 (Provenance Chain Recording in SQLite Task Graph)
// =============================================================================

use std::sync::Arc;

use nexus_airlock::Airlock;
use nexus_store::{NexusStore, TaskNode};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::cache::{compute_canonical_args_hash, ToolCache};
use crate::executor::{ToolExecuteRequest, ToolExecuteResponse};
use crate::failure_memory::FailureMemory;
use crate::verifier::{trusted_side_effect_level, trusted_tool_grant, Verifier};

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
}

/// Response returned by `POST /nexus/workflows/execute`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowResponse {
    pub status: String,
    pub completed_steps: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paused_at_step: Option<usize>,
    pub results: Vec<ToolExecuteResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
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
    let session_id = req
        .session_id
        .clone()
        .unwrap_or_else(|| "wf-session".to_string());

    if req.steps.is_empty() {
        return WorkflowResponse {
            status: "completed".to_string(),
            completed_steps: 0,
            paused_at_step: None,
            results: vec![],
            error: None,
        };
    }

    let mut results: Vec<ToolExecuteResponse> = Vec::new();

    for (idx, step) in req.steps.iter().enumerate() {
        // 1. Ambiguity Detection
        let is_ambiguous =
            step.ambiguous.unwrap_or(false) || step.args.to_string().contains("<AMBIGUOUS>");

        if is_ambiguous {
            return WorkflowResponse {
                status: "paused".to_string(),
                completed_steps: idx,
                paused_at_step: Some(idx),
                results,
                error: Some(format!("Workflow paused on ambiguous step {idx}")),
            };
        }

        // 2. Side-effect classification and grants are server-owned. Request-level
        // risk/approval fields are retained only for wire compatibility and ignored.
        let side_effect_level = trusted_side_effect_level(&step.tool_name, store);
        if !trusted_tool_grant(&step.tool_name, &side_effect_level)
            && side_effect_level != "readonly"
        {
            return WorkflowResponse {
                status: "paused".to_string(),
                completed_steps: idx,
                paused_at_step: Some(idx),
                results,
                error: Some(format!(
                    "Workflow paused: server policy has not granted {} execution for {}",
                    side_effect_level, step.tool_name
                )),
            };
        }

        // 3. Schema Pre-Validation via Verifier
        if let Ok(Some(card)) = store.get_tool_card(&step.tool_name) {
            if let Err(e) =
                verifier.validate_args_against_schema(&step.args, &card.full_schema_json)
            {
                return WorkflowResponse {
                    status: "failed".to_string(),
                    completed_steps: idx,
                    paused_at_step: Some(idx),
                    results,
                    error: Some(format!("Schema validation failed at step {idx}: {e}")),
                };
            }
        }

        // 4. Failure Memory Check
        let args_hash = compute_canonical_args_hash(&step.args);
        if tuning.failure_loop_guard && failure_memory.is_blocked(&session_id, &step.tool_name, &args_hash) {
            return WorkflowResponse {
                status: "failed".to_string(),
                completed_steps: idx,
                paused_at_step: Some(idx),
                results,
                error: Some(format!(
                    "Step {idx} blocked by Failure Memory for tool '{}'",
                    step.tool_name
                )),
            };
        }

        // 5. Execute Step Pipeline
        let tool_req = ToolExecuteRequest {
            tool_call_id: Some(format!("wf-step-{}-{idx}", session_id)),
            session_id: Some(session_id.clone()),
            tool_name: step.tool_name.clone(),
            args: step.args.clone(),
            side_effect_level: Some(side_effect_level.clone()),
            idempotency_key: step.idempotency_key.clone(),
            server_version: step.server_version.clone(),
            approved: None,
            allow_write: None,
            allow_destructive: None,
            ttl: step.ttl,
            mock_output: step.mock_output.clone(),
            simulate_failure: None,
            approval_id: None,
        };

        let step_resp = crate::executor::execute_tool_pipeline_tuned(
            tool_req,
            store,
            airlock,
            cache,
            failure_memory,
            verifier,
            tuning,
        );

        // Record execution node into task_nodes
        let run_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let node_id = format!("wf-node-{}-{}-{idx}", session_id, run_ms);
        let status_str = if step_resp.success {
            "completed"
        } else {
            "failed"
        };
        let _ = store.upsert_task_node(&TaskNode {
            id: node_id,
            session_id: session_id.clone(),
            node_type: "ToolCall".to_string(),
            status: status_str.to_string(),
            summary: format!(
                "Workflow step {idx}: {} ({})",
                step.tool_name, step_resp.summary
            ),
            provenance_id: step_resp.raw_artifact_id.clone(),
        });

        if !step_resp.success {
            results.push(step_resp);
            return WorkflowResponse {
                status: "failed".to_string(),
                completed_steps: idx,
                paused_at_step: Some(idx),
                results,
                error: Some(format!("Workflow step {idx} execution failed")),
            };
        }

        results.push(step_resp);
    }

    WorkflowResponse {
        status: "completed".to_string(),
        completed_steps: req.steps.len(),
        paused_at_step: None,
        results,
        error: None,
    }
}
