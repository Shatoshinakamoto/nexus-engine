// =============================================================================
// File: crates/nexus-proxy/src/routes/workflows.rs
// Purpose: Declarative workflow execution, including guarded Gateway dispatch.
// Security: Caller risk/approval fields are ignored; each step uses trusted
//          ToolCard/operator policy and Gateway-backed external calls. A step's
//          `approval_id` is only passed on: the gateway decides whether it fits
//          the call. A step that the gateway holds pauses the run (CWE-862).
// Security references: CWE-862 (missing authorization), CWE-20 (input validation).
// =============================================================================

use axum::extract::State;
use axum::response::IntoResponse;
use axum::Json;
use nexus_store::TaskNode;

use super::tools::{execute_gateway_tool, is_virtual_tool, APPROVAL_REQUIRED};
use crate::error::ProxyError;
use crate::executor::{execute_tool_pipeline_tuned, ToolExecuteRequest, ToolExecuteResponse};
use crate::server::AppState;
use crate::verifier::{trusted_side_effect_level, trusted_tool_grant};
use crate::workflows::{
    execute_workflow_pipeline_tuned, next_workflow_run_id, WorkflowRequest, WorkflowResponse,
};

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
