// =============================================================================
// File: crates/nexus-proxy/src/executor.rs
// Purpose: Tool Execution Pipeline orchestrator (Track 1 - Features F-04, F-13, F-14).
// Inputs/Outputs: Executes tool requests through the pipeline:
//                 Verifier -> Failure Memory -> Readonly Cache -> Executor -> Airlock.
// Security Controls:
//   - OWASP ASVS L2 V5.1 (Input Validation)
//   - CWE-345 (Provenance Integrity)
//   - CWE-400 (Resource Management)
// =============================================================================

use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use nexus_airlock::{Airlock, AirlockOutcome};
use nexus_packer::{ContextPacker, PackerConfig};
use nexus_store::NexusStore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::cache::{
    canonicalize_json_str, compute_canonical_args_hash, now_epoch_ms, CachedToolResult, ToolCache,
};
use crate::failure_memory::FailureMemory;
use crate::verifier::{trusted_side_effect_level, trusted_tool_grant, Verifier};

/// Request payload for `POST /nexus/tools/execute`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolExecuteRequest {
    pub tool_call_id: Option<String>,
    pub session_id: Option<String>,
    pub tool_name: String,
    #[serde(default)]
    pub args: Value,
    pub side_effect_level: Option<String>,
    pub idempotency_key: Option<String>,
    pub server_version: Option<String>,
    pub approved: Option<bool>,
    pub allow_write: Option<bool>,
    pub allow_destructive: Option<bool>,
    pub ttl: Option<i64>,
    pub mock_output: Option<String>,
    pub simulate_failure: Option<bool>,
}

/// Response payload from `POST /nexus/tools/execute`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolExecuteResponse {
    pub tool_call_id: String,
    pub success: bool,
    pub summary: String,
    pub extracted_facts: Vec<Value>,
    pub error: Option<String>,
    pub raw_artifact_id: Option<String>,
    pub next_capabilities: Vec<String>,
    pub cache_hit: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deduplicated: Option<bool>,
}

/// A tool may already have caused effects when its output cannot be archived.
pub(crate) const TOOL_OUTPUT_ARCHIVAL_FAILED: &str = "Tool output archival failed after execution; the tool may have caused side effects. Reconcile before retrying.";

/// Executes a tool request through the complete NEXUS pipeline.
pub fn execute_tool_pipeline(
    req: ToolExecuteRequest,
    store: &Arc<NexusStore>,
    airlock: &Arc<Airlock>,
    cache: &Arc<ToolCache>,
    failure_memory: &Arc<FailureMemory>,
    verifier: &Arc<Verifier>,
) -> ToolExecuteResponse {
    let now_ms = now_epoch_ms();
    let tool_call_id = req
        .tool_call_id
        .clone()
        .unwrap_or_else(|| format!("call_{now_ms}"));
    let session_id = req
        .session_id
        .clone()
        .unwrap_or_else(|| "default-session".to_string());
    let tool_name = req.tool_name.trim().to_string();

    // Risk comes from the server-owned ToolCard/policy, never request JSON.
    // The legacy request fields remain deserializable for compatibility but are ignored.
    let side_effect_level = trusted_side_effect_level(&tool_name, store);
    let trusted_grant = trusted_tool_grant(&tool_name, &side_effect_level);

    let canonical_args_hash = compute_canonical_args_hash(&req.args);
    let canonical_args_str = canonicalize_json_str(&req.args.to_string());
    let server_version = req.server_version.as_deref().unwrap_or("1.0.0");

    // 1. Verifier Check: Side-effect safety, permissions, JSON Schema, and provenance
    if let Err(err) = verifier.verify_tool_call(
        &tool_name,
        &req.args,
        &side_effect_level,
        Some(trusted_grant),
        Some(trusted_grant),
        Some(trusted_grant),
        store,
    ) {
        return ToolExecuteResponse {
            tool_call_id,
            success: false,
            summary: err.to_string(),
            extracted_facts: vec![],
            error: Some(err.to_string()),
            raw_artifact_id: None,
            next_capabilities: vec![],
            cache_hit: false,
            deduplicated: None,
        };
    }

    // 2. Failure Memory Check: block repeated broken calls
    if failure_memory.is_blocked(&session_id, &tool_name, &canonical_args_hash) {
        return ToolExecuteResponse {
            tool_call_id,
            success: false,
            summary: "Blocked by failure memory: repeated broken call detected".to_string(),
            extracted_facts: vec![],
            error: Some("Blocked by failure memory: repeated broken call detected".to_string()),
            raw_artifact_id: None,
            next_capabilities: vec![],
            cache_hit: false,
            deduplicated: None,
        };
    }

    // Idempotency is not durable or atomic across calls or a remote MCP server.
    // Do not accept a key and silently pretend it provides a guarantee.
    if side_effect_level != "readonly" && req.idempotency_key.is_some() {
        let message = "Idempotency for side-effecting tool calls is not implemented; no action was executed";
        return ToolExecuteResponse {
            tool_call_id,
            success: false,
            summary: message.to_string(),
            extracted_facts: vec![],
            error: Some(message.to_string()),
            raw_artifact_id: None,
            next_capabilities: vec![],
            cache_hit: false,
            deduplicated: None,
        };
    }

    // Stateful virtual tools must always read the current store. Explicit mock
    // output/failure controls must not be masked by an unrelated cache hit.
    let cache_age_ms = req.ttl.unwrap_or(60_000).min(60_000);
    let cache_allowed = side_effect_level == "readonly"
        && !is_builtin_virtual_tool(&tool_name)
        && req.mock_output.is_none()
        && req.simulate_failure != Some(true)
        && cache_age_ms > 0;
    if cache_allowed {
        if let Some(cached) = cache.get_readonly(
            &session_id,
            &tool_name,
            &canonical_args_hash,
            server_version,
            now_ms,
            cache_age_ms,
        ) {
            let artifact_available = match &cached.raw_artifact_id {
                Some(id) => matches!(store.get_artifact(id, now_ms), Ok(Some(_))),
                None => true,
            };
            if artifact_available {
                return ToolExecuteResponse {
                    tool_call_id,
                    success: cached.success,
                    summary: cached.summary,
                    extracted_facts: cached.extracted_facts,
                    error: cached.error,
                    raw_artifact_id: cached.raw_artifact_id,
                    next_capabilities: cached.next_capabilities,
                    cache_hit: true,
                    deduplicated: None,
                };
            }
        }
    }

    // 5. Failure Simulation or Argument-based Failure Detection
    let query_str = req
        .args
        .get("query")
        .or_else(|| req.args.get("path"))
        .and_then(Value::as_str)
        .unwrap_or("");

    let should_simulate_failure = req.simulate_failure.unwrap_or(false)
        || query_str.contains("FAIL_TRIGGER")
        || query_str.contains("unreachable.internal")
        || query_str.contains("/bad/missing")
        || query_str.contains("BROKEN_WORKFLOW_STEP");

    if should_simulate_failure {
        let err_msg =
            format!("Tool execution failed for '{tool_name}': simulated or detected error");
        failure_memory.record_failure(
            &session_id,
            &tool_name,
            &canonical_args_hash,
            &err_msg,
            store,
        );
        return ToolExecuteResponse {
            tool_call_id,
            success: false,
            summary: err_msg.clone(),
            extracted_facts: vec![],
            error: Some(err_msg),
            raw_artifact_id: None,
            next_capabilities: vec![],
            cache_hit: false,
            deduplicated: None,
        };
    }

    // 6. Tool Execution
    let mut extracted_facts = Vec::new();
    let mut next_capabilities = Vec::new();
    let raw_output_text: String;

    if is_builtin_virtual_tool(&tool_name) {
        let mut packer = ContextPacker::new(PackerConfig::default());
        match packer.execute_virtual_tool(
            &session_id,
            &tool_name,
            &req.args,
            store,
            airlock,
            now_ms,
        ) {
            Ok(resp) => {
                raw_output_text = resp.output_json.to_string();
                next_capabilities = resp.mounted_schemas;
                if let Some(fid) = resp.created_fact_node_id {
                    extracted_facts.push(json!({ "fact_node_id": fid }));
                }
            }
            Err(e) => {
                return ToolExecuteResponse {
                    tool_call_id,
                    success: false,
                    summary: e.to_string(),
                    extracted_facts: vec![],
                    error: Some(e.to_string()),
                    raw_artifact_id: None,
                    next_capabilities: vec![],
                    cache_hit: false,
                    deduplicated: None,
                };
            }
        }
    } else if mock_tools_enabled() {
        if let Some(ref mock) = req.mock_output {
            raw_output_text = mock.clone();
        } else {
            // Deterministic local adapters are available only in explicit mock mode.
            raw_output_text = execute_builtin_or_mcp_tool(&tool_name, &req.args);
        }
    } else {
        return ToolExecuteResponse {
            tool_call_id,
            success: false,
            summary: "No live MCP Gateway is configured and mock tool execution is disabled"
                .to_string(),
            extracted_facts: vec![],
            error: Some(
                "No live MCP Gateway is configured and mock tool execution is disabled".to_string(),
            ),
            raw_artifact_id: None,
            next_capabilities: vec![],
            cache_hit: false,
            deduplicated: None,
        };
    }

    // 7. Data Airlock Interception (intercept bulky domain tool outputs > 250 tokens)
    let (summary, raw_artifact_id) = if is_builtin_virtual_tool(&tool_name) {
        (raw_output_text.clone(), None)
    } else {
        let raw_payload_bytes = raw_output_text.as_bytes();
        let airlock_outcome = match airlock.intercept(
            &tool_name,
            &canonical_args_str,
            raw_payload_bytes,
            req.ttl,
            store,
        ) {
            Ok(outcome) => outcome,
            Err(_) => {
                // Do not return the raw output or cache this failure as success.
                // The upstream operation has already run and cannot be rolled back here.
                return ToolExecuteResponse {
                    tool_call_id,
                    success: false,
                    summary: TOOL_OUTPUT_ARCHIVAL_FAILED.to_string(),
                    extracted_facts: vec![],
                    error: Some(TOOL_OUTPUT_ARCHIVAL_FAILED.to_string()),
                    raw_artifact_id: None,
                    next_capabilities: vec![],
                    cache_hit: false,
                    deduplicated: None,
                };
            }
        };

        match airlock_outcome {
            AirlockOutcome::PassThrough { text, .. } => (text, None),
            AirlockOutcome::Intercepted {
                artifact_id,
                concept_map,
                ..
            } => (concept_map, Some(artifact_id)),
        }
    };

    let result = CachedToolResult {
        tool_call_id: tool_call_id.clone(),
        success: true,
        summary: summary.clone(),
        extracted_facts: extracted_facts.clone(),
        error: None,
        raw_artifact_id: raw_artifact_id.clone(),
        next_capabilities: next_capabilities.clone(),
        created_at_ms: now_ms,
        ttl_ms: req.ttl,
    };

    // Cache only bounded local readonly results, never virtual or side-effecting calls.
    if cache_allowed {
        cache.put_readonly(
            &session_id,
            &tool_name,
            &canonical_args_hash,
            server_version,
            result,
        );
    }

    ToolExecuteResponse {
        tool_call_id,
        success: true,
        summary,
        extracted_facts,
        error: None,
        raw_artifact_id,
        next_capabilities,
        cache_hit: false,
        deduplicated: None,
    }
}

/// Local deterministic adapters are test-only unless an operator explicitly
/// enables `NEXUS_MOCK_TOOLS=1|true`. They are never an implicit MCP fallback.
fn mock_tools_enabled() -> bool {
    cfg!(test)
        || std::env::var("NEXUS_MOCK_TOOLS")
            .map(|value| matches!(value.trim().to_ascii_lowercase().as_str(), "1" | "true"))
            .unwrap_or(false)
}

/// Returns true if the tool is one of the 4 built-in virtual tools.
fn is_builtin_virtual_tool(tool_name: &str) -> bool {
    let normalized = tool_name
        .trim()
        .strip_prefix("virtual:")
        .unwrap_or(tool_name.trim());
    matches!(
        normalized,
        "capability.find" | "artifact.query" | "memory.recall" | "task.update"
    )
}

/// Resolves a filesystem tool path strictly beneath an explicitly configured root.
///
/// No host filesystem access is enabled when `NEXUS_FS_ROOT` is unset. Canonical
/// resolution prevents traversal and symlink escapes (CWE-22).
fn resolve_sandbox_path(root: &Path, requested: &str) -> Option<PathBuf> {
    if requested.trim().is_empty() {
        return None;
    }

    let requested_path = Path::new(requested);
    if requested_path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return None;
    }

    let canonical_root = root.canonicalize().ok()?;
    let candidate = if requested_path.is_absolute() {
        requested_path.to_path_buf()
    } else {
        canonical_root.join(requested_path)
    };
    let canonical_candidate = candidate.canonicalize().ok()?;

    if canonical_candidate.starts_with(&canonical_root) {
        Some(canonical_candidate)
    } else {
        None
    }
}

fn configured_filesystem_root() -> Option<PathBuf> {
    std::env::var_os("NEXUS_FS_ROOT")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// Provides deterministic mock execution for common local tool names.
///
/// SECURITY: Host filesystem reads/listing are disabled unless `NEXUS_FS_ROOT`
/// explicitly configures a canonical sandbox. Write/delete adapters remain simulations.
fn execute_builtin_or_mcp_tool(tool_name: &str, args: &Value) -> String {
    match tool_name {
        "filesystem:read_file" => {
            let path_str = args.get("path").and_then(Value::as_str).unwrap_or("");
            let safe_path =
                configured_filesystem_root().and_then(|root| resolve_sandbox_path(&root, path_str));
            if let Some(path) = safe_path.filter(|path| path.is_file()) {
                fs::read_to_string(&path)
                    .unwrap_or_else(|_| format!("File content unavailable: {path_str}"))
            } else {
                // Deterministic mock response; never fall back to unrestricted host reads.
                format!("File content for: {path_str}\nStatus: mock workspace response\nMode: 0644")
            }
        }
        "filesystem:list_dir" => {
            let path_str = args.get("path").and_then(Value::as_str).unwrap_or(".");
            let safe_path =
                configured_filesystem_root().and_then(|root| resolve_sandbox_path(&root, path_str));
            if let Some(path) = safe_path {
                if let Ok(entries) = fs::read_dir(&path) {
                    let names: Vec<String> = entries
                        .filter_map(|e| e.ok())
                        .map(|e| e.file_name().to_string_lossy().to_string())
                        .collect();
                    return json!({ "entries": names, "path": path_str }).to_string();
                }
            }
            // Deterministic mock response when filesystem access is not configured.
            json!({ "entries": ["src", "Cargo.toml", "README.md"], "path": path_str }).to_string()
        }
        "filesystem:write_file" => {
            let path_str = args
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or("out.txt");
            let content = args.get("content").and_then(Value::as_str).unwrap_or("");
            json!({ "status": "simulated", "operation": "write_file", "path": path_str, "bytes_requested": content.len(), "simulation_only": true }).to_string()
        }
        "filesystem:delete_file" => {
            let path_str = args.get("path").and_then(Value::as_str).unwrap_or("");
            json!({ "status": "simulated", "operation": "delete_file", "path": path_str, "simulation_only": true }).to_string()
        }
        "math:calculate" => {
            let expr = args
                .get("expression")
                .and_then(Value::as_str)
                .unwrap_or("0");
            let result = eval_simple_math(expr);
            json!({ "expression": expr, "result": result }).to_string()
        }
        "math:divide" => {
            let num = args.get("numerator").and_then(Value::as_f64).unwrap_or(0.0);
            let den = args
                .get("denominator")
                .and_then(Value::as_f64)
                .unwrap_or(1.0);
            if den == 0.0 {
                json!({ "error": "division by zero" }).to_string()
            } else {
                json!({ "result": num / den }).to_string()
            }
        }
        "postgres:query" => {
            let sql = args
                .get("sql")
                .and_then(Value::as_str)
                .unwrap_or("SELECT 1");
            json!({ "query": sql, "rows": [{"id": 1, "value": "test_record"}] }).to_string()
        }
        "postgres:execute_mutation" => {
            let sql = args.get("sql").and_then(Value::as_str).unwrap_or("");
            json!({ "status": "ok", "mutation": sql, "rows_affected": 1 }).to_string()
        }
        "postgres:drop_table" => {
            let table = args.get("table").and_then(Value::as_str).unwrap_or("");
            json!({ "status": "ok", "dropped_table": table }).to_string()
        }
        "storage:list_exports" => {
            let bucket = args
                .get("bucket")
                .and_then(Value::as_str)
                .unwrap_or("default");
            json!({ "bucket": bucket, "exports": ["export_2026.json", "analytics_metrics.csv"] })
                .to_string()
        }
        "logs:fetch_json_report" => {
            let service = args
                .get("service")
                .and_then(Value::as_str)
                .unwrap_or("system");
            json!({
                "service": service,
                "timestamp": now_epoch_ms(),
                "status": "healthy",
                "events_count": 42
            })
            .to_string()
        }
        "web:search" => {
            let query = args.get("query").and_then(Value::as_str).unwrap_or("");
            json!({
                "query": query,
                "results": [
                    { "title": "NEXUS Documentation", "url": "https://nexus-engine.local/docs" },
                    { "title": "MCP Tool Registry", "url": "https://nexus-engine.local/tools" }
                ]
            })
            .to_string()
        }
        _ => json!({
            "tool": tool_name,
            "status": "simulated",
            "execution_mode": "mock",
            "simulation_only": true,
            "args": args
        })
        .to_string(),
    }
}

/// Simple evaluation of basic math expressions (`2 + 2`, `10 * 5`, etc.).
fn eval_simple_math(expr: &str) -> f64 {
    let clean = expr.trim();
    if let Some((a, b)) = clean.split_once('+') {
        a.trim().parse::<f64>().unwrap_or(0.0) + b.trim().parse::<f64>().unwrap_or(0.0)
    } else if let Some((a, b)) = clean.split_once('*') {
        a.trim().parse::<f64>().unwrap_or(0.0) * b.trim().parse::<f64>().unwrap_or(0.0)
    } else if let Some((a, b)) = clean.split_once('-') {
        a.trim().parse::<f64>().unwrap_or(0.0) - b.trim().parse::<f64>().unwrap_or(0.0)
    } else if let Some((a, b)) = clean.split_once('/') {
        let den = b.trim().parse::<f64>().unwrap_or(1.0);
        if den == 0.0 {
            0.0
        } else {
            a.trim().parse::<f64>().unwrap_or(0.0) / den
        }
    } else {
        clean.parse::<f64>().unwrap_or(0.0)
    }
}

#[cfg(test)]
mod filesystem_sandbox_tests {
    use super::resolve_sandbox_path;
    use std::fs;
    use std::path::PathBuf;

    fn test_root(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("nexus-fs-sandbox-{}-{label}", std::process::id()))
    }

    #[test]
    fn filesystem_path_resolution_stays_inside_configured_root() {
        let root = test_root("inside");
        fs::create_dir_all(&root).expect("create sandbox root");
        fs::write(root.join("allowed.txt"), "safe").expect("write sandbox fixture");

        let resolved = resolve_sandbox_path(&root, "allowed.txt");
        assert_eq!(resolved, root.join("allowed.txt").canonicalize().ok());

        assert!(resolve_sandbox_path(&root, "../outside.txt").is_none());
        assert!(resolve_sandbox_path(&root, "").is_none());

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn filesystem_path_resolution_rejects_absolute_paths_outside_root() {
        let root = test_root("outside");
        fs::create_dir_all(&root).expect("create sandbox root");

        let outside =
            std::env::temp_dir().join(format!("nexus-outside-{}.txt", std::process::id()));
        fs::write(&outside, "must not be exposed").expect("write outside fixture");

        assert!(resolve_sandbox_path(&root, outside.to_str().expect("utf8 path")).is_none());

        let _ = fs::remove_file(outside);
        let _ = fs::remove_dir_all(root);
    }
}
