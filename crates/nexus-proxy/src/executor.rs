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

/// `NTI-8`: token budget of a folded tool output (the study's winning setting: 18/19 asks answerable without a
/// follow-up query, 28% fewer tokens than Concept Map + follow-ups).
pub const AIRLOCK_FOLD_BUDGET_TOKENS: usize = 250;

/// `NTI-8`: query-aware folding is opt-in (`NEXUS_AIRLOCK_FOLD=1`); the Concept Map stays the default.
fn airlock_fold_enabled() -> bool {
    std::env::var("NEXUS_AIRLOCK_FOLD")
        .map(|v| v == "1")
        .unwrap_or(false)
}

/// `NTI-8`: the text the fold ranks lines by: the agent's ask, else the call's string arguments.
/// SECURITY: bounded to 2,000 characters (CWE-400); it is only searched for, never executed or echoed raw.
fn fold_ask(ask: Option<&str>, args: &Value) -> String {
    let mut s = match ask {
        Some(a) if !a.trim().is_empty() => a.to_string(),
        _ => {
            let mut parts = Vec::new();
            collect_strings(args, &mut parts, 0);
            parts.join(" ")
        }
    };
    if s.len() > 2000 {
        let mut end = 2000;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

fn collect_strings(v: &Value, out: &mut Vec<String>, depth: usize) {
    if depth > 4 || out.len() >= 32 {
        return;
    }
    match v {
        Value::String(s) => out.push(s.chars().take(256).collect()),
        Value::Array(a) => a.iter().for_each(|x| collect_strings(x, out, depth + 1)),
        Value::Object(o) => o.values().for_each(|x| collect_strings(x, out, depth + 1)),
        _ => {}
    }
}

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
    /// Owner approval id from the MCP gateway (32 hex characters), sent again with a call that the gateway held
    /// for approval (backend idea 11). Ignored by local tools.
    #[serde(default)]
    pub approval_id: Option<String>,
    /// `NTI-8`: the agent's ask this tool call serves (optional, at most 2,000 characters used). With
    /// `NEXUS_AIRLOCK_FOLD=1`, a large output is folded for this ask (kept lines verbatim) instead of being replaced
    /// by the Concept Map; without an ask the string values of `args` stand in for it.
    #[serde(default)]
    pub ask: Option<String>,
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
    /// The id of the held call when the MCP gateway or the proxy's own gate waits for the owner's approval (`error`
    /// is then `approval_required` and nothing ran): 32 lowercase hex characters. A caller reads it here, never out of
    /// the text of `summary`, which says in which field it goes back (`approval_id` for the gateway, `mcp_nx_approval`
    /// for the proxy). The id alone approves nothing; it is spent by one call with exactly the approved arguments
    /// (CWE-294, CWE-345).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
}

/// `error` of a call that waits for a person's approval, at the MCP gateway or at the proxy's own gate
/// (`mcp_nx::exec_gate`). Nothing ran.
pub(crate) const APPROVAL_REQUIRED: &str = "approval_required";

/// A tool may already have caused effects when its output cannot be archived.
pub(crate) const TOOL_OUTPUT_ARCHIVAL_FAILED: &str = "Tool output archival failed after execution; the tool may have caused side effects. Reconcile before retrying.";

/// Executes a tool request through the complete NEXUS pipeline using default tuning.
pub fn execute_tool_pipeline(
    req: ToolExecuteRequest,
    store: &Arc<NexusStore>,
    airlock: &Arc<Airlock>,
    cache: &Arc<ToolCache>,
    failure_memory: &Arc<FailureMemory>,
    verifier: &Arc<Verifier>,
) -> ToolExecuteResponse {
    execute_tool_pipeline_tuned(
        req,
        store,
        airlock,
        cache,
        failure_memory,
        verifier,
        &crate::ProxyRuntimeTuning::default(),
    )
}

/// Executes a tool request through the complete NEXUS pipeline honoring live [`crate::ProxyRuntimeTuning`].
///
/// Wraps the pipeline core with the opt-in stagnation escape (CAP-430, `stagnation.rs`): a call
/// that made no progress twice in a row is refused until the agent changes strategy, and a
/// successful step that completes a zero-progress streak carries the pivot in
/// `next_capabilities` (`pivot:blocked:<tool>`, `pivot:slice:<id>`) and a note in `summary`.
/// When the escape is off (default) this is exactly the core pipeline.
///
/// Security: the escape only ever refuses (fail closed for the stagnant call, CWE-835); it
/// hashes tool output and never echoes it (CWE-532).
pub fn execute_tool_pipeline_tuned(
    req: ToolExecuteRequest,
    store: &Arc<NexusStore>,
    airlock: &Arc<Airlock>,
    cache: &Arc<ToolCache>,
    failure_memory: &Arc<FailureMemory>,
    verifier: &Arc<Verifier>,
    tuning: &crate::ProxyRuntimeTuning,
) -> ToolExecuteResponse {
    if !crate::stagnation::enabled() {
        return execute_tool_pipeline_core(
            req,
            store,
            airlock,
            cache,
            failure_memory,
            verifier,
            tuning,
        );
    }
    let session_id = req
        .session_id
        .clone()
        .unwrap_or_else(|| "default-session".to_string());
    let tool_name = req.tool_name.trim().to_string();
    let args_hash = compute_canonical_args_hash(&req.args);
    // SECURITY: refuse a call that is blocked by an active pivot before anything runs (CWE-835).
    if let Some(msg) = crate::stagnation::before_call(&session_id, &tool_name, &args_hash) {
        let now_ms = now_epoch_ms();
        return ToolExecuteResponse {
            tool_call_id: req
                .tool_call_id
                .clone()
                .unwrap_or_else(|| format!("call_{now_ms}")),
            success: false,
            summary: msg.clone(),
            extracted_facts: vec![],
            error: Some(msg),
            raw_artifact_id: None,
            next_capabilities: vec![],
            cache_hit: false,
            deduplicated: None,
            approval_id: None,
        };
    }
    let mut resp =
        execute_tool_pipeline_core(req, store, airlock, cache, failure_memory, verifier, tuning);
    if resp.success {
        let units = crate::stagnation::step_units(
            &resp.summary,
            &resp.extracted_facts,
            resp.raw_artifact_id.as_deref(),
        );
        if let Some(progress) =
            crate::stagnation::after_call(&session_id, &tool_name, &args_hash, &units)
        {
            if let Some(p) = progress.pivot {
                for (tool, _) in &p.blocked_calls {
                    resp.next_capabilities.push(format!("pivot:blocked:{tool}"));
                }
                if let Some(to) = &p.to_slice {
                    resp.next_capabilities.push(format!("pivot:slice:{to}"));
                }
                resp.summary.push_str(
                    "\n[stagnation escape] two steps in a row added no new state; the repeated call is now refused until progress resumes. Change strategy.",
                );
            }
        }
    }
    resp
}

/// The pipeline itself (verifier, failure memory, cache, execution, airlock).
fn execute_tool_pipeline_core(
    req: ToolExecuteRequest,
    store: &Arc<NexusStore>,
    airlock: &Arc<Airlock>,
    cache: &Arc<ToolCache>,
    failure_memory: &Arc<FailureMemory>,
    verifier: &Arc<Verifier>,
    tuning: &crate::ProxyRuntimeTuning,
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
    if let Err(err) = verifier.verify_tool_call_for_session(
        Some(&session_id),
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
            approval_id: None,
        };
    }

    // 2. Failure Memory Check: block repeated broken calls when loop guard is enabled
    if tuning.failure_loop_guard
        && failure_memory.is_blocked(&session_id, &tool_name, &canonical_args_hash)
    {
        // LRN-3: the refusal carries the lesson's known fix (reference text) when one exists.
        let msg = failure_memory.blocked_message(&session_id, &tool_name, &canonical_args_hash);
        return ToolExecuteResponse {
            tool_call_id,
            success: false,
            summary: msg.clone(),
            extracted_facts: vec![],
            error: Some(msg),
            raw_artifact_id: None,
            next_capabilities: vec![],
            cache_hit: false,
            deduplicated: None,
            approval_id: None,
        };
    }

    // Idempotency is not durable or atomic across calls or a remote MCP server.
    // Do not accept a key and silently pretend it provides a guarantee.
    if side_effect_level != "readonly" && req.idempotency_key.is_some() {
        let message =
            "Idempotency for side-effecting tool calls is not implemented; no action was executed";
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
            approval_id: None,
        };
    }

    // Stateful virtual tools must always read the current store. Explicit mock
    // output/failure controls must not be masked by an unrelated cache hit.
    let tuned_max_ttl_ms = tuning.readonly_cache_ttl_ms.min(i64::MAX as u64) as i64;
    let cache_age_ms = req
        .ttl
        .map(|v| v.min(tuned_max_ttl_ms))
        .unwrap_or(tuned_max_ttl_ms);
    let cache_allowed = tuning.semantic_cache_enabled
        && side_effect_level == "readonly"
        && !is_builtin_virtual_tool(&tool_name)
        && req.mock_output.is_none()
        && req.simulate_failure != Some(true)
        && cache_age_ms > 0;
    // A call that may change something makes stored answers out of date, in every session, from now until it ends.
    let _change = (side_effect_level != "readonly").then(|| cache.begin_change());
    let seen_changes = cache.changes();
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
                Some(id) => store.artifact_exists(id, now_ms).unwrap_or(false),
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
                    approval_id: None,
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
            approval_id: None,
        };
    }

    // 6. Tool Execution
    let mut extracted_facts = Vec::new();
    let mut next_capabilities = Vec::new();
    let raw_output_text: String;
    let tuned_airlock_holder;
    let effective_airlock: &Airlock =
        if tuning.airlock_threshold == crate::ProxyRuntimeTuning::default().airlock_threshold {
            airlock.as_ref()
        } else {
            tuned_airlock_holder = Airlock::with_threshold(tuning.airlock_threshold);
            &tuned_airlock_holder
        };

    if is_builtin_virtual_tool(&tool_name) {
        let mut packer_cfg = PackerConfig {
            working_memory_word_budget: tuning.working_memory_max_words.max(48),
            working_memory_token_budget: tuning.token_budget.clamp(64, 4096),
            episodic_recall_budget_tokens: tuning.episodic_recall_budget_tokens,
            top_k_tools: tuning.top_k_tools,
            ..Default::default()
        };
        if let Some(ref sys) = tuning.system_instructions_override {
            packer_cfg.system_instructions = sys.clone();
        }
        let mut packer = ContextPacker::new(packer_cfg);
        match packer.execute_virtual_tool(
            &session_id,
            &tool_name,
            &req.args,
            store,
            effective_airlock,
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
                    approval_id: None,
                };
            }
        }
    } else if mock_tools_enabled() {
        if let Some(ref mock) = req.mock_output {
            raw_output_text = mock.clone();
        } else {
            // Deterministic local adapters are available only in explicit mock mode.
            match execute_builtin_or_mcp_tool(&tool_name, &req.args, &session_id) {
                Ok(out) => raw_output_text = out,
                Err(err_msg) => {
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
                        approval_id: None,
                    };
                }
            }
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
            approval_id: None,
        };
    }

    // 7. Data Airlock Interception (intercept bulky domain tool outputs > threshold tokens)
    let (summary, raw_artifact_id) = if is_builtin_virtual_tool(&tool_name) {
        (raw_output_text.clone(), None)
    } else {
        let raw_payload_bytes = raw_output_text.as_bytes();
        let airlock_outcome = match effective_airlock.intercept(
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
                    approval_id: None,
                };
            }
        };

        match airlock_outcome {
            AirlockOutcome::PassThrough { text, .. } => (text, None),
            AirlockOutcome::Intercepted {
                artifact_id,
                concept_map,
                ..
            } => {
                // NTI-8 (opt-in, measured 2026-12-12): fold the output for the ask instead of the Concept Map.
                // The raw output is archived either way, so artifact.query still reaches every line.
                if airlock_fold_enabled() {
                    let ask = fold_ask(req.ask.as_deref(), &req.args);
                    (
                        nexus_airlock::fold::fold_for_query(
                            &raw_output_text,
                            &ask,
                            AIRLOCK_FOLD_BUDGET_TOKENS,
                            &artifact_id,
                        ),
                        Some(artifact_id),
                    )
                } else {
                    (concept_map, Some(artifact_id))
                }
            }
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
        // The lifetime from the settings, or the shorter one of this request.
        ttl_ms: Some(cache_age_ms),
    };

    // Cache only bounded local readonly results, never virtual or side-effecting calls.
    if cache_allowed {
        cache.put_readonly(
            seen_changes,
            &session_id,
            &tool_name,
            &canonical_args_hash,
            server_version,
            result,
        );
    }

    // Live events: ids only, never the output (CWE-200).
    if let Some(id) = raw_artifact_id.as_deref() {
        crate::events::airlock_captured(&session_id, "tool", id);
    }
    crate::events::tool_executed(&session_id, &tool_name, false, raw_artifact_id.as_deref());
    // LRN-3: a success after a failure with a recorded fix verifies that lesson (no-op when lessons are off).
    failure_memory.record_success(&session_id, &tool_name);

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
        approval_id: None,
    }
}

/// Largest file the built-in `filesystem:read_file` reads (1 MiB).
const MAX_BUILTIN_READ_BYTES: u64 = 1024 * 1024;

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
fn execute_builtin_or_mcp_tool(
    tool_name: &str,
    args: &Value,
    session_id: &str,
) -> Result<String, String> {
    // Backend idea 58: the session's own folder wins over the process-wide NEXUS_FS_ROOT.
    let root = crate::session_roots::root_for(session_id).or_else(configured_filesystem_root);
    match tool_name {
        "filesystem:read_file" => {
            let path_str = args.get("path").and_then(Value::as_str).unwrap_or("");
            if let Some(root) = root.as_deref() {
                let safe_path = resolve_sandbox_path(root, path_str).ok_or_else(|| {
                    format!("Path '{path_str}' is outside configured NEXUS_FS_ROOT or not found")
                })?;
                if !safe_path.is_file() {
                    return Err(format!("Path '{path_str}' is not a readable file"));
                }
                // SECURITY: size cap before reading, so one call cannot pull a huge file into memory (CWE-400).
                if fs::metadata(&safe_path)
                    .map(|m| m.len())
                    .unwrap_or(u64::MAX)
                    > MAX_BUILTIN_READ_BYTES
                {
                    return Err(format!(
                        "File '{path_str}' is larger than the 1 MiB read limit"
                    ));
                }
                fs::read_to_string(&safe_path)
                    .map_err(|e| format!("Failed reading file '{path_str}': {e}"))
            } else {
                // Deterministic mock response when NEXUS_FS_ROOT is not configured.
                Ok(format!(
                    "File content for: {path_str}\nStatus: mock workspace response\nMode: 0644"
                ))
            }
        }
        "filesystem:list_dir" => {
            let path_str = args.get("path").and_then(Value::as_str).unwrap_or(".");
            if let Some(root) = root.as_deref() {
                let safe_path = resolve_sandbox_path(root, path_str).ok_or_else(|| {
                    format!("Path '{path_str}' is outside configured NEXUS_FS_ROOT or not found")
                })?;
                let entries = fs::read_dir(&safe_path)
                    .map_err(|e| format!("Failed reading directory '{path_str}': {e}"))?;
                let names: Vec<String> = entries
                    .filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().to_string())
                    .collect();
                Ok(json!({ "entries": names, "path": path_str }).to_string())
            } else {
                // Deterministic mock response when filesystem access is not configured.
                Ok(
                    json!({ "entries": ["src", "Cargo.toml", "README.md"], "path": path_str })
                        .to_string(),
                )
            }
        }
        "filesystem:write_file" => {
            let path_str = args
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or("out.txt");
            let content = args.get("content").and_then(Value::as_str).unwrap_or("");
            Ok(json!({ "status": "simulated", "operation": "write_file", "path": path_str, "bytes_requested": content.len(), "simulation_only": true }).to_string())
        }
        "filesystem:delete_file" => {
            let path_str = args.get("path").and_then(Value::as_str).unwrap_or("");
            Ok(json!({ "status": "simulated", "operation": "delete_file", "path": path_str, "simulation_only": true }).to_string())
        }
        "math:calculate" => {
            let expr = args
                .get("expression")
                .and_then(Value::as_str)
                .ok_or_else(|| "math:calculate requires a string 'expression'".to_string())?;
            let result = eval_math_expression(expr)?;
            Ok(json!({
                "expression": expr,
                "result": result,
                "execution_mode": "local_ast_calculator"
            })
            .to_string())
        }
        "math:divide" => {
            let num = args
                .get("numerator")
                .and_then(Value::as_f64)
                .ok_or_else(|| "math:divide requires numeric 'numerator'".to_string())?;
            let den = args
                .get("denominator")
                .and_then(Value::as_f64)
                .ok_or_else(|| "math:divide requires numeric 'denominator'".to_string())?;
            if !num.is_finite() || !den.is_finite() {
                return Err("math:divide requires finite numeric operands".to_string());
            }
            if den == 0.0 {
                return Err("math:divide division by zero".to_string());
            }
            let quotient = num / den;
            if !quotient.is_finite() {
                return Err("math:divide result overflowed finite bounds".to_string());
            }
            Ok(json!({ "result": quotient, "execution_mode": "local_ast_calculator" }).to_string())
        }
        "postgres:query" => {
            let sql = args
                .get("sql")
                .and_then(Value::as_str)
                .unwrap_or("SELECT 1");
            Ok(json!({ "query": sql, "rows": [{"id": 1, "value": "test_record"}], "simulation_only": true }).to_string())
        }
        "postgres:execute_mutation" => {
            let sql = args.get("sql").and_then(Value::as_str).unwrap_or("");
            Ok(json!({ "status": "ok", "mutation": sql, "rows_affected": 1, "simulation_only": true }).to_string())
        }
        "postgres:drop_table" => {
            let table = args.get("table").and_then(Value::as_str).unwrap_or("");
            Ok(
                json!({ "status": "ok", "dropped_table": table, "simulation_only": true })
                    .to_string(),
            )
        }
        "storage:list_exports" => {
            let bucket = args
                .get("bucket")
                .and_then(Value::as_str)
                .unwrap_or("default");
            Ok(
                json!({ "bucket": bucket, "exports": ["export_2026.json", "analytics_metrics.csv"], "simulation_only": true })
                    .to_string(),
            )
        }
        "logs:fetch_json_report" => {
            let service = args
                .get("service")
                .and_then(Value::as_str)
                .unwrap_or("system");
            Ok(json!({
                "service": service,
                "timestamp": now_epoch_ms(),
                "status": "healthy",
                "events_count": 42,
                "simulation_only": true
            })
            .to_string())
        }
        "web:search" => {
            let query = args.get("query").and_then(Value::as_str).unwrap_or("");
            Ok(json!({
                "query": query,
                "results": [
                    { "title": "NEXUS Documentation", "url": "https://nexus-engine.local/docs" },
                    { "title": "MCP Tool Registry", "url": "https://nexus-engine.local/tools" }
                ],
                "simulation_only": true
            })
            .to_string())
        }
        _ => Ok(json!({
            "tool": tool_name,
            "status": "simulated",
            "execution_mode": "mock",
            "simulation_only": true,
            "args": args
        })
        .to_string()),
    }
}

/// Maximum expression byte length and parenthesis nesting depth for [`eval_math_expression`] (`CWE-400`).
const MAX_MATH_EXPR_BYTES: usize = 1024;
const MAX_MATH_NESTING_DEPTH: usize = 32;

/// Bounded recursive-descent arithmetic evaluator supporting `+`, `-`, `*`, `/`, `%`,
/// unary `+`/`-`, nested parentheses `(...)`, and decimal/scientific numbers.
///
/// # Security
/// - Enforces strict length (`<= 1024` bytes) and recursion depth (`<= 32`) limits (`CWE-400`).
/// - Rejects malformed syntax, trailing tokens, division/modulo by zero, and non-finite results (`CWE-20`, `D1`).
pub fn eval_math_expression(expr: &str) -> Result<f64, String> {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return Err("math expression must not be empty".to_string());
    }
    if trimmed.len() > MAX_MATH_EXPR_BYTES {
        return Err(format!(
            "math expression exceeds maximum length of {MAX_MATH_EXPR_BYTES} bytes"
        ));
    }

    struct MathParser<'a> {
        bytes: &'a [u8],
        pos: usize,
        depth: usize,
    }

    impl<'a> MathParser<'a> {
        fn skip_ws(&mut self) {
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
        }

        fn parse_expr(&mut self) -> Result<f64, String> {
            let mut left = self.parse_term()?;
            loop {
                self.skip_ws();
                if self.pos >= self.bytes.len() {
                    break;
                }
                let op = self.bytes[self.pos];
                if op == b'+' || op == b'-' {
                    self.pos += 1;
                    let right = self.parse_term()?;
                    left = if op == b'+' {
                        left + right
                    } else {
                        left - right
                    };
                    if !left.is_finite() {
                        return Err("arithmetic overflow in addition/subtraction".to_string());
                    }
                } else {
                    break;
                }
            }
            Ok(left)
        }

        fn parse_term(&mut self) -> Result<f64, String> {
            let mut left = self.parse_factor()?;
            loop {
                self.skip_ws();
                if self.pos >= self.bytes.len() {
                    break;
                }
                let op = self.bytes[self.pos];
                if op == b'*' || op == b'/' || op == b'%' {
                    self.pos += 1;
                    let right = self.parse_factor()?;
                    if (op == b'/' || op == b'%') && right == 0.0 {
                        return Err("division by zero".to_string());
                    }
                    left = match op {
                        b'*' => left * right,
                        b'/' => left / right,
                        b'%' => left % right,
                        _ => unreachable!(),
                    };
                    if !left.is_finite() {
                        return Err("arithmetic overflow in multiplication/division".to_string());
                    }
                } else {
                    break;
                }
            }
            Ok(left)
        }

        fn parse_factor(&mut self) -> Result<f64, String> {
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                return Err("unexpected end of math expression".to_string());
            }
            let b = self.bytes[self.pos];
            if b == b'+' || b == b'-' {
                if self.depth >= MAX_MATH_NESTING_DEPTH {
                    return Err("math expression nesting depth exceeded".to_string());
                }
                self.pos += 1;
                self.depth += 1;
                let val = self.parse_factor()?;
                self.depth -= 1;
                return Ok(if b == b'-' { -val } else { val });
            }
            if b == b'(' {
                if self.depth >= MAX_MATH_NESTING_DEPTH {
                    return Err("math expression parenthesis depth exceeded".to_string());
                }
                self.pos += 1;
                self.depth += 1;
                let val = self.parse_expr()?;
                self.depth -= 1;
                self.skip_ws();
                if self.pos >= self.bytes.len() || self.bytes[self.pos] != b')' {
                    return Err("unclosed '(' in math expression".to_string());
                }
                self.pos += 1;
                return Ok(val);
            }
            self.parse_number()
        }

        fn parse_number(&mut self) -> Result<f64, String> {
            self.skip_ws();
            let start = self.pos;
            let mut has_digit = false;
            let mut has_dot = false;
            while self.pos < self.bytes.len() {
                let c = self.bytes[self.pos];
                if c.is_ascii_digit() {
                    has_digit = true;
                    self.pos += 1;
                } else if c == b'.' && !has_dot {
                    has_dot = true;
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if has_digit
                && self.pos < self.bytes.len()
                && matches!(self.bytes[self.pos], b'e' | b'E')
            {
                let exp_pos = self.pos;
                self.pos += 1;
                if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'+' | b'-') {
                    self.pos += 1;
                }
                let mut has_exp_digit = false;
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    has_exp_digit = true;
                    self.pos += 1;
                }
                if !has_exp_digit {
                    self.pos = exp_pos;
                }
            }
            if !has_digit {
                return Err(format!("unexpected token at byte offset {start}"));
            }
            let num_str = std::str::from_utf8(&self.bytes[start..self.pos])
                .map_err(|_| "invalid UTF-8 in number".to_string())?;
            let val = num_str
                .parse::<f64>()
                .map_err(|_| format!("invalid number literal '{num_str}'"))?;
            if !val.is_finite() {
                return Err(format!("non-finite number literal '{num_str}'"));
            }
            Ok(val)
        }
    }

    let mut parser = MathParser {
        bytes: trimmed.as_bytes(),
        pos: 0,
        depth: 0,
    };
    let result = parser.parse_expr()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!(
            "unexpected trailing token at byte offset {}",
            parser.pos
        ));
    }
    if !result.is_finite() {
        return Err("non-finite calculation result".to_string());
    }
    Ok(result)
}

#[cfg(test)]
mod filesystem_sandbox_tests {
    use super::{eval_math_expression, resolve_sandbox_path};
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

    #[test]
    fn math_calculator_enforces_precedence_parentheses_and_rejects_invalid_inputs() {
        assert_eq!(eval_math_expression("2 + 2").unwrap(), 4.0);
        assert_eq!(eval_math_expression("1 + 2 * 3").unwrap(), 7.0);
        assert_eq!(eval_math_expression("(1 + 2) * 3").unwrap(), 9.0);
        assert_eq!(eval_math_expression("19 + 23").unwrap(), 42.0);
        assert_eq!(eval_math_expression("100 - 25 / 5 + 3 * 4").unwrap(), 107.0);
        assert_eq!(eval_math_expression("-5 + 12.5 * 2").unwrap(), 20.0);
        assert_eq!(eval_math_expression("17 % 5").unwrap(), 2.0);

        // Division by zero and malformed syntax must return Err, never 0.0
        assert!(eval_math_expression("1 / 0").is_err());
        assert!(eval_math_expression("10 % 0").is_err());
        assert!(eval_math_expression("hello").is_err());
        assert!(eval_math_expression("1 +").is_err());
        assert!(eval_math_expression("(1 + 2").is_err());
        assert!(eval_math_expression("1 2").is_err());
        assert!(eval_math_expression("").is_err());
    }
}

#[cfg(test)]
mod tuning_honored_tests {
    use super::{execute_tool_pipeline_tuned, ToolExecuteRequest};
    use crate::cache::ToolCache;
    use crate::failure_memory::FailureMemory;
    use crate::verifier::Verifier;
    use crate::ProxyRuntimeTuning;
    use nexus_airlock::Airlock;
    use nexus_store::NexusStore;
    use serde_json::json;
    use std::sync::Arc;

    #[test]
    fn execute_tool_pipeline_honors_cache_failure_guard_and_airlock_tuning() {
        let store = Arc::new(NexusStore::open_in_memory().unwrap());
        let airlock = Arc::new(Airlock::with_threshold(250));
        let cache = Arc::new(ToolCache::default());
        let fm = Arc::new(FailureMemory::default());
        let verifier = Arc::new(Verifier);

        let mut tuning = ProxyRuntimeTuning::default();

        // 1. Readonly cache hit when enabled with TTL > 0
        let first = execute_tool_pipeline_tuned(
            ToolExecuteRequest {
                tool_call_id: None,
                session_id: Some("t-sess".into()),
                tool_name: "math:calculate".into(),
                args: json!({"expression": "6 * 7"}),
                side_effect_level: None,
                idempotency_key: None,
                server_version: None,
                approved: None,
                allow_write: None,
                allow_destructive: None,
                ttl: None,
                mock_output: None,
                simulate_failure: None,
                approval_id: None,
                ask: None,
            },
            &store,
            &airlock,
            &cache,
            &fm,
            &verifier,
            &tuning,
        );
        assert!(first.success);
        assert!(!first.cache_hit);

        let second = execute_tool_pipeline_tuned(
            ToolExecuteRequest {
                tool_call_id: None,
                session_id: Some("t-sess".into()),
                tool_name: "math:calculate".into(),
                args: json!({"expression": "6 * 7"}),
                side_effect_level: None,
                idempotency_key: None,
                server_version: None,
                approved: None,
                allow_write: None,
                allow_destructive: None,
                ttl: None,
                mock_output: None,
                simulate_failure: None,
                approval_id: None,
                ask: None,
            },
            &store,
            &airlock,
            &cache,
            &fm,
            &verifier,
            &tuning,
        );
        assert!(second.cache_hit);

        // Disabling semantic_cache_enabled or readonly_cache_ttl_ms=0 bypasses cache
        tuning.semantic_cache_enabled = false;
        let third = execute_tool_pipeline_tuned(
            ToolExecuteRequest {
                tool_call_id: None,
                session_id: Some("t-sess".into()),
                tool_name: "math:calculate".into(),
                args: json!({"expression": "6 * 7"}),
                side_effect_level: None,
                idempotency_key: None,
                server_version: None,
                approved: None,
                allow_write: None,
                allow_destructive: None,
                ttl: None,
                mock_output: None,
                simulate_failure: None,
                approval_id: None,
                ask: None,
            },
            &store,
            &airlock,
            &cache,
            &fm,
            &verifier,
            &tuning,
        );
        assert!(!third.cache_hit);

        // 2. Failure loop guard blocks repeated failing call unless toggled off
        let fail_req = ToolExecuteRequest {
            tool_call_id: None,
            session_id: Some("t-sess".into()),
            tool_name: "math:calculate".into(),
            args: json!({"expression": "1 / 0"}),
            side_effect_level: None,
            idempotency_key: None,
            server_version: None,
            approved: None,
            allow_write: None,
            allow_destructive: None,
            ttl: None,
            mock_output: None,
            simulate_failure: Some(true),
            approval_id: None,
            ask: None,
        };
        let _ = execute_tool_pipeline_tuned(
            fail_req.clone(),
            &store,
            &airlock,
            &cache,
            &fm,
            &verifier,
            &tuning,
        );
        let blocked = execute_tool_pipeline_tuned(
            fail_req.clone(),
            &store,
            &airlock,
            &cache,
            &fm,
            &verifier,
            &tuning,
        );
        assert!(blocked
            .error
            .as_deref()
            .unwrap_or("")
            .contains("Blocked by failure memory"));

        tuning.failure_loop_guard = false;
        let unblocked = execute_tool_pipeline_tuned(
            fail_req, &store, &airlock, &cache, &fm, &verifier, &tuning,
        );
        assert!(unblocked
            .error
            .as_deref()
            .unwrap_or("")
            .contains("simulated or detected error"));

        // 3. Lowered airlock_threshold intercepts medium payloads dynamically
        tuning.airlock_threshold = 50;
        let medium_out = "token ".repeat(80);
        let intercepted = execute_tool_pipeline_tuned(
            ToolExecuteRequest {
                tool_call_id: None,
                session_id: Some("t-sess".into()),
                tool_name: "web:search".into(),
                args: json!({"query": "hello"}),
                side_effect_level: None,
                idempotency_key: None,
                server_version: None,
                approved: None,
                allow_write: None,
                allow_destructive: None,
                ttl: None,
                mock_output: Some(medium_out),
                simulate_failure: None,
                approval_id: None,
                ask: None,
            },
            &store,
            &airlock,
            &cache,
            &fm,
            &verifier,
            &tuning,
        );
        assert!(intercepted.success);
        assert!(intercepted.raw_artifact_id.is_some());
    }
}

/// LRN-3: Failure Memory with the experience memory on: a blocked call carries the known fix and a later
/// success verifies the lesson (summary written, raw errors cleared).
#[cfg(test)]
mod failure_lessons_tests {
    use super::{execute_tool_pipeline_tuned, ToolExecuteRequest};
    use crate::cache::ToolCache;
    use crate::failure_memory::FailureMemory;
    use crate::verifier::Verifier;
    use crate::ProxyRuntimeTuning;
    use nexus_airlock::Airlock;
    use nexus_store::NexusStore;
    use serde_json::json;
    use std::sync::Arc;

    fn req(expr: &str, fail: bool) -> ToolExecuteRequest {
        ToolExecuteRequest {
            tool_call_id: None,
            session_id: Some("lrn-sess".into()),
            tool_name: "math:calculate".into(),
            args: json!({"expression": expr}),
            side_effect_level: None,
            idempotency_key: None,
            server_version: None,
            approved: None,
            allow_write: None,
            allow_destructive: None,
            ttl: None,
            mock_output: None,
            simulate_failure: Some(fail),
            approval_id: None,
            ask: None,
        }
    }

    /// LRN-PC-4 follow-up: a fix recorded AFTER this session's failure shows on the next blocked call (the lesson is
    /// re-read at block time, not only cached at failure time).
    #[test]
    fn fix_recorded_after_the_failure_shows_on_the_blocked_retry() {
        let dir = std::env::temp_dir().join(format!("proxy-lessons-late-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("lessons.catdb");
        let store = Arc::new(NexusStore::open_in_memory().unwrap());
        let airlock = Arc::new(Airlock::with_threshold(250));
        let cache = Arc::new(ToolCache::default());
        let fm = Arc::new(FailureMemory::with_lessons_db(&db_path).unwrap());
        let verifier = Arc::new(Verifier);
        let tuning = ProxyRuntimeTuning::default();
        let run =
            |r| execute_tool_pipeline_tuned(r, &store, &airlock, &cache, &fm, &verifier, &tuning);

        assert!(!run(req("2 *", true)).success);
        let sig = fm
            .list_failures(Some("lrn-sess"))
            .pop()
            .unwrap()
            .lesson_signature
            .unwrap();
        // Blocked retry before any fix exists: plain refusal.
        let msg = run(req("2 *", false)).error.unwrap();
        assert!(!msg.contains("Known fix"), "{msg}");
        // A person records the fix while the session is still going.
        let mut db = nexus_catdb::CatDb::open(&db_path).unwrap();
        db.lesson_record_fix(&sig, "finish the product: write 2 * 3", "person", 1)
            .unwrap();
        let msg = run(req("2 *", false)).error.unwrap();
        assert!(
            msg.starts_with("Blocked by failure memory") && msg.contains("finish the product"),
            "{msg}"
        );
        assert_eq!(
            fm.list_failures(Some("lrn-sess"))
                .pop()
                .unwrap()
                .known_fix
                .as_deref(),
            Some("finish the product: write 2 * 3")
        );
    }

    #[test]
    fn blocked_call_carries_known_fix_and_success_verifies_lesson() {
        let dir = std::env::temp_dir().join(format!("proxy-lessons-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("lessons.catdb");
        let store = Arc::new(NexusStore::open_in_memory().unwrap());
        let airlock = Arc::new(Airlock::with_threshold(250));
        let cache = Arc::new(ToolCache::default());
        let fm = Arc::new(FailureMemory::with_lessons_db(&db_path).unwrap());
        let verifier = Arc::new(Verifier);
        let tuning = ProxyRuntimeTuning::default();
        let run =
            |r| execute_tool_pipeline_tuned(r, &store, &airlock, &cache, &fm, &verifier, &tuning);

        assert!(!run(req("1 +", true)).success);
        let rec = fm.list_failures(Some("lrn-sess")).pop().unwrap();
        let sig = rec
            .lesson_signature
            .clone()
            .expect("failure learned as a lesson");
        // A person records the fix (CLI / MCP do the same on the same file).
        let mut db = nexus_catdb::CatDb::open(&db_path).unwrap();
        db.lesson_record_fix(&sig, "close the expression: write 1 + 1", "person", 1)
            .unwrap();
        // The same broken call again: learned again (count 2) and now carries the fix.
        assert!(!run(req("1 + 2 +", true)).success);
        let blocked = run(req("1 + 2 +", false));
        assert!(!blocked.success);
        let msg = blocked.error.unwrap();
        assert!(
            msg.starts_with("Blocked by failure memory") && msg.contains("close the expression"),
            "{msg}"
        );
        // A success of the same tool in the session verifies the lesson and clears its raw errors.
        assert!(run(req("1 + 1", false)).success);
        let l = db.lesson_get(&sig).unwrap().unwrap();
        assert_eq!((l.status.as_str(), l.samples), ("verified", 0));
        // Without lessons, the refusal text is unchanged.
        let plain = FailureMemory::new();
        assert!(!plain.lessons_enabled());
        assert_eq!(
            plain.blocked_message("s", "t", "h"),
            "Blocked by failure memory: repeated broken call detected"
        );
    }
}

#[cfg(test)]
mod nti8_fold_tests {
    use super::{fold_ask, AIRLOCK_FOLD_BUDGET_TOKENS};
    use serde_json::json;

    #[test]
    fn ask_wins_then_args_stand_in_and_length_is_capped() {
        assert_eq!(
            fold_ask(Some("why did x fail"), &json!({"path": "a.rs"})),
            "why did x fail"
        );
        assert_eq!(
            fold_ask(
                None,
                &json!({"pattern": "fn main", "opts": {"path": "src"}})
            )
            .len(),
            "fn main src".len()
        );
        assert_eq!(fold_ask(Some(&"é".repeat(3000)), &json!({})).len(), 2000);
    }

    #[test]
    fn folded_view_keeps_the_answer_line_byte_exact() {
        let raw = (0..400)
            .map(|i| {
                if i == 200 {
                    "thread 'slots' panicked at events.rs:365:9".to_string()
                } else {
                    format!("line {i} ok")
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        let v = nexus_airlock::fold::fold_for_query(
            &raw,
            &fold_ask(Some("why does slots fail"), &json!({})),
            AIRLOCK_FOLD_BUDGET_TOKENS,
            "id1",
        );
        assert!(v.contains("thread 'slots' panicked at events.rs:365:9"));
        assert!(v.starts_with("[AIRLOCK fold artifact_id=id1"));
    }
}
