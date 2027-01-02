// Style lints allowed crate-wide (decided 2026-12-19 when CI clippy became blocking):
// - needless_range_loop: kernel and tensor loops index several arrays with one counter; iterator zips read worse.
// - neg_cmp_op_on_partial_ord: `!(a > b)` is used on purpose so NaN takes the safe branch.
// - result_large_err / large_enum_variant: error and route enums are built once per request, not in hot loops.
#![allow(
    clippy::needless_range_loop,
    clippy::neg_cmp_op_on_partial_ord,
    clippy::result_large_err,
    clippy::large_enum_variant
)]
// =============================================================================
// File: crates/nexus-proxy/src/lib.rs
// Purpose: Library interface for the NEXUS HTTP/SSE Reverse Proxy, Tool Call
//          Cache, Failure Memory, Verifier, and Workflow Executor (Track 1 - M2).
// Inputs/Outputs: Exports configuration types, middleware pipelines, and server
//                 lifecycle handlers.
// Security Controls:
//   - NIST SP 800-53 SC-7 (Boundary Protection) & CM-6 (Configuration Settings)
//   - OWASP ASVS L2 V14.1 / CWE-400 (Resource Limits)
//   - CWE-20 (Improper Input Validation) & CWE-345 (Provenance Integrity)
//   - FIPS 180-4 / NIST SP 800-131A (SHA-256 Hashing)
// =============================================================================

/// Opt-in, arm's-length adapter to a developer-run ARTEX pentesting console (off by
/// default, env-gated, authorized-use-only). No ARTEX code is vendored; see src/artex.rs.
pub mod artex;
pub mod cache;
pub mod decepticon;
pub mod degrade;
pub mod engine_registry;
pub mod error;
pub mod events;
pub mod executor;
pub mod failure_memory;
pub mod ledger;
/// Fourth-mode MCP-NX tool layer (Domain VIII); opt-in library, not on the default request path.
pub mod mcp_nx;
pub mod offline;
pub mod p2p_profile;
/// The checks around the whole router: `Host`, `Origin` and the management token, for every route by default.
pub mod request_gate;
pub mod routes;
pub mod server;
pub mod session_roots;
pub mod stagnation;
pub mod upstream;
pub mod verifier;
/// Shared workflow-v1 job/task contract validation; validation only, no dispatch authority.
pub mod workflow_contract;
pub mod workflow_guard;
pub mod workflows;

pub use cache::{
    canonicalize_json_str, canonicalize_json_value, compute_canonical_args_hash, now_epoch_ms,
    CachedToolResult, ToolCache,
};
pub use error::ProxyError;
pub use executor::{execute_tool_pipeline, ToolExecuteRequest, ToolExecuteResponse};
pub use failure_memory::{FailureMemory, FailureRecord};
pub use server::{build_router, run_server, AppState};
pub use verifier::Verifier;
pub use workflows::{execute_workflow_pipeline, WorkflowRequest, WorkflowResponse, WorkflowStep};

use serde::{Deserialize, Serialize};

/// Configuration parameters for the `nexus-proxy` HTTP/SSE reverse proxy.
///
/// # Security
/// Defaults to loopback binding (`127.0.0.1:11435`) so the local LLM proxy is
/// never exposed on untrusted network interfaces by default (`NIST SC-7`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyConfig {
    /// Loopback or interface IP address to bind (default: `"127.0.0.1"`).
    pub host: String,
    /// TCP port to listen on (default: `11435`).
    pub port: u16,
    /// Upstream Ollama base URL (default: `"http://127.0.0.1:11434"`).
    pub ollama_url: String,
    /// Path to the unified SQLite state file (default: `"./nexus_state.db"`).
    pub db_path: String,
    /// Active prompt token budget (default: `2048`).
    pub token_budget: usize,
    /// Token threshold for Data Airlock interception (default: `250`).
    pub airlock_threshold: usize,
    /// Maximum number of compact `ToolCard` engrams routed per turn (default: `5`).
    pub top_k_tools: usize,
    /// Enables deterministic built-in mock Ollama upstream for headless testing.
    pub mock_ollama: bool,
    /// Optional second upstream: the native NEXUS runtime's base URL (for example `"http://127.0.0.1:11436"`).
    /// When set, chat and generate requests for a model the runtime lists in its `/api/tags` go to the runtime,
    /// every other model still goes to `ollama_url`, and `/api/tags` lists both (see [`upstream`]).
    ///
    /// # Security
    /// Validated like `ollama_url` at startup: HTTP(S), no credentials, query or fragment, loopback unless
    /// `NEXUS_ALLOW_REMOTE_OLLAMA=1` (`NIST SC-7`, `CWE-918`). `None` (the default) keeps the old single-upstream
    /// behaviour.
    #[serde(default)]
    pub runtime_url: Option<String>,
}

/// Live-mutable Track 1 Middleware & Proxy runtime parameters (`GET/POST /nexus/config`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProxyRuntimeTuning {
    pub token_budget: usize,
    pub airlock_threshold: usize,
    pub top_k_tools: usize,
    pub working_memory_max_words: usize,
    pub episodic_recall_budget_tokens: usize,
    pub system_instructions_override: Option<String>,
    /// Reuse the answer of a readonly tool call that has the same session, tool, server version and arguments.
    pub semantic_cache_enabled: bool,
    /// Has no effect: the cache finds exact repeats only (cache.rs). Kept, checked and reported, so stored settings
    /// and programs that send it go on working.
    pub semantic_cache_threshold: f32,
    /// Lifetime of such an answer in milliseconds; 0 switches the reuse off, at most 24 hours.
    pub readonly_cache_ttl_ms: u64,
    pub failure_loop_guard: bool,
    pub strict_schema_validation: bool,
    pub require_fact_provenance: bool,
    pub vision_dedup_enabled: bool,
    pub active_model_mode: String,
    pub quality_tier: String,
}

impl ProxyRuntimeTuning {
    /// Seeds dynamic runtime tuning from startup [`ProxyConfig`].
    pub fn from_proxy_config(cfg: &ProxyConfig) -> Self {
        Self {
            token_budget: cfg.token_budget,
            airlock_threshold: cfg.airlock_threshold,
            top_k_tools: cfg.top_k_tools,
            working_memory_max_words: 650,
            episodic_recall_budget_tokens: 256,
            system_instructions_override: None,
            semantic_cache_enabled: true,
            semantic_cache_threshold: 0.85,
            readonly_cache_ttl_ms: 60_000,
            failure_loop_guard: true,
            strict_schema_validation: true,
            require_fact_provenance: true,
            vision_dedup_enabled: true,
            active_model_mode: "standard_proxy".to_string(),
            quality_tier: "medium".to_string(),
        }
    }
}

impl Default for ProxyRuntimeTuning {
    fn default() -> Self {
        Self::from_proxy_config(&ProxyConfig::default())
    }
}

impl Default for ProxyConfig {
    /// Returns secure loopback defaults for [`ProxyConfig`].
    ///
    /// # Security
    /// Binds to `127.0.0.1` (`NIST SC-7`) and caps `airlock_threshold` at `250`
    /// tokens (`CWE-400`).
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 11435,
            ollama_url: "http://127.0.0.1:11434".to_string(),
            db_path: "./nexus_state.db".to_string(),
            token_budget: 2048,
            airlock_threshold: 250,
            top_k_tools: 5,
            mock_ollama: false,
            runtime_url: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_airlock::Airlock;
    use nexus_store::{Artifact, NexusStore, TaskNode, ToolCard};
    use serde_json::json;
    use std::sync::Arc;

    #[test]
    fn test_default_proxy_config_is_loopback_bound() {
        let cfg = ProxyConfig::default();
        assert_eq!(cfg.host, "127.0.0.1");
        assert_eq!(cfg.port, 11435);
        assert_eq!(cfg.ollama_url, "http://127.0.0.1:11434");
        assert_eq!(cfg.airlock_threshold, 250);
        assert_eq!(cfg.top_k_tools, 5);
        assert!(!cfg.mock_ollama);
    }

    #[test]
    fn test_canonical_json_args_hash_is_order_independent() {
        let v1 = json!({ "path": "/etc/hosts", "limit": 10, "nested": { "b": 2, "a": 1 } });
        let v2 = json!({ "limit": 10, "nested": { "a": 1, "b": 2 }, "path": "/etc/hosts" });

        let h1 = compute_canonical_args_hash(&v1);
        let h2 = compute_canonical_args_hash(&v2);
        assert_eq!(h1, h2, "Hashes must match regardless of key order");
    }

    #[test]
    fn test_readonly_cache_ttl_and_version_invalidation() {
        let cache = ToolCache::new();
        let args_hash = "abc123hash";
        let res = CachedToolResult {
            tool_call_id: "c1".to_string(),
            success: true,
            summary: "output 1".to_string(),
            extracted_facts: vec![],
            error: None,
            raw_artifact_id: None,
            next_capabilities: vec![],
            created_at_ms: 1000,
            ttl_ms: Some(500),
        };

        cache.put_readonly(
            cache.changes(),
            "session-a",
            "fs:read",
            args_hash,
            "1.0.0",
            res,
        );

        // Hit within TTL
        let hit = cache.get_readonly("session-a", "fs:read", args_hash, "1.0.0", 1200, 500);
        assert!(hit.is_some());

        // Different session or a shorter requested lifetime cannot reuse the entry.
        assert!(cache
            .get_readonly("session-b", "fs:read", args_hash, "1.0.0", 1200, 500)
            .is_none());
        assert!(cache
            .get_readonly("session-a", "fs:read", args_hash, "1.0.0", 1200, 100)
            .is_none());

        assert!(cache
            .get_readonly("session-a", "fs:other", args_hash, "1.0.0", 1200, 500)
            .is_none());
        assert!(cache
            .get_readonly("session-a", "fs:read", "different-args", "1.0.0", 1200, 500)
            .is_none());
        // Expiration is inclusive at the boundary.
        assert!(cache
            .get_readonly("session-a", "fs:read", args_hash, "1.0.0", 1500, 500)
            .is_none());

        // Miss on different version
        let diff_version =
            cache.get_readonly("session-a", "fs:read", args_hash, "1.0.1", 1200, 500);
        assert!(diff_version.is_none());

        // Miss after TTL expiration
        let expired = cache.get_readonly("session-a", "fs:read", args_hash, "1.0.0", 1600, 500);
        assert!(expired.is_none());
    }

    /// A lifetime above 60 seconds has its full effect up to 24 hours, and a changing call removes stored answers.
    #[test]
    fn readonly_cache_keeps_a_long_lifetime_and_can_be_emptied() {
        let day = crate::cache::MAX_CACHE_TTL_MS;
        let entry = |ttl_ms| CachedToolResult {
            tool_call_id: "c".into(),
            success: true,
            summary: "value".into(),
            extracted_facts: vec![],
            error: None,
            raw_artifact_id: None,
            next_capabilities: vec![],
            created_at_ms: 0,
            ttl_ms: Some(ttl_ms),
        };
        let cache = ToolCache::new();
        cache.put_readonly(cache.changes(), "s", "t", "hour", "v", entry(3_600_000));
        cache.put_readonly(cache.changes(), "s", "t", "longer", "v", entry(day * 2));
        let get = |hash: &str, at| cache.get_readonly("s", "t", hash, "v", at, i64::MAX);
        assert!(get("hour", 3_599_999).is_some());
        assert!(get("longer", day - 1).is_some());
        // No entry outlives 24 hours, whatever lifetime it asks for.
        assert!(get("longer", day).is_none());
        assert!(get("hour", 3_600_000).is_none());

        cache.put_readonly(cache.changes(), "s", "t", "hour", "v", entry(3_600_000));
        let seen = cache.changes();
        let change = cache.begin_change();
        assert!(get("hour", 1).is_none());
        // A read from before the change, one from during it that ends in it, and one that ends after it: none stays.
        cache.put_readonly(seen, "s", "t", "hour", "v", entry(3_600_000));
        assert!(get("hour", 1).is_none());
        let during = cache.changes();
        cache.put_readonly(during, "s", "t", "hour", "v", entry(3_600_000));
        drop(change);
        assert!(get("hour", 1).is_none());
        cache.put_readonly(during, "s", "t", "hour", "v", entry(3_600_000));
        assert!(get("hour", 1).is_none());
        cache.put_readonly(cache.changes(), "s", "t", "hour", "v", entry(3_600_000));
        assert!(get("hour", 1).is_some());
    }

    #[test]
    fn test_readonly_cache_default_ttl_and_capacity() {
        let cache = ToolCache::new();
        let result = CachedToolResult {
            tool_call_id: "call".into(),
            success: true,
            summary: "value".into(),
            extracted_facts: vec![],
            error: None,
            raw_artifact_id: None,
            next_capabilities: vec![],
            created_at_ms: 1000,
            ttl_ms: None,
        };
        cache.put_readonly(cache.changes(), "s", "t", "first", "v", result.clone());
        let mut newer = result.clone();
        newer.created_at_ms = 1100;
        newer.summary = "newer".into();
        cache.put_readonly(cache.changes(), "s", "t", "race", "v", newer);
        cache.put_readonly(cache.changes(), "s", "t", "race", "v", result.clone());
        // A lookup that began before insertion must not delete the newer entry.
        assert!(cache
            .get_readonly("s", "t", "race", "v", 1000, 60_000)
            .is_none());
        assert_eq!(
            cache
                .get_readonly("s", "t", "race", "v", 1100, 60_000)
                .unwrap()
                .summary,
            "newer"
        );
        assert!(cache
            .get_readonly("s", "t", "first", "v", 60_999, 60_000)
            .is_some());
        assert!(cache
            .get_readonly("s", "t", "first", "v", 61_000, 60_000)
            .is_none());
        for i in 0..1025 {
            let mut entry = result.clone();
            entry.created_at_ms = 1000 + i;
            cache.put_readonly(cache.changes(), "s", "t", &i.to_string(), "v", entry);
        }
        assert!(cache
            .get_readonly("s", "t", "0", "v", 2025, 60_000)
            .is_none());
        assert!(cache
            .get_readonly("s", "t", "1024", "v", 2025, 60_000)
            .is_some());
    }

    #[test]
    fn test_failure_memory_blocks_exact_and_allows_changed_args() {
        let store = NexusStore::open_in_memory().unwrap();
        let fail_mem = FailureMemory::new();

        assert!(!fail_mem.is_blocked("sess-1", "tool-a", "hash1"));

        fail_mem.record_failure("sess-1", "tool-a", "hash1", "timeout", &store);

        // Exact match blocked
        assert!(fail_mem.is_blocked("sess-1", "tool-a", "hash1"));

        // Different args allowed
        assert!(!fail_mem.is_blocked("sess-1", "tool-a", "hash2"));

        // Different session allowed
        assert!(!fail_mem.is_blocked("sess-2", "tool-a", "hash1"));

        // Error node persisted in SQLite
        let (nodes, _) = store.get_session_task_graph("sess-1").unwrap();
        assert!(nodes.iter().any(|n| n.node_type == "Error"));
    }

    #[test]
    fn test_verifier_schema_validation() {
        let store = NexusStore::open_in_memory().unwrap();
        let verifier = Verifier::new();

        // Seed tool card
        let schema = json!({
            "type": "object",
            "properties": {
                "path": { "type": "string" },
                "count": { "type": "integer" }
            },
            "required": ["path"]
        });
        let card = ToolCard {
            id: "fs:read".to_string(),
            server_name: "fs".to_string(),
            tool_name: "fs:read".to_string(),
            capability_tags: "fs,read".to_string(),
            one_line_purpose: "Read file".to_string(),
            compact_signature: "read(path: str)".to_string(),
            full_schema_json: schema.to_string(),
            side_effect_level: "readonly".to_string(),
            embedding: None,
        };
        store.upsert_tool_card(&card).unwrap();

        // Valid args pass
        let valid = json!({ "path": "file.txt", "count": 5 });
        assert!(verifier
            .validate_args_against_schema(&valid, &schema.to_string())
            .is_ok());

        // Missing required field fails
        let missing = json!({ "count": 5 });
        assert!(verifier
            .validate_args_against_schema(&missing, &schema.to_string())
            .is_err());

        // Type mismatch fails
        let bad_type = json!({ "path": 12345 });
        assert!(verifier
            .validate_args_against_schema(&bad_type, &schema.to_string())
            .is_err());

        // Deep nested schema, additionalProperties: false, enum, numeric & array bounds, and non-object root
        let rich_schema = json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["mode", "filter"],
            "properties": {
                "mode": { "type": "string", "enum": ["fast", "accurate"] },
                "limit": { "type": "integer", "minimum": 1, "maximum": 100 },
                "tags": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 3,
                    "items": { "type": "string", "minLength": 2 }
                },
                "filter": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["prefix"],
                    "properties": {
                        "prefix": { "type": "string", "minLength": 1, "maxLength": 16 }
                    }
                }
            }
        });
        let rich_schema_str = rich_schema.to_string();

        assert!(verifier
            .validate_args_against_schema(
                &json!({
                    "mode": "fast",
                    "limit": 25,
                    "tags": ["db", "sql"],
                    "filter": { "prefix": "prod_" }
                }),
                &rich_schema_str
            )
            .is_ok());

        // Non-object root rejected even if schema has no top-level required
        assert!(verifier
            .validate_args_against_schema(
                &json!(["not-an-object"]),
                &json!({"type": "object"}).to_string()
            )
            .is_err());

        // Disallowed additional property rejected
        assert!(verifier
            .validate_args_against_schema(
                &json!({ "mode": "fast", "filter": { "prefix": "a" }, "extra": true }),
                &rich_schema_str
            )
            .is_err());

        // Enum violation rejected
        assert!(verifier
            .validate_args_against_schema(
                &json!({ "mode": "invalid_mode", "filter": { "prefix": "a" } }),
                &rich_schema_str
            )
            .is_err());

        // Numeric bound violation rejected
        assert!(verifier
            .validate_args_against_schema(
                &json!({ "mode": "fast", "limit": 0, "filter": { "prefix": "a" } }),
                &rich_schema_str
            )
            .is_err());

        // Nested required or item constraint violation rejected
        assert!(verifier
            .validate_args_against_schema(
                &json!({ "mode": "fast", "filter": {} }),
                &rich_schema_str
            )
            .is_err());
        assert!(verifier
            .validate_args_against_schema(
                &json!({ "mode": "fast", "tags": ["x"], "filter": { "prefix": "a" } }),
                &rich_schema_str
            )
            .is_err());
    }

    #[test]
    fn test_verifier_side_effect_permissions() {
        let verifier = Verifier::new();

        // Destructive unapproved fails
        let dest_unapproved = verifier.verify_side_effect_permissions(
            "delete_table",
            "destructive",
            Some(false),
            None,
            None,
        );
        assert!(dest_unapproved.is_err());

        // Destructive approved succeeds
        let dest_approved = verifier.verify_side_effect_permissions(
            "delete_table",
            "destructive",
            Some(true),
            None,
            None,
        );
        assert!(dest_approved.is_ok());

        // Readonly always succeeds
        let ro = verifier.verify_side_effect_permissions("read_file", "readonly", None, None, None);
        assert!(ro.is_ok());
    }

    #[test]
    fn test_verifier_provenance_check_on_completed_subgoal() {
        let store = NexusStore::open_in_memory().unwrap();
        let verifier = Verifier::new();

        // Seed an artifact
        let art = Artifact {
            id: "art-123".to_string(),
            tool_name: "tool".to_string(),
            args_hash: "hash".to_string(),
            raw_payload: b"data".to_vec(),
            byte_size: 4,
            structure_map: "{}".to_string(),
            created_at: 1000,
            ttl: None,
        };
        store.insert_artifact(&art).unwrap();

        // Seed a subgoal
        let node = TaskNode {
            id: "sub-1".to_string(),
            session_id: "s1".to_string(),
            node_type: "Subgoal".to_string(),
            status: "active".to_string(),
            summary: "subgoal 1".to_string(),
            provenance_id: None,
        };
        store.upsert_task_node(&node).unwrap();

        // Completed with valid provenance passes
        let valid_args = json!({
            "subgoal_id": "sub-1",
            "status": "completed",
            "distilled_summary": "fact summary",
            "provenance_id": "art-123"
        });
        assert!(verifier
            .verify_tool_call(
                "task.update",
                &valid_args,
                "write",
                Some(true),
                None,
                None,
                &store
            )
            .is_ok());

        // Completed with empty provenance fails (EC-05)
        let empty_prov = json!({
            "subgoal_id": "sub-1",
            "status": "completed",
            "distilled_summary": "fact summary",
            "provenance_id": ""
        });
        assert!(verifier
            .verify_tool_call(
                "task.update",
                &empty_prov,
                "write",
                Some(true),
                None,
                None,
                &store
            )
            .is_err());
        // The virtual: alias must undergo the same provenance validation.
        assert!(verifier
            .verify_tool_call(
                "virtual:task.update",
                &empty_prov,
                "write",
                Some(true),
                None,
                None,
                &store
            )
            .is_err());

        // Completed with nonexistent provenance fails
        let nonexist_prov = json!({
            "subgoal_id": "sub-1",
            "status": "completed",
            "distilled_summary": "fact summary",
            "provenance_id": "ghost-artifact-999"
        });
        assert!(verifier
            .verify_tool_call(
                "task.update",
                &nonexist_prov,
                "write",
                Some(true),
                None,
                None,
                &store
            )
            .is_err());
    }

    #[test]
    fn tier5_adversarial_caller_risk_and_approval_fields_cannot_grant_execution() {
        let store = Arc::new(NexusStore::open_in_memory().unwrap());
        let airlock = Arc::new(Airlock::new());
        let cache = Arc::new(ToolCache::new());
        let failure_memory = Arc::new(FailureMemory::new());
        let verifier = Arc::new(Verifier::new());
        assert_eq!(
            verifier::trusted_side_effect_level("unregistered:operation", &store),
            "destructive",
            "unregistered tool names must fail closed"
        );

        // Caller claims destructive risk and grants itself all approvals for a
        // read-only tool. Trusted classification remains readonly; the request
        // fields cannot change its policy.
        let spoofed_risk = ToolExecuteRequest {
            tool_call_id: Some("tier5-readonly".into()),
            session_id: Some("tier5".into()),
            tool_name: "filesystem:list_dir".into(),
            args: json!({ "path": "." }),
            side_effect_level: Some("destructive".into()),
            idempotency_key: None,
            server_version: None,
            approved: Some(true),
            allow_write: Some(true),
            allow_destructive: Some(true),
            ttl: None,
            mock_output: Some("read-only fixture".into()),
            simulate_failure: None,
            approval_id: None,
            ask: None,
        };
        let read_resp = execute_tool_pipeline(
            spoofed_risk,
            &store,
            &airlock,
            &cache,
            &failure_memory,
            &verifier,
        );
        assert!(
            read_resp.success,
            "caller risk fields must not override server classification"
        );

        // Caller claims readonly risk and self-approves a destructive tool. The
        // server heuristic still classifies it destructive and default-denies it.
        let self_approved_delete = ToolExecuteRequest {
            tool_call_id: Some("tier5-delete".into()),
            session_id: Some("tier5".into()),
            tool_name: "filesystem:delete_file".into(),
            args: json!({ "path": "/production/data.db" }),
            side_effect_level: Some("readonly".into()),
            idempotency_key: None,
            server_version: None,
            approved: Some(true),
            allow_write: Some(true),
            allow_destructive: Some(true),
            ttl: None,
            mock_output: Some("must not execute".into()),
            simulate_failure: None,
            approval_id: None,
            ask: None,
        };
        let delete_resp = execute_tool_pipeline(
            self_approved_delete,
            &store,
            &airlock,
            &cache,
            &failure_memory,
            &verifier,
        );
        assert!(
            !delete_resp.success,
            "caller approval must not authorize destructive execution"
        );
        assert!(delete_resp
            .error
            .unwrap_or_default()
            .contains("requires explicit approval"));
    }

    #[test]
    fn test_declarative_workflow_execution() {
        let store = Arc::new(NexusStore::open_in_memory().unwrap());
        let airlock = Arc::new(Airlock::new());
        let cache = Arc::new(ToolCache::new());
        let failure_memory = Arc::new(FailureMemory::new());
        let verifier = Arc::new(Verifier::new());

        // 3-step readonly workflow succeeds
        let req = WorkflowRequest {
            session_id: Some("wf-test".to_string()),
            steps: vec![
                WorkflowStep {
                    tool_name: "filesystem:list_dir".to_string(),
                    args: json!({ "path": "." }),
                    side_effect_level: Some("readonly".to_string()),
                    mock_output: None,
                    approved: None,
                    ambiguous: None,
                    idempotency_key: None,
                    server_version: None,
                    ttl: None,
                    approval_id: None,
                    mcp_nx_approval: None,
                },
                WorkflowStep {
                    tool_name: "math:calculate".to_string(),
                    args: json!({ "expression": "10 * 5" }),
                    side_effect_level: Some("readonly".to_string()),
                    mock_output: None,
                    approved: None,
                    ambiguous: None,
                    idempotency_key: None,
                    server_version: None,
                    ttl: None,
                    approval_id: None,
                    mcp_nx_approval: None,
                },
            ],
            approved: None,
            allow_write: None,
            allow_destructive: None,
            sandboxed: false,
        };

        let resp =
            execute_workflow_pipeline(req, &store, &airlock, &cache, &failure_memory, &verifier);
        assert_eq!(resp.status, "completed");
        assert_eq!(resp.completed_steps, 2);

        // Sandboxed workflow succeeds on readonly steps and marks response.sandboxed = true
        let sbx_req = WorkflowRequest {
            session_id: Some("wf-sbx".to_string()),
            steps: vec![WorkflowStep {
                tool_name: "filesystem:list_dir".to_string(),
                args: json!({ "path": "." }),
                side_effect_level: Some("readonly".to_string()),
                mock_output: None,
                approved: None,
                ambiguous: None,
                idempotency_key: None,
                server_version: None,
                ttl: None,
                approval_id: None,
                mcp_nx_approval: None,
            }],
            approved: None,
            allow_write: None,
            allow_destructive: None,
            sandboxed: true,
        };
        let sbx_resp = execute_workflow_pipeline(
            sbx_req,
            &store,
            &airlock,
            &cache,
            &failure_memory,
            &verifier,
        );
        assert_eq!(sbx_resp.status, "completed");
        assert!(sbx_resp.sandboxed);

        // Workflow pauses at unapproved destructive step
        let dest_req = WorkflowRequest {
            session_id: Some("wf-dest".to_string()),
            steps: vec![
                WorkflowStep {
                    tool_name: "filesystem:list_dir".to_string(),
                    args: json!({ "path": "." }),
                    side_effect_level: Some("readonly".to_string()),
                    mock_output: None,
                    approved: None,
                    ambiguous: None,
                    idempotency_key: None,
                    server_version: None,
                    ttl: None,
                    approval_id: None,
                    mcp_nx_approval: None,
                },
                WorkflowStep {
                    tool_name: "filesystem:delete_file".to_string(),
                    args: json!({ "path": "prod.db" }),
                    side_effect_level: Some("destructive".to_string()),
                    mock_output: None,
                    approved: Some(false),
                    ambiguous: None,
                    idempotency_key: None,
                    server_version: None,
                    ttl: None,
                    approval_id: None,
                    mcp_nx_approval: None,
                },
            ],
            approved: Some(false),
            allow_write: None,
            allow_destructive: None,
            sandboxed: false,
        };

        let dest_resp = execute_workflow_pipeline(
            dest_req,
            &store,
            &airlock,
            &cache,
            &failure_memory,
            &verifier,
        );
        assert_eq!(dest_resp.status, "paused");
        assert_eq!(dest_resp.completed_steps, 1);
        assert_eq!(dest_resp.paused_at_step, Some(1));
    }
}

/// Domain XIV quality layer, compiled from the runtime's source file so the proxy links no runtime code.
#[path = "../../nexus-runtime/src/xiv_layer.rs"]
pub mod xiv_layer;

/// Hardware proprioception readings used by quality 16 (std, `serde` and on Windows kernel32; shared source with
/// nexus-runtime).
#[path = "../../nexus-runtime/src/power_budget.rs"]
pub mod power_budget;
/// Domain XIV API-shape columns 1 / 13 / 23 (schema validation, SSE + WebSocket progress, SDK compatibility), compiled
/// from the runtime's source file like `xiv_layer`; the proxy registers its own grid routes (`xiv_proxy_schemas`).
#[path = "../../nexus-runtime/src/xiv_api_shape.rs"]
pub mod xiv_api_shape;
/// Domain XIV engine quality columns (6 wire, 8 savepoint, 14 attribution, 16 backpressure, 17 deterministic, 19 canary);
/// shared source with nexus-runtime so both servers behave identically.
#[path = "../../nexus-runtime/src/xiv_engine.rs"]
pub mod xiv_engine;
/// Proxy savepoint participant for the Domain XIV engine column 8 (SQLite-NX database + proxy store).
pub mod xiv_proxy_canary;
pub mod xiv_proxy_host;
pub mod xiv_proxy_schemas;
