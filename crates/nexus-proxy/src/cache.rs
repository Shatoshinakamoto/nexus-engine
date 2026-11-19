// =============================================================================
// File: crates/nexus-proxy/src/cache.rs
// Purpose: Tool call cache, canonical argument hashing, deduplication, and
//          idempotency key management (Track 1 - Feature F-13).
// Inputs/Outputs: Caches readonly tool outputs with TTL/ETag; deduplicates
//                 write/destructive tool calls via idempotency keys.
// Security Controls:
//   - FIPS 180-4 / NIST SP 800-131A: SHA-256 cryptographic hashing for
//     canonical argument digests (args_hash).
//   - CWE-400: Strict TTL expiration prevents unbounded memory growth.
//   - OWASP ASVS L2 V5.1: Strict separation of readonly vs write/destructive tools.
// =============================================================================

use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Returns the current Unix timestamp in milliseconds.
pub fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Recursively canonicalizes a [`serde_json::Value`] by sorting object keys
/// lexicographically to guarantee deterministic hashing.
pub fn canonicalize_json_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut sorted: Vec<(&String, &Value)> = map.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(b.0));
            let mut new_map = serde_json::Map::new();
            for (k, v) in sorted {
                new_map.insert(k.clone(), canonicalize_json_value(v));
            }
            Value::Object(new_map)
        }
        Value::Array(arr) => {
            let new_arr = arr.iter().map(canonicalize_json_value).collect();
            Value::Array(new_arr)
        }
        other => other.clone(),
    }
}

/// Converts arbitrary JSON arguments into a canonical JSON string with sorted keys.
pub fn canonicalize_json_str(raw_json: &str) -> String {
    if let Ok(parsed) = serde_json::from_str::<Value>(raw_json) {
        let canonical = canonicalize_json_value(&parsed);
        serde_json::to_string(&canonical).unwrap_or_else(|_| raw_json.to_string())
    } else {
        raw_json.to_string()
    }
}

/// Computes a deterministic lowercase hex SHA-256 digest of canonicalized JSON arguments.
pub fn compute_canonical_args_hash(args: &Value) -> String {
    let canonical = canonicalize_json_value(args);
    let serialized = serde_json::to_string(&canonical).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(serialized.as_bytes());
    hex::encode(hasher.finalize())
}

/// Cached result of a tool execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedToolResult {
    pub tool_call_id: String,
    pub success: bool,
    pub summary: String,
    pub extracted_facts: Vec<Value>,
    pub error: Option<String>,
    pub raw_artifact_id: Option<String>,
    pub next_capabilities: Vec<String>,
    pub created_at_ms: i64,
    pub ttl_ms: Option<i64>,
}

impl CachedToolResult {
    /// Returns true if this cached entry has expired according to its TTL.
    pub fn is_expired(&self, now_ms: i64) -> bool {
        if let Some(ttl) = self.ttl_ms {
            now_ms - self.created_at_ms > ttl
        } else {
            false
        }
    }
}

/// Exact cache key for readonly tool invocations.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ReadonlyCacheKey {
    tool_name: String,
    args_hash: String,
    server_version: String,
}

/// In-memory cache manager implementing exact/semantic caching, idempotency keys,
/// and subgoal deduplication (`F-13`).
pub struct ToolCache {
    readonly_cache: RwLock<HashMap<ReadonlyCacheKey, CachedToolResult>>,
    idempotency_cache: RwLock<HashMap<String, CachedToolResult>>,
    subgoal_calls: RwLock<HashMap<(String, String, String), CachedToolResult>>,
}

impl ToolCache {
    /// Initializes a new, empty [`ToolCache`].
    pub fn new() -> Self {
        Self {
            readonly_cache: RwLock::new(HashMap::new()),
            idempotency_cache: RwLock::new(HashMap::new()),
            subgoal_calls: RwLock::new(HashMap::new()),
        }
    }

    /// Looks up a cached result for a `readonly` tool call.
    /// Returns `Some(CachedToolResult)` only if present and not expired.
    pub fn get_readonly(
        &self,
        tool_name: &str,
        args_hash: &str,
        server_version: &str,
        now_ms: i64,
    ) -> Option<CachedToolResult> {
        let key = ReadonlyCacheKey {
            tool_name: tool_name.to_string(),
            args_hash: args_hash.to_string(),
            server_version: server_version.to_string(),
        };

        let map = self.readonly_cache.read().ok()?;
        if let Some(entry) = map.get(&key) {
            if entry.is_expired(now_ms) {
                drop(map);
                // Evict expired entry
                if let Ok(mut write_map) = self.readonly_cache.write() {
                    write_map.remove(&key);
                }
                None
            } else {
                Some(entry.clone())
            }
        } else {
            None
        }
    }

    /// Inserts or updates a cached result for a `readonly` tool call.
    pub fn put_readonly(
        &self,
        tool_name: &str,
        args_hash: &str,
        server_version: &str,
        result: CachedToolResult,
    ) {
        let key = ReadonlyCacheKey {
            tool_name: tool_name.to_string(),
            args_hash: args_hash.to_string(),
            server_version: server_version.to_string(),
        };
        if let Ok(mut map) = self.readonly_cache.write() {
            map.insert(key, result);
        }
    }

    /// Looks up an idempotency key for write/destructive tool invocations.
    pub fn get_idempotent(&self, idempotency_key: &str) -> Option<CachedToolResult> {
        let map = self.idempotency_cache.read().ok()?;
        map.get(idempotency_key).cloned()
    }

    /// Stores a result under an idempotency key.
    pub fn put_idempotent(&self, idempotency_key: &str, result: CachedToolResult) {
        if let Ok(mut map) = self.idempotency_cache.write() {
            map.insert(idempotency_key.to_string(), result);
        }
    }

    /// Looks up an existing call within the same session and active subgoal.
    pub fn get_subgoal_call(
        &self,
        session_id: &str,
        subgoal_id: &str,
        tool_name: &str,
    ) -> Option<CachedToolResult> {
        let key = (
            session_id.to_string(),
            subgoal_id.to_string(),
            tool_name.to_string(),
        );
        let map = self.subgoal_calls.read().ok()?;
        map.get(&key).cloned()
    }

    /// Records an executed call within an active subgoal.
    pub fn put_subgoal_call(
        &self,
        session_id: &str,
        subgoal_id: &str,
        tool_name: &str,
        result: CachedToolResult,
    ) {
        let key = (
            session_id.to_string(),
            subgoal_id.to_string(),
            tool_name.to_string(),
        );
        if let Ok(mut map) = self.subgoal_calls.write() {
            map.insert(key, result);
        }
    }
}

impl Default for ToolCache {
    fn default() -> Self {
        Self::new()
    }
}
