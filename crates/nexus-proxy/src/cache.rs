// =============================================================================
// File: crates/nexus-proxy/src/cache.rs
// Purpose: Session-scoped local readonly tool cache and canonical argument hashing.
// Inputs/Outputs: Caches local readonly outputs with bounded TTL and entry count;
//                 does not implement write idempotency or live Gateway caching.
// Security Controls:
//   - FIPS 180-4 / NIST SP 800-131A: SHA-256 cryptographic hashing for
//     canonical argument digests (args_hash).
//   - CWE-400: Bounded entry count and short TTL limit cache growth.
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
        let ttl = self
            .ttl_ms
            .unwrap_or(DEFAULT_CACHE_TTL_MS)
            .min(DEFAULT_CACHE_TTL_MS);
        ttl <= 0 || now_ms.saturating_sub(self.created_at_ms) >= ttl
    }
}

/// Exact cache key for readonly tool invocations.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ReadonlyCacheKey {
    session_id: String,
    tool_name: String,
    args_hash: String,
    server_version: String,
}

/// Maximum in-memory readonly entries and maximum lifetime. Not an authorization boundary.
const MAX_READONLY_ENTRIES: usize = 1024;
const DEFAULT_CACHE_TTL_MS: i64 = 60_000;

/// Session-scoped exact readonly cache for the local/mock pipeline.
/// Live Gateway dispatch and stateful virtual tools do not use this cache.
pub struct ToolCache {
    readonly_cache: RwLock<HashMap<ReadonlyCacheKey, CachedToolResult>>,
}

impl ToolCache {
    /// Initializes a new, empty cache.
    pub fn new() -> Self {
        Self {
            readonly_cache: RwLock::new(HashMap::new()),
        }
    }

    /// Returns an exact, unexpired session-scoped entry.
    pub fn get_readonly(
        &self,
        session_id: &str,
        tool_name: &str,
        args_hash: &str,
        server_version: &str,
        now_ms: i64,
        max_age_ms: i64,
    ) -> Option<CachedToolResult> {
        let key = ReadonlyCacheKey {
            session_id: session_id.to_string(),
            tool_name: tool_name.to_string(),
            args_hash: args_hash.to_string(),
            server_version: server_version.to_string(),
        };
        // A single write lock prevents an expiry eviction racing a fresh replacement.
        let mut map = self.readonly_cache.write().ok()?;
        let entry = map.get(&key)?;
        if now_ms < entry.created_at_ms {
            return None;
        }
        if entry.is_expired(now_ms) {
            map.remove(&key);
            return None;
        }
        if max_age_ms <= 0 || now_ms.saturating_sub(entry.created_at_ms) >= max_age_ms {
            return None;
        }
        Some(entry.clone())
    }

    /// Insert a bounded, short-lived entry. Evicts the oldest entry at capacity.
    pub fn put_readonly(
        &self,
        session_id: &str,
        tool_name: &str,
        args_hash: &str,
        server_version: &str,
        mut result: CachedToolResult,
    ) {
        let key = ReadonlyCacheKey {
            session_id: session_id.to_string(),
            tool_name: tool_name.to_string(),
            args_hash: args_hash.to_string(),
            server_version: server_version.to_string(),
        };
        result.ttl_ms = Some(
            result
                .ttl_ms
                .unwrap_or(DEFAULT_CACHE_TTL_MS)
                .min(DEFAULT_CACHE_TTL_MS),
        );
        if let Ok(mut map) = self.readonly_cache.write() {
            // An older in-flight request must not evict or replace newer entries.
            map.retain(|_, entry| !entry.is_expired(result.created_at_ms));
            if map
                .get(&key)
                .is_some_and(|entry| entry.created_at_ms > result.created_at_ms)
            {
                return;
            }
            if !map.contains_key(&key) && map.len() >= MAX_READONLY_ENTRIES {
                if let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, entry)| entry.created_at_ms)
                    .map(|(key, _)| key.clone())
                {
                    map.remove(&oldest);
                }
            }
            if !result.is_expired(result.created_at_ms) {
                map.insert(key, result);
            }
        }
    }
}

impl Default for ToolCache {
    fn default() -> Self {
        Self::new()
    }
}
