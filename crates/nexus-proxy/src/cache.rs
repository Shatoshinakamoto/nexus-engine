// =============================================================================
// File: crates/nexus-proxy/src/cache.rs
// Purpose: Session-scoped readonly tool cache and canonical argument hashing. Used by the local tool pipeline
//          (executor.rs) and for readonly calls through the MCP gateway (routes/tools.rs).
// Inputs/Outputs: Keeps the answers of readonly calls with a bounded lifetime and entry count. An answer is found
//                 only for the SAME session, tool, server version and arguments (SHA-256 of the sorted JSON); there
//                 is no search for similar calls. Does not implement write idempotency.
// Security Controls:
//   - FIPS 180-4 / NIST SP 800-131A: SHA-256 cryptographic hashing for
//     canonical argument digests (args_hash).
//   - CWE-400: Bounded entry count and a longest lifetime limit cache growth.
//   - OWASP ASVS L2 V5.1: Strict separation of readonly vs write/destructive tools.
// =============================================================================

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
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
            .min(MAX_CACHE_TTL_MS);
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

/// Maximum in-memory readonly entries. Not an authorization boundary.
const MAX_READONLY_ENTRIES: usize = 1024;
/// Lifetime of an entry stored without one; the default of the setting `readonly_cache_ttl_ms`.
const DEFAULT_CACHE_TTL_MS: i64 = 60_000;
/// Longest lifetime of an entry (24 hours), the largest value the setting `readonly_cache_ttl_ms` accepts. Before,
/// every entry was cut to 60 seconds here, so a longer setting was stored and shown but had no effect.
pub const MAX_CACHE_TTL_MS: i64 = 86_400_000;

/// Session-scoped exact readonly cache for the local pipeline and for readonly calls through the MCP gateway.
/// Stateful virtual tools do not use it, and an approved call always goes to the gateway.
pub struct ToolCache {
    readonly_cache: RwLock<HashMap<ReadonlyCacheKey, CachedToolResult>>,
    /// Counts how often [`ToolCache::forget_all`] ran. Written only under the write lock of the map.
    changes: AtomicU64,
}

/// A call that may change something, from its start to its end (see [`ToolCache::begin_change`]).
#[must_use = "the change ends when this value is dropped"]
pub struct ChangeInProgress<'a>(&'a ToolCache);

impl Drop for ChangeInProgress<'_> {
    fn drop(&mut self) {
        self.0.forget_all();
    }
}

impl ToolCache {
    /// Initializes a new, empty cache.
    pub fn new() -> Self {
        Self {
            readonly_cache: RwLock::new(HashMap::new()),
            changes: AtomicU64::new(0),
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

    /// The number to read before a readonly call starts and to hand to [`ToolCache::put_readonly`] after it.
    pub fn changes(&self) -> u64 {
        self.changes.load(Ordering::SeqCst)
    }

    /// Insert an entry whose lifetime is at most [`MAX_CACHE_TTL_MS`]. Evicts the oldest entry at capacity.
    ///
    /// * `seen_changes` - what [`ToolCache::changes`] said before the call started. Nothing is stored when a changing
    ///   call began or ended since then, because the answer may be the state from before it (CWE-362).
    pub fn put_readonly(
        &self,
        seen_changes: u64,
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
                .min(MAX_CACHE_TTL_MS),
        );
        if let Ok(mut map) = self.readonly_cache.write() {
            if self.changes() != seen_changes {
                return;
            }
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

    /// Marks a call that may change something, in any session. Every stored answer is removed now and once more when
    /// the returned value is dropped: a file or record that was read before can be different afterwards, and with a
    /// long lifetime the old answer would be given for hours. A readonly call that overlaps is not stored.
    ///
    /// Limit: a tool that goes on working after its answer, or after a timeout, is not seen here.
    pub fn begin_change(&self) -> ChangeInProgress<'_> {
        self.forget_all();
        ChangeInProgress(self)
    }

    /// Removes every stored answer and makes [`ToolCache::put_readonly`] refuse answers of calls that already run.
    fn forget_all(&self) {
        if let Ok(mut map) = self.readonly_cache.write() {
            self.changes.fetch_add(1, Ordering::SeqCst);
            map.clear();
        }
    }
}

impl Default for ToolCache {
    fn default() -> Self {
        Self::new()
    }
}
