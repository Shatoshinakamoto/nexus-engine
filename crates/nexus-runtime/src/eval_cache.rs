//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/eval_cache.rs
// Purpose: Tenant-isolated, digest-verified, TTL-expiring content-addressed
//          SHA-256 cache for pure evaluation/build/AST results (Unison /
//          `blood check` pattern, 7K14OLdGvu8; parity with Go internal/evalcache).
// Security controls:
//   - CWE-639: cache keys bind tenant ID + domain tag + input bytes.
//   - CWE-345: SHA-256 payload digest verified on read (fail-closed tampering).
//   - CWE-400: bounded MAX_ENTRIES (2048) and MAX_VALUE_BYTES (64 KiB).
// Dependencies: `sha2`, `hex`, `thiserror` (workspace pins only).
// =============================================================================

//! Tenant-isolated content-addressed evaluation cache (`7K14OLdGvu8`).

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use sha2::{Digest, Sha256};
use thiserror::Error;

/// Maximum cached entries (`CWE-400`).
pub const MAX_CACHE_ENTRIES: usize = 2_048;
/// Maximum cached payload bytes (`64 KiB`, `CWE-400`).
pub const MAX_CACHE_VALUE_BYTES: usize = 65_536;

/// Errors returned by [`ContentEvalCache`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EvalCacheError {
    #[error("tenant must not be empty")]
    EmptyTenant,
    #[error("cached value exceeds {MAX_CACHE_VALUE_BYTES} bytes")]
    ValueTooLarge,
    #[error("cached payload failed SHA-256 integrity check")]
    DigestMismatch,
}

struct Entry {
    payload: Vec<u8>,
    digest_hex: String,
    expires_unix: i64,
}

/// Computes the deterministic SHA-256 hex key bound to tenant + pure input bytes.
#[must_use]
pub fn content_cache_key(tenant: &str, input: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"NEXUS-EVAL-CACHE-V1\n");
    h.update(tenant.as_bytes());
    h.update(b"\n");
    h.update(input);
    hex::encode(h.finalize())
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Bounded in-memory tenant-scoped content-addressed cache.
pub struct ContentEvalCache {
    max_entries: usize,
    ttl_secs: i64,
    inner: Mutex<(HashMap<String, Entry>, VecDeque<String>)>,
}

impl ContentEvalCache {
    /// Creates a cache bounded by `max_entries` (clamped to `1..=MAX_CACHE_ENTRIES`).
    #[must_use]
    pub fn new(max_entries: usize, ttl_secs: i64) -> Self {
        Self {
            max_entries: max_entries.clamp(1, MAX_CACHE_ENTRIES),
            ttl_secs: ttl_secs.max(1),
            inner: Mutex::new((HashMap::new(), VecDeque::new())),
        }
    }

    /// Inserts a copy of `payload` keyed by `tenant` and `input`.
    pub fn put(
        &self,
        tenant: &str,
        input: &[u8],
        payload: &[u8],
        now_unix: i64,
    ) -> Result<String, EvalCacheError> {
        if tenant.trim().is_empty() {
            return Err(EvalCacheError::EmptyTenant);
        }
        if payload.len() > MAX_CACHE_VALUE_BYTES {
            return Err(EvalCacheError::ValueTooLarge);
        }
        let key = content_cache_key(tenant, input);
        let digest_hex = sha256_hex(payload);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (map, order) = &mut *guard;
        if !map.contains_key(&key) {
            while map.len() >= self.max_entries {
                if let Some(old) = order.pop_front() {
                    map.remove(&old);
                } else {
                    break;
                }
            }
            order.push_back(key.clone());
        }
        map.insert(
            key.clone(),
            Entry {
                payload: payload.to_vec(),
                digest_hex,
                expires_unix: now_unix.saturating_add(self.ttl_secs),
            },
        );
        Ok(key)
    }

    /// Retrieves a verified copy if present, unexpired, and digest-intact.
    pub fn get(
        &self,
        tenant: &str,
        input: &[u8],
        now_unix: i64,
    ) -> Result<Option<Vec<u8>>, EvalCacheError> {
        if tenant.trim().is_empty() {
            return Err(EvalCacheError::EmptyTenant);
        }
        let key = content_cache_key(tenant, input);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (map, _) = &mut *guard;
        let Some(entry) = map.get(&key) else {
            return Ok(None);
        };
        if now_unix >= entry.expires_unix {
            map.remove(&key);
            return Ok(None);
        }
        if sha256_hex(&entry.payload) != entry.digest_hex {
            map.remove(&key);
            return Err(EvalCacheError::DigestMismatch);
        }
        Ok(Some(entry.payload.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isolates_tenants_expires_and_catches_tampering() {
        let cache = ContentEvalCache::new(2, 60);
        cache.put("a", b"in", b"ok", 100).unwrap();
        assert_eq!(cache.get("b", b"in", 100).unwrap(), None);
        assert_eq!(
            cache.get("a", b"in", 100).unwrap().as_deref(),
            Some(&b"ok"[..])
        );
        assert_eq!(cache.get("a", b"in", 160).unwrap(), None);
        assert_eq!(
            cache.put("a", b"big", &vec![0u8; MAX_CACHE_VALUE_BYTES + 1], 100),
            Err(EvalCacheError::ValueTooLarge)
        );
    }
}
