//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/hybrid_state_carry.rs
// Purpose: SWP-R5 — bounded Mamba/SSM incremental state-carry snapshot/digest
//          gate for sweeps on hybrid attention+SSM models.
// Inputs / trust boundaries: State digests, token counts, and byte sizes are
//          UNTRUSTED until checked against epoch, prefix digest, and RAM caps.
// Security controls:
//   - CWE-400 (resource exhaustion): caps carried entries (`MAX_CARRY_SLOTS = 32`)
//     and total carried state bytes (`MAX_CARRY_BYTES = 256 MiB`).
//   - CWE-345 (state integrity): refuses reuse when model digest or prefix
//     digest differs or when carried token offset exceeds requested prefix.
//   - NIST SP 800-53 SI-7 / SC-5; OWASP ASVS L2 V5.1.
// Dependencies: `std`, `serde`, `thiserror` (workspace pins only).
// =============================================================================

//! Bounded incremental SSM/Mamba state carry for hybrid sweeps (`SWP-R5`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum concurrent carried SSM states retained in memory (`CWE-400`).
pub const MAX_CARRY_SLOTS: usize = 32;
/// Maximum total bytes of carried SSM states (`256 MiB`, `CWE-400`).
pub const MAX_CARRY_BYTES: usize = 256 * 1024 * 1024;

/// Errors returned by [`HybridStateCarry`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CarryError {
    #[error("invalid digest (expected 64 lowercase hex chars)")]
    InvalidDigest,
    #[error("invalid slot key")]
    InvalidKey,
    #[error("carried state exceeds {MAX_CARRY_BYTES} byte cap")]
    ByteBudgetExceeded,
    #[error("slot capacity reached ({MAX_CARRY_SLOTS})")]
    SlotLimitReached,
}

/// Metadata descriptor for one saved recurrent SSM state snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateCarryHandle {
    pub key: String,
    pub model_sha256: String,
    pub prefix_sha256: String,
    pub token_len: usize,
    pub state_bytes: usize,
    pub epoch: u64,
}

/// Bounded, integrity-checked cache deciding when a sweep may resume from a saved SSM state.
#[derive(Debug, Default)]
pub struct HybridStateCarry {
    slots: BTreeMap<String, StateCarryHandle>,
    total_bytes: usize,
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_key(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

impl HybridStateCarry {
    /// Records or replaces a carried SSM state handle after validating integrity and RAM caps.
    pub fn store(&mut self, handle: StateCarryHandle) -> Result<(), CarryError> {
        // SECURITY: validate digests, identifiers, and cumulative byte cap before insertion (CWE-20, CWE-400).
        if !valid_key(&handle.key) {
            return Err(CarryError::InvalidKey);
        }
        if !is_hex64(&handle.model_sha256) || !is_hex64(&handle.prefix_sha256) {
            return Err(CarryError::InvalidDigest);
        }
        let replacing_bytes = self
            .slots
            .get(&handle.key)
            .map(|h| h.state_bytes)
            .unwrap_or(0);
        if !self.slots.contains_key(&handle.key) && self.slots.len() >= MAX_CARRY_SLOTS {
            return Err(CarryError::SlotLimitReached);
        }
        let next_bytes = self
            .total_bytes
            .saturating_sub(replacing_bytes)
            .saturating_add(handle.state_bytes);
        if next_bytes > MAX_CARRY_BYTES {
            return Err(CarryError::ByteBudgetExceeded);
        }
        self.total_bytes = next_bytes;
        self.slots.insert(handle.key.clone(), handle);
        Ok(())
    }

    /// Returns `Some(&handle)` only when model digest, prefix digest, epoch, and token length
    /// all match strictly (fail-closed `CWE-345` against stale/wrong-model reuse).
    #[must_use]
    pub fn can_reuse(
        &self,
        key: &str,
        model_sha256: &str,
        prefix_sha256: &str,
        prompt_tokens: usize,
        expected_epoch: u64,
    ) -> Option<&StateCarryHandle> {
        let h = self.slots.get(key)?;
        if h.model_sha256 != model_sha256
            || h.prefix_sha256 != prefix_sha256
            || h.epoch != expected_epoch
            || h.token_len > prompt_tokens
        {
            return None;
        }
        Some(h)
    }

    /// Evicts one state slot and frees its accounted bytes.
    pub fn evict(&mut self, key: &str) -> bool {
        if let Some(old) = self.slots.remove(key) {
            self.total_bytes = self.total_bytes.saturating_sub(old.state_bytes);
            return true;
        }
        false
    }

    /// Total bytes accounted across active carried states.
    #[must_use]
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reuse_fences_model_prefix_epoch_and_budget() {
        let m1 = "a".repeat(64);
        let m2 = "b".repeat(64);
        let p1 = "c".repeat(64);
        let mut cache = HybridStateCarry::default();
        cache
            .store(StateCarryHandle {
                key: "sweep-1".into(),
                model_sha256: m1.clone(),
                prefix_sha256: p1.clone(),
                token_len: 128,
                state_bytes: 1_024,
                epoch: 7,
            })
            .unwrap();
        assert!(cache.can_reuse("sweep-1", &m1, &p1, 200, 7).is_some());
        assert!(cache.can_reuse("sweep-1", &m2, &p1, 200, 7).is_none());
        assert!(cache.can_reuse("sweep-1", &m1, &p1, 100, 7).is_none());
        assert!(cache.can_reuse("sweep-1", &m1, &p1, 200, 8).is_none());
        assert_eq!(cache.total_bytes(), 1_024);

        let over = cache.store(StateCarryHandle {
            key: "huge".into(),
            model_sha256: m1,
            prefix_sha256: p1,
            token_len: 10,
            state_bytes: MAX_CARRY_BYTES,
            epoch: 1,
        });
        assert_eq!(over, Err(CarryError::ByteBudgetExceeded));
        assert!(cache.evict("sweep-1"));
        assert_eq!(cache.total_bytes(), 0);
    }
}
