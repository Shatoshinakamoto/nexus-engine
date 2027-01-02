//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/slice_sweep_serve.rs
// Purpose: RCR-7 — slice-swept serving planner for models larger than RAM so
//          tiles of waiting sessions cross each resident slice within the
//          memory-arbiter RAM budget, prioritizing interactive work (`CCR-1`).
// Inputs / trust boundaries: Tile RAM sizes, slice IDs, and session queues are
//          UNTRUSTED planning inputs validated against non-zero caps.
// Security controls:
//   - CWE-400 (resource exhaustion): rejects zero/overflow budgets and enforces
//     `resident_mb + slice_mb <= budget_mb` before admitting any slice batch.
//   - CCR-1 (foreground priority): interactive tiles always sort ahead of
//     background batch tiles for the same resident slice.
//   - NIST SP 800-53 SC-5 / SI-10; OWASP ASVS L2 V5.1.
// Dependencies: `std`, `serde` (workspace pins only).
// =============================================================================

//! Slice-swept serving scheduler for models larger than RAM (`RCR-7`).

use serde::{Deserialize, Serialize};

/// One waiting session tile targeting a specific model layer slice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SliceTile {
    pub session_id: String,
    pub slice_index: usize,
    pub slice_mb: u64,
    pub interactive: bool,
    pub est_tokens: u32,
}

/// Admitted batch of tiles scheduled to cross one resident slice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SliceBatch {
    pub slice_index: usize,
    pub slice_mb: u64,
    pub tile_sessions: Vec<String>,
}

/// Selects the next resident slice and orders its waiting tiles (`CCR-1` interactive first,
/// then shortest `est_tokens` to curb head-of-line blocking), failing closed when the slice
/// does not fit inside `budget_mb - overhead_mb`.
#[must_use]
pub fn plan_next_slice_batch(
    waiting: &[SliceTile],
    budget_mb: u64,
    overhead_mb: u64,
) -> Option<SliceBatch> {
    // SECURITY: fail closed on zero or exhausted RAM budget (CWE-400).
    let usable_mb = budget_mb.checked_sub(overhead_mb)?;
    if usable_mb == 0 || waiting.is_empty() {
        return None;
    }
    let fitting: Vec<&SliceTile> = waiting
        .iter()
        .filter(|t| t.slice_mb > 0 && t.slice_mb <= usable_mb)
        .collect();
    if fitting.is_empty() {
        return None;
    }
    // Prefer any slice that has waiting interactive work (CCR-1), breaking ties by lowest slice index.
    let target = fitting
        .iter()
        .copied()
        .min_by_key(|t| (!t.interactive, t.slice_index))?;
    let mut batch_tiles: Vec<&SliceTile> = fitting
        .into_iter()
        .filter(|t| t.slice_index == target.slice_index)
        .collect();
    batch_tiles.sort_by_key(|t| (!t.interactive, t.est_tokens, t.session_id.as_str()));
    Some(SliceBatch {
        slice_index: target.slice_index,
        slice_mb: target.slice_mb,
        tile_sessions: batch_tiles
            .into_iter()
            .map(|t| t.session_id.clone())
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prioritizes_interactive_tiles_and_respects_ram_budget() {
        let tiles = vec![
            SliceTile {
                session_id: "bg-1".into(),
                slice_index: 0,
                slice_mb: 2_048,
                interactive: false,
                est_tokens: 500,
            },
            SliceTile {
                session_id: "fg-long".into(),
                slice_index: 2,
                slice_mb: 2_048,
                interactive: true,
                est_tokens: 200,
            },
            SliceTile {
                session_id: "fg-short".into(),
                slice_index: 2,
                slice_mb: 2_048,
                interactive: true,
                est_tokens: 40,
            },
            SliceTile {
                session_id: "too-big".into(),
                slice_index: 1,
                slice_mb: 9_000,
                interactive: true,
                est_tokens: 1,
            },
        ];
        let batch = plan_next_slice_batch(&tiles, 6_144, 1_024).unwrap();
        assert_eq!(batch.slice_index, 2);
        assert_eq!(batch.tile_sessions, vec!["fg-short", "fg-long"]);
        assert!(plan_next_slice_batch(&tiles, 1_024, 1_024).is_none());
    }
}
