//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/degradation.rs
// Purpose: Graceful degradation hierarchy (fourth mode CAP-440, Domain XI, 2026-12-08).
//          A request is served by the highest mode the machine can afford right now:
//            Mode 4 (full slice sweep) -> Mode 3 (routed large slices) -> Mode 2 (one mid slice)
//            -> Mode 1 (the 0.5B sentinel slice) -> Readonly evidence search
//          Each mode declares the RAM it needs; modes above the current headroom are skipped, and a
//          mode that fails (load error, OOM refusal, runtime error) hands the request to the next
//          one down. The last tier is a deterministic, read-only search of the evidence store
//          (`NexusStore::recall_memories`: FTS5 + deterministic embeddings), which needs no model
//          and answers within a few MB, so the user is never left without an answer.
//
// Inputs:  a request text (untrusted; length-capped), the available RAM (from
//          `power_budget::read_headroom` or the caller), the caller's mode executors, and the
//          evidence store.
// Outputs: `Served` (which mode answered, the answer, every skip/failure with its reason).
// Security controls:
//   - CWE-400: modes whose RAM need exceeds the measured headroom are never attempted (no OOM
//     killer); request length capped at 64 KiB; evidence answer capped by a token budget.
//   - CWE-89: the evidence tier uses the store's sanitized, parameterized FTS5 search.
//   - CWE-209 / CWE-532: failure reasons are fixed labels plus the executor's short message,
//     truncated to 200 bytes and stripped of control characters.
//   - Fail safe: the evidence tier is read-only (no writes, no model, no network).
// Dependencies: in-crate `power_budget`; `nexus_store` (already a dependency).
// =============================================================================

use serde::{Deserialize, Serialize};

use crate::error::{Result, RuntimeError};

/// Largest request accepted.
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;

/// The degradation ladder, highest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    ReadonlyEvidence = 0,
    Mode1 = 1,
    Mode2 = 2,
    Mode3 = 3,
    Mode4 = 4,
}

impl Mode {
    /// Highest to lowest.
    pub const LADDER: [Mode; 5] = [
        Mode::Mode4,
        Mode::Mode3,
        Mode::Mode2,
        Mode::Mode1,
        Mode::ReadonlyEvidence,
    ];

    /// RAM the mode needs, MB (policy defaults: a 600B sliced sweep's working set, routed large
    /// slices, a mid slice, the ~156 MB 0.5B sentinel, and the evidence search).
    pub fn default_need_mb(self) -> u64 {
        match self {
            Mode::Mode4 => 8192,
            Mode::Mode3 => 2048,
            Mode::Mode2 => 512,
            Mode::Mode1 => 160,
            Mode::ReadonlyEvidence => 0,
        }
    }
}

/// Serves one mode (the caller's model engines).
pub trait ModeExecutor {
    /// Answers `request` in `mode`, or fails with a short reason.
    fn serve(&mut self, mode: Mode, request: &str) -> std::result::Result<String, String>;
}

/// Why a mode did not answer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Step {
    pub mode: Mode,
    /// `"skipped: needs N MB, M MB free"`, `"not offered"` or `"failed: <reason>"`.
    pub outcome: String,
}

/// The answer and how it was reached.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Served {
    pub mode: Mode,
    pub answer: String,
    pub steps: Vec<Step>,
}

fn clean(s: &str) -> String {
    // SECURITY: no control characters and bounded length in reasons (CWE-117, CWE-209).
    s.chars().filter(|c| !c.is_control()).take(200).collect()
}

/// Ladder settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ladder {
    /// Modes the caller can serve (others are reported "not offered").
    pub offered: Vec<Mode>,
    /// RAM need per mode, MB (defaults from `Mode::default_need_mb`).
    pub need_mb: Vec<(Mode, u64)>,
    /// Token budget of the evidence answer.
    pub evidence_budget_tokens: usize,
}

impl Default for Ladder {
    fn default() -> Self {
        Self {
            offered: vec![Mode::Mode4, Mode::Mode3, Mode::Mode2, Mode::Mode1],
            need_mb: Mode::LADDER
                .iter()
                .map(|m| (*m, m.default_need_mb()))
                .collect(),
            evidence_budget_tokens: 400,
        }
    }
}

impl Ladder {
    fn need(&self, m: Mode) -> u64 {
        self.need_mb
            .iter()
            .find(|(x, _)| *x == m)
            .map(|(_, n)| *n)
            .unwrap_or_else(|| m.default_need_mb())
    }

    /// The modes that fit in `free_mb`, highest first (always ends with `ReadonlyEvidence`).
    pub fn feasible(&self, free_mb: u64) -> Vec<Mode> {
        Mode::LADDER
            .iter()
            .copied()
            .filter(|m| {
                *m == Mode::ReadonlyEvidence
                    || (self.offered.contains(m) && self.need(*m) <= free_mb)
            })
            .collect()
    }

    /// Serves `request`: tries every feasible mode from the top; the evidence tier always answers.
    pub fn serve(
        &self,
        request: &str,
        free_mb: u64,
        exec: &mut dyn ModeExecutor,
        store: &nexus_store::NexusStore,
    ) -> Result<Served> {
        if request.is_empty() || request.len() > MAX_REQUEST_BYTES {
            return Err(RuntimeError::InvalidInput(
                "degradation: request must be 1..=65536 bytes".into(),
            ));
        }
        let mut steps = Vec::new();
        for m in Mode::LADDER {
            if m == Mode::ReadonlyEvidence {
                break;
            }
            if !self.offered.contains(&m) {
                steps.push(Step {
                    mode: m,
                    outcome: "not offered".into(),
                });
                continue;
            }
            let need = self.need(m);
            if need > free_mb {
                // SECURITY: never start a mode that does not fit (CWE-400, no OOM killer).
                steps.push(Step {
                    mode: m,
                    outcome: format!("skipped: needs {need} MB, {free_mb} MB free"),
                });
                continue;
            }
            match exec.serve(m, request) {
                Ok(answer) => {
                    return Ok(Served {
                        mode: m,
                        answer,
                        steps,
                    })
                }
                Err(e) => steps.push(Step {
                    mode: m,
                    outcome: format!("failed: {}", clean(&e)),
                }),
            }
        }
        // Readonly evidence search: deterministic, model-free.
        let hits = store
            .recall_memories(None, request, None, self.evidence_budget_tokens)
            .map_err(|e| {
                RuntimeError::InvalidInput(format!("degradation: evidence search failed: {e}"))
            })?;
        let answer = if hits.is_empty() {
            "No model is available right now and the evidence store has no match.".to_string()
        } else {
            hits.iter()
                .map(|h| format!("[evidence {}] {}", h.memory.id, h.memory.content))
                .collect::<Vec<_>>()
                .join("\n")
        };
        Ok(Served {
            mode: Mode::ReadonlyEvidence,
            answer,
            steps,
        })
    }

    /// `serve` with the live RAM reading (`power_budget::read_headroom`); unknown RAM counts as 0
    /// free, so only the evidence tier runs (fail safe).
    pub fn serve_live(
        &self,
        request: &str,
        exec: &mut dyn ModeExecutor,
        store: &nexus_store::NexusStore,
    ) -> Result<Served> {
        let free = crate::power_budget::read_headroom()
            .ram_available_mb
            .unwrap_or(0);
        self.serve(request, free, exec, store)
    }
}
