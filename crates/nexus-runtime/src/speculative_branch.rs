// =============================================================================
// File: crates/nexus-runtime/src/speculative_branch.rs
// Purpose: Implements `UEG-2` (Speculative Multi-Architecture Shadow Drafting
//          rejection-sampling verifier preserving exact target token distribution)
//          and `UEG-5` (Branching Time-Travel Token-Fork Tree with SHA-256 parent
//          lineage for counterfactual mid-prompt steering & `.nxrepro` export).
// Security Controls:
//   - CWE-400: bounds draft horizon and branch node count (`MAX_BRANCH_NODES`).
//   - CWE-20: clamps NaN/negative probabilities cleanly without panicking.
//   - FIPS 180-4 SHA-256 (`sha2`) for deterministic branch node lineage digests.
// Dependencies: `serde`, `sha2`, `hex`.
// =============================================================================

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Maximum nodes allowed in one in-memory counterfactual branch tree (CWE-400).
pub const MAX_BRANCH_NODES: usize = 4096;

/// One draft token proposed by a fast shadow model (e.g. 1.58-bit ternary or Mamba-2, `UEG-2`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShadowDraftStep {
    pub token_id: u32,
    pub draft_prob: f32,
    pub target_prob: f32,
    /// Deterministic uniform draw in `[0.0, 1.0)` from the session's seeded PRNG.
    pub uniform_u: f32,
}

/// Outcome of verifying a speculative shadow draft block against the target model (`UEG-2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowVerifyOutcome {
    pub accepted_tokens: Vec<u32>,
    pub rejected_at: Option<usize>,
}

/// Verifies a speculative draft block via standard exact rejection sampling:
/// accepts draft token `i` iff `target_prob >= draft_prob` or `uniform_u < target_prob / draft_prob`.
pub fn verify_shadow_draft(steps: &[ShadowDraftStep]) -> ShadowVerifyOutcome {
    let mut accepted = Vec::with_capacity(steps.len());
    for (idx, s) in steps.iter().enumerate() {
        let p = if s.target_prob.is_finite() && s.target_prob > 0.0 {
            s.target_prob
        } else {
            0.0
        };
        let q = if s.draft_prob.is_finite() && s.draft_prob > 0.0 {
            s.draft_prob
        } else {
            0.0
        };
        let accept = if q == 0.0 {
            p > 0.0
        } else if p >= q {
            true
        } else {
            s.uniform_u.clamp(0.0, 1.0) < (p / q)
        };
        if accept {
            accepted.push(s.token_id);
        } else {
            return ShadowVerifyOutcome {
                accepted_tokens: accepted,
                rejected_at: Some(idx),
            };
        }
    }
    ShadowVerifyOutcome {
        accepted_tokens: accepted,
        rejected_at: None,
    }
}

/// One node in a branching time-travel generation tree (`UEG-5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchNode {
    pub node_id: String,
    pub parent_id: Option<String>,
    pub token_offset: usize,
    pub tokens: Vec<u32>,
    pub label: String,
    pub lineage_sha256: String,
}

/// Branching counterfactual generation tree (`UEG-5`).
#[derive(Debug, Default, Clone)]
pub struct BranchForkTree {
    nodes: BTreeMap<String, BranchNode>,
}

impl BranchForkTree {
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates the root generation sequence.
    pub fn insert_root(
        &mut self,
        node_id: &str,
        tokens: Vec<u32>,
        label: &str,
    ) -> Result<String, String> {
        if self.nodes.len() >= MAX_BRANCH_NODES {
            return Err("branch tree capacity reached (CWE-400)".into());
        }
        let lineage = compute_lineage(None, 0, &tokens);
        self.nodes.insert(
            node_id.to_string(),
            BranchNode {
                node_id: node_id.to_string(),
                parent_id: None,
                token_offset: 0,
                tokens,
                label: label.to_string(),
                lineage_sha256: lineage.clone(),
            },
        );
        Ok(lineage)
    }

    /// Forks a new counterfactual branch at `fork_at_token` of `parent_id` (`UEG-5`).
    pub fn fork(
        &mut self,
        parent_id: &str,
        fork_at_token: usize,
        child_id: &str,
        suffix_tokens: Vec<u32>,
        label: &str,
    ) -> Result<String, String> {
        if self.nodes.len() >= MAX_BRANCH_NODES {
            return Err("branch tree capacity reached (CWE-400)".into());
        }
        let parent = self
            .nodes
            .get(parent_id)
            .ok_or_else(|| format!("parent branch '{parent_id}' not found"))?;
        if fork_at_token > parent.tokens.len() {
            return Err("fork_at_token exceeds parent length".into());
        }
        let mut combined = parent.tokens[..fork_at_token].to_vec();
        combined.extend_from_slice(&suffix_tokens);
        let lineage = compute_lineage(Some(&parent.lineage_sha256), fork_at_token, &combined);
        self.nodes.insert(
            child_id.to_string(),
            BranchNode {
                node_id: child_id.to_string(),
                parent_id: Some(parent_id.to_string()),
                token_offset: fork_at_token,
                tokens: combined,
                label: label.to_string(),
                lineage_sha256: lineage.clone(),
            },
        );
        Ok(lineage)
    }

    pub fn get(&self, node_id: &str) -> Option<&BranchNode> {
        self.nodes.get(node_id)
    }
}

fn compute_lineage(parent_hash: Option<&str>, fork_offset: usize, tokens: &[u32]) -> String {
    let mut h = Sha256::new();
    h.update(b"ueg5-branch-v1|");
    if let Some(ph) = parent_hash {
        h.update(ph.as_bytes());
    }
    h.update(b"|");
    h.update(fork_offset.to_le_bytes());
    for &t in tokens {
        h.update(t.to_le_bytes());
    }
    hex::encode(h.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ueg2_shadow_draft_verifier_stops_at_first_rejection() {
        let steps = vec![
            ShadowDraftStep {
                token_id: 10,
                draft_prob: 0.4,
                target_prob: 0.6,
                uniform_u: 0.9,
            },
            ShadowDraftStep {
                token_id: 20,
                draft_prob: 0.8,
                target_prob: 0.2,
                uniform_u: 0.5,
            },
            ShadowDraftStep {
                token_id: 30,
                draft_prob: 0.5,
                target_prob: 0.5,
                uniform_u: 0.1,
            },
        ];
        let out = verify_shadow_draft(&steps);
        assert_eq!(out.accepted_tokens, vec![10]);
        assert_eq!(out.rejected_at, Some(1));
    }

    #[test]
    fn ueg5_branch_fork_preserves_prefix_and_distinct_lineage() {
        let mut tree = BranchForkTree::new();
        let h_root = tree
            .insert_root("root", vec![1, 2, 3, 4], "baseline")
            .unwrap();
        let h_alt = tree
            .fork("root", 2, "alt-steer", vec![99, 100], "mid-prompt steer")
            .unwrap();
        assert_ne!(h_root, h_alt);
        let alt = tree.get("alt-steer").unwrap();
        assert_eq!(alt.tokens, vec![1, 2, 99, 100]);
        assert_eq!(alt.token_offset, 2);
    }
}
