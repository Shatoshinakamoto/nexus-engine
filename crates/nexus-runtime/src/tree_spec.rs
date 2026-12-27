//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/tree_spec.rs
// Purpose: Tree-structured speculative verification (fourth mode CAP-409, Domain XI, 2026-12-08).
//          A small drafter proposes a TREE of candidate continuations (up to 64 nodes, e.g. 32
//          branches); the large model verifies the whole tree in ONE batched pass using a causal
//          tree-attention mask (each node attends only to the prompt and its own ancestors). The
//          longest path whose every token equals the verifier's greedy choice is accepted, plus the
//          verifier's token after it (correction or bonus), exactly as sequential greedy decoding
//          would produce.
//
// Inputs:  the prefix tokens, the draft tree (untrusted shape: validated), a `TreeVerifier`
//          (the caller's model; one call per verification).
// Outputs: `TreeOutcome` (accepted tokens, accepted node path, verifier calls).
// Security controls:
//   - CWE-20 / CWE-129: parent indices must point to earlier nodes (no cycles, no out-of-range);
//     at most 64 nodes and depth 32; the verifier must return exactly nodes + 1 predictions or the
//     pass is refused (fail closed, nothing accepted).
//   - CWE-400: mask is nodes x nodes booleans (<= 4096).
// Dependencies: std, serde.
// =============================================================================

use serde::{Deserialize, Serialize};

use crate::error::{Result, RuntimeError};

fn bad(m: &str) -> RuntimeError {
    RuntimeError::InvalidInput(format!("tree speculation: {m}"))
}

/// Most nodes in one draft tree.
pub const MAX_NODES: usize = 64;
/// Deepest path.
pub const MAX_DEPTH: usize = 32;

/// Draft tree in topological order: `parent[i]` is `None` for a first-position candidate, else an
/// earlier node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftTree {
    pub tokens: Vec<u32>,
    pub parent: Vec<Option<usize>>,
}

impl DraftTree {
    /// Shape checks and depth of every node.
    pub fn depths(&self) -> Result<Vec<usize>> {
        let n = self.tokens.len();
        if n == 0 || n > MAX_NODES || self.parent.len() != n {
            return Err(bad("1..=64 nodes with one parent entry each"));
        }
        let mut d = vec![0usize; n];
        for i in 0..n {
            d[i] = match self.parent[i] {
                None => 1,
                // SECURITY: only earlier nodes may be parents: no cycles (CWE-835), no OOB (CWE-129).
                Some(p) if p < i => d[p] + 1,
                Some(_) => return Err(bad("a parent must be an earlier node")),
            };
            if d[i] > MAX_DEPTH {
                return Err(bad("depth above 32"));
            }
        }
        Ok(d)
    }

    /// Root-to-node token path of node `i`.
    pub fn path(&self, i: usize) -> Vec<u32> {
        let mut out = Vec::new();
        let mut cur = Some(i);
        while let Some(c) = cur {
            out.push(self.tokens[c]);
            cur = self.parent[c];
        }
        out.reverse();
        out
    }
}

/// Causal tree-attention mask: `mask[i][j]` is true iff node j is node i or one of its ancestors.
pub fn tree_attention_mask(t: &DraftTree) -> Result<Vec<Vec<bool>>> {
    t.depths()?;
    let n = t.tokens.len();
    let mut m = vec![vec![false; n]; n];
    for i in 0..n {
        let mut cur = Some(i);
        while let Some(c) = cur {
            m[i][c] = true;
            cur = t.parent[c];
        }
    }
    Ok(m)
}

/// The large model: one batched pass over the prefix and every tree node under `mask`.
pub trait TreeVerifier {
    /// Returns nodes + 1 greedy predictions: index 0 = the token after the prefix, index i + 1 =
    /// the token after node i's path.
    fn verify_tree(&mut self, prefix: &[u32], tree: &DraftTree, mask: &[Vec<bool>]) -> Vec<u32>;
}

/// Result of one verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeOutcome {
    /// Accepted tokens (path tokens plus the verifier's next token).
    pub tokens: Vec<u32>,
    /// Accepted node indices, root first.
    pub path: Vec<usize>,
    pub verifier_calls: usize,
}

/// Verifies `tree` in one pass and accepts the longest matching path.
pub fn verify_tree(
    prefix: &[u32],
    tree: &DraftTree,
    verifier: &mut dyn TreeVerifier,
) -> Result<TreeOutcome> {
    let mask = tree_attention_mask(tree)?;
    let pred = verifier.verify_tree(prefix, tree, &mask);
    // SECURITY: a wrong-length answer is refused, nothing accepted (fail closed).
    if pred.len() != tree.tokens.len() + 1 {
        return Err(bad("verifier returned the wrong number of predictions"));
    }
    let mut path = Vec::new();
    let mut tokens = Vec::new();
    let mut cur: Option<usize> = None;
    loop {
        let want = match cur {
            None => pred[0],
            Some(c) => pred[c + 1],
        };
        // Children of `cur` in node order; the first whose token is the verifier's choice wins.
        let next =
            (0..tree.tokens.len()).find(|&i| tree.parent[i] == cur && tree.tokens[i] == want);
        match next {
            Some(i) => {
                path.push(i);
                tokens.push(tree.tokens[i]);
                cur = Some(i);
            }
            None => {
                tokens.push(want);
                break;
            }
        }
    }
    crate::telemetry_bus::publish(
        "tree_spec.verify",
        "draft",
        crate::telemetry_bus::TelemetryKind::Epistemic,
        path.len() as f64,
        Some(tree.tokens.len() as f64),
        true,
    );
    Ok(TreeOutcome {
        tokens,
        path,
        verifier_calls: 1,
    })
}
