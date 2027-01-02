//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-bench/src/hyperbolic_recall.rs
// Purpose: Section A-4 / MATH-3D-03 — reproducible deterministic benchmark
//          comparing 3D Poincaré-ball hyperbolic retrieval (`poincare_distance_3d`)
//          against Euclidean L2 retrieval on synthetic balanced tree hierarchies,
//          recording recall@k and wall-clock microseconds.
// Security controls:
//   - CWE-20 / CWE-400: caps branching factor, depth, and `top_k`; keeps every
//     point strictly inside `POINCARE_MAX_NORM`.
// Dependencies: `hyperbolic_3d`, `serde`.
// =============================================================================

//! Deterministic hyperbolic vs Euclidean tree retrieval recall@k benchmark (`MATH-3D-03`).

use crate::hyperbolic_3d::{poincare_distance_3d, GeometryError, POINCARE_MAX_NORM};
use serde::{Deserialize, Serialize};
use std::f64::consts::PI;
use std::time::Instant;

/// Maximum tree nodes allowed in one synthetic benchmark call (`CWE-400`).
pub const MAX_BENCH_NODES: usize = 2_048;

/// Summary metrics emitted by `run_hyperbolic_vs_euclidean_recall`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecallComparison {
    pub node_count: usize,
    pub depth: u32,
    pub branching: u32,
    pub top_k: usize,
    pub hyperbolic_recall_at_k: f64,
    pub euclidean_recall_at_k: f64,
    pub hyperbolic_elapsed_us: u64,
    pub euclidean_elapsed_us: u64,
}

#[derive(Debug, Clone)]
struct TreeNode {
    parent: Option<usize>,
    children: Vec<usize>,
    coords: [f64; 3],
}

fn build_tree(branching: u32, depth: u32) -> Result<Vec<TreeNode>, GeometryError> {
    if branching == 0 || depth == 0 || depth > 8 {
        return Err(GeometryError::InvalidParameter(
            "branching >= 1 and depth in 1..=8 required",
        ));
    }
    let mut nodes = vec![TreeNode {
        parent: None,
        children: Vec::new(),
        coords: [0.0, 0.0, 0.0],
    }];
    let mut frontier = vec![(0usize, 0.0f64, 2.0 * PI, 0.0f64, PI)];
    for lvl in 1..=depth {
        // Exponentially approach boundary so hyperbolic volume grows like the tree.
        let radius = (1.0 - 0.55_f64.powi(lvl as i32)).min(POINCARE_MAX_NORM - 1e-3);
        let mut next = Vec::new();
        for (pid, phi0, phi1, th0, th1) in frontier {
            let step_phi = (phi1 - phi0) / (branching as f64);
            let mid_th = 0.5 * (th0 + th1);
            for b in 0..branching {
                if nodes.len() >= MAX_BENCH_NODES {
                    return Err(GeometryError::InvalidParameter(
                        "tree exceeds MAX_BENCH_NODES",
                    ));
                }
                let p0 = phi0 + step_phi * (b as f64);
                let p1 = p0 + step_phi;
                let phi = 0.5 * (p0 + p1);
                // Alternate slight elevation offsets so siblings stay distinct in 3D.
                let th = (mid_th + ((b as f64) - 0.5 * ((branching - 1) as f64)) * 0.12)
                    .clamp(0.15, PI - 0.15);
                let coords = [
                    radius * th.sin() * phi.cos(),
                    radius * th.sin() * phi.sin(),
                    radius * th.cos(),
                ];
                let cid = nodes.len();
                nodes[pid].children.push(cid);
                nodes.push(TreeNode {
                    parent: Some(pid),
                    children: Vec::new(),
                    coords,
                });
                next.push((cid, p0, p1, (th - 0.25).max(0.1), (th + 0.25).min(PI - 0.1)));
            }
        }
        frontier = next;
    }
    Ok(nodes)
}

fn euclidean_sq(a: [f64; 3], b: [f64; 3]) -> f64 {
    let dx = a[0] - b[0];
    let dy = a[1] - b[1];
    let dz = a[2] - b[2];
    dx * dx + dy * dy + dz * dz
}

fn recall_for_metric<F>(
    nodes: &[TreeNode],
    top_k: usize,
    dist_fn: F,
) -> Result<(f64, u64), GeometryError>
where
    F: Fn([f64; 3], [f64; 3]) -> Result<f64, GeometryError>,
{
    let t0 = Instant::now();
    let mut hits = 0usize;
    let mut expected = 0usize;
    let k = top_k.max(1).min(nodes.len().saturating_sub(1));
    let mut scored: Vec<(usize, f64)> = Vec::with_capacity(nodes.len());

    for (i, node) in nodes.iter().enumerate() {
        let mut neighbors = node.children.clone();
        if let Some(p) = node.parent {
            neighbors.push(p);
        }
        if neighbors.is_empty() {
            continue;
        }
        scored.clear();
        for (j, other) in nodes.iter().enumerate() {
            if i == j {
                continue;
            }
            scored.push((j, dist_fn(node.coords, other.coords)?));
        }
        scored.sort_by(|a, b| a.1.total_cmp(&b.1));
        let top = &scored[..k];
        expected += neighbors.len().min(k);
        for &nb in &neighbors {
            if top.iter().any(|&(idx, _)| idx == nb) {
                hits += 1;
            }
        }
    }
    let elapsed_us = t0.elapsed().as_micros().min(u64::MAX as u128) as u64;
    let recall = if expected == 0 {
        1.0
    } else {
        (hits as f64) / (expected as f64)
    };
    Ok((recall, elapsed_us))
}

/// Benchmarks hyperbolic (`poincare_distance_3d`) vs Euclidean L2 nearest-neighbor
/// `recall@k` for recovering true parent/child tree edges in a 3D ball embedding.
pub fn run_hyperbolic_vs_euclidean_recall(
    branching: u32,
    depth: u32,
    top_k: usize,
) -> Result<RecallComparison, GeometryError> {
    if top_k == 0 {
        return Err(GeometryError::InvalidParameter("top_k must be >= 1"));
    }
    let nodes = build_tree(branching, depth)?;
    let (hyp_recall, hyp_us) = recall_for_metric(&nodes, top_k, poincare_distance_3d)?;
    let (euc_recall, euc_us) = recall_for_metric(&nodes, top_k, |a, b| Ok(euclidean_sq(a, b)))?;
    Ok(RecallComparison {
        node_count: nodes.len(),
        depth,
        branching,
        top_k,
        hyperbolic_recall_at_k: hyp_recall,
        euclidean_recall_at_k: euc_recall,
        hyperbolic_elapsed_us: hyp_us,
        euclidean_elapsed_us: euc_us,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hyperbolic_recall_harness_is_deterministic_and_bounded() {
        let a = run_hyperbolic_vs_euclidean_recall(3, 3, 4).unwrap();
        let b = run_hyperbolic_vs_euclidean_recall(3, 3, 4).unwrap();
        assert_eq!(a.node_count, 40);
        assert_eq!(a.hyperbolic_recall_at_k, b.hyperbolic_recall_at_k);
        assert_eq!(a.euclidean_recall_at_k, b.euclidean_recall_at_k);
        assert!(a.hyperbolic_recall_at_k >= 0.0 && a.hyperbolic_recall_at_k <= 1.0);
        assert!(a.euclidean_recall_at_k >= 0.0 && a.euclidean_recall_at_k <= 1.0);
    }

    #[test]
    fn rejects_invalid_tree_parameters() {
        assert!(run_hyperbolic_vs_euclidean_recall(0, 2, 3).is_err());
        assert!(run_hyperbolic_vs_euclidean_recall(3, 0, 3).is_err());
        assert!(run_hyperbolic_vs_euclidean_recall(3, 3, 0).is_err());
        assert!(run_hyperbolic_vs_euclidean_recall(4, 6, 3).is_err());
    }
}
