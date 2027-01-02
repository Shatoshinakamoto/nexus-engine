//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/numa_pools.rs
// Status: library with unit tests. No NEXUS program uses it yet; there is no flag, setting or route for it.
// Purpose: MDC-3 & CCR-1 (planning only): NUMA-aware worker-pool plan
//          built from `cpu_topology::CpuTopology`. Assigns one bounded pool per
//          NUMA node, keeps matrix row shards local to their owning node, reserves
//          P-cores for foreground decode and names E-cores (or overflow cores) for
//          background work. The plan is data: it starts and pins no thread.
// Inputs:  `CpuTopology` (MDC-1), requested row count, optional thread cap.
// Outputs: `NumaPoolPlan` with per-node thread counts, shard ranges, and fallback flag.
// Security Controls:
//   - MDC-SR-8 / CWE-400 (Bounded Resources): total worker threads never exceed
//     detected `logical_cpus` (and at least 1); NUMA-less / single-node topologies
//     gracefully fall back to a single unbound pool without aborting.
//   - CCR-1 (Isolation First): separates foreground decode workers from background
//     maintenance workers so background work never starves foreground inference.
//   - CWE-190: integer range splits use checked/saturating arithmetic so every row
//     is covered exactly once with zero overlap or panic.
// Dependencies: crate::cpu_topology, serde. No unsafe code, no new crates.
// =============================================================================

use crate::cpu_topology::CpuTopology;
use serde::{Deserialize, Serialize};

/// Hard ceiling matching the runtime's bounded thread pool rules (`MDC-2`, `CWE-400`).
pub const MAX_POOL_THREADS: usize = 256;

/// Purpose of a worker pool (`CCR-1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoolRole {
    /// Latency-sensitive decode (prefers P-cores).
    DecodeForeground,
    /// Lower-priority indexing/background work (prefers E-cores).
    Background,
}

/// One node-local worker pool and its assigned matrix row-shard slice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodePool {
    pub numa_node_id: usize,
    pub decode_threads: usize,
    pub background_threads: usize,
    pub ram_bytes: u64,
    /// Half-open matrix row interval `[row_start, row_end)` assigned to this node.
    pub row_start: usize,
    pub row_end: usize,
}

/// Complete NUMA-aware worker-pool plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NumaPoolPlan {
    pub pools: Vec<NodePool>,
    pub total_decode_threads: usize,
    pub total_background_threads: usize,
    /// True when the host reported no multi-node layout and fell back to one unbound pool.
    pub unbound_fallback: bool,
    pub role_split_basis: &'static str,
}

/// Plans per-NUMA-node decode and background worker pools plus local row shards.
/// Never panics or aborts on incomplete topology data (`MDC-SR-8`).
pub fn plan_numa_pools(
    topo: &CpuTopology,
    total_rows: usize,
    max_threads_override: Option<usize>,
) -> NumaPoolPlan {
    let logical = topo.logical_cpus.clamp(1, MAX_POOL_THREADS);
    let cap = max_threads_override
        .map(|m| m.max(1).min(logical))
        .unwrap_or(logical);

    // Split foreground decode vs background cores (CCR-1):
    // - Hybrid P/E CPU: decode uses P-cores (bounded by cap); background uses E-cores.
    // - Homogeneous multi-core CPU: reserve 1 core for background/UI when cap >= 4.
    let (target_decode, target_bg, basis) = match (topo.performance_cores, topo.efficiency_cores) {
        (Some(p), Some(e)) if p > 0 && e > 0 => {
            let d = p.min(cap).max(1);
            let b = e.min(cap.saturating_sub(d)).max(usize::from(logical > d));
            (d, b.min(logical.saturating_sub(d)), "hybrid-pe-cores")
        }
        _ if cap >= 4 => {
            let d = cap - 1;
            (d, 1, "reserved-background-core")
        }
        _ => (cap, 0, "shared-minimal"),
    };

    if topo.numa_nodes.len() <= 1 {
        let (node_id, ram_bytes) = topo
            .numa_nodes
            .first()
            .map(|n| (n.id, n.ram_bytes))
            .unwrap_or((0, 0));
        return NumaPoolPlan {
            pools: vec![NodePool {
                numa_node_id: node_id,
                decode_threads: target_decode,
                background_threads: target_bg,
                ram_bytes,
                row_start: 0,
                row_end: total_rows,
            }],
            total_decode_threads: target_decode,
            total_background_threads: target_bg,
            unbound_fallback: topo.numa_nodes.is_empty(),
            role_split_basis: basis,
        };
    }

    let node_count = topo.numa_nodes.len();
    let total_node_cpus: usize = topo.numa_nodes.iter().map(|n| n.logical_cpus.max(1)).sum();
    let weights: Vec<usize> = topo
        .numa_nodes
        .iter()
        .map(|n| n.logical_cpus.max(1))
        .collect();

    // Allocate decode threads proportionally to each node's logical CPU count, clamped per node.
    let mut decode_alloc = allocate_proportional(target_decode, &weights, total_node_cpus);
    for i in 0..node_count {
        let ncap = topo.numa_nodes[i].logical_cpus.clamp(1, MAX_POOL_THREADS);
        if decode_alloc[i] > ncap {
            decode_alloc[i] = ncap;
        }
    }

    // Allocate background threads from each node's remaining spare CPUs so the reserved CCR-1
    // background thread is never dropped on the node that received decode rounding remainder.
    let rem_caps: Vec<usize> = (0..node_count)
        .map(|i| {
            let ncap = topo.numa_nodes[i].logical_cpus.clamp(1, MAX_POOL_THREADS);
            ncap.saturating_sub(decode_alloc[i])
        })
        .collect();
    let total_rem: usize = rem_caps.iter().sum();
    let mut bg_alloc = allocate_proportional(target_bg.min(total_rem), &rem_caps, total_rem);
    for i in 0..node_count {
        if bg_alloc[i] > rem_caps[i] {
            bg_alloc[i] = rem_caps[i];
        }
    }

    // Partition matrix rows proportionally to each node's decode threads (fallback: CPU weights).
    let shard_weights: Vec<usize> = if decode_alloc.iter().sum::<usize>() > 0 {
        decode_alloc.clone()
    } else {
        weights.clone()
    };
    let shard_sum: usize = shard_weights.iter().sum::<usize>().max(1);
    let mut pools = Vec::with_capacity(node_count);
    let mut cursor = 0usize;
    let mut total_decode = 0usize;
    let mut total_bg = 0usize;

    for (i, node) in topo.numa_nodes.iter().enumerate() {
        let end = if i + 1 == node_count {
            total_rows
        } else {
            let share =
                ((total_rows as u128) * (shard_weights[i] as u128) / (shard_sum as u128)) as usize;
            cursor.saturating_add(share).min(total_rows)
        };
        total_decode = total_decode.saturating_add(decode_alloc[i]);
        total_bg = total_bg.saturating_add(bg_alloc[i]);
        pools.push(NodePool {
            numa_node_id: node.id,
            decode_threads: decode_alloc[i],
            background_threads: bg_alloc[i],
            ram_bytes: node.ram_bytes,
            row_start: cursor,
            row_end: end,
        });
        cursor = end;
    }

    NumaPoolPlan {
        pools,
        total_decode_threads: total_decode,
        total_background_threads: total_bg,
        unbound_fallback: false,
        role_split_basis: basis,
    }
}

fn allocate_proportional(total: usize, weights: &[usize], weight_sum: usize) -> Vec<usize> {
    let n = weights.len();
    if n == 0 || total == 0 || weight_sum == 0 {
        return vec![0; n];
    }
    let mut out = vec![0usize; n];
    let mut assigned = 0usize;
    for i in 0..n {
        let share = ((total as u128) * (weights[i] as u128) / (weight_sum as u128)) as usize;
        out[i] = share;
        assigned = assigned.saturating_add(share);
    }
    // Hand out rounding remainders round-robin only to entries with spare capacity.
    let mut idx = 0usize;
    let mut steps = 0usize;
    let max_steps = total.saturating_mul(n).saturating_add(n);
    while assigned < total && steps < max_steps {
        let k = idx % n;
        if out[k] < weights[k] {
            out[k] = out[k].saturating_add(1);
            assigned = assigned.saturating_add(1);
        }
        idx += 1;
        steps += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu_topology::NumaNode;

    #[test]
    fn hybrid_cpu_steers_decode_to_p_cores_and_background_to_e_cores() {
        let topo = CpuTopology {
            sockets: 1,
            physical_cores: 16,
            logical_cpus: 24,
            performance_cores: Some(8),
            efficiency_cores: Some(8),
            numa_nodes: vec![NumaNode {
                id: 0,
                logical_cpus: 24,
                ram_bytes: 32 * 1024 * 1024 * 1024,
            }],
            source: "windows-glpi".into(),
            ..Default::default()
        };
        let plan = plan_numa_pools(&topo, 4096, None);
        assert_eq!(plan.role_split_basis, "hybrid-pe-cores");
        assert_eq!(plan.total_decode_threads, 8);
        assert_eq!(plan.total_background_threads, 8);
        assert!(!plan.unbound_fallback);
        assert_eq!((plan.pools[0].row_start, plan.pools[0].row_end), (0, 4096));
    }

    #[test]
    fn dual_socket_numa_splits_pools_and_shards_without_overlap_or_gaps() {
        let topo = CpuTopology {
            sockets: 2,
            physical_cores: 32,
            logical_cpus: 64,
            numa_nodes: vec![
                NumaNode {
                    id: 0,
                    logical_cpus: 32,
                    ram_bytes: 64 * 1024 * 1024 * 1024,
                },
                NumaNode {
                    id: 1,
                    logical_cpus: 32,
                    ram_bytes: 64 * 1024 * 1024 * 1024,
                },
            ],
            source: "linux-sysfs".into(),
            ..Default::default()
        };
        let plan = plan_numa_pools(&topo, 1025, None);
        assert_eq!(plan.pools.len(), 2);
        assert!(!plan.unbound_fallback);
        assert_eq!(plan.pools[0].row_start, 0);
        assert_eq!(plan.pools[0].row_end, plan.pools[1].row_start);
        assert_eq!(plan.pools[1].row_end, 1025);
        assert!(plan.total_decode_threads + plan.total_background_threads <= 64);
        assert!(plan.total_background_threads >= 1);
    }

    #[test]
    fn fallback_handles_empty_numa_and_clamps_override() {
        let topo = CpuTopology {
            sockets: 1,
            physical_cores: 4,
            logical_cpus: 4,
            source: "fallback".into(),
            ..Default::default()
        };
        let plan = plan_numa_pools(&topo, 512, Some(999));
        assert!(plan.unbound_fallback);
        assert_eq!(plan.pools.len(), 1);
        assert!(plan.total_decode_threads + plan.total_background_threads <= 4);
    }
}
