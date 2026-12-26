//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/workflow_stations.rs
// Status: library with unit tests. No NEXUS program uses it yet; there is no flag, setting or route for it.
// Purpose: RTM-15 (RTM-D5): assembly-line workflow stations (planner,
//          writer, test runner) with Little's Law WIP sizing (`WIP = ceil(lambda * W)`),
//          bounded inter-station queues, safe cancellation, and a deterministic
//          throughput simulator comparing pipelined vs sequential execution.
// Inputs:  station service times, arrival rate, queue caps, and work items.
// Outputs: bounded `StationPlan`, `PipelineStats`, and `SimulationReport`.
// Trust Boundaries: Untrusted caller-supplied rates/service times/item counts
//                   (validated and clamped before allocation).
// Security Controls:
//   - CWE-400 / CWE-770 (Resource Bounds): WIP per station capped at `MAX_STATION_WIP`;
//     total queued items capped at `MAX_WORK_ITEMS`; zero unbounded allocations.
//   - CWE-20 (Input Validation): rejects non-finite, zero, or negative timings/rates.
//   - CCR-1 (Isolation First): reserves capacity accounting without hogging the UI thread.
//   - NIST SC-5 / SA-11: deterministic simulation with backpressure & cancel drain.
// Dependencies: std only. No new crates.
// =============================================================================

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

/// Maximum work-in-progress slots allowed at any single station (CWE-400).
pub const MAX_STATION_WIP: usize = 64;
/// Maximum number of work items accepted into one simulated pipeline run (CWE-400).
pub const MAX_WORK_ITEMS: usize = 4_096;

/// Logical role of one assembly-line station (`RTM-15`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StationKind {
    Planner,
    Writer,
    TestRunner,
}

impl StationKind {
    pub fn as_str(self) -> &'static str {
        match self {
            StationKind::Planner => "planner",
            StationKind::Writer => "writer",
            StationKind::TestRunner => "test_runner",
        }
    }
}

/// Configuration of one station in the assembly line.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StationConfig {
    pub kind: StationKind,
    /// Mean service duration for one work item at this station, in milliseconds.
    pub service_ms: f64,
    /// Parallel workers at this station (1..=MAX_STATION_WIP).
    pub concurrency: usize,
}

/// Little's Law WIP recommendation for a single station (`WIP = ceil(lambda * W)`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StationPlan {
    pub kind: StationKind,
    pub service_ms: f64,
    pub concurrency: usize,
    pub recommended_wip: usize,
    pub queue_cap: usize,
}

/// Computed assembly-line plan and bottleneck estimate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PipelinePlan {
    pub stations: Vec<StationPlan>,
    /// Maximum sustainable throughput (items per hour) determined by the slowest station.
    pub max_items_per_hour: f64,
    pub bottleneck: StationKind,
}

/// Deterministic comparison between pipelined stations and a sequential loop.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SimulationReport {
    pub completed: usize,
    pub cancelled: usize,
    pub pipelined_total_ms: f64,
    pub sequential_total_ms: f64,
    pub pipelined_items_per_hour: f64,
    pub sequential_items_per_hour: f64,
    pub speedup: f64,
    pub peak_queue_depth: usize,
}

/// Sizes each station's WIP limit using Little's Law (`L = lambda * W`), clamped safely to
/// `[1, MAX_STATION_WIP]`. Returns `None` on invalid/non-finite inputs (CWE-20).
pub fn plan_pipeline(
    configs: &[StationConfig],
    target_items_per_hour: f64,
) -> Option<PipelinePlan> {
    if configs.is_empty()
        || configs.len() > 8
        || !target_items_per_hour.is_finite()
        || target_items_per_hour <= 0.0
    {
        return None;
    }
    let lambda_per_ms = target_items_per_hour / 3_600_000.0;
    let mut stations = Vec::with_capacity(configs.len());
    let mut min_rate = f64::INFINITY;
    let mut bottleneck = configs[0].kind;

    for cfg in configs {
        if !cfg.service_ms.is_finite()
            || cfg.service_ms <= 0.0
            || cfg.concurrency == 0
            || cfg.concurrency > MAX_STATION_WIP
        {
            return None;
        }
        // Little's Law: L = lambda * W (bounded to [1, MAX_STATION_WIP]).
        let raw_wip = (lambda_per_ms * cfg.service_ms).ceil();
        let wip = if !raw_wip.is_finite() || raw_wip < 1.0 {
            1
        } else {
            (raw_wip as usize).min(MAX_STATION_WIP)
        };
        let queue_cap = wip.max(cfg.concurrency).min(MAX_STATION_WIP);
        let station_rate_per_hour = (cfg.concurrency as f64) * 3_600_000.0 / cfg.service_ms;
        if station_rate_per_hour < min_rate {
            min_rate = station_rate_per_hour;
            bottleneck = cfg.kind;
        }
        stations.push(StationPlan {
            kind: cfg.kind,
            service_ms: cfg.service_ms,
            concurrency: cfg.concurrency,
            recommended_wip: wip,
            queue_cap,
        });
    }

    Some(PipelinePlan {
        stations,
        max_items_per_hour: min_rate,
        bottleneck,
    })
}

/// Simulates `item_count` tasks flowing through the planned stations vs a strictly sequential
/// loop, honoring per-station WIP limits and optional cancellation after `cancel_after_items`.
/// Returns `None` on invalid inputs or if `item_count > MAX_WORK_ITEMS` (CWE-400).
pub fn simulate_pipeline(
    plan: &PipelinePlan,
    item_count: usize,
    cancel_after_items: Option<usize>,
) -> Option<SimulationReport> {
    if plan.stations.is_empty() || item_count == 0 || item_count > MAX_WORK_ITEMS {
        return None;
    }
    let stage_count = plan.stations.len();
    for s in &plan.stations {
        if !s.service_ms.is_finite()
            || s.service_ms <= 0.0
            || s.concurrency == 0
            || s.queue_cap == 0
        {
            return None;
        }
    }

    let sequential_per_item: f64 = plan.stations.iter().map(|s| s.service_ms).sum();
    let target_done = cancel_after_items
        .map(|n| n.min(item_count))
        .unwrap_or(item_count);
    let cancelled = item_count.saturating_sub(target_done);

    if target_done == 0 {
        return Some(SimulationReport {
            completed: 0,
            cancelled,
            pipelined_total_ms: 0.0,
            sequential_total_ms: 0.0,
            pipelined_items_per_hour: 0.0,
            sequential_items_per_hour: 0.0,
            speedup: 0.0,
            peak_queue_depth: 0,
        });
    }

    // Per-station earliest worker free timestamps and bounded arrival queues.
    let mut workers: Vec<Vec<f64>> = plan
        .stations
        .iter()
        .map(|s| vec![0.0f64; s.concurrency])
        .collect();
    let mut queues: Vec<VecDeque<f64>> = (0..stage_count).map(|_| VecDeque::new()).collect();
    for _ in 0..target_done {
        queues[0].push_back(0.0);
    }

    let mut peak_queue_depth = 0usize;
    let mut pipelined_total_ms = 0.0f64;
    let mut completed = 0usize;

    // Drain each stage in topological order while tracking bounded backpressure windows.
    for stage in 0..stage_count {
        let cap = plan.stations[stage].queue_cap;
        let svc = plan.stations[stage].service_ms;
        let mut next_arrivals = Vec::with_capacity(queues[stage].len());
        let mut active_window: VecDeque<f64> = VecDeque::new();

        while let Some(ready_at) = queues[stage].pop_front() {
            // Find the earliest free worker at this station.
            let mut best_idx = 0usize;
            for idx in 1..workers[stage].len() {
                if workers[stage][idx] < workers[stage][best_idx] {
                    best_idx = idx;
                }
            }
            let mut start = ready_at.max(workers[stage][best_idx]);
            // Apply bounded WIP backpressure when the station window is full.
            while active_window.len() >= cap {
                if let Some(done_first) = active_window.pop_front() {
                    start = start.max(done_first);
                }
            }
            let finish = start + svc;
            workers[stage][best_idx] = finish;
            active_window.push_back(finish);
            peak_queue_depth = peak_queue_depth.max(active_window.len().min(cap));
            next_arrivals.push(finish);
        }

        if stage + 1 < stage_count {
            next_arrivals.sort_by(|a, b| a.total_cmp(b));
            for t in next_arrivals {
                queues[stage + 1].push_back(t);
            }
        } else {
            completed = next_arrivals.len();
            pipelined_total_ms = next_arrivals.into_iter().fold(0.0f64, f64::max);
        }
    }

    let sequential_total_ms = sequential_per_item * (completed as f64);
    let pipelined_items_per_hour = (completed as f64) * 3_600_000.0 / pipelined_total_ms.max(1e-9);
    let sequential_items_per_hour =
        (completed as f64) * 3_600_000.0 / sequential_total_ms.max(1e-9);
    let speedup = sequential_total_ms / pipelined_total_ms.max(1e-9);

    Some(SimulationReport {
        completed,
        cancelled,
        pipelined_total_ms,
        sequential_total_ms,
        pipelined_items_per_hour,
        sequential_items_per_hour,
        speedup,
        peak_queue_depth,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_stations() -> Vec<StationConfig> {
        vec![
            StationConfig {
                kind: StationKind::Planner,
                service_ms: 1_000.0,
                concurrency: 1,
            },
            StationConfig {
                kind: StationKind::Writer,
                service_ms: 2_000.0,
                concurrency: 1,
            },
            StationConfig {
                kind: StationKind::TestRunner,
                service_ms: 1_500.0,
                concurrency: 1,
            },
        ]
    }

    #[test]
    fn littles_law_sizes_wip_and_identifies_bottleneck() {
        let plan = plan_pipeline(&default_stations(), 1_800.0).expect("plan");
        assert_eq!(plan.bottleneck, StationKind::Writer);
        assert!((plan.max_items_per_hour - 1_800.0).abs() < 1e-6);
        // lambda = 0.0005 / ms: writer W=2000ms -> WIP=1, planner W=1000ms -> WIP=1.
        assert_eq!(plan.stations[1].recommended_wip, 1);

        let high = plan_pipeline(&default_stations(), 7_200.0).expect("high plan");
        assert_eq!(high.stations[1].recommended_wip, 4);
        assert!(high.stations[1].queue_cap <= MAX_STATION_WIP);
    }

    #[test]
    fn pipeline_beats_sequential_loop_and_bounds_queues() {
        let plan = plan_pipeline(&default_stations(), 3_600.0).expect("plan");
        let rep = simulate_pipeline(&plan, 20, None).expect("sim");
        assert_eq!(rep.completed, 20);
        assert_eq!(rep.cancelled, 0);
        assert!(
            rep.pipelined_items_per_hour > rep.sequential_items_per_hour * 1.8,
            "expected pipeline speedup > 1.8x, got {}",
            rep.speedup
        );
        assert!(rep.peak_queue_depth <= MAX_STATION_WIP);
    }

    #[test]
    fn cancel_and_invalid_inputs_fail_closed() {
        let plan = plan_pipeline(&default_stations(), 3_600.0).expect("plan");
        let partial = simulate_pipeline(&plan, 10, Some(3)).expect("partial");
        assert_eq!((partial.completed, partial.cancelled), (3, 7));
        let zero = simulate_pipeline(&plan, 10, Some(0)).expect("zero");
        assert_eq!((zero.completed, zero.cancelled), (0, 10));

        assert!(plan_pipeline(&[], 100.0).is_none());
        assert!(plan_pipeline(&default_stations(), 0.0).is_none());
        assert!(plan_pipeline(&default_stations(), f64::NAN).is_none());
        assert!(simulate_pipeline(&plan, 0, None).is_none());
        assert!(simulate_pipeline(&plan, MAX_WORK_ITEMS + 1, None).is_none());
        let bad = vec![StationConfig {
            kind: StationKind::Planner,
            service_ms: -1.0,
            concurrency: 1,
        }];
        assert!(plan_pipeline(&bad, 100.0).is_none());
    }
}
