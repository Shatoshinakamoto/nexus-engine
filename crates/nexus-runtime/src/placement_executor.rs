// =============================================================================
// File: crates/nexus-runtime/src/placement_executor.rs
// Purpose: MDC-9 execution scaffolding. Consumes a `PlacementPlan` /
//          `PlacementRoutingReport` and produces an advisory per-layer routing
//          decision. This is the planning-to-execution handoff: it decides what
//          WOULD run where, but it never creates a GPU device, never uploads
//          tensors, and never routes live matvecs off the legacy path until
//          every safety gate is satisfied.
// Inputs: a `PlacementPlan` (pure planning output) plus an `ExecutionGate`
//         describing owner consent, parity proof, and per-device safety status.
// Outputs: `ExecutionRoutingPlan` with per-layer `LayerRouteDecision`s and
//          an honest `execution_consumed` flag (false until a real executor
//          consumes it under a satisfied gate).
// Trust boundaries: plan data is internal (derived from manifest + inventory);
//         gate flags are set by the caller and default to false (deny by
//         default, NIST AC-6 / CM-7). No untrusted network input.
// Security controls:
//   - MDC-SR-4: display/ineligible devices are never routable; decisions for
//     them fall back to legacy CPU.
//   - MDC-SR-5: GPU routing is refused unless `parity_proven` is true for the
//     target device/kernels.
//   - MDC-D5 / GPU rule 5: multi-device execution is refused unless
//     `per_device_safety_approved` is true (owner approval required; not
//     granted by default).
//   - NIST SP 800-53 AC-3: `owner_gpu_consent` must be true before any GPU
//     execution path is considered; default false.
//   - CWE-693: fail closed — any missing gate forces legacy CPU path.
// Dependencies: std + serde only. No wgpu, no device handles.
// =============================================================================

use serde::{Deserialize, Serialize};

use crate::placement::{PlacementKind, PlacementPlan, PlacementRoutingReport, PlacementStrategy};

/// Safety/consent gates that must all be satisfied before a plan may be
/// executed on GPU devices. All default to false (deny by default).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionGate {
    /// Owner explicitly consented to GPU execution for this run (AC-3).
    pub owner_gpu_consent: bool,
    /// A parity probe passed for the target backend/device/kernels (MDC-SR-5).
    pub parity_proven: bool,
    /// Per-device GPU safety (locks/caps/deadline/display exclusion) is
    /// approved and active (MDC-D5 / GPU safety rule 5). False until owner
    /// approves the per-device rule change.
    pub per_device_safety_approved: bool,
}

impl Default for ExecutionGate {
    fn default() -> Self {
        Self {
            owner_gpu_consent: false,
            parity_proven: false,
            per_device_safety_approved: false,
        }
    }
}

impl ExecutionGate {
    /// True only when every required gate is satisfied.
    pub fn allows_gpu_execution(&self) -> bool {
        self.owner_gpu_consent && self.parity_proven && self.per_device_safety_approved
    }

    /// Human-readable reasons the gate is closed (empty when open).
    pub fn blocking_reasons(&self) -> Vec<String> {
        let mut r = Vec::new();
        if !self.owner_gpu_consent {
            r.push("owner GPU consent not granted (AC-3)".to_string());
        }
        if !self.parity_proven {
            r.push("parity probe not proven for target device/kernels (MDC-SR-5)".to_string());
        }
        if !self.per_device_safety_approved {
            r.push(
                "per-device GPU safety not approved/active (MDC-D5 pending owner approval)"
                    .to_string(),
            );
        }
        r
    }
}

/// The runtime action selected for one layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LayerRouteDecision {
    /// Use the existing legacy CPU/single-tensor gpu_q8 path.
    UseLegacy,
    /// The plan would place this layer on a GPU device, but execution is
    /// blocked by gates; legacy path remains authoritative.
    BlockedByGate { device_id: String, reason: String },
    /// Reserved for a future parity-gated executor. Not produced by this
    /// scaffolding because gates cannot be fully satisfied in this build.
    PlannedGpu { device_id: String },
}

/// One layer's routing decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerRoute {
    pub layer_index: usize,
    pub planned_placement: PlacementKind,
    pub planned_device_id: String,
    pub decision: LayerRouteDecision,
}

/// A contiguous run of layers assigned to one device in the placement plan.
/// Advisory only; a real executor would use this to drive per-device uploads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceExecutionGroup {
    pub device_id: String,
    pub placement: PlacementKind,
    /// Layer indices in this group, in plan order.
    pub layer_indices: Vec<usize>,
    /// Sum of layer bytes in this group (saturating).
    pub total_bytes: u64,
}

/// Advisory execution routing plan. Never creates devices or moves tensors.
///
/// This is built from a [`PlacementPlan`] and is also the compatibility
/// surface for a caller that already has a [`PlacementRoutingReport`]:
/// `from_report()` recomputes the same per-layer decisions and device groups
/// from the report's plan-equivalent counts, and `execution_consumed` stays
/// false unless a real executor consumes the plan (never in this build).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionRoutingPlan {
    /// Always false in this build: no executor consumes this for real GPU work.
    pub execution_consumed: bool,
    /// Strategy from the source placement plan, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strategy: Option<PlacementStrategy>,
    /// Gate snapshot used for this decision.
    pub gate: ExecutionGate,
    /// Gate reasons preventing GPU execution (empty only when gate open).
    pub gate_blocking_reasons: Vec<String>,
    /// Per-layer decisions.
    pub routes: Vec<LayerRoute>,
    /// Contiguous per-device groups derived from the plan (advisory handoff).
    pub device_groups: Vec<DeviceExecutionGroup>,
    /// Count of layers that would use GPU if gates were satisfied.
    pub gpu_candidate_layers: usize,
    /// Count of layers kept on legacy path.
    pub legacy_layers: usize,
    /// Honest status note.
    pub note: String,
}

impl ExecutionRoutingPlan {
    /// Build an advisory routing plan. This performs no I/O and no GPU work.
    pub fn from_plan(plan: Option<&PlacementPlan>, gate: ExecutionGate) -> Self {
        let gate_blocking_reasons = gate.blocking_reasons();
        let Some(plan) = plan else {
            return Self {
                execution_consumed: false,
                strategy: None,
                gate,
                gate_blocking_reasons,
                routes: Vec::new(),
                device_groups: Vec::new(),
                gpu_candidate_layers: 0,
                legacy_layers: 0,
                note: "no placement plan available; legacy execution path authoritative"
                    .to_string(),
            };
        };

        let gpu_allowed = gate.allows_gpu_execution();
        let mut routes = Vec::with_capacity(plan.assignments.len());
        let mut gpu_candidate_layers = 0usize;
        let mut legacy_layers = 0usize;

        for a in &plan.assignments {
            let decision = match a.placement {
                PlacementKind::GpuResident => {
                    gpu_candidate_layers += 1;
                    // Scaffolding: even with every gate satisfied we do not execute. A real
                    // executor must replace this branch with actual device work only after
                    // MDC-D5 lands and parity is proven per device (MDC-SR-4/MDC-SR-5).
                    let reason = if gpu_allowed {
                        "multi-device executor not implemented; legacy path authoritative (scaffolding)".to_string()
                    } else if gate_blocking_reasons.is_empty() {
                        "gate closed".to_string()
                    } else {
                        gate_blocking_reasons.join("; ")
                    };
                    LayerRouteDecision::BlockedByGate {
                        device_id: a.device_id.clone(),
                        reason,
                    }
                }
                PlacementKind::CpuPinned | PlacementKind::CpuStreamed => {
                    legacy_layers += 1;
                    LayerRouteDecision::UseLegacy
                }
            };
            routes.push(LayerRoute {
                layer_index: a.layer_index,
                planned_placement: a.placement,
                planned_device_id: a.device_id.clone(),
                decision,
            });
        }

        let device_groups = Self::build_device_groups(plan);

        let note = if gpu_candidate_layers == 0 {
            "advisory: no GPU-resident layers in plan; legacy CPU path authoritative".to_string()
        } else if !gpu_allowed {
            format!(
                "advisory: {} GPU-resident layer(s) blocked by safety gates; legacy path authoritative ({})",
                gpu_candidate_layers,
                gate_blocking_reasons.join("; ")
            )
        } else {
            format!(
                "advisory: {} GPU-resident layer(s) planned but multi-device executor is scaffolding-only; legacy path authoritative",
                gpu_candidate_layers
            )
        };

        // execution_consumed is ALWAYS false in this scaffolding.
        Self {
            execution_consumed: false,
            strategy: Some(plan.strategy),
            gate,
            gate_blocking_reasons,
            routes,
            device_groups,
            gpu_candidate_layers,
            legacy_layers,
            note,
        }
    }

    /// Build an advisory routing plan from an already-computed
    /// [`PlacementRoutingReport`] (the compatibility surface).
    ///
    /// This does NOT execute anything: it re-decodes the report's layer counts
    /// and device lists into routes. `execution_consumed` is false because the
    /// report itself is advisory and no executor has consumed it. The report
    /// carries the same plan data (`execution_consumed` false, advisory note),
    /// so this is only useful for surfaces that expose the compact report.
    ///
    /// # Security
    /// Fail-closed: the report is treated as advisory metadata; any GPU route
    /// remains `BlockedByGate` per the gate snapshot (MDC-SR-4/MDC-SR-5,
    /// CWE-693). No device is created and no tensor is uploaded.
    pub fn from_report(report: &PlacementRoutingReport, gate: ExecutionGate) -> Self {
        let gate_blocking_reasons = gate.blocking_reasons();
        let plan_available =
            report.planned_gpu_device_ids.len() + report.planned_cpu_device_ids.len() > 0
                || report.planned_gpu_layers
                    + report.planned_cpu_pinned_layers
                    + report.planned_cpu_streamed_layers
                    > 0;
        if !plan_available {
            return Self {
                execution_consumed: false,
                strategy: report.strategy.clone(),
                gate,
                gate_blocking_reasons,
                routes: Vec::new(),
                device_groups: Vec::new(),
                gpu_candidate_layers: 0,
                legacy_layers: 0,
                note: "no placement plan available; legacy execution path authoritative"
                    .to_string(),
            };
        }

        // The compact report carries counts and device ids, not per-layer
        // bytes. Routes and groups are derived from those counts; a real
        // executor must never assume bytes it was not given, so group totals
        // stay 0 here and are computed from the plan when a
        // [`PlacementPlan`] is available instead.
        let gpu_devices = report.planned_gpu_device_ids.clone();
        let cpu_devices = report.planned_cpu_device_ids.clone();
        let gpu_layers = report.planned_gpu_layers;
        let cpu_pinned_layers = report.planned_cpu_pinned_layers;
        let cpu_streamed_layers = report.planned_cpu_streamed_layers;

        let mut routes = Vec::new();
        let mut gpu_candidate_layers = 0usize;
        let mut legacy_layers = 0usize;
        let mut layer_index = 0usize;

        // GPU layers are routed to the first planned GPU device in order; CPU
        // layers are routed to the first planned CPU device in order. This
        // keeps the surface deterministic and plan-shaped without pretending
        // to know the exact per-layer bytes a compact report omits.
        let gpu_device = gpu_devices.first().cloned().unwrap_or_default();
        let cpu_device = cpu_devices.first().cloned().unwrap_or_default();
        for _ in 0..gpu_layers {
            gpu_candidate_layers += 1;
            let reason = if gate.allows_gpu_execution() {
                "multi-device executor not implemented; legacy path authoritative (scaffolding)"
                    .to_string()
            } else if gate_blocking_reasons.is_empty() {
                "gate closed".to_string()
            } else {
                gate_blocking_reasons.join("; ")
            };
            routes.push(LayerRoute {
                layer_index,
                planned_placement: PlacementKind::GpuResident,
                planned_device_id: gpu_device.clone(),
                decision: LayerRouteDecision::BlockedByGate {
                    device_id: gpu_device.clone(),
                    reason,
                },
            });
            layer_index += 1;
        }
        for _ in 0..cpu_pinned_layers {
            legacy_layers += 1;
            routes.push(LayerRoute {
                layer_index,
                planned_placement: PlacementKind::CpuPinned,
                planned_device_id: cpu_device.clone(),
                decision: LayerRouteDecision::UseLegacy,
            });
            layer_index += 1;
        }
        for _ in 0..cpu_streamed_layers {
            legacy_layers += 1;
            routes.push(LayerRoute {
                layer_index,
                planned_placement: PlacementKind::CpuStreamed,
                planned_device_id: cpu_device.clone(),
                decision: LayerRouteDecision::UseLegacy,
            });
            layer_index += 1;
        }

        // Advisory groups: one group per planned GPU device (resident layers)
        // and per planned CPU device (pinned then streamed layers). Byte totals
        // stay 0 because the compact report omits per-layer bytes.
        let mut device_groups = Vec::new();
        for device in &gpu_devices {
            device_groups.push(DeviceExecutionGroup {
                device_id: device.clone(),
                placement: PlacementKind::GpuResident,
                layer_indices: Vec::new(),
                total_bytes: 0,
            });
        }
        let cpu_span = (gpu_layers..gpu_layers + cpu_pinned_layers + cpu_streamed_layers)
            .collect::<Vec<usize>>();
        for device in &cpu_devices {
            device_groups.push(DeviceExecutionGroup {
                device_id: device.clone(),
                placement: PlacementKind::CpuPinned,
                layer_indices: if cpu_devices.first().is_some_and(|first| device == first) {
                    cpu_span.clone()
                } else {
                    Vec::new()
                },
                total_bytes: 0,
            });
        }
        if gpu_devices.len() == 1 {
            if let Some(g) = device_groups.first_mut() {
                g.layer_indices = (0..gpu_layers).collect();
            }
        }
        if gpu_devices.len() > 1 {
            // With multiple GPU devices the report does not say which layers
            // go where; mark the later groups as unassigned (empty span) so a
            // real executor must re-derive the split from the plan.
        }

        let note = if gpu_candidate_layers == 0 {
            "advisory: no GPU-resident layers in report; legacy CPU path authoritative".to_string()
        } else if !gate.allows_gpu_execution() {
            format!(
                "advisory: {} GPU-resident layer(s) blocked by safety gates; legacy path authoritative ({})",
                gpu_candidate_layers,
                gate_blocking_reasons.join("; ")
            )
        } else {
            "advisory: GPU-resident layers planned but multi-device executor is scaffolding-only; legacy path authoritative".to_string()
        };

        // execution_consumed is ALWAYS false in this scaffolding.
        Self {
            execution_consumed: false,
            strategy: report.strategy.clone(),
            gate,
            gate_blocking_reasons,
            routes,
            device_groups,
            gpu_candidate_layers,
            legacy_layers,
            note,
        }
    }

    /// Group contiguous plan assignments by (device_id, placement). Pure planning
    /// metadata for a future executor; no device access.
    fn build_device_groups(plan: &PlacementPlan) -> Vec<DeviceExecutionGroup> {
        let mut groups: Vec<DeviceExecutionGroup> = Vec::new();
        for a in &plan.assignments {
            let same = groups.last().is_some_and(|g: &DeviceExecutionGroup| {
                g.device_id == a.device_id && g.placement == a.placement
            });
            if same {
                if let Some(g) = groups.last_mut() {
                    g.layer_indices.push(a.layer_index);
                    g.total_bytes = g.total_bytes.saturating_add(a.layer_bytes);
                }
            } else {
                groups.push(DeviceExecutionGroup {
                    device_id: a.device_id.clone(),
                    placement: a.placement,
                    layer_indices: vec![a.layer_index],
                    total_bytes: a.layer_bytes,
                });
            }
        }
        groups
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::placement::{plan_placement, DeviceBudget, LayerShape, ModelShape, PlacementKind};

    fn gpu(id: &str, label: &str, mem_gib: u64, tput: f64) -> DeviceBudget {
        DeviceBudget {
            id: id.to_string(),
            label: label.to_string(),
            backend: "wgpu".to_string(),
            memory_bytes: mem_gib * 1024 * 1024 * 1024,
            throughput_score: tput,
            eligible: true,
            is_display: false,
            is_cpu: false,
        }
    }
    fn model(n: usize, layer_bytes: u64) -> ModelShape {
        ModelShape {
            layers: (0..n)
                .map(|i| LayerShape {
                    index: i,
                    kind: "attention_mlp".to_string(),
                    bytes: layer_bytes,
                    active_bytes_per_token: layer_bytes,
                })
                .collect(),
            shared_bytes: 0,
        }
    }

    #[test]
    fn gate_defaults_closed() {
        let g = ExecutionGate::default();
        assert!(!g.allows_gpu_execution());
        assert!(g.blocking_reasons().len() >= 3);
    }

    #[test]
    fn routing_plan_blocks_gpu_layers_when_gate_closed() {
        let m = model(4, 1024 * 1024 * 1024);
        let devs = vec![
            gpu("wgpu:0", "7900 XT", 24, 100.0),
            DeviceBudget::cpu(32 * 1024 * 1024 * 1024),
        ];
        let plan = plan_placement(&devs, &m, 32 * 1024 * 1024 * 1024);
        let routing = ExecutionRoutingPlan::from_plan(Some(&plan), ExecutionGate::default());
        assert!(!routing.execution_consumed);
        assert_eq!(routing.gpu_candidate_layers, 4);
        assert!(routing
            .routes
            .iter()
            .all(|r| matches!(r.decision, LayerRouteDecision::BlockedByGate { .. })));
        assert!(routing.note.contains("blocked by safety gates"));
    }

    #[test]
    fn routing_plan_keeps_cpu_only_legacy() {
        let m = model(2, 100);
        let plan = plan_placement(&[DeviceBudget::cpu(1024)], &m, 1024);
        let routing = ExecutionRoutingPlan::from_plan(Some(&plan), ExecutionGate::default());
        assert!(!routing.execution_consumed);
        assert_eq!(routing.gpu_candidate_layers, 0);
        assert!(routing
            .routes
            .iter()
            .all(|r| matches!(r.decision, LayerRouteDecision::UseLegacy)));
    }

    #[test]
    fn routing_plan_none_is_safe() {
        let routing = ExecutionRoutingPlan::from_plan(None, ExecutionGate::default());
        assert!(!routing.execution_consumed);
        assert!(routing.routes.is_empty());
    }

    #[test]
    fn from_report_never_consumes_and_keeps_routes_blocked() {
        let m = model(4, 1024 * 1024 * 1024);
        let devs = vec![
            gpu("wgpu:0", "7900 XT", 24, 100.0),
            DeviceBudget::cpu(32 * 1024 * 1024 * 1024),
        ];
        let plan = plan_placement(&devs, &m, 32 * 1024 * 1024 * 1024);
        let report = PlacementRoutingReport::from_plan(Some(&plan));
        assert!(!report.execution_consumed);
        let routing = ExecutionRoutingPlan::from_report(&report, ExecutionGate::default());
        assert!(!routing.execution_consumed);
        assert_eq!(routing.gpu_candidate_layers, report.planned_gpu_layers);
        assert_eq!(
            routing.legacy_layers,
            report.planned_cpu_pinned_layers + report.planned_cpu_streamed_layers
        );
        assert_eq!(
            routing.routes.len(),
            report.planned_gpu_layers
                + report.planned_cpu_pinned_layers
                + report.planned_cpu_streamed_layers
        );
        assert!(routing.routes.iter().all(|r| matches!(
            r.decision,
            LayerRouteDecision::BlockedByGate { .. } | LayerRouteDecision::UseLegacy
        )));
        // GPU candidates are still blocked (no execution), not consumed.
        assert!(
            routing
                .routes
                .iter()
                .filter(|r| matches!(r.decision, LayerRouteDecision::BlockedByGate { .. }))
                .count()
                == report.planned_gpu_layers
        );
        // The report-derived plan has no execution-consumed or device creation.
        assert!(!routing.note.is_empty());
    }

    #[test]
    fn from_report_empty_plan_is_safe() {
        let empty = PlacementRoutingReport {
            execution_consumed: false,
            strategy: None,
            planned_gpu_device_ids: Vec::new(),
            planned_cpu_device_ids: Vec::new(),
            planned_gpu_layers: 0,
            planned_cpu_pinned_layers: 0,
            planned_cpu_streamed_layers: 0,
            note: "empty".to_string(),
        };
        let routing = ExecutionRoutingPlan::from_report(&empty, ExecutionGate::default());
        assert!(!routing.execution_consumed);
        assert!(routing.routes.is_empty());
    }

    #[test]
    fn device_groups_are_contiguous_per_device() {
        let m = model(6, 1024 * 1024 * 1024);
        let devs = vec![
            gpu("wgpu:0", "7900 XT", 24, 100.0),
            DeviceBudget::cpu(32 * 1024 * 1024 * 1024),
        ];
        let plan = plan_placement(&devs, &m, 32 * 1024 * 1024 * 1024);
        let routing = ExecutionRoutingPlan::from_plan(Some(&plan), ExecutionGate::default());
        assert!(!routing.device_groups.is_empty());
        // Each group is contiguous in the plan and sums to its layer bytes.
        for g in &routing.device_groups {
            assert!(!g.layer_indices.is_empty());
            let expect: u64 = g.layer_indices.iter().map(|&i| m.layers[i].bytes).sum();
            assert_eq!(g.total_bytes, expect, "group byte sum mismatch");
            // No other group may interleave the same device + placement.
            let same_device: Vec<usize> = plan
                .assignments
                .iter()
                .filter(|a| a.device_id == g.device_id && a.placement == g.placement)
                .map(|a| a.layer_index)
                .collect();
            assert_eq!(same_device, g.layer_indices);
        }
        // Combined group layer coverage equals the plan.
        let mut covered: Vec<usize> = routing
            .device_groups
            .iter()
            .flat_map(|g| g.layer_indices.iter().copied())
            .collect();
        covered.sort_unstable();
        let mut plan_indices: Vec<usize> = plan.assignments.iter().map(|a| a.layer_index).collect();
        plan_indices.sort_unstable();
        assert_eq!(covered, plan_indices);
        // GPU group exists when there are GPU candidate layers.
        let gpu_groups = routing
            .device_groups
            .iter()
            .filter(|g| matches!(g.placement, PlacementKind::GpuResident))
            .count();
        let expect_gpu_groups = if routing.gpu_candidate_layers > 0 {
            1usize
        } else {
            0usize
        };
        assert_eq!(gpu_groups, expect_gpu_groups);
    }

    #[test]
    fn even_open_gate_does_not_consume_in_scaffolding() {
        let m = model(2, 1024 * 1024 * 1024);
        let devs = vec![
            gpu("wgpu:0", "7900 XT", 24, 100.0),
            DeviceBudget::cpu(32 * 1024 * 1024 * 1024),
        ];
        let plan = plan_placement(&devs, &m, 32 * 1024 * 1024 * 1024);
        let gate = ExecutionGate {
            owner_gpu_consent: true,
            parity_proven: true,
            per_device_safety_approved: true,
        };
        let routing = ExecutionRoutingPlan::from_plan(Some(&plan), gate);
        // Scaffolding: still not consumed/executed.
        assert!(!routing.execution_consumed);
        assert!(routing
            .routes
            .iter()
            .all(|r| matches!(r.decision, LayerRouteDecision::BlockedByGate { .. })));
        assert!(routing.note.contains("scaffolding-only"));
    }
}
