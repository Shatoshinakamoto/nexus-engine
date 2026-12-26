// =============================================================================
// File: crates/nexus-runtime/src/placement.rs
// Purpose: MDC-9 (roadmap MULTI-DEVICE-COMPUTE-PLAN.md) — a placement planner
//          for N devices. Replaces the single fixed 512 MiB GPU budget in
//          `TierPlanner` with per-device budgets derived from reported VRAM
//          (or an explicit budget) and measured/declared throughput, then
//          chooses a whole-model placement: one device, a pipeline split
//          across devices (layers), or a CPU+GPU split. The planner explains
//          its choice so the desktop Devices panel (MDC-16) and the operator
//          can see why a model landed where it did.
// Inputs: a list of `DeviceBudget` facts (one per candidate device) and a
//         `ModelShape` (per-layer bytes / active bytes). No device is created
//         and no GPU work runs; this is pure planning over reported numbers.
// Outputs: a `PlacementPlan` with per-layer `PlacementAssignment`s and a
//          human-readable `rationale`.
// Trust boundaries: model sizes come from a manifest (validated elsewhere);
//          device facts come from the inventory / operator input and are
//          treated as untrusted numbers (clamped, saturating arithmetic).
// Security controls:
//   - NIST SP 800-53 SC-5 / SI-10 / CWE-190: every byte sum uses saturating
//     arithmetic; a hostile manifest cannot overflow the planner.
//   - NIST SP 800-53 CM-7 / CWE-400: the planner never schedules more bytes
//     on a device than its declared budget, and it never places work on a
//     device that is not marked available.
//   - MDC-SR-4 (safeguards win): a device flagged `is_display` (it draws the
//     screen, or that is not known) or not `eligible` is never assigned
//     layers; the CPU fallback is always kept as the last option.
//   - MDC-SR-5 (no silent wrong answer): the plan records the backend/dtype
//     facts it was given; execution must still pass the parity gate before a
//     device is used (enforced by `compute::parity`, not here).
// Dependencies: std + serde only. No wgpu, no device handles.
// =============================================================================

use serde::{Deserialize, Serialize};

/// Conservative GPU budget when VRAM is not reported by the inventory (bytes).
/// Matches the legacy TierPlanner 512 MiB default so MDC-9 planning stays
/// consistent until per-device VRAM is wired from `device_inventory` (MDC-6).
pub const DEFAULT_GPU_BUDGET_BYTES: u64 = 512 * 1024 * 1024;

/// A device the planner may consider. Built from inventory/capability facts;
/// never from a live device handle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceBudget {
    /// Stable id used in assignments (e.g. "cpu", "wgpu:0:AMD Radeon RX 7900 XT").
    pub id: String,
    /// Human label for the rationale.
    pub label: String,
    /// Backend kind name ("cpu", "wgpu", "cuda", "rocm", ...).
    pub backend: String,
    /// Bytes this device may hold for model weights in this plan. For a GPU
    /// this is the VRAM budget the operator/inventory reported (or a
    /// conservative default); for CPU this is the RAM budget.
    pub memory_bytes: u64,
    /// Relative decode throughput hint (tokens/s or an abstract score). Used
    /// only to order devices when several can hold a layer; 0 means unknown.
    /// The planner never guesses a number it was not given — callers pass a
    /// measured value or leave it 0.
    pub throughput_score: f64,
    /// Whether this device is eligible for placement right now (compiled in,
    /// consented, not refused by safeguards). Ineligible devices are skipped.
    pub eligible: bool,
    /// True when this GPU draws the screen, or when nobody can tell whether it does.
    /// SECURITY: such a device is never assigned (docs/security/gpu-safety-rules.md, rule 1).
    pub is_display: bool,
    /// True for the CPU fallback device.
    pub is_cpu: bool,
}

impl DeviceBudget {
    /// A CPU device with the given RAM budget.
    pub fn cpu(memory_bytes: u64) -> Self {
        Self {
            id: "cpu".to_string(),
            label: "CPU".to_string(),
            backend: "cpu".to_string(),
            memory_bytes,
            throughput_score: 0.0,
            eligible: true,
            is_display: false,
            is_cpu: true,
        }
    }
}

/// One model layer's size, as seen by the planner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerShape {
    /// Layer index in the manifest.
    pub index: usize,
    /// Human-readable kind (attention_mlp, attention_moe, ...).
    pub kind: String,
    /// Total bytes for this layer's weights.
    pub bytes: u64,
    /// Active bytes per token (MoE experts actually routed); equals `bytes`
    /// for dense layers.
    pub active_bytes_per_token: u64,
}

/// The model shape the planner reasons about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelShape {
    /// Per-layer shapes in order.
    pub layers: Vec<LayerShape>,
    /// Non-layer bytes that must stay resident somewhere (embeddings, norm,
    /// lm_head). The planner reserves these from the first device that holds
    /// layer 0 (or from CPU if nothing else fits).
    pub shared_bytes: u64,
}

impl ModelShape {
    /// Sum of all layer bytes plus shared bytes.
    pub fn total_bytes(&self) -> u64 {
        self.layers
            .iter()
            .fold(self.shared_bytes, |acc, l| acc.saturating_add(l.bytes))
    }
}

/// Where one layer lands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlacementKind {
    /// On a GPU device, resident for the whole run.
    GpuResident,
    /// Pinned in CPU RAM.
    CpuPinned,
    /// Streamed from the mapped file on demand.
    CpuStreamed,
}

/// One layer's assignment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlacementAssignment {
    pub layer_index: usize,
    pub kind: String,
    pub device_id: String,
    pub placement: PlacementKind,
    pub layer_bytes: u64,
}

/// The strategy the planner chose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlacementStrategy {
    /// Everything on CPU (no eligible GPU, or nothing fits).
    CpuOnly,
    /// The whole model fits on one device.
    SingleDevice,
    /// Layers pipelined across devices in order (each device owns a contiguous
    /// run of layers). This is the safe multi-GPU mode that works across mixed
    /// vendors and over `wgpu` (no peer-to-peer copies required).
    Pipeline,
    /// CPU holds some layers, a GPU holds others (CPU+GPU split).
    CpuGpuSplit,
}

/// The planner's decision.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlacementPlan {
    pub strategy: PlacementStrategy,
    /// Ordered per-layer assignments.
    pub assignments: Vec<PlacementAssignment>,
    /// Per-device bytes assigned (device_id, bytes). Includes shared bytes.
    pub device_loads: Vec<(String, u64)>,
    /// Plain-language explanation of why this plan was chosen.
    pub rationale: Vec<String>,
    /// Devices that were considered but refused (id, reason).
    pub refused: Vec<(String, String)>,
}

struct DeviceState {
    budget: DeviceBudget,
    remaining: u64,
    assigned: u64,
}

impl DeviceState {
    fn new(budget: DeviceBudget) -> Self {
        let remaining = budget.memory_bytes;
        Self {
            budget,
            remaining,
            assigned: 0,
        }
    }
    fn can_fit(&self, bytes: u64) -> bool {
        bytes > 0 && bytes <= self.remaining
    }
    fn take(&mut self, bytes: u64) {
        self.remaining = self.remaining.saturating_sub(bytes);
        self.assigned = self.assigned.saturating_add(bytes);
    }
}

fn device_order_key(d: &DeviceBudget) -> (u8, std::cmp::Reverse<u64>, std::cmp::Reverse<u64>) {
    // Prefer eligible non-display GPUs first (higher throughput, then more memory),
    // then CPU. Display GPUs and ineligible devices are filtered out earlier but
    // sort last defensively.
    let tier = if !d.eligible || d.is_display {
        2
    } else if d.is_cpu {
        1
    } else {
        0
    };
    let tput = if d.throughput_score.is_finite() && d.throughput_score > 0.0 {
        (d.throughput_score * 1000.0) as u64
    } else {
        0
    };
    (
        tier,
        std::cmp::Reverse(tput),
        std::cmp::Reverse(d.memory_bytes),
    )
}

/// Plan layer placement across the given devices.
///
/// `ram_budget_bytes` caps how much CPU RAM the plan may pin for layers (the
/// same meaning as `TierPlanner::plan`). Devices flagged `is_display` or not
/// `eligible` are never assigned (MDC-SR-4). The function never creates a
/// device and never touches a GPU.
pub fn plan_placement(
    devices: &[DeviceBudget],
    model: &ModelShape,
    ram_budget_bytes: u64,
) -> PlacementPlan {
    let mut rationale = Vec::new();
    let mut refused: Vec<(String, String)> = Vec::new();

    // Partition: eligible, non-display devices are candidates; others are refused with a reason.
    let mut candidates: Vec<DeviceBudget> = Vec::new();
    for d in devices {
        if !d.eligible {
            refused.push((
                d.id.clone(),
                "not eligible (not compiled in, not consented, or refused by safeguards)"
                    .to_string(),
            ));
        } else if d.is_display {
            refused.push((
                d.id.clone(),
                "this GPU may draw the screen, so nothing is planned for it".to_string(),
            ));
        } else {
            candidates.push(d.clone());
        }
    }
    if candidates.is_empty() {
        // No usable device at all — return an empty CPU-streamed plan.
        rationale.push(
            "no eligible non-display device was available; every layer falls back to CPU streaming"
                .to_string(),
        );
        let assignments = model
            .layers
            .iter()
            .map(|l| PlacementAssignment {
                layer_index: l.index,
                kind: l.kind.clone(),
                device_id: "cpu".to_string(),
                placement: PlacementKind::CpuStreamed,
                layer_bytes: l.bytes,
            })
            .collect();
        return PlacementPlan {
            strategy: PlacementStrategy::CpuOnly,
            assignments,
            device_loads: vec![("cpu".to_string(), 0)],
            rationale,
            refused,
        };
    }

    // Sort candidates: fastest/largest non-CPU first, CPU last.
    candidates.sort_by_key(device_order_key);

    // Ensure there is a CPU candidate; if none was supplied, synthesise one
    // with the given RAM budget so we always have a fallback.
    let has_cpu = candidates.iter().any(|d| d.is_cpu);
    if !has_cpu {
        candidates.push(DeviceBudget::cpu(ram_budget_bytes));
        rationale.push(
            "no CPU device was supplied; added a CPU fallback from the RAM budget".to_string(),
        );
    }

    // Clamp the CPU candidate's memory to the ram_budget_bytes (the planner's
    // authoritative RAM cap). Non-CPU budgets are trusted as reported.
    for d in &mut candidates {
        if d.is_cpu {
            d.memory_bytes = d.memory_bytes.min(ram_budget_bytes);
        }
    }

    let mut states: Vec<DeviceState> = candidates.into_iter().map(DeviceState::new).collect();
    let total = model.total_bytes();
    rationale.push(format!(
        "model total {} bytes across {} layers (+ {} shared); {} eligible device(s) considered",
        total,
        model.layers.len(),
        model.shared_bytes,
        states.len()
    ));

    // Reserve shared bytes on the first non-display device that can hold them,
    // preferring the device that will also hold layer 0 (the first in order).
    let shared_target = states
        .iter()
        .position(|s| s.can_fit(model.shared_bytes) || model.shared_bytes == 0);
    if let Some(i) = shared_target {
        if model.shared_bytes > 0 {
            states[i].take(model.shared_bytes);
            rationale.push(format!(
                "reserved {} shared bytes (embeddings/norm/head) on {}",
                model.shared_bytes, states[i].budget.id
            ));
        }
    } else if model.shared_bytes > 0 {
        // Shared bytes don't fit any single device budget; keep them on CPU (streamed) by note.
        rationale.push(format!(
            "shared bytes ({}) exceed every device budget; shared weights will stream from CPU/mmap",
            model.shared_bytes
        ));
    }

    // Strategy selection:
    // 1) If any single non-CPU device can hold the whole model (layers + shared), pick the best one.
    // 2) Else try a pipeline across non-CPU devices in order (contiguous layer runs).
    // 3) Else fall back to CPU+GPU split / CPU only.
    let non_cpu_indices: Vec<usize> = states
        .iter()
        .enumerate()
        .filter(|(_, s)| !s.budget.is_cpu)
        .map(|(i, _)| i)
        .collect();

    // (1) whole-model-on-one-device
    let whole_fit = non_cpu_indices.iter().copied().find(|&i| {
        // remaining already had shared bytes reserved on shared_target; recompute conservatively:
        // a device can hold the whole model if its original budget >= total.
        states[i].budget.memory_bytes >= total
    });
    if let Some(i) = whole_fit {
        // Reset states and assign everything to device i.
        let mut fresh: Vec<DeviceState> = states
            .iter()
            .map(|s| DeviceState::new(s.budget.clone()))
            .collect();
        if model.shared_bytes > 0 {
            fresh[i].take(model.shared_bytes);
        }
        let mut assignments = Vec::with_capacity(model.layers.len());
        for l in &model.layers {
            if fresh[i].can_fit(l.bytes) {
                fresh[i].take(l.bytes);
                assignments.push(PlacementAssignment {
                    layer_index: l.index,
                    kind: l.kind.clone(),
                    device_id: fresh[i].budget.id.clone(),
                    placement: PlacementKind::GpuResident,
                    layer_bytes: l.bytes,
                });
            } else {
                // Should not happen given the whole_fit check, but stay honest.
                assign_to_cpu(&mut fresh, l, ram_budget_bytes, &mut assignments);
            }
        }
        rationale.push(format!(
            "chose single-device: {} can hold the whole model ({} bytes budget >= {} bytes needed)",
            fresh[i].budget.label, fresh[i].budget.memory_bytes, total
        ));
        return finalize(
            PlacementStrategy::SingleDevice,
            assignments,
            fresh,
            rationale,
            refused,
        );
    }

    // (2) pipeline across non-CPU devices (contiguous runs). Greedy: fill the
    // current device in order until a layer doesn't fit, then advance.
    if non_cpu_indices.len() >= 2 {
        let mut fresh: Vec<DeviceState> = states
            .iter()
            .map(|s| DeviceState::new(s.budget.clone()))
            .collect();
        // reserve shared on the first non-cpu device
        if let Some(&first) = non_cpu_indices.first() {
            if model.shared_bytes > 0 && fresh[first].can_fit(model.shared_bytes) {
                fresh[first].take(model.shared_bytes);
            } else if model.shared_bytes > 0 {
                // put shared on cpu
                if let Some(cpu) = fresh.iter_mut().find(|s| s.budget.is_cpu) {
                    if cpu.can_fit(model.shared_bytes) {
                        cpu.take(model.shared_bytes);
                    }
                }
            }
        }
        let mut assignments: Vec<PlacementAssignment> = Vec::with_capacity(model.layers.len());
        let mut dev_pos = 0usize; // index within non_cpu_indices
        let mut all_fit = true;
        for l in &model.layers {
            let mut placed = false;
            while dev_pos < non_cpu_indices.len() {
                let di = non_cpu_indices[dev_pos];
                if fresh[di].can_fit(l.bytes) {
                    fresh[di].take(l.bytes);
                    assignments.push(PlacementAssignment {
                        layer_index: l.index,
                        kind: l.kind.clone(),
                        device_id: fresh[di].budget.id.clone(),
                        placement: PlacementKind::GpuResident,
                        layer_bytes: l.bytes,
                    });
                    placed = true;
                    break;
                } else {
                    dev_pos += 1; // advance to next device for this and following layers
                }
            }
            if !placed {
                // remainder goes to CPU
                assign_to_cpu(&mut fresh, l, ram_budget_bytes, &mut assignments);
                all_fit = false;
            }
        }
        let used_gpus = non_cpu_indices
            .iter()
            .filter(|&&i| fresh[i].assigned > 0)
            .count();
        if used_gpus >= 2 {
            rationale.push(format!(
                "chose pipeline: model ({} bytes) does not fit one device; split contiguous layer runs across {} GPUs (remainder on CPU if any)",
                total, used_gpus
            ));
            let strategy = if all_fit {
                PlacementStrategy::Pipeline
            } else {
                PlacementStrategy::CpuGpuSplit
            };
            return finalize(strategy, assignments, fresh, rationale, refused);
        }
        // else fall through to single-gpu + cpu split
    }

    // (3) CPU+GPU split or CPU-only: fill the best GPU first, rest to CPU.
    let mut fresh: Vec<DeviceState> = states
        .iter()
        .map(|s| DeviceState::new(s.budget.clone()))
        .collect();
    // reserve shared on best GPU if it fits, else CPU
    let best_gpu = non_cpu_indices.first().copied();
    if let Some(gi) = best_gpu {
        if model.shared_bytes > 0 && fresh[gi].can_fit(model.shared_bytes) {
            fresh[gi].take(model.shared_bytes);
        } else if let Some(cpu) = fresh.iter_mut().find(|s| s.budget.is_cpu) {
            if model.shared_bytes > 0 && cpu.can_fit(model.shared_bytes) {
                cpu.take(model.shared_bytes);
            }
        }
    } else if let Some(cpu) = fresh.iter_mut().find(|s| s.budget.is_cpu) {
        if model.shared_bytes > 0 && cpu.can_fit(model.shared_bytes) {
            cpu.take(model.shared_bytes);
        }
    }

    let mut assignments: Vec<PlacementAssignment> = Vec::with_capacity(model.layers.len());
    for l in &model.layers {
        let mut placed = false;
        if let Some(gi) = best_gpu {
            if fresh[gi].can_fit(l.bytes) {
                fresh[gi].take(l.bytes);
                assignments.push(PlacementAssignment {
                    layer_index: l.index,
                    kind: l.kind.clone(),
                    device_id: fresh[gi].budget.id.clone(),
                    placement: PlacementKind::GpuResident,
                    layer_bytes: l.bytes,
                });
                placed = true;
            }
        }
        if !placed {
            assign_to_cpu(&mut fresh, l, ram_budget_bytes, &mut assignments);
        }
    }

    let used_gpu = best_gpu.map(|gi| fresh[gi].assigned > 0).unwrap_or(false);
    let used_cpu_pinned = fresh.iter().any(|s| s.budget.is_cpu && s.assigned > 0);
    let strategy = match (used_gpu, used_cpu_pinned) {
        (true, true) => PlacementStrategy::CpuGpuSplit,
        (true, false) => PlacementStrategy::SingleDevice,
        _ => PlacementStrategy::CpuOnly,
    };
    if used_gpu {
        let gi = best_gpu.unwrap();
        rationale.push(format!(
            "chose {}: best GPU {} holds {} bytes; remaining layers pinned/streamed on CPU (RAM budget {} bytes)",
            match strategy { PlacementStrategy::CpuGpuSplit => "cpu+gpu split", _ => "single-device" },
            fresh[gi].budget.label, fresh[gi].assigned, ram_budget_bytes
        ));
    } else {
        rationale.push("no GPU could hold any layer; all layers on CPU (pinned within RAM budget, remainder streamed)".to_string());
    }
    finalize(strategy, assignments, fresh, rationale, refused)
}

fn assign_to_cpu(
    states: &mut [DeviceState],
    l: &LayerShape,
    _ram_budget_bytes: u64,
    assignments: &mut Vec<PlacementAssignment>,
) {
    if let Some(cpu) = states.iter_mut().find(|s| s.budget.is_cpu) {
        if cpu.can_fit(l.bytes) {
            cpu.take(l.bytes);
            assignments.push(PlacementAssignment {
                layer_index: l.index,
                kind: l.kind.clone(),
                device_id: cpu.budget.id.clone(),
                placement: PlacementKind::CpuPinned,
                layer_bytes: l.bytes,
            });
            return;
        }
        // CPU exists but cannot pin this layer: stream it.
        assignments.push(PlacementAssignment {
            layer_index: l.index,
            kind: l.kind.clone(),
            device_id: cpu.budget.id.clone(),
            placement: PlacementKind::CpuStreamed,
            layer_bytes: l.bytes,
        });
    } else {
        // No CPU state at all (should not happen); record as streamed/cpu.
        assignments.push(PlacementAssignment {
            layer_index: l.index,
            kind: l.kind.clone(),
            device_id: "cpu".to_string(),
            placement: PlacementKind::CpuStreamed,
            layer_bytes: l.bytes,
        });
    }
}

fn finalize(
    strategy: PlacementStrategy,
    assignments: Vec<PlacementAssignment>,
    states: Vec<DeviceState>,
    rationale: Vec<String>,
    refused: Vec<(String, String)>,
) -> PlacementPlan {
    let device_loads = states
        .iter()
        .map(|s| (s.budget.id.clone(), s.assigned))
        .collect();
    PlacementPlan {
        strategy,
        assignments,
        device_loads,
        rationale,
        refused,
    }
}

/// MDC-9 helper: place MoE experts by observed heat (pure planning, no device created).
///
/// Experts are assigned hottest-first to the fastest eligible non-display GPU with remaining
/// budget; overflow goes to CPU (pinned when budget allows, else streamed). This gives the
/// `nns_moe` / `neuro_elastic` heat signal a deterministic placement target without wiring it
/// into execution yet.
///
/// # Security
/// - NIST SP 800-53 CM-7 / MDC-SR-4: ineligible or display devices are never assigned.
/// - NIST SP 800-53 SC-5 / CWE-190: byte accounting is saturating; heat values are treated
///   as opaque scores (non-finite values sort last).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExpertPlacement {
    pub expert_index: usize,
    pub device_id: String,
    pub bytes: u64,
    /// The heat score supplied by the caller (0.0 when unknown).
    pub heat: f64,
    pub placement: PlacementKind,
}

pub fn plan_expert_placement(
    devices: &[DeviceBudget],
    expert_bytes: u64,
    expert_heat: &[f64],
) -> Vec<ExpertPlacement> {
    let mut candidates: Vec<DeviceBudget> = Vec::new();
    for d in devices {
        if d.eligible && !d.is_display {
            candidates.push(d.clone());
        }
    }
    // Ensure a CPU fallback exists.
    if !candidates.iter().any(|d| d.is_cpu) {
        candidates.push(DeviceBudget::cpu(u64::MAX / 4));
    }
    candidates.sort_by_key(device_order_key);
    let mut states: Vec<DeviceState> = candidates.into_iter().map(DeviceState::new).collect();

    // Sort experts hottest-first; stable tiebreak on index.
    let mut order: Vec<usize> = (0..expert_heat.len()).collect();
    order.sort_by(|&a, &b| {
        let ha = expert_heat.get(a).copied().unwrap_or(0.0);
        let hb = expert_heat.get(b).copied().unwrap_or(0.0);
        let ha = if ha.is_finite() {
            ha
        } else {
            f64::NEG_INFINITY
        };
        let hb = if hb.is_finite() {
            hb
        } else {
            f64::NEG_INFINITY
        };
        hb.partial_cmp(&ha)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.cmp(&b))
    });

    let mut out = Vec::with_capacity(expert_heat.len());
    // Pre-fill in original order with defaults; then assign by heat order.
    let mut assigned: Vec<Option<ExpertPlacement>> = vec![None; expert_heat.len()];
    for idx in order {
        let heat = expert_heat.get(idx).copied().unwrap_or(0.0);
        let mut placed = false;
        // Prefer non-CPU eligible devices first (states already sorted).
        for s in &mut states {
            if s.budget.is_cpu {
                continue;
            }
            if s.can_fit(expert_bytes) {
                s.take(expert_bytes);
                assigned[idx] = Some(ExpertPlacement {
                    expert_index: idx,
                    device_id: s.budget.id.clone(),
                    bytes: expert_bytes,
                    heat,
                    placement: PlacementKind::GpuResident,
                });
                placed = true;
                break;
            }
        }
        if !placed {
            // CPU pinned or streamed.
            if let Some(cpu) = states.iter_mut().find(|s| s.budget.is_cpu) {
                let placement = if cpu.can_fit(expert_bytes) {
                    cpu.take(expert_bytes);
                    PlacementKind::CpuPinned
                } else {
                    PlacementKind::CpuStreamed
                };
                assigned[idx] = Some(ExpertPlacement {
                    expert_index: idx,
                    device_id: cpu.budget.id.clone(),
                    bytes: expert_bytes,
                    heat,
                    placement,
                });
            } else {
                assigned[idx] = Some(ExpertPlacement {
                    expert_index: idx,
                    device_id: "cpu".to_string(),
                    bytes: expert_bytes,
                    heat,
                    placement: PlacementKind::CpuStreamed,
                });
            }
        }
    }
    for (i, a) in assigned.into_iter().enumerate() {
        if let Some(p) = a {
            out.push(p);
        } else {
            out.push(ExpertPlacement {
                expert_index: i,
                device_id: "cpu".to_string(),
                bytes: expert_bytes,
                heat: expert_heat.get(i).copied().unwrap_or(0.0),
                placement: PlacementKind::CpuStreamed,
            });
        }
    }
    out
}

/// MDC-9 helper: plan model replicas across eligible non-display devices (pure planning).
///
/// A replica is placed only when the full model fits in a device's remaining budget. The
/// original placement is assumed to already occupy `primary_device_id` (caller-supplied) by
/// `model_bytes`; this function reports *additional* replica targets for batching/throughput.
/// No device is created and no GPU work runs.
///
/// # Security
/// MDC-SR-4: ineligible/display devices are never assigned. Saturating arithmetic (CWE-190).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicaPlacement {
    pub device_id: String,
    pub replica_index: usize,
}

pub fn plan_replicas(
    devices: &[DeviceBudget],
    model_bytes: u64,
    primary_device_id: &str,
    max_replicas: usize,
) -> Vec<ReplicaPlacement> {
    if max_replicas == 0 || model_bytes == 0 {
        return Vec::new();
    }
    let mut candidates: Vec<DeviceBudget> = devices
        .iter()
        .filter(|d| d.eligible && !d.is_display && !d.is_cpu)
        .cloned()
        .collect();
    candidates.sort_by_key(device_order_key);
    let mut out = Vec::new();
    let mut replica_index = 0usize;
    for d in &candidates {
        if out.len() >= max_replicas {
            break;
        }
        if d.id == primary_device_id {
            continue; // primary already holds the model
        }
        // Only place a replica when the whole model fits.
        if model_bytes <= d.memory_bytes {
            out.push(ReplicaPlacement {
                device_id: d.id.clone(),
                replica_index,
            });
            replica_index += 1;
        }
    }
    out
}

/// MDC-9: advisory routing report derived from a [`PlacementPlan`].
///
/// This is the planning-to-execution handoff surface. It is intentionally
/// advisory: `execution_consumed` is false until a parity-gated, owner-consented
/// multi-device executor actually routes work by this plan. Legacy single-tensor
/// `gpu_q8` execution remains authoritative.
///
/// # Security
/// - NIST SP 800-53 CM-7 / MDC-SR-4: the report only reflects a plan that already
///   refused display/ineligible devices; it does not create devices or perform GPU work.
/// - CWE-200: contains only device ids/labels already present in the plan, no secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlacementRoutingReport {
    /// Whether an execution path consumed this plan. Always false in this build.
    pub execution_consumed: bool,
    /// Strategy selected by the planner, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strategy: Option<PlacementStrategy>,
    /// Device ids that hold at least one resident GPU layer in the plan.
    pub planned_gpu_device_ids: Vec<String>,
    /// Device ids that hold pinned/streamed CPU work in the plan.
    pub planned_cpu_device_ids: Vec<String>,
    /// Number of layers planned as GPU-resident.
    pub planned_gpu_layers: usize,
    /// Number of layers planned as CPU-pinned.
    pub planned_cpu_pinned_layers: usize,
    /// Number of layers planned as CPU-streamed.
    pub planned_cpu_streamed_layers: usize,
    /// Human-readable routing note (advisory).
    pub note: String,
}

impl PlacementRoutingReport {
    /// Build an advisory report from an optional plan.
    pub fn from_plan(plan: Option<&PlacementPlan>) -> Self {
        let Some(plan) = plan else {
            return Self {
                execution_consumed: false,
                strategy: None,
                planned_gpu_device_ids: Vec::new(),
                planned_cpu_device_ids: Vec::new(),
                planned_gpu_layers: 0,
                planned_cpu_pinned_layers: 0,
                planned_cpu_streamed_layers: 0,
                note: "no placement plan computed; legacy tier assignments are authoritative"
                    .to_string(),
            };
        };
        let mut gpu_ids = std::collections::BTreeSet::new();
        let mut cpu_ids = std::collections::BTreeSet::new();
        let mut gpu_layers = 0usize;
        let mut cpu_pinned = 0usize;
        let mut cpu_streamed = 0usize;
        for a in &plan.assignments {
            match a.placement {
                PlacementKind::GpuResident => {
                    gpu_layers += 1;
                    gpu_ids.insert(a.device_id.clone());
                }
                PlacementKind::CpuPinned => {
                    cpu_pinned += 1;
                    cpu_ids.insert(a.device_id.clone());
                }
                PlacementKind::CpuStreamed => {
                    cpu_streamed += 1;
                    cpu_ids.insert(a.device_id.clone());
                }
            }
        }
        let note = if gpu_layers == 0 {
            "advisory: plan is CPU-only; execution remains on CPU/legacy path".to_string()
        } else {
            format!(
                "advisory: plan selects {} GPU-resident layer(s) on {} device(s); execution still uses legacy assignments/single-tensor gpu_q8 until a parity-gated multi-device executor consumes this plan",
                gpu_layers,
                gpu_ids.len()
            )
        };
        Self {
            execution_consumed: false,
            strategy: Some(plan.strategy),
            planned_gpu_device_ids: gpu_ids.into_iter().collect(),
            planned_cpu_device_ids: cpu_ids.into_iter().collect(),
            planned_gpu_layers: gpu_layers,
            planned_cpu_pinned_layers: cpu_pinned,
            planned_cpu_streamed_layers: cpu_streamed,
            note,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layer(i: usize, bytes: u64) -> LayerShape {
        LayerShape {
            index: i,
            kind: "attention_mlp".to_string(),
            bytes,
            active_bytes_per_token: bytes,
        }
    }
    fn model(n: usize, layer_bytes: u64, shared: u64) -> ModelShape {
        ModelShape {
            layers: (0..n).map(|i| layer(i, layer_bytes)).collect(),
            shared_bytes: shared,
        }
    }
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

    #[test]
    fn cpu_only_when_no_gpu() {
        let m = model(4, 100, 10);
        let plan = plan_placement(&[DeviceBudget::cpu(1024)], &m, 1024);
        assert_eq!(plan.strategy, PlacementStrategy::CpuOnly);
        assert!(plan.assignments.iter().all(|a| a.device_id == "cpu"));
    }

    #[test]
    fn whole_model_on_one_gpu_when_it_fits() {
        // 4 layers * 1 GiB + 1 GiB shared = 5 GiB, fits 24 GiB GPU.
        let m = model(4, 1024 * 1024 * 1024, 1024 * 1024 * 1024);
        let devs = vec![
            gpu("wgpu:0", "7900 XT", 24, 100.0),
            DeviceBudget::cpu(32 * 1024 * 1024 * 1024),
        ];
        let plan = plan_placement(&devs, &m, 32 * 1024 * 1024 * 1024);
        assert_eq!(plan.strategy, PlacementStrategy::SingleDevice);
        assert!(plan
            .assignments
            .iter()
            .all(|a| a.placement == PlacementKind::GpuResident));
        assert!(plan.assignments.iter().all(|a| a.device_id == "wgpu:0"));
    }

    #[test]
    fn pipeline_across_two_mixed_gpus_when_one_cannot_hold_all() {
        // 10 layers * 4 GiB = 40 GiB total, shared 0. 7900 XT 20 GiB budget, RX 580 8 GiB.
        // Neither holds all 40 GiB; together 28 GiB < 40 GiB so remainder spills to CPU.
        let m = model(10, 4 * 1024 * 1024 * 1024, 0);
        let devs = vec![
            gpu("wgpu:0", "7900 XT", 20, 120.0),
            gpu("wgpu:1", "RX 580", 8, 30.0),
            DeviceBudget::cpu(64 * 1024 * 1024 * 1024),
        ];
        let plan = plan_placement(&devs, &m, 64 * 1024 * 1024 * 1024);
        // Should use both GPUs (pipeline/split), not CPU-only.
        let gpu_used: std::collections::BTreeSet<_> = plan
            .assignments
            .iter()
            .filter(|a| a.placement == PlacementKind::GpuResident)
            .map(|a| a.device_id.clone())
            .collect();
        assert!(gpu_used.contains("wgpu:0"));
        assert!(gpu_used.contains("wgpu:1"));
        assert!(matches!(
            plan.strategy,
            PlacementStrategy::Pipeline | PlacementStrategy::CpuGpuSplit
        ));
        // No layer assigned to a display/refused device; all layers assigned.
        assert_eq!(plan.assignments.len(), 10);
    }

    #[test]
    fn pipeline_across_two_gpus_when_they_fit_together() {
        // 8 layers * 3 GiB = 24 GiB. Two 16 GiB GPUs fit it exactly as a pipeline.
        let m = model(8, 3 * 1024 * 1024 * 1024, 0);
        let devs = vec![
            gpu("wgpu:0", "GPU A", 16, 100.0),
            gpu("wgpu:1", "GPU B", 16, 100.0),
            DeviceBudget::cpu(32 * 1024 * 1024 * 1024),
        ];
        let plan = plan_placement(&devs, &m, 32 * 1024 * 1024 * 1024);
        assert_eq!(plan.strategy, PlacementStrategy::Pipeline);
        let gpu_used: std::collections::BTreeSet<_> = plan
            .assignments
            .iter()
            .filter(|a| a.placement == PlacementKind::GpuResident)
            .map(|a| a.device_id.clone())
            .collect();
        assert_eq!(gpu_used.len(), 2);
        assert!(plan
            .assignments
            .iter()
            .all(|a| a.placement == PlacementKind::GpuResident));
    }

    #[test]
    fn display_gpu_is_never_assigned() {
        let m = model(2, 1024, 0);
        let mut display = gpu("wgpu:0", "Display", 24, 200.0);
        display.is_display = true;
        let devs = vec![
            display,
            gpu("wgpu:1", "Headless", 24, 100.0),
            DeviceBudget::cpu(4096),
        ];
        let plan = plan_placement(&devs, &m, 4096);
        assert!(plan.assignments.iter().all(|a| a.device_id != "wgpu:0"));
        assert!(plan.refused.iter().any(|(id, _)| id == "wgpu:0"));
    }

    #[test]
    fn ineligible_device_is_refused() {
        let m = model(2, 1024, 0);
        let mut bad = gpu("cuda:0", "NVIDIA", 24, 500.0);
        bad.eligible = false;
        let plan = plan_placement(&[bad, DeviceBudget::cpu(4096)], &m, 4096);
        assert!(plan.assignments.iter().all(|a| a.device_id != "cuda:0"));
        assert!(plan.refused.iter().any(|(id, _)| id == "cuda:0"));
    }

    #[test]
    fn cpu_only_fixture() {
        let m = model(8, 512 * 1024 * 1024, 256 * 1024 * 1024);
        let plan = plan_placement(
            &[DeviceBudget::cpu(8 * 1024 * 1024 * 1024)],
            &m,
            8 * 1024 * 1024 * 1024,
        );
        assert_eq!(plan.strategy, PlacementStrategy::CpuOnly);
        assert_eq!(plan.assignments.len(), 8);
        let report = PlacementRoutingReport::from_plan(Some(&plan));
        assert!(!report.execution_consumed);
        assert_eq!(report.strategy, Some(PlacementStrategy::CpuOnly));
        assert_eq!(report.planned_gpu_layers, 0);
        assert!(report.note.contains("CPU-only"));
    }

    #[test]
    fn two_24gb_gpus_fit_large_model_as_pipeline() {
        // 80 GiB model across 2x24 GiB + 64 GiB CPU.
        let m = model(20, 4 * 1024 * 1024 * 1024, 0); // 80 GiB
        let devs = vec![
            gpu("cuda:0", "A100-24", 24, 300.0),
            gpu("cuda:1", "A100-24-2", 24, 300.0),
            DeviceBudget::cpu(64 * 1024 * 1024 * 1024),
        ];
        let plan = plan_placement(&devs, &m, 64 * 1024 * 1024 * 1024);
        let gpu_used: std::collections::BTreeSet<_> = plan
            .assignments
            .iter()
            .filter(|a| a.placement == PlacementKind::GpuResident)
            .map(|a| a.device_id.clone())
            .collect();
        assert_eq!(gpu_used.len(), 2);
        assert!(matches!(
            plan.strategy,
            PlacementStrategy::Pipeline | PlacementStrategy::CpuGpuSplit
        ));
    }

    #[test]
    fn four_80gb_gpus_single_device_wins() {
        // 70B-ish: 40 layers * 2 GiB = 80 GiB, fits one 80 GB GPU.
        let m = model(40, 2 * 1024 * 1024 * 1024, 0);
        let devs = vec![
            gpu("cuda:0", "A100-80", 80, 400.0),
            gpu("cuda:1", "A100-80-2", 80, 400.0),
            gpu("cuda:2", "A100-80-3", 80, 400.0),
            gpu("cuda:3", "A100-80-4", 80, 400.0),
            DeviceBudget::cpu(128 * 1024 * 1024 * 1024),
        ];
        let plan = plan_placement(&devs, &m, 128 * 1024 * 1024 * 1024);
        assert_eq!(plan.strategy, PlacementStrategy::SingleDevice);
        // Only one GPU should hold layers.
        let gpu_used: std::collections::BTreeSet<_> = plan
            .assignments
            .iter()
            .filter(|a| a.placement == PlacementKind::GpuResident)
            .map(|a| a.device_id.clone())
            .collect();
        assert_eq!(gpu_used.len(), 1);
    }

    #[test]
    fn saturating_arithmetic_on_huge_sizes() {
        // Hostile/extreme sizes must not overflow.
        let m = ModelShape {
            layers: vec![layer(0, u64::MAX), layer(1, u64::MAX)],
            shared_bytes: u64::MAX,
        };
        let plan = plan_placement(&[DeviceBudget::cpu(u64::MAX / 4)], &m, u64::MAX / 4);
        // Just must not panic and must assign every layer.
        assert_eq!(plan.assignments.len(), 2);
    }

    #[test]
    fn empty_model_is_stable() {
        let m = ModelShape {
            layers: vec![],
            shared_bytes: 0,
        };
        let plan = plan_placement(&[DeviceBudget::cpu(1024)], &m, 1024);
        assert!(plan.assignments.is_empty());
    }

    #[test]
    fn expert_heat_places_hottest_on_fastest_gpu() {
        // 4 experts * 1 GiB, heat favors experts 2 and 0. GPU has 2 GiB budget.
        let devs = vec![
            gpu("wgpu:0", "7900 XT", 2, 120.0),
            DeviceBudget::cpu(64 * 1024 * 1024 * 1024),
        ];
        let out = plan_expert_placement(&devs, 1024 * 1024 * 1024, &[0.1, 0.0, 0.9, -1.0]);
        assert_eq!(out.len(), 4);
        let by_idx: std::collections::BTreeMap<usize, _> =
            out.iter().map(|e| (e.expert_index, e.clone())).collect();
        assert_eq!(by_idx[&2].placement, PlacementKind::GpuResident);
        assert_eq!(by_idx[&0].placement, PlacementKind::GpuResident);
        assert_eq!(by_idx[&1].device_id, "cpu");
        assert_eq!(by_idx[&3].device_id, "cpu");
        assert!(by_idx[&2].device_id == "wgpu:0");
    }

    #[test]
    fn expert_heat_refuses_display_and_ineligible() {
        let mut display = gpu("wgpu:0", "Display", 24, 200.0);
        display.is_display = true;
        let mut bad = gpu("cuda:0", "Bad", 24, 500.0);
        bad.eligible = false;
        let out = plan_expert_placement(&[display, bad, DeviceBudget::cpu(1024)], 128, &[1.0, 2.0]);
        assert!(out.iter().all(|e| e.device_id == "cpu"));
    }

    #[test]
    fn expert_heat_handles_non_finite_and_empty() {
        let out = plan_expert_placement(&[DeviceBudget::cpu(1024)], 64, &[]);
        assert!(out.is_empty());
        let out2 = plan_expert_placement(&[DeviceBudget::cpu(1024)], 64, &[f64::NAN, 1.0]);
        assert_eq!(out2.len(), 2);
        assert!(out2
            .iter()
            .any(|e| e.expert_index == 1 && e.placement == PlacementKind::CpuPinned));
    }

    #[test]
    fn replicas_use_other_eligible_gpus_only() {
        let devs = vec![
            gpu("wgpu:0", "7900 XT", 24, 120.0),
            gpu("wgpu:1", "RX 580", 8, 30.0),
            DeviceBudget::cpu(64 * 1024 * 1024 * 1024),
        ];
        // 6 GiB model fits both GPUs; primary is wgpu:0 so only wgpu:1 gets replica.
        let reps = plan_replicas(&devs, 6 * 1024 * 1024 * 1024, "wgpu:0", 4);
        assert_eq!(reps.len(), 1);
        assert_eq!(reps[0].device_id, "wgpu:1");
    }

    #[test]
    fn replicas_refuse_display_and_ineligible() {
        let mut display = gpu("wgpu:1", "Display", 24, 100.0);
        display.is_display = true;
        let mut bad = gpu("wgpu:2", "Bad", 24, 100.0);
        bad.eligible = false;
        let devs = vec![gpu("wgpu:0", "Primary", 24, 100.0), display, bad];
        let reps = plan_replicas(&devs, 1024, "wgpu:0", 8);
        assert!(reps.is_empty());
    }

    #[test]
    fn routing_report_is_advisory_and_never_marks_execution_consumed() {
        let m = model(4, 1024 * 1024 * 1024, 0);
        let devs = vec![
            gpu("wgpu:0", "7900 XT", 24, 100.0),
            DeviceBudget::cpu(32 * 1024 * 1024 * 1024),
        ];
        let plan = plan_placement(&devs, &m, 32 * 1024 * 1024 * 1024);
        let report = PlacementRoutingReport::from_plan(Some(&plan));
        assert!(
            !report.execution_consumed,
            "planning-only: execution must not be marked consumed"
        );
        assert_eq!(report.strategy, Some(PlacementStrategy::SingleDevice));
        assert_eq!(report.planned_gpu_layers, 4);
        assert_eq!(report.planned_cpu_pinned_layers, 0);
        assert_eq!(report.planned_gpu_device_ids, vec!["wgpu:0".to_string()]);
        assert!(report.note.contains("advisory"));
    }

    #[test]
    fn routing_report_cpu_only_plan_is_explicit() {
        let m = model(2, 100, 0);
        let plan = plan_placement(&[DeviceBudget::cpu(1024)], &m, 1024);
        let report = PlacementRoutingReport::from_plan(Some(&plan));
        assert!(!report.execution_consumed);
        assert_eq!(report.planned_gpu_layers, 0);
        assert!(report.planned_cpu_pinned_layers > 0 || report.planned_cpu_streamed_layers > 0);
        assert!(report.note.contains("CPU-only"));
    }

    #[test]
    fn routing_report_none_plan_defaults_safe() {
        let report = PlacementRoutingReport::from_plan(None);
        assert!(!report.execution_consumed);
        assert_eq!(report.strategy, None);
        assert!(report.planned_gpu_device_ids.is_empty());
        assert!(report
            .note
            .contains("legacy tier assignments are authoritative"));
    }
}
