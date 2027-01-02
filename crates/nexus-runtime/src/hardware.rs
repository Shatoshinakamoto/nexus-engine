// =============================================================================
// File: crates/nexus-runtime/src/hardware.rs
// Purpose: Real host hardware capability probing (CPU logical cores, active
//          SIMD backend AVX2/NEON, Linux `/proc/meminfo` RAM telemetry, WGPU
//          adapter probe) and `TierPlanner` for hardware-adaptive layer
//          residency (`PinnedRam`, `StreamedMmap`, `GpuCompute`).
// Inputs/Outputs: Probes OS/CPU/GPU capabilities and accepts a `NexusManifest`
//                 plus optional RAM budget to produce a deterministic `TierPlan`.
// Trust Boundaries: Reads `/proc/meminfo` (OS procfs) and untrusted `.nexus`
//                   manifest tensor byte sizes.
// Security Controls:
//   - NIST SP 800-53 SC-5 / SI-10 (Resource & Input Validation).
//   - OWASP ASVS L2 V5.1 (Input Validation): Checked/saturating arithmetic
//     prevents memory-budget overflows (`CWE-190`, `CWE-400`).
//   - CWE-755 (Improper Handling of Exceptional Conditions): WGPU probe uses
//     defensive panic isolation so headless VMs fall back cleanly to CPU SIMD.
// Dependencies: `serde`, `nexus_ollama`, `nexus_ternary_kernels`, `wgpu`, `pollster`.
// =============================================================================

use nexus_ollama::{LayerKind, NexusManifest};
use nexus_ternary_kernels::{active_simd_name, has_avx2, has_neon};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;

use crate::placement::{self, DeviceBudget, LayerShape, ModelShape};

/// Fallback total RAM (4 GiB) if host memory cannot be queried on non-Linux targets.
const FALLBACK_TOTAL_RAM_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Fallback available RAM (2 GiB) if host memory cannot be queried on non-Linux targets.
const FALLBACK_AVAILABLE_RAM_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Minimum bounded page-cache streaming working buffer (16 MiB).
const MIN_STREAM_BUFFER_BYTES: u64 = 16 * 1024 * 1024;
/// PRC-46d (2026-12-21): per-model private working-set floor added to the resident estimate.
/// A loaded model's RSS sits ABOVE its mmap'd weight pages by a private (anonymous) working set:
/// KV-cache baseline, activation/compute scratch, the quantiser's own buffers, allocator overhead
/// and the process's share. The PC pass measured this at ~95 MiB (Qwen2.5 0.5B) and ~147 MiB
/// (Qwen3.5 0.8B) above the file size; with the weights-only estimate two models that each "fit"
/// summed under a 1500 MB budget while the real RSS ran ~105 MiB over. 160 MiB covers the measured
/// range with margin (anti-OOM: over-counting is the safe direction). CWE-400 / CWE-770, NIST SC-5.
const MODEL_PRIVATE_WORKING_SET_FLOOR_BYTES: u64 = 160 * 1024 * 1024;
/// Larger models carry proportionally larger buffers/KV; allow at least disk/this fraction as the
/// private working set so the floor does not under-count big models (the PC pass only measured
/// small ones). disk/5 = 20% matches the small-model data and stays conservative for large models.
const MODEL_PRIVATE_WORKING_SET_DIVISOR: u64 = 5;

static CACHED_HARDWARE_PROFILE: OnceLock<HardwareProfile> = OnceLock::new();

/// Classified backing storage technology for model weight streaming & mmap lookahead tuning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum StorageKind {
    Nvme,
    SataSsd,
    Hdd,
    Ramdisk,
    #[default]
    Unknown,
}

/// Real read-only storage capability snapshot for a target models/state directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageProfile {
    pub mount_point: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub storage_type: StorageKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotational: Option<bool>,
    /// Advisory sequential class estimate in MB/s for lookahead depth heuristics.
    pub estimated_read_mb_s: u32,
    pub os_page_bytes: usize,
}

impl Default for StorageProfile {
    fn default() -> Self {
        Self {
            mount_point: "/".to_string(),
            total_bytes: 0,
            available_bytes: 0,
            storage_type: StorageKind::Unknown,
            rotational: None,
            estimated_read_mb_s: 400,
            os_page_bytes: 4096,
        }
    }
}

/// All 4 supported NEXUS execution modes where Low-Ultra auto-tuning applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelExecutionMode {
    StandardProxy,
    NativeNexus,
    MambaHybrid,
    FourthMode,
}

impl ModelExecutionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StandardProxy => "standard_proxy",
            Self::NativeNexus => "native_nexus",
            Self::MambaHybrid => "mamba_hybrid",
            Self::FourthMode => "fourth_mode",
        }
    }
}

/// End-user preset quality/resource tiers (`Low` -> `Ultra`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QualityTier {
    Low,
    Medium,
    High,
    Ultra,
}

impl QualityTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Ultra => "ultra",
        }
    }
}

/// Auto-determined configuration tailored to machine RAM, Storage/Type, GPU, and CPU for a given mode + tier.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AutoConfiguredProfile {
    pub model_mode: ModelExecutionMode,
    pub quality_tier: QualityTier,
    pub compute_backend: String,
    pub quant_policy: String,
    pub kv_cache_dtype: String,
    pub ram_budget_mb: u64,
    pub threads: usize,
    pub context_tokens: usize,
    pub max_tokens: usize,
    pub batch_size: usize,
    pub gpu_offload_pct: u8,
    pub mmap_lookahead_horizon_k: usize,
    pub speculative_decoding: bool,
    pub zero_skipping_enabled: bool,
    pub temperature: f32,
    pub top_k: usize,
    pub top_p: f32,
    pub token_budget: usize,
    pub airlock_threshold: usize,
    pub top_k_tools: usize,
    pub fourth_mode_slice_size_b: f64,
    pub fourth_mode_concurrency_m: usize,
    pub fourth_mode_core_trunk_b: f64,
    pub fourth_mode_quorum_mode: String,
    pub fourth_mode_sweep_policy: String,
    pub estimated_peak_ram_mb: f64,
    pub fits_host_ram: bool,
    pub rationale: Vec<String>,
}

/// Live host hardware capabilities discovered at runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareProfile {
    /// Logical CPU cores reported by the OS.
    pub cpu_logical_cores: usize,
    /// Target CPU architecture (`x86_64`, `aarch64`, etc.).
    pub arch: String,
    /// Target operating system (`linux`, `macos`, `windows`, etc.).
    pub os: String,
    /// Active CPU SIMD dispatch backend (`"avx2"`, `"neon"`, or `"scalar"`).
    pub active_simd: String,
    /// Whether runtime x86_64 AVX2 instructions are supported.
    pub has_avx2: bool,
    /// Whether ARM NEON instructions are available.
    pub has_neon: bool,
    /// Total physical system RAM in bytes.
    pub total_ram_bytes: u64,
    /// Available system RAM in bytes.
    pub available_ram_bytes: u64,
    /// Whether a hardware WGPU GPU compute adapter (non-CPU software rasterizer) was detected.
    pub wgpu_available: bool,
    /// Detected WGPU adapter name, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wgpu_adapter_name: Option<String>,
    /// Detected WGPU graphics backend (Vulkan/Metal/DX12/GL), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wgpu_backend: Option<String>,
    /// Detected WGPU adapter device type (`DiscreteGpu`, `IntegratedGpu`, `Cpu`, etc.), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wgpu_device_type: Option<String>,
    /// Probed storage capacity and media classification (NVMe / SATA SSD / HDD / Ramdisk).
    #[serde(default)]
    pub storage: StorageProfile,
    /// CPU topology (sockets, physical cores, caches, NUMA nodes) from the OS (MDC-1 / RTM-1).
    /// `None` in hand-built profiles and in JSON written before this field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_topology: Option<crate::cpu_topology::CpuTopology>,
    /// Measured memory read bandwidth (RTM-1). Filled only when NEXUS_BANDWIDTH_PROBE=1 or
    /// after [`HardwareProfile::with_measured_bandwidth`]; `None` means "use the formula guess".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_bandwidth: Option<crate::mem_bandwidth::MemBandwidth>,
}

impl HardwareProfile {
    /// Probes the current host machine for CPU cores, SIMD ISA, RAM, WGPU GPU, and storage capabilities.
    ///
    /// # Security
    /// Read-only inspection with safe fallbacks; WGPU probing is isolated via
    /// `catch_unwind` so headless environments without Vulkan/Metal drivers never panic (`CWE-755`).
    pub fn probe() -> Self {
        Self::probe_for_path(Path::new("."))
    }

    /// Probes host capabilities including storage capacity and media type for `storage_target`.
    pub fn probe_for_path(storage_target: &Path) -> Self {
        let cpu_logical_cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        let (total_ram_bytes, available_ram_bytes) = probe_system_ram();
        let (wgpu_available, wgpu_adapter_name, wgpu_backend, wgpu_device_type) =
            probe_wgpu_adapter();
        let storage = probe_storage_profile(Some(storage_target));

        Self {
            cpu_logical_cores,
            arch: std::env::consts::ARCH.to_string(),
            os: std::env::consts::OS.to_string(),
            active_simd: active_simd_name().to_string(),
            has_avx2: has_avx2(),
            has_neon: has_neon(),
            total_ram_bytes,
            available_ram_bytes,
            wgpu_available,
            wgpu_adapter_name,
            wgpu_backend,
            wgpu_device_type,
            storage,
            // SECURITY: read-only OS queries with size caps and no shell (see cpu_topology.rs).
            cpu_topology: Some(crate::cpu_topology::CpuTopology::probe()),
            // Opt-in (costs ~1 s and up to 64 MiB once per process): NEXUS_BANDWIDTH_PROBE=1.
            mem_bandwidth: crate::mem_bandwidth::env_enabled()
                .then(|| crate::mem_bandwidth::cached().clone()),
        }
    }

    /// Returns this profile with a measured memory bandwidth (process-cached sweep, RTM-1).
    /// Planners such as [`HardwareProfile::evaluate_device_tune`] then use it instead of the
    /// formula guess.
    pub fn with_measured_bandwidth(mut self) -> Self {
        if self.mem_bandwidth.is_none() {
            self.mem_bandwidth = Some(crate::mem_bandwidth::cached().clone());
        }
        self
    }

    /// Returns a process-cached [`HardwareProfile`] (probing once per process) with
    /// freshly updated available RAM telemetry.
    pub fn probe_cached() -> Self {
        let mut base = CACHED_HARDWARE_PROFILE.get_or_init(Self::probe).clone();
        let (total_ram_bytes, available_ram_bytes) = probe_system_ram();
        base.total_ram_bytes = total_ram_bytes;
        base.available_ram_bytes = available_ram_bytes;
        base
    }
}

/// Advisory residency tier proposed by [`TierPlanner`] for an individual model layer.
/// The native engine currently executes CPU kernels and does not enforce these assignments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LayerResidency {
    /// Layer weights are candidates for pinned host RAM / OS page cache.
    PinnedRam,
    /// Layer weights are candidates for on-demand `memmap2` access.
    StreamedMmap,
    /// Layer weights are eligible for WGPU GPU compute residency.
    GpuCompute,
}

/// Per-layer residency assignment and byte footprint computed by [`TierPlanner`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerTierAssignment {
    /// Zero-based layer index.
    pub layer_index: usize,
    /// Layer kind (`"attention_mlp"`, `"attention_moe"`, or `"mamba_ssm"`).
    pub kind: String,
    /// Assigned residency tier.
    pub residency: LayerResidency,
    /// Total stored weight bytes for this layer in the `.nexus` file.
    pub layer_bytes: u64,
    /// Active weight bytes read per generated token (reflects sparse MoE top-k routing).
    pub active_bytes_per_token: u64,
}

/// Hardware-adaptive execution & memory residency plan for a loaded `.nexus` model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TierPlan {
    /// Effective RAM budget in bytes.
    pub ram_budget_bytes: u64,
    /// Total model payload size on disk in bytes.
    pub disk_footprint_bytes: u64,
    /// Estimated peak resident RAM footprint in bytes under this tiering plan.
    pub estimated_ram_footprint_bytes: u64,
    /// Estimated active weight bytes touched per generated token.
    pub estimated_active_bytes_per_token: u64,
    /// Fraction of model weight bytes active per token (`(0.0, 1.0]`).
    pub active_param_ratio: f64,
    /// Recommended KV-cache + SSM-state memory budget in bytes.
    pub recommended_kv_cache_budget_bytes: u64,
    /// Recommended runtime FFN/expert sparsity ratio (`1.0 - active_param_ratio`).
    pub recommended_sparsity_ratio: f64,
    /// Count of layers assigned to `PinnedRam`.
    pub pinned_layers: usize,
    /// Count of layers assigned to `StreamedMmap`.
    pub streamed_layers: usize,
    /// Count of layers assigned to `GpuCompute`.
    pub gpu_layers: usize,
    /// Ordered per-layer residency assignments.
    pub assignments: Vec<LayerTierAssignment>,
    /// MDC-9: N-device placement plan (per-device budgets, pipeline/CPU+GPU
    /// split, rationale). Computed from declared device facts only — no device
    /// is created and no GPU work runs. Present for desktop/diagnostics and
    /// future execution wiring; the legacy `assignments` above remain the
    /// authoritative execution map until a device path consumes this plan.
    #[serde(default)]
    pub placement: Option<placement::PlacementPlan>,
}

/// Plans per-layer residency (`PinnedRam`, `StreamedMmap`, `GpuCompute`) based on
/// [`HardwareProfile`], optional `--ram-budget-mb`, and [`NexusManifest`].
pub struct TierPlanner;

impl TierPlanner {
    /// Generates a deterministic [`TierPlan`] for `manifest` on `profile`.
    ///
    /// # Arguments
    /// * `profile` - Probed host hardware profile.
    /// * `ram_budget_mb` - Optional planning budget in MiB, not an enforced process
    ///   memory cap. When `None`, defaults to 75% of `profile.available_ram_bytes`.
    /// * `manifest` - Parsed `.nexus` v1 manifest.
    ///
    /// # Security
    /// Uses saturating arithmetic throughout to prevent integer overflow on
    /// attacker-crafted manifests or extreme RAM budgets (`CWE-190`, `CWE-400`).
    pub fn plan(
        profile: &HardwareProfile,
        ram_budget_mb: Option<u64>,
        manifest: &NexusManifest,
    ) -> TierPlan {
        // SECURITY: Saturating MiB -> bytes conversion prevents overflow (CWE-190).
        let ram_budget_bytes = match ram_budget_mb {
            Some(mb) => mb.saturating_mul(1024 * 1024),
            None => (profile.available_ram_bytes.saturating_mul(3)) / 4,
        };

        let tensor_sizes: HashMap<&str, u64> = manifest
            .tensors
            .iter()
            .map(|t| (t.name.as_str(), t.byte_len))
            .collect();

        let disk_footprint_bytes: u64 = manifest
            .tensors
            .iter()
            .fold(0u64, |acc, t| acc.saturating_add(t.byte_len));

        // Shared non-layer tensors (embeddings, output_norm, lm_head).
        let mut assigned_layer_bytes = 0u64;
        let mut layer_metrics = Vec::with_capacity(manifest.layers.len());

        for layer in &manifest.layers {
            let mut total_layer_bytes = 0u64;
            let mut active_layer_bytes = 0u64;
            let mut expert_total_bytes = 0u64;

            for (role, tensor_name) in &layer.tensors {
                let sz = tensor_sizes.get(tensor_name.as_str()).copied().unwrap_or(0);
                total_layer_bytes = total_layer_bytes.saturating_add(sz);
                if role.starts_with("expert.") {
                    expert_total_bytes = expert_total_bytes.saturating_add(sz);
                } else {
                    active_layer_bytes = active_layer_bytes.saturating_add(sz);
                }
            }

            if layer.kind == LayerKind::AttentionMoe && expert_total_bytes > 0 {
                let n_exp = layer
                    .num_experts
                    .or(manifest.architecture.num_experts)
                    .unwrap_or(1)
                    .max(1);
                let top_k = layer
                    .top_k
                    .or(manifest.architecture.num_experts_per_tok)
                    .unwrap_or(1)
                    .min(n_exp);
                let active_experts =
                    ((expert_total_bytes as f64) * (top_k as f64) / (n_exp as f64)).round() as u64;
                active_layer_bytes = active_layer_bytes.saturating_add(active_experts);
            } else {
                active_layer_bytes = active_layer_bytes.saturating_add(expert_total_bytes);
            }

            assigned_layer_bytes = assigned_layer_bytes.saturating_add(total_layer_bytes);
            layer_metrics.push((layer, total_layer_bytes, active_layer_bytes));
        }

        let shared_bytes = disk_footprint_bytes.saturating_sub(assigned_layer_bytes);
        let estimated_active_bytes_per_token = layer_metrics
            .iter()
            .fold(shared_bytes, |acc, (_, _, active)| {
                acc.saturating_add(*active)
            });

        let active_param_ratio = if disk_footprint_bytes > 0 {
            ((estimated_active_bytes_per_token as f64) / (disk_footprint_bytes as f64))
                .clamp(0.01, 1.0)
        } else {
            1.0
        };

        // Reserve 15% of RAM budget for KV cache / SSM recurrent state / scratch activations.
        let recommended_kv_cache_budget_bytes = (ram_budget_bytes / 7).max(4 * 1024 * 1024);
        let weight_budget = ram_budget_bytes.saturating_sub(shared_bytes.min(ram_budget_bytes));

        let mut remaining_ram = weight_budget;
        let mut max_streamed_layer = 0u64;
        // PRC-46 (2026-12-21): every pinned/private AND streamed/mmap weight byte is resident in
        // physical RAM while the model runs — mmap'd pages sit in the file-backed page cache,
        // reclaimable but real. The old estimate counted only the pinned private copy and dropped
        // the streamed bytes, so a small model whose layers were nearly all streamed reported
        // ~10x below its real working set and the residency budget (RTM-9, server.rs) evicted
        // nothing.
        //
        // PRC-46b (2026-12-21): the first fix then subtracted the GPU-assigned bytes
        // (`disk_footprint - gpu_resident`). That was WRONG: the `LayerResidency::GpuCompute`
        // tier this planner assigns is ADVISORY COMPUTE placement, not a storage relocation.
        //   1. It is gated — real GPU execution requires an `ExecutionGate` with owner consent +
        //      parity proof + per-device safety (all default false; see placement_executor.rs,
        //      NIST AC-3 / MDC-SR-5 / MDC-D5). `plan()` has no gate and marks layers GpuCompute
        //      purely from `wgpu_available` + the 512 MiB advisory budget, so a host that merely
        //      HAS a GPU but executes on CPU (gpu_q8_matvecs == 0) still keeps every weight in RAM.
        //   2. Even under a satisfied gate, the Q8 matvec offload uploads weights transiently per
        //      call; the authoritative Q8 weight stays host-resident as the upload source.
        // So NO weight byte leaves host RAM because of this planner's GPU assignment. The subtract
        // under-counted straight back to the old numbers on the owner's PC (a GPU present marked
        // 24 small-model layers GpuCompute, so a 642 MB model again estimated ~275 MiB and the
        // 1200 MB budget evicted nothing). The host-resident weight footprint is therefore the
        // FULL on-disk weight set, regardless of advisory GPU assignment.
        // SECURITY: truthful resource accounting prevents a memory-pressure/page-cache-thrash DoS
        // (CWE-400 / CWE-770); conservative (never under-counting) is the safe direction for an
        // anti-OOM budget; honest-metrics rule, NIST SSDF PW.4.
        let mut pinned_layers = 0usize;
        let mut streamed_layers = 0usize;
        let mut gpu_layers = 0usize;
        let mut assignments = Vec::with_capacity(layer_metrics.len());

        // Conservative GPU layer budget when a hardware WGPU adapter is available (default 512 MiB).
        // An explicit `--ram-budget-mb` also caps the proposed GPU assignment
        // budget. These assignments do not enforce actual residency or memory use.
        let mut remaining_gpu = if profile.wgpu_available {
            let default_gpu = 512u64 * 1024 * 1024;
            match ram_budget_mb {
                Some(_) => default_gpu.min(ram_budget_bytes),
                None => default_gpu,
            }
        } else {
            0
        };

        for (layer, total_layer_bytes, active_layer_bytes) in layer_metrics {
            let kind_str = match layer.kind {
                LayerKind::AttentionMlp => "attention_mlp",
                LayerKind::AttentionMoe => "attention_moe",
                LayerKind::MambaSsm => "mamba_ssm",
                LayerKind::Mamba2 => "mamba2",
                LayerKind::GatedDeltaNet => "gated_deltanet",
                LayerKind::ShortConv => "shortconv",
            }
            .to_string();

            let residency = if profile.wgpu_available
                && total_layer_bytes > 0
                && total_layer_bytes <= remaining_gpu
            {
                remaining_gpu = remaining_gpu.saturating_sub(total_layer_bytes);
                // PRC-46b: this is an ADVISORY compute placement only (gated behind an
                // ExecutionGate that defaults closed, and the Q8 offload keeps the host weight
                // copy). It does NOT move the weight off host RAM, so it is NOT subtracted from
                // the resident footprint below — it is tracked only for diagnostics (`gpu_layers`).
                gpu_layers += 1;
                LayerResidency::GpuCompute
            } else if total_layer_bytes <= remaining_ram
                && total_layer_bytes > 0
                && ram_budget_bytes > 0
            {
                remaining_ram = remaining_ram.saturating_sub(total_layer_bytes);
                pinned_layers += 1;
                LayerResidency::PinnedRam
            } else {
                max_streamed_layer = max_streamed_layer.max(total_layer_bytes);
                streamed_layers += 1;
                LayerResidency::StreamedMmap
            };

            assignments.push(LayerTierAssignment {
                layer_index: layer.index,
                kind: kind_str,
                residency,
                layer_bytes: total_layer_bytes,
                active_bytes_per_token: active_layer_bytes,
            });
        }

        let stream_overhead = if streamed_layers > 0 {
            max_streamed_layer.min(MIN_STREAM_BUFFER_BYTES.max(max_streamed_layer))
        } else {
            0
        };
        // PRC-46 / PRC-46b: the resident host-RAM weight footprint is the FULL on-disk weight
        // set (shared/embedding bytes + pinned private layers + streamed mmap layers + any layer
        // the advisory plan marked GpuCompute — see the loop above for why GPU assignment does
        // NOT relocate bytes off host), plus one streamed layer's decode scratch. This counts the
        // shared and streamed bytes that the original `pinned_bytes + stream_overhead` estimate
        // dropped (a ~10x under-count for mostly-streamed small models: a 642 MB Qwen2.5 0.5B
        // estimated at 275 MiB vs ~734 MiB resident), and does NOT subtract advisory GPU bytes
        // (the PRC-46b regression that let a GPU-equipped-but-CPU-executing host under-count back
        // to the old numbers). KV-cache/activations are bounded separately (see
        // `recommended_kv_cache_budget_bytes`). All saturating (CWE-190). File-backed pages are
        // reclaimable, so this is a conservative upper bound — the safe direction for an anti-OOM
        // budget.
        // PRC-46d: add the per-model private working set that sits above the mmap'd weights (KV
        // baseline, activation/compute scratch, quantiser buffers, allocator + process share). The
        // weights-only estimate let two models that each individually fit a budget both stay
        // admitted while the combined RSS ran over (PC pass, 1500 MB case). Floor-with-fraction so
        // small models get the measured ~160 MiB and large models scale up; conservative (over-
        // counting) is the safe direction for an anti-OOM admission budget.
        let estimated_ram_footprint_bytes =
            footprint_estimate(disk_footprint_bytes).saturating_add(stream_overhead);
        let recommended_sparsity_ratio = (1.0 - active_param_ratio).clamp(0.0, 0.99);

        // MDC-9: derive an N-device placement plan from declared device facts.
        // This is planning only (no device created, no GPU work). The legacy
        // `assignments` above remain the execution map; `placement` is surfaced
        // for diagnostics/desktop and for future execution wiring.
        let placement = Some(plan_placement_for(
            profile,
            ram_budget_mb,
            manifest,
            ram_budget_bytes,
        ));

        TierPlan {
            ram_budget_bytes,
            disk_footprint_bytes,
            estimated_ram_footprint_bytes,
            estimated_active_bytes_per_token,
            active_param_ratio,
            recommended_kv_cache_budget_bytes,
            recommended_sparsity_ratio,
            pinned_layers,
            streamed_layers,
            gpu_layers,
            assignments,
            placement,
        }
    }
}

/// Builds an N-device [`placement::PlacementPlan`] from [`HardwareProfile`] and a manifest.
///
/// # Security
/// MDC-9 / MDC-SR-4: device facts come from read-only inventory or operator input
/// (`probe_wgpu_adapter`, `HardwareProfile::wgpu_available`), never from a live
/// handle. NEXUS cannot tell which GPU draws the screen, so every adapter counts
/// as a display GPU and gets no layers (rule 1 of
/// `docs/security/gpu-safety-rules.md`); the plan is therefore CPU-only today.
/// All arithmetic is saturating (`CWE-190`); budgets are clamped (`CWE-20`). No
/// device is created and no GPU work runs here.
fn plan_placement_for(
    profile: &HardwareProfile,
    ram_budget_mb: Option<u64>,
    manifest: &NexusManifest,
    ram_budget_bytes: u64,
) -> placement::PlacementPlan {
    // Derive per-layer byte counts from the same tensor-size map TierPlanner uses,
    // so the plan and the execution map agree on weights (no double counting).
    let tensor_sizes: HashMap<&str, u64> = manifest
        .tensors
        .iter()
        .map(|t| (t.name.as_str(), t.byte_len))
        .collect();
    let mut assigned_layer_bytes = 0u64;
    let mut layers = Vec::with_capacity(manifest.layers.len());
    for layer in &manifest.layers {
        let mut total = 0u64;
        let mut expert_total = 0u64;
        let mut other_total = 0u64;
        for (role, name) in &layer.tensors {
            let sz = tensor_sizes.get(name.as_str()).copied().unwrap_or(0);
            total = total.saturating_add(sz);
            if role.starts_with("expert.") {
                expert_total = expert_total.saturating_add(sz);
            } else {
                other_total = other_total.saturating_add(sz);
            }
        }
        let active = if layer.kind == LayerKind::AttentionMoe && expert_total > 0 {
            // MoE: active bytes per token are routed experts (top_k of n) plus always-on tensors.
            let n_exp = layer
                .num_experts
                .or(manifest.architecture.num_experts)
                .unwrap_or(1)
                .max(1);
            let top_k = layer
                .top_k
                .or(manifest.architecture.num_experts_per_tok)
                .unwrap_or(1)
                .min(n_exp);
            let routed = ((expert_total as f64) * (top_k as f64) / (n_exp as f64)).round() as u64;
            other_total.saturating_add(routed)
        } else {
            total
        };
        assigned_layer_bytes = assigned_layer_bytes.saturating_add(total);
        layers.push(LayerShape {
            index: layer.index,
            kind: format!("{:?}", layer.kind).to_lowercase(),
            bytes: total,
            active_bytes_per_token: active,
        });
    }
    let shared_bytes = manifest
        .tensors
        .iter()
        .fold(0u64, |acc, t| acc.saturating_add(t.byte_len))
        .saturating_sub(assigned_layer_bytes);

    let model = ModelShape {
        layers,
        shared_bytes,
    };

    // Candidate devices: CPU fallback (RAM budget), and every hardware WGPU adapter
    // the read-only inventory can see. Listing adapters never creates a device
    // (MDC-SR-1, NIST AC-3). VRAM is not reported by wgpu's adapter info today;
    // a conservative default is used so the planner still splits correctly when
    // an adapter is real but VRAM is unknown. wgpu's adapter info does not say
    // which GPU draws the screen. SECURITY: "unknown" counts as "display" (rule 1 of
    // docs/security/gpu-safety-rules.md; fail closed, CWE-636), so no adapter gets
    // layers until a caller can prove that it drives no screen.
    let mut devices = vec![DeviceBudget::cpu(ram_budget_bytes)];
    if profile.wgpu_available {
        let enumerated = enumerate_wgpu_device_budgets();
        if enumerated.is_empty() {
            // Fallback to the probed adapter name when enumeration is unavailable.
            devices.push(DeviceBudget {
                id: match &profile.wgpu_adapter_name {
                    Some(name) => format!("wgpu:0:{name}"),
                    None => "wgpu:0".to_string(),
                },
                label: profile
                    .wgpu_adapter_name
                    .clone()
                    .unwrap_or_else(|| "wgpu adapter".to_string()),
                backend: "wgpu".to_string(),
                memory_bytes: crate::placement::DEFAULT_GPU_BUDGET_BYTES,
                throughput_score: 1.0,
                // SECURITY: it is not known whether this GPU draws the screen, so it counts as one that does.
                is_display: true,
                eligible: true,
                is_cpu: false,
            });
        } else {
            devices.extend(enumerated);
        }
    }
    let _ = ram_budget_mb; // The CPU budget is already the RAM budget; kept for signature stability.
    placement::plan_placement(&devices, &model, ram_budget_bytes)
}

/// Read-only adapter enumeration mapped to planner device budgets (no device created).
fn enumerate_wgpu_device_budgets() -> Vec<DeviceBudget> {
    let Ok(adapters) = nexus_ternary_kernels::gpu_safety::enumerate_adapters() else {
        return Vec::new();
    };
    adapters
        .iter()
        .enumerate()
        .map(|(index, adapter)| {
            let info = adapter.get_info();
            let hardware = nexus_ternary_kernels::gpu_safety::is_hardware(&info);
            let name = if info.name.trim().is_empty() {
                format!("wgpu adapter {index}")
            } else {
                info.name.clone()
            };
            DeviceBudget {
                id: format!("wgpu:{index}:{name}"),
                label: name,
                backend: "wgpu".to_string(),
                memory_bytes: crate::placement::DEFAULT_GPU_BUDGET_BYTES,
                throughput_score: 1.0,
                // SECURITY: wgpu's info does not say which GPU draws the screen. Unknown counts as
                // "draws the screen", so the plan leaves this adapter out (fail closed, CWE-636).
                is_display: true,
                // Software rasterizers are never scheduled, whatever they draw.
                eligible: hardware,
                is_cpu: false,
            }
        })
        .collect()
}

/// Windows `MEMORYSTATUSEX` (documented layout); filled by `GlobalMemoryStatusEx` from kernel32, which std already links,
/// so no new crate is needed. SECURITY: the struct is plain data and `dwLength` is set before the call as the API requires.
#[cfg(windows)]
#[repr(C)]
struct MemoryStatusEx {
    dw_length: u32,
    dw_memory_load: u32,
    ull_total_phys: u64,
    ull_avail_phys: u64,
    ull_total_page_file: u64,
    ull_avail_page_file: u64,
    ull_total_virtual: u64,
    ull_avail_virtual: u64,
    ull_avail_extended_virtual: u64,
}

#[cfg(windows)]
extern "system" {
    fn GlobalMemoryStatusEx(buffer: *mut MemoryStatusEx) -> i32;
}

/// Windows: physical RAM from `GlobalMemoryStatusEx`. `None` when the call fails or reports zero.
#[cfg(windows)]
fn probe_ram_windows() -> Option<(u64, u64)> {
    let mut st = MemoryStatusEx {
        dw_length: std::mem::size_of::<MemoryStatusEx>() as u32,
        dw_memory_load: 0,
        ull_total_phys: 0,
        ull_avail_phys: 0,
        ull_total_page_file: 0,
        ull_avail_page_file: 0,
        ull_total_virtual: 0,
        ull_avail_virtual: 0,
        ull_avail_extended_virtual: 0,
    };
    // SAFETY: `st` is a valid, correctly sized MEMORYSTATUSEX with `dw_length` set; the call only writes into it.
    let ok = unsafe { GlobalMemoryStatusEx(&mut st) };
    (ok != 0 && st.ull_total_phys > 0)
        .then(|| (st.ull_total_phys, st.ull_avail_phys.min(st.ull_total_phys)))
}

/// Parses `sysctl -n hw.memsize` output (bytes). Pure so it is testable on every platform.
#[allow(dead_code)]
fn parse_macos_memsize(out: &str) -> Option<u64> {
    out.trim().parse::<u64>().ok().filter(|v| *v > 0)
}

/// Parses `vm_stat` output into available bytes: (free + inactive + speculative) pages times the page size in the
/// header line. Pure so it is testable on every platform.
#[allow(dead_code)]
fn parse_macos_vm_stat(out: &str) -> Option<u64> {
    let page = out
        .lines()
        .next()?
        .split("page size of ")
        .nth(1)?
        .split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()
        .filter(|p| *p > 0)?;
    let mut pages: u64 = 0;
    let mut seen = false;
    for line in out.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        if matches!(
            k.trim(),
            "Pages free" | "Pages inactive" | "Pages speculative"
        ) {
            if let Ok(n) = v.trim().trim_end_matches('.').parse::<u64>() {
                pages = pages.saturating_add(n);
                seen = true;
            }
        }
    }
    seen.then(|| pages.saturating_mul(page))
}

/// macOS: total from `sysctl -n hw.memsize`, available from `vm_stat`. Fixed absolute-free argv, no shell (CWE-78).
#[cfg(target_os = "macos")]
fn probe_ram_macos() -> Option<(u64, u64)> {
    let run = |bin: &str, args: &[&str]| {
        Command::new(bin)
            .args(args)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
    };
    let total = parse_macos_memsize(&run("/usr/sbin/sysctl", &["-n", "hw.memsize"])?)?;
    let avail = run("/usr/bin/vm_stat", &[])
        .and_then(|o| parse_macos_vm_stat(&o))
        .unwrap_or(total / 2);
    Some((total, avail.min(total)))
}

/// Memory a model with `weights` bytes of weights needs: the weights plus its private working memory (PRC-46d).
/// Saturating (CWE-190).
pub(crate) fn footprint_estimate(weights: u64) -> u64 {
    weights.saturating_add(
        MODEL_PRIVATE_WORKING_SET_FLOOR_BYTES.max(weights / MODEL_PRIVATE_WORKING_SET_DIVISOR),
    )
}

/// Probes `(total_ram_bytes, available_ram_bytes)`: Linux `/proc/meminfo` and the limit of the container or service
/// (`BML-15`), Windows `GlobalMemoryStatusEx`, macOS `sysctl`/`vm_stat`; a conservative fallback only when the platform
/// probe fails. (Before, Windows and macOS always got the 4 GiB fallback, so every tier showed "Fits: No" on a 96 GiB PC.)
pub(crate) fn probe_system_ram() -> (u64, u64) {
    #[cfg(windows)]
    if let Some(r) = probe_ram_windows() {
        return r;
    }
    #[cfg(target_os = "macos")]
    if let Some(r) = probe_ram_macos() {
        return r;
    }
    if let Ok(contents) = fs::read_to_string("/proc/meminfo") {
        let mut total_kb: Option<u64> = None;
        let mut avail_kb: Option<u64> = None;
        let mut free_kb: u64 = 0;
        let mut buffers_kb: u64 = 0;
        let mut cached_kb: u64 = 0;

        for line in contents.lines() {
            let mut parts = line.split_whitespace();
            let key = match parts.next() {
                Some(k) => k,
                None => continue,
            };
            let val = match parts.next().and_then(|v| v.parse::<u64>().ok()) {
                Some(v) => v,
                None => continue,
            };
            match key {
                "MemTotal:" => total_kb = Some(val),
                "MemAvailable:" => avail_kb = Some(val),
                "MemFree:" => free_kb = val,
                "Buffers:" => buffers_kb = val,
                "Cached:" => cached_kb = val,
                _ => {}
            }
        }

        if let Some(t_kb) = total_kb {
            let a_kb = avail_kb
                .unwrap_or_else(|| free_kb.saturating_add(buffers_kb).saturating_add(cached_kb));
            // BML-15: a container or a service may use less than the computer has.
            return nexus_ollama::memory_limit::within_limits(
                t_kb.saturating_mul(1024),
                a_kb.saturating_mul(1024),
            );
        }
    }

    (FALLBACK_TOTAL_RAM_BYTES, FALLBACK_AVAILABLE_RAM_BYTES)
}

/// Probes whether a hardware WGPU GPU adapter is present without panicking on headless hosts.
///
/// Software CPU rasterizers (`wgpu::DeviceType::Cpu`, e.g., Mesa `llvmpipe`) are reported
/// in `wgpu_adapter_name`/`wgpu_device_type` for transparency but do NOT set `wgpu_available`
/// so CPU AVX2/NEON SIMD execution is preferred over software Vulkan emulation.
fn probe_wgpu_adapter() -> (bool, Option<String>, Option<String>, Option<String>) {
    // SECURITY: Isolate GPU driver probing in `catch_unwind` to avoid DoS/panics on headless hosts (CWE-755).
    let probe = std::panic::catch_unwind(|| {
        // SECURITY (GPU safety GS-1): primary backends only (never OpenGL); only an adapter is requested, no device,
        // so this probe puts no work on any GPU.
        let instance = nexus_ternary_kernels::gpu_safety::instance();
        // MDC-7 (wgpu 0.20 -> 30): `RequestAdapterOptions` gained `apply_limit_buckets`, and `request_adapter`
        // now returns a `Result` (not `Option`). `apply_limit_buckets: true` is unconditional (GS-6 trusted code);
        // `force_fallback_adapter: false` keeps software rasterizers out.
        let adapter = pollster::block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
            power_preference: wgpu::PowerPreference::HighPerformance,
            compatible_surface: None,
            force_fallback_adapter: false,
            apply_limit_buckets: true,
        }));
        adapter.map(|a| {
            let info = a.get_info();
            let is_hw_gpu = matches!(
                info.device_type,
                wgpu::DeviceType::DiscreteGpu
                    | wgpu::DeviceType::IntegratedGpu
                    | wgpu::DeviceType::VirtualGpu
            );
            (
                is_hw_gpu,
                info.name,
                format!("{:?}", info.backend),
                format!("{:?}", info.device_type),
            )
        })
    });

    match probe {
        // MDC-7: wgpu 30 returns Result<Adapter, RequestAdapterError> (was Option<Adapter>).
        Ok(Ok((is_hw_gpu, name, backend, dev_type))) => {
            (is_hw_gpu, Some(name), Some(backend), Some(dev_type))
        }
        _ => (false, None, None, None),
    }
}

/// Probes real filesystem capacity (`df -kP`) and Linux backing storage media type (`NVMe`, `SATA SSD`, `HDD`, `Ramdisk`).
///
/// # Security
/// Uses fixed argument array via `Command::new("df")` (zero shell invocation, `CWE-78`).
fn probe_storage_profile(target: Option<&Path>) -> StorageProfile {
    let dir = target.unwrap_or_else(|| Path::new("."));
    let lookup_path = if dir.exists() { dir } else { Path::new("/") };
    let mut profile = StorageProfile::default();

    let output = Command::new("df").arg("-kP").arg(lookup_path).output();
    if let Ok(out) = output {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some(data_line) = text.lines().nth(1) {
                let cols: Vec<&str> = data_line.split_whitespace().collect();
                if cols.len() >= 6 {
                    let fs_source = cols[0];
                    if let (Ok(total_kb), Ok(avail_kb)) =
                        (cols[1].parse::<u64>(), cols[3].parse::<u64>())
                    {
                        profile.total_bytes = total_kb.saturating_mul(1024);
                        profile.available_bytes = avail_kb.saturating_mul(1024);
                    }
                    profile.mount_point = cols[5..].join(" ");
                    let (kind, rotational, est_mb_s) = classify_linux_block_device(fs_source);
                    profile.storage_type = kind;
                    profile.rotational = rotational;
                    profile.estimated_read_mb_s = est_mb_s;
                }
            }
        }
    }

    profile
}

fn classify_linux_block_device(fs_source: &str) -> (StorageKind, Option<bool>, u32) {
    let lower = fs_source.to_ascii_lowercase();
    if lower == "tmpfs" || lower == "ramfs" || lower.contains("zram") {
        return (StorageKind::Ramdisk, Some(false), 12_000);
    }
    if lower.starts_with("/dev/nvme") || lower.contains("nvme") {
        return (StorageKind::Nvme, Some(false), 3_500);
    }

    if let Some(dev_name) = fs_source.strip_prefix("/dev/") {
        let base_owned = if dev_name.starts_with("mmcblk") {
            dev_name.split('p').next().unwrap_or(dev_name).to_string()
        } else {
            dev_name
                .trim_end_matches(|c: char| c.is_ascii_digit())
                .to_string()
        };
        let base = base_owned.trim_matches('/');
        if !base.is_empty()
            && base
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            let sys_path = format!("/sys/block/{base}/queue/rotational");
            if let Ok(raw) = fs::read_to_string(&sys_path) {
                match raw.trim() {
                    "0" => return (StorageKind::SataSsd, Some(false), 550),
                    "1" => return (StorageKind::Hdd, Some(true), 140),
                    _ => {}
                }
            }
        }
    }

    if lower.starts_with("/dev/vd") {
        return (StorageKind::SataSsd, Some(false), 600);
    }

    (StorageKind::Unknown, None, 400)
}

impl HardwareProfile {
    /// Auto-determines safe, optimal settings across `Low | Medium | High | Ultra` for any of the 4 model modes
    /// based on real host **RAM**, **Storage + Storage Type**, **GPU**, and **CPU** capabilities.
    pub fn auto_configure(
        &self,
        mode: ModelExecutionMode,
        tier: QualityTier,
        model_size_b: Option<f64>,
    ) -> AutoConfiguredProfile {
        let total_ram_mb = (self.total_ram_bytes / (1024 * 1024)).max(512);
        let avail_ram_mb = (self.available_ram_bytes / (1024 * 1024)).max(256);
        let cores = self.cpu_logical_cores.max(1);
        let target_model_b = model_size_b
            .filter(|v| v.is_finite() && *v > 0.0)
            .unwrap_or(match mode {
                ModelExecutionMode::StandardProxy => 8.0,
                ModelExecutionMode::NativeNexus => 8.0,
                ModelExecutionMode::MambaHybrid => 7.0,
                ModelExecutionMode::FourthMode => 600.0,
            });

        let (ram_frac, ctx_scale, batch_base, thread_frac, gpu_frac): (f64, usize, usize, f64, u8) =
            match tier {
                QualityTier::Low => (0.28, 1024, 64, 0.35, 0),
                QualityTier::Medium => (0.48, 4096, 128, 0.60, 50),
                QualityTier::High => (0.68, 8192, 256, 0.85, 85),
                QualityTier::Ultra => (0.82, 16384, 512, 1.00, 100),
            };
        let raw_budget_mb = ((avail_ram_mb as f64) * ram_frac).round() as u64;
        let max_safe_total_mb = ((total_ram_mb as f64) * 0.88).round() as u64;
        let ram_budget_mb = raw_budget_mb.clamp(256, max_safe_total_mb.max(256));
        let threads = (((cores as f64) * thread_frac).round() as usize).clamp(1, cores);

        let free_disk_gb = (self.storage.available_bytes as f64) / (1024.0 * 1024.0 * 1024.0);
        let storage_lookahead_base = match self.storage.storage_type {
            StorageKind::Ramdisk | StorageKind::Nvme => match tier {
                QualityTier::Low => 2,
                QualityTier::Medium => 4,
                QualityTier::High => 6,
                QualityTier::Ultra => 8,
            },
            StorageKind::SataSsd | StorageKind::Unknown => match tier {
                QualityTier::Low => 1,
                QualityTier::Medium => 2,
                QualityTier::High => 4,
                QualityTier::Ultra => 6,
            },
            StorageKind::Hdd => match tier {
                QualityTier::Low | QualityTier::Medium => 1,
                QualityTier::High | QualityTier::Ultra => 2,
            },
        };

        let use_gpu = self.wgpu_available
            && matches!(
                tier,
                QualityTier::Medium | QualityTier::High | QualityTier::Ultra
            );
        let compute_backend = if use_gpu {
            "wgpu".to_string()
        } else if self.has_avx2 || self.has_neon {
            "simd".to_string()
        } else {
            "cpu".to_string()
        };
        let gpu_offload_pct = if use_gpu { gpu_frac } else { 0 };

        let high_ram_host = total_ram_mb >= 24 * 1024;
        let (
            quant_policy,
            kv_cache_dtype,
            max_tokens,
            speculative_decoding,
            slice_size_b,
            conc_m,
            core_b,
            quorum,
            sweep,
        ) = match (mode, tier) {
            (ModelExecutionMode::StandardProxy, QualityTier::Low) => (
                "q4_0",
                "q4",
                512,
                false,
                0.5,
                1,
                0.5,
                "majority_fast",
                "incremental_turns",
            ),
            (ModelExecutionMode::StandardProxy, QualityTier::Medium) => (
                "q4_0",
                "q8",
                1024,
                false,
                1.0,
                2,
                0.5,
                "red_blue_verifier_judge",
                "incremental_turns",
            ),
            (ModelExecutionMode::StandardProxy, QualityTier::High) => (
                "q8_0",
                "q8",
                2048,
                true,
                1.0,
                4,
                0.5,
                "red_blue_verifier_judge",
                "incremental_turns",
            ),
            (ModelExecutionMode::StandardProxy, QualityTier::Ultra) => (
                if high_ram_host { "f16" } else { "q8_0" },
                if high_ram_host { "f16" } else { "q8" },
                4096,
                true,
                2.0,
                if cores >= 8 { 6 } else { 4 },
                1.0,
                "weighted_epistemic_consensus",
                "exhaustive_sweep",
            ),
            (ModelExecutionMode::NativeNexus, QualityTier::Low) => (
                "ternary-all",
                "q4",
                512,
                false,
                0.25,
                1,
                0.25,
                "majority_fast",
                "incremental_turns",
            ),
            (ModelExecutionMode::NativeNexus, QualityTier::Medium) => (
                "ternary-hybrid",
                "q8",
                1024,
                true,
                0.5,
                2,
                0.5,
                "red_blue_verifier_judge",
                "incremental_turns",
            ),
            (ModelExecutionMode::NativeNexus, QualityTier::High) => (
                "ternary-hybrid",
                "q8",
                2048,
                true,
                1.0,
                4,
                0.5,
                "red_blue_verifier_judge",
                "incremental_turns",
            ),
            (ModelExecutionMode::NativeNexus, QualityTier::Ultra) => (
                if high_ram_host {
                    "q8_0"
                } else {
                    "ternary-hybrid"
                },
                if high_ram_host { "f16" } else { "q8" },
                4096,
                true,
                2.0,
                if high_ram_host && cores >= 8 { 8 } else { 4 },
                1.0,
                "weighted_epistemic_consensus",
                "exhaustive_sweep",
            ),
            (ModelExecutionMode::MambaHybrid, QualityTier::Low) => (
                "ternary-all",
                "q4",
                512,
                false,
                0.5,
                1,
                0.25,
                "majority_fast",
                "incremental_turns",
            ),
            (ModelExecutionMode::MambaHybrid, QualityTier::Medium) => (
                "ternary-hybrid",
                "q8",
                1536,
                false,
                1.0,
                2,
                0.5,
                "red_blue_verifier_judge",
                "incremental_turns",
            ),
            (ModelExecutionMode::MambaHybrid, QualityTier::High) => (
                "ternary-hybrid",
                "q8",
                3072,
                true,
                1.0,
                4,
                0.5,
                "red_blue_verifier_judge",
                "incremental_turns",
            ),
            (ModelExecutionMode::MambaHybrid, QualityTier::Ultra) => (
                "q8_0",
                "f16",
                4096,
                true,
                2.0,
                4,
                1.0,
                "weighted_epistemic_consensus",
                "exhaustive_sweep",
            ),
            (ModelExecutionMode::FourthMode, QualityTier::Low) => (
                "ternary-all",
                "q4",
                512,
                false,
                0.25,
                1,
                0.25,
                "majority_fast",
                "incremental_turns",
            ),
            (ModelExecutionMode::FourthMode, QualityTier::Medium) => (
                "ternary-hybrid",
                "q8",
                1024,
                true,
                0.5,
                2,
                0.5,
                "red_blue_verifier_judge",
                "incremental_turns",
            ),
            (ModelExecutionMode::FourthMode, QualityTier::High) => (
                "ternary-hybrid",
                "q8",
                2048,
                true,
                1.0,
                4,
                0.5,
                "red_blue_verifier_judge",
                "incremental_turns",
            ),
            (ModelExecutionMode::FourthMode, QualityTier::Ultra) => (
                "ternary-hybrid",
                if high_ram_host { "f16" } else { "q8" },
                4096,
                true,
                if ram_budget_mb >= 6144 { 2.0 } else { 1.0 },
                if cores >= 8 && ram_budget_mb >= 8192 {
                    6
                } else {
                    4
                },
                if ram_budget_mb >= 4096 { 1.0 } else { 0.5 },
                "weighted_epistemic_consensus",
                "exhaustive_sweep",
            ),
        };

        let context_tokens = match mode {
            ModelExecutionMode::MambaHybrid | ModelExecutionMode::FourthMode => {
                (ctx_scale.saturating_mul(2)).min(65_536)
            }
            _ => {
                if total_ram_mb < 8192 && ctx_scale > 8192 {
                    8192
                } else {
                    ctx_scale
                }
            }
        };

        let (token_budget, airlock_threshold, top_k_tools) = match tier {
            QualityTier::Low => (1024, 180, 3),
            QualityTier::Medium => (2048, 250, 5),
            QualityTier::High => (4096, 350, 8),
            QualityTier::Ultra => (8192, 500, 12),
        };

        let active_params_b = match mode {
            ModelExecutionMode::FourthMode => core_b + (conc_m as f64) * slice_size_b,
            _ => target_model_b,
        };
        let bytes_per_param = match quant_policy {
            "ternary-all" => 0.25,
            "ternary-hybrid" => 0.34,
            "q4_0" => 0.56,
            "q8_0" => 1.06,
            _ => 2.0,
        };
        let estimated_peak_ram_mb = ((active_params_b * 1_000_000_000.0 * bytes_per_param)
            / (1024.0 * 1024.0))
            + ((context_tokens as f64) * 0.04);
        let fits_host_ram = if mode == ModelExecutionMode::FourthMode {
            estimated_peak_ram_mb <= (avail_ram_mb as f64) * 0.92
        } else {
            estimated_peak_ram_mb <= (ram_budget_mb as f64)
                || matches!(
                    self.storage.storage_type,
                    StorageKind::Nvme | StorageKind::SataSsd | StorageKind::Ramdisk
                )
        };

        let gpu_desc = self
            .wgpu_adapter_name
            .clone()
            .unwrap_or_else(|| "None (CPU SIMD active)".to_string());
        let rationale = vec![
            format!(
                "RAM: {} MiB free / {} MiB total -> {} MiB budget for {} tier.",
                avail_ram_mb,
                total_ram_mb,
                ram_budget_mb,
                tier.as_str()
            ),
            format!(
                "CPU: {} cores ({}, ISA: {}) -> {} worker threads.",
                cores, self.arch, self.active_simd, threads
            ),
            format!(
                "Storage: {:?} on '{}' ({:.1} GiB free, ~{} MB/s) -> lookahead_k={}.",
                self.storage.storage_type,
                self.storage.mount_point,
                free_disk_gb,
                self.storage.estimated_read_mb_s,
                storage_lookahead_base
            ),
            format!(
                "GPU: wgpu={} ({}) -> backend='{}', offload={}%, quant='{}', kv='{}'.",
                self.wgpu_available,
                gpu_desc,
                compute_backend,
                gpu_offload_pct,
                quant_policy,
                kv_cache_dtype
            ),
        ];

        AutoConfiguredProfile {
            model_mode: mode,
            quality_tier: tier,
            compute_backend,
            quant_policy: quant_policy.to_string(),
            kv_cache_dtype: kv_cache_dtype.to_string(),
            ram_budget_mb,
            threads,
            context_tokens,
            max_tokens,
            batch_size: batch_base,
            gpu_offload_pct,
            mmap_lookahead_horizon_k: storage_lookahead_base,
            speculative_decoding,
            zero_skipping_enabled: true,
            temperature: 0.7,
            top_k: 40,
            top_p: 0.9,
            token_budget,
            airlock_threshold,
            top_k_tools,
            fourth_mode_slice_size_b: slice_size_b,
            fourth_mode_concurrency_m: conc_m,
            fourth_mode_core_trunk_b: core_b,
            fourth_mode_quorum_mode: quorum.to_string(),
            fourth_mode_sweep_policy: sweep.to_string(),
            estimated_peak_ram_mb: (estimated_peak_ram_mb * 10.0).round() / 10.0,
            fits_host_ram,
            rationale,
        }
    }

    /// Generates the complete 4 Model Modes × 4 Quality Tiers (`Low | Medium | High | Ultra`) matrix for this host.
    pub fn auto_configure_matrix(&self, model_size_b: Option<f64>) -> Vec<AutoConfiguredProfile> {
        let modes = [
            ModelExecutionMode::StandardProxy,
            ModelExecutionMode::NativeNexus,
            ModelExecutionMode::MambaHybrid,
            ModelExecutionMode::FourthMode,
        ];
        let tiers = [
            QualityTier::Low,
            QualityTier::Medium,
            QualityTier::High,
            QualityTier::Ultra,
        ];
        let mut out = Vec::with_capacity(modes.len() * tiers.len());
        for mode in modes {
            for tier in tiers {
                out.push(self.auto_configure(mode, tier, model_size_b));
            }
        }
        out
    }

    /// Evaluates candidate execution configurations across all 4 modes × 4 tiers using an
    /// analytic memory/bandwidth roofline model (`N9 / M9 Tune for my device`).
    ///
    /// Note: `analytic_optimistic_tps_bound` is strictly a theoretical hardware upper bound,
    /// NEVER a claim of measured benchmark throughput. Impossible targets (e.g., `600B @ 100 tok/s`
    /// on single-node consumer hardware) return `TuneVerdict::NotFeasibleOnThisProfile` with
    /// explicit resource bottlenecks.
    pub fn evaluate_device_tune(&self, req: &DeviceTuneRequest) -> DeviceTunePlan {
        let model_size_b = if req.model_size_b.is_finite() && req.model_size_b > 0.0 {
            req.model_size_b
        } else {
            7.0
        };
        let target_tps = if req.target_tps.is_finite() && req.target_tps > 0.0 {
            req.target_tps
        } else {
            10.0
        };
        let min_context_tokens = req.min_context_tokens.clamp(256, 1_048_576);
        let avail_ram_mb = (self.available_ram_bytes / (1024 * 1024)).max(256);
        let ram_cap_mb = req
            .max_ram_budget_mb
            .filter(|&v| v >= 256)
            .unwrap_or(avail_ram_mb);

        // RTM-1: a measured bandwidth (when present) replaces the formula guess.
        let measured_bw = self
            .mem_bandwidth
            .as_ref()
            .map(|m| m.peak_mb_s as f64)
            .filter(|v| v.is_finite() && *v > 0.0);
        let dram_bw_mb_s: f64 = measured_bw.unwrap_or(match self.active_simd.as_str() {
            "avx2" | "neon" => {
                (36_000.0 + (self.cpu_logical_cores.min(16) as f64) * 3_500.0).min(110_000.0)
            }
            _ => 22_000.0,
        });
        let gpu_bw_mb_s: f64 = if self.wgpu_available {
            match self.wgpu_device_type.as_deref() {
                Some("DiscreteGpu") => 260_000.0,
                Some("IntegratedGpu") => 64_000.0,
                _ => dram_bw_mb_s,
            }
        } else {
            dram_bw_mb_s
        };
        let storage_bw_mb_s: f64 = (self.storage.estimated_read_mb_s.max(50)) as f64;

        let modes = [
            ModelExecutionMode::StandardProxy,
            ModelExecutionMode::NativeNexus,
            ModelExecutionMode::MambaHybrid,
            ModelExecutionMode::FourthMode,
        ];
        let tiers = [
            QualityTier::Low,
            QualityTier::Medium,
            QualityTier::High,
            QualityTier::Ultra,
        ];

        let mut candidates = Vec::with_capacity(modes.len() * tiers.len());
        for mode in modes {
            for tier in tiers {
                let mut profile = self.auto_configure(mode, tier, Some(model_size_b));
                let context_met = profile.context_tokens >= min_context_tokens;
                let effective_ctx = profile.context_tokens.max(min_context_tokens);
                profile.context_tokens = effective_ctx;

                let bytes_per_param = match profile.quant_policy.as_str() {
                    "ternary" => 0.21,
                    "tq1_58" => 0.22,
                    "q4_0" => 0.56,
                    "q8_0" => 1.06,
                    _ => 2.0,
                };
                let full_model_weight_mb =
                    (model_size_b * 1_000_000_000.0 * bytes_per_param) / (1024.0 * 1024.0);
                let kv_mb_per_tok = if mode == ModelExecutionMode::MambaHybrid {
                    0.002 // Constant O(1) SSM state overhead
                } else {
                    match profile.kv_cache_dtype.as_str() {
                        "tq1" | "ternary" => 0.02,
                        "q4_0" => 0.03,
                        "q8_0" => 0.05,
                        _ => 0.09,
                    }
                };
                let context_kv_mb = (effective_ctx as f64) * kv_mb_per_tok;

                let active_window_mb = if mode == ModelExecutionMode::FourthMode {
                    let window_b = (profile.fourth_mode_core_trunk_b
                        + profile.fourth_mode_slice_size_b
                            * (profile.fourth_mode_concurrency_m as f64))
                        .min(model_size_b);
                    (window_b * 1_000_000_000.0 * 0.21) / (1024.0 * 1024.0)
                } else {
                    full_model_weight_mb
                };

                let required_resident_mb = active_window_mb + context_kv_mb;
                let fits_ram_budget = required_resident_mb <= (ram_cap_mb as f64);
                let full_model_fits_ram =
                    (full_model_weight_mb + context_kv_mb) <= (ram_cap_mb as f64);

                let offload_frac = (profile.gpu_offload_pct as f64) / 100.0;
                let in_ram_bw_mb_s =
                    dram_bw_mb_s * (1.0 - offload_frac) + gpu_bw_mb_s * offload_frac;
                let sparsity_factor = if profile.zero_skipping_enabled {
                    0.72
                } else {
                    1.0
                };
                let effective_weight_traffic_mb = if full_model_fits_ram {
                    (full_model_weight_mb * sparsity_factor + context_kv_mb * 0.08).max(16.0)
                } else {
                    // Must stream cold weights/slices from backing storage per full model pass
                    (full_model_weight_mb * sparsity_factor).max(32.0)
                };

                let effective_bw_mb_s = if full_model_fits_ram {
                    in_ram_bw_mb_s
                        * ((profile.threads as f64) / (self.cpu_logical_cores.max(1) as f64))
                            .sqrt()
                            .max(0.45)
                } else {
                    // Storage-bound mmap / slice sweep
                    storage_bw_mb_s
                };
                let spec_boost = if profile.speculative_decoding {
                    1.35
                } else {
                    1.0
                };
                let analytic_optimistic_tps_bound =
                    ((effective_bw_mb_s / effective_weight_traffic_mb) * spec_boost * 100.0)
                        .round()
                        / 100.0;

                let mut candidate_bottlenecks = Vec::new();
                if !fits_ram_budget {
                    candidate_bottlenecks.push(format!(
                        "Active working set (~{:.0} MiB) exceeds host budget ({} MiB)",
                        required_resident_mb, ram_cap_mb
                    ));
                } else if !full_model_fits_ram {
                    candidate_bottlenecks.push(format!(
                        "Full {:.1}B weights (~{:.0} MiB) exceed RAM budget ({} MiB); streamed via {:?} @ ~{:.0} MB/s",
                        model_size_b, full_model_weight_mb, ram_cap_mb, self.storage.storage_type, storage_bw_mb_s
                    ));
                }
                if analytic_optimistic_tps_bound < target_tps {
                    candidate_bottlenecks.push(format!(
                        "Optimistic roofline {:.2} tok/s < target {:.2} tok/s",
                        analytic_optimistic_tps_bound, target_tps
                    ));
                }
                if !context_met {
                    candidate_bottlenecks.push(format!(
                        "Tier default context ({}) scaled up to min_context_tokens ({})",
                        profile.context_tokens, min_context_tokens
                    ));
                }

                let feasible = fits_ram_budget && analytic_optimistic_tps_bound >= target_tps;
                let mut score = (analytic_optimistic_tps_bound / target_tps).min(2.0) * 50.0;
                if fits_ram_budget {
                    score += 30.0;
                }
                if full_model_fits_ram {
                    score += 10.0;
                }
                if req.preferred_mode == Some(mode) {
                    score += 10.0;
                }
                if mode == ModelExecutionMode::MambaHybrid && min_context_tokens >= 16_384 {
                    score += 6.0;
                }

                candidates.push(DeviceTuneCandidate {
                    mode,
                    tier,
                    feasible,
                    fits_ram_budget,
                    full_model_fits_ram,
                    context_tokens: profile.context_tokens,
                    estimated_peak_ram_mb: (required_resident_mb * 10.0).round() / 10.0,
                    full_model_weight_mb: (full_model_weight_mb * 10.0).round() / 10.0,
                    analytic_optimistic_tps_bound,
                    limiting_factor: if !fits_ram_budget {
                        "ram_capacity".to_string()
                    } else if !full_model_fits_ram {
                        "storage_streaming_bandwidth".to_string()
                    } else if analytic_optimistic_tps_bound < target_tps {
                        "memory_bandwidth".to_string()
                    } else {
                        "within_roofline".to_string()
                    },
                    score: (score * 10.0).round() / 10.0,
                    bottlenecks: candidate_bottlenecks,
                    profile,
                });
            }
        }

        candidates.sort_by(|a, b| {
            b.feasible
                .cmp(&a.feasible)
                .then_with(|| {
                    b.score
                        .partial_cmp(&a.score)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .then_with(|| {
                    b.analytic_optimistic_tps_bound
                        .partial_cmp(&a.analytic_optimistic_tps_bound)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
        });

        let best = candidates.first().cloned();
        let any_feasible = candidates.iter().any(|c| c.feasible);
        let verdict = if any_feasible {
            TuneVerdict::Feasible
        } else {
            TuneVerdict::NotFeasibleOnThisProfile
        };

        let mut bottlenecks = Vec::new();
        if !any_feasible {
            let best_tps = best
                .as_ref()
                .map(|c| c.analytic_optimistic_tps_bound)
                .unwrap_or(0.0);
            let min_full_mb = candidates
                .iter()
                .map(|c| c.full_model_weight_mb)
                .fold(f64::INFINITY, f64::min);
            bottlenecks.push(format!(
                "NOT_FEASIBLE_ON_THIS_PROFILE: {:.1}B @ {:.1} tok/s exceeds single-host limits (best analytic bound: {:.2} tok/s; min packed weights: {:.0} MiB vs {} MiB budget).",
                model_size_b, target_tps, best_tps, min_full_mb, ram_cap_mb
            ));
            if min_full_mb > ram_cap_mb as f64 {
                let est_hosts = (min_full_mb / (ram_cap_mb.max(512) as f64)).ceil() as usize;
                bottlenecks.push(format!(
                    "Single-host storage streaming ({:?} ~{:.0} MB/s) bottlenecks full passes; consider ~{} swarm nodes or a smaller model.",
                    self.storage.storage_type, storage_bw_mb_s, est_hosts.max(2)
                ));
            }
        }

        DeviceTunePlan {
            verdict,
            feasible: any_feasible,
            model_size_b,
            target_tps,
            min_context_tokens,
            is_theoretical_roofline: true,
            measurement_disclaimer:
                "Analytic hardware memory/storage roofline upper bound only — run local benchmark calibration to measure actual tok/s."
                    .to_string(),
            recommended: best,
            bottlenecks,
            candidates,
            dram_bandwidth_mb_s: dram_bw_mb_s.round() as u64,
            dram_bandwidth_source: if measured_bw.is_some() { "measured" } else { "assumed" }
                .to_string(),
        }
    }
}

/// Request parameters for N9/M9 analytic device tuning & feasibility evaluation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceTuneRequest {
    pub model_size_b: f64,
    pub target_tps: f64,
    #[serde(default = "default_min_context_tokens")]
    pub min_context_tokens: usize,
    #[serde(default)]
    pub preferred_mode: Option<ModelExecutionMode>,
    #[serde(default)]
    pub max_ram_budget_mb: Option<u64>,
}

fn default_min_context_tokens() -> usize {
    4096
}

/// Honest feasibility verdict returned by [`HardwareProfile::evaluate_device_tune`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TuneVerdict {
    #[serde(rename = "FEASIBLE")]
    Feasible,
    #[serde(rename = "NOT_FEASIBLE_ON_THIS_PROFILE")]
    NotFeasibleOnThisProfile,
}

/// Candidate execution profile scored against hardware roofline constraints.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceTuneCandidate {
    pub mode: ModelExecutionMode,
    pub tier: QualityTier,
    pub feasible: bool,
    pub fits_ram_budget: bool,
    pub full_model_fits_ram: bool,
    pub context_tokens: usize,
    pub estimated_peak_ram_mb: f64,
    pub full_model_weight_mb: f64,
    pub analytic_optimistic_tps_bound: f64,
    pub limiting_factor: String,
    pub score: f64,
    pub bottlenecks: Vec<String>,
    pub profile: AutoConfiguredProfile,
}

/// Complete N9/M9 roofline evaluation plan across all modes and tiers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceTunePlan {
    pub verdict: TuneVerdict,
    pub feasible: bool,
    pub model_size_b: f64,
    pub target_tps: f64,
    pub min_context_tokens: usize,
    pub is_theoretical_roofline: bool,
    pub measurement_disclaimer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended: Option<DeviceTuneCandidate>,
    pub bottlenecks: Vec<String>,
    pub candidates: Vec<DeviceTuneCandidate>,
    /// DRAM read bandwidth the roofline used, MB/s (RTM-1).
    #[serde(default)]
    pub dram_bandwidth_mb_s: u64,
    /// `"measured"` (from [`HardwareProfile::mem_bandwidth`]) or `"assumed"` (formula guess).
    #[serde(default)]
    pub dram_bandwidth_source: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_ollama::{
        ArchitectureConfig, ConversionReport, LayerDescriptor, ModelArchitectureKind,
        NexusSourceInfo, NexusTensorDtype, NexusTensorEntry, NexusTokenizer,
    };
    use std::collections::BTreeMap;

    fn mock_manifest_for_tiering(num_layers: usize, layer_bytes: u64, moe: bool) -> NexusManifest {
        let mut layers = Vec::new();
        let mut tensors = Vec::new();
        let mut offset = 0u64;

        tensors.push(NexusTensorEntry {
            name: "token_embd.weight".into(),
            shape: vec![128, 64],
            dtype: NexusTensorDtype::F16,
            byte_offset: offset,
            byte_len: 1024 * 1024, // 1 MiB
            group_size: None,
            scales_byte_len: None,
        });
        offset += 1024 * 1024;

        for i in 0..num_layers {
            let mut map = BTreeMap::new();
            if moe {
                let attn_name = format!("layers.{i}.attn.q_proj.weight");
                let attn_bytes = layer_bytes / 5;
                map.insert("q_proj".into(), attn_name.clone());
                tensors.push(NexusTensorEntry {
                    name: attn_name,
                    shape: vec![64, 64],
                    dtype: NexusTensorDtype::Ternary2BitGrouped,
                    byte_offset: offset,
                    byte_len: attn_bytes,
                    group_size: Some(32),
                    scales_byte_len: Some(512),
                });
                offset += attn_bytes;

                let per_exp = (layer_bytes - attn_bytes) / 4;
                for e in 0..4 {
                    let ename = format!("layers.{i}.moe.experts.{e}.gate_proj.weight");
                    map.insert(format!("expert.{e}.gate_proj"), ename.clone());
                    tensors.push(NexusTensorEntry {
                        name: ename,
                        shape: vec![64, 64],
                        dtype: NexusTensorDtype::Ternary2BitGrouped,
                        byte_offset: offset,
                        byte_len: per_exp,
                        group_size: Some(32),
                        scales_byte_len: Some(512),
                    });
                    offset += per_exp;
                }
                layers.push(LayerDescriptor {
                    index: i,
                    kind: LayerKind::AttentionMoe,
                    tensors: map,
                    num_experts: Some(4),
                    top_k: Some(1),
                    ssm_d_inner: None,
                    ssm_d_conv: None,
                    ssm_d_state: None,
                    ssm_dt_rank: None,
                });
            } else {
                let qname = format!("layers.{i}.attn.q_proj.weight");
                map.insert("q_proj".into(), qname.clone());
                tensors.push(NexusTensorEntry {
                    name: qname,
                    shape: vec![64, 64],
                    dtype: NexusTensorDtype::Ternary2BitGrouped,
                    byte_offset: offset,
                    byte_len: layer_bytes,
                    group_size: Some(32),
                    scales_byte_len: Some(512),
                });
                offset += layer_bytes;
                layers.push(LayerDescriptor {
                    index: i,
                    kind: LayerKind::AttentionMlp,
                    tensors: map,
                    num_experts: None,
                    top_k: None,
                    ssm_d_inner: None,
                    ssm_d_conv: None,
                    ssm_d_state: None,
                    ssm_dt_rank: None,
                });
            }
        }

        NexusManifest {
            format_version: 1,
            source: NexusSourceInfo {
                format: "safetensors".into(),
                origin: "test".into(),
                digest: None,
                quant_policy: "ternary-hybrid".into(),
            },
            architecture: ArchitectureConfig {
                kind: if moe {
                    ModelArchitectureKind::SparseMoe
                } else {
                    ModelArchitectureKind::DenseTransformer
                },
                family: "test".into(),
                vocab_size: 128,
                hidden_size: 64,
                num_layers,
                num_attention_heads: 4,
                num_kv_heads: 2,
                head_dim: 16,
                intermediate_size: 128,
                max_seq_len: 512,
                rms_norm_eps: 1e-5,
                rope_theta: 10_000.0,
                rope_interleaved: false,
                tie_word_embeddings: true,
                num_experts: if moe { Some(4) } else { None },
                num_experts_per_tok: if moe { Some(1) } else { None },
                ssm_d_inner: None,
                ssm_d_conv: None,
                ssm_d_state: None,
                ssm_dt_rank: None,
                variant: Default::default(),
            },
            layers,
            tokenizer: NexusTokenizer::default(),
            tensors,
            hardware_profiles: Vec::new(),
            payload_sha256: None,
            retrieval: None,
            conversion_report: ConversionReport {
                policy: "ternary-hybrid".into(),
                total_source_bytes: offset,
                total_target_bytes: offset,
                compression_ratio: 1.0,
                mean_cosine_similarity: 1.0,
                mean_mse: 0.0,
                ternary_tensor_count: num_layers,
                preserved_tensor_count: 1,
                layers: Vec::new(),
            },
        }
    }

    #[test]
    fn test_hardware_probe_returns_valid_host_telemetry() {
        let profile = HardwareProfile::probe();
        assert!(profile.cpu_logical_cores >= 1);
        assert!(profile.total_ram_bytes > 0);
        assert!(profile.available_ram_bytes > 0);
        assert_eq!(profile.storage.os_page_bytes, 4096);
        assert!(matches!(
            profile.active_simd.as_str(),
            "avx2" | "neon" | "scalar"
        ));
    }

    #[test]
    fn test_auto_configure_low_ultra_all_modes_scales_with_storage_gpu_cpu_ram() {
        let mut constrained = HardwareProfile::probe();
        constrained.cpu_logical_cores = 4;
        constrained.total_ram_bytes = 6 * 1024 * 1024 * 1024;
        constrained.available_ram_bytes = 4 * 1024 * 1024 * 1024;
        constrained.wgpu_available = false;
        constrained.storage.storage_type = StorageKind::Hdd;

        let mut workstation = constrained.clone();
        workstation.cpu_logical_cores = 16;
        workstation.total_ram_bytes = 64 * 1024 * 1024 * 1024;
        workstation.available_ram_bytes = 48 * 1024 * 1024 * 1024;
        workstation.wgpu_available = true;
        workstation.wgpu_adapter_name = Some("Discrete Test GPU".into());
        workstation.storage.storage_type = StorageKind::Nvme;

        let matrix_work = workstation.auto_configure_matrix(None);
        assert_eq!(matrix_work.len(), 16, "4 model modes x 4 Low-Ultra tiers");

        let c_low = constrained.auto_configure(
            ModelExecutionMode::FourthMode,
            QualityTier::Low,
            Some(600.0),
        );
        let c_ultra = constrained.auto_configure(
            ModelExecutionMode::FourthMode,
            QualityTier::Ultra,
            Some(600.0),
        );
        assert!(c_ultra.ram_budget_mb > c_low.ram_budget_mb);
        assert!(c_ultra.context_tokens > c_low.context_tokens);
        assert!(
            c_low.mmap_lookahead_horizon_k <= 2,
            "HDD restricts random lookahead"
        );
        assert_eq!(c_low.gpu_offload_pct, 0);

        let w_ultra =
            workstation.auto_configure(ModelExecutionMode::NativeNexus, QualityTier::Ultra, None);
        assert_eq!(w_ultra.compute_backend, "wgpu");
        assert_eq!(w_ultra.gpu_offload_pct, 100);
        assert_eq!(
            w_ultra.mmap_lookahead_horizon_k, 8,
            "NVMe unlocks deep lookahead"
        );
        assert!(w_ultra.rationale.iter().any(|r| r.contains("Nvme")));
    }

    #[test]
    fn test_tier_planner_demotes_layers_under_constrained_ram_budget() {
        let mut profile = HardwareProfile::probe();
        profile.wgpu_available = false;

        // 4 layers x 4 MiB = 16 MiB layers + 1 MiB shared = 17 MiB total.
        let manifest = mock_manifest_for_tiering(4, 4 * 1024 * 1024, false);

        // Generous budget: all 4 layers pinned.
        let generous = TierPlanner::plan(&profile, Some(64), &manifest);
        assert_eq!(generous.pinned_layers, 4);
        assert_eq!(generous.streamed_layers, 0);

        // Constrained budget (9 MiB: 1 MiB shared + 8 MiB -> 2 layers pinned, 2 streamed).
        let tight = TierPlanner::plan(&profile, Some(9), &manifest);
        assert_eq!(tight.pinned_layers, 2);
        assert_eq!(tight.streamed_layers, 2);
        assert_eq!(tight.assignments[0].residency, LayerResidency::PinnedRam);
        assert_eq!(tight.assignments[1].residency, LayerResidency::PinnedRam);
        assert_eq!(tight.assignments[2].residency, LayerResidency::StreamedMmap);
        assert_eq!(tight.assignments[3].residency, LayerResidency::StreamedMmap);

        // Zero budget: all layers streamed via mmap.
        let zero = TierPlanner::plan(&profile, Some(0), &manifest);
        assert_eq!(zero.pinned_layers, 0);
        assert_eq!(zero.streamed_layers, 4);
    }

    // PRC-46 (2026-12-21): the residency budget evicts/admits on
    // `estimated_ram_footprint_bytes`. Mmap'd (`StreamedMmap`) weight pages are resident in
    // host RAM while the model runs, so the estimate must count them, not only the pinned
    // private copy. This regression-locks the fix for the owner's PC finding where a mostly
    // streamed small model reported ~10x below its real working set and nothing was evicted.
    #[test]
    fn test_footprint_counts_streamed_mmap_weights_not_only_pinned() {
        let mut profile = HardwareProfile::probe();
        profile.wgpu_available = false; // no GPU: every weight byte is host-resident.

        // 4 layers x 4 MiB + 1 MiB shared = 17 MiB on disk.
        let manifest = mock_manifest_for_tiering(4, 4 * 1024 * 1024, false);
        let layer_weight_bytes: u64 = 4 * 4 * 1024 * 1024;

        // Zero budget: all 4 layers stream via mmap, yet their pages are resident.
        let streamed = TierPlanner::plan(&profile, Some(0), &manifest);
        assert_eq!(streamed.streamed_layers, 4);
        assert_eq!(streamed.pinned_layers, 0);
        // The estimate must include the streamed weight bytes — it must be at least the full
        // host-resident weight set (disk footprint, since nothing is on the GPU). The old
        // `pinned_bytes + stream_overhead` form collapsed to roughly one layer (~4 MiB) here.
        assert!(
            streamed.estimated_ram_footprint_bytes >= streamed.disk_footprint_bytes,
            "streamed footprint {} must count all resident weights (disk {})",
            streamed.estimated_ram_footprint_bytes,
            streamed.disk_footprint_bytes
        );
        assert!(
            streamed.estimated_ram_footprint_bytes > layer_weight_bytes,
            "streamed footprint {} must exceed the layer weight bytes {}",
            streamed.estimated_ram_footprint_bytes,
            layer_weight_bytes
        );

        // Generous budget: all pinned. The host-resident set is the same, so the footprint is
        // still ~the disk footprint (pinned weights were already counted before the fix).
        let pinned = TierPlanner::plan(&profile, Some(64), &manifest);
        assert_eq!(pinned.pinned_layers, 4);
        assert!(pinned.estimated_ram_footprint_bytes >= layer_weight_bytes);

        // PRC-46b: a host that HAS a GPU (`wgpu_available = true`) but executes on CPU — the
        // real-world case the owner's PC hit — advisorily marks layers `GpuCompute`, yet those
        // weights stay in host RAM (the GpuCompute tier is gated/transient, never a storage
        // relocation; see the loop comment). So the footprint must STILL count the full on-disk
        // weight set, exactly as the no-GPU case does. The pre-PRC-46b code subtracted the
        // advisory GPU bytes and under-counted here, defeating the residency budget.
        let mut gpu_profile = HardwareProfile::probe();
        gpu_profile.wgpu_available = true;
        let gpu = TierPlanner::plan(&gpu_profile, Some(64), &manifest);
        // Force the advisory GPU-placement path to be exercised: with a GPU present and a
        // non-zero budget, at least one layer must be marked GpuCompute, else this assertion
        // would pass vacuously.
        assert!(
            gpu.gpu_layers > 0,
            "expected advisory GPU layers with wgpu_available=true (got {})",
            gpu.gpu_layers
        );
        // Footprint is unchanged by advisory GPU assignment: the full host-resident weight set.
        assert!(
            gpu.estimated_ram_footprint_bytes >= gpu.disk_footprint_bytes,
            "advisory GPU layers must NOT reduce the host footprint: footprint {} < disk {} \
             (gpu_layers={})",
            gpu.estimated_ram_footprint_bytes,
            gpu.disk_footprint_bytes,
            gpu.gpu_layers
        );
        // And it matches the CPU-only plan for the same model/budget (GPU presence is irrelevant
        // to the resident footprint).
        assert_eq!(
            gpu.estimated_ram_footprint_bytes, pinned.estimated_ram_footprint_bytes,
            "GPU-present footprint {} must equal the CPU-only footprint {}",
            gpu.estimated_ram_footprint_bytes, pinned.estimated_ram_footprint_bytes
        );
    }

    // PRC-46d (2026-12-21): the resident estimate must include the per-model private working set
    // (KV baseline, activation/compute scratch, allocator + process share) that sits above the
    // mmap'd weights. Without it two models that each individually fit a budget both stayed
    // admitted while the combined RSS ran ~105 MiB over (PC pass, 1500 MB case). A 160 MiB floor
    // for small models, disk/5 for large ones; conservative (over-count) for an anti-OOM budget.
    #[test]
    fn test_footprint_includes_private_working_set_allowance() {
        let mut profile = HardwareProfile::probe();
        profile.wgpu_available = false;

        // Small model (4 x 4 MiB + 1 MiB shared = 17 MiB): disk/5 is far below the 160 MiB floor,
        // so the floor applies. A generous budget pins every layer (no streamed scratch), so the
        // footprint is exactly disk + floor.
        let small = mock_manifest_for_tiering(4, 4 * 1024 * 1024, false);
        let plan_small = TierPlanner::plan(&profile, Some(64), &small);
        assert_eq!(
            plan_small.streamed_layers, 0,
            "expected an all-pinned small plan"
        );
        assert_eq!(
            plan_small.estimated_ram_footprint_bytes,
            plan_small.disk_footprint_bytes + MODEL_PRIVATE_WORKING_SET_FLOOR_BYTES,
            "small-model footprint must be disk + the {} MiB private floor",
            MODEL_PRIVATE_WORKING_SET_FLOOR_BYTES >> 20
        );

        // Large model (4 x 250 MiB + 1 MiB = ~1001 MiB): disk/5 (~200 MiB) exceeds the floor, so
        // the fraction applies. The allowance is based on disk size alone, so the estimate must be
        // at least disk + disk/5 whether the layers end up pinned or streamed.
        let big = mock_manifest_for_tiering(4, 250 * 1024 * 1024, false);
        let plan_big = TierPlanner::plan(&profile, Some(4096), &big);
        let expect_private = MODEL_PRIVATE_WORKING_SET_FLOOR_BYTES
            .max(plan_big.disk_footprint_bytes / MODEL_PRIVATE_WORKING_SET_DIVISOR);
        assert!(
            expect_private > MODEL_PRIVATE_WORKING_SET_FLOOR_BYTES,
            "the large mock should exercise the disk-fraction path, not the floor"
        );
        assert!(
            plan_big.estimated_ram_footprint_bytes
                >= plan_big.disk_footprint_bytes + expect_private,
            "large-model footprint {} must be at least disk {} + private {}",
            plan_big.estimated_ram_footprint_bytes,
            plan_big.disk_footprint_bytes,
            expect_private
        );
    }

    #[test]
    fn test_tier_planner_computes_sparse_moe_active_ratio() {
        let mut profile = HardwareProfile::probe();
        profile.wgpu_available = false;

        let manifest = mock_manifest_for_tiering(2, 5 * 1024 * 1024, true);
        let plan = TierPlanner::plan(&profile, Some(64), &manifest);
        assert!(
            plan.active_param_ratio < 0.7,
            "Sparse MoE (1/4 active) should have active_param_ratio < 0.7, got {}",
            plan.active_param_ratio
        );
        assert!(plan.recommended_sparsity_ratio > 0.3);
    }

    #[test]
    fn tune_for_device_rejects_impossible_600b_at_100_tps_honestly() {
        let host = HardwareProfile {
            cpu_logical_cores: 8,
            arch: "x86_64".to_string(),
            os: "linux".to_string(),
            active_simd: "avx2".to_string(),
            has_avx2: true,
            has_neon: false,
            total_ram_bytes: 16 * 1024 * 1024 * 1024,
            available_ram_bytes: 12 * 1024 * 1024 * 1024,
            wgpu_available: false,
            wgpu_adapter_name: None,
            wgpu_backend: None,
            wgpu_device_type: None,
            storage: StorageProfile {
                mount_point: "/".to_string(),
                total_bytes: 512 * 1024 * 1024 * 1024,
                available_bytes: 256 * 1024 * 1024 * 1024,
                storage_type: StorageKind::Nvme,
                rotational: Some(false),
                estimated_read_mb_s: 3_500,
                os_page_bytes: 4096,
            },
            cpu_topology: None,
            mem_bandwidth: None,
        };
        let plan = host.evaluate_device_tune(&DeviceTuneRequest {
            model_size_b: 600.0,
            target_tps: 100.0,
            min_context_tokens: 4096,
            preferred_mode: None,
            max_ram_budget_mb: None,
        });
        assert_eq!(plan.verdict, TuneVerdict::NotFeasibleOnThisProfile);
        assert!(!plan.feasible);
        assert!(plan.is_theoretical_roofline);
        assert!(!plan.bottlenecks.is_empty());
        assert_eq!(plan.candidates.len(), 16);
        assert!(plan.candidates.iter().all(|c| !c.feasible));
    }

    #[test]
    fn tune_uses_measured_bandwidth_when_present() {
        let mut host = HardwareProfile::probe();
        host.mem_bandwidth = None;
        let req = DeviceTuneRequest {
            model_size_b: 1.0,
            target_tps: 15.0,
            min_context_tokens: 4096,
            preferred_mode: None,
            max_ram_budget_mb: None,
        };
        assert_eq!(
            host.evaluate_device_tune(&req).dram_bandwidth_source,
            "assumed"
        );
        host.mem_bandwidth = Some(crate::mem_bandwidth::MemBandwidth {
            peak_mb_s: 12_345,
            knee_threads: 2,
            by_threads: vec![(1, 8_000), (2, 12_345)],
            buffer_mib: 64,
        });
        let plan = host.evaluate_device_tune(&req);
        assert_eq!(plan.dram_bandwidth_source, "measured");
        assert_eq!(plan.dram_bandwidth_mb_s, 12_345);
    }

    #[test]
    fn tune_for_device_finds_feasible_candidate_for_1b_model() {
        let host = HardwareProfile {
            cpu_logical_cores: 8,
            arch: "x86_64".to_string(),
            os: "linux".to_string(),
            active_simd: "avx2".to_string(),
            has_avx2: true,
            has_neon: false,
            total_ram_bytes: 16 * 1024 * 1024 * 1024,
            available_ram_bytes: 12 * 1024 * 1024 * 1024,
            wgpu_available: false,
            wgpu_adapter_name: None,
            wgpu_backend: None,
            wgpu_device_type: None,
            storage: StorageProfile {
                mount_point: "/".to_string(),
                total_bytes: 512 * 1024 * 1024 * 1024,
                available_bytes: 256 * 1024 * 1024 * 1024,
                storage_type: StorageKind::Nvme,
                rotational: Some(false),
                estimated_read_mb_s: 3_500,
                os_page_bytes: 4096,
            },
            cpu_topology: None,
            mem_bandwidth: None,
        };
        let plan = host.evaluate_device_tune(&DeviceTuneRequest {
            model_size_b: 1.0,
            target_tps: 15.0,
            min_context_tokens: 4096,
            preferred_mode: Some(ModelExecutionMode::NativeNexus),
            max_ram_budget_mb: None,
        });
        assert_eq!(plan.verdict, TuneVerdict::Feasible);
        assert!(plan.feasible);
        let rec = plan
            .recommended
            .as_ref()
            .expect("should recommend candidate");
        assert!(rec.feasible);
        assert!(rec.analytic_optimistic_tps_bound >= 15.0);
    }

    #[test]
    fn tier_plan_includes_mdc9_placement_plan_cpu_only() {
        // MDC-9 wiring: TierPlanner emits an N-device placement plan alongside the
        // legacy residency map. No device is created; planning is pure.
        let mut profile = HardwareProfile::probe();
        profile.wgpu_available = false;
        profile.wgpu_adapter_name = None;
        let manifest = mock_manifest_for_tiering(4, 4 * 1024 * 1024, false);
        let plan = TierPlanner::plan(&profile, Some(64), &manifest);
        let placement = plan.placement.as_ref().expect("placement plan present");
        assert_eq!(
            placement.strategy,
            crate::placement::PlacementStrategy::CpuOnly
        );
        assert_eq!(placement.assignments.len(), 4);
        assert!(placement.assignments.iter().all(|a| a.device_id == "cpu"));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn tier_plan_gives_no_layers_to_a_gpu_that_may_draw_the_screen() {
        // A reported WGPU adapter may be the one that draws the screen (nothing tells), so the
        // plan names it as refused and keeps every layer on the CPU. No device is created.
        let mut profile = HardwareProfile::probe();
        profile.wgpu_available = true;
        profile.wgpu_adapter_name = Some("AMD Radeon RX 7900 XT".to_string());
        // Small model: 4 layers * 1 MiB fits the 512 MiB default GPU budget.
        let manifest = mock_manifest_for_tiering(4, 1024 * 1024, false);
        let plan = TierPlanner::plan(&profile, Some(64), &manifest);
        let placement = plan.placement.as_ref().expect("placement plan present");
        assert_eq!(
            placement.strategy,
            crate::placement::PlacementStrategy::CpuOnly
        );
        assert_eq!(placement.assignments.len(), 4);
        assert!(placement.assignments.iter().all(|a| a.device_id == "cpu"));
        assert!(placement
            .refused
            .iter()
            .any(|(id, _)| id.starts_with("wgpu:")));
    }

    #[test]
    fn mdc9_enumerated_device_budget_marks_software_ineligible() {
        // MDC-SR-4 guard (pure planner contract): a device explicitly marked ineligible
        // (as the wgpu bridge does for non-hardware adapters via gpu_safety::is_hardware)
        // must never receive GPU-resident layers. This pins the bridge's eligibility rule
        // without constructing wgpu::AdapterInfo (its fields vary across wgpu versions).
        let model = crate::placement::ModelShape {
            layers: (0..4)
                .map(|i| crate::placement::LayerShape {
                    index: i,
                    kind: "attention_mlp".to_string(),
                    bytes: 256 * 1024 * 1024,
                    active_bytes_per_token: 256 * 1024 * 1024,
                })
                .collect(),
            shared_bytes: 0,
        };
        let devices = vec![
            crate::placement::DeviceBudget::cpu(8 * 1024 * 1024 * 1024),
            crate::placement::DeviceBudget {
                id: "wgpu:0:llvmpipe".to_string(),
                label: "llvmpipe".to_string(),
                backend: "wgpu".to_string(),
                memory_bytes: crate::placement::DEFAULT_GPU_BUDGET_BYTES,
                throughput_score: 1.0,
                is_display: false,
                eligible: false, // software rasterizer / not hardware-eligible
                is_cpu: false,
            },
        ];
        let plan = crate::placement::plan_placement(&devices, &model, 8 * 1024 * 1024 * 1024);
        assert!(plan.assignments.iter().all(|a| a.device_id == "cpu"));
        assert!(plan.refused.iter().any(|(id, _)| id.contains("llvmpipe")));
    }
}

#[cfg(test)]
mod ram_probe_tests {
    use super::*;

    #[test]
    fn macos_memsize_and_vm_stat_parse() {
        assert_eq!(parse_macos_memsize("103079215104\n"), Some(103_079_215_104));
        assert_eq!(parse_macos_memsize("garbage"), None);
        assert_eq!(parse_macos_memsize("0"), None);
        let vm = "Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages free:                               100.\nPages active:                             999.\nPages inactive:                            50.\nPages speculative:                         10.\n";
        assert_eq!(parse_macos_vm_stat(vm), Some(160 * 16384));
        assert_eq!(parse_macos_vm_stat("nonsense"), None);
    }

    #[test]
    fn probe_reports_a_real_machine_not_the_fallback_on_this_platform() {
        let (total, avail) = probe_system_ram();
        assert!(total > 0 && avail <= total);
        // Linux CI has /proc/meminfo; Windows and macOS use their own probes. Either way this must not be the
        // 4 GiB placeholder unless the machine really has exactly that.
        if cfg!(any(target_os = "linux", windows, target_os = "macos")) {
            assert!(total != FALLBACK_TOTAL_RAM_BYTES || avail != FALLBACK_AVAILABLE_RAM_BYTES);
        }
    }
}
