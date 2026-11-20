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
use std::sync::OnceLock;

/// Fallback total RAM (4 GiB) if host memory cannot be queried on non-Linux targets.
const FALLBACK_TOTAL_RAM_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Fallback available RAM (2 GiB) if host memory cannot be queried on non-Linux targets.
const FALLBACK_AVAILABLE_RAM_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Minimum bounded page-cache streaming working buffer (16 MiB).
const MIN_STREAM_BUFFER_BYTES: u64 = 16 * 1024 * 1024;

static CACHED_HARDWARE_PROFILE: OnceLock<HardwareProfile> = OnceLock::new();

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
}

impl HardwareProfile {
    /// Probes the current host machine for CPU cores, SIMD ISA, RAM, and WGPU GPU status.
    ///
    /// # Security
    /// Read-only inspection with safe fallbacks; WGPU probing is isolated via
    /// `catch_unwind` so headless environments without Vulkan/Metal drivers never panic (`CWE-755`).
    pub fn probe() -> Self {
        let cpu_logical_cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        let (total_ram_bytes, available_ram_bytes) = probe_system_ram();
        let (wgpu_available, wgpu_adapter_name, wgpu_backend, wgpu_device_type) =
            probe_wgpu_adapter();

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
        }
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
        let mut pinned_bytes = shared_bytes.min(ram_budget_bytes);
        let mut max_streamed_layer = 0u64;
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
            }
            .to_string();

            let residency = if profile.wgpu_available
                && total_layer_bytes > 0
                && total_layer_bytes <= remaining_gpu
            {
                remaining_gpu = remaining_gpu.saturating_sub(total_layer_bytes);
                gpu_layers += 1;
                LayerResidency::GpuCompute
            } else if total_layer_bytes <= remaining_ram
                && total_layer_bytes > 0
                && ram_budget_bytes > 0
            {
                remaining_ram = remaining_ram.saturating_sub(total_layer_bytes);
                pinned_bytes = pinned_bytes.saturating_add(total_layer_bytes);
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
        let estimated_ram_footprint_bytes = pinned_bytes.saturating_add(stream_overhead);
        let recommended_sparsity_ratio = (1.0 - active_param_ratio).clamp(0.0, 0.99);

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
        }
    }
}

/// Parses Linux `/proc/meminfo` for `(total_ram_bytes, available_ram_bytes)` with
/// safe cross-platform fallback.
fn probe_system_ram() -> (u64, u64) {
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
            return (t_kb.saturating_mul(1024), a_kb.saturating_mul(1024));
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
        let instance = wgpu::Instance::default();
        let adapter = pollster::block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
            power_preference: wgpu::PowerPreference::HighPerformance,
            compatible_surface: None,
            force_fallback_adapter: false,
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
        Ok(Some((is_hw_gpu, name, backend, dev_type))) => {
            (is_hw_gpu, Some(name), Some(backend), Some(dev_type))
        }
        _ => (false, None, None, None),
    }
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
            },
            layers,
            tokenizer: NexusTokenizer::default(),
            tensors,
            hardware_profiles: Vec::new(),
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
        assert!(matches!(
            profile.active_simd.as_str(),
            "avx2" | "neon" | "scalar"
        ));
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
}
