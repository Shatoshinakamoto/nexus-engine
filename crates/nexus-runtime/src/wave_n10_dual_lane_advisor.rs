// =============================================================================
// File: crates/nexus-runtime/src/wave_n10_dual_lane_advisor.rs
// Purpose: Wave N10 Dual-Lane Runtime, Hardware/Model/KV Advisor, `LastKV`
//          opt-in penalty accounting, and Compression Retention Gate:
//            - `NXH-W9-01`: Dual-Lane Support ("Why Not Both"):
//              `FastSingleChat` + `SharedPrefixMultiAgentSwarm` (`4..=64`
//              lightweight `3B-8B` agents reusing `shared_prefix_gqa`),
//              `LlamaBloodCompanionSpec` (`default_enabled: false`, `>= 0.0.30`
//              rejecting `<= 0.0.28` due to 15 GHSAs, loopback auth + .NET seal
//              check), and honest crossover estimator across `1/8/16/64`.
//            - `NXH-W9-02`: Hardware/Model/KV Advisor across `<8 GB`, `8 GB`,
//              `16 GB`, `24 GB`, `48+ GB` x 7 workloads with `FLM-05` `1 GiB`
//              free OS RAM floor, honest 4-bucket KV accounting, and safety
//              warnings (Gemma 4 `Q8_0` drift, non-QAT `Q4_0` `0/10` needles,
//              Agnes 3.1 Flash GGUF-preferred over Python plugin `CWE-94`,
//              `KVBits` hard quarantine `MIT + No-Claude`).
//            - `NXH-W9-03`: Opt-in `LastKV` mode (`default_enabled: false`)
//              exposing exact `(1.81, 2.50)` prefill penalty multiplier range,
//              4-bucket KV savings estimate, and `suite_d_kl` vision replay note.
//            - `NXH-W9-05`: Compression Retention Gate rejecting savings-only
//              claims and flagging `pass@1` drops exceeding threshold.
// Security controls (CWE-20, CWE-94, CWE-190, CWE-400; CCR-1/CCR-5/FLM-05).
// Dependencies: `crate::shared_prefix_gqa`, `serde`, `thiserror`.
// =============================================================================

//! Wave N10 Dual-Lane runtime, Hardware/Model/KV advisor, `LastKV` opt-in & retention gate.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::shared_prefix_gqa::{gqa_group_scores, hydragen_lse_merge};

/// Minimum free OS RAM floor in MiB (`FLM-05`).
pub const FLM05_FREE_OS_RAM_FLOOR_MIB: u64 = 1_024;
/// Minimum free OS RAM floor in bytes (`FLM-05`).
pub const FLM05_FREE_OS_RAM_FLOOR_BYTES: u64 = FLM05_FREE_OS_RAM_FLOOR_MIB * 1_024 * 1_024;
/// Hard minimum version for opt-in `Llama-Blood` companion (`15` GHSAs affect `<= 0.0.28`).
pub const BLOOD_VERSION_MIN: &str = "0.0.30";
/// Minimum supported swarm agent count in `SharedPrefixMultiAgentSwarm` lane.
pub const SWARM_MIN_AGENTS: usize = 4;
/// Maximum supported swarm agent count in `SharedPrefixMultiAgentSwarm` lane (`CWE-400`).
pub const SWARM_MAX_AGENTS: usize = 64;
/// Minimum lightweight agent parameter count (in billions) for shared-prefix swarm.
pub const SWARM_MIN_MODEL_SIZE_B: u8 = 3;
/// Maximum lightweight agent parameter count (in billions) for shared-prefix swarm.
pub const SWARM_MAX_MODEL_SIZE_B: u8 = 8;
/// Exact measured `LastKV` prefill penalty multiplier range `(min_x, max_x)` (`NXH-W9-03`).
pub const LAST_KV_PREFILL_PENALTY_RANGE: (f64, f64) = (1.81, 2.50);
/// Upper bound for basis-point metrics (`100.00%`).
pub const MAX_BPS: u32 = 10_000;
/// Maximum context tokens accepted by validation (`CWE-400`).
pub const MAX_PLAN_CONTEXT_TOKENS: usize = 1_048_576;

pub const WARN_GEMMA4_Q8_DRIFT: &str =
    "Gemma 4 Q8_0 exhibits quantization drift; verify outputs or prefer BF16/F16/QAT checks.";
pub const WARN_NON_QAT_Q4_0_NEEDLES: &str =
    "Non-QAT Q4_0 scored 0/10 on needle recall; never use for long_ctx_rag_100k_1m or factual_qa.";
pub const WARN_AGNES_FLASH_PLUGIN: &str =
    "Agnes 3.1 Flash carries factual hallucination risk; prefer verified GGUF over custom Python plugin (CWE-94).";
pub const WARN_KVBITS_QUARANTINED: &str =
    "KVBits is hard-quarantined (MIT + No-Claude license; zero code vendored or linked).";
pub const WARN_FLM05_FLOOR_BREACH: &str =
    "FLM-05 breach: available OS RAM is below the 1 GiB free floor; pause or pick a smaller tier.";
pub const NOTE_LAST_KV_SUITE_D_KL: &str =
    "suite_d_kl vision replay drift check required before enabling LastKV on multimodal sessions.";
pub const NOTE_CROSSOVER_ESTIMATE_ONLY: &str =
    "Analytical token-read estimate only; measure cold and warm latency separately on target hardware.";

/// Errors returned by Wave N10 dual-lane, advisor, and retention validators.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WaveN10Error {
    #[error("{0}")]
    Rejected(&'static str),
    #[error("shared-prefix GQA error: {0}")]
    Attention(String),
}

/// Execution lane selection (`NXH-W9-01`, "Why Not Both").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaneMode {
    FastSingleChat,
    SharedPrefixMultiAgentSwarm,
}

/// Supported lightweight shared-prefix swarm workloads (`NXH-W9-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwarmWorkload {
    WebBrowsing,
    Crawling,
    VideoAnalysis,
    TranscriptPulling,
    Research,
    DevSwarm,
}

/// Dual-lane configuration supporting `4..=64` lightweight `3B-8B` shared-prefix agents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmLaneConfig {
    pub mode: LaneMode,
    pub default_enabled: bool,
    pub agent_count: usize,
    pub model_size_b: u8,
    pub shared_prefix_tokens: usize,
    pub private_suffix_tokens: usize,
    pub gqa_group_size: usize,
    pub workloads: Vec<SwarmWorkload>,
}

impl Default for SwarmLaneConfig {
    fn default() -> Self {
        Self {
            mode: LaneMode::FastSingleChat,
            default_enabled: false,
            agent_count: 1,
            model_size_b: 8,
            shared_prefix_tokens: 0,
            private_suffix_tokens: 512,
            gqa_group_size: 4,
            workloads: Vec::new(),
        }
    }
}

/// Result of one shared-prefix Hydragen/GQA attention step.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SharedPrefixLaneStep {
    pub group_scores: Vec<f32>,
    pub merged_output: Vec<f32>,
    pub merged_lse: f32,
}

impl SwarmLaneConfig {
    /// Validates agent count, lightweight model size bounds, token caps, and opt-in posture.
    pub fn validate(&self) -> Result<(), WaveN10Error> {
        if self.shared_prefix_tokens > MAX_PLAN_CONTEXT_TOKENS
            || self.private_suffix_tokens > MAX_PLAN_CONTEXT_TOKENS
        {
            return Err(WaveN10Error::Rejected("context_tokens_exceed_1m_cap"));
        }
        if self.gqa_group_size == 0 || self.gqa_group_size > SWARM_MAX_AGENTS {
            return Err(WaveN10Error::Rejected("invalid_gqa_group_size"));
        }
        if self.workloads.len() > 16 {
            return Err(WaveN10Error::Rejected("too_many_swarm_workloads"));
        }
        match self.mode {
            LaneMode::FastSingleChat => {
                if self.agent_count != 1 {
                    return Err(WaveN10Error::Rejected(
                        "fast_single_chat_requires_agent_count_1",
                    ));
                }
            }
            LaneMode::SharedPrefixMultiAgentSwarm => {
                if !(SWARM_MIN_AGENTS..=SWARM_MAX_AGENTS).contains(&self.agent_count) {
                    return Err(WaveN10Error::Rejected(
                        "swarm_agent_count_must_be_within_4_to_64",
                    ));
                }
                if !(SWARM_MIN_MODEL_SIZE_B..=SWARM_MAX_MODEL_SIZE_B).contains(&self.model_size_b) {
                    return Err(WaveN10Error::Rejected(
                        "swarm_model_size_must_be_within_3b_to_8b",
                    ));
                }
                if self.workloads.is_empty() {
                    return Err(WaveN10Error::Rejected("swarm_workload_required"));
                }
            }
        }
        Ok(())
    }

    /// Executes one shared-prefix attention step directly reusing `crate::shared_prefix_gqa`.
    pub fn execute_shared_prefix_step(
        &self,
        queries: &[f32],
        prefix_key_row: &[f32],
        prefix_out: &[f32],
        prefix_lse: f32,
        suffix_out: &[f32],
        suffix_lse: f32,
    ) -> Result<SharedPrefixLaneStep, WaveN10Error> {
        self.validate()?;
        let group_scores = gqa_group_scores(queries, prefix_key_row, self.gqa_group_size)
            .map_err(|e| WaveN10Error::Attention(e.to_string()))?;
        let (merged_output, merged_lse) =
            hydragen_lse_merge(prefix_out, prefix_lse, suffix_out, suffix_lse)
                .map_err(|e| WaveN10Error::Attention(e.to_string()))?;
        Ok(SharedPrefixLaneStep {
            group_scores,
            merged_output,
            merged_lse,
        })
    }
}

/// Companion specification for opt-in `Llama-Blood` sidecar (`NXH-W9-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlamaBloodCompanionSpec {
    pub default_enabled: bool,
    pub blood_version: String,
    pub blood_version_min: String,
    pub requires_loopback_auth: bool,
    pub requires_dotnet_seal_check: bool,
}

impl Default for LlamaBloodCompanionSpec {
    fn default() -> Self {
        Self {
            default_enabled: false,
            blood_version: BLOOD_VERSION_MIN.to_string(),
            blood_version_min: BLOOD_VERSION_MIN.to_string(),
            requires_loopback_auth: true,
            requires_dotnet_seal_check: true,
        }
    }
}

fn parse_exact_semver(raw: &str) -> Option<(u32, u32, u32)> {
    let mut parts = raw.trim().split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.parse::<u32>().ok()?;
    let patch = parts.next()?.parse::<u32>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

impl LlamaBloodCompanionSpec {
    /// Rejects `< 0.0.30` (15 GHSAs affect `<= 0.0.28`), downgraded minimum floors,
    /// missing loopback auth, or disabled `.NET` seal verification.
    pub fn validate(&self) -> Result<(), WaveN10Error> {
        if self.default_enabled {
            return Err(WaveN10Error::Rejected(
                "llama_blood_companion_must_default_disabled",
            ));
        }
        let Some(floor) = parse_exact_semver(BLOOD_VERSION_MIN) else {
            return Err(WaveN10Error::Rejected("internal_invalid_blood_floor"));
        };
        let Some(spec_min) = parse_exact_semver(&self.blood_version_min) else {
            return Err(WaveN10Error::Rejected("invalid_blood_version_min_semver"));
        };
        if spec_min < floor {
            return Err(WaveN10Error::Rejected(
                "blood_version_min_cannot_be_below_0_0_30_15_ghsas",
            ));
        }
        let Some(actual) = parse_exact_semver(&self.blood_version) else {
            return Err(WaveN10Error::Rejected("invalid_blood_version_semver"));
        };
        if actual < spec_min {
            return Err(WaveN10Error::Rejected(
                "blood_version_below_0_0_30_rejected_15_ghsas_affect_lte_0_0_28",
            ));
        }
        if !self.requires_loopback_auth {
            return Err(WaveN10Error::Rejected(
                "llama_blood_requires_loopback_auth_true",
            ));
        }
        if !self.requires_dotnet_seal_check {
            return Err(WaveN10Error::Rejected(
                "llama_blood_requires_dotnet_seal_check_true",
            ));
        }
        Ok(())
    }
}

/// One analytical crossover row comparing `FastSingleChat` vs `SharedPrefixMultiAgentSwarm`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LaneCrossoverPoint {
    pub agent_count: usize,
    pub fast_lane_tokens_read: u64,
    pub swarm_lane_tokens_read: u64,
    pub estimated_read_reduction_ratio: f64,
    pub recommended_mode: LaneMode,
    pub estimated_only: bool,
    pub note: &'static str,
}

/// Honest analytical crossover estimator comparing independent single-chat KV reads
/// (`N * (P + S)`) against shared-prefix swarm reads (`P + N * S`).
pub fn estimate_lane_crossover(
    shared_prefix_tokens: usize,
    private_suffix_tokens: usize,
    agent_counts: &[usize],
) -> Result<Vec<LaneCrossoverPoint>, WaveN10Error> {
    if shared_prefix_tokens > MAX_PLAN_CONTEXT_TOKENS
        || private_suffix_tokens > MAX_PLAN_CONTEXT_TOKENS
    {
        return Err(WaveN10Error::Rejected("context_tokens_exceed_1m_cap"));
    }
    if agent_counts.is_empty() || agent_counts.len() > 16 {
        return Err(WaveN10Error::Rejected("invalid_agent_count_sweep"));
    }
    let p = shared_prefix_tokens as u64;
    let s = private_suffix_tokens as u64;
    let mut out = Vec::with_capacity(agent_counts.len());
    for &n_usize in agent_counts {
        if n_usize == 0 || n_usize > SWARM_MAX_AGENTS {
            return Err(WaveN10Error::Rejected("agent_count_must_be_within_1_to_64"));
        }
        let n = n_usize as u64;
        let per_agent = p
            .checked_add(s)
            .ok_or(WaveN10Error::Rejected("token_math_overflow"))?;
        let fast = n
            .checked_mul(per_agent)
            .ok_or(WaveN10Error::Rejected("token_math_overflow"))?;
        let swarm_suffix = n
            .checked_mul(s)
            .ok_or(WaveN10Error::Rejected("token_math_overflow"))?;
        let swarm = p
            .checked_add(swarm_suffix)
            .ok_or(WaveN10Error::Rejected("token_math_overflow"))?;
        let ratio = if swarm == 0 {
            1.0
        } else {
            fast as f64 / swarm as f64
        };
        let recommended_mode = if n_usize >= SWARM_MIN_AGENTS && p > 0 && ratio >= 1.25 {
            LaneMode::SharedPrefixMultiAgentSwarm
        } else {
            LaneMode::FastSingleChat
        };
        out.push(LaneCrossoverPoint {
            agent_count: n_usize,
            fast_lane_tokens_read: fast,
            swarm_lane_tokens_read: swarm,
            estimated_read_reduction_ratio: ratio,
            recommended_mode,
            estimated_only: true,
            note: NOTE_CROSSOVER_ESTIMATE_ONLY,
        });
    }
    Ok(out)
}

/// Evaluates the standard `1 / 8 / 16 / 64`-agent crossover table (`NXH-W9-01`).
pub fn estimate_standard_lane_crossover(
    shared_prefix_tokens: usize,
    private_suffix_tokens: usize,
) -> Result<Vec<LaneCrossoverPoint>, WaveN10Error> {
    estimate_lane_crossover(shared_prefix_tokens, private_suffix_tokens, &[1, 8, 16, 64])
}

/// Hardware memory tier (`NXH-W9-02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HardwareTier {
    Under8Gb,
    Gb8,
    Gb16,
    Gb24,
    Gb48Plus,
}

impl HardwareTier {
    pub const ALL: [HardwareTier; 5] = [
        HardwareTier::Under8Gb,
        HardwareTier::Gb8,
        HardwareTier::Gb16,
        HardwareTier::Gb24,
        HardwareTier::Gb48Plus,
    ];

    /// Nominal total system/VRAM envelope in MiB used for advisor planning.
    #[must_use]
    pub const fn nominal_ram_mib(self) -> u64 {
        match self {
            HardwareTier::Under8Gb => 6_144,
            HardwareTier::Gb8 => 8_192,
            HardwareTier::Gb16 => 16_384,
            HardwareTier::Gb24 => 24_576,
            HardwareTier::Gb48Plus => 49_152,
        }
    }
}

/// Seven core advisor workloads (`NXH-W9-02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdvisorWorkload {
    FastChat,
    MultiAgentSwarm,
    LongCtxRag100k1m,
    Coding,
    FactualQa,
    WebVideoResearch,
    CreativeDraft,
}

impl AdvisorWorkload {
    pub const ALL: [AdvisorWorkload; 7] = [
        AdvisorWorkload::FastChat,
        AdvisorWorkload::MultiAgentSwarm,
        AdvisorWorkload::LongCtxRag100k1m,
        AdvisorWorkload::Coding,
        AdvisorWorkload::FactualQa,
        AdvisorWorkload::WebVideoResearch,
        AdvisorWorkload::CreativeDraft,
    ];
}

/// Honest 4-bucket KV memory accounting (`HKV/issues/1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FourBucketKvAccount {
    pub weights_bytes: u64,
    pub ssm_state_bytes: u64,
    pub hot_kv_bytes: u64,
    pub cold_ssd_bytes: u64,
}

impl FourBucketKvAccount {
    #[must_use]
    pub fn total_checked(self) -> Option<u64> {
        self.weights_bytes
            .checked_add(self.ssm_state_bytes)?
            .checked_add(self.hot_kv_bytes)?
            .checked_add(self.cold_ssd_bytes)
    }
}

/// Opt-in `LastKV` long-context configuration (`NXH-W9-03`, `default_enabled: false`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LastKvModeConfig {
    pub default_enabled: bool,
    pub enabled: bool,
    pub prefill_penalty_min_x: f64,
    pub prefill_penalty_max_x: f64,
    pub estimated_hot_kv_savings_pct: u8,
    pub baseline_kv_buckets: FourBucketKvAccount,
    pub projected_kv_buckets: FourBucketKvAccount,
    pub suite_d_kl_vision_drift_note: &'static str,
}

/// Builds an opt-in `LastKV` projection preserving exact `(1.81, 2.50)` prefill penalty bounds.
#[must_use]
pub fn build_last_kv_config(
    enabled: bool,
    baseline_kv_buckets: FourBucketKvAccount,
    estimated_hot_kv_savings_pct: u8,
) -> LastKvModeConfig {
    let clamped_pct = estimated_hot_kv_savings_pct.min(75);
    let projected_hot = baseline_kv_buckets
        .hot_kv_bytes
        .saturating_mul(u64::from(100 - clamped_pct))
        / 100;
    let spilled = baseline_kv_buckets
        .hot_kv_bytes
        .saturating_sub(projected_hot);
    LastKvModeConfig {
        default_enabled: false,
        enabled,
        prefill_penalty_min_x: LAST_KV_PREFILL_PENALTY_RANGE.0,
        prefill_penalty_max_x: LAST_KV_PREFILL_PENALTY_RANGE.1,
        estimated_hot_kv_savings_pct: clamped_pct,
        baseline_kv_buckets,
        projected_kv_buckets: FourBucketKvAccount {
            weights_bytes: baseline_kv_buckets.weights_bytes,
            ssm_state_bytes: baseline_kv_buckets.ssm_state_bytes,
            hot_kv_bytes: projected_hot,
            cold_ssd_bytes: baseline_kv_buckets.cold_ssd_bytes.saturating_add(spilled),
        },
        suite_d_kl_vision_drift_note: NOTE_LAST_KV_SUITE_D_KL,
    }
}

/// Request sent to the Hardware / Model / KV Advisor (`NXH-W9-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisorRequest {
    pub tier: HardwareTier,
    pub workload: AdvisorWorkload,
    pub available_os_ram_mib: u64,
    #[serde(default)]
    pub requested_quant: Option<String>,
    #[serde(default)]
    pub requested_model_id: Option<String>,
    #[serde(default)]
    pub enable_last_kv: bool,
}

/// Deterministic advisor recommendation honoring `FLM-05`, 4-bucket KV & safety quarantines.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdvisorRecommendation {
    pub tier: HardwareTier,
    pub workload: AdvisorWorkload,
    pub recommended_lane: LaneMode,
    pub recommended_model_class: &'static str,
    pub recommended_quant: &'static str,
    pub flm05_ram_floor_mib: u64,
    pub flm05_ok: bool,
    pub max_usable_ram_bytes: u64,
    pub kv_buckets: FourBucketKvAccount,
    pub last_kv: Option<LastKvModeConfig>,
    pub warnings: Vec<&'static str>,
}

const MIB: u64 = 1_024 * 1_024;

fn is_non_qat_q4_0(quant_lower: &str) -> bool {
    quant_lower.contains("q4_0") && !quant_lower.contains("qat")
}

/// Evaluates hardware tier + workload + optional requested quant/model/LastKV settings.
pub fn recommend_hardware_model_kv(
    req: &AdvisorRequest,
) -> Result<AdvisorRecommendation, WaveN10Error> {
    let model_lower = req
        .requested_model_id
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let quant_lower = req
        .requested_quant
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    // Hard quarantine: KVBits is MIT + No-Claude (zero code, never recommended or accepted).
    if model_lower.contains("kvbits") || quant_lower.contains("kvbits") {
        return Err(WaveN10Error::Rejected(
            "kvbits_hard_quarantined_mit_no_claude",
        ));
    }

    // Never allow non-QAT Q4_0 for long-context RAG or factual QA (0/10 needle recall).
    if matches!(
        req.workload,
        AdvisorWorkload::LongCtxRag100k1m | AdvisorWorkload::FactualQa
    ) && is_non_qat_q4_0(&quant_lower)
    {
        return Err(WaveN10Error::Rejected(
            "non_qat_q4_0_rejected_0_of_10_needles",
        ));
    }

    let (recommended_model_class, recommended_quant, weights_mib, ssm_mib, hot_kv_mib, cold_mib) =
        match (req.tier, req.workload) {
            (HardwareTier::Under8Gb, AdvisorWorkload::MultiAgentSwarm) => {
                ("3B-4B shared-prefix", "Q4_K_M", 2_200, 64, 384, 512)
            }
            (HardwareTier::Under8Gb, AdvisorWorkload::LongCtxRag100k1m) => (
                "3B-4B hybrid-SSM + disk KV",
                "Q4_K_M",
                2_200,
                96,
                512,
                4_096,
            ),
            (HardwareTier::Under8Gb, AdvisorWorkload::FactualQa) => {
                ("3B-4B instruct", "Q4_0_QAT", 2_100, 32, 256, 0)
            }
            (HardwareTier::Under8Gb, _) => ("3B-4B compact", "Q4_K_M", 2_200, 32, 256, 256),

            (HardwareTier::Gb8, AdvisorWorkload::MultiAgentSwarm) => {
                ("3B-4B shared-prefix", "Q4_K_M", 2_400, 64, 512, 1_024)
            }
            (HardwareTier::Gb8, AdvisorWorkload::LongCtxRag100k1m) => (
                "4B-7B hybrid-SSM + SSD KV",
                "Q4_K_M",
                3_800,
                128,
                768,
                6_144,
            ),
            (HardwareTier::Gb8, AdvisorWorkload::FactualQa) => {
                ("4B-7B instruct", "Q4_K_M", 3_600, 48, 384, 0)
            }
            (HardwareTier::Gb8, _) => ("4B-7B balanced", "Q4_K_M", 3_800, 48, 512, 512),

            (HardwareTier::Gb16, AdvisorWorkload::MultiAgentSwarm) => {
                ("3B-8B shared-prefix", "Q4_K_M", 5_120, 128, 1_024, 2_048)
            }
            (HardwareTier::Gb16, AdvisorWorkload::LongCtxRag100k1m) => (
                "7B-12B hybrid-SSM + SSD KV",
                "Q4_K_M",
                7_168,
                192,
                1_536,
                11_264,
            ),
            (HardwareTier::Gb16, AdvisorWorkload::FactualQa) => {
                ("8B-12B instruct", "Q8_0", 8_192, 64, 768, 0)
            }
            (HardwareTier::Gb16, _) => ("8B-12B balanced", "Q4_K_M", 7_168, 64, 1_024, 1_024),

            (HardwareTier::Gb24, AdvisorWorkload::MultiAgentSwarm) => (
                "7B-8B shared-prefix (up to 32 agents)",
                "Q8_0",
                8_192,
                128,
                2_048,
                4_096,
            ),
            (HardwareTier::Gb24, AdvisorWorkload::LongCtxRag100k1m) => (
                "12B-14B hybrid-SSM + SSD KV",
                "Q4_K_M",
                9_216,
                256,
                3_072,
                11_264,
            ),
            (HardwareTier::Gb24, AdvisorWorkload::FactualQa) => {
                ("12B-14B instruct", "Q8_0", 12_288, 96, 1_536, 0)
            }
            (HardwareTier::Gb24, _) => {
                ("14B-24B coding/general", "Q4_K_M", 13_312, 96, 2_048, 2_048)
            }

            (HardwareTier::Gb48Plus, AdvisorWorkload::MultiAgentSwarm) => (
                "8B shared-prefix (up to 64 agents)",
                "Q8_0",
                8_192,
                256,
                4_096,
                8_192,
            ),
            (HardwareTier::Gb48Plus, AdvisorWorkload::LongCtxRag100k1m) => (
                "24B-32B hybrid-SSM + SSD KV",
                "Q8_0",
                24_576,
                512,
                6_144,
                16_384,
            ),
            (HardwareTier::Gb48Plus, AdvisorWorkload::FactualQa) => {
                ("24B-32B high-precision", "Q8_0", 24_576, 128, 3_072, 0)
            }
            (HardwareTier::Gb48Plus, _) => ("32B+ workstation", "Q8_0", 26_624, 192, 4_096, 4_096),
        };

    // Double-check invariant: advisor never emits plain non-QAT Q4_0 for needle/factual workloads.
    debug_assert!(
        !matches!(
            req.workload,
            AdvisorWorkload::LongCtxRag100k1m | AdvisorWorkload::FactualQa
        ) || !is_non_qat_q4_0(&recommended_quant.to_ascii_lowercase())
    );

    let recommended_lane = match req.workload {
        AdvisorWorkload::MultiAgentSwarm | AdvisorWorkload::WebVideoResearch => {
            LaneMode::SharedPrefixMultiAgentSwarm
        }
        _ => LaneMode::FastSingleChat,
    };

    let kv_buckets = FourBucketKvAccount {
        weights_bytes: weights_mib * MIB,
        ssm_state_bytes: ssm_mib * MIB,
        hot_kv_bytes: hot_kv_mib * MIB,
        cold_ssd_bytes: cold_mib * MIB,
    };

    let flm05_ok = req.available_os_ram_mib >= FLM05_FREE_OS_RAM_FLOOR_MIB;
    let max_usable_ram_bytes = req
        .available_os_ram_mib
        .saturating_sub(FLM05_FREE_OS_RAM_FLOOR_MIB)
        .saturating_mul(MIB);

    let mut warnings = Vec::new();
    if !flm05_ok {
        warnings.push(WARN_FLM05_FLOOR_BREACH);
    }
    if is_non_qat_q4_0(&quant_lower) {
        warnings.push(WARN_NON_QAT_Q4_0_NEEDLES);
    }
    if (model_lower.contains("gemma-4") || model_lower.contains("gemma4"))
        && (quant_lower == "q8_0" || recommended_quant == "Q8_0")
    {
        warnings.push(WARN_GEMMA4_Q8_DRIFT);
    }
    if model_lower.contains("agnes") {
        warnings.push(WARN_AGNES_FLASH_PLUGIN);
    }
    if matches!(
        req.workload,
        AdvisorWorkload::LongCtxRag100k1m | AdvisorWorkload::FactualQa
    ) {
        warnings.push(WARN_KVBITS_QUARANTINED);
    }

    let last_kv = if req.enable_last_kv {
        let savings_pct = match req.workload {
            AdvisorWorkload::LongCtxRag100k1m => 55,
            AdvisorWorkload::WebVideoResearch => 45,
            _ => 35,
        };
        warnings.push(NOTE_LAST_KV_SUITE_D_KL);
        Some(build_last_kv_config(true, kv_buckets, savings_pct))
    } else {
        None
    };

    Ok(AdvisorRecommendation {
        tier: req.tier,
        workload: req.workload,
        recommended_lane,
        recommended_model_class,
        recommended_quant,
        flm05_ram_floor_mib: FLM05_FREE_OS_RAM_FLOOR_MIB,
        flm05_ok,
        max_usable_ram_bytes,
        kv_buckets,
        last_kv,
        warnings,
    })
}

/// Generates the full deterministic `5 tiers x 7 workloads = 35` advisor matrix.
#[must_use]
pub fn build_advisor_matrix() -> Vec<AdvisorRecommendation> {
    let mut rows = Vec::with_capacity(HardwareTier::ALL.len() * AdvisorWorkload::ALL.len());
    for tier in HardwareTier::ALL {
        for workload in AdvisorWorkload::ALL {
            let req = AdvisorRequest {
                tier,
                workload,
                available_os_ram_mib: tier.nominal_ram_mib(),
                requested_quant: None,
                requested_model_id: None,
                enable_last_kv: false,
            };
            if let Ok(rec) = recommend_hardware_model_kv(&req) {
                rows.push(rec);
            }
        }
    }
    rows
}

/// Paired token-savings and `pass@1` retention receipt (`NXH-W9-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompressionEvalReceipt {
    pub method_id: String,
    #[serde(default)]
    pub baseline_pass_at_1_bps: Option<u32>,
    #[serde(default)]
    pub compressed_pass_at_1_bps: Option<u32>,
    pub token_savings_bps: u32,
    pub max_allowed_drop_bps: u32,
}

/// Evaluation verdict emitted by [`evaluate_compression_retention`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompressionRetentionVerdict {
    pub accepted: bool,
    pub pass_at_1_drop_bps: u32,
    pub token_savings_bps: u32,
    pub reason: &'static str,
}

/// Rejects savings-only compression claims lacking paired `pass@1` retention metrics
/// and flags accuracy drops exceeding `max_allowed_drop_bps` (`NXH-W9-05`).
pub fn evaluate_compression_retention(
    receipt: &CompressionEvalReceipt,
) -> Result<CompressionRetentionVerdict, WaveN10Error> {
    if receipt.method_id.trim().is_empty() || receipt.method_id.len() > 128 {
        return Err(WaveN10Error::Rejected("invalid_compression_method_id"));
    }
    let (Some(baseline), Some(compressed)) = (
        receipt.baseline_pass_at_1_bps,
        receipt.compressed_pass_at_1_bps,
    ) else {
        return Err(WaveN10Error::Rejected(
            "paired_pass_at_1_required_savings_only_rejected",
        ));
    };
    if baseline > MAX_BPS
        || compressed > MAX_BPS
        || receipt.token_savings_bps > MAX_BPS
        || receipt.max_allowed_drop_bps > MAX_BPS
    {
        return Err(WaveN10Error::Rejected("bps_metric_exceeds_10000"));
    }
    let drop_bps = baseline.saturating_sub(compressed);
    if drop_bps > receipt.max_allowed_drop_bps {
        return Ok(CompressionRetentionVerdict {
            accepted: false,
            pass_at_1_drop_bps: drop_bps,
            token_savings_bps: receipt.token_savings_bps,
            reason: "accuracy_drop_exceeds_threshold",
        });
    }
    Ok(CompressionRetentionVerdict {
        accepted: true,
        pass_at_1_drop_bps: drop_bps,
        token_savings_bps: receipt.token_savings_bps,
        reason: "retention_within_threshold",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dual_lane_reuses_shared_prefix_gqa_and_enforces_blood_min() {
        let cfg = SwarmLaneConfig {
            mode: LaneMode::SharedPrefixMultiAgentSwarm,
            default_enabled: false,
            agent_count: 16,
            model_size_b: 8,
            shared_prefix_tokens: 4_096,
            private_suffix_tokens: 256,
            gqa_group_size: 2,
            workloads: vec![SwarmWorkload::WebBrowsing, SwarmWorkload::DevSwarm],
        };
        let step = cfg
            .execute_shared_prefix_step(
                &[1.0, 0.0, 0.0, 1.0],
                &[1.0, 0.0],
                &[2.0, 4.0],
                10.0,
                &[6.0, 8.0],
                10.0,
            )
            .unwrap();
        assert_eq!(step.group_scores.len(), 2);
        assert!((step.merged_output[0] - 4.0).abs() < 1e-5);

        let blood = LlamaBloodCompanionSpec::default();
        assert!(!blood.default_enabled);
        assert!(blood.validate().is_ok());

        let mut old_blood = blood;
        old_blood.blood_version = "0.0.28".into();
        assert_eq!(
            old_blood.validate(),
            Err(WaveN10Error::Rejected(
                "blood_version_below_0_0_30_rejected_15_ghsas_affect_lte_0_0_28"
            ))
        );
    }

    #[test]
    fn advisor_matrix_and_last_kv_and_retention_gate() {
        let matrix = build_advisor_matrix();
        assert_eq!(matrix.len(), 35);
        for rec in &matrix {
            assert!(rec.flm05_ok);
            assert!(rec.kv_buckets.total_checked().is_some());
        }

        let refused = recommend_hardware_model_kv(&AdvisorRequest {
            tier: HardwareTier::Gb16,
            workload: AdvisorWorkload::LongCtxRag100k1m,
            available_os_ram_mib: 16_384,
            requested_quant: Some("Q4_0".into()),
            requested_model_id: None,
            enable_last_kv: true,
        });
        assert_eq!(
            refused,
            Err(WaveN10Error::Rejected(
                "non_qat_q4_0_rejected_0_of_10_needles"
            ))
        );

        let opt_in = recommend_hardware_model_kv(&AdvisorRequest {
            tier: HardwareTier::Gb24,
            workload: AdvisorWorkload::LongCtxRag100k1m,
            available_os_ram_mib: 24_576,
            requested_quant: Some("Q4_K_M".into()),
            requested_model_id: Some("agnes-3.1-flash".into()),
            enable_last_kv: true,
        })
        .unwrap();
        let lkv = opt_in.last_kv.unwrap();
        assert!(!lkv.default_enabled);
        assert_eq!(
            (lkv.prefill_penalty_min_x, lkv.prefill_penalty_max_x),
            (1.81, 2.50)
        );
        assert!(opt_in.warnings.contains(&WARN_AGNES_FLASH_PLUGIN));
        assert!(opt_in.warnings.contains(&NOTE_LAST_KV_SUITE_D_KL));

        assert_eq!(
            evaluate_compression_retention(&CompressionEvalReceipt {
                method_id: "prune-only".into(),
                baseline_pass_at_1_bps: None,
                compressed_pass_at_1_bps: None,
                token_savings_bps: 4_500,
                max_allowed_drop_bps: 200,
            }),
            Err(WaveN10Error::Rejected(
                "paired_pass_at_1_required_savings_only_rejected"
            ))
        );
    }
}
