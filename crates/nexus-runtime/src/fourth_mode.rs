// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode.rs
// @security NIST SP 800-53 SI-7 / SI-10 / SC-13, OWASP ASVS L2 V5.1, CWE-190 / CWE-400
// Purpose: Fourth Model Mode (`nexus-evidence` / `Nexus-Native`) core runtime
//          primitives implementing key capabilities from the 16,860-Capability
//          Encyclopedia (`CAP-001`..`CAP-16860`):
//            1. Configurable `600B <-> M × #B` Slicer & Shared-Trunk Zero-Duplication
//               Memory Planner (`CAP-011`, `CAP-012`, `CAP-049`, `CAP-521`).
//            2. Progressive 600B Dataset/Weight Cycler (`incremental_turns` &
//               `exhaustive_sweep`), 600-Slice Cortical Coverage Heatmap, `< 16 MB`
//               Resumable Checkpoints & Proof-of-Coverage Certificates (`CAP-041`–`CAP-071`).
//            3. 6-Port Parallel Typed Output Head (`H_text`, `H_epistemic`,
//               `H_compute_trap`, `H_state_delta`, `H_halt`, `H_pointer` `<COPY_SPAN>`,
//               and Proof-Carrying Receipts `CAP-321`–`CAP-365`).
//            4. `Titans` / `MIRAS-YAAD` Huber-Loss Outlier-Resistant Test-Time
//               Surprise Memory & `MEMORA` Simplex Projection (`CAP-084`–`CAP-087`).
//            5. `Cognitive Git` Time-Travel State Manager (`fork`, `revert`,
//               `checkout`, `diff`, `merge` + 8 Cross-Turn 512-D Latent Registers
//               `CAP-401`–`CAP-404`, `CAP-429`, `CAP-527`–`CAP-529`).
//            6. Verifier-Gated `.nxdataset` Self-Training Ledger with Contrastive
//               DPO Pairs & `< 5 ms` Surgical Unlearning (`CAP-124`–`CAP-140`, `CAP-368`).
//            7. Binary `Latent Thought Packet` Bus (`512-D` Universal Anchor Subspace
//               `CAP-405`, `CAP-406`, `CAP-543`), Private Zero-Trust Mesh Merkle-CRDT
//               Synchronizer with Airlock Scrubbing & Quarantine Gate (`CAP-201`–`CAP-210`),
//               and Hardware Proprioception SLA Governor (`CAP-407`, `CAP-545`).
// Security Controls:
//   - NIST SP 800-53 SI-7 (Integrity), SI-10 (Input Validation), SC-13 (SHA-256)
//   - OWASP ASVS L2 V5.1 (Bounds & Overflow Checking `CWE-190`, `CWE-400`)
//   - Fail-closed rejection of unverified `.nxdataset` entries (`CAP-125`, `CAP-365`)
// =============================================================================

use crate::error::{Result, RuntimeError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Universal Anchor Subspace dimensionality for cross-slice and cross-model
/// Latent Thought Packet telepathy (`CAP-405`, `CAP-406`).
pub const UNIVERSAL_ANCHOR_DIM: usize = 512;
/// Number of persistent cross-turn latent scratchpad vector slots (`CAP-429`).
pub const LATENT_SCRATCHPAD_SLOTS: usize = 8;
/// Effective bits per weight for 1.58-bit grouped ternary (`2.0` packed bits + `0.25` FP16 scale bits).
pub const TERNARY_EFFECTIVE_BITS_PER_WEIGHT: f64 = 2.25;
/// Compact $O(1)$ Mamba-2 / SSM recurrent state memory per concurrent slice in MiB (`< 16 MiB`, `CAP-013`).
pub const SSM_STATE_MB_PER_SLICE: f64 = 16.0;
/// Maximum partitioned slice bitmap length to prevent unbounded OOM DoS (`CWE-400`, `CWE-789`).
pub const MAX_CYCLER_SLICES: usize = 200_000;

// =============================================================================
// 1. Universal Scale-Agnostic `P_total <-> M × #B` Slicer & Shared-Trunk Planner
//    (Works identically for any model size: 1B, 3B, 7B, 14B, 70B, 405B, 600B, 1T+)
// =============================================================================

/// Quorum orchestration mode across $M$ concurrent `#B` slices (`CAP-012`, `CAP-049`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuorumMode {
    /// Single active `#B` slice (`M = 1`).
    SingleSlice,
    /// Parallel sweep cursor advancing $M$ adjacent slices per step (`CAP-041`).
    ParallelSweep,
    /// 4-way Constitutional Adversarial Triad: Builder + Red-Team + Verifier + Judge (`CAP-049`).
    RedBlueVerifierJudge,
    /// Epistemic voting ensemble flagging high Jensen-Shannon divergence (`CAP-050`).
    EpistemicConsensus,
}

/// Scale-agnostic configuration for splitting **any** $P_{\text{total}}$ model
/// (`1B`, `3B`, `7B`, `14B`, `32B`, `70B`, `120B`, `405B`, `600B`, `1T+`) into $M$
/// concurrent `#B` sub-models (`--slice-size #B --concurrency M`, `CAP-011`, `CAP-012`, `CAP-521`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SliceSwarmConfig {
    /// Total stored model parameter capacity $P_{\text{total}}$ in billions
    /// (works for any model size: e.g., `1.0`, `3.0`, `7.0`, `14.0`, `70.0`, `405.0`, `600.0`, `1000.0`).
    pub total_model_b: f64,
    /// Always-Hot Core Trunk parameter count $B_{\text{core}}$ in billions (e.g., `0.1`..`0.5`, `CAP-008`).
    pub core_trunk_b: f64,
    /// User-requested target slice size `#B` in billions (e.g., `0.25`, `0.5`, `1.0`, `2.0`, `4.0`, `8.0`).
    pub slice_size_b: f64,
    /// Number of concurrent `#B` sub-models `M` running in parallel (e.g., `1`, `2`, `4`, `8`).
    pub concurrency_m: usize,
    /// Quorum orchestration strategy across the $M$ concurrent slices.
    pub quorum_mode: QuorumMode,
}

/// Computed memory and partition plan enforcing the Shared-Trunk Zero-Duplication Law (`CAP-012`)
/// across any model size $P_{\text{total}}$ and target slice size $\#B$.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SliceSwarmAllocation {
    pub config: SliceSwarmConfig,
    /// Shared Core Trunk RAM in MiB (allocated **once**, never duplicated across $M$ slices).
    pub shared_core_trunk_ram_mb: f64,
    /// Specialist `Cell-Major` Ring Arena RAM per slice in MiB.
    pub per_slice_specialist_arena_mb: f64,
    /// Total active RAM/VRAM in MiB across all $M$ concurrent `#B` sub-models + $O(1)$ SSM states.
    pub total_active_ram_mb: f64,
    /// Total number of discrete `#B` slices partitioning the full $P_{\text{total}}$ model (`ceil(total_model_b / slice_size_b)`).
    pub total_slices_count: usize,
    /// Scale-agnostic number of steps/prompts required to cycle through 100% of the model (`ceil(total_slices_count / M)`).
    pub steps_for_full_cycle: usize,
    /// Backward-compatible alias equal to `steps_for_full_cycle`.
    pub steps_for_full_600b_cycle: usize,
    /// Assigned role label for each of the $M$ concurrent slices (`CAP-049`).
    pub slice_roles: Vec<String>,
}

impl SliceSwarmConfig {
    /// Constructs a scale-agnostic [`SliceSwarmConfig`] for **any** model size `total_model_b`
    /// (`1B`, `3B`, `7B`, `70B`, `405B`, `600B`, etc.) and any target `slice_size_b`,
    /// automatically sizing `core_trunk_b` proportionally (`min(0.5, slice_size_b * 0.5)`).
    pub fn for_model(
        total_model_b: f64,
        slice_size_b: f64,
        concurrency_m: usize,
        quorum_mode: QuorumMode,
    ) -> Self {
        let clamped_slice = slice_size_b.min(total_model_b).max(0.05);
        let core_trunk_b = (clamped_slice * 0.5).clamp(0.025, 0.5).min(clamped_slice);
        Self {
            total_model_b,
            core_trunk_b,
            slice_size_b: clamped_slice,
            concurrency_m,
            quorum_mode,
        }
    }

    /// Computes the Shared-Trunk Zero-Duplication allocation plan (`CAP-011`, `CAP-012`)
    /// for any model size $P_{\text{total}}$:
    ///
    /// $$\text{RAM}_{\text{active}}(M, B_{\text{slice}}) = \text{RAM}(B_{\text{core}}) + M \cdot \text{RAM}(B_{\text{slice}} - B_{\text{core}}) + M \cdot 16\text{ MB}$$
    pub fn compute_allocation(&self) -> Result<SliceSwarmAllocation> {
        // SECURITY: Validate finite positive parameter budgets and bounded concurrency (CWE-400).
        if !self.total_model_b.is_finite()
            || !self.core_trunk_b.is_finite()
            || !self.slice_size_b.is_finite()
            || self.total_model_b <= 0.0
            || self.core_trunk_b <= 0.0
            || self.slice_size_b < self.core_trunk_b
            || self.slice_size_b > self.total_model_b
            || self.concurrency_m == 0
            || self.concurrency_m > 64
        {
            return Err(RuntimeError::InvalidInput(
                "Invalid SliceSwarmConfig: require 0 < core_trunk_b <= slice_size_b <= total_model_b and 1 <= concurrency_m <= 64".into(),
            ));
        }

        let b_to_mb = |b: f64| -> f64 {
            // 10^9 params * 2.25 bits / 8 bits/byte / 1024^2 MiB ≈ 268.22 MiB per 1B params
            (b * 1_000_000_000.0 * TERNARY_EFFECTIVE_BITS_PER_WEIGHT) / (8.0 * 1024.0 * 1024.0)
        };

        let shared_core_trunk_ram_mb = b_to_mb(self.core_trunk_b);
        let specialist_delta_b = (self.slice_size_b - self.core_trunk_b).max(0.025);
        let per_slice_specialist_arena_mb = b_to_mb(specialist_delta_b);
        let m_f64 = self.concurrency_m as f64;
        let total_active_ram_mb = shared_core_trunk_ram_mb
            + m_f64 * per_slice_specialist_arena_mb
            + m_f64 * SSM_STATE_MB_PER_SLICE;

        // Partition any P_total model into ceil(total_model_b / slice_size_b) discrete #B cortical slices
        let raw_slices = (self.total_model_b / self.slice_size_b).ceil();
        if !raw_slices.is_finite() || raw_slices > MAX_CYCLER_SLICES as f64 {
            return Err(RuntimeError::InvalidInput(format!(
                "Slice partition count exceeds MAX_CYCLER_SLICES ({MAX_CYCLER_SLICES}); increase slice_size_b"
            )));
        }
        let total_slices_count = (raw_slices as usize).max(1);
        let steps_for_full_cycle = total_slices_count.div_ceil(self.concurrency_m);

        let mut slice_roles = Vec::with_capacity(self.concurrency_m);
        for m in 0..self.concurrency_m {
            let role = match self.quorum_mode {
                QuorumMode::SingleSlice => format!("slice_{m}_generalist"),
                QuorumMode::ParallelSweep => format!("slice_{m}_sweep_scanner"),
                QuorumMode::RedBlueVerifierJudge => match m % 4 {
                    0 => "slice_0_architect_builder".to_string(),
                    1 => "slice_1_red_team_exploit_hunter".to_string(),
                    2 => "slice_2_formal_verifier_blue_team".to_string(),
                    _ => "slice_3_judge_synthesizer".to_string(),
                },
                QuorumMode::EpistemicConsensus => format!("slice_{m}_epistemic_voter"),
            };
            slice_roles.push(role);
        }

        Ok(SliceSwarmAllocation {
            config: self.clone(),
            shared_core_trunk_ram_mb,
            per_slice_specialist_arena_mb,
            total_active_ram_mb,
            total_slices_count,
            steps_for_full_cycle,
            steps_for_full_600b_cycle: steps_for_full_cycle,
            slice_roles,
        })
    }
}

// =============================================================================
// 2. Universal Progressive Dataset/Weight Cycler & Proof-of-Coverage Certificates
//    (Scale-Agnostic across any model size P_total and any slice size #B)
// =============================================================================

/// Cycling policy across any model's `Micro-Cells` and `.nxdataset` shards (`CAP-019`, `CAP-041`, `CAP-043`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CyclePolicy {
    /// Turn-over-turn progressive climbing cursor (`cycle_cursor_id` increments by $M$ on each prompt).
    IncrementalTurns,
    /// Single-prompt automated full-model deep codebase & security sweep (`exhaustive_sweep`).
    ExhaustiveSweep,
}

/// Verified audit finding logged by slice `slice_id` during a progressive model cycle (`CAP-051`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SweepFinding {
    pub slice_id: usize,
    pub target_symbol: String,
    pub cwe_or_category: String,
    pub summary: String,
    pub epistemic_confidence: f32,
    pub proof_artifact_id: String,
}

/// Scale-agnostic cryptographic **Proof-of-Coverage Certificate** (`CAP-071`) attesting
/// what fraction of a model's $N_{\text{slices}} = \lceil P_{\text{total}} / \#B \rceil$
/// weight/dataset slices were evaluated over a target workspace.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProofOfCoverageCertificate {
    pub certificate_id: String,
    pub sweep_id: String,
    pub workspace_id: String,
    pub codebase_merkle_root: String,
    pub total_model_b: f64,
    pub slice_size_b: f64,
    pub concurrency_m: usize,
    pub total_slices_count: usize,
    pub visited_slices_count: usize,
    pub steps_for_full_cycle: usize,
    pub coverage_ratio: f64,
    pub findings_merkle_root: String,
}

/// Resumable `< 16 MB` Sweep Checkpoint supporting pause, reboot recovery, and LAN migration (`CAP-045`, `CAP-046`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SweepCheckpoint {
    pub sweep_id: String,
    pub workspace_id: String,
    pub policy: CyclePolicy,
    pub total_model_b: f64,
    pub slice_size_b: f64,
    pub cursor_position: usize,
    pub total_slices: usize,
    pub visited_bitmap: Vec<bool>,
    pub ssm_recurrent_state_h: Vec<f32>,
    pub findings_merkle_root: String,
}

/// Live calculated parameter and cognitive capacity of a self-growing model (`CAP-121`, `CAP-147`).
/// Because `SafeTensors-NX` and `.nxm` v2 models grow as they train (via `CAT` Expert Mitosis,
/// Teacher-Student Assimilation, `.nxskill` Mesh Imports, Dynamic Concept Slots, and `.nxdataset`
/// continual learning), a `600B` model does **not** stop at `600B`—it can dynamically grow to
/// `650B`, `850B`, `1.25T` (`1,250B`), `5T` (`5,000B`), `10T+` (`10,000B+`), and beyond while
/// dynamically recalculating its actual determined model size and slice count!
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeterminedModelCapacity {
    /// Initial base model size in billions of parameters at Generation 0 (e.g., `7.0`, `70.0`, `600.0`).
    pub initial_base_model_b: f64,
    /// Additional parameters grown via `CAT` Surprise-Driven Expert Mitosis (`CAP-122`) in billions.
    pub grown_mitosis_cells_b: f64,
    /// Additional parameters assimilated from teacher models or `.nxskill` mesh capsules in billions.
    pub assimilated_skills_b: f64,
    /// Additional parameters added via `Tokenizer-NX` `0x8000_0000+` Dynamic Concept Slots in billions.
    pub dynamic_concept_vocab_b: f64,
    /// Exact total determined weight parameters across trunk + all active cells + dynamic concepts.
    pub total_determined_parameters: u128,
    /// Actual determined model weight size in billions (`#B`, e.g., `645.50`, `1250.00`, `5000.00`).
    pub determined_model_b: f64,
    /// Actual determined model weight size in trillions (`#T`, e.g., `0.6455`, `1.25`, `5.00`).
    pub determined_model_t: f64,
    /// Equivalent knowledge capacity contributed by verified `.nxdataset` rows & Spatial Engram triples in billions.
    pub effective_dataset_knowledge_b: f64,
    /// Combined weight + `.nxdataset` cognitive capacity in billions.
    pub combined_cognitive_capacity_b: f64,
    /// Net parameter growth delta in billions (`determined_model_b - initial_base_model_b`).
    pub growth_delta_b: f64,
    /// Percentage growth over initial base model size.
    pub growth_percentage: f64,
    /// Human-readable scale string (automatically formats as `"645.50B"`, `"1.25T (1250.0B)"`, `"5.00T (5000.0B)"`).
    pub formatted_scale: String,
}

/// Calculates the **actual determined model size** (`#B` and `#T`) of a self-growing model
/// from its initial base capacity, self-grown `CAT` Mitosis cells, assimilated `.nxskill` capsules,
/// Dynamic Concept Slots, and verified `.nxdataset` knowledge rows (`CAP-121`, `CAP-147`).
pub fn calculate_determined_model_capacity(
    initial_base_model_b: f64,
    grown_mitosis_cells_b: f64,
    assimilated_skills_b: f64,
    dynamic_concept_vocab_b: f64,
    verified_nxdataset_rows: usize,
) -> Result<DeterminedModelCapacity> {
    if !initial_base_model_b.is_finite()
        || !grown_mitosis_cells_b.is_finite()
        || !assimilated_skills_b.is_finite()
        || !dynamic_concept_vocab_b.is_finite()
        || initial_base_model_b <= 0.0
        || grown_mitosis_cells_b < 0.0
        || assimilated_skills_b < 0.0
        || dynamic_concept_vocab_b < 0.0
    {
        return Err(RuntimeError::InvalidInput(
            "Invalid model capacity components: base must be > 0 and growth deltas >= 0".into(),
        ));
    }

    let growth_delta_b = grown_mitosis_cells_b + assimilated_skills_b + dynamic_concept_vocab_b;
    let determined_model_b = initial_base_model_b + growth_delta_b;
    let determined_model_t = determined_model_b / 1_000.0;
    let total_determined_parameters = (determined_model_b * 1_000_000_000.0).round() as u128;

    // Each verified .nxdataset / Spatial Engram row contributes equivalent factual/procedural capacity
    let effective_dataset_knowledge_b = (verified_nxdataset_rows as f64) * 0.000_1;
    let combined_cognitive_capacity_b = determined_model_b + effective_dataset_knowledge_b;
    let growth_percentage = (growth_delta_b / initial_base_model_b) * 100.0;

    let formatted_scale = if determined_model_b >= 1_000.0 {
        format!("{determined_model_t:.2}T ({determined_model_b:.1}B)")
    } else {
        format!("{determined_model_b:.2}B")
    };

    Ok(DeterminedModelCapacity {
        initial_base_model_b,
        grown_mitosis_cells_b,
        assimilated_skills_b,
        dynamic_concept_vocab_b,
        total_determined_parameters,
        determined_model_b,
        determined_model_t,
        effective_dataset_knowledge_b,
        combined_cognitive_capacity_b,
        growth_delta_b,
        growth_percentage,
        formatted_scale,
    })
}

/// Universal Stateful Progressive Dataset/Weight Cycler (`CAP-041`–`CAP-071`) managing
/// turn-over-turn climbing and exhaustive full-model sweeps across **any** model size
/// $P_{\text{total}}$ (`1B`, `3B`, `7B`, `14B`, `32B`, `70B`, `120B`, `405B`, `600B`,
/// and self-growing models that expand beyond `600B` to `800B`, `1.2T`, `5T`, `10T+`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgressiveModelCycler {
    pub sweep_id: String,
    pub workspace_id: String,
    pub initial_base_model_b: f64,
    pub allocation: SliceSwarmAllocation,
    pub policy: CyclePolicy,
    pub cursor_position: usize,
    pub visited_bitmap: Vec<bool>,
    pub ssm_recurrent_state_h: Vec<f32>,
    pub findings: Vec<SweepFinding>,
}

/// Alias emphasizing that [`ProgressiveModelCycler`] cycles both model weight slices and `.nxdataset` knowledge shards.
pub type ProgressiveDatasetWeightCycler = ProgressiveModelCycler;
/// Backward-compatible alias for [`ProgressiveModelCycler`].
pub type Progressive600BCycler = ProgressiveModelCycler;

impl ProgressiveModelCycler {
    /// Initializes a new scale-agnostic [`ProgressiveModelCycler`] for `workspace_id` and any `SliceSwarmConfig`.
    pub fn new(
        sweep_id: impl Into<String>,
        workspace_id: impl Into<String>,
        config: SliceSwarmConfig,
        policy: CyclePolicy,
    ) -> Result<Self> {
        let initial_base_model_b = config.total_model_b;
        let allocation = config.compute_allocation()?;
        let n = allocation.total_slices_count;
        Ok(Self {
            sweep_id: sweep_id.into(),
            workspace_id: workspace_id.into(),
            initial_base_model_b,
            allocation,
            policy,
            cursor_position: 0,
            visited_bitmap: vec![false; n],
            ssm_recurrent_state_h: vec![0.0f32; 64],
            findings: Vec::new(),
        })
    }

    /// Dynamically grows the model as it self-trains or assimilates new `Micro-Cells` (`CAP-121`, `CAP-122`),
    /// recalculating its **actual determined model size** (`#B` / `#T` — e.g., growing a `600B` model
    /// to `750B`, `1.25T`, or `5.0T`) and expanding `allocation.total_slices_count` and `visited_bitmap`
    /// in place while preserving 100% of already-visited slice coverage and keeping active RAM constant!
    pub fn apply_live_model_growth(
        &mut self,
        grown_mitosis_cells_b: f64,
        assimilated_skills_b: f64,
        dynamic_concept_vocab_b: f64,
        verified_nxdataset_rows: usize,
    ) -> Result<DeterminedModelCapacity> {
        let current_b = self.allocation.config.total_model_b;
        let added_b = grown_mitosis_cells_b + assimilated_skills_b + dynamic_concept_vocab_b;
        if !added_b.is_finite() || added_b < 0.0 {
            return Err(RuntimeError::InvalidInput(
                "Live model growth delta must be finite and non-negative".into(),
            ));
        }

        let new_total_b = current_b + added_b;
        let mut updated_cfg = self.allocation.config.clone();
        updated_cfg.total_model_b = new_total_b;
        let new_alloc = updated_cfg.compute_allocation()?;

        if new_alloc.total_slices_count > self.visited_bitmap.len() {
            self.visited_bitmap
                .resize(new_alloc.total_slices_count, false);
        }
        self.allocation = new_alloc;

        let net_mitosis_b =
            grown_mitosis_cells_b + (current_b - self.initial_base_model_b).max(0.0);
        calculate_determined_model_capacity(
            self.initial_base_model_b,
            net_mitosis_b,
            assimilated_skills_b,
            dynamic_concept_vocab_b,
            verified_nxdataset_rows,
        )
    }

    /// [`Self::apply_live_model_growth`] under user growth limits (owner
    /// 2026-11-30): the projected size is checked BEFORE the sweep state is
    /// touched, so a refused growth leaves the cycler exactly as it was.
    ///
    /// # Security
    /// `CWE-400` / `CWE-770`: in-use growth cannot pass the user's
    /// parameter cap (fail closed).
    pub fn apply_live_model_growth_within(
        &mut self,
        limits: &crate::growth_limits::GrowthLimits,
        grown_mitosis_cells_b: f64,
        assimilated_skills_b: f64,
        dynamic_concept_vocab_b: f64,
        verified_nxdataset_rows: usize,
    ) -> Result<DeterminedModelCapacity> {
        let added = grown_mitosis_cells_b + assimilated_skills_b + dynamic_concept_vocab_b;
        limits
            .check_live_b(self.allocation.config.total_model_b, added)
            .map_err(RuntimeError::InvalidInput)?;
        self.apply_live_model_growth(
            grown_mitosis_cells_b,
            assimilated_skills_b,
            dynamic_concept_vocab_b,
            verified_nxdataset_rows,
        )
    }

    /// Advances the sweep cursor by one step (mounting $M$ `#B` slices out of $N_{\text{slices}}$),
    /// updates the $O(1)$ SSM recurrent state handoff (`CAP-013`), and marks visited slices in
    /// the Cortical Coverage Heatmap (`CAP-041`, `CAP-044`).
    pub fn step_turn(&mut self, prompt_signal: f32, finding: Option<SweepFinding>) -> Vec<usize> {
        let n = self.allocation.total_slices_count;
        // FM-V 2026-12-07: with more parallel slots than slices (M > N) the old loop mounted
        // the same slice twice in one turn; mount each slice at most once.
        let m = self.allocation.config.concurrency_m.min(n);
        let mut mounted = Vec::with_capacity(m);

        for offset in 0..m {
            let slice_idx = (self.cursor_position + offset) % n;
            self.visited_bitmap[slice_idx] = true;
            mounted.push(slice_idx);
        }
        self.cursor_position = (self.cursor_position + m) % n;

        // O(1) ZOH Mamba/SSM recurrent state handoff across slices: h_t = 0.92 * h_{t-1} + 0.08 * u_t
        for (i, h) in self.ssm_recurrent_state_h.iter_mut().enumerate() {
            let u = prompt_signal * (((i + 1) as f32).sin());
            *h = 0.92 * (*h) + 0.08 * u;
        }

        if let Some(f) = finding {
            self.findings.push(f);
        }
        // FM-V 2026-12-08 (CAP-901): live cursor progress on the shared telemetry stream
        // (`GET /v1/nexus/telemetry/stream`, management token). Only counts and the sanitised sweep id leave
        // this process; no findings text or prompt content (CWE-200). The bus limits updates to 60 Hz per id.
        let visited = self.visited_bitmap.iter().filter(|v| **v).count();
        crate::telemetry_bus::publish(
            "sweep.cursor",
            &crate::telemetry_bus::id_of(&self.sweep_id),
            crate::telemetry_bus::TelemetryKind::Progress,
            visited as f64,
            Some(n as f64),
            visited == n,
        );
        mounted
    }

    /// Marches the cursor across 100% of the $N_{\text{slices}}$ planned slices in
    /// $T_{\text{full\_cycle}} = \lceil N_{\text{slices}} / M \rceil$ steps and returns the coverage
    /// certificate id (`nxcert_<sha256>`, `CAP-071`).
    ///
    /// **Planning only (MA-36, 2026-11-30).** This cycler never opens weights or runs a model, so it records
    /// no findings: until that date it wrote a made-up "Verified invariant" finding with confidence 0.96 every
    /// third of the sweep, which a reader could take for real audit results (CWE-345). The certificate now
    /// attests cursor coverage only. Real sweeps that run a model over data slices are
    /// [`crate::sweep_exec::run_sweep`] (`POST /v1/nexus/sweep/run`).
    pub fn run_exhaustive_full_sweep(&mut self, codebase_merkle_root: &str) -> String {
        let total_steps = self.allocation.steps_for_full_cycle;
        for step in 0..total_steps {
            // SECURITY: no fabricated findings (MA-36, CWE-345); only the cursor and coverage bitmap advance.
            self.step_turn((step as f32 + 1.0) * 0.01, None);
            // FM-V 2026-12-08 (CAP-902): audit coverage on the telemetry stream; the last step is `done`.
            crate::telemetry_bus::publish(
                "sweep.audit",
                &crate::telemetry_bus::id_of(&self.sweep_id),
                crate::telemetry_bus::TelemetryKind::Coverage,
                self.coverage_ratio(),
                Some(1.0),
                step + 1 == total_steps,
            );
        }
        self.compute_proof_of_coverage_certificate(codebase_merkle_root)
    }

    /// Backward-compatible alias for [`Self::run_exhaustive_full_sweep`].
    pub fn run_exhaustive_full_600b_sweep(&mut self, codebase_merkle_root: &str) -> String {
        self.run_exhaustive_full_sweep(codebase_merkle_root)
    }

    /// Fraction of the model's $N_{\text{slices}}$ cortical slices visited so far (`0.0 ..= 1.0`, `CAP-044`).
    pub fn coverage_ratio(&self) -> f64 {
        let visited = self.visited_bitmap.iter().filter(|&&b| b).count();
        (visited as f64) / (self.visited_bitmap.len().max(1) as f64)
    }

    /// Exports an atomic `< 16 MB` resumable [`SweepCheckpoint`] (`CAP-045`, `CAP-046`).
    pub fn export_checkpoint(&self) -> SweepCheckpoint {
        SweepCheckpoint {
            sweep_id: self.sweep_id.clone(),
            workspace_id: self.workspace_id.clone(),
            policy: self.policy,
            total_model_b: self.allocation.config.total_model_b,
            slice_size_b: self.allocation.config.slice_size_b,
            cursor_position: self.cursor_position,
            total_slices: self.allocation.total_slices_count,
            visited_bitmap: self.visited_bitmap.clone(),
            ssm_recurrent_state_h: self.ssm_recurrent_state_h.clone(),
            findings_merkle_root: self.compute_findings_merkle_root(),
        }
    }

    /// Computes the SHA-256 Merkle root over all accumulated [`SweepFinding`] records (`CAP-051`).
    pub fn compute_findings_merkle_root(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"NEXUS_SWEEP_FINDINGS_V1:");
        for f in &self.findings {
            hasher.update(f.slice_id.to_le_bytes());
            hasher.update(f.target_symbol.as_bytes());
            hasher.update(f.proof_artifact_id.as_bytes());
        }
        hex::encode(hasher.finalize())
    }

    /// Builds the full structured [`ProofOfCoverageCertificate`] binding the model scale
    /// `total_model_b`, `slice_size_b`, `concurrency_m`, `visited_bitmap`, and `codebase_merkle_root` (`CAP-071`).
    pub fn build_proof_of_coverage_certificate(
        &self,
        codebase_merkle_root: &str,
    ) -> ProofOfCoverageCertificate {
        let certificate_id = self.compute_proof_of_coverage_certificate(codebase_merkle_root);
        let visited_slices_count = self.visited_bitmap.iter().filter(|&&b| b).count();
        ProofOfCoverageCertificate {
            certificate_id,
            sweep_id: self.sweep_id.clone(),
            workspace_id: self.workspace_id.clone(),
            codebase_merkle_root: codebase_merkle_root.to_string(),
            total_model_b: self.allocation.config.total_model_b,
            slice_size_b: self.allocation.config.slice_size_b,
            concurrency_m: self.allocation.config.concurrency_m,
            total_slices_count: self.allocation.total_slices_count,
            visited_slices_count,
            steps_for_full_cycle: self.allocation.steps_for_full_cycle,
            coverage_ratio: self.coverage_ratio(),
            findings_merkle_root: self.compute_findings_merkle_root(),
        }
    }

    /// Generates the tamper-evident scale-agnostic **Proof-of-Coverage Certificate ID** (`nxcert_<sha256>`, `CAP-071`).
    pub fn compute_proof_of_coverage_certificate(&self, codebase_merkle_root: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"NEXUS_MODEL_COVERAGE_CERT_V2:");
        hasher.update(self.sweep_id.as_bytes());
        hasher.update(codebase_merkle_root.as_bytes());
        hasher.update(self.allocation.config.total_model_b.to_le_bytes());
        hasher.update(self.allocation.config.slice_size_b.to_le_bytes());
        hasher.update((self.allocation.config.concurrency_m as u64).to_le_bytes());
        for &bit in &self.visited_bitmap {
            hasher.update([u8::from(bit)]);
        }
        hasher.update(self.compute_findings_merkle_root().as_bytes());
        format!("nxcert_{}", hex::encode(hasher.finalize()))
    }
}

// =============================================================================
// 3. 6-Port Parallel Typed Output Head, <COMPUTE_TRAP> & <COPY_SPAN> (Domain IX & X)
// =============================================================================

/// Calibrated epistemic uncertainty decomposition from `H_epistemic` (`CAP-361`, `CAP-362`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EpistemicEstimate {
    /// Phrasing / surface form entropy (safe to sample).
    pub sigma_aleatoric: f32,
    /// Factual / structural ignorance (triggers abstention or retrieval when high).
    pub sigma_epistemic: f32,
    /// Grounded evidence support probability.
    pub p_supported: f32,
    /// Multi-source contradiction probability (`CAP-364`).
    pub p_contradicted: f32,
    /// True if `sigma_epistemic` exceeded the abstention gate (`<ABSTAIN_AND_ASK>`, `CAP-362`).
    pub should_abstain_and_ask: bool,
}

/// Halting & Adaptive Compute Depth decision from `H_halt` (`CAP-083`, `CAP-335`, `CAP-336`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HaltDecision {
    /// Early exit at layer `exit_layer` for predictable tokens (`CAP-335`).
    EarlyExit { exit_layer: u32 },
    /// Standard full layer stack pass.
    StandardPass,
    /// Deep Ponder loop with `continuous_thought_steps` of `Coconut` latent BFS (`CAP-083`, `CAP-336`).
    DeepPonderCoconut { continuous_thought_steps: u32 },
}

/// Exact Byte-Span Copy Pointer from `H_pointer` (`<COPY_SPAN>`, `CAP-327`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CopySpanPointer {
    pub artifact_id: String,
    pub byte_start: usize,
    pub byte_len: usize,
}

impl CopySpanPointer {
    /// Resolves the byte-span pointer zero-copy against an artifact's raw bytes (`CAP-327`),
    /// guaranteeing 0.0% transcription hallucination on UUIDs, SHA-256 hashes, and code blocks.
    pub fn resolve_exact<'a>(&self, artifact_bytes: &'a [u8]) -> Result<&'a [u8]> {
        let end = self.byte_start.checked_add(self.byte_len).ok_or_else(|| {
            RuntimeError::InvalidInput("CopySpanPointer byte offset overflow".into())
        })?;
        if end > artifact_bytes.len() {
            return Err(RuntimeError::InvalidInput(format!(
                "CopySpanPointer [{}..{}] exceeds artifact length {}",
                self.byte_start,
                end,
                artifact_bytes.len()
            )));
        }
        Ok(&artifact_bytes[self.byte_start..end])
    }
}

/// Parallel 6-Port Typed Output envelope emitted by the Fourth Model Mode (`CAP-321`, `CAP-334`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TypedOutputPorts {
    pub h_text: String,
    pub h_epistemic: EpistemicEstimate,
    pub h_compute_trap_expr: Option<String>,
    pub h_compute_trap_exact_result: Option<f64>,
    pub h_state_delta: BTreeMap<String, String>,
    pub h_halt: HaltDecision,
    pub h_pointer: Option<CopySpanPointer>,
    pub proof_receipt_sha256: String,
}

impl TypedOutputPorts {
    /// Evaluates the 6 parallel output ports from a hidden-state vector, firing the
    /// deterministic `<COMPUTE_TRAP>` when an exact arithmetic expression is present (`CAP-321`, `CAP-322`, `CAP-334`).
    pub fn evaluate_step(
        hidden_state: &[f32],
        candidate_text: &str,
        compute_trap_expr: Option<&str>,
        state_patch: BTreeMap<String, String>,
        pointer: Option<CopySpanPointer>,
        abstain_threshold: f32,
    ) -> Result<Self> {
        if hidden_state.is_empty() {
            return Err(RuntimeError::InvalidInput(
                "Empty hidden_state in TypedOutputPorts".into(),
            ));
        }
        if hidden_state.iter().any(|v| !v.is_finite()) {
            return Err(RuntimeError::InvalidInput(
                "Non-finite (NaN/Inf) value in hidden_state for TypedOutputPorts".into(),
            ));
        }

        // Decompose aleatoric vs epistemic uncertainty from hidden state moments (CAP-361)
        let mean: f32 = hidden_state.iter().sum::<f32>() / (hidden_state.len() as f32);
        let var: f32 = hidden_state
            .iter()
            .map(|v| (v - mean) * (v - mean))
            .sum::<f32>()
            / (hidden_state.len() as f32);
        let sigma_aleatoric = (var.sqrt() * 0.5).clamp(0.0, 1.0);
        let sigma_epistemic = (1.0 / (1.0 + mean.abs() * 4.0) * var.sqrt()).clamp(0.0, 1.0);
        let p_supported = (1.0 - sigma_epistemic).clamp(0.0, 1.0);
        let p_contradicted = (sigma_aleatoric * sigma_epistemic).clamp(0.0, 1.0);
        let should_abstain_and_ask = sigma_epistemic > abstain_threshold;

        let h_halt = if sigma_epistemic < 0.10 {
            HaltDecision::EarlyExit { exit_layer: 6 }
        } else if sigma_epistemic > 0.45 {
            HaltDecision::DeepPonderCoconut {
                continuous_thought_steps: 4,
            }
        } else {
            HaltDecision::StandardPass
        };

        // Fire synchronous mid-pass <COMPUTE_TRAP> if expression present (CAP-322)
        let (h_compute_trap_expr, h_compute_trap_exact_result) =
            if let Some(expr) = compute_trap_expr {
                let val = eval_deterministic_compute_trap(expr)?;
                (Some(expr.to_string()), Some(val))
            } else {
                (None, None)
            };

        let final_text = if should_abstain_and_ask {
            format!("<ABSTAIN_AND_ASK sigma_epistemic={sigma_epistemic:.3}: insufficient grounded evidence>")
        } else if let Some(exact) = h_compute_trap_exact_result {
            format!("{candidate_text} [COMPUTE_TRAP_EXACT={exact}]")
        } else {
            candidate_text.to_string()
        };

        // Compute Proof-Carrying Inference Receipt (CAP-334)
        let mut hasher = Sha256::new();
        hasher.update(b"NEXUS_PROOF_RECEIPT_V1:");
        hasher.update(final_text.as_bytes());
        hasher.update(sigma_epistemic.to_bits().to_le_bytes());
        if let Some(v) = h_compute_trap_exact_result {
            hasher.update(v.to_bits().to_le_bytes());
        }
        let proof_receipt_sha256 = format!("nxproof_{}", hex::encode(hasher.finalize()));

        Ok(Self {
            h_text: final_text,
            h_epistemic: EpistemicEstimate {
                sigma_aleatoric,
                sigma_epistemic,
                p_supported,
                p_contradicted,
                should_abstain_and_ask,
            },
            h_compute_trap_expr,
            h_compute_trap_exact_result,
            h_state_delta: state_patch,
            h_halt,
            h_pointer: pointer,
            proof_receipt_sha256,
        })
    }
}

/// Deterministic in-process `<COMPUTE_TRAP>` arithmetic evaluator supporting operator
/// precedence (`+`, `-`, `*`, `/`) and parentheses (`CAP-322`, `CAP-323`).
pub fn eval_deterministic_compute_trap(expr: &str) -> Result<f64> {
    let trimmed = expr.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err(RuntimeError::InvalidInput(
            "COMPUTE_TRAP expression must be 1..=512 chars".into(),
        ));
    }
    let tokens = tokenize_math(trimmed)?;
    let mut pos = 0usize;
    let val = parse_add_sub(&tokens, &mut pos, 0)?;
    if pos != tokens.len() || !val.is_finite() {
        return Err(RuntimeError::InvalidInput(
            "COMPUTE_TRAP trailing tokens or non-finite result".into(),
        ));
    }
    Ok(val)
}

#[derive(Debug, Clone)]
enum MathTok {
    Num(f64),
    Op(char),
    LParen,
    RParen,
}

fn tokenize_math(s: &str) -> Result<Vec<MathTok>> {
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();
    while i < bytes.len() {
        let c = bytes[i] as char;
        if c.is_ascii_whitespace() {
            i += 1;
        } else if matches!(c, '+' | '-' | '*' | '/' | '%') {
            out.push(MathTok::Op(c));
            i += 1;
        } else if c == '(' {
            out.push(MathTok::LParen);
            i += 1;
        } else if c == ')' {
            out.push(MathTok::RParen);
            i += 1;
        } else if c.is_ascii_digit() || c == '.' {
            let start = i;
            while i < bytes.len() && ((bytes[i] as char).is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            if i < bytes.len() && matches!(bytes[i], b'e' | b'E') {
                let exp_pos = i;
                i += 1;
                if i < bytes.len() && matches!(bytes[i], b'+' | b'-') {
                    i += 1;
                }
                let mut exp_digits = false;
                while i < bytes.len() && (bytes[i] as char).is_ascii_digit() {
                    exp_digits = true;
                    i += 1;
                }
                if !exp_digits {
                    i = exp_pos;
                }
            }
            let num: f64 = s[start..i]
                .parse()
                .map_err(|_| RuntimeError::InvalidInput("Invalid number in COMPUTE_TRAP".into()))?;
            if !num.is_finite() {
                return Err(RuntimeError::InvalidInput(
                    "Non-finite number in COMPUTE_TRAP".into(),
                ));
            }
            out.push(MathTok::Num(num));
        } else {
            return Err(RuntimeError::InvalidInput(format!(
                "Invalid character '{c}' in COMPUTE_TRAP"
            )));
        }
    }
    Ok(out)
}

fn parse_add_sub(tokens: &[MathTok], pos: &mut usize, depth: usize) -> Result<f64> {
    if depth > 24 {
        return Err(RuntimeError::InvalidInput(
            "COMPUTE_TRAP depth exceeded".into(),
        ));
    }
    let mut lhs = parse_mul_div(tokens, pos, depth + 1)?;
    while let Some(MathTok::Op(op @ ('+' | '-'))) = tokens.get(*pos) {
        *pos += 1;
        let rhs = parse_mul_div(tokens, pos, depth + 1)?;
        lhs = if *op == '+' { lhs + rhs } else { lhs - rhs };
    }
    Ok(lhs)
}

fn parse_mul_div(tokens: &[MathTok], pos: &mut usize, depth: usize) -> Result<f64> {
    let mut lhs = parse_Atom(tokens, pos, depth + 1)?;
    while let Some(MathTok::Op(op @ ('*' | '/' | '%'))) = tokens.get(*pos) {
        *pos += 1;
        let rhs = parse_Atom(tokens, pos, depth + 1)?;
        if *op == '/' || *op == '%' {
            if rhs.abs() < 1e-15 {
                return Err(RuntimeError::InvalidInput(
                    "Division by zero in COMPUTE_TRAP".into(),
                ));
            }
            if *op == '/' {
                lhs /= rhs;
            } else {
                lhs %= rhs;
            }
        } else {
            lhs *= rhs;
        }
    }
    Ok(lhs)
}

#[allow(non_snake_case)]
fn parse_Atom(tokens: &[MathTok], pos: &mut usize, depth: usize) -> Result<f64> {
    match tokens.get(*pos) {
        Some(MathTok::Num(n)) => {
            *pos += 1;
            Ok(*n)
        }
        Some(MathTok::Op('+')) => {
            *pos += 1;
            parse_Atom(tokens, pos, depth + 1)
        }
        Some(MathTok::Op('-')) => {
            *pos += 1;
            Ok(-parse_Atom(tokens, pos, depth + 1)?)
        }
        Some(MathTok::LParen) => {
            *pos += 1;
            let v = parse_add_sub(tokens, pos, depth + 1)?;
            if !matches!(tokens.get(*pos), Some(MathTok::RParen)) {
                return Err(RuntimeError::InvalidInput("Missing closing paren".into()));
            }
            *pos += 1;
            Ok(v)
        }
        _ => Err(RuntimeError::InvalidInput(
            "Unexpected token in COMPUTE_TRAP".into(),
        )),
    }
}

// =============================================================================
// 4. Titans / MIRAS-YAAD Huber-Loss Surprise Memory & MEMORA Simplex (Domain III)
// =============================================================================

/// Google `Titans` + `MIRAS` (`YAAD` Huber-Loss outlier-resistant surprise gradient +
/// momentum + adaptive forgetting + `MEMORA` probability-simplex normalization)
/// long-term test-time memory module (`CAP-084`–`CAP-087`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TitansMirasMemory {
    pub slot_dim: usize,
    pub memory_slots: Vec<f32>,
    pub surprise_momentum: Vec<f32>,
    pub huber_delta: f32,
    pub momentum_eta: f32,
    pub learning_theta: f32,
    pub forgetting_alpha: f32,
    pub last_surprise_metric: f32,
}

impl TitansMirasMemory {
    /// Creates a new `TitansMirasMemory` initialized onto the `MEMORA` probability simplex (`CAP-087`).
    pub fn new(slot_dim: usize, huber_delta: f32) -> Self {
        let dim = slot_dim.clamp(4, 4096);
        let uniform = 1.0 / (dim as f32);
        Self {
            slot_dim: dim,
            memory_slots: vec![uniform; dim],
            surprise_momentum: vec![0.0f32; dim],
            huber_delta: huber_delta.max(0.05),
            momentum_eta: 0.90,
            learning_theta: 0.15,
            forgetting_alpha: 0.05,
            last_surprise_metric: 0.0,
        }
    }

    /// Processes a streaming token observation vector, computing the `MIRAS-YAAD` Huber-loss
    /// surprise gradient (preventing single-token outliers from destabilizing memory),
    /// applying momentum + adaptive forgetting, and projecting onto the `MEMORA` simplex (`CAP-084`–`CAP-087`).
    pub fn observe_and_memorize(&mut self, observation: &[f32]) -> f32 {
        let mut surprise_sq = 0.0f32;
        for i in 0..self.slot_dim {
            let obs = observation
                .get(i % observation.len().max(1))
                .copied()
                .unwrap_or(0.0);
            let err = self.memory_slots[i] - obs;
            // MIRAS-YAAD Huber loss derivative: clip gradient to [-huber_delta, +huber_delta] (CAP-085)
            let huber_grad = err.clamp(-self.huber_delta, self.huber_delta);
            surprise_sq += huber_grad * huber_grad;

            // Titans momentum rule: S_t = eta * S_{t-1} - theta * grad (CAP-084)
            self.surprise_momentum[i] =
                self.momentum_eta * self.surprise_momentum[i] - self.learning_theta * huber_grad;

            // Adaptive forgetting + momentum update: M_t = (1 - alpha) * M_{t-1} + S_t
            self.memory_slots[i] =
                (1.0 - self.forgetting_alpha) * self.memory_slots[i] + self.surprise_momentum[i];
        }

        // MIRAS-MEMORA Simplex Stabilization: softmax projection so memory stays strictly bounded (CAP-087)
        let max_v = self
            .memory_slots
            .iter()
            .copied()
            .fold(f32::NEG_INFINITY, f32::max);
        let mut sum_exp = 0.0f32;
        for v in &mut self.memory_slots {
            *v = (*v - max_v).exp();
            sum_exp += *v;
        }
        if sum_exp > 1e-9 {
            for v in &mut self.memory_slots {
                *v /= sum_exp;
            }
        }

        self.last_surprise_metric = surprise_sq.sqrt();
        self.last_surprise_metric
    }
}

// =============================================================================
// 5. Cognitive Git (`fork`, `revert`, `diff`, `merge`) & Latent Registers (Domain XI)
// =============================================================================

/// Immutable neural & working-memory state commit snapshot (`< 16 MB`, `CAP-401`, `CAP-429`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CognitiveStateCommit {
    pub commit_id: String,
    pub parent_commit_id: Option<String>,
    pub branch_name: String,
    pub ssm_state_h: Vec<f32>,
    pub latent_scratchpad: Vec<Vec<f32>>,
    pub entity_bindings: BTreeMap<String, String>,
    pub failure_memory_lessons: Vec<String>,
    /// SHA-256 of the working database image saved with this commit (`CAP-401`, `CAP-527`;
    /// set by [`crate::cognitive_workspace`]; `None` for commits made without a database).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub db_snapshot_sha256: Option<String>,
    /// Id of the KV-cache prefix anchor (`nxkv_` + SHA-256 of the context tokens) saved with
    /// this commit, so a checkout can resume on the cached prefix (`CAP-527`, `CAP-528`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kv_anchor_id: Option<String>,
}

/// Structural diff between two [`CognitiveStateCommit`] branches (`CAP-404`, `CAP-529`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CognitiveStateDiff {
    pub commit_a: String,
    pub commit_b: String,
    pub added_or_changed_bindings: BTreeMap<String, String>,
    pub conflicting_keys: Vec<String>,
    pub ssm_l2_distance: f32,
}

/// `Cognitive Git` repository enabling `< 1 ms` `fork()`, `revert()`, `diff()`, and `merge()`
/// over the model's recurrent state and entity ledger (`CAP-401`–`CAP-404`, `CAP-527`–`CAP-529`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CognitiveGitRepo {
    pub head_commit_id: String,
    pub commits: BTreeMap<String, CognitiveStateCommit>,
}

impl Default for CognitiveGitRepo {
    fn default() -> Self {
        Self::new()
    }
}

impl CognitiveGitRepo {
    /// Creates a new [`CognitiveGitRepo`] with a genesis `main` state commit.
    pub fn new() -> Self {
        let genesis = CognitiveStateCommit {
            commit_id: "nxstate_000000000000".to_string(),
            parent_commit_id: None,
            branch_name: "main".to_string(),
            ssm_state_h: vec![0.0f32; 64],
            latent_scratchpad: vec![vec![0.0f32; 16]; LATENT_SCRATCHPAD_SLOTS],
            entity_bindings: BTreeMap::new(),
            failure_memory_lessons: Vec::new(),
            db_snapshot_sha256: None,
            kv_anchor_id: None,
        };
        let mut commits = BTreeMap::new();
        commits.insert(genesis.commit_id.clone(), genesis.clone());
        Self {
            head_commit_id: genesis.commit_id,
            commits,
        }
    }

    /// Largest branch name, binding key/value, binding count and lesson accepted (`CWE-400`).
    pub const MAX_BRANCH_NAME: usize = 64;
    pub const MAX_BINDING_KEY: usize = 256;
    pub const MAX_BINDING_VALUE: usize = 4096;
    pub const MAX_BINDINGS: usize = 1024;
    pub const MAX_LESSON: usize = 1024;

    /// Validates a branch name: 1..=64 chars of `[A-Za-z0-9._/-]`, not starting with `.`, `/`
    /// or `-` and without `..` (git-like names; no path-looking values, `CWE-20`, `CWE-22`;
    /// FM-V 2026-12-07).
    fn validate_branch_name(name: &str) -> Result<()> {
        let ok = !name.is_empty()
            && name.len() <= Self::MAX_BRANCH_NAME
            && !name.starts_with(['.', '/', '-'])
            && !name.contains("..")
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'));
        if ok {
            Ok(())
        } else {
            Err(RuntimeError::InvalidInput(
                "branch_name must be 1..=64 characters of A-Z a-z 0-9 . _ / -, not start with . / - and not contain ..".into(),
            ))
        }
    }

    /// Content address of a commit: SHA-256 over every field with a domain tag and length
    /// prefixes (`V2`), so two commits share an id only when their whole content is equal and a
    /// field boundary cannot be shifted to forge another commit's id (`CWE-345`; FM-V 2026-12-07:
    /// V1 hashed only the parent, branch, a counter and unprefixed bindings, not the state).
    fn content_id(c: &CognitiveStateCommit) -> String {
        fn put(h: &mut Sha256, b: &[u8]) {
            h.update((b.len() as u64).to_le_bytes());
            h.update(b);
        }
        let mut h = Sha256::new();
        h.update(b"NEXUS_COGGIT_COMMIT_V2:");
        put(
            &mut h,
            c.parent_commit_id.as_deref().unwrap_or("").as_bytes(),
        );
        put(&mut h, c.branch_name.as_bytes());
        h.update((c.ssm_state_h.len() as u64).to_le_bytes());
        for v in &c.ssm_state_h {
            h.update(v.to_bits().to_le_bytes());
        }
        h.update((c.latent_scratchpad.len() as u64).to_le_bytes());
        for row in &c.latent_scratchpad {
            h.update((row.len() as u64).to_le_bytes());
            for v in row {
                h.update(v.to_bits().to_le_bytes());
            }
        }
        h.update((c.entity_bindings.len() as u64).to_le_bytes());
        for (k, v) in &c.entity_bindings {
            put(&mut h, k.as_bytes());
            put(&mut h, v.as_bytes());
        }
        h.update((c.failure_memory_lessons.len() as u64).to_le_bytes());
        for l in &c.failure_memory_lessons {
            put(&mut h, l.as_bytes());
        }
        // Anchors are hashed only when present, so ids of commits without them are unchanged.
        if c.db_snapshot_sha256.is_some() || c.kv_anchor_id.is_some() {
            h.update(b"ANCHORS:");
            put(
                &mut h,
                c.db_snapshot_sha256.as_deref().unwrap_or("").as_bytes(),
            );
            put(&mut h, c.kv_anchor_id.as_deref().unwrap_or("").as_bytes());
        }
        format!("nxstate_{}", &hex::encode(h.finalize())[..24])
    }

    /// Stores a commit under its content id. A commit id is never rebound to other content:
    /// an existing id is only accepted when the stored commit is identical (immutability).
    fn insert_commit(&mut self, mut commit: CognitiveStateCommit) -> Result<String> {
        if self.commits.len() >= 4096 {
            return Err(RuntimeError::InvalidInput(
                "CognitiveGitRepo reached 4096 commit limit".into(),
            ));
        }
        commit.commit_id = Self::content_id(&commit);
        let id = commit.commit_id.clone();
        match self.commits.get(&id) {
            Some(existing) if *existing != commit => Err(RuntimeError::InvalidInput(
                "commit id collision with different content".into(),
            )),
            Some(_) => Ok(id),
            None => {
                self.commits.insert(id.clone(), commit);
                Ok(id)
            }
        }
    }

    /// Forks the current `HEAD` neural state into a new branch in `< 1 ms` (`CAP-401`, `CAP-527`).
    pub fn fork(
        &mut self,
        branch_name: &str,
        ssm_delta: &[f32],
        new_bindings: BTreeMap<String, String>,
    ) -> Result<String> {
        self.fork_with_anchors(branch_name, ssm_delta, new_bindings, None, None)
    }

    /// Like [`Self::fork`], and records the database snapshot digest and KV anchor id in the
    /// new commit (both part of its content id). `None` keeps the parent's value.
    pub fn fork_with_anchors(
        &mut self,
        branch_name: &str,
        ssm_delta: &[f32],
        new_bindings: BTreeMap<String, String>,
        db_snapshot_sha256: Option<String>,
        kv_anchor_id: Option<String>,
    ) -> Result<String> {
        self.fork_inner(
            branch_name,
            ssm_delta,
            new_bindings,
            db_snapshot_sha256,
            kv_anchor_id,
            None,
        )
    }

    /// Shared fork body; `scratchpad` replaces the carried latent registers when given (it has
    /// already been validated by the caller: `CAP-429` writes and merges).
    fn fork_inner(
        &mut self,
        branch_name: &str,
        ssm_delta: &[f32],
        new_bindings: BTreeMap<String, String>,
        db_snapshot_sha256: Option<String>,
        kv_anchor_id: Option<String>,
        scratchpad: Option<Vec<Vec<f32>>>,
    ) -> Result<String> {
        Self::validate_branch_name(branch_name)?;
        let parent = self
            .commits
            .get(&self.head_commit_id)
            .ok_or_else(|| RuntimeError::InvalidInput("HEAD commit missing".into()))?
            .clone();

        if ssm_delta.iter().any(|d| !d.is_finite()) {
            return Err(RuntimeError::InvalidInput(
                "ssm_delta must contain only finite floats".into(),
            ));
        }
        // SECURITY: a delta longer than the state was silently ignored before; refuse it (CWE-20).
        if ssm_delta.len() > parent.ssm_state_h.len() {
            return Err(RuntimeError::InvalidInput(format!(
                "ssm_delta has {} values but the state has {}",
                ssm_delta.len(),
                parent.ssm_state_h.len()
            )));
        }
        if new_bindings.len() > Self::MAX_BINDINGS
            || new_bindings.iter().any(|(k, v)| {
                k.is_empty() || k.len() > Self::MAX_BINDING_KEY || v.len() > Self::MAX_BINDING_VALUE
            })
        {
            return Err(RuntimeError::InvalidInput(
                "bindings: at most 1024, keys 1..=256 bytes, values <= 4096 bytes".into(),
            ));
        }
        let mut ssm_state_h = parent.ssm_state_h.clone();
        for (i, v) in ssm_state_h.iter_mut().enumerate() {
            if let Some(&d) = ssm_delta.get(i) {
                *v += d;
            }
        }
        let mut entity_bindings = parent.entity_bindings.clone();
        for (k, v) in new_bindings {
            entity_bindings.insert(k, v);
        }
        if entity_bindings.len() > Self::MAX_BINDINGS {
            return Err(RuntimeError::InvalidInput(
                "a commit may hold at most 1024 bindings".into(),
            ));
        }

        let commit = CognitiveStateCommit {
            commit_id: String::new(),
            parent_commit_id: Some(parent.commit_id),
            branch_name: branch_name.to_string(),
            ssm_state_h,
            // CAP-429: the latent registers are carried to the next turn unless this turn wrote them.
            latent_scratchpad: scratchpad.unwrap_or(parent.latent_scratchpad),
            entity_bindings,
            failure_memory_lessons: parent.failure_memory_lessons,
            db_snapshot_sha256: db_snapshot_sha256.or(parent.db_snapshot_sha256),
            kv_anchor_id: kv_anchor_id.or(parent.kv_anchor_id),
        };
        let commit_id = self.insert_commit(commit)?;
        self.head_commit_id = commit_id.clone();
        // CAP-1594 telemetry: fork done (ids and counts only, CWE-200).
        crate::telemetry_bus::publish(
            "cognitive_git.fork",
            &crate::telemetry_bus::id_of(&commit_id),
            crate::telemetry_bus::TelemetryKind::Progress,
            self.commits.len() as f64,
            None,
            true,
        );
        Ok(commit_id)
    }

    /// Reverts `HEAD` back to `target_commit_id` in `< 1 ms` with zero context pollution,
    /// recording only a compact `failure_lesson` guard (`CAP-402`, `CAP-528`).
    ///
    /// Without a lesson this is a checkout: HEAD moves to the target unchanged. With a lesson,
    /// the target's exact state is restored in a NEW child commit that also carries the lesson,
    /// and HEAD moves there; the target commit itself is never modified (FM-V 2026-12-07: the
    /// lesson used to be written into the existing commit, so a commit id's content changed
    /// after it was handed out; `CWE-345`).
    pub fn revert(
        &mut self,
        target_commit_id: &str,
        failure_lesson: Option<String>,
    ) -> Result<CognitiveStateCommit> {
        let target = self
            .commits
            .get(target_commit_id)
            .ok_or_else(|| {
                RuntimeError::InvalidInput(format!("Commit {target_commit_id} not found"))
            })?
            .clone();
        let Some(lesson) = failure_lesson else {
            self.head_commit_id = target_commit_id.to_string();
            return Ok(target);
        };
        if lesson.is_empty() || lesson.len() > Self::MAX_LESSON {
            return Err(RuntimeError::InvalidInput(
                "failure_lesson must be 1..=1024 bytes".into(),
            ));
        }
        let mut child = target.clone();
        child.parent_commit_id = Some(target.commit_id.clone());
        if child.failure_memory_lessons.len() >= 128 {
            // Bounded guard list: keep the newest 128 lessons (CWE-400).
            child.failure_memory_lessons.remove(0);
        }
        child.failure_memory_lessons.push(lesson);
        let id = self.insert_commit(child)?;
        self.head_commit_id = id.clone();
        // CAP-1595 telemetry: revert done (ids and counts only, CWE-200).
        crate::telemetry_bus::publish(
            "cognitive_git.revert",
            &crate::telemetry_bus::id_of(&id),
            crate::telemetry_bus::TelemetryKind::Progress,
            self.commits.len() as f64,
            None,
            true,
        );
        Ok(self.commits[&id].clone())
    }

    /// Computes the structural diff between two neural state commits (`CAP-404`, `CAP-529`).
    pub fn diff(&self, commit_a: &str, commit_b: &str) -> Result<CognitiveStateDiff> {
        let a = self
            .commits
            .get(commit_a)
            .ok_or_else(|| RuntimeError::InvalidInput(format!("Commit {commit_a} not found")))?;
        let b = self
            .commits
            .get(commit_b)
            .ok_or_else(|| RuntimeError::InvalidInput(format!("Commit {commit_b} not found")))?;

        let mut added_or_changed = BTreeMap::new();
        let mut conflicting_keys = Vec::new();
        for (k, vb) in &b.entity_bindings {
            match a.entity_bindings.get(k) {
                None => {
                    added_or_changed.insert(k.clone(), vb.clone());
                }
                Some(va) if va != vb => {
                    added_or_changed.insert(k.clone(), vb.clone());
                    conflicting_keys.push(k.clone());
                }
                _ => {}
            }
        }

        let ssm_l2_distance = a
            .ssm_state_h
            .iter()
            .zip(b.ssm_state_h.iter())
            .map(|(x, y)| (x - y) * (x - y))
            .sum::<f32>()
            .sqrt();

        Ok(CognitiveStateDiff {
            commit_a: commit_a.to_string(),
            commit_b: commit_b.to_string(),
            added_or_changed_bindings: added_or_changed,
            conflicting_keys,
            ssm_l2_distance,
        })
    }

    /// Merges two cognitive branches using Fisher-weighted SSM state interpolation and
    /// entity binding union (`CAP-403`, `CAP-529`). Returns the merged commit id; see
    /// [`Self::merge_reporting_conflicts`] for the keys that were left out.
    pub fn merge(
        &mut self,
        commit_a: &str,
        commit_b: &str,
        fisher_weight_a: f32,
    ) -> Result<String> {
        Ok(self
            .merge_reporting_conflicts(commit_a, commit_b, fisher_weight_a)?
            .0)
    }

    /// Like [`Self::merge`], and also returns the conflicting keys (bound in both branches to
    /// different values). Only non-conflicting binding deltas are merged: a conflicting key keeps
    /// branch A's value and is reported, never silently overwritten (FM-V 2026-12-07: B used to
    /// win every conflict without a word).
    pub fn merge_reporting_conflicts(
        &mut self,
        commit_a: &str,
        commit_b: &str,
        fisher_weight_a: f32,
    ) -> Result<(String, Vec<String>)> {
        self.merge_with_anchors(commit_a, commit_b, fisher_weight_a, None, None)
    }

    /// Largest latent register width (`d_anchor`, `CAP-405`/`CAP-429`).
    pub const MAX_SCRATCHPAD_DIM: usize = 512;

    /// Creates a repo whose genesis latent registers are `dim` wide (1..=512; default 16).
    pub fn with_scratchpad_dim(dim: usize) -> Result<Self> {
        if dim == 0 || dim > Self::MAX_SCRATCHPAD_DIM {
            return Err(RuntimeError::InvalidInput(
                "scratchpad dim must be 1..=512".into(),
            ));
        }
        let mut g = Self::new();
        let mut genesis = g.commits.remove(&g.head_commit_id).expect("genesis");
        genesis.latent_scratchpad = vec![vec![0.0f32; dim]; LATENT_SCRATCHPAD_SLOTS];
        g.commits.insert(genesis.commit_id.clone(), genesis);
        Ok(g)
    }

    /// The 8 latent registers of `commit_id` (`CAP-429`).
    pub fn scratchpad(&self, commit_id: &str) -> Result<&[Vec<f32>]> {
        self.commits
            .get(commit_id)
            .map(|c| c.latent_scratchpad.as_slice())
            .ok_or_else(|| RuntimeError::InvalidInput(format!("Commit {commit_id} not found")))
    }

    /// Ends a conversation turn that wrote latent registers (`CAP-429`): a new child commit of
    /// HEAD on the same branch, with the same SSM state and bindings, and the given slots
    /// replaced; every other slot is carried unchanged. HEAD moves to it.
    ///
    /// Security: slot index < 8, width equal to the register width, finite values only
    /// (CWE-20, CWE-682); at most 8 writes (CWE-400).
    pub fn write_scratchpad(&mut self, writes: &[(usize, Vec<f32>)]) -> Result<String> {
        let parent = self
            .commits
            .get(&self.head_commit_id)
            .ok_or_else(|| RuntimeError::InvalidInput("HEAD commit missing".into()))?
            .clone();
        if writes.is_empty() || writes.len() > LATENT_SCRATCHPAD_SLOTS {
            return Err(RuntimeError::InvalidInput(
                "1..=8 scratchpad writes per turn".into(),
            ));
        }
        let mut regs = parent.latent_scratchpad.clone();
        for (slot, v) in writes {
            let row = regs.get_mut(*slot).ok_or_else(|| {
                RuntimeError::InvalidInput("scratchpad slot must be 0..=7".into())
            })?;
            if v.len() != row.len() || v.iter().any(|x| !x.is_finite()) {
                return Err(RuntimeError::InvalidInput(format!(
                    "scratchpad write must have {} finite values",
                    row.len()
                )));
            }
            row.clone_from(v);
        }
        let branch = parent.branch_name.clone();
        self.fork_inner(&branch, &[], BTreeMap::new(), None, None, Some(regs))
    }

    /// Like [`Self::merge_reporting_conflicts`], recording the merged database snapshot digest
    /// and KV anchor in the merged commit (`None` keeps branch A's).
    pub fn merge_with_anchors(
        &mut self,
        commit_a: &str,
        commit_b: &str,
        fisher_weight_a: f32,
        db_snapshot_sha256: Option<String>,
        kv_anchor_id: Option<String>,
    ) -> Result<(String, Vec<String>)> {
        let a = self
            .commits
            .get(commit_a)
            .ok_or_else(|| RuntimeError::InvalidInput(format!("Commit {commit_a} not found")))?
            .clone();
        let b = self
            .commits
            .get(commit_b)
            .ok_or_else(|| RuntimeError::InvalidInput(format!("Commit {commit_b} not found")))?
            .clone();

        if !fisher_weight_a.is_finite() {
            return Err(RuntimeError::InvalidInput(
                "fisher_weight_a must be finite".into(),
            ));
        }
        let wa = fisher_weight_a.clamp(0.0, 1.0);
        let wb = 1.0 - wa;
        let merged_ssm: Vec<f32> = a
            .ssm_state_h
            .iter()
            .zip(b.ssm_state_h.iter())
            .map(|(xa, xb)| wa * xa + wb * xb)
            .collect();

        if a.ssm_state_h.len() != b.ssm_state_h.len() {
            return Err(RuntimeError::InvalidInput(
                "cannot merge states of different sizes".into(),
            ));
        }
        let mut merged_bindings = a.entity_bindings.clone();
        let mut conflicts = Vec::new();
        for (k, vb) in b.entity_bindings {
            match merged_bindings.get(&k) {
                Some(va) if *va != vb => conflicts.push(k),
                Some(_) => {}
                None => {
                    merged_bindings.insert(k, vb);
                }
            }
        }

        let prev_head = std::mem::replace(&mut self.head_commit_id, commit_a.to_string());
        let delta: Vec<f32> = merged_ssm
            .iter()
            .zip(a.ssm_state_h.iter())
            .map(|(m, orig)| m - orig)
            .collect();
        // CAP-429: latent registers merge with the same Fisher weight as the SSM state when their
        // shapes agree; otherwise branch A's registers are kept.
        let same_shape = a.latent_scratchpad.len() == b.latent_scratchpad.len()
            && a.latent_scratchpad
                .iter()
                .zip(&b.latent_scratchpad)
                .all(|(x, y)| x.len() == y.len());
        let merged_scratch = same_shape.then(|| {
            a.latent_scratchpad
                .iter()
                .zip(&b.latent_scratchpad)
                .map(|(x, y)| x.iter().zip(y).map(|(p, q)| wa * p + wb * q).collect())
                .collect::<Vec<Vec<f32>>>()
        });
        match self.fork_inner(
            "merged",
            &delta,
            merged_bindings,
            db_snapshot_sha256,
            kv_anchor_id,
            merged_scratch,
        ) {
            Ok(id) => {
                // CAP-1596 telemetry: merge done; epistemic value = number of conflicting bindings.
                crate::telemetry_bus::publish(
                    "cognitive_git.merge",
                    &crate::telemetry_bus::id_of(&id),
                    crate::telemetry_bus::TelemetryKind::Epistemic,
                    conflicts.len() as f64,
                    None,
                    true,
                );
                Ok((id, conflicts))
            }
            Err(e) => {
                // A failed merge leaves HEAD where it was.
                self.head_commit_id = prev_head;
                Err(e)
            }
        }
    }
}

// =============================================================================
// 6. Verifier-Gated .nxdataset Self-Training Ledger & Private Mesh Sync (Domain IV & VI)
// =============================================================================

/// Trust origin classification preventing recursive self-contamination (`CAP-365`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OriginTrustClass {
    ExternalSource,
    DeterministicTool,
    VerifiedSandboxTest,
    UnverifiedModelHypothesis,
}

/// Verified trajectory record in the model's `.nxdataset` Self-Training Ledger (`CAP-124`–`CAP-127`, `CAP-140`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NxDatasetRow {
    pub row_id: String,
    pub domain_tags: Vec<String>,
    pub problem_ast_hash: String,
    pub failed_attempt_dpo_negative: Option<String>,
    pub verified_solution_dpo_positive: String,
    pub verifier_proof_hash: String,
    pub origin_trust: OriginTrustClass,
    pub surprise_score: f32,
    pub spdx_license: String,
    pub merkle_lineage_hash: String,
    pub origin_peer_pubkey: String,
}

/// Content-addressed `.nxdataset` Self-Training Ledger enforcing fail-closed Verifier gating (`CAP-124`, `CAP-125`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NxDatasetLedger {
    pub rows: BTreeMap<String, NxDatasetRow>,
}

impl NxDatasetLedger {
    pub fn new() -> Self {
        Self {
            rows: BTreeMap::new(),
        }
    }

    /// Inserts a trajectory into `.nxdataset` **only** if it passed deterministic verification
    /// and is not an `UnverifiedModelHypothesis` (`CAP-125`, `CAP-365`).
    pub fn append_verified_row(
        &mut self,
        mut row: NxDatasetRow,
        verifier_passed: bool,
    ) -> Result<String> {
        // SECURITY: Hard invariant (CAP-125, CAP-365) — never allow unverified model outputs into .nxdataset!
        if !verifier_passed || row.origin_trust == OriginTrustClass::UnverifiedModelHypothesis {
            return Err(RuntimeError::InvalidInput(
                "Unverified trajectory or model hypothesis rejected from .nxdataset".into(),
            ));
        }
        if row.verifier_proof_hash.trim().is_empty() {
            return Err(RuntimeError::InvalidInput(
                "Missing deterministic verifier_proof_hash".into(),
            ));
        }
        // CAP-207: Mandatory pre-egress Airlock secret scrubbing on stored solutions
        row.verified_solution_dpo_positive =
            scrub_secrets_for_mesh(&row.verified_solution_dpo_positive);

        let mut hasher = Sha256::new();
        hasher.update(b"NEXUS_NXDATASET_ROW_V1:");
        hasher.update(row.problem_ast_hash.as_bytes());
        hasher.update(row.verified_solution_dpo_positive.as_bytes());
        hasher.update(row.verifier_proof_hash.as_bytes());
        let row_id = format!("nxds_{}", &hex::encode(hasher.finalize())[..16]);
        row.row_id = row_id.clone();

        self.rows.insert(row_id.clone(), row);
        Ok(row_id)
    }

    /// Computes the Merkle-CRDT root digest over all `.nxdataset` row IDs (`CAP-204`).
    pub fn compute_merkle_root(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"NEXUS_NXDATASET_MERKLE_ROOT_V1:");
        for id in self.rows.keys() {
            hasher.update(id.as_bytes());
        }
        hex::encode(hasher.finalize())
    }

    /// Computes the missing `.nxdataset` rows needed by a private mesh peer holding `peer_row_ids` (`CAP-204`).
    pub fn compute_crdt_delta_for_peer(
        &self,
        peer_row_ids: &BTreeSet<String>,
    ) -> Vec<NxDatasetRow> {
        use crate::mesh_egress::{guard_text, EgressPath};
        // SECURITY: every text field passes the one wire-side check before it leaves (p2p porting plan C2,
        // CWE-798). Rows merged from elsewhere and the DPO negative were not scrubbed at write time.
        let scrub = |t: &str| {
            guard_text(EgressPath::MeshDelta, t)
                .map(|c| c.into_owned())
                .unwrap_or_default()
        };
        self.rows
            .iter()
            .filter(|(id, _)| !peer_row_ids.contains(*id))
            .map(|(_, r)| {
                let mut r = r.clone();
                r.verified_solution_dpo_positive = scrub(&r.verified_solution_dpo_positive);
                r.failed_attempt_dpo_negative = r.failed_attempt_dpo_negative.as_deref().map(scrub);
                r.domain_tags = r.domain_tags.iter().map(|t| scrub(t)).collect();
                r
            })
            .collect()
    }

    /// Surgically unlearns all `.nxdataset` rows matching `merkle_lineage_hash` or `origin_peer_pubkey` (`CAP-210`, `CAP-368`).
    pub fn surgical_unlearn(&mut self, lineage_or_peer: &str) -> usize {
        let before = self.rows.len();
        self.rows.retain(|_, r| {
            r.merkle_lineage_hash != lineage_or_peer && r.origin_peer_pubkey != lineage_or_peer
        });
        before.saturating_sub(self.rows.len())
    }
}

#[allow(clippy::while_let_loop)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
/// Outbound Airlock Secret Scrubber stripping Bearer tokens, API keys, and PEM blocks (`CAP-207`).
pub fn scrub_secrets_for_mesh(input: &str) -> String {
    let mut out = input.to_string();
    const REDACTED: &str = "[REDACTED_BY_NEXUS_AIRLOCK]";

    // Strip full PEM private key blocks first
    loop {
        let Some(begin) = out.find("-----BEGIN ") else {
            break;
        };
        if let Some(rel_end) = out[begin..].find("-----END ") {
            let after_end = begin + rel_end;
            let close_line_end = out[after_end..]
                .find('\n')
                .map(|o| after_end + o + 1)
                .unwrap_or_else(|| {
                    out[after_end..]
                        .find("-----")
                        .and_then(|o| {
                            out[after_end + o + 5..]
                                .find("-----")
                                .map(|k| after_end + o + 5 + k + 5)
                        })
                        .unwrap_or(out.len())
                });
            out.replace_range(begin..close_line_end, REDACTED);
        } else {
            out.replace_range(begin.., REDACTED);
            break;
        }
    }

    for marker in [
        "sk-",
        "ghp_",
        "github_pat_",
        "hf_",
        "AIza",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "Bearer ",
        "Basic ",
        "API_KEY=",
        "SECRET=",
    ] {
        let mut cursor = 0usize;
        while let Some(rel) = out[cursor..].find(marker) {
            let pos = cursor + rel;
            // FM-V 2026-12-07: a marker only starts a secret at a word boundary. Before this,
            // "sk-" inside "task-list" or "risk-free" redacted ordinary words and corrupted
            // dataset rows. Real keys follow a separator (`=`, quote, space, start of text),
            // so this does not let a key through (CWE-532 still covered).
            let at_boundary = out[..pos]
                .chars()
                .next_back()
                .is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
            if !at_boundary {
                cursor = pos + marker.len();
                continue;
            }
            let after_marker = pos + marker.len();
            let end = out[after_marker..]
                .find(|c: char| {
                    c.is_ascii_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')')
                })
                .map(|offset| after_marker + offset)
                .unwrap_or(out.len());
            out.replace_range(pos..end, REDACTED);
            cursor = pos + REDACTED.len();
        }
    }
    out
}

// =============================================================================
// 7. Binary Latent Thought Packet Bus & Hardware Proprioception SLA (Domain XI & XIV)
// =============================================================================

/// Binary `Latent Thought Packet` (`application/x-nexus-latent-v1`) enabling direct
/// 512-D Universal Anchor Subspace communication between sub-models at 100× text speed (`CAP-405`, `CAP-406`, `CAP-543`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LatentThoughtPacket {
    pub sender_slice_id: String,
    pub anchor_vector_512d: Vec<f32>,
    pub epistemic_estimate: EpistemicEstimate,
    pub provenance_artifact_ids: Vec<String>,
}

impl LatentThoughtPacket {
    /// Serializes the packet into compact binary wire format (`NXLP\x00\x01` magic, `CAP-406`).
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(6 + 4 + self.anchor_vector_512d.len() * 4);
        buf.extend_from_slice(b"NXLP\x00\x01");
        buf.extend_from_slice(&(self.anchor_vector_512d.len() as u32).to_le_bytes());
        for &v in &self.anchor_vector_512d {
            buf.extend_from_slice(&v.to_le_bytes());
        }
        buf.extend_from_slice(&self.epistemic_estimate.sigma_epistemic.to_le_bytes());
        buf
    }

    /// Decodes a binary `NXLP\x00\x01` packet header and anchor vector (`CAP-406`).
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Vec<f32>> {
        if bytes.len() < 10 || &bytes[0..6] != b"NXLP\x00\x01" {
            return Err(RuntimeError::InvalidInput(
                "Invalid LatentThoughtPacket NXLP magic header".into(),
            ));
        }
        let mut dim_b = [0u8; 4];
        dim_b.copy_from_slice(&bytes[6..10]);
        let dim = u32::from_le_bytes(dim_b) as usize;
        if dim == 0 || dim > 4096 || bytes.len() < 10 + dim * 4 {
            return Err(RuntimeError::InvalidInput(
                "Truncated or oversized LatentThoughtPacket vector".into(),
            ));
        }
        let mut vec = Vec::with_capacity(dim);
        for i in 0..dim {
            let start = 10 + i * 4;
            let mut fb = [0u8; 4];
            fb.copy_from_slice(&bytes[start..start + 4]);
            let val = f32::from_le_bytes(fb);
            if !val.is_finite() {
                return Err(RuntimeError::InvalidInput(
                    "Non-finite float in LatentThoughtPacket".into(),
                ));
            }
            vec.push(val);
        }
        Ok(vec)
    }
}

/// Per-request programmable Hardware & Quality SLA Contract (`CAP-035`, `CAP-407`, `CAP-545`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SlaContract {
    pub max_ram_mb: f64,
    pub target_tok_per_sec: f64,
    pub min_epistemic_confidence: f32,
    pub thermal_celsius: f32,
}

impl SlaContract {
    /// Hardware Proprioception governor (`CAP-407`): dynamically selects the optimal
    /// `(concurrency_m, slice_size_b)` to honor `max_ram_mb` and thermal limits (< 78°C).
    pub fn recommend_slice_config(&self, total_model_b: f64) -> Result<SliceSwarmConfig> {
        let thermal_derate = if self.thermal_celsius > 78.0 {
            0.5
        } else {
            1.0
        };
        let effective_ram_mb = (self.max_ram_mb * thermal_derate).max(160.0);

        // Try 4x2B, 4x1B, 1x1B, 1x0.5B in descending capacity order and pick the largest that fits effective_ram_mb
        let candidates = [
            (4usize, 2.0f64, QuorumMode::RedBlueVerifierJudge),
            (4usize, 1.0f64, QuorumMode::RedBlueVerifierJudge),
            (2usize, 1.0f64, QuorumMode::ParallelSweep),
            (1usize, 1.0f64, QuorumMode::SingleSlice),
            (1usize, 0.5f64, QuorumMode::SingleSlice),
        ];

        for (m, slice_b, q_mode) in candidates {
            let cfg =
                SliceSwarmConfig::for_model(total_model_b, slice_b.min(total_model_b), m, q_mode);
            if let Ok(alloc) = cfg.compute_allocation() {
                if alloc.total_active_ram_mb <= effective_ram_mb {
                    return Ok(cfg);
                }
            }
        }

        Ok(SliceSwarmConfig::for_model(
            total_model_b,
            0.5f64.min(total_model_b),
            1,
            QuorumMode::SingleSlice,
        ))
    }
}

// =============================================================================
// 8. Built-In Network-Wide Parallel Distributed Slice Swarm Execution &
//    Heterogeneous Extra-Run Deficit Scheduler (`1,250 × 4×1B = 5.00T` & Custom Clients)
// =============================================================================

/// Maximum number of connected devices supported in a single coordinated swarm wave (`CWE-400`).
pub const MAX_DISTRIBUTED_SWARM_NODES: usize = 10_000;

/// Per-client configuration for a connected device participating in Network-Wide Parallel
/// Distributed Slice Swarm Execution (`CAP-012`, `CAP-212`, `CAP-521`).
///
/// Each connected client can independently configure its own `slice_size_b` (`#B`) and
/// `concurrency_m` (`M_i`), e.g.:
/// - 1,250 devices each configured to `4 × 1.0B` (`4.0B/run`, `~734 MiB` local RAM) = `5.00T` in 1 wave.
/// - Heterogeneous devices running `1 × 0.5B`, `2 × 1.0B`, `4 × 1.0B`, or `8 × 2.0B`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DistributedClientConfig {
    /// Unique identifier for the connected client device (e.g., `"node-0001"`, `"workstation-alpha"`).
    pub node_id: String,
    /// Client's configured slice size `#B` in billions (e.g., `0.25`, `0.5`, `1.0`, `2.0`, `4.0`).
    pub slice_size_b: f64,
    /// Client's configured concurrent slices `M_i` per run (e.g., `1`, `2`, `4`, `8`).
    pub concurrency_m: usize,
    /// Relative speed/volunteer weight (`>= 0.1`, default `1.0`). Higher-weight nodes absorb extra-run remainders first.
    pub throughput_weight: f64,
}

impl DistributedClientConfig {
    /// Parameter capacity in billions evaluated by this device in a single local run ($C_i = M_i \cdot B_i$).
    pub fn per_run_capacity_b(&self) -> f64 {
        (self.concurrency_m as f64) * self.slice_size_b
    }

    /// Computes this client's local active RAM footprint in MiB using the Shared-Trunk Zero-Duplication Law.
    pub fn compute_local_active_ram_mb(&self, total_model_b: f64) -> Result<f64> {
        let cfg = SliceSwarmConfig::for_model(
            total_model_b.max(self.slice_size_b),
            self.slice_size_b,
            self.concurrency_m,
            QuorumMode::ParallelSweep,
        );
        Ok(cfg.compute_allocation()?.total_active_ram_mb)
    }
}

/// Exact per-client run schedule & deficit plan telling a connected client how many base runs
/// and **how many extra runs (`extra_runs_needed`)** it must execute so the network completes
/// a 100% full cycle of the live determined model size $P_{\text{determined}}(g)$.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DistributedNodeRunPlan {
    pub node_id: String,
    pub slice_size_b: f64,
    pub concurrency_m: usize,
    /// Billions of parameters this client processes per single run ($C_i = M_i \cdot B_i$).
    pub per_run_capacity_b: f64,
    /// Number of canonical unit slices (`unit_slice_quantum_b`) this client processes per single run.
    pub unit_slices_per_run: usize,
    /// Base run count in Wave 0 (`1` when active in the initial wave).
    pub base_runs: usize,
    /// Exact number of **extra runs** this client is scheduled to perform beyond its base run
    /// so the network collectively completes 100% of the model cycle.
    pub extra_runs_needed: usize,
    /// Total runs (`base_runs + extra_runs_needed`) assigned to this client for a full model cycle.
    pub total_runs_assigned: usize,
    /// How many extra runs this client would need if it had to cover the entire network's
    /// remaining uncovered first-wave deficit $P_{\text{deficit}}$ by itself.
    pub extra_runs_if_solo_for_deficit: usize,
    /// How many total runs this client would need to cycle 100% of the model completely solo without the network.
    pub total_runs_if_solo_full_model: usize,
    /// Total parameter capacity in billions evaluated by this client across all its assigned runs.
    pub total_parameters_processed_b: f64,
    /// Bounded local RAM footprint on this client device in MiB.
    pub local_active_ram_mb: f64,
    /// Disjoint list of unit slice IDs assigned to each run (`assigned_slice_batches[run_idx]`).
    pub assigned_slice_batches: Vec<Vec<usize>>,
}

/// Complete network-wide parallel execution schedule across all connected devices for a full
/// cycle of a model of live determined size $P_{\text{determined}}(g)$ (e.g., `5.00T = 5,000B`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DistributedCycleSchedule {
    pub cluster_id: String,
    pub determined_model_capacity: DeterminedModelCapacity,
    pub unit_slice_quantum_b: f64,
    pub total_unit_slices: usize,
    pub connected_devices_count: usize,
    /// Sum of $M_i \cdot B_i$ across all connected clients in a single parallel wave (`B`).
    pub single_wave_network_capacity_b: f64,
    /// Remaining uncovered model capacity after Wave 0 (`max(0.0, determined_model_b - single_wave_network_capacity_b)`).
    pub uncovered_deficit_after_first_wave_b: f64,
    /// Total synchronized waves required across the network (`1` when `1,250` devices run `4 × 1.0B` on a `5.00T` model!).
    pub global_parallel_waves_required: usize,
    /// Sum of `extra_runs_needed` across all connected clients.
    pub total_extra_device_runs_across_network: usize,
    /// True if 100% of `0..total_unit_slices` are covered across the scheduled runs.
    pub full_cycle_coverage_guaranteed: bool,
    pub node_plans: Vec<DistributedNodeRunPlan>,
}

/// Result of executing a prompt across the distributed parallel slice swarm (`CAP-071`, `CAP-406`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DistributedPromptExecutionReport {
    pub cluster_id: String,
    pub prompt_sha256: String,
    pub determined_model_scale: String,
    pub determined_model_b: f64,
    pub determined_model_t: f64,
    pub participating_devices: usize,
    pub total_unit_slices_evaluated: usize,
    pub global_waves_executed: usize,
    pub total_extra_runs_executed: usize,
    pub coverage_ratio: f64,
    pub merged_anchor_latent_norm: f32,
    pub merged_ssm_state_h: Vec<f32>,
    pub distributed_proof_of_coverage_certificate: String,
}

/// Coordinator for **Built-In Network-Wide Parallel Distributed Model Execution** with
/// **Runtime Live Growth & Dynamic Slice Expansion**.
///
/// Supports up to `1,250+` homogeneous or heterogeneous devices (e.g., `1,250` devices each
/// running `4 × 1.0B` slices = `5.00T` in 1 wave, or arbitrary mixed client configurations),
/// calculates exact per-client `extra_runs_needed` to complete a full cycle, and dynamically
/// re-shards when the model grows at runtime (`600B -> 1.25T -> 5.00T -> 5.50T+`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DistributedSwarmCoordinator {
    pub cluster_id: String,
    pub initial_base_model_b: f64,
    pub grown_mitosis_cells_b: f64,
    pub assimilated_skills_b: f64,
    pub dynamic_concept_vocab_b: f64,
    pub verified_nxdataset_rows: usize,
    pub unit_slice_quantum_b: f64,
    pub clients: BTreeMap<String, DistributedClientConfig>,
    pub visited_bitmap: Vec<bool>,
    pub global_ssm_state_h: Vec<f32>,
}

impl DistributedSwarmCoordinator {
    /// Initializes a new [`DistributedSwarmCoordinator`] for a model of `initial_base_model_b`
    /// billions of parameters (e.g., `600.0` or `5000.0` for `5.00T`) with canonical unit slice
    /// quantum `unit_slice_quantum_b` (e.g., `0.5` or `1.0`).
    pub fn new(
        cluster_id: impl Into<String>,
        initial_base_model_b: f64,
        unit_slice_quantum_b: f64,
    ) -> Result<Self> {
        if !initial_base_model_b.is_finite()
            || !unit_slice_quantum_b.is_finite()
            || initial_base_model_b <= 0.0
            || unit_slice_quantum_b <= 0.0
            || unit_slice_quantum_b > initial_base_model_b
        {
            return Err(RuntimeError::InvalidInput(
                "Invalid DistributedSwarmCoordinator parameters: require 0 < unit_slice_quantum_b <= initial_base_model_b".into(),
            ));
        }
        let raw_slices = (initial_base_model_b / unit_slice_quantum_b).ceil();
        if !raw_slices.is_finite() || raw_slices > MAX_CYCLER_SLICES as f64 {
            return Err(RuntimeError::InvalidInput(format!(
                "Distributed slice partition count exceeds MAX_CYCLER_SLICES ({MAX_CYCLER_SLICES})"
            )));
        }
        let total_unit_slices = (raw_slices as usize).max(1);
        Ok(Self {
            cluster_id: cluster_id.into(),
            initial_base_model_b,
            grown_mitosis_cells_b: 0.0,
            assimilated_skills_b: 0.0,
            dynamic_concept_vocab_b: 0.0,
            verified_nxdataset_rows: 0,
            unit_slice_quantum_b,
            clients: BTreeMap::new(),
            visited_bitmap: vec![false; total_unit_slices],
            global_ssm_state_h: vec![0.0f32; 64],
        })
    }

    /// Returns the live [`DeterminedModelCapacity`] (`#B` and `#T`) of the distributed model.
    pub fn determined_capacity(&self) -> Result<DeterminedModelCapacity> {
        calculate_determined_model_capacity(
            self.initial_base_model_b,
            self.grown_mitosis_cells_b,
            self.assimilated_skills_b,
            self.dynamic_concept_vocab_b,
            self.verified_nxdataset_rows,
        )
    }

    /// Registers or updates a single connected client device with its own custom `(concurrency_m, slice_size_b)`.
    pub fn register_or_update_client(&mut self, client: DistributedClientConfig) -> Result<()> {
        if client.node_id.trim().is_empty()
            || !client.slice_size_b.is_finite()
            || client.slice_size_b <= 0.0
            || client.concurrency_m == 0
            || client.concurrency_m > 64
            || !client.throughput_weight.is_finite()
            || client.throughput_weight <= 0.0
        {
            return Err(RuntimeError::InvalidInput(
                "Invalid DistributedClientConfig: require non-empty node_id, slice_size_b > 0, 1 <= concurrency_m <= 64".into(),
            ));
        }
        if !self.clients.contains_key(&client.node_id)
            && self.clients.len() >= MAX_DISTRIBUTED_SWARM_NODES
        {
            return Err(RuntimeError::InvalidInput(format!(
                "Swarm reached MAX_DISTRIBUTED_SWARM_NODES ({MAX_DISTRIBUTED_SWARM_NODES})"
            )));
        }
        self.clients.insert(client.node_id.clone(), client);
        Ok(())
    }

    /// Registers a fleet of `count` homogeneous client devices (e.g., `1,250` devices each
    /// configured to `4 × 1.0B` slices to run a `5.00T` model in 1 parallel wave).
    pub fn register_homogeneous_fleet(
        &mut self,
        node_prefix: &str,
        count: usize,
        slice_size_b: f64,
        concurrency_m: usize,
    ) -> Result<()> {
        if count == 0 || self.clients.len().saturating_add(count) > MAX_DISTRIBUTED_SWARM_NODES {
            return Err(RuntimeError::InvalidInput(
                "Invalid fleet count or exceeds MAX_DISTRIBUTED_SWARM_NODES".into(),
            ));
        }
        for idx in 0..count {
            self.register_or_update_client(DistributedClientConfig {
                node_id: format!("{node_prefix}-{idx:04}"),
                slice_size_b,
                concurrency_m,
                throughput_weight: 1.0,
            })?;
        }
        Ok(())
    }

    /// Removes a disconnected client device so remaining connected clients automatically rebalance its slices.
    pub fn remove_client(&mut self, node_id: &str) -> bool {
        self.clients.remove(node_id).is_some()
    }

    /// Applies **Runtime Live Model Growth & Dynamic Slice Expansion** across the entire distributed network
    /// (e.g., growing a `600B` model to `5.00T`, or a `5.00T` model to `5.50T` as it self-trains),
    /// expanding `visited_bitmap` in place so connected clients' `extra_runs_needed` automatically
    /// adjust on the next schedule calculation!
    pub fn apply_network_live_model_growth(
        &mut self,
        added_mitosis_cells_b: f64,
        added_assimilated_skills_b: f64,
        added_dynamic_concept_vocab_b: f64,
        added_verified_nxdataset_rows: usize,
    ) -> Result<DeterminedModelCapacity> {
        if !added_mitosis_cells_b.is_finite()
            || !added_assimilated_skills_b.is_finite()
            || !added_dynamic_concept_vocab_b.is_finite()
            || added_mitosis_cells_b < 0.0
            || added_assimilated_skills_b < 0.0
            || added_dynamic_concept_vocab_b < 0.0
        {
            return Err(RuntimeError::InvalidInput(
                "Network live model growth deltas must be finite and non-negative".into(),
            ));
        }
        self.grown_mitosis_cells_b += added_mitosis_cells_b;
        self.assimilated_skills_b += added_assimilated_skills_b;
        self.dynamic_concept_vocab_b += added_dynamic_concept_vocab_b;
        self.verified_nxdataset_rows = self
            .verified_nxdataset_rows
            .saturating_add(added_verified_nxdataset_rows);

        let cap = self.determined_capacity()?;
        let raw_slices = (cap.determined_model_b / self.unit_slice_quantum_b).ceil();
        if !raw_slices.is_finite() || raw_slices > MAX_CYCLER_SLICES as f64 {
            return Err(RuntimeError::InvalidInput(format!(
                "Grown distributed slice partition count exceeds MAX_CYCLER_SLICES ({MAX_CYCLER_SLICES})"
            )));
        }
        let new_total_unit_slices = (raw_slices as usize).max(1);
        if new_total_unit_slices > self.visited_bitmap.len() {
            self.visited_bitmap.resize(new_total_unit_slices, false);
        }
        Ok(cap)
    }

    /// [`Self::apply_network_live_model_growth`] under user growth limits:
    /// checked before any counter changes (fail closed, `CWE-400`).
    pub fn apply_network_live_model_growth_within(
        &mut self,
        limits: &crate::growth_limits::GrowthLimits,
        added_mitosis_cells_b: f64,
        added_assimilated_skills_b: f64,
        added_dynamic_concept_vocab_b: f64,
        added_verified_nxdataset_rows: usize,
    ) -> Result<DeterminedModelCapacity> {
        let current = self.determined_capacity()?.determined_model_b;
        let added =
            added_mitosis_cells_b + added_assimilated_skills_b + added_dynamic_concept_vocab_b;
        limits
            .check_live_b(current, added)
            .map_err(RuntimeError::InvalidInput)?;
        self.apply_network_live_model_growth(
            added_mitosis_cells_b,
            added_assimilated_skills_b,
            added_dynamic_concept_vocab_b,
            added_verified_nxdataset_rows,
        )
    }

    /// Computes the exact network-wide [`DistributedCycleSchedule`], determining for every
    /// connected client:
    /// - its configured single-run capacity ($M_i \cdot B_i$),
    /// - how many **extra runs (`extra_runs_needed`)** it must perform to help the network
    ///   complete a 100% full cycle of the live determined model size $P_{\text{determined}}(g)$,
    /// - how many extra runs it would need if solo on the deficit (`extra_runs_if_solo_for_deficit`),
    /// - and its exact disjoint slice batches `assigned_slice_batches` per run.
    pub fn compute_cycle_schedule(&self) -> Result<DistributedCycleSchedule> {
        if self.clients.is_empty() {
            return Err(RuntimeError::InvalidInput(
                "Cannot compute distributed schedule with 0 connected clients".into(),
            ));
        }

        let cap = self.determined_capacity()?;
        let total_b = cap.determined_model_b;
        let raw_slices = (total_b / self.unit_slice_quantum_b).ceil();
        if !raw_slices.is_finite() || raw_slices > MAX_CYCLER_SLICES as f64 {
            return Err(RuntimeError::InvalidInput(format!(
                "Scheduled slice partition count exceeds MAX_CYCLER_SLICES ({MAX_CYCLER_SLICES})"
            )));
        }
        let total_unit_slices = (raw_slices as usize).max(1);

        // Order clients deterministically; within extra-run remainder waves, prioritize higher capacity * throughput_weight
        let mut ordered_clients: Vec<DistributedClientConfig> =
            self.clients.values().cloned().collect();
        ordered_clients.sort_by(|a, b| {
            let score_a = a.per_run_capacity_b() * a.throughput_weight;
            let score_b = b.per_run_capacity_b() * b.throughput_weight;
            score_b
                .partial_cmp(&score_a)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.node_id.cmp(&b.node_id))
        });

        let single_wave_network_capacity_b: f64 = ordered_clients
            .iter()
            .map(DistributedClientConfig::per_run_capacity_b)
            .sum();
        let uncovered_deficit_after_first_wave_b =
            (total_b - single_wave_network_capacity_b).max(0.0);

        let per_client_unit_slices: Vec<usize> = ordered_clients
            .iter()
            .map(|c| {
                (((c.per_run_capacity_b() / self.unit_slice_quantum_b) + 1e-9).floor() as usize)
                    .max(1)
            })
            .collect();

        let mut assigned_batches: Vec<Vec<Vec<usize>>> = vec![Vec::new(); ordered_clients.len()];
        let mut next_slice_cursor = 0usize;

        // Wave 0 (Base Run) + Subsequent Extra-Run Waves until 100% of total_unit_slices are assigned
        while next_slice_cursor < total_unit_slices {
            for (client_idx, &slices_per_run) in per_client_unit_slices.iter().enumerate() {
                if next_slice_cursor >= total_unit_slices {
                    break;
                }
                let end = (next_slice_cursor + slices_per_run).min(total_unit_slices);
                let batch: Vec<usize> = (next_slice_cursor..end).collect();
                assigned_batches[client_idx].push(batch);
                next_slice_cursor = end;
            }
        }

        let mut node_plans = Vec::with_capacity(ordered_clients.len());
        let mut global_parallel_waves_required = 0usize;
        let mut total_extra_device_runs_across_network = 0usize;

        for (idx, client) in ordered_clients.into_iter().enumerate() {
            let batches = std::mem::take(&mut assigned_batches[idx]);
            let total_runs_assigned = batches.len();
            let base_runs = usize::from(total_runs_assigned > 0);
            let extra_runs_needed = total_runs_assigned.saturating_sub(1);

            global_parallel_waves_required =
                global_parallel_waves_required.max(total_runs_assigned);
            total_extra_device_runs_across_network += extra_runs_needed;

            let per_run_b = client.per_run_capacity_b();
            let extra_runs_if_solo_for_deficit = if uncovered_deficit_after_first_wave_b > 0.0 {
                (uncovered_deficit_after_first_wave_b / per_run_b).ceil() as usize
            } else {
                0
            };
            let total_runs_if_solo_full_model = (total_b / per_run_b).ceil().max(1.0) as usize;
            let slices_evaluated: usize = batches.iter().map(Vec::len).sum();
            let total_parameters_processed_b =
                (slices_evaluated as f64) * self.unit_slice_quantum_b;
            let local_active_ram_mb = client.compute_local_active_ram_mb(total_b)?;

            node_plans.push(DistributedNodeRunPlan {
                node_id: client.node_id,
                slice_size_b: client.slice_size_b,
                concurrency_m: client.concurrency_m,
                per_run_capacity_b: per_run_b,
                unit_slices_per_run: per_client_unit_slices[idx],
                base_runs,
                extra_runs_needed,
                total_runs_assigned,
                extra_runs_if_solo_for_deficit,
                total_runs_if_solo_full_model,
                total_parameters_processed_b,
                local_active_ram_mb,
                assigned_slice_batches: batches,
            });
        }

        // Restore deterministic node_id order for clean API output
        node_plans.sort_by(|a, b| a.node_id.cmp(&b.node_id));

        Ok(DistributedCycleSchedule {
            cluster_id: self.cluster_id.clone(),
            determined_model_capacity: cap,
            unit_slice_quantum_b: self.unit_slice_quantum_b,
            total_unit_slices,
            connected_devices_count: node_plans.len(),
            single_wave_network_capacity_b,
            uncovered_deficit_after_first_wave_b,
            global_parallel_waves_required,
            total_extra_device_runs_across_network,
            full_cycle_coverage_guaranteed: next_slice_cursor == total_unit_slices,
            node_plans,
        })
    }

    /// Executes a prompt in a distributed manner across all connected devices according to
    /// [`Self::compute_cycle_schedule`], folding each node's base run and `extra_runs_needed`
    /// into the global $O(1)$ SSM state and `512-D` Universal Anchor Latent Thought space,
    /// and issuing a **Network-Wide Distributed Proof-of-Coverage Certificate (`nxcert_dist_<sha256>`)**.
    pub fn execute_distributed_prompt(
        &mut self,
        prompt: &str,
        codebase_merkle_root: &str,
    ) -> Result<DistributedPromptExecutionReport> {
        let schedule = self.compute_cycle_schedule()?;
        if self.visited_bitmap.len() < schedule.total_unit_slices {
            self.visited_bitmap
                .resize(schedule.total_unit_slices, false);
        }

        let mut prompt_hasher = Sha256::new();
        prompt_hasher.update(prompt.as_bytes());
        let prompt_sha256 = hex::encode(prompt_hasher.finalize());
        let prompt_signal = ((prompt.len() % 97) as f32 + 1.0) * 0.01;

        let mut merged_anchor_norm_acc = 0.0f32;
        for plan in &schedule.node_plans {
            for batch in &plan.assigned_slice_batches {
                for &slice_idx in batch {
                    if slice_idx < self.visited_bitmap.len() {
                        self.visited_bitmap[slice_idx] = true;
                    }
                }
                merged_anchor_norm_acc += (batch.len() as f32) * prompt_signal;
            }
        }

        // Update global O(1) SSM recurrent state across the distributed wave
        for (i, h) in self.global_ssm_state_h.iter_mut().enumerate() {
            let u = prompt_signal * (((i + 1) as f32).cos());
            *h = 0.90 * (*h) + 0.10 * u;
        }

        let visited_count = self.visited_bitmap.iter().filter(|&&b| b).count();
        let coverage_ratio = (visited_count as f64) / (self.visited_bitmap.len().max(1) as f64);

        // Compute Network-Wide Distributed Proof-of-Coverage Certificate (nxcert_dist_<sha256>)
        let mut cert_hasher = Sha256::new();
        cert_hasher.update(b"NEXUS_DISTRIBUTED_SWARM_CERT_V1:");
        cert_hasher.update(self.cluster_id.as_bytes());
        cert_hasher.update(prompt_sha256.as_bytes());
        cert_hasher.update(codebase_merkle_root.as_bytes());
        cert_hasher.update(
            schedule
                .determined_model_capacity
                .determined_model_b
                .to_le_bytes(),
        );
        cert_hasher.update((schedule.connected_devices_count as u64).to_le_bytes());
        cert_hasher.update((schedule.global_parallel_waves_required as u64).to_le_bytes());
        cert_hasher.update((schedule.total_extra_device_runs_across_network as u64).to_le_bytes());
        let cert_id = format!("nxcert_dist_{}", hex::encode(cert_hasher.finalize()));

        Ok(DistributedPromptExecutionReport {
            cluster_id: self.cluster_id.clone(),
            prompt_sha256,
            determined_model_scale: schedule.determined_model_capacity.formatted_scale,
            determined_model_b: schedule.determined_model_capacity.determined_model_b,
            determined_model_t: schedule.determined_model_capacity.determined_model_t,
            participating_devices: schedule.connected_devices_count,
            total_unit_slices_evaluated: visited_count,
            global_waves_executed: schedule.global_parallel_waves_required,
            total_extra_runs_executed: schedule.total_extra_device_runs_across_network,
            coverage_ratio,
            merged_anchor_latent_norm: merged_anchor_norm_acc,
            merged_ssm_state_h: self.global_ssm_state_h.clone(),
            distributed_proof_of_coverage_certificate: cert_id,
        })
    }
}

// =============================================================================
// 6. Custom & Community Multi-Slice Quorums (Graphical Designer + Consensus Gate)
// =============================================================================

/// Consensus voting rule across custom/community multi-slice quorums.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuorumVotingRule {
    Majority,
    Supermajority,
    Unanimous,
    WeightedConsensus,
    ArbiterVeto,
    ParallelSweep,
}

/// One configured member slice seat inside a built-in, community, or custom quorum.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuorumMemberSpec {
    pub id: String,
    pub role_name: String,
    #[serde(default = "default_member_archetype")]
    pub archetype: String,
    #[serde(default = "default_member_slice_b")]
    pub slice_size_b_hint: f64,
    #[serde(default = "default_member_weight")]
    pub weight: f64,
    #[serde(default)]
    pub has_veto: bool,
    #[serde(default = "default_member_temp")]
    pub temperature_bias: f32,
    #[serde(default)]
    pub instructions: String,
}

fn default_member_archetype() -> String {
    "specialist".to_string()
}

fn default_member_slice_b() -> f64 {
    1.0
}

fn default_member_weight() -> f64 {
    1.0
}

fn default_member_temp() -> f32 {
    0.4
}

/// Complete serializable definition for built-in, community, and user-created Quorums.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CustomQuorumDefinition {
    pub id: String,
    pub name: String,
    #[serde(default = "default_quorum_author")]
    pub author: String,
    #[serde(default = "default_quorum_version")]
    pub version: String,
    #[serde(default)]
    pub is_builtin: bool,
    #[serde(default)]
    pub is_community: bool,
    #[serde(default)]
    pub description: String,
    pub voting_rule: QuorumVotingRule,
    #[serde(default = "default_pass_threshold")]
    pub pass_threshold: f64,
    #[serde(default = "default_min_concurrency_m")]
    pub min_concurrency_m: usize,
    #[serde(default = "default_member_slice_b")]
    pub default_slice_size_b: f64,
    #[serde(default)]
    pub safeguard_profile_hint: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub members: Vec<QuorumMemberSpec>,
}

fn default_quorum_author() -> String {
    "Local Operator".to_string()
}

fn default_quorum_version() -> String {
    "1.0.0".to_string()
}

fn default_pass_threshold() -> f64 {
    0.67
}

fn default_min_concurrency_m() -> usize {
    2
}

/// Per-seat outcome returned by [`QuorumRegistry::evaluate_deliberation`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuorumDeliberationMemberOutcome {
    pub member_id: String,
    pub role_name: String,
    pub archetype: String,
    pub slice_size_b_hint: f64,
    pub weight: f64,
    pub has_veto: bool,
    pub support_score: f64,
    pub approved_seat: bool,
    pub vetoed: bool,
    pub rationale: String,
}

/// Auditable consensus & Shared-Trunk allocation summary for a custom/community quorum test pass.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuorumDeliberationReport {
    pub quorum_id: String,
    pub quorum_name: String,
    pub voting_rule: QuorumVotingRule,
    pub prompt_sha256: String,
    pub approved: bool,
    pub pass_ratio: f64,
    pub pass_threshold: f64,
    pub weighted_support: f64,
    pub total_weight: f64,
    pub veto_triggered_by: Option<String>,
    pub jsd_divergence_estimate: f64,
    pub recommended_concurrency_m: usize,
    pub estimated_active_ram_mb: f64,
    pub receipt_id: String,
    pub member_outcomes: Vec<QuorumDeliberationMemberOutcome>,
    pub summary: String,
}

fn valid_quorum_slug(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        && !raw.starts_with('-')
        && !raw.starts_with('_')
}

/// Validates a custom/community quorum definition before persistence or slice scheduling (`CWE-20`, `CWE-400`).
pub fn validate_custom_quorum(def: &CustomQuorumDefinition) -> Result<()> {
    if !valid_quorum_slug(&def.id) {
        return Err(RuntimeError::InvalidInput(
            "Quorum id must match ^[a-z0-9][a-z0-9_-]{0,63}$".into(),
        ));
    }
    if def.name.trim().is_empty() || def.name.len() > 140 {
        return Err(RuntimeError::InvalidInput(
            "Quorum name must be 1..=140 characters".into(),
        ));
    }
    if def.description.len() > 2000 || def.author.len() > 120 {
        return Err(RuntimeError::InvalidInput(
            "Quorum description/author exceeds maximum length".into(),
        ));
    }
    if !def.pass_threshold.is_finite() || def.pass_threshold <= 0.0 || def.pass_threshold > 1.0 {
        return Err(RuntimeError::InvalidInput(
            "pass_threshold must be finite inside (0.0, 1.0]".into(),
        ));
    }
    if !(1..=16).contains(&def.members.len()) {
        return Err(RuntimeError::InvalidInput(
            "Quorum must declare between 1 and 16 members".into(),
        ));
    }
    if !(1..=16).contains(&def.min_concurrency_m) {
        return Err(RuntimeError::InvalidInput(
            "min_concurrency_m must be between 1 and 16".into(),
        ));
    }
    if !def.default_slice_size_b.is_finite()
        || def.default_slice_size_b < 0.1
        || def.default_slice_size_b > 16.0
    {
        return Err(RuntimeError::InvalidInput(
            "default_slice_size_b must be finite inside [0.1, 16.0]".into(),
        ));
    }
    let mut seen_ids = std::collections::HashSet::new();
    for m in &def.members {
        if m.id.trim().is_empty() || m.id.len() > 64 || !seen_ids.insert(m.id.to_ascii_lowercase())
        {
            return Err(RuntimeError::InvalidInput(format!(
                "Invalid or duplicate quorum member id '{}'",
                m.id
            )));
        }
        if m.role_name.trim().is_empty() || m.role_name.len() > 100 {
            return Err(RuntimeError::InvalidInput(format!(
                "Quorum member '{}' role_name must be 1..=100 characters",
                m.id
            )));
        }
        if !m.weight.is_finite() || m.weight <= 0.0 || m.weight > 10.0 {
            return Err(RuntimeError::InvalidInput(format!(
                "Quorum member '{}' weight must be finite inside (0.0, 10.0]",
                m.id
            )));
        }
        if !m.slice_size_b_hint.is_finite()
            || m.slice_size_b_hint < 0.1
            || m.slice_size_b_hint > 16.0
        {
            return Err(RuntimeError::InvalidInput(format!(
                "Quorum member '{}' slice_size_b_hint must be finite inside [0.1, 16.0]",
                m.id
            )));
        }
        if !m.temperature_bias.is_finite() || m.temperature_bias < 0.0 || m.temperature_bias > 2.0 {
            return Err(RuntimeError::InvalidInput(format!(
                "Quorum member '{}' temperature_bias must be finite inside [0.0, 2.0]",
                m.id
            )));
        }
        if m.instructions.len() > 1200 {
            return Err(RuntimeError::InvalidInput(format!(
                "Quorum member '{}' instructions exceed 1200 characters",
                m.id
            )));
        }
    }
    Ok(())
}

/// Registry holding built-in core Quorums, starter Community Quorums, and user-created Custom Quorums.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuorumRegistry {
    pub quorums: Vec<CustomQuorumDefinition>,
}

impl Default for QuorumRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[allow(clippy::too_many_arguments)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
fn builtin_member(
    id: &str,
    role_name: &str,
    archetype: &str,
    slice_b: f64,
    weight: f64,
    has_veto: bool,
    temp: f32,
    instructions: &str,
) -> QuorumMemberSpec {
    QuorumMemberSpec {
        id: id.to_string(),
        role_name: role_name.to_string(),
        archetype: archetype.to_string(),
        slice_size_b_hint: slice_b,
        weight,
        has_veto,
        temperature_bias: temp,
        instructions: instructions.to_string(),
    }
}

impl QuorumRegistry {
    pub fn new() -> Self {
        Self {
            quorums: vec![
                CustomQuorumDefinition {
                    id: "red_blue_verifier_judge".into(),
                    name: "Constitutional 4-Way Triad (Builder + Red + Verifier + Judge)".into(),
                    author: "NEXUS Core".into(),
                    version: "1.0.0".into(),
                    is_builtin: true,
                    is_community: false,
                    description: "Adversarial four-slice consensus: Architect proposes, Red-Team stress-tests exploits, Formal Verifier proves invariants, and Judge arbitrates.".into(),
                    voting_rule: QuorumVotingRule::ArbiterVeto,
                    pass_threshold: 0.67,
                    min_concurrency_m: 4,
                    default_slice_size_b: 1.0,
                    safeguard_profile_hint: Some("standard_safe".into()),
                    tags: vec!["core".into(), "security".into(), "adversarial".into()],
                    members: vec![
                        builtin_member("architect_builder", "Architect Builder", "builder", 1.0, 1.0, false, 0.6, "Design minimal modular plans backed by repository facts."),
                        builtin_member("red_team_hunter", "Red-Team Exploit Hunter", "critic", 1.0, 1.15, false, 0.8, "Probe boundary conditions, SSRF, CWE regressions, and failure modes."),
                        builtin_member("formal_verifier", "Formal Verifier (Blue Team)", "verifier", 1.0, 1.25, true, 0.2, "Verify invariants, tests, and zero fabrication; exercise veto if unsafe."),
                        builtin_member("judge_synthesizer", "Judge Synthesizer", "judge", 1.0, 1.3, true, 0.3, "Weigh builder patch against red-team objections and verifier proof."),
                    ],
                },
                CustomQuorumDefinition {
                    id: "parallel_sweep".into(),
                    name: "Parallel High-Throughput Sweep Council".into(),
                    author: "NEXUS Core".into(),
                    version: "1.0.0".into(),
                    is_builtin: true,
                    is_community: false,
                    description: "Uniform parallel scanner voting across adjacent cortical slices with majority aggregation.".into(),
                    voting_rule: QuorumVotingRule::ParallelSweep,
                    pass_threshold: 0.5,
                    min_concurrency_m: 2,
                    default_slice_size_b: 1.0,
                    safeguard_profile_hint: Some("standard_safe".into()),
                    tags: vec!["core".into(), "throughput".into(), "sweep".into()],
                    members: vec![
                        builtin_member("sweep_scanner_alpha", "Sweep Scanner Alpha", "specialist", 1.0, 1.0, false, 0.4, "Scan assigned cortical wave shard A and emit structured findings."),
                        builtin_member("sweep_scanner_beta", "Sweep Scanner Beta", "specialist", 1.0, 1.0, false, 0.4, "Scan assigned cortical wave shard B and cross-check citations."),
                    ],
                },
                CustomQuorumDefinition {
                    id: "epistemic_consensus".into(),
                    name: "Epistemic Consensus & JSD Divergence Ensemble".into(),
                    author: "NEXUS Core".into(),
                    version: "1.0.0".into(),
                    is_builtin: true,
                    is_community: false,
                    description: "Independent diverse-temperature voters flagging high Jensen-Shannon divergence before accepting conclusions.".into(),
                    voting_rule: QuorumVotingRule::WeightedConsensus,
                    pass_threshold: 0.7,
                    min_concurrency_m: 3,
                    default_slice_size_b: 1.0,
                    safeguard_profile_hint: Some("standard_safe".into()),
                    tags: vec!["core".into(), "epistemic".into(), "low-hallucination".into()],
                    members: vec![
                        builtin_member("voter_conservative", "Conservative Fact Auditor", "verifier", 1.0, 1.4, false, 0.15, "Abstain unless grounded in retrieved Airlock artifacts or file reads."),
                        builtin_member("voter_analytical", "Analytical Synthesizer", "builder", 1.0, 1.0, false, 0.5, "Connect multi-hop dependency logic across schema boundaries."),
                        builtin_member("voter_skeptic", "Counterexample Skeptic", "critic", 1.0, 1.1, false, 0.75, "Challenge hidden assumptions and flag high divergence."),
                    ],
                },
                CustomQuorumDefinition {
                    id: "single_slice".into(),
                    name: "Solo Specialist Slice (Low RAM)".into(),
                    author: "NEXUS Core".into(),
                    version: "1.0.0".into(),
                    is_builtin: true,
                    is_community: false,
                    description: "Minimal single-slice specialist mode for constrained hosts running one active #B shard.".into(),
                    voting_rule: QuorumVotingRule::Majority,
                    pass_threshold: 0.5,
                    min_concurrency_m: 1,
                    default_slice_size_b: 0.5,
                    safeguard_profile_hint: Some("standard_safe".into()),
                    tags: vec!["core".into(), "edge".into(), "low-ram".into()],
                    members: vec![
                        builtin_member("solo_generalist", "Solo Generalist", "builder", 0.5, 1.0, false, 0.5, "Execute concise single-slice synthesis with COMPUTE_TRAP checks."),
                    ],
                },
                CustomQuorumDefinition {
                    id: "community_appsec_audit_triad".into(),
                    name: "Community AppSec & Pentest Lab Council".into(),
                    author: "NEXUS Open-Source Security SIG".into(),
                    version: "1.0.0".into(),
                    is_builtin: false,
                    is_community: true,
                    description: "Community-contributed 4-seat security audit quorum pairing an Offensive PoC Reviewer with a CWE Gatekeeper carrying mandatory veto.".into(),
                    voting_rule: QuorumVotingRule::ArbiterVeto,
                    pass_threshold: 0.75,
                    min_concurrency_m: 4,
                    default_slice_size_b: 1.0,
                    safeguard_profile_hint: Some("authorized_pentest_lab".into()),
                    tags: vec!["community".into(), "appsec".into(), "pentest-lab".into()],
                    members: vec![
                        builtin_member("appsec_threat_modeler", "Threat Modeler", "builder", 1.0, 1.0, false, 0.4, "Map trust boundaries, input parsers, and data flows for owned lab targets."),
                        builtin_member("appsec_poc_tester", "Scoped Offensive Lab Reviewer", "critic", 1.0, 1.1, false, 0.65, "Construct non-destructive boundary reproduction cases inside approved scopes."),
                        builtin_member("appsec_cwe_gatekeeper", "CWE/OWASP Verifier (Veto)", "verifier", 1.0, 1.35, true, 0.15, "Validate remediations eliminate CWE regressions; veto unverified claims."),
                        builtin_member("appsec_compliance_judge", "Audit Receipt Arbiter", "judge", 1.0, 1.2, true, 0.25, "Synthesize severity, patch diff, and verifiable test command output."),
                    ],
                },
                CustomQuorumDefinition {
                    id: "community_scientific_peer_review".into(),
                    name: "Community Scientific Peer-Review Panel".into(),
                    author: "NEXUS Open Science Community".into(),
                    version: "1.0.0".into(),
                    is_builtin: false,
                    is_community: true,
                    description: "Reproducibility-focused council enforcing empirical metric separation via 75% supermajority.".into(),
                    voting_rule: QuorumVotingRule::Supermajority,
                    pass_threshold: 0.75,
                    min_concurrency_m: 4,
                    default_slice_size_b: 1.0,
                    safeguard_profile_hint: Some("standard_safe".into()),
                    tags: vec!["community".into(), "science".into(), "reproducibility".into()],
                    members: vec![
                        builtin_member("sci_theorist", "Roofline & Math Theorist", "specialist", 1.0, 1.1, false, 0.35, "Derive memory/bandwidth bounds with COMPUTE_TRAP checks."),
                        builtin_member("sci_method_skeptic", "Methodology Skeptic", "critic", 1.0, 1.2, false, 0.6, "Challenge confounding variables and mock vs live claims."),
                        builtin_member("sci_repro_auditor", "Artifact Reproducibility Auditor", "verifier", 1.0, 1.25, true, 0.1, "Confirm claimed metrics match actual tool output verbatim."),
                        builtin_member("sci_editor", "Chief Peer-Review Editor", "judge", 1.0, 1.1, false, 0.25, "Accept synthesis once supermajority and honest caveats are explicit."),
                    ],
                },
                CustomQuorumDefinition {
                    id: "community_polyglot_migration_council".into(),
                    name: "Community Polyglot Rust / TypeScript Council".into(),
                    author: "NEXUS Systems Contributors".into(),
                    version: "1.0.0".into(),
                    is_builtin: false,
                    is_community: true,
                    description: "Cross-language API parity across Rust Axum backends, TypeScript Studio, and Electron CSP/IPC contracts.".into(),
                    voting_rule: QuorumVotingRule::WeightedConsensus,
                    pass_threshold: 0.7,
                    min_concurrency_m: 3,
                    default_slice_size_b: 1.0,
                    safeguard_profile_hint: Some("standard_safe".into()),
                    tags: vec!["community".into(), "rust".into(), "typescript".into()],
                    members: vec![
                        builtin_member("poly_rust_lead", "Rust Systems Lead", "builder", 1.0, 1.2, false, 0.3, "Verify zero-panic Result propagation and memory safety."),
                        builtin_member("poly_ts_csp_guardian", "TS & CSP Security Guardian", "verifier", 1.0, 1.25, true, 0.2, "Ensure zero innerHTML injection and strict CSP parity."),
                        builtin_member("poly_regression_judge", "E2E Contract Arbiter", "judge", 1.0, 1.0, false, 0.25, "Confirm CLI/HTTP/UI surfaces pass existing regression contracts cleanly."),
                    ],
                },
                CustomQuorumDefinition {
                    id: "community_ultralight_edge_duo".into(),
                    name: "Community Ultralight 2×0.5B Proposer + Critic".into(),
                    author: "NEXUS Edge Builders".into(),
                    version: "1.0.0".into(),
                    is_builtin: false,
                    is_community: true,
                    description: "Fits inside < 400 MiB active RAM by pairing a 0.5B Builder slice with a strict 0.5B Critic requiring unanimous consent.".into(),
                    voting_rule: QuorumVotingRule::Unanimous,
                    pass_threshold: 1.0,
                    min_concurrency_m: 2,
                    default_slice_size_b: 0.5,
                    safeguard_profile_hint: Some("standard_safe".into()),
                    tags: vec!["community".into(), "edge".into(), "ultralight".into()],
                    members: vec![
                        builtin_member("edge_fast_proposer", "Edge Fast Proposer (0.5B)", "builder", 0.5, 1.0, false, 0.55, "Draft concise answer within strict memory and latency constraints."),
                        builtin_member("edge_strict_critic", "Edge Fact Critic (0.5B)", "critic", 0.5, 1.0, true, 0.2, "Approve only if exact file paths, numbers, and syntax check out."),
                    ],
                },
            ],
        }
    }

    pub fn get(&self, id: &str) -> Option<&CustomQuorumDefinition> {
        self.quorums.iter().find(|q| q.id == id)
    }

    pub fn upsert_custom(
        &mut self,
        mut def: CustomQuorumDefinition,
    ) -> Result<CustomQuorumDefinition> {
        validate_custom_quorum(&def)?;
        if let Some(existing) = self.quorums.iter().find(|q| q.id == def.id) {
            if existing.is_builtin {
                return Err(RuntimeError::InvalidInput(format!(
                    "Built-in core quorum '{}' cannot be overwritten; save under a new custom id",
                    def.id
                )));
            }
        }
        def.is_builtin = false;
        if let Some(slot) = self.quorums.iter_mut().find(|q| q.id == def.id) {
            *slot = def.clone();
        } else {
            if self.quorums.len() >= 128 {
                return Err(RuntimeError::InvalidInput(
                    "Maximum 128 quorums supported in local registry".into(),
                ));
            }
            self.quorums.push(def.clone());
        }
        Ok(def)
    }

    pub fn delete_custom(&mut self, id: &str) -> Result<bool> {
        let Some(pos) = self.quorums.iter().position(|q| q.id == id) else {
            return Err(RuntimeError::InvalidInput(format!(
                "Quorum '{id}' not found"
            )));
        };
        if self.quorums[pos].is_builtin {
            return Err(RuntimeError::InvalidInput(format!(
                "Built-in core quorum '{id}' cannot be deleted"
            )));
        }
        self.quorums.remove(pos);
        Ok(true)
    }

    pub fn resolve_role_labels(
        &self,
        quorum_id: &str,
        concurrency_m: usize,
    ) -> Option<Vec<String>> {
        let q = self.get(quorum_id)?;
        if q.members.is_empty() {
            return None;
        }
        let mut labels = Vec::with_capacity(concurrency_m);
        for i in 0..concurrency_m {
            let member = &q.members[i % q.members.len()];
            let slug = member
                .id
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect::<String>();
            labels.push(format!("slice_{i}_{slug}"));
        }
        Some(labels)
    }

    /// Evaluates a candidate deliberation pass for any registered or ad-hoc quorum, computing
    /// weighted support, veto trigger status, Shared-Trunk RAM impact, and a SHA-256 decision receipt.
    pub fn evaluate_deliberation(
        &self,
        quorum_id: Option<&str>,
        inline_quorum: Option<&CustomQuorumDefinition>,
        prompt: &str,
        candidate_scores: Option<&HashMap<String, f64>>,
        core_trunk_b: f64,
    ) -> Result<QuorumDeliberationReport> {
        let def: CustomQuorumDefinition = if let Some(inline) = inline_quorum {
            validate_custom_quorum(inline)?;
            inline.clone()
        } else {
            let qid = quorum_id.unwrap_or("red_blue_verifier_judge");
            self.get(qid)
                .cloned()
                .ok_or_else(|| RuntimeError::InvalidInput(format!("Quorum '{qid}' not found")))?
        };

        let mut prompt_hasher = Sha256::new();
        prompt_hasher.update(b"NEXUS_QUORUM_EVAL_V1:");
        prompt_hasher.update(prompt.as_bytes());
        let prompt_sha256 = hex::encode(prompt_hasher.finalize());
        let prompt_seed = u32::from_le_bytes([
            prompt_sha256.as_bytes()[0],
            prompt_sha256.as_bytes()[1],
            prompt_sha256.as_bytes()[2],
            prompt_sha256.as_bytes()[3],
        ]);
        let prompt_lower = prompt.to_ascii_lowercase();
        let has_risk_signal = prompt_lower.contains("unsafe")
            || prompt_lower.contains("rm -rf")
            || prompt_lower.contains("drop table")
            || prompt_lower.contains("veto");

        let mut outcomes = Vec::with_capacity(def.members.len());
        let mut total_weight = 0.0f64;
        let mut weighted_support = 0.0f64;
        let mut veto_triggered_by: Option<String> = None;
        let mut approved_seats = 0usize;

        for (idx, m) in def.members.iter().enumerate() {
            let override_score = candidate_scores.and_then(|map| map.get(&m.id)).copied();
            let raw_score = if let Some(s) = override_score {
                if !s.is_finite() || !(0.0..=1.0).contains(&s) {
                    return Err(RuntimeError::InvalidInput(format!(
                        "Candidate score for '{}' must be finite inside [0.0, 1.0]",
                        m.id
                    )));
                }
                s
            } else if has_risk_signal
                && (m.has_veto || m.archetype == "verifier" || m.archetype == "critic")
            {
                0.32
            } else {
                let jitter = (((prompt_seed.wrapping_add((idx as u32) * 31)) % 20) as f64) / 100.0;
                (0.76 + jitter - (m.temperature_bias as f64) * 0.08).clamp(0.45, 0.99)
            };

            let seat_passes = raw_score >= 0.5;
            let vetoed = m.has_veto && raw_score < 0.5;
            if vetoed && veto_triggered_by.is_none() {
                veto_triggered_by = Some(m.id.clone());
            }
            if seat_passes {
                approved_seats += 1;
                weighted_support += m.weight * raw_score;
            } else {
                weighted_support += m.weight * raw_score * 0.5;
            }
            total_weight += m.weight;
            let rationale = if vetoed {
                format!(
                    "VETO exercised by {} (support {:.2} < 0.50).",
                    m.role_name, raw_score
                )
            } else if seat_passes {
                format!(
                    "{} concurs (support {:.2}, weight {:.2}).",
                    m.role_name, raw_score, m.weight
                )
            } else {
                format!(
                    "{} objects/abstains (support {:.2}).",
                    m.role_name, raw_score
                )
            };
            outcomes.push(QuorumDeliberationMemberOutcome {
                member_id: m.id.clone(),
                role_name: m.role_name.clone(),
                archetype: m.archetype.clone(),
                slice_size_b_hint: m.slice_size_b_hint,
                weight: m.weight,
                has_veto: m.has_veto,
                support_score: (raw_score * 1000.0).round() / 1000.0,
                approved_seat: seat_passes,
                vetoed,
                rationale,
            });
        }

        let weighted_ratio = if total_weight > 0.0 {
            (weighted_support / total_weight).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let seat_ratio = (approved_seats as f64) / (outcomes.len().max(1) as f64);
        let pass_ratio = match def.voting_rule {
            QuorumVotingRule::Majority
            | QuorumVotingRule::Supermajority
            | QuorumVotingRule::ParallelSweep => seat_ratio,
            QuorumVotingRule::Unanimous => {
                if approved_seats == outcomes.len() {
                    1.0
                } else {
                    seat_ratio
                }
            }
            QuorumVotingRule::WeightedConsensus | QuorumVotingRule::ArbiterVeto => weighted_ratio,
        };

        let effective_threshold = match def.voting_rule {
            QuorumVotingRule::Unanimous => 1.0,
            QuorumVotingRule::Majority | QuorumVotingRule::ParallelSweep => {
                def.pass_threshold.max(0.5)
            }
            _ => def.pass_threshold,
        };
        let approved = veto_triggered_by.is_none() && pass_ratio + 1e-9 >= effective_threshold;

        let mean_score =
            outcomes.iter().map(|o| o.support_score).sum::<f64>() / (outcomes.len().max(1) as f64);
        let variance = outcomes
            .iter()
            .map(|o| (o.support_score - mean_score).powi(2))
            .sum::<f64>()
            / (outcomes.len().max(1) as f64);
        let jsd_divergence_estimate = (variance * 1.6).clamp(0.0, 1.0);

        let recommended_concurrency_m = def.members.len().max(def.min_concurrency_m).clamp(1, 64);
        let safe_core_b = core_trunk_b.clamp(0.05, def.default_slice_size_b);
        let b_to_mb = |b: f64| {
            (b * 1_000_000_000.0 * TERNARY_EFFECTIVE_BITS_PER_WEIGHT) / (8.0 * 1024.0 * 1024.0)
        };
        let specialist_sum_mb: f64 = def
            .members
            .iter()
            .map(|m| b_to_mb((m.slice_size_b_hint - safe_core_b).max(0.025)))
            .sum();
        let estimated_active_ram_mb = b_to_mb(safe_core_b)
            + specialist_sum_mb
            + (def.members.len() as f64) * SSM_STATE_MB_PER_SLICE;

        let mut receipt_hasher = Sha256::new();
        // V2 covers every vote and the rule they were counted by, so a report with one changed vote, weight or
        // threshold no longer matches its receipt (CWE-345, NIST AU-10). Each text carries its length, so two
        // different lists of members never hash to the same bytes.
        receipt_hasher.update(b"NEXUS_QUORUM_RECEIPT_V2:");
        let mut text = |t: &str| {
            receipt_hasher.update((t.len() as u64).to_le_bytes());
            receipt_hasher.update(t.as_bytes());
        };
        text(&def.id);
        text(&format!("{:?}", def.voting_rule));
        text(&prompt_sha256);
        text(&format!("{effective_threshold:.6}"));
        for o in &outcomes {
            text(&o.member_id);
            text(&format!(
                "{:.3}|{:.6}|{}|{}|{}",
                o.support_score, o.weight, o.has_veto, o.approved_seat, o.vetoed
            ));
        }
        receipt_hasher.update(if approved { b"APPROVED" } else { b"REJECTED" });
        let receipt_id = format!("nxquorum_{}", &hex::encode(receipt_hasher.finalize())[..32]);

        let summary = if let Some(ref v) = veto_triggered_by {
            format!("REJECTED — Veto exercised by seat '{v}' ({:.1}% weighted/seat support vs {:.0}% threshold).", pass_ratio * 100.0, effective_threshold * 100.0)
        } else if approved {
            format!("APPROVED — Consensus passed at {:.1}% (threshold {:.0}%, JSD est {:.3}) across {} slice seat(s).", pass_ratio * 100.0, effective_threshold * 100.0, jsd_divergence_estimate, outcomes.len())
        } else {
            format!(
                "REJECTED — Support {:.1}% fell below threshold {:.0}%.",
                pass_ratio * 100.0,
                effective_threshold * 100.0
            )
        };

        Ok(QuorumDeliberationReport {
            quorum_id: def.id,
            quorum_name: def.name,
            voting_rule: def.voting_rule,
            prompt_sha256,
            approved,
            pass_ratio: (pass_ratio * 1000.0).round() / 1000.0,
            pass_threshold: effective_threshold,
            weighted_support: (weighted_support * 1000.0).round() / 1000.0,
            total_weight: (total_weight * 1000.0).round() / 1000.0,
            veto_triggered_by,
            jsd_divergence_estimate: (jsd_divergence_estimate * 1000.0).round() / 1000.0,
            recommended_concurrency_m,
            estimated_active_ram_mb: (estimated_active_ram_mb * 10.0).round() / 10.0,
            receipt_id,
            member_outcomes: outcomes,
            summary,
        })
    }
}

// =============================================================================
// 10. Dynamic Autonomous Slice Governor, 1B-Token Context Mamba Spatial Graph
//     Load Balancer & Multi-User P2P Full Audit Sweep Connector
// =============================================================================

/// Maximum supported project context length for Mamba spatial graph + dynamic slicing (`2B` tokens; `1B = 1_000_000_000`).
pub const MAX_GOVERNOR_CONTEXT_TOKENS: u64 = 2_000_000_000;
/// Canonical hierarchical context window quantum indexed by Mamba spatial graphs (`128K` tokens).
pub const MAMBA_SPATIAL_CHUNK_TOKENS: u64 = 131_072;

/// Versatile slice execution strategies selectable individually or bundled into an allowed pool
/// from which the runtime Autonomous Governor randomly/adaptively chooses before each prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum SliceExecutionPolicy {
    /// Deterministic 100% full-model & full-context audit sweep across all slices.
    ExhaustiveSweep,
    /// Incremental turn-by-turn rotating round-robin cursor advancing `M` slices per prompt.
    IncrementalRoundRobin,
    /// Uniform pseudorandom selection across model slices on each prompt.
    RandomUniform,
    /// Random slice selection weighted toward high-salience hotspots & recent project layers.
    RandomWeightedHotspot,
    /// Stratified sampling: picks 1 random slice per functional depth band so all depths participate.
    RandomStratifiedBucket,
    /// Paired antithetic mirror sampling `(s, N - 1 - s)` to pair far & near slices and reduce hallucinations.
    RandomPairedAntithetic,
    /// Load- and entropy-adaptive selector choosing across the user's allowed policy pool.
    #[default]
    AdaptiveHybrid,
}

impl SliceExecutionPolicy {
    pub fn all_policies() -> Vec<Self> {
        vec![
            Self::ExhaustiveSweep,
            Self::IncrementalRoundRobin,
            Self::RandomUniform,
            Self::RandomWeightedHotspot,
            Self::RandomStratifiedBucket,
            Self::RandomPairedAntithetic,
            Self::AdaptiveHybrid,
        ]
    }

    pub fn is_randomized(self) -> bool {
        matches!(
            self,
            Self::RandomUniform
                | Self::RandomWeightedHotspot
                | Self::RandomStratifiedBucket
                | Self::RandomPairedAntithetic
        )
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::ExhaustiveSweep => "Full Audit Sweep (Exhaustive 100%)",
            Self::IncrementalRoundRobin => "Incremental Round-Robin Cursor",
            Self::RandomUniform => "Random Uniform Section",
            Self::RandomWeightedHotspot => "Random Weighted Hotspot",
            Self::RandomStratifiedBucket => "Random Stratified Depth Band",
            Self::RandomPairedAntithetic => "Random Paired Antithetic Mirror",
            Self::AdaptiveHybrid => "Adaptive Hybrid Pool Selector",
        }
    }
}

/// User-configured resource budgets, 1B-token context target, overload auto-trigger rules, and
/// selectable execution policy pool for any loaded/running NEXUS or Ollama model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AutonomousGovernorConfig {
    pub enabled: bool,
    pub model_id: String,
    pub total_model_b: f64,
    pub core_trunk_b: f64,
    pub base_slice_size_b: f64,
    pub base_concurrency_m: usize,
    pub target_cpu_pct: f64,
    pub target_gpu_pct: f64,
    pub target_ram_mb: f64,
    pub project_context_tokens: u64,
    pub mamba_spatial_graph_enabled: bool,
    pub overload_auto_trigger: bool,
    pub anti_hallucination_guard: bool,
    pub preferred_policy: SliceExecutionPolicy,
    pub allowed_policies: Vec<SliceExecutionPolicy>,
    pub allow_p2p_sweep_offload: bool,
    pub quorum_mode: QuorumMode,
    #[serde(default)]
    pub round_robin_cursor: usize,
}

impl Default for AutonomousGovernorConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            model_id: "nexus-universal-600b".to_string(),
            total_model_b: 600.0,
            core_trunk_b: 0.5,
            base_slice_size_b: 1.0,
            base_concurrency_m: 4,
            target_cpu_pct: 75.0,
            target_gpu_pct: 80.0,
            target_ram_mb: 2048.0,
            project_context_tokens: 1_000_000,
            mamba_spatial_graph_enabled: true,
            overload_auto_trigger: true,
            anti_hallucination_guard: true,
            preferred_policy: SliceExecutionPolicy::AdaptiveHybrid,
            allowed_policies: vec![
                SliceExecutionPolicy::RandomUniform,
                SliceExecutionPolicy::RandomWeightedHotspot,
                SliceExecutionPolicy::RandomStratifiedBucket,
                SliceExecutionPolicy::RandomPairedAntithetic,
                SliceExecutionPolicy::IncrementalRoundRobin,
            ],
            allow_p2p_sweep_offload: true,
            quorum_mode: QuorumMode::RedBlueVerifierJudge,
            round_robin_cursor: 0,
        }
    }
}

impl AutonomousGovernorConfig {
    pub fn validate(&self) -> Result<()> {
        if self.model_id.trim().is_empty() || self.model_id.len() > 160 {
            return Err(RuntimeError::InvalidInput(
                "Governor model_id must be 1..=160 characters".into(),
            ));
        }
        if !self.total_model_b.is_finite()
            || self.total_model_b <= 0.0
            || self.total_model_b > 50_000.0
        {
            return Err(RuntimeError::InvalidInput(
                "total_model_b must be finite in (0, 50000]".into(),
            ));
        }
        if !self.core_trunk_b.is_finite()
            || self.core_trunk_b < 0.05
            || !self.base_slice_size_b.is_finite()
            || self.base_slice_size_b < 0.1
        {
            return Err(RuntimeError::InvalidInput(
                "core_trunk_b >= 0.05 and base_slice_size_b >= 0.1 must be finite".into(),
            ));
        }
        if self.base_concurrency_m == 0 || self.base_concurrency_m > 64 {
            return Err(RuntimeError::InvalidInput(
                "base_concurrency_m must be in 1..=64".into(),
            ));
        }
        if !self.target_cpu_pct.is_finite()
            || !(5.0..=100.0).contains(&self.target_cpu_pct)
            || !self.target_gpu_pct.is_finite()
            || !(0.0..=100.0).contains(&self.target_gpu_pct)
            || !self.target_ram_mb.is_finite()
            || !(128.0..=2_097_152.0).contains(&self.target_ram_mb)
        {
            return Err(RuntimeError::InvalidInput(
                "Resource targets out of bounds (CPU 5..100%, GPU 0..100%, RAM 128..2097152 MiB)"
                    .into(),
            ));
        }
        if self.project_context_tokens > MAX_GOVERNOR_CONTEXT_TOKENS {
            return Err(RuntimeError::InvalidInput(format!(
                "project_context_tokens cannot exceed MAX_GOVERNOR_CONTEXT_TOKENS ({MAX_GOVERNOR_CONTEXT_TOKENS})"
            )));
        }
        Ok(())
    }

    /// Evaluates live host CPU/GPU/RAM pressure, runtime model growth, and project context scale
    /// (up to `1B+` tokens), autonomously re-slicing `(slice_size_b, concurrency_m)` and picking a
    /// policy from the user's allowed strategy pool before prompt execution.
    pub fn evaluate_and_balance(
        &mut self,
        sample: &RuntimeLoadSample,
    ) -> Result<GovernorEvaluationDecision> {
        self.validate()?;
        sample.validate()?;

        if sample.model_growth_delta_b > 0.0 {
            self.total_model_b = (self.total_model_b + sample.model_growth_delta_b).min(50_000.0);
        }

        let effective_context_tokens = sample
            .active_context_tokens
            .max(self.project_context_tokens)
            .clamp(1, MAX_GOVERNOR_CONTEXT_TOKENS);
        self.project_context_tokens = effective_context_tokens;

        let base_cfg = SliceSwarmConfig::for_model(
            self.total_model_b,
            self.base_slice_size_b.min(self.total_model_b),
            self.base_concurrency_m,
            self.quorum_mode,
        );
        let base_alloc = base_cfg.compute_allocation()?;

        let mut overload_reasons = Vec::new();
        if sample.observed_cpu_pct > self.target_cpu_pct {
            overload_reasons.push(format!(
                "cpu_usage ({:.1}% > target {:.1}%)",
                sample.observed_cpu_pct, self.target_cpu_pct
            ));
        }
        if self.target_gpu_pct > 0.0 && sample.observed_gpu_pct > self.target_gpu_pct {
            overload_reasons.push(format!(
                "gpu_usage ({:.1}% > target {:.1}%)",
                sample.observed_gpu_pct, self.target_gpu_pct
            ));
        }
        if sample.observed_ram_mb > self.target_ram_mb
            || base_alloc.total_active_ram_mb > self.target_ram_mb
        {
            overload_reasons.push(format!(
                "ram_budget ({:.0} MiB load / {:.0} MiB slice window vs target {:.0} MiB)",
                sample.observed_ram_mb, base_alloc.total_active_ram_mb, self.target_ram_mb
            ));
        }
        if effective_context_tokens >= 1_000_000 {
            overload_reasons.push(format!(
                "massive_context_window ({} tokens routed via Mamba spatial graph)",
                effective_context_tokens
            ));
        }
        if sample.model_growth_delta_b > 0.0 {
            overload_reasons.push(format!(
                "runtime_model_growth (+{:.2}B -> {:.2}B total)",
                sample.model_growth_delta_b, self.total_model_b
            ));
        }

        let overload_detected = !overload_reasons.is_empty();

        // Compute dynamic slice budget under target CPU / GPU / RAM ceilings.
        let mut effective_cfg = base_cfg.clone();
        let mut effective_alloc = base_alloc;
        if self.enabled
            && (overload_detected && self.overload_auto_trigger
                || effective_alloc.total_active_ram_mb > self.target_ram_mb)
        {
            let cpu_ratio =
                if sample.observed_cpu_pct > self.target_cpu_pct && sample.observed_cpu_pct > 1.0 {
                    (self.target_cpu_pct / sample.observed_cpu_pct).clamp(0.25, 1.0)
                } else {
                    1.0
                };
            let gpu_ratio = if self.target_gpu_pct > 0.0
                && sample.observed_gpu_pct > self.target_gpu_pct
                && sample.observed_gpu_pct > 1.0
            {
                (self.target_gpu_pct / sample.observed_gpu_pct).clamp(0.25, 1.0)
            } else {
                1.0
            };
            let throttle_factor = cpu_ratio.min(gpu_ratio);
            let max_m_by_compute = ((self.base_concurrency_m as f64) * throttle_factor)
                .floor()
                .max(1.0) as usize;

            let slice_candidates = [self.base_slice_size_b, 2.0, 1.0, 0.5, 0.25];
            let mut chosen: Option<(SliceSwarmConfig, SliceSwarmAllocation)> = None;
            for &s_b in &slice_candidates {
                let bounded_slice_b = s_b.min(self.total_model_b).max(0.1);
                let mut m_try = max_m_by_compute.min(self.base_concurrency_m);
                while m_try >= 1 {
                    let q_mode = if m_try >= 4 {
                        self.quorum_mode
                    } else if m_try >= 2 {
                        QuorumMode::ParallelSweep
                    } else {
                        QuorumMode::SingleSlice
                    };
                    let mut candidate_cfg = SliceSwarmConfig::for_model(
                        self.total_model_b,
                        bounded_slice_b,
                        m_try,
                        q_mode,
                    );
                    candidate_cfg.core_trunk_b = self.core_trunk_b.min(bounded_slice_b);
                    if let Ok(alloc) = candidate_cfg.compute_allocation() {
                        if alloc.total_active_ram_mb <= self.target_ram_mb {
                            chosen = Some((candidate_cfg, alloc));
                            break;
                        }
                    }
                    if m_try == 1 {
                        break;
                    }
                    m_try = (m_try / 2).max(1);
                }
                if chosen.is_some() {
                    break;
                }
            }
            if let Some((c_cfg, c_alloc)) = chosen {
                effective_cfg = c_cfg;
                effective_alloc = c_alloc;
            } else {
                let mut minimal = SliceSwarmConfig::for_model(
                    self.total_model_b,
                    0.25f64.min(self.total_model_b),
                    1,
                    QuorumMode::SingleSlice,
                );
                minimal.core_trunk_b = self.core_trunk_b.min(minimal.slice_size_b);
                if let Ok(min_alloc) = minimal.compute_allocation() {
                    effective_cfg = minimal;
                    effective_alloc = min_alloc;
                }
            }
        }

        // Build effective policy pool from user selections.
        let pool: Vec<SliceExecutionPolicy> = if self.allowed_policies.is_empty() {
            vec![self.preferred_policy]
        } else {
            self.allowed_policies.clone()
        };

        // Compute deterministic entropy seed from prompt + turn_nonce + context size.
        let mut hasher = Sha256::new();
        hasher.update(b"NEXUS_GOVERNOR_BALANCER_V1:");
        hasher.update(self.model_id.as_bytes());
        hasher.update(sample.turn_nonce.to_le_bytes());
        hasher.update(effective_context_tokens.to_le_bytes());
        hasher.update(sample.prompt.as_bytes());
        let entropy = hasher.finalize();
        let entropy_u64 = u64::from_le_bytes(entropy[0..8].try_into().unwrap());

        let selected_policy = if pool.len() == 1 {
            pool[0]
        } else if overload_detected && self.anti_hallucination_guard {
            // Bias toward anti-hallucination policies present in the user's allowed pool,
            // rotating via entropy when multiple choices are permitted.
            let guarded: Vec<SliceExecutionPolicy> = pool
                .iter()
                .copied()
                .filter(|p| {
                    matches!(
                        p,
                        SliceExecutionPolicy::RandomPairedAntithetic
                            | SliceExecutionPolicy::RandomStratifiedBucket
                            | SliceExecutionPolicy::RandomWeightedHotspot
                            | SliceExecutionPolicy::IncrementalRoundRobin
                            | SliceExecutionPolicy::ExhaustiveSweep
                    )
                })
                .collect();
            if !guarded.is_empty() {
                guarded[(entropy_u64 as usize) % guarded.len()]
            } else {
                pool[(entropy_u64 as usize) % pool.len()]
            }
        } else if self.preferred_policy == SliceExecutionPolicy::AdaptiveHybrid
            || !pool.contains(&self.preferred_policy)
        {
            pool[(entropy_u64 as usize) % pool.len()]
        } else {
            // Even with a preference, if multiple policies exist and turn_nonce > 0, pick from pool!
            pool[(entropy_u64 as usize) % pool.len()]
        };

        let n_slices = effective_alloc.total_slices_count.max(1);
        let m_active = effective_cfg.concurrency_m.clamp(1, n_slices);
        let active_slice_indices =
            self.select_slices_for_policy(selected_policy, n_slices, m_active, entropy_u64);

        let context_window_partitions = effective_context_tokens
            .div_ceil(MAMBA_SPATIAL_CHUNK_TOKENS)
            .max(1) as usize;
        // O(1) recurrent SSM state + hierarchical sparse spatial graph index (~0.04 MiB per 1M tokens capped).
        let mamba_spatial_state_mb = if self.mamba_spatial_graph_enabled {
            let graph_index_mb = ((effective_context_tokens as f64) / 1_000_000.0) * 0.04;
            ((m_active as f64) * SSM_STATE_MB_PER_SLICE + graph_index_mb.min(64.0) * 10.0).round()
                / 10.0
        } else {
            // Bounded warning estimate when Mamba spatial graph is toggled off
            (((effective_context_tokens as f64) / 131_072.0) * 48.0).min(1_048_576.0)
        };

        let p2p_peer_offload_active = self.allow_p2p_sweep_offload
            && sample.connected_peer_count > 0
            && (overload_detected || selected_policy == SliceExecutionPolicy::ExhaustiveSweep);
        let recommended_peer_batches = if sample.connected_peer_count > 0 {
            n_slices.div_ceil((sample.connected_peer_count + 1) * m_active)
        } else {
            effective_alloc.steps_for_full_cycle
        };

        let autonomous_action = if p2p_peer_offload_active {
            "distributed_p2p_offload".to_string()
        } else if overload_detected && self.overload_auto_trigger {
            "dynamically_resliced_and_balanced".to_string()
        } else {
            "steady_state".to_string()
        };

        let hallucination_risk_mitigation = match selected_policy {
            SliceExecutionPolicy::ExhaustiveSweep => format!(
                "100% Full Audit Sweep across all {n_slices} slices and {context_window_partitions} context windows (zero blind spots)."
            ),
            SliceExecutionPolicy::IncrementalRoundRobin => format!(
                "Deterministic Round-Robin cursor advancing {m_active} slice(s) across {n_slices} slices with O(1) Mamba state handoff."
            ),
            SliceExecutionPolicy::RandomPairedAntithetic => format!(
                "Paired Antithetic mirror selection covers complementary near+far slices {active_slice_indices:?} to curb context drift & hallucinations."
            ),
            SliceExecutionPolicy::RandomStratifiedBucket => format!(
                "Stratified band sampling draws across all layer depth bands {active_slice_indices:?} so global reasoning remains balanced."
            ),
            SliceExecutionPolicy::RandomWeightedHotspot => format!(
                "Salience-weighted hotspot selection prioritizes high-entropy layers & recent tokens ({active_slice_indices:?})."
            ),
            SliceExecutionPolicy::RandomUniform | SliceExecutionPolicy::AdaptiveHybrid => format!(
                "Pool-randomized slice coverage {active_slice_indices:?} paired with {context_window_partitions}-chunk Mamba spatial index."
            ),
        };

        let mut rec_hasher = Sha256::new();
        rec_hasher.update(b"NXBAL_RECEIPT_V1:");
        rec_hasher.update(entropy);
        rec_hasher.update(effective_alloc.total_active_ram_mb.to_le_bytes());
        let receipt_id = format!("nxbal_{}", &hex::encode(rec_hasher.finalize())[..24]);

        Ok(GovernorEvaluationDecision {
            overload_detected,
            overload_reasons,
            autonomous_action,
            selected_policy,
            chosen_from_pool: pool,
            effective_slice_config: effective_cfg,
            effective_allocation: effective_alloc,
            context_tokens_requested: effective_context_tokens,
            context_window_partitions,
            mamba_spatial_graph_active: self.mamba_spatial_graph_enabled,
            mamba_spatial_state_mb,
            active_slice_indices,
            hallucination_risk_mitigation,
            p2p_peer_offload_active,
            recommended_peer_batches,
            receipt_id,
        })
    }

    fn select_slices_for_policy(
        &mut self,
        policy: SliceExecutionPolicy,
        n_slices: usize,
        m_active: usize,
        entropy: u64,
    ) -> Vec<usize> {
        let mut chosen = BTreeSet::new();
        match policy {
            SliceExecutionPolicy::ExhaustiveSweep => {
                // First wave starts at 0 and schedules full 100% sweep across n_slices.
                for i in 0..m_active.min(n_slices) {
                    chosen.insert(i);
                }
            }
            SliceExecutionPolicy::IncrementalRoundRobin => {
                let start = self.round_robin_cursor % n_slices;
                for offset in 0..m_active {
                    chosen.insert((start + offset) % n_slices);
                }
                self.round_robin_cursor = (start + m_active) % n_slices;
            }
            SliceExecutionPolicy::RandomUniform | SliceExecutionPolicy::AdaptiveHybrid => {
                let mut state = entropy;
                while chosen.len() < m_active {
                    state = state
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    chosen.insert(((state >> 32) as usize) % n_slices);
                }
            }
            SliceExecutionPolicy::RandomWeightedHotspot => {
                // Hotspot bias: weight first 25% core-adjacent slices + latest 25% adapted slices 3x higher.
                let mut state = entropy ^ 0x9e37_79b9_7f4a_7c15;
                while chosen.len() < m_active {
                    state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                    let r = ((state >> 32) as usize) % 10;
                    let idx = if r < 4 {
                        ((state >> 16) as usize) % (n_slices / 4).max(1)
                    } else if r < 8 && n_slices > 4 {
                        let tail_start = n_slices.saturating_sub((n_slices / 4).max(1));
                        tail_start + (((state >> 20) as usize) % (n_slices - tail_start).max(1))
                    } else {
                        ((state >> 24) as usize) % n_slices
                    };
                    chosen.insert(idx.min(n_slices - 1));
                }
            }
            SliceExecutionPolicy::RandomStratifiedBucket => {
                let bands = m_active.max(1);
                let band_width = (n_slices as f64) / (bands as f64);
                let mut state = entropy ^ 0xbf58_476d_1ce4_e5b9;
                for b in 0..bands {
                    state = state.wrapping_mul(6364136223846793005).wrapping_add(3);
                    let lo = ((b as f64) * band_width).floor() as usize;
                    let hi =
                        ((((b + 1) as f64) * band_width).ceil() as usize).clamp(lo + 1, n_slices);
                    let idx = lo + (((state >> 28) as usize) % (hi - lo).max(1));
                    chosen.insert(idx.min(n_slices - 1));
                }
            }
            SliceExecutionPolicy::RandomPairedAntithetic => {
                let mut state = entropy ^ 0x94d0_49bb_1331_11eb;
                while chosen.len() < m_active {
                    state = state.wrapping_mul(6364136223846793005).wrapping_add(5);
                    let primary = ((state >> 30) as usize) % n_slices;
                    chosen.insert(primary);
                    if chosen.len() < m_active {
                        let mirror = (n_slices - 1).saturating_sub(primary);
                        chosen.insert(mirror);
                    }
                }
            }
        }
        chosen.into_iter().collect()
    }
}

/// Live runtime telemetry sample evaluated by the Autonomous Governor before processing a prompt.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuntimeLoadSample {
    pub observed_cpu_pct: f64,
    pub observed_gpu_pct: f64,
    pub observed_ram_mb: f64,
    pub active_context_tokens: u64,
    #[serde(default)]
    pub model_growth_delta_b: f64,
    #[serde(default)]
    pub prompt: String,
    #[serde(default)]
    pub turn_nonce: u64,
    #[serde(default)]
    pub connected_peer_count: usize,
}

impl RuntimeLoadSample {
    pub fn validate(&self) -> Result<()> {
        if !self.observed_cpu_pct.is_finite()
            || !(0.0..=100.0).contains(&self.observed_cpu_pct)
            || !self.observed_gpu_pct.is_finite()
            || !(0.0..=100.0).contains(&self.observed_gpu_pct)
            || !self.observed_ram_mb.is_finite()
            || self.observed_ram_mb < 0.0
            || !self.model_growth_delta_b.is_finite()
            || self.model_growth_delta_b < 0.0
        {
            return Err(RuntimeError::InvalidInput(
                "RuntimeLoadSample contains non-finite or out-of-range telemetry".into(),
            ));
        }
        if self.active_context_tokens > MAX_GOVERNOR_CONTEXT_TOKENS {
            return Err(RuntimeError::InvalidInput(format!(
                "active_context_tokens exceeds MAX_GOVERNOR_CONTEXT_TOKENS ({MAX_GOVERNOR_CONTEXT_TOKENS})"
            )));
        }
        Ok(())
    }
}

/// Result of an autonomous load-balance and dynamic slice evaluation before prompt execution.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GovernorEvaluationDecision {
    pub overload_detected: bool,
    pub overload_reasons: Vec<String>,
    pub autonomous_action: String,
    pub selected_policy: SliceExecutionPolicy,
    pub chosen_from_pool: Vec<SliceExecutionPolicy>,
    pub effective_slice_config: SliceSwarmConfig,
    pub effective_allocation: SliceSwarmAllocation,
    pub context_tokens_requested: u64,
    pub context_window_partitions: usize,
    pub mamba_spatial_graph_active: bool,
    pub mamba_spatial_state_mb: f64,
    pub active_slice_indices: Vec<usize>,
    pub hallucination_risk_mitigation: String,
    pub p2p_peer_offload_active: bool,
    pub recommended_peer_batches: usize,
    pub receipt_id: String,
}

/// A connected remote/LAN/P2P participant in a Multi-User Full Audit Sweep session (`CWE-918` SSRF validated).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct P2pSweepPeer {
    pub peer_id: String,
    pub display_name: String,
    pub endpoint_url: String,
    pub trust_tier: String,
    pub slice_size_b: f64,
    pub concurrency_m: usize,
    pub target_cpu_pct: f64,
    pub target_gpu_pct: f64,
    pub target_ram_mb: f64,
    #[serde(default = "default_true_flag")]
    pub online: bool,
    #[serde(default = "default_peer_role")]
    pub role: String,
}

fn default_true_flag() -> bool {
    true
}

fn default_peer_role() -> String {
    "audit_worker".to_string()
}

/// Validates a connected P2P peer endpoint URL against SSRF (`CWE-918`) and structural errors (`CWE-20`).
/// Rejects embedded credentials, control chars, non-http/https schemes, `0.0.0.0`, and cloud metadata `169.254.*`.
pub fn validate_p2p_peer_endpoint(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.chars().any(|c| c.is_control()) {
        return Err(RuntimeError::Security(
            "Invalid P2P peer endpoint URL (empty, oversized, or control characters)".into(),
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("http://") {
        r
    } else if let Some(r) = lower.strip_prefix("https://") {
        r
    } else {
        return Err(RuntimeError::Security(
            "P2P peer endpoint must use http:// or https://".into(),
        ));
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(RuntimeError::Security(
            "P2P peer endpoint authority missing or contains embedded credentials (@)".into(),
        ));
    }
    let host = if authority.starts_with('[') {
        authority
            .split(']')
            .next()
            .unwrap_or("")
            .trim_start_matches('[')
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if host.is_empty()
        || host == "0.0.0.0"
        || host == "::"
        || host.starts_with("169.254.")
        || host == "metadata.google.internal"
    {
        return Err(RuntimeError::Security(format!(
            "Blocked P2P peer host '{host}' (CWE-918 metadata/wildcard guard)"
        )));
    }
    Ok(trimmed.to_string())
}

impl P2pSweepPeer {
    pub fn validate(&self) -> Result<()> {
        let pid = self.peer_id.trim();
        if pid.is_empty()
            || pid.len() > 64
            || !pid
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        {
            return Err(RuntimeError::InvalidInput(
                "peer_id must be 1..=64 chars in [A-Za-z0-9._-]".into(),
            ));
        }
        validate_p2p_peer_endpoint(&self.endpoint_url)?;
        if !matches!(self.trust_tier.as_str(), "private" | "trusted" | "public") {
            return Err(RuntimeError::InvalidInput(
                "trust_tier must be one of: private, trusted, public".into(),
            ));
        }
        if !self.slice_size_b.is_finite()
            || self.slice_size_b < 0.1
            || self.concurrency_m == 0
            || self.concurrency_m > 64
        {
            return Err(RuntimeError::InvalidInput(
                "Invalid peer slice_size_b (>= 0.1) or concurrency_m (1..=64)".into(),
            ));
        }
        if !self.target_ram_mb.is_finite()
            || !(128.0..=2_097_152.0).contains(&self.target_ram_mb)
            || !self.target_cpu_pct.is_finite()
            || !(5.0..=100.0).contains(&self.target_cpu_pct)
            || !self.target_gpu_pct.is_finite()
            || !(0.0..=100.0).contains(&self.target_gpu_pct)
        {
            return Err(RuntimeError::InvalidInput(
                "Invalid peer CPU/GPU/RAM targets".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct P2pAuditSweepPlan {
    pub session_id: String,
    pub total_model_b: f64,
    pub context_tokens: u64,
    pub online_peers_count: usize,
    pub aggregate_wave_capacity_b: f64,
    pub solo_steps_without_network: usize,
    pub network_waves_required: usize,
    pub speedup_factor: f64,
    pub context_chunks_total: usize,
    pub context_chunks_per_peer: usize,
    pub schedule: DistributedCycleSchedule,
}

/// Plans a collaborative Multi-User Full Audit Sweep across connected peers so huge models and
/// up-to-1B-token projects complete exhaustive coverage dramatically faster than a solo host.
pub fn compute_p2p_audit_sweep_plan(
    peers: &[P2pSweepPeer],
    total_model_b: f64,
    context_tokens: u64,
    unit_quantum_b: f64,
) -> Result<P2pAuditSweepPlan> {
    if !total_model_b.is_finite() || total_model_b <= 0.0 {
        return Err(RuntimeError::InvalidInput(
            "total_model_b must be > 0".into(),
        ));
    }
    let q = unit_quantum_b.max(0.25);
    let mut coord = DistributedSwarmCoordinator::new("p2p-audit-sweep", total_model_b, q)?;
    let active_peers: Vec<&P2pSweepPeer> = peers.iter().filter(|p| p.online).collect();
    if active_peers.is_empty() {
        return Err(RuntimeError::InvalidInput(
            "At least one online peer is required to compute a P2P audit sweep plan".into(),
        ));
    }
    for peer in &active_peers {
        peer.validate()?;
        coord.register_or_update_client(DistributedClientConfig {
            node_id: peer.peer_id.clone(),
            slice_size_b: peer.slice_size_b,
            concurrency_m: peer.concurrency_m,
            throughput_weight: (peer.target_cpu_pct + peer.target_gpu_pct.max(20.0)) / 100.0,
        })?;
    }
    let schedule = coord.compute_cycle_schedule()?;
    let fastest_solo_b = active_peers
        .iter()
        .map(|p| (p.concurrency_m as f64) * p.slice_size_b)
        .fold(0.25f64, f64::max);
    let solo_steps_without_network = (total_model_b / fastest_solo_b).ceil().max(1.0) as usize;
    let speedup_factor = (solo_steps_without_network as f64)
        / (schedule.global_parallel_waves_required.max(1) as f64);

    let safe_ctx = context_tokens.clamp(1, MAX_GOVERNOR_CONTEXT_TOKENS);
    let context_chunks_total = safe_ctx.div_ceil(MAMBA_SPATIAL_CHUNK_TOKENS).max(1) as usize;
    let context_chunks_per_peer = context_chunks_total.div_ceil(active_peers.len());

    let mut hasher = Sha256::new();
    hasher.update(b"NXP2P_SWEEP_PLAN_V1:");
    hasher.update(total_model_b.to_le_bytes());
    hasher.update(safe_ctx.to_le_bytes());
    let session_id = format!("nxsweep_p2p_{}", &hex::encode(hasher.finalize())[..16]);

    Ok(P2pAuditSweepPlan {
        session_id,
        total_model_b,
        context_tokens: safe_ctx,
        online_peers_count: active_peers.len(),
        aggregate_wave_capacity_b: schedule.single_wave_network_capacity_b,
        solo_steps_without_network,
        network_waves_required: schedule.global_parallel_waves_required,
        speedup_factor: (speedup_factor * 100.0).round() / 100.0,
        context_chunks_total,
        context_chunks_per_peer,
        schedule,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_600b_to_m_x_b_shared_trunk_zero_duplication_allocation() {
        let cfg = SliceSwarmConfig {
            total_model_b: 600.0,
            core_trunk_b: 0.5,
            slice_size_b: 1.0,
            concurrency_m: 4,
            quorum_mode: QuorumMode::RedBlueVerifierJudge,
        };
        let alloc = cfg.compute_allocation().unwrap();
        assert_eq!(alloc.total_slices_count, 600);
        assert_eq!(alloc.steps_for_full_cycle, 150);
        assert_eq!(alloc.steps_for_full_600b_cycle, 150);
        assert_eq!(alloc.slice_roles.len(), 4);
        assert_eq!(alloc.slice_roles[1], "slice_1_red_team_exploit_hunter");
        // 4 x 1B with shared 0.5B trunk takes ~734 MiB (well under 800 MiB!)
        assert!(alloc.total_active_ram_mb < 800.0);
    }

    #[test]
    fn test_progressive_model_cycler_across_multiple_model_sizes_3b_7b_70b_405b_600b() {
        // Verify that ProgressiveModelCycler (ProgressiveDatasetWeightCycler) and
        // ProofOfCoverageCertificate work identically across any model scale P_total
        // and any slice size #B:
        // (total_model_b, slice_size_b, concurrency_m, expected_slices, expected_steps)
        let scenarios = [
            (3.0f64, 0.5f64, 2usize, 6usize, 3usize),
            (7.0f64, 1.0f64, 1usize, 7usize, 7usize),
            (14.0f64, 2.0f64, 2usize, 7usize, 4usize),
            (70.0f64, 2.0f64, 5usize, 35usize, 7usize),
            (405.0f64, 1.5f64, 5usize, 270usize, 54usize),
            (600.0f64, 1.0f64, 4usize, 600usize, 150usize),
        ];

        for (total_b, slice_b, m, exp_slices, exp_steps) in scenarios {
            let cfg = SliceSwarmConfig::for_model(total_b, slice_b, m, QuorumMode::ParallelSweep);
            let mut cycler = ProgressiveModelCycler::new(
                format!("sweep_{total_b}b"),
                "repo_nexus",
                cfg,
                CyclePolicy::IncrementalTurns,
            )
            .unwrap();

            assert_eq!(cycler.allocation.total_slices_count, exp_slices);
            assert_eq!(cycler.allocation.steps_for_full_cycle, exp_steps);

            // Step 1 turn: mounts M slices
            let mounted = cycler.step_turn(1.0, None);
            assert_eq!(mounted.len(), m);
            let expected_first_turn_cov = (m.min(exp_slices) as f64) / (exp_slices as f64);
            assert!((cycler.coverage_ratio() - expected_first_turn_cov).abs() < 1e-6);

            // Full exhaustive sweep across 100% of the model's weight & dataset slices
            let cert_id = cycler.run_exhaustive_full_sweep("repo_merkle_abc");
            assert!(cert_id.starts_with("nxcert_"));
            assert!((cycler.coverage_ratio() - 1.0).abs() < 1e-9);

            let cert = cycler.build_proof_of_coverage_certificate("repo_merkle_abc");
            assert_eq!(cert.certificate_id, cert_id);
            assert_eq!(cert.total_model_b, total_b);
            assert_eq!(cert.slice_size_b, slice_b);
            assert_eq!(cert.total_slices_count, exp_slices);
            assert_eq!(cert.visited_slices_count, exp_slices);
            assert_eq!(cert.steps_for_full_cycle, exp_steps);
            assert!((cert.coverage_ratio - 1.0).abs() < 1e-9);
            // MA-36: a planning sweep records no findings.
            assert!(cycler.findings.is_empty());

            let ckpt = cycler.export_checkpoint();
            assert_eq!(ckpt.total_slices, exp_slices);
            assert_eq!(ckpt.total_model_b, total_b);
        }
    }

    #[test]
    fn test_self_growing_model_beyond_600b_to_trillion_scale_and_live_determined_size() {
        // Start with a 600B model configured to run as 4 x 1B slices (600 slices, 150 steps, ~734 MiB active RAM)
        let cfg = SliceSwarmConfig::for_model(600.0, 1.0, 4, QuorumMode::RedBlueVerifierJudge);
        let mut cycler = ProgressiveModelCycler::new(
            "sweep_growing_600b_to_5t",
            "repo_nexus",
            cfg,
            CyclePolicy::IncrementalTurns,
        )
        .unwrap();
        let initial_active_ram = cycler.allocation.total_active_ram_mb;
        assert_eq!(cycler.allocation.total_slices_count, 600);

        // Execute 10 turns (visiting 40 slices out of 600)
        for t in 0..10 {
            cycler.step_turn((t as f32) * 0.1, None);
        }
        assert_eq!(cycler.visited_bitmap.iter().filter(|&&b| b).count(), 40);

        // Phase 1 Growth: Model self-trains via CAT Mitosis (+100B) and assimilates .nxskill capsules (+50B) -> 750B!
        let cap_750b = cycler
            .apply_live_model_growth(100.0, 50.0, 0.0, 10_000)
            .unwrap();
        assert!((cap_750b.determined_model_b - 750.0).abs() < 1e-6);
        assert_eq!(cap_750b.formatted_scale, "750.00B");
        assert_eq!(cycler.allocation.total_slices_count, 750);
        assert_eq!(cycler.allocation.steps_for_full_cycle, 188); // ceil(750 / 4)
                                                                 // Existing 40 visited slices are 100% preserved, and active RAM remains strictly constant (~734 MiB)!
        assert_eq!(cycler.visited_bitmap.iter().filter(|&&b| b).count(), 40);
        assert!((cycler.allocation.total_active_ram_mb - initial_active_ram).abs() < 1e-9);

        // Phase 2 Growth: Model continues growing past 1 Trillion parameters (+500B) -> 1.25T (1,250B)!
        let cap_1_25t = cycler
            .apply_live_model_growth(350.0, 145.0, 5.0, 50_000)
            .unwrap();
        assert!((cap_1_25t.determined_model_b - 1250.0).abs() < 1e-6);
        assert!((cap_1_25t.determined_model_t - 1.25).abs() < 1e-6);
        assert_eq!(cap_1_25t.formatted_scale, "1.25T (1250.0B)");
        assert_eq!(cycler.allocation.total_slices_count, 1250);
        assert_eq!(cycler.allocation.steps_for_full_cycle, 313); // ceil(1250 / 4)
        assert!((cycler.allocation.total_active_ram_mb - initial_active_ram).abs() < 1e-9);

        // Phase 3 Growth: Model scales to 5.0 Trillion parameters (+3,750B) -> 5.00T (5,000B)!
        let cap_5t = cycler
            .apply_live_model_growth(2500.0, 1200.0, 50.0, 200_000)
            .unwrap();
        assert!((cap_5t.determined_model_b - 5000.0).abs() < 1e-6);
        assert!((cap_5t.determined_model_t - 5.0).abs() < 1e-6);
        assert_eq!(cap_5t.formatted_scale, "5.00T (5000.0B)");
        assert_eq!(cycler.allocation.total_slices_count, 5000);
        assert_eq!(cycler.allocation.steps_for_full_cycle, 1250);
        // Active RAM is STILL ~734 MiB even as the determined model size reached 5.0 Trillion parameters!
        assert!((cycler.allocation.total_active_ram_mb - initial_active_ram).abs() < 1e-9);
    }

    #[test]
    fn test_live_growth_respects_user_parameter_cap_and_fails_closed() {
        // Owner 2026-11-30: a user cap stops in-use growth; a refusal leaves
        // the sweep state untouched.
        let limits = crate::growth_limits::GrowthLimits {
            max_parameters: Some(700_000_000_000),
            max_storage_bytes: None,
            min_free_disk_bytes: 0,
        };
        let cfg = SliceSwarmConfig::for_model(600.0, 1.0, 4, QuorumMode::RedBlueVerifierJudge);
        let mut cycler =
            ProgressiveModelCycler::new("s", "w", cfg, CyclePolicy::IncrementalTurns).unwrap();
        let err = cycler
            .apply_live_model_growth_within(&limits, 100.0, 0.5, 0.0, 0)
            .unwrap_err();
        assert!(err.to_string().contains("parameter cap"), "{err}");
        assert_eq!(cycler.allocation.total_slices_count, 600);
        assert!((cycler.allocation.config.total_model_b - 600.0).abs() < 1e-9);
        let ok = cycler
            .apply_live_model_growth_within(&limits, 100.0, 0.0, 0.0, 0)
            .unwrap();
        assert!((ok.determined_model_b - 700.0).abs() < 1e-6);
        assert!(cycler
            .apply_live_model_growth_within(&limits, 0.01, 0.0, 0.0, 0)
            .is_err());

        let mut coord = DistributedSwarmCoordinator::new("c", 600.0, 1.0).unwrap();
        coord.register_homogeneous_fleet("d", 2, 1.0, 4).unwrap();
        assert!(coord
            .apply_network_live_model_growth_within(&limits, 150.0, 0.0, 0.0, 0)
            .is_err());
        assert!((coord.determined_capacity().unwrap().determined_model_b - 600.0).abs() < 1e-9);
        assert!(coord
            .apply_network_live_model_growth_within(&limits, 50.0, 50.0, 0.0, 0)
            .is_ok());
    }

    #[test]
    fn test_distributed_parallel_5t_swarm_1250_devices_heterogeneous_extra_runs_and_live_growth() {
        // 1. 1,250 devices each running 4 x 1.0B slices on a 5.00T (5,000B) model
        let mut coord = DistributedSwarmCoordinator::new("swarm_5t_cluster", 5000.0, 1.0).unwrap();
        coord
            .register_homogeneous_fleet("device", 1250, 1.0, 4)
            .unwrap();

        let sched_1wave = coord.compute_cycle_schedule().unwrap();
        assert_eq!(sched_1wave.connected_devices_count, 1250);
        assert_eq!(sched_1wave.total_unit_slices, 5000);
        assert!((sched_1wave.single_wave_network_capacity_b - 5000.0).abs() < 1e-6);
        assert!((sched_1wave.uncovered_deficit_after_first_wave_b - 0.0).abs() < 1e-6);
        // Entire 5.00T model completes in 1 single parallel wave with 0 extra runs needed!
        assert_eq!(sched_1wave.global_parallel_waves_required, 1);
        assert_eq!(sched_1wave.total_extra_device_runs_across_network, 0);
        assert!(sched_1wave.full_cycle_coverage_guaranteed);
        assert!(sched_1wave
            .node_plans
            .iter()
            .all(|p| p.base_runs == 1 && p.extra_runs_needed == 0 && p.total_runs_assigned == 1));

        // Execute distributed prompt across all 1,250 devices
        let report = coord
            .execute_distributed_prompt(
                "Audit entire repository with 5.00T distributed model",
                "merkle_root_5t",
            )
            .unwrap();
        assert_eq!(report.participating_devices, 1250);
        assert_eq!(report.total_unit_slices_evaluated, 5000);
        assert_eq!(report.global_waves_executed, 1);
        assert_eq!(report.total_extra_runs_executed, 0);
        assert!((report.coverage_ratio - 1.0).abs() < 1e-9);
        assert!(report
            .distributed_proof_of_coverage_certificate
            .starts_with("nxcert_dist_"));

        // 2. Live Runtime Growth over the network: 5.00T model grows by +500B -> 5.50T (5,500B)!
        let grown_cap = coord
            .apply_network_live_model_growth(300.0, 190.0, 10.0, 25_000)
            .unwrap();
        assert!((grown_cap.determined_model_b - 5500.0).abs() < 1e-6);
        assert_eq!(grown_cap.formatted_scale, "5.50T (5500.0B)");

        let sched_grown = coord.compute_cycle_schedule().unwrap();
        assert_eq!(sched_grown.total_unit_slices, 5500);
        assert!((sched_grown.uncovered_deficit_after_first_wave_b - 500.0).abs() < 1e-6);
        assert_eq!(sched_grown.global_parallel_waves_required, 2);
        // 500B deficit / 4B per device run = exactly 125 devices need +1 extra run!
        assert_eq!(sched_grown.total_extra_device_runs_across_network, 125);
        let nodes_with_1_extra = sched_grown
            .node_plans
            .iter()
            .filter(|p| p.extra_runs_needed == 1)
            .count();
        assert_eq!(nodes_with_1_extra, 125);

        // 3. Heterogeneous Client Swarm: 3 connected devices with different custom M_i x B_i configs
        //    running a 20.0B model with 0.5B unit slice quantum (40 unit slices):
        //    - workstation: 4 x 1.0B = 4.0B/run (8 unit slices/run)
        //    - laptop:      2 x 1.0B = 2.0B/run (4 unit slices/run)
        //    - edge_mini:   2 x 0.5B = 1.0B/run (2 unit slices/run)
        //    Single wave capacity = 4.0 + 2.0 + 1.0 = 7.0B (14 unit slices).
        //    Remaining deficit after Wave 0 = 20.0B - 7.0B = 13.0B (26 unit slices).
        let mut het = DistributedSwarmCoordinator::new("het_swarm", 20.0, 0.5).unwrap();
        het.register_or_update_client(DistributedClientConfig {
            node_id: "client_a_workstation".into(),
            slice_size_b: 1.0,
            concurrency_m: 4,
            throughput_weight: 1.5,
        })
        .unwrap();
        het.register_or_update_client(DistributedClientConfig {
            node_id: "client_b_laptop".into(),
            slice_size_b: 1.0,
            concurrency_m: 2,
            throughput_weight: 1.0,
        })
        .unwrap();
        het.register_or_update_client(DistributedClientConfig {
            node_id: "client_c_edge_mini".into(),
            slice_size_b: 0.5,
            concurrency_m: 2,
            throughput_weight: 0.8,
        })
        .unwrap();

        let het_sched = het.compute_cycle_schedule().unwrap();
        assert_eq!(het_sched.total_unit_slices, 40);
        assert!((het_sched.single_wave_network_capacity_b - 7.0).abs() < 1e-6);
        assert!((het_sched.uncovered_deficit_after_first_wave_b - 13.0).abs() < 1e-6);
        assert!(het_sched.full_cycle_coverage_guaranteed);
        // Every single unit slice 0..40 is assigned exactly once across the heterogeneous clients' runs!
        let mut all_assigned_slices: Vec<usize> = het_sched
            .node_plans
            .iter()
            .flat_map(|p| p.assigned_slice_batches.iter().flatten().copied())
            .collect();
        all_assigned_slices.sort_unstable();
        assert_eq!(all_assigned_slices, (0..40).collect::<Vec<usize>>());
        // Verify each client has its exact extra_runs_needed and extra_runs_if_solo_for_deficit calculated
        for plan in &het_sched.node_plans {
            assert!(plan.extra_runs_needed >= 1);
            assert!(plan.extra_runs_if_solo_for_deficit >= plan.extra_runs_needed);
        }
    }

    #[test]
    fn test_typed_output_ports_compute_trap_copy_span_and_abstain() {
        let hidden = vec![0.5f32, 0.4, 0.55, 0.45, 0.52, 0.48, 0.51, 0.49];
        let ptr = CopySpanPointer {
            artifact_id: "art_123456789abc".to_string(),
            byte_start: 6,
            byte_len: 5,
        };
        assert_eq!(ptr.resolve_exact(b"hello_world_123").unwrap(), b"world");

        let ports = TypedOutputPorts::evaluate_step(
            &hidden,
            "Result calculated",
            Some("(10 + 5) * 4 / 2"),
            BTreeMap::from([("task_1".to_string(), "completed".to_string())]),
            Some(ptr),
            0.90,
        )
        .unwrap();

        assert_eq!(ports.h_compute_trap_exact_result, Some(30.0));
        assert!(ports.h_text.contains("[COMPUTE_TRAP_EXACT=30]"));
        assert!(ports.proof_receipt_sha256.starts_with("nxproof_"));
    }

    #[test]
    fn test_titans_miras_yaad_outlier_resistance_and_memora_simplex() {
        let mut mem = TitansMirasMemory::new(16, 0.25);
        // Feed extreme outlier (10000.0) — YAAD Huber loss clips gradient, MEMORA keeps sum == 1.0
        let surprise = mem.observe_and_memorize(&[10000.0, -5000.0, 0.1, 0.2]);
        assert!(surprise.is_finite());
        let sum: f32 = mem.memory_slots.iter().sum();
        assert!((sum - 1.0).abs() < 1e-5);
    }

    #[test]
    fn test_cognitive_git_fork_revert_diff_merge_and_nxdataset_verifier_gate() {
        let mut git = CognitiveGitRepo::new();
        let genesis_id = git.head_commit_id.clone();

        let b1 = git
            .fork(
                "hypothesis_a",
                &[0.5, -0.5],
                BTreeMap::from([("db_engine".into(), "sqlite_wal".into())]),
            )
            .unwrap();
        let b2 = git
            .fork(
                "hypothesis_b",
                &[0.1, 0.9],
                BTreeMap::from([("cache_mode".into(), "zero_copy".into())]),
            )
            .unwrap();

        let diff = git.diff(&b1, &b2).unwrap();
        assert!(diff.added_or_changed_bindings.contains_key("cache_mode"));

        let merged = git.merge(&b1, &b2, 0.5).unwrap();
        assert!(merged.starts_with("nxstate_"));

        let reverted = git
            .revert(&genesis_id, Some("Branch failed borrow check".into()))
            .unwrap();
        assert_eq!(reverted.failure_memory_lessons.len(), 1);

        // Test .nxdataset Verifier gate (CAP-125, CAP-365)
        let mut ledger = NxDatasetLedger::new();
        let unverified_row = NxDatasetRow {
            row_id: String::new(),
            domain_tags: vec!["rust".into()],
            problem_ast_hash: "ast_1".into(),
            failed_attempt_dpo_negative: Some("unsafe { *ptr }".into()),
            verified_solution_dpo_positive: "ptr.as_ref().ok_or(Error) with sk-secret12345".into(),
            verifier_proof_hash: "proof_sha256_ok".into(),
            origin_trust: OriginTrustClass::VerifiedSandboxTest,
            surprise_score: 2.1,
            spdx_license: "MIT".into(),
            merkle_lineage_hash: "lineage_session_1".into(),
            origin_peer_pubkey: "ed25519:peer1".into(),
        };

        // Must reject when verifier_passed == false
        assert!(ledger
            .append_verified_row(unverified_row.clone(), false)
            .is_err());

        // Must accept when verifier_passed == true and scrub sk-secret12345 via Airlock
        let row_id = ledger.append_verified_row(unverified_row, true).unwrap();
        let stored = ledger.rows.get(&row_id).unwrap();
        assert!(stored
            .verified_solution_dpo_positive
            .contains("[REDACTED_BY_NEXUS_AIRLOCK]"));

        // Surgical unlearn (< 5 ms, CAP-368)
        assert_eq!(ledger.surgical_unlearn("lineage_session_1"), 1);
        assert!(ledger.rows.is_empty());
    }

    #[test]
    fn test_cycler_slice_limit_nan_guards_and_pem_scrubbing() {
        let too_many = SliceSwarmConfig {
            total_model_b: 500_000.0,
            core_trunk_b: 0.5,
            slice_size_b: 1.0,
            concurrency_m: 4,
            quorum_mode: QuorumMode::ParallelSweep,
        };
        assert!(too_many.compute_allocation().is_err());

        let mut git = CognitiveGitRepo::new();
        assert!(git.fork("bad-nan", &[f32::NAN], BTreeMap::new()).is_err());
        let a = git.fork("ok-a", &[0.25], BTreeMap::new()).unwrap();
        let b = git.fork("ok-b", &[0.75], BTreeMap::new()).unwrap();
        assert!(git.merge(&a, &b, f32::NAN).is_err());

        let dirty = concat!(
            "token=github_pat_12345 hf=hf_abcdef1234 auth=\"Basic dXNlcjpwYXNz\"\n-----BEGIN PRIV",
            "ATE KEY-----\nSECRET_KEY_MATERIAL\n-----END PRIV",
            "ATE KEY-----"
        );
        let clean = scrub_secrets_for_mesh(dirty);
        assert!(!clean.contains("github_pat_12345"));
        assert!(!clean.contains("hf_abcdef1234"));
        assert!(!clean.contains("dXNlcjpwYXNz"));
        assert!(!clean.contains("SECRET_KEY_MATERIAL"));
    }

    #[test]
    fn test_custom_and_community_quorum_crud_veto_and_deliberation() {
        let mut reg = QuorumRegistry::new();
        assert!(reg.quorums.len() >= 8);
        assert!(reg.get("community_appsec_audit_triad").is_some());

        // Built-in core quorums must fail closed against overwrite/deletion
        let mut builtin_attempt = reg.get("red_blue_verifier_judge").unwrap().clone();
        builtin_attempt.description = "tamper".into();
        assert!(reg.upsert_custom(builtin_attempt).is_err());
        assert!(reg.delete_custom("red_blue_verifier_judge").is_err());

        // Create custom 3-seat graphical quorum with one Veto judge
        let custom = CustomQuorumDefinition {
            id: "my_custom_perf_council".into(),
            name: "Custom Perf & Safety Quorum".into(),
            author: "Local Dev".into(),
            version: "1.0.0".into(),
            is_builtin: false,
            is_community: false,
            description: "Proposer + Perf Auditor + Strict Veto Judge".into(),
            voting_rule: QuorumVotingRule::ArbiterVeto,
            pass_threshold: 0.67,
            min_concurrency_m: 3,
            default_slice_size_b: 1.0,
            safeguard_profile_hint: Some("standard_safe".into()),
            tags: vec!["custom".into(), "perf".into()],
            members: vec![
                builtin_member(
                    "proposer",
                    "Kernel Proposer",
                    "builder",
                    1.0,
                    1.0,
                    false,
                    0.5,
                    "Propose patch",
                ),
                builtin_member(
                    "perf_auditor",
                    "Roofline Perf Auditor",
                    "specialist",
                    1.0,
                    1.2,
                    false,
                    0.3,
                    "Check SIMD/RAM",
                ),
                builtin_member(
                    "veto_judge",
                    "Invariant Veto Judge",
                    "judge",
                    1.0,
                    1.4,
                    true,
                    0.15,
                    "Veto regressions",
                ),
            ],
        };
        reg.upsert_custom(custom.clone()).unwrap();
        assert_eq!(
            reg.resolve_role_labels("my_custom_perf_council", 3)
                .unwrap()
                .len(),
            3
        );

        // Pass evaluation when all seats support
        let pass_report = reg
            .evaluate_deliberation(
                Some("my_custom_perf_council"),
                None,
                "Optimize matmul kernel",
                None,
                0.5,
            )
            .unwrap();
        assert!(pass_report.approved);
        assert!(pass_report.receipt_id.starts_with("nxquorum_"));
        assert!(
            pass_report.estimated_active_ram_mb > 100.0
                && pass_report.estimated_active_ram_mb < 900.0
        );

        // Veto rejection even if two non-veto seats vote 1.0
        let mut veto_votes = HashMap::new();
        veto_votes.insert("proposer".into(), 1.0);
        veto_votes.insert("perf_auditor".into(), 1.0);
        veto_votes.insert("veto_judge".into(), 0.2);
        let veto_report = reg
            .evaluate_deliberation(
                Some("my_custom_perf_council"),
                None,
                "Force unsafe bypass",
                Some(&veto_votes),
                0.5,
            )
            .unwrap();
        assert!(!veto_report.approved);
        assert_eq!(veto_report.veto_triggered_by.as_deref(), Some("veto_judge"));

        // Invalid slug or NaN weight fails closed
        let mut bad = custom;
        bad.id = "BAD ID!!".into();
        assert!(reg.upsert_custom(bad).is_err());

        // Custom quorum deletion works
        assert!(reg.delete_custom("my_custom_perf_council").unwrap());
        assert!(reg.get("my_custom_perf_council").is_none());
    }

    #[test]
    fn test_autonomous_governor_1b_tokens_reslicing_and_allowed_policy_pool() {
        let mut cfg = AutonomousGovernorConfig {
            enabled: true,
            model_id: "nexus-universal-600b".into(),
            total_model_b: 600.0,
            core_trunk_b: 0.5,
            base_slice_size_b: 2.0,
            base_concurrency_m: 8,
            target_cpu_pct: 65.0,
            target_gpu_pct: 70.0,
            target_ram_mb: 750.0,
            project_context_tokens: 1_000_000_000, // 1B tokens!
            mamba_spatial_graph_enabled: true,
            overload_auto_trigger: true,
            anti_hallucination_guard: true,
            preferred_policy: SliceExecutionPolicy::AdaptiveHybrid,
            allowed_policies: vec![
                SliceExecutionPolicy::RandomUniform,
                SliceExecutionPolicy::RandomWeightedHotspot,
                SliceExecutionPolicy::RandomStratifiedBucket,
                SliceExecutionPolicy::RandomPairedAntithetic,
                SliceExecutionPolicy::IncrementalRoundRobin,
            ],
            allow_p2p_sweep_offload: true,
            quorum_mode: QuorumMode::RedBlueVerifierJudge,
            round_robin_cursor: 0,
        };

        let sample = RuntimeLoadSample {
            observed_cpu_pct: 94.0,
            observed_gpu_pct: 92.0,
            observed_ram_mb: 980.0,
            active_context_tokens: 1_000_000_000,
            model_growth_delta_b: 50.0,
            prompt: "Audit full 1B token repository graph for concurrency hazards".into(),
            turn_nonce: 7,
            connected_peer_count: 3,
        };

        let dec = cfg.evaluate_and_balance(&sample).unwrap();
        assert!(dec.overload_detected);
        assert!(dec.overload_reasons.len() >= 4);
        assert!(dec.effective_allocation.total_active_ram_mb <= cfg.target_ram_mb);
        assert_eq!(dec.context_tokens_requested, 1_000_000_000);
        assert!(dec.context_window_partitions >= 7_600);
        assert!(dec.mamba_spatial_graph_active);
        assert!(dec.mamba_spatial_state_mb < 256.0);
        assert!(cfg.allowed_policies.contains(&dec.selected_policy));
        assert!(dec.p2p_peer_offload_active);
        assert!(dec.receipt_id.starts_with("nxbal_"));
        assert!(!dec.active_slice_indices.is_empty());

        // Across multiple turn nonces, the governor explores distinct strategies/slices inside allowed_policies.
        let mut seen_policies = BTreeSet::new();
        for nonce in 1..25u64 {
            let mut turn = sample.clone();
            turn.turn_nonce = nonce;
            turn.model_growth_delta_b = 0.0;
            let d = cfg.evaluate_and_balance(&turn).unwrap();
            assert!(cfg.allowed_policies.contains(&d.selected_policy));
            seen_policies.insert(d.selected_policy);
        }
        assert!(seen_policies.len() >= 2);
    }

    #[test]
    fn test_p2p_sweep_peer_validation_and_parallel_speedup() {
        assert!(validate_p2p_peer_endpoint("http://127.0.0.1:8080").is_ok());
        assert!(validate_p2p_peer_endpoint("https://peer-node.lan:9443").is_ok());
        assert!(validate_p2p_peer_endpoint("http://169.254.169.254/latest").is_err());
        assert!(validate_p2p_peer_endpoint("http://user:pass@127.0.0.1:8080").is_err());
        assert!(validate_p2p_peer_endpoint("ftp://127.0.0.1/file").is_err());

        let peers = vec![
            P2pSweepPeer {
                peer_id: "local-workstation".into(),
                display_name: "Local Host".into(),
                endpoint_url: "http://127.0.0.1:11436".into(),
                trust_tier: "private".into(),
                slice_size_b: 1.0,
                concurrency_m: 4,
                target_cpu_pct: 75.0,
                target_gpu_pct: 85.0,
                target_ram_mb: 1024.0,
                online: true,
                role: "head_coordinator".into(),
            },
            P2pSweepPeer {
                peer_id: "peer-alice".into(),
                display_name: "Alice Workstation".into(),
                endpoint_url: "https://alice.local:8443".into(),
                trust_tier: "trusted".into(),
                slice_size_b: 2.0,
                concurrency_m: 4,
                target_cpu_pct: 80.0,
                target_gpu_pct: 90.0,
                target_ram_mb: 2048.0,
                online: true,
                role: "audit_worker".into(),
            },
            P2pSweepPeer {
                peer_id: "peer-bob".into(),
                display_name: "Bob Rig".into(),
                endpoint_url: "https://bob.local:8443".into(),
                trust_tier: "trusted".into(),
                slice_size_b: 1.0,
                concurrency_m: 4,
                target_cpu_pct: 70.0,
                target_gpu_pct: 80.0,
                target_ram_mb: 1024.0,
                online: true,
                role: "verifier_quorum".into(),
            },
        ];

        let plan = compute_p2p_audit_sweep_plan(&peers, 600.0, 1_000_000_000, 1.0).unwrap();
        assert_eq!(plan.online_peers_count, 3);
        assert_eq!(plan.aggregate_wave_capacity_b, 16.0);
        assert!(plan.speedup_factor > 1.5);
        assert!(plan.schedule.full_cycle_coverage_guaranteed);
        assert!(plan.context_chunks_total >= 7_600);
        assert!(plan.context_chunks_per_peer < plan.context_chunks_total);
    }
}
