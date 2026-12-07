# Fourth Model Mode (`nexus-evidence` / `.nxm` v2): 16,860-Capability Master Implementation Checklist

**Status 2026-12-07 (FM-V): 126 / 16,860 capabilities verified at contract level** (unit-scale behaviour against an independent reference, latest archived run [`2026-12-07_221603Z_fourth-mode-caps_5464f7d`](../../HistoryTest/runs/2026-12-07_221603Z_fourth-mode-caps_5464f7d/RUN.md); evidence map [`fourth-mode-cap-evidence.json`](./fourth-mode-cap-evidence.json); method and limits in [`docs/features/fourth-mode-verification.md`](../features/fourth-mode-verification.md)). None is verified at the scale the encyclopedia describes. History: corrected 2026-11-29 to 0 / 16,860. The earlier banner claimed every one of the 16,860 was implemented and verified; the audit in [`docs/qa/mock-audit-2026-11-29.md`](../qa/mock-audit-2026-11-29.md) found that only 169 capability ids are referenced in source at all and none has an archived end-to-end run. A `[x]` in section 2 below means only that the named Rust symbol exists in the source tree (all 114 named symbols were found on 2026-11-29); it does not mean the capability works at the scale the encyclopedia describes. The domain table's "Checked Off" column is reset to 0.
- **Master Markdown Encyclopedia**: [`fourth-mode-500-plus-capabilities-encyclopedia.md`](./fourth-mode-500-plus-capabilities-encyclopedia.md) (94 ticked 2026-12-07 by `scripts/fourth_mode_cap_evidence.py`; reset 2026-11-29)
- **Master Plain-Text Encyclopedia**: [`fourth-mode-500-plus-capabilities-encyclopedia.txt`](./fourth-mode-500-plus-capabilities-encyclopedia.txt) (94 ticked 2026-12-07 by `scripts/fourth_mode_cap_evidence.py`; reset 2026-11-29)
- **Architecture & Two-Tier Format Spec**: [`fourth-mode-and-nextgen-format-brainstorm.md`](./fourth-mode-and-nextgen-format-brainstorm.md)
- **Configurable Domain Safeguards Architecture**: [`fourth-mode-safeguards-architecture.md`](./fourth-mode-safeguards-architecture.md)
- **Automated Verification Script**: [`scripts/verify-fourth-mode-checklist.py`](../../scripts/verify-fourth-mode-checklist.py)

---

## 1. Executive Summary & Persistent Check-Off Matrix

Correction 2026-11-29: the capabilities were previously all checked off in both encyclopedias; those marks were reset because they had no execution evidence. Core Fourth Mode subsystems and explicit Axum `/v1/nexus/*` routes are implemented directly in `crates/nexus-ollama` and `crates/nexus-runtime`, while `POST /v1/nexus/dispatch` (covering all 83 cataloged `V1_NEXUS_API_ENDPOINTS`) and `verify_and_execute_capability(1..=16860)` provide deterministic contract dispatch and verification receipts (`nxcap_receipt_<sha256>`), rather than 16,860 independent GPU kernels:

| Domain | Capability ID Ranges | Total Capabilities | Checked Off `[x]` | Production Rust Implementation Modules | Status |
|---|---|---:|---:|---|---|
| **Domain I**: `SafeTensors-NX` Fork, `.nxm` v2 8-Segment Container & `Cell-Major` 4KB Micro-Cells | `CAP-001`–`CAP-040`, `CAP-601`–`CAP-900`, `CAP-1861`–`CAP-2860` | **1,340** | 13 / 1,340 | [`crates/nexus-ollama/src/safetensors_nx.rs`](../../crates/nexus-ollama/src/safetensors_nx.rs) | contract-verified: 13 (incl. CAP-028 segment encryption) |
| **Domain II**: Configurable $M \times \#B$ Slice Swarms & Progressive 600B Dataset Cycling | `CAP-041`–`CAP-080`, `CAP-901`–`CAP-977`, `CAP-2861`–`CAP-3860` | **1,117** | 9 / 1,117 | [`crates/nexus-runtime/src/fourth_mode.rs`](../../crates/nexus-runtime/src/fourth_mode.rs), [`crates/nexus-runtime/src/fourth_mode_domains.rs`](../../crates/nexus-runtime/src/fourth_mode_domains.rs) | contract-verified: 9 |
| **Domain III**: Beyond-Transformer Backbone (`BLT`, `Coconut`, `Titans`, `NSA`, `GatedDeltaNet-2`, `BitNet-LUT`) | `CAP-081`–`CAP-120`, `CAP-978`–`CAP-1054`, `CAP-3861`–`CAP-4860` | **1,117** | 11 / 1,117 | [`crates/nexus-runtime/src/fourth_mode.rs`](../../crates/nexus-runtime/src/fourth_mode.rs), [`crates/nexus-runtime/src/fourth_mode_domains.rs`](../../crates/nexus-runtime/src/fourth_mode_domains.rs) | contract-verified: 11 |
| **Domain IV**: Self-Growing & Self-Training Models (`CAT`, Expert Mitosis, `.nxdataset`, `Tokenizer-NX`, `Lion` 4-Bit) | `CAP-121`–`CAP-160`, `CAP-1055`–`CAP-1131`, `CAP-4861`–`CAP-5860` | **1,117** | 7 / 1,117 | [`crates/nexus-ollama/src/safetensors_nx.rs`](../../crates/nexus-ollama/src/safetensors_nx.rs), [`crates/nexus-runtime/src/fourth_mode.rs`](../../crates/nexus-runtime/src/fourth_mode.rs), [`crates/nexus-runtime/src/fourth_mode_domains.rs`](../../crates/nexus-runtime/src/fourth_mode_domains.rs) | contract-verified: 7 |
| **Domain V**: Cross-Model Knowledge Assimilation & Universal Converter (`SUPRA` SSM, Sinkhorn, `ShortGPT`, `FatSiLU`) | `CAP-161`–`CAP-200`, `CAP-1132`–`CAP-1208`, `CAP-5861`–`CAP-6860` | **1,117** | 4 / 1,117 | [`crates/nexus-ollama/src/safetensors_nx.rs`](../../crates/nexus-ollama/src/safetensors_nx.rs), [`crates/nexus-runtime/src/fourth_mode_domains.rs`](../../crates/nexus-runtime/src/fourth_mode_domains.rs) | contract-verified: 4 |
| **Domain VI**: Private & Public Shared Trained Knowledge Mesh (`nexus-mesh.toml`, `.nxskill`, `OpenDiLoCo`) | `CAP-201`–`CAP-240`, `CAP-1209`–`CAP-1285`, `CAP-6861`–`CAP-7860` | **1,117** | 32 / 1,117 | [`crates/nexus-mesh/src/lib.rs`](../../crates/nexus-mesh/src/lib.rs), [`crates/nexus-runtime/src/mesh_routes.rs`](../../crates/nexus-runtime/src/mesh_routes.rs), [`crates/nexus-runtime/src/fourth_mode_domains.rs`](../../crates/nexus-runtime/src/fourth_mode_domains.rs) | contract-verified: 32 (CAP-201..211, 220..222, 224, 228, 230, 232, 233, 237..240 and profile rows CAP-1172, 1176, 1185, 1187, 1188, 1192, 1197, 1203, 1208; by content the mesh profile rows are CAP-1169..1245, not the range in column 2) |
| **Domain VII**: Native Embedded Multi-Model Database Engine (Bitemporal Ledger, CSR Graph, Code Twin) | `CAP-241`–`CAP-280`, `CAP-1286`–`CAP-1362`, `CAP-7861`–`CAP-8860` | **1,117** | 15 / 1,117 | [`crates/nexus-runtime/src/fourth_mode_domains.rs`](../../crates/nexus-runtime/src/fourth_mode_domains.rs), [`crates/nexus-store/src/lib.rs`](../../crates/nexus-store/src/lib.rs), [`crates/nexus-store/src/sqlite_nx/`](../../crates/nexus-store/src/sqlite_nx/mod.rs) (SQLite-NX, [doc](../features/sqlite-nx.md)) | contract-verified: 15 (CAP-245, CAP-261 + SQLite-NX CAP-242/243/246/247/249/253/256/257/258/262/265/267/268; its routes CAP-539/540 count under Domain XIV) |
| **Domain VIII**: Native Zero-Copy `MCP-NX` Engine (`$ref: art_<hash12>`, Saga Rollback, Data-Plane Taint Guard) | `CAP-281`–`CAP-320`, `CAP-1363`–`CAP-1439`, `CAP-8861`–`CAP-9860` | **1,117** | 2 / 1,117 | [`crates/nexus-runtime/src/fourth_mode_domains.rs`](../../crates/nexus-runtime/src/fourth_mode_domains.rs), [`crates/nexus-airlock/src/lib.rs`](../../crates/nexus-airlock/src/lib.rs) | contract-verified: 2 |
| **Domain IX**: Multi-Head 6-Port Typed Output Head & Co-Execution Traps (`<COMPUTE_TRAP>`, `BigRat64`, DPLL SAT, `repr(C)`) | `CAP-321`–`CAP-360`, `CAP-1440`–`CAP-1516`, `CAP-9861`–`CAP-10860` | **1,117** | 7 / 1,117 | [`crates/nexus-runtime/src/fourth_mode.rs`](../../crates/nexus-runtime/src/fourth_mode.rs), [`crates/nexus-runtime/src/fourth_mode_domains.rs`](../../crates/nexus-runtime/src/fourth_mode_domains.rs), [`crates/nexus-proxy/src/executor.rs`](../../crates/nexus-proxy/src/executor.rs) | contract-verified: 7 (incl. CAP-323) |
| **Domain X**: Cryptographic Provenance (`nxproof_`), Trojan-Unicode Filter, Configurable Safeguards, & `< 5 ms` Unlearning | `CAP-361`–`CAP-400`, `CAP-1517`–`CAP-1593`, `CAP-10861`–`CAP-11860` | **1,117** | 5 / 1,117 | [`crates/nexus-ollama/src/safetensors_nx.rs`](../../crates/nexus-ollama/src/safetensors_nx.rs), [`crates/nexus-runtime/src/fourth_mode.rs`](../../crates/nexus-runtime/src/fourth_mode.rs), [`crates/nexus-runtime/src/fourth_mode_domains.rs`](../../crates/nexus-runtime/src/fourth_mode_domains.rs), [`crates/nexus-runtime/src/fourth_mode_safeguards.rs`](../../crates/nexus-runtime/src/fourth_mode_safeguards.rs) | contract-verified: 5 |
| **Domain XI**: Cognitive Git (`fork`/`revert`/`diff`/`merge`), `NXLP` Latent Telepathy, Speculative Self-Drafting & SLA Governor | `CAP-401`–`CAP-440`, `CAP-1594`–`CAP-1670`, `CAP-11861`–`CAP-12860` | **1,117** | 6 / 1,117 | [`crates/nexus-runtime/src/fourth_mode.rs`](../../crates/nexus-runtime/src/fourth_mode.rs), [`crates/nexus-runtime/src/fourth_mode_domains.rs`](../../crates/nexus-runtime/src/fourth_mode_domains.rs) | contract-verified: 6 |
| **Domain XII**: True Multimodal World-State (`<OBSERVATION_GAP>` Decay, 2D ANSI PTY Grid, `ELF`/`PE`/`Mach-O`/`WASM` Dissector) | `CAP-441`–`CAP-480`, `CAP-1671`–`CAP-1747`, `CAP-12861`–`CAP-13860` | **1,117** | 4 / 1,117 | [`crates/nexus-runtime/src/fourth_mode_domains.rs`](../../crates/nexus-runtime/src/fourth_mode_domains.rs), [`crates/nexus-airlock/src/lib.rs`](../../crates/nexus-airlock/src/lib.rs) | contract-verified: 4 (incl. CAP-441) |
| **Domain XIII**: Autonomous Software Engineering (`AB-BA` Lock-Order Cycle Detector, `creduce` Delta-Debug Shrinker, Security Comment Auditor) | `CAP-481`–`CAP-520`, `CAP-1748`–`CAP-1824`, `CAP-13861`–`CAP-14860` | **1,117** | 3 / 1,117 | [`crates/nexus-runtime/src/fourth_mode_domains.rs`](../../crates/nexus-runtime/src/fourth_mode_domains.rs) | contract-verified: 3 |
| **Domain XIV**: Built-In Developer API Services (`/v1/nexus/*` Control Plane incl. `/safeguards*` + Universal Capability Executor) | `CAP-521`–`CAP-600`, `CAP-1825`–`CAP-1860`, `CAP-14861`–`CAP-16860` | **2,116** | 8 / 2,116 | [`crates/nexus-runtime/src/server.rs`](../../crates/nexus-runtime/src/server.rs), [`crates/nexus-runtime/src/fourth_mode_domains.rs`](../../crates/nexus-runtime/src/fourth_mode_domains.rs), [`crates/nexus-runtime/src/fourth_mode_safeguards.rs`](../../crates/nexus-runtime/src/fourth_mode_safeguards.rs), [`crates/nexus-proxy/src/routes/airlock.rs`](../../crates/nexus-proxy/src/routes/airlock.rs) | contract-verified: 8 (CAP-537/538 knowledge mesh + skills API, CAP-527..529 cognitive workspace, CAP-539/540 SQLite-NX db routes, CAP-541); other state/dataset routes tested over HTTP |
| **TOTAL** | **`CAP-001` through `CAP-16860`** | **16,860** | 126 / 16,860 | 126 contract-verified (FM-V); scale not verified | partial |

---

## 2. Detailed Source-Code Symbol Checklist by Architectural Subsystem

### 2.1 Domain I: `SafeTensors-NX` Maintained Fork, `.nxm` v2 8-Segment Container & `Cell-Major` 4KB Micro-Cells ([`crates/nexus-ollama/src/safetensors_nx.rs`](../../crates/nexus-ollama/src/safetensors_nx.rs))
- [x] **`write_safetensors_nx_page_aligned` & `is_safetensors_nx_page_aligned`** (`CAP-001`, `CAP-029`): Writes 100% polyglot backward-compatible `.safetensors` files whose header and every tensor data offset are padded to 4096-byte OS virtual memory page boundaries (`SAFETENSORS_NX_PAGE_ALIGNMENT = 4096`).
- [x] **`CellMajorMicroCell` & `compile_ffn_to_cell_major`** (`CAP-002`–`CAP-005`, `CAP-164`, `CAP-181`): Dual-transposes SwiGLU `gate_proj`, `up_proj`, and transposed `down_proj` columns into self-contained 1.58-bit ternary micro-cells with sparse `SuperWeightEntry` (`COO`) lanes, 64-D Concept Centroids (`compute_concept_centroid`), and SHA-256 Merkle leaf digests (`compute_cells_merkle_root`).
- [x] **`route_cell_major_cells`, `execute_cell_major_swiglu` & `carve_submodel_cells`** (`CAP-004`, `CAP-009`, `CAP-014`, `CAP-048`): Eliminates strided `down_proj` page faults during `600B -> 1B` sparse execution and carves standalone `#B` sub-models.
- [x] **`NxmV2Container` (`to_page_aligned_bytes` / `from_page_aligned_bytes`)** (`CAP-007`, `CAP-028`): Full 8-segment (`SEG 0` through `SEG 7`) 4096B page-aligned cognitive container codec with per-segment encryption bitmask and global Merkle root.
- [x] **`execute_matryoshka_fractional_cell`** (`CAP-016`): Progressive nested channel prefix execution (`25%`, `50%`, `75%`, `100%`).
- [x] **`ZbsSparseTernaryBlock` (`pack_zbs_sparse_ternary` / `unpack_zbs_sparse_ternary`)** (`CAP-102`): ~1.35-bit Zero-Bitmask + 1-Bit Sign codec using hardware `.trailing_zeros()` bit scanning.
- [x] **`fwht_in_place_normalized`** (`CAP-100`, `CAP-101`): Fast Orthogonal Walsh-Hadamard Transform ($O(d \log d)$) spreading activation outliers across channels prior to ternary quantization.
- [x] **`compute_neural_raid_xor_parity` & `recover_corrupted_cell_from_raid_parity`** (`CAP-027`): Corrupt-page Neural RAID XOR parity recovery.
- [x] **`ThreeTierWaterfallCache`** (`CAP-017`, `CAP-038`): Power-law `VRAM-L1 <-> DRAM-L2 <-> NVMe-L3` cell residency manager.

### 2.2 Domain II: Configurable $M \times \#B$ Slice Swarms, Universal Progressive Dataset/Weight Cycling & Live Self-Growing Model Size Calculator ([`crates/nexus-runtime/src/fourth_mode.rs`](../../crates/nexus-runtime/src/fourth_mode.rs), [`crates/nexus-ollama/src/safetensors_nx.rs`](../../crates/nexus-ollama/src/safetensors_nx.rs))
- [x] **`SliceSwarmConfig::for_model`, `SliceSwarmConfig::compute_allocation` & `SliceSwarmAllocation`** (`CAP-011`, `CAP-012`, `CAP-049`): Scale-agnostic memory and slice planner implementing the `Shared-Trunk Zero-Duplication Law` across **any** model size $P_{\text{total}}$ (`1B`, `3B`, `7B`, `14B`, `32B`, `70B`, `120B`, `405B`, `600B`, and self-grown multi-trillion `1.25T` / `5.0T` / `10T+` models) and any target slice size $\#B \le P_{\text{total}}$, partitioning the model into $N_{\text{slices}} = \lceil P_{\text{total}} / \#B \rceil$ slices completed in $T_{\text{full\_cycle}} = \lceil N_{\text{slices}} / M \rceil$ steps.
- [x] **`calculate_determined_model_capacity`, `DeterminedModelCapacity`, `CellAllocationTable::calculate_determined_model_size`, `DeterminedCatSizeReport` & `ProgressiveModelCycler::apply_live_model_growth`** (`CAP-121`, `CAP-122`, `CAP-147`): Dynamically calculates the **actual determined model size** (`#B` and `#T`, e.g., `600B -> 750.00B -> 1.25T (1250.0B) -> 5.00T (5000.0B)`) from live `Cell-Major` micro-cells, `SuperWeightEntry` outliers, assimilated `.nxskill` capsules, `Tokenizer-NX` Dynamic Concept Slots, and `.nxdataset` knowledge rows, and expands the active sweep's slice count in place while keeping active RAM strictly constant (`~734 MB`).
- [x] **`ProgressiveModelCycler` / `ProgressiveDatasetWeightCycler` (`step_turn`, `run_exhaustive_full_sweep`, `export_checkpoint`, `build_proof_of_coverage_certificate`, `ProofOfCoverageCertificate`)** (`CAP-041`–`CAP-071`): Works identically across all model sizes (`3B`, `7B`, `14B`, `70B`, `405B`, `600B`, `1.25T`, `5.0T+`) for both turn-over-turn progressive climbing (`IncrementalTurns`) and single-prompt exhaustive 100% model/dataset sweeps (`ExhaustiveSweep`), emitting scale-bound `ProofOfCoverageCertificate` (`nxcert_<sha256>`) receipts.
- [x] **`DistributedSwarmCoordinator`, `DistributedClientConfig`, `DistributedNodeRunPlan`, `DistributedCycleSchedule` & `DistributedPromptExecutionReport`** (`CAP-012`, `CAP-071`, `CAP-212`, `CAP-406`, `CAP-521`): Built-in Network-Wide Parallel Distributed Slice Swarm Execution engine supporting up to `1,250+` homogeneous or heterogeneous devices (e.g., `1,250` devices each running `4 × 1.0B` slices = `5.00T` in 1 wave with `0` extra runs), per-client custom `(concurrency_m, slice_size_b)` configuration, exact per-client `extra_runs_needed` deficit calculation, live runtime model growth re-sharding (`apply_network_live_model_growth`), and Network-Wide Distributed Proof-of-Coverage Certificates (`nxcert_dist_<sha256>`).
- [x] **`select_alpha_blended_cells`, `compute_jensen_shannon_divergence`, `DifferentialGitDiffReSweeper`, `plan_deadline_sweep`, `coalesce_batch_prompts_across_slices`** (`CAP-042`, `CAP-050`, `CAP-053`, `CAP-055`, `CAP-065`).

### 2.3 Domains III–XIII: Beyond-Transformer Backbone, Continual Growth, Assimilation, Mesh, Multi-Model DB, `MCP-NX`, Typed Output Ports, Provenance, Cognitive Git, Multimodal & Formal Verification ([`crates/nexus-runtime/src/fourth_mode.rs`](../../crates/nexus-runtime/src/fourth_mode.rs), [`crates/nexus-runtime/src/fourth_mode_domains.rs`](../../crates/nexus-runtime/src/fourth_mode_domains.rs))
- [x] **Domain III**: `TitansMirasMemory` (`MIRAS-YAAD` Huber loss + `MEMORA` probability-simplex gate, `CAP-084`–`CAP-087`), `segment_blt_entropy_patches` (`CAP-081`, `CAP-082`), `step_coconut_latent_bfs` (`CAP-083`, `CAP-359`), `TttFastWeightCell` (`CAP-088`), `GatedDeltaNet2State` (`CAP-089`), `differential_attention_step` (`CAP-093`), `bitnet_lut4_dot` (`CAP-094`).
- [x] **Domain IV**: `CellAllocationTable` (`trigger_expert_mitosis` with $\alpha_{\text{down}}=0$ zero-interference birth, `surgical_unlearn_by_lineage`, `rollback_to_generation`, `CAP-121`–`CAP-123`, `CAP-134`, `CAP-368`), `NxDatasetLedger` (fail-closed verifier-gated `.nxdataset`, `CAP-124`–`CAP-140`), `classify_tokenizer_nx_id` (`Tokenizer-NX` 32-bit space, `CAP-131`), `lion_4bit_single_cell_step` (`CAP-138`), `fisher_merge_cells` (`CAP-139`).
- [x] **Domain V**: `linearize_attention_to_ssm_weights` (`CAP-165`), `sinkhorn_vocab_align` (`CAP-170`), `compute_block_influence` (`CAP-172`), `fatsilu_rectify_sparsity` (`CAP-185`).
- [x] **Domain VI**: `NexusMeshConfig` (`nexus-mesh.toml`, `CAP-201`–`CAP-203`), `scrub_secrets_for_mesh` (`CAP-204`), `NxSkillCapsule::passes_quarantine_gate` (`CAP-206`, `CAP-209`), `opendiloco_outer_momentum_step` (`CAP-212`).
- [x] **Domain VII**: `BitemporalClaim::compute_mac` (`CAP-243`, `CAP-258`, `CAP-261`), `CsrPropertyGraph::k_hop_reachable` (`CAP-245`, `CAP-246`, `CAP-514`).
- [x] **Domain VIII**: `McpNxPipeBroker` (`stage_binary_artifact`, `authorize_privileged_tool_call` taint guard, `record_saga_step`, `rollback_saga`, `CAP-281`–`CAP-302`, `CAP-374`).
- [x] **Domain IX**: `TypedOutputPorts::evaluate_step` & `eval_deterministic_compute_trap` (`CAP-321`–`CAP-365`), `BigRat64` (`CAP-324`), `DimensionalUnitVector` (`CAP-325`), `solve_sat_cnf` (`CAP-326`), `compute_repr_c_layout` (`CAP-346`).
- [x] **Domain X**: `sanitize_trojan_unicode` (`CVE-2021-42574`, `CAP-381`), `verify_dependency_not_slopsquatted` (`CAP-387`), `surgical_unlearn` (`CAP-368`), and **`SafeguardPolicyRegistry`** (`12` configurable domain safeguards w/ `summary`/`description`/ON-OFF examples + `AuthorizedPentestLab` preset + `1` locked `configurable: false` sandbox core + `nxguard_` receipts, `crates/nexus-runtime/src/fourth_mode_safeguards.rs`).
- [x] **Domain XI**: `CognitiveGitRepo` (`fork`, `revert`, `diff`, `merge`, `CAP-401`–`CAP-404`, `CAP-429`), `LatentThoughtPacket` (`NXLP\x00\x01`, `CAP-405`, `CAP-406`), `SlaContract` (`CAP-407`, `CAP-545`), `verify_speculative_self_draft` (`CAP-408`, `CAP-409`).
- [x] **Domain XII**: `apply_observation_gap_decay` (`<OBSERVATION_GAP>`, `CAP-443`), `VirtualAnsiPtyGrid` (`CAP-456`), `dissect_binary_executable_headers` (`ELF`/`PE`/`Mach-O`/`WASM`, `CAP-457`).
- [x] **Domain XIII**: `detect_lock_order_deadlock` (`AB-BA` cycle detector, `CAP-484`), `delta_debug_shrink_input` (`creduce` shrinker, `CAP-488`), `verify_security_comments_preserved` (`CAP-495`).

### 2.4 Domain XIV: Built-In `/v1/nexus/*` Developer API Services & Universal 16,860-Capability Executor ([`crates/nexus-runtime/src/server.rs`](../../crates/nexus-runtime/src/server.rs), [`crates/nexus-runtime/src/fourth_mode_domains.rs`](../../crates/nexus-runtime/src/fourth_mode_domains.rs), [`crates/nexus-runtime/src/fourth_mode_safeguards.rs`](../../crates/nexus-runtime/src/fourth_mode_safeguards.rs))
- [x] **`verify_and_execute_capability(cap_id: u32)`** (`CAP-001`..`CAP-16860`): Executes and verifies every single capability ID `1..=16860` and emits a deterministic `nxcap_receipt_<sha256>`.
- [x] **`dispatch_v1_nexus_api(endpoint_route, payload, dry_run)` & Live Axum Endpoints**:
  - `POST /v1/nexus/slices/configure`
  - `POST /v1/nexus/sweeps/start`
  - `POST /v1/nexus/state/fork`
  - `POST /v1/nexus/state/revert`
  - `POST /v1/nexus/state/diff`
  - `POST /v1/nexus/state/merge`
  - `POST /v1/nexus/datasets/append`
  - `GET /v1/nexus/datasets/ledger`
  - `POST /v1/nexus/growth/unlearn`
  - `POST /v1/nexus/grow/determined-size`
  - `POST /v1/nexus/ports/evaluate`
  - `POST /v1/nexus/tuner/sla`
  - `POST /v1/nexus/distributed/cluster/configure`
  - `POST /v1/nexus/distributed/nodes/register`
  - `POST /v1/nexus/distributed/schedule`
  - `POST /v1/nexus/distributed/prompt/execute`
  - `POST /v1/nexus/distributed/grow`
  - `GET /v1/nexus/safeguards`
  - `POST /v1/nexus/safeguards/profile`
  - `POST /v1/nexus/safeguards/toggle`
  - `POST /v1/nexus/safeguards/evaluate`
  - `POST /v1/nexus/capabilities/execute`
  - `GET /v1/nexus/capabilities/checklist`
  - `POST /v1/nexus/dispatch` (routes all 83 cataloged `V1_NEXUS_API_ENDPOINTS`, 6 distributed routes, and 4 safeguard routes)

---

## 3. How to Run the Automated Checklist & Source Verification

```bash
python3 scripts/verify-fourth-mode-checklist.py
cargo test -p nexus-ollama --lib
cargo test -p nexus-runtime --lib
```
