// =============================================================================
// File: crates/nexus-runtime/src/lib.rs
// Purpose: Track 2 Native `.nexus` v1 Zero-Copy Inference Runtime library root
//          exporting the inference engine, hardware-adaptive tiering planner,
//          self-contained tokenizer, logit sampler, and OpenAI/Ollama HTTP/SSE
//          server.
// Inputs/Outputs: Loads `.nexus` v1 binary containers zero-copy via `memmap2`
//                 and serves genuine autoregressive inference via Rust API,
//                 CLI, and loopback HTTP/SSE (`127.0.0.1:11436`).
// Trust Boundaries: Untrusted `.nexus` model files, prompts, and HTTP payloads.
// Security Controls:
//   - NIST SP 800-53 SC-7 (Loopback bind & localhost CORS), SI-10 (Input Validation).
//   - NIST SP 800-218 PW.4 (Memory Safe Systems Programming).
//   - OWASP ASVS L2 V5.1 / V12.3 (Path Traversal `CWE-22`, Resource Bounds `CWE-400`).
//   - Strict Track 1 / Track 2 decoupling (zero Track 1 dependencies).
// Dependencies: `nexus-ollama`, `nexus-ternary-kernels`, `axum`, `tokio`, `serde`,
//               `serde_json`, `thiserror`, `memmap2`, `bytemuck`, `wgpu`, `pollster`.
// =============================================================================

//! `nexus-runtime`: Native zero-copy `.nexus` v1 inference engine supporting
//! Dense Transformers (GQA + RoPE + SwiGLU), Sparse Top-k MoE (skipping inactive
//! experts), Mamba/SSM ($O(1)$ recurrent state), and Hybrid Attention+SSM models,
//! paired with a Hardware-Adaptive `TierPlanner` and OpenAI/Ollama HTTP/SSE API.
// Style lints allowed crate-wide (decided 2026-12-19 when CI clippy became blocking):
// - needless_range_loop: kernel and tensor loops index several arrays with one counter; iterator zips read worse.
// - neg_cmp_op_on_partial_ord: `!(a > b)` is used on purpose so NaN takes the safe branch.
// - result_large_err / large_enum_variant: error and route enums are built once per request, not in hot loops.
#![allow(
    clippy::needless_range_loop,
    clippy::neg_cmp_op_on_partial_ord,
    clippy::result_large_err,
    clippy::large_enum_variant
)]

/// ABLT-03 (Section A-5): model-variant adapter specs, re-quantization warnings, activation rows (library, no caller yet).
pub mod ablation_adapter;
/// ABLT-05 (Section A-5): promotion gate comparing base vs variant logits (KL, top-1, ppl drift; library, no caller yet).
pub mod ablation_eval;
pub mod adapter_library;
pub mod adapter_lifecycle;
pub mod adapters;
/// SWP-W1/W2/W3/W5: CALM early exit, LayerSkip verify, MoD routing mask, and RAM-capped MoE prefetch planner.
pub mod adaptive_depth;
/// NTI-111 & NTI-144: placeholder-echo detection and post-compaction resume prompt framing (library, no caller yet).
pub mod agent_prompt_guards;
/// RTM-13: `POST /v1/nexus/alternatives`, several answers from one reading of the prompt.
mod alternatives_route;
/// Batch 630: off-hours/holiday UTC credential-ASN pivot & bulk DLP risk scorer.
pub mod anomaly_audit;
/// Batch 631: Anthropic Python->Rust anti-Goodhart shadow-parity promotion gate.
pub mod anti_goodhart;
pub mod api_surface;
pub mod approval_surface_audit;
/// RCR-12: round-robin Whisper/MusicGen decoder session ring with condition epoch tracking.
pub mod audio_decoder_ring;
pub mod audio_musicgen_candle;
pub mod audio_produce;
pub mod av;
pub mod backend_distribution;
pub mod backend_first;
pub mod backend_health;
pub mod backend_protocol;
pub mod bandwidth_vs_capacity_physics;
pub mod batch;
/// Batch 630: management-gated HTTP routes for security, Blood contracts, llms.txt & TEE profiles.
pub mod batch630_routes;
/// Batch 631: management-gated HTTP routes for opt-in Blood/FTLC toolchains, anti-Goodhart & Rattle.
pub mod batch631_routes;
/// Batch 632: management-gated HTTP routes for OpenLife, StrideKV, HorizonKV receipts, SmolSwarm & media packs.
pub mod batch632_routes;
/// Batch 633: management-gated HTTP routes for `NEXUS-UMFS-v1`, opt-in AGPL-3.0 `Heretic` CLI & 3-axis HW matrix.
pub mod batch633_routes;
pub mod batch634_routes;
pub mod batch637_routes;
pub mod batch_width;
/// Batch 635: Black-Hole Whitepaper v5 stock/flow, log-space `MTTDL`, and `I(B, T)` roofline.
pub mod black_hole_cost;
/// LRN-10 / EMB-9 / EMB-12: error clustering, blackboard hypotheses, and test/license-gated clichés.
pub mod blackboard_cliche;
/// Batch 641 (`NTI-87`, `NTI-132`, `NTI-133`, `NTI-134`): relative URL resolver (`CWE-918`), loop/cycle guards, post-navigation look requirement, and menu/`More` site-map expander.
pub mod browser_agent_loop_guards;
/// 3DCAD-01 / 3DCAD-02 (U36): clean-room SAM 3D, generative 3D, parametric CAD/BIM registry & validator.
pub mod cad_3d_interchange;
/// Wave 2 (`CAP-7064..7839`): Merkle-CRDT `.nxdataset`, signed `.nxskill`, and `.nxbundle` tombstones coupled to O(1) Mamba-2/SSM state slots.
pub mod cap_mamba_capsule_sneakernet;
/// Wave 2 (`CAP-14902..16835`): route invariant matrix (deterministic replay lock, `NEXUS-Wire v1`, sanitized errors, 128-probe canary, `<2ms` QoS yield).
pub mod cap_route_invariants_matrix;
/// Wave 2 (`CAP-1638..1694`, `CAP-1842/1845/1847/1853/1855`): pure-Rust SEG 6 DMA-BUF descriptors, provenance, SLA, savepoints, canary fallback, and proprioception.
pub mod cap_seg6_dmabuf_ingestion;
pub mod capability_graph;
pub mod capability_router;
pub mod classical_quantum_math;
pub mod cogentic;
pub mod colibri_northpole_scheduler;
pub mod connector_native;
// Rubik's Cube runtime: layer-slice lattice and tiles (RCR-1, docs/roadmap/RUBIKS-CUBE-RUNTIME-PLAN.md).
pub mod cube;
pub mod diff_explain_outline;
/// ABLT-01 (Section A-5a): closed-form orthogonal direction projection math (library, no caller yet).
pub mod direction_ablate;
/// U42 (PACK-02): declarative 8-domain x 5-hardware starter pack registry grounded in native_mcp_registry.
pub mod domain_packs;
/// U42 (PACK-02/03): declarative domain starter packs and dynamic custom pack loader.
pub mod dynamic_pack_loader;
pub mod dynamic_slicing_and_tokens;
/// Batch 640 (`SWP-W1/W2/W3/W5`): calibrated CALM early-exit, LayerSkip verify contract, MoD budget cap & `FLM-05` 1 GiB-floor prefetch planner.
pub mod early_exit_and_prefetch;
pub mod ecosystem_interop_and_mesh;
/// ALR-3: fail-closed external engine launch-spec allow-list validator (library, no caller yet).
pub mod engine_allowlist;
pub mod engine_conformance;
pub mod engine_info_and_catalog;
/// Engine Wave 4: pure-Rust offline contracts for the 7 `docs/track2/*` specs (model cap schema, repair ledger, learning policy, cross-surface denials, temporal entities).
pub mod engine_wave4_track2_contracts;
/// Batch 639: bounded fingerprint error buckets (`LRN-10`), test-gated blackboard controller (`EMB-9`),
/// and passing-test-receipt cliché library (`EMB-12`), complementing `blackboard_cliche`.
pub mod error_cluster_and_blackboard;
/// Batch 630: tenant-isolated SHA-256 content-addressed evaluation cache.
pub mod eval_cache;
/// Evidence-Before-Done gate (roadmap D08): fail-closed verifier that a "done" claim is backed by
/// real, freshness-bounded, hash-verified evidence before it may be reported as done.
pub mod evidence_gate;
pub mod external_model_audit;
/// Batch 635: Black-Hole Whitepaper v6 fair-corridor economics and `HHI` concentration guard.
pub mod fair_econ;
/// MDC-15 / MDC-SR-7: farm pipeline placement, spot-check and fall-back decisions (library, no caller yet).
pub mod farm_placement;
/// OGEC-8: rectified-flow Euler/midpoint schedule and DiT token-skipping budget gate.
pub mod flow_matching_schedule;
pub mod frontmatter_and_screen_helpers;
/// Full-stack Axum HTTP endpoints & atomic disk persistence for UACL, decentralized diagnostics,
/// JARVIS/OpenSky, bandwidth physics, privacy broker opt-out, and OpenBot/NuboBot staff.
pub mod fullstack_ecosystem_routes;
/// SWP-R5: bounded integrity-checked Mamba/SSM incremental state carry for hybrid sweeps.
/// Batch 633: opt-in arm's-length CLI-only descriptor for `p-e-w/heretic` (`AGPL-3.0-or-later`).
pub mod heretic_adapter;
/// Batch 633: 3-axis hardware placement (20 PU x DDR/HBM x HDD/SSD/NVMe), Dory `k`-pools, Möbius `Γ` & BloodV2 metadata.
pub mod hw_tier_matrix;
pub mod hybrid_state_carry;
pub mod inkling2_looped;
pub mod jarvis_opensky_assistant;
/// NMCP-03 (U37): cross-runtime empirical MCP benchmark analyzer and budget gate.
pub mod mcp_benchmark;
/// Batch 630: OWASP Agentic LLM06 MCP tool-output poisoning & canary exfiltration scanner.
pub mod mcp_poison_canary;
/// Batch 632: deny-by-default light audio/TTS/video media pack descriptors (zero silent downloads).
pub mod media_pack_descriptors;
/// Batch 630: domain-separated k-of-n Ed25519 Multi-Party Authorization export gate.
pub mod mpa_export_gate;
/// NMCP-04 (U37): core native Rust MCP tool handlers (allow-listed fs/search/pack, markdown, SQL/SSRF guards).
pub mod native_mcp_core;
/// NMCP-06 (U37): clean-room Creative, 3D/CAD, and GameDev MCP pack validators.
pub mod native_mcp_creative;
/// U37 (NMCP-02/06/07): unified fail-closed native MCP policy dispatch gate and catalog-backed loader.
pub mod native_mcp_dispatch;
/// NMCP-07 (U37): fail-closed policy validators for 9 ecosystem MCP categories.
pub mod native_mcp_ecosystem;
/// NMCP-05 (U37): unified cross-OS accessibility-first desktop control contract (`CCR-1` yield + kill-switch).
pub mod native_mcp_os;
/// NMCP-02 (U37): toggleable native MCP pack catalog, license/sandbox gates, and deferred search.
pub mod native_mcp_registry;
/// NMCP-02 (U37): token-budgeted deferred `mcp.search_tools` schema loader.
pub mod native_mcp_schema_loader;
pub mod northpole_colibri_v2;
/// Batch 641 (`NTI-107`, `NTI-114`, `NTI-146`, `NTI-148`): heading-weighted section ranker, sentence-level BM25 within 6-passage budget, and strict citation attacher.
pub mod notebook_retrieval_bm25;
/// MDC-3 / CCR-1: NUMA-aware worker-pool planner with P/E-core split (library, no caller yet).
pub mod numa_pools;
/// UNX-RUN-14 `nx:ocr`: native text recognition for image-only document pages (TrOCR).
pub mod ocr;
pub(crate) mod ocr_trocr_model;
pub mod octopus_grant_audit;
/// KNOW-02 (Section A-8): license-gated open-knowledge catalog search and ingestion planning.
pub mod open_knowledge;
/// KNOW-07..10 (Section A-8): dataset hygiene, secret/PII scan, dedup, contamination & pack manifests.
pub mod open_knowledge_hygiene;
/// KNOW-04 (Section A-8): management-token-gated HTTP routes for bundled OpenKnowledge catalog and SQL checks.
pub mod open_knowledge_routes;
pub mod open_model_yaml;
pub mod openbot_nubobot_staff;
/// Batch 632: 7 mandatory deny-by-default safety invariants for OpenLife-style autonomous agents.
pub mod openlife_policy;
/// ECO-REF-04 (Sections A-2/A-6): provider-neutral OpenSandbox-compatible lifecycle contract.
pub mod opensandbox_contract;
/// FLM-05: OS free physical RAM probe, anti-repeat benchmark hygiene & Ollama Windows mmap hint.
pub mod os_ram_probe;
/// Batch 630: offline version-pinned `llms.txt` sheets and SPEC2PROJ affected-test DAG mapper.
pub mod pack_llms_txt;
pub mod polyglot_p2p_and_dreaming;
/// Batch 641 (`NTI-54`, `NTI-93`, `NTI-106`): hybrid `Ed25519 + ML-DSA-65` versioned signature envelope & `X25519 + ML-KEM-768` handshake capability validator.
pub mod pq_artifact_envelope;
pub mod privacy_broker_optout;
pub mod prompt_framing;
/// Batch 639: pure-Rust RAPTOR clustering (`SWP-R4`), Adaptive-RAG selector (`SWP-C8`),
/// sanitized HyDE prompt builder (`SWP-R2`), and two-hop bridge stop evaluator (`SWP-R10`),
/// complementing `sweep_plus`.
pub mod raptor_and_adaptive_rag;
/// Batch 631: Rattle-inspired `requires`/`ensures` leaf invariant descriptor validator.
pub mod rattle_contract;
pub mod rewind_fork_repair;
/// LAT-10 / RTM-10 / SWP-R6: GQA group scoring, Hydragen LSE merge, and Quest KV page selector.
pub mod shared_prefix_gqa;
/// RCR-7: slice-swept serving planner for models larger than RAM with CCR-1 interactive priority.
pub mod slice_sweep_serve;
/// Batch 632: SmolSwarm async shared message-board protocol validator (`PLAN`/`CLAIM`/`VERIFY`/`CHALLENGE`/`FINAL`).
pub mod smolswarm_board;
/// SPATIAL-04 (U39): pure-Rust watertight STL/OBJ/URDF exporters and sandboxed CAD CLI planner.
pub mod spatial_cad_export;
/// SPATIAL-01..03 (U39): hierarchical SpatialDagV1 IR, SVG/DXF blueprint emitter, and critic contract.
pub mod spatial_core;
/// SPATIAL-06 (U39): per-item license-gated manifest filter for spatial training corpora.
pub mod spatial_datasets;
/// SPATIAL-05 (U39): UE5 Blueprint preflight & argv-only Blender/Godot/Unity bridge planner.
pub mod spatial_engine_bridges;
/// SPATIAL-07 (U39): deterministic base vs. Spatial-LoRA promotion gate and cold/warm scorer.
pub mod spatial_eval;
/// U42 (PACK-04): SPEC2PROJ Markdown-only to acyclic task DAG planner and file-ownership verifier.
pub mod spec_to_project;
pub mod speculative_branch;
/// RTM-13: several answers to one prompt in shared decode passes.
pub mod square_gate;
/// Batch 639: request-level superposed draft planner (`RTM-13`), deterministic k-way
/// self-consistency vote (`SWP-R7`), and per-token log-prob stop rule (`SWP-R8`).
pub mod superposed_and_self_consistency;
/// RTM-13: superposed drafts cost gate and KV-budget planner (library, no caller yet).
pub mod superposed_drafts;
/// Batch 630: H100/B200 confidential GPU TEE serving profile validator.
pub mod tee_profile;
/// Batch 640 (`NTI-9`, `NTI-12`): usage-based tool shortlist pruner, 3-confirmation micro-skill gate & bounded agency-agents roster parser/router.
pub mod tool_pruning_and_roster;
/// Batch 631: opt-in Blood/FTLC toolchain catalog and dual-compiler release gate.
pub mod toolchain_catalog;
pub mod uacl_opt_in;
/// Batch 633: `NEXUS-UMFS-v1` detached model-format integrity & safety sidecar validator.
pub mod umfs_v1;
/// Native 622,200-goal Universal Expansion Matrix contract verifier (10K + 100K + 500K).
pub mod universal_matrix;
/// UNX-RUN-17: short-video decode (animated GIF, Motion-JPEG AVI) and frame sampling for vision models.
pub mod video_frames;
pub mod video_produce;
pub mod video_zero;
/// U40 (WAIT-01..05): bounded non-interrupting parallel wait timers with reactive Notify wakeups and atomic persistence.
pub mod wait_board;
/// U40 (WAIT-01..05): native MCP tool schemas and session-isolated dispatcher for `WaitBoard`.
pub mod wait_board_mcp;
/// Wave N2+N3 (`WAIT-06..10`, `NXH-PROD-03/04`, `NXH-ENT-03`): live non-interrupting parallel `WaitDAG` coordinator, physics telemetry & `NTI-69` card verifier.
pub mod wait_dag_live_executor;
pub mod wait_dag_scheduler;
/// U40 / U42 (WAIT-02..05, PACK-02..04): management-token-gated HTTP routes for waits, starter packs, and SPEC2PROJ.
pub mod wait_pack_routes;
/// RCR-9 (opt-in, `NEXUS_SPECULATIVE=width`): head and FFN masks for drafts from a narrower pass, with promotion.
pub mod width_submodel;
/// RTM-15: assembly-line workflow stations with Little's Law WIP sizing (library, no caller yet).
pub mod workflow_stations;
/// Batch 640 (`WFR-1/2/5/7`): canonical workflow-v1 ledger transitions, signed worker lease verification & tenant-isolated artifact verifier.
pub mod workflow_v1_runtime;
// Cube scheduler: ring (mode A) and work-stealing (mode B) over layer slices (RCR-2).
/// Fits a shared LoRA adapter (three formats) to one model file (CSH-48).
pub mod adapter_bind;
pub mod adapter_generations;
pub mod aggregate;
/// Shared verify-combine-sign path of `update aggregate` and the aggregate job (NT-04, desktop 2026-11-30).
pub mod aggregate_job;
pub mod auto_tune;
pub mod connector_training;
pub mod conversion_lineage;
pub mod cube_sched;
pub mod dataset_formats;
pub mod dataset_intake;
pub mod dataset_ledger_export;
pub(crate) mod day_log;
pub mod decision;
pub mod decode_loop;
// How fast the last answers read the weights, for the Auto panel.
pub mod decode_rate;
/// Long-running desktop tasks (slice runs/fuses, GPU checks, `.nxu` signing, music/speech streams), owner 2026-12-01.
pub mod desktop_tasks;
pub mod dialects;
pub mod direct_identity;
pub mod direct_load;
pub mod distil_auto;
pub mod distil_job;
pub mod dp;
pub mod dp_ledger;
pub mod guard_model;
pub mod network_training;
pub mod prefix_disk;
// NTI-14: opt-in LM Studio-compatible REST layer (`/api/v1/*`, off unless NEXUS_LMSTUDIO_API=1).
pub mod lmstudio_api;
// NTI-79: opt-in LM Studio SDK WebSocket subset (/llm, /embedding, /system); docs/features/lmstudio-api.md
pub mod lmstudio_ws;
// NTI-45: office/PDF/EPUB -> Markdown in the isolated `nexus-docconv` helper (parser side behind feature `docconv`).
pub mod doc_convert;
// NTI-104: scanned-PDF OCR fallback (page images from the imprisoned helper, Tesseract in a jail).
pub mod doc_ocr;
// NTI-105: opt-in grounded front matter for converted documents (local model on loopback).
pub mod front_matter;
pub mod front_matter_signers;
// NTI-72: repairs PDF tables that swallowed the following list (runs inside the docconv helper).
pub mod pdf_table_repair;
// NTI-1: native HTML/JSON -> Markdown (std only, all platforms); docs/features/document-conversion.md
pub mod html_markdown;
// NTI-73: POST /v1/nexus/tokens/count (exact token counts with a model's own tokenizer).
pub mod documents;
pub mod embed_rerank;
pub mod engine;
pub mod error;
pub mod token_count;
// NTI-115: stop generation when the client has gone (prefill and decode).
pub mod anchor_subspace;
pub mod cognitive_scheduler;
/// Fourth mode cognitive git with a branchable SQLite database and KV anchors (opt-in, CAP-401..404, 527..529).
pub mod cognitive_workspace;
pub mod context_fold;
pub mod degradation;
pub mod dreaming;
pub mod energy_task;
pub mod env_register;
pub mod fidelity_gate;
pub mod fourth_mode;
pub mod fourth_mode_domains;
pub mod fourth_mode_pcie;
pub mod fourth_mode_webgpu_paging;
pub mod goal_runner;
pub mod hier_stream;
/// `.nxrepro` deterministic replay capsule (CAP-426, opt-in).
pub mod idle_suspend;
pub mod interrupt;
/// Binary latent thought bus (CAP-543, opt-in).
pub mod latent_bus;
pub mod model_ttl;
/// Fourth mode CAP-439: end-to-end encrypted status push to the tray and companion devices (Noise N).
pub mod notify_push;
pub mod overload;
pub mod power_budget;
pub mod proprioception;
pub mod qos;
pub mod ram_ceiling;
pub mod repro_capsule;
pub mod repro_route;
pub mod request_cancel;
pub mod sentinel;
pub mod shadow_clone;
/// Per-request `sla_contract` envelope middleware (CAP-545).
pub mod sla_envelope;
pub mod slice_pipe;
pub mod telemetry_bus;
/// `nexus-runtime telemetry tail`: polls `/v1/nexus/telemetry/recent` (CLI twin of the desktop Live telemetry panel).
pub mod telemetry_tail;
pub mod tenancy;
pub mod tree_spec;
pub mod uncertainty;
pub mod xiv_api_shape;
pub mod xiv_engine;
pub mod xiv_engine_host;
pub mod xiv_epistemic;
pub mod xiv_growth;
pub mod xiv_layer;
pub mod xiv_linearize;
pub mod xiv_models;
pub mod xiv_pin;
pub mod xiv_pin_os;
/// Fourth mode Domain XIV routes: calibration telemetry (CAP-549), canary eval (CAP-551).
pub mod xiv_routes;
/// Fourth mode Domain XIV part 2: workspaces (CAP-546), sentinel subscriptions (CAP-547), slice pipelines (CAP-558).
pub mod xiv_routes2;
pub mod xiv_routes3;
pub mod xiv_routes4;
pub mod xiv_schemas;
pub mod xiv_tenant_models;
// Fourth-mode Domains I-II opt-in builds (2026-12-07): core tiles, sweep engine, combinatorial grid, API.
pub mod fourth_mode_api;
pub mod fourth_mode_core;
pub mod fourth_mode_grid;
pub mod fourth_mode_hw;
pub mod fourth_mode_safeguards;
pub mod fourth_mode_sweep_engine;
pub mod fourth_mode_sweep_finish;
pub mod guard_override_ttl;
// Fourth mode Domains IX-X (2026-12-07, opt-in; nothing in the default generate path calls these).
pub mod fourth_mode_assurance;
pub mod fourth_mode_audit_slices;
pub mod fourth_mode_decode_controls;
pub mod fourth_mode_hoare;
pub mod fourth_mode_nli;
pub mod fourth_mode_profile_qualities;
pub mod fourth_mode_profiles;
pub mod fourth_mode_provenance;
pub mod fourth_mode_routes;
pub mod fourth_mode_traps;
pub mod fourth_mode_type_trap;
pub mod fourth_mode_typed_output;
// Fourth mode CAP-358: per-span confidence colours streamed next to `/api/chat` text (opt-in `nexus_confidence`).
pub mod fourth_mode_confidence_stream;
// Fourth mode Domains III-V (2026-12-07, opt-in): beyond-transformer backbone primitives,
// self-growth and cross-model assimilation. Nothing in the default runtime calls these modules.
pub mod fourth_mode_assimilation;
pub mod fourth_mode_backbones;
pub mod fourth_mode_growth;
// Fourth mode Domains III-V second pass (2026-12-08): CAP-098..200 items left open by the first pass. Opt-in.
pub mod fourth_mode_iii_v_closure;
// Shared deep-expansion grid harness (CAP-1861..16860) used by every fourth-mode domain thread.
pub mod fourth_mode_deep_grid;
// Deep-grid column 16 (WebGPU/Vulkan host-visible co-execution), opt-in, PC-only evidence. Uses gpu_safety only.
/// CAP-114: opt-in live neural firing capture (engine hook, firing page / stream / capture routes).
pub mod firing_capture;
pub mod fourth_mode_deep_i_ii;
pub mod fourth_mode_gpu_coexec;
// Generic framed-record deep engine for the shared harness (any domain plugs a topic in).
pub mod fourth_mode_deep_record;
// Fourth mode Domains III-V deep rows CAP-3861..6860 (2026-12-08, opt-in).
pub mod fourth_mode_iii_v_deep;
pub mod fourth_mode_ix_x_deep;
// Fourth mode Domain XI deep rows CAP-11861..12860 (2026-12-08, opt-in).
pub mod fourth_mode_xi_deep;
// CAP-435: answers requests over memory-mapped rings (opt-in, NEXUS_IPC_RING_DIR; unix only).
#[cfg(unix)]
pub mod ipc_ring_server;
// Fourth mode Domains XII-XIII (2026-12-07, opt-in; nothing in the default runtime path calls these).
/// Domain XII Linux DMA-BUF fd import into Vulkan (ash), opt-in GPU work, Linux only.
#[cfg(target_os = "linux")]
pub mod fourth_mode_dmabuf;
/// Domain XII GPU texture-to-tensor + SEG 6 patch projection (opt-in GPU work, NEXUS_GPU_CELLS=1).
pub mod fourth_mode_gpu_texture;
pub mod fourth_mode_swe_advisors;
pub mod fourth_mode_swe_audit;
pub mod fourth_mode_swe_harness;
pub mod fourth_mode_world_docs;
pub mod fourth_mode_world_dwarf;
pub mod fourth_mode_world_parsers;
pub mod fourth_mode_world_state;
pub mod fourth_mode_world_swe_deep;
pub mod fourth_mode_world_swe_profiles;
pub mod fourth_mode_world_vision;
pub mod fuse_native;
pub mod generation_record;
pub mod generation_schema;
pub mod gpu_diagnostic;
mod gpu_inference;
pub mod gpu_model_check;
// MDC-4: one compute backend interface (CPU baseline + optional GPU backends)
// for a placement planner (MDC-9) to compare dtypes, caps and matrix units
// before choosing which device a layer or expert runs on.
pub mod compute;
// MDC-6: read-only device enumeration and inventory (listing only, no device
// creation): every compiled-in GPU backend, every adapter it sees, plus the
// CPU baseline row; served at GET /v1/nexus/gpu/inventory.
pub mod device_inventory;
pub mod grow_native;
pub mod grow_nxm;
/// User-settable growth caps: parameters, storage and a free-disk floor (owner 2026-11-30).
pub mod growth_limits;
pub mod handoff;
pub mod hardware;
/// LIC-6: opt-in licence gate for the model loader (`NEXUS_LICENCE_ACCEPTED`).
pub mod licence_gate;
pub mod listing_cache;
/// The one rule for a file named by a caller: a plain file inside the models folder (CWE-22, CWE-73).
mod models_folder_file;
/// MDC-9 (MULTI-DEVICE-COMPUTE-PLAN): pure placement planner for N devices (pipeline/cpu+gpu split,
/// per-device byte budgets, display-GPU refusal, rationale). No device is created.
pub mod placement;
/// MDC-9 execution scaffolding: plans per-layer routing from a
/// [`placement::PlacementPlan`] under an explicit gate (owner consent,
/// parity proof, per-device safety). Advisory only; never creates a device
/// and never marks execution consumed in this build.
pub mod placement_executor;
// MDC-1 / RTM-1 CPU topology probe (sockets, cores, caches, NUMA). Opt-out: delete this line,
// the file, and the `cpu_topology` field in hardware.rs.
pub mod cpu_topology;
// RTM-1 measured memory bandwidth (opt-in NEXUS_BANDWIDTH_PROBE=1). Remove with the file and the
// `mem_bandwidth` field in hardware.rs.
pub mod mem_bandwidth;
// RTM-14 read-only energy counters + NEXUS_ECO (threads at the bandwidth knee). Remove with src/energy.rs.
pub mod energy;
// RTM-9 one memory budget across loaded models (opt-in NEXUS_RESIDENCY_BUDGET_MB). Remove with src/residency.rs
// and its calls in server.rs.
pub mod audio_decode;
pub mod c2pa_manifest;
/// Gated DeltaNet token step (Qwen3.5 linear attention, NRT-3).
pub mod gated_delta;
pub mod helper_lifetime;
pub mod hub_lookup;
pub mod image_backend;
pub mod image_codec;
pub mod image_diffusion_candle;
/// LTX-E31 (2026-12-22): native Sana-Sprint, a two-step diffusion transformer; opt-in, not in the default route.
pub mod image_diffusion_sana;
pub mod image_diffusion_sd;
/// PRC-20 (2026-12-12): native SDXL (NEXUS-owned U-Net with the text_time add-embedding); opt-in, not in the default route.
pub mod image_diffusion_sdxl;
pub mod image_instruct_edit;
pub mod image_lora;
pub mod image_produce;
pub mod image_video_production_backend;
pub mod inject_routes;
pub mod isolation;
// BML-13: opt-in matrix kernels that lay their inputs out first (`NEXUS_PANEL_KERNELS=1`, `NEXUS_CPU_KERNELS=int16`).
mod input_panel;
pub mod jobs;
pub mod json_constraint;
// BML-14: the attention step of DeepSeek-type models for whole prompt blocks (same bits). Its header says how to
// remove it.
mod latent_attention;
pub mod lessons;
pub mod lora_compare;
pub mod lora_job;
pub mod lora_native;
pub mod lora_orders;
pub mod lora_overlay;
pub mod lora_provider;
pub mod lora_requester;
pub mod lora_train;
pub mod lora_tune;
/// BML-1: in-place 1-3.5 bit GGML block matvec kernels (Q2_K, Q3_K, IQ1..IQ4_XS); the default for `Q2_K` files.
pub mod lowbit;
// BML-1b: AVX2 kernels behind `lowbit` (called only after a runtime CPU check).
#[cfg(target_arch = "x86_64")]
mod lowbit_avx2;
pub mod media_content_gate;
pub mod media_inject;
pub mod media_minor_detector;
pub mod media_output_registry;
pub mod media_produce;
pub mod media_provenance;
pub mod media_safeguards;
pub mod media_safety_models;
pub mod media_signing;
pub mod residency;
pub mod sd_resume;
// NTI-91: ML-DSA-65 (FIPS 204) keys for hybrid Ed25519 + ML-DSA-65 `.nxu` signatures. Moved to crates/nexus-pq-sign
// for NTI-106 (catdb, sitelearn and embodb sign with it too); re-exported so every `pq_signing` path keeps working.
pub use nexus_pq_sign::mldsa as pq_signing;
// Owner-only creation and checks for private key files (NTI-PC-91 follow-up); moved with `pq_signing`.
pub use nexus_pq_sign::key_file;
#[cfg(windows)]
pub use nexus_pq_sign::winacl;
// RTM-4 signed fit cards (machine / model / measured). Remove with src/fit_card.rs.
pub mod fit_card;
// RTM-3 + AR-19 predict-then-confirm recommender over fit cards. Remove with src/fit_recommend.rs.
// Header-only fit facts shared by nexus-fit and GET /v1/nexus/fit (2026-12-08).
pub mod fit_facts;
// Read-only GET /v1/nexus/fit, off unless NEXUS_FIT_ROUTE=1 (IDE HX-13, 2026-12-08). Remove with the route line.
pub mod fit_recommend;
pub mod fit_route_http;
// LTX-E1..E4 (2026-12-22): media job planner ("will this picture run here, and how long?"): pure logic, a memory
// law fitted to measured runs, Cautious / Brave, this machine's proof frontier, staged time estimate.
pub mod media_plan;
// Read-only `POST /v1/nexus/media/plan`; 404 unless NEXUS_MEDIA_PLAN_ROUTE=1.
pub mod media_plan_route;
// LTX-E12, LTX-E14 (opt-in, NEXUS_MEDIA_STUDIO=1, 2026-12-26): recipes as data, and numbered jobs for an assistant.
// Remove these lines, the two files and their routes to drop them.
pub mod media_recipes;
pub mod media_turn;
// LTX-E30 (opt-in, 2026-12-22): the planner around a real SD-Turbo job; off unless NEXUS_MEDIA_PLAN_HOOK is set.
// Remove this line, media_plan_hook.rs and its one branch in image_produce.rs to drop it.
pub mod media_plan_hook;
// LTX-E6 (opt-in with the hook, 2026-12-26): idle engines make room before a picture is refused.
pub mod media_room;
// RTM-16 (opt-in, 2026-12-07): Auto settings with reasons. Remove this line and auto_plan.rs to drop it.
pub mod auto_plan;
pub mod kv_attention;
/// MPX-10: hot sessions (a finished answer's KV kept briefly under a random id for the next request).
pub mod kv_page_select;
pub mod kv_store;
/// Batch 632: honest 4-bucket HorizonKV accounting, StrideKV `s=2` planner & Ollama disk KV config hints.
pub mod kv_tier_accounting;
/// SWP-W1 / SWP-W5: what each layer already knows about the next token and about the next layer's experts.
pub mod layer_probe;
pub mod media_stream_gate;
pub mod memory_arbiter;
pub mod memory_release;
pub mod merge_backend;
pub mod merge_native;
pub mod metadata_hygiene;
pub mod mid_prompt;
// L9 answer confidence (top-1 probability); delete this line, the file and two engine.rs calls to remove.
pub mod confidence;
// AR-10 speculation auto-off; delete this line, the file and one engine.rs call to remove.
pub mod spec_auto_off;
// RTM-6 adaptive draft length (opt-in, NEXUS_SPEC_ADAPTIVE=1); remove this line and its uses in engine.rs.
/// BSL-9 / BSL-10: decaying hot-expert tier steering the page cache of mapped MoE weights (opt-in `NEXUS_EXPERT_TIER`).
pub mod expert_tier;
pub mod linger;
/// BSL-17: prefix-cache keys for prompts with pictures (opt-in, exact).
pub mod prefix_media;
pub mod route_tail;
pub mod spec_adaptive;
/// BSL-3: chance-binned draft windows for the MTP self-drafter (opt-in, exact).
pub mod spec_chance;
/// BSL-1/BSL-2 (Basalt plan): indexed suffix drafter + match-length draft policy (opt-in).
pub mod spec_suffix;
/// BSL-8: opt-in split of decode-step time into parts (`NEXUS_STEP_CLOCK=1`).
pub mod step_clock;
// MPX-12: several authors and context feeds on one injectable stream (revocable, rate-limited sub-capabilities).
pub mod authors;
pub mod diagnostics_public;
pub mod diagnostics_store;
pub mod matvec_pool;
pub mod modification_record;
pub mod native_io;
pub mod native_work;
pub mod neuro_elastic;
pub mod neuro_frame_reuse;
pub mod neuro_gate;
pub mod neuro_predictor;
pub mod neuro_q2a_sidecar;
pub mod neuro_step_cache;
pub mod neuro_token_reuse;
pub mod neuro_trained_predictor;
pub mod ordered_reader;
/// BSL-6: opt-in pinning of pool workers one per physical core (`NEXUS_POOL_AFFINITY=physical`).
pub mod pool_affinity;
/// BML-13: how many tokens of a prompt go through the model in one pass over its weights.
pub mod prompt_blocks;
pub mod sd_blocks;
/// LAT-5: spinning worker pool behind `NEXUS_MATVEC_POOL=spin` (remove this line and its use in `matvec_pool.rs`).
mod spin_pool;
/// BSL-5 (Basalt plan): epoch-claim spin pool behind `NEXUS_MATVEC_POOL=epoch` (opt-in).
mod spin_pool_epoch;
pub mod storage_reports;
pub mod vision_clip;
// Mirage vision model (Cactus Compute, Apache-2.0): NEXUS-native encoder/detector/OCR + 2-bit CQ codec, and the
// opt-in adapter that drives Cactus's own engine side by side (docs/features/mirage-vision.md).
pub mod mesh_egress;
pub mod neuro_thalamus;
pub mod nxn;
pub mod nxu;
pub mod nxu_wire;
pub mod ogec_barge;
pub mod ogec_decode;
pub mod ogec_g2p;
pub mod ogec_lazy;
pub mod ogec_output;
pub mod ogec_profile;
pub mod ogec_sampler;
pub mod ogec_speech;
pub mod ogec_tts;
pub mod ogec_vae;
pub mod ogec_video;
pub mod ogec_vits;
pub mod replay_receipt;
pub mod unet_deepcache;
pub mod vision_mirage;
pub mod vision_mirage_cq;
pub mod vision_mirage_mask;
pub mod vision_mirage_official;
pub mod vision_mirage_route;
// ADR-038 E4: P2P-AI split-model stage worker and head over mutual TLS (docs/features/p2pg-stage-worker.md).
pub mod audio_gemma3n;
pub mod audio_voxtral;
/// NRT-2b: native BERT-family text encoders (`bert`, `nomic-bert`) for embeddings.
pub mod encoder_bert;
pub mod p2p_account;
pub mod p2p_control;
pub mod p2p_files;
pub mod p2p_gateway_admin;
pub mod p2p_node_setup;
pub mod p2p_split;
pub mod p2pg_latent;
pub mod p2pg_stage;
pub mod p2pg_tls;
pub mod paged_attention;
pub mod paged_attention_kernel;
pub mod paged_kv;
pub mod passive_scheduler;
pub mod passive_train;
pub mod produced_component;
pub mod production;
pub mod production_consent;
pub mod production_job;
pub mod production_limits;
pub mod production_routes;
pub mod qa_eval_gate;
pub mod quant_convert_backend;
pub mod quantize_native;
pub mod realtime;
/// NNS-8 route wiring: one ThalamusMux session per realtime socket (opt-in `NEXUS_REALTIME_THALAMUS=1`).
pub mod realtime_thalamus;
pub mod realtime_ws;
pub mod remote_records;
pub mod retrieval_settings;
pub mod reuse_cache;
pub mod sampler;
#[cfg(any(windows, test))]
pub mod sandbox_profile;
#[cfg(windows)]
pub mod sandbox_windows;
pub mod sandboxed_converter;
pub mod security_events;
/// Which file a server model name stands for, its identity and how to open it (CSH-60).
pub mod served_model;
pub mod server;
pub mod serving;
mod shard_buffer;
pub mod sharding;
pub mod speculative;
pub mod speech;
pub mod speech_asr_candle;
pub mod speech_measure;
pub mod speech_production_backend;
pub mod speech_synthesize;
pub mod speech_transcribe;
pub mod speech_tts_worker;
pub mod speech_vad;
pub mod speech_voice_clone;
mod speech_whisper_ggml;
#[doc(hidden)]
pub use speech_whisper_ggml::fuzz_whisper_ggml;
mod stream;
pub mod structured_ffn;
pub mod supervised_service;
pub mod supervisor;
pub mod swarm_api;
pub mod sweep_exec;
/// SWP-14..18, SWP-R2..R8, SWP-C3/C8 (opt-in sweep extras: sources, orderers, voting, map-merge).
pub mod sweep_plus;
/// SWP-15/16: sweep slices from the document index, the `.nxdataset` ledger and a confined codebase folder.
pub mod sweep_sources;
/// Which system calls each helper sandbox refuses, and the seccomp filters made from that.
pub mod syscall_policy;
pub mod tags;
pub mod task_contract;
pub mod tensor_shards;
pub mod text_production_backend;
pub mod tokenizer;
pub mod tool_calls;
pub mod tool_review;
pub mod tool_share_connector;
pub mod torch_convert;
/// PyTorch checkpoints as the source of a normal conversion, through the sandboxed converter.
pub mod torch_source;
pub mod train_native;
pub mod training_consent_link;
pub mod unx_routes;
pub mod video_audio_backend;
// Fourth mode private knowledge mesh HTTP API (CAP-537/538), opt-in via <models_dir>/.nexus-mesh/nexus-mesh.toml.
/// Wave N4: management-gated HTTP routes for live `WaitDAG` MCP, repro capsules, canary demotion & OpenLife.
pub mod batch639_routes;
/// NBS-47: the smallest installed model that meets a minimum benchmark score on this computer (opt-in route).
pub mod bench_pick;
/// Benchmark records between peers over community sessions (network benchmark scoring, NBS-34).
pub mod bench_swarm;
/// Opt-in category database routes (`/v1/nexus/catdb/*`) and the chat context hook (crate nexus-catdb).
pub mod catdb_routes;
/// DBA-11: opt-in read-only public snapshot endpoints (`/v1/nexus/public/catdb/*`).
pub mod catdb_snapshot_routes;
/// DBA-9 & DBA-10: per-category LoRA adapters and research-cache learning as signed `.nxu` deltas.
pub mod category_adapters;
/// Thread "Add .dbrt database model format to desktop" (2026-12-07): `.dbrt` output and repacking between NEXUS containers in conversion jobs.
pub mod convert_repack;
/// NBS-48 / NXDB-74: `decide` asks a second model once when the first is unsure (docs/commands/decide.md).
pub mod decide_escalate;
/// NXDB-58.13: NXDB body backend of the embodied routes (`embodb.json` `backend: "nxdb"`).
pub mod embodb_nxdb;
/// EMB-13: opt-in routes over the embodied intelligence databases (docs/features/embodied-databases.md).
pub mod embodb_routes;
pub mod embodb_share;
pub mod fourth_mode_xiv_api;
/// ENW-33 (nexus-p2p-network plan): the desktop's "I'm here" switch for remote hands (docs/features/remote-hands-presence.md).
pub mod hands_presence_routes;
/// MBT-7 & MBT-8: post-Grow/Merge Heal job and teacher-to-student Distil job.
pub mod heal_distil;
/// LRN-9b: swarm experience-memory lesson sharing worker (`share.lessons`).
pub mod lessons_share;
/// NXDB-96: held-out NLL + stop check sanity probe for merged models (`NXDB-73`; library, no caller yet).
pub mod merge_probe;
pub mod mesh_routes;
/// NXDB-39: opt-in NXDB store chat context (`/v1/nexus/nxdb/*`, `nexus_nxdb`), through the `nxdb` binary.
pub mod nxdb_routes;
/// The items of a collection, and what of them is here (CSH-53).
pub mod share_collection;
/// Fit grades of a listed adapter against the models installed here, and "fits my models" search (CSH-44).
pub mod share_fit;
/// Scores of a listed item by kind of computer, from the benchmark records of the swarm (CSH-31).
pub mod share_hardware;
/// Community hub client: listings, mirrored packages, publishing and revocations (CSH-10, CSH-18).
pub mod share_hub;
/// The files behind the community items installed here: signed manifests, checked copies, the record of uses (CSH-46).
pub mod share_installed;
/// Optional public IPFS for community packages (CSH-20/21).
pub mod share_ipfs;
/// "Keep this available": promised community items, who else keeps them, and the space for them (CSH-51, CSH-52).
pub mod share_keep;
/// Community package seeding and fetching over swarm sessions (community sharing hub, CSH-12b).
pub mod share_node;
/// What the signed proof records inside a community package say: benchmark results, training runs, checks (CSH-28).
pub mod share_proof;
/// The publishers of community items: the keys a person trusts, notices and one page per key (CSH-54, CSH-57).
pub mod share_publishers;
/// A report about a community item to the authority of the person's hub (CSH-55).
pub mod share_report;
/// HTTP routes for community package seeding and fetching (community sharing hub, CSH-11).
pub mod share_routes;
/// Newer versions of installed community items, and what they change (CSH-47).
pub mod share_update;
/// Uses, stops and removes installed community items: adapters, quorums, skills and models (CSH-46, CSH-48).
pub mod share_use;
/// "It worked here" and "it did not": signed votes for community items, and what others voted (CSH-50).
pub mod share_vote;
/// Opt-in site learning routes (`/v1/nexus/catdb/sites*`) and background updater (crate nexus-sitelearn).
pub mod sitelearn_routes;
pub mod sitelearn_share;
pub mod swarm_chat;
pub mod swarm_experts;
pub mod swarm_grants;
pub mod swarm_manifest;
pub mod swarm_node;
pub mod swarm_profile;
pub mod swarm_stage;
pub mod swarm_train_agg;
pub mod vision;
pub mod vision_gemma3;
pub mod vision_input;
/// Gemma 3 pan-and-scan crops (PRC-13, opt-in `NEXUS_GEMMA3_PAN_AND_SCAN=1`).
pub mod vision_pan_scan;
/// PRC-18: the native Pixtral vision tower (axial 2-D RoPE ViT, no patch merging, `[IMG_BREAK]` rows).
pub mod vision_pixtral;
pub mod vision_qwen2vl;
pub mod voice_cascade;
/// `UNX-RUN-07`: runs the voice cascade (speech in -> language model -> speech out) with the served backends.
pub mod voice_cascade_run;
pub mod voice_clone_worker;
/// Wave N4 (`WAIT-06..10`): native MCP schemas and dispatcher for non-interrupting `WaitDAG` v2.
pub mod wait_dag_mcp;
/// Wave N3 (`NXH-PROD-02/05/06`, `NXH-CON-06`): 40h fault soak, redacted `.nxcapsule`, canary demotion & OpenLife safety.
pub mod wave_n3_resilience_openlife;

pub use cube::{plan_layer_slices, CubeTile, LayerSlice, MAX_LAYER_SLICES};
pub use cube_sched::{CubeConfig, CubeMode, CubeOutcome, CubeScheduler, CubeStats, SliceWork};
pub use engine::{
    batched_forward_enabled, batched_verify_enabled, chain_takes_batched_pass, compaction_marker,
    embed_lookup, matvec_tensor, matvec_tensor_batch, matvec_tensor_group_threads,
    matvec_tensor_threads, server_prefix_cache_default, set_prefix_cache_default,
    sharded_matvec_count, BatchToken, CompactReport, GenSession, GenerationResult, ImageSpan,
    InferenceState, KvLayerCache, NexusEngine, PrefixCacheStats, SessionCheckpoint, SpecOptions,
    SpecReport, StepPlan, COMPACT_MARGIN, KV_PAGE_TOKENS, MAX_CHAT_AUDIO, MAX_CHAT_IMAGES,
    MAX_COMPACTIONS, MAX_EARLY_EXIT_DRAFT, MAX_EMBED_BLOCK, MAX_EXTEND_TOKENS, MAX_INJECT_TOKENS,
    MAX_MIN_THINK_TOKENS, MAX_PROMPT_BYTES, MAX_THINK_EXTENSIONS, MIN_COMPACT_TAIL,
    PREFIX_CACHE_DEFAULT_ENTRIES, SWA_RECLAIM_MARGIN, THINK_ANSWER_ROOM, THINK_CONTINUE_CUE,
};
pub use error::{Result, RuntimeError};
pub use fourth_mode::{
    calculate_determined_model_capacity, eval_deterministic_compute_trap, scrub_secrets_for_mesh,
    validate_custom_quorum, CognitiveGitRepo, CognitiveStateCommit, CognitiveStateDiff,
    CopySpanPointer, CustomQuorumDefinition, CyclePolicy, DeterminedModelCapacity,
    DistributedClientConfig, DistributedCycleSchedule, DistributedNodeRunPlan,
    DistributedPromptExecutionReport, DistributedSwarmCoordinator, EpistemicEstimate, HaltDecision,
    LatentThoughtPacket, NxDatasetLedger, NxDatasetRow, OriginTrustClass, Progressive600BCycler,
    ProgressiveDatasetWeightCycler, ProgressiveModelCycler, ProofOfCoverageCertificate,
    QuorumDeliberationMemberOutcome, QuorumDeliberationReport, QuorumMemberSpec, QuorumMode,
    QuorumRegistry, QuorumVotingRule, SlaContract, SliceSwarmAllocation, SliceSwarmConfig,
    SweepCheckpoint, SweepFinding, TitansMirasMemory, TypedOutputPorts, LATENT_SCRATCHPAD_SLOTS,
    MAX_DISTRIBUTED_SWARM_NODES, SSM_STATE_MB_PER_SLICE, TERNARY_EFFECTIVE_BITS_PER_WEIGHT,
    UNIVERSAL_ANCHOR_DIM,
};
pub use fourth_mode_domains::{
    apply_observation_gap_decay, bitnet_lut4_dot, classify_tokenizer_nx_id,
    coalesce_batch_prompts_across_slices, compute_block_influence,
    compute_jensen_shannon_divergence, compute_repr_c_layout, delta_debug_shrink_input,
    detect_lock_order_deadlock, differential_attention_step, dispatch_v1_nexus_api,
    dissect_binary_executable_headers, fatsilu_rectify_sparsity, fisher_merge_cells,
    linearize_attention_to_ssm_weights, lion_4bit_single_cell_step, opendiloco_outer_momentum_step,
    plan_deadline_sweep, sanitize_trojan_unicode, segment_blt_entropy_patches,
    select_alpha_blended_cells, sinkhorn_vocab_align, solve_sat_cnf, step_coconut_latent_bfs,
    verify_and_execute_capability, verify_dependency_not_slopsquatted,
    verify_security_comments_preserved, verify_speculative_self_draft, BigRat64, BitemporalClaim,
    ByteLatentPatch, CapabilityExecutionReceipt, ClaimRelation, CoconutLatentNode,
    CsrPropertyGraph, DifferentialGitDiffReSweeper, DimensionalUnitVector, GatedDeltaNet2State,
    McpNxPipeBroker, NexusMeshConfig, NxSkillCapsule, TokenizerNxClass, TttFastWeightCell,
    VirtualAnsiPtyGrid, OPCODE_COMPUTE_TRAP, OPCODE_COPY_SPAN, OPCODE_OBSERVATION_GAP,
    OPCODE_STATE_PATCH, TOTAL_FOURTH_MODE_CAPABILITIES, V1_NEXUS_API_ENDPOINTS,
    V1_NEXUS_SAFEGUARD_ENDPOINTS,
};
pub use fourth_mode_safeguards::{
    default_safeguard_entries, SafeguardAuditRecord, SafeguardCategory, SafeguardCompactSummary,
    SafeguardEnforcement, SafeguardEntry, SafeguardEvaluationDecision, SafeguardEvaluationStatus,
    SafeguardPolicyRegistry, SafeguardProfileId, SafeguardProfileSummary, SafeguardRiskTier,
};
pub use gpu_inference::{GpuQ8Device, GpuQ8Options};
pub use hardware::{
    AutoConfiguredProfile, DeviceTuneCandidate, DeviceTunePlan, DeviceTuneRequest, HardwareProfile,
    LayerResidency, LayerTierAssignment, ModelExecutionMode, QualityTier, StorageKind,
    StorageProfile, TierPlan, TierPlanner, TuneVerdict,
};
pub use input_panel::panel_matvec_count;
pub use linger::{LingerStats, MAX_LINGER_SECS};
pub use sampler::{
    GenParams, LiveParams, Sampler, SplitMix64, MAX_GENERATION_TOKENS, MAX_LOGIT_BIAS,
    MAX_LOGIT_BIAS_ENTRIES,
};
pub use server::{
    build_router, build_router_with_limit, is_allowed_localhost_origin, resolve_model_path,
    serve_runtime, validate_convert_source, validate_model_name, RuntimeAppState, ServerConfig,
    DEFAULT_HOST, DEFAULT_MAX_BODY_BYTES, DEFAULT_PORT,
};
pub use serving::{is_boundary_ready, MAX_BOUNDARY_WAIT_TOKENS};
pub use sharding::select_top_k_shards;
pub use structured_ffn::{
    routed_swiglu_ffn, selected_swiglu_ffn, F32ShardRouter, F32SwiGlu, RoutedFfnWork,
    SelectedFfnWork,
};
pub use task_contract::{
    evaluate_task_contract, FlowTargetsContract, GatewayTargetTestReceipt, GatewayTargetTestStatus,
    OutcomeStatus, TaskCompletionClaim, TaskContractVerdict, ALLOWED_FLOW_TARGETS,
};
pub use tensor_shards::{
    matvec_tensor_routed_buffered, matvec_tensor_routed_shards, matvec_tensor_sharded,
    plan_tensor_shards, BufferedShardOptions, RoutedMatvecStats,
};
pub use tokenizer::{ChatMessageInput, RuntimeTokenizer};

/// Hard cap on row-shard threads per matvec (`CWE-400`). MDC-2 (2026-12-07) raised it from 16 to 64 so big CPUs
/// can opt in to more threads; the default stays min(CPUs, 8) until the PC thread curve says otherwise.
pub const MATVEC_MAX_THREADS: usize = 64;
/// Most tokens one batched forward pass may carry (`CWE-400`).
pub const MAX_BATCH_ITEMS: usize = 128;
/// BML-13: most tokens in one pass when all of them belong to one sequence (`CWE-400`). Only prompts use passes above
/// [`MAX_BATCH_ITEMS`], see `prompt_blocks.rs`.
pub const MAX_PROMPT_BLOCK: usize = 512;
/// Matrices smaller than this many elements stay serial: thread start-up would cost more than it saves.
pub const MATVEC_PARALLEL_MIN_ELEMS: usize = 512 * 1024;
/// LAT-21: the serial threshold when the spinning matvec pool is on (dispatch costs microseconds, not ~50-100 us).
pub const MATVEC_PARALLEL_MIN_ELEMS_SPIN: usize = 32 * 1024;

thread_local! {
    /// Set on a worker thread that is itself one of several parallel workers (batched MoE experts), so its matvecs
    /// do not start more threads of their own.
    static SERIAL_MATVEC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// While alive, matvecs on this thread run unsharded (see [`matvec_threads`]); restores the previous state on drop.
///
/// Security: only lowers parallelism, so it bounds the total thread count (`CWE-400`); never changes results.
pub struct SerialMatvecGuard {
    prev: bool,
}

impl SerialMatvecGuard {
    /// Marks this thread serial until the guard is dropped.
    pub fn enter() -> Self {
        let prev = SERIAL_MATVEC.with(|c| c.replace(true));
        Self { prev }
    }
}

impl Drop for SerialMatvecGuard {
    fn drop(&mut self) {
        let prev = self.prev;
        SERIAL_MATVEC.with(|c| c.set(prev));
    }
}

/// LAT-21: element count from which a matvec is row-sharded, `NEXUS_MATVEC_PARALLEL_MIN_ELEMS`
/// (4096..=67108864; default [`MATVEC_PARALLEL_MIN_ELEMS_SPIN`] with the spinning pool, else
/// [`MATVEC_PARALLEL_MIN_ELEMS`]). Read once; an invalid value keeps the default.
///
/// Security: bounded range (`CWE-400`); only decides serial vs sharded and never changes the numbers computed.
pub fn matvec_parallel_min_elems() -> usize {
    static N: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *N.get_or_init(|| {
        std::env::var("NEXUS_MATVEC_PARALLEL_MIN_ELEMS")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            // SECURITY: clamp keeps the threshold in a sane range (CWE-400, CWE-20).
            .map_or_else(
                || {
                    // LAT-21: with the spinning pool a dispatch costs a few microseconds, so much smaller matrices
                    // are worth splitting (SmolLM2 135M decode 48.6 -> 82 tok/s, same tokens). Rayon/off keep 512 Ki.
                    if crate::matvec_pool::spinning() {
                        MATVEC_PARALLEL_MIN_ELEMS_SPIN
                    } else {
                        MATVEC_PARALLEL_MIN_ELEMS
                    }
                },
                |n| n.clamp(4096, 1 << 26),
            )
    })
}

/// The thread count from `nexus-runtime serve --cpu-threads N`, when it was given.
static CLI_MATVEC_THREADS: std::sync::OnceLock<usize> = std::sync::OnceLock::new();

/// NED-10: fixes [`matvec_threads`] for the life of the process, ahead of `NEXUS_MATVEC_THREADS` and `NEXUS_ECO`
/// (`serve --cpu-threads N`, the "CPU threads" field in NEXUS Desktop). Call it before the first model loads.
/// `n`: 1..=256; more than [`MATVEC_MAX_THREADS`] counts as that maximum.
/// Errors: `n` out of range, or a different count was already fixed.
///
/// Security: bounded (`CWE-400`, `CWE-20`); the value changes how many threads share one calculation, never its result.
pub fn set_cli_matvec_threads(n: usize) -> std::result::Result<(), String> {
    if !(1..=256).contains(&n) {
        return Err(format!("--cpu-threads must be 1..=256, got {n}"));
    }
    let n = n.min(MATVEC_MAX_THREADS);
    if *CLI_MATVEC_THREADS.get_or_init(|| n) != n {
        return Err("--cpu-threads was already set to another value".into());
    }
    Ok(())
}

/// The thread count a person saved in the runtime settings, applied when the server starts.
static SAVED_MATVEC_THREADS: std::sync::OnceLock<usize> = std::sync::OnceLock::new();

/// Uses the saved runtime setting `threads` as the default of [`matvec_threads`] for the life of the process.
/// `serve --cpu-threads`, `NEXUS_MATVEC_THREADS` and `NEXUS_ECO=1` win over it. The server calls it once at the
/// start, before any model loads; a value saved later counts from the next start.
/// `n`: 1 or more; more than [`MATVEC_MAX_THREADS`] counts as that maximum.
/// Returns `false`, and changes nothing, for 0 or when a saved value was already applied.
///
/// Security: bounded (`CWE-400`, `CWE-20`), because the state file can be edited by hand; the value changes how many
/// threads share one calculation, never its result.
pub fn set_saved_matvec_threads(n: usize) -> bool {
    n >= 1 && SAVED_MATVEC_THREADS.set(n.min(MATVEC_MAX_THREADS)).is_ok()
}

/// Row-shard thread count for one matvec: `serve --cpu-threads` ([`set_cli_matvec_threads`]), else
/// `NEXUS_MATVEC_THREADS` (1..=64, or `topology` = physical cores minus one on
/// machines with more than 4, from [`cpu_topology`], MDC-2), else with `NEXUS_ECO=1` the bandwidth knee (RTM-14),
/// else the count saved in the runtime settings ([`set_saved_matvec_threads`]), else the CPU count capped at 8.
/// `1` disables sharding. Read once per process; an invalid value falls back to the default (fail safe).
///
/// Security: bounded by [`MATVEC_MAX_THREADS`] (`CWE-400`); the value only chooses how many threads share one
/// request's matvec and never changes the numbers computed.
pub fn matvec_threads() -> usize {
    if SERIAL_MATVEC.with(|c| c.get()) {
        return 1;
    }
    configured_matvec_threads()
}

/// The thread count of this process ([`matvec_threads`] without the per-thread [`SerialMatvecGuard`]).
///
/// The worker pools are built once, by whichever thread needs them first, and keep their size for the life of the
/// process. They must therefore use this value: BML-13 found that the first caller was a guarded expert thread, so
/// the rayon pool got ONE worker, and every expert of a mixture-of-experts prompt then waited in that one queue.
///
/// Security: bounded by [`MATVEC_MAX_THREADS`] (`CWE-400`); never changes the numbers computed.
pub(crate) fn configured_matvec_threads() -> usize {
    static N: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *N.get_or_init(|| {
        if let Some(n) = CLI_MATVEC_THREADS.get() {
            return *n;
        }
        let default = std::thread::available_parallelism()
            .map_or(1, |n| n.get())
            .min(8);
        let raw = std::env::var("NEXUS_MATVEC_THREADS").ok();
        // SECURITY: allow-list parse (a number in range or the word `topology`), else the default (CWE-20).
        match raw.as_deref().map(str::trim) {
            Some("topology") | Some("auto") => cpu_topology::CpuTopology::probe()
                .default_compute_threads()
                .clamp(1, MATVEC_MAX_THREADS),
            Some(v) => v
                .parse::<usize>()
                .ok()
                .filter(|n| (1..=MATVEC_MAX_THREADS).contains(n))
                .unwrap_or(default),
            // RTM-14 Eco: no explicit count -> threads at the measured bandwidth knee.
            None if energy::eco_enabled() => energy::eco_threads().clamp(1, MATVEC_MAX_THREADS),
            // The saved setting comes last, so what this start was given wins (NIST CM-6).
            None => SAVED_MATVEC_THREADS.get().copied().unwrap_or(default),
        }
    })
}

/// Most row shards per matvec thread (`CWE-400`).
pub const MATVEC_MAX_SHARDS_PER_THREAD: usize = 64;

/// Default of [`matvec_shards_per_thread`]. Measured on the owner's PC (2026-12-06, Ryzen 9 5900X, 8 matvec threads,
/// three rotated rounds): Qwen2.5 0.5B long-context decode 43.3 -> 49.2 tok/s and sampled 48.4 -> 54.0 with 2 shards
/// per thread; SmolLM2 135M unchanged within noise; 4 was no better than 2.
pub const DEFAULT_MATVEC_SHARDS_PER_THREAD: usize = 2;

/// LAT-A12: row shards per matvec thread, `NEXUS_MATVEC_SHARDS_PER_THREAD` (1..=64, raised from 8 on 2026-12-07 so the PC can test 16 and 32), default
/// [`DEFAULT_MATVEC_SHARDS_PER_THREAD`]; `1` is the split used before LAT-A12. More, smaller shards let the pool's
/// dynamic task claiming balance cores that finish at different speeds. Every value computes each row with the same
/// kernel, so results are identical. Read once per process.
///
/// Security: bounded by [`MATVEC_MAX_SHARDS_PER_THREAD`] (`CWE-400`); an invalid value falls back to the default.
pub fn matvec_shards_per_thread() -> usize {
    static N: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *N.get_or_init(|| {
        std::env::var("NEXUS_MATVEC_SHARDS_PER_THREAD")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|n| (1..=MATVEC_MAX_SHARDS_PER_THREAD).contains(n))
            .unwrap_or(DEFAULT_MATVEC_SHARDS_PER_THREAD)
    })
}
