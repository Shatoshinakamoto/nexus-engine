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

pub mod engine;
pub mod error;
pub mod fourth_mode;
pub mod gpu_diagnostic;
mod gpu_inference;
pub mod gpu_model_check;
pub mod hardware;
pub mod sampler;
pub mod server;
mod shard_buffer;
pub mod sharding;
mod stream;
pub mod structured_ffn;
pub mod tensor_shards;
pub mod tokenizer;

pub use engine::{
    embed_lookup, matvec_tensor, GenerationResult, InferenceState, KvLayerCache, NexusEngine,
    MAX_PROMPT_BYTES,
};
pub use error::{Result, RuntimeError};
pub use fourth_mode::{
    eval_deterministic_compute_trap, scrub_secrets_for_mesh, CognitiveGitRepo,
    CognitiveStateCommit, CognitiveStateDiff, CopySpanPointer, CyclePolicy, EpistemicEstimate,
    HaltDecision, LatentThoughtPacket, NxDatasetLedger, NxDatasetRow, OriginTrustClass,
    Progressive600BCycler, QuorumMode, SlaContract, SliceSwarmAllocation, SliceSwarmConfig,
    SweepCheckpoint, SweepFinding, TitansMirasMemory, TypedOutputPorts, LATENT_SCRATCHPAD_SLOTS,
    SSM_STATE_MB_PER_SLICE, TERNARY_EFFECTIVE_BITS_PER_WEIGHT, UNIVERSAL_ANCHOR_DIM,
};
pub use gpu_inference::{GpuQ8Device, GpuQ8Options};
pub use hardware::{HardwareProfile, LayerResidency, LayerTierAssignment, TierPlan, TierPlanner};
pub use sampler::{GenParams, Sampler, SplitMix64, MAX_GENERATION_TOKENS};
pub use server::{
    build_router, build_router_with_limit, is_allowed_localhost_origin, resolve_model_path,
    serve_runtime, validate_convert_source, validate_model_name, RuntimeAppState, ServerConfig,
    DEFAULT_HOST, DEFAULT_MAX_BODY_BYTES, DEFAULT_PORT,
};
pub use sharding::select_top_k_shards;
pub use structured_ffn::{
    routed_swiglu_ffn, selected_swiglu_ffn, F32ShardRouter, F32SwiGlu, RoutedFfnWork,
    SelectedFfnWork,
};
pub use tensor_shards::{
    matvec_tensor_routed_buffered, matvec_tensor_routed_shards, matvec_tensor_sharded,
    plan_tensor_shards, BufferedShardOptions, RoutedMatvecStats,
};
pub use tokenizer::{ChatMessageInput, RuntimeTokenizer};
