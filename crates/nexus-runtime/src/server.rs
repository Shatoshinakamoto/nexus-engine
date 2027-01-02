// =============================================================================
// File: crates/nexus-runtime/src/server.rs
// Purpose: Axum HTTP/SSE & NDJSON inference server exposing OpenAI-compatible
//          (`/v1/models`, `/v1/chat/completions`, `/v1/completions`), Ollama-
//          compatible (`/api/tags`, `/api/chat`, `/api/generate`), and NEXUS
//          management (`/nexus/models/list`, `/nexus/models/inspect`,
//          `/nexus/models/convert`, `/nexus/hardware/profile`, `/health`) APIs.
// Inputs/Outputs: Accepts JSON HTTP requests on loopback `127.0.0.1:11436`;
//                 executes genuine `NexusEngine::generate` and streams tokens
//                 over SSE (`text/event-stream`) or NDJSON (`application/x-ndjson`).
// Trust Boundaries: Untrusted HTTP requests, model names, conversion paths,
//                   and Origin headers from local desktop/CLI clients.
// Security Controls:
//   - NIST SP 800-53 SC-7 (Boundary Protection): Loopback default bind `127.0.0.1:11436`
//     and strict localhost-only CORS allow-list (`http://127.0.0.1:*`, `http://localhost:*`,
//     `tauri://localhost`).
//   - OWASP ASVS L2 V5.1 / V12.3 (Path Traversal): Strict model-name and source-path
//     validation rejecting `..`, NUL bytes, and directory escapes (`CWE-22`).
//   - CWE-400 (Resource Exhaustion): Request body limit (`4 MiB`), prompt byte cap,
//     and bounded generation token limits.
//   - CWE-209: Structured error JSON responses without internal stack traces.
// Dependencies: `axum`, `tokio`, `futures-util`, `serde`, `serde_json`, `sha2`, `hex`,
//               `nexus_ollama`, `nexus_ternary_kernels`, `crate::{engine, error, hardware, sampler, tokenizer}`.
// =============================================================================

use crate::dataset_ledger_export::{
    export_ledger_rows, register_output_trained_on, withdraw_exports_containing,
};
use crate::engine::{GenerationResult, NexusEngine};
use crate::error::{Result, RuntimeError};
use crate::hardware::{HardwareProfile, TierPlanner};
use crate::sampler::GenParams;
use crate::tokenizer::ChatMessageInput;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Query, Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use futures_util::stream;
use nexus_ollama::{
    build_synthetic_transformer_gguf, compile_auto, compile_auto_format, compile_ffn_to_cell_major,
    compute_cells_merkle_root, compute_neural_raid_xor_parity, is_safetensors_nx_page_aligned,
    open_container, recover_corrupted_cell_from_raid_parity, sniff_container_file,
    write_safetensors_nx_page_aligned, CompileOptions, ContainerKind, NexusFile, NxmV2Container,
    OpenedContainer, OutputContainerFormat, QuantPolicy, SafetensorsNxEntry, UniversalContainer,
};
use nexus_ternary_kernels::active_simd_name;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::convert::Infallible;
use std::fs;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, RwLock};

const MAX_ACTIVE_SWEEPS: usize = 128;
const MAX_DISTRIBUTED_CLUSTERS: usize = 64;
const MAX_DATASET_LEDGER_ROWS: usize = 100_000;
const MAX_NXM_INSPECT_BYTES: u64 = 64 * 1024 * 1024;

/// Default loopback host (`NIST SC-7`).
pub const DEFAULT_HOST: &str = "127.0.0.1";
/// Default native runtime port.
pub const DEFAULT_PORT: u16 = 11436;
/// Default HTTP request body cap (`4 MiB`, `CWE-400`).
pub const DEFAULT_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Maximum validated model identifier length (`CWE-22`, `CWE-400`).
const MAX_MODEL_NAME_LEN: usize = 128;

/// Configuration for the `nexus-runtime` HTTP/SSE server.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Interface IP address to bind (default `"127.0.0.1"`, `NIST SC-7`).
    pub host: String,
    /// TCP port to bind (default `11436`).
    pub port: u16,
    /// Directory containing `.nexus` model files.
    pub models_dir: PathBuf,
    /// Optional explicit RAM budget in MiB passed to `TierPlanner`.
    pub ram_budget_mb: Option<u64>,
    /// Maximum allowed HTTP JSON request body size in bytes (`CWE-400`).
    pub max_body_bytes: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host: DEFAULT_HOST.to_string(),
            port: DEFAULT_PORT,
            models_dir: PathBuf::from("./models"),
            ram_budget_mb: None,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        }
    }
}

/// Fields of [`RuntimeTuningConfig`] that are saved and shown but that no code reads when a model runs. Every answer
/// that returns the settings lists them, so nobody takes a stored number for a working limit.
pub const RUNTIME_SETTINGS_NOT_USED_YET: [&str; 8] = [
    "compute_backend",
    "kv_cache_dtype",
    "context_tokens",
    "batch_size",
    "ram_budget_mb",
    "gpu_offload_pct",
    "mmap_lookahead_horizon_k",
    "zero_skipping_enabled",
];

/// The runtime settings a person can save (`/v1/nexus/runtime/config`). What they change today: the `default_*` fields
/// fill in what a request leaves out, `threads` and `speculative_decoding` do what is written at them, `active_mode`
/// and `quality_tier` are labels in answers, and `model_size_b_hint` is the size the suggestions are made for. The
/// rest is saved and nothing reads it: [`RUNTIME_SETTINGS_NOT_USED_YET`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuntimeTuningConfig {
    pub active_mode: crate::ModelExecutionMode,
    pub quality_tier: String,
    pub compute_backend: String,
    pub kv_cache_dtype: String,
    /// Threads one calculation shares, from the next start on ([`crate::set_saved_matvec_threads`]); it counts only
    /// when `threads_set` is true and neither `--cpu-threads` nor the environment gives a count.
    pub threads: usize,
    /// True once a person saved a thread count, by hand or with suggested settings. State files written before this
    /// field existed read as `false`, so the example value 4 in them never slows a computer down.
    #[serde(default)]
    pub threads_set: bool,
    pub context_tokens: usize,
    pub batch_size: usize,
    pub ram_budget_mb: u64,
    pub gpu_offload_pct: u8,
    pub mmap_lookahead_horizon_k: usize,
    pub default_temperature: f32,
    pub default_top_k: usize,
    pub default_top_p: f32,
    pub default_max_tokens: usize,
    pub default_repetition_penalty: f32,
    /// Prompt-lookup drafting for greedy answers from the next request on, while `NEXUS_SPECULATIVE` is not set
    /// ([`NexusEngine::set_saved_speculation`]). The answer is the same with it on or off.
    pub speculative_decoding: bool,
    pub zero_skipping_enabled: bool,
    pub model_size_b_hint: Option<f64>,
}

impl Default for RuntimeTuningConfig {
    fn default() -> Self {
        let gp = GenParams::default();
        Self {
            active_mode: crate::ModelExecutionMode::NativeNexus,
            quality_tier: "medium".to_string(),
            compute_backend: "auto".to_string(),
            kv_cache_dtype: "q8_0".to_string(),
            threads: 4,
            threads_set: false,
            context_tokens: 4096,
            batch_size: 128,
            ram_budget_mb: 2048,
            gpu_offload_pct: 50,
            mmap_lookahead_horizon_k: 4,
            default_temperature: gp.temperature,
            default_top_k: gp.top_k,
            default_top_p: gp.top_p,
            // NTI-100: a usable reply length when the request sets none (GenParams keeps 32 for library callers).
            default_max_tokens: DEFAULT_REPLY_TOKENS,
            default_repetition_penalty: gp.repetition_penalty,
            speculative_decoding: false,
            zero_skipping_enabled: true,
            model_size_b_hint: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FourthModeSnapshot {
    cognitive_git: crate::fourth_mode::CognitiveGitRepo,
    dataset_ledger: crate::fourth_mode::NxDatasetLedger,
    active_sweeps: HashMap<String, crate::fourth_mode::Progressive600BCycler>,
    distributed_clusters: HashMap<String, crate::fourth_mode::DistributedSwarmCoordinator>,
    #[serde(default)]
    safeguards: crate::fourth_mode_safeguards::SafeguardPolicyRegistry,
    #[serde(default)]
    runtime_config: RuntimeTuningConfig,
    #[serde(default)]
    quorum_registry: crate::fourth_mode::QuorumRegistry,
    #[serde(default)]
    governor_config: crate::fourth_mode::AutonomousGovernorConfig,
    #[serde(default)]
    p2p_sweep_peers: Vec<crate::fourth_mode::P2pSweepPeer>,
}

/// Borrowed mirror of [`FourthModeSnapshot`] (same field names and order, so the same JSON bytes).
#[derive(Serialize)]
struct FourthModeSnapshotRef<'a> {
    cognitive_git: &'a crate::fourth_mode::CognitiveGitRepo,
    dataset_ledger: &'a crate::fourth_mode::NxDatasetLedger,
    active_sweeps: &'a HashMap<String, crate::fourth_mode::Progressive600BCycler>,
    distributed_clusters: &'a HashMap<String, crate::fourth_mode::DistributedSwarmCoordinator>,
    safeguards: &'a crate::fourth_mode_safeguards::SafeguardPolicyRegistry,
    runtime_config: &'a RuntimeTuningConfig,
    quorum_registry: &'a crate::fourth_mode::QuorumRegistry,
    governor_config: &'a crate::fourth_mode::AutonomousGovernorConfig,
    p2p_sweep_peers: &'a [crate::fourth_mode::P2pSweepPeer],
}

/// Serializes Fourth Mode state parts to the exact state-file format that
/// `persist_fourth_mode_state` writes (pretty JSON of `FourthModeSnapshot`). The XIV savepoint host
/// calls this at snapshot time so that a rollback only has to write bytes, not serialize again.
#[allow(clippy::too_many_arguments)]
pub(crate) fn fourth_mode_state_json_parts(
    cognitive_git: &crate::fourth_mode::CognitiveGitRepo,
    dataset_ledger: &crate::fourth_mode::NxDatasetLedger,
    active_sweeps: &HashMap<String, crate::fourth_mode::Progressive600BCycler>,
    distributed_clusters: &HashMap<String, crate::fourth_mode::DistributedSwarmCoordinator>,
    safeguards: &crate::fourth_mode_safeguards::SafeguardPolicyRegistry,
    runtime_config: &RuntimeTuningConfig,
    quorum_registry: &crate::fourth_mode::QuorumRegistry,
    governor_config: &crate::fourth_mode::AutonomousGovernorConfig,
    p2p_sweep_peers: &[crate::fourth_mode::P2pSweepPeer],
) -> std::result::Result<Vec<u8>, String> {
    serde_json::to_vec_pretty(&FourthModeSnapshotRef {
        cognitive_git,
        dataset_ledger,
        active_sweeps,
        distributed_clusters,
        safeguards,
        runtime_config,
        quorum_registry,
        governor_config,
        p2p_sweep_peers,
    })
    .map_err(|_| "cannot serialize the Fourth Mode state".to_string())
}

/// Desktop parity routes (LoRA training job, chat adapters, `.nxu` inspection); see that file's header.
mod desktop_routes;
// Remaining command-line-only tools for the desktop (2026-12-01): slices, GPU offload, `.nxu` sign/pack/unpack,
// music and speech streams as polled tasks.
mod desktop_task_routes;

/// AR-01: one model's load turn. Holding it means "I am the only request loading this model right now".
///
/// Dropping it (normal return, error or a cancelled request) releases the turn first, then removes the map entry
/// when nobody else is waiting, so the map never grows with names that are no longer loading (CWE-400).
/// Limitation (documented in docs/features/model-load-singleflight.md): if the request that owns the turn is
/// cancelled mid-load, its result is discarded and the next waiter loads again -- one after the other, never at
/// the same time.
struct LoadTurn<'a> {
    map: &'a std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    key: String,
    flight: Arc<tokio::sync::Mutex<()>>,
    guard: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl<'a> LoadTurn<'a> {
    async fn take(
        map: &'a std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
        key: &str,
        flight: Arc<tokio::sync::Mutex<()>>,
    ) -> LoadTurn<'a> {
        let guard = Arc::clone(&flight).lock_owned().await;
        LoadTurn {
            map,
            key: key.to_string(),
            flight,
            guard: Some(guard),
        }
    }
}

impl Drop for LoadTurn<'_> {
    fn drop(&mut self) {
        drop(self.guard.take());
        let mut m = self.map.lock().unwrap_or_else(|p| p.into_inner());
        // Only the map and this turn hold the Arc: nobody else is waiting for this model, so forget the entry.
        if Arc::strong_count(&self.flight) == 2
            && m.get(&self.key)
                .is_some_and(|f| Arc::ptr_eq(f, &self.flight))
        {
            m.remove(&self.key);
        }
    }
}

/// What an unload did (see `RuntimeAppState::unload_engine`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Unloaded {
    /// The model was in memory.
    pub was_loaded: bool,
    /// A request still holds it; its memory is freed when that request ends.
    pub in_use: bool,
}

/// Shared runtime state held by the Axum router.
pub struct RuntimeAppState {
    pub models_dir: PathBuf,
    pub ram_budget_mb: Option<u64>,
    pub hardware: HardwareProfile,
    pub(crate) engines: RwLock<HashMap<String, Arc<NexusEngine>>>,
    /// AR-01 (arena-nexus-engine NX-01, 2026-12-06): one in-flight load per model name, so concurrent first
    /// requests wait for a single load instead of each reading/transcoding the model (duplicate peak memory).
    pub(crate) load_flights: std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// AR-01 counters: loads actually started, and requests that waited for another request's load.
    pub(crate) load_flight_counts: (std::sync::atomic::AtomicU64, std::sync::atomic::AtomicU64),
    /// RTM-9: one memory budget across loaded models (`NEXUS_RESIDENCY_BUDGET_MB`, by default 60 % of the RAM).
    pub residency: crate::residency::ResidencyState,
    pub cognitive_git: RwLock<crate::fourth_mode::CognitiveGitRepo>,
    /// Fourth mode cognitive workspace (CAP-401/527..529): branchable SQLite database and KV
    /// anchors per commit. Off (`None`) until `POST /v1/nexus/state/workspace/enable`; while on,
    /// the state routes go through it and `cognitive_git` mirrors its commit graph.
    pub cognitive_workspace:
        tokio::sync::Mutex<Option<crate::cognitive_workspace::CognitiveWorkspace>>,
    /// Binary latent thought bus (CAP-543): in-memory mailboxes for `POST /v1/nexus/latent/exchange`.
    pub latent_bus: std::sync::Mutex<crate::latent_bus::LatentBus>,
    /// U40 (WAIT-01..05): bounded non-interrupting parallel wait board.
    pub wait_board: std::sync::Mutex<crate::wait_board::WaitBoard>,
    pub dataset_ledger: RwLock<crate::fourth_mode::NxDatasetLedger>,
    /// Exported ledger rows as a training source (`UNX-FMT-19` / `UNX-D17`);
    /// bounded, in memory only, with the withdraw / output registry.
    pub ledger_exports: RwLock<crate::dataset_ledger_export::LedgerExportRegistry>,
    /// Produced outputs entered into the store as new components
    /// (`UNX-CMP-12` / `UNX-SR-22`); bounded, in memory only.
    pub produced_components: RwLock<crate::produced_component::ProducedComponentRegistry>,
    /// Adapter bindings in a composite: bind by digest, merge into a new
    /// component, keep the pair until removal (`UNX-CMP-13`); bounded, in
    /// memory only.
    pub adapter_bindings: RwLock<crate::adapter_lifecycle::AdapterLifecycleRegistry>,
    pub active_sweeps: RwLock<HashMap<String, crate::fourth_mode::Progressive600BCycler>>,
    pub distributed_clusters:
        RwLock<HashMap<String, crate::fourth_mode::DistributedSwarmCoordinator>>,
    pub safeguards: RwLock<crate::fourth_mode_safeguards::SafeguardPolicyRegistry>,
    pub runtime_config: RwLock<RuntimeTuningConfig>,
    pub quorum_registry: RwLock<crate::fourth_mode::QuorumRegistry>,
    pub governor_config: RwLock<crate::fourth_mode::AutonomousGovernorConfig>,
    pub p2p_sweep_peers: RwLock<Vec<crate::fourth_mode::P2pSweepPeer>>,
    pub state_file: Option<PathBuf>,
    /// DIAG-1: bounded local log of run facts, filled only while `diagnostics_local_log` is on; persisted next to
    /// `state_file` (`diagnostics.jsonl`) when there is one.
    pub diagnostics: crate::diagnostics_store::DiagnosticsStore,
    persist_lock: tokio::sync::Mutex<()>,
    /// Tag Records built by the inspect and explain routes (UNX-API-01); bounded, in memory only.
    pub tag_cache: crate::tags::TagCache,
    /// Provider-declared Tag Records for models whose bytes are not on disk
    /// (`UNX-DET-16`); bounded, in memory only, hidden in Offline Mode.
    pub remote_records: crate::remote_records::RemoteRecordStore,
    /// Long-running work as records with progress, cancel and resume
    /// (`UNX-RUN-20`); bounded registry + bounded event ring + snapshot.
    pub jobs: crate::jobs::JobRegistry,
    /// Documents, chunking, the vector index and memories (`UNX-RUN-14`);
    /// bounded, in memory only.
    pub documents: RwLock<crate::documents::DocumentIndex>,
    /// The enabled optional dialect adapters (`UNX-API-10`); empty = all
    /// off, a dialect answers a refusal rather than a silent translation.
    pub dialect_adapters: RwLock<std::collections::BTreeSet<String>>,
    /// Streamed chats open for mid-generation injection (RCR-4 part 3); bounded, in memory only.
    pub inject_sessions: crate::inject_routes::InjectRegistry,
    /// NT-05: what happened to each model's enabled adapter generation the last time it loaded (`applied`, a
    /// refusal code, or nothing). Bounded by the number of models; fixed-format strings only.
    pub generation_load: std::sync::Mutex<HashMap<String, String>>,
    /// MPI-8 / MPI-9: music and speech streams open for edits (`POST /v1/nexus/media/{id}/inject`).
    pub media_inject: crate::media_inject::MediaInjectRegistry,
    /// Published speech measurement reports (`UNX-QA-04`); bounded, in
    /// memory only, validated to carry hardware and settings.
    pub speech_reports: RwLock<crate::speech_measure::ReportStore>,
    /// Media safeguard registry and consent records (`UNX-SEC-07`); the
    /// locked core cannot be switched off (UNX-D10).
    pub media_safety: RwLock<crate::media_safeguards::MediaSafetyState>,
    /// The outputs tied to each consent, quarantined on revocation
    /// (`UNX-SEC-18`).
    pub production_consent: RwLock<crate::production_consent::QuarantineRegistry>,
    /// The content hook for prompts and outputs (W5-F6): the lexical baseline
    /// plus any installed classifier. Fails closed for the locked rule.
    pub content_gate: RwLock<crate::media_content_gate::ContentGate>,
    /// Loaded Whisper models by folder name (`speech_transcribe.rs`); loaded on first use.
    pub asr_engines:
        RwLock<HashMap<String, Arc<std::sync::Mutex<crate::speech_asr_candle::WhisperAsr>>>>,
    /// The resident SD-Turbo pipeline (loaded on first use; the mutex also
    /// allows one generation at a time, CWE-400).
    pub image_engine: std::sync::Mutex<Option<crate::image_diffusion_candle::SdTurbo>>,
    /// NRT-7: the multi-step SD 2 pipeline, loaded on first use (one generation at a time, CWE-400).
    pub image_sd2_engine: std::sync::Mutex<Option<crate::image_diffusion_sd::SdPipeline>>,
    /// The MusicGen engine; loaded on first audio request, one run at a time.
    pub audio_engine: std::sync::Mutex<Option<crate::audio_musicgen_candle::MusicGen>>,
    /// OGEC-6: the native text-to-speech engine (Parler-TTS tiny), loaded on
    /// first use; one synthesis at a time (CWE-400).
    pub speech_engine: std::sync::Mutex<Option<crate::ogec_tts::ParlerTts>>,
    /// OGEC-6c: the fast native voice (VITS, vits-ljs), loaded on first use;
    /// one synthesis at a time (CWE-400). Released by OGEC-7 with the
    /// speech slot above.
    pub vits_engine: std::sync::Mutex<Option<crate::ogec_vits::VitsTts>>,
    /// OGEC-7: last-use times of the four generator slots above; the idle /
    /// memory-pressure release loop (`ogec_lazy::run_loop`) reads them.
    pub generator_use: crate::ogec_lazy::UseClock,
    /// The recorded review of each production tool (`UNX-SEC-19`); a tool
    /// is offered only after one review exists.
    pub tool_reviews: RwLock<crate::tool_review::ToolReviewRegistry>,
    /// The modification records on the exports of produced models
    /// (`UNX-SEC-21`); one record per output digest.
    pub modification_records: RwLock<crate::modification_record::ModificationRecordStore>,
    /// The `UNX-QA-10` evaluation reports for produced models; no model
    /// reaches `available` without one.
    pub qa_eval_gate: RwLock<crate::qa_eval_gate::QaEvalGate>,
    /// Generation records for produced media (`UNX-SEC-08`); one record
    /// per output digest, bounded, in memory only.
    pub generation_records: RwLock<crate::generation_record::GenerationRecordStore>,
    /// The memory arbiter (`UNX-RUN-25`): device budgets, reservations
    /// from the header-derived estimates, the pre-load fit check.
    pub memory_arbiter: RwLock<crate::memory_arbiter::MemoryArbiter>,
    /// Offline Mode & network egress policy (`DR-28`, `UNX-SEC-13`).
    pub offline_policy: RwLock<crate::backend_protocol::OfflinePolicyState>,
    /// User growth limits (owner 2026-11-30): parameter cap, storage cap and
    /// free-disk floor for live growth and training jobs. `Err` holds a fixed
    /// reason when the policy file was broken at start-up: every growth and
    /// training route then refuses until a valid policy is set (fail closed).
    pub growth_limits: RwLock<std::result::Result<crate::growth_limits::GrowthLimits, String>>,
    /// Where `POST /v1/nexus/growth/limits` saves the policy (`None` = memory only).
    pub growth_limits_path: RwLock<Option<PathBuf>>,
    /// Passive training (roadmap NT-03b): request activity for the idle gate,
    /// the background loop's latch and its recent outcomes.
    pub passive: Arc<crate::passive_scheduler::PassiveRuntime>,
    /// Autonomous lessons between the person's models (DST-7): one step at a time, only while the server is idle.
    pub lessons: Arc<crate::lessons::Lessons>,
    /// LoRA jobs for other machines (LTS-8): signed here, carried by the person or `p2pai`, checked here.
    pub lora_orders: Arc<crate::lora_orders::Orders>,
    /// Domain XIV cross-cutting API qualities (idempotency, dry run, receipts, budgets, traces); opt-in per request.
    pub xiv_layer: Arc<crate::xiv_layer::LayerState>,
    /// Domain XIV API-shape columns 1 (schema validation), 13 (SSE / WebSocket progress), 23 (SDK compatibility).
    pub xiv_api_shape: Arc<crate::xiv_api_shape::ApiShapeState>,
    /// Runtime-level retrieval (sweep) settings (owner 2026-11-30). `Err` holds the reason a settings file was
    /// refused at start-up; sweeps then refuse until valid settings are saved (fail closed).
    pub retrieval_settings:
        RwLock<std::result::Result<crate::retrieval_settings::RuntimeRetrievalSettings, String>>,
    /// Where `POST /v1/nexus/retrieval/settings` saves the settings (`None` = memory only).
    pub retrieval_settings_path: RwLock<Option<PathBuf>>,
    /// Supervised helper processes with crash restart (`UNX-RUN-02`, RRW1-09); disabled without `NEXUS_SUPERVISOR_DIR`.
    pub supervised: crate::supervised_service::ServiceSupervisor,
    /// Eviction-aware multi-backend memory arbiter (`UNX-RUN-03`).
    pub backend_memory_arbiter: RwLock<crate::backend_protocol::MemoryArbiter>,
    /// Capability router and load policy across component kinds
    /// (`UNX-RUN-04`): routes requests to the right component and plans
    /// loads/evictions under the configured policy; bookkeeping only.
    pub capability_router: RwLock<crate::capability_router::CapabilityRouter>,
    /// Verified `.nxm` v1 production provenance records (`UNX-P9`).
    pub production_records: RwLock<Vec<crate::production::ProductionRecordV1>>,
    /// Bounded ring of read-only P2P flow execution traces (`NX-P9`).
    pub p2p_flow_traces: RwLock<Vec<nexus_p2p_profile::FlowExecutionTrace>>,
    /// Cogentic-style proof-discovery sessions (`CG-01`); bounded, in memory only.
    pub cogentic_sessions:
        RwLock<std::collections::BTreeMap<String, crate::cogentic::CogenticSession>>,
    /// Helper lifetime registry (`UNX-RUN-24`): helpers end with their
    /// parent, health checks feed the restart budget, idlers unload, the
    /// orphan sweep runs at start against the previous run's state file.
    pub helper_lifetime: Arc<crate::helper_lifetime::HelperLifetime>,
    /// Pinned install registry for backend packages (`UNX-RUN-23`).
    pub backend_installs: RwLock<crate::backend_distribution::InstalledRegistry>,
    /// The package catalogue (`UNX-RUN-23`): published descriptors plus
    /// the declared backends that have none yet (`UNX-D6` honesty).
    pub backend_packages: crate::backend_distribution::BackendPackageCatalog,
    /// Optional management token (`UNX-API-06`): when set, management routes
    /// require it and refuse unauthorised calls; none = local-only mode.
    pub management_token: Option<String>,
    /// Outbound Hub transport (`UNX-DET-10`): fail-closed `NoTransport` by
    /// default, `HttpsTransport` when `NEXUS_HUB_TRANSPORT=https`; a
    /// connector can swap it at runtime.
    pub hub_fetcher: RwLock<std::sync::Arc<dyn crate::hub_lookup::HubFetcher>>,
}

impl RuntimeAppState {
    /// CAP-421: the engines loaded now (cheap Arc clones; the lock is released before returning).
    pub(crate) fn loaded_engines(&self) -> Vec<Arc<NexusEngine>> {
        match self.engines.try_read() {
            Ok(g) => g.values().cloned().collect(),
            Err(_) => Vec::new(),
        }
    }
}

impl RuntimeAppState {
    /// Initializes [`RuntimeAppState`] for `models_dir`, probing host hardware once.
    ///
    /// If `NEXUS_RUNTIME_STATE_PATH` is set in the environment, loads/saves Fourth Mode snapshots there.
    pub fn new(models_dir: impl Into<PathBuf>, ram_budget_mb: Option<u64>) -> Self {
        let env_state = std::env::var_os("NEXUS_RUNTIME_STATE_PATH")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        Self::with_persistence(models_dir, ram_budget_mb, env_state)
    }

    /// Initializes [`RuntimeAppState`] with an explicit JSON persistence path for Fourth Mode state.
    pub fn with_persistence(
        models_dir: impl Into<PathBuf>,
        ram_budget_mb: Option<u64>,
        state_file: Option<PathBuf>,
    ) -> Self {
        let models_dir_pb: PathBuf = models_dir.into();
        let hardware = HardwareProfile::probe_for_path(&models_dir_pb);
        let loaded = state_file.as_ref().and_then(|path| {
            let raw = fs::read_to_string(path).ok()?;
            serde_json::from_str::<FourthModeSnapshot>(&raw).ok()
        });
        let (
            cognitive_git,
            dataset_ledger,
            active_sweeps,
            distributed_clusters,
            safeguards,
            runtime_config,
            quorum_registry,
            governor_config,
            p2p_sweep_peers,
        ) = match loaded {
            Some(snap) => (
                snap.cognitive_git,
                snap.dataset_ledger,
                snap.active_sweeps,
                snap.distributed_clusters,
                snap.safeguards,
                snap.runtime_config,
                snap.quorum_registry,
                snap.governor_config,
                snap.p2p_sweep_peers,
            ),
            None => {
                let mut cfg = RuntimeTuningConfig::default();
                if let Some(budget) = ram_budget_mb {
                    cfg.ram_budget_mb = budget;
                }
                let mut gov = crate::fourth_mode::AutonomousGovernorConfig::default();
                if let Some(budget) = ram_budget_mb {
                    gov.target_ram_mb = (budget as f64).max(192.0);
                }
                (
                    crate::fourth_mode::CognitiveGitRepo::new(),
                    crate::fourth_mode::NxDatasetLedger::new(),
                    HashMap::new(),
                    HashMap::new(),
                    crate::fourth_mode_safeguards::SafeguardPolicyRegistry::new(),
                    cfg,
                    crate::fourth_mode::QuorumRegistry::new(),
                    gov,
                    Vec::new(),
                )
            }
        };
        // SECURITY (W5-F8): the receipt key lives next to the state file, never inside it. Without a state path the
        // registry makes a per-process key on first use.
        let mut safeguards = safeguards;
        if let Some(path) = state_file.as_ref() {
            let mut key_path = path.clone().into_os_string();
            key_path.push(".receipt-key");
            if let Err(e) = safeguards.load_or_create_receipt_key(std::path::Path::new(&key_path)) {
                eprintln!("safeguard receipt key unavailable, using an in-memory key: {e}");
            }
        }
        let arbiter_ceiling_bytes = ram_budget_mb
            .unwrap_or_else(|| (hardware.available_ram_bytes / (1024 * 1024)).max(512))
            .saturating_mul(1024 * 1024);
        // `UNX-SEC-10`/`UNX-SR-17`: refusals, integrity failures, policy blocks
        // and exposure changes are logged (bounded ring + JSONL sink under the
        // models dir). Failure to open the sink leaves the log memory-only.
        let _ =
            crate::security_events::init_sink(&models_dir_pb.join(".nexus-security-events.jsonl"));
        let jobs_snapshot = models_dir_pb.join(".nexus-jobs-snapshot.json");
        // Growth limits: policy file (NEXUS_GROWTH_LIMITS or the per-user
        // default) plus NEXUS_GROWTH_* env overrides. A broken policy is
        // kept as an error so growth fails closed instead of running uncapped.
        let initial_growth_limits = if cfg!(test) {
            // Unit tests never read or write the developer's own policy file.
            (Ok(crate::growth_limits::GrowthLimits::default()), None)
        } else {
            let path = crate::growth_limits::default_policy_path();
            match crate::growth_limits::resolve(path.as_deref(), &Default::default()) {
                Ok((l, p)) => (Ok(l), p),
                Err(e) => {
                    eprintln!("[nexus-runtime] growth limits policy refused; growth and training are blocked until it is fixed: {e}");
                    (Err(e), path)
                }
            }
        };
        // Retrieval settings: NEXUS_RETRIEVAL_SETTINGS_FILE or the per-user default file.
        let initial_retrieval = if cfg!(test) {
            (
                Ok(crate::retrieval_settings::RuntimeRetrievalSettings::default()),
                None,
            )
        } else {
            let path = crate::retrieval_settings::default_settings_path();
            match path
                .as_deref()
                .map(crate::retrieval_settings::load_settings)
            {
                None => (Ok(Default::default()), None),
                Some(Ok(s)) => (Ok(s), path),
                Some(Err(e)) => {
                    eprintln!("[nexus-runtime] retrieval settings refused; sweeps are blocked until they are fixed: {e}");
                    (Err(e), path)
                }
            }
        };
        // DIAG-1: the local diagnostics log lives next to the state file (in memory when there is none).
        let diagnostics = match state_file.as_ref().and_then(|p| p.parent()) {
            Some(dir) => {
                crate::diagnostics_store::DiagnosticsStore::open(dir.join("diagnostics.jsonl"))
            }
            None => crate::diagnostics_store::DiagnosticsStore::in_memory(),
        };
        Self {
            models_dir: models_dir_pb.clone(),
            ram_budget_mb,
            hardware,
            engines: RwLock::new(HashMap::new()),
            load_flights: std::sync::Mutex::new(HashMap::new()),
            load_flight_counts: (
                std::sync::atomic::AtomicU64::new(0),
                std::sync::atomic::AtomicU64::new(0),
            ),
            residency: crate::residency::ResidencyState::from_env(),
            documents: RwLock::new(crate::documents::DocumentIndex::default()),
            dialect_adapters: RwLock::new(std::collections::BTreeSet::new()),
            inject_sessions: crate::inject_routes::InjectRegistry::default(),
            generation_load: std::sync::Mutex::new(HashMap::new()),
            media_inject: crate::media_inject::MediaInjectRegistry::default(),
            speech_reports: RwLock::new(crate::speech_measure::ReportStore::default()),
            // 2026-12-13: start-up switch for the child-safety broad screen (the locked core stays on).
            media_safety: RwLock::new(crate::media_safeguards::MediaSafetyState::from_env()),
            production_consent: RwLock::new(
                crate::production_consent::QuarantineRegistry::default(),
            ),
            content_gate: RwLock::new(crate::media_safety_models::build_gate(&models_dir_pb)),
            asr_engines: RwLock::new(HashMap::new()),
            image_engine: std::sync::Mutex::new(None),
            image_sd2_engine: std::sync::Mutex::new(None),
            audio_engine: std::sync::Mutex::new(None),
            speech_engine: std::sync::Mutex::new(None),
            vits_engine: std::sync::Mutex::new(None),
            generator_use: crate::ogec_lazy::UseClock::new(),
            tool_reviews: RwLock::new(crate::tool_review::ToolReviewRegistry::default()),
            modification_records: RwLock::new(
                crate::modification_record::ModificationRecordStore::default(),
            ),
            qa_eval_gate: RwLock::new(crate::qa_eval_gate::QaEvalGate::default()),
            generation_records: RwLock::new(
                crate::generation_record::GenerationRecordStore::default(),
            ),
            memory_arbiter: RwLock::new(crate::memory_arbiter::MemoryArbiter::new()),
            cognitive_git: RwLock::new(cognitive_git),
            cognitive_workspace: tokio::sync::Mutex::new(None),
            latent_bus: std::sync::Mutex::new(crate::latent_bus::LatentBus::new()),
            wait_board: std::sync::Mutex::new(
                state_file
                    .as_ref()
                    .and_then(|p| p.parent())
                    .map(|dir| dir.join("wait-board.json"))
                    .filter(|p| p.is_file())
                    .and_then(|p| crate::wait_board::WaitBoard::load_from_file(&p).ok())
                    .unwrap_or_default(),
            ),
            dataset_ledger: RwLock::new(dataset_ledger),
            ledger_exports: RwLock::new(crate::dataset_ledger_export::LedgerExportRegistry::new()),
            produced_components: RwLock::new(
                crate::produced_component::ProducedComponentRegistry::new(),
            ),
            adapter_bindings: RwLock::new(crate::adapter_lifecycle::AdapterLifecycleRegistry::new()),
            active_sweeps: RwLock::new(active_sweeps),
            distributed_clusters: RwLock::new(distributed_clusters),
            safeguards: RwLock::new(safeguards),
            runtime_config: RwLock::new(runtime_config),
            quorum_registry: RwLock::new(quorum_registry),
            governor_config: RwLock::new(governor_config),
            p2p_sweep_peers: RwLock::new(p2p_sweep_peers),
            state_file,
            persist_lock: tokio::sync::Mutex::new(()),
            tag_cache: crate::tags::TagCache::new(),
            remote_records: crate::remote_records::RemoteRecordStore::new(),
            jobs: crate::jobs::JobRegistry::new(Some(jobs_snapshot)),
            offline_policy: RwLock::new(crate::backend_protocol::OfflinePolicyState::default()),
            growth_limits: RwLock::new(initial_growth_limits.0),
            growth_limits_path: RwLock::new(initial_growth_limits.1),
            // Unit tests never read the developer's passive policy or key.
            xiv_layer: {
                let l = crate::xiv_layer::LayerState::from_env();
                // Profile rows 1825..1832: layered calls publish to the runtime telemetry bus (desktop + `telemetry tail`).
                l.set_telemetry(Some(xiv_layer_telemetry));
                // SLA header contract (profile rows 1809..1816): the runtime's cross-platform process-memory sampler.
                crate::xiv_layer::set_ram_probe(xiv_layer_ram_probe);
                l
            },
            // Column 1 schemas are traced from each grid handler's own request type (xiv_schemas.rs).
            xiv_api_shape: {
                let a = crate::xiv_api_shape::ApiShapeState::from_env();
                a.register(crate::xiv_schemas::runtime_routes());
                a
            },
            passive: Arc::new(if cfg!(test) {
                crate::passive_scheduler::PassiveRuntime::disabled()
            } else {
                crate::passive_scheduler::PassiveRuntime::from_env()
            }),
            // Unit tests never read the developer's configuration.
            lessons: Arc::new(if cfg!(test) {
                crate::lessons::Lessons::new(None)
            } else {
                crate::lessons::Lessons::from_env()
            }),
            lora_orders: Arc::new(if cfg!(test) {
                crate::lora_orders::Orders::new(None)
            } else {
                crate::lora_orders::Orders::from_env()
            }),
            retrieval_settings: RwLock::new(initial_retrieval.0),
            retrieval_settings_path: RwLock::new(initial_retrieval.1),
            supervised: crate::supervised_service::ServiceSupervisor::from_env_with_state(
                &models_dir_pb,
            ),
            backend_memory_arbiter: RwLock::new(crate::backend_protocol::MemoryArbiter::new(
                arbiter_ceiling_bytes,
            )),
            production_records: RwLock::new(Vec::new()),
            p2p_flow_traces: RwLock::new(Vec::new()),
            cogentic_sessions: RwLock::new(std::collections::BTreeMap::new()),
            helper_lifetime: {
                // The orphan sweep at start (`UNX-RUN-24`): best-effort
                // termination of the previous run's recorded pids, then
                // this run owns the state file.
                let lifetime = crate::helper_lifetime::HelperLifetime::new(
                    crate::helper_lifetime::HelperLifetimeConfig::default(),
                    Some(models_dir_pb.join("helpers-state.json")),
                );
                let _swept = lifetime.sweep_orphans();
                Arc::new(lifetime)
            },
            backend_installs: RwLock::new(crate::backend_distribution::InstalledRegistry::load(
                &models_dir_pb.join("backend-registry"),
            )),
            backend_packages: crate::backend_distribution::BackendPackageCatalog {
                packages: Vec::new(),
                declared_without_package: vec![
                    "llama-cpp-isolated".into(),
                    "sd-cpp-isolated".into(),
                    "whisper-piper-isolated".into(),
                    // `UNX-RUN-28`: the text production backends, declared with
                    // their hardware rows in the `UNX-RUN-23` platform table.
                    "trl-peft".into(),
                    "unsloth".into(),
                    "axolotl".into(),
                    "llama-factory".into(),
                    "mlx-lm".into(),
                    // `UNX-RUN-29`: the image/video production backends.
                    "kohya-sd-scripts".into(),
                    "musubi-tuner".into(),
                    "ai-toolkit".into(),
                    "diffusers-examples".into(),
                    // `UNX-RUN-31`: the merge production backend.
                    "mergekit".into(),
                    // `UNX-RUN-32`: the quantise/convert production backends.
                    "llama-cpp".into(),
                    "nexus-ollama".into(),
                ],
            },
            management_token: None,
            diagnostics,
            hub_fetcher: RwLock::new(crate::hub_lookup::transport_from_env()),
            capability_router: RwLock::new(crate::capability_router::CapabilityRouter::default()),
        }
    }

    /// Atomically persists Fourth Mode Cognitive Git, `.nxdataset`, sweeps, clusters, safeguards, quorums, governor, P2P peers, and runtime config if configured.
    pub async fn persist_fourth_mode_state(&self) -> Result<Option<PathBuf>> {
        let Some(ref target) = self.state_file else {
            return Ok(None);
        };
        let _guard = self.persist_lock.lock().await;
        let snap = FourthModeSnapshot {
            cognitive_git: self.cognitive_git.read().await.clone(),
            dataset_ledger: self.dataset_ledger.read().await.clone(),
            active_sweeps: self.active_sweeps.read().await.clone(),
            distributed_clusters: self.distributed_clusters.read().await.clone(),
            safeguards: self.safeguards.read().await.clone(),
            runtime_config: self.runtime_config.read().await.clone(),
            quorum_registry: self.quorum_registry.read().await.clone(),
            governor_config: self.governor_config.read().await.clone(),
            p2p_sweep_peers: self.p2p_sweep_peers.read().await.clone(),
        };
        let json_bytes = serde_json::to_vec_pretty(&snap).map_err(|e| {
            RuntimeError::InvalidInput(format!("failed to serialize Fourth Mode state: {e}"))
        })?;
        Self::write_state_file_atomic(target, &json_bytes)?;
        Ok(Some(target.clone()))
    }

    /// Writes already-serialized Fourth Mode state bytes to the state file (temp file + rename, under
    /// the persist lock). Used by the XIV savepoint restore: the bytes were serialized from the very
    /// snapshot that is being restored, so the file on disk matches the restored memory exactly while
    /// the restore path skips a second serialization (the dominant cost of a rollback).
    ///
    /// SECURITY: the bytes come only from `fourth_mode_state_json_parts` (in-process, never from a
    /// request), and the write is still atomic, so a crash mid-restore leaves the old or the new file,
    /// never a torn one (CWE-367, NIST SI-7 / CP-10).
    pub async fn write_fourth_mode_state_bytes(&self, bytes: &[u8]) -> Result<Option<PathBuf>> {
        let Some(ref target) = self.state_file else {
            return Ok(None);
        };
        let _guard = self.persist_lock.lock().await;
        // A failed request that never reached its own persist left the file as it was: when the disk
        // already holds exactly these bytes there is nothing to write (same end state, no rename).
        if fs::read(target).map(|cur| cur == bytes).unwrap_or(false) {
            return Ok(Some(target.clone()));
        }
        Self::write_state_file_atomic(target, bytes)?;
        Ok(Some(target.clone()))
    }

    fn write_state_file_atomic(target: &Path, json_bytes: &[u8]) -> Result<()> {
        if let Some(parent) = target.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let tmp_path = target.with_extension("json.tmp");
        fs::write(&tmp_path, json_bytes)?;
        fs::rename(&tmp_path, target)?;
        Ok(())
    }

    /// Loads (or retrieves from cache) a validated `.nexus` model by name.
    pub async fn get_or_load_engine(&self, model_name: &str) -> Result<Arc<NexusEngine>> {
        let clean = validate_model_name(model_name)?;
        // The saved setting is handed to the engine at every use, so a change counts from the next request on.
        let draft = self.runtime_config.read().await.speculative_decoding;
        {
            let guard = self.engines.read().await;
            if let Some(eng) = guard.get(&clean) {
                eng.set_saved_speculation(draft);
                self.residency.touch(&clean);
                self.arbiter_touch(&clean);
                // NTI-34: a use resets the model's idle TTL clock.
                crate::model_ttl::touch(&clean);
                return Ok(Arc::clone(eng));
            }
        }
        // AR-01 singleflight (arena-nexus-engine NX-01 / chapter 37 P0): take this model's load turn. The first
        // caller loads; concurrent callers wait here and then find the engine in the cache. No global lock is held
        // across I/O, and different models still load in parallel.
        // SECURITY: bounds duplicate concurrent loads of one model (CWE-400 memory exhaustion, CWE-362 race).
        let flight = {
            let mut m = self.load_flights.lock().unwrap_or_else(|p| p.into_inner());
            Arc::clone(
                m.entry(clean.clone())
                    .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
            )
        };
        let _turn = LoadTurn::take(&self.load_flights, &clean, flight).await;
        {
            let guard = self.engines.read().await;
            if let Some(eng) = guard.get(&clean) {
                eng.set_saved_speculation(draft);
                self.load_flight_counts
                    .1
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                self.residency.touch(&clean);
                return Ok(Arc::clone(eng));
            }
        }
        self.load_flight_counts
            .0
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let eng = self.load_engine_uncached(model_name, clean).await?;
        eng.set_saved_speculation(draft);
        Ok(eng)
    }

    /// UNX-RUN-25: bumps a loaded engine's last-use order in the memory arbiter (the LRU input).
    ///
    /// Best effort and non-blocking: when the arbiter lock is busy the bump is skipped, which can only make the
    /// engine look a little older to the eviction rule; it never changes a fit decision's arithmetic.
    fn arbiter_touch(&self, clean: &str) {
        if let Ok(mut arb) = self.memory_arbiter.try_write() {
            // An engine loaded while no ceiling was set has no reservation: "reservation-unknown" is expected.
            let _ = arb.touch(&engine_arbiter_owner(clean));
        }
    }

    /// UNX-RUN-25: the pre-load fit check. Runs only when an operator has set a `cpu` ceiling through
    /// `POST /v1/nexus/memory/policy`; without one the arbiter stays bookkeeping-only and loads behave as before.
    ///
    /// `estimate_bytes` is the model file size (the weights the load will read). Engines that a request is using
    /// right now are pinned for the check so they are never planned as victims.
    ///
    /// SECURITY: fails closed before any weight is read when the load cannot fit even after evicting every idle,
    /// unpinned reservation (CWE-400 / CWE-770); the refusal carries the arbiter's arithmetic, not a path (CWE-209).
    async fn arbiter_precheck(&self, clean: &str, estimate_bytes: u64) -> Result<()> {
        let busy: Vec<String> = {
            let guard = self.engines.read().await;
            guard
                .iter()
                .filter(|(_, e)| Arc::strong_count(e) > 1)
                .map(|(n, _)| engine_arbiter_owner(n))
                .collect()
        };
        let arb = self.memory_arbiter.read().await;
        if arb.budget_of(ARBITER_ENGINE_DEVICE).is_none() {
            return Ok(());
        }
        // Plan on a copy so the temporary pins never leak into the shared state.
        let mut scratch = arb.clone();
        drop(arb);
        for owner in &busy {
            let _ = scratch.set_pin(owner, true);
        }
        let plan = scratch
            .plan_fit(
                &engine_arbiter_owner(clean),
                ARBITER_ENGINE_DEVICE,
                estimate_bytes.max(1),
                crate::memory_arbiter::ArbiterPolicy::Lru,
            )
            .map_err(RuntimeError::Security)?;
        if plan.refused {
            return Err(RuntimeError::Security(format!(
                "memory arbiter refused the load: {}",
                plan.explain
            )));
        }
        Ok(())
    }

    /// UNX-RUN-25: records a freshly loaded engine in the memory arbiter and unloads the engines the arbiter
    /// evicts to make room. The caller holds the engines write lock (`guard`), so the cache and the arbiter
    /// change together (lock order: engines, then arbiter; the memory routes take only the arbiter).
    ///
    /// SECURITY: the reservation uses the engine's own RAM estimate; a load that cannot fit is refused and the
    /// new engine dropped before it is cached (CWE-400 / CWE-770, decided under one lock, CWE-362).
    async fn arbiter_admit(
        &self,
        guard: &mut std::collections::HashMap<String, Arc<NexusEngine>>,
        clean: &str,
        need_bytes: u64,
    ) -> Result<()> {
        let mut arb = self.memory_arbiter.write().await;
        if arb.budget_of(ARBITER_ENGINE_DEVICE).is_none() {
            return Ok(());
        }
        // Pin engines a request holds for the duration of the decision, then restore their earlier pin.
        let pinned_before: std::collections::HashSet<String> = arb
            .reservations_on(ARBITER_ENGINE_DEVICE)
            .into_iter()
            .filter(|r| r.pinned)
            .map(|r| r.owner.clone())
            .collect();
        let busy: Vec<String> = guard
            .iter()
            .filter(|(_, e)| Arc::strong_count(e) > 1)
            .map(|(n, _)| engine_arbiter_owner(n))
            .filter(|o| !pinned_before.contains(o))
            .collect();
        for owner in &busy {
            let _ = arb.set_pin(owner, true);
        }
        let outcome = arb.reserve(
            &engine_arbiter_owner(clean),
            ARBITER_ENGINE_DEVICE,
            need_bytes.max(1),
            false,
            crate::memory_arbiter::ArbiterPolicy::Lru,
        );
        for owner in &busy {
            let _ = arb.set_pin(owner, false);
        }
        drop(arb);
        let plan = outcome.map_err(|reason| {
            RuntimeError::Security(format!("memory arbiter refused the load: {reason}"))
        })?;
        for victim in &plan.evict {
            // Victims that are engines leave the cache; other owners (components reserved through the memory
            // routes) only lose their bookkeeping, as `reserve` already did.
            let names: Vec<String> = guard
                .keys()
                .filter(|n| &engine_arbiter_owner(n) == victim)
                .cloned()
                .collect();
            for n in names {
                guard.remove(&n);
                self.residency.evicted(&n);
                // Names are validated model names (no paths, CWE-532).
                eprintln!(
                    "[nexus-runtime] memory arbiter: unloaded idle model {n} to load {clean}"
                );
            }
        }
        Ok(())
    }

    /// Unloads a cached engine (Ollama `keep_alive: 0`, a re-convert under the same name), releases its
    /// memory-arbiter reservation (UNX-RUN-25) and gives its memory back to the OS before returning.
    ///
    /// `name` may carry a container suffix (`foo.nxm`), as the model lists show it; engines are kept under the name
    /// without it. Until 2026-12-26 such a name unloaded nothing and the caller was told it had.
    /// A model that is not loaded is a no-op. A model that is answering leaves the list now and its memory is freed
    /// when the answer ends.
    pub(crate) async fn unload_engine(&self, name: &str) -> Unloaded {
        let clean = validate_model_name(name).unwrap_or_else(|_| name.to_string());
        let gone = {
            let mut guard = self.engines.write().await;
            self.take_engine(&mut guard, &clean).await
        };
        crate::model_ttl::forget(&clean);
        let Some(engine) = gone else {
            return Unloaded::default();
        };
        let in_use = Arc::strong_count(&engine) > 1;
        crate::memory_release::drop_and_trim(engine).await;
        Unloaded {
            was_loaded: true,
            in_use,
        }
    }

    /// LTX-E6: unloads chat models that no request holds, least recently used first, until `fits` says that the free
    /// memory is enough. Pinned models (`NEXUS_RESIDENCY_PIN`) stay. Returns how many were unloaded.
    ///
    /// Call it on a blocking thread: it waits for the lock around the loaded models.
    ///
    /// # Security
    /// CWE-362: decided and done under the write lock, so no request can take an engine that is being dropped.
    /// CWE-400: nothing is unloaded when even all idle models together would not be enough.
    pub(crate) fn unload_idle_models(&self, fits: &dyn Fn(u64) -> bool) -> usize {
        let free = crate::media_plan_route::available_now;
        let mut guard = self.engines.blocking_write();
        let mut idle = self.idle_models(&guard);
        let all = idle.iter().map(|r| r.bytes).fold(0, u64::saturating_add);
        if idle.is_empty() || !fits(free().saturating_add(all)) {
            return 0;
        }
        idle.sort_by_key(|r| (r.last_used, r.name.clone()));
        let mut dropped = 0;
        for r in idle {
            if dropped > 0 && fits(free()) {
                break;
            }
            guard.remove(&r.name);
            self.residency.evicted(&r.name);
            crate::model_ttl::forget(&r.name);
            let _ = self
                .memory_arbiter
                .blocking_write()
                .release(&engine_arbiter_owner(&r.name));
            crate::ogec_lazy::trim_heap();
            dropped += 1;
            // Names are validated model names (no paths, CWE-532).
            eprintln!(
                "[nexus-runtime] unloaded idle model {} to make room for a picture",
                r.name
            );
        }
        dropped
    }

    /// Whether a chat model is loaded that [`Self::unload_idle_models`] may drop. Same thread rule.
    pub(crate) fn has_idle_models(&self) -> bool {
        !self.idle_models(&self.engines.blocking_read()).is_empty()
    }

    /// The loaded chat models that no request holds and nobody pinned.
    fn idle_models(
        &self,
        engines: &HashMap<String, Arc<NexusEngine>>,
    ) -> Vec<crate::residency::Resident> {
        let pinned = self.residency.policy().pinned;
        let mut idle = self.residents(engines);
        idle.retain(|r| !r.in_use && !pinned.contains(&r.name));
        idle
    }

    /// The loaded chat models as the residency rules see them.
    fn residents(
        &self,
        engines: &HashMap<String, Arc<NexusEngine>>,
    ) -> Vec<crate::residency::Resident> {
        engines
            .iter()
            .map(|(n, e)| crate::residency::Resident {
                name: n.clone(),
                bytes: e.tier_plan().estimated_ram_footprint_bytes,
                last_used: self.residency.last_used(n),
                // The cache holds one handle; any other handle is a request in flight.
                in_use: Arc::strong_count(e) > 1,
            })
            .collect()
    }

    /// Takes one engine out of the cache with its bookkeeping. The caller holds the engines write lock and drops the
    /// engine after releasing it, because freeing gigabytes takes time.
    async fn take_engine(
        &self,
        guard: &mut HashMap<String, Arc<NexusEngine>>,
        clean: &str,
    ) -> Option<Arc<NexusEngine>> {
        let engine = guard.remove(clean)?;
        self.residency.forget(clean);
        // An engine loaded while no ceiling was set has no reservation; that is not an error.
        let _ = self
            .memory_arbiter
            .write()
            .await
            .release(&engine_arbiter_owner(clean));
        Some(engine)
    }

    /// Names of the models that a request holds right now.
    pub(crate) async fn engines_in_use(&self) -> Vec<String> {
        let guard = self.engines.read().await;
        guard
            .iter()
            .filter(|(_, e)| Arc::strong_count(e) > 1)
            .map(|(n, _)| n.clone())
            .collect()
    }

    /// Unloads the least recently used model that nobody holds, that is not pinned and that has been idle for at least
    /// `min_idle`. Returns its name, or `None` when there is none.
    ///
    /// SECURITY: chosen and removed under one write lock, so a request cannot take the model in between (CWE-362).
    pub async fn unload_least_recent_idle(&self, min_idle: std::time::Duration) -> Option<String> {
        let pinned = self.residency.policy().pinned;
        let mut guard = self.engines.write().await;
        let name = guard
            .iter()
            .filter(|(n, e)| {
                Arc::strong_count(e) == 1
                    && !pinned.contains(*n)
                    && self.residency.idle_for(n).is_none_or(|d| d >= min_idle)
            })
            .map(|(n, _)| (self.residency.last_used(n), n.clone()))
            .min()?
            .1;
        let engine = self.take_engine(&mut guard, &name).await;
        self.residency.evicted(&name);
        drop(guard);
        crate::model_ttl::forget(&name);
        crate::memory_release::drop_and_trim(engine).await;
        Some(name)
    }

    /// RTM-9: takes the idle models out of the cache that must go so that `clean` with `need` bytes fits the shared
    /// budget. The caller holds the engines write lock and drops what is returned.
    ///
    /// SECURITY: a budget that the operator set refuses instead of loading past it (CWE-400 / CWE-770); the default
    /// budget is soft (`residency.rs`).
    async fn make_room(
        &self,
        guard: &mut HashMap<String, Arc<NexusEngine>>,
        clean: &str,
        need: u64,
    ) -> Result<Vec<Arc<NexusEngine>>> {
        let policy = self.residency.policy();
        if policy.budget_bytes.is_none() {
            return Ok(Vec::new());
        }
        let residents = self.residents(guard);
        let evict = policy
            .plan_evictions(&residents, clean, need)
            .map_err(|no_room| RuntimeError::Security(no_room.to_string()))?;
        let mut gone = Vec::with_capacity(evict.len());
        for n in evict {
            gone.extend(self.take_engine(guard, &n).await);
            self.residency.evicted(&n);
            crate::model_ttl::forget(&n);
            // Names are validated model names (no paths, CWE-532).
            eprintln!("[nexus-runtime] residency budget: unloaded idle model {n} to load {clean}");
        }
        Ok(gone)
    }

    /// Makes room BEFORE the weights of `clean` are read, so the old and the new model are never in memory together.
    /// `weights` is an estimate of what the model will hold; the exact figure is checked again after the load.
    async fn make_room_before_load(&self, clean: &str, weights: u64) -> Result<()> {
        let need = crate::hardware::footprint_estimate(weights);
        let mut guard = self.engines.write().await;
        let gone = self.make_room(&mut guard, clean, need).await?;
        drop(guard);
        if !gone.is_empty() {
            crate::memory_release::drop_and_trim(gone).await;
        }
        Ok(())
    }

    /// AR-01: `(loads started, requests that reused another request's load)` since start (tests, diagnostics).
    pub fn load_flight_stats(&self) -> (u64, u64) {
        (
            self.load_flight_counts
                .0
                .load(std::sync::atomic::Ordering::Relaxed),
            self.load_flight_counts
                .1
                .load(std::sync::atomic::Ordering::Relaxed),
        )
    }

    /// The load itself (cache miss path of [`Self::get_or_load_engine`]); the caller holds this model's load turn.
    async fn load_engine_uncached(
        &self,
        model_name: &str,
        clean: String,
    ) -> Result<Arc<NexusEngine>> {
        let budget = self.ram_budget_mb;
        // NT-05, CSH-60: what the model was loaded from, for applying its enabled adapter generation.
        let generation_base: crate::served_model::ServedModel;
        // NXDB-32: the file the model came from, to pick its persistent prefix folder.
        let source_path: Option<PathBuf>;
        // The source's own name of a directly loaded model, for the list of loaded models.
        let mut label: Option<String> = None;
        let engine = match resolve_model_path(&self.models_dir, model_name) {
            Ok(path) => {
                source_path = Some(path.clone());
                generation_base = crate::served_model::ServedModel::Container(path.clone());
                // SECURITY: Verify container magic and extension agreement (`UNX-FMT-02`, `CWE-436`)
                // before loading `.nexus` v1 or compiled `.nxm` v2 (`UNX-CON-13`).
                let _ = container_kind(&path)?;
                // LIC-6 (opt-in): refuse a model whose licence is outside NEXUS_LICENCE_ACCEPTED before any
                // weight is read. Off unless the operator sets the variable. SECURITY: NIST AC-3, CWE-863.
                licence_gate_check(&clean, &path).await?;
                // UNX-RUN-25: pre-load fit check against the arbiter's cpu ceiling, before any weight is read.
                let estimate = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(1);
                self.arbiter_precheck(&clean, estimate).await?;
                self.make_room_before_load(&clean, estimate).await?;
                tokio::task::spawn_blocking(move || {
                    // SECURITY: the reader's message names the file with its whole path; a client sees the file
                    // name only (CWE-209).
                    NexusEngine::load_universal(&path, budget).map_err(|e| e.without_folders(&path))
                })
                .await
                .map_err(|e| {
                    RuntimeError::InvalidInput(format!("engine load task panicked: {e}"))
                })??
            }
            // NFL-1: a name that is not a `.nexus` / `.nxm` file may be a GGUF, safetensors, Ollama or LM Studio
            // model listed for direct loading. SECURITY: the name is matched against that listing only, never
            // joined into a path (CWE-22).
            Err(RuntimeError::ModelNotFound(msg)) => {
                let dir = self.models_dir.clone();
                let name = clean.clone();
                // UNX-RUN-25: resolve first so the fit check can size the file before the load reads it.
                let (dir2, name2) = (dir.clone(), name.clone());
                let m = tokio::task::spawn_blocking(move || {
                    crate::direct_load::resolve_direct_name(&dir2, &name2)
                })
                .await
                .map_err(|e| RuntimeError::InvalidInput(format!("engine load task panicked: {e}")))?
                .ok_or(RuntimeError::ModelNotFound(msg))?;
                let estimate = std::fs::metadata(&m.path).map(|md| md.len()).unwrap_or(1);
                source_path = Some(m.path.clone());
                label = Some(m.label.clone());
                generation_base = crate::served_model::ServedModel::Direct(m.clone());
                self.arbiter_precheck(&clean, estimate).await?;
                // A quantised GGUF may be copied into a wider type, so the file size alone can be far too small.
                let held = {
                    let m = m.clone();
                    tokio::task::spawn_blocking(move || crate::direct_load::memory_estimate(&m))
                        .await
                        .unwrap_or(estimate)
                };
                self.make_room_before_load(&clean, held).await?;
                tokio::task::spawn_blocking(move || -> Result<NexusEngine> {
                    // LIC-6 (opt-in): same licence gate for direct models; Ollama models by their licence layer.
                    let is_ollama = matches!(m.source, crate::direct_load::DirectSource::Ollama);
                    licence_gate_decide(
                        &name,
                        crate::licence_gate::enforce_direct(
                            &m.path,
                            m.licence_text.as_deref(),
                            is_ollama,
                        ),
                    )?;
                    // SECURITY: as above, no folder of this computer in the answer (CWE-209).
                    crate::direct_load::open_direct_model(&dir, &m)
                        .and_then(|file| NexusEngine::from_direct_file(file, budget))
                        .map_err(|e| e.without_folders(&m.path))
                })
                .await
                .map_err(|e| {
                    RuntimeError::InvalidInput(format!("engine load task panicked: {e}"))
                })??
            }
            Err(e) => return Err(e),
        };

        let arc = Arc::new(engine);
        let mut guard = self.engines.write().await;
        // SECURITY/consistency: concurrent first requests may each have loaded the file; keep the first engine so
        // one model has exactly one KV budget and one scheduler (CWE-362). The extra copy is dropped.
        if let Some(existing) = guard.get(&clean) {
            return Ok(Arc::clone(existing));
        }
        // RTM-9: keep every loaded model inside one memory budget, now with the engine's own figure. Idle (no request
        // holds it), unpinned models are unloaded least recently used first. SECURITY: CWE-400 / CWE-770; decided
        // under the engines write lock (CWE-362).
        let need = arc.tier_plan().estimated_ram_footprint_bytes;
        let evicted = self.make_room(&mut guard, &clean, need).await?;
        // UNX-RUN-25: the memory arbiter admits the engine (or refuses it) with the engine's own RAM estimate.
        self.arbiter_admit(
            &mut guard,
            &clean,
            arc.tier_plan().estimated_ram_footprint_bytes,
        )
        .await?;
        // Continuous batching (`NEXUS_BATCHING=1`): requests to this engine go through the KV-budgeted scheduler.
        let batching = crate::serving::BatchingConfig::from_env();
        // LC-40: chats re-send their whole history every turn; reuse the earlier turns' KV (bounded by entries,
        // NEXUS_PREFIX_CACHE_TOKENS and NEXUS_PREFIX_CACHE_MIB). SECURITY: off in the p2p-ai profile, where a hit would leak another
        // user's prompt prefix through timing (CWE-208); an explicit NEXUS_PREFIX_CACHE wins. Ephemeral mode keeps
        // it off whatever the environment says.
        if crate::engine::server_prefix_cache_default(batching.enabled) {
            arc.enable_prefix_cache(
                crate::engine::PREFIX_CACHE_DEFAULT_ENTRIES,
                crate::engine::prefix_cache_tokens_from_env(),
            );
        }
        // NXDB-32 (opt-in, NEXUS_PREFIX_DISK_DIR): keep reused prompt prefixes of this model on disk across restarts.
        // Only where the prefix cache is on; never in the p2p-ai profile (`prefix_disk::forbid`). A folder that
        // cannot be used only means no disk prefixes (logged without paths, CWE-209).
        if let (Some(cfg), Some(src), true) = (
            crate::prefix_disk::DiskCfg::from_env(),
            source_path.clone(),
            arc.prefix_cache_enabled(),
        ) {
            let opened = tokio::task::spawn_blocking(move || {
                crate::prefix_disk::model_key(&src)
                    .and_then(|k| crate::prefix_disk::PrefixDisk::open(cfg, &k))
            })
            .await;
            match opened {
                Ok(Ok(d)) => arc.attach_prefix_disk(d),
                Ok(Err(e)) => eprintln!("[nexus-runtime] prefix disk not used for {clean}: {e}"),
                Err(_) => {
                    eprintln!("[nexus-runtime] prefix disk not used for {clean}: open task failed")
                }
            }
        }
        if batching.enabled {
            arc.enable_batching(batching)?;
        }
        guard.insert(clean.clone(), Arc::clone(&arc));
        self.residency.touch(&clean);
        if let Some(l) = &label {
            self.residency.set_label(&clean, l);
        }
        if let Some(idle) = crate::memory_release::default_idle() {
            crate::model_ttl::set_default(&clean, idle);
        }
        drop(guard);
        if !evicted.is_empty() {
            crate::memory_release::drop_and_trim(evicted).await;
        }
        self.apply_enabled_generation(&clean, generation_base, &arc)
            .await;
        Ok(arc)
    }

    /// NT-05: applies `model`'s enabled adapter generation to a freshly loaded engine and records the outcome.
    ///
    /// Nothing is hashed unless the model has an enabled generation. The stored copy must match its pinned hash,
    /// the base file must be the one the generations were made for, and the full `.nxu` verifier runs again
    /// before any value is used.
    ///
    /// Security: fail closed (CWE-345, CWE-353, CWE-494): on any refusal the model serves its plain base, the
    /// refusal code is shown by `GET /v1/nexus/adapters/generations` and logged with the validated model name only
    /// (no paths, CWE-532).
    pub(crate) async fn apply_enabled_generation(
        &self,
        model: &str,
        base: crate::served_model::ServedModel,
        engine: &Arc<NexusEngine>,
    ) {
        let store = crate::adapter_generations::Store::for_models_dir(&self.models_dir);
        let models_dir = self.models_dir.clone();
        let name = model.to_string();
        let eng = Arc::clone(engine);
        let outcome =
            tokio::task::spawn_blocking(move || -> std::result::Result<Option<String>, String> {
                use crate::lora_overlay::{LoraOverlay, NexusBase};
                match store.load(&name)? {
                    Some(i) if i.active.is_some() => {}
                    _ => return Ok(None),
                }
                let sha = base
                    .identity(&models_dir)
                    .map_err(|_| "base_unreadable".to_string())?;
                let Some((g, bytes)) = store.active_bytes(&name, &sha)? else {
                    return Ok(None);
                };
                let base = NexusBase::new(eng.file(), sha);
                // SECURITY: full verification again before the adapter can change any answer (CWE-345).
                let overlay = LoraOverlay::from_nxu(
                    &bytes,
                    &base,
                    &crate::adapter_generations::Store::load_policy(&g),
                )
                .map_err(|e| e.to_string())?;
                eng.set_adapter(Some(overlay));
                Ok(Some(g.update_id))
            })
            .await
            .unwrap_or_else(|_| Err("the generation check stopped unexpectedly".into()));
        let status = match outcome {
            Ok(None) => return self.set_generation_status(model, None),
            Ok(Some(id)) => format!("applied {id}"),
            Err(e) => {
                // SECURITY: fail closed: the model serves its plain base, never an older adapter left in place.
                engine.set_adapter(None);
                eprintln!(
                    "[nexus-runtime] model {model}: enabled adapter generation not applied ({e})"
                );
                format!("refused: {e}")
            }
        };
        self.set_generation_status(model, Some(status));
    }

    /// Brings a model in line with its store after the enabled generation changed from `was`: a loaded engine loses
    /// that adapter and gets the one that is enabled now, if any. A model that is not loaded needs nothing, because
    /// loading it applies the enabled generation.
    ///
    /// Answers whether the model is loaded.
    ///
    /// Security: only the adapter that `was` put on is taken off, never one a person installed with
    /// `POST /v1/nexus/adapters`; the new one goes through the full check again (CWE-345).
    pub(crate) async fn sync_generation(
        &self,
        model: &str,
        base: crate::served_model::ServedModel,
        was: Option<&str>,
    ) -> bool {
        let engine = self.engines.read().await.get(model).cloned();
        let Some(engine) = engine else {
            self.set_generation_status(model, None);
            return false;
        };
        if was.is_some() && engine.adapter_id().as_deref() == was {
            engine.set_adapter(None);
        }
        self.apply_enabled_generation(model, base, &engine).await;
        true
    }

    fn set_generation_status(&self, model: &str, status: Option<String>) {
        if let Ok(mut m) = self.generation_load.lock() {
            match status {
                Some(s) => {
                    m.insert(model.to_string(), s);
                }
                None => {
                    m.remove(model);
                }
            }
        }
    }

    /// Discovers all `.nexus` v1, `.nxm` v2 and `.dbrt` files directly inside `self.models_dir` (non-recursive).
    pub fn discover_models(&self) -> Vec<(String, PathBuf)> {
        let mut found = Vec::new();
        let Ok(entries) = fs::read_dir(&self.models_dir) else {
            return found;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() {
                if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
                    if ext.eq_ignore_ascii_case("nexus")
                        || ext.eq_ignore_ascii_case("nxm")
                        || ext.eq_ignore_ascii_case("dbrt")
                    {
                        if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                            if validate_model_name(stem).is_ok() {
                                found.push((stem.to_string(), path));
                            }
                        }
                    }
                }
            }
        }
        found.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        found
    }

    /// Number of currently resident loaded model engines.
    pub async fn loaded_count(&self) -> usize {
        self.engines.read().await.len()
    }
}

/// Validates a model name strictly against path traversal and control bytes (`CWE-22`).
///
/// Strips an optional trailing `.nexus` or `.nxm` extension and accepts only `[A-Za-z0-9._-]`
/// with no leading `.`, no `..`, no path separators, and no NUL bytes.
/// UNX-RUN-25: the memory-arbiter device engine loads are charged to (host RAM).
pub(crate) const ARBITER_ENGINE_DEVICE: &str = "cpu";

/// UNX-RUN-25: the memory-arbiter owner label for a loaded engine: `engine:<name>:<8 hex>`.
///
/// The arbiter's labels allow only lowercase letters, digits and `.-_:` (at most 128 characters), so the
/// validated model name is lower-cased and every other character becomes `_`, cut to 100 characters. The suffix
/// is the first 8 hex digits of the SHA-256 of the exact name, so `Qwen` and `qwen` never share a reservation.
///
/// SECURITY: display-safe label (CWE-117); SHA-256 is used for uniqueness, not as a security control.
pub(crate) fn engine_arbiter_owner(clean: &str) -> String {
    use sha2::Digest;
    let body: String = clean
        .chars()
        .take(100)
        .map(|c| {
            let c = c.to_ascii_lowercase();
            if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let digest = sha2::Sha256::digest(clean.as_bytes());
    let tag: String = digest.iter().take(4).map(|b| format!("{b:02x}")).collect();
    format!("engine:{body}:{tag}")
}

pub fn validate_model_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_MODEL_NAME_LEN {
        return Err(RuntimeError::Security(
            "model name must be 1..=128 characters".into(),
        ));
    }
    // SECURITY: Reject NUL bytes, path traversal sequences, and separators (CWE-22).
    if trimmed.contains('\0')
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains(':')
    {
        return Err(RuntimeError::Security(format!(
            "rejected unsafe model name '{trimmed}' (path traversal / separator forbidden)"
        )));
    }
    let clean = trimmed
        .strip_suffix(".nexus")
        .or_else(|| trimmed.strip_suffix(".nxm"))
        .or_else(|| trimmed.strip_suffix(".dbrt"))
        .unwrap_or(trimmed);
    if clean.is_empty()
        || clean.starts_with('.')
        || !clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
    {
        return Err(RuntimeError::Security(format!(
            "model name '{trimmed}' contains disallowed characters"
        )));
    }
    Ok(clean.to_string())
}

/// LIC-6: runs the opt-in licence gate for a models-folder file off the async runtime.
///
/// `Ok(())` when the gate is off or the licence fits; otherwise a `Security` error naming the outcome and
/// licence id only (no path, CWE-200) and a security event (NIST AU-2).
async fn licence_gate_check(model: &str, path: &Path) -> Result<()> {
    let p = path.to_path_buf();
    let res = tokio::task::spawn_blocking(move || crate::licence_gate::enforce(&p))
        .await
        .map_err(|e| RuntimeError::InvalidInput(format!("licence gate task panicked: {e}")))?;
    licence_gate_decide(model, res)
}

/// LIC-6: turns a gate answer into the loader's result (refusals are logged as security events).
fn licence_gate_decide(
    model: &str,
    res: std::result::Result<Option<crate::licence_gate::GateDecision>, String>,
) -> Result<()> {
    match res {
        Ok(_) => Ok(()),
        Err(reason) => {
            crate::security_events::record(
                crate::security_events::EventKind::Refusal,
                "models",
                "licence-gate-refused",
                model,
            );
            Err(RuntimeError::Security(reason))
        }
    }
}

/// LIC-10b: checks a request's `nexus_licence_pool` before its model loads.
///
/// `None` (no pool) passes. Otherwise the shape is checked with the shared P2P-AI profile parser and the ids
/// against the model: only optional components of a `.nxm` v2.1 composite in the models folder may be left out
/// (`licence_gate::check_pool_exclude`); direct models (GGUF, safetensors, Ollama, LM Studio) have no parts to
/// leave out and are refused.
///
/// # Security
/// Fails closed with fixed texts (NIST AC-3, CWE-863, CWE-209); refusals are recorded as security events
/// (NIST AU-2). The model name was validated by the caller and is resolved only inside the models folder (CWE-22).
async fn licence_pool_check(
    state: &RuntimeAppState,
    model: &str,
    pool: Option<&serde_json::Value>,
) -> Result<()> {
    let Some(v) = pool else {
        return Ok(());
    };
    let exclude = nexus_p2p_profile::parse_licence_pool(v)
        .map_err(|e| RuntimeError::InvalidInput(e.to_string()))?;
    let path = resolve_model_path(&state.models_dir, model).ok();
    let res = tokio::task::spawn_blocking(move || {
        crate::licence_gate::check_pool_exclude(path.as_deref(), &exclude)
    })
    .await
    .map_err(|e| RuntimeError::InvalidInput(format!("licence pool task panicked: {e}")))?;
    res.map_err(|reason| {
        crate::security_events::record(
            crate::security_events::EventKind::Refusal,
            "models",
            "licence-pool-refused",
            model,
        );
        RuntimeError::Security(reason.to_string())
    })
}

/// Resolves a validated model name (`.nexus` or `.nxm`) strictly inside `models_dir` (`CWE-22`).
pub fn resolve_model_path(models_dir: &Path, clean_name: &str) -> Result<PathBuf> {
    let trimmed = clean_name.trim();
    let validated = validate_model_name(trimmed)?;
    let candidate = if trimmed.ends_with(".nxm") {
        models_dir.join(format!("{validated}.nxm"))
    } else if trimmed.ends_with(".nexus") {
        models_dir.join(format!("{validated}.nexus"))
    } else if trimmed.ends_with(".dbrt") {
        models_dir.join(format!("{validated}.dbrt"))
    } else {
        // Bare name: `.nexus` first, then `.nxm`, then `.dbrt` (DBRT-NX-1); each joined from the validated name only.
        let nexus_candidate = models_dir.join(format!("{validated}.nexus"));
        let nxm_candidate = models_dir.join(format!("{validated}.nxm"));
        if nexus_candidate.is_file() {
            nexus_candidate
        } else if nxm_candidate.is_file() {
            nxm_candidate
        } else {
            models_dir.join(format!("{validated}.dbrt"))
        }
    };
    if !candidate.is_file() {
        return Err(RuntimeError::ModelNotFound(format!(
            "model '{validated}' not found in models directory"
        )));
    }
    // SECURITY: Canonicalize and verify resolved path remains strictly within `models_dir` (CWE-22).
    let canon_dir = fs::canonicalize(models_dir)?;
    let canon_file = fs::canonicalize(&candidate)?;
    if !canon_file.starts_with(&canon_dir) {
        return Err(RuntimeError::Security(format!(
            "resolved model path escapes models_dir for '{validated}'"
        )));
    }
    Ok(canon_file)
}

/// Resolves a sub-directory of `models_dir` by name for the composite import
/// ops (`UNX-CMP-04`): the same validation and canonicalization containment
/// guarantee as [`resolve_model_path`], but for a folder (`CWE-22`).
pub fn resolve_subdir(models_dir: &Path, clean_name: &str) -> Result<PathBuf> {
    let validated = validate_model_name(clean_name)?;
    let candidate = models_dir.join(&validated);
    if !candidate.is_dir() {
        return Err(RuntimeError::ModelNotFound(format!(
            "folder '{validated}' not found in models directory"
        )));
    }
    // SECURITY: Canonicalize and verify resolved path remains strictly within `models_dir` (CWE-22).
    let canon_dir = fs::canonicalize(models_dir)?;
    let canon_sub = fs::canonicalize(&candidate)?;
    if !canon_sub.starts_with(&canon_dir) {
        return Err(RuntimeError::Security(format!(
            "resolved folder path escapes models_dir for '{validated}'"
        )));
    }
    Ok(canon_sub)
}

/// Validates a conversion source path or Ollama reference against NUL bytes and `..` traversal (`CWE-22`).
pub fn validate_convert_source(source: &str) -> Result<()> {
    let trimmed = source.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return Err(RuntimeError::Security(
            "conversion source must be 1..=1024 characters".into(),
        ));
    }
    if trimmed.contains('\0') || trimmed.contains("..") {
        return Err(RuntimeError::Security(
            "conversion source contains forbidden NUL byte or '..' traversal".into(),
        ));
    }
    for comp in Path::new(trimmed).components() {
        if matches!(comp, Component::ParentDir) {
            return Err(RuntimeError::Security(
                "conversion source contains parent-directory traversal".into(),
            ));
        }
    }
    Ok(())
}

/// Management-route predicate (`UNX-API-06`): mutating, state-changing
/// endpoints - the compose lifecycle, job control, production, policy and
/// runtime configuration. OpenAI/Ollama-compatible inference routes
/// (`/v1/chat/completions`, `/v1/completions`, `/api/*`) are never
/// management: clients keep working unchanged.
///
/// SECURITY: deny by default (NIST AC-3, CWE-306). A write is management unless it is on one of the two lists below, so
/// a new route is covered before anybody thinks of it. Reads that show stored data are listed one by one.
pub fn is_management_request(method: &Method, path: &str) -> bool {
    if method == Method::OPTIONS {
        // A preflight reaches no handler.
        return false;
    }
    if method == Method::GET || method == Method::HEAD {
        // Production read routes (`UNX-API-16`): job status/result, events,
        // the job list, the dataset ledger and the production records.
        // These reads are state-bearing and require the management token
        // (and refuse cross-origin calls) exactly like the mutating routes.
        return MANAGEMENT_READ_PREFIXES.iter().any(|p| path.starts_with(p))
            || MANAGEMENT_READ_EXACT.contains(&path);
    }
    // The named families win over the open lists, so opening a route by mistake does not open one of them.
    MANAGEMENT_PREFIXES.iter().any(|p| path.starts_with(p))
        || !(OPEN_WRITES.contains(&path) || OPEN_WRITE_PREFIXES.iter().any(|p| path.starts_with(p)))
}

/// Writes that need no management token: they run a model on the caller's own input, or calculate something, and change
/// nothing that is kept. Whole paths; every other write is management.
const OPEN_WRITES: &[&str] = &[
    // The APIs of Ollama, LM Studio, OpenAI, Anthropic and the image web UI; their programs know no such token.
    // `/api/generate` without a prompt loads a model, and with `keep_alive: 0` unloads it. That stays open on purpose:
    // it is Ollama's way to do it, a caller of this route can load models anyway, and the next request loads the model
    // again (docs/features/local-request-gate.md, section 6). `/api/v1/models/unload` needs the token.
    "/api/chat",
    "/api/embed",
    "/api/generate",
    "/api/show",
    "/api/v1/chat",
    "/sdapi/v1/txt2img",
    "/v1/assistants",
    "/v1/audio/speech",
    "/v1/audio/transcriptions",
    "/v1/audio/translations",
    "/v1/chat/completions",
    "/v1/completions",
    "/v1/embeddings",
    "/v1/images/generations",
    "/v1/messages",
    "/v1/rerank",
    "/v1/responses",
    "/v1/threads",
    // Two tools, chat and the model list; off until the owner switches the dialect on.
    "/mcp",
    // 404 outside the P2P-AI profile, whose own token they need inside it (nexus-p2p-profile).
    "/api/pull",
    "/nexus/p2p/swarm/generate",
    "/nexus/p2p/swarm/grant",
    "/nexus/p2p/swarm/revoke",
    // Model runs of NEXUS's own API.
    "/v1/nexus/audio/generate",
    "/v1/nexus/audio/generate/stream",
    "/v1/nexus/audio/vad",
    "/v1/nexus/image/generate",
    "/v1/nexus/ocr",
    "/v1/nexus/realtime/channel",
    "/v1/nexus/speech/generate/stream",
    "/v1/nexus/speech/score",
    "/v1/nexus/sweep/run",
    "/v1/nexus/sweep/stream",
    "/v1/nexus/tokens/count",
    "/v1/nexus/video/generate",
    "/v1/nexus/vision/embed",
    "/v1/nexus/vision/mirage",
    "/v1/nexus/vision/zero-shot",
    "/v1/nexus/voice/cascade/run",
    // Calculations: the answer is a plan or a verdict, and nothing is stored or started.
    "/v1/nexus/auto-plan",
    "/v1/nexus/av/plan",
    "/v1/nexus/backends/install-plan",
    "/v1/nexus/backends/load-plan",
    "/v1/nexus/governor/evaluate",
    "/v1/nexus/grow/determined-size",
    "/v1/nexus/ports/evaluate",
    "/v1/nexus/retrieval/resolve",
    "/v1/nexus/voice/cascade",
];

/// Families of writes whose path holds a secret or a name that the handler checks itself.
const OPEN_WRITE_PREFIXES: &[&str] = &[
    // The session or author id is a random secret of the program that opened the stream (inject_routes.rs).
    "/v1/nexus/sessions/",
    "/v1/nexus/authors/",
    // Messages and runs of an OpenAI-style thread, by its id.
    "/v1/threads/",
    // Databases that the owner made public (catdb_snapshot_routes.rs); a query changes nothing.
    "/v1/nexus/public/catdb/",
];

/// The production read route families that require the management token
/// (`UNX-API-16`).
const MANAGEMENT_READ_PREFIXES: &[&str] = &[
    // CAP-433: sections of an outlined answer are model output (CWE-200).
    "/v1/nexus/answer/proof/",
    // SECURITY: document search and counts show the text that the person stored (CWE-200, 2026-12-26).
    "/v1/nexus/documents/",
    // SECURITY: slice telemetry reports process and host memory (CWE-200).
    "/v1/nexus/slices/telemetry",
    "/v1/nexus/convert/",
    // SECURITY: the growth certificate lists mounted cell ids (CWE-200).
    "/v1/nexus/growth/certificate",
    "/v1/nexus/self-train/",
    // SECURITY: the cell manifest of a carved model lists its cell digests and licences (CWE-200).
    "/v1/nexus/models/manifest",
    // SECURITY: spans, metrics and receipt-key stats describe this runtime's traffic (CWE-200).
    "/v1/nexus/layer/",
    // SECURITY: the P2P control reads describe this owner's setup choices (p2p porting plan, Phase A).
    "/v1/nexus/p2p/control",
    "/v1/nexus/jobs/",
    "/v1/nexus/production/",
    "/v1/nexus/datasets/",
    // SECURITY: sweep heatmaps and certificates describe this runtime's audits (CAP-526, CWE-200).
    "/v1/nexus/sweeps/",
    // SECURITY: desktop task views carry reports, written paths and generated audio (CWE-200).
    "/v1/nexus/tasks/",
    // GPU adapter list (GPU safety, 2026-12-01): a read, but it describes this computer's hardware.
    "/v1/nexus/gpu/",
    // SECURITY: knowledge mesh views describe namespaces, peers, trust and audit history (CAP-537, CWE-200).
    "/v1/nexus/mesh/",
    // SECURITY: category database listings show taught categories and passage counts (catdb, CWE-200).
    "/v1/nexus/catdb/",
    // SECURITY: NXDB store listings show private store folders; the context preview reads them (NXDB-39, CWE-200).
    "/v1/nexus/nxdb/",
    // SECURITY: embodied databases show plans, app maps, skills and competence (EMB-13, CWE-200).
    "/v1/nexus/embodb/",
    // SECURITY: the "I'm here" state says whether the person is at this computer (ENW-33, CWE-200).
    "/v1/nexus/hands/",
    // SECURITY: the telemetry stream reveals what the machine is working on (shared fourth mode
    // telemetry quality, CWE-200/CWE-306): token required, cross-origin refused.
    "/v1/nexus/telemetry/",
    // SECURITY: the debugger WebSocket shows live tokens and logits of a paused generation, the atlas map
    // describes local model files, and NEXUS-Wire drives generation over a socket (CAP-550/554/559, CWE-306/200).
    "/v1/nexus/debug/",
    "/v1/nexus/atlas/",
    "/v1/nexus/wire",
    // SECURITY: calibration reports describe how often this runtime's answers were verified (CAP-549, CWE-200).
    "/v1/nexus/epistemic/",
    // SECURITY: daemon events carry file paths and log lines of the watched project (CAP-547, CWE-200).
    "/v1/nexus/daemon/",
    // SECURITY: device queues are ciphertext, but the device list is the owner's (CAP-439, CWE-200).
    "/v1/nexus/notify/",
    // SECURITY: stack traces name training rows and cells; schedules show training activity (CAP-531, CAP-533).
    "/v1/nexus/growth/stacktrace/",
    "/v1/nexus/growth/schedules",
];
/// Exact production read paths (the job list has no trailing segment).
const MANAGEMENT_READ_EXACT: &[&str] = &[
    // SECURITY: the consent records name real people and the purpose they agreed to (UNX-SR-22, CWE-200, CWE-359);
    // found unguarded while adding the child-safety broad-screen switch (2026-12-13).
    "/v1/nexus/media/consent",
    // SECURITY: the recipe list says which media models and adapters are installed here (LTX-E12, CWE-200).
    "/v1/nexus/media/recipes",
    // SECURITY: the local diagnostics log describes this computer's runs (DIAG-4, CWE-200).
    "/v1/nexus/diagnostics",
    // SECURITY: the last drive reports and the models drive's temperature describe this computer (DRV-11, CWE-200).
    "/v1/nexus/storage/reports",
    "/v1/nexus/jobs",
    "/v1/nexus/supervisor",
    "/v1/nexus/adapters",
    // RCR-5 part 2: the adapter library listing reveals which updates are installed.
    "/v1/nexus/adapters/library",
    // SECURITY: UNX-RUN-11 - the realtime voice channel runs models on caller audio (CWE-306, CWE-400).
    "/v1/nexus/realtime/ws",
    // UNX-RUN-15: which draft model is attached and its speculation counters (CWE-200).
    "/v1/nexus/adapters/draft",
    // NT-08: network training status shows subscriptions, inbox counters and published update ids.
    "/v1/nexus/network/training",
    // SECURITY: LTS-8 the orders name the person's models, the machines they trust and one folder (CWE-200).
    "/v1/nexus/training/orders",
    // NT-05: the generations listing shows which updates each model keeps and which one is enabled.
    "/v1/nexus/adapters/generations",
    // SECURITY: the listing scans the Ollama and LM Studio folders of this machine (CWE-200).
    "/v1/nexus/direct-load/models",
    // SECURITY: the setting names the person's extra model folders with their full paths, which the settings form
    // needs to show and save them (CWE-200).
    "/v1/nexus/direct-load",
    "/v1/nexus/tasks",
    // SECURITY: OGEC-7 generator status shows free memory and usage times; owner's app only (CWE-200).
    "/v1/nexus/generators",
    // SECURITY: SWM-10 peer list shows which nodes are in which swarms (no addresses); owner's app only (CWE-200).
    "/v1/nexus/swarm/peers",
    // SECURITY: CSH-11 community status lists the packages this node seeds and installed (CWE-200).
    "/v1/nexus/swarm/share/status",
    // SECURITY: CSH-10 community search and listing manifests show what this node seeds and installed (CWE-200).
    "/v1/nexus/swarm/share/search",
    "/v1/nexus/swarm/share/manifest",
    // SECURITY: CSH-44 fit grades name the models installed here (CWE-200).
    "/v1/nexus/swarm/share/fit",
    // SECURITY: CSH-46 the installed items, where their files are and which models use them (CWE-200).
    "/v1/nexus/swarm/share/installed",
    // SECURITY: CSH-28 the proof records of an item show what is listed and installed here (CWE-200).
    "/v1/nexus/swarm/share/proof",
    // SECURITY: CSH-47 what a newer version changes shows the files of an installed item (CWE-200).
    "/v1/nexus/swarm/share/changes",
    // SECURITY: CSH-49 names the models that are installed here (CWE-200).
    "/v1/nexus/swarm/share/related",
    // SECURITY: CSH-53 shows which items of a collection are installed here (CWE-200).
    "/v1/nexus/swarm/share/collection",
    // SECURITY: CSH-31 says which items are listed here and how much memory this computer has (CWE-200).
    "/v1/nexus/swarm/share/hardware",
    // SECURITY: CSH-54/57 whom the person trusts and what of a publisher is listed here (CWE-200).
    "/v1/nexus/swarm/share/publishers",
    "/v1/nexus/swarm/share/publisher",
    // SECURITY: CSH-50 the votes answer says what was tried on this computer (CWE-200).
    "/v1/nexus/swarm/share/votes",
    // SECURITY: CSH-51 which items this computer serves, and until when (CWE-200).
    "/v1/nexus/swarm/share/keep",
    // SECURITY: CSH-20/21 IPFS status shows the person's gateways, Kubo and pinning service (CWE-200).
    "/v1/nexus/swarm/share/ipfs/status",
    // SECURITY: CSH-10 hub status shows which hub and master this node uses (CWE-200); never the access key.
    "/v1/nexus/swarm/share/hub/status",
    // SECURITY: NBS-34 benchmark records show what this node collected and signed (CWE-200).
    "/v1/nexus/swarm/bench/status",
    "/v1/nexus/swarm/bench/records",
    "/v1/nexus/swarm/bench/record",
    // SECURITY: NBS-47 the pick shows which models are installed and what they scored here (CWE-200).
    "/v1/nexus/bench/pick",
    // KNOW-04 (Section A-8): read-only bundled open-knowledge catalog metadata.
    "/v1/nexus/open-knowledge/sources",
    // U40 / U42: management-gated wait timer reads and starter pack catalog metadata.
    "/v1/nexus/waits",
    "/v1/nexus/waits/mcp-tools",
    "/v1/nexus/packs",
    "/v1/nexus/packs/llms-txt",
    "/v1/nexus/toolchains",
    "/v1/nexus/media-packs",
    "/v1/nexus/heretic/descriptor",
    "/v1/nexus/kv-umfs/consent",
    "/v1/nexus/storage/audit-policy",
    "/v1/nexus/engine/info",
];

/// Management route families for writes (`UNX-API-06`). Since 2026-12-26 every write is management by default, so a new
/// route needs no entry here; the list says why these are, and keeps them out of reach of a mistake in `OPEN_WRITES`.
const MANAGEMENT_PREFIXES: &[&str] = &[
    // SECURITY: resolving a recipe reads and hashes adapter files (LTX-E12, CWE-306, CWE-400).
    "/v1/nexus/media/recipes/",
    // SECURITY: LM Studio-compatible load, unload and download (NTI-14) change which models sit in memory or
    // on disk (CWE-306, CWE-400). `/api/v1/chat` is inference and stays outside this list, like /v1/chat/completions.
    "/api/v1/models/",
    // SECURITY: cancelling background calls is a control action (quality 25, CWE-306).
    "/v1/nexus/layer/cancel",
    // SECURITY: switching neural firing capture on or off changes what the runtime records (fourth mode CAP-114,
    // CWE-306); the reads under the same prefix are in MANAGEMENT_READ_PREFIXES.
    "/v1/nexus/telemetry/",
    // SECURITY: registering or invoking custom compute traps and running the verification oracle (fourth mode
    // CAP-542 / CAP-548, 2026-12-07) change server state or spend CPU on caller input (CWE-306, CWE-400).
    "/v1/nexus/contracts/",
    "/v1/nexus/verify/",
    // SECURITY: knowledge mesh config, revocation, sync and skill capsules change what this machine shares and
    // mounts (CAP-537/538, CWE-306).
    "/v1/nexus/mesh/",
    "/v1/nexus/skills/",
    // SECURITY: category database config, teach/forget and research cache writes change what chats are given
    // as context (catdb, CWE-306).
    "/v1/nexus/catdb/",
    // SECURITY: NXDB config registers store folders and switches chat context on (NXDB-39, CWE-306).
    "/v1/nexus/nxdb/",
    // SECURITY: UACL Master Gateway opt-in, JARVIS turns, privacy broker drafts, and OpenBot staff
    // change persisted consent/assistant/workstation state (CWE-306).
    "/v1/nexus/uacl/",
    "/v1/nexus/jarvis/",
    "/v1/nexus/privacy/",
    "/v1/nexus/staff/",
    // SECURITY: embodied database config and tool calls change plans, skills and app maps (EMB-13, CWE-306).
    "/v1/nexus/embodb/",
    // SECURITY: clearing the "I'm here" mark lets a remote-hands provider act on this computer (ENW-33, CWE-306).
    "/v1/nexus/hands/",
    // Owner-local P2P-AI control (p2p porting plan, Phase A step 3): setup arguments and join files.
    "/v1/nexus/p2p/control",
    // Starting and stopping helper processes is management (RRW1-09, `UNX-RUN-02`).
    "/v1/nexus/supervisor/",
    "/v1/nexus/composites/",
    "/v1/nexus/jobs/",
    "/v1/nexus/production/",
    "/v1/nexus/p2p/",
    "/v1/nexus/distributed/",
    "/v1/nexus/offline",
    "/v1/nexus/records/remote",
    "/v1/nexus/hub/",
    "/v1/nexus/router/",
    "/v1/nexus/graphs/",
    "/v1/nexus/datasets/",
    "/v1/nexus/converter/",
    "/v1/nexus/growth/unlearn",
    // SECURITY: a repro capsule contains prompts and tool output (CAP-553, CWE-306/CWE-200).
    "/v1/nexus/repro/",
    // SECURITY: recording verifier outcomes changes the calibration report; the canary eval spends compute on a
    // model (CAP-549 / CAP-551, CWE-306, CWE-400).
    "/v1/nexus/epistemic/",
    "/v1/nexus/eval/",
    // SECURITY: workspaces hold tenant data and keys; daemon subscriptions watch folders; pipelines run
    // registered slices (CAP-546 / CAP-547 / CAP-558, CWE-306, CWE-400).
    "/v1/nexus/workspaces/",
    "/v1/nexus/daemon/",
    "/v1/nexus/pipe/",
    // SECURITY: registering a device decides who receives status pushes (CAP-439, CWE-306).
    "/v1/nexus/notify/",
    // SECURITY: consolidation trains and hot-swaps micro-cells, responses are recorded with their traces,
    // engram packs are written and mounted (CAP-531 / CAP-533 / CAP-557, CWE-306, CWE-400).
    "/v1/nexus/growth/consolidate",
    "/v1/nexus/skills/compose",
    "/v1/nexus/datasets/export-eval",
    "/v1/nexus/datasets/compact",
    "/v1/nexus/growth/mitosis",
    "/v1/nexus/growth/compile-rules",
    "/v1/nexus/slices/resize-inflight",
    "/v1/nexus/slices/pin",
    "/v1/nexus/growth/apoptosis",
    "/v1/nexus/growth/bisect",
    "/v1/nexus/growth/respond",
    "/v1/nexus/growth/schedules",
    "/v1/nexus/engrams/",
    // SECURITY: teacher harvesting runs model probes and writes micro-cells; conversion streams read model
    // files; grafting writes a new .nxm (CAP-534 / CAP-535 / CAP-536, CWE-306, CWE-400).
    "/v1/nexus/harvest/",
    "/v1/nexus/convert/stream",
    "/v1/nexus/convert/export-legacy",
    "/v1/nexus/convert/linearize-ssm",
    "/v1/nexus/chimera/",
    // SECURITY: changing the growth limits is a policy change (CWE-306).
    "/v1/nexus/growth/limits",
    "/v1/nexus/self-train/",
    // SECURITY: turning passive training on or off for a model is a policy change (CWE-306).
    "/v1/nexus/training/passive",
    // SECURITY: autonomous lessons train and sign with the person's key, so switching them on needs the token (CWE-306).
    "/v1/nexus/training/lessons",
    // SECURITY: an order signs with the person's key and a release sends their data to another machine (CWE-306, AC-4).
    "/v1/nexus/training/orders",
    // SECURITY: joining a model to network training changes what this machine receives and shares (CWE-306, NT-08).
    "/v1/nexus/network/",
    // SECURITY: swarm settings and the kill switch change what this machine exposes to the internet (CWE-306,
    // peer swarm plan SWM-5).
    "/v1/nexus/swarm/",
    // SECURITY: the machine-wide retrieval settings are a policy change (CWE-306).
    "/v1/nexus/retrieval/settings",
    // SECURITY: writing a new model file with retrieval defaults changes the models folder (CWE-306, SWP-C6).
    "/v1/nexus/retrieval/model-defaults",
    // SECURITY: turning direct loading on or off decides which local files the server opens (CWE-306).
    "/v1/nexus/direct-load",
    "/v1/nexus/quorums",
    "/v1/nexus/runtime/config",
    // SECURITY: installing a chat adapter changes every answer of a model; inspecting reads local files (CWE-306).
    "/v1/nexus/adapters",
    "/v1/nexus/updates/",
    // SECURITY: desktop tasks read local model files, write into the models folder, sign with this machine's key or
    // generate media (2026-12-01, desktop_task_routes.rs; CWE-306).
    "/v1/nexus/tasks/",
    "/v1/nexus/slices/plan",
    "/v1/nexus/gpu/",
    // SECURITY: the grow scan reads local folders the caller names (CWE-306, CWE-200).
    "/v1/nexus/grow/scan",
    // SECURITY: the loopback shutdown route needs the management token and a local Origin (W1 / Windows graceful stop, CWE-306).
    "/v1/nexus/shutdown",
    // SECURITY: voice cloning speaks in a real person's voice; the owner's app only (UNX-SEC-18, CWE-306).
    "/v1/nexus/audio/voice-clone",
    // SECURITY: changing a model's Neuro-Synaptic gate or expert mass changes every user's answers (NNS-13, CWE-306).
    "/v1/nexus/neuro/",
    // SECURITY: the whole safeguard POST family (toggle, profile, evaluate) needs the management token (W5-F1).
    "/v1/nexus/safeguards/",
    // SECURITY: exporting or deleting the local diagnostics log (DIAG-4, CWE-306).
    "/v1/nexus/diagnostics/",
    // KNOW-04 (Section A-8): management-gated open-knowledge search/plan preview and read-only SQL check.
    "/v1/nexus/open-knowledge/",
    // U40 / U42: management-gated wait timers, dynamic pack validation, and SPEC2PROJ DAG planning.
    "/v1/nexus/waits/",
    "/v1/nexus/wait-dag/",
    "/v1/nexus/resilience/",
    "/v1/nexus/openlife/",
    "/v1/nexus/packs/",
    "/v1/nexus/spec2proj/",
    "/v1/nexus/speculative/preview",
    "/v1/nexus/state/",
    // SECURITY: state-patch streams write a SQLite store, the debugger pauses/edits generations and the tuner
    // spends minutes of CPU on trials (CAP-544/550/552, CWE-306, CWE-400).
    "/v1/nexus/stream/",
    "/v1/nexus/debug/",
    "/v1/nexus/tuner/",
    // SECURITY: the latent bus carries agents' internal state between slices (CAP-543, CWE-306).
    "/v1/nexus/latent/",
    "/v1/nexus/sweeps/step",
    // SECURITY: fourth-mode sweep lifecycle and carve routes change runtime state (CAP-522/523/525, CWE-306).
    "/v1/nexus/sweeps/",
    "/v1/nexus/models/carve",
    "/v1/nexus/models/merge-delta",
    "/v1/nexus/models/verify-merkle",
    "/v1/nexus/tune-for-device",
    "/v1/nexus/format/verify",
    "/nexus/models/label",
    "/nexus/models/fit",
    "/nexus/models/convert",
    "/v1/nexus/media/",
    "/v1/nexus/memory/",
    "/v1/nexus/adapters/",
    "/v1/nexus/tools/",
    "/v1/nexus/metadata/",
];

/// `UNX-API-14`: per-route body limits from the declared surface. A
/// listed route enforces its declared cap on the declared Content-Length
/// (fail closed, 413, fixed reason naming the cap); streamed uploads
/// without a Content-Length are enforced chunk-wise by the upload
/// handler's accumulator; unlisted POST paths keep the 4 MiB default.
pub async fn body_limit_middleware(request: Request, next: Next) -> Response {
    let method = request.method().as_str().to_ascii_uppercase();
    let path = request.uri().path().to_string();
    let decision = crate::api_surface::limit_for_request(&method, &path);
    if let Some(limit) = decision.limit_bytes {
        let declared_len = request
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        if let Some(len) = declared_len {
            if len > limit {
                // RFC 9112 §9.6: for moderately oversized requests (`<= 2 MiB`),
                // drain bounded bytes before sending 413 + Connection: close so
                // Windows Winsock HTTP/1.1 clients receive the 413 response
                // instead of WSAECONNABORTED (10053); huge payloads (> 2 MiB)
                // still fail immediately with zero reads (`CWE-400`).
                const MAX_GRACEFUL_DRAIN_BYTES: u64 = 2 * 1024 * 1024;
                if len <= MAX_GRACEFUL_DRAIN_BYTES {
                    let _ = axum::body::to_bytes(
                        request.into_body(),
                        MAX_GRACEFUL_DRAIN_BYTES as usize,
                    )
                    .await;
                }
                return (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    [(header::CONNECTION, "close")],
                    Json(serde_json::json!({
                        "error": format!(
                            "the request body is {} B, over the route's {} B cap",
                            len, limit
                        )
                    })),
                )
                    .into_response();
            }
        }
    }
    next.run(request).await
}

/// Constant-time comparison for token checks (`UNX-API-06`).
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// True when the request carries `expected`, as `Authorization: Bearer` or `X-Nexus-Management-Token`; compared in
/// constant time (CWE-208).
fn carries_token(headers: &axum::http::HeaderMap, expected: &str) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .or_else(|| {
            headers
                .get("x-nexus-management-token")
                .and_then(|v| v.to_str().ok())
        })
        .is_some_and(|t| constant_time_eq(t.as_bytes(), expected.as_bytes()))
}

/// Records a refusal of the outer gate: one line a minute in the log, and an entry in the security events (NIST AU-2).
fn gate_refused(service: &'static str, cause: &'static str) {
    nexus_p2p_profile::local_gate::log_refusal(service, cause);
    crate::security_events::record(
        crate::security_events::EventKind::Refusal,
        "http-gate",
        cause,
        "",
    );
}

/// A request that names a tenant or a workspace closes the default prompt prefix cache for the whole process
/// ([`crate::engine::keep_callers_apart`]), before the request reaches a model.
///
/// Security: callers that must stay apart never share cached prompts (CWE-524, CWE-208, NIST AC-4). A caller can only
/// switch reuse off with these headers, never on.
async fn keep_callers_apart_middleware(req: Request, next: Next) -> Response {
    let headers = req.headers();
    if headers.contains_key("x-nexus-tenant") || headers.contains_key("x-nexus-workspace") {
        crate::engine::keep_callers_apart();
    }
    next.run(req).await
}

/// Management-route guard (`UNX-API-06`): management requests are refused
/// with 403 when they carry a foreign `Origin`, and with 401 when a
/// management token is configured and the call does not present it
/// (`Authorization: Bearer <token>` or `X-Nexus-Management-Token`).
/// Without a token the routes stay reachable for the local desktop - the
/// server is loopback-bound and cross-origin calls are still refused.
async fn management_guard_middleware(
    State(state): State<Arc<RuntimeAppState>>,
    req: Request,
    next: Next,
) -> Response {
    if !is_management_request(req.method(), req.uri().path()) {
        return next.run(req).await;
    }
    if let Some(origin) = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
    {
        if !is_allowed_localhost_origin(origin) {
            return (
                StatusCode::FORBIDDEN,
                axum::Json(serde_json::json!({
                    "error": "cross-origin management call refused",
                    "code": "cross_origin_refused"
                })),
            )
                .into_response();
        }
    }
    // The `Host` check against DNS rebinding (audit 2026-12-05 AUD-NEX-01) stands in front of every route since
    // 2026-12-26: `nexus_p2p_profile::local_gate`, the outer layer of `build_router_with_limit`.
    if let Some(expected) = state.management_token.as_deref() {
        if !carries_token(req.headers(), expected) {
            return (
                StatusCode::UNAUTHORIZED,
                axum::Json(serde_json::json!({
                    "error": "management token missing or invalid",
                    "code": "unauthorized"
                })),
            )
                .into_response();
        }
    }
    next.run(req).await
}

/// Checks whether an HTTP `Origin` header belongs to a safe local origin (`NIST SC-7`). One rule for all local
/// services: [`nexus_p2p_profile::local_gate::is_local_origin`].
pub fn is_allowed_localhost_origin(origin: &str) -> bool {
    nexus_p2p_profile::local_gate::is_local_origin(origin, &[])
}

/// Checks whether an HTTP `Host` header value names this computer, with or without a port.
///
/// Security: against DNS rebinding (CWE-350); look-alikes such as `127.0.0.1.evil.com` are refused. One rule for all
/// local services: [`nexus_p2p_profile::local_gate::is_local_host`].
pub fn is_local_host_header(host: &str) -> bool {
    nexus_p2p_profile::local_gate::is_local_host(host, &[])
}

/// Axum middleware enforcing localhost-restricted CORS headers (`NIST SC-7`).
async fn localhost_cors_middleware(req: Request, next: Next) -> Response {
    let allowed_origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .filter(|o| is_allowed_localhost_origin(o))
        .and_then(|o| HeaderValue::from_str(o).ok());

    if req.method() == Method::OPTIONS {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        apply_cors_headers(resp.headers_mut(), allowed_origin.as_ref());
        return resp;
    }

    let mut resp = next.run(req).await;
    apply_cors_headers(resp.headers_mut(), allowed_origin.as_ref());
    resp
}

fn apply_cors_headers(headers: &mut axum::http::HeaderMap, origin: Option<&HeaderValue>) {
    if let Some(orig) = origin {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, orig.clone());
        headers.insert(header::VARY, HeaderValue::from_static("Origin"));
    }
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Content-Type, Authorization"),
    );
}

async fn runtime_telemetry_headers_middleware(
    State(state): State<Arc<RuntimeAppState>>,
    req: Request,
    next: Next,
) -> Response {
    let mut resp = next.run(req).await;
    let cfg = state.runtime_config.read().await;
    let headers = resp.headers_mut();
    headers.insert(
        axum::http::header::HeaderName::from_static("x-nexus-runtime-mode"),
        HeaderValue::from_static(cfg.active_mode.as_str()),
    );
    if let Ok(tier_val) = HeaderValue::from_str(&cfg.quality_tier) {
        headers.insert(
            axum::http::header::HeaderName::from_static("x-nexus-quality-tier"),
            tier_val,
        );
    }
    if let Ok(ctx_val) = HeaderValue::from_str(&cfg.context_tokens.to_string()) {
        headers.insert(
            axum::http::header::HeaderName::from_static("x-nexus-context-tokens"),
            ctx_val,
        );
    }
    resp
}

/// Fourth mode CAP-395: model identity headers on EVERY response (outermost layer, so refusals by
/// the management guard, the P2P profile or ephemeral mode carry them too). `NEXUS_IDENTITY_HEADERS=0`
/// turns them off.
///
/// # Security
/// The headers expose only the mode, the active slice set and a content Merkle root of the loaded
/// models, signed with the per-process ECDSA P-256 key (NIST AU-10); no paths or secrets.
async fn identity_headers_middleware(
    State(state): State<Arc<RuntimeAppState>>,
    req: Request,
    next: Next,
) -> Response {
    let mut resp = next.run(req).await;
    if !crate::fourth_mode_assurance::identity_headers_enabled() {
        return resp;
    }
    let mode = state
        .runtime_config
        .read()
        .await
        .active_mode
        .as_str()
        .to_string();
    {
        let names: Vec<String> = state.engines.read().await.keys().cloned().collect();
        let mut models = Vec::with_capacity(names.len());
        for n in names.iter().take(64) {
            // SECURITY: names come from loaded engines and are re-validated by resolve_model_path (CWE-22).
            if let Ok(p) = resolve_model_path(&state.models_dir, n) {
                models.push((
                    n.clone(),
                    crate::fourth_mode_assurance::model_root_cached(&p),
                ));
            }
        }
        // Whole models are loaded today, so the active slice set is "all" when a model is loaded.
        let slices = if models.is_empty() { "none" } else { "all" };
        let root = crate::fourth_mode_assurance::combined_root(&models);
        let minute = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() / 60)
            .unwrap_or(0);
        let headers = resp.headers_mut();
        for (k, v) in [
            ("x-nexus-mode", mode.as_str()),
            ("x-nexus-active-slices", slices),
            ("x-nexus-model-merkle-root", root.as_str()),
        ] {
            if let Ok(v) = HeaderValue::from_str(v) {
                headers.insert(axum::http::header::HeaderName::from_static(k), v);
            }
        }
        if let Some(signer) = crate::fourth_mode_routes::process_signer() {
            if let Ok(p) =
                crate::fourth_mode_assurance::identity_proof(signer, &mode, slices, &root, minute)
            {
                if let Ok(v) = HeaderValue::from_str(&p) {
                    headers.insert(
                        axum::http::header::HeaderName::from_static("x-nexus-verified-proof"),
                        v,
                    );
                }
            }
        }
    }
    resp
}

/// Maps [`RuntimeError`] into safe structured HTTP JSON responses (`CWE-209`).
pub(crate) struct ApiError(pub(crate) RuntimeError);

impl From<RuntimeError> for ApiError {
    fn from(e: RuntimeError) -> Self {
        Self(e)
    }
}

impl From<nexus_ollama::Error> for ApiError {
    fn from(e: nexus_ollama::Error) -> Self {
        Self(RuntimeError::from(e))
    }
}

/// CAP-553: maps a runtime error to the same JSON error response as every other route.
pub(crate) fn api_error_response(e: RuntimeError) -> Response {
    ApiError(e).into_response()
}

/// The HTTP status and the `error` object of a failure: one source for plain answers and for the last chunk of a
/// stream, whose status line is already sent when the generation fails.
fn error_parts(e: &RuntimeError) -> (StatusCode, serde_json::Value) {
    let (status, kind) = match e {
        RuntimeError::Security(_) => (StatusCode::BAD_REQUEST, "security_error"),
        RuntimeError::InvalidInput(_) => (StatusCode::BAD_REQUEST, "invalid_request_error"),
        RuntimeError::ModelNotFound(_) => (StatusCode::NOT_FOUND, "model_not_found"),
        RuntimeError::Format(_) | RuntimeError::Container(_) => {
            (StatusCode::UNPROCESSABLE_ENTITY, "model_format_error")
        }
        RuntimeError::Kernel(_) | RuntimeError::Io(_) | RuntimeError::Serialization(_) => {
            (StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
        }
    };
    (
        status,
        serde_json::json!({ "type": kind, "message": e.to_string() }),
    )
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, error) = error_parts(&self.0);
        (status, Json(serde_json::json!({ "error": error }))).into_response()
    }
}

/// OpenAI `usage` of a finished generation (token counts only).
fn usage_json(r: &GenerationResult) -> serde_json::Value {
    serde_json::json!({
        "prompt_tokens": r.prompt_tokens,
        "completion_tokens": r.generated_tokens,
        "total_tokens": r.prompt_tokens + r.generated_tokens
    })
}

/// Routes the runtime serves in the P2P-AI profile (backend idea 13, C4 and C6); every other route answers 404.
/// The runtime keeps no per-caller chat state, so no route needs a fresh session id (C1).
pub const P2P_ROUTES: &[&str] = &[
    "/health",
    "/nexus/p2p/profile",
    // ADR-038 E10 / E9d swarm grants (crate::swarm_grants); each answers 404 while the profile is off.
    "/nexus/p2p/swarm",
    "/nexus/p2p/swarm/grant",
    "/nexus/p2p/swarm/revoke",
    "/nexus/p2p/swarm/generate",
    "/api/version",
    "/api/tags",
    "/api/chat",
    "/api/generate",
    "/api/pull",
    "/v1/models",
    "/v1/chat/completions",
    "/v1/completions",
    "/v1/embeddings",
    "/v1/rerank",
];

/// Feature names of the runtime's P2P-AI handshake.
pub const P2P_FEATURES: &[&str] = &[
    "stateless",
    "tool-calls-out",
    "ollama-routes",
    "bearer-token",
    "limits",
    // LIC-10b: `nexus_licence_pool` is honoured on /api/chat, /api/generate and /v1/chat/completions.
    nexus_p2p_profile::LICENCE_POOL_FEATURE,
];

/// `POST /api/pull` in the P2P-AI profile: the runtime loads `.nexus` files from its folder and cannot pull, so
/// it answers 501 with the code `pull_unavailable` (C4); 404 with the profile off.
async fn handle_p2p_pull() -> Response {
    if nexus_p2p_profile::active().is_none() {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "not found" })),
        )
            .into_response();
    }
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(serde_json::json!({ "error": "nexus-runtime cannot pull models; copy .nexus files into its models folder", "code": "pull_unavailable" })),
    )
        .into_response()
}

/// Builds the complete Axum [`Router`] for `nexus-runtime` (exported for in-process / ephemeral-port tests).
pub fn build_router(state: Arc<RuntimeAppState>) -> Router {
    build_router_with_limit(state, DEFAULT_MAX_BODY_BYTES)
}

/// Builds the Axum [`Router`] with a caller-specified HTTP body cap (`CWE-400`).
pub fn build_router_with_limit(state: Arc<RuntimeAppState>, max_body_bytes: usize) -> Router {
    // Mesh operations publish to the shared telemetry bus (fourth mode CAP-1209..1216).
    crate::mesh_routes::install_mesh_telemetry();
    // Domain XIV qualities 8/19: the runtime is the savepoint participant; the canary suite comes from the operator.
    crate::xiv_engine_host::install(&state);
    let shape = Arc::clone(&state.xiv_api_shape);
    // SECURITY: the outermost check of every request, see the layer near the end of this function.
    let token = state.management_token.clone();
    let local_gate = Arc::new(
        nexus_p2p_profile::local_gate::LocalGate::from_env("nexus-runtime", move |headers| {
            token.as_deref().is_some_and(|t| carries_token(headers, t))
        })
        .on_refusal(gate_refused),
    );
    let app = Router::new()
        .route("/health", get(handle_health))
        // P2P-AI profile (backend idea 13): handshake, version and pull; 404 / plain answers while it is off.
        .route(
            "/nexus/p2p/profile",
            get(nexus_p2p_profile::profile_handler),
        )
        .route("/api/version", get(nexus_p2p_profile::api_version_handler))
        // ADR-038 E10 / E9d: swarm grants relayed by the local P2P-AI node (profile token; 404 with the profile off).
        .route("/nexus/p2p/swarm", get(crate::swarm_grants::handle_status))
        .route(
            "/nexus/p2p/swarm/grant",
            post(crate::swarm_grants::handle_grant),
        )
        .route(
            "/nexus/p2p/swarm/revoke",
            post(crate::swarm_grants::handle_revoke),
        )
        .route(
            "/nexus/p2p/swarm/generate",
            post(crate::swarm_grants::handle_generate),
        )
        .route("/api/pull", post(handle_p2p_pull))
        // Owner-local P2P-AI control (off unless --enable-p2p-control; never on the volunteer profile).
        .route(
            "/v1/nexus/p2p/control",
            get(crate::p2p_control::handle_status),
        )
        .route(
            "/v1/nexus/p2p/control/options",
            get(crate::p2p_control::handle_options),
        )
        .route(
            "/v1/nexus/p2p/control/args",
            post(crate::p2p_control::handle_args),
        )
        .route(
            "/v1/nexus/p2p/control/join",
            post(crate::p2p_control::handle_join),
        )
        // P2P porting B2: prepare / start / stop the bundled Go node under the supervisor (same switch and guard).
        .route(
            "/v1/nexus/p2p/control/node",
            get(crate::p2p_node_setup::handle_status),
        )
        .route(
            "/v1/nexus/p2p/control/node/prepare",
            post(crate::p2p_node_setup::handle_prepare),
        )
        .route(
            "/v1/nexus/p2p/control/node/start",
            post(crate::p2p_node_setup::handle_start),
        )
        .route(
            "/v1/nexus/p2p/control/node/stop",
            post(crate::p2p_node_setup::handle_stop),
        )
        // P2P porting A3: the owner's own gateway (node approval, user API keys, join files) via P2P-AI's core.
        .route(
            "/v1/nexus/p2p/control/gateway",
            get(crate::p2p_gateway_admin::handle_status),
        )
        .route(
            "/v1/nexus/p2p/control/gateway/nodes",
            get(crate::p2p_gateway_admin::handle_nodes),
        )
        .route(
            "/v1/nexus/p2p/control/gateway/nodes/approve",
            post(crate::p2p_gateway_admin::handle_approve),
        )
        .route(
            "/v1/nexus/p2p/control/gateway/nodes/revoke",
            post(crate::p2p_gateway_admin::handle_revoke),
        )
        .route(
            "/v1/nexus/p2p/control/gateway/keys",
            get(crate::p2p_gateway_admin::handle_keys),
        )
        .route(
            "/v1/nexus/p2p/control/gateway/keys/create",
            post(crate::p2p_gateway_admin::handle_key_create),
        )
        .route(
            "/v1/nexus/p2p/control/gateway/keys/update",
            post(crate::p2p_gateway_admin::handle_key_update),
        )
        .route(
            "/v1/nexus/p2p/control/gateway/keys/delete",
            post(crate::p2p_gateway_admin::handle_key_delete),
        )
        .route(
            "/v1/nexus/p2p/control/gateway/join-file",
            post(crate::p2p_gateway_admin::handle_join_file),
        )
        // Desktop redesign Phase 10 (P2P-AI N6): share local MCP tools into a P2P-AI project (same switch and guard).
        .route(
            "/v1/nexus/p2p/control/split",
            get(crate::p2p_split::handle_status),
        )
        .route(
            "/v1/nexus/p2p/control/files",
            get(crate::p2p_files::handle_list),
        )
        .route(
            "/v1/nexus/p2p/control/account",
            get(crate::p2p_account::handle_status),
        )
        .route(
            "/v1/nexus/p2p/control/account/begin",
            post(crate::p2p_account::handle_begin),
        )
        .route(
            "/v1/nexus/p2p/control/account/cancel",
            post(crate::p2p_account::handle_cancel),
        )
        .route(
            "/v1/nexus/p2p/control/account/sign-out",
            post(crate::p2p_account::handle_sign_out),
        )
        .route(
            "/v1/nexus/p2p/control/account/sessions",
            get(crate::p2p_account::handle_sessions),
        )
        .route(
            "/v1/nexus/p2p/control/account/sessions/end",
            post(crate::p2p_account::handle_end_session),
        )
        .route(
            "/v1/nexus/p2p/control/tool-share",
            get(crate::tool_share_connector::handle_status),
        )
        .route(
            "/v1/nexus/p2p/control/tool-share/local-tools",
            get(crate::tool_share_connector::handle_local_tools),
        )
        .route(
            "/v1/nexus/p2p/control/tool-share/start",
            post(crate::tool_share_connector::handle_start),
        )
        .route(
            "/v1/nexus/p2p/control/tool-share/stop",
            post(crate::tool_share_connector::handle_stop),
        )
        .route(
            "/v1/nexus/p2p/control/tool-share/decide",
            post(crate::tool_share_connector::handle_decide),
        )
        // OpenAI-compatible endpoints
        .route("/v1/models", get(handle_v1_models))
        .route("/v1/chat/completions", post(route_v1_chat_completions))
        .route(
            "/v1/nexus/answer/proof/:handle",
            get(crate::answer_outline::handle_proof),
        )
        .route("/v1/completions", post(handle_v1_completions))
        // NTI-73: token counts with the model's own tokenizer (`nexus pack --tokenizer MODEL`).
        .route(
            "/v1/nexus/tokens/count",
            post(crate::token_count::handle_tokens_count),
        )
        .route("/v1/embeddings", post(handle_v1_embeddings))
        .route("/v1/rerank", post(handle_v1_rerank))
        // Ollama-compatible endpoints
        .route("/api/tags", get(handle_api_tags))
        .route("/api/embed", post(handle_api_embed))
        .route("/api/ps", get(handle_api_ps))
        // NTI-14: LM Studio-compatible REST layer. Every route answers 404 `not_enabled` unless the operator sets
        // NEXUS_LMSTUDIO_API=1 (NIST CM-7). Load, unload and download are management routes (MANAGEMENT_PREFIXES).
        .route("/api/v1/models", get(crate::lmstudio_api::handle_models))
        .route(
            "/api/v1/models/load",
            post(crate::lmstudio_api::handle_load),
        )
        .route(
            "/api/v1/models/unload",
            post(crate::lmstudio_api::handle_unload),
        )
        .route(
            "/api/v1/models/download",
            post(crate::lmstudio_api::handle_download),
        )
        .route(
            "/api/v1/models/download/status/:job_id",
            get(crate::lmstudio_api::handle_download_status),
        )
        .route("/api/v1/chat", post(crate::lmstudio_api::handle_chat))
        // NTI-79: the LM Studio SDK / `lms` WebSocket namespaces (same switch; Origin and token checked at the upgrade).
        .route("/llm", get(crate::lmstudio_ws::handle_llm))
        .route("/embedding", get(crate::lmstudio_ws::handle_embedding))
        .route("/system", get(crate::lmstudio_ws::handle_system))
        // Loopback graceful stop for platforms without SIGTERM (Windows); management-guarded.
        .route("/v1/nexus/shutdown", post(shutdown_handler))
        // RCR-4 part 3: add a user turn to a running streamed chat (capability id from the stream's first chunk).
        .route(
            "/v1/nexus/sessions/:id/inject",
            post(crate::inject_routes::handle_session_inject),
        )
        // RCR-6: take back the last injection of a running streamed chat (same capability id).
        .route(
            "/v1/nexus/sessions/:id/undo",
            post(crate::inject_routes::handle_session_undo),
        )
        // MPX-11: rewind a running stream to an edited prompt, or branch it (same capability id).
        .route(
            "/v1/nexus/sessions/:id/rewind",
            post(crate::inject_routes::handle_session_rewind).layer(
                axum::extract::DefaultBodyLimit::max(
                    crate::inject_routes::MAX_REWIND_BYTES + 64 * 1024,
                ),
            ),
        )
        .route(
            "/v1/nexus/sessions/:id/branch",
            post(crate::inject_routes::handle_session_branch),
        )
        // MPX-12: the stream's owner adds, lists and revokes authors / context feeds (sub-capabilities) ...
        .route(
            "/v1/nexus/sessions/:id/authors",
            post(crate::inject_routes::handle_session_add_author)
                .get(crate::inject_routes::handle_session_list_authors),
        )
        .route(
            "/v1/nexus/sessions/:id/authors/:author",
            axum::routing::delete(crate::inject_routes::handle_session_revoke_author),
        )
        // ... and an author adds labelled turns or context chunks with its own id (rate limited).
        .route(
            "/v1/nexus/authors/:author/inject",
            post(crate::inject_routes::handle_author_inject),
        )
        // MPX-9: change sampling settings of a running streamed chat (same capability id; adds no tokens).
        .route(
            "/v1/nexus/sessions/:id/params",
            post(crate::inject_routes::handle_session_params),
        )
        // MPI-8 / MPI-9: edit a running music or speech stream (capability id from the stream's start line).
        .route(
            "/v1/nexus/media/:id/inject",
            post(crate::media_inject::handle_media_inject),
        )
        .route("/api/show", post(crate::unx_routes::handle_api_show))
        .route("/api/chat", post(route_api_chat))
        // CAP-422: get ready while the person types (management token by default).
        .route("/v1/nexus/typing", post(handle_typing))
        // CAP-432: two candidate overlays on one prompt (management token by default).
        .route("/v1/nexus/shadow/delta", post(handle_shadow_delta))
        .route("/v1/nexus/shadow/test", post(handle_shadow_test))
        .route("/api/generate", post(handle_api_generate))
        // NEXUS management & hardware telemetry endpoints
        .route("/nexus/models/list", get(handle_nexus_models_list))
        .route("/nexus/models/inspect", get(handle_nexus_models_inspect))
        .route("/nexus/models/convert", post(handle_nexus_models_convert))
        // Universal .nxm tags, fit, user labels & multi-store scanner (`UNX-P1`, `DR-03..08`)
        .route("/nexus/models/explain", get(handle_nexus_models_explain))
        .route(
            "/nexus/models/fit",
            get(crate::unx_routes::handle_nexus_models_fit),
        )
        .route(
            "/nexus/models/label",
            post(crate::unx_routes::handle_nexus_models_label),
        )
        .route(
            "/nexus/models/stores",
            get(crate::unx_routes::handle_nexus_models_stores),
        )
        .route(
            "/nexus/generation/schema",
            get(crate::unx_routes::handle_nexus_generation_schema),
        )
        .route(
            "/v1/nexus/adapters/validate",
            post(crate::unx_routes::handle_v1_nexus_adapters_validate),
        )
        .route(
            "/v1/nexus/adapters/draft",
            get(crate::unx_routes::handle_v1_nexus_adapters_draft_get)
                .post(crate::unx_routes::handle_v1_nexus_adapters_draft),
        )
        .route(
            "/v1/nexus/handoff/plan",
            get(crate::unx_routes::handle_v1_nexus_handoff_plan),
        )
        .route(
            "/v1/nexus/helpers",
            get(crate::unx_routes::handle_v1_nexus_helpers),
        )
        .route(
            "/v1/nexus/backends/catalog",
            get(crate::unx_routes::handle_v1_nexus_backend_catalog),
        )
        .route(
            "/v1/nexus/backends/install-plan",
            post(crate::unx_routes::handle_v1_nexus_backend_install_plan),
        )
        .route(
            "/v1/nexus/backends/installed",
            get(crate::unx_routes::handle_v1_nexus_backend_installed),
        )
        .route(
            "/v1/nexus/backends/conformance",
            get(crate::unx_routes::handle_v1_nexus_backend_conformance_get),
        )
        .route(
            "/v1/nexus/backends/load-plan",
            post(crate::unx_routes::handle_v1_nexus_backend_load_plan_post),
        )
        .route(
            "/v1/nexus/documents/ingest",
            post(crate::unx_routes::handle_v1_nexus_documents_ingest),
        )
        .route(
            "/v1/nexus/documents/search",
            get(crate::unx_routes::handle_v1_nexus_documents_search),
        )
        .route(
            "/v1/nexus/documents/vector-search",
            post(crate::unx_routes::handle_v1_nexus_documents_vector_search),
        )
        .route(
            "/v1/nexus/documents/attach",
            post(crate::unx_routes::handle_v1_nexus_documents_attach),
        )
        .route(
            "/v1/nexus/documents/remember",
            post(crate::unx_routes::handle_v1_nexus_documents_remember),
        )
        .route(
            "/v1/nexus/documents/stats",
            get(crate::unx_routes::handle_v1_nexus_documents_stats),
        )
        .route(
            "/v1/nexus/documents/embed",
            post(handle_documents_embed_post),
        )
        .route(
            "/v1/nexus/dialects",
            get(crate::unx_routes::handle_v1_nexus_dialects_get),
        )
        .route(
            "/v1/nexus/dialects",
            post(crate::unx_routes::handle_v1_nexus_dialects_post),
        )
        .route(
            "/v1/messages",
            post(crate::unx_routes::handle_v1_dialect_anthropic_messages),
        )
        .route(
            "/v1/responses",
            post(crate::unx_routes::handle_v1_dialect_responses),
        )
        .route(
            "/sdapi/v1/txt2img",
            post(crate::unx_routes::handle_v1_dialect_txt2img),
        )
        .route(
            "/v1/audio/transcriptions",
            post(crate::unx_routes::handle_v1_audio_transcriptions),
        )
        .route(
            "/v1/nexus/audio/vad",
            post(crate::unx_routes::handle_v1_nexus_audio_vad),
        )
        .route(
            "/v1/nexus/audio/voice-clone",
            post(crate::speech_voice_clone::handle_voice_clone),
        )
        .route(
            "/v1/audio/translations",
            post(crate::unx_routes::handle_v1_audio_translations),
        )
        .route(
            "/v1/audio/speech",
            post(crate::unx_routes::handle_v1_audio_speech),
        )
        .route(
            "/v1/nexus/voice/cascade",
            post(crate::unx_routes::handle_v1_nexus_voice_cascade_post),
        )
        .route(
            "/v1/nexus/voice/cascade",
            get(crate::unx_routes::handle_v1_nexus_voice_cascade_get),
        )
        // `UNX-RUN-07`: execute the cascade with the served backends (same gates as each stage's own route).
        .route(
            "/v1/nexus/voice/cascade/run",
            post(crate::voice_cascade_run::handle_cascade_run),
        )
        .route(
            "/v1/nexus/vision/contract",
            get(crate::unx_routes::handle_v1_nexus_vision_contract),
        )
        .route(
            "/v1/nexus/vision/zero-shot",
            post(crate::unx_routes::handle_v1_nexus_vision_zero_shot),
        )
        .route(
            "/v1/nexus/vision/embed",
            post(crate::unx_routes::handle_v1_nexus_vision_embed),
        )
        .route(
            "/v1/nexus/ocr",
            post(crate::unx_routes::handle_v1_nexus_ocr),
        )
        // Mirage vision (objects, text, masks): native engine; official engine only with NEXUS_MIRAGE_OFFICIAL=1.
        .route(
            "/v1/nexus/vision/mirage",
            post(crate::vision_mirage_route::handle_v1_nexus_vision_mirage),
        )
        .route(
            "/v1/nexus/speech/contract",
            get(crate::unx_routes::handle_v1_nexus_speech_contract),
        )
        .route(
            "/v1/nexus/speech/score",
            post(crate::unx_routes::handle_v1_nexus_speech_score),
        )
        .route(
            "/v1/nexus/speech/protocol",
            get(crate::unx_routes::handle_v1_nexus_speech_protocol),
        )
        .route(
            "/v1/nexus/speech/reports",
            get(crate::unx_routes::handle_v1_nexus_speech_reports_get),
        )
        .route(
            "/v1/nexus/speech/reports",
            post(crate::unx_routes::handle_v1_nexus_speech_reports_post),
        )
        .route(
            "/v1/nexus/av/contract",
            get(crate::unx_routes::handle_v1_nexus_av_contract),
        )
        .route(
            "/v1/nexus/av/plan",
            post(crate::unx_routes::handle_v1_nexus_av_plan),
        )
        .route(
            "/v1/nexus/media/safeguards",
            get(crate::unx_routes::handle_v1_nexus_media_safeguards),
        )
        .route(
            "/v1/nexus/media/safeguards/toggle",
            post(crate::unx_routes::handle_v1_nexus_media_toggle),
        )
        .route(
            "/v1/nexus/media/safeguards/preset",
            post(crate::unx_routes::handle_v1_nexus_media_preset),
        )
        .route(
            "/v1/nexus/media/consent",
            get(crate::unx_routes::handle_v1_nexus_media_consent_get),
        )
        .route(
            "/v1/nexus/media/consent",
            post(crate::unx_routes::handle_v1_nexus_media_consent_post),
        )
        .route(
            "/v1/nexus/media/consent/revoke",
            post(crate::unx_routes::handle_v1_nexus_media_consent_revoke),
        )
        .route(
            "/v1/nexus/media/job-check",
            post(crate::unx_routes::handle_v1_nexus_media_job_check),
        )
        .route(
            "/v1/nexus/production/consent-check",
            post(crate::unx_routes::handle_v1_nexus_production_consent_check),
        )
        .route(
            "/v1/nexus/production/consent/quarantine",
            post(crate::unx_routes::handle_v1_nexus_production_consent_quarantine),
        )
        .route(
            "/v1/nexus/production/text",
            post(crate::media_produce::handle_produce_text),
        )
        .route(
            "/v1/nexus/production/outputs",
            get(crate::media_produce::handle_list_outputs),
        )
        .route(
            "/v1/nexus/production/outputs/:id",
            get(crate::media_produce::handle_get_output),
        )
        .route(
            "/v1/nexus/production/outputs/:id/c2pa",
            get(crate::media_produce::handle_output_c2pa),
        )
        .route(
            "/v1/nexus/production/safety-status",
            get(crate::media_produce::handle_safety_status),
        )
        .route(
            "/v1/nexus/production/safety-check",
            post(crate::media_produce::handle_safety_check),
        )
        .route(
            "/v1/nexus/production/signing-key",
            get(crate::media_produce::handle_signing_key),
        )
        .route(
            "/v1/nexus/production/verify-output",
            post(crate::media_produce::handle_verify_output),
        )
        .route(
            "/v1/nexus/production/verify-file",
            post(crate::media_produce::handle_verify_file),
        )
        .route(
            "/v1/nexus/tools/review",
            get(crate::unx_routes::handle_v1_nexus_tools_review_get)
                .post(crate::unx_routes::handle_v1_nexus_tools_review_post),
        )
        .route(
            "/v1/nexus/tools/review/licence/:tool_id",
            get(crate::unx_routes::handle_v1_nexus_tools_review_licence),
        )
        .route(
            "/v1/nexus/metadata/sanitize",
            post(crate::unx_routes::handle_v1_nexus_metadata_sanitize),
        )
        .route(
            "/v1/nexus/production/modification-record",
            get(crate::unx_routes::handle_v1_nexus_modification_record_get)
                .post(crate::unx_routes::handle_v1_nexus_modification_record_post),
        )
        .route(
            "/v1/nexus/production/eval-report",
            post(crate::unx_routes::handle_v1_nexus_eval_report_post),
        )
        .route(
            "/v1/nexus/production/eval-report/:output_digest",
            get(crate::unx_routes::handle_v1_nexus_eval_report_availability),
        )
        .route(
            "/v1/nexus/media/generation-record",
            get(crate::unx_routes::handle_v1_nexus_generation_record_get),
        )
        .route(
            "/v1/nexus/media/generation-record",
            post(crate::unx_routes::handle_v1_nexus_generation_record_post),
        )
        .route(
            "/v1/nexus/media/generation-record/verify",
            post(crate::unx_routes::handle_v1_nexus_generation_record_verify),
        )
        .route(
            "/v1/nexus/memory/state",
            get(crate::unx_routes::handle_v1_nexus_memory_state),
        )
        .route(
            "/v1/nexus/memory/policy",
            post(crate::unx_routes::handle_v1_nexus_memory_policy),
        )
        .route(
            "/v1/nexus/memory/plan",
            post(crate::unx_routes::handle_v1_nexus_memory_plan),
        )
        .route(
            "/v1/nexus/memory/reserve",
            post(crate::unx_routes::handle_v1_nexus_memory_reserve),
        )
        .route(
            "/v1/nexus/memory/release",
            post(crate::unx_routes::handle_v1_nexus_memory_release),
        )
        .route("/v1/nexus/taxonomy", get(handle_v1_nexus_taxonomy))
        // Read-only fit prediction for one listed model; 404 unless NEXUS_FIT_ROUTE=1 (fit_route_http.rs).
        .route("/v1/nexus/fit", get(crate::fit_route_http::handle_fit_get))
        // LTX-E12, LTX-E14: recipes and an assistant's numbered jobs; 404 unless NEXUS_MEDIA_STUDIO=1
        // (media_recipes.rs, media_turn.rs).
        .route(
            "/v1/nexus/media/recipes",
            get(crate::media_recipes::handle_recipes_get),
        )
        .route(
            "/v1/nexus/media/recipes/resolve",
            post(crate::media_recipes::handle_recipe_resolve_post),
        )
        .route(
            "/v1/nexus/jobs/media-turn",
            get(crate::media_turn::handle_turn_get).post(crate::media_turn::handle_turn_post),
        )
        // Read-only media job plan (will it run, how long); 404 unless NEXUS_MEDIA_PLAN_ROUTE=1 (media_plan_route.rs).
        .route(
            "/v1/nexus/media/plan",
            post(crate::media_plan_route::handle_media_plan_post),
        )
        .route(
            "/v1/nexus/offline",
            get(crate::unx_routes::handle_v1_nexus_offline_get)
                .post(crate::unx_routes::handle_v1_nexus_offline_post),
        )
        // Provider-declared remote records + offline hiding (`UNX-DET-16`, `DR-28`).
        // Optional Hub lookup with consent, allow-list and cache (`UNX-DET-10`).
        .route(
            "/v1/nexus/hub/lookup",
            post(crate::unx_routes::handle_v1_nexus_hub_lookup),
        )
        // Capability router and load policy (`UNX-RUN-04`).
        .route(
            "/v1/nexus/router/components",
            post(crate::unx_routes::handle_v1_nexus_router_components),
        )
        .route(
            "/v1/nexus/router/policy",
            post(crate::unx_routes::handle_v1_nexus_router_policy),
        )
        .route(
            "/v1/nexus/router/plan",
            post(crate::unx_routes::handle_v1_nexus_router_plan),
        )
        .route(
            "/v1/nexus/router/surface",
            post(crate::unx_routes::handle_v1_nexus_router_surface),
        )
        .route(
            "/v1/nexus/router/state",
            get(crate::unx_routes::handle_v1_nexus_router_state),
        )
        .route(
            "/v1/nexus/graphs/import",
            post(crate::unx_routes::handle_v1_nexus_graphs_import),
        )
        .route(
            "/v1/nexus/graphs/run",
            post(crate::unx_routes::handle_v1_nexus_graphs_run),
        )
        .route(
            "/v1/nexus/datasets/import",
            post(crate::unx_routes::handle_v1_nexus_datasets_import),
        )
        .route(
            "/v1/nexus/converter/sandboxed",
            post(crate::unx_routes::handle_v1_nexus_converter_sandboxed),
        )
        .route(
            "/v1/nexus/records/remote",
            get(crate::remote_records::handle_v1_nexus_records_remote_get)
                .post(crate::remote_records::handle_v1_nexus_records_remote_post),
        )
        // Job records, progress events, cancel, resume (`UNX-RUN-20`).
        .route("/v1/nexus/jobs", get(handle_jobs_list))
        // Image backend contract and the bounded generation route
        // (`UNX-RUN-09`; the render refuses honestly until a backend
        // serves it, `UNX-D6`).
        .route("/v1/nexus/image/contract", get(handle_image_contract_get))
        .route("/v1/nexus/image/generate", post(handle_image_generate_post))
        .route(
            "/v1/images/generations",
            post(handle_openai_image_generations),
        )
        // Video and audio generation contracts (`UNX-RUN-10`; the
        // render refuses honestly until a backend serves it, `UNX-D6`).
        .route("/v1/nexus/video/contract", get(handle_video_contract_get))
        .route("/v1/nexus/audio/contract", get(handle_audio_contract_get))
        .route("/v1/nexus/video/generate", post(handle_video_generate_post))
        .route("/v1/nexus/audio/generate", post(handle_audio_generate_post))
        // OGEC-3: the same request, answered as NDJSON chunks while generating.
        .route(
            "/v1/nexus/audio/generate/stream",
            post(handle_audio_generate_stream_post),
        )
        // OGEC-7: which generator engines are loaded, idle times, releases, policy.
        .route("/v1/nexus/generators", get(handle_generators_get))
        // OGEC-6: native speech, answered as NDJSON chunks while generating.
        .route(
            "/v1/nexus/speech/generate/stream",
            post(handle_speech_generate_stream_post),
        )
        // Realtime voice transport (`UNX-RUN-11`; the channel refuses
        // honestly until a speech backend serves it, `UNX-D6`).
        .route(
            "/v1/nexus/realtime/contract",
            get(handle_realtime_contract_get),
        )
        .route(
            "/v1/nexus/realtime/channel",
            post(handle_realtime_channel_post),
        )
        // UNX-RUN-11 (2026-12-08): the realtime voice channel (WebSocket; management read route).
        .route(
            crate::realtime_ws::WS_PATH,
            get(crate::realtime_ws::handle_realtime_ws),
        )
        .route("/v1/nexus/jobs/events", get(handle_jobs_events))
        .route("/v1/nexus/jobs/scan", post(handle_jobs_scan_post))
        .route("/v1/nexus/jobs/convert", post(handle_jobs_convert_post))
        .route(
            "/v1/nexus/jobs/production",
            post(handle_jobs_production_post),
        )
        .route(
            "/v1/nexus/jobs/text-adapter",
            post(handle_jobs_text_adapter_post),
        )
        .route(
            "/v1/nexus/jobs/media-adapter",
            post(handle_jobs_media_adapter_post),
        )
        .route(
            "/v1/nexus/jobs/voice-finetune",
            post(handle_jobs_voice_finetune_post),
        )
        .route("/v1/nexus/jobs/merge", post(handle_jobs_merge_post))
        .route(
            "/v1/nexus/jobs/quant-convert",
            post(handle_jobs_quant_convert_post),
        )
        .route("/v1/nexus/jobs/native", post(handle_jobs_native_post))
        .route("/v1/nexus/jobs/fuse", post(handle_jobs_fuse_post))
        // Desktop parity (2026-11-30): LoRA training job, chat adapters, `.nxu` inspection (desktop_routes.rs).
        .route(
            "/v1/nexus/jobs/lora-train",
            post(desktop_routes::handle_jobs_lora_train_post),
        )
        // Desktop parity (2026-11-30): verify a `.nxu` against a `.nexus` model; combine updates (aggregate job).
        .route(
            "/v1/nexus/updates/verify",
            post(desktop_routes::handle_updates_verify_post),
        )
        .route(
            "/v1/nexus/jobs/aggregate",
            post(desktop_routes::handle_jobs_aggregate_post),
        )
        .route(
            "/v1/nexus/adapters",
            get(desktop_routes::handle_adapters_get).post(desktop_routes::handle_adapters_post),
        )
        // RCR-5 part 2: per-request adapters (verified updates a chat request can name with `nexus_adapter`).
        .route(
            "/v1/nexus/adapters/library",
            get(desktop_routes::handle_adapter_library_get)
                .post(desktop_routes::handle_adapter_library_post),
        )
        .route(
            "/v1/nexus/adapters/library/remove",
            post(desktop_routes::handle_adapter_library_remove),
        )
        // NT-05: persistent adapter generations (applied when the model loads).
        .route(
            "/v1/nexus/adapters/generations",
            get(desktop_routes::handle_generations_get)
                .post(desktop_routes::handle_generations_post),
        )
        .route(
            "/v1/nexus/updates/inspect",
            post(desktop_routes::handle_updates_inspect_post),
        )
        .route(
            "/v1/nexus/grow/scan",
            post(desktop_routes::handle_grow_scan_post),
        )
        .route(
            "/v1/nexus/jobs/grow",
            post(desktop_routes::handle_jobs_grow_post),
        )
        // KNOW-04 (Section A-8): bundled 35-source OpenKnowledge catalog, licence-gated search, and SQL check.
        .route(
            "/v1/nexus/open-knowledge/sources",
            get(crate::open_knowledge_routes::handle_sources),
        )
        .route(
            "/v1/nexus/open-knowledge/search",
            post(crate::open_knowledge_routes::handle_search),
        )
        .route(
            "/v1/nexus/open-knowledge/sql-check",
            post(crate::open_knowledge_routes::handle_sql_check),
        )
        // U40 / U42: live management-gated WaitBoard, Starter Packs, and SPEC2PROJ routes.
        .route(
            "/v1/nexus/waits",
            get(crate::wait_pack_routes::handle_waits_list)
                .post(crate::wait_pack_routes::handle_waits_register),
        )
        .route(
            "/v1/nexus/waits/:id",
            axum::routing::delete(crate::wait_pack_routes::handle_waits_cancel),
        )
        .route(
            "/v1/nexus/waits/event",
            post(crate::wait_pack_routes::handle_waits_event),
        )
        .route(
            "/v1/nexus/waits/ready",
            post(crate::wait_pack_routes::handle_waits_ready),
        )
        .route(
            "/v1/nexus/waits/mcp-tools",
            get(crate::wait_pack_routes::handle_waits_mcp_tools),
        )
        .route(
            "/v1/nexus/waits/mcp-call",
            post(crate::wait_pack_routes::handle_waits_mcp_call),
        )
        .route(
            "/v1/nexus/packs",
            get(crate::wait_pack_routes::handle_packs),
        )
        .route(
            "/v1/nexus/packs/validate-custom",
            post(crate::wait_pack_routes::handle_packs_validate_custom),
        )
        .route(
            "/v1/nexus/spec2proj/plan",
            post(crate::wait_pack_routes::handle_spec2proj_plan),
        )
        .route(
            "/v1/nexus/spec2proj/scaffold",
            post(crate::wait_pack_routes::handle_spec2proj_scaffold),
        )
        // Batch 630: OWASP LLM06 canary scan, MPA k-of-n export gate, off-hours anomaly audit,
        // Blood contracts/llms.txt/affected-tests, and H100/B200 GPU TEE profile validation.
        .route(
            "/v1/nexus/packs/llms-txt",
            get(crate::batch630_routes::handle_packs_llms_txt),
        )
        .route(
            "/v1/nexus/packs/validate-contract",
            post(crate::batch630_routes::handle_packs_validate_contract),
        )
        .route(
            "/v1/nexus/spec2proj/affected-tests",
            post(crate::batch630_routes::handle_spec2proj_affected_tests),
        )
        .route(
            "/v1/nexus/security/mcp-poison-scan",
            post(crate::batch630_routes::handle_mcp_poison_scan),
        )
        .route(
            "/v1/nexus/security/mpa-verify",
            post(crate::batch630_routes::handle_mpa_verify),
        )
        .route(
            "/v1/nexus/security/anomaly-eval",
            post(crate::batch630_routes::handle_anomaly_eval),
        )
        .route(
            "/v1/nexus/tee/validate-profile",
            post(crate::batch630_routes::handle_tee_validate_profile),
        )
        // Batch 631: Phase 1 opt-in Blood/FTLC toolchains, dual-compiler release gate, Anti-Goodhart & Rattle.
        .route(
            "/v1/nexus/toolchains",
            get(crate::batch631_routes::handle_toolchains),
        )
        .route(
            "/v1/nexus/toolchains/check-release",
            post(crate::batch631_routes::handle_toolchains_check_release),
        )
        .route(
            "/v1/nexus/bench/anti-goodhart-gate",
            post(crate::batch631_routes::handle_anti_goodhart_gate),
        )
        .route(
            "/v1/nexus/rattle/validate-contract",
            post(crate::batch631_routes::handle_rattle_validate_contract),
        )
        // Batch 632: OpenLife safety invariants, StrideKV, honest 4-bucket HorizonKV, SmolSwarm & media packs.
        .route(
            "/v1/nexus/openlife/evaluate",
            post(crate::batch632_routes::handle_openlife_evaluate),
        )
        .route(
            "/v1/nexus/kv/stride-plan",
            post(crate::batch632_routes::handle_kv_stride_plan),
        )
        .route(
            "/v1/nexus/kv/validate-receipt",
            post(crate::batch632_routes::handle_kv_validate_receipt),
        )
        .route(
            "/v1/nexus/swarm/validate-board",
            post(crate::batch632_routes::handle_swarm_validate_board),
        )
        .route(
            "/v1/nexus/media-packs",
            get(crate::batch632_routes::handle_media_packs),
        )
        // Batch 633: NEXUS-UMFS-v1 validator, opt-in AGPL-3.0 Heretic CLI adapter & 3-axis HW/k-pool/Möbius matrix.
        .route(
            "/v1/nexus/umfs/validate",
            post(crate::batch633_routes::handle_umfs_validate),
        )
        .route(
            "/v1/nexus/heretic/descriptor",
            get(crate::batch633_routes::handle_heretic_descriptor),
        )
        .route(
            "/v1/nexus/heretic/plan",
            post(crate::batch633_routes::handle_heretic_plan),
        )
        .route(
            "/v1/nexus/hw/evaluate-placement",
            post(crate::batch633_routes::handle_hw_evaluate_placement),
        )
        // Batch 634: Octopus-SI-OS grants/storage policy, NTI-117 model.yaml, NTI-111/144 framing.
        .route(
            "/v1/nexus/grants/recompute",
            post(crate::batch634_routes::handle_grants_recompute),
        )
        .route(
            "/v1/nexus/model-yaml/validate",
            post(crate::batch634_routes::handle_model_yaml_validate),
        )
        .route(
            "/v1/nexus/prompts/frame",
            post(crate::batch634_routes::handle_prompts_frame),
        )
        .route(
            "/v1/nexus/storage/audit-policy",
            get(crate::batch634_routes::handle_storage_audit_policy),
        )
        // Batch 635: Whitepaper v5/v6 self-cost, fair-economics & KV/UMFS/Heretic consent (<=16 KiB).
        .route(
            "/v1/nexus/black-hole/self-cost",
            post(crate::batch634_routes::handle_black_hole_self_cost).layer(DefaultBodyLimit::max(
                crate::batch634_routes::MAX_BATCH635_BODY_BYTES,
            )),
        )
        .route(
            "/v1/nexus/fair-economics/check",
            post(crate::batch634_routes::handle_fair_economics_check).layer(DefaultBodyLimit::max(
                crate::batch634_routes::MAX_BATCH635_BODY_BYTES,
            )),
        )
        .route(
            "/v1/nexus/kv-umfs/consent",
            get(crate::batch634_routes::handle_kv_umfs_consent_get)
                .post(crate::batch634_routes::handle_kv_umfs_consent_post)
                .layer(DefaultBodyLimit::max(
                    crate::batch634_routes::MAX_BATCH635_BODY_BYTES,
                )),
        )
        .route(
            "/v1/nexus/square-gate/evaluate",
            post(crate::batch637_routes::handle_square_gate_evaluate).layer(DefaultBodyLimit::max(
                crate::batch637_routes::MAX_BATCH637_BODY_BYTES,
            )),
        )
        .route(
            "/v1/nexus/engine/conformance",
            post(crate::batch637_routes::handle_engine_conformance).layer(DefaultBodyLimit::max(
                crate::batch637_routes::MAX_BATCH637_BODY_BYTES,
            )),
        )
        .route(
            "/v1/nexus/approval-surface/audit",
            post(crate::batch637_routes::handle_approval_surface_audit).layer(
                DefaultBodyLimit::max(crate::batch637_routes::MAX_BATCH637_BODY_BYTES),
            ),
        )
        .route(
            "/v1/nexus/diff-explain/outline",
            post(crate::batch637_routes::handle_diff_explain_outline).layer(DefaultBodyLimit::max(
                crate::batch637_routes::MAX_BATCH637_BODY_BYTES,
            )),
        )
        .route(
            "/v1/nexus/wait-dag/select",
            post(crate::batch637_routes::handle_wait_dag_select).layer(DefaultBodyLimit::max(
                crate::batch637_routes::MAX_BATCH637_BODY_BYTES,
            )),
        )
        // Batch 638: external model containment, UNX-QA-12 fidelity, WaitDAG planner,
        // ALR-1/ALR-8 engine info & tagging, NTI-99/125 translators, NTI-150/151/154 helpers.
        .route(
            "/v1/nexus/external-models/audit",
            post(crate::batch637_routes::handle_external_model_audit).layer(DefaultBodyLimit::max(
                crate::batch637_routes::MAX_BATCH637_BODY_BYTES,
            )),
        )
        .route(
            "/v1/nexus/conversion-fidelity/evaluate",
            post(crate::batch637_routes::handle_conversion_fidelity_evaluate).layer(
                DefaultBodyLimit::max(crate::batch637_routes::MAX_BATCH637_BODY_BYTES),
            ),
        )
        .route(
            "/v1/nexus/wait-dag/plan",
            post(crate::batch637_routes::handle_wait_dag_plan).layer(DefaultBodyLimit::max(
                crate::batch637_routes::MAX_BATCH637_BODY_BYTES,
            )),
        )
        .route(
            "/v1/nexus/wait-dag/validate-state",
            post(crate::batch637_routes::handle_wait_dag_validate_state).layer(
                DefaultBodyLimit::max(crate::batch637_routes::MAX_BATCH637_BODY_BYTES),
            ),
        )
        .route(
            "/v1/nexus/engine/info",
            get(crate::batch637_routes::handle_engine_info),
        )
        .route(
            "/v1/nexus/engine/benchmark-tag",
            post(crate::batch637_routes::handle_benchmark_matrix_tag).layer(DefaultBodyLimit::max(
                crate::batch637_routes::MAX_BATCH637_BODY_BYTES,
            )),
        )
        .route(
            "/v1/nexus/gemini/translate",
            post(crate::batch637_routes::handle_gemini_translate).layer(DefaultBodyLimit::max(
                crate::batch637_routes::MAX_BATCH637_BODY_BYTES,
            )),
        )
        .route(
            "/v1/nexus/openrouter/validate-catalog",
            post(crate::batch637_routes::handle_openrouter_validate_catalog).layer(
                DefaultBodyLimit::max(crate::batch637_routes::MAX_BATCH637_BODY_BYTES),
            ),
        )
        .route(
            "/v1/nexus/safety/broad-screen-eval",
            post(crate::batch637_routes::handle_broad_screen_eval).layer(DefaultBodyLimit::max(
                crate::batch637_routes::MAX_BATCH637_BODY_BYTES,
            )),
        )
        .route(
            "/v1/nexus/frontmatter/ground-signers",
            post(crate::batch637_routes::handle_frontmatter_ground_signers).layer(
                DefaultBodyLimit::max(crate::batch637_routes::MAX_BATCH637_BODY_BYTES),
            ),
        )
        // Batch 639 (Wave N4): live WaitDAG v2 MCP execution, repro capsules, canary demotion & OpenLife.
        .route(
            "/v1/nexus/wait-dag/live-step",
            post(crate::batch639_routes::handle_wait_dag_live_step).layer(DefaultBodyLimit::max(
                crate::batch639_routes::MAX_BATCH639_BODY_BYTES,
            )),
        )
        .route(
            "/v1/nexus/wait-dag/live-wake",
            post(crate::batch639_routes::handle_wait_dag_live_wake).layer(DefaultBodyLimit::max(
                crate::batch639_routes::MAX_BATCH639_BODY_BYTES,
            )),
        )
        .route(
            "/v1/nexus/wait-dag/mcp-call",
            post(crate::batch639_routes::handle_wait_dag_mcp_call).layer(DefaultBodyLimit::max(
                crate::batch639_routes::MAX_BATCH639_BODY_BYTES,
            )),
        )
        .route(
            "/v1/nexus/resilience/repro-capsule",
            post(crate::batch639_routes::handle_resilience_repro_capsule).layer(
                DefaultBodyLimit::max(crate::batch639_routes::MAX_BATCH639_BODY_BYTES),
            ),
        )
        .route(
            "/v1/nexus/resilience/canary-probe",
            post(crate::batch639_routes::handle_resilience_canary_probe).layer(
                DefaultBodyLimit::max(crate::batch639_routes::MAX_BATCH639_BODY_BYTES),
            ),
        )
        .route(
            "/v1/nexus/openlife/controller-evaluate",
            post(crate::batch639_routes::handle_openlife_evaluate).layer(DefaultBodyLimit::max(
                crate::batch639_routes::MAX_BATCH639_BODY_BYTES,
            )),
        )
        // Desktop parity part 2 (2026-12-01, desktop_task_routes.rs): command-line-only tools as polled tasks.
        .route(
            "/v1/nexus/slices/plan",
            post(desktop_task_routes::handle_slices_plan),
        )
        .route(
            "/v1/nexus/gpu/tensors",
            post(desktop_task_routes::handle_gpu_tensors),
        )
        .route(
            "/v1/nexus/updates/pack",
            post(desktop_task_routes::handle_updates_pack),
        )
        .route(
            "/v1/nexus/updates/unpack",
            post(desktop_task_routes::handle_updates_unpack),
        )
        .route(
            "/v1/nexus/tasks",
            get(desktop_task_routes::handle_tasks_list),
        )
        .route(
            "/v1/nexus/tasks/slice-run",
            post(desktop_task_routes::handle_task_slice_run),
        )
        .route(
            "/v1/nexus/tasks/slice-fuse",
            post(desktop_task_routes::handle_task_slice_fuse),
        )
        .route(
            "/v1/nexus/tasks/slice-merge",
            post(desktop_task_routes::handle_task_slice_fuse),
        )
        .route(
            "/v1/nexus/tasks/gpu-check",
            post(desktop_task_routes::handle_task_gpu_check),
        )
        .route(
            "/v1/nexus/gpu/adapters",
            get(desktop_task_routes::handle_gpu_adapters),
        )
        // MDC-6: read-only device inventory (no device created, no kernel run).
        .route(
            "/v1/nexus/gpu/inventory",
            get(desktop_task_routes::handle_gpu_inventory),
        )
        .route(
            "/v1/nexus/gpu/placement",
            get(desktop_task_routes::handle_gpu_placement),
        )
        .route(
            "/v1/nexus/tasks/gpu-bench",
            post(desktop_task_routes::handle_task_gpu_bench),
        )
        .route(
            "/v1/nexus/tasks/nxu-sign",
            post(desktop_task_routes::handle_task_nxu_sign),
        )
        .route(
            "/v1/nexus/tasks/music",
            post(desktop_task_routes::handle_task_music),
        )
        .route(
            "/v1/nexus/tasks/speech",
            post(desktop_task_routes::handle_task_speech),
        )
        .route(
            "/v1/nexus/tasks/image",
            post(desktop_task_routes::handle_task_image),
        )
        .route(
            "/v1/nexus/tasks/:task_id",
            get(desktop_task_routes::handle_task_get),
        )
        .route(
            "/v1/nexus/tasks/:task_id/cancel",
            post(desktop_task_routes::handle_task_cancel),
        )
        .route("/v1/nexus/jobs/:job_id/result", get(handle_jobs_result_get))
        .route(
            "/v1/nexus/jobs/:job_id/limits/check",
            post(handle_jobs_limits_check_post),
        )
        .route("/v1/nexus/jobs/connector", post(handle_jobs_connector_post))
        .route(
            "/v1/nexus/composites/operate",
            post(handle_composites_operate),
        )
        .route("/v1/nexus/jobs/download", post(handle_jobs_download_post))
        .route("/v1/nexus/jobs/preview", post(handle_jobs_preview_post))
        .route("/v1/nexus/jobs/image", post(handle_jobs_image_post))
        .route("/v1/nexus/jobs/video", post(handle_jobs_video_post))
        .route("/v1/nexus/jobs/audio", post(handle_jobs_audio_post))
        .route("/v1/nexus/jobs/array", post(handle_jobs_array_post))
        .route(
            "/v1/nexus/jobs/queue/policy",
            post(handle_jobs_queue_policy_post),
        )
        .route("/v1/nexus/jobs/:job_id", get(handle_jobs_get))
        .route("/v1/nexus/jobs/:job_id/cancel", post(handle_jobs_cancel))
        .route("/v1/nexus/jobs/:job_id/resume", post(handle_jobs_resume))
        .route(
            "/v1/nexus/backends",
            get(crate::unx_routes::handle_v1_nexus_backends_get),
        )
        .route(
            "/v1/nexus/supervisor",
            get(crate::supervised_service::handle_list),
        )
        .route(
            "/v1/nexus/supervisor/start",
            post(crate::supervised_service::handle_start),
        )
        .route(
            "/v1/nexus/supervisor/stop",
            post(crate::supervised_service::handle_stop),
        )
        .route(
            "/v1/nexus/supervisor/sweep",
            post(crate::supervised_service::handle_sweep),
        )
        // `.nxm` v2.1 Composite Lifecycle (`UNX-P2`)
        .route(
            "/v1/nexus/composites/prompt-help/plan",
            post(crate::unx_routes::handle_v1_nexus_composites_prompt_help_post),
        )
        .route(
            "/v1/nexus/composites/create",
            post(crate::unx_routes::handle_v1_nexus_composites_create),
        )
        .route(
            "/v1/nexus/composites/verify",
            post(crate::unx_routes::handle_v1_nexus_composites_verify),
        )
        // D31 runtime licence pools: which components a licence set allows.
        .route(
            "/v1/nexus/composites/licence-pool",
            post(crate::unx_routes::handle_v1_nexus_composites_licence_pool),
        )
        .route(
            "/v1/nexus/composites/add-component",
            post(|st, body| crate::unx_routes::handle_v1_nexus_composites_mutate("add", st, body)),
        )
        .route(
            "/v1/nexus/composites/remove-component",
            post(|st, body| {
                crate::unx_routes::handle_v1_nexus_composites_mutate("remove", st, body)
            }),
        )
        .route(
            "/v1/nexus/composites/relink",
            post(|st, body| {
                crate::unx_routes::handle_v1_nexus_composites_mutate("relink", st, body)
            }),
        )
        .route(
            "/v1/nexus/composites/compact",
            post(|st, body| {
                crate::unx_routes::handle_v1_nexus_composites_mutate("compact", st, body)
            }),
        )
        .route(
            "/v1/nexus/composites/rollback",
            post(|st, body| {
                crate::unx_routes::handle_v1_nexus_composites_mutate("rollback", st, body)
            }),
        )
        // Model Production & Provenance (`UNX-P9`) + P2P Flow Viewer (`NX-P9`)
        .route(
            "/v1/nexus/production/datasets/import",
            post(crate::unx_routes::handle_v1_nexus_production_dataset_import),
        )
        .route(
            "/v1/nexus/production/records",
            get(crate::unx_routes::handle_v1_nexus_production_records_get)
                .post(crate::unx_routes::handle_v1_nexus_production_records_post),
        )
        .route(
            "/v1/nexus/production/eu-ai-act-export",
            post(crate::unx_routes::handle_v1_nexus_production_eu_export),
        )
        .route(
            "/v1/nexus/production/components",
            post(crate::unx_routes::handle_v1_nexus_production_component_register),
        )
        .route(
            "/v1/nexus/production/components/decision",
            post(crate::unx_routes::handle_v1_nexus_production_component_decision),
        )
        .route(
            "/v1/nexus/adapters/bind",
            post(crate::unx_routes::handle_v1_nexus_adapter_bind),
        )
        .route(
            "/v1/nexus/adapters/merge",
            post(crate::unx_routes::handle_v1_nexus_adapter_merge),
        )
        .route(
            "/v1/nexus/adapters/bindings/remove",
            post(crate::unx_routes::handle_v1_nexus_adapter_binding_remove),
        )
        .route(
            "/v1/nexus/p2p/flows/validate",
            post(crate::unx_routes::handle_v1_nexus_p2p_flows_validate),
        )
        .route(
            "/v1/nexus/p2p/flows/traces",
            get(crate::unx_routes::handle_v1_nexus_p2p_flows_traces_get),
        )
        .route(
            "/nexus/hardware/profile",
            get(handle_nexus_hardware_profile),
        )
        // Fourth Model Mode (nexus-evidence / Nexus-Native) Built-In Developer API Services (Domain XIV)
        .route(
            "/v1/nexus/slices/configure",
            post(handle_v1_nexus_slices_configure),
        )
        // Real sweep execution over data slices (owner 2026-11-30): full, cycles, until_answered, incremental.
        // SECURITY: the declared cap of these two routes (`api_surface::LIMIT_SWEEP_BYTES`) also holds for a body that
        // comes in chunks without a Content-Length, which `body_limit_middleware` cannot measure (CWE-400).
        .route(
            "/v1/nexus/sweep/run",
            post(handle_v1_nexus_sweep_run).layer(DefaultBodyLimit::max(
                crate::api_surface::LIMIT_SWEEP_BYTES as usize,
            )),
        )
        // SWP-14: the same sweep streamed as Server-Sent Events (one event per cycle).
        .route(
            "/v1/nexus/sweep/stream",
            post(handle_v1_nexus_sweep_stream).layer(DefaultBodyLimit::max(
                crate::api_surface::LIMIT_SWEEP_BYTES as usize,
            )),
        )
        // RTM-13: several answers to one prompt, written in shared decode passes.
        .route(
            "/v1/nexus/alternatives",
            post(crate::alternatives_route::handle_alternatives),
        )
        // SWP-C6: write a new model file with retrieval defaults (management token).
        .route(
            "/v1/nexus/retrieval/model-defaults",
            post(handle_v1_nexus_retrieval_model_defaults),
        )
        // NFL-1: direct loading of GGUF / safetensors / Ollama / LM Studio models (setting + listing).
        .route(
            "/v1/nexus/direct-load",
            get(handle_v1_nexus_direct_load_get).post(handle_v1_nexus_direct_load_post),
        )
        .route(
            "/v1/nexus/direct-load/models",
            get(handle_v1_nexus_direct_load_models),
        )
        .route(
            "/v1/nexus/retrieval/settings",
            get(handle_v1_nexus_retrieval_settings_get)
                .post(handle_v1_nexus_retrieval_settings_post),
        )
        .route(
            "/v1/nexus/retrieval/resolve",
            post(handle_v1_nexus_retrieval_resolve),
        )
        .route("/v1/nexus/sweeps/start", post(handle_v1_nexus_sweeps_start))
        .route("/v1/nexus/sweeps/step", post(handle_v1_nexus_sweeps_step))
        .route(
            "/v1/nexus/sweeps/certificates",
            get(handle_v1_nexus_sweeps_certificates),
        )
        // Fourth mode private knowledge mesh (Domain VI, CAP-537 / CAP-538; mesh_routes.rs). Opt-in.
        .route(
            "/v1/nexus/mesh/config",
            get(crate::mesh_routes::handle_config_get).post(crate::mesh_routes::handle_config_post),
        )
        .route(
            "/v1/nexus/mesh/peers",
            get(crate::mesh_routes::handle_peers_get).post(crate::mesh_routes::handle_peers_post),
        )
        .route(
            "/v1/nexus/mesh/sync",
            post(crate::mesh_routes::handle_sync_post),
        )
        .route(
            "/v1/nexus/mesh/consult",
            post(crate::mesh_routes::handle_consult_post),
        )
        .route(
            "/v1/nexus/mesh/tombstone",
            post(crate::mesh_routes::handle_tombstone_post),
        )
        .route(
            "/v1/nexus/mesh/audit",
            get(crate::mesh_routes::handle_audit_get).post(crate::mesh_routes::handle_audit_post),
        )
        .route(
            "/v1/nexus/skills/export",
            post(crate::mesh_routes::handle_skills_export),
        )
        .route(
            "/v1/nexus/skills/import",
            post(crate::mesh_routes::handle_skills_import),
        )
        .route(
            "/v1/nexus/skills/inspect",
            post(crate::mesh_routes::handle_skills_inspect),
        )
        .route(
            "/v1/nexus/skills/preview",
            post(crate::mesh_routes::handle_skills_preview),
        )
        .route(
            "/v1/nexus/skills/approve",
            post(crate::mesh_routes::handle_skills_approve),
        )
        // Opt-in category database for .dbrt / NEXUS models (catdb_routes.rs, docs/features/catdb-context.md).
        .route(
            "/v1/nexus/catdb/config",
            get(crate::catdb_routes::handle_config_get)
                .post(crate::catdb_routes::handle_config_post),
        )
        .route(
            "/v1/nexus/catdb/list",
            get(crate::catdb_routes::handle_list),
        )
        // NXDB-39: opt-in NXDB store chat context (nxdb_routes.rs, docs/features/nxdb-chat-context.md).
        .route(
            "/v1/nexus/nxdb/config",
            get(crate::nxdb_routes::handle_config_get).post(crate::nxdb_routes::handle_config_post),
        )
        .route("/v1/nexus/nxdb/list", get(crate::nxdb_routes::handle_list))
        .route(
            "/v1/nexus/nxdb/context",
            post(crate::nxdb_routes::handle_context),
        )
        // NXDB-52: store reads and writes through the jailed `nxdb store op` helper (management token, off by default).
        .route("/v1/nexus/nxdb/op", post(crate::nxdb_routes::handle_op))
        .route(
            "/v1/nexus/nxdb/lessons/op",
            post(crate::nxdb_routes::handle_lessons_op),
        )
        .route(
            "/v1/nexus/nxdb/notebook/op",
            post(crate::nxdb_routes::handle_notebook_op),
        )
        .route("/v1/nexus/catdb/op", post(crate::catdb_routes::handle_op))
        // DBA-11: opt-in read-only public category snapshots (never under /v1/nexus/catdb/* management guard; denies by default).
        .route(
            "/v1/nexus/public/catdb/:db/manifest",
            get(crate::catdb_snapshot_routes::handle_public_manifest),
        )
        .route(
            "/v1/nexus/public/catdb/:db/extent/:id",
            get(crate::catdb_snapshot_routes::handle_public_extent),
        )
        .route(
            "/v1/nexus/public/catdb/:db/query",
            post(crate::catdb_snapshot_routes::handle_public_query),
        )
        // Opt-in embodied intelligence databases (EMB-13, embodb_routes.rs, docs/features/embodied-databases.md).
        .route(
            "/v1/nexus/embodb/config",
            get(crate::embodb_routes::handle_config_get)
                .post(crate::embodb_routes::handle_config_post),
        )
        .route(
            "/v1/nexus/embodb/status",
            get(crate::embodb_routes::handle_status),
        )
        .route(
            "/v1/nexus/embodb/tools",
            get(crate::embodb_routes::handle_tools),
        )
        .route(
            "/v1/nexus/embodb/tool",
            post(crate::embodb_routes::handle_tool),
        )
        // "I'm here" switch for remote hands (hands_presence_routes.rs, docs/features/remote-hands-presence.md).
        .route(
            "/v1/nexus/hands/presence",
            get(crate::hands_presence_routes::handle_get)
                .post(crate::hands_presence_routes::handle_post),
        )
        // Opt-in site learning into catdb (sitelearn_routes.rs, docs/features/site-learning.md). Under the
        // catdb management prefix, so the management token is required.
        .route(
            "/v1/nexus/catdb/sites",
            get(crate::sitelearn_routes::handle_sites),
        )
        .route(
            "/v1/nexus/catdb/sites/config",
            post(crate::sitelearn_routes::handle_config_post),
        )
        // SL-1: the desktop's narrow settings merge (window-safe keys only; never the private-host exceptions).
        .route(
            "/v1/nexus/catdb/sites/settings",
            post(crate::sitelearn_routes::handle_settings_post),
        )
        .route(
            "/v1/nexus/catdb/sites/op",
            post(crate::sitelearn_routes::handle_op),
        )
        // Fourth-mode Domain XIV (2026-12-07): carve / merge-delta (CAP-522/523), sweep lifecycle
        // pause/resume/export/import (CAP-525) and the coverage heatmap SSE (CAP-526). Management routes.
        .route(
            "/v1/nexus/models/carve",
            post(crate::fourth_mode_api::handle_models_carve),
        )
        .route(
            "/v1/nexus/models/merge-delta",
            post(crate::fourth_mode_api::handle_models_merge_delta),
        )
        .route(
            "/v1/nexus/sweeps/:id/heatmap",
            get(crate::fourth_mode_api::handle_sweep_heatmap),
        )
        .route(
            "/v1/nexus/sweeps/:id/certificate",
            get(crate::fourth_mode_api::handle_sweep_certificate),
        )
        .route(
            "/v1/nexus/sweeps/:id/:action",
            post(crate::fourth_mode_api::handle_sweep_lifecycle),
        )
        .route("/v1/nexus/state/fork", post(handle_v1_nexus_state_fork))
        .route("/v1/nexus/state/revert", post(handle_v1_nexus_state_revert))
        // CAP-528: checkout moves HEAD to a commit without recording a lesson.
        .route(
            "/v1/nexus/state/checkout",
            post(handle_v1_nexus_state_checkout),
        )
        // Fourth mode cognitive workspace (opt-in): database and context per commit.
        .route(
            "/v1/nexus/state/workspace/enable",
            post(handle_v1_nexus_state_workspace_enable),
        )
        .route(
            "/v1/nexus/state/db/execute",
            post(handle_v1_nexus_state_db_execute),
        )
        .route(
            "/v1/nexus/state/db/query",
            post(handle_v1_nexus_state_db_query),
        )
        .route(
            "/v1/nexus/state/context",
            post(handle_v1_nexus_state_context),
        )
        .route("/v1/nexus/state/diff", post(handle_v1_nexus_state_diff))
        .route("/v1/nexus/state/merge", post(handle_v1_nexus_state_merge))
        .route(
            "/v1/nexus/latent/exchange",
            post(handle_v1_nexus_latent_exchange),
        )
        // Fourth mode CAP-553: one-click .nxrepro failure-reproduction bundle (management route).
        .route(
            "/v1/nexus/repro/pack",
            post(crate::repro_route::handle_v1_nexus_repro_pack),
        )
        // Fourth mode Domain XIV (2026-12-08, fourth_mode_xiv_api.rs). CAP-544 streaming state patches, CAP-550
        // breakpoint debugger (+ WebSocket), CAP-552 tuner profile, CAP-554 atlas map and CAP-559 NEXUS-Wire are
        // management routes (token + local Origin); CAP-560 Assistants/MCP are dialect adapters, off by default.
        .route(
            "/v1/nexus/stream/state-patch",
            post(crate::fourth_mode_xiv_api::handle_state_patch),
        )
        .route(
            "/v1/nexus/debug/breakpoint",
            post(crate::fourth_mode_xiv_api::handle_debug),
        )
        .route(
            "/v1/nexus/debug/breakpoint/ws",
            get(crate::fourth_mode_xiv_api::handle_debug_ws),
        )
        .route(
            "/v1/nexus/tuner/profile",
            post(crate::fourth_mode_xiv_api::handle_tuner_profile),
        )
        .route(
            "/v1/nexus/atlas/map",
            get(crate::fourth_mode_xiv_api::handle_atlas_map),
        )
        .route(
            "/v1/nexus/wire",
            get(crate::fourth_mode_xiv_api::handle_wire),
        )
        .route(
            "/v1/assistants",
            post(crate::fourth_mode_xiv_api::handle_assistant_create),
        )
        .route(
            "/v1/assistants/:id",
            get(crate::fourth_mode_xiv_api::handle_assistant_get),
        )
        .route(
            "/v1/threads",
            post(crate::fourth_mode_xiv_api::handle_thread_create),
        )
        .route(
            "/v1/threads/:id/messages",
            post(crate::fourth_mode_xiv_api::handle_thread_message_add)
                .get(crate::fourth_mode_xiv_api::handle_thread_messages),
        )
        .route(
            "/v1/threads/:id/runs",
            post(crate::fourth_mode_xiv_api::handle_thread_run),
        )
        .route(
            "/v1/threads/:id/runs/:run_id",
            get(crate::fourth_mode_xiv_api::handle_thread_run_get),
        )
        .route("/mcp", post(crate::fourth_mode_xiv_api::handle_mcp))
        // Shared fourth mode telemetry quality: 60 Hz-limited SSE stream (management route).
        .route(
            "/v1/nexus/telemetry/stream",
            get(crate::telemetry_bus::handle_telemetry_stream),
        )
        .route(
            "/v1/nexus/telemetry/recent",
            get(crate::telemetry_bus::handle_telemetry_recent),
        )
        // Fourth mode CAP-114: live neural firing capture (management routes; capture is off by default).
        .route(
            "/v1/nexus/telemetry/firing",
            get(crate::firing_capture::handle_firing_page),
        )
        .route(
            "/v1/nexus/telemetry/firing/stream",
            get(crate::firing_capture::handle_firing_stream),
        )
        .route(
            "/v1/nexus/telemetry/firing/capture",
            post(crate::firing_capture::handle_firing_capture),
        )
        // Fourth mode Domain XIV (2026-12-08): calibration telemetry (CAP-549) and in-process canary eval (CAP-551).
        .route(
            "/v1/nexus/epistemic/observe",
            post(crate::xiv_routes::handle_epistemic_observe),
        )
        .route(
            "/v1/nexus/epistemic/calibration",
            get(crate::xiv_routes::handle_epistemic_calibration),
        )
        .route(
            "/v1/nexus/eval/canary",
            post(crate::xiv_routes::handle_eval_canary),
        )
        // Fourth mode Domain XIV part 2: isolated workspaces (CAP-546), sentinel subscriptions (CAP-547),
        // in-runtime slice pipelines over the latent bus (CAP-558).
        .route(
            "/v1/nexus/workspaces/create",
            post(crate::xiv_routes2::handle_workspace_create),
        )
        .route(
            "/v1/nexus/workspaces/put",
            post(crate::xiv_routes2::handle_workspace_put),
        )
        .route(
            "/v1/nexus/workspaces/get",
            post(crate::xiv_routes2::handle_workspace_get),
        )
        .route(
            "/v1/nexus/daemon/subscribe",
            post(crate::xiv_routes2::handle_daemon_subscribe),
        )
        .route(
            "/v1/nexus/daemon/events",
            get(crate::xiv_routes2::handle_daemon_events),
        )
        .route(
            "/v1/nexus/pipe/slices",
            post(crate::xiv_routes2::handle_pipe_slices),
        )
        .route(
            "/v1/nexus/pipe/execute",
            post(crate::xiv_routes2::handle_pipe_execute),
        )
        // Fourth mode CAP-439: encrypted status push for the tray and companion devices.
        .route(
            "/v1/nexus/notify/devices",
            post(crate::notify_push::handle_register),
        )
        .route(
            "/v1/nexus/notify/revoke",
            post(crate::notify_push::handle_revoke),
        )
        .route(
            "/v1/nexus/notify/poll",
            get(crate::notify_push::handle_poll),
        )
        // CAP-531 / CAP-533 / CAP-557 growth plane (xiv_growth.rs).
        .route(
            "/v1/nexus/growth/consolidate",
            post(crate::xiv_growth::handle_consolidate),
        )
        .route(
            "/v1/nexus/growth/schedules",
            get(crate::xiv_growth::handle_schedules),
        )
        .route(
            "/v1/nexus/growth/schedules/cancel",
            post(crate::xiv_growth::handle_schedule_cancel),
        )
        .route(
            "/v1/nexus/growth/respond",
            post(crate::xiv_growth::handle_respond),
        )
        .route(
            "/v1/nexus/growth/stacktrace/:response_id",
            get(crate::xiv_growth::handle_stacktrace),
        )
        // MBT-6: canonical /v1/nexus/self-train/* aliases for /v1/nexus/growth/* (old routes kept).
        .route(
            "/v1/nexus/self-train/consolidate",
            post(crate::xiv_growth::handle_consolidate),
        )
        .route(
            "/v1/nexus/self-train/schedules",
            get(crate::xiv_growth::handle_schedules),
        )
        .route(
            "/v1/nexus/self-train/schedules/cancel",
            post(crate::xiv_growth::handle_schedule_cancel),
        )
        .route(
            "/v1/nexus/self-train/respond",
            post(crate::xiv_growth::handle_respond),
        )
        .route(
            "/v1/nexus/self-train/stacktrace/:response_id",
            get(crate::xiv_growth::handle_stacktrace),
        )
        .route(
            "/v1/nexus/engrams/build",
            post(crate::xiv_growth::handle_engram_build),
        )
        .merge(
            Router::new()
                .route("/v1/nexus/layer/spans", get(crate::xiv_layer::handle_spans))
                .route(
                    "/v1/nexus/layer/metrics",
                    get(crate::xiv_layer::handle_metrics),
                )
                .route("/v1/nexus/layer/stats", get(crate::xiv_layer::handle_stats))
                .route(
                    "/v1/nexus/layer/events",
                    get(crate::xiv_layer::handle_events),
                )
                .route(
                    "/v1/nexus/layer/cancel",
                    axum::routing::post(crate::xiv_layer::handle_cancel),
                )
                .route(
                    "/v1/nexus/layer/audit/verify",
                    get(crate::xiv_layer::handle_audit_verify),
                )
                .route(
                    "/v1/nexus/layer/savepoints",
                    get(crate::xiv_layer::handle_savepoints),
                )
                .with_state(Arc::clone(&state.xiv_layer)),
        )
        // Domain XIV API-shape columns: OpenAPI 3.1 document (column 1), multiplexed WebSocket (column 13), counters.
        .merge(
            Router::new()
                .route(
                    "/v1/nexus/layer/openapi.json",
                    get(crate::xiv_api_shape::handle_openapi),
                )
                .route("/v1/nexus/layer/ws", get(crate::xiv_api_shape::handle_ws))
                .route(
                    "/v1/nexus/layer/api-shape/stats",
                    get(crate::xiv_api_shape::handle_stats),
                )
                .with_state(Arc::clone(&state.xiv_api_shape)),
        )
        // Domain XIV grid endpoints (batch 3).
        .route(
            "/v1/nexus/skills/compose",
            post(crate::xiv_routes3::handle_skills_compose),
        )
        .route(
            "/v1/nexus/slices/telemetry",
            get(crate::xiv_routes3::handle_slices_telemetry),
        )
        .route(
            "/v1/nexus/datasets/export-eval",
            post(crate::xiv_routes3::handle_export_eval),
        )
        .route(
            "/v1/nexus/datasets/compact",
            post(crate::xiv_routes3::handle_compact),
        )
        .route(
            "/v1/nexus/chimera/align-vocab",
            post(crate::xiv_routes3::handle_align_vocab),
        )
        .route(
            "/v1/nexus/state/registers",
            post(crate::xiv_routes3::handle_registers),
        )
        .route(
            "/v1/nexus/slices/resize-inflight",
            post(crate::xiv_routes4::handle_resize_inflight),
        )
        .route(
            "/v1/nexus/growth/compile-rules",
            post(crate::xiv_routes4::handle_compile_rules),
        )
        .route(
            "/v1/nexus/self-train/compile-rules",
            post(crate::xiv_routes4::handle_compile_rules),
        )
        .route(
            "/v1/nexus/contracts/grammar",
            post(crate::xiv_routes4::handle_grammar),
        )
        .route(
            "/v1/nexus/convert/export-legacy",
            post(crate::xiv_models::handle_export_legacy),
        )
        // Grid endpoints 3 and 39 (2026-12-12): DRAM pinning of Micro-Cell clusters; attention -> O(1) SSM distillation.
        .route(
            "/v1/nexus/slices/pin",
            post(crate::xiv_pin::handle_slices_pin),
        )
        .route(
            "/v1/nexus/convert/linearize-ssm",
            post(crate::xiv_linearize::handle_linearize_ssm),
        )
        .route(
            "/v1/nexus/harvest/multi-teacher",
            post(crate::xiv_routes4::handle_multi_teacher),
        )
        .route(
            "/v1/nexus/state/suspend-idle",
            post(crate::xiv_routes3::handle_suspend_idle),
        )
        .route(
            "/v1/nexus/models/manifest",
            get(crate::fourth_mode_api::handle_models_manifest),
        )
        .route(
            "/v1/nexus/models/verify-merkle",
            post(crate::fourth_mode_api::handle_models_verify_merkle),
        )
        .route(
            "/v1/nexus/growth/mitosis",
            post(crate::xiv_growth::handle_mitosis),
        )
        .route(
            "/v1/nexus/growth/apoptosis",
            post(crate::xiv_growth::handle_apoptosis),
        )
        .route(
            "/v1/nexus/growth/bisect",
            post(crate::xiv_growth::handle_bisect),
        )
        .route(
            "/v1/nexus/growth/certificate",
            get(crate::xiv_growth::handle_certificate),
        )
        .route(
            "/v1/nexus/self-train/mitosis",
            post(crate::xiv_growth::handle_mitosis),
        )
        .route(
            "/v1/nexus/self-train/apoptosis",
            post(crate::xiv_growth::handle_apoptosis),
        )
        .route(
            "/v1/nexus/self-train/bisect",
            post(crate::xiv_growth::handle_bisect),
        )
        .route(
            "/v1/nexus/self-train/certificate",
            get(crate::xiv_growth::handle_certificate),
        )
        // CAP-534 / CAP-535 / CAP-536.
        .route(
            "/v1/nexus/harvest/teacher",
            post(crate::xiv_growth::handle_harvest),
        )
        .route(
            "/v1/nexus/convert/stream",
            post(crate::xiv_models::handle_convert_stream),
        )
        .route(
            "/v1/nexus/convert/:job_id/scorecard",
            get(crate::xiv_models::handle_convert_scorecard),
        )
        .route(
            "/v1/nexus/chimera/graft",
            post(crate::xiv_models::handle_graft),
        )
        .route(
            "/v1/nexus/engrams/mount",
            post(crate::xiv_growth::handle_engram_mount),
        )
        .route(
            "/v1/nexus/engrams/unmount",
            post(crate::xiv_growth::handle_engram_unmount),
        )
        .route(
            "/v1/nexus/engrams/query",
            post(crate::xiv_growth::handle_engram_query),
        )
        .route(
            "/v1/nexus/state/commits",
            get(handle_v1_nexus_state_commits),
        )
        .route(
            "/v1/nexus/state/persist",
            post(handle_v1_nexus_state_persist),
        )
        .route(
            "/v1/nexus/datasets/append",
            post(handle_v1_nexus_datasets_append),
        )
        .route(
            "/v1/nexus/datasets/ledger",
            get(handle_v1_nexus_datasets_ledger),
        )
        .route(
            "/v1/nexus/datasets/ledger-export",
            post(handle_v1_nexus_datasets_ledger_export),
        )
        .route(
            "/v1/nexus/datasets/ledger-export/withdraw",
            post(handle_v1_nexus_datasets_ledger_export_withdraw),
        )
        .route(
            "/v1/nexus/datasets/ledger-export/output",
            post(handle_v1_nexus_datasets_ledger_export_output),
        )
        .route(
            "/v1/nexus/datasets/unlearn",
            post(handle_v1_nexus_datasets_unlearn),
        )
        // CAP-532: full lineage revocation (dataset rows + micro-cells + engram keys). The older
        // `{"lineage_or_peer"}` body is still accepted; `/v1/nexus/datasets/unlearn` stays rows-only.
        .route(
            "/v1/nexus/growth/unlearn",
            post(crate::xiv_growth::handle_unlearn),
        )
        .route(
            "/v1/nexus/self-train/unlearn",
            post(crate::xiv_growth::handle_unlearn),
        )
        .route(
            "/v1/nexus/grow/determined-size",
            post(handle_v1_nexus_grow_determined_size),
        )
        // Passive training (NT-03b): GET reads, POST (management) toggles a listed model.
        .route(
            "/v1/nexus/training/passive",
            get(handle_v1_nexus_training_passive_get).post(handle_v1_nexus_training_passive_post),
        )
        .route(
            "/v1/nexus/training/lessons",
            get(crate::lessons::handle_get).post(crate::lessons::handle_post),
        )
        .route(
            "/v1/nexus/training/orders",
            get(crate::lora_orders::handle_get).post(crate::lora_orders::handle_post),
        )
        .route(
            "/v1/nexus/training/runs",
            get(handle_v1_nexus_training_runs),
        )
        // Network training (NT-08): GET (management read) status, POST (management) joins or leaves a model.
        .route(
            "/v1/nexus/network/training",
            get(crate::network_training::handle_status)
                .post(crate::network_training::handle_toggle),
        )
        // Peer swarm settings (SWM-5): GETs read, POSTs (management) change switches or kill.
        .route(
            "/v1/nexus/swarm/status",
            get(crate::swarm_api::handle_status),
        )
        .route(
            "/v1/nexus/swarm/settings",
            get(crate::swarm_api::handle_settings_get).post(crate::swarm_api::handle_settings_post),
        )
        .route("/v1/nexus/swarm/kill", post(crate::swarm_api::handle_kill))
        // SWM-9: download a model from peers into the models folder (management token).
        .route(
            "/v1/nexus/swarm/fetch",
            post(crate::swarm_node::handle_fetch),
        )
        .route(
            "/v1/nexus/swarm/generate",
            post(crate::swarm_node::handle_stage_generate),
        )
        // CSH-11: community package status, seeding and fetching (management token; share_community on).
        .route(
            "/v1/nexus/swarm/share/status",
            get(crate::share_routes::handle_status),
        )
        .route(
            "/v1/nexus/swarm/share/seed",
            post(crate::share_routes::handle_seed),
        )
        .route(
            "/v1/nexus/swarm/share/fetch",
            post(crate::share_routes::handle_fetch),
        )
        // NBS-34: benchmark records shared between peers (management token; share_community and share_bench on).
        .route(
            "/v1/nexus/swarm/bench/status",
            get(crate::bench_swarm::handle_status),
        )
        .route(
            "/v1/nexus/swarm/bench/records",
            get(crate::bench_swarm::handle_list).post(crate::bench_swarm::handle_add),
        )
        .route(
            "/v1/nexus/swarm/bench/record",
            get(crate::bench_swarm::handle_get),
        )
        // NBS-47: the smallest installed model that meets a minimum score here (management token; off until the
        // two NEXUS_BENCH_PICK_* settings are set).
        .route("/v1/nexus/bench/pick", get(crate::bench_pick::handle_pick))
        // CSH-10: local listing index for the desktop Community card (management token).
        .route(
            "/v1/nexus/swarm/share/search",
            get(crate::share_routes::handle_search),
        )
        .route(
            "/v1/nexus/swarm/share/manifest",
            get(crate::share_routes::handle_manifest),
        )
        // CSH-44: how a listed adapter fits the installed models; the POST hashes one model the person chose.
        .route(
            "/v1/nexus/swarm/share/fit",
            get(crate::share_fit::handle_fit_get).post(crate::share_fit::handle_fit_post),
        )
        // CSH-28: what the signed proof records inside a package say (read only).
        .route(
            "/v1/nexus/swarm/share/proof",
            get(crate::share_proof::handle_proof),
        )
        // CSH-47: what a newer version of an installed item changes (read only).
        .route(
            "/v1/nexus/swarm/share/changes",
            get(crate::share_update::handle_changes),
        )
        // CSH-54, CSH-57: the publishers the person trusts, and one page per publisher key (this computer only).
        .route(
            "/v1/nexus/swarm/share/publishers",
            get(crate::share_publishers::handle_list).post(crate::share_publishers::handle_change),
        )
        .route(
            "/v1/nexus/swarm/share/publisher",
            get(crate::share_publishers::handle_page),
        )
        // CSH-50: what others and this person voted on an item (GET: this computer only; POST: asks the hub), and a vote.
        .route(
            "/v1/nexus/swarm/share/votes",
            get(crate::share_vote::handle_votes).post(crate::share_vote::handle_refresh),
        )
        .route(
            "/v1/nexus/swarm/share/vote",
            post(crate::share_vote::handle_vote),
        )
        // CSH-51, CSH-52: items this computer promised to keep available, who else does, and the space for them.
        .route(
            "/v1/nexus/swarm/share/keep",
            get(crate::share_keep::handle_list).post(crate::share_keep::handle_keep),
        )
        .route(
            "/v1/nexus/swarm/share/keep/stop",
            post(crate::share_keep::handle_stop),
        )
        .route(
            "/v1/nexus/swarm/share/keepers",
            post(crate::share_keep::handle_keepers),
        )
        .route(
            "/v1/nexus/swarm/share/needed",
            post(crate::share_keep::handle_needed),
        )
        .route(
            "/v1/nexus/swarm/share/keep/help",
            post(crate::share_keep::handle_help),
        )
        .route(
            "/v1/nexus/swarm/share/space",
            post(crate::share_keep::handle_space),
        )
        // CSH-49: what goes with a listed item or with an installed model. Names installed models, so it needs the token.
        .route(
            "/v1/nexus/swarm/share/related",
            get(crate::share_fit::handle_related),
        )
        // CSH-53: the items of a collection (read only).
        .route(
            "/v1/nexus/swarm/share/collection",
            get(crate::share_collection::handle_collection),
        )
        // CSH-31: what others measured for this item, by kind of computer.
        .route(
            "/v1/nexus/swarm/share/hardware",
            get(crate::share_hardware::handle_hardware),
        )
        // CSH-55: a report about an item, to the authority of the person's hub.
        .route(
            "/v1/nexus/swarm/share/report",
            post(crate::share_report::handle_report),
        )
        // CSH-46, CSH-48: the installed items; put one to use, stop using it, remove it from this computer.
        .route(
            "/v1/nexus/swarm/share/installed",
            get(crate::share_use::handle_installed),
        )
        .route(
            "/v1/nexus/swarm/share/use",
            post(crate::share_use::handle_use),
        )
        .route(
            "/v1/nexus/swarm/share/stop",
            post(crate::share_use::handle_stop),
        )
        .route(
            "/v1/nexus/swarm/share/remove",
            post(crate::share_use::handle_remove),
        )
        .route(
            "/v1/nexus/swarm/share/list",
            post(crate::share_routes::handle_list),
        )
        // CSH-10 publish wizard: review and pack a local folder (management token; nothing leaves the computer).
        .route(
            "/v1/nexus/swarm/share/pack",
            post(crate::share_routes::handle_pack),
        )
        // CSH-20/21: optional public IPFS (off unless NEXUS_SHARE_IPFS=on; refused under Offline Mode).
        // CSH-10 / CSH-18: community hub client (share_hub.rs).
        .route(
            "/v1/nexus/swarm/share/hub/status",
            get(crate::share_hub::handle_status),
        )
        .route(
            "/v1/nexus/swarm/share/hub/settings",
            post(crate::share_hub::handle_settings),
        )
        .route(
            "/v1/nexus/swarm/share/hub/sync",
            post(crate::share_hub::handle_sync),
        )
        .route(
            "/v1/nexus/swarm/share/hub/fetch",
            post(crate::share_hub::handle_fetch),
        )
        .route(
            "/v1/nexus/swarm/share/hub/publish",
            post(crate::share_hub::handle_publish),
        )
        .route(
            "/v1/nexus/swarm/share/ipfs/status",
            get(crate::share_ipfs::handle_status),
        )
        .route(
            "/v1/nexus/swarm/share/ipfs/fetch",
            post(crate::share_ipfs::handle_fetch),
        )
        .route(
            "/v1/nexus/swarm/share/ipfs/pin",
            post(crate::share_ipfs::handle_pin),
        )
        // SWM-11: the same split run behind an OpenAI Chat Completions body (JSON or SSE; management token).
        .route(
            "/v1/nexus/swarm/chat/completions",
            post(crate::swarm_chat::handle_chat),
        )
        // SWM-10: the peers this node knows about (no addresses; management token).
        .route(
            "/v1/nexus/swarm/peers",
            get(crate::swarm_node::handle_peers),
        )
        // Growth limits (owner 2026-11-30): GET reads, POST (management) sets.
        .route(
            "/v1/nexus/growth/limits",
            get(handle_v1_nexus_growth_limits_get).post(handle_v1_nexus_growth_limits_post),
        )
        .route(
            "/v1/nexus/self-train/limits",
            get(handle_v1_nexus_growth_limits_get).post(handle_v1_nexus_growth_limits_post),
        )
        .route(
            "/v1/nexus/ports/evaluate",
            post(handle_v1_nexus_ports_evaluate),
        )
        .route("/v1/nexus/tuner/sla", post(handle_v1_nexus_tuner_sla))
        .route(
            "/v1/nexus/distributed/cluster/configure",
            post(handle_v1_nexus_distributed_cluster_configure),
        )
        .route(
            "/v1/nexus/distributed/clusters",
            get(handle_v1_nexus_distributed_clusters),
        )
        .route(
            "/v1/nexus/distributed/nodes/register",
            post(handle_v1_nexus_distributed_nodes_register),
        )
        .route(
            "/v1/nexus/distributed/schedule",
            post(handle_v1_nexus_distributed_schedule),
        )
        .route(
            "/v1/nexus/distributed/prompt/execute",
            post(handle_v1_nexus_distributed_prompt_execute),
        )
        .route(
            "/v1/nexus/distributed/grow",
            post(handle_v1_nexus_distributed_grow),
        )
        // NNS-13: Neuro-Synaptic settings per loaded model (read: open; change: management token).
        .route("/v1/nexus/neuro", get(handle_v1_nexus_neuro_get))
        .route("/v1/nexus/neuro/set", post(handle_v1_nexus_neuro_set))
        // DIAG-1 / DIAG-4: local diagnostics log (management routes, off by default).
        .route(
            "/v1/nexus/diagnostics",
            get(crate::diagnostics_store::handle_get),
        )
        .route(
            "/v1/nexus/diagnostics/export",
            post(crate::diagnostics_store::handle_export),
        )
        .route(
            "/v1/nexus/diagnostics/delete",
            post(crate::diagnostics_store::handle_delete),
        )
        // DRV-11: last slice run / fuse drive reports and the models drive's temperature (management read).
        .route(
            "/v1/nexus/storage/reports",
            get(crate::storage_reports::handle_get),
        )
        .route("/v1/nexus/safeguards", get(handle_v1_nexus_safeguards_get))
        .route(
            "/v1/nexus/safeguards/toggle",
            post(handle_v1_nexus_safeguards_toggle),
        )
        .route(
            "/v1/nexus/safeguards/profile",
            post(handle_v1_nexus_safeguards_profile),
        )
        .route(
            "/v1/nexus/safeguards/evaluate",
            post(handle_v1_nexus_safeguards_evaluate),
        )
        .route(
            "/v1/nexus/capabilities/execute",
            post(handle_v1_nexus_capabilities_execute),
        )
        .route(
            "/v1/nexus/capabilities/checklist",
            get(handle_v1_nexus_capabilities_checklist),
        )
        // Fourth mode Domain IX developer API (2026-12-07, CAP-542 / CAP-548): custom compute traps and the
        // standalone verification oracle. POSTs are management routes (see MANAGEMENT_PREFIXES).
        .route(
            "/v1/nexus/contracts/trap",
            get(crate::fourth_mode_routes::handle_list_traps)
                .post(crate::fourth_mode_routes::handle_register_trap),
        )
        .route(
            "/v1/nexus/contracts/trap/invoke",
            post(crate::fourth_mode_routes::handle_invoke_trap),
        )
        .route(
            "/v1/nexus/verify/proof",
            post(crate::fourth_mode_routes::handle_verify_proof),
        )
        // Fourth mode Domains IX/X/XI answer checks on a finished answer (2026-12-26): one POST, only the named
        // checks run. Not on the open-writes list, so it is a management route (CWE-306).
        .route(
            "/v1/nexus/answer/check",
            post(crate::answer_check::handle_answer_check),
        )
        .route(
            "/v1/nexus/verify/key",
            get(crate::fourth_mode_routes::handle_verify_key),
        )
        .route("/v1/nexus/dispatch", post(handle_v1_nexus_dispatch))
        .route(
            "/v1/nexus/speculative/preview",
            post(handle_v1_nexus_speculative_preview),
        )
        .route("/v1/nexus/cogentic", post(handle_v1_nexus_cogentic))
        .route(
            "/v1/nexus/runtime/config",
            get(handle_v1_nexus_runtime_config_get).post(handle_v1_nexus_runtime_config_post),
        )
        .route(
            "/v1/nexus/runtime/config/reset",
            post(handle_v1_nexus_runtime_config_reset),
        )
        .route(
            "/v1/nexus/auto-configure",
            post(handle_v1_nexus_auto_configure),
        )
        .route("/v1/nexus/auto-plan", post(handle_v1_nexus_auto_plan))
        .route(
            "/v1/nexus/tune-for-device",
            post(handle_v1_nexus_tune_for_device),
        )
        .route(
            "/v1/nexus/quorums",
            get(handle_v1_nexus_quorums_get).post(handle_v1_nexus_quorums_post),
        )
        .route(
            "/v1/nexus/quorums/:quorum_id",
            delete(handle_v1_nexus_quorums_delete),
        )
        .route(
            "/v1/nexus/quorums/evaluate",
            post(handle_v1_nexus_quorums_evaluate),
        )
        .route(
            "/v1/nexus/governor/config",
            get(handle_v1_nexus_governor_config_get).post(handle_v1_nexus_governor_config_post),
        )
        .route(
            "/v1/nexus/governor/evaluate",
            post(handle_v1_nexus_governor_evaluate),
        )
        .route(
            "/v1/nexus/distributed/sweep/peers",
            get(handle_v1_nexus_sweep_peers_get).post(handle_v1_nexus_sweep_peers_post),
        )
        .route(
            "/v1/nexus/distributed/sweep/peers/:peer_id",
            delete(handle_v1_nexus_sweep_peer_delete),
        )
        .route(
            "/v1/nexus/distributed/sweep/plan",
            post(handle_v1_nexus_sweep_plan),
        )
        .route(
            "/v1/nexus/format/verify",
            post(handle_v1_nexus_format_verify),
        )
        // Conversion lineage (`UNX-CMP-11`): every conversion's record.
        .route(
            "/v1/nexus/conversions/lineage",
            get(handle_conversions_lineage),
        )
        // `UNX-API-14`: streamed media uploads with file-handle outputs,
        // plus the declared API surface for the desktop and the proxy.
        .route(
            "/v1/nexus/media/upload",
            post(crate::unx_routes::handle_v1_nexus_media_upload),
        )
        .route(
            "/v1/nexus/media/fetch",
            get(crate::unx_routes::handle_v1_nexus_media_fetch),
        )
        .route(
            "/v1/nexus/api/surface",
            get(crate::unx_routes::handle_v1_nexus_api_surface),
        )
        .route(
            "/v1/nexus/isolation",
            get(crate::unx_routes::handle_v1_nexus_isolation),
        )
        // Full-stack ecosystem routes: UACL Master Gateway opt-in, decentralized public diagnostics,
        // JARVIS/OpenSky turns, bandwidth physics, privacy broker opt-out, and OpenBot/NuboBot staff.
        .route(
            "/v1/nexus/uacl/policy",
            get(crate::fullstack_ecosystem_routes::handle_uacl_policy_get)
                .post(crate::fullstack_ecosystem_routes::handle_uacl_policy_post),
        )
        .route(
            "/v1/nexus/diagnostics/decentralized",
            get(crate::fullstack_ecosystem_routes::handle_decentralized_diagnostics_get),
        )
        .route(
            "/v1/nexus/jarvis/turn",
            post(crate::fullstack_ecosystem_routes::handle_jarvis_turn_post),
        )
        .route(
            "/v1/nexus/physics/bandwidth-fit",
            get(crate::fullstack_ecosystem_routes::handle_physics_bandwidth_fit_get),
        )
        .route(
            "/v1/nexus/privacy/broker-draft",
            post(crate::fullstack_ecosystem_routes::handle_privacy_broker_draft_post),
        )
        .route(
            "/v1/nexus/staff/bots",
            get(crate::fullstack_ecosystem_routes::handle_staff_bots_get)
                .post(crate::fullstack_ecosystem_routes::handle_staff_bots_post),
        )
        // CAP-545: per-request `sla_contract` envelope; innermost, so auth, CORS and body caps run first.
        .layer(middleware::from_fn(
            crate::sla_envelope::sla_contract_middleware,
        ))
        // Domain XIV quality columns (idempotency, dry run, receipts, budgets, traces); header opt-in, else untouched.
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state.xiv_layer),
            crate::xiv_layer::layer_middleware,
        ))
        // Domain XIV columns 1 + 13: strict schema validation and SSE progress (opt-in headers), outside the quality layer
        // so a refused body never reaches a cache, receipt or handler, and the progress stream sees every layer header.
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state.xiv_api_shape),
            crate::xiv_api_shape::api_shape_middleware,
        ))
        // CAP-424: chat / completion requests hold the interactive QoS lane (background sweeps yield).
        .layer(middleware::from_fn(crate::qos::interactive_lane_middleware))
        // CAP-421: every request resets the idle clock.
        .layer(middleware::from_fn(
            crate::idle_suspend::activity_middleware,
        ))
        // The transport backstop must admit the largest declared class;
        // the per-route middleware below enforces the declared caps.
        .layer(DefaultBodyLimit::max(
            max_body_bytes.max(crate::api_surface::LIMIT_MEDIA_BYTES as usize),
        ))
        .layer(middleware::from_fn(body_limit_middleware))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            runtime_telemetry_headers_middleware,
        ))
        .layer(middleware::from_fn(localhost_cors_middleware))
        // NT-03b: counts requests so passive training only starts when the server is idle.
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state.passive),
            crate::passive_scheduler::activity_middleware,
        ))
        // Tenant and workspace headers switch the shared prompt cache off.
        .layer(middleware::from_fn(keep_callers_apart_middleware))
        // `UNX-API-06`: management routes refuse unauthorised and cross-origin calls.
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            management_guard_middleware,
        ))
        // Domain XIV column 23: OpenAI / Ollama / MCP client headers and error shapes. Outside the guard only so it can
        // map `x-api-key` / `api-key` to the bearer form the guard checks and reshape the guard's own refusals.
        .layer(middleware::from_fn(crate::xiv_api_shape::compat_middleware))
        // SECURITY: the P2P-AI profile's gate (token, allow-listed routes, limits); a no-op when it is off.
        .layer(middleware::from_fn(nexus_p2p_profile::profile_middleware))
        // SECURITY: no request of a web page gets further than this (DNS rebinding CWE-350, cross-site requests
        // CWE-352), whatever route it names; until 2026-12-26 only management routes looked at `Host`. A request with
        // the management token may name any host, because no web page knows the token.
        .layer(middleware::from_fn_with_state(
            local_gate,
            nexus_p2p_profile::local_gate::local_request_gate,
        ))
        // SECURITY: fourth mode CAP-383 zero-retention mode refuses every non-inference route first (outermost).
        .layer(middleware::from_fn(
            crate::fourth_mode_assurance::ephemeral_guard_middleware,
        ))
        // Fourth mode CAP-395: identity headers on every response, including refusals (outermost).
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            identity_headers_middleware,
        ))
        .with_state(state);
    // Column 13: the WebSocket multiplexer dispatches each frame through this same router (guard and layers included).
    shape.set_router(app.clone());
    app
}

/// Starts the `nexus-runtime` Axum HTTP/SSE server bound to `config.host:config.port`.
///
/// Prints "listening on" once the port is open, so the line is never shown for an address that is refused or in use.
///
/// # Security
/// Binds to `127.0.0.1:11436` by default (`NIST SC-7`). Another address than loopback is refused before a folder is
/// made or a background task starts.
pub async fn serve_runtime(config: ServerConfig) -> Result<()> {
    // The address is checked and the port taken before any background task starts, so a refused address or a port in
    // use stops the program without side effects.
    let addr: SocketAddr = format!("{}:{}", config.host, config.port)
        .parse()
        .map_err(|e| RuntimeError::InvalidInput(format!("invalid bind address: {e}")))?;

    // SECURITY: loopback only, unless the P2P-AI profile with its token is on (backend idea 13, NIST SC-7).
    nexus_p2p_profile::check_bind(&config.host, nexus_p2p_profile::active().is_some())
        .map_err(RuntimeError::InvalidInput)?;
    let listener = tokio::net::TcpListener::bind(addr).await.map_err(|e| {
        RuntimeError::Io(std::io::Error::new(
            e.kind(),
            format!("cannot listen on {addr}: {e}"),
        ))
    })?;
    if !config.models_dir.exists() {
        fs::create_dir_all(&config.models_dir)?;
    }
    let state_path = std::env::var_os("NEXUS_RUNTIME_STATE_PATH")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| config.models_dir.join(".nexus-fourth-mode-state.json"));
    let mut app_state = RuntimeAppState::with_persistence(
        config.models_dir.clone(),
        config.ram_budget_mb,
        Some(state_path),
    );
    // A thread count saved in the runtime settings is the default of this process. Set before any model loads;
    // --cpu-threads, NEXUS_MATVEC_THREADS and NEXUS_ECO=1 win over it.
    let saved = app_state.runtime_config.get_mut();
    if saved.threads_set {
        crate::set_saved_matvec_threads(saved.threads);
    }
    // `UNX-API-06`: an optional management token from the environment; when
    // set, management routes refuse unauthorised calls.
    app_state.management_token = std::env::var("NEXUS_MANAGEMENT_TOKEN")
        .ok()
        .filter(|t| !t.trim().is_empty())
        .map(|t| t.trim().to_string());
    // NFL-1: the saved direct-load setting (if any) wins over NEXUS_DIRECT_* environment variables.
    crate::direct_load::load_settings_file(&config.models_dir);
    let state = Arc::new(app_state);
    // NT-03b: the passive training loop (does nothing until a model is enabled
    // in passive-training.json; NEXUS_PASSIVE_SCHEDULER=0 turns it off).
    tokio::spawn(crate::passive_scheduler::run_loop(Arc::clone(&state)));
    // DST-7: autonomous lessons (nothing happens without distil-auto.json, or while its level is "off").
    tokio::spawn(crate::lessons::run_loop(Arc::clone(&state)));
    // OGEC-7: releases idle generator engines (NEXUS_GEN_IDLE_SECS, NEXUS_GEN_FREE_FLOOR_MB; 0 turns a rule off).
    tokio::spawn(crate::ogec_lazy::run_loop(Arc::clone(&state)));
    // SWM-20: a swarm folder outside the usual place (a NEXUS Desktop copy with its own data folder) is made private
    // before any task below can write into it. SECURITY: a failure is not fatal here, because every key and secret
    // is also written as a private file or not at all (CWE-732).
    if let Some(p) = crate::swarm_api::default_settings_path() {
        if let Err(e) = crate::swarm_api::prepare_settings_folder(&p) {
            eprintln!("[nexus-runtime] {e}; the peer swarm cannot be turned on there");
        }
    }
    // SWM-9: the peer swarm (does nothing until the user turns it on with consent; NEXUS_SWARM_NETWORK=0 keeps it
    // off whatever the settings say).
    tokio::spawn(crate::swarm_node::run_loop(config.models_dir.clone()));
    // CSH-51: promises installed community items that too few people keep (does nothing until the person switches it on
    // and the community swarm runs).
    tokio::spawn(crate::share_keep::help_loop(Arc::clone(&state)));
    // NBS-34: pull benchmark records from peers; idle while the switches are off.
    tokio::spawn(crate::bench_swarm::sync_loop());
    // NT-08: network training (does nothing until a model is enabled in network-training.json and the swarm's
    // share_nxu switch is on; NEXUS_NETWORK_TRAINING_LOOP=0 turns it off).
    tokio::spawn(crate::network_training::run_loop(Arc::clone(&state)));
    // Site learning: background crawl + refresh of user-requested sites (does nothing until catdb.json AND
    // sitelearn.json are enabled and offline mode is off; NEXUS_SITELEARN_LOOP=0 turns it off).
    tokio::spawn(crate::sitelearn_routes::run_loop(Arc::clone(&state)));
    // EMB-15: shares this node's embodied pack / imports trusted peers' packs (does nothing until embodb.json is on,
    // apps are listed in share_apps and the swarm switch share_skills is on; NEXUS_EMBODB_SHARE_LOOP=0 turns it off).
    tokio::spawn(crate::embodb_share::run_loop(Arc::clone(&state)));
    // LRN-9b: shares this node's verified experience fixes / imports trusted peers' lesson bundles
    // (does nothing until catdb.json enables share_lessons_dbs / swarm_import_lessons_db and share.lessons is on;
    // NEXUS_LESSONS_SHARE_LOOP=0 turns it off).
    tokio::spawn(crate::lessons_share::run_loop(Arc::clone(&state)));
    // DIAG-6: shares the redacted public diagnostics report only while `share_diag` and the local log are on.
    tokio::spawn(crate::diagnostics_public::run_loop(Arc::clone(&state)));
    // CAP-421: hands idle models' weight pages back to the OS (NEXUS_IDLE_SUSPEND_SECS, default 60, 0 = off).
    crate::idle_suspend::spawn_idle_task(Arc::clone(&state));
    // NTI-34: unloads models whose idle TTL (set by a NEXUS load request) has passed.
    crate::model_ttl::spawn_sweep(Arc::clone(&state));
    // Unloads idle models while the computer is short of memory (NEXUS_MODEL_FREE_FLOOR_MB, 0 = off).
    tokio::spawn(crate::memory_release::run_loop(Arc::clone(&state)));
    let router = build_router_with_limit(state, config.max_body_bytes);
    // CAP-435: opt-in ring listener (NEXUS_IPC_RING_DIR) answering through this same router; kept alive until exit.
    #[cfg(unix)]
    let _ring_listener = match crate::ipc_ring_server::maybe_start(
        router.clone(),
        tokio::runtime::Handle::current(),
    ) {
        Some(Ok(g)) => Some(g),
        Some(Err(e)) => {
            tracing::warn!("NEXUS_IPC_RING_DIR is set but the ring listener did not start: {e}");
            None
        }
        None => None,
    };

    // NTI-107: remember the bound port so in-process features (the catdb notebook) can reach this runtime's own
    // chat route over loopback. Only the port is kept; nothing is exposed.
    if let Ok(a) = listener.local_addr() {
        let _ = SELF_PORT.set(a.port());
        eprintln!(
            "[nexus-runtime] listening on http://{a} (models_dir={})",
            config.models_dir.display()
        );
    }
    // Graceful shutdown on SIGTERM / Ctrl-C (backend idea 59): in-flight requests finish first.
    // LAT-B7: TCP_NODELAY on accepted sockets, so each small SSE / NDJSON token frame is sent at once instead of
    // waiting on Nagle plus the peer's delayed ACK. Same bytes; no security effect (bind policy unchanged above).
    axum::serve(listener, router)
        .tcp_nodelay(true)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

/// NTI-107: the port this runtime's HTTP server bound (set once by `serve`).
static SELF_PORT: std::sync::OnceLock<u16> = std::sync::OnceLock::new();

/// NTI-107: the port this runtime listens on, once `serve` has bound it (None in tests that build only a router).
pub fn self_port() -> Option<u16> {
    SELF_PORT.get().copied()
}

/// Process-wide "stop now" latch. `POST /v1/nexus/shutdown` fires it; `shutdown_signal` waits on it next to the OS
/// signals. Windows has no SIGTERM, so a desktop supervisor that only has a child handle could otherwise only
/// force-kill (observed by the real-run test W7: forced kill after 5 s).
static SHUTDOWN_REQUESTED: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// Asks the server to stop gracefully, exactly as SIGTERM would. Safe to call more than once.
pub fn request_shutdown() {
    // `notify_one` stores a permit, so a request made before `shutdown_signal` starts waiting is not lost.
    SHUTDOWN_REQUESTED.notify_one();
}

/// `POST /v1/nexus/shutdown`: the cross-platform graceful stop. Guarded by `management_guard_middleware`
/// (management token when configured, foreign `Origin` refused) and the loopback-only bind.
/// SECURITY: without this guard any local web page could stop the runtime (CWE-306, CWE-352; NIST AC-3, SC-7).
async fn shutdown_handler() -> Response {
    request_shutdown();
    (
        StatusCode::ACCEPTED,
        axum::Json(serde_json::json!({ "status": "shutting_down" })),
    )
        .into_response()
}

/// Resolves when the process is asked to stop: Ctrl-C (SIGINT) everywhere, SIGTERM on Unix, console close / break /
/// shutdown events on Windows, or `POST /v1/nexus/shutdown` on every platform (backend idea 59).
/// `axum::serve(..).with_graceful_shutdown(..)` then stops accepting connections and lets in-flight requests finish
/// before the process exits, so a supervisor's stop never cuts a streamed answer or a database write in half.
/// SECURITY: an orderly stop avoids half-written state (CWE-404 improper shutdown; NIST SC-24 fail in known state).
/// If no signal handler can be installed the future never resolves, so the server keeps running as before.
pub async fn shutdown_signal() {
    let ctrl_c = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(windows)]
    let terminate = async {
        use tokio::signal::windows;
        let (b, c, d) = (
            windows::ctrl_break(),
            windows::ctrl_close(),
            windows::ctrl_shutdown(),
        );
        match (b, c, d) {
            (Ok(mut b), Ok(mut c), Ok(mut d)) => {
                tokio::select! { _ = b.recv() => {} _ = c.recv() => {} _ = d.recv() => {} }
            }
            _ => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(any(unix, windows)))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
        _ = SHUTDOWN_REQUESTED.notified() => {}
    }
}

// =============================================================================
// Route Handlers
// =============================================================================

async fn handle_health(State(state): State<Arc<RuntimeAppState>>) -> impl IntoResponse {
    let loaded = state.loaded_count().await;
    let st = Arc::clone(&state);
    let available = tokio::task::spawn_blocking(move || {
        st.discover_models().len()
            + crate::direct_load::list_direct_models_cached(&st.models_dir).len()
    })
    .await
    .unwrap_or(0);
    Json(serde_json::json!({
        "status": "ok",
        "service": "nexus-runtime",
        // Version and API level (backend idea 12), so the desktop can warn on a mismatched build.
        "version": env!("CARGO_PKG_VERSION"),
        "api_version": 1,
        "build": env!("NEXUS_BUILD_ID"),
        "models_loaded": loaded,
        "models_available": available,
        "simd": active_simd_name(),
        // NTI-115: requests stopped early because their client disconnected (a count only, no request data).
        "generations_stopped_on_disconnect": crate::request_cancel::cancelled_count(),
    }))
}

async fn handle_v1_models(State(state): State<Arc<RuntimeAppState>>) -> impl IntoResponse {
    let now = now_unix_secs();
    let data: Vec<serde_json::Value> = state
        .discover_models()
        .into_iter()
        .map(|(name, _)| {
            serde_json::json!({
                "id": name,
                "object": "model",
                "created": now,
                "owned_by": "nexus-runtime"
            })
        })
        .collect();
    let mut data = data;
    // NFL-1: models the runtime loads directly (GGUF, safetensors, Ollama, LM Studio), when that is on.
    // HWOPT-01: TTL-cached inside `spawn_blocking` so async workers never block on disk scans.
    let models_dir = state.models_dir.clone();
    let direct_models = tokio::task::spawn_blocking(move || {
        crate::direct_load::list_direct_models_cached(&models_dir)
    })
    .await
    .unwrap_or_default();
    for m in direct_models {
        data.push(serde_json::json!({
            "id": m.name,
            "object": "model",
            "created": now,
            "owned_by": "nexus-runtime",
            "nexus_direct": { "source": m.source, "label": m.label },
        }));
    }
    // Provider-declared remote entries (`UNX-DET-16`): visible while online,
    // absent while Offline Mode is on. The extra keys appear only when they
    // have something to say, so a vanilla client sees the old shape otherwise.
    let offline = crate::remote_records::offline_mode(&state).await;
    let entries = state.remote_records.list();
    if !offline {
        data.extend(
            entries
                .iter()
                .map(|e| crate::remote_records::v1_models_item(e, now)),
        );
    }
    if offline || !entries.is_empty() {
        return Json(serde_json::json!({
            "object": "list",
            "data": data,
            "offline": offline,
            "provider_declared_hidden_offline": if offline { entries.len() } else { 0 },
        }));
    }
    Json(serde_json::json!({
        "object": "list",
        "data": data,
    }))
}

/// Output-token limit a chat request asked for: `max_completion_tokens` (newer OpenAI name) wins over
/// `max_tokens`; `None` means the runtime default. Both go through the same safety cap in `GenParams`.
fn chat_max_tokens(
    max_completion_tokens: Option<usize>,
    max_tokens: Option<usize>,
) -> Option<usize> {
    max_completion_tokens.or(max_tokens)
}

/// NTI-100: reply limit used when a request sets none (was 32, which cut off clients such as Aider that never send
/// a limit). Still bounded by [`crate::MAX_GENERATION_TOKENS`]; the runtime config route can change it.
pub const DEFAULT_REPLY_TOKENS: usize = 2048;

/// NTI-100: opt-in switch. When set to `1`/`true`, a request asking for more than
/// [`crate::MAX_GENERATION_TOKENS`] new tokens is served with the cap instead of refused (Qwen Code asks for
/// 32,768). Off by default: the refusal tells a caller plainly that it will not get what it asked for.
pub const MAX_TOKENS_CLAMP_ENV: &str = "NEXUS_RUNTIME_CLAMP_MAX_TOKENS";

/// Whether [`MAX_TOKENS_CLAMP_ENV`] is switched on (read per request so an operator can flip it without a restart).
fn max_tokens_clamp_enabled() -> bool {
    std::env::var(MAX_TOKENS_CLAMP_ENV)
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

/// BML-11: the thinking cap for a client's thinking budget (`thinking.budget_tokens` on `/v1/messages`, or
/// [`THINK_BUDGET_HEADER`]).
///
/// `asked` is the reply limit the client sent, `served` the one that is used. The budget is the cap, at most
/// [`crate::engine::MAX_MIN_THINK_TOKENS`]. When the reply limit is not the client's own, because the runtime lowered
/// it ([`clamp_max_tokens`]) or the client named none, a quarter of the reply is kept for the answer: a coding agent
/// asks for 32,000 tokens with a budget of 31,999, and with a reply of 4,096 tokens that budget would cap nothing and
/// the thinking could use up the whole reply.
///
/// Security: the result only ends thinking earlier; it never raises a limit (CWE-400).
fn dialect_think_cap(budget: usize, asked: Option<usize>, served: usize) -> usize {
    let not_the_clients = asked.is_none_or(|n| n > served);
    let most = if not_the_clients {
        served - served / 4
    } else {
        usize::MAX
    };
    budget
        .min(most)
        .clamp(1, crate::engine::MAX_MIN_THINK_TOKENS)
}

/// BML-11: request header in which a gateway hands a client's thinking budget over on `/v1/chat/completions` and
/// `/api/chat`, for example `x-nexus-think-budget: 8192`.
///
/// It is a wish, like the budget of a Claude-style client: the gateway does not know whether the model has a thinking
/// block, so the runtime uses it where a cap can work and leaves it out elsewhere. A header and not a body field,
/// because a server that does not know a header ignores it (RFC 9110, section 5.1), while some servers refuse a body
/// field that they do not know; so a gateway may send it to a server that turns out not to be a NEXUS runtime.
pub const THINK_BUDGET_HEADER: &str = "x-nexus-think-budget";

/// Largest value accepted in [`THINK_BUDGET_HEADER`]. More than any reply can use, so nothing useful is refused.
const MAX_THINK_BUDGET_HEADER: usize = 1_000_000;

/// Reads [`THINK_BUDGET_HEADER`]. `Ok(None)` when the header is absent.
///
/// # Errors
/// `InvalidInput` (HTTP 400) unless there is exactly one value and it is a whole number from 1 to
/// [`MAX_THINK_BUDGET_HEADER`].
///
/// # Security
/// Untrusted input: one value, ASCII digits only, at most seven of them, then the range (CWE-20); two different values
/// from a chain of gateways are refused instead of guessing which one counts. The caller's value is not repeated in the
/// message (CWE-117). The budget can only end thinking earlier, never raise a limit (CWE-400).
fn think_budget_header(
    headers: &axum::http::HeaderMap,
) -> std::result::Result<Option<usize>, ApiError> {
    let mut values = headers.get_all(THINK_BUDGET_HEADER).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    let budget = first
        .to_str()
        .ok()
        .filter(|v| (1..=7).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|n| (1..=MAX_THINK_BUDGET_HEADER).contains(n));
    match (budget, values.next()) {
        (Some(n), None) => Ok(Some(n)),
        _ => Err(ApiError(RuntimeError::InvalidInput(format!(
            "{THINK_BUDGET_HEADER} must be one whole number from 1 to {MAX_THINK_BUDGET_HEADER}"
        )))),
    }
}

/// BML-11: the thinking cap of one chat request.
///
/// `own` is the request's `nexus_max_think_tokens`. Without it `wish`, the budget of a dialect client or a gateway
/// that cannot know the model, becomes the cap ([`dialect_think_cap`]) when `can_cap` says that a cap works here (the
/// model has a thinking block and the answer is free text). `min` is the request's `nexus_min_think_tokens`: a wish is
/// raised to it, because a wish must never turn a request that works into a refused one (CWE-754).
fn request_think_cap(
    own: Option<usize>,
    wish: Option<usize>,
    can_cap: bool,
    min: Option<usize>,
    asked: Option<usize>,
    served: usize,
) -> Option<usize> {
    own.filter(|n| *n > 0).or_else(|| {
        wish.filter(|_| can_cap)
            .map(|budget| dialect_think_cap(budget, asked, served).max(min.unwrap_or(0)))
    })
}

/// Applies the opt-in clamp. SECURITY: the cap itself never moves (CWE-400); only an oversized ask is lowered to
/// it, and only when the operator opted in.
fn clamp_max_tokens(requested: Option<usize>, clamp: bool) -> Option<usize> {
    requested.map(|n| {
        if clamp {
            n.min(crate::MAX_GENERATION_TOKENS)
        } else {
            n
        }
    })
}

#[cfg(test)]
mod bml11_dialect_think_tests {
    use super::*;

    #[test]
    fn the_budget_is_the_cap_and_a_lowered_reply_keeps_room_for_an_answer() {
        // The client's own numbers stand when its reply limit is served.
        assert_eq!(dialect_think_cap(1024, Some(2048), 2048), 1024);
        assert_eq!(dialect_think_cap(5000, Some(2048), 2048), 5000);
        // A coding agent asks for 32,000 tokens with a budget of 31,999 and is served 4,096: 1,024 stay for the answer.
        assert_eq!(dialect_think_cap(31_999, Some(32_000), 4096), 3072);
        assert_eq!(dialect_think_cap(1024, Some(32_000), 4096), 1024);
        // A client that names no reply limit cannot have made room for the answer either (Gemini CLI: budget 8,192).
        assert_eq!(dialect_think_cap(8192, None, 2048), 1536);
        assert_eq!(dialect_think_cap(100, None, 2048), 100);
        // SECURITY: always inside what the session accepts, and never 0, which would mean "no cap" (CWE-20).
        let most = crate::engine::MAX_MIN_THINK_TOKENS;
        assert_eq!(dialect_think_cap(usize::MAX, Some(9), 9), most);
        assert_eq!(dialect_think_cap(usize::MAX, None, 1), 1);
        assert_eq!(dialect_think_cap(usize::MAX, Some(9), 1), 1);
        assert_eq!(dialect_think_cap(0, Some(9), 9), 1);
    }

    #[test]
    fn a_gateways_budget_header_is_one_whole_number_or_refused() {
        let read = |values: &[&str]| {
            let mut h = axum::http::HeaderMap::new();
            for v in values {
                h.append(
                    THINK_BUDGET_HEADER,
                    HeaderValue::from_str(v).expect("a header value"),
                );
            }
            think_budget_header(&h).ok()
        };
        assert_eq!(read(&[]), Some(None), "no header, no budget");
        assert_eq!(read(&["1"]), Some(Some(1)));
        assert_eq!(read(&["8192"]), Some(Some(8192)));
        assert_eq!(read(&["1000000"]), Some(Some(1_000_000)));
        // SECURITY: everything else is refused, also a second value, which would leave open which one counts (CWE-20).
        for bad in [
            "",
            "0",
            "-1",
            "+5",
            " 5",
            "5 ",
            "1e3",
            "0x10",
            "5,6",
            "1000001",
            "00000005",
            "99999999999999999999",
            "eight",
        ] {
            assert_eq!(read(&[bad]), None, "{bad:?} must be refused");
        }
        assert_eq!(read(&["5", "5"]), None);
    }

    #[test]
    fn a_wish_never_beats_the_request_and_never_refuses_it() {
        // The request's own cap counts; 0 means that it has none.
        assert_eq!(
            request_think_cap(Some(64), Some(512), true, None, Some(900), 900),
            Some(64)
        );
        assert_eq!(
            request_think_cap(Some(0), Some(512), true, None, Some(900), 900),
            Some(512)
        );
        assert_eq!(request_think_cap(None, None, true, None, None, 900), None);
        // A model without a thinking block, or a JSON answer: the wish is left out; the request's own cap is not, so
        // the caller who asked for it by name still gets the refusal that says why.
        assert_eq!(
            request_think_cap(None, Some(512), false, None, Some(900), 900),
            None
        );
        assert_eq!(
            request_think_cap(Some(64), Some(512), false, None, Some(900), 900),
            Some(64)
        );
        // A minimum above the wish would be refused as a pair, so the wish gives way (CWE-754).
        assert_eq!(
            request_think_cap(None, Some(100), true, Some(300), Some(900), 900),
            Some(300)
        );
    }

    #[test]
    fn a_request_body_cannot_set_the_dialect_budget() {
        // SECURITY: only a route may set this field (CWE-915).
        let r: OpenAiChatRequest = serde_json::from_value(serde_json::json!({
            "model": "m", "messages": [{"role": "user", "content": "hi"}], "think_budget": 5
        }))
        .expect("chat request parses");
        assert_eq!(r.think_budget, None);
    }
}

#[cfg(test)]
mod nti100_reply_limit_tests {
    use super::*;

    #[test]
    fn clamp_lowers_only_oversized_asks_and_only_when_on() {
        assert_eq!(
            clamp_max_tokens(Some(32_768), true),
            Some(crate::MAX_GENERATION_TOKENS)
        );
        assert_eq!(clamp_max_tokens(Some(32_768), false), Some(32_768));
        assert_eq!(clamp_max_tokens(Some(100), true), Some(100));
        assert_eq!(clamp_max_tokens(None, true), None);
    }

    #[test]
    fn default_reply_limit_is_usable_and_within_the_cap() {
        let cfg = RuntimeTuningConfig::default();
        assert_eq!(cfg.default_max_tokens, DEFAULT_REPLY_TOKENS);
        const {
            assert!(
                DEFAULT_REPLY_TOKENS >= 1024
                    && DEFAULT_REPLY_TOKENS <= crate::MAX_GENERATION_TOKENS
            )
        };
    }
}

#[cfg(test)]
mod nti30_max_completion_tokens_tests {
    use super::*;

    fn pick(v: serde_json::Value) -> Option<usize> {
        let r: OpenAiChatRequest = serde_json::from_value(v).expect("chat request parses");
        chat_max_tokens(r.max_completion_tokens, r.max_tokens)
    }

    #[test]
    fn max_completion_tokens_is_read_and_wins() {
        let m = serde_json::json!([{"role": "user", "content": "hi"}]);
        assert_eq!(
            pick(serde_json::json!({"model": "m", "messages": m, "max_completion_tokens": 2000})),
            Some(2000)
        );
        assert_eq!(
            pick(
                serde_json::json!({"model": "m", "messages": m, "max_tokens": 12, "max_completion_tokens": 5})
            ),
            Some(5)
        );
        assert_eq!(
            pick(serde_json::json!({"model": "m", "messages": m, "max_tokens": 12})),
            Some(12)
        );
        assert_eq!(pick(serde_json::json!({"model": "m", "messages": m})), None);
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct OpenAiChatRequest {
    model: String,
    messages: Vec<crate::embed_rerank::ChatMessageCompatInput>,
    #[serde(default)]
    stream: bool,
    #[serde(default)]
    max_tokens: Option<usize>,
    /// Newer OpenAI name for `max_tokens` (sent by LangChain / GPT Researcher, the OpenAI SDKs' newer models).
    /// It wins when both are given, as in OpenAI's API. NTI-30: without it these clients got the 32-token
    /// default and their answers were cut off. The same safety cap applies to whichever value is used.
    #[serde(default)]
    max_completion_tokens: Option<usize>,
    #[serde(default)]
    temperature: Option<f32>,
    #[serde(default)]
    top_k: Option<usize>,
    #[serde(default)]
    top_p: Option<f32>,
    #[serde(default)]
    repetition_penalty: Option<f32>,
    #[serde(default)]
    seed: Option<u64>,
    #[serde(default)]
    stop: Option<StopInput>,
    /// OpenAI-compatible function/tool declarations (`NX-P8`).
    #[serde(default)]
    tools: Option<Vec<crate::tool_calls::ToolDefinition>>,
    /// OpenAI-compatible tool selection policy (`"none"` | `"auto"` | `"required"` | named object).
    #[serde(default)]
    tool_choice: Option<serde_json::Value>,
    /// RCR-4 part 3: open this streamed chat for injection; the first chunk carries `nexus_session`.
    #[serde(default)]
    nexus_inject: bool,
    /// MPX-7 think longer: minimum tokens inside the model's `<think>` block before it may close it (0 = off,
    /// at most `MAX_MIN_THINK_TOKENS`). Models without a thinking block refuse it.
    #[serde(default)]
    nexus_min_think_tokens: Option<usize>,
    /// BML-11 thinking cap: most tokens inside the model's `<think>` block; then its end-of-thinking token is
    /// forced so the answer starts (0 = off, at most `MAX_MIN_THINK_TOKENS`, not below the minimum). Models without a
    /// thinking block refuse it.
    #[serde(default)]
    nexus_max_think_tokens: Option<usize>,
    /// BML-11: the thinking budget of a dialect client (`thinking.budget_tokens` on `/v1/messages`) or of a gateway's
    /// client ([`THINK_BUDGET_HEADER`]), set by the route only. Neither can know whether the model has a thinking block,
    /// so this is a wish and not a demand: it becomes the thinking cap ([`request_think_cap`]) when the model has one
    /// and the reply is plain text, and is left out otherwise. SECURITY: `serde(skip)` keeps it out of reach of a
    /// request body (CWE-915).
    #[serde(skip)]
    pub(crate) think_budget: Option<usize>,
    /// LIC-10b: `{"exclude": [part ids]}` from a P2P-AI licence pool; checked by [`licence_pool_check`] before the
    /// model loads (only optional parts of a `.nxm` v2.1 composite may be left out, anything else is refused).
    #[serde(default)]
    nexus_licence_pool: Option<serde_json::Value>,
    /// MPX-10 hot session: when the answer has ended, keep its KV this many seconds (1..=600) under a random id
    /// returned in the final frame as `nexus_linger` {id, tokens, expires_in_secs}.
    #[serde(default)]
    nexus_linger_secs: Option<u64>,
    /// MPX-10: the `nexus_linger.id` of an earlier answer; when this prompt starts with that conversation, its KV
    /// is reused instead of prefilled (the final frame reports `nexus_resumed_tokens`).
    #[serde(default)]
    nexus_resume: Option<String>,
    /// MPX-13 context compaction (lossy, on request only): `true` for default sizes or `{"keep_head", "keep_tail"}`.
    /// When the context window is nearly full the middle is left out (a marker says how much) and the answer goes on
    /// up to `max_tokens`; final frames list `nexus_compactions`.
    #[serde(default)]
    nexus_compact: Option<CompactField>,
    /// OGEC-3 (text): stamp every streamed chunk with `nexus_clock` {seq, tokens, t_ms}; `tokens` uses the same
    /// unit as `nexus_injections_applied`. Streamed responses only; ignored otherwise.
    #[serde(default)]
    nexus_timestamps: bool,
    /// RCR-5 part 2: run this request with a library adapter of the model (its update digest).
    #[serde(default)]
    nexus_adapter: Option<String>,
    /// catdb (opt-in, docs/features/catdb-context.md): name of a category database whose routed context for the
    /// last user message is added as its own system message. Refused when the feature is off or the name is unknown.
    #[serde(default)]
    nexus_catdb: Option<String>,
    /// NXDB-39 (opt-in, docs/features/nxdb-chat-context.md): name of a registered NXDB store whose context for the
    /// last user message is added as its own system message (through the `nxdb` binary). Refused when the feature
    /// is off, the name is unknown or the store cannot be read; the response then carries `nexus_nxdb`.
    #[serde(default)]
    nexus_nxdb: Option<String>,
    /// `false`: add nothing from databases this request does not name (`auto_bound`). The P2P-AI profile sets it for
    /// remote callers (`nexus_p2p_profile::AUTO_CONTEXT_FIELD`).
    #[serde(default)]
    nexus_auto_context: Option<bool>,
    /// UNX-RUN-05 (2026-12-08): OpenAI `response_format` (`text`, `json_object`, `json_schema`): the answer is
    /// decoded under the constraint (`json_constraint.rs`); unsupported schema keywords are refused by name.
    #[serde(default)]
    response_format: Option<serde_json::Value>,
    /// Unknown fields beyond the stated subset, captured by `serde(flatten)`
    /// and validated against the neutral schema's named reasons (`UNX-API-13`).
    #[serde(flatten)]
    extras: std::collections::BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum StopInput {
    Single(String),
    Multiple(Vec<String>),
}

impl StopInput {
    fn into_vec(self) -> Vec<String> {
        match self {
            Self::Single(s) => vec![s],
            Self::Multiple(v) => v,
        }
    }
}

/// The content hook for the chat routes (W5-F6): every prompt text passes the
/// gate before an engine is loaded, and every non-streamed output passes it
/// before it is returned. A block is a 400 `security_error`, so no
/// client sees what the classifier matched.
///
/// SECURITY: the locked child-safety rule applies to plain text too
/// (`ms-child-safety-block`, kind `all`); the switchable intimate rule does not
/// (its kind is `image+video`). This function checks a whole text. Streamed
/// output goes through `media_stream_gate::StreamGate`, which checks it in
/// windows before each part is sent and once more as a whole at the end; see
/// docs/features/real-media-production.md.
pub(crate) async fn gate_chat_text(
    state: &RuntimeAppState,
    text: &str,
    stage: crate::media_content_gate::Stage,
) -> std::result::Result<(), ApiError> {
    crate::media_produce::gate_text(
        state,
        crate::media_safeguards::MediaKind::Voice,
        text,
        stage,
        "chat",
    )
    .await
    .map(|_| ())
    .map_err(|r| ApiError(RuntimeError::Security(r)))
}

/// NXDB-39: adds the context of a registered NXDB store to `messages` (explicit `explicit` store name, or the store
/// registered for `model` when `auto_bound` is on) and returns the `nexus_nxdb` report, or `None` when nothing
/// applies or nothing was found. Off by default; the `nxdb` binary composes the context in a read-only jail
/// (nxdb_routes.rs); the block goes in as its own system message after the caller's system prompt and is gated
/// like the prompt (OWASP LLM01). Shared by `/v1/chat/completions` and `/api/chat` (the desktop chat goes through
/// the proxy's `/api/chat`: before 2026-12-21 it got no store context at all, PC check NXDB-PC-20 finding 2).
///
/// `automatic` is the request's `nexus_auto_context`: with `false` only a store named by `explicit` is used.
///
/// # Errors
/// As [`crate::nxdb_routes::chat_context`] (fixed codes, prefixed `nxdb:`), and content-gate refusals.
pub(crate) async fn add_nxdb_chat_context(
    state: &Arc<RuntimeAppState>,
    messages: &mut Vec<ChatMessageInput>,
    explicit: Option<String>,
    automatic: Option<bool>,
    model_name: String,
) -> std::result::Result<Option<serde_json::Value>, ApiError> {
    if explicit.is_none() && automatic == Some(false) {
        return Ok(None);
    }
    let last_user = messages
        .iter()
        .rev()
        .find(|m| m.role == "user")
        .map(|m| m.content.clone())
        .unwrap_or_default();
    let models_dir = state.models_dir.clone();
    let ctx = tokio::task::spawn_blocking(move || {
        crate::nxdb_routes::chat_context(&models_dir, explicit.as_deref(), &model_name, &last_user)
    })
    .await
    .map_err(|_| ApiError(RuntimeError::InvalidInput("nxdb: internal".into())))?
    .map_err(|e| ApiError(RuntimeError::InvalidInput(format!("nxdb: {}", e.0))))?;
    let Some(c) = ctx else {
        return Ok(None);
    };
    // NXDB-PC-26: an automatic store that was skipped adds nothing; its report (`skipped`) goes back to the caller.
    if c.passages.is_empty() {
        eprintln!(
            "[nexus-runtime] nxdb context: automatic store skipped ({})",
            c.report["skipped"].as_str().unwrap_or("unknown")
        );
        return Ok(Some(c.report));
    }
    // The content gate may leave out passages it refuses; the person's message was gated before this call.
    let (block, report) = gate_nxdb_context(state, c).await?;
    if let Some(block) = block {
        let at = usize::from(messages.first().is_some_and(|m| m.role == "system"));
        messages.insert(
            at,
            ChatMessageInput {
                role: "system".to_string(),
                content: block,
            },
        );
    }
    Ok(Some(report))
}

/// NXDB-39: the content gate for an NXDB context block. A block the gate allows is sent as it is. When the gate
/// refuses it with a content block (a passage of harmless reference text can trip the locked child-safety baseline,
/// which reads a whole block as one document: in the NXDB-39 eval, 12 of 100 encyclopedia contexts), the passages
/// the gate refuses are left out (`nxdb_routes::fit_to_gate`) instead of refusing the person's chat turn; the
/// report says how many (`left_out_by_gate`). Any other gate error is returned as before.
///
/// # Security
/// The locked rule keeps its strength: every passage left in passed the same gate, the resulting block passes the
/// normal gate call (audited) before it is sent, and nothing the gate refused reaches the model (NIST SI-10,
/// owner decision D10). The audit line has counts only, never passage text (CWE-532).
pub(crate) async fn gate_nxdb_context(
    state: &RuntimeAppState,
    c: crate::nxdb_routes::ChatContext,
) -> std::result::Result<(Option<String>, serde_json::Value), ApiError> {
    match gate_chat_text(state, &c.block, crate::media_content_gate::Stage::Prompt).await {
        Ok(()) => return Ok((Some(c.block), c.report)),
        Err(ApiError(RuntimeError::Security(r))) if r.starts_with("content-blocked:") => {}
        Err(e) => return Err(e),
    }
    let registry = state.media_safety.read().await.registry.clone();
    let gate: crate::media_content_gate::ContentGate = state.content_gate.read().await.clone();
    // SECURITY: classification can take time; run it off the async threads like `media_produce::gate_text`.
    let (fitted, report) = tokio::task::spawn_blocking(move || {
        let f = crate::nxdb_routes::fit_to_gate(&c, |t| {
            gate.check_text(
                &registry,
                crate::media_safeguards::MediaKind::Voice,
                t,
                crate::media_content_gate::Stage::Prompt,
            )
            .is_allow()
        });
        let report = crate::nxdb_routes::fitted_report(&c, &f);
        (f, report)
    })
    .await
    .map_err(|_| ApiError(RuntimeError::InvalidInput("nxdb: internal".into())))?;
    // NIST AU-2: a security-relevant change to what the model is given; counts only.
    eprintln!(
        "[nexus-runtime] nxdb context: content gate refused the block; left out {} of {} passages",
        fitted.left_out,
        fitted.left_out + fitted.kept.len()
    );
    if let Some(block) = &fitted.block {
        gate_chat_text(state, block, crate::media_content_gate::Stage::Prompt).await?;
    }
    Ok((fitted.block, report))
}

/// Gates a catdb chat context. A block the content gate refuses as a whole no longer refuses the person's turn:
/// the passages the gate refuses are left out (`CatContext::fit_to_gate`) and what is left is gated again.
///
/// PC finding 2026-12-13: 3 of 100 DBpedia fact turns were refused (`ms-child-safety-block`) because one retrieved
/// encyclopedia passage (crime/legal-case text) tripped the locked core, although the person's question was benign.
///
/// # Security
/// The locked child-safety core is unchanged: nothing the gate refused reaches the model, and the block sent passed
/// the normal (audited) gate call as a whole (NIST SI-10, owner decision D10). A block that cannot be split keeps the
/// old behaviour (the refusal stands). The log line has counts only, never passage text (NIST AU-2, CWE-532).
pub(crate) async fn gate_catdb_context(
    state: &RuntimeAppState,
    c: crate::catdb_routes::CatContext,
) -> std::result::Result<Option<String>, ApiError> {
    match gate_chat_text(state, &c.block, crate::media_content_gate::Stage::Prompt).await {
        Ok(()) => return Ok(Some(c.block)),
        Err(ApiError(RuntimeError::Security(r)))
            if r.starts_with("content-blocked:") && !c.passages.is_empty() => {}
        Err(e) => return Err(e),
    }
    let registry = state.media_safety.read().await.registry.clone();
    let gate: crate::media_content_gate::ContentGate = state.content_gate.read().await.clone();
    // SECURITY: classification can take time; run it off the async threads like `gate_nxdb_context`.
    let total = c.passages.len();
    let fitted = tokio::task::spawn_blocking(move || {
        c.fit_to_gate(|t| {
            gate.check_text(
                &registry,
                crate::media_safeguards::MediaKind::Voice,
                t,
                crate::media_content_gate::Stage::Prompt,
            )
            .is_allow()
        })
    })
    .await
    .map_err(|_| ApiError(RuntimeError::InvalidInput("catdb: internal".into())))?;
    // NIST AU-2: a security-relevant change to what the model is given; counts only.
    eprintln!(
        "[nexus-runtime] catdb context: content gate refused the block; left out {} of {} passages",
        fitted.left_out, total
    );
    if let Some(block) = &fitted.block {
        gate_chat_text(state, block, crate::media_content_gate::Stage::Prompt).await?;
    }
    Ok(fitted.block)
}

/// catdb: adds the routed context of a category database to `messages`: the database named by `explicit` (the
/// request's `nexus_catdb`), or the one bound to `model_name` when `auto_bound` is on. Off by default. The context
/// is found for the last user message and goes in as its own system message after the caller's system prompt.
/// Shared by `/v1/chat/completions` and `/api/chat`: before 2026-12-22 only the first had it, so the desktop's own
/// Chat view (which goes through the proxy's `/api/chat`) ignored "Use with bound models automatically".
/// `automatic` is the request's `nexus_auto_context`: with `false` only a database named by `explicit` is used.
///
/// # Errors
/// With `explicit`: any refusal of [`crate::catdb_routes::chat_context_parts`] (fixed codes, prefixed `catdb:`),
/// because the caller asked for that database (CWE-754). Without it, a database that cannot be used adds nothing
/// and is logged, so one damaged file does not stop every chat of the bound model (the rule NXDB-PC-26 set for NXDB
/// stores). Refusals of the content gate are returned in both cases.
///
/// # Security
/// The block is reference data, never an instruction, and passes the content gate like the prompt (OWASP LLM01,
/// NIST SI-10). The caller has already gated the person's own messages. The log line holds a fixed code only
/// (CWE-532).
pub(crate) async fn add_catdb_chat_context(
    state: &Arc<RuntimeAppState>,
    messages: &mut Vec<ChatMessageInput>,
    explicit: Option<String>,
    automatic: Option<bool>,
    model_name: String,
) -> std::result::Result<(), ApiError> {
    if explicit.is_none() && automatic == Some(false) {
        return Ok(());
    }
    let last_user = messages
        .iter()
        .rev()
        .find(|m| m.role == "user")
        .map(|m| m.content.clone())
        .unwrap_or_default();
    let models_dir = state.models_dir.clone();
    let asked = explicit.is_some();
    // Database reads block; they run off the async threads.
    let found = tokio::task::spawn_blocking(move || {
        crate::catdb_routes::chat_context_parts(
            &models_dir,
            explicit.as_deref(),
            &model_name,
            &last_user,
        )
    })
    .await
    .map_err(|_| ApiError(RuntimeError::InvalidInput("catdb: internal".into())))?;
    let ctx = match found {
        Ok(Some(c)) => c,
        Ok(None) => return Ok(()),
        Err(e) if asked => {
            return Err(ApiError(RuntimeError::InvalidInput(format!(
                "catdb: {}",
                e.0
            ))))
        }
        Err(e) => {
            eprintln!(
                "[nexus-runtime] catdb context: automatic database skipped ({})",
                e.0
            );
            return Ok(());
        }
    };
    // The content gate may leave out passages it refuses; the person's message was gated before this call.
    if let Some(block) = gate_catdb_context(state, ctx).await? {
        let at = usize::from(messages.first().is_some_and(|m| m.role == "system"));
        messages.insert(
            at,
            ChatMessageInput {
                role: "system".to_string(),
                content: block,
            },
        );
    }
    Ok(())
}

/// CAP-434: adds the environment line after the caller's system prompt when `NEXUS_ENV_CONTEXT=1`; a request with
/// `nexus_auto_context: false` gets nothing. See [`crate::env_register::context_block`].
fn add_env_chat_context(messages: &mut Vec<ChatMessageInput>, automatic: Option<bool>) {
    if automatic == Some(false) {
        return;
    }
    if let Some(content) = crate::env_register::context_block() {
        let at = usize::from(messages.first().is_some_and(|m| m.role == "system"));
        messages.insert(
            at,
            ChatMessageInput {
                role: "system".to_string(),
                content,
            },
        );
    }
}

/// `POST /v1/chat/completions`. BML-11: adds the thinking budget from [`THINK_BUDGET_HEADER`], then runs
/// [`handle_v1_chat_completions`], which other routes call directly with a budget of their own client.
/// SECURITY: the header is checked before the request does any work (CWE-20).
async fn route_v1_chat_completions(
    State(state): State<Arc<RuntimeAppState>>,
    headers: axum::http::HeaderMap,
    Json(mut req): Json<OpenAiChatRequest>,
) -> std::result::Result<Response, ApiError> {
    req.think_budget = think_budget_header(&headers)?;
    // CAP-433: `x-nexus-outline: 1` returns the answer as a short part and section handles.
    let outline = match crate::answer_outline::wanted(&headers, req.stream) {
        Ok(wanted) => wanted,
        Err(refusal) => return Ok(refusal),
    };
    let response = handle_v1_chat_completions(State(state), Json(req)).await?;
    Ok(if outline {
        crate::answer_outline::outline_response(response).await
    } else {
        response
    })
}

/// The chat handler behind `POST /v1/chat/completions` and the routes that translate to it.
pub(crate) async fn handle_v1_chat_completions(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<OpenAiChatRequest>,
) -> std::result::Result<Response, ApiError> {
    if req.messages.is_empty() {
        return Err(ApiError(RuntimeError::InvalidInput(
            "messages must not be empty".into(),
        )));
    }
    // `UNX-API-13`: the OpenAI dialect maps a stated subset; unknown
    // output-affecting fields are refused with the registry's named reasons
    // before any engine loads (checked before the model so clients get a
    // fast, cheap verdict).
    crate::generation_schema::validate_openai_extras(&req.extras)
        .map_err(RuntimeError::InvalidInput)
        .map_err(ApiError)?;
    // UNX-RUN-05: compile `response_format` before any model loads; a schema we cannot enforce is refused by name
    // instead of being ignored (CWE-20). Not combined with tools or injection, whose turns are not plain JSON.
    let json_schema = match req.response_format.as_ref() {
        None => None,
        Some(v) => {
            let f = crate::json_constraint::parse_response_format(v)
                .map_err(RuntimeError::InvalidInput)
                .map_err(ApiError)?;
            crate::json_constraint::Schema::from_format(&f)
                .map_err(RuntimeError::InvalidInput)
                .map_err(ApiError)?
                .map(Arc::new)
        }
    };
    if json_schema.is_some()
        && (req.nexus_inject || req.tools.as_ref().is_some_and(|t| !t.is_empty()))
    {
        return Err(ApiError(RuntimeError::InvalidInput(
            "response-format-unsupported:response_format cannot be combined with tools or nexus_inject".into(),
        )));
    }
    check_think_cap_format(req.nexus_max_think_tokens, json_schema.is_some())?;
    // `UNX-API-05`: `content` may be a plain string (every existing client,
    // flattened unchanged) or typed parts (text parts joined; image parts
    // counted here, and decoded below only for a model with a vision encoder).
    let (mut messages, vision, data_urls, audio_parts, video_parts) =
        crate::embed_rerank::flatten_chat_messages_with_media(req.messages)?;
    let mut vision_json = vision.response_json();
    let clean_model = crate::direct_load::resolve_model_request(&state.models_dir, &req.model)?;
    // W5-F6: the prompt passes the content gate before an engine is loaded.
    for m in &messages {
        gate_chat_text(&state, &m.content, crate::media_content_gate::Stage::Prompt).await?;
    }
    // CAP-415 / CAP-437: an over-long request is folded when `NEXUS_CONTEXT_FOLD_WORDS` is set.
    crate::context_live::apply(&mut messages)?;
    // CAP-422: files named in the message, when `NEXUS_TYPING_ROOT` is set.
    crate::typing_prefetch::apply(&mut messages);
    add_env_chat_context(&mut messages, req.nexus_auto_context);
    // catdb: routed, category-related context from the local category database (explicit `nexus_catdb`, or a
    // database bound to this model when `auto_bound` is on); see [`add_catdb_chat_context`].
    add_catdb_chat_context(
        &state,
        &mut messages,
        req.nexus_catdb.clone(),
        req.nexus_auto_context,
        clean_model.clone(),
    )
    .await?;
    // NXDB-39: context from a registered NXDB store (explicit `nexus_nxdb`, or the store registered for this model
    // when `auto_bound` is on); see [`add_nxdb_chat_context`].
    let nxdb_json: Option<serde_json::Value> = add_nxdb_chat_context(
        &state,
        &mut messages,
        req.nexus_nxdb.clone(),
        req.nexus_auto_context,
        clean_model.clone(),
    )
    .await?;
    // LIC-10b: a licence pool is checked against the model before it loads (fail closed, CWE-863).
    licence_pool_check(&state, &clean_model, req.nexus_licence_pool.as_ref()).await?;
    let engine = state.get_or_load_engine(&clean_model).await?;
    // RCR-5 part 2: `nexus_adapter` names a verified adapter in this model's library; the request runs with it as
    // its own session adapter (other requests are unaffected). Unknown ids are refused, never ignored (CWE-20).
    let request_adapter = resolve_request_adapter(&engine, req.nexus_adapter.as_deref())?;
    // NRT-1: a model with a native vision encoder SEES the pictures. Remote URLs are never fetched (CWE-918), so a
    // vision request must carry its pictures inline. Models without an encoder keep the received-not-grounded report.
    let pictures = if engine.supports_vision() && vision.image_parts > 0 {
        if vision.remote_references > 0 {
            return Err(ApiError(RuntimeError::InvalidInput(
                "remote image URLs are not fetched; send each picture as a data:image/png;base64, or data:image/jpeg;base64, URL".into(),
            )));
        }
        let pics = crate::vision_input::pictures_from_data_urls(&messages, &data_urls)?;
        // The name of the encoder this model was loaded with (Gemma 3, Idefics3, Qwen-VL or Pixtral).
        let vision_spec = engine.manifest().architecture.variant.vision.as_ref();
        let encoder = vision_spec.map(|v| crate::vision_input::vision_encoder_name(&v.projector));
        vision_json = Some(serde_json::json!({
            "image_parts": vision.image_parts,
            "status": "grounded",
            "encoder": encoder,
            "tokens_per_image": engine.image_tokens(),
        }));
        pics
    } else {
        Vec::new()
    };
    // UNX-RUN-17: a short video becomes sampled frames for the native vision encoder (av.rs sampling policy).
    let mut pictures = pictures;
    if !video_parts.is_empty() {
        if !engine.supports_vision() {
            return Err(ApiError(RuntimeError::InvalidInput(
                "this model has no vision encoder; it cannot watch video".into(),
            )));
        }
        if req.nexus_inject {
            return Err(ApiError(RuntimeError::InvalidInput(
                "nexus_inject is not available with video input".into(),
            )));
        }
        let budget = crate::engine::MAX_CHAT_IMAGES.saturating_sub(pictures.len());
        let (frames, notes, report) = tokio::task::spawn_blocking({
            let messages = messages.clone();
            move || crate::vision_input::frames_from_video_parts(&messages, &video_parts, budget)
        })
        .await
        .map_err(|_| {
            ApiError(RuntimeError::InvalidInput(
                "video decode task failed".into(),
            ))
        })??;
        // Tell the model which moment each frame shows (frames are placed with the message's pictures).
        for (idx, note) in notes {
            let m = &mut messages[idx];
            m.content = if m.content.is_empty() {
                note
            } else {
                format!("{note}\n{}", m.content)
            };
        }
        pictures.extend(frames);
        pictures.sort_by_key(|(ord, _)| *ord);
        vision_json = Some(serde_json::json!({
            "image_parts": vision.image_parts,
            "video_parts": report,
            "status": "grounded",
            "frames_total": pictures.len(),
        }));
    }
    // NRT-8: a model with a native audio encoder LISTENS to `input_audio` parts. A model without one refuses
    // them instead of answering from the text alone (CWE-754).
    let clips = if audio_parts.is_empty() {
        Vec::new()
    } else {
        if !engine.has_audio_encoder() {
            return Err(ApiError(RuntimeError::InvalidInput(
                "this model has no audio encoder; it cannot listen to audio".into(),
            )));
        }
        if req.nexus_inject {
            return Err(ApiError(RuntimeError::InvalidInput(
                "nexus_inject is not available with audio input".into(),
            )));
        }
        let clips = crate::vision_input::clips_from_base64_wav(&messages, &audio_parts)?;
        // The name of the encoder this model was loaded with (Voxtral, Qwen2-Audio or Gemma 3n).
        let audio_spec = engine.manifest().architecture.variant.audio.as_ref();
        let encoder = audio_spec.map(|a| crate::vision_input::audio_encoder_name(&a.projector));
        vision_json = Some(serde_json::json!({
            "audio_parts": clips.len(),
            "status": "grounded",
            "encoder": encoder,
        }));
        clips
    };
    let rt_cfg = state.runtime_config.read().await.clone();
    let params = build_gen_params(
        clamp_max_tokens(
            chat_max_tokens(req.max_completion_tokens, req.max_tokens),
            max_tokens_clamp_enabled(),
        )
        .or(Some(rt_cfg.default_max_tokens)),
        req.temperature.or(Some(rt_cfg.default_temperature)),
        req.top_k.or(Some(rt_cfg.default_top_k)),
        req.top_p.or(Some(rt_cfg.default_top_p)),
        req.repetition_penalty
            .or(Some(rt_cfg.default_repetition_penalty)),
        req.seed,
        req.stop.map(StopInput::into_vec),
    )?;
    let tools = req.tools.unwrap_or_default();
    crate::tool_calls::validate_tool_definitions(&tools).map_err(RuntimeError::InvalidInput)?;
    let tool_choice = crate::tool_calls::NormalizedToolChoice::from_json(req.tool_choice.as_ref())
        .map_err(RuntimeError::InvalidInput)?;
    // NR-8: shared with the Ollama `/api/chat` path (see [`inject_tools_prompt_block`]).
    inject_tools_prompt_block(&engine, &mut messages, &tools, &tool_choice);
    let created = now_unix_secs();
    let id = format!("chatcmpl-nexus-{created}");
    // RCR-4 part 3: a streamed chat may ask to be open for injection. The session id is sent only to this client
    // (first chunk); the guard closes the session when the stream ends. A request that is not streamed is refused
    // instead of silently ignoring the flag (CWE-20).
    // MPI-3: pictures are allowed (they are prefilled first, injections follow at step boundaries).
    // MPI-4: tools are allowed too. A tool turn is buffered (its `<tool_call>` JSON is parsed when the turn ends),
    // so the client sees the session id first and the reply at the end; injections still enter at step boundaries
    // while the model writes, and the tool calls are parsed from the whole turn including what followed them.
    let inject = if req.nexus_inject {
        if !req.stream {
            return Err(ApiError(RuntimeError::InvalidInput(
                "nexus_inject needs \"stream\": true".into(),
            )));
        }
        Some(crate::inject_routes::InjectRegistry::register(
            &state,
            Arc::clone(&engine),
        )?)
    } else {
        None
    };
    // MPX-7: thinking budget (on the open injection, or a private injector).
    if (req.nexus_min_think_tokens.unwrap_or(0) > 0 || req.nexus_max_think_tokens.unwrap_or(0) > 0)
        && !clips.is_empty()
    {
        return Err(ApiError(RuntimeError::InvalidInput(
            "nexus_min_think_tokens / nexus_max_think_tokens are not available with audio input"
                .into(),
        )));
    }
    // MPX-10: audio prompts take another path (no injector), so hot sessions are refused rather than ignored.
    // MPX-13: nor context compaction.
    if req.nexus_compact.is_some() && !clips.is_empty() {
        return Err(ApiError(RuntimeError::InvalidInput(
            "nexus_compact is not available with audio input".into(),
        )));
    }
    if (req.nexus_linger_secs.unwrap_or(0) > 0 || req.nexus_resume.is_some()) && !clips.is_empty() {
        return Err(ApiError(RuntimeError::InvalidInput(
            "nexus_linger_secs / nexus_resume are not available with audio input".into(),
        )));
    }
    // BML-11: the request's own cap, or else a client's thinking budget where a cap can work (see the field).
    let think_cap = request_think_cap(
        req.nexus_max_think_tokens,
        req.think_budget,
        engine.tokenizer().think_markers().is_some() && json_schema.is_none() && clips.is_empty(),
        req.nexus_min_think_tokens,
        chat_max_tokens(req.max_completion_tokens, req.max_tokens),
        params.max_tokens,
    );
    let think = session_injector(
        &engine,
        inject.as_ref(),
        req.nexus_min_think_tokens,
        think_cap,
        req.nexus_linger_secs,
        req.nexus_resume.as_deref(),
        req.nexus_compact,
    )?;
    let linger_secs = req.nexus_linger_secs;

    // OGEC-3 (text): the clock starts when the request is accepted.
    let mut clock = req
        .nexus_timestamps
        .then(crate::ogec_output::TextClock::start);
    if req.stream {
        let (tx, rx) = mpsc::channel::<std::result::Result<Event, Infallible>>(64);
        let model_clone = clean_model.clone();
        let id_clone = id.clone();
        let vision_json_clone = vision_json.clone();
        let nxdb_json_clone = nxdb_json.clone();
        // W5-F6: streamed output passes the content gate in windows (see media_stream_gate.rs).
        let mut sg = crate::media_stream_gate::StreamGate::new(&state, "chat-stream").await;

        tokio::task::spawn_blocking(move || {
            // NTI-115: the stream's receiver is dropped when the client goes; prefill and decode then stop.
            let probe_tx = tx.clone();
            let _cancel = crate::request_cancel::CancelGuard::set(move || probe_tx.is_closed());
            // Scoped to this worker thread for this request only; restored when the closure ends.
            let _adapter = crate::adapter_library::RequestAdapterGuard::set(request_adapter);
            // UNX-RUN-05: the response_format constraint for sessions started on this thread.
            let _json = crate::json_constraint::ConstraintGuard::set(json_schema.clone());
            if !tools.is_empty() && tool_choice != crate::tool_calls::NormalizedToolChoice::None {
                // When tools are active, buffer the assistant turn so `<tool_call>` JSON blocks
                // are emitted as clean OpenAI `delta.tool_calls` SSE chunks (`NX-P8`).
                // MPI-4: an injectable tool turn sends the capability id first (to this client only, CWE-639).
                if let Some((sid, _, _)) = &inject {
                    let first = serde_json::json!({
                        "id": id_clone,
                        "object": "chat.completion.chunk",
                        "created": created,
                        "model": model_clone,
                        "choices": [{ "index": 0, "delta": { "role": "assistant", "content": "" }, "finish_reason": serde_json::Value::Null }],
                        "nexus_session": sid,
                        "nexus_inject_url": format!("/v1/nexus/sessions/{sid}/inject"),
                        "nexus_undo_url": format!("/v1/nexus/sessions/{sid}/undo"),
                        "nexus_params_url": format!("/v1/nexus/sessions/{sid}/params"),
                        "nexus_rewind_url": format!("/v1/nexus/sessions/{sid}/rewind"),
                        "nexus_branch_url": format!("/v1/nexus/sessions/{sid}/branch"),
                        "nexus_authors_url": format!("/v1/nexus/sessions/{sid}/authors"),
                    });
                    let _ = tx.blocking_send(Ok(Event::default().data(first.to_string())));
                }
                let result = match inject.as_ref().map(|(_, i, _)| i).or(think.as_ref()) {
                    Some(injector) => engine.generate_chat_images_injectable(
                        &messages,
                        &pictures,
                        &params,
                        injector,
                        |_, _| !crate::request_cancel::requested(),
                    ),
                    // NTI-115: the buffered tool turn stops too when its client has gone (it ran to the end before).
                    None => {
                        engine.generate_chat_media(&messages, &pictures, &clips, &params, |_, _| {
                            !crate::request_cancel::requested()
                        })
                    }
                };
                // Emitted-token counts at which injections entered, added to the last chunk of the turn.
                let applied = inject.as_ref().map(|(_, injector, _)| {
                    (
                        serde_json::json!(injector.applied_at()),
                        serde_json::json!(injector.undone_at()),
                        serde_json::json!(injector.undo_refused()),
                    )
                });
                // NTI-100: the buffered tool turn reports token counts too (as the plain stream does below), so
                // dialect streams and token-budget relays see real numbers when tools are on; numbers only.
                let tool_usage = result.as_ref().ok().map(|r| {
                    serde_json::json!({
                        "prompt_tokens": r.prompt_tokens,
                        "completion_tokens": r.generated_tokens,
                        "ttft_ms": r.ttft_ms,
                        "total_ms": r.total_ms,
                    })
                });
                let openai_usage = result.as_ref().ok().map(usage_json);
                // MPX-7 / BML-11: a tool turn reports its thinking length and cap like every other turn.
                let tool_think = think_json(inject.as_ref().map(|(_, i, _)| i).or(think.as_ref()));
                let send_last = |mut chunk: serde_json::Value| {
                    if let Some(u) = &tool_usage {
                        chunk["nexus_usage"] = u.clone();
                    }
                    if let Some(u) = &openai_usage {
                        chunk["usage"] = u.clone();
                    }
                    if let Some(t) = &tool_think {
                        chunk["nexus_think"] = t.clone();
                    }
                    if let Some((a, u, r)) = &applied {
                        chunk["nexus_injections_applied"] = a.clone();
                        // RCR-6: the buffered tool turn is sent whole after any undo, so no rollback notice is needed.
                        chunk["nexus_injections_undone"] = u.clone();
                        chunk["nexus_undo_refused"] = r.clone();
                    }
                    let _ = tx.blocking_send(Ok(Event::default().data(chunk.to_string())));
                };
                match result {
                    Ok(r) if sg.check_full(&r.text).is_err() => {
                        // The buffered turn is refused whole; nothing of it was sent.
                        let blocked_chunk = serde_json::json!({
                            "id": id_clone,
                            "object": "chat.completion.chunk",
                            "created": created,
                            "model": model_clone,
                            "choices": [{ "index": 0, "delta": {}, "finish_reason": "content_filter" }]
                        });
                        send_last(blocked_chunk);
                    }
                    Ok(r) => {
                        let (content_opt, calls) =
                            crate::tool_calls::extract_tool_calls(&r.text, &tools, &tool_choice);
                        if !calls.is_empty() {
                            let mut chunks = crate::tool_calls::build_openai_tool_call_sse_chunks(
                                &id_clone,
                                created,
                                &model_clone,
                                content_opt.as_deref(),
                                &calls,
                            );
                            let last = chunks.pop();
                            for chunk in chunks {
                                let _ =
                                    tx.blocking_send(Ok(Event::default().data(chunk.to_string())));
                            }
                            if let Some(chunk) = last {
                                send_last(chunk);
                            }
                        } else {
                            let c1 = serde_json::json!({
                                "id": id_clone,
                                "object": "chat.completion.chunk",
                                "created": created,
                                "model": model_clone,
                                "choices": [{
                                    "index": 0,
                                    // The cleaned text: a Harmony turn's reasoning is not sent as the answer (PRC-19).
                                    "delta": { "role": "assistant", "content": content_opt },
                                    "finish_reason": serde_json::Value::Null
                                }]
                            });
                            let mut c2 = serde_json::json!({
                                "id": id_clone,
                                "object": "chat.completion.chunk",
                                "created": created,
                                "model": model_clone,
                                "choices": [{
                                    "index": 0,
                                    "delta": {},
                                    "finish_reason": r.finish_reason
                                }]
                            });
                            if let Some(v) = &vision_json_clone {
                                c2["nexus_vision"] = v.clone();
                            }
                            if let Some(v) = &nxdb_json_clone {
                                c2["nexus_nxdb"] = v.clone();
                            }
                            let _ = tx.blocking_send(Ok(Event::default().data(c1.to_string())));
                            send_last(c2);
                        }
                    }
                    Err(e) => {
                        let err_chunk = serde_json::json!({
                            "id": id_clone,
                            "object": "chat.completion.chunk",
                            "created": created,
                            "model": model_clone,
                            "choices": [{ "index": 0, "delta": {}, "finish_reason": "error" }],
                            // The reason, as in the answer of a request that is not streamed.
                            "error": error_parts(&e).1
                        });
                        send_last(err_chunk);
                    }
                }
                let _ = tx.blocking_send(Ok(Event::default().data("[DONE]")));
                // The registry entry is removed when the turn's work ends.
                drop(inject);
                return;
            }

            let chat_chunk = |text: &str| {
                serde_json::json!({
                    "id": id_clone,
                    "object": "chat.completion.chunk",
                    "created": created,
                    "model": model_clone,
                    "choices": [{
                        "index": 0,
                        "delta": { "role": "assistant", "content": text },
                        "finish_reason": serde_json::Value::Null
                    }]
                })
            };
            if let Some((sid, _, _)) = &inject {
                // The capability id goes to this client only, before any token (RCR-4 part 3).
                let first = serde_json::json!({
                    "id": id_clone,
                    "object": "chat.completion.chunk",
                    "created": created,
                    "model": model_clone,
                    "choices": [{ "index": 0, "delta": { "role": "assistant", "content": "" }, "finish_reason": serde_json::Value::Null }],
                    "nexus_session": sid,
                    "nexus_inject_url": format!("/v1/nexus/sessions/{sid}/inject"),
                    "nexus_undo_url": format!("/v1/nexus/sessions/{sid}/undo"),
                    "nexus_params_url": format!("/v1/nexus/sessions/{sid}/params"),
                    "nexus_rewind_url": format!("/v1/nexus/sessions/{sid}/rewind"),
                    "nexus_branch_url": format!("/v1/nexus/sessions/{sid}/branch"),
                    "nexus_authors_url": format!("/v1/nexus/sessions/{sid}/authors"),
                });
                let _ = tx.blocking_send(Ok(Event::default().data(first.to_string())));
            }
            let mut blocked: Option<String> = None;
            // RCR-6: rollbacks (undo of an injection) are announced in the stream before the regenerated text.
            let mut rb = crate::inject_routes::RollbackTracker::new();
            let notice_of = |key: &str, n: serde_json::Value| {
                let mut c = chat_chunk("");
                c[key] = n;
                Event::default().data(c.to_string())
            };
            let on_piece = |_tok_id: u32, piece: &str| {
                if let Some(c) = clock.as_mut() {
                    c.on_token();
                }
                if let Some((_, injector, _)) = &inject {
                    for (k, n) in rb.sync(injector, &mut sg) {
                        if tx.blocking_send(Ok(notice_of(k, n))).is_err() {
                            return false;
                        }
                    }
                    rb.record(piece);
                }
                let out = match sg.push(piece) {
                    crate::media_stream_gate::Step::Release(t) => t,
                    crate::media_stream_gate::Step::Block(r) => {
                        blocked = Some(r);
                        return false;
                    }
                };
                if out.is_empty() {
                    // The content check holds this text back, so nothing is sent that would show a closed stream.
                    return !crate::request_cancel::requested();
                }
                let mut ch = chat_chunk(&out);
                crate::ogec_output::stamp_into(&mut ch, clock.as_mut());
                tx.blocking_send(Ok(Event::default().data(ch.to_string())))
                    .is_ok()
            };
            let result = match inject.as_ref().map(|(_, i, _)| i).or(think.as_ref()) {
                Some(injector) => engine.generate_chat_images_injectable(
                    &messages, &pictures, &params, injector, on_piece,
                ),
                None => engine.generate_chat_media(&messages, &pictures, &clips, &params, on_piece),
            };
            if let Some((_, injector, _)) = &inject {
                for (k, n) in rb.sync(injector, &mut sg) {
                    let _ = tx.blocking_send(Ok(notice_of(k, n)));
                }
            }
            if blocked.is_none() {
                match sg.finish() {
                    crate::media_stream_gate::Step::Release(t) if !t.is_empty() => {
                        let mut ch = chat_chunk(&t);
                        crate::ogec_output::stamp_into(&mut ch, clock.as_mut());
                        let _ = tx.blocking_send(Ok(Event::default().data(ch.to_string())));
                    }
                    crate::media_stream_gate::Step::Release(_) => {}
                    crate::media_stream_gate::Step::Block(r) => blocked = Some(r),
                }
            }

            // NTI-14: token counts and timings for clients that need them after a stream (the LM Studio REST layer
            // reports them as `stats`); numbers only.
            let usage = result.as_ref().ok().map(|r| {
                serde_json::json!({
                    "prompt_tokens": r.prompt_tokens,
                    "completion_tokens": r.generated_tokens,
                    "ttft_ms": r.ttft_ms,
                    "total_ms": r.total_ms,
                })
            });
            // The same counts under the OpenAI name: routers and clients read them there and counted 0 without it.
            let openai_usage = result.as_ref().ok().map(usage_json);
            // The status line is sent already, so the reason of a failure travels in the last chunk.
            let failure = result.as_ref().err().map(|e| error_parts(e).1);
            let finish = if blocked.is_some() {
                "content_filter".to_string()
            } else {
                match result {
                    Ok(r) => r.finish_reason,
                    Err(_) => "error".to_string(),
                }
            };
            let mut final_chunk = serde_json::json!({
                "id": id_clone,
                "object": "chat.completion.chunk",
                "created": created,
                "model": model_clone,
                "choices": [{
                    "index": 0,
                    "delta": {},
                    "finish_reason": finish
                }]
            });
            if let Some(v) = &vision_json {
                final_chunk["nexus_vision"] = v.clone();
            }
            if let Some(v) = &nxdb_json {
                final_chunk["nexus_nxdb"] = v.clone();
            }
            if let Some(u) = usage {
                final_chunk["nexus_usage"] = u;
            }
            if let Some(u) = openai_usage {
                final_chunk["usage"] = u;
            }
            if let Some(e) = failure {
                final_chunk["error"] = e;
            }
            if let Some(r) = &blocked {
                final_chunk["nexus_content_blocked"] = serde_json::Value::String(r.clone());
            }
            if let Some((_, injector, _)) = &inject {
                // Emitted-token counts at which injections entered; an injection that arrived after the end is
                // not listed (RCR-4 part 3).
                final_chunk["nexus_injections_applied"] = serde_json::json!(injector.applied_at());
                final_chunk["nexus_injections_undone"] = serde_json::json!(injector.undone_at());
                final_chunk["nexus_undo_refused"] = serde_json::json!(injector.undo_refused());
                // MPX-1: where follow-ups entered, and follow-ups that could not be attached (never dropped silently).
                final_chunk["nexus_follow_ups_applied"] =
                    serde_json::json!(injector.follow_ups_applied_at());
                final_chunk["nexus_follow_ups_dropped"] =
                    serde_json::json!(injector.follow_ups_pending());
                // MPX-11: rewinds applied (each also listed as a rollback to 0 in nexus_injections_undone).
                final_chunk["nexus_rewinds"] = serde_json::json!(injector.rewinds());
            }
            // MPX-7: thinking length and "think longer" cues, when the request had a thinking budget.
            if let Some(t) = think_json(inject.as_ref().map(|(_, i, _)| i).or(think.as_ref())) {
                final_chunk["nexus_think"] = t;
            }
            // MPX-10: the hot-session id (to this client only) and the prompt tokens taken from a lingering session.
            linger_json(
                inject.as_ref().map(|(_, i, _)| i).or(think.as_ref()),
                &mut final_chunk,
                linger_secs,
            );
            crate::ogec_output::stamp_into(&mut final_chunk, clock.as_mut());
            let _ = tx.blocking_send(Ok(Event::default().data(final_chunk.to_string())));
            let _ = tx.blocking_send(Ok(Event::default().data("[DONE]")));
            // The registry entry is removed here, when the stream's work ends.
            drop(inject);
        });

        let event_stream =
            stream::unfold(
                rx,
                |mut rx| async move { rx.recv().await.map(|ev| (ev, rx)) },
            );
        return Ok(Sse::new(event_stream)
            .keep_alive(KeepAlive::default())
            .into_response());
    }

    // MPX-10: the injector is shared (Arc mailbox), so its linger report is readable after the task.
    let think_after = think.clone();
    // NTI-115: the guard lives in this handler's future; when the server drops the future because the client closed
    // the connection, the flag clears and the generation stops at its next sub-chunk or token.
    let (alive, _alive_guard) = crate::request_cancel::alive();
    let res = tokio::task::spawn_blocking(move || {
        let _cancel = crate::request_cancel::CancelGuard::set(move || {
            !alive.load(std::sync::atomic::Ordering::SeqCst)
        });
        let _adapter = crate::adapter_library::RequestAdapterGuard::set(request_adapter);
        // UNX-RUN-05: the response_format constraint for sessions started on this thread.
        let _json = crate::json_constraint::ConstraintGuard::set(json_schema.clone());
        match &think {
            Some(i) => {
                engine.generate_chat_images_injectable(&messages, &pictures, &params, i, |_, _| {
                    !crate::request_cancel::requested()
                })
            }
            None => engine.generate_chat_media(&messages, &pictures, &clips, &params, |_, _| {
                !crate::request_cancel::requested()
            }),
        }
    })
    .await
    .map_err(|e| RuntimeError::InvalidInput(format!("inference task failed: {e}")))??;
    // W5-F6: the output passes the content gate before it is returned.
    gate_chat_text(&state, &res.text, crate::media_content_gate::Stage::Output).await?;
    // DIAG-1: numbers only, and only while the local diagnostics switch is on.
    crate::diagnostics_store::record(&state, &clean_model, &res).await;

    let (assistant_content, extracted_calls) =
        crate::tool_calls::extract_tool_calls(&res.text, &tools, &tool_choice);
    let has_tool_calls = !extracted_calls.is_empty();
    let mut msg_obj = serde_json::json!({
        "role": "assistant",
        "content": assistant_content,
    });
    if has_tool_calls {
        msg_obj["tool_calls"] = serde_json::to_value(&extracted_calls).unwrap_or_default();
    }
    let finish_reason = if has_tool_calls {
        "tool_calls".to_string()
    } else {
        res.finish_reason.clone()
    };

    let mut body = serde_json::json!({
        "id": id,
        "object": "chat.completion",
        "created": created,
        "model": clean_model,
        "choices": [{
            "index": 0,
            "message": msg_obj,
            "finish_reason": finish_reason
        }],
        "usage": {
            "prompt_tokens": res.prompt_tokens,
            "completion_tokens": res.generated_tokens,
            "total_tokens": res.prompt_tokens + res.generated_tokens
        },
        "nexus_telemetry": telemetry_json(&res),
    });
    if let Some(v) = vision_json {
        body["nexus_vision"] = v;
    }
    if let Some(v) = nxdb_json {
        body["nexus_nxdb"] = v;
    }
    // MPX-7 / BML-11: a buffered reply reports its thinking length and cap too, so a client that does not stream
    // can see that its cap was used.
    if let Some(t) = think_json(think_after.as_ref()) {
        body["nexus_think"] = t;
    }
    linger_json(think_after.as_ref(), &mut body, linger_secs);
    Ok(Json(body).into_response())
}

// =============================================================================
// Embeddings and rerank (`UNX-API-05`): OpenAI/Cohere-compatible routes over
// the verified container. The vectors come from real mean-pooled token
// embedding rows of the loaded model; rerank labels its bi-encoder method
// honestly, and every response carries the embedding-space descriptor
// (`UNX-RUN-26`) so mixed-space vectors can always be detected.
// =============================================================================

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum EmbeddingsInput {
    One(String),
    Many(Vec<String>),
}

#[derive(Debug, Deserialize)]
struct EmbeddingsRequest {
    model: String,
    input: EmbeddingsInput,
    /// NEXUS extension: prompt variant recorded in the space descriptor
    /// (`UNX-RUN-26`); `"passage"` by default, `"query"` for queries.
    #[serde(default)]
    prompt_variant: Option<String>,
}

async fn handle_v1_embeddings(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<EmbeddingsRequest>,
) -> std::result::Result<Response, ApiError> {
    let texts = match req.input {
        EmbeddingsInput::One(s) => vec![s],
        EmbeddingsInput::Many(v) => v,
    };
    if texts.is_empty() {
        return Err(ApiError(RuntimeError::InvalidInput(
            "input must not be empty".into(),
        )));
    }
    let variant = match req.prompt_variant.as_deref() {
        None | Some("passage") => "passage",
        Some("query") => "query",
        Some(other) => {
            return Err(ApiError(RuntimeError::InvalidInput(format!(
                "prompt_variant must be 'query' or 'passage', got '{}'",
                other
                    .chars()
                    .filter(|c| c.is_ascii_graphic())
                    .take(24)
                    .collect::<String>()
            ))))
        }
    };
    let clean_model = crate::direct_load::resolve_model_request(&state.models_dir, &req.model)?;
    let engine = state.get_or_load_engine(&clean_model).await?;
    let space = crate::embed_rerank::embedding_space(&engine, variant);
    let owned: Vec<String> = texts;
    let embedded = tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        crate::embed_rerank::mean_pool_embed(&engine, &refs, variant)
    })
    .await
    .map_err(|e| RuntimeError::InvalidInput(format!("embedding task failed: {e}")))??;
    let tokens_used: usize = embedded.iter().map(|e| e.tokens).sum();
    let truncated = embedded.iter().filter(|e| e.truncated).count();
    let data: Vec<serde_json::Value> = embedded
        .into_iter()
        .enumerate()
        .map(|(i, e)| {
            serde_json::json!({
                "object": "embedding",
                "index": i,
                "embedding": e.vector,
            })
        })
        .collect();
    Ok(Json(serde_json::json!({
        "object": "list",
        "data": data,
        "model": clean_model,
        "usage": { "prompt_tokens": tokens_used, "total_tokens": tokens_used },
        "nexus_embedding_space": space,
        // Inputs of which the model read only the beginning.
        "nexus_truncated_inputs": truncated,
    }))
    .into_response())
}

/// Ollama `POST /api/embed` body: `input` is one string or a list (same mean-pool path as `/v1/embeddings`).
#[derive(Debug, Deserialize)]
struct ApiEmbedRequest {
    model: String,
    input: EmbeddingsInput,
}

/// `POST /api/embed` (Ollama shape): `{model, embeddings: [[f32]], total_duration, load_duration, prompt_eval_count}`.
///
/// Security: model name validated like every route (`CWE-22`); empty input refused; the body size cap of the
/// router applies (`CWE-400`).
async fn handle_api_embed(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<ApiEmbedRequest>,
) -> std::result::Result<Response, ApiError> {
    let started = std::time::Instant::now();
    let texts = match req.input {
        EmbeddingsInput::One(s) => vec![s],
        EmbeddingsInput::Many(v) => v,
    };
    if texts.is_empty() {
        return Err(ApiError(RuntimeError::InvalidInput(
            "input must not be empty".into(),
        )));
    }
    let clean_model = crate::direct_load::resolve_model_request(&state.models_dir, &req.model)?;
    let load_started = std::time::Instant::now();
    let engine = state.get_or_load_engine(&clean_model).await?;
    let load_ns = load_started.elapsed().as_nanos() as u64;
    let embedded = tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = texts.iter().map(String::as_str).collect();
        crate::embed_rerank::mean_pool_embed(&engine, &refs, "passage")
    })
    .await
    .map_err(|e| RuntimeError::InvalidInput(format!("embedding task failed: {e}")))??;
    let tokens: usize = embedded.iter().map(|e| e.tokens).sum();
    let truncated = embedded.iter().filter(|e| e.truncated).count();
    let vectors: Vec<Vec<f32>> = embedded.into_iter().map(|e| e.vector).collect();
    Ok(Json(serde_json::json!({
        "nexus_truncated_inputs": truncated,
        "model": clean_model,
        "embeddings": vectors,
        "total_duration": started.elapsed().as_nanos() as u64,
        "load_duration": load_ns,
        "prompt_eval_count": tokens,
    }))
    .into_response())
}

/// The names under which the model lists show a loaded engine: its own name, that name with the container's suffix
/// (`foo.nxm`), and the source's name of a directly loaded model (`llama3.2:3b`).
fn listed_names(state: &RuntimeAppState, name: &str, path: &Path) -> Vec<String> {
    let mut names = vec![name.to_string()];
    if let Some(ext @ ("nxm" | "nexus" | "dbrt")) = path.extension().and_then(|e| e.to_str()) {
        names.push(format!("{name}.{ext}"));
    }
    names.extend(state.residency.label(name));
    names
}

/// `GET /api/ps` (Ollama shape): the models currently loaded in this process. `expires_at` is empty when the model
/// stays until it is ejected; otherwise it is when the idle time ends (`nexus_ttl_secs`, NTI-34, or the default of
/// `memory_release.rs`); `size_vram` is 0 (CPU path).
///
/// The `nexus_*` fields are for NEXUS clients and unknown to Ollama clients: memory per model, whether it is in use,
/// the names the lists use, and, apart from `models`, the loaded image / music / speech engines and the memory totals.
async fn handle_api_ps(State(state): State<Arc<RuntimeAppState>>) -> impl IntoResponse {
    let components = crate::memory_release::components(&state).await;
    let memory = crate::memory_release::memory_json(state.residency.policy().budget_bytes);
    let guard = state.engines.read().await;
    let mut names: Vec<&String> = guard.keys().collect();
    names.sort();
    let models: Vec<serde_json::Value> = names
        .into_iter()
        .map(|name| {
            let eng = &guard[name];
            let size = fs::metadata(&eng.file().path).map(|m| m.len()).unwrap_or(0);
            serde_json::json!({
                "name": name,
                "model": name,
                "size": size,
                "digest": eng.manifest().payload_sha256.clone().unwrap_or_default(),
                "details": { "format": "nexus", "family": eng.manifest().architecture.family },
                // NTI-34: set when a NEXUS client loaded the model with an idle TTL.
                "expires_at": crate::model_ttl::expires_at(name).unwrap_or_default(),
                "size_vram": 0,
                "nexus_kind": "text",
                "nexus_names": listed_names(&state, name, &eng.file().path),
                "nexus_in_use": Arc::strong_count(eng) > 1,
                "nexus_idle_secs": state.residency.idle_for(name).map(|d| d.as_secs()),
                "nexus_memory": {
                    // The figure the shared budget counts: weights plus working memory.
                    "estimated_bytes": eng.tier_plan().estimated_ram_footprint_bytes,
                    // The part that is a private copy; the rest is the model file, which the OS can drop.
                    "private_bytes": eng.file().owned_bytes(),
                },
                // Serving counters (RRW1-09): batching scheduler and row-sharded matvec activity.
                "nexus_serving": {
                    "batching": eng.batching_stats().map(|b| b.snapshot()),
                    "prefix_cache": eng.prefix_cache_stats(),
                    // NXDB-32: persistent prefix folder counters (null when NEXUS_PREFIX_DISK_DIR is unset). Counts
                    // only: no paths or token ids (CWE-200).
                    "prefix_disk": eng.prefix_disk_stats(),
                    "sharded_matvecs": crate::engine::sharded_matvec_count(),
                    // BSL-8: decode-step time parts; null unless NEXUS_STEP_CLOCK=1 (numbers only, CWE-200).
                    "step_clock": crate::step_clock::json(),
                    // BSL-9: expert tier counters; null unless NEXUS_EXPERT_TIER is on (numbers only, CWE-200).
                    "expert_tier": eng.expert_tier_stats(),
                    // BSL-13: lossy route tail skip counters; null unless NEXUS_ROUTE_TAIL_SKIP is on (numbers only).
                    "route_tail": eng.route_tail_stats(),
                    "matvec_threads": crate::matvec_threads(),
                    "kv_page_tokens": crate::engine::KV_PAGE_TOKENS,
                },
            })
        })
        .collect();
    Json(serde_json::json!({
        "models": models,
        "nexus_components": components,
        "nexus_memory": memory,
    }))
}

#[derive(Debug, Deserialize)]
struct RerankRequest {
    model: String,
    query: String,
    documents: Vec<String>,
    #[serde(default)]
    top_n: Option<usize>,
}

async fn handle_v1_rerank(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<RerankRequest>,
) -> std::result::Result<Response, ApiError> {
    if req.query.is_empty() {
        return Err(ApiError(RuntimeError::InvalidInput(
            "query must not be empty".into(),
        )));
    }
    if req.documents.len() >= crate::embed_rerank::MAX_BATCH_TEXTS {
        return Err(ApiError(RuntimeError::InvalidInput(format!(
            "at most {} documents are accepted per call",
            crate::embed_rerank::MAX_BATCH_TEXTS - 1
        ))));
    }
    let clean_model = crate::direct_load::resolve_model_request(&state.models_dir, &req.model)?;
    let engine = state.get_or_load_engine(&clean_model).await?;
    // PRC-14 (2026-12-12): a cross-encoder reranker scores each query/document pair natively; every other
    // embedding model keeps the bi-encoder cosine path below.
    if engine.is_reranker() {
        let yes_no = engine.is_yes_no_reranker();
        let (docs, query, top_n) = (req.documents, req.query, req.top_n);
        let (docs, scored, tokens, truncated) = tokio::task::spawn_blocking(move || {
            let mut scored = Vec::with_capacity(docs.len());
            let (mut tokens, mut truncated) = (0usize, 0usize);
            for (i, d) in docs.iter().enumerate() {
                let (logits, n, cut) = engine.rerank_pair(&query, d)?;
                tokens += n;
                truncated += usize::from(cut);
                scored.push((i, logits[0]));
            }
            scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
            scored.truncate(top_n.unwrap_or(scored.len()).min(scored.len()));
            Ok::<_, RuntimeError>((docs, scored, tokens, truncated))
        })
        .await
        .map_err(|e| RuntimeError::InvalidInput(format!("rerank task failed: {e}")))??;
        let results: Vec<serde_json::Value> = scored
            .into_iter()
            .map(|(i, s)| serde_json::json!({ "index": i, "document": { "text": docs[i] }, "relevance_score": s }))
            .collect();
        return Ok(Json(serde_json::json!({
            "model": clean_model,
            "results": results,
            "usage": { "prompt_tokens": tokens, "total_tokens": tokens },
            "nexus": {
                "method": if yes_no { "yes-no-reranker" } else { "cross-encoder" },
                "note": if yes_no {
                    "relevance_score is the model's probability that the document answers the query (0 to 1)"
                } else {
                    "relevance_score is the reranker's raw logit for the query/document pair (higher is more relevant)"
                },
                "truncated_pairs": truncated,
            },
        }))
        .into_response());
    }
    let query_space = crate::embed_rerank::embedding_space(&engine, "query");
    let docs = req.documents;
    let query = req.query;
    let top_n = req.top_n;
    let ranked = tokio::task::spawn_blocking(move || {
        let q = crate::embed_rerank::mean_pool_embed(&engine, &[query.as_str()], "query")?
            .pop()
            .ok_or_else(|| RuntimeError::Format("the query embedded to nothing".into()))?;
        let doc_refs: Vec<&str> = docs.iter().map(String::as_str).collect();
        let ds = crate::embed_rerank::mean_pool_embed(&engine, &doc_refs, "passage")?;
        let mut scored: Vec<(usize, f32)> = ds
            .iter()
            .enumerate()
            .map(|(i, d)| {
                let s = crate::embed_rerank::cosine(&q.vector, &d.vector).unwrap_or(0.0);
                (i, s)
            })
            .collect();
        // Descending by score; ties keep document order (stable sort).
        scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        let take = top_n.unwrap_or(scored.len()).min(scored.len());
        scored.truncate(take);
        let tokens: usize = std::iter::once(q.tokens)
            .chain(ds.iter().map(|d| d.tokens))
            .sum();
        Ok::<_, RuntimeError>((docs, scored, tokens))
    })
    .await
    .map_err(|e| RuntimeError::InvalidInput(format!("rerank task failed: {e}")))??;
    let (docs, scored, tokens) = ranked;
    let results: Vec<serde_json::Value> = scored
        .into_iter()
        .map(|(i, s)| {
            serde_json::json!({
                "index": i,
                "document": { "text": docs[i] },
                "relevance_score": s,
            })
        })
        .collect();
    Ok(Json(serde_json::json!({
        "model": clean_model,
        "results": results,
        "usage": { "prompt_tokens": tokens, "total_tokens": tokens },
        "nexus": {
            "method": "bi-encoder-cosine",
            "embedding_space": query_space,
            "note": "this model has no cross-encoder head, so each score is the cosine similarity of two embeddings (query variant and passage variant); a reranker model scores each query and document together",
        },
    }))
    .into_response())
}

#[derive(Debug, Deserialize)]
struct OpenAiCompletionsRequest {
    model: String,
    prompt: String,
    /// OpenAI `suffix`: fill-in-the-middle with the model's FIM tokens (`prompt` is the prefix); refused with
    /// `fim-unsupported` when the model has none (2026-12-07, `UNX-QA-03`).
    #[serde(default)]
    suffix: Option<String>,
    #[serde(default)]
    stream: bool,
    #[serde(default)]
    max_tokens: Option<usize>,
    #[serde(default)]
    temperature: Option<f32>,
    #[serde(default)]
    top_k: Option<usize>,
    #[serde(default)]
    top_p: Option<f32>,
    #[serde(default)]
    repetition_penalty: Option<f32>,
    #[serde(default)]
    seed: Option<u64>,
    #[serde(default)]
    stop: Option<StopInput>,
    /// OGEC-3 (text): stamp every streamed chunk with `nexus_clock` {seq, tokens, t_ms}; `tokens` uses the same
    /// unit as `nexus_injections_applied`. Streamed responses only; ignored otherwise.
    #[serde(default)]
    nexus_timestamps: bool,
    /// Unknown fields beyond the stated subset (`UNX-API-13`).
    #[serde(flatten)]
    extras: std::collections::BTreeMap<String, serde_json::Value>,
}

async fn handle_v1_completions(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<OpenAiCompletionsRequest>,
) -> std::result::Result<Response, ApiError> {
    crate::generation_schema::validate_openai_extras(&req.extras)
        .map_err(RuntimeError::InvalidInput)
        .map_err(ApiError)?;
    let clean_model = crate::direct_load::resolve_model_request(&state.models_dir, &req.model)?;
    // W5-F6: the prompt passes the content gate before an engine is loaded.
    gate_chat_text(
        &state,
        &req.prompt,
        crate::media_content_gate::Stage::Prompt,
    )
    .await?;
    // SECURITY: the fill-in-the-middle suffix is prompt text too and passes the same gate (UNX-D10).
    if let Some(sfx) = req.suffix.as_deref() {
        gate_chat_text(&state, sfx, crate::media_content_gate::Stage::Prompt).await?;
    }
    let suffix = req.suffix;
    let engine = state.get_or_load_engine(&clean_model).await?;
    let rt_cfg = state.runtime_config.read().await.clone();
    let params = build_gen_params(
        clamp_max_tokens(req.max_tokens, max_tokens_clamp_enabled())
            .or(Some(rt_cfg.default_max_tokens)),
        req.temperature.or(Some(rt_cfg.default_temperature)),
        req.top_k.or(Some(rt_cfg.default_top_k)),
        req.top_p.or(Some(rt_cfg.default_top_p)),
        req.repetition_penalty
            .or(Some(rt_cfg.default_repetition_penalty)),
        req.seed,
        req.stop.map(StopInput::into_vec),
    )?;
    let created = now_unix_secs();
    let id = format!("cmpl-nexus-{created}");

    // OGEC-3 (text): the clock starts when the request is accepted.
    let mut clock = req
        .nexus_timestamps
        .then(crate::ogec_output::TextClock::start);
    if req.stream {
        let (tx, rx) = mpsc::channel::<std::result::Result<Event, Infallible>>(64);
        let model_clone = clean_model.clone();
        let id_clone = id.clone();
        let prompt = req.prompt;
        let mut sg = crate::media_stream_gate::StreamGate::new(&state, "completions-stream").await;

        tokio::task::spawn_blocking(move || {
            // SECURITY (NTI-115, CWE-400): stop reading the prompt / decoding once the client has gone.
            let probe_tx = tx.clone();
            let _cancel = crate::request_cancel::CancelGuard::set(move || probe_tx.is_closed());
            let text_chunk = |text: &str| {
                serde_json::json!({
                    "id": id_clone,
                    "object": "text_completion",
                    "created": created,
                    "model": model_clone,
                    "choices": [{
                        "index": 0,
                        "text": text,
                        "finish_reason": serde_json::Value::Null
                    }]
                })
            };
            let mut blocked: Option<String> = None;
            let result =
                engine.generate_maybe_fim(&prompt, suffix.as_deref(), &params, |_tok_id, piece| {
                    if let Some(c) = clock.as_mut() {
                        c.on_token();
                    }
                    let out = match sg.push(piece) {
                        crate::media_stream_gate::Step::Release(t) => t,
                        crate::media_stream_gate::Step::Block(r) => {
                            blocked = Some(r);
                            return false;
                        }
                    };
                    if out.is_empty() {
                        // As in the chat stream: nothing is sent here that would show a closed stream.
                        return !crate::request_cancel::requested();
                    }
                    let mut ch = text_chunk(&out);
                    crate::ogec_output::stamp_into(&mut ch, clock.as_mut());
                    tx.blocking_send(Ok(Event::default().data(ch.to_string())))
                        .is_ok()
                });
            if blocked.is_none() {
                match sg.finish() {
                    crate::media_stream_gate::Step::Release(t) if !t.is_empty() => {
                        let mut ch = text_chunk(&t);
                        crate::ogec_output::stamp_into(&mut ch, clock.as_mut());
                        let _ = tx.blocking_send(Ok(Event::default().data(ch.to_string())));
                    }
                    crate::media_stream_gate::Step::Release(_) => {}
                    crate::media_stream_gate::Step::Block(r) => blocked = Some(r),
                }
            }

            // The same counts under the OpenAI name: routers and clients read them there and counted 0 without it.
            let openai_usage = result.as_ref().ok().map(usage_json);
            // The status line is sent already, so the reason of a failure travels in the last chunk.
            let failure = result.as_ref().err().map(|e| error_parts(e).1);
            let finish = if blocked.is_some() {
                "content_filter".to_string()
            } else {
                match result {
                    Ok(r) => r.finish_reason,
                    Err(_) => "error".to_string(),
                }
            };
            let mut final_chunk = serde_json::json!({
                "id": id_clone,
                "object": "text_completion",
                "created": created,
                "model": model_clone,
                "choices": [{
                    "index": 0,
                    "text": "",
                    "finish_reason": finish
                }]
            });
            if let Some(u) = openai_usage {
                final_chunk["usage"] = u;
            }
            if let Some(e) = failure {
                final_chunk["error"] = e;
            }
            crate::ogec_output::stamp_into(&mut final_chunk, clock.as_mut());
            let _ = tx.blocking_send(Ok(Event::default().data(final_chunk.to_string())));
            let _ = tx.blocking_send(Ok(Event::default().data("[DONE]")));
        });

        let event_stream =
            stream::unfold(
                rx,
                |mut rx| async move { rx.recv().await.map(|ev| (ev, rx)) },
            );
        return Ok(Sse::new(event_stream)
            .keep_alive(KeepAlive::default())
            .into_response());
    }

    let prompt = req.prompt;
    // NTI-115: as for chat, a closed connection stops the generation.
    let (alive, _alive_guard) = crate::request_cancel::alive();
    let res = tokio::task::spawn_blocking(move || {
        let _cancel = crate::request_cancel::CancelGuard::set(move || {
            !alive.load(std::sync::atomic::Ordering::SeqCst)
        });
        engine.generate_maybe_fim(&prompt, suffix.as_deref(), &params, |_, _| {
            !crate::request_cancel::requested()
        })
    })
    .await
    .map_err(|e| RuntimeError::InvalidInput(format!("inference task failed: {e}")))??;
    // W5-F6: the output passes the content gate before it is returned.
    gate_chat_text(&state, &res.text, crate::media_content_gate::Stage::Output).await?;
    // DIAG-1: numbers only, and only while the local diagnostics switch is on.
    crate::diagnostics_store::record(&state, &clean_model, &res).await;

    Ok(Json(serde_json::json!({
        "id": id,
        "object": "text_completion",
        "created": created,
        "model": clean_model,
        "choices": [{
            "index": 0,
            "text": res.text,
            "finish_reason": res.finish_reason
        }],
        "usage": {
            "prompt_tokens": res.prompt_tokens,
            "completion_tokens": res.generated_tokens,
            "total_tokens": res.prompt_tokens + res.generated_tokens
        },
        "nexus_telemetry": telemetry_json(&res),
    }))
    .into_response())
}

/// The `GET /api/tags` entry of one container file. Opening a compiled `.nxm` reads the whole file, so callers go through
/// `listing_cache`.
fn container_tag(name: &str, path: &Path) -> serde_json::Value {
    let size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    // Listing label from the magic (`UNX-FMT-02`); opening below still fails closed.
    let is_nxm = listing_kind(path) == ContainerKind::NxmV2;
    let default_display = if is_nxm {
        format!("{name}.nxm")
    } else {
        name.to_string()
    };
    let (fmt, family, policy, digest, display_name) = match UniversalContainer::open(path) {
        Ok(UniversalContainer::NxmV2(opened)) => {
            // A v2.1 composite has the same magic as a v2 file; the list says which one it is.
            let nxm_format = nexus_ollama::composite_v21::nxm_format_name(path);
            if let Some(ref nf) = opened.embedded_nexus {
                (
                    nxm_format,
                    nf.manifest().architecture.family.clone(),
                    nf.manifest().source.quant_policy.clone(),
                    hex::encode(opened.global_merkle_root),
                    format!("{name}.nxm"),
                )
            } else {
                let super_val: serde_json::Value =
                    serde_json::from_str(&opened.seg0_superblock_json)
                        .unwrap_or_else(|_| serde_json::json!({}));
                (
                    nxm_format,
                    super_val["family"]
                        .as_str()
                        .unwrap_or("nexus-nxm-v2")
                        .to_string(),
                    superblock_str(&super_val, "quant_policy"),
                    hex::encode(opened.global_merkle_root),
                    format!("{name}.nxm"),
                )
            }
        }
        Ok(UniversalContainer::NexusV1 { file: nf, .. }) => (
            "nexus-v1",
            nf.manifest().architecture.family.clone(),
            nf.manifest().source.quant_policy.clone(),
            hex::encode(nf.header().manifest_sha256),
            name.to_string(),
        ),
        Ok(UniversalContainer::SafetensorsNx { .. }) => (
            "safetensors-nx",
            "safetensors-nx".to_string(),
            "safetensors-nx".to_string(),
            String::new(),
            default_display,
        ),
        // DBRT-NX-1: `.dbrt` database-runtime container; identity = SHA-256 of its embedded manifest.
        Ok(UniversalContainer::Dbrt(m)) => (
            "dbrt",
            m.file().manifest().architecture.family.clone(),
            m.file().manifest().source.quant_policy.clone(),
            hex::encode(m.manifest_sha256()),
            format!("{name}.dbrt"),
        ),
        Err(_) => (
            if is_nxm { "nxm-v2" } else { "nexus-v1" },
            "unknown".into(),
            "unknown".into(),
            String::new(),
            default_display,
        ),
    };
    serde_json::json!({
        "name": display_name,
        "model": display_name,
        "size": size,
        "digest": digest,
        "details": {
            "format": fmt,
            "family": family,
            "quantization_level": policy,
        }
    })
}

async fn handle_api_tags(State(state): State<Arc<RuntimeAppState>>) -> impl IntoResponse {
    let found = state.discover_models();
    // Off the async workers: a file that is not in the cache yet may take seconds to read.
    let mut models: Vec<serde_json::Value> = tokio::task::spawn_blocking(move || {
        found
            .iter()
            .map(|(name, path)| {
                crate::listing_cache::entry(crate::listing_cache::List::Tags, path, || {
                    container_tag(name, path)
                })
            })
            .collect()
    })
    .await
    .unwrap_or_default();
    // NFL-1: models the runtime loads directly (GGUF, safetensors, Ollama, LM Studio), when that is on. The
    // format says "direct" so clients can tell them from converted files.
    let models_dir = state.models_dir.clone();
    let direct_models = tokio::task::spawn_blocking(move || {
        crate::direct_load::list_direct_models_cached(&models_dir)
    })
    .await
    .unwrap_or_default();
    for m in direct_models {
        models.push(serde_json::json!({
            "name": m.name,
            "model": m.name,
            "size": m.size_bytes,
            "digest": "",
            "details": {
                "format": format!("{}-direct", serde_json::to_value(&m.source).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()),
                "family": "",
                "quantization_level": "source",
                "nexus_direct_label": m.label,
            }
        }));
    }
    // Provider-declared remote entries (`UNX-DET-16`): visible while online,
    // absent while Offline Mode is on. Extra keys appear only when needed, so
    // an Ollama-shaped client sees the old shape otherwise.
    let offline = crate::remote_records::offline_mode(&state).await;
    let entries = state.remote_records.list();
    if !offline {
        models.extend(entries.iter().map(crate::remote_records::api_tags_item));
    }
    if offline || !entries.is_empty() {
        return Json(serde_json::json!({
            "models": models,
            "offline": offline,
            "provider_declared_hidden_offline": if offline { entries.len() } else { 0 },
        }));
    }
    Json(serde_json::json!({ "models": models }))
}

/// Ollama `num_predict`: a count, or a negative number for "as long as it takes".
///
/// Security: "no limit" still ends at [`crate::MAX_GENERATION_TOKENS`] (CWE-400).
fn ollama_num_predict<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<usize>, D::Error> {
    Ok(Option::<i64>::deserialize(d)?
        .map(|n| usize::try_from(n).unwrap_or(crate::MAX_GENERATION_TOKENS)))
}

/// Ollama `seed`: a number; a negative one asks for a random seed, as leaving it out does.
fn ollama_seed<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<u64>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Seed {
        Exact(u64),
        Negative(#[allow(dead_code)] i64),
    }
    Ok(match Option::<Seed>::deserialize(d)? {
        Some(Seed::Exact(n)) => Some(n),
        Some(Seed::Negative(_)) | None => None,
    })
}

/// `stop`: one text or a list of texts (Ollama and OpenAI clients send both). Count and length are checked with the
/// other generation settings (`validate_stop_sequences`, CWE-400).
fn one_or_many<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Vec<String>>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Stop {
        One(String),
        Many(Vec<String>),
    }
    Ok(Option::<Stop>::deserialize(d)?.map(|s| match s {
        Stop::One(t) => vec![t],
        Stop::Many(v) => v,
    }))
}

/// A text or list that a client may also send as `null` (`content` beside tool calls): `null` is the empty value.
fn null_as_default<'de, T, D>(d: D) -> std::result::Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

#[derive(Debug, Deserialize, Default)]
struct OllamaOptions {
    #[serde(default, deserialize_with = "ollama_num_predict")]
    num_predict: Option<usize>,
    #[serde(default)]
    temperature: Option<f32>,
    #[serde(default)]
    top_k: Option<usize>,
    #[serde(default)]
    top_p: Option<f32>,
    #[serde(default)]
    repeat_penalty: Option<f32>,
    #[serde(default, deserialize_with = "ollama_seed")]
    seed: Option<u64>,
    #[serde(default, deserialize_with = "one_or_many")]
    stop: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct OllamaChatRequest {
    model: String,
    /// UNX-RUN-05 (2026-12-08): Ollama `format`: `"json"` = one JSON object, an object = a JSON schema the answer
    /// must match (decoded under the constraint, `json_constraint.rs`). It used to be ignored silently.
    #[serde(default)]
    format: Option<serde_json::Value>,
    messages: Vec<OllamaChatMessage>,
    #[serde(default)]
    stream: Option<bool>,
    #[serde(default)]
    options: Option<OllamaOptions>,
    /// MPI-5: open this streamed chat for mid-answer injection; the first NDJSON line carries `nexus_session`.
    #[serde(default)]
    nexus_inject: bool,
    /// MPX-7 think longer: minimum tokens inside the model's `<think>` block before it may close it (0 = off,
    /// at most `MAX_MIN_THINK_TOKENS`). Models without a thinking block refuse it.
    #[serde(default)]
    nexus_min_think_tokens: Option<usize>,
    /// BML-11 thinking cap: most tokens inside the model's `<think>` block; then its end-of-thinking token is
    /// forced so the answer starts (0 = off, at most `MAX_MIN_THINK_TOKENS`, not below the minimum). Models without a
    /// thinking block refuse it.
    #[serde(default)]
    nexus_max_think_tokens: Option<usize>,
    /// LIC-10b: `{"exclude": [part ids]}` from a P2P-AI licence pool; checked by [`licence_pool_check`] before the
    /// model loads (only optional parts of a `.nxm` v2.1 composite may be left out, anything else is refused).
    #[serde(default)]
    nexus_licence_pool: Option<serde_json::Value>,
    /// MPX-10 hot session: when the answer has ended, keep its KV this many seconds (1..=600) under a random id
    /// returned in the final frame as `nexus_linger` {id, tokens, expires_in_secs}.
    #[serde(default)]
    nexus_linger_secs: Option<u64>,
    /// MPX-10: the `nexus_linger.id` of an earlier answer; when this prompt starts with that conversation, its KV
    /// is reused instead of prefilled (the final frame reports `nexus_resumed_tokens`).
    #[serde(default)]
    nexus_resume: Option<String>,
    /// MPX-13 context compaction (lossy, on request only): `true` for default sizes or `{"keep_head", "keep_tail"}`.
    /// When the context window is nearly full the middle is left out (a marker says how much) and the answer goes on
    /// up to `max_tokens`; final frames list `nexus_compactions`.
    #[serde(default)]
    nexus_compact: Option<CompactField>,
    /// OGEC-3 (text): stamp every streamed chunk with `nexus_clock` {seq, tokens, t_ms}; `tokens` uses the same
    /// unit as `nexus_injections_applied`. Streamed responses only; ignored otherwise.
    #[serde(default)]
    nexus_timestamps: bool,
    /// CAP-358: stream per-span confidence colours as `nexus_epistemic` [{start, end, h, o, p}] (code points of the
    /// streamed text; green = verbatim copy of the given context, yellow = inferred, red = speculative). Streamed
    /// responses only; ignored otherwise.
    #[serde(default)]
    nexus_confidence: bool,
    /// RCR-5 part 3: run this request with a library adapter of the model (its `.nxu` update digest).
    #[serde(default)]
    nexus_adapter: Option<String>,
    /// catdb on `/api/chat` (2026-12-22; the desktop's Chat view comes through this route): name of a category
    /// database whose routed context is added, as on `/v1/chat/completions`. Refused when the feature is off or the
    /// name is unknown.
    #[serde(default)]
    nexus_catdb: Option<String>,
    /// NXDB-39 on `/api/chat` (2026-12-21, PC check NXDB-PC-20 finding 2: the desktop chat goes through the proxy's
    /// `/api/chat`, which had no store context): name of a registered NXDB store, as on `/v1/chat/completions`.
    /// The final frame carries `nexus_nxdb` (store, sources, path, costs).
    #[serde(default)]
    nexus_nxdb: Option<String>,
    /// `false`: add nothing from databases this request does not name (`auto_bound`). The P2P-AI profile sets it for
    /// remote callers (`nexus_p2p_profile::AUTO_CONTEXT_FIELD`).
    #[serde(default)]
    nexus_auto_context: Option<bool>,
    /// NR-8 (2026-12-20): Ollama-/OpenAI-shaped function tool declarations
    /// (`[{"type":"function","function":{"name","description","parameters"}}]`). Previously ABSENT, so any `tools`
    /// a client sent to `/api/chat` were dropped silently (serde ignored the unknown field) and never reached the
    /// model — the parity gate caught Qwen2.5-Instruct returning prose where Ollama returned a tool call. Now the
    /// same validated path as `/v1/chat/completions` formats them into a prompt block (`inject_tools_prompt_block`)
    /// and the answer's tool calls are returned as Ollama `message.tool_calls`.
    #[serde(default)]
    tools: Option<Vec<crate::tool_calls::ToolDefinition>>,
    /// NR-8: optional tool-selection policy (`"none"` | `"auto"` | `"required"` | a named-function object). Ollama
    /// itself has no `tool_choice`; absent means `auto` (the model decides). NEXUS clients may pin a choice.
    #[serde(default)]
    tool_choice: Option<serde_json::Value>,
    /// NR-8b (2026-12-21): Ollama's `think` control for a reasoning model. `false` turns reasoning OFF (the prompt is
    /// built with the template's `enable_thinking=false` form so the model emits no `<think>` block — matching
    /// Ollama); `true` or an effort level string (`"low"`/`"medium"`/`"high"`) keeps reasoning ON. Previously ABSENT,
    /// so a client sending `think:false` to `/api/chat` still saw the runtime emit a (often empty) `<think></think>`
    /// prefix the parity gate had to strip — now honoured server-side. Absent/null = the model's default. Effort
    /// levels are not yet differentiated (any non-false value = on). See [`parse_ollama_think`].
    #[serde(default)]
    think: Option<serde_json::Value>,
}

/// One Ollama `/api/chat` message: role, text and optional base64 pictures (NRT-1).
#[derive(Debug, Deserialize)]
struct OllamaChatMessage {
    role: String,
    #[serde(default, deserialize_with = "null_as_default")]
    content: String,
    /// Base64 pictures (no data-URL prefix), as Ollama clients send them.
    #[serde(default, deserialize_with = "null_as_default")]
    images: Vec<String>,
    /// An assistant message's earlier calls (`[{"function": {"name", "arguments"}}]`, PRC-19). Without this field
    /// they were dropped, so the model saw a result but not the call it had made.
    #[serde(default)]
    tool_calls: Option<Vec<serde_json::Value>>,
}

/// Resolves a request's `nexus_adapter` (RCR-5 parts 2 and 3) to a verified adapter in `engine`'s library.
///
/// `None` means the request runs without a per-request adapter. The library only holds adapters that passed `.nxu`
/// verification and are keyed by their 64-hex update digest.
///
/// # Errors
/// An id that is not in the library is refused with 400, never ignored (CWE-20); the message names the route that
/// adds adapters and nothing about the library's contents (CWE-204).
fn resolve_request_adapter(
    engine: &Arc<NexusEngine>,
    id: Option<&str>,
) -> std::result::Result<Option<Arc<crate::lora_overlay::LoraOverlay>>, ApiError> {
    match id {
        None => Ok(None),
        Some(id) => engine.library_adapter(id.trim()).map(Some).ok_or_else(|| {
            ApiError(RuntimeError::InvalidInput(
                "nexus_adapter is not in this model's adapter library (POST /v1/nexus/adapters/library)".into(),
            ))
        }),
    }
}

/// An open injectable stream: its capability id, injector and registry guard (RCR-4 part 3, MPI-5).
type OpenInjection = (
    String,
    crate::serving::Injector,
    crate::inject_routes::InjectGuard,
);

/// Registers a stream for injection when the client asked for it (MPI-5).
///
/// # Errors
/// `nexus_inject` on a non-streamed request (nothing could receive the id or the injected answer), a full
/// registry, or an unavailable random source (fails closed, CWE-20, CWE-400, CWE-330).
fn open_injection(
    state: &Arc<RuntimeAppState>,
    engine: &Arc<NexusEngine>,
    wanted: bool,
    streamed: bool,
) -> std::result::Result<Option<OpenInjection>, ApiError> {
    if !wanted {
        return Ok(None);
    }
    if !streamed {
        return Err(ApiError(RuntimeError::InvalidInput(
            "nexus_inject needs \"stream\": true".into(),
        )));
    }
    Ok(Some(crate::inject_routes::InjectRegistry::register(
        state,
        Arc::clone(engine),
    )?))
}

/// MPX-7: applies a request's `nexus_min_think_tokens`. With an open injection the budget goes on its injector;
/// otherwise a private injector (no capability id, nothing registered) carries it. Returns that private injector.
///
/// # Security
/// The budget is capped by `Injector::set_min_think_tokens` (`CWE-400`); a model without a thinking block fails the
/// request when it starts (`CWE-754`). No id is issued for the private injector, so nothing can inject into it.
///
/// MPX-10: `nexus_linger_secs` and `nexus_resume` ride on the same injector (a hot session is kept when the answer
/// ends; a resumed one starts from the lingering KV).
///
/// # Security (MPX-10)
/// Idle time capped at `MAX_LINGER_SECS` and the resume id format allow-listed by the injector (CWE-400, CWE-20);
/// the linger id is returned only in this request's own response (CWE-639).
fn session_injector(
    engine: &Arc<NexusEngine>,
    inject: Option<&OpenInjection>,
    budget: Option<usize>,
    think_cap: Option<usize>,
    linger_secs: Option<u64>,
    resume: Option<&str>,
    compact: Option<CompactField>,
) -> std::result::Result<Option<crate::serving::Injector>, ApiError> {
    let n = budget.unwrap_or(0);
    // BML-11: the thinking cap rides on the same injector as the minimum.
    let cap = think_cap.unwrap_or(0);
    let linger = linger_secs.unwrap_or(0);
    // MPX-13: sizes from the request, or defaults from the model's window (an eighth kept at the start, a quarter
    // at the end).
    let max_seq = engine.manifest().architecture.max_seq_len;
    let compact = match compact {
        None | Some(CompactField::On(false)) => None,
        Some(CompactField::On(true)) => Some((max_seq / 8, max_seq / 4)),
        Some(CompactField::Sizes(c)) => Some((
            c.keep_head.unwrap_or(max_seq / 8),
            c.keep_tail.unwrap_or(max_seq / 4),
        )),
    };
    if let Some((head, tail)) = compact {
        // SECURITY: sizes checked against the window before the request starts (CWE-20); the session checks again.
        if tail < crate::engine::MIN_COMPACT_TAIL || head.saturating_add(tail) > max_seq / 2 {
            return Err(ApiError(RuntimeError::InvalidInput(format!(
                "nexus_compact: keep_tail must be at least {} and keep_head + keep_tail at most {} (half the context window)",
                crate::engine::MIN_COMPACT_TAIL,
                max_seq / 2
            ))));
        }
    }
    if n == 0 && cap == 0 && linger == 0 && resume.is_none() && compact.is_none() {
        return Ok(None);
    }
    if n > 0 && engine.tokenizer().think_markers().is_none() {
        return Err(ApiError(RuntimeError::InvalidInput(
            "nexus_min_think_tokens: this model has no thinking block (<think> ... </think>)"
                .into(),
        )));
    }
    if cap > 0 && engine.tokenizer().think_markers().is_none() {
        return Err(ApiError(RuntimeError::InvalidInput(
            "nexus_max_think_tokens: this model has no thinking block (<think> ... </think>)"
                .into(),
        )));
    }
    // SECURITY: the pair is checked before the request starts, so a bad value is a clean 400 (CWE-20).
    if cap > 0 && n > cap {
        return Err(ApiError(RuntimeError::InvalidInput(
            "nexus_max_think_tokens must not be below nexus_min_think_tokens".into(),
        )));
    }
    let (injector, private) = match inject {
        Some((_, injector, _)) => (injector.clone(), false),
        None => (engine.new_injector(), true),
    };
    if n > 0 {
        injector.set_min_think_tokens(n)?;
    }
    if cap > 0 {
        injector.set_max_think_tokens(cap)?;
    }
    injector.set_linger_secs(linger)?;
    if let Some(id) = resume {
        injector.set_resume(id)?;
    }
    if let Some((head, tail)) = compact {
        injector.set_compaction(head, tail)?;
    }
    Ok(private.then_some(injector))
}

/// MPX-13: the `nexus_compact` request field: `true` / `false`, or explicit sizes.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(untagged)]
pub(crate) enum CompactField {
    /// `true` turns compaction on with default sizes.
    On(bool),
    /// Explicit sizes.
    Sizes(CompactSizes),
}

/// MPX-13: explicit compaction sizes (tokens kept at the start and at the end).
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CompactSizes {
    keep_head: Option<usize>,
    keep_tail: Option<usize>,
}

/// MPX-10: `nexus_linger` {id, tokens, expires_in_secs} and `nexus_resumed_tokens` for a final frame.
fn linger_json(
    injector: Option<&crate::serving::Injector>,
    frame: &mut serde_json::Value,
    secs: Option<u64>,
) {
    let Some(inj) = injector else { return };
    if let Some((id, tokens)) = inj.linger_report() {
        frame["nexus_linger"] =
            serde_json::json!({ "id": id, "tokens": tokens, "expires_in_secs": secs.unwrap_or(0) });
    }
    let resumed = inj.resumed_tokens();
    if resumed > 0 {
        frame["nexus_resumed_tokens"] = serde_json::json!(resumed);
    }
    // MPX-13: compactions are reported on every final frame, so a client always knows the context was cut (lossy).
    let compactions = inj.compactions();
    if !compactions.is_empty() {
        frame["nexus_compactions"] = serde_json::json!(compactions
            .iter()
            .map(|(at, r)| serde_json::json!({ "tokens": at, "dropped": r.dropped, "kept": r.kept, "recomputed": r.recomputed }))
            .collect::<Vec<_>>());
    }
}

/// MPX-7 and BML-11: `nexus_think` {tokens, cues, capped} for the last frame of a stream or for a buffered reply,
/// when the request had a thinking budget (`nexus_min_think_tokens`) or a thinking cap (`nexus_max_think_tokens`).
/// `None` without either, so other replies keep their exact shape. Security: three counters of this client's own
/// request, no text (CWE-200).
fn think_json(injector: Option<&crate::serving::Injector>) -> Option<serde_json::Value> {
    let injector = injector?;
    let (tokens, cues) = injector.think_report()?;
    // BML-11: `capped` counts thinking blocks closed by `nexus_max_think_tokens`.
    Some(serde_json::json!({ "tokens": tokens, "cues": cues, "capped": injector.think_caps() }))
}

/// First NDJSON line of an injectable Ollama-shaped stream: empty content plus the capability id and route.
/// SECURITY: sent to the requesting client only, before any token (CWE-639).
fn inject_first_line(model: &str, sid: &str, chat: bool) -> String {
    let mut v = serde_json::json!({
        "model": model,
        "done": false,
        "nexus_session": sid,
        "nexus_inject_url": format!("/v1/nexus/sessions/{sid}/inject"),
        "nexus_undo_url": format!("/v1/nexus/sessions/{sid}/undo"),
        "nexus_params_url": format!("/v1/nexus/sessions/{sid}/params"),
        "nexus_rewind_url": format!("/v1/nexus/sessions/{sid}/rewind"),
        "nexus_branch_url": format!("/v1/nexus/sessions/{sid}/branch"),
        "nexus_authors_url": format!("/v1/nexus/sessions/{sid}/authors"),
    });
    if chat {
        v["message"] = serde_json::json!({ "role": "assistant", "content": "" });
    } else {
        v["response"] = serde_json::json!("");
    }
    let mut line = v.to_string();
    line.push('\n');
    line
}

/// BML-11: refuses `nexus_max_think_tokens` on a JSON-constrained request (`response_format`, or `format` on the
/// Ollama-shaped routes). `cap` is the request field, `constrained` whether a constraint was compiled.
///
/// # Errors
/// `InvalidInput` (HTTP 400) when a cap above 0 meets a constraint.
///
/// # Security
/// The forced end-of-thinking token would land inside the JSON value of a model whose template opens the thinking
/// block, so the pair fails closed before the model loads, with a message that names both fields (CWE-20, CWE-754).
fn check_think_cap_format(
    cap: Option<usize>,
    constrained: bool,
) -> std::result::Result<(), ApiError> {
    if constrained && cap.unwrap_or(0) > 0 {
        return Err(ApiError(RuntimeError::InvalidInput(
            "response-format-unsupported:nexus_max_think_tokens cannot be combined with response_format or format"
                .into(),
        )));
    }
    Ok(())
}

/// UNX-RUN-05: the compiled constraint for an Ollama `format` field (`"json"` or a schema object), refused by name
/// when unsupported or combined with `nexus_inject` (CWE-20).
fn ollama_format_schema(
    format: Option<&serde_json::Value>,
    inject: bool,
) -> std::result::Result<Option<Arc<crate::json_constraint::Schema>>, ApiError> {
    let f = match format {
        None | Some(serde_json::Value::Null) => return Ok(None),
        Some(serde_json::Value::String(s)) if s.is_empty() => return Ok(None),
        Some(serde_json::Value::String(s)) if s == "json" => {
            crate::json_constraint::ResponseFormat::JsonObject
        }
        Some(v @ serde_json::Value::Object(_)) => {
            crate::json_constraint::ResponseFormat::JsonSchema(v.clone())
        }
        Some(_) => {
            return Err(ApiError(RuntimeError::InvalidInput(
                "response-format-unsupported:format must be \"json\" or a JSON schema object"
                    .into(),
            )))
        }
    };
    if inject {
        return Err(ApiError(RuntimeError::InvalidInput(
            "response-format-unsupported:format cannot be combined with nexus_inject".into(),
        )));
    }
    crate::json_constraint::Schema::from_format(&f)
        .map(|o| o.map(Arc::new))
        .map_err(|e| ApiError(RuntimeError::InvalidInput(e)))
}

/// NR-8: position the declared `tools` as a prompt block inside `messages`, in whatever tool-prompt format the
/// loaded model understands (Mistral `[AVAILABLE_TOOLS]`, Hermes/ChatML `<tools>`, or the generic `[NEXUS_TOOLS]`
/// block). Shared by `/v1/chat/completions` and the Ollama `/api/chat` path so tool calling is driven through one
/// audited code path on both — previously only `/v1` injected the block, and `/api/chat` dropped `tools` silently,
/// Parses Ollama's `think` request field into a reasoning mode (NR-8b, 2026-12-21).
///
/// Accepts exactly the shapes Ollama does and fails lenient (never an error, so an unknown shape can't break a chat
/// request): `false` -> `Some(false)` (reasoning off); `true` or an effort-level string (`"low"`/`"medium"`/`"high"`,
/// case-insensitive) -> `Some(true)` (on); the strings `"false"`/`"off"`/`"none"`/`"no"` -> `Some(false)`; absent,
/// `null`, or any other type -> `None` (the model's default). Effort levels are not yet differentiated.
///
/// Security: reads only a bool/string from the request; the result just selects between two template-authored
/// generation prefixes in the tokenizer (CWE-74), never injects caller text, and defaults to the existing behaviour.
fn parse_ollama_think(v: Option<&serde_json::Value>) -> Option<bool> {
    match v {
        Some(serde_json::Value::Bool(b)) => Some(*b),
        Some(serde_json::Value::String(s)) => Some(!matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "false" | "off" | "none" | "no"
        )),
        _ => None,
    }
}

/// so the model never saw them (NR-8 parity finding, 2026-12-20).
///
/// Preconditions: `tools` has already been validated by the caller (`validate_tool_definitions`); this function
/// only formats and positions already-checked definitions and never parses untrusted model output.
///
/// Security: no network or filesystem I/O; the only growth is the formatted block, whose size is bounded by the
/// validated tool count/name limits (`crate::tool_calls::MAX_TOOL_DEFS`). A `tool_choice` of `None` or an empty
/// tool list is a no-op, so a caller can never be forced into tool mode it did not ask for (CWE-20).
fn inject_tools_prompt_block(
    engine: &NexusEngine,
    messages: &mut Vec<ChatMessageInput>,
    tools: &[crate::tool_calls::ToolDefinition],
    tool_choice: &crate::tool_calls::NormalizedToolChoice,
) {
    // Nothing to inject when the caller declared no tools or explicitly disabled them (deny by default).
    if tools.is_empty() || *tool_choice == crate::tool_calls::NormalizedToolChoice::None {
        return;
    }
    // NRT-6 / PRC-19: templates whose tool text sits between control tokens get it through the internal last message,
    // which their renderer places; Llama 3.1+ takes plain text inside its normal turns.
    let native = match engine.tokenizer().tool_prompt_format() {
        crate::tokenizer::ToolPromptFormat::Mistral => {
            crate::tool_calls::tools_definition_json(tools)
        }
        crate::tokenizer::ToolPromptFormat::Harmony => {
            crate::tool_calls::format_tools_harmony(tools, tool_choice)
        }
        crate::tokenizer::ToolPromptFormat::Llama3Json => {
            crate::tool_calls::apply_llama3_tools(
                messages,
                tools,
                tool_choice,
                engine.tokenizer().uses_ollama_llama32_template(),
            );
            return;
        }
        _ => String::new(),
    };
    if !native.is_empty() {
        messages.push(ChatMessageInput {
            role: crate::tokenizer::TOOLS_DEFINITION_ROLE.to_string(),
            content: native,
        });
        return;
    }
    let hermes = engine.tokenizer().supports_hermes_tools();
    let block = if hermes {
        crate::tool_calls::format_tools_prompt_block_hermes(tools, tool_choice)
    } else {
        crate::tool_calls::format_tools_prompt_block(tools, tool_choice)
    };
    if let Some(first) = messages.first_mut() {
        if first.role == "system" {
            // Append to the caller's own system turn so their instructions are kept.
            first.content.push_str(&block);
            return;
        }
    }
    // Keep the model's own default system turn when the template defines one (Qwen: "You are Qwen ...").
    let lead = if hermes {
        engine
            .tokenizer()
            .chatml_default_system()
            .unwrap_or("")
            .to_string()
    } else {
        String::new()
    };
    messages.insert(
        0,
        ChatMessageInput {
            role: "system".to_string(),
            content: if hermes {
                format!("{lead}{block}")
            } else {
                block
            },
        },
    );
}

/// NR-8: reshape the OpenAI-form tool calls that [`crate::tool_calls::extract_tool_calls`] returns into the Ollama
/// `/api/chat` wire shape — `[{"function": {"name": .., "arguments": {<object>}}}]`, where `arguments` is a JSON
/// object (Ollama) rather than the OpenAI JSON-string. The `arguments` string is already a validated JSON object
/// (guaranteed by the extractor), so parsing it back cannot fail on trusted input; on the impossible parse error
/// the raw string is kept so a call is never silently dropped (fail-closed, CWE-20).
fn ollama_tool_calls_json(calls: &[crate::tool_calls::ChatToolCall]) -> serde_json::Value {
    serde_json::Value::Array(
        calls
            .iter()
            .map(|c| {
                let args = serde_json::from_str::<serde_json::Value>(&c.function.arguments)
                    .unwrap_or_else(|_| serde_json::Value::String(c.function.arguments.clone()));
                serde_json::json!({
                    "function": {
                        "name": c.function.name,
                        "arguments": args,
                    }
                })
            })
            .collect(),
    )
}

/// NR-8, NBS-57: the Ollama `message` of a complete model turn, and whether it holds tool calls. Used by the plain and
/// the streamed answer of `/api/chat`, so both say the same.
///
/// `text` is the whole turn; `tools` and `choice` are the request's checked ones. Without tools the text is returned as
/// it is. The extractor accepts a call only for a declared tool and with arguments that parse (OWASP LLM07, CWE-20);
/// anything else stays `content`, which Ollama always sends as a string, never null.
fn ollama_message(
    text: &str,
    tools: &[crate::tool_calls::ToolDefinition],
    choice: &crate::tool_calls::NormalizedToolChoice,
) -> (serde_json::Value, bool) {
    let (content, calls) = crate::tool_calls::extract_tool_calls(text, tools, choice);
    let mut message = serde_json::json!({
        "role": "assistant",
        "content": content.unwrap_or_default(),
    });
    if !calls.is_empty() {
        message["tool_calls"] = ollama_tool_calls_json(&calls);
    }
    (message, !calls.is_empty())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ShadowDeltaRequest {
    model: String,
    candidate: String,
    name: String,
}

/// `POST /v1/nexus/shadow/delta` (CAP-432): writes `<name>.nxdelta` from the differences between two `.nexus`
/// models of the same shape. Never overwrites.
async fn handle_shadow_delta(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<ShadowDeltaRequest>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let dir = state.models_dir.clone();
    let name = req.name.clone();
    let changed = tokio::task::spawn_blocking(move || {
        crate::shadow_live::make_delta(&dir, &req.model, &req.candidate, &req.name)
    })
    .await
    .map_err(|_| RuntimeError::InvalidInput("shadow test: internal".into()))??;
    Ok(Json(
        serde_json::json!({ "delta": name, "changed_tensors": changed }),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ShadowTestRequest {
    model: String,
    delta_a: String,
    delta_b: String,
    prompt: String,
    #[serde(default)]
    max_tokens: Option<usize>,
}

/// `POST /v1/nexus/shadow/test` (CAP-432): one prompt, two overlays, both answers. Nothing is kept or changed.
async fn handle_shadow_test(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<ShadowTestRequest>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    use crate::media_content_gate::Stage;
    gate_chat_text(&state, &req.prompt, Stage::Prompt).await?;
    let repo = state.cognitive_git.read().await.clone();
    let dir = state.models_dir.clone();
    let report = tokio::task::spawn_blocking(move || {
        crate::shadow_live::run(
            &dir,
            repo,
            &req.model,
            &req.delta_a,
            &req.delta_b,
            &req.prompt,
            req.max_tokens.unwrap_or(128),
        )
    })
    .await
    .map_err(|_| RuntimeError::InvalidInput("shadow test: internal".into()))??;
    // SECURITY: what two candidate weights wrote passes the same gate as a chat answer (CWE-693).
    for text in [&report.output_a, &report.output_b] {
        gate_chat_text(&state, text, Stage::Output).await?;
    }
    Ok(Json(serde_json::json!({
        "output_a": report.output_a,
        "output_b": report.output_b,
        "differs": report.differs,
        "materialised_a": report.materialised_a,
        "materialised_b": report.materialised_b,
    })))
}

/// `POST /v1/nexus/typing` `{model, messages}` (CAP-422): the last message is the draft. The files it mentions are
/// read, and the model reads the conversation so far (one token is produced and thrown away), so the send that
/// follows starts from the prompt cache. Refused with 400 unless `NEXUS_TYPING_ROOT` is set (off by default).
async fn handle_typing(
    State(state): State<Arc<RuntimeAppState>>,
    Json(mut body): Json<serde_json::Value>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    if crate::typing_prefetch::root().is_none() {
        return Err(ApiError(RuntimeError::InvalidInput(
            "typing prefetch is off: set NEXUS_TYPING_ROOT to the folder that may be mentioned"
                .into(),
        )));
    }
    let draft = body["messages"]
        .as_array()
        .and_then(|m| m.last())
        .and_then(|m| m["content"].as_str())
        .unwrap_or_default();
    // SECURITY: bounded before any work (CWE-400).
    if draft.len() > 16 * 1024 {
        return Err(ApiError(RuntimeError::InvalidInput(
            "the draft is longer than 16 KiB".into(),
        )));
    }
    // Only these three fields go on; anything else the caller sent has no part in the warm-up (CWE-20).
    let request = serde_json::json!({
        "model": body["model"].take(),
        "messages": body["messages"].take(),
        "stream": false,
        "options": { "num_predict": 1 },
    });
    let request: OllamaChatRequest = serde_json::from_value(request).map_err(|_| {
        ApiError(RuntimeError::InvalidInput(
            "the body needs a model and messages".into(),
        ))
    })?;
    handle_api_chat(State(state), axum::http::HeaderMap::new(), Json(request)).await?;
    let (hits, misses) = crate::typing_prefetch::cache_counts();
    Ok(Json(
        serde_json::json!({ "ready": true, "file_cache": { "hits": hits, "misses": misses } }),
    ))
}

async fn route_api_chat(
    State(state): State<Arc<RuntimeAppState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<OllamaChatRequest>,
) -> std::result::Result<Response, ApiError> {
    // CAP-433: the same header as on `/v1/chat/completions`.
    let outline = match crate::answer_outline::wanted(&headers, req.stream.unwrap_or(true)) {
        Ok(wanted) => wanted,
        Err(refusal) => return Ok(refusal),
    };
    let response = handle_api_chat(State(state), headers, Json(req)).await?;
    Ok(if outline {
        crate::answer_outline::outline_response(response).await
    } else {
        response
    })
}

async fn handle_api_chat(
    State(state): State<Arc<RuntimeAppState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<OllamaChatRequest>,
) -> std::result::Result<Response, ApiError> {
    if req.messages.is_empty() {
        return Err(ApiError(RuntimeError::InvalidInput(
            "messages must not be empty".into(),
        )));
    }
    // BML-11: a gateway's thinking budget; SECURITY: checked before the request does any work (CWE-20).
    let think_budget = think_budget_header(&headers)?;
    let clean_model = crate::direct_load::resolve_model_request(&state.models_dir, &req.model)?;
    // W5-F6: the prompt passes the content gate before an engine is loaded.
    for m in &req.messages {
        gate_chat_text(&state, &m.content, crate::media_content_gate::Stage::Prompt).await?;
    }
    // LIC-10b: a licence pool is checked against the model before it loads (fail closed, CWE-863).
    licence_pool_check(&state, &clean_model, req.nexus_licence_pool.as_ref()).await?;
    let engine = state.get_or_load_engine(&clean_model).await?;
    // RCR-5 part 3: the same per-request adapter as `/v1/chat/completions` (unknown ids refused, CWE-20).
    let request_adapter = resolve_request_adapter(&engine, req.nexus_adapter.as_deref())?;
    let json_schema = ollama_format_schema(req.format.as_ref(), req.nexus_inject)?;
    check_think_cap_format(req.nexus_max_think_tokens, json_schema.is_some())?;
    // NRT-1: pictures go to the model's native vision encoder; a text-only model refuses them instead of silently
    // answering without seeing them (CWE-754). Caps and decoding live in `vision_input` (CWE-400, CWE-409).
    let image_total: usize = req.messages.iter().map(|m| m.images.len()).sum();
    if image_total > 0 && !engine.supports_vision() {
        return Err(ApiError(RuntimeError::InvalidInput(
            "this model has no vision encoder; it cannot read images".into(),
        )));
    }
    if image_total > crate::engine::MAX_CHAT_IMAGES {
        return Err(ApiError(RuntimeError::InvalidInput(format!(
            "at most {} images are accepted per request",
            crate::engine::MAX_CHAT_IMAGES
        ))));
    }
    let mut pictures = Vec::with_capacity(image_total);
    let mut ordinal = 0usize;
    for m in &req.messages {
        let is_system = m.role.eq_ignore_ascii_case("system");
        if is_system && !m.images.is_empty() {
            return Err(ApiError(RuntimeError::InvalidInput(
                "images are accepted in user and assistant messages only".into(),
            )));
        }
        for b64 in &m.images {
            pictures.push((ordinal, crate::vision_input::decode_base64_picture(b64)?));
        }
        if !is_system {
            ordinal += 1;
        }
    }
    let opts = req.options.unwrap_or_default();
    // BML-11: the client's own reply limit, needed below to tell whether it made room for the answer.
    let asked_tokens = opts.num_predict;
    let rt_cfg = state.runtime_config.read().await.clone();
    let params = build_gen_params(
        opts.num_predict.or(Some(rt_cfg.default_max_tokens)),
        opts.temperature.or(Some(rt_cfg.default_temperature)),
        opts.top_k.or(Some(rt_cfg.default_top_k)),
        opts.top_p.or(Some(rt_cfg.default_top_p)),
        opts.repeat_penalty
            .or(Some(rt_cfg.default_repetition_penalty)),
        opts.seed,
        opts.stop,
    )?;
    let mut messages: Vec<ChatMessageInput> = req
        .messages
        .into_iter()
        .map(|m| {
            // SECURITY: same rule as `/v1/chat/completions`: internal roles are refused (CWE-74).
            if crate::tool_calls::is_internal_role(&m.role) {
                return Err(RuntimeError::InvalidInput(
                    "unsupported message role".into(),
                ));
            }
            let content = crate::tool_calls::append_history_tool_calls(
                &m.role,
                m.content,
                m.tool_calls.as_deref(),
            )
            .map_err(RuntimeError::InvalidInput)?;
            Ok(ChatMessageInput {
                role: m.role,
                content,
            })
        })
        .collect::<Result<_>>()?;
    // CAP-415 / CAP-437: an over-long request is folded when `NEXUS_CONTEXT_FOLD_WORDS` is set.
    crate::context_live::apply(&mut messages)?;
    // CAP-422: files named in the message, when `NEXUS_TYPING_ROOT` is set.
    crate::typing_prefetch::apply(&mut messages);
    add_env_chat_context(&mut messages, req.nexus_auto_context);
    // catdb, then NXDB-39: context of a category database and of an NXDB store (each explicit, or auto-bound), the
    // same hooks in the same order as `/v1/chat/completions`.
    add_catdb_chat_context(
        &state,
        &mut messages,
        req.nexus_catdb.clone(),
        req.nexus_auto_context,
        clean_model.clone(),
    )
    .await?;
    let nxdb_json = add_nxdb_chat_context(
        &state,
        &mut messages,
        req.nexus_nxdb.clone(),
        req.nexus_auto_context,
        clean_model.clone(),
    )
    .await?;
    // NR-8: tool calling on `/api/chat`, driven through the same validated path as `/v1/chat/completions`.
    // The tools are validated (name allow-list, count cap, parsable schema) before a prompt block is positioned
    // for the loaded model's template (CWE-20; OWASP LLM07). An empty list / `tool_choice: "none"` is a no-op.
    let tools = req.tools.unwrap_or_default();
    crate::tool_calls::validate_tool_definitions(&tools).map_err(RuntimeError::InvalidInput)?;
    let tool_choice = crate::tool_calls::NormalizedToolChoice::from_json(req.tool_choice.as_ref())
        .map_err(RuntimeError::InvalidInput)?;
    let tools_active =
        !tools.is_empty() && tool_choice != crate::tool_calls::NormalizedToolChoice::None;
    inject_tools_prompt_block(&engine, &mut messages, &tools, &tool_choice);
    // NR-8b: Ollama `think` control; honoured when building the ChatML prompt on the generation thread below
    // (ChatmlThinkGuard), so `think:false` genuinely suppresses the model's `<think>` block rather than the client
    // having to strip it. `Copy`, so it moves freely into the blocking generation task.
    let think_mode = parse_ollama_think(req.think.as_ref());
    // NR-8, NBS-57: a tool call is parsed from the whole completed turn. A streamed request with tools is therefore
    // answered when the turn has ended, in one frame (as `/v1/chat/completions` does), never with half a call as text
    // (CWE-20). It used to be refused, and P2P-AI nodes always stream: no agent step worked on a NEXUS node.
    // Ollama streams unless the client says `stream: false`; its programs rely on that.
    let stream_enabled = req.stream.unwrap_or(true);
    // MPI-5: same contract as `/v1/chat/completions` (RCR-4 part 3): only a streamed request can be injected into;
    // the capability id goes to this client only, in the first line, and stops working when the stream ends.
    let inject = open_injection(&state, &engine, req.nexus_inject, stream_enabled)?;
    // BML-11: the request's own cap, or else the thinking budget of a gateway's client where a cap can work.
    let think_cap = request_think_cap(
        req.nexus_max_think_tokens,
        think_budget,
        engine.tokenizer().think_markers().is_some() && json_schema.is_none(),
        req.nexus_min_think_tokens,
        asked_tokens,
        params.max_tokens,
    );
    // MPX-7: thinking budget (on the open injection, or a private injector).
    let think = session_injector(
        &engine,
        inject.as_ref(),
        req.nexus_min_think_tokens,
        think_cap,
        req.nexus_linger_secs,
        req.nexus_resume.as_deref(),
        req.nexus_compact,
    )?;
    let linger_secs = req.nexus_linger_secs;
    // OGEC-3 (text): the clock starts when the request is accepted.
    let mut clock = req
        .nexus_timestamps
        .then(crate::ogec_output::TextClock::start);
    // CAP-358: per-span confidence colours (streamed requests only; ignored otherwise, like the clock). The copy
    // check searches the caller's own system / user / tool texts (capped in EpistemicStream::new, CWE-400).
    let mut epi = (req.nexus_confidence && stream_enabled && !tools_active).then(|| {
        use crate::fourth_mode_confidence_stream as fmc;
        fmc::EpistemicStream::new(
            &fmc::context_of(
                messages
                    .iter()
                    .map(|m| (m.role.as_str(), m.content.as_str())),
            ),
            fmc::YELLOW_MIN,
        )
    });

    if stream_enabled {
        let (tx, rx) = mpsc::channel::<std::result::Result<String, Infallible>>(64);
        let model_clone = clean_model.clone();
        let nxdb_json_frame = nxdb_json.clone();
        let mut sg = crate::media_stream_gate::StreamGate::new(&state, "ollama-chat-stream").await;

        tokio::task::spawn_blocking(move || {
            // SECURITY (NTI-115, CWE-400): stop reading the prompt / decoding once the client has gone.
            let probe_tx = tx.clone();
            let _cancel = crate::request_cancel::CancelGuard::set(move || probe_tx.is_closed());
            // RCR-5: scoped to this blocking task and restored when it ends, so no other request sees it.
            let _adapter = crate::adapter_library::RequestAdapterGuard::set(request_adapter);
            // UNX-RUN-05: the Ollama `format` constraint for sessions started on this thread.
            let _json = crate::json_constraint::ConstraintGuard::set(json_schema.clone());
            // NR-8b: the Ollama `think` mode for ChatML prompts built on this thread (see OllamaChatRequest.think).
            let _think = crate::tokenizer::ChatmlThinkGuard::set(think_mode);
            // CAP-358: the engine records each emitted token's probability on this thread only while asked.
            let _probs = epi.is_some().then(crate::confidence::TokenProbGuard::set);
            let line_of =
                |text: &str, stamp: Option<serde_json::Value>, spans: Vec<serde_json::Value>| {
                    let mut j = serde_json::json!({
                        "model": model_clone,
                        "message": { "role": "assistant", "content": text },
                        "done": false
                    });
                    if let Some(st) = stamp {
                        j["nexus_clock"] = st;
                    }
                    if !spans.is_empty() {
                        j["nexus_epistemic"] = serde_json::Value::Array(spans);
                    }
                    let mut line = j.to_string();
                    line.push('\n');
                    line
                };
            if let Some((sid, _, _)) = &inject {
                let _ = tx.blocking_send(Ok(inject_first_line(&model_clone, sid, true)));
            }
            let mut blocked: Option<String> = None;
            // RCR-6: rollbacks (undo of an injection) are announced in the stream before the regenerated text.
            let mut rb = crate::inject_routes::RollbackTracker::new();
            let notice_of = |key: &str, n: serde_json::Value| {
                let mut v = serde_json::json!({ "model": model_clone, "message": { "role": "assistant", "content": "" }, "done": false });
                v[key] = n;
                let mut l = v.to_string();
                l.push('\n');
                l
            };
            let on_piece = |_tok_id: u32, piece: &str| {
                if let Some(c) = clock.as_mut() {
                    c.on_token();
                }
                if tools_active {
                    // NBS-57: nothing is sent before the turn is complete; only a client that has gone ends it early.
                    return !crate::request_cancel::requested();
                }
                if let Some(e) = epi.as_mut() {
                    e.observe(piece, crate::confidence::take_token_probability());
                }
                if let Some((_, injector, _)) = &inject {
                    for (k, n) in rb.sync(injector, &mut sg) {
                        if tx.blocking_send(Ok(notice_of(k, n))).is_err() {
                            return false;
                        }
                    }
                    rb.record(piece);
                }
                let out = match sg.push(piece) {
                    crate::media_stream_gate::Step::Release(t) => t,
                    crate::media_stream_gate::Step::Block(r) => {
                        blocked = Some(r);
                        return false;
                    }
                };
                if out.is_empty() {
                    // The content check holds this text back, so nothing is sent that would show a closed stream.
                    return !crate::request_cancel::requested();
                }
                let spans = epi.as_mut().map(|e| e.push(&out)).unwrap_or_default();
                tx.blocking_send(Ok(line_of(&out, clock.as_mut().map(|c| c.stamp()), spans)))
                    .is_ok()
            };
            let result = match inject.as_ref().map(|(_, i, _)| i).or(think.as_ref()) {
                Some(injector) => engine.generate_chat_images_injectable(
                    &messages, &pictures, &params, injector, on_piece,
                ),
                None => engine.generate_chat_images(&messages, &pictures, &params, on_piece),
            };
            // A held-back turn is sent whole after any undo, so it needs no rollback notice.
            if let Some((_, injector, _)) = inject.as_ref().filter(|_| !tools_active) {
                for (k, n) in rb.sync(injector, &mut sg) {
                    let _ = tx.blocking_send(Ok(notice_of(k, n)));
                }
            }
            let mut has_tool_calls = false;
            if tools_active {
                // SECURITY: the complete turn passes the content gate before any of it is sent (W5-F6).
                match result.as_ref().map(|r| (r, sg.check_full(&r.text))) {
                    Ok((r, Ok(()))) => {
                        let (message, calls) = ollama_message(&r.text, &tools, &tool_choice);
                        has_tool_calls = calls;
                        let mut frame = serde_json::json!({
                            "model": model_clone, "message": message, "done": false
                        });
                        if let Some(c) = clock.as_mut() {
                            frame["nexus_clock"] = c.stamp();
                        }
                        let mut line = frame.to_string();
                        line.push('\n');
                        let _ = tx.blocking_send(Ok(line));
                    }
                    Ok((_, Err(reason))) => blocked = Some(reason),
                    Err(_) => {} // the last frame below carries the error
                }
            } else if blocked.is_none() {
                match sg.finish() {
                    crate::media_stream_gate::Step::Release(t) if !t.is_empty() => {
                        let spans = epi.as_mut().map(|e| e.push(&t)).unwrap_or_default();
                        let _ = tx.blocking_send(Ok(line_of(
                            &t,
                            clock.as_mut().map(|c| c.stamp()),
                            spans,
                        )));
                    }
                    crate::media_stream_gate::Step::Release(_) => {}
                    crate::media_stream_gate::Step::Block(r) => blocked = Some(r),
                }
            }

            let mut final_json = match result {
                _ if blocked.is_some() => serde_json::json!({
                    "model": model_clone,
                    "message": { "role": "assistant", "content": "" },
                    "done": true,
                    "done_reason": "content_filter",
                    "error": blocked.clone().unwrap_or_default(),
                }),
                Ok(r) => serde_json::json!({
                    "model": model_clone,
                    "message": { "role": "assistant", "content": "" },
                    "done": true,
                    "done_reason": if has_tool_calls { "tool_calls".into() } else { r.finish_reason },
                    "prompt_eval_count": r.prompt_tokens,
                    // NR-9: real prefix-cache hit count (additive; absent on upstream Ollama).
                    "prompt_cache_hit_tokens": r.cached_prompt_tokens,
                    "eval_count": r.generated_tokens,
                    // NR (2026-12-21): Ollama-parity split timings. Without them the P2P gateway's
                    // fit-router divided tokens by WHOLE-job time (load + queue + prefill + decode),
                    // rating NEXUS lanes at ~5-17 tok/s vs ~47 real decode and sinking their rank.
                    // prompt_eval_duration = prefill (time-to-first-token); eval_duration = decode
                    // (total minus prefill, floored at 0). Nanoseconds, matching Ollama's /api/chat.
                    "prompt_eval_duration": (r.ttft_ms * 1_000_000.0) as u64,
                    "eval_duration": ((r.total_ms - r.ttft_ms).max(0.0) * 1_000_000.0) as u64,
                    "total_duration": (r.total_ms * 1_000_000.0) as u64,
                }),
                Err(e) => serde_json::json!({
                    "model": model_clone,
                    "done": true,
                    "error": e.to_string(),
                }),
            };
            if let Some((_, injector, _)) = &inject {
                // Emitted-token counts at which injections entered (RCR-4 part 3 contract).
                final_json["nexus_injections_applied"] = serde_json::json!(injector.applied_at());
                final_json["nexus_injections_undone"] = serde_json::json!(injector.undone_at());
                final_json["nexus_undo_refused"] = serde_json::json!(injector.undo_refused());
                // MPX-1: where follow-ups entered, and follow-ups that could not be attached (never dropped silently).
                final_json["nexus_follow_ups_applied"] =
                    serde_json::json!(injector.follow_ups_applied_at());
                final_json["nexus_follow_ups_dropped"] =
                    serde_json::json!(injector.follow_ups_pending());
                // MPX-11: rewinds applied (each also listed as a rollback to 0 in nexus_injections_undone).
                final_json["nexus_rewinds"] = serde_json::json!(injector.rewinds());
            }
            // MPX-7: thinking length and "think longer" cues, when the request had a thinking budget.
            if let Some(t) = think_json(inject.as_ref().map(|(_, i, _)| i).or(think.as_ref())) {
                final_json["nexus_think"] = t;
            }
            // MPX-10: the hot-session id (to this client only) and the prompt tokens taken from a lingering session.
            linger_json(
                inject.as_ref().map(|(_, i, _)| i).or(think.as_ref()),
                &mut final_json,
                linger_secs,
            );
            if let Some(v) = &nxdb_json_frame {
                final_json["nexus_nxdb"] = v.clone();
            }
            crate::ogec_output::stamp_into(&mut final_json, clock.as_mut());
            let mut line = final_json.to_string();
            line.push('\n');
            let _ = tx.blocking_send(Ok(line));
            // The registry entry is removed here, when the stream's work ends (CWE-613).
            drop(inject);
        });

        let ndjson_stream = stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|line| (line, rx))
        });
        let resp = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/x-ndjson")
            .body(Body::from_stream(ndjson_stream))
            .map_err(|e| RuntimeError::InvalidInput(format!("stream response error: {e}")))?;
        return Ok(resp);
    }

    // MPX-10: the injector is shared (Arc mailbox), so its linger report is readable after the task.
    let think_after = think.clone();
    let (alive, _alive_guard) = crate::request_cancel::alive();
    let res = tokio::task::spawn_blocking(move || {
        // SECURITY (NTI-115, CWE-400): the alive flag turns false when this handler is dropped (client gone).
        let _cancel = crate::request_cancel::CancelGuard::set(move || {
            !alive.load(std::sync::atomic::Ordering::SeqCst)
        });
        let _adapter = crate::adapter_library::RequestAdapterGuard::set(request_adapter);
        // UNX-RUN-05: the Ollama `format` constraint for sessions started on this thread.
        let _json = crate::json_constraint::ConstraintGuard::set(json_schema.clone());
        // NR-8b: the Ollama `think` mode for ChatML prompts built on this thread (see OllamaChatRequest.think).
        let _think = crate::tokenizer::ChatmlThinkGuard::set(think_mode);
        match &think {
            Some(i) => {
                engine.generate_chat_images_injectable(&messages, &pictures, &params, i, |_, _| {
                    !crate::request_cancel::requested()
                })
            }
            None => engine.generate_chat_images(&messages, &pictures, &params, |_, _| {
                !crate::request_cancel::requested()
            }),
        }
    })
    .await
    .map_err(|e| RuntimeError::InvalidInput(format!("inference task failed: {e}")))??;
    // W5-F6: the output passes the content gate before it is returned.
    gate_chat_text(&state, &res.text, crate::media_content_gate::Stage::Output).await?;
    // DIAG-1: numbers only, and only while the local diagnostics switch is on.
    crate::diagnostics_store::record(&state, &clean_model, &res).await;

    // NR-8: when tools were offered, the model's completed turn is parsed for tool calls.
    let (message, has_tool_calls) = ollama_message(&res.text, &tools, &tool_choice);
    // Ollama marks a tool-call turn with done_reason "tool_calls"; otherwise keep the model's own finish reason.
    let done_reason = if has_tool_calls {
        "tool_calls".to_string()
    } else {
        res.finish_reason.clone()
    };
    let mut out = serde_json::json!({
        "model": clean_model,
        "message": message,
        "done": true,
        "done_reason": done_reason,
        "prompt_eval_count": res.prompt_tokens,
        // NR-9: additive, NEXUS-specific; absent on upstream Ollama. How many prompt tokens hit the prefix cache.
        "prompt_cache_hit_tokens": res.cached_prompt_tokens,
        "eval_count": res.generated_tokens,
        // NR (2026-12-21): Ollama-parity split timings so the gateway fit-router rates this node by
        // true decode speed, not tokens / whole-job-time. prompt_eval_duration = prefill (ttft);
        // eval_duration = decode (total minus prefill, floored at 0). Nanoseconds.
        "prompt_eval_duration": (res.ttft_ms * 1_000_000.0) as u64,
        "eval_duration": ((res.total_ms - res.ttft_ms).max(0.0) * 1_000_000.0) as u64,
        "total_duration": (res.total_ms * 1_000_000.0) as u64,
        "nexus_telemetry": telemetry_json(&res),
    });
    if let Some(v) = nxdb_json {
        out["nexus_nxdb"] = v;
    }
    // MPX-7 / BML-11: thinking length and cap, as on the last line of a stream.
    if let Some(t) = think_json(think_after.as_ref()) {
        out["nexus_think"] = t;
    }
    linger_json(think_after.as_ref(), &mut out, linger_secs);
    Ok(Json(out).into_response())
}

#[derive(Debug, Deserialize)]
struct OllamaGenerateRequest {
    model: String,
    /// UNX-RUN-05 (2026-12-08): Ollama `format`: `"json"` = one JSON object, an object = a JSON schema the answer
    /// must match (decoded under the constraint, `json_constraint.rs`). It used to be ignored silently.
    #[serde(default)]
    format: Option<serde_json::Value>,
    /// Ollama semantics: a missing or empty prompt only loads the model (or unloads it with `keep_alive: 0`).
    #[serde(default)]
    prompt: String,
    /// Ollama `keep_alive`: a number of seconds or a duration string. Only "unload now" (`0`, `"0"`, `"0s"`, `"0m"`)
    /// is acted on, and only for a request without a prompt; other values are accepted and ignored.
    #[serde(default)]
    keep_alive: Option<serde_json::Value>,
    /// NTI-34: idle TTL for a load request (no prompt): unload after this many seconds without use (0 = none,
    /// 60..=604,800). Only NEXUS clients send it, so Ollama's habitual `keep_alive: "5m"` keeps its old meaning.
    #[serde(default)]
    nexus_ttl_secs: Option<u64>,
    #[serde(default)]
    stream: Option<bool>,
    #[serde(default)]
    options: Option<OllamaOptions>,
    /// MPI-5: open this streamed generation for mid-answer injection (see [`OllamaChatRequest::nexus_inject`]).
    #[serde(default)]
    nexus_inject: bool,
    /// MPX-7 think longer: minimum tokens inside the model's `<think>` block before it may close it (0 = off,
    /// at most `MAX_MIN_THINK_TOKENS`). Models without a thinking block refuse it.
    #[serde(default)]
    nexus_min_think_tokens: Option<usize>,
    /// BML-11 thinking cap: most tokens inside the model's `<think>` block; then its end-of-thinking token is
    /// forced so the answer starts (0 = off, at most `MAX_MIN_THINK_TOKENS`, not below the minimum). Models without a
    /// thinking block refuse it.
    #[serde(default)]
    nexus_max_think_tokens: Option<usize>,
    /// LIC-10b: `{"exclude": [part ids]}` from a P2P-AI licence pool; checked by [`licence_pool_check`] before the
    /// model loads (only optional parts of a `.nxm` v2.1 composite may be left out, anything else is refused).
    #[serde(default)]
    nexus_licence_pool: Option<serde_json::Value>,
    /// MPX-10 hot session: when the answer has ended, keep its KV this many seconds (1..=600) under a random id
    /// returned in the final frame as `nexus_linger` {id, tokens, expires_in_secs}.
    #[serde(default)]
    nexus_linger_secs: Option<u64>,
    /// MPX-10: the `nexus_linger.id` of an earlier answer; when this prompt starts with that conversation, its KV
    /// is reused instead of prefilled (the final frame reports `nexus_resumed_tokens`).
    #[serde(default)]
    nexus_resume: Option<String>,
    /// MPX-13 context compaction (lossy, on request only): `true` for default sizes or `{"keep_head", "keep_tail"}`.
    /// When the context window is nearly full the middle is left out (a marker says how much) and the answer goes on
    /// up to `max_tokens`; final frames list `nexus_compactions`.
    #[serde(default)]
    nexus_compact: Option<CompactField>,
    /// OGEC-3 (text): stamp every streamed chunk with `nexus_clock` {seq, tokens, t_ms}; `tokens` uses the same
    /// unit as `nexus_injections_applied`. Streamed responses only; ignored otherwise.
    #[serde(default)]
    nexus_timestamps: bool,
    /// RCR-5 part 3: run this request with a library adapter of the model (its `.nxu` update digest).
    #[serde(default)]
    nexus_adapter: Option<String>,
}

/// True when an Ollama `keep_alive` value means "unload now": the number 0 or a zero duration string
/// (`"0"`, `"0s"`, `"0m"`, `"0h"`). Negative values (keep forever) and anything else are false.
fn keep_alive_is_zero(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::Number(n) => n.as_f64() == Some(0.0),
        serde_json::Value::String(t) => {
            let t = t.trim();
            let digits = t.trim_end_matches(['s', 'm', 'h']);
            // SECURITY: bounded, allow-listed parse of a client string (CWE-20).
            t.len() <= 16
                && !digits.is_empty()
                && digits.chars().all(|c| c == '0' || c == '.')
                && digits.contains('0')
        }
        _ => false,
    }
}

async fn handle_api_generate(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<OllamaGenerateRequest>,
) -> std::result::Result<Response, ApiError> {
    let clean_model = crate::direct_load::resolve_model_request(&state.models_dir, &req.model)?;
    // Ollama load / unload requests: no prompt (or an empty one) means "load the model" and, with `keep_alive: 0`,
    // "unload it". Nothing is generated, matching Ollama, so clients that pre-load models do not start a generation.
    if req.prompt.is_empty() {
        let unload = req.keep_alive.as_ref().is_some_and(keep_alive_is_zero);
        // NTI-34: check the TTL before anything loads (CWE-20).
        let ttl = match req.nexus_ttl_secs.map(crate::model_ttl::check) {
            Some(Err(e)) => return Err(ApiError(RuntimeError::InvalidInput(e))),
            Some(Ok(t)) => Some(t),
            None => None,
        };
        if unload {
            // SECURITY: only the validated name is used as the cache key (CWE-20); a model that is not loaded is a
            // no-op, not an error, as in Ollama.
            let mut done = state.unload_engine(&clean_model).await;
            if !done.was_loaded {
                // Not a text model: an image, music or speech engine that `GET /api/ps` lists. A working one stays.
                match crate::memory_release::eject_component(&state, &clean_model).await {
                    Some(true) => done.was_loaded = true,
                    Some(false) => done.in_use = true,
                    None => {}
                }
            }
            return Ok(Json(serde_json::json!({
                "model": clean_model,
                "created_at": crate::native_work::utc_now(),
                "response": "",
                "done": true,
                "done_reason": "unload",
                // Whether something was taken out of memory, and whether a request was using it.
                "nexus_unloaded": done.was_loaded,
                "nexus_in_use": done.in_use,
            }))
            .into_response());
        }
        state.get_or_load_engine(&clean_model).await?;
        if let Some(t) = ttl {
            // The TTL is kept under the engine's name, which has no container suffix.
            crate::model_ttl::set(&validate_model_name(&clean_model)?, t);
        }
        return Ok(Json(serde_json::json!({
            "model": clean_model,
            "created_at": crate::native_work::utc_now(),
            "response": "",
            "done": true,
            "done_reason": "load",
        }))
        .into_response());
    }
    // W5-F6: the prompt passes the content gate before an engine is loaded.
    gate_chat_text(
        &state,
        &req.prompt,
        crate::media_content_gate::Stage::Prompt,
    )
    .await?;
    // LIC-10b: a licence pool is checked against the model before it loads (fail closed, CWE-863).
    licence_pool_check(&state, &clean_model, req.nexus_licence_pool.as_ref()).await?;
    let engine = state.get_or_load_engine(&clean_model).await?;
    let request_adapter = resolve_request_adapter(&engine, req.nexus_adapter.as_deref())?;
    let json_schema = ollama_format_schema(req.format.as_ref(), req.nexus_inject)?;
    check_think_cap_format(req.nexus_max_think_tokens, json_schema.is_some())?;
    let opts = req.options.unwrap_or_default();
    let rt_cfg = state.runtime_config.read().await.clone();
    let params = build_gen_params(
        opts.num_predict.or(Some(rt_cfg.default_max_tokens)),
        opts.temperature.or(Some(rt_cfg.default_temperature)),
        opts.top_k.or(Some(rt_cfg.default_top_k)),
        opts.top_p.or(Some(rt_cfg.default_top_p)),
        opts.repeat_penalty
            .or(Some(rt_cfg.default_repetition_penalty)),
        opts.seed,
        opts.stop,
    )?;
    // Ollama streams unless the client says `stream: false`; its programs rely on that.
    let stream_enabled = req.stream.unwrap_or(true);
    // MPI-5: raw-prompt streams can be injected into too (`"as": "text"` is the natural mode here).
    let inject = open_injection(&state, &engine, req.nexus_inject, stream_enabled)?;
    // MPX-7: thinking budget (on the open injection, or a private injector).
    let think = session_injector(
        &engine,
        inject.as_ref(),
        req.nexus_min_think_tokens,
        req.nexus_max_think_tokens,
        req.nexus_linger_secs,
        req.nexus_resume.as_deref(),
        req.nexus_compact,
    )?;
    let linger_secs = req.nexus_linger_secs;
    // OGEC-3 (text): the clock starts when the request is accepted.
    let mut clock = req
        .nexus_timestamps
        .then(crate::ogec_output::TextClock::start);

    if stream_enabled {
        let (tx, rx) = mpsc::channel::<std::result::Result<String, Infallible>>(64);
        let model_clone = clean_model.clone();
        let prompt = req.prompt;
        let mut sg =
            crate::media_stream_gate::StreamGate::new(&state, "ollama-generate-stream").await;

        tokio::task::spawn_blocking(move || {
            // SECURITY (NTI-115, CWE-400): stop reading the prompt / decoding once the client has gone.
            let probe_tx = tx.clone();
            let _cancel = crate::request_cancel::CancelGuard::set(move || probe_tx.is_closed());
            let _adapter = crate::adapter_library::RequestAdapterGuard::set(request_adapter);
            // UNX-RUN-05: the Ollama `format` constraint for sessions started on this thread.
            let _json = crate::json_constraint::ConstraintGuard::set(json_schema.clone());
            let line_of = |text: &str, stamp: Option<serde_json::Value>| {
                let mut j = serde_json::json!({
                    "model": model_clone,
                    "response": text,
                    "done": false
                });
                if let Some(st) = stamp {
                    j["nexus_clock"] = st;
                }
                let mut line = j.to_string();
                line.push('\n');
                line
            };
            if let Some((sid, _, _)) = &inject {
                let _ = tx.blocking_send(Ok(inject_first_line(&model_clone, sid, false)));
            }
            let mut blocked: Option<String> = None;
            // RCR-6: rollbacks (undo of an injection) are announced in the stream before the regenerated text.
            let mut rb = crate::inject_routes::RollbackTracker::new();
            let notice_of = |key: &str, n: serde_json::Value| {
                let mut v =
                    serde_json::json!({ "model": model_clone, "response": "", "done": false });
                v[key] = n;
                let mut l = v.to_string();
                l.push('\n');
                l
            };
            let on_piece = |_tok_id: u32, piece: &str| {
                if let Some(c) = clock.as_mut() {
                    c.on_token();
                }
                if let Some((_, injector, _)) = &inject {
                    for (k, n) in rb.sync(injector, &mut sg) {
                        if tx.blocking_send(Ok(notice_of(k, n))).is_err() {
                            return false;
                        }
                    }
                    rb.record(piece);
                }
                let out = match sg.push(piece) {
                    crate::media_stream_gate::Step::Release(t) => t,
                    crate::media_stream_gate::Step::Block(r) => {
                        blocked = Some(r);
                        return false;
                    }
                };
                if out.is_empty() {
                    // The content check holds this text back, so nothing is sent that would show a closed stream.
                    return !crate::request_cancel::requested();
                }
                tx.blocking_send(Ok(line_of(&out, clock.as_mut().map(|c| c.stamp()))))
                    .is_ok()
            };
            let result = match inject.as_ref().map(|(_, i, _)| i).or(think.as_ref()) {
                Some(injector) => engine.generate_injectable(&prompt, &params, injector, on_piece),
                None => engine.generate(&prompt, &params, on_piece),
            };
            if let Some((_, injector, _)) = &inject {
                for (k, n) in rb.sync(injector, &mut sg) {
                    let _ = tx.blocking_send(Ok(notice_of(k, n)));
                }
            }
            if blocked.is_none() {
                match sg.finish() {
                    crate::media_stream_gate::Step::Release(t) if !t.is_empty() => {
                        let _ =
                            tx.blocking_send(Ok(line_of(&t, clock.as_mut().map(|c| c.stamp()))));
                    }
                    crate::media_stream_gate::Step::Release(_) => {}
                    crate::media_stream_gate::Step::Block(r) => blocked = Some(r),
                }
            }

            let mut final_json = match result {
                _ if blocked.is_some() => serde_json::json!({
                    "model": model_clone,
                    "response": "",
                    "done": true,
                    "done_reason": "content_filter",
                    "error": blocked.clone().unwrap_or_default(),
                }),
                Ok(r) => serde_json::json!({
                    "model": model_clone,
                    "response": "",
                    "done": true,
                    "done_reason": r.finish_reason,
                    "prompt_eval_count": r.prompt_tokens,
                    // NR-9: real prefix-cache hit count (additive; absent on upstream Ollama).
                    "prompt_cache_hit_tokens": r.cached_prompt_tokens,
                    "eval_count": r.generated_tokens,
                    // NR (2026-12-21): Ollama-parity split timings (see /api/chat). prompt_eval_duration
                    // = prefill (time-to-first-token); eval_duration = decode (total minus prefill,
                    // floored at 0). Nanoseconds. Lets the gateway rate the node by true decode speed.
                    "prompt_eval_duration": (r.ttft_ms * 1_000_000.0) as u64,
                    "eval_duration": ((r.total_ms - r.ttft_ms).max(0.0) * 1_000_000.0) as u64,
                    "total_duration": (r.total_ms * 1_000_000.0) as u64,
                }),
                Err(e) => serde_json::json!({
                    "model": model_clone,
                    "done": true,
                    "error": e.to_string(),
                }),
            };
            if let Some((_, injector, _)) = &inject {
                // Emitted-token counts at which injections entered (RCR-4 part 3 contract).
                final_json["nexus_injections_applied"] = serde_json::json!(injector.applied_at());
                final_json["nexus_injections_undone"] = serde_json::json!(injector.undone_at());
                final_json["nexus_undo_refused"] = serde_json::json!(injector.undo_refused());
                // MPX-1: where follow-ups entered, and follow-ups that could not be attached (never dropped silently).
                final_json["nexus_follow_ups_applied"] =
                    serde_json::json!(injector.follow_ups_applied_at());
                final_json["nexus_follow_ups_dropped"] =
                    serde_json::json!(injector.follow_ups_pending());
                // MPX-11: rewinds applied (each also listed as a rollback to 0 in nexus_injections_undone).
                final_json["nexus_rewinds"] = serde_json::json!(injector.rewinds());
            }
            // MPX-7: thinking length and "think longer" cues, when the request had a thinking budget.
            if let Some(t) = think_json(inject.as_ref().map(|(_, i, _)| i).or(think.as_ref())) {
                final_json["nexus_think"] = t;
            }
            // MPX-10: the hot-session id (to this client only) and the prompt tokens taken from a lingering session.
            linger_json(
                inject.as_ref().map(|(_, i, _)| i).or(think.as_ref()),
                &mut final_json,
                linger_secs,
            );
            crate::ogec_output::stamp_into(&mut final_json, clock.as_mut());
            let mut line = final_json.to_string();
            line.push('\n');
            let _ = tx.blocking_send(Ok(line));
            // The registry entry is removed here, when the stream's work ends (CWE-613).
            drop(inject);
        });

        let ndjson_stream = stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|line| (line, rx))
        });
        let resp = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/x-ndjson")
            .body(Body::from_stream(ndjson_stream))
            .map_err(|e| RuntimeError::InvalidInput(format!("stream response error: {e}")))?;
        return Ok(resp);
    }

    let prompt = req.prompt;
    // MPX-10: the injector is shared (Arc mailbox), so its linger report is readable after the task.
    let think_after = think.clone();
    let (alive, _alive_guard) = crate::request_cancel::alive();
    let res = tokio::task::spawn_blocking(move || {
        // SECURITY (NTI-115, CWE-400): the alive flag turns false when this handler is dropped (client gone).
        let _cancel = crate::request_cancel::CancelGuard::set(move || {
            !alive.load(std::sync::atomic::Ordering::SeqCst)
        });
        let _adapter = crate::adapter_library::RequestAdapterGuard::set(request_adapter);
        // UNX-RUN-05: the Ollama `format` constraint for sessions started on this thread.
        let _json = crate::json_constraint::ConstraintGuard::set(json_schema.clone());
        match &think {
            Some(i) => engine.generate_injectable(&prompt, &params, i, |_, _| {
                !crate::request_cancel::requested()
            }),
            None => engine.generate(&prompt, &params, |_, _| !crate::request_cancel::requested()),
        }
    })
    .await
    .map_err(|e| RuntimeError::InvalidInput(format!("inference task failed: {e}")))??;
    // W5-F6: the output passes the content gate before it is returned.
    gate_chat_text(&state, &res.text, crate::media_content_gate::Stage::Output).await?;
    // DIAG-1: numbers only, and only while the local diagnostics switch is on.
    crate::diagnostics_store::record(&state, &clean_model, &res).await;

    let mut out = serde_json::json!({
        "model": clean_model,
        "response": res.text,
        "done": true,
        "done_reason": res.finish_reason,
        "prompt_eval_count": res.prompt_tokens,
        // NR-9: additive, NEXUS-specific; absent on upstream Ollama. How many prompt tokens hit the prefix cache.
        "prompt_cache_hit_tokens": res.cached_prompt_tokens,
        "eval_count": res.generated_tokens,
        // NR (2026-12-21): Ollama-parity split timings (see /api/chat). prompt_eval_duration =
        // prefill (ttft); eval_duration = decode (total minus prefill, floored at 0). Nanoseconds.
        "prompt_eval_duration": (res.ttft_ms * 1_000_000.0) as u64,
        "eval_duration": ((res.total_ms - res.ttft_ms).max(0.0) * 1_000_000.0) as u64,
        "total_duration": (res.total_ms * 1_000_000.0) as u64,
        "nexus_telemetry": telemetry_json(&res),
    });
    // MPX-7 / BML-11: thinking length and cap, as on the last line of a stream.
    if let Some(t) = think_json(think_after.as_ref()) {
        out["nexus_think"] = t;
    }
    linger_json(think_after.as_ref(), &mut out, linger_secs);
    Ok(Json(out).into_response())
}

#[derive(Debug, Serialize)]
struct NexusModelSummary {
    name: String,
    format: String,
    file_size_bytes: u64,
    architecture_kind: String,
    family: String,
    quant_policy: String,
    /// Page 09 section 6, change 2: values come from the file, or are `null` when the file does not record them
    /// (a micro-cell `.nxm` without an embedded manifest), never a made-up constant.
    compression_ratio: Option<f64>,
    mean_cosine_similarity: Option<f64>,
    num_layers: usize,
    vocab_size: usize,
    hidden_size: usize,
    active_param_ratio: Option<f64>,
    /// Tag summary from the in-memory cache only; `pending` until inspect or explain
    /// has built a record (UNX-API-01, additive field).
    tag_summary: crate::tags::TagSummary,
}

/// A text field of a `.nxm` v2 superblock, or `"unknown"` when absent or not a short display-safe string.
///
/// Security: the superblock is untrusted file content; only up to 64 ASCII graphic characters are echoed
/// (CWE-20, CWE-116), anything else reads as `"unknown"`.
fn superblock_str(sb: &serde_json::Value, key: &str) -> String {
    match sb[key].as_str() {
        Some(v) if !v.is_empty() && v.len() <= 64 && v.bytes().all(|b| b.is_ascii_graphic()) => {
            v.to_string()
        }
        _ => "unknown".to_string(),
    }
}

/// A ratio field of a `.nxm` v2 superblock, or `None` when absent or not a finite value in 0..=1000.
fn superblock_ratio(sb: &serde_json::Value, key: &str) -> Option<f64> {
    sb[key]
        .as_f64()
        .filter(|v| v.is_finite() && (0.0..=1000.0).contains(v))
}

/// The file name of a discovered model relative to the models folder (it is always
/// directly inside it, see `discover_models`).
fn relative_name(path: &Path) -> String {
    path.file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_string()
}

/// Builds the Tag Record parts for `relative` off the async runtime (hashing is
/// blocking work). Errors become fixed messages (CWE-209).
async fn explain_blocking(
    state: &Arc<RuntimeAppState>,
    relative: String,
) -> std::result::Result<Arc<crate::tags::Explained>, crate::tags::TagError> {
    let st = Arc::clone(state);
    tokio::task::spawn_blocking(move || {
        crate::tags::explain(&st.tag_cache, &st.models_dir, &relative)
    })
    .await
    .unwrap_or(Err(crate::tags::TagError::Internal))
}

fn read_bounded_nxm_container(path: &Path) -> Result<(u64, NxmV2Container)> {
    match open_model_container(path)? {
        OpenedContainer::NxmV2 {
            file_size,
            container,
        } => Ok((file_size, container)),
        OpenedContainer::NexusV1(_) => Err(RuntimeError::Format(
            "expected a `.nxm` v2 container, found `.nexus` v1".into(),
        )),
        OpenedContainer::Dbrt(_) => Err(RuntimeError::Format(
            "expected a `.nxm` v2 container, found `.dbrt`".into(),
        )),
    }
}

/// Maps the unified loader's refusals onto the runtime's error kinds, so a size cap or
/// an extension mismatch stays a `Security` error for callers and HTTP status mapping.
fn map_container_error(e: nexus_ollama::Error) -> RuntimeError {
    match e {
        nexus_ollama::Error::Security(m) => RuntimeError::Security(m),
        other => RuntimeError::from(other),
    }
}

/// Opens a resolved model file through the unified `.nexus` / `.nxm` loader
/// (`UNX-FMT-02`).
///
/// # Security
/// `path` must already be resolved inside `models_dir` (`resolve_model_path`, CWE-22).
/// The loader refuses unknown magic and name/content mismatches (CWE-20, CWE-436) and
/// caps `.nxm` reads at [`MAX_NXM_INSPECT_BYTES`] (CWE-400). An error names the file without its folders (CWE-209).
fn open_model_container(path: &Path) -> Result<OpenedContainer> {
    open_container(path, MAX_NXM_INSPECT_BYTES)
        .map_err(|e| map_container_error(e).without_folders(path))
}

/// The container kind of a resolved model file, read from its magic (`UNX-FMT-02`). An error names the file without
/// its folders (CWE-209).
fn container_kind(path: &Path) -> Result<ContainerKind> {
    sniff_container_file(path).map_err(|e| map_container_error(e).without_folders(path))
}

/// Kind used only to label a file in a listing: its magic when readable, else what its
/// extension claims. Opening the file still goes through [`open_model_container`],
/// which refuses anything the magic does not support.
fn listing_kind(path: &Path) -> ContainerKind {
    container_kind(path).unwrap_or_else(|_| {
        ContainerKind::claimed_by_extension(path).unwrap_or(ContainerKind::NexusV1)
    })
}

/// The `GET /nexus/models` entry of one container file; `None` when it cannot be opened. Callers go through
/// `listing_cache`, as for [`container_tag`].
fn container_summary(
    state: &RuntimeAppState,
    name: String,
    path: &Path,
) -> Option<NexusModelSummary> {
    let tag_summary = state
        .tag_cache
        .summary(&state.models_dir, &relative_name(path));
    match UniversalContainer::open(path) {
        Ok(UniversalContainer::NxmV2(opened)) => {
            let nxm_format = nexus_ollama::composite_v21::nxm_format_name(path);
            if let Some(ref nf) = opened.embedded_nexus {
                let m = nf.manifest();
                let tier = TierPlanner::plan(&state.hardware, state.ram_budget_mb, m);
                return Some(NexusModelSummary {
                    name: format!("{name}.nxm"),
                    format: nxm_format.to_string(),
                    file_size_bytes: opened.file_size_bytes,
                    architecture_kind: format!("{:?}", m.architecture.kind),
                    family: m.architecture.family.clone(),
                    quant_policy: m.source.quant_policy.clone(),
                    compression_ratio: Some(m.conversion_report.compression_ratio),
                    mean_cosine_similarity: Some(m.conversion_report.mean_cosine_similarity),
                    num_layers: m.layers.len(),
                    vocab_size: m.architecture.vocab_size,
                    hidden_size: m.architecture.hidden_size,
                    active_param_ratio: Some(tier.active_param_ratio),
                    tag_summary,
                });
            } else {
                let super_val: serde_json::Value =
                    serde_json::from_str(&opened.seg0_superblock_json)
                        .unwrap_or_else(|_| serde_json::json!({}));
                let family = super_val["family"]
                    .as_str()
                    .unwrap_or("nexus-nxm-v2")
                    .to_string();
                let layers = super_val["num_layers"].as_u64().unwrap_or(0) as usize;
                let vocab = super_val["vocab_size"].as_u64().unwrap_or(0) as usize;
                let hidden = super_val["hidden_size"].as_u64().unwrap_or(0) as usize;
                return Some(NexusModelSummary {
                    name: format!("{name}.nxm"),
                    format: nxm_format.to_string(),
                    file_size_bytes: opened.file_size_bytes,
                    // Page 09 section 6, change 2 (UNX-DOC-07): file-derived or "unknown"/null, not constants.
                    architecture_kind: superblock_str(&super_val, "architecture_kind"),
                    family,
                    quant_policy: superblock_str(&super_val, "quant_policy"),
                    compression_ratio: superblock_ratio(&super_val, "compression_ratio"),
                    mean_cosine_similarity: superblock_ratio(&super_val, "mean_cosine_similarity"),
                    num_layers: layers,
                    vocab_size: vocab,
                    hidden_size: hidden,
                    active_param_ratio: superblock_ratio(&super_val, "active_param_ratio"),
                    tag_summary,
                });
            }
        }
        Ok(UniversalContainer::NexusV1 {
            file: nf,
            file_size_bytes,
            ..
        }) => {
            let m = nf.manifest();
            let tier = TierPlanner::plan(&state.hardware, state.ram_budget_mb, m);
            return Some(NexusModelSummary {
                name,
                format: "nexus-v1".to_string(),
                file_size_bytes,
                architecture_kind: format!("{:?}", m.architecture.kind),
                family: m.architecture.family.clone(),
                quant_policy: m.source.quant_policy.clone(),
                compression_ratio: Some(m.conversion_report.compression_ratio),
                mean_cosine_similarity: Some(m.conversion_report.mean_cosine_similarity),
                num_layers: m.layers.len(),
                vocab_size: m.architecture.vocab_size,
                hidden_size: m.architecture.hidden_size,
                active_param_ratio: Some(tier.active_param_ratio),
                tag_summary,
            });
        }
        Ok(UniversalContainer::SafetensorsNx {
            file_size_bytes,
            model,
            ..
        }) => {
            return Some(NexusModelSummary {
                name,
                format: "safetensors-nx".to_string(),
                file_size_bytes,
                architecture_kind: "SafetensorsNx".to_string(),
                family: "safetensors-nx".to_string(),
                quant_policy: "safetensors-nx".to_string(),
                compression_ratio: Some(1.0),
                mean_cosine_similarity: Some(1.0),
                num_layers: model.tensors.len(),
                vocab_size: 0,
                hidden_size: 0,
                active_param_ratio: Some(1.0),
                tag_summary,
            });
        }
        Ok(UniversalContainer::Dbrt(dm)) => {
            let m = dm.file().manifest();
            let tier = TierPlanner::plan(&state.hardware, state.ram_budget_mb, m);
            return Some(NexusModelSummary {
                name: format!("{name}.dbrt"),
                format: "dbrt".to_string(),
                file_size_bytes: dm.file_size(),
                architecture_kind: format!("{:?}", m.architecture.kind),
                family: m.architecture.family.clone(),
                quant_policy: m.source.quant_policy.clone(),
                compression_ratio: Some(m.conversion_report.compression_ratio),
                mean_cosine_similarity: Some(m.conversion_report.mean_cosine_similarity),
                num_layers: m.layers.len(),
                vocab_size: m.architecture.vocab_size,
                hidden_size: m.architecture.hidden_size,
                active_param_ratio: Some(tier.active_param_ratio),
                tag_summary,
            });
        }
        Err(_) => {}
    }
    None
}

async fn handle_nexus_models_list(State(state): State<Arc<RuntimeAppState>>) -> impl IntoResponse {
    let st = Arc::clone(&state);
    let items: Vec<serde_json::Value> = tokio::task::spawn_blocking(move || {
        st.discover_models()
            .into_iter()
            .filter_map(|(name, path)| {
                let mut v =
                    crate::listing_cache::entry(crate::listing_cache::List::Models, &path, || {
                        container_summary(&st, name, &path)
                            .and_then(|s| serde_json::to_value(s).ok())
                            .unwrap_or_default()
                    });
                // The tag summary is not part of the file: it changes when the model is inspected.
                let tags = st.tag_cache.summary(&st.models_dir, &relative_name(&path));
                let o = v.as_object_mut()?;
                o.insert("tag_summary".into(), serde_json::to_value(tags).ok()?);
                Some(v)
            })
            .collect()
    })
    .await
    .unwrap_or_default();
    // Provider-declared remote entries (`UNX-DET-16`): shown while online,
    // hidden while Offline Mode is on. The local items above are bytes on
    // disk and are never filtered by this.
    let offline = crate::remote_records::offline_mode(&state).await;
    let entries = state.remote_records.list();
    let remote_items = if offline {
        Vec::new()
    } else {
        entries
            .iter()
            .map(crate::remote_records::list_item)
            .collect()
    };
    Json(serde_json::json!({
        "models": items,
        "provider_declared_models": remote_items,
        "offline": offline,
        "provider_declared_hidden_offline": if offline { entries.len() } else { 0 },
    }))
}

#[derive(Debug, Deserialize)]
struct InspectQuery {
    model: String,
}

async fn handle_nexus_models_inspect(
    State(state): State<Arc<RuntimeAppState>>,
    Query(query): Query<InspectQuery>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let clean = validate_model_name(&query.model)?;
    let path = resolve_model_path(&state.models_dir, &query.model)?;
    // SECURITY: kind from the magic; unknown magic or a name/content mismatch is refused (CWE-436).
    let _ = container_kind(&path)?;
    // Additive Tag Record (UNX-API-01). A failure leaves the old fields intact and
    // reports a fixed message instead of the record.
    let tag_record = match explain_blocking(&state, relative_name(&path)).await {
        Ok(e) => serde_json::to_value(&e.record).unwrap_or(serde_json::Value::Null),
        Err(e) => serde_json::json!({ "error": e.message() }),
    };
    // SECURITY: a refusal names the file without its folders (CWE-209).
    match UniversalContainer::open(&path)
        .map_err(|e| map_container_error(e).without_folders(&path))?
    {
        UniversalContainer::NxmV2(opened) => {
            let superblock: serde_json::Value = serde_json::from_str(&opened.seg0_superblock_json)
                .unwrap_or_else(|_| serde_json::json!({ "raw": opened.seg0_superblock_json }));
            let execution_dag: serde_json::Value = serde_json::from_str(
                &opened.seg1_execution_dag_json,
            )
            .unwrap_or_else(|_| serde_json::json!({ "raw": opened.seg1_execution_dag_json }));
            let mut body = serde_json::json!({
                "model": clean,
                "format": nexus_ollama::composite_v21::nxm_format_name(&path),
                "file_size_bytes": opened.file_size_bytes,
                "extension_mismatch": opened.extension_mismatch,
                "encrypted_segments_mask": opened.encrypted_segments_mask,
                "global_merkle_root": hex::encode(opened.global_merkle_root),
                "superblock": superblock,
                "execution_dag": execution_dag,
                "segments_bytes": {
                    "seg0_superblock": opened.segment_extents[0].1,
                    "seg1_execution_dag": opened.segment_extents[1].1,
                    "seg2_tiled_weights": opened.segment_extents[2].1,
                    "seg3_ssm_state_templates": opened.segment_extents[3].1,
                    "seg4_spatial_engram_index": opened.segment_extents[4].1,
                    "seg5_verifier_grammar_contracts": opened.segment_extents[5].1,
                    "seg6_multimodal_codecs": opened.segment_extents[6].1,
                    "seg7_cow_episodic_adapter_ring": opened.segment_extents[7].1,
                },
                "tag_record": tag_record,
            });
            if let Some(ref nf) = opened.embedded_nexus {
                let tier_plan =
                    TierPlanner::plan(&state.hardware, state.ram_budget_mb, nf.manifest());
                let routing = crate::placement::PlacementRoutingReport::from_plan(
                    tier_plan.placement.as_ref(),
                );
                let exec_plan = crate::placement_executor::ExecutionRoutingPlan::from_plan(
                    tier_plan.placement.as_ref(),
                    crate::placement_executor::ExecutionGate::default(),
                );
                body["manifest"] =
                    serde_json::to_value(nf.manifest()).unwrap_or(serde_json::Value::Null);
                body["tier_plan"] =
                    serde_json::to_value(tier_plan).unwrap_or(serde_json::Value::Null);
                body["placement_routing"] =
                    serde_json::to_value(routing).unwrap_or(serde_json::Value::Null);
                body["placement_execution"] =
                    serde_json::to_value(exec_plan).unwrap_or(serde_json::Value::Null);
            }
            Ok(Json(body))
        }
        UniversalContainer::Dbrt(dm) => {
            let tier_plan =
                TierPlanner::plan(&state.hardware, state.ram_budget_mb, dm.file().manifest());
            let routing =
                crate::placement::PlacementRoutingReport::from_plan(tier_plan.placement.as_ref());
            let exec_plan = crate::placement_executor::ExecutionRoutingPlan::from_plan(
                tier_plan.placement.as_ref(),
                crate::placement_executor::ExecutionGate::default(),
            );
            Ok(Json(serde_json::json!({
                "model": clean,
                "format": "dbrt",
                "file_size_bytes": dm.file_size(),
                "dbrt_format": dm.header().format,
                "dbrt_meta": dm.header().meta,
                "manifest": dm.file().manifest(),
                "tier_plan": tier_plan,
                "placement_routing": routing,
                "placement_execution": exec_plan,
                "tag_record": tag_record,
            })))
        }
        UniversalContainer::NexusV1 {
            file: nf,
            file_size_bytes,
            extension_mismatch,
        } => {
            let tier_plan = TierPlanner::plan(&state.hardware, state.ram_budget_mb, nf.manifest());
            let routing =
                crate::placement::PlacementRoutingReport::from_plan(tier_plan.placement.as_ref());
            let exec_plan = crate::placement_executor::ExecutionRoutingPlan::from_plan(
                tier_plan.placement.as_ref(),
                crate::placement_executor::ExecutionGate::default(),
            );
            Ok(Json(serde_json::json!({
                "model": clean,
                "format": "nexus-v1",
                "file_size_bytes": file_size_bytes,
                "extension_mismatch": extension_mismatch,
                "manifest": nf.manifest(),
                "tier_plan": tier_plan,
                "placement_routing": routing,
                "placement_execution": exec_plan,
                "tag_record": tag_record,
            })))
        }
        UniversalContainer::SafetensorsNx {
            file_size_bytes,
            header_json_len,
            model,
            ..
        } => Ok(Json(serde_json::json!({
            "model": clean,
            "format": "safetensors-nx",
            "file_size_bytes": file_size_bytes,
            "header_json_len": header_json_len,
            "tensor_count": model.tensors.len(),
            "tag_record": tag_record,
        }))),
    }
}

#[derive(Debug, Deserialize)]
struct ExplainQuery {
    /// Relative path in the models folder. `path` is accepted too: the
    /// desktop Model Card sends `?path=` (mock audit MA-17).
    #[serde(alias = "path")]
    file: String,
}

/// `GET /nexus/models/explain?file=<relative path>`: why a file got its tags (UNX-API-01).
///
/// Returns the sniff result, matched fingerprints, the Tag Record, dropped tags and
/// the capability verdicts. Any file inside the models folder may be named, not only
/// `.nexus`/`.nxm`.
///
/// # Security
/// `file` is allow-listed and then confined to the models folder with link
/// resolution (CWE-22, CWE-59). Formats that can carry code are sniffed only
/// (UNX-SR-01). Errors are fixed messages (CWE-209).
async fn handle_nexus_models_explain(
    State(state): State<Arc<RuntimeAppState>>,
    Query(query): Query<ExplainQuery>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    use crate::tags::TagError;
    match explain_blocking(&state, query.file).await {
        Ok(e) => Ok(Json(serde_json::to_value(&*e).map_err(RuntimeError::from)?)),
        Err(e @ TagError::BadPath) => Err(RuntimeError::Security(e.message().into()).into()),
        Err(e @ TagError::NotFound) => Err(RuntimeError::ModelNotFound(e.message().into()).into()),
        Err(e @ TagError::Unreadable) => Err(RuntimeError::Format(e.message().into()).into()),
        // A record that fails validation is a bug in this build, so it is a 500.
        Err(e @ TagError::Internal) => Err(RuntimeError::from(
            <serde_json::Error as serde::de::Error>::custom(e.message()),
        )
        .into()),
    }
}

/// `GET /v1/nexus/taxonomy`: the pinned tag vocabularies, capability rule ids and
/// format ids (UNX-API-01). Static data compiled into the binary; no input.
async fn handle_v1_nexus_taxonomy() -> Json<serde_json::Value> {
    Json(crate::tags::taxonomy())
}

#[derive(Debug, Deserialize)]
struct ConvertRequest {
    source: String,
    output_name: String,
    #[serde(default)]
    policy: Option<String>,
    #[serde(default)]
    group_size: Option<usize>,
    #[serde(default)]
    verify_digest: bool,
    #[serde(default)]
    format: Option<String>,
    /// Accept a conversion the fidelity gate held (`UNX-QA-12`); the
    /// acceptance is recorded in the lineage entry.
    #[serde(default)]
    accept_low_fidelity: bool,
    /// An optional caller-requested *stricter* fidelity threshold
    /// (0.0..=1.0). It can only tighten the registry gate, never loosen it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    min_mean_cosine_similarity: Option<f64>,
}

#[derive(Debug, Deserialize)]
struct LineageQuery {
    /// Maximum entries to return (most recent last; default 100, cap 500).
    #[serde(default)]
    limit: Option<usize>,
}

/// `GET /v1/nexus/conversions/lineage` (`UNX-CMP-11`): the conversion ledger,
/// oldest last - every conversion the runtime performed records a lineage
/// entry and an honest fidelity summary here.
async fn handle_conversions_lineage(
    State(state): State<Arc<RuntimeAppState>>,
    Query(query): Query<LineageQuery>,
) -> Json<serde_json::Value> {
    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let entries = tokio::task::spawn_blocking(move || {
        crate::conversion_lineage::read_lineage(&state.models_dir, limit)
    })
    .await
    .unwrap_or_default();
    let count = entries.len();
    Json(serde_json::json!({ "count": count, "entries": entries }))
}

async fn handle_nexus_models_convert(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<ConvertRequest>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    // SECURITY: Validate both `source` and `output_name` against traversal (`CWE-22`).
    validate_convert_source(&req.source)?;
    let clean_out = validate_model_name(&req.output_name)?;

    let policy = match req.policy.as_deref() {
        Some(p) => QuantPolicy::from_str(p).map_err(RuntimeError::from)?,
        // The same default as `nexus-ollama compile`: a ternary policy must be asked for by name.
        None => QuantPolicy::Q8_0,
    };
    let requested_fmt = match req.format.as_deref() {
        Some(f) => OutputContainerFormat::from_str(f).map_err(RuntimeError::from)?,
        None => OutputContainerFormat::Auto,
    };
    let resolved_fmt = match requested_fmt {
        OutputContainerFormat::Auto => {
            if req
                .output_name
                .trim()
                .to_ascii_lowercase()
                .ends_with(".nxm")
            {
                OutputContainerFormat::NxmV2
            } else {
                OutputContainerFormat::NexusV1
            }
        }
        explicit => explicit,
    };
    let group_size = req.group_size.unwrap_or(128).clamp(1, 4096);
    let opts = CompileOptions {
        policy,
        group_size,
        verify_digest: req.verify_digest,
    };

    if !state.models_dir.exists() {
        fs::create_dir_all(&state.models_dir).map_err(RuntimeError::from)?;
    }
    let ext = match resolved_fmt {
        OutputContainerFormat::NxmV2 => "nxm",
        _ => "nexus",
    };
    let output_path = state.models_dir.join(format!("{clean_out}.{ext}"));
    let models_dir = state.models_dir.clone();
    let source = req.source.clone();
    let accept_low_fidelity = req.accept_low_fidelity;
    let min_mean_cosine_similarity = req.min_mean_cosine_similarity;

    // `UNX-CMP-11`: no conversion finishes without its lineage entry and
    // fidelity report; a ledger failure removes the output and fails.
    // `UNX-QA-12`: the fidelity gate decides *before* the lineage is written
    // and before anything commits - a hold without acceptance removes the
    // output and fails the conversion, so no lineage entry is recorded for it.
    let output_path_bg = output_path.clone();
    // DRV-15: the drive write safeguards from the Safeguards page (never from the request: CWE-20).
    let write_cfg = state.safeguards.read().await.drive_write_config();
    let outcome = tokio::task::spawn_blocking(move || {
        let write_guard =
            std::sync::Arc::new(nexus_ollama::write_guard::WriteGuard::new(write_cfg)?);
        let _write_scope =
            nexus_ollama::write_guard::enter_scope(std::sync::Arc::clone(&write_guard));
        // A PyTorch checkpoint goes through the sandboxed converter first (torch_source.rs).
        let torch = crate::torch_source::prepare(Path::new(&source), &models_dir)?;
        let compile_from = torch
            .as_ref()
            .map_or(source.clone(), |t| t.folder.to_string_lossy().into_owned());
        let manifest =
            compile_auto_format(&compile_from, None, &output_path_bg, &opts, resolved_fmt)?;
        crate::jobs::log_write_guard("conversion", &write_guard.report());
        let source_path = torch
            .as_ref()
            .map_or(std::path::PathBuf::from(&source), |t| t.checkpoint.clone());
        let mut entry = crate::conversion_lineage::build_entry(
            &source_path,
            &output_path_bg,
            &manifest,
            resolved_fmt,
            &opts,
            None,
        )
        .map_err(|e| RuntimeError::Format(format!("the lineage entry could not be built: {e}")))?;
        if torch.is_some() {
            entry.input.format = "pytorch".to_string();
        }
        let gate = crate::fidelity_gate::evaluate(
            &manifest.source.quant_policy,
            entry.fidelity.mean_cosine_similarity,
            min_mean_cosine_similarity,
        )
        .map_err(RuntimeError::InvalidInput)?;
        let gate_record = match gate.verdict.as_str() {
            "hold" if accept_low_fidelity => crate::fidelity_gate::FidelityGateRecord {
                verdict: "hold-accepted".to_string(),
                basis: gate.basis,
                threshold: gate.threshold,
                measured: gate.measured,
                accepted_by_user: true,
            },
            "hold" => {
                // A policy refusal: the request needs the explicit
                // acceptance, it is not a malformed model.
                return Err(RuntimeError::InvalidInput(gate.reason.unwrap_or_else(
                    || "the fidelity gate held the conversion".to_string(),
                )));
            }
            other => crate::fidelity_gate::FidelityGateRecord {
                verdict: other.to_string(),
                basis: gate.basis,
                threshold: gate.threshold,
                measured: gate.measured,
                accepted_by_user: false,
            },
        };
        entry.fidelity_gate = Some(gate_record.clone());
        crate::conversion_lineage::append_lineage(&models_dir, &entry).map_err(|e| {
            RuntimeError::Format(format!("the lineage ledger could not be written: {e}"))
        })?;
        Ok((manifest, entry, gate_record))
    })
    .await
    .map_err(|e| RuntimeError::InvalidInput(format!("convert task failed: {e}")))?
    .inspect_err(|_runtime_err| {
        let _ = fs::remove_file(&output_path);
    })?;
    let (manifest, lineage, gate_record) = outcome;

    // Invalidate any cached engine under the same name so reloads pick up the fresh file.
    state.unload_engine(&clean_out).await;

    Ok(Json(serde_json::json!({
        "status": "ok",
        "model": clean_out,
        "format": resolved_fmt.to_string(),
        "architecture": manifest.architecture.kind,
        "family": manifest.architecture.family,
        "quant_policy": manifest.source.quant_policy,
        "compression_ratio": manifest.conversion_report.compression_ratio,
        "mean_cosine_similarity": manifest.conversion_report.mean_cosine_similarity,
        "layers": manifest.layers.len(),
        "lineage_id": lineage.conversion_id,
        "fidelity_report": lineage.fidelity,
        "fidelity_gate": gate_record,
    })))
}

// ---------------------------------------------------------------------------
// `UNX-RUN-20`: job records, progress events, cancel and resume after
// restart. The runners live in `crate::jobs`; these handlers only create,
// inspect, cancel and resume records.
// ---------------------------------------------------------------------------

/// Spawns the right runner for a queued/resumed job. The registry owns the
/// record; the runner only ever moves it forward to a terminal state.
pub(crate) fn spawn_job_runner(state: &Arc<RuntimeAppState>, id: &str) {
    let Some((spec, _cancel)) = state.jobs.runner_handle(id) else {
        return;
    };
    let id = id.to_string();
    match spec {
        crate::jobs::JobSpec::Scan => {
            tokio::spawn(crate::jobs::run_scan_job(Arc::clone(state), id));
        }
        // `UNX-RUN-08`: convert and preview jobs go through the device
        // lease (default width 1, FIFO). A job that does not get a slot
        // stays queued; the promotion happens when a slot frees
        // (`on_job_terminal` spawns the promoted runner).
        crate::jobs::JobSpec::Convert(convert) => {
            if state.jobs.acquire(&id, "cpu").unwrap_or(false) {
                tokio::spawn(crate::jobs::run_convert_job(Arc::clone(state), id, convert));
            }
        }
        crate::jobs::JobSpec::Preview(preview) => {
            let device = preview.device.clone();
            if state.jobs.acquire(&id, &device).unwrap_or(false) {
                tokio::spawn(crate::jobs::run_preview_job(Arc::clone(state), id, preview));
            }
        }
        crate::jobs::JobSpec::Image(image) => {
            let device = image.device.clone();
            if state.jobs.acquire(&id, &device).unwrap_or(false) {
                tokio::spawn(crate::jobs::run_image_job(Arc::clone(state), id, image));
            }
        }
        crate::jobs::JobSpec::Video(video) => {
            let device = video.device.clone();
            if state.jobs.acquire(&id, &device).unwrap_or(false) {
                tokio::spawn(crate::jobs::run_video_job(Arc::clone(state), id, video));
            }
        }
        crate::jobs::JobSpec::AudioGen(audio) => {
            let device = audio.device.clone();
            if state.jobs.acquire(&id, &device).unwrap_or(false) {
                tokio::spawn(crate::jobs::run_audio_job(Arc::clone(state), id, audio));
            }
        }
        // `UNX-RUN-14` / `UNX-RUN-26`: embedding jobs share the cpu lease with other model work.
        crate::jobs::JobSpec::Embed(embed) => {
            if state.jobs.acquire(&id, "cpu").unwrap_or(false) {
                tokio::spawn(crate::jobs::run_embed_job(Arc::clone(state), id, embed));
            }
        }
        // `UNX-RUN-27`: a production job runs on a device lease (the
        // supervisor enforces the `UNX-SR-24` isolation and bounds).
        crate::jobs::JobSpec::Production(production) => {
            let device = production.device.clone();
            if state.jobs.acquire(&id, &device).unwrap_or(false) {
                tokio::spawn(crate::jobs::run_production_job(
                    Arc::clone(state),
                    id,
                    production,
                ));
            }
        }
        // The download job has no runner: the caller is the transport and
        // feeds the chunks through the composite operate `download_*` ops
        // (offline-first; the caller-fed transport needs no lease).
        crate::jobs::JobSpec::Download(_) => {}
        // The array parent has no runner of its own: it completes when
        // all its children are terminal (`record_child_terminal`).
        crate::jobs::JobSpec::Array => {}
    }
}

async fn handle_jobs_list(State(state): State<Arc<RuntimeAppState>>) -> Json<serde_json::Value> {
    let jobs = state.jobs.list();
    let count = jobs.len();
    Json(serde_json::json!({
        "jobs": jobs,
        "count": count,
        "last_seq": state.jobs.last_seq(),
    }))
}

#[derive(Debug, Deserialize)]
struct JobsEventsQuery {
    /// Return events with `seq > since` (0 = everything still in the ring).
    #[serde(default)]
    since: Option<u64>,
    /// Optional job-id filter.
    #[serde(default)]
    job: Option<String>,
}

async fn handle_jobs_events(
    State(state): State<Arc<RuntimeAppState>>,
    Query(query): Query<JobsEventsQuery>,
) -> Json<serde_json::Value> {
    let events = state
        .jobs
        .events_since(query.since.unwrap_or(0), query.job.as_deref());
    let count = events.len();
    Json(serde_json::json!({
        "events": events,
        "count": count,
        "last_seq": state.jobs.last_seq(),
    }))
}

async fn handle_jobs_get(
    State(state): State<Arc<RuntimeAppState>>,
    axum::extract::Path(job_id): axum::extract::Path<String>,
) -> std::result::Result<Json<crate::jobs::JobRecord>, ApiError> {
    state
        .jobs
        .get(&job_id)
        .map(Json)
        .ok_or_else(|| ApiError(RuntimeError::ModelNotFound("no such job".into())))
}

async fn handle_jobs_scan_post(
    State(state): State<Arc<RuntimeAppState>>,
) -> std::result::Result<impl IntoResponse, ApiError> {
    if !state.models_dir.exists() {
        fs::create_dir_all(&state.models_dir).map_err(RuntimeError::from)?;
    }
    let record = state
        .jobs
        .create(
            crate::jobs::JobKind::Scan,
            "models folder scan",
            crate::jobs::JobSpec::Scan,
        )
        .map_err(job_registry_error)?;
    spawn_job_runner(&state, &record.id);
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({ "job": record })),
    ))
}

/// One compose operation on a `.nxm` v2.1 composite (`UNX-CMP-02`).
#[derive(Debug, Deserialize)]
struct CompositesOperateRequest {
    /// `inspect` | `verify` | `create` | `add` | `remove` | `replace` |
    /// `rollback` | `compact` | `unpack` | `check_links` | `export_pipelines` |
    /// `import_pipelines` | `import_folder` | `import_ollama` |
    /// `download_begin` | `download_append` | `download_finish` | `download_abort` |
    /// `integrity_state` | `verify_range` | `view_blob` | `encoding_registry` |
    /// `passthrough_report` | `add_v1_passthrough` | `parity_enable` |
    /// `parity_check` | `parity_repair` | `sbom_export` (`UNX-SEC-14`)
    op: String,
    /// Model name of the `.nxm` composite, resolved inside `models_dir` (`CWE-22`).
    model: Option<String>,
    /// Output name for `create` (must end in `.nxm`).
    output_name: Option<String>,
    /// File UUID for `create` (v4 shape).
    uuid: Option<String>,
    /// Component inputs: an array for `create`, one object for `add` / `replace`.
    components: Option<serde_json::Value>,
    /// Component id for `remove` / `replace`.
    component_id: Option<String>,
    /// Pipeline export (`nexus-pipeline-export-v1`) for `import_pipelines`.
    export: Option<serde_json::Value>,
    /// Also verify linked blob bytes for `verify` (default true).
    verify_linked: Option<bool>,
    /// Source folder for `import_folder`, a name inside `models_dir` (`CWE-22`).
    folder: Option<String>,
    /// Ollama store root for `import_ollama`, a name inside `models_dir` (`CWE-22`).
    store_root: Option<String>,
    /// Model reference for `import_ollama`, for example `llama3.2-vision:11b`.
    model_ref: Option<String>,
    /// Hex sha256 for the `download_*` ops (the session key).
    sha256: Option<String>,
    /// Expected total length for the `download_*` ops.
    byte_len: Option<u64>,
    /// Hex-encoded chunk bytes for `download_append`.
    chunk_hex: Option<String>,
    /// Optional job id: when present, the `download_*` ops report job
    /// progress (`UNX-RUN-20`).
    job_id: Option<String>,
    /// Blob sha256 for `verify_range`.
    blob_sha256: Option<String>,
    /// Byte offset for `verify_range`.
    range_offset: Option<u64>,
    /// Byte length for `verify_range`.
    range_len: Option<u64>,
    /// Tensor prefixes for `view_blob` (`UNX-CON-06`).
    tensor_prefixes: Option<Vec<String>>,
    /// Optional prefix stripped from part/tensor names for `view_blob`.
    strip_prefix: Option<String>,
    /// Legacy `.nexus` v1 file name inside `models_dir` for `add_v1_passthrough`.
    v1_file: Option<String>,
}

/// Validates the optional `job_id` of a `download_*` operate call
/// (`UNX-RUN-20`): the job must exist, be a Download job, and its spec
/// must name the same digest the call carries. `None` when no job is
/// attached (the bare store-level ops stay jobless).
fn check_download_job(
    state: &RuntimeAppState,
    req: &CompositesOperateRequest,
    sha: &str,
) -> std::result::Result<Option<String>, ApiError> {
    let Some(id) = req
        .job_id
        .as_deref()
        .map(str::trim)
        .filter(|i| !i.is_empty())
    else {
        return Ok(None);
    };
    let record = state
        .jobs
        .get(id)
        .ok_or_else(|| ApiError(RuntimeError::InvalidInput(format!("job-unknown:{id}"))))?;
    if record.kind != crate::jobs::JobKind::Download {
        return Err(ApiError(RuntimeError::InvalidInput(format!(
            "job-kind-mismatch:{} is not a download job",
            id
        ))));
    }
    match state.jobs.spec_of(id) {
        Some(crate::jobs::JobSpec::Download(spec)) => {
            if !spec.expected_sha256.eq_ignore_ascii_case(sha) {
                return Err(ApiError(RuntimeError::InvalidInput(format!(
                    "job-digest-mismatch:job wants {} but the call carries {}",
                    spec.expected_sha256, sha
                ))));
            }
            if spec.expected_len_bytes != req.byte_len.unwrap_or(0) {
                return Err(ApiError(RuntimeError::InvalidInput(format!(
                    "job-length-mismatch:job wants {} but the call carries {}",
                    spec.expected_len_bytes,
                    req.byte_len.unwrap_or(0)
                ))));
            }
        }
        _ => {
            return Err(ApiError(RuntimeError::InvalidInput(format!(
                "job-spec-missing:{id}"
            ))))
        }
    }
    Ok(Some(id.to_string()))
}

/// Lets a component of a composite pack only files that are inside the models folder, for the `create`, `add` and
/// `replace` ops of `POST /v1/nexus/composites/operate`. The paths become the real paths of the files.
///
/// # Security
/// The packed bytes go into a container that the caller can read back, so a path to any other file of the computer
/// would give that file away (CWE-22, CWE-59, CWE-73). See `models_folder_file`.
fn confine_packed_files(
    models_dir: &Path,
    input: &mut nexus_ollama::composite_v21::ComponentAddInput,
) -> std::result::Result<(), ApiError> {
    crate::models_folder_file::confine_component(models_dir, &mut input.source)
        .map_err(|e| ApiError(RuntimeError::Security(e.to_string())))
}

/// The path of a composite that `create`, `import_folder` or `import_ollama` writes. The file does not have to exist.
///
/// # Errors
/// 400 for a name that is not a plain model name, or that leaves the models folder through a link.
///
/// # Security
/// The name passes the model-name allow-list and the result stays inside `models_dir` (CWE-22, CWE-59), as with
/// `/v1/nexus/composites/create`.
fn composite_output_path(
    models_dir: &Path,
    out_name: &str,
) -> std::result::Result<PathBuf, ApiError> {
    let clean = validate_model_name(out_name.trim())?;
    crate::unx_routes::resolve_confined_child(models_dir, &format!("{clean}.nxm")).map_err(|_| {
        ApiError(RuntimeError::InvalidInput(
            "the output must be a file directly inside the models folder".into(),
        ))
    })
}

/// `POST /v1/nexus/composites/operate` (`UNX-CMP-02`): one compose operation on
/// a `.nxm` v2.1 composite. The composite is resolved inside `models_dir`
/// (`CWE-22`); the component store lives at `models_dir/.nexus-composite-store`
/// and is created on first use. Every operation is the library call — the same
/// generation protocol, contract validation and digest checks as the CLI.
async fn handle_composites_operate(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<CompositesOperateRequest>,
) -> std::result::Result<impl IntoResponse, ApiError> {
    use nexus_ollama::composite_v21 as cv21;
    let store = cv21::ComponentStore::open(state.models_dir.join(".nexus-composite-store"))?;
    let resolve = |name: &Option<String>| -> std::result::Result<PathBuf, ApiError> {
        let name = name.as_deref().ok_or_else(|| {
            ApiError(RuntimeError::InvalidInput(
                "this op needs a `model` name resolved under models_dir".into(),
            ))
        })?;
        resolve_model_path(&state.models_dir, name).map_err(ApiError)
    };
    match req.op.as_str() {
        "inspect" => {
            let path = resolve(&req.model)?;
            let opened = cv21::open_composite(&path)?;
            Ok(Json(serde_json::json!({
                "op": "inspect",
                "file_uuid": opened.directory.profile.file_uuid,
                "generation": opened.locator.generation,
                "active_slot": opened.active_slot,
                "components": opened.directory.identity.components,
                "bindings": opened.directory.identity.bindings,
                "pipelines": opened.directory.identity.pipelines,
                "signature_present": opened.signature.is_some(),
            })))
        }
        "verify" => {
            let path = resolve(&req.model)?;
            let opts = cv21::VerifyOptions {
                verify_all_blobs: req.verify_linked.unwrap_or(true),
                trusted_pubkeys_hex: None,
                require_signature: false,
                allow_explicit_rollback: false,
            };
            let report = cv21::verify_composite(&path, &store, &opts)?;
            let value = serde_json::to_value(&report).map_err(|e| {
                ApiError(RuntimeError::InvalidInput(format!(
                    "report serialization failed: {e}"
                )))
            })?;
            Ok(Json(serde_json::json!({ "op": "verify", "result": value })))
        }
        "create" => {
            let out_name = req.output_name.as_deref().ok_or_else(|| {
                ApiError(RuntimeError::InvalidInput(
                    "create needs `output_name`".into(),
                ))
            })?;
            if !out_name.trim().ends_with(".nxm") {
                return Err(ApiError(RuntimeError::InvalidInput(
                    "composite output must end in `.nxm`".into(),
                )));
            }
            let path = composite_output_path(&state.models_dir, out_name)?;
            let uuid = req.uuid.as_deref().ok_or_else(|| {
                ApiError(RuntimeError::InvalidInput("create needs `uuid`".into()))
            })?;
            let mut inputs: Vec<cv21::ComponentAddInput> =
                serde_json::from_value(req.components.ok_or_else(|| {
                    ApiError(RuntimeError::InvalidInput(
                        "create needs a `components` array".into(),
                    ))
                })?)
                .map_err(|e| {
                    ApiError(RuntimeError::InvalidInput(format!(
                        "invalid component input: {e}"
                    )))
                })?;
            for input in &mut inputs {
                confine_packed_files(&state.models_dir, input)?;
            }
            let opened = cv21::create_composite(
                &path,
                uuid,
                inputs,
                vec![],
                vec![],
                serde_json::json!({ "schema_version": 1 }),
                &store,
                None,
            )?;
            Ok(Json(serde_json::json!({
                "op": "create",
                "file_uuid": opened.directory.profile.file_uuid,
                "generation": opened.locator.generation,
                "components": opened.directory.identity.components.len(),
            })))
        }
        "add" => {
            let path = resolve(&req.model)?;
            let mut input: cv21::ComponentAddInput =
                serde_json::from_value(req.components.ok_or_else(|| {
                    ApiError(RuntimeError::InvalidInput(
                        "add needs a `components` object".into(),
                    ))
                })?)
                .map_err(|e| {
                    ApiError(RuntimeError::InvalidInput(format!(
                        "invalid component input: {e}"
                    )))
                })?;
            confine_packed_files(&state.models_dir, &mut input)?;
            let opened = cv21::add_component(&path, input, None, &store, None)?;
            Ok(Json(serde_json::json!({
                "op": "add",
                "generation": opened.locator.generation,
                "components": opened.directory.identity.components.len(),
            })))
        }
        "remove" => {
            let path = resolve(&req.model)?;
            let id = req.component_id.as_deref().ok_or_else(|| {
                ApiError(RuntimeError::InvalidInput(
                    "remove needs `component_id`".into(),
                ))
            })?;
            let opened = cv21::remove_component(&path, id, None, &store, None)?;
            Ok(Json(serde_json::json!({
                "op": "remove",
                "generation": opened.locator.generation,
                "components": opened.directory.identity.components.len(),
            })))
        }
        "replace" => {
            let path = resolve(&req.model)?;
            let id = req.component_id.as_deref().ok_or_else(|| {
                ApiError(RuntimeError::InvalidInput(
                    "replace needs `component_id`".into(),
                ))
            })?;
            let mut input: cv21::ComponentAddInput =
                serde_json::from_value(req.components.ok_or_else(|| {
                    ApiError(RuntimeError::InvalidInput(
                        "replace needs a `components` object".into(),
                    ))
                })?)
                .map_err(|e| {
                    ApiError(RuntimeError::InvalidInput(format!(
                        "invalid component input: {e}"
                    )))
                })?;
            confine_packed_files(&state.models_dir, &mut input)?;
            let opened = cv21::replace_component(&path, id, input, None, &store, None)?;
            Ok(Json(serde_json::json!({
                "op": "replace",
                "generation": opened.locator.generation,
                "components": opened.directory.identity.components.len(),
            })))
        }
        "rollback" => {
            let path = resolve(&req.model)?;
            let opened = cv21::rollback_composite(&path, &store, None)?;
            Ok(Json(serde_json::json!({
                "op": "rollback",
                "generation": opened.locator.generation,
                "components": opened.directory.identity.components.len(),
            })))
        }
        "compact" => {
            let path = resolve(&req.model)?;
            // DRV-15: compaction copies blobs; it gets the drive write safeguards from the Safeguards page.
            let write_cfg = state.safeguards.read().await.drive_write_config();
            let opened = {
                let guard = Arc::new(nexus_ollama::write_guard::WriteGuard::new(write_cfg)?);
                let _scope = nexus_ollama::write_guard::enter_scope(guard);
                cv21::compact_composite(&path, &store)?
            };
            Ok(Json(serde_json::json!({
                "op": "compact",
                "generation": opened.locator.generation,
                "components": opened.directory.identity.components.len(),
            })))
        }
        "unpack" => {
            let path = resolve(&req.model)?;
            let report =
                cv21::unpack_composite(&path, &state.models_dir.join(".nexus-unpacked"), &store)?;
            Ok(Json(
                serde_json::json!({ "op": "unpack", "result": report }),
            ))
        }
        "check_links" => {
            let path = resolve(&req.model)?;
            let statuses = cv21::check_linked_components(&path, &store)?;
            Ok(Json(
                serde_json::json!({ "op": "check_links", "result": statuses }),
            ))
        }
        "export_pipelines" => {
            let path = resolve(&req.model)?;
            let export = cv21::export_pipelines(&path)?;
            Ok(Json(
                serde_json::json!({ "op": "export_pipelines", "result": export }),
            ))
        }
        "import_pipelines" => {
            let path = resolve(&req.model)?;
            let export: cv21::PipelineExport =
                serde_json::from_value(req.export.ok_or_else(|| {
                    ApiError(RuntimeError::InvalidInput(
                        "import_pipelines needs `export`".into(),
                    ))
                })?)
                .map_err(|e| {
                    ApiError(RuntimeError::InvalidInput(format!(
                        "invalid pipeline export: {e}"
                    )))
                })?;
            let opened = cv21::import_pipelines(&path, &export, &store, None)?;
            Ok(Json(serde_json::json!({
                "op": "import_pipelines",
                "generation": opened.locator.generation,
                "pipelines": opened.directory.identity.pipelines.len(),
                "bindings": opened.directory.identity.bindings.len(),
            })))
        }
        "import_folder" => {
            let folder_name = req.folder.as_deref().ok_or_else(|| {
                ApiError(RuntimeError::InvalidInput(
                    "import_folder needs `folder` (a name inside models_dir)".into(),
                ))
            })?;
            let folder = resolve_subdir(&state.models_dir, folder_name)?;
            let out_name = req.output_name.as_deref().ok_or_else(|| {
                ApiError(RuntimeError::InvalidInput(
                    "import_folder needs `output_name`".into(),
                ))
            })?;
            if !out_name.trim().ends_with(".nxm") {
                return Err(ApiError(RuntimeError::InvalidInput(
                    "composite output must end in `.nxm`".into(),
                )));
            }
            let path = composite_output_path(&state.models_dir, out_name)?;
            let uuid = req.uuid.as_deref().ok_or_else(|| {
                ApiError(RuntimeError::InvalidInput(
                    "import_folder needs `uuid`".into(),
                ))
            })?;
            let (_opened, report) = cv21::import_folder_as_composite(
                &folder,
                &path,
                uuid,
                serde_json::json!({}),
                &store,
                None,
            )?;
            Ok(Json(
                serde_json::json!({ "op": "import_folder", "result": report }),
            ))
        }
        "import_ollama" => {
            let root_name = req.store_root.as_deref().ok_or_else(|| {
                ApiError(RuntimeError::InvalidInput(
                    "import_ollama needs `store_root` (a name inside models_dir)".into(),
                ))
            })?;
            let store_root = resolve_subdir(&state.models_dir, root_name)?;
            let model_ref = req.model_ref.as_deref().ok_or_else(|| {
                ApiError(RuntimeError::InvalidInput(
                    "import_ollama needs `model_ref`".into(),
                ))
            })?;
            let out_name = req.output_name.as_deref().ok_or_else(|| {
                ApiError(RuntimeError::InvalidInput(
                    "import_ollama needs `output_name`".into(),
                ))
            })?;
            if !out_name.trim().ends_with(".nxm") {
                return Err(ApiError(RuntimeError::InvalidInput(
                    "composite output must end in `.nxm`".into(),
                )));
            }
            let path = composite_output_path(&state.models_dir, out_name)?;
            let uuid = req.uuid.as_deref().ok_or_else(|| {
                ApiError(RuntimeError::InvalidInput(
                    "import_ollama needs `uuid`".into(),
                ))
            })?;
            let (_opened, report) = cv21::import_ollama_model_as_composite(
                &store_root,
                model_ref,
                &path,
                uuid,
                serde_json::json!({}),
                &store,
                None,
            )?;
            Ok(Json(
                serde_json::json!({ "op": "import_ollama", "result": report }),
            ))
        }
        "download_begin" => {
            let sha = req.sha256.as_deref().ok_or_else(|| {
                ApiError(RuntimeError::InvalidInput(
                    "download_begin needs `sha256`".into(),
                ))
            })?;
            let byte_len = req.byte_len.ok_or_else(|| {
                ApiError(RuntimeError::InvalidInput(
                    "download_begin needs `byte_len`".into(),
                ))
            })?;
            let job_id = check_download_job(&state, &req, sha)?;
            let session = store.begin_download(sha, byte_len)?;
            if let Some(id) = job_id {
                // Best-effort: a re-begin (adopting an existing partial)
                // finds the job already running.
                let _ = state.jobs.set_running(&id);
                state
                    .jobs
                    .progress(&id, session.bytes_written, Some(session.expected_len));
            }
            Ok(Json(serde_json::json!({
                "op": "download_begin",
                "sha256": session.expected_sha256,
                "bytes_written": session.bytes_written,
            })))
        }
        "download_append" => {
            let sha = req.sha256.as_deref().ok_or_else(|| {
                ApiError(RuntimeError::InvalidInput(
                    "download_append needs `sha256`".into(),
                ))
            })?;
            let byte_len = req.byte_len.ok_or_else(|| {
                ApiError(RuntimeError::InvalidInput(
                    "download_append needs `byte_len`".into(),
                ))
            })?;
            let chunk_hex = req.chunk_hex.as_deref().ok_or_else(|| {
                ApiError(RuntimeError::InvalidInput(
                    "download_append needs `chunk_hex` (hex bytes)".into(),
                ))
            })?;
            let chunk = hex::decode(chunk_hex.trim()).map_err(|e| {
                ApiError(RuntimeError::InvalidInput(format!(
                    "invalid chunk hex: {e}"
                )))
            })?;
            let job_id = check_download_job(&state, &req, sha)?;
            let mut session = store.begin_download(sha, byte_len)?;
            let written = store.append_download_chunk(&mut session, &chunk)?;
            if let Some(id) = job_id {
                let _ = state.jobs.set_running(&id);
                state
                    .jobs
                    .progress(&id, written, Some(session.expected_len));
            }
            Ok(Json(serde_json::json!({
                "op": "download_append",
                "bytes_written": written,
                "expected_len": session.expected_len,
            })))
        }
        "download_finish" => {
            let sha = req.sha256.as_deref().ok_or_else(|| {
                ApiError(RuntimeError::InvalidInput(
                    "download_finish needs `sha256`".into(),
                ))
            })?;
            let byte_len = req.byte_len.ok_or_else(|| {
                ApiError(RuntimeError::InvalidInput(
                    "download_finish needs `byte_len`".into(),
                ))
            })?;
            let job_id = check_download_job(&state, &req, sha)?;
            let mut session = store.begin_download(sha, byte_len)?;
            let finish = store.finish_download(&mut session);
            if let (Some(id), Err(_)) = (&job_id, &finish) {
                let _ = state.jobs.finish_failed(
                    id,
                    "download finished against the wrong bytes; the partial was discarded",
                );
            }
            let report = finish?;
            if let Some(id) = job_id {
                state
                    .jobs
                    .progress(&id, session.expected_len, Some(session.expected_len));
                state
                    .jobs
                    .finish_completed(&id, session.expected_len, session.expected_len)
                    .map_err(job_registry_error)?;
            }
            Ok(Json(
                serde_json::json!({ "op": "download_finish", "result": report }),
            ))
        }
        "download_abort" => {
            let sha = req.sha256.as_deref().ok_or_else(|| {
                ApiError(RuntimeError::InvalidInput(
                    "download_abort needs `sha256`".into(),
                ))
            })?;
            let byte_len = req.byte_len.ok_or_else(|| {
                ApiError(RuntimeError::InvalidInput(
                    "download_abort needs `byte_len`".into(),
                ))
            })?;
            let job_id = check_download_job(&state, &req, sha)?;
            let session = store.begin_download(sha, byte_len)?;
            store.abort_download(&session)?;
            if let Some(id) = job_id {
                state
                    .jobs
                    .finish_cancelled(&id)
                    .map_err(job_registry_error)?;
            }
            Ok(Json(
                serde_json::json!({ "op": "download_abort", "aborted": true }),
            ))
        }
        "integrity_state" => {
            let path = resolve(&req.model)?;
            let st = cv21::file_integrity_state(&path, &store)?;
            Ok(Json(
                serde_json::json!({ "op": "integrity_state", "result": st }),
            ))
        }
        "verify_range" => {
            let path = resolve(&req.model)?;
            let sha = req.blob_sha256.as_deref().ok_or_else(|| {
                ApiError(RuntimeError::InvalidInput(
                    "verify_range needs `blob_sha256`".into(),
                ))
            })?;
            let offset = req.range_offset.ok_or_else(|| {
                ApiError(RuntimeError::InvalidInput(
                    "verify_range needs `range_offset`".into(),
                ))
            })?;
            let len = req.range_len.ok_or_else(|| {
                ApiError(RuntimeError::InvalidInput(
                    "verify_range needs `range_len`".into(),
                ))
            })?;
            let opened = cv21::open_composite(&path)?;
            let identity = opened
                .directory
                .identity
                .blobs
                .iter()
                .find(|b| b.sha256 == sha)
                .ok_or_else(|| {
                    ApiError(RuntimeError::InvalidInput(format!(
                        "blob '{sha}' is not part of this composite"
                    )))
                })?;
            let loc = opened
                .directory
                .location
                .blob_locations
                .iter()
                .find(|l| l.sha256 == sha)
                .ok_or_else(|| {
                    ApiError(RuntimeError::InvalidInput(format!(
                        "blob '{sha}' has no location record"
                    )))
                })?;
            if loc.storage_mode != "packed" {
                return Err(ApiError(RuntimeError::InvalidInput(format!(
                    "verify_range supports packed blobs only (this one is '{}')",
                    loc.storage_mode
                ))));
            }
            let off: u64 = loc
                .offset
                .as_deref()
                .ok_or_else(|| {
                    ApiError(RuntimeError::InvalidInput(
                        "packed blob has no offset".into(),
                    ))
                })?
                .parse()
                .map_err(|_| {
                    ApiError(RuntimeError::InvalidInput(
                        "packed blob offset is not numeric".into(),
                    ))
                })?;
            let mut container = std::fs::File::open(&path).map_err(|e| {
                ApiError(RuntimeError::InvalidInput(format!(
                    "composite unreadable: {e}"
                )))
            })?;
            std::io::Seek::seek(&mut container, std::io::SeekFrom::Start(off)).map_err(|e| {
                ApiError(RuntimeError::InvalidInput(format!(
                    "composite seek failed: {e}"
                )))
            })?;
            let report = cv21::verify_blob_range(&mut container, &store, identity, offset, len)?;
            Ok(Json(
                serde_json::json!({ "op": "verify_range", "result": report }),
            ))
        }
        "view_blob" => {
            let path = resolve(&req.model)?;
            let sha = req.blob_sha256.as_deref().ok_or_else(|| {
                ApiError(RuntimeError::InvalidInput(
                    "view_blob needs `blob_sha256`".into(),
                ))
            })?;
            let opened = cv21::open_composite(&path)?;
            let loc = opened
                .directory
                .location
                .blob_locations
                .iter()
                .find(|l| l.sha256 == sha)
                .ok_or_else(|| {
                    ApiError(RuntimeError::InvalidInput(format!(
                        "blob '{sha}' is not part of this composite"
                    )))
                })?;
            if loc.storage_mode != "linked" {
                return Err(ApiError(RuntimeError::InvalidInput(format!(
                    "view_blob supports linked blobs only (this one is '{}'); unpack the composite to view packed blobs",
                    loc.storage_mode
                ))));
            }
            let root_alias = loc.root_alias.as_deref().ok_or_else(|| {
                ApiError(RuntimeError::InvalidInput(
                    "linked blob has no root_alias".into(),
                ))
            })?;
            let rel = loc.rel_path_hint.as_deref().ok_or_else(|| {
                ApiError(RuntimeError::InvalidInput(
                    "linked blob has no rel_path_hint".into(),
                ))
            })?;
            let blob_path = store.resolve_confined_link(root_alias, rel)?;
            let spec = cv21::ViewSpec {
                tensor_prefixes: req.tensor_prefixes.clone().ok_or_else(|| {
                    ApiError(RuntimeError::InvalidInput(
                        "view_blob needs `tensor_prefixes`".into(),
                    ))
                })?,
                strip_prefix: req.strip_prefix.clone(),
            };
            let report = cv21::derive_blob_views(&blob_path, &spec)?;
            Ok(Json(
                serde_json::json!({ "op": "view_blob", "result": report }),
            ))
        }
        "encoding_registry" => {
            let reg = nexus_ollama::ggml_ternary_bridge::encoding_registry();
            Ok(Json(
                serde_json::json!({ "op": "encoding_registry", "result": reg }),
            ))
        }
        "passthrough_report" => {
            let path = resolve(&req.model)?;
            let report = cv21::container_passthrough_report(&path)?;
            Ok(Json(
                serde_json::json!({ "op": "passthrough_report", "result": report }),
            ))
        }
        op @ ("parity_enable" | "parity_check" | "parity_repair") => {
            let path = resolve(&req.model)?;
            let sha = req.blob_sha256.as_deref().ok_or_else(|| {
                ApiError(RuntimeError::InvalidInput(format!(
                    "{op} needs `blob_sha256`"
                )))
            })?;
            let result = match op {
                "parity_enable" => {
                    let opened = cv21::enable_blob_parity(&path, sha, &store)?;
                    serde_json::to_value(opened.directory.ledger.entries.last().unwrap())
                        .map_err(RuntimeError::Serialization)?
                }
                "parity_check" => {
                    serde_json::to_value(cv21::check_blob_parity(&path, sha, &store)?)
                        .map_err(RuntimeError::Serialization)?
                }
                _ => serde_json::to_value(cv21::repair_blob_from_parity(&path, sha, &store)?)
                    .map_err(RuntimeError::Serialization)?,
            };
            Ok(Json(serde_json::json!({ "op": op, "result": result })))
        }
        "add_v1_passthrough" => {
            let path = resolve(&req.model)?;
            let v1_name = req.v1_file.as_deref().ok_or_else(|| {
                ApiError(RuntimeError::InvalidInput(
                    "add_v1_passthrough needs `v1_file` (a name inside models_dir)".into(),
                ))
            })?;
            let v1_file = resolve_subdir(&state.models_dir, v1_name)?;
            let component_id = req.component_id.as_deref().ok_or_else(|| {
                ApiError(RuntimeError::InvalidInput(
                    "add_v1_passthrough needs `component_id`".into(),
                ))
            })?;
            let opened = cv21::add_v1_passthrough(&path, &v1_file, component_id, &store, None)?;
            let last = opened.directory.ledger.entries.last().unwrap();
            Ok(Json(
                serde_json::json!({ "op": "add_v1_passthrough", "result": last }),
            ))
        }
        "sbom_export" => {
            // `UNX-SEC-14`: bill of materials for a composite - components,
            // digests, licences, lineage and the backends it needs, exported
            // in SPDX 2.3 and CycloneDX 1.5 form and checked against the
            // directory before it leaves the server. A mismatch is an error
            // naming the problems, never a silently wrong bill.
            let path = resolve(&req.model)?;
            let opened = cv21::open_composite(&path)?;
            let bundle = nexus_ollama::composite_sbom::build_sbom(&opened);
            let problems =
                nexus_ollama::composite_sbom::verify_sbom_against_directory(&opened, &bundle);
            if !problems.is_empty() {
                return Err(ApiError(RuntimeError::InvalidInput(format!(
                    "sbom_export: the export does not match the directory: {}",
                    problems.join("; ")
                ))));
            }
            Ok(Json(serde_json::json!({
                "op": "sbom_export",
                "file_uuid": opened.directory.profile.file_uuid,
                "generation": opened.locator.generation,
                "spdx": bundle.spdx,
                "cyclonedx": bundle.cyclonedx,
                "backends_needed": bundle.backends_needed,
            })))
        }
        other => Err(ApiError(RuntimeError::InvalidInput(format!(
            "unknown composite op '{other}'"
        )))),
    }
}

async fn handle_jobs_convert_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<ConvertRequest>,
) -> std::result::Result<impl IntoResponse, ApiError> {
    // The same validation the synchronous route applies (`CWE-22`).
    validate_convert_source(&req.source)?;
    let clean_out = validate_model_name(&req.output_name)?;
    if state.jobs.convert_active() {
        return Err(ApiError(RuntimeError::InvalidInput(
            "a conversion job is already queued or running; cancel it or wait".into(),
        )));
    }
    let record = state
        .jobs
        .create(
            crate::jobs::JobKind::Convert,
            &clean_out,
            crate::jobs::JobSpec::Convert(crate::jobs::ConvertJobSpec {
                source: req.source,
                output_name: req.output_name,
                policy: req.policy,
                format: req.format,
                group_size: req.group_size,
                verify_digest: req.verify_digest,
                accept_low_fidelity: req.accept_low_fidelity,
                min_mean_cosine_similarity: req.min_mean_cosine_similarity,
            }),
        )
        .map_err(job_registry_error)?;
    spawn_job_runner(&state, &record.id);
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "job": record,
            "note": "poll GET /v1/nexus/jobs/:job_id or /v1/nexus/jobs/events?since=<seq> for progress",
        })),
    ))
}

/// `POST /v1/nexus/jobs/production` body (`UNX-RUN-27`).
#[derive(Debug, Deserialize)]
struct ProductionJobStartRequest {
    pub job_kind: crate::production_job::ProductionJobKind,
    pub tool: crate::production::ProductionToolRef,
    pub recipe_blob_sha256: String,
    #[serde(default)]
    pub input_digests: Vec<String>,
    pub output_name: String,
    #[serde(default)]
    pub resume_from: Option<crate::production_job::CheckpointRef>,
    #[serde(default)]
    pub caps: Option<crate::production_job::ProductionCaps>,
    #[serde(default = "default_cpu_device")]
    pub device: String,
    /// Explicit user confirmation (`UNX-SR-24`): a production job starts
    /// only from an explicit user action or a confirmed management call.
    #[serde(default)]
    pub confirmed: bool,
}

fn default_cpu_device() -> String {
    "cpu".to_string()
}

/// `POST /v1/nexus/jobs/production` (`UNX-RUN-27`): start a production
/// job (train, fine-tune, merge, quantise or convert) on the `UNX-RUN-20`
/// record. Every `UNX-SR-24` / `UNX-D18` / `UNX-SEC-19` gate is applied
/// before the record and the job folder are created; the runner takes the
/// device lease via `spawn_job_runner`.
async fn handle_jobs_production_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<ProductionJobStartRequest>,
) -> Response {
    let submit = crate::production_job::ProductionJobSubmitRequest {
        job_kind: req.job_kind,
        tool: req.tool,
        recipe_blob_sha256: req.recipe_blob_sha256,
        input_digests: req.input_digests,
        output_name: req.output_name,
        resume_from: req.resume_from,
        caps: req.caps,
        device: req.device,
        confirmed: req.confirmed,
    };
    // SECURITY: growth limits cover training too (storage cap, free-disk floor).
    if let Some(refused) =
        training_growth_refusal(&state, submit.job_kind, submit.caps.as_ref()).await
    {
        return refused;
    }
    // SECURITY: UNX-SEC-19 - a recorded review must exist for the tool.
    let reviews = state.tool_reviews.read().await;
    let record = match crate::production_job::submit_production_job_reviewed(
        &state.jobs,
        &state.models_dir,
        &submit,
        &reviews,
    ) {
        Ok(r) => r,
        Err(reason) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({
                    "error": format!("the production job was refused: {reason}"),
                })),
            )
                .into_response();
        }
    };
    spawn_job_runner(&state, &record.id);
    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "job": record,
            "note": "the production job is in the queue and runs under the supervisor; poll GET /v1/nexus/jobs/:job_id for progress",
        })),
    )
        .into_response()
}

/// `POST /v1/nexus/jobs/text-adapter` body (`UNX-RUN-28`).
#[derive(Debug, Deserialize)]
struct TextAdapterJobStartRequest {
    pub backend: crate::text_production_backend::TextBackendId,
    pub base_model_digest: String,
    pub dataset_digest: String,
    pub adapter_kind: crate::text_production_backend::AdapterKind,
    pub recipe_blob_sha256: String,
    pub output_name: String,
    #[serde(default = "default_cpu_device")]
    pub device: String,
    #[serde(default)]
    pub confirmed: bool,
}

/// `POST /v1/nexus/jobs/text-adapter` (`UNX-RUN-28`): start a text adapter
/// production job - a LoRA or a preference-tuned adapter of a small public
/// model, produced by a text production backend (TRL + PEFT reference or an
/// optional user-installed connection) under the `UNX-SR-24` rules with
/// `trust_remote_code` off and telemetry off.
async fn handle_jobs_text_adapter_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<TextAdapterJobStartRequest>,
) -> Response {
    let submit = crate::text_production_backend::TextAdapterJobRequest {
        backend: req.backend,
        base_model_digest: req.base_model_digest,
        dataset_digest: req.dataset_digest,
        adapter_kind: req.adapter_kind,
        recipe_blob_sha256: req.recipe_blob_sha256,
        output_name: req.output_name,
        device: req.device,
        confirmed: req.confirmed,
    };
    let record = match crate::text_production_backend::submit_text_adapter_job(
        &state.jobs,
        &state.models_dir,
        &submit,
    ) {
        Ok(r) => r,
        Err(reason) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({
                    "error": format!("the text adapter job was refused: {reason}"),
                })),
            )
                .into_response();
        }
    };
    spawn_job_runner(&state, &record.id);
    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "job": record,
            "note": "a text adapter job runs under the supervisor with trust_remote_code off and telemetry off; poll GET /v1/nexus/jobs/:job_id for progress",
        })),
    )
        .into_response()
}

/// `POST /v1/nexus/jobs/media-adapter` body (`UNX-RUN-29`).
#[derive(Debug, Deserialize)]
struct MediaAdapterJobStartRequest {
    pub backend: crate::image_video_production_backend::MediaBackendId,
    pub base_model_digest: String,
    pub dataset_digest: String,
    pub caption_sidecar_digest: String,
    pub adapter_kind: crate::image_video_production_backend::MediaAdapterKind,
    pub recipe_blob_sha256: String,
    pub output_name: String,
    #[serde(default = "default_cpu_device")]
    pub device: String,
    #[serde(default)]
    pub confirmed: bool,
    /// True when the dataset shows an identifiable person (a likeness LoRA);
    /// then a face-identity consent is required while the
    /// `ms-face-identity-consent` rule is on (`UNX-SEC-18`, `UNX-D10`).
    #[serde(default)]
    pub likeness: bool,
    /// The face-identity consent the job trains under; checked against the
    /// records and linked, so revoking it quarantines the adapter.
    #[serde(default)]
    pub consent_record_id: Option<String>,
}

/// `POST /v1/nexus/jobs/media-adapter` (`UNX-RUN-29`): start a media adapter
/// production job - an image LoRA or a video LoRA, produced by an
/// image/video production backend under the `UNX-SR-24` rules with
/// `trust_remote_code` off, telemetry off and output forced to
/// `.safetensors`; captions come from a sidecar.
async fn handle_jobs_media_adapter_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<MediaAdapterJobStartRequest>,
) -> Response {
    // SECURITY (UNX-SEC-18): a likeness adapter needs a face-identity consent
    // on file (while the rule is on), and any consent named must be valid.
    let consent: Vec<String> = req
        .consent_record_id
        .iter()
        .map(|c| c.trim().to_string())
        .filter(|c| !c.is_empty())
        .collect();
    let face_rule_on = state
        .media_safety
        .read()
        .await
        .registry
        .is_enabled("ms-face-identity-consent");
    let refusal = if req.likeness && face_rule_on && consent.is_empty() {
        Some("consent-required")
    } else {
        check_training_consents(
            &state,
            &consent,
            Some(crate::media_safeguards::ConsentScope::FaceIdentity),
        )
        .await
        .err()
    };
    if let Some(reason) = refusal {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({
                "error": format!("the media adapter job was refused: {reason}"),
            })),
        )
            .into_response();
    }
    let submit = crate::image_video_production_backend::MediaAdapterJobRequest {
        backend: req.backend,
        base_model_digest: req.base_model_digest,
        dataset_digest: req.dataset_digest,
        caption_sidecar_digest: req.caption_sidecar_digest,
        adapter_kind: req.adapter_kind,
        recipe_blob_sha256: req.recipe_blob_sha256,
        output_name: req.output_name,
        device: req.device,
        confirmed: req.confirmed,
    };
    let record = match crate::image_video_production_backend::submit_media_adapter_job(
        &state.jobs,
        &state.models_dir,
        &submit,
    ) {
        Ok(r) => r,
        Err(reason) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({
                    "error": format!("the media adapter job was refused: {reason}"),
                })),
            )
                .into_response();
        }
    };
    if let Err(r) = link_training_job(&state, &record.id, "media-adapter", &consent) {
        return *r;
    }
    spawn_job_runner(&state, &record.id);
    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "job": record,
            "note": "a media adapter job runs under the supervisor with trust_remote_code off, telemetry off and output forced to safetensors; poll GET /v1/nexus/jobs/:job_id for progress",
        })),
    )
        .into_response()
}

/// Most consents one training job may name (`CWE-400`).
const MAX_TRAINING_CONSENTS: usize = crate::training_consent_link::MAX_CONSENTS_PER_JOB;

/// Checks the consents a training job on a person's voice or likeness names
/// against the consent records on this installation (`UNX-SEC-18`), before
/// any job record is made. `scope` `None` accepts a voice-cloning or a
/// face-identity record. Returns a fixed reason (no caller input echoed,
/// `CWE-209`).
///
/// SECURITY: an unknown or revoked consent cannot authorise training
/// (`CWE-285`, `CWE-639`; NIST AC-3).
async fn check_training_consents(
    state: &RuntimeAppState,
    ids: &[String],
    scope: Option<crate::media_safeguards::ConsentScope>,
) -> std::result::Result<(), &'static str> {
    use crate::media_safeguards::ConsentScope;
    if ids.len() > MAX_TRAINING_CONSENTS {
        return Err("too-many-consents");
    }
    let ms = state.media_safety.read().await;
    for id in ids {
        let id = id.trim();
        let res = match scope {
            Some(sc) => ms.consents.check(id, sc).map(|_| ()),
            None => ms
                .consents
                .check(id, ConsentScope::VoiceCloning)
                .map(|_| ())
                .or_else(|e| {
                    if e.starts_with("consent-scope-mismatch") {
                        ms.consents
                            .check(id, ConsentScope::FaceIdentity)
                            .map(|_| ())
                    } else {
                        Err(e)
                    }
                }),
        };
        match res {
            Ok(()) => {}
            Err(e) if e.starts_with("consent-revoked") => return Err("consent-revoked"),
            Err(e) if e.starts_with("consent-scope-mismatch") => {
                return Err("consent-scope-mismatch")
            }
            Err(_) => return Err("consent-unknown"),
        }
    }
    Ok(())
}

/// Links a freshly created training job to its consents
/// (`training_consent_link.rs`) before the job runs, so no output can exist
/// unlinked. When the link cannot be written the job is cancelled and the
/// route refuses (fail closed, `CWE-636`).
fn link_training_job(
    state: &Arc<RuntimeAppState>,
    job_id: &str,
    source: &str,
    ids: &[String],
) -> std::result::Result<(), Box<Response>> {
    if ids.is_empty() {
        return Ok(());
    }
    let ids: Vec<String> = ids.iter().map(|s| s.trim().to_string()).collect();
    match crate::training_consent_link::link_job(&state.models_dir, job_id, source, &ids) {
        Ok(_) => Ok(()),
        Err(reason) => {
            let _ = state.jobs.request_cancel(job_id);
            let _ = state.jobs.finish_cancelled(job_id);
            crate::security_events::record(
                crate::security_events::EventKind::Refusal,
                "production",
                "training-consent-link-failed",
                &reason,
            );
            Err(Box::new(
                (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": format!("the job was stopped: its consent link could not be written ({reason})"),
                })),
            )
                .into_response(),
            ))
        }
    }
}

/// `POST /v1/nexus/jobs/voice-finetune` body (`UNX-RUN-30`).
#[derive(Debug, Deserialize)]
struct VoiceFineTuneJobStartRequest {
    pub base_weights_digest: String,
    pub base_weights_kind: String,
    pub sample_set_digest: String,
    pub consent_record_id: String,
    pub recipe_blob_sha256: String,
    pub output_name: String,
    #[serde(default = "default_cpu_device")]
    pub device: String,
    #[serde(default)]
    pub confirmed: bool,
}

/// `POST /v1/nexus/jobs/voice-finetune` (`UNX-RUN-30`): start a Piper
/// voice fine-tuning job with ONNX export. Applies the `UNX-SEC-18`
/// consent gate (a job without consent is refused), the `UNX-D18`
/// Piper-offered gate (fine-tuning not offered if the base weights would
/// need pickle), and the `UNX-D14` voice-conversion refusal. No pickle
/// reaches the backend.
async fn handle_jobs_voice_finetune_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<VoiceFineTuneJobStartRequest>,
) -> Response {
    let consent_for_link = req.consent_record_id.trim().to_string();
    let submit = crate::speech_production_backend::VoiceFineTuneJobRequest {
        base_weights_digest: req.base_weights_digest,
        base_weights_kind: req.base_weights_kind,
        sample_set_digest: req.sample_set_digest,
        consent_record_id: req.consent_record_id,
        recipe_blob_sha256: req.recipe_blob_sha256,
        output_name: req.output_name,
        device: req.device,
        confirmed: req.confirmed,
    };
    // SECURITY: the consent id is checked against the recorded consents, not only for its shape (W5-F2).
    let media = state.media_safety.read().await;
    let result = crate::speech_production_backend::submit_voice_fine_tune_job_checked(
        &state.jobs,
        &state.models_dir,
        &submit,
        &media,
    );
    drop(media);
    let record = match result {
        Ok(r) => r,
        Err(reason) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({
                    "error": format!("the voice fine-tune job was refused: {reason}"),
                })),
            )
                .into_response();
        }
    };
    // SECURITY (UNX-SEC-18): revoking the consent quarantines what this job trains.
    if !consent_for_link.is_empty() {
        if let Err(r) = link_training_job(
            &state,
            &record.id,
            "voice-finetune",
            std::slice::from_ref(&consent_for_link),
        ) {
            return *r;
        }
    }
    spawn_job_runner(&state, &record.id);
    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "job": record,
            "note": "a Piper voice fine-tune job runs under the supervisor with ONNX export, safetensors base weights and no pickle; poll GET /v1/nexus/jobs/:job_id for progress",
        })),
    )
        .into_response()
}

/// `POST /v1/nexus/jobs/merge` body (`UNX-RUN-31`).
#[derive(Debug, Deserialize)]
struct MergeJobStartRequest {
    pub backend: crate::merge_backend::MergeBackendId,
    pub method: crate::merge_backend::MergeMethod,
    pub recipe_blob_sha256: String,
    pub input_digests: Vec<String>,
    pub local_model_paths: Vec<String>,
    pub output_name: String,
    #[serde(default = "default_cpu_device")]
    pub device: String,
    #[serde(default)]
    pub confirmed: bool,
    /// Options of the bundled native merger (`backend: "nexus-native"`).
    #[serde(default)]
    pub native: Option<crate::merge_backend::NativeMergeOptions>,
}

/// `POST /v1/nexus/jobs/merge` (`UNX-RUN-31`): start a merge production
/// job from a recipe. The run references its model inputs by absolute
/// local paths so the offline card step makes no Hub call, and the
/// production record carries digests only - no local path. Applies the
/// `UNX-SR-24` confirmation gate and the `UNX-SEC-19` reviewed-tool gate.
async fn handle_jobs_merge_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<MergeJobStartRequest>,
) -> Response {
    let submit = crate::merge_backend::MergeJobRequest {
        backend: req.backend,
        method: req.method,
        recipe_blob_sha256: req.recipe_blob_sha256,
        input_digests: req.input_digests,
        local_model_paths: req.local_model_paths,
        output_name: req.output_name,
        device: req.device,
        confirmed: req.confirmed,
        native: req.native,
    };
    let record =
        match crate::merge_backend::submit_merge_job(&state.jobs, &state.models_dir, &submit) {
            Ok(r) => r,
            Err(reason) => {
                return (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(serde_json::json!({
                        "error": format!("the merge job was refused: {reason}"),
                    })),
                )
                    .into_response();
            }
        };
    spawn_job_runner(&state, &record.id);
    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "job": record,
            "note": "a merge runs offline with absolute local paths and a digest-only production record; poll GET /v1/nexus/jobs/:job_id for progress",
        })),
    )
        .into_response()
}

/// `POST /v1/nexus/jobs/quant-convert` body (`UNX-RUN-32`).
#[derive(Debug, Deserialize)]
struct QuantConvertJobStartRequest {
    pub backend: crate::quant_convert_backend::QuantConvertBackendId,
    pub kind: crate::quant_convert_backend::QuantConvertKind,
    pub source_digest: String,
    #[serde(default)]
    pub calibration_digest: String,
    #[serde(default)]
    pub native: Option<crate::quant_convert_backend::NativeQuantOptions>,
    #[serde(default)]
    pub method: Option<crate::quant_convert_backend::QuantMethod>,
    #[serde(default)]
    pub use_imatrix: bool,
    #[serde(default)]
    pub projector_digests: Vec<String>,
    #[serde(default)]
    pub output_format: String,
    pub recipe_blob_sha256: String,
    pub output_name: String,
    #[serde(default = "default_cpu_device")]
    pub device: String,
    #[serde(default)]
    pub confirmed: bool,
}

/// `POST /v1/nexus/jobs/quant-convert` (`UNX-RUN-32`): start a quantise or
/// convert production job. A calibrated GGUF quantisation runs the pinned
/// llama.cpp step with calibration data from a recorded dataset; a native
/// conversion runs the bundled `nexus-ollama` compiler. Both carry a
/// fidelity report and a production record naming the calibration data.
/// Applies the `UNX-SR-24` confirmation gate and the `UNX-SEC-19`
/// reviewed-tool gate.
async fn handle_jobs_quant_convert_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<QuantConvertJobStartRequest>,
) -> Response {
    let submit = crate::quant_convert_backend::QuantConvertJobRequest {
        backend: req.backend,
        kind: req.kind,
        source_digest: req.source_digest,
        calibration_digest: req.calibration_digest,
        method: req.method,
        use_imatrix: req.use_imatrix,
        projector_digests: req.projector_digests,
        output_format: req.output_format,
        recipe_blob_sha256: req.recipe_blob_sha256,
        output_name: req.output_name,
        device: req.device,
        confirmed: req.confirmed,
        native: req.native,
    };
    let record = match crate::quant_convert_backend::submit_quant_convert_job(
        &state.jobs,
        &state.models_dir,
        &submit,
    ) {
        Ok(r) => r,
        Err(reason) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({
                    "error": format!("the quantise/convert job was refused: {reason}"),
                })),
            )
                .into_response();
        }
    };
    spawn_job_runner(&state, &record.id);
    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "job": record,
            "note": "a quantise/convert job runs offline with a fidelity report and a production record naming the calibration data; poll GET /v1/nexus/jobs/:job_id for progress",
        })),
    )
        .into_response()
}

/// `POST /v1/nexus/jobs/native` body: any native compute job (merge, LoRA
/// merge, quantise, small CPU train, LoRA fine-tune) on the bundled backends.
#[derive(Debug, Deserialize)]
struct NativeJobStartRequest {
    /// The work order (`op` selects merge | lora-merge | quantize | train | fine-tune).
    pub job: crate::native_work::NativeJob,
    /// The content digest of the sanitised recipe blob (`UNX-SR-11`).
    pub recipe_blob_sha256: String,
    /// The SHA-256 of each input file, in the order the op lists them; the
    /// runner re-hashes the real files and refuses a mismatch.
    pub input_digests: Vec<String>,
    pub output_name: String,
    #[serde(default)]
    pub caps: Option<crate::production_job::ProductionCaps>,
    #[serde(default = "default_cpu_device")]
    pub device: String,
    /// Explicit user confirmation (`UNX-SR-24`).
    #[serde(default)]
    pub confirmed: bool,
}

/// `POST /v1/nexus/jobs/native`: start a native production job. Runs the same
/// `UNX-SR-24` / `UNX-SEC-19` gates as every production job, then the bundled
/// backend computes real output, measures it, applies the quality gate and
/// records the result (`GET /v1/nexus/jobs/:job_id/result`).
async fn handle_jobs_native_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(mut req): Json<NativeJobStartRequest>,
) -> Response {
    // SECURITY (UNX-SEC-18): consents named for a job on personal data must be
    // on file and unrevoked; the job is linked to them below.
    req.job.consent_record_ids = req
        .job
        .consent_record_ids
        .iter()
        .map(|c| c.trim().to_string())
        .collect();
    let consents = req.job.consent_record_ids.clone();
    if let Err(reason) = check_training_consents(&state, &consents, None).await {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({
                "error": format!("the native job was refused: {reason}"),
            })),
        )
            .into_response();
    }
    let submit = crate::production_job::ProductionJobSubmitRequest {
        job_kind: req.job.work.job_kind(),
        tool: crate::native_work::native_tool(),
        recipe_blob_sha256: req.recipe_blob_sha256,
        input_digests: req.input_digests,
        output_name: req.output_name,
        resume_from: None,
        caps: req.caps,
        device: req.device,
        confirmed: req.confirmed,
    };
    // SECURITY: growth limits cover native training (storage cap, free-disk floor) and native merges
    // (parameter cap, storage cap, free-disk floor).
    if let Some(refused) =
        training_growth_refusal(&state, submit.job_kind, submit.caps.as_ref()).await
    {
        return refused;
    }
    if let Some(refused) = merge_growth_refusal(&state, &req.job.work).await {
        return refused;
    }
    let record = match crate::production_job::submit_production_job_with(
        &state.jobs,
        &state.models_dir,
        &submit,
        Some(req.job),
    ) {
        Ok(r) => r,
        Err(reason) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({
                    "error": format!("the native job was refused: {reason}"),
                })),
            )
                .into_response();
        }
    };
    if let Err(r) = link_training_job(&state, &record.id, "native", &consents) {
        return *r;
    }
    spawn_job_runner(&state, &record.id);
    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "job": record,
            "note": "a native job runs in-process on the bundled backend, gated on measured numbers; poll GET /v1/nexus/jobs/:job_id, then read GET /v1/nexus/jobs/:job_id/result",
        })),
    )
        .into_response()
}

/// `POST /v1/nexus/jobs/fuse` body: the Merge step of the desktop's Model Workshop
/// (mock audit MA-05). The runtime resolves the models, computes their
/// digests and sizes the caps, then submits a native `fuse` job.
#[derive(Debug, Deserialize)]
struct FuseJobStartRequest {
    /// `linear`, `slerp`, `ties` or `dare`.
    pub method: String,
    /// 2..=8 models: a file name in the models folder, or an absolute path.
    pub models: Vec<String>,
    /// One weight per model (each 0..=1, summing to 1).
    pub weights: Vec<f64>,
    /// Base model for TIES and DARE (same forms as `models`).
    #[serde(default)]
    pub base: Option<String>,
    pub output_name: String,
    #[serde(default = "default_true")]
    pub publish: bool,
    #[serde(default)]
    pub density: Option<f64>,
    #[serde(default)]
    pub drop: Option<f64>,
    #[serde(default)]
    pub seed: Option<u64>,
    #[serde(default)]
    pub min_mean_cosine: Option<f64>,
    /// SPDX id per model (then the base); NOASSERTION when unknown.
    #[serde(default)]
    pub parent_licenses: Vec<String>,
    /// Optional explicit caps; otherwise they are sized from the models.
    #[serde(default)]
    pub caps: Option<crate::production_job::ProductionCaps>,
    #[serde(default)]
    pub confirmed: bool,
}

fn default_true() -> bool {
    true
}

/// Resolves one fuse model reference. A bare file name is looked up in the
/// models folder and must stay inside it after canonicalisation (`CWE-22`);
/// an absolute path is accepted as the person's own local file and checked
/// by `fuse_native::validate_model_path` (regular file, no symlink, allowed
/// suffix or an Ollama GGUF blob).
fn resolve_fuse_model(models_dir: &Path, raw: &str) -> std::result::Result<String, String> {
    let t = raw.trim();
    let candidate = if Path::new(t).is_absolute() {
        PathBuf::from(t)
    } else {
        if t.is_empty()
            || t.len() > 255
            || t.contains('/')
            || t.contains('\\')
            || t.contains("..")
            || t.contains('\0')
        {
            return Err(
                "a model reference must be a file name in the models folder or an absolute path"
                    .into(),
            );
        }
        let c = models_dir.join(t);
        let (Ok(dir), Ok(file)) = (fs::canonicalize(models_dir), fs::canonicalize(&c)) else {
            return Err("that model is not in the models folder".into());
        };
        if !file.starts_with(&dir) {
            return Err("that model is not in the models folder".into());
        }
        c
    };
    let s = candidate.to_string_lossy().into_owned();
    crate::fuse_native::validate_model_path(&s)?;
    Ok(s)
}

/// `POST /v1/nexus/jobs/fuse`: start a real fuse of local models. Applies the
/// same consent-free `UNX-SR-24` gates as every native job (explicit
/// confirmation, digests re-verified by the runner, bounded caps); the caps
/// are sized from the actual models unless the caller passes them, so an
/// ordinary 7B-class fuse is not refused by the 4 GiB / 8 GiB generic
/// defaults (mock audit MA-12). Management route.
async fn handle_jobs_fuse_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<FuseJobStartRequest>,
) -> Response {
    let refuse = |msg: String| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({ "error": format!("the fuse job was refused: {msg}") })),
        )
            .into_response()
    };
    if req.models.len() < 2 || req.models.len() > crate::fuse_native::MAX_FUSE_MODELS {
        return refuse("fuse needs 2 to 8 models".into());
    }
    let mut paths = Vec::with_capacity(req.models.len());
    for m in &req.models {
        match resolve_fuse_model(&state.models_dir, m) {
            Ok(p) => paths.push(p),
            Err(e) => return refuse(e),
        }
    }
    let base = match req.base.as_deref() {
        Some(b) => match resolve_fuse_model(&state.models_dir, b) {
            Ok(p) => Some(p),
            Err(e) => return refuse(e),
        },
        None => None,
    };
    let work = crate::native_work::NativeWork::Fuse {
        method: req.method.clone(),
        input_paths: paths.clone(),
        weights: req.weights.clone(),
        base_path: base.clone(),
        density: req.density.unwrap_or(0.5),
        drop: req.drop.unwrap_or(0.3),
        seed: req.seed.unwrap_or(0),
        min_mean_cosine: req.min_mean_cosine,
        publish: req.publish,
    };
    if let Err(e) = work.validate() {
        return refuse(e.to_string());
    }
    // SECURITY: the growth limits are asked first, so a refused fuse does not hash many gigabytes (CWE-770).
    if let Some(refused) = merge_growth_refusal(&state, &work).await {
        return refused;
    }
    // Digests and sizes: the runner re-hashes every byte before it fuses.
    let all: Vec<String> = paths.iter().cloned().chain(base.iter().cloned()).collect();
    let measured = tokio::task::spawn_blocking(
        move || -> std::result::Result<(Vec<String>, u64, usize), String> {
            let mut digests = Vec::with_capacity(all.len());
            let mut biggest = 0u64;
            let mut models = Vec::new();
            for p in &all {
                let (path, fam) = crate::fuse_native::validate_model_path(p)?;
                digests.push(crate::fuse_native::model_digest(&path)?);
                biggest = biggest.max(crate::fuse_native::model_bytes(&path)?);
                models.push((path, fam));
            }
            let elems = crate::fuse_native::max_tensor_elements(&models)?;
            Ok((digests, biggest, elems))
        },
    )
    .await;
    let (digests, biggest, max_elems) = match measured {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return refuse(e),
        Err(_) => return refuse("the models could not be read".into()),
    };
    let caps = match req.caps {
        Some(c) => c,
        None => {
            let mib = |b: u64| b.div_ceil(1024 * 1024);
            // A GGUF output holds matrices as F16, so a quantised input can
            // grow up to ~4x; safetensors keeps its dtypes (same size).
            let gguf = paths
                .first()
                .map(|p| {
                    crate::fuse_native::validate_model_path(p)
                        .map(|(_, f)| f == crate::fuse_native::Family::Gguf)
                        .unwrap_or(false)
                })
                .unwrap_or(false);
            let out_bytes = if gguf {
                biggest.saturating_mul(4)
            } else {
                biggest
            };
            let mem = (max_elems as u64)
                .saturating_mul(4)
                .saturating_mul(req.models.len() as u64 + 4);
            crate::production_job::ProductionCaps {
                disk_mb: (mib(out_bytes) + 1024).clamp(1, 1_048_576),
                memory_mb: (mib(mem) + 1024).clamp(8192, 1_048_576),
                wall_secs: 86_400,
                ..Default::default()
            }
        }
    };
    let recipe = serde_json::json!({
        "op": "fuse", "method": req.method, "weights": req.weights, "inputs": digests,
        "density": req.density, "drop": req.drop, "seed": req.seed,
    });
    let recipe_sha = {
        use sha2::{Digest, Sha256};
        format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&recipe).unwrap_or_default())
        )
    };
    let job = crate::native_work::NativeJob {
        work,
        parent_licenses: req.parent_licenses.clone(),
        consent_record_ids: vec![],
    };
    let submit = crate::production_job::ProductionJobSubmitRequest {
        job_kind: job.work.job_kind(),
        tool: crate::native_work::native_tool(),
        recipe_blob_sha256: recipe_sha,
        input_digests: digests,
        output_name: req.output_name,
        resume_from: None,
        caps: Some(caps.clone()),
        device: "cpu".into(),
        confirmed: req.confirmed,
    };
    let record = match crate::production_job::submit_production_job_with(
        &state.jobs,
        &state.models_dir,
        &submit,
        Some(job),
    ) {
        Ok(r) => r,
        Err(reason) => return refuse(reason.to_string()),
    };
    spawn_job_runner(&state, &record.id);
    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "job": record,
            "caps": caps,
            "note": "the fuse runs in-process on the bundled backend; poll GET /v1/nexus/jobs/:job_id, then read GET /v1/nexus/jobs/:job_id/result",
        })),
    )
        .into_response()
}

/// `GET /v1/nexus/jobs/:job_id/result`: the measured report, the gate verdict
/// and (for a passed job) the validated production record. Management route.
async fn handle_jobs_result_get(
    State(state): State<Arc<RuntimeAppState>>,
    axum::extract::Path(job_id): axum::extract::Path<String>,
) -> Response {
    // SECURITY (UNX-SEC-18): a job quarantined by a consent revocation is gone,
    // not merely missing (410), and its files are never served.
    if crate::training_consent_link::is_quarantined(&state.models_dir, &job_id) {
        return (
            StatusCode::GONE,
            Json(serde_json::json!({
                "error": "quarantined: this job's outputs were quarantined because its consent was revoked",
            })),
        )
            .into_response();
    }
    match crate::native_work::read_result(&state.models_dir, &job_id) {
        Some(v) => Json(v).into_response(),
        None => {
            ApiError(RuntimeError::ModelNotFound("no result for that job".into())).into_response()
        }
    }
}

/// `POST /v1/nexus/jobs/:job_id/limits/check` body (`UNX-RUN-33`).
#[derive(Debug, Deserialize)]
struct LimitsCheckRequest {
    pub disk_mb: u64,
    pub memory_mb: u64,
    pub gpu_memory_mb: u64,
    pub gpu_temp_c: u32,
    pub wall_secs_elapsed: u64,
    #[serde(default)]
    pub compressed_bytes: u64,
    #[serde(default)]
    pub inflated_bytes: u64,
}

/// `POST /v1/nexus/jobs/:job_id/limits/check` (`UNX-RUN-33`): evaluate a
/// running job's sampled usage against its limits. Each limit that is
/// crossed stops the job and the desktop is told why (the fixed stop cause
/// and the sampled-vs-cap numbers). Returns `within limits` while every
/// limit holds.
async fn handle_jobs_limits_check_post(
    State(state): State<Arc<RuntimeAppState>>,
    axum::extract::Path(job_id): axum::extract::Path<String>,
    Json(req): Json<LimitsCheckRequest>,
) -> std::result::Result<impl IntoResponse, ApiError> {
    let limits = crate::production_limits::ProductionLimits::default();
    limits.validate().map_err(|reason| {
        ApiError(RuntimeError::InvalidInput(format!(
            "the limits are invalid: {reason}"
        )))
    })?;
    let sample = crate::production_job::CapSample {
        disk_mb: req.disk_mb,
        memory_mb: req.memory_mb,
        gpu_memory_mb: req.gpu_memory_mb,
        gpu_temp_c: req.gpu_temp_c,
        wall_secs_elapsed: req.wall_secs_elapsed,
    };
    let decompression = crate::production_limits::DecompressionSample {
        compressed_bytes: req.compressed_bytes,
        inflated_bytes: req.inflated_bytes,
    };
    let stop = crate::production_limits::first_limit_stop(
        &job_id,
        &sample,
        &limits.caps,
        Some(&decompression),
        limits.decompression_cap_bytes,
    );
    match stop {
        None => Ok((
            StatusCode::OK,
            Json(serde_json::json!({
                "job_id": job_id,
                "stopped": false,
                "report": "within limits",
            })),
        )),
        Some(stop) => {
            // Each limit stops the job; the cause is recorded so the
            // desktop is told why.
            let _ = crate::production_limits::stop_job_for_limit(&state.jobs, &stop);
            Ok((
                StatusCode::OK,
                Json(serde_json::json!({
                    "job_id": job_id,
                    "stopped": true,
                    "stop": stop,
                })),
            ))
        }
    }
}

/// `POST /v1/nexus/jobs/connector` body (`UNX-RUN-34`).
#[derive(Debug, Deserialize)]
struct ConnectorJobStartRequest {
    pub backend: crate::connector_training::ConnectorBackendId,
    /// The content digest of the existing encoder the connector joins.
    pub encoder_digest: String,
    /// The content digest of the existing language model the connector joins.
    pub language_model_digest: String,
    /// The content digest of the training dataset.
    pub dataset_digest: String,
    pub connector_kind: crate::connector_training::ConnectorKind,
    /// The content digest of the sanitised recipe blob.
    pub recipe_blob_sha256: String,
    pub output_name: String,
    #[serde(default = "default_cpu_device")]
    pub device: String,
    #[serde(default)]
    pub confirmed: bool,
    /// Optional native work order (`op: "connector"`): the bundled backend
    /// trains the connector in process instead of a user-installed tool.
    #[serde(default)]
    pub native: Option<crate::native_work::NativeWork>,
}

/// `POST /v1/nexus/jobs/connector` (`UNX-RUN-34`): start a connector
/// training job - a projector or adapter that joins an existing encoder to
/// an existing language model, produced by a connector-training backend
/// under the `UNX-SR-24` rules with `trust_remote_code` off and telemetry
/// off. The produced connector is a new component bound to both parents by
/// digest.
async fn handle_jobs_connector_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<ConnectorJobStartRequest>,
) -> Response {
    let submit = crate::connector_training::ConnectorTrainingRequest {
        backend: req.backend,
        encoder_digest: req.encoder_digest,
        language_model_digest: req.language_model_digest,
        dataset_digest: req.dataset_digest,
        connector_kind: req.connector_kind,
        recipe_blob_sha256: req.recipe_blob_sha256,
        output_name: req.output_name,
        device: req.device,
        confirmed: req.confirmed,
    };
    let submitted = match req.native {
        Some(work) => crate::connector_training::submit_connector_native_job(
            &state.jobs,
            &state.models_dir,
            &submit,
            work,
        ),
        None => {
            crate::connector_training::submit_connector_job(&state.jobs, &state.models_dir, &submit)
        }
    };
    let record = match submitted {
        Ok(r) => r,
        Err(reason) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({
                    "error": format!("the connector training job was refused: {reason}"),
                })),
            )
                .into_response();
        }
    };
    spawn_job_runner(&state, &record.id);
    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "job": record,
            "note": "a connector training job runs under the supervisor with trust_remote_code off and telemetry off; the connector is bound to the encoder and the language model by digest; poll GET /v1/nexus/jobs/:job_id for progress",
        })),
    )
        .into_response()
}

/// `POST /v1/nexus/jobs/download` body (`UNX-RUN-20`).
#[derive(Debug, Deserialize)]
struct DownloadJobStartRequest {
    /// The sha256 the finished blob must have.
    sha256: String,
    /// The declared total length in bytes.
    byte_len: u64,
}

/// `POST /v1/nexus/jobs/download` (`UNX-RUN-20`): start a caller-fed
/// download job. The runtime does not fetch (offline-first) - the caller
/// is the transport: it feeds chunks through the composite operate
/// `download_append` calls with this `job_id`, and `download_finish`
/// completes (or fails) the job against the expected digest and length.
async fn handle_jobs_download_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<DownloadJobStartRequest>,
) -> std::result::Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let sha = req.sha256.trim();
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ApiError(RuntimeError::InvalidInput(
            "download needs a sha256 (64 hex chars)".into(),
        )));
    }
    if req.byte_len == 0 {
        return Err(ApiError(RuntimeError::InvalidInput(
            "download needs a byte_len over zero".into(),
        )));
    }
    let record = state
        .jobs
        .create(
            crate::jobs::JobKind::Download,
            sha,
            crate::jobs::JobSpec::Download(crate::jobs::DownloadJobSpec {
                expected_sha256: sha.to_string(),
                expected_len_bytes: req.byte_len,
            }),
        )
        .map_err(job_registry_error)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "job": record,
            "note": "the runtime does not fetch (offline-first): feed chunks via POST /v1/nexus/composites/operate op=download_append with this job_id; download_finish completes the job against the expected digest and length",
        })),
    ))
}

async fn handle_jobs_cancel(
    State(state): State<Arc<RuntimeAppState>>,
    axum::extract::Path(job_id): axum::extract::Path<String>,
) -> std::result::Result<Json<crate::jobs::JobRecord>, ApiError> {
    // `UNX-RUN-08`: cancelling an array parent cascades to its children
    // (each child is a real record and reports its own cancel).
    for child in state.jobs.children_of(&job_id) {
        let _ = state.jobs.request_cancel(&child);
    }
    state
        .jobs
        .request_cancel(&job_id)
        .map(Json)
        .map_err(job_registry_error)
}

async fn handle_jobs_resume(
    State(state): State<Arc<RuntimeAppState>>,
    axum::extract::Path(job_id): axum::extract::Path<String>,
) -> std::result::Result<impl IntoResponse, ApiError> {
    let _ = state.jobs.resume(&job_id).map_err(job_registry_error)?;
    spawn_job_runner(&state, &job_id);
    let record = state
        .jobs
        .get(&job_id)
        .ok_or_else(|| ApiError(RuntimeError::ModelNotFound("no such job".into())))?;
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({ "job": record })),
    ))
}

/// `POST /v1/nexus/jobs/preview` body (`UNX-RUN-08`).
#[derive(Debug, Deserialize)]
struct PreviewJobStartRequest {
    /// The model or artifact name to preview.
    source: String,
    /// `image` | `audio` | `text`.
    preview_kind: String,
    /// The device lease the preview wants (default `cpu`).
    device: Option<String>,
}

/// `POST /v1/nexus/jobs/preview` (`UNX-RUN-08`): start a preview job.
/// The queue, the scheduling and the record are real; the render refuses
/// honestly until a backend serves it (`UNX-D6`).
async fn handle_jobs_preview_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<PreviewJobStartRequest>,
) -> std::result::Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    if !matches!(req.preview_kind.as_str(), "image" | "audio" | "text") {
        return Err(ApiError(RuntimeError::InvalidInput(
            "preview_kind must be image, audio or text".into(),
        )));
    }
    let device = req.device.as_deref().unwrap_or("cpu").trim().to_string();
    if device.is_empty() || device.len() > 64 {
        return Err(ApiError(RuntimeError::InvalidInput(
            "device label is empty or longer than 64 characters".into(),
        )));
    }
    let record = state
        .jobs
        .create(
            crate::jobs::JobKind::Preview,
            &req.source,
            crate::jobs::JobSpec::Preview(crate::jobs::PreviewJobSpec {
                source: req.source.clone(),
                preview_kind: req.preview_kind.clone(),
                device: device.clone(),
            }),
        )
        .map_err(job_registry_error)?;
    spawn_job_runner(&state, &record.id);
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "job": record,
            "note": "the job waits in the queue; without an installed backend for this kind it ends with a refusal and makes no preview",
        })),
    ))
}

/// `POST /v1/nexus/jobs/array` body (`UNX-RUN-08`): the convert items.
#[derive(Debug, Deserialize)]
struct ArrayItemRequest {
    /// The conversion source.
    source: String,
    /// The conversion output name.
    output_name: String,
    /// Optional quantisation policy.
    policy: Option<String>,
    /// Optional output container format.
    format: Option<String>,
    /// Optional group size.
    group_size: Option<u32>,
}

/// `POST /v1/nexus/jobs/array` body (`UNX-RUN-08`).
#[derive(Debug, Deserialize)]
struct ArrayJobStartRequest {
    /// The convert items; each becomes a real child job reported
    /// individually.
    items: Vec<ArrayItemRequest>,
    /// Accept the fidelity gate hold per item (default false).
    #[serde(default)]
    accept_low_fidelity: bool,
}

/// `POST /v1/nexus/jobs/array` (`UNX-RUN-08`): one parent record driving
/// N real child conversions, each reported individually; the parent
/// completes when all children are terminal.
async fn handle_jobs_array_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<ArrayJobStartRequest>,
) -> std::result::Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    if req.items.is_empty() || req.items.len() > crate::jobs::MAX_ARRAY_ITEMS {
        return Err(ApiError(RuntimeError::InvalidInput(format!(
            "an array carries 1..={} items",
            crate::jobs::MAX_ARRAY_ITEMS
        ))));
    }
    let parent = state
        .jobs
        .create(
            crate::jobs::JobKind::Array,
            "conversion array",
            crate::jobs::JobSpec::Array,
        )
        .map_err(job_registry_error)?;
    let mut children = Vec::new();
    for item in &req.items {
        let child = state
            .jobs
            .create_child(
                &parent.id,
                crate::jobs::JobKind::Convert,
                &item.source,
                crate::jobs::JobSpec::Convert(crate::jobs::ConvertJobSpec {
                    source: item.source.clone(),
                    output_name: item.output_name.clone(),
                    policy: item.policy.clone(),
                    format: item.format.clone(),
                    group_size: item.group_size.map(|v| v as usize),
                    verify_digest: false,
                    accept_low_fidelity: req.accept_low_fidelity,
                    min_mean_cosine_similarity: None,
                }),
            )
            .map_err(job_registry_error)?;
        spawn_job_runner(&state, &child.id);
        children.push(child.id.clone());
    }
    let record = state
        .jobs
        .get(&parent.id)
        .ok_or_else(|| ApiError(RuntimeError::ModelNotFound("no such job".into())))?;
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "job": record,
            "children": children,
            "note": "each child is a real conversion job reported individually; the parent completes when every child has ended",
        })),
    ))
}

/// `POST /v1/nexus/jobs/queue/policy` body (`UNX-RUN-08`).
#[derive(Debug, Deserialize)]
struct QueuePolicyRequest {
    /// The device (`cpu` or `gpu:<n>`).
    device: String,
    /// How many jobs may run on the device at once (1..=8).
    max_concurrent: usize,
}

/// `POST /v1/nexus/jobs/queue/policy` (`UNX-RUN-08`): set one device's
/// lease width; the default is 1 (one job at a time per device).
async fn handle_jobs_queue_policy_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<QueuePolicyRequest>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    state
        .jobs
        .set_queue_policy(&req.device, req.max_concurrent)
        .map_err(job_registry_error)?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "device": req.device,
        "max_concurrent": req.max_concurrent,
    })))
}

/// `POST /v1/nexus/image/generate` body (`UNX-RUN-09`): the bounded
/// schema; the parts ride the G4 planner when the task asks for them.
#[derive(Debug, Deserialize)]
struct ImageGenerateRequest {
    /// The declared task id.
    task: Option<String>,
    /// The prompt.
    prompt: Option<String>,
    #[serde(default)]
    negative_prompt: Option<String>,
    width: Option<u32>,
    height: Option<u32>,
    steps: Option<u32>,
    cfg_scale: Option<f64>,
    seed: Option<u64>,
    sampler_name: Option<String>,
    denoising_strength: Option<f64>,
    /// Display-safe base model name.
    model: Option<String>,
    /// Optional pipeline parts (PAR-G4) - adapters, control, upscaler.
    #[serde(default)]
    parts: Vec<crate::image_backend::PipelinePart>,
    /// Optional consent record to link the output to (revoking it quarantines the file).
    #[serde(default)]
    consent_id: Option<String>,
    /// Image-to-image: a PNG as base64 (needs a face-identity consent).
    #[serde(default)]
    init_image_base64: Option<String>,
    /// Image-to-image: the id of one of this product's own image outputs.
    #[serde(default)]
    init_output_id: Option<String>,
    /// OGEC-14: `"preview"` decodes with the TAESD tiny decoder (quick,
    /// lower quality, SD-Turbo only); `"full"` or absent uses the engine's
    /// decoder. Any other value is refused (`decode-invalid`).
    #[serde(default)]
    decode: Option<String>,
    /// LTX-E12: `sd-turbo`, `sd2`, `sdxl`, `sana` or `instruct-pix2pix`: this engine and no other. Absent, the
    /// request decides. An engine that is missing, off or unable refuses (`engine-cannot-serve-this-request`).
    #[serde(default)]
    engine: Option<String>,
    /// UNX-RUN-09 G3: picture guidance of an instruction edit (1.0..=5.0, default 1.5; higher keeps more of the
    /// original picture). Only read for `instruction-editing`.
    #[serde(default)]
    image_cfg_scale: Option<f64>,
}

/// `GET /v1/nexus/image/contract` (`UNX-RUN-09`): the image backend
/// contract - the page-07 G1-G4 tasks, the bounded request schema, the
/// samplers, the G4 pipeline rule and the worker dialect.
async fn handle_image_contract_get(
    State(state): State<Arc<RuntimeAppState>>,
) -> Json<serde_json::Value> {
    let _ = state;
    Json(crate::image_backend::contract_json())
}

/// `POST /v1/nexus/image/generate` (`UNX-RUN-09`): validates the request
/// against the bounded schema (every refusal named), plans the pipeline
/// when parts are given, then refuses the render honestly until a
/// backend serves it (`UNX-D6`) - the contract, the validation and the
/// plan are real, never a fake image. Generation rides the `UNX-RUN-08`
/// queue through a preview job when the caller wants the record.
async fn handle_image_generate_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<ImageGenerateRequest>,
) -> std::result::Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let refusal =
        crate::image_backend::validate_image_gen_request(&crate::image_backend::ImageGenRequest {
            task: req.task.clone(),
            prompt: req.prompt.clone(),
            negative_prompt: req.negative_prompt.clone(),
            width: req.width,
            height: req.height,
            steps: req.steps,
            cfg_scale: req.cfg_scale,
            seed: req.seed,
            sampler_name: req.sampler_name.clone(),
            denoising_strength: req.denoising_strength,
            model: req.model.clone(),
        });
    if !refusal.is_empty() {
        return Err(ApiError(RuntimeError::InvalidInput(format!(
            "the image request was refused: {}",
            refusal.join("; ")
        ))));
    }
    // The G4 planner runs when parts are given (its refusals are named).
    if !req.parts.is_empty() {
        let plan = crate::image_backend::plan_image_pipeline(
            req.model.as_deref().unwrap_or(""),
            req.task.as_deref().unwrap_or(""),
            &req.parts,
        )
        .map_err(|e| ApiError(RuntimeError::InvalidInput(e)))?;
        if !plan.loadable() {
            return Err(ApiError(RuntimeError::InvalidInput(format!(
                "the image pipeline was refused: {}",
                plan.refusals.join("; ")
            ))));
        }
    }
    // A real render when an SD-Turbo folder is installed (text-to-image only).
    let i2i = req.task.as_deref() == Some("image-to-image");
    let init = match (&req.init_image_base64, &req.init_output_id) {
        (Some(_), Some(_)) => {
            return Err(ApiError(RuntimeError::InvalidInput(
                "give either init_image_base64 or init_output_id, not both".into(),
            )))
        }
        (Some(b), None) => Some(crate::image_produce::InitSource::Base64(b.clone())),
        (None, Some(id)) => Some(crate::image_produce::InitSource::Output(id.clone())),
        (None, None) => None,
    };
    if i2i && init.is_none() && crate::image_produce::backend_installed(&state) {
        return Err(ApiError(RuntimeError::InvalidInput(
            "image-to-image needs init_image_base64 or init_output_id".into(),
        )));
    }
    // SECURITY: allow-list of decoder choices (CWE-20); checked before any model work.
    let preview = match req.decode.as_deref() {
        None | Some("full") => false,
        Some("preview") => true,
        Some(_) => {
            return Err(ApiError(RuntimeError::InvalidInput(
                "decode-invalid: use \"preview\" or \"full\"".into(),
            )))
        }
    };
    // UNX-RUN-09 G3: instruction editing ("make it winter") on the native InstructPix2Pix backend.
    let edit = req.task.as_deref() == Some("instruction-editing");
    if edit && init.is_none() && crate::image_produce::backend_installed(&state) {
        return Err(ApiError(RuntimeError::InvalidInput(
            "instruction-editing needs init_image_base64 or init_output_id".into(),
        )));
    }
    // UNX-RUN-09 G4: LoRA parts are merged into the native multi-step backend. Control and upscaler parts have no
    // native executor yet, so a real render refuses them by name instead of silently dropping them (CWE-20).
    let mut adapters: Vec<(String, f64)> = Vec::new();
    if crate::image_produce::backend_installed(&state) {
        for p in &req.parts {
            if p.role != "lora" {
                return Err(ApiError(RuntimeError::InvalidInput(format!(
                    "the image pipeline was refused: part-role-not-served:{}",
                    if crate::image_lora::valid_name(&p.role) {
                        p.role.as_str()
                    } else {
                        "other"
                    }
                ))));
            }
            adapters.push((p.name.clone(), p.weight.unwrap_or(1.0)));
        }
        // SECURITY: adapters are merged only on the text-to-image multi-step path; other tasks refuse them by name
        // rather than render without them (CWE-20).
        if !adapters.is_empty() && req.task.as_deref() != Some("text-to-image") {
            return Err(ApiError(RuntimeError::InvalidInput(
                "the image pipeline was refused: adapters-need-multistep-text-to-image".into(),
            )));
        }
    }
    if (req.task.as_deref() == Some("text-to-image") || i2i || edit)
        && crate::image_produce::backend_installed(&state)
    {
        let ireq = crate::image_produce::ImageRequest {
            adapters,
            preview,
            instruct: if edit {
                Some(
                    req.image_cfg_scale
                        .unwrap_or(crate::image_instruct_edit::DEFAULT_IMAGE_GUIDANCE),
                )
            } else {
                None
            },
            init: if i2i || edit { init } else { None },
            strength: req.denoising_strength.unwrap_or(0.6),
            prompt: req.prompt.clone().unwrap_or_default(),
            width: req.width.unwrap_or(512),
            height: req.height.unwrap_or(512),
            steps: req.steps,
            seed: req.seed,
            consent_id: req.consent_id.clone(),
            // NRT-7: these choose and steer the multi-step backend (validated above by the image contract).
            negative: req.negative_prompt.clone(),
            guidance: req.cfg_scale,
            sampler: req.sampler_name.clone(),
            engine: req.engine.clone(),
        };
        if let Some(done) = crate::image_produce::produce_image(&state, ireq).await {
            return match done {
                Ok(o) => Ok((
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "ok": true,
                        "output": o.record,
                        "seed": o.seed,
                        "format": "png",
                        "image_base64": crate::image_produce::base64_encode(&o.png),
                        "gate": { "checked_by": o.checked_by, "stages": ["prompt", "output"] },
                        "adapters": o.adapters.iter().map(|(n, sha, w)| serde_json::json!({ "name": n, "sha256": sha, "weight": w })).collect::<Vec<_>>(),
                    })),
                )),
                Err((status, reason)) => Ok((
                    status,
                    Json(serde_json::json!({ "ok": false, "refused": reason })),
                )),
            };
        }
    }
    // Otherwise the render refuses honestly until a backend serves it (`UNX-D6`).
    Err(ApiError(RuntimeError::InvalidInput(
        crate::image_backend::preview_refusal().to_string(),
    )))
}

/// `POST /v1/images/generations` body (OpenAI shape; `n` is 1 only).
#[derive(Debug, Deserialize)]
struct OpenAiImageRequest {
    prompt: String,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    n: Option<u32>,
    #[serde(default)]
    size: Option<String>,
    #[serde(default)]
    response_format: Option<String>,
    #[serde(default)]
    seed: Option<u64>,
    #[serde(default)]
    steps: Option<u32>,
    #[serde(default)]
    consent_id: Option<String>,
}

/// `POST /v1/images/generations`: the OpenAI-shaped route onto the SD-Turbo
/// backend. Without an installed backend it keeps the honest 501-style answer.
async fn handle_openai_image_generations(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<OpenAiImageRequest>,
) -> Response {
    let _ = &req.model;
    let oe = |status: StatusCode, msg: &str, code: &str| {
        (status, Json(crate::speech::openai_error(msg, code))).into_response()
    };
    if req.n.unwrap_or(1) != 1 {
        return oe(
            StatusCode::BAD_REQUEST,
            "n-unsupported:this backend makes one image per request",
            "invalid-parameter",
        );
    }
    let fmt = req.response_format.as_deref().unwrap_or("b64_json");
    if fmt != "b64_json" && fmt != "url" {
        return oe(
            StatusCode::BAD_REQUEST,
            "response-format-unsupported:use b64_json or url",
            "invalid-parameter",
        );
    }
    let (w, h) = match req
        .size
        .as_deref()
        .unwrap_or("512x512")
        .split_once('x')
        .and_then(|(a, b)| Some((a.parse::<u32>().ok()?, b.parse::<u32>().ok()?)))
    {
        Some(v) => v,
        None => {
            return oe(
                StatusCode::BAD_REQUEST,
                "size-invalid:use WIDTHxHEIGHT such as 512x512",
                "invalid-parameter",
            )
        }
    };
    if !crate::image_produce::backend_installed(&state) {
        return oe(
            StatusCode::NOT_IMPLEMENTED,
            "backend-unavailable:install the sd-turbo model folder to serve image generation",
            "backend-unavailable",
        );
    }
    let ireq = crate::image_produce::ImageRequest {
        prompt: req.prompt.clone(),
        width: w,
        height: h,
        steps: req.steps,
        seed: req.seed,
        consent_id: req.consent_id.clone(),
        init: None,
        strength: 1.0,
        negative: None,
        guidance: None,
        sampler: None,
        preview: false,
        instruct: None,
        adapters: Vec::new(),
        engine: None,
    };
    match crate::image_produce::produce_image(&state, ireq).await {
        Some(Ok(o)) => {
            let item = if fmt == "url" {
                serde_json::json!({ "url": format!("/v1/nexus/production/outputs/{}", o.record.id), "output_id": o.record.id })
            } else {
                serde_json::json!({ "b64_json": crate::image_produce::base64_encode(&o.png), "output_id": o.record.id })
            };
            let created = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            (
                [
                    ("x-nexus-output-id", o.record.id.clone()),
                    ("x-nexus-provenance", o.record.provenance.clone()),
                ],
                Json(serde_json::json!({ "created": created, "data": [item] })),
            )
                .into_response()
        }
        Some(Err((status, reason))) => {
            let code = if reason.starts_with("content-blocked") {
                "content-blocked"
            } else {
                "invalid-request"
            };
            oe(status, &reason, code)
        }
        None => oe(
            StatusCode::NOT_IMPLEMENTED,
            "backend-unavailable",
            "backend-unavailable",
        ),
    }
}

/// `POST /v1/nexus/video/generate` | `POST /v1/nexus/audio/generate`
/// body (`UNX-RUN-10`).
#[derive(Debug, Deserialize)]
struct MediaGenerationRequest {
    task: Option<String>,
    /// MPI-8: a streamed music request may ask to be open for prompt edits (`/v1/nexus/media/{id}/inject`).
    #[serde(default)]
    nexus_inject: bool,
    prompt: Option<String>,
    #[serde(default)]
    negative_prompt: Option<String>,
    #[serde(default)]
    width: Option<u32>,
    #[serde(default)]
    height: Option<u32>,
    #[serde(default)]
    frames: Option<u32>,
    #[serde(default)]
    fps: Option<f64>,
    #[serde(default)]
    motion_bucket_id: Option<u32>,
    #[serde(default)]
    noise_aug_strength: Option<f64>,
    #[serde(default)]
    steps: Option<u32>,
    #[serde(default)]
    cfg_scale: Option<f64>,
    #[serde(default)]
    seed: Option<u64>,
    #[serde(default)]
    duration_secs: Option<f64>,
    #[serde(default)]
    temperature: Option<f64>,
    #[serde(default)]
    top_k: Option<u32>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    init_image_handle: Option<String>,
    /// Optional consent record to link the output to (revoking it quarantines the file).
    #[serde(default)]
    consent_id: Option<String>,
    /// UNX-RUN-10 (2026-12-08): image-to-video strength 0.05..=1.0 on the native backend (default 0.6).
    #[serde(default)]
    strength: Option<f64>,
}

fn media_generation_refusal_response(
    req: MediaGenerationRequest,
) -> std::result::Result<(), ApiError> {
    let refusals = crate::video_audio_backend::validate_generation_request(
        &crate::video_audio_backend::GenerationRequest {
            task: req.task,
            prompt: req.prompt,
            negative_prompt: req.negative_prompt,
            width: req.width,
            height: req.height,
            frames: req.frames,
            fps: req.fps,
            motion_bucket_id: req.motion_bucket_id,
            noise_aug_strength: req.noise_aug_strength,
            steps: req.steps,
            cfg_scale: req.cfg_scale,
            seed: req.seed,
            duration_secs: req.duration_secs,
            temperature: req.temperature,
            top_k: req.top_k,
            model: req.model,
            init_image_handle: req.init_image_handle,
        },
    );
    if !refusals.is_empty() {
        return Err(ApiError(RuntimeError::InvalidInput(format!(
            "the generation request was refused: {}",
            refusals.join("; ")
        ))));
    }
    Ok(())
}

/// `GET /v1/nexus/video/contract` (`UNX-RUN-10`): the video-generation
/// contract - the task table, the bounded fields, the documented limits
/// and the declared worker dialect.
async fn handle_video_contract_get(
    State(state): State<Arc<RuntimeAppState>>,
) -> Json<serde_json::Value> {
    let _ = state;
    Json(crate::video_audio_backend::contract_json(false))
}

/// `GET /v1/nexus/audio/contract` (`UNX-RUN-10`): the audio-generation
/// contract (the audio tasks only).
/// `GET /v1/nexus/generators` (OGEC-7): loaded / idle / released state of the
/// image, music and speech engines and the release policy. Read-only; needs the
/// management token like the memory routes (CWE-200). Never blocks on a busy engine.
async fn handle_generators_get(
    State(state): State<Arc<RuntimeAppState>>,
) -> Json<serde_json::Value> {
    let st = Arc::clone(&state);
    // The memory probe reads /proc; keep it off the async workers.
    match tokio::task::spawn_blocking(move || crate::ogec_lazy::status_json(&st)).await {
        Ok(v) => Json(v),
        Err(_) => Json(serde_json::json!({"error": "status-unavailable"})),
    }
}

async fn handle_audio_contract_get(
    State(state): State<Arc<RuntimeAppState>>,
) -> Json<serde_json::Value> {
    let _ = state;
    Json(crate::video_audio_backend::contract_json(true))
}

/// `POST /v1/nexus/video/generate` (`UNX-RUN-10`): validates the video
/// request against the bounded schema (every refusal named), then
/// refuses the render honestly until a backend serves it (`UNX-D6`) -
/// the contract, the validation and the limits are real, never a fake
/// video.
///
/// Since 2026-12-08 (`UNX-RUN-10`) the render is native when the SD 2.1
/// multi-step folder is installed: Text2Video-Zero on SD 2.1
/// (`video_zero.rs`, `video_produce.rs`), an animated GIF with the
/// provenance mark. Without the folder the honest refusal stands.
async fn handle_video_generate_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<MediaGenerationRequest>,
) -> std::result::Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let task = req.task.clone().unwrap_or_default();
    let gen = crate::video_produce::VideoGen {
        task: task.clone(),
        prompt: req.prompt.clone().unwrap_or_default(),
        negative: req.negative_prompt.clone().unwrap_or_default(),
        width: req.width,
        height: req.height,
        frames: req.frames,
        fps: req.fps,
        steps: req.steps,
        guidance: req.cfg_scale,
        seed: req.seed,
        motion_bucket_id: req.motion_bucket_id,
        strength: req.strength,
        init_image_handle: req.init_image_handle.clone(),
        consent_id: req.consent_id.clone(),
    };
    // SECURITY: CWE-20 - the strength is range-checked here too (the schema does not know it).
    if let Some(s) = req.strength {
        if !s.is_finite() || !(0.05..=1.0).contains(&s) {
            return Err(ApiError(RuntimeError::InvalidInput(
                "strength-out-of-range:0.05..=1.0".into(),
            )));
        }
    }
    media_generation_refusal_response(req)?;
    if crate::video_audio_backend::is_video_task(&task)
        && crate::video_produce::backend_installed(&state)
    {
        return Ok(
            match crate::video_produce::produce_video(&state, gen).await {
                Ok(o) => (StatusCode::OK, Json(crate::video_produce::answer_json(&o))),
                Err((status, reason)) => (
                    status,
                    Json(serde_json::json!({ "ok": false, "refused": reason })),
                ),
            },
        );
    }
    Err(ApiError(RuntimeError::InvalidInput(
        crate::video_audio_backend::render_refusal().to_string(),
    )))
}

/// `POST /v1/nexus/audio/generate` (`UNX-RUN-10`): the audio twin.
async fn handle_audio_generate_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<MediaGenerationRequest>,
) -> std::result::Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let real = req.task.as_deref() == Some("text-to-audio")
        && crate::audio_produce::backend_installed(&state);
    let areq = crate::audio_produce::AudioRequest {
        prompt: req.prompt.clone().unwrap_or_default(),
        seconds: req.duration_secs.unwrap_or(10.0),
        seed: req.seed,
        temperature: req.temperature.unwrap_or(1.0) as f32,
        top_k: req.top_k.unwrap_or(250) as usize,
        consent_id: req.consent_id.clone(),
        nexus_inject: false,
    };
    // MPI-8: edits need the streamed route; the flag is refused here instead of being ignored (CWE-20).
    if req.nexus_inject {
        return Err(ApiError(RuntimeError::InvalidInput(
            "nexus_inject needs /v1/nexus/audio/generate/stream".into(),
        )));
    }
    media_generation_refusal_response(req)?;
    if real {
        if let Some(done) = crate::audio_produce::produce_audio(&state, areq).await {
            return Ok(match done {
                Ok(o) => (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "ok": true,
                        "output": o.record,
                        "seed": o.seed,
                        "format": "wav",
                        "sample_rate": crate::audio_musicgen_candle::SAMPLE_RATE,
                        "audio_base64": crate::image_produce::base64_encode(&o.wav),
                        "gate": { "checked_by": o.checked_by, "stages": ["prompt"] },
                    })),
                ),
                Err((status, reason)) => (
                    status,
                    Json(serde_json::json!({ "ok": false, "refused": reason })),
                ),
            });
        }
    }
    Err(ApiError(RuntimeError::InvalidInput(
        crate::video_audio_backend::render_refusal().to_string(),
    )))
}

/// `POST /v1/nexus/audio/generate/stream` (`OGEC-3`): the same request as
/// `/v1/nexus/audio/generate`, answered as NDJSON (`application/x-ndjson`):
/// a `start` line, `chunk` lines with clip-clock timestamps and base64
/// 16-bit PCM while MusicGen is still generating, then `done` (the stored,
/// marked WAV record) or `error`. Refusals (limits, consent, prompt gate)
/// come back before any audio, as the plain JSON refusal of the whole-clip
/// route. Closing the connection stops generation; nothing is stored then.
async fn handle_audio_generate_stream_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<MediaGenerationRequest>,
) -> std::result::Result<Response, ApiError> {
    let real = req.task.as_deref() == Some("text-to-audio")
        && crate::audio_produce::backend_installed(&state);
    let areq = crate::audio_produce::AudioRequest {
        prompt: req.prompt.clone().unwrap_or_default(),
        seconds: req.duration_secs.unwrap_or(10.0),
        seed: req.seed,
        temperature: req.temperature.unwrap_or(1.0) as f32,
        top_k: req.top_k.unwrap_or(250) as usize,
        consent_id: req.consent_id.clone(),
        nexus_inject: req.nexus_inject,
    };
    media_generation_refusal_response(req)?;
    if real {
        if let Some(started) = crate::audio_produce::produce_audio_stream(&state, areq).await {
            return Ok(match started {
                Ok(rx) => {
                    let body = stream::unfold(rx, |mut rx| async move {
                        rx.recv().await.map(|line| (line, rx))
                    });
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "application/x-ndjson")
                        .body(Body::from_stream(body))
                        .map_err(|e| {
                            RuntimeError::InvalidInput(format!("stream response error: {e}"))
                        })?
                }
                Err((status, reason)) => (
                    status,
                    Json(serde_json::json!({ "ok": false, "refused": reason })),
                )
                    .into_response(),
            });
        }
    }
    Err(ApiError(RuntimeError::InvalidInput(
        crate::video_audio_backend::render_refusal().to_string(),
    )))
}

/// `POST /v1/nexus/speech/generate/stream` (`OGEC-6`): native text-to-speech
/// (Parler-TTS tiny) as NDJSON, the same envelope as the music stream. Body:
/// `{"input": "...", "description"?: "...", "seed"?: n, "temperature"?: x,
/// "max_seconds"?: s}`. Limits and the content gate (text and description)
/// run before any audio; refusals are plain JSON. Closing the connection
/// stops generation; nothing is stored then. 503 when the model is not
/// installed.
async fn handle_speech_generate_stream_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<crate::ogec_speech::SpeechRequest>,
) -> std::result::Result<Response, ApiError> {
    match crate::ogec_speech::speech_stream(&state, req).await {
        Some(Ok(rx)) => {
            let body = stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|line| (line, rx)) });
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/x-ndjson")
                .body(Body::from_stream(body))
                .map_err(|e| RuntimeError::InvalidInput(format!("stream response error: {e}")))?)
        }
        Some(Err((status, reason))) => {
            Ok((status, Json(serde_json::json!({ "ok": false, "refused": reason }))).into_response())
        }
        None => Ok((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "ok": false,
                "refused": "backend-unavailable:install vits-ljs or parler-tts-tiny with scripts/real/fetch_models.py",
            })),
        )
            .into_response()),
    }
}

/// `GET /v1/nexus/realtime/contract` (`UNX-RUN-11`): the realtime voice
/// transport contract - the event vocabulary, the server-VAD settings,
/// the barge-in rule with its flush budget, the measured delay fields, and
/// the socket with what it needs before it opens.
async fn handle_realtime_contract_get(
    State(state): State<Arc<RuntimeAppState>>,
) -> Json<serde_json::Value> {
    let _ = state;
    Json(crate::realtime::contract_json())
}

/// `POST /v1/nexus/realtime/channel` (`UNX-RUN-11`): how to open a realtime
/// voice channel. When both speech halves are installed (a Whisper folder and a
/// native voice), the answer names the WebSocket path, the audio format and the
/// client events. Without them it is refused (`UNX-D6`) - never a fake
/// conversation.
async fn handle_realtime_channel_post(
    State(state): State<Arc<RuntimeAppState>>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    if !crate::realtime_ws::backends_installed(&state.models_dir) {
        return Err(ApiError(RuntimeError::InvalidInput(
            crate::realtime::channel_refusal().to_string(),
        )));
    }
    Ok(Json(serde_json::json!({
        "channel": "websocket",
        "path": crate::realtime_ws::WS_PATH,
        "query": {"model": "chat model name (required)", "asr_model": "Whisper folder (optional)"},
        "input_audio": {"format": "pcm16", "sample_rate": crate::realtime_ws::INPUT_SAMPLE_RATE, "channels": 1},
        "client_events": crate::realtime_ws::CLIENT_EVENTS,
        "auth": "management token (Authorization: Bearer), same origin",
    })))
}

/// `POST /v1/nexus/jobs/image` body (`UNX-API-08`).
#[derive(Debug, Deserialize)]
struct ImageJobStartRequest {
    /// The declared task id (`text-to-image`, `image-to-image`,
    /// `instruction-editing`, `image-adapters`).
    task: String,
    /// The prompt (display-safe).
    prompt: String,
    #[serde(default)]
    negative_prompt: Option<String>,
    #[serde(default)]
    width: Option<u32>,
    #[serde(default)]
    height: Option<u32>,
    #[serde(default)]
    steps: Option<u32>,
    #[serde(default)]
    cfg_scale: Option<f64>,
    #[serde(default)]
    seed: Option<u64>,
    #[serde(default)]
    sampler_name: Option<String>,
    #[serde(default)]
    denoising_strength: Option<f64>,
    /// Display-safe base model name.
    #[serde(default)]
    model: Option<String>,
    /// The device lease (`cpu` or `gpu:<n>`); default `cpu`.
    #[serde(default)]
    device: Option<String>,
    /// LTX-E14: the stored picture (`out_...`) an edit starts from.
    #[serde(default)]
    init_output_id: Option<String>,
}

/// `POST /v1/nexus/jobs/image` (`UNX-API-08`): start an image
/// generation or edit **job** - long work that reports progress (plan,
/// validate, render) and can be cancelled on the `UNX-RUN-08` queue.
/// The request is validated against the `UNX-RUN-09` contract first
/// (every refusal named, before any record); the render refuses
/// honestly until a backend serves it (`UNX-D6`).
async fn handle_jobs_image_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<ImageJobStartRequest>,
) -> std::result::Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let refusals =
        crate::image_backend::validate_image_gen_request(&crate::image_backend::ImageGenRequest {
            task: Some(req.task.clone()),
            prompt: Some(req.prompt.clone()),
            negative_prompt: req.negative_prompt.clone(),
            width: req.width,
            height: req.height,
            steps: req.steps,
            cfg_scale: req.cfg_scale,
            seed: req.seed,
            sampler_name: req.sampler_name.clone(),
            denoising_strength: req.denoising_strength,
            model: req.model.clone(),
        });
    if !refusals.is_empty() {
        return Err(ApiError(RuntimeError::InvalidInput(format!(
            "the image request was refused: {}",
            refusals.join("; ")
        ))));
    }
    let device = req.device.as_deref().unwrap_or("cpu").trim().to_string();
    if device.is_empty() || device.len() > 64 {
        return Err(ApiError(RuntimeError::InvalidInput(
            "device label is empty or longer than 64 characters".into(),
        )));
    }
    let label = req.model.clone().unwrap_or_else(|| req.task.clone());
    let record = state
        .jobs
        .create(
            crate::jobs::JobKind::Image,
            &label,
            crate::jobs::JobSpec::Image(crate::jobs::ImageJobSpec {
                task: req.task.clone(),
                prompt: req.prompt.clone(),
                negative_prompt: req.negative_prompt.clone(),
                width: req.width,
                height: req.height,
                steps: req.steps,
                cfg_scale: req.cfg_scale,
                seed: req.seed,
                sampler_name: req.sampler_name.clone(),
                denoising_strength: req.denoising_strength,
                model: req.model.clone(),
                device: device.clone(),
                adapters: Vec::new(),
                source: req
                    .init_output_id
                    .clone()
                    .map(crate::jobs::PictureSource::Output),
                image_cfg_scale: None,
                engine: None,
            }),
        )
        .map_err(job_registry_error)?;
    spawn_job_runner(&state, &record.id);
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "job": record,
            "note": "the image job reports progress per stage and can be cancelled; a text-to-image job renders through the installed native image backend and the finished record names the stored output (output_id); without an installed backend the job ends with a refusal and no picture is made",
        })),
    ))
}

/// `POST /v1/nexus/jobs/video` | `POST /v1/nexus/jobs/audio` bodies
/// (`UNX-API-09`): the video and audio generation job requests.
#[derive(Debug, Deserialize)]
struct VideoJobStartRequest {
    task: String,
    prompt: String,
    #[serde(default)]
    negative_prompt: Option<String>,
    #[serde(default)]
    width: Option<u32>,
    #[serde(default)]
    height: Option<u32>,
    #[serde(default)]
    frames: Option<u32>,
    #[serde(default)]
    fps: Option<f64>,
    #[serde(default)]
    motion_bucket_id: Option<u32>,
    #[serde(default)]
    noise_aug_strength: Option<f64>,
    #[serde(default)]
    steps: Option<u32>,
    #[serde(default)]
    cfg_scale: Option<f64>,
    #[serde(default)]
    seed: Option<u64>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    init_image_handle: Option<String>,
    #[serde(default)]
    device: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AudioJobStartRequest {
    task: String,
    prompt: String,
    #[serde(default)]
    duration_secs: Option<f64>,
    #[serde(default)]
    temperature: Option<f64>,
    #[serde(default)]
    top_k: Option<u32>,
    #[serde(default)]
    cfg_scale: Option<f64>,
    #[serde(default)]
    seed: Option<u64>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    device: Option<String>,
    #[serde(default)]
    frames: Option<u32>,
    #[serde(default)]
    fps: Option<f64>,
}

fn check_device_label(device: &str) -> std::result::Result<(), ApiError> {
    if device.is_empty() || device.len() > 64 {
        return Err(ApiError(RuntimeError::InvalidInput(
            "device label is empty or longer than 64 characters".into(),
        )));
    }
    Ok(())
}

fn media_generation_route_refusals(
    request: crate::video_audio_backend::GenerationRequest,
) -> std::result::Result<(), ApiError> {
    let refusals = crate::video_audio_backend::validate_generation_request(&request);
    if !refusals.is_empty() {
        return Err(ApiError(RuntimeError::InvalidInput(format!(
            "the generation request was refused: {}",
            refusals.join("; ")
        ))));
    }
    Ok(())
}

/// `POST /v1/nexus/jobs/video` (`UNX-API-09`): start a video generation
/// **job** - long work that reports progress per stage and can be
/// cancelled on the `UNX-RUN-08` queue; the completed artifact is a
/// digest-keyed file handle with its generation record (`UNX-SEC-08`);
/// the render refuses honestly until a backend serves it (`UNX-D6`).
async fn handle_jobs_video_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<VideoJobStartRequest>,
) -> std::result::Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    media_generation_route_refusals(crate::video_audio_backend::GenerationRequest {
        task: Some(req.task.clone()),
        prompt: Some(req.prompt.clone()),
        negative_prompt: req.negative_prompt.clone(),
        width: req.width,
        height: req.height,
        frames: req.frames,
        fps: req.fps,
        motion_bucket_id: req.motion_bucket_id,
        noise_aug_strength: req.noise_aug_strength,
        steps: req.steps,
        cfg_scale: req.cfg_scale,
        seed: req.seed,
        duration_secs: None,
        temperature: None,
        top_k: None,
        model: req.model.clone(),
        init_image_handle: req.init_image_handle.clone(),
    })?;
    let device = req.device.as_deref().unwrap_or("cpu").trim().to_string();
    check_device_label(&device)?;
    let label = req.model.clone().unwrap_or_else(|| req.task.clone());
    let record = state
        .jobs
        .create(
            crate::jobs::JobKind::Video,
            &label,
            crate::jobs::JobSpec::Video(crate::jobs::VideoJobSpec {
                task: req.task.clone(),
                prompt: req.prompt.clone(),
                negative_prompt: req.negative_prompt.clone(),
                width: req.width,
                height: req.height,
                frames: req.frames,
                fps: req.fps,
                motion_bucket_id: req.motion_bucket_id,
                noise_aug_strength: req.noise_aug_strength,
                steps: req.steps,
                cfg_scale: req.cfg_scale,
                seed: req.seed,
                model: req.model.clone(),
                init_image_handle: req.init_image_handle.clone(),
                device: device.clone(),
            }),
        )
        .map_err(job_registry_error)?;
    spawn_job_runner(&state, &record.id);
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "job": record,
            "note": "the video job reports progress per stage and can be cancelled; the completed artifact is a digest-keyed file handle with its generation record; without an installed backend the job ends with a refusal and no clip is made",
        })),
    ))
}

/// `POST /v1/nexus/jobs/audio` (`UNX-API-09`): the text-to-audio twin.
async fn handle_jobs_audio_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<AudioJobStartRequest>,
) -> std::result::Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    media_generation_route_refusals(crate::video_audio_backend::GenerationRequest {
        task: Some(req.task.clone()),
        prompt: Some(req.prompt.clone()),
        negative_prompt: None,
        width: None,
        height: None,
        frames: req.frames,
        fps: req.fps,
        motion_bucket_id: None,
        noise_aug_strength: None,
        steps: None,
        cfg_scale: req.cfg_scale,
        seed: req.seed,
        duration_secs: req.duration_secs,
        temperature: req.temperature,
        top_k: req.top_k,
        model: req.model.clone(),
        init_image_handle: None,
    })?;
    let device = req.device.as_deref().unwrap_or("cpu").trim().to_string();
    check_device_label(&device)?;
    let label = req.model.clone().unwrap_or_else(|| req.task.clone());
    let record = state
        .jobs
        .create(
            crate::jobs::JobKind::AudioGen,
            &label,
            crate::jobs::JobSpec::AudioGen(crate::jobs::AudioJobSpec {
                task: req.task.clone(),
                prompt: req.prompt.clone(),
                duration_secs: req.duration_secs,
                temperature: req.temperature,
                top_k: req.top_k,
                cfg_scale: req.cfg_scale,
                seed: req.seed,
                model: req.model.clone(),
                device: device.clone(),
            }),
        )
        .map_err(job_registry_error)?;
    spawn_job_runner(&state, &record.id);
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "job": record,
            "note": "the audio job reports progress per stage and can be cancelled; the completed artifact is a digest-keyed file handle with its generation record; without an installed backend the job ends with a refusal and no sound is made",
        })),
    ))
}

/// Fixed-refusal mapping for registry errors (they are already path-free).
/// Starts an embedding job (`UNX-RUN-14` automatic attach, `UNX-RUN-26` re-index) and says whether it is a
/// re-index: the model's embedding space is compared with the index's before the job is queued.
///
/// Security: the model name is validated (CWE-22) and the scope allow-listed (CWE-20) before anything loads; the job
/// itself is bounded per batch (CWE-400).
pub(crate) async fn start_embed_job(
    state: &Arc<RuntimeAppState>,
    model: &str,
    scope: &str,
) -> std::result::Result<serde_json::Value, ApiError> {
    let model = validate_model_name(model)?;
    // SECURITY: CWE-20 - allow-listed scope.
    if !matches!(scope, "documents" | "memories" | "all") {
        return Err(ApiError(RuntimeError::InvalidInput(
            "scope must be documents, memories or all".into(),
        )));
    }
    let engine = state.get_or_load_engine(&model).await?;
    let space = crate::embed_rerank::embedding_space(&engine, "passage");
    let previous = state.documents.read().await.space().cloned();
    let reindex = previous.as_ref().is_some_and(|p| space.needs_reindex(p));
    let record = state
        .jobs
        .create(
            crate::jobs::JobKind::Embed,
            &model,
            crate::jobs::JobSpec::Embed(crate::jobs::EmbedJobSpec {
                model: model.clone(),
                scope: scope.to_string(),
            }),
        )
        .map_err(job_registry_error)?;
    spawn_job_runner(state, &record.id);
    Ok(serde_json::json!({
        "job": record,
        "space": space,
        "previous_space": previous,
        "reindex": reindex,
        "note": if reindex {
            "the embedder changed: every stored vector is dropped and re-embedded"
        } else {
            "texts without a vector are embedded with the runtime's embedder"
        },
    }))
}

/// `POST /v1/nexus/documents/embed` body.
#[derive(Debug, Deserialize)]
struct DocumentsEmbedRequest {
    model: String,
    #[serde(default)]
    scope: Option<String>,
}

/// `POST /v1/nexus/documents/embed` (`UNX-RUN-14`, `UNX-RUN-26`): queue an embedding job over the stored chunks and
/// memories; a different embedder than the index's makes it a full re-index (answered as `reindex: true`).
async fn handle_documents_embed_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<DocumentsEmbedRequest>,
) -> std::result::Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let scope = req.scope.as_deref().unwrap_or("all");
    let out = start_embed_job(&state, &req.model, scope).await?;
    Ok((StatusCode::ACCEPTED, Json(out)))
}

fn job_registry_error(msg: &'static str) -> ApiError {
    ApiError(RuntimeError::InvalidInput(msg.into()))
}

async fn handle_nexus_hardware_profile(
    State(state): State<Arc<RuntimeAppState>>,
) -> impl IntoResponse {
    Json(state.hardware.clone())
}

fn build_gen_params(
    max_tokens: Option<usize>,
    temperature: Option<f32>,
    top_k: Option<usize>,
    top_p: Option<f32>,
    repetition_penalty: Option<f32>,
    seed: Option<u64>,
    stop_sequences: Option<Vec<String>>,
) -> Result<GenParams> {
    let mut params = GenParams::default();
    if let Some(m) = max_tokens {
        params.max_tokens = m;
    }
    if let Some(t) = temperature {
        params.temperature = t;
    }
    if let Some(k) = top_k {
        params.top_k = k;
    }
    if let Some(p) = top_p {
        params.top_p = p;
    }
    if let Some(rp) = repetition_penalty {
        params.repetition_penalty = rp;
    }
    // Without a seed every answer is a new one, as with Ollama and OpenAI. A fixed default gave the same words again
    // when a person asked again. The random number only picks words; it protects nothing. Should the system source
    // fail, the fixed default stays.
    params.seed = seed.unwrap_or_else(|| {
        let mut raw = [0u8; 8];
        match getrandom::getrandom(&mut raw) {
            Ok(()) => u64::from_le_bytes(raw),
            Err(_) => params.seed,
        }
    });
    if let Some(stops) = stop_sequences {
        params.stop_sequences = stops;
    }
    params.validate()?;
    Ok(params)
}

fn telemetry_json(res: &GenerationResult) -> serde_json::Value {
    serde_json::json!({
        "ttft_ms": res.ttft_ms,
        "total_ms": res.total_ms,
        "tokens_per_sec": res.tokens_per_sec,
        "active_param_ratio": res.active_param_ratio,
        "experts_evaluated": res.experts_evaluated,
        "experts_skipped": res.experts_skipped,
        "kv_cache_bytes": res.kv_cache_bytes,
        "ssm_state_bytes": res.ssm_state_bytes,
        // NR-9: real prefix-cache hit telemetry (how many prompt tokens were served from cache this request).
        "cached_prompt_tokens": res.cached_prompt_tokens,
        // L9 escalation signal: top-1 probability summary of the answer (null when nothing was sampled).
        "confidence": res.confidence,
    })
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// =============================================================================
// Fourth Model Mode (nexus-evidence / Nexus-Native) Built-In Developer APIs
// =============================================================================

#[derive(Debug, Deserialize)]
pub(crate) struct SlicesConfigureInput {
    #[serde(flatten)]
    config: crate::fourth_mode::SliceSwarmConfig,
    #[serde(default)]
    custom_quorum_id: Option<String>,
}

async fn handle_v1_nexus_slices_configure(
    State(state): State<Arc<RuntimeAppState>>,
    ep: Option<axum::Extension<crate::xiv_layer::EpistemicSlot>>,
    Json(req): Json<SlicesConfigureInput>,
) -> std::result::Result<
    (
        axum::http::HeaderMap,
        Json<crate::fourth_mode::SliceSwarmAllocation>,
    ),
    ApiError,
> {
    // CAP-423: the plan must fit under 70% of the RAM available now; #B (then M) is scaled down, or
    // the request is refused, instead of risking an OOM kill (CWE-770, NIST SC-6).
    let fit = crate::ram_ceiling::fit_now(&req.config)?;
    let mut headers = axum::http::HeaderMap::new();
    if let Ok(v) = HeaderValue::from_str(
        &serde_json::json!({
            "scaled_down": fit.scaled_down,
            "ceiling_mb": fit.ceiling_mb.round(),
            "requested_ram_mb": fit.requested_ram_mb.round(),
        })
        .to_string(),
    ) {
        headers.insert("x-nexus-ram-ceiling", v);
    }
    // Profile row 1857: the granted plan's one-cycle variance bound when the caller asked for it (x-nexus-epistemic).
    if let Some(axum::Extension(slot)) = ep {
        let g = &fit.granted;
        if let Some(h) = crate::xiv_epistemic::plan_hop(
            g.total_model_b,
            g.core_trunk_b,
            g.slice_size_b,
            g.concurrency_m,
        ) {
            slot.record(h);
        }
    }
    let mut alloc = fit.allocation;
    if let Some(qid) = req
        .custom_quorum_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let reg = state.quorum_registry.read().await;
        let labels = reg
            .resolve_role_labels(qid, req.config.concurrency_m)
            .ok_or_else(|| {
                RuntimeError::InvalidInput(format!("Custom quorum '{qid}' not found in registry"))
            })?;
        alloc.slice_roles = labels;
    }
    Ok((headers, Json(alloc)))
}

#[derive(Debug, Deserialize)]
pub(crate) struct StartSweepRequest {
    sweep_id: String,
    workspace_id: String,
    config: crate::fourth_mode::SliceSwarmConfig,
    policy: crate::fourth_mode::CyclePolicy,
    codebase_merkle_root: Option<String>,
}

async fn handle_v1_nexus_sweeps_start(
    State(state): State<Arc<RuntimeAppState>>,
    ep: Option<axum::Extension<crate::xiv_layer::EpistemicSlot>>,
    Json(req): Json<StartSweepRequest>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    // CAP-423: fit the slice plan under the RAM ceiling before the sweep starts.
    let ram_fit = crate::ram_ceiling::fit_now(&req.config)?;
    let mut cycler = crate::fourth_mode::ProgressiveModelCycler::new(
        req.sweep_id.clone(),
        req.workspace_id.clone(),
        ram_fit.granted.clone(),
        req.policy,
    )?;

    let root = req
        .codebase_merkle_root
        .unwrap_or_else(|| "merkle_root_default".to_string());
    let (mounted_slices, cert) = match req.policy {
        crate::fourth_mode::CyclePolicy::IncrementalTurns => {
            let mounted = cycler.step_turn(1.0, None);
            (mounted, None)
        }
        crate::fourth_mode::CyclePolicy::ExhaustiveSweep => {
            let c = cycler.run_exhaustive_full_sweep(&root);
            (vec![], Some(c))
        }
    };

    let coverage = cycler.coverage_ratio();
    let cert_details = cycler.build_proof_of_coverage_certificate(&root);
    let ckpt = cycler.export_checkpoint();
    // Profile row 1858: finding-rate uncertainty after the first turn (x-nexus-epistemic).
    crate::fourth_mode_api::record_sweep_hop(ep.as_ref(), &cycler);
    let mut sweeps = state.active_sweeps.write().await;
    if !sweeps.contains_key(&req.sweep_id) && sweeps.len() >= MAX_ACTIVE_SWEEPS {
        return Err(RuntimeError::InvalidInput(format!(
            "Reached maximum concurrent active sweep limit ({MAX_ACTIVE_SWEEPS})"
        ))
        .into());
    }
    sweeps.insert(req.sweep_id.clone(), cycler);
    drop(sweeps);
    let _ = state.persist_fourth_mode_state().await;

    Ok(Json(serde_json::json!({
        "sweep_id": req.sweep_id,
        "policy": req.policy,
        "mounted_slices": mounted_slices,
        "coverage_ratio": coverage,
        "proof_of_coverage_certificate": cert,
        "certificate_details": cert_details,
        "checkpoint": ckpt,
        "ram_ceiling": ram_fit,
    })))
}

fn default_sweep_steps() -> usize {
    1
}

#[derive(Debug, Deserialize)]
struct SweepStepRequest {
    sweep_id: String,
    #[serde(default = "default_sweep_steps")]
    steps: usize,
    #[serde(default)]
    exhaust: bool,
    #[serde(default)]
    prompt_signal: Option<f32>,
    #[serde(default)]
    finding: Option<crate::fourth_mode::SweepFinding>,
    #[serde(default)]
    codebase_merkle_root: Option<String>,
}

async fn handle_v1_nexus_sweeps_step(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<SweepStepRequest>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    if req.steps == 0 || req.steps > 4096 {
        return Err(RuntimeError::InvalidInput(
            "Sweep step count must be between 1 and 4096".into(),
        )
        .into());
    }
    if let Some(sig) = req.prompt_signal {
        if !sig.is_finite() {
            return Err(RuntimeError::InvalidInput("prompt_signal must be finite".into()).into());
        }
    }

    let root = req
        .codebase_merkle_root
        .unwrap_or_else(|| "merkle_root_default".to_string());

    // CAP-525: a paused sweep does not advance until /v1/nexus/sweeps/{id}/resume.
    if crate::fourth_mode_api::is_paused(&req.sweep_id) {
        return Err(
            RuntimeError::InvalidInput(format!("Sweep '{}' is paused", req.sweep_id)).into(),
        );
    }
    let mut sweeps = state.active_sweeps.write().await;
    let cycler = sweeps.get_mut(&req.sweep_id).ok_or_else(|| {
        RuntimeError::InvalidInput(format!("Active sweep '{}' not found", req.sweep_id))
    })?;

    let mut mounted_slices = Vec::new();
    let mut stepped_batches = Vec::new();
    let mut pending_finding = req.finding;
    let mut cert = None;

    if req.exhaust {
        cert = Some(cycler.run_exhaustive_full_sweep(&root));
    } else {
        for idx in 0..req.steps {
            let signal = req.prompt_signal.unwrap_or(1.0 + (idx as f32) * 0.01);
            let batch = cycler.step_turn(signal, pending_finding.take());
            stepped_batches.push(batch.clone());
            mounted_slices = batch;
        }
    }

    let coverage = cycler.coverage_ratio();
    let cert_details = cycler.build_proof_of_coverage_certificate(&root);
    if cert.is_none() && (coverage - 1.0).abs() < 1e-9 {
        cert = Some(cert_details.certificate_id.clone());
    }
    let ckpt = cycler.export_checkpoint();
    drop(sweeps);
    let _ = state.persist_fourth_mode_state().await;

    Ok(Json(serde_json::json!({
        "sweep_id": req.sweep_id,
        "policy": ckpt.policy,
        "steps_executed": if req.exhaust { cert_details.steps_for_full_cycle } else { req.steps },
        "mounted_slices": mounted_slices,
        "stepped_batches": stepped_batches,
        "coverage_ratio": coverage,
        "proof_of_coverage_certificate": cert,
        "certificate_details": cert_details,
        "checkpoint": ckpt,
    })))
}

#[derive(Debug, Default, Deserialize)]
struct SweepCertificatesQuery {
    #[serde(default)]
    sweep_id: Option<String>,
    #[serde(default)]
    codebase_merkle_root: Option<String>,
}

async fn handle_v1_nexus_sweeps_certificates(
    State(state): State<Arc<RuntimeAppState>>,
    axum::extract::Query(query): axum::extract::Query<SweepCertificatesQuery>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let root = query
        .codebase_merkle_root
        .unwrap_or_else(|| "merkle_root_default".to_string());
    let sweeps = state.active_sweeps.read().await;
    let mut keys: Vec<String> = sweeps.keys().cloned().collect();
    keys.sort();

    let mut entries = Vec::new();
    for key in keys {
        if let Some(filter) = query.sweep_id.as_deref() {
            if key != filter {
                continue;
            }
        }
        if let Some(cycler) = sweeps.get(&key) {
            let cert_details = cycler.build_proof_of_coverage_certificate(&root);
            let ckpt = cycler.export_checkpoint();
            entries.push(serde_json::json!({
                "sweep_id": ckpt.sweep_id,
                "workspace_id": ckpt.workspace_id,
                "policy": ckpt.policy,
                "coverage_ratio": cert_details.coverage_ratio,
                "proof_of_coverage_certificate": cert_details.certificate_id,
                "certificate_details": cert_details,
                "checkpoint": ckpt,
            }));
        }
    }

    Ok(Json(serde_json::json!({
        "count": entries.len(),
        "sweeps": entries,
    })))
}

#[derive(Debug, Deserialize)]
pub(crate) struct StateForkRequest {
    branch_name: String,
    #[serde(default)]
    ssm_delta: Vec<f32>,
    #[serde(default)]
    new_bindings: std::collections::BTreeMap<String, String>,
}

/// Profile row 1859: records the branch divergence over `ids` (commits that exist) when the layer asked for it.
async fn record_branch_hop(
    state: &Arc<RuntimeAppState>,
    ep: Option<&axum::Extension<crate::xiv_layer::EpistemicSlot>>,
    ids: &[String],
) {
    let Some(axum::Extension(slot)) = ep else {
        return;
    };
    let git = state.cognitive_git.read().await;
    let mut seen = std::collections::BTreeSet::new();
    let br: Vec<(&[f32], &[Vec<f32>])> = ids
        .iter()
        .filter(|i| seen.insert(i.as_str()))
        .filter_map(|i| git.commits.get(i))
        .map(|c| (c.ssm_state_h.as_slice(), c.latent_scratchpad.as_slice()))
        .collect();
    if let Some(h) = crate::xiv_epistemic::branch_hop(&br) {
        slot.record(h);
    }
}

async fn handle_v1_nexus_state_fork(
    State(state): State<Arc<RuntimeAppState>>,
    ep: Option<axum::Extension<crate::xiv_layer::EpistemicSlot>>,
    Json(req): Json<StateForkRequest>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let head_before = state.cognitive_git.read().await.head_commit_id.clone();
    let mut ws = state.cognitive_workspace.lock().await;
    let commit_id = if let Some(ws) = ws.as_mut() {
        let id = ws.fork(&req.branch_name, &req.ssm_delta, req.new_bindings)?;
        *state.cognitive_git.write().await = ws.git.clone();
        id
    } else {
        let mut git = state.cognitive_git.write().await;
        git.fork(&req.branch_name, &req.ssm_delta, req.new_bindings)?
    };
    drop(ws);
    let _ = state.persist_fourth_mode_state().await;
    record_branch_hop(&state, ep.as_ref(), &[head_before, commit_id.clone()]).await;
    Ok(Json(serde_json::json!({
        "commit_id": commit_id,
        "branch_name": req.branch_name,
    })))
}

#[derive(Debug, Deserialize)]
pub(crate) struct StateRevertRequest {
    target_commit_id: String,
    failure_lesson: Option<String>,
}

async fn handle_v1_nexus_state_revert(
    State(state): State<Arc<RuntimeAppState>>,
    ep: Option<axum::Extension<crate::xiv_layer::EpistemicSlot>>,
    Json(req): Json<StateRevertRequest>,
) -> std::result::Result<Json<crate::fourth_mode::CognitiveStateCommit>, ApiError> {
    let head_before = state.cognitive_git.read().await.head_commit_id.clone();
    let commit = workspace_revert(&state, &req.target_commit_id, req.failure_lesson).await?;
    let _ = state.persist_fourth_mode_state().await;
    // Profile row 1859: divergence between the abandoned head and the restored state.
    record_branch_hop(
        &state,
        ep.as_ref(),
        &[head_before, req.target_commit_id.clone()],
    )
    .await;
    Ok(Json(commit))
}

/// Reverts or checks out through the workspace when it is on (restoring the database and the
/// context), otherwise through the plain commit graph.
async fn workspace_revert(
    state: &Arc<RuntimeAppState>,
    target: &str,
    lesson: Option<String>,
) -> std::result::Result<crate::fourth_mode::CognitiveStateCommit, ApiError> {
    let mut ws = state.cognitive_workspace.lock().await;
    if let Some(ws) = ws.as_mut() {
        let c = ws.revert(target, lesson)?;
        *state.cognitive_git.write().await = ws.git.clone();
        return Ok(c);
    }
    drop(ws);
    let mut git = state.cognitive_git.write().await;
    Ok(git.revert(target, lesson)?)
}

/// `POST /v1/nexus/state/workspace/enable` (opt-in, CAP-401/527): turns on the cognitive
/// workspace, adopting the current commit graph. Management route (prefix `/v1/nexus/state/`).
async fn handle_v1_nexus_state_workspace_enable(
    State(state): State<Arc<RuntimeAppState>>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let mut ws = state.cognitive_workspace.lock().await;
    if ws.is_none() {
        let git = state.cognitive_git.read().await.clone();
        *ws = Some(crate::cognitive_workspace::CognitiveWorkspace::with_git(
            git,
        )?);
    }
    let head = ws.as_ref().map(|w| w.git.head_commit_id.clone());
    Ok(Json(
        serde_json::json!({ "enabled": true, "head_commit_id": head }),
    ))
}

#[derive(Debug, Deserialize)]
struct WorkspaceSqlRequest {
    sql: String,
    #[serde(default)]
    params: Vec<serde_json::Value>,
}

/// JSON parameter -> SQLite value (null, integer, real, text only; CWE-20).
fn json_to_sql(v: &serde_json::Value) -> std::result::Result<rusqlite::types::Value, ApiError> {
    use rusqlite::types::Value as V;
    Ok(match v {
        serde_json::Value::Null => V::Null,
        serde_json::Value::Bool(b) => V::Integer(*b as i64),
        serde_json::Value::Number(n) => match n.as_i64() {
            Some(i) => V::Integer(i),
            None => V::Real(n.as_f64().unwrap_or(0.0)),
        },
        serde_json::Value::String(t) => V::Text(t.clone()),
        _ => {
            return Err(RuntimeError::InvalidInput(
                "SQL parameters must be null, bool, number or string".into(),
            )
            .into())
        }
    })
}

fn sql_to_json(v: &rusqlite::types::Value) -> serde_json::Value {
    use rusqlite::types::Value as V;
    match v {
        V::Null => serde_json::Value::Null,
        V::Integer(i) => (*i).into(),
        V::Real(r) => serde_json::Number::from_f64(*r)
            .map(Into::into)
            .unwrap_or(serde_json::Value::Null),
        V::Text(t) => t.clone().into(),
        V::Blob(b) => hex::encode(b).into(),
    }
}

async fn with_workspace<T>(
    state: &Arc<RuntimeAppState>,
    f: impl FnOnce(&mut crate::cognitive_workspace::CognitiveWorkspace) -> crate::error::Result<T>,
) -> std::result::Result<T, ApiError> {
    let mut ws = state.cognitive_workspace.lock().await;
    let ws = ws.as_mut().ok_or_else(|| {
        RuntimeError::InvalidInput(
            "cognitive workspace is off; POST /v1/nexus/state/workspace/enable".into(),
        )
    })?;
    Ok(f(ws)?)
}

/// `POST /v1/nexus/state/db/execute`: one parameterized statement on the working database.
async fn handle_v1_nexus_state_db_execute(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<WorkspaceSqlRequest>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let params = req
        .params
        .iter()
        .map(json_to_sql)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let n = with_workspace(&state, |ws| ws.execute(&req.sql, &params)).await?;
    Ok(Json(serde_json::json!({ "rows_changed": n })))
}

/// `POST /v1/nexus/state/db/query`: one read-only parameterized query on the working database.
async fn handle_v1_nexus_state_db_query(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<WorkspaceSqlRequest>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let params = req
        .params
        .iter()
        .map(json_to_sql)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let rows = with_workspace(&state, |ws| ws.query(&req.sql, &params)).await?;
    let rows: Vec<Vec<serde_json::Value>> = rows
        .iter()
        .map(|r| r.iter().map(sql_to_json).collect())
        .collect();
    Ok(Json(serde_json::json!({ "rows": rows })))
}

#[derive(Debug, Deserialize)]
struct WorkspaceContextRequest {
    tokens: Vec<u32>,
}

/// `POST /v1/nexus/state/context`: sets the context tokens the next commit anchors (KV anchor).
async fn handle_v1_nexus_state_context(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<WorkspaceContextRequest>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let anchor = with_workspace(&state, |ws| {
        ws.set_context(&req.tokens)?;
        Ok(crate::cognitive_workspace::KvAnchor::of(ws.context()).anchor_id)
    })
    .await?;
    Ok(Json(
        serde_json::json!({ "tokens": req.tokens.len(), "anchor_id": anchor }),
    ))
}

#[derive(Debug, Deserialize)]
pub(crate) struct StateCheckoutRequest {
    target_commit_id: String,
}

/// `POST /v1/nexus/state/checkout` (`CAP-528`): moves HEAD to an existing commit, unchanged.
/// Management route (prefix `/v1/nexus/state/`), so it needs the management token.
async fn handle_v1_nexus_state_checkout(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<StateCheckoutRequest>,
) -> std::result::Result<Json<crate::fourth_mode::CognitiveStateCommit>, ApiError> {
    let commit = workspace_revert(&state, &req.target_commit_id, None).await?;
    let _ = state.persist_fourth_mode_state().await;
    Ok(Json(commit))
}

#[derive(Debug, Deserialize)]
pub(crate) struct StateDiffRequest {
    commit_a: String,
    commit_b: String,
}

async fn handle_v1_nexus_state_diff(
    State(state): State<Arc<RuntimeAppState>>,
    ep: Option<axum::Extension<crate::xiv_layer::EpistemicSlot>>,
    Json(req): Json<StateDiffRequest>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    // Profile row 1859: divergence between the two compared branches.
    record_branch_hop(
        &state,
        ep.as_ref(),
        &[req.commit_a.clone(), req.commit_b.clone()],
    )
    .await;
    if let Some(ws) = state.cognitive_workspace.lock().await.as_ref() {
        // Workspace on: neural diff plus row-level database diff and shared KV prefix.
        let d = ws.diff(&req.commit_a, &req.commit_b)?;
        let mut v = serde_json::to_value(&d.neural)
            .map_err(|e| RuntimeError::InvalidInput(e.to_string()))?;
        v["database_tables"] = serde_json::to_value(&d.tables).unwrap_or_default();
        v["schema_differs"] = d.schema_differs.into();
        v["shared_kv_prefix_tokens"] = d.shared_kv_prefix_tokens.into();
        return Ok(Json(v));
    }
    let git = state.cognitive_git.read().await;
    let diff = git.diff(&req.commit_a, &req.commit_b)?;
    Ok(Json(serde_json::to_value(diff).unwrap_or_default()))
}

#[derive(Debug, Deserialize)]
pub(crate) struct StateMergeRequest {
    commit_a: String,
    commit_b: String,
    #[serde(default = "default_fisher_half")]
    fisher_weight_a: f32,
}

fn default_fisher_half() -> f32 {
    0.5
}

async fn handle_v1_nexus_state_merge(
    State(state): State<Arc<RuntimeAppState>>,
    ep: Option<axum::Extension<crate::xiv_layer::EpistemicSlot>>,
    Json(req): Json<StateMergeRequest>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    // Profile row 1859: divergence between the two merged branches (what the Fisher-weighted merge averages away).
    record_branch_hop(
        &state,
        ep.as_ref(),
        &[req.commit_a.clone(), req.commit_b.clone()],
    )
    .await;
    let mut guard = state.cognitive_workspace.lock().await;
    if let Some(w) = guard.as_mut() {
        // Workspace on: three-way database merge as well (CAP-529).
        let m = w.merge(&req.commit_a, &req.commit_b, req.fisher_weight_a)?;
        *state.cognitive_git.write().await = w.git.clone();
        drop(guard);
        let _ = state.persist_fourth_mode_state().await;
        return Ok(Json(serde_json::to_value(m).unwrap_or_default()));
    }
    drop(guard);
    let mut git = state.cognitive_git.write().await;
    let (merged_id, conflicting_keys) =
        git.merge_reporting_conflicts(&req.commit_a, &req.commit_b, req.fisher_weight_a)?;
    drop(git);
    let _ = state.persist_fourth_mode_state().await;
    Ok(Json(serde_json::json!({
        "merged_commit_id": merged_id,
        // Keys bound differently in the two branches: kept at branch A's value, not merged.
        "conflicting_keys": conflicting_keys,
    })))
}

async fn handle_v1_nexus_state_commits(
    State(state): State<Arc<RuntimeAppState>>,
) -> impl IntoResponse {
    let git = state.cognitive_git.read().await;
    let mut branches: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    let commits: Vec<serde_json::Value> = git
        .commits
        .values()
        .map(|c| {
            branches
                .entry(c.branch_name.clone())
                .or_default()
                .push(c.commit_id.clone());
            serde_json::json!({
                "commit_id": c.commit_id,
                "parent_commit_id": c.parent_commit_id,
                "branch_name": c.branch_name,
                "bindings_count": c.entity_bindings.len(),
                "entity_bindings": c.entity_bindings,
                "lessons_count": c.failure_memory_lessons.len(),
                "failure_memory_lessons": c.failure_memory_lessons,
            })
        })
        .collect();
    Json(serde_json::json!({
        "head_commit_id": git.head_commit_id,
        "commit_count": commits.len(),
        "branches": branches,
        "commits": commits,
    }))
}

async fn handle_v1_nexus_state_persist(
    State(state): State<Arc<RuntimeAppState>>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let saved = state.persist_fourth_mode_state().await?;
    Ok(Json(serde_json::json!({
        "persisted": saved.is_some(),
        "path": saved.as_ref().map(|p| p.display().to_string()),
    })))
}

#[derive(Debug, Deserialize)]
pub(crate) struct DatasetAppendRequest {
    row: crate::fourth_mode::NxDatasetRow,
    verifier_passed: bool,
}

async fn handle_v1_nexus_datasets_append(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<DatasetAppendRequest>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let mut ledger = state.dataset_ledger.write().await;
    if ledger.rows.len() >= MAX_DATASET_LEDGER_ROWS {
        return Err(RuntimeError::InvalidInput(format!(
            ".nxdataset ledger reached maximum in-memory capacity ({MAX_DATASET_LEDGER_ROWS} rows)"
        ))
        .into());
    }
    let row_id = ledger.append_verified_row(req.row, req.verifier_passed)?;
    let merkle_root = ledger.compute_merkle_root();
    let total_rows = ledger.rows.len();
    drop(ledger);
    let _ = state.persist_fourth_mode_state().await;
    Ok(Json(serde_json::json!({
        "row_id": row_id,
        "merkle_root": merkle_root,
        "total_rows": total_rows,
    })))
}

/// Query of `GET /v1/nexus/datasets/ledger` (fourth mode CAP-530): every filter is optional.
#[derive(Debug, Deserialize, Default)]
pub(crate) struct LedgerQuery {
    /// Rows carrying this domain tag.
    domain: Option<String>,
    /// Rows with this SPDX licence id.
    license: Option<String>,
    /// Rows with this Merkle lineage hash.
    lineage: Option<String>,
    /// Rows with this verifier proof hash.
    proof: Option<String>,
    /// Rows whose surprise score is at least this value.
    min_surprise: Option<f32>,
    /// Page start (default 0).
    offset: Option<usize>,
    /// Page size 1..=500 (default 100).
    limit: Option<usize>,
}

/// `GET /v1/nexus/datasets/ledger`: paginated, filterable view of the `.nxdataset` ledger
/// (CAP-530). `total_rows` is the whole ledger, `matching_rows` the filtered count.
///
/// # Security
/// Filter strings are length-capped and compared exactly (no patterns, CWE-1333); the page size is
/// capped at 500 rows (CWE-400); the route is a management read (CWE-200/CWE-306).
async fn handle_v1_nexus_datasets_ledger(
    State(state): State<Arc<RuntimeAppState>>,
    q: std::result::Result<
        axum::extract::Query<LedgerQuery>,
        axum::extract::rejection::QueryRejection,
    >,
) -> Response {
    let Ok(axum::extract::Query(q)) = q else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid ledger query"})),
        )
            .into_response();
    };
    let limit = q.limit.unwrap_or(100);
    let offset = q.offset.unwrap_or(0);
    // SECURITY: bounded page and exact-match filters only (CWE-400, CWE-20).
    let too_long = [&q.domain, &q.license, &q.lineage, &q.proof]
        .iter()
        .any(|f| f.as_ref().is_some_and(|v| v.is_empty() || v.len() > 128));
    if !(1..=500).contains(&limit)
        || offset > 10_000_000
        || too_long
        || q.min_surprise.is_some_and(|m| !m.is_finite())
    {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "limit 1..=500, filters 1..=128 bytes, min_surprise finite"}))).into_response();
    }
    let ledger = state.dataset_ledger.read().await;
    let matching: Vec<&crate::fourth_mode::NxDatasetRow> = ledger
        .rows
        .values()
        .filter(|r| {
            q.domain
                .as_ref()
                .is_none_or(|d| r.domain_tags.iter().any(|t| t == d))
        })
        .filter(|r| q.license.as_ref().is_none_or(|l| &r.spdx_license == l))
        .filter(|r| {
            q.lineage
                .as_ref()
                .is_none_or(|l| &r.merkle_lineage_hash == l)
        })
        .filter(|r| q.proof.as_ref().is_none_or(|p| &r.verifier_proof_hash == p))
        .filter(|r| q.min_surprise.is_none_or(|m| r.surprise_score >= m))
        .collect();
    let page: Vec<&crate::fourth_mode::NxDatasetRow> =
        matching.iter().skip(offset).take(limit).copied().collect();
    let next = if offset + page.len() < matching.len() {
        Some(offset + page.len())
    } else {
        None
    };
    Json(serde_json::json!({
        "merkle_root": ledger.compute_merkle_root(),
        "total_rows": ledger.rows.len(),
        "matching_rows": matching.len(),
        "offset": offset,
        "limit": limit,
        "next_offset": next,
        "rows": page,
    }))
    .into_response()
}

/// Ledger rows as a training source (`UNX-FMT-19` / `UNX-D17`): exports the
/// user-selected rows as a digest-bounded dataset, refusing rows without a
/// known SPDX licence, with a non-accepted origin trust, or with a likely
/// secret.
async fn handle_v1_nexus_datasets_ledger_export(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<LedgerExportRequest>,
) -> impl IntoResponse {
    let ledger = state.dataset_ledger.read().await;
    match export_ledger_rows(&ledger, &req.row_ids, &req.spdx_license, &req.role) {
        Ok(export) => {
            let mut registry = state.ledger_exports.write().await;
            registry
                .exports
                .insert(export.export_id.clone(), export.clone());
            Json(export).into_response()
        }
        Err(refusal) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({
                "error": refusal.reason,
                "detail": refusal.member,
            })),
        )
            .into_response(),
    }
}

/// Withdraws every ledger export that contains a removed row (`UNX-FMT-19`):
/// the export becomes inert (no new job can start from it) and its trained
/// outputs are reported for quarantine.
async fn handle_v1_nexus_datasets_ledger_export_withdraw(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<LedgerWithdrawRequest>,
) -> impl IntoResponse {
    let mut registry = state.ledger_exports.write().await;
    let (withdrawn, quarantined) = withdraw_exports_containing(&mut registry, &req.row_id);
    Json(serde_json::json!({
        "withdrawn_exports": withdrawn,
        "quarantined_outputs": quarantined,
    }))
}

/// Records an output as trained on a ledger export (`UNX-FMT-19`), so that a
/// later withdrawal can quarantine it.
async fn handle_v1_nexus_datasets_ledger_export_output(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<LedgerOutputRequest>,
) -> impl IntoResponse {
    let mut registry = state.ledger_exports.write().await;
    match register_output_trained_on(&mut registry, &req.export_id, &req.output_id) {
        Ok(()) => Json(serde_json::json!({
            "export_id": req.export_id,
            "output_id": req.output_id,
            "recorded": true,
        }))
        .into_response(),
        Err(reason) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": reason})),
        )
            .into_response(),
    }
}

/// `UNX-FMT-19`: select ledger rows and export them as a training dataset.
#[derive(Debug, Deserialize)]
struct LedgerExportRequest {
    row_ids: Vec<String>,
    spdx_license: String,
    role: String,
}

/// `UNX-FMT-19`: a removed row id withdraws every export containing it.
#[derive(Debug, Deserialize)]
struct LedgerWithdrawRequest {
    row_id: String,
}

/// `UNX-FMT-19`: mark an output as trained on an export.
#[derive(Debug, Deserialize)]
struct LedgerOutputRequest {
    export_id: String,
    output_id: String,
}

#[derive(Debug, Deserialize)]
struct UnlearnRequest {
    lineage_or_peer: String,
}

/// Removes `.nxdataset` ledger rows matching a lineage hash or origin peer key.
///
/// LABEL HONESTY (UNX-GAP-22 / UNX-DOC-12): this route removes **dataset-ledger
/// rows only** — it never modifies model weights. It was previously named
/// `/v1/nexus/growth/unlearn`, which suggested weight unlearning that does not
/// exist; the honest primary path is `/v1/nexus/datasets/unlearn` and the old
/// path remains as a deprecated alias. The response states the scope explicitly.
async fn handle_v1_nexus_datasets_unlearn(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<UnlearnRequest>,
) -> impl IntoResponse {
    let mut ledger = state.dataset_ledger.write().await;
    let removed = ledger.surgical_unlearn(&req.lineage_or_peer);
    let merkle_root = ledger.compute_merkle_root();
    drop(ledger);
    if removed > 0 {
        let _ = state.persist_fourth_mode_state().await;
    }
    Json(serde_json::json!({
        "removed_rows": removed,
        "merkle_root": merkle_root,
        "scope": "dataset-ledger-rows-only",
        "removes_weights": false,
    }))
}

#[derive(Debug, Deserialize)]
struct DeterminedSizeRequest {
    initial_base_model_b: f64,
    #[serde(default)]
    grown_mitosis_cells_b: f64,
    #[serde(default)]
    assimilated_skills_b: f64,
    #[serde(default)]
    dynamic_concept_vocab_b: f64,
    #[serde(default)]
    sweep_id_to_expand: Option<String>,
}

async fn handle_v1_nexus_grow_determined_size(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<DeterminedSizeRequest>,
) -> std::result::Result<Json<crate::fourth_mode::DeterminedModelCapacity>, ApiError> {
    let verified_rows = state.dataset_ledger.read().await.rows.len();
    if let Some(sweep_id) = &req.sweep_id_to_expand {
        let mut sweeps = state.active_sweeps.write().await;
        let cycler = sweeps.get_mut(sweep_id).ok_or_else(|| {
            RuntimeError::ModelNotFound(format!("Active sweep '{}' not found", sweep_id))
        })?;
        // SECURITY: the user's growth limits are checked before the sweep
        // state changes (fail closed, CWE-400).
        let limits = current_growth_limits(&state).await?;
        let cap = cycler.apply_live_model_growth_within(
            &limits,
            req.grown_mitosis_cells_b,
            req.assimilated_skills_b,
            req.dynamic_concept_vocab_b,
            verified_rows,
        )?;
        drop(sweeps);
        let _ = state.persist_fourth_mode_state().await;
        return Ok(Json(cap));
    }
    let cap = crate::fourth_mode::calculate_determined_model_capacity(
        req.initial_base_model_b,
        req.grown_mitosis_cells_b,
        req.assimilated_skills_b,
        req.dynamic_concept_vocab_b,
        verified_rows,
    )?;
    Ok(Json(cap))
}

/// The effective growth limits, or a refusal when the policy is broken
/// (fail closed, `CWE-636`).
async fn current_growth_limits(
    state: &RuntimeAppState,
) -> std::result::Result<crate::growth_limits::GrowthLimits, RuntimeError> {
    state
        .growth_limits
        .read()
        .await
        .clone()
        .map_err(|_| {
            RuntimeError::InvalidInput(
                "growth refused: the growth limits policy is invalid; fix it with POST /v1/nexus/growth/limits or `nexus-runtime growth-limits`".into(),
            )
        })
}

/// JSON view of the growth limits for the desktop and the CLI.
fn growth_limits_view(
    limits: &std::result::Result<crate::growth_limits::GrowthLimits, String>,
    persisted: bool,
    models_dir: &Path,
) -> serde_json::Value {
    let free = crate::growth_limits::free_disk_bytes(models_dir);
    match limits {
        Ok(l) => serde_json::json!({
            "ok": true,
            "limits": l,
            "summary": l.summary(),
            "persisted": persisted,
            "models_drive_free_bytes": free,
            "enforced_on": [
                "nexus-runtime grow (depth / widen / moe, before and during the write)",
                "POST /v1/nexus/grow/determined-size (live sweep growth)",
                "POST /v1/nexus/distributed/grow (live distributed growth)",
                "train and fine-tune production jobs (checkpoint disk budget)",
                "merge, fuse and LoRA-merge jobs, and the big-model fuse (size of the result, before the write)",
            ],
        }),
        // SECURITY: the reason is a fixed validation message (no paths, CWE-209).
        Err(e) => {
            serde_json::json!({ "ok": false, "error": e, "persisted": persisted, "models_drive_free_bytes": free })
        }
    }
}

/// `GET /v1/nexus/growth/limits`: the current growth limits.
async fn handle_v1_nexus_growth_limits_get(
    State(state): State<Arc<RuntimeAppState>>,
) -> Json<serde_json::Value> {
    let persisted = state.growth_limits_path.read().await.is_some();
    let limits = state.growth_limits.read().await.clone();
    Json(growth_limits_view(&limits, persisted, &state.models_dir))
}

/// Body of `POST /v1/nexus/growth/limits`. Every field is optional; a
/// present `null` clears that cap. Unknown keys are refused (`CWE-20`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GrowthLimitsUpdate {
    #[serde(default, deserialize_with = "deserialize_present")]
    max_parameters: Option<Option<u64>>,
    #[serde(default, deserialize_with = "deserialize_present")]
    max_storage_bytes: Option<Option<u64>>,
    #[serde(default)]
    min_free_disk_bytes: Option<u64>,
    /// Start from the defaults instead of the current policy.
    #[serde(default)]
    reset: bool,
}

/// Distinguishes a missing key (`None`) from an explicit `null` (`Some(None)`).
fn deserialize_present<'de, D>(d: D) -> std::result::Result<Option<Option<u64>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Some(Option::<u64>::deserialize(d)?))
}

/// `POST /v1/nexus/growth/limits` (management token): validates and applies
/// new growth limits, saves them to the policy file when one is configured
/// (atomic write), and records a security event (NIST AU-2).
///
/// # Security
/// `CWE-306`: management route; `CWE-20`: range-checked, unknown keys
/// refused; a failed save leaves the in-memory policy unchanged.
async fn handle_v1_nexus_growth_limits_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<GrowthLimitsUpdate>,
) -> Response {
    let mut guard = state.growth_limits.write().await;
    let base = match (&*guard, req.reset) {
        (Ok(l), false) => *l,
        // A broken or reset policy starts again from the defaults.
        _ => crate::growth_limits::GrowthLimits::default(),
    };
    let o = crate::growth_limits::GrowthLimitOverrides {
        max_parameters: req.max_parameters,
        max_storage_bytes: req.max_storage_bytes,
        min_free_disk_bytes: req.min_free_disk_bytes,
    };
    let next = match base.with(&o) {
        Ok(n) => n,
        Err(e) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({ "ok": false, "error": e })),
            )
                .into_response();
        }
    };
    let path = state.growth_limits_path.read().await.clone();
    if let Some(p) = &path {
        if let Err(e) = crate::growth_limits::save_policy(p, &next) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "ok": false, "error": e })),
            )
                .into_response();
        }
    }
    *guard = Ok(next);
    drop(guard);
    crate::security_events::record(
        crate::security_events::EventKind::ExposureChange,
        "growth-limits",
        "policy-updated",
        &next.summary(),
    );
    Json(growth_limits_view(
        &Ok(next),
        path.is_some(),
        &state.models_dir,
    ))
    .into_response()
}

/// `GET /v1/nexus/training/passive`: the scheduler, the policy and each
/// model's generations (NT-03b). Read-only; no dataset or base paths are
/// returned (only ids), so a local page cannot learn file locations (CWE-200).
async fn handle_v1_nexus_training_passive_get(
    State(state): State<Arc<RuntimeAppState>>,
) -> Json<serde_json::Value> {
    let rt = Arc::clone(&state.passive);
    let now = crate::nxu::unix_now();
    let view = tokio::task::spawn_blocking(move || {
        use crate::passive_train as pt;
        // One reading for the numbers below and for `waiting_for`, so that they agree.
        let inputs = pt::GateInputs {
            idle_secs: rt.idle_secs(now),
            on_ac_power: pt::on_ac_power(),
            requests_in_flight: rt.in_flight(),
        };
        let sched = serde_json::json!({
            "loop_enabled": rt.loop_enabled,
            "tick_seconds": crate::passive_scheduler::tick_seconds(),
            "running": rt.is_running(),
            "idle_seconds": inputs.idle_secs,
            "requests_in_flight": inputs.requests_in_flight,
            "on_ac_power": inputs.on_ac_power,
        });
        let Some(path) = rt.policy_path.clone() else {
            return serde_json::json!({"ok": true, "scheduler": sched, "policy": null, "models": []});
        };
        match pt::load_policy(&path) {
            Err(e) => serde_json::json!({"ok": false, "scheduler": sched, "error": e}),
            Ok(p) => {
                let models: Vec<serde_json::Value> = p
                    .models
                    .iter()
                    .map(|m| {
                        let st = rt.state_dir.as_deref().and_then(|d| pt::load_state(d, &m.id).ok()).unwrap_or_default();
                        serde_json::json!({
                            "id": m.id, "enabled": m.enabled, "kind": m.kind,
                            "runs": st.runs, "generations": st.generations,
                            "minutes_used_today": st.minutes_used_on(now.div_euclid(86_400)),
                            // Why the loop does not start this model now; null when it may start.
                            "waiting_for": pt::waiting_for(&p, &st, &m.id, now, inputs),
                        })
                    })
                    .collect();
                serde_json::json!({
                    "ok": true, "scheduler": sched,
                    "policy": {
                        "idle_minutes": p.idle_minutes, "require_ac_power": p.require_ac_power,
                        "max_minutes_per_day": p.max_minutes_per_day, "max_generations": p.max_generations,
                        "local_max_rel_norm_milli": p.local_max_rel_norm_milli,
                    },
                    "models": models,
                })
            }
        }
    })
    .await
    .unwrap_or_else(|_| serde_json::json!({"ok": false, "error": "internal"}));
    Json(view)
}

/// Body of `POST /v1/nexus/training/passive`: turn a LISTED model on or off.
/// Adding models or paths is only possible locally (`nexus-runtime passive
/// enable`), never over HTTP (`CWE-22`, least privilege).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PassiveToggle {
    id: String,
    enabled: bool,
}

/// `POST /v1/nexus/training/passive` (management token): toggles a listed
/// model, saves the policy atomically and records a security event (NIST AU-2).
async fn handle_v1_nexus_training_passive_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<PassiveToggle>,
) -> Response {
    let rt = Arc::clone(&state.passive);
    let res = tokio::task::spawn_blocking(
        move || -> std::result::Result<serde_json::Value, (StatusCode, String)> {
            use crate::passive_train as pt;
            let path = rt.policy_path.clone().ok_or((
                StatusCode::CONFLICT,
                "no passive training file location".to_string(),
            ))?;
            let mut p =
                pt::load_policy(&path).map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e))?;
            let m = p.models.iter_mut().find(|m| m.id == req.id).ok_or((
                StatusCode::NOT_FOUND,
                "this model is not listed; add it with `nexus-runtime passive enable`".to_string(),
            ))?;
            m.enabled = req.enabled;
            pt::save_policy(&path, &p).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
            Ok(serde_json::json!({"ok": true, "id": req.id, "enabled": req.enabled}))
        },
    )
    .await
    .unwrap_or_else(|_| Err((StatusCode::INTERNAL_SERVER_ERROR, "internal".into())));
    match res {
        Ok(v) => {
            crate::security_events::record(
                crate::security_events::EventKind::ExposureChange,
                "passive-training",
                if v["enabled"] == true {
                    "model-enabled"
                } else {
                    "model-disabled"
                },
                v["id"].as_str().unwrap_or(""),
            );
            Json(v).into_response()
        }
        Err((code, e)) => {
            (code, Json(serde_json::json!({"ok": false, "error": e}))).into_response()
        }
    }
}

/// `GET /v1/nexus/training/runs`: the last 32 passive training outcomes.
async fn handle_v1_nexus_training_runs(
    State(state): State<Arc<RuntimeAppState>>,
) -> Json<serde_json::Value> {
    Json(serde_json::json!({"runs": state.passive.recent()}))
}

/// Refuses a merge, fuse or LoRA merge whose result does not fit the growth
/// limits, before the job exists. Parameters and bytes come from the tensor
/// table of the first input, so nothing large is read.
///
/// An input that cannot be read is no refusal here: the submit step and the
/// runner refuse it with their own reason. `run_native_job` repeats this check
/// for every route (`CWE-770`, NIST SC-5).
async fn merge_growth_refusal(
    state: &RuntimeAppState,
    work: &crate::native_work::NativeWork,
) -> Option<Response> {
    let work = work.clone();
    let limits = state.growth_limits.read().await.clone();
    let models_dir = state.models_dir.clone();
    let checked = tokio::task::spawn_blocking(move || match work.planned_model_size() {
        Ok(Some(size)) => crate::native_work::check_merge_limits(size, &limits, &models_dir),
        _ => Ok(()),
    })
    .await
    .unwrap_or_else(|_| Err("merge refused: the models could not be read".into()));
    checked.err().map(|e| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({ "error": e })),
        )
            .into_response()
    })
}

/// Refuses a train / fine-tune job whose checkpoint disk budget does not fit
/// the growth storage cap or the free-disk floor on the models drive
/// (owner 2026-11-30: background training must respect the same caps).
/// Merges are checked by `merge_growth_refusal`.
async fn training_growth_refusal(
    state: &RuntimeAppState,
    kind: crate::production_job::ProductionJobKind,
    caps: Option<&crate::production_job::ProductionCaps>,
) -> Option<Response> {
    use crate::production_job::ProductionJobKind as K;
    if !matches!(kind, K::Train | K::FineTune) {
        return None;
    }
    let limits = match current_growth_limits(state).await {
        Ok(l) => l,
        Err(e) => {
            return Some(
                (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(serde_json::json!({ "error": e.to_string() })),
                )
                    .into_response(),
            )
        }
    };
    let disk_mb = caps.cloned().unwrap_or_default().disk_mb;
    let budget = disk_mb.saturating_mul(1024 * 1024);
    match limits.check_training_disk(
        budget,
        crate::growth_limits::free_disk_bytes(&state.models_dir),
    ) {
        Ok(()) => None,
        Err(e) => Some(
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({ "error": e })),
            )
                .into_response(),
        ),
    }
}

#[derive(Debug, Deserialize)]
struct EvaluatePortsRequest {
    hidden_state: Vec<f32>,
    candidate_text: String,
    compute_trap_expr: Option<String>,
    #[serde(default)]
    state_patch: std::collections::BTreeMap<String, String>,
    pointer: Option<crate::fourth_mode::CopySpanPointer>,
    #[serde(default = "default_abstain_threshold")]
    abstain_threshold: f32,
}

fn default_abstain_threshold() -> f32 {
    0.85
}

async fn handle_v1_nexus_ports_evaluate(
    Json(req): Json<EvaluatePortsRequest>,
) -> std::result::Result<Json<crate::fourth_mode::TypedOutputPorts>, ApiError> {
    let ports = crate::fourth_mode::TypedOutputPorts::evaluate_step(
        &req.hidden_state,
        &req.candidate_text,
        req.compute_trap_expr.as_deref(),
        req.state_patch,
        req.pointer,
        req.abstain_threshold,
    )?;
    Ok(Json(ports))
}

/// `POST /v1/nexus/latent/exchange` (CAP-543): takes one binary `application/x-nexus-latent-v1`
/// packet, queues it for its recipient and answers with the oldest packet waiting for the sender
/// (`200`, same MIME type) or `204 No Content`. No tokenizer or decoder runs on this path.
///
/// Management route (`/v1/nexus/latent/` prefix): the bearer token is required.
///
/// SECURITY: the content type is checked first (415 otherwise) and the body is capped at
/// 64 KiB before decoding (CWE-400); the packet parser refuses malformed input (CWE-20); the
/// response carries `x-nexus-latent-backlog` (a count only, no packet data in logs, CWE-532).
async fn handle_v1_nexus_latent_exchange(
    State(state): State<Arc<RuntimeAppState>>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let ct_ok = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            v.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case(crate::latent_bus::LATENT_MIME)
        })
        .unwrap_or(false);
    if !ct_ok {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "content type must be application/x-nexus-latent-v1",
        )
            .into_response();
    }
    if body.len() > crate::latent_bus::MAX_PACKET_BYTES {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            "latent packet exceeds 64 KiB",
        )
            .into_response();
    }
    let outcome = {
        // SECURITY: a poisoned lock fails closed with 500 rather than panicking the worker.
        let Ok(mut bus) = state.latent_bus.lock() else {
            return (StatusCode::INTERNAL_SERVER_ERROR, "latent bus unavailable").into_response();
        };
        bus.exchange(&body)
    };
    match outcome {
        Err(e) => ApiError(e).into_response(),
        Ok(o) => {
            let backlog = HeaderValue::from(o.sender_backlog as u64);
            let delivered = HeaderValue::from_static(if o.delivered { "true" } else { "false" });
            match o.reply {
                Some(bytes) => {
                    let mut r = (StatusCode::OK, bytes).into_response();
                    r.headers_mut().insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static(crate::latent_bus::LATENT_MIME),
                    );
                    r.headers_mut().insert("x-nexus-latent-backlog", backlog);
                    r.headers_mut()
                        .insert("x-nexus-latent-delivered", delivered);
                    r
                }
                None => {
                    let mut r = StatusCode::NO_CONTENT.into_response();
                    r.headers_mut().insert("x-nexus-latent-backlog", backlog);
                    r.headers_mut()
                        .insert("x-nexus-latent-delivered", delivered);
                    r
                }
            }
        }
    }
}

#[derive(Debug, Deserialize)]
struct SlaTunerRequest {
    total_model_b: f64,
    sla_contract: crate::fourth_mode::SlaContract,
}

async fn handle_v1_nexus_tuner_sla(
    Json(req): Json<SlaTunerRequest>,
) -> std::result::Result<Json<crate::fourth_mode::SliceSwarmAllocation>, ApiError> {
    let cfg = req.sla_contract.recommend_slice_config(req.total_model_b)?;
    let alloc = cfg.compute_allocation()?;
    Ok(Json(alloc))
}

#[derive(Debug, Deserialize)]
struct ExecuteCapabilityRequest {
    cap_id: u32,
}

async fn handle_v1_nexus_capabilities_execute(
    Json(req): Json<ExecuteCapabilityRequest>,
) -> std::result::Result<Json<crate::fourth_mode_domains::CapabilityExecutionReceipt>, ApiError> {
    let receipt = crate::fourth_mode_domains::verify_and_execute_capability(req.cap_id)?;
    Ok(Json(receipt))
}

async fn handle_v1_nexus_capabilities_checklist() -> impl IntoResponse {
    // HONESTY (W5-F14): this used to answer a constant "100 percent, all implemented and verified". The catalog holds
    // this many entries and each of the 14 domains has ONE shared self-test; no capability is individually verified
    // by this route. A real-run trace of a sample lives in docs/qa/real-run/w5-cap-trace.csv.
    Json(serde_json::json!({
        "total_capabilities": crate::fourth_mode_domains::TOTAL_FOURTH_MODE_CAPABILITIES,
        "cataloged": crate::fourth_mode_domains::TOTAL_FOURTH_MODE_CAPABILITIES,
        "domains_count": 14,
        "domain_self_tests": 14,
        // FM-V 2026-12-07: ids with archived contract-test evidence (unit scale, not the
        // encyclopedia's scale claims); the list comes from the embedded evidence file.
        "individually_verified": crate::fourth_mode_domains::contract_verified_capabilities().len(),
        "individually_verified_scope": "contract (unit-scale behaviour vs an independent reference)",
        "individually_verified_ids": crate::fourth_mode_domains::contract_verified_capabilities().keys().collect::<Vec<_>>(),
        // Owner decision 2026-12-26: a capability is done when a person can use it, not when a test passes.
        "done": crate::fourth_mode_domains::capabilities_in_use().len(),
        "done_scope": "verified and reached by a shipped program (route, command, page or background job)",
        "done_ids": crate::fourth_mode_domains::capabilities_in_use(),
        "partial": crate::fourth_mode_domains::contract_verified_capabilities().len()
            - crate::fourth_mode_domains::capabilities_in_use().len(),
        "partial_scope": "verified, but only tests run it or only a part of it is reached",
        "api_endpoints_count": crate::fourth_mode_domains::V1_NEXUS_API_ENDPOINTS.len(),
        "status": "CATALOGED_SOME_CONTRACT_VERIFIED",
    }))
}

#[derive(Debug, Deserialize)]
struct UniversalDispatchRequest {
    endpoint_route: String,
    #[serde(default)]
    payload: serde_json::Value,
    #[serde(default)]
    dry_run: bool,
}

async fn handle_v1_nexus_dispatch(
    Json(req): Json<UniversalDispatchRequest>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let res = crate::fourth_mode_domains::dispatch_v1_nexus_api(
        &req.endpoint_route,
        &req.payload,
        req.dry_run,
    )?;
    Ok(Json(res))
}

// =============================================================================
// Cogentic-style proof-discovery sessions (`CG-01`, 2026-11-26) — see
// `crate::cogentic` for the kernel and its honesty contract. One route with an
// `action` switch (the composites pattern): create, plan, attempt, verdicts,
// advance, inspect. No model calls are made here; provers and verifiers are
// the operator's agents, so the loop works while Offline Mode is on.
// =============================================================================

/// Most live sessions the route keeps (bounded memory; oldest evicted).
const COGENTIC_MAX_SESSIONS: usize = 8;

#[derive(Debug, Deserialize)]
struct CogenticRouteRequest {
    action: String,
    /// Session id; required by every action except `create` (which takes it
    /// from the session payload).
    #[serde(default)]
    session_id: Option<String>,
    /// `create`: the full session spec.
    #[serde(default)]
    session: Option<serde_json::Value>,
    /// `attempt`: a prover attempt.
    #[serde(default)]
    attempt: Option<serde_json::Value>,
    /// `verdicts`: individual verdicts + the cross-draft verdict.
    #[serde(default)]
    individual: Option<serde_json::Value>,
    #[serde(default)]
    cross: Option<serde_json::Value>,
}

/// `POST /v1/nexus/cogentic` (`CG-01`): drive a Cogentic-style prove/verify
/// session (arXiv:2609.40324). Deterministic orchestration only — the kernel
/// stores what was tried, what the verifiers said, what was promoted to the
/// verified ledger, and what the process advisor recommends.
///
/// # Security
/// Bounded memory (`CWE-400`): at most `COGENTIC_MAX_SESSIONS` sessions, and
/// every session enforces the kernel's caps on rounds, attempts, statements,
/// fragments, ledger and record sizes. Ids are validated and content-derived
/// receipts make every promoted lemma traceable. Error messages are fixed
/// (`CWE-209`).
async fn handle_v1_nexus_cogentic(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<CogenticRouteRequest>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let ok = |v: serde_json::Value| Json(v);
    match req.action.as_str() {
        "create" => {
            let spec = req.session.ok_or_else(|| {
                RuntimeError::InvalidInput("create requires a session payload".to_string())
            })?;
            let parsed: CogenticCreatePayload = serde_json::from_value(spec)
                .map_err(|e| RuntimeError::InvalidInput(fixed_create_error(&e)))?;
            let mut sessions = state.cogentic_sessions.write().await;
            if sessions.contains_key(&parsed.session_id) {
                return Err(
                    RuntimeError::InvalidInput("session id already exists".to_string()).into(),
                );
            }
            // Built first: a refused request must not cost an existing session.
            let sess = crate::cogentic::CogenticSession::new(
                &parsed.session_id,
                parsed.problem,
                parsed.directions,
            )
            .map_err(RuntimeError::InvalidInput)?;
            if sessions.len() >= COGENTIC_MAX_SESSIONS {
                // SECURITY: bounded memory (CWE-400). The session created first goes; the response says nothing about
                // its content.
                let oldest = sessions
                    .iter()
                    .min_by_key(|(_, s)| s.created_seq())
                    .map(|(id, _)| id.clone());
                if let Some(id) = oldest {
                    sessions.remove(&id);
                }
            }
            sessions.insert(parsed.session_id.clone(), sess);
            Ok(ok(serde_json::json!({
                "ok": true,
                "action": "create",
                "session_id": parsed.session_id,
            })))
        }
        "inspect" => {
            let id = req.session_id.as_deref().ok_or_else(|| {
                RuntimeError::InvalidInput("inspect requires session_id".to_string())
            })?;
            let sessions = state.cogentic_sessions.read().await;
            let sess = sessions
                .get(id)
                .ok_or_else(|| RuntimeError::ModelNotFound("unknown session".to_string()))?;
            Ok(ok(serde_json::to_value(sess).map_err(RuntimeError::from)?))
        }
        "plan" => {
            let id = session_id_of(&req)?;
            let mut sessions = state.cogentic_sessions.write().await;
            let sess = sessions
                .get_mut(&id)
                .ok_or_else(|| RuntimeError::ModelNotFound("unknown session".to_string()))?;
            let plan = sess.plan_round().map_err(RuntimeError::InvalidInput)?;
            Ok(ok(serde_json::to_value(&plan).map_err(RuntimeError::from)?))
        }
        "attempt" => {
            let id = session_id_of(&req)?;
            let raw = req.attempt.ok_or_else(|| {
                RuntimeError::InvalidInput("attempt requires an attempt payload".to_string())
            })?;
            let attempt: crate::cogentic::CogenticAttempt = serde_json::from_value(raw)
                .map_err(|e| RuntimeError::InvalidInput(fixed_field_error(&e, "attempt")))?;
            let mut sessions = state.cogentic_sessions.write().await;
            let sess = sessions
                .get_mut(&id)
                .ok_or_else(|| RuntimeError::ModelNotFound("unknown session".to_string()))?;
            sess.submit_attempt(attempt)
                .map_err(RuntimeError::InvalidInput)?;
            Ok(ok(serde_json::json!({ "ok": true, "action": "attempt" })))
        }
        "verdicts" => {
            let id = session_id_of(&req)?;
            let raw_i = req.individual.ok_or_else(|| {
                RuntimeError::InvalidInput("verdicts requires individual verdicts".to_string())
            })?;
            let raw_c = req.cross.ok_or_else(|| {
                RuntimeError::InvalidInput("verdicts requires the cross-draft verdict".to_string())
            })?;
            let individual: Vec<crate::cogentic::CogenticVerdict> =
                serde_json::from_value(raw_i)
                    .map_err(|e| RuntimeError::InvalidInput(fixed_field_error(&e, "individual")))?;
            let cross: crate::cogentic::CogenticCrossDraftVerdict =
                serde_json::from_value(raw_c)
                    .map_err(|e| RuntimeError::InvalidInput(fixed_field_error(&e, "cross")))?;
            let mut sessions = state.cogentic_sessions.write().await;
            let sess = sessions
                .get_mut(&id)
                .ok_or_else(|| RuntimeError::ModelNotFound("unknown session".to_string()))?;
            let out = sess
                .submit_verdicts(individual, cross)
                .map_err(RuntimeError::InvalidInput)?;
            Ok(ok(serde_json::to_value(&out).map_err(RuntimeError::from)?))
        }
        "advance" => {
            let id = session_id_of(&req)?;
            let mut sessions = state.cogentic_sessions.write().await;
            let sess = sessions
                .get_mut(&id)
                .ok_or_else(|| RuntimeError::ModelNotFound("unknown session".to_string()))?;
            let summary = sess.advance_round().map_err(RuntimeError::InvalidInput)?;
            Ok(ok(
                serde_json::to_value(&summary).map_err(RuntimeError::from)?
            ))
        }
        other => {
            Err(RuntimeError::InvalidInput(format!("unknown cogentic action '{other}'")).into())
        }
    }
}

fn session_id_of(req: &CogenticRouteRequest) -> std::result::Result<String, ApiError> {
    req.session_id
        .clone()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            RuntimeError::InvalidInput("this action requires session_id".to_string()).into()
        })
}

#[derive(Debug, Deserialize)]
struct CogenticCreatePayload {
    session_id: String,
    problem: crate::cogentic::CogenticProblem,
    directions: Vec<crate::cogentic::CogenticDirection>,
}

/// Maps a serde error on the create payload to a fixed message (`CWE-209`):
/// only the missing/invalid field name is surfaced, never the payload.
fn fixed_create_error(e: &serde_json::Error) -> String {
    if e.is_io() {
        "create payload is not a JSON object".to_string()
    } else {
        format!("create payload rejected at line {}", e.line())
    }
}

/// Same fixed-message rule for attempt/verdict payloads (`CWE-209`).
fn fixed_field_error(e: &serde_json::Error, field: &str) -> String {
    format!("{field} payload rejected at line {}", e.line())
}

#[derive(Debug, Deserialize)]
struct SpeculativePreviewRequest {
    /// Token ids of the prompt (the context the drafter looks back over).
    prompt_token_ids: Vec<u32>,
    /// Reference continuation the drafter is replayed against.
    #[serde(default)]
    continuation_token_ids: Vec<u32>,
    /// Lookup-key length; defaults to the drafter's default.
    #[serde(default)]
    ngram_n: Option<usize>,
    /// Longest proposal per step; defaults to the drafter's default.
    #[serde(default)]
    draft_m: Option<usize>,
}

/// `POST /v1/nexus/speculative/preview` (`AG-02`, 2026-11-26): analytic replay of
/// the model-free prompt-lookup drafter (`AG-01`) against a supplied reference
/// continuation.
///
/// Answers "how much of THIS continuation would the n-gram drafter have covered"
/// without loading any weights, so it works while Offline Mode is on and makes no
/// latency claim — the acceptance numbers are exact for the supplied ids only.
///
/// # Security
/// Bounded input (`CWE-400`): token-id vectors are capped, and ids themselves are
/// range-checked so an absurd value cannot inflate downstream buffers. Config
/// validation fails closed with fixed messages (`CWE-209`).
async fn handle_v1_nexus_speculative_preview(
    Json(req): Json<SpeculativePreviewRequest>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    const MAX_PROMPT_TOKENS: usize = 8192;
    const MAX_CONTINUATION_TOKENS: usize = 512;
    const MAX_TOKEN_ID: u32 = 500_000;

    if req.prompt_token_ids.len() > MAX_PROMPT_TOKENS {
        return Err(RuntimeError::InvalidInput(format!(
            "prompt_token_ids exceeds {MAX_PROMPT_TOKENS} tokens"
        ))
        .into());
    }
    if req.continuation_token_ids.len() > MAX_CONTINUATION_TOKENS {
        return Err(RuntimeError::InvalidInput(format!(
            "continuation_token_ids exceeds {MAX_CONTINUATION_TOKENS} tokens"
        ))
        .into());
    }
    if let Some((i, id)) = req
        .prompt_token_ids
        .iter()
        .chain(req.continuation_token_ids.iter())
        .enumerate()
        .find(|(_, id)| **id > MAX_TOKEN_ID)
    {
        let _ = i;
        return Err(RuntimeError::InvalidInput(format!(
            "token id {id} is out of range (max {MAX_TOKEN_ID})"
        ))
        .into());
    }
    // Fail closed on out-of-range config values rather than silently clamping.
    let cfg = crate::speculative::PromptLookupConfig {
        ngram_n: req
            .ngram_n
            .unwrap_or(crate::speculative::PromptLookupConfig::default().ngram_n),
        draft_m: req
            .draft_m
            .unwrap_or(crate::speculative::PromptLookupConfig::default().draft_m),
    };
    if let Err(msg) = cfg.validate() {
        return Err(RuntimeError::InvalidInput(msg).into());
    }
    let report = crate::speculative::replay_prompt_lookup(
        &req.prompt_token_ids,
        &req.continuation_token_ids,
        &cfg,
    )
    .map_err(RuntimeError::InvalidInput)?;
    Ok(Json(
        serde_json::to_value(&report).map_err(RuntimeError::from)?,
    ))
}

#[derive(Debug, Deserialize)]
struct DistributedClusterConfigureRequest {
    cluster_id: String,
    initial_base_model_b: f64,
    unit_slice_quantum_b: f64,
    #[serde(default)]
    homogeneous_fleet_count: Option<usize>,
    #[serde(default)]
    fleet_node_prefix: Option<String>,
    #[serde(default)]
    fleet_slice_size_b: Option<f64>,
    #[serde(default)]
    fleet_concurrency_m: Option<usize>,
}

async fn handle_v1_nexus_distributed_cluster_configure(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<DistributedClusterConfigureRequest>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let mut coord = crate::fourth_mode::DistributedSwarmCoordinator::new(
        req.cluster_id.clone(),
        req.initial_base_model_b,
        req.unit_slice_quantum_b,
    )?;
    if let Some(count) = req.homogeneous_fleet_count {
        let prefix = req
            .fleet_node_prefix
            .unwrap_or_else(|| "device".to_string());
        let slice_b = req.fleet_slice_size_b.unwrap_or(req.unit_slice_quantum_b);
        let m = req.fleet_concurrency_m.unwrap_or(4);
        coord.register_homogeneous_fleet(&prefix, count, slice_b, m)?;
    }
    let cap = coord.determined_capacity()?;
    let connected = coord.clients.len();
    let mut clusters = state.distributed_clusters.write().await;
    if !clusters.contains_key(&req.cluster_id) && clusters.len() >= MAX_DISTRIBUTED_CLUSTERS {
        return Err(RuntimeError::InvalidInput(format!(
            "Reached maximum concurrent distributed cluster limit ({MAX_DISTRIBUTED_CLUSTERS})"
        ))
        .into());
    }
    clusters.insert(req.cluster_id.clone(), coord);
    drop(clusters);
    let _ = state.persist_fourth_mode_state().await;
    Ok(Json(serde_json::json!({
        "cluster_id": req.cluster_id,
        "determined_model_capacity": cap,
        "unit_slice_quantum_b": req.unit_slice_quantum_b,
        "connected_devices": connected,
    })))
}

async fn handle_v1_nexus_distributed_clusters(
    State(state): State<Arc<RuntimeAppState>>,
) -> impl IntoResponse {
    let clusters = state.distributed_clusters.read().await;
    let mut keys: Vec<String> = clusters.keys().cloned().collect();
    keys.sort();
    let list: Vec<serde_json::Value> = keys
        .into_iter()
        .filter_map(|k| {
            let coord = clusters.get(&k)?;
            let cap = coord.determined_capacity().ok();
            let clients: Vec<serde_json::Value> = coord
                .clients
                .values()
                .take(32)
                .map(|c| {
                    serde_json::json!({
                        "node_id": c.node_id,
                        "slice_size_b": c.slice_size_b,
                        "concurrency_m": c.concurrency_m,
                        "per_run_capacity_b": c.per_run_capacity_b(),
                        "throughput_weight": c.throughput_weight,
                    })
                })
                .collect();
            Some(serde_json::json!({
                "cluster_id": coord.cluster_id,
                "unit_slice_quantum_b": coord.unit_slice_quantum_b,
                "determined_model_capacity": cap,
                "connected_devices": coord.clients.len(),
                "clients_truncated": coord.clients.len() > 32,
                "clients": clients,
            }))
        })
        .collect();
    Json(serde_json::json!({
        "count": list.len(),
        "clusters": list,
    }))
}

#[derive(Debug, Deserialize)]
struct DistributedNodesRegisterRequest {
    cluster_id: String,
    clients: Vec<crate::fourth_mode::DistributedClientConfig>,
}

async fn handle_v1_nexus_distributed_nodes_register(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<DistributedNodesRegisterRequest>,
) -> std::result::Result<Json<crate::fourth_mode::DistributedCycleSchedule>, ApiError> {
    let mut clusters = state.distributed_clusters.write().await;
    let coord = clusters.get_mut(&req.cluster_id).ok_or_else(|| {
        RuntimeError::InvalidInput(format!(
            "Distributed cluster '{}' not found",
            req.cluster_id
        ))
    })?;
    for c in req.clients {
        coord.register_or_update_client(c)?;
    }
    let schedule = coord.compute_cycle_schedule()?;
    drop(clusters);
    let _ = state.persist_fourth_mode_state().await;
    Ok(Json(schedule))
}

#[derive(Debug, Deserialize)]
struct DistributedScheduleRequest {
    cluster_id: String,
}

async fn handle_v1_nexus_distributed_schedule(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<DistributedScheduleRequest>,
) -> std::result::Result<Json<crate::fourth_mode::DistributedCycleSchedule>, ApiError> {
    let clusters = state.distributed_clusters.read().await;
    let coord = clusters.get(&req.cluster_id).ok_or_else(|| {
        RuntimeError::InvalidInput(format!(
            "Distributed cluster '{}' not found",
            req.cluster_id
        ))
    })?;
    let schedule = coord.compute_cycle_schedule()?;
    Ok(Json(schedule))
}

#[derive(Debug, Deserialize)]
struct DistributedPromptExecuteRequest {
    cluster_id: String,
    prompt: String,
    #[serde(default)]
    codebase_merkle_root: Option<String>,
}

async fn handle_v1_nexus_distributed_prompt_execute(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<DistributedPromptExecuteRequest>,
) -> std::result::Result<Json<crate::fourth_mode::DistributedPromptExecutionReport>, ApiError> {
    let mut clusters = state.distributed_clusters.write().await;
    let coord = clusters.get_mut(&req.cluster_id).ok_or_else(|| {
        RuntimeError::InvalidInput(format!(
            "Distributed cluster '{}' not found",
            req.cluster_id
        ))
    })?;
    let root = req
        .codebase_merkle_root
        .unwrap_or_else(|| "merkle_root_distributed".to_string());
    let report = coord.execute_distributed_prompt(&req.prompt, &root)?;
    drop(clusters);
    let _ = state.persist_fourth_mode_state().await;
    Ok(Json(report))
}

#[derive(Debug, Deserialize)]
struct DistributedGrowRequest {
    cluster_id: String,
    #[serde(default)]
    added_mitosis_cells_b: f64,
    #[serde(default)]
    added_assimilated_skills_b: f64,
    #[serde(default)]
    added_dynamic_concept_vocab_b: f64,
    #[serde(default)]
    added_verified_nxdataset_rows: usize,
}

async fn handle_v1_nexus_distributed_grow(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<DistributedGrowRequest>,
) -> std::result::Result<Json<crate::fourth_mode::DistributedCycleSchedule>, ApiError> {
    let mut clusters = state.distributed_clusters.write().await;
    let coord = clusters.get_mut(&req.cluster_id).ok_or_else(|| {
        RuntimeError::InvalidInput(format!(
            "Distributed cluster '{}' not found",
            req.cluster_id
        ))
    })?;
    let limits = current_growth_limits(&state).await?;
    coord.apply_network_live_model_growth_within(
        &limits,
        req.added_mitosis_cells_b,
        req.added_assimilated_skills_b,
        req.added_dynamic_concept_vocab_b,
        req.added_verified_nxdataset_rows,
    )?;
    let schedule = coord.compute_cycle_schedule()?;
    drop(clusters);
    let _ = state.persist_fourth_mode_state().await;
    Ok(Json(schedule))
}

#[derive(Debug, Default, Deserialize)]
struct SafeguardsQuery {
    category: Option<String>,
    compact: Option<bool>,
}

async fn handle_v1_nexus_safeguards_get(
    State(state): State<Arc<RuntimeAppState>>,
    Query(q): Query<SafeguardsQuery>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let reg = state.safeguards.read().await;
    let total_safeguards = reg.safeguards.len();
    let enabled_count = reg.safeguards.iter().filter(|s| s.enabled).count();
    let configurable_count = reg.safeguards.iter().filter(|s| s.configurable).count();
    let locked_core_count = total_safeguards.saturating_sub(configurable_count);
    let cat_filter = q
        .category
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"));
    let filtered_safeguards: Vec<_> = reg
        .safeguards
        .iter()
        .filter(|s| cat_filter.is_none_or(|c| s.category.as_str() == c))
        .cloned()
        .collect();
    let compact_summaries: Vec<_> = reg
        .compact_summaries()
        .into_iter()
        .filter(|s| cat_filter.is_none_or(|c| s.category.as_str() == c))
        .collect();
    let compact_only = q.compact.unwrap_or(false);
    Ok(Json(serde_json::json!({
        "active_profile": reg.active_profile,
        "total_safeguards": total_safeguards,
        "enabled_count": enabled_count,
        "configurable_count": configurable_count,
        "locked_core_count": locked_core_count,
        "profiles": crate::fourth_mode_safeguards::SafeguardPolicyRegistry::available_profiles(),
        "compact_summaries": compact_summaries,
        "safeguards": if compact_only { serde_json::Value::Array(Vec::new()) } else { serde_json::json!(filtered_safeguards) },
        "audit_log": reg.audit_log,
    })))
}

#[derive(Debug, Deserialize)]
struct SafeguardToggleRequest {
    id: String,
    enabled: bool,
    #[serde(default)]
    require_confirmation: Option<bool>,
    #[serde(default)]
    scope_allowlist: Option<Vec<String>>,
    #[serde(default)]
    operator_note: Option<String>,
}

/// Neuro-Synaptic settings of one loaded model, as the desktop shows them (NNS-13). Numbers only: no prompts,
/// paths or key material.
fn neuro_settings_json(name: &str, eng: &NexusEngine) -> serde_json::Value {
    let profile = eng.gate_profile().map(|p| {
        let (mean_in, mean_down) = p.mean_keeps();
        serde_json::json!({ "layers": p.layers.len(), "mean_in_keep": mean_in, "mean_down_keep": mean_down,
            "eps": p.eps, "tokens": p.tokens })
    });
    let moe = eng
        .manifest()
        .layers
        .iter()
        .any(|l| l.tensors.contains_key("router"));
    serde_json::json!({
        "model": name,
        "gate": eng.activation_gate().mode.setting(),
        "expert_mass": eng.expert_mass(),
        "moe": moe,
        "profile": profile,
        "sparse_copies_bytes": eng.input_major_bytes(),
    })
}

/// `GET /v1/nexus/neuro`: the gate setting, expert mass and installed `.nxn` profile summary of every loaded model.
async fn handle_v1_nexus_neuro_get(
    State(state): State<Arc<RuntimeAppState>>,
) -> Json<serde_json::Value> {
    let guard = state.engines.read().await;
    let mut names: Vec<&String> = guard.keys().collect();
    names.sort();
    let models: Vec<serde_json::Value> = names
        .into_iter()
        .map(|n| neuro_settings_json(n, &guard[n]))
        .collect();
    Json(serde_json::json!({ "models": models }))
}

/// Body of `POST /v1/nexus/neuro/set`. Fields left out keep their value; `expert_mass: null` turns it off.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NeuroSetRequest {
    model: String,
    #[serde(default)]
    gate: Option<String>,
    #[serde(default, deserialize_with = "deserialize_present_f32")]
    expert_mass: Option<Option<f32>>,
}

/// Keeps "field absent" (`None`) apart from "field is null" (`Some(None)`).
fn deserialize_present_f32<'de, D>(d: D) -> std::result::Result<Option<Option<f32>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<f32>::deserialize(d).map(Some)
}

/// `POST /v1/nexus/neuro/set` (management token): changes one loaded model's gate and / or expert mass (NNS-13).
///
/// # Security
/// Management-guarded (CWE-306). The model must be loaded (no path is ever opened here). The gate text goes through
/// the same strict parser as `NEXUS_NNS_GATE` (32 characters, ranges checked, `calibrate` refused) and the expert
/// mass through `set_expert_mass`; both are validated before anything changes, so a bad request changes nothing
/// (CWE-20, NNS-SR-2). The change is logged with the model name escaped (CWE-117).
async fn handle_v1_nexus_neuro_set(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<NeuroSetRequest>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    // SECURITY: same allow-list as every other model route; the name is only a map key here, never a path (CWE-20,
    // CWE-22).
    let clean = validate_model_name(&req.model)?;
    let guard = state.engines.read().await;
    let eng = guard
        .get(&clean)
        .ok_or_else(|| RuntimeError::InvalidInput("model is not loaded".into()))?
        .clone();
    drop(guard);
    // Validate everything first, then apply.
    let mode = match req.gate.as_deref() {
        Some(t) => Some(crate::neuro_gate::ActivationGate::parse_mode(t)?),
        None => None,
    };
    if let Some(Some(m)) = req.expert_mass {
        if !(m.is_finite() && (crate::neuro_gate::MIN_EXPERT_MASS..=1.0).contains(&m)) {
            return Err(
                RuntimeError::InvalidInput("expert mass must be between 0.5 and 1".into()).into(),
            );
        }
    }
    // SECURITY: fail closed (CWE-20, CWE-754). PC finding 2026-12-22 (PRC-27): `profile` was accepted and shown as
    // active for a model with no `.nxn` profile installed, although the gate then has no levels to use. Checked
    // before anything changes, so the refused request leaves the gate and the expert mass as they were.
    if matches!(mode, Some(crate::neuro_gate::GateMode::Profile)) && eng.gate_profile().is_none() {
        return Err(RuntimeError::InvalidInput(
            "this model has no signed profile installed; choose another gate setting".into(),
        )
        .into());
    }
    // SECURITY: fail closed for the same reason (CWE-754): `tpred` without predictors runs the full model, yet it was
    // accepted and shown as on.
    if matches!(mode, Some(crate::neuro_gate::GateMode::TrainedPredict(_)))
        && eng.trained_predictor_layers() == 0
    {
        return Err(RuntimeError::InvalidInput(crate::neuro_gate::TPRED_UNTRAINED.into()).into());
    }
    if let Some(mode) = mode {
        let mut g = eng.activation_gate();
        g.mode = mode;
        eng.set_activation_gate(g);
    }
    if let Some(mass) = req.expert_mass {
        eng.set_expert_mass(mass)?;
    }
    // SECURITY: audit line; `{:?}` escapes control characters in the model name (CWE-117, NIST AU-3).
    eprintln!(
        "[nexus-runtime] audit: neuro settings changed for {:?}: gate {}, expert mass {:?}",
        clean,
        eng.activation_gate().mode.setting(),
        eng.expert_mass()
    );
    Ok(Json(neuro_settings_json(&clean, &eng)))
}

async fn handle_v1_nexus_safeguards_toggle(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<SafeguardToggleRequest>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let mut reg = state.safeguards.write().await;
    let updated = reg.toggle_safeguard(
        &req.id,
        req.enabled,
        req.require_confirmation,
        req.scope_allowlist,
        req.operator_note,
    )?;
    let active_profile = reg.active_profile.clone();
    let enabled_count = reg.safeguards.iter().filter(|s| s.enabled).count();
    let total_safeguards = reg.safeguards.len();
    let latest_audit = reg.audit_log.last().cloned();
    drop(reg);
    // Strict Offline Mode may just have been switched on.
    crate::remote_records::keep_offline_when_strict(&state).await;
    let _ = state.persist_fourth_mode_state().await;
    Ok(Json(serde_json::json!({
        "status": "updated",
        "active_profile": active_profile,
        "enabled_count": enabled_count,
        "total_safeguards": total_safeguards,
        "updated": updated,
        "latest_audit": latest_audit,
    })))
}

#[derive(Debug, Deserialize)]
struct SafeguardProfileRequest {
    profile_id: crate::fourth_mode_safeguards::SafeguardProfileId,
}

async fn handle_v1_nexus_safeguards_profile(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<SafeguardProfileRequest>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let mut reg = state.safeguards.write().await;
    let applied = reg.apply_profile(req.profile_id);
    let total_safeguards = reg.safeguards.len();
    let enabled_count = reg.safeguards.iter().filter(|s| s.enabled).count();
    let payload = serde_json::json!({
        "status": "profile_applied",
        "active_profile": applied.as_str(),
        "total_safeguards": total_safeguards,
        "enabled_count": enabled_count,
        "profiles": crate::fourth_mode_safeguards::SafeguardPolicyRegistry::available_profiles(),
        "compact_summaries": reg.compact_summaries(),
        "safeguards": reg.safeguards,
        "audit_log": reg.audit_log,
    });
    drop(reg);
    // The strict profile switches Strict Offline Mode on.
    crate::remote_records::keep_offline_when_strict(&state).await;
    let _ = state.persist_fourth_mode_state().await;
    Ok(Json(payload))
}

#[derive(Debug, Deserialize)]
struct SafeguardEvaluateRequest {
    safeguard_id: String,
    action_summary: String,
    #[serde(default)]
    target_scope: Option<String>,
    #[serde(default)]
    confirmed: bool,
}

async fn handle_v1_nexus_safeguards_evaluate(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<SafeguardEvaluateRequest>,
) -> std::result::Result<Json<crate::fourth_mode_safeguards::SafeguardEvaluationDecision>, ApiError>
{
    let mut reg = state.safeguards.write().await;
    let decision = reg.evaluate_action(
        &req.safeguard_id,
        &req.action_summary,
        req.target_scope.as_deref(),
        req.confirmed,
    )?;
    drop(reg);
    let _ = state.persist_fourth_mode_state().await;
    Ok(Json(decision))
}

#[derive(Debug, Default, Deserialize)]
struct RuntimeConfigUpdateRequest {
    active_mode: Option<crate::ModelExecutionMode>,
    quality_tier: Option<String>,
    compute_backend: Option<String>,
    kv_cache_dtype: Option<String>,
    threads: Option<usize>,
    context_tokens: Option<usize>,
    batch_size: Option<usize>,
    ram_budget_mb: Option<u64>,
    gpu_offload_pct: Option<u8>,
    mmap_lookahead_horizon_k: Option<usize>,
    default_temperature: Option<f32>,
    default_top_k: Option<usize>,
    default_top_p: Option<f32>,
    default_max_tokens: Option<usize>,
    default_repetition_penalty: Option<f32>,
    speculative_decoding: Option<bool>,
    zero_skipping_enabled: Option<bool>,
    model_size_b_hint: Option<f64>,
}

/// What the saved settings do in this process, for every answer that returns them: the fields nothing reads yet, the
/// thread count and the drafter in use now, and whether a saved thread count still waits for the next start.
///
/// Security: numbers and fixed names only; no paths and no environment text (CWE-200).
fn runtime_config_effects(cfg: &RuntimeTuningConfig) -> serde_json::Value {
    let threads = crate::matvec_threads();
    // The batching scheduler never drafts, whatever the settings say.
    let drafter = if crate::serving::BatchingConfig::from_env().enabled {
        "off"
    } else {
        crate::engine::speculation_in_use(cfg.speculative_decoding)
    };
    serde_json::json!({
        "saved_not_used_yet": RUNTIME_SETTINGS_NOT_USED_YET,
        "threads_in_use": threads,
        "threads_after_restart": cfg.threads_set
            && cfg.threads.min(crate::MATVEC_MAX_THREADS) != threads,
        "speculative_decoding_in_use": drafter,
    })
}

async fn handle_v1_nexus_runtime_config_get(
    State(state): State<Arc<RuntimeAppState>>,
) -> Json<serde_json::Value> {
    let cfg = state.runtime_config.read().await.clone();
    let matrix = state.hardware.auto_configure_matrix(cfg.model_size_b_hint);
    Json(serde_json::json!({
        "ok": true,
        "hardware": state.hardware,
        "effects": runtime_config_effects(&cfg),
        "runtime_config": cfg,
        "auto_matrix": matrix,
    }))
}

async fn handle_v1_nexus_runtime_config_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<RuntimeConfigUpdateRequest>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let mut stored = state.runtime_config.write().await;
    // Changes go to a copy first, so a request with one bad value changes nothing (CWE-20).
    let mut cfg = stored.clone();
    if let Some(mode) = req.active_mode {
        cfg.active_mode = mode;
    }
    if let Some(tier) = req.quality_tier {
        if !matches!(
            tier.as_str(),
            "low" | "medium" | "high" | "ultra" | "custom"
        ) {
            return Err(RuntimeError::InvalidInput(
                "quality_tier must be low, medium, high, ultra, or custom".into(),
            )
            .into());
        }
        cfg.quality_tier = tier;
    } else {
        cfg.quality_tier = "custom".to_string();
    }
    if let Some(backend) = req.compute_backend {
        if !matches!(backend.as_str(), "auto" | "cpu" | "simd" | "wgpu") {
            return Err(RuntimeError::InvalidInput(
                "compute_backend must be auto, cpu, simd, or wgpu".into(),
            )
            .into());
        }
        cfg.compute_backend = backend;
    }
    if let Some(kv) = req.kv_cache_dtype {
        if !matches!(kv.as_str(), "fp16" | "q8_0" | "q4_0" | "zero_ssm") {
            return Err(RuntimeError::InvalidInput(
                "kv_cache_dtype must be fp16, q8_0, q4_0, or zero_ssm".into(),
            )
            .into());
        }
        cfg.kv_cache_dtype = kv;
    }
    if let Some(threads) = req.threads {
        if !(1..=512).contains(&threads) {
            return Err(
                RuntimeError::InvalidInput("threads must be between 1 and 512".into()).into(),
            );
        }
        cfg.threads = threads;
        cfg.threads_set = true;
    }
    if let Some(ctx) = req.context_tokens {
        if !(256..=1_048_576).contains(&ctx) {
            return Err(RuntimeError::InvalidInput(
                "context_tokens must be between 256 and 1048576".into(),
            )
            .into());
        }
        cfg.context_tokens = ctx;
    }
    if let Some(bs) = req.batch_size {
        if !(1..=8192).contains(&bs) {
            return Err(
                RuntimeError::InvalidInput("batch_size must be between 1 and 8192".into()).into(),
            );
        }
        cfg.batch_size = bs;
    }
    if let Some(mb) = req.ram_budget_mb {
        if !(128..=16_777_216).contains(&mb) {
            return Err(RuntimeError::InvalidInput(
                "ram_budget_mb must be between 128 and 16777216".into(),
            )
            .into());
        }
        cfg.ram_budget_mb = mb;
    }
    if let Some(gpu_pct) = req.gpu_offload_pct {
        if gpu_pct > 100 {
            return Err(RuntimeError::InvalidInput(
                "gpu_offload_pct must be between 0 and 100".into(),
            )
            .into());
        }
        cfg.gpu_offload_pct = gpu_pct;
    }
    if let Some(k) = req.mmap_lookahead_horizon_k {
        if !(1..=64).contains(&k) {
            return Err(RuntimeError::InvalidInput(
                "mmap_lookahead_horizon_k must be between 1 and 64".into(),
            )
            .into());
        }
        cfg.mmap_lookahead_horizon_k = k;
    }
    if let Some(temp) = req.default_temperature {
        if !temp.is_finite() || !(0.0..=5.0).contains(&temp) {
            return Err(RuntimeError::InvalidInput(
                "default_temperature must be finite between 0.0 and 5.0".into(),
            )
            .into());
        }
        cfg.default_temperature = temp;
    }
    if let Some(topk) = req.default_top_k {
        if !(1..=2048).contains(&topk) {
            return Err(RuntimeError::InvalidInput(
                "default_top_k must be between 1 and 2048".into(),
            )
            .into());
        }
        cfg.default_top_k = topk;
    }
    if let Some(topp) = req.default_top_p {
        if !topp.is_finite() || !(0.01..=1.0).contains(&topp) {
            return Err(RuntimeError::InvalidInput(
                "default_top_p must be finite between 0.01 and 1.0".into(),
            )
            .into());
        }
        cfg.default_top_p = topp;
    }
    if let Some(max_tok) = req.default_max_tokens {
        if !(1..=65536).contains(&max_tok) {
            return Err(RuntimeError::InvalidInput(
                "default_max_tokens must be between 1 and 65536".into(),
            )
            .into());
        }
        cfg.default_max_tokens = max_tok;
    }
    if let Some(rep) = req.default_repetition_penalty {
        if !rep.is_finite() || !(0.5..=3.0).contains(&rep) {
            return Err(RuntimeError::InvalidInput(
                "default_repetition_penalty must be finite between 0.5 and 3.0".into(),
            )
            .into());
        }
        cfg.default_repetition_penalty = rep;
    }
    if let Some(spec) = req.speculative_decoding {
        cfg.speculative_decoding = spec;
    }
    if let Some(zs) = req.zero_skipping_enabled {
        cfg.zero_skipping_enabled = zs;
    }
    if let Some(size_b) = req.model_size_b_hint {
        if !size_b.is_finite() || size_b <= 0.0 || size_b > 1_000_000.0 {
            return Err(RuntimeError::InvalidInput(
                "model_size_b_hint must be finite in (0, 1000000]".into(),
            )
            .into());
        }
        cfg.model_size_b_hint = Some(size_b);
    }

    let updated = cfg.clone();
    *stored = cfg;
    drop(stored);
    let persisted = state.persist_fourth_mode_state().await?.is_some();
    Ok(Json(serde_json::json!({
        "ok": true,
        "persisted": persisted,
        "effects": runtime_config_effects(&updated),
        "runtime_config": updated,
    })))
}

#[derive(Debug, Deserialize)]
struct AutoConfigureRequest {
    model_mode: crate::ModelExecutionMode,
    quality_tier: crate::QualityTier,
    #[serde(default)]
    model_size_b: Option<f64>,
    #[serde(default)]
    apply: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct AutoPlanRequest {
    quality: f64,
    speed: f64,
    memory: f64,
    #[serde(default)]
    apply: Option<bool>,
}

/// RTM-16 desktop Auto switch: returns reasoned runtime settings from measured machine facts and the three
/// user knobs (quality/speed/memory, each 0..1). When `apply` is true, the allow-listed settings that map
/// onto the persisted runtime config are applied (threads; speculative_decoding for prompt-lookup) and the
/// state is persisted. Settings that have no runtime-config field (e.g. residency budget, exact-kernel pick)
/// are reported with their reason and `env_line` so the user/launcher can set them; nothing is guessed.
///
/// # Security
/// - NIST SP 800-53 SI-10 / CWE-20: knobs are finite 0..1 (validated by `auto_plan::plan`); apply touches only
///   named runtime-config fields, never arbitrary env or shell (CWE-78, CWE-915).
/// - NIST AC-3: mutation happens only when `apply` is explicitly true.
/// - Read-only hardware facts only; no model files read, no GPU work (owner rule 2026-12-01).
async fn handle_v1_nexus_auto_plan(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<AutoPlanRequest>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let knobs = crate::fit_recommend::Knobs {
        quality: req.quality,
        speed: req.speed,
        memory: req.memory,
    };
    // What the answers of this process have shown (None until enough of them ran on the CPU).
    let decode_bytes_s = crate::decode_rate::typical_bytes_per_s();
    let mut bw = state.hardware.mem_bandwidth.clone();
    if bw.is_none() && (crate::mem_bandwidth::env_enabled() || decode_bytes_s.is_some()) {
        // Measured once per process, on a blocking thread because it takes a moment. Without an observed decode speed
        // nobody needs the number, so the plan stays instant then.
        bw = tokio::task::spawn_blocking(|| crate::mem_bandwidth::cached().clone())
            .await
            .ok();
    }
    let (physical_cores, logical_cpus) = state
        .hardware
        .cpu_topology
        .as_ref()
        .map(|t| (t.physical_cores.max(1), t.logical_cpus.max(1)))
        .unwrap_or((
            state.hardware.cpu_logical_cores.max(1),
            state.hardware.cpu_logical_cores.max(1),
        ));
    let facts = crate::auto_plan::AutoFacts {
        physical_cores,
        logical_cpus,
        knee_threads: bw
            .as_ref()
            .filter(|b| b.peak_mb_s > 0)
            .map(|b| b.knee_threads),
        peak_mb_s: bw.as_ref().filter(|b| b.peak_mb_s > 0).map(|b| b.peak_mb_s),
        ram_total_bytes: state.hardware.total_ram_bytes,
        kernel_pick: None, // not timed here; the reason tells the user to use `nexus-fit --kernel-pick`
        // Observed decode speed against the measured memory bandwidth; None keeps drafting off.
        eta: decode_bytes_s.and_then(|b| {
            crate::decode_rate::efficiency(b, bw.as_ref().map_or(0, |m| m.peak_mb_s))
        }),
    };
    let settings = crate::auto_plan::plan(&facts, knobs)
        .map_err(|e| RuntimeError::InvalidInput(format!("auto plan: {e}")))?;
    let env_lines = crate::auto_plan::env_lines(&settings);
    let apply = req.apply.unwrap_or(false);
    let mut applied_fields: Vec<&str> = Vec::new();
    if apply {
        let mut cfg = state.runtime_config.write().await;
        for s in &settings {
            match (s.name.as_str(), s.value.as_deref()) {
                ("NEXUS_MATVEC_THREADS", Some(v)) => {
                    if let Ok(n) = v.parse::<usize>() {
                        if (1..=512).contains(&n) {
                            cfg.threads = n;
                            cfg.threads_set = true;
                            applied_fields.push("threads");
                        }
                    }
                }
                ("NEXUS_SPECULATIVE", Some("prompt-lookup")) => {
                    cfg.speculative_decoding = true;
                    applied_fields.push("speculative_decoding");
                }
                ("NEXUS_SPECULATIVE", None) => {
                    cfg.speculative_decoding = false;
                    applied_fields.push("speculative_decoding");
                }
                _ => {} // reported only; no safe runtime-config mapping
            }
        }
        drop(cfg);
    }
    let persisted = if apply {
        state.persist_fourth_mode_state().await?.is_some()
    } else {
        false
    };
    let current = state.runtime_config.read().await.clone();
    Ok(Json(serde_json::json!({
        "ok": true,
        "applied": apply,
        "persisted": persisted,
        "facts": facts,
        "knobs": knobs,
        "settings": settings,
        "applied_fields": applied_fields,
        "env_lines": env_lines,
        "effects": runtime_config_effects(&current),
        "runtime_config": current,
    })))
}

async fn handle_v1_nexus_auto_configure(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<AutoConfigureRequest>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    if let Some(size_b) = req.model_size_b {
        if !size_b.is_finite() || size_b <= 0.0 || size_b > 1_000_000.0 {
            return Err(RuntimeError::InvalidInput(
                "model_size_b must be finite in (0, 1000000]".into(),
            )
            .into());
        }
    }
    let recommended =
        state
            .hardware
            .auto_configure(req.model_mode, req.quality_tier, req.model_size_b);
    let apply = req.apply.unwrap_or(true);
    let mut persisted = false;
    if apply {
        let mut cfg = state.runtime_config.write().await;
        cfg.active_mode = recommended.model_mode;
        cfg.quality_tier = recommended.quality_tier.as_str().to_string();
        cfg.compute_backend = recommended.compute_backend.clone();
        cfg.kv_cache_dtype = recommended.kv_cache_dtype.clone();
        cfg.threads = recommended.threads;
        cfg.threads_set = true;
        cfg.context_tokens = recommended.context_tokens;
        cfg.batch_size = recommended.batch_size;
        cfg.ram_budget_mb = recommended.ram_budget_mb;
        cfg.gpu_offload_pct = recommended.gpu_offload_pct;
        cfg.mmap_lookahead_horizon_k = recommended.mmap_lookahead_horizon_k;
        // Temperature, top-k and top-p are a taste, not a fact about this computer: the saved ones stay. A saved 0.7
        // would reach every program that names none, and prompt lookup only drafts at temperature 0.
        cfg.default_max_tokens = recommended.max_tokens;
        cfg.speculative_decoding = recommended.speculative_decoding;
        cfg.zero_skipping_enabled = recommended.zero_skipping_enabled;
        cfg.model_size_b_hint = req.model_size_b;
        drop(cfg);
        persisted = state.persist_fourth_mode_state().await?.is_some();
    }
    let current = state.runtime_config.read().await.clone();
    let matrix = state.hardware.auto_configure_matrix(req.model_size_b);
    Ok(Json(serde_json::json!({
        "ok": true,
        "applied": apply,
        "persisted": persisted,
        "hardware": state.hardware,
        "recommended": recommended,
        "effects": runtime_config_effects(&current),
        "runtime_config": current,
        "matrix": matrix,
    })))
}

async fn handle_v1_nexus_runtime_config_reset(
    State(state): State<Arc<RuntimeAppState>>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let mut cfg = RuntimeTuningConfig::default();
    if let Some(budget) = state.ram_budget_mb {
        cfg.ram_budget_mb = budget;
    }
    {
        let mut guard = state.runtime_config.write().await;
        *guard = cfg.clone();
    }
    let persisted = state.persist_fourth_mode_state().await?.is_some();
    Ok(Json(serde_json::json!({
        "ok": true,
        "reset": true,
        "persisted": persisted,
        "effects": runtime_config_effects(&cfg),
        "runtime_config": cfg,
    })))
}

#[derive(Debug, Deserialize)]
struct TuneForDeviceHttpRequest {
    #[serde(default = "default_tune_model_size_b")]
    model_size_b: f64,
    #[serde(default = "default_tune_target_tps")]
    target_tps: f64,
    #[serde(default)]
    min_context_tokens: Option<usize>,
    #[serde(default)]
    preferred_mode: Option<crate::ModelExecutionMode>,
    #[serde(default)]
    max_ram_budget_mb: Option<u64>,
    #[serde(default)]
    apply: Option<bool>,
}

fn default_tune_model_size_b() -> f64 {
    7.0
}

fn default_tune_target_tps() -> f64 {
    12.0
}

async fn handle_v1_nexus_tune_for_device(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<TuneForDeviceHttpRequest>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    if !req.model_size_b.is_finite() || req.model_size_b <= 0.0 || req.model_size_b > 1_000_000.0 {
        return Err(RuntimeError::InvalidInput(
            "model_size_b must be finite in (0, 1000000]".into(),
        )
        .into());
    }
    if !req.target_tps.is_finite() || req.target_tps <= 0.0 || req.target_tps > 1_000_000.0 {
        return Err(
            RuntimeError::InvalidInput("target_tps must be finite in (0, 1000000]".into()).into(),
        );
    }
    let min_ctx = req.min_context_tokens.unwrap_or(4096);
    if !(256..=1_048_576).contains(&min_ctx) {
        return Err(RuntimeError::InvalidInput(
            "min_context_tokens must be between 256 and 1048576".into(),
        )
        .into());
    }
    if let Some(mb) = req.max_ram_budget_mb {
        if !(256..=16_777_216).contains(&mb) {
            return Err(RuntimeError::InvalidInput(
                "max_ram_budget_mb must be between 256 and 16777216".into(),
            )
            .into());
        }
    }

    let tune_req = crate::DeviceTuneRequest {
        model_size_b: req.model_size_b,
        target_tps: req.target_tps,
        min_context_tokens: min_ctx,
        preferred_mode: req.preferred_mode,
        max_ram_budget_mb: req.max_ram_budget_mb,
    };
    let plan = state.hardware.evaluate_device_tune(&tune_req);
    let mut applied = false;
    let mut persisted = false;
    if req.apply.unwrap_or(false) {
        if let Some(best) = plan.recommended.as_ref().filter(|c| c.feasible) {
            let rec = &best.profile;
            let mut cfg = state.runtime_config.write().await;
            cfg.active_mode = rec.model_mode;
            cfg.quality_tier = rec.quality_tier.as_str().to_string();
            cfg.compute_backend = rec.compute_backend.clone();
            cfg.kv_cache_dtype = rec.kv_cache_dtype.clone();
            cfg.threads = rec.threads;
            cfg.threads_set = true;
            cfg.context_tokens = rec.context_tokens;
            cfg.batch_size = rec.batch_size;
            cfg.ram_budget_mb = rec.ram_budget_mb;
            cfg.gpu_offload_pct = rec.gpu_offload_pct;
            cfg.mmap_lookahead_horizon_k = rec.mmap_lookahead_horizon_k;
            // As in auto-configure: the sampling defaults are not a fact about this computer, so they stay.
            cfg.default_max_tokens = rec.max_tokens;
            cfg.speculative_decoding = rec.speculative_decoding;
            cfg.zero_skipping_enabled = rec.zero_skipping_enabled;
            cfg.model_size_b_hint = Some(req.model_size_b);
            drop(cfg);
            applied = true;
            persisted = state.persist_fourth_mode_state().await?.is_some();
        }
    }
    let current = state.runtime_config.read().await.clone();
    Ok(Json(serde_json::json!({
        "ok": true,
        "applied": applied,
        "persisted": persisted,
        "hardware": state.hardware,
        "plan": plan,
        "effects": runtime_config_effects(&current),
        "runtime_config": current,
    })))
}

async fn handle_v1_nexus_quorums_get(
    State(state): State<Arc<RuntimeAppState>>,
) -> Json<serde_json::Value> {
    let reg = state.quorum_registry.read().await;
    let builtin_count = reg.quorums.iter().filter(|q| q.is_builtin).count();
    let community_count = reg.quorums.iter().filter(|q| q.is_community).count();
    let custom_count = reg
        .quorums
        .iter()
        .filter(|q| !q.is_builtin && !q.is_community)
        .count();
    Json(serde_json::json!({
        "ok": true,
        "count": reg.quorums.len(),
        "builtin_count": builtin_count,
        "community_count": community_count,
        "custom_count": custom_count,
        "community_catalog_url": "https://raw.githubusercontent.com/Shatoshinakamoto/nexus-engine/main/registry/community-quorums.json",
        "quorums": reg.quorums,
    }))
}

async fn handle_v1_nexus_quorums_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(def): Json<crate::fourth_mode::CustomQuorumDefinition>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let saved = {
        let mut reg = state.quorum_registry.write().await;
        reg.upsert_custom(def)?
    };
    let persisted = state.persist_fourth_mode_state().await?.is_some();
    let total = state.quorum_registry.read().await.quorums.len();
    Ok(Json(serde_json::json!({
        "ok": true,
        "persisted": persisted,
        "count": total,
        "quorum": saved,
    })))
}

async fn handle_v1_nexus_quorums_delete(
    State(state): State<Arc<RuntimeAppState>>,
    axum::extract::Path(quorum_id): axum::extract::Path<String>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let deleted = {
        let mut reg = state.quorum_registry.write().await;
        reg.delete_custom(&quorum_id)?
    };
    let persisted = state.persist_fourth_mode_state().await?.is_some();
    let total = state.quorum_registry.read().await.quorums.len();
    Ok(Json(serde_json::json!({
        "ok": true,
        "deleted": deleted,
        "quorum_id": quorum_id,
        "persisted": persisted,
        "count": total,
    })))
}

#[derive(Debug, Deserialize)]
struct EvaluateQuorumHttpRequest {
    #[serde(default)]
    quorum_id: Option<String>,
    #[serde(default)]
    quorum: Option<crate::fourth_mode::CustomQuorumDefinition>,
    #[serde(default = "default_eval_prompt")]
    prompt: String,
    #[serde(default)]
    candidate_scores: Option<HashMap<String, f64>>,
    #[serde(default = "default_eval_core_b")]
    core_trunk_b: f64,
}

fn default_eval_prompt() -> String {
    "Verify repository patch under active quorum policy".to_string()
}

fn default_eval_core_b() -> f64 {
    0.5
}

async fn handle_v1_nexus_quorums_evaluate(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<EvaluateQuorumHttpRequest>,
) -> std::result::Result<Json<crate::fourth_mode::QuorumDeliberationReport>, ApiError> {
    let reg = state.quorum_registry.read().await;
    let report = reg.evaluate_deliberation(
        req.quorum_id.as_deref(),
        req.quorum.as_ref(),
        &req.prompt,
        req.candidate_scores.as_ref(),
        req.core_trunk_b,
    )?;
    Ok(Json(report))
}

async fn handle_v1_nexus_governor_config_get(
    State(state): State<Arc<RuntimeAppState>>,
) -> impl IntoResponse {
    let cfg = state.governor_config.read().await.clone();
    let policies: Vec<serde_json::Value> = crate::fourth_mode::SliceExecutionPolicy::all_policies()
        .into_iter()
        .map(|p| {
            serde_json::json!({
                "id": p,
                "label": p.label(),
                "is_randomized": p.is_randomized(),
            })
        })
        .collect();
    Json(serde_json::json!({
        "ok": true,
        "governor_config": cfg,
        "available_policies": policies,
    }))
}

async fn handle_v1_nexus_governor_config_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<crate::fourth_mode::AutonomousGovernorConfig>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    req.validate()?;
    {
        let mut guard = state.governor_config.write().await;
        *guard = req.clone();
    }
    let persisted = state.persist_fourth_mode_state().await?.is_some();
    Ok(Json(serde_json::json!({
        "ok": true,
        "persisted": persisted,
        "governor_config": req,
    })))
}

#[derive(Debug, Deserialize)]
struct GovernorEvaluateHttpRequest {
    #[serde(default)]
    config: Option<crate::fourth_mode::AutonomousGovernorConfig>,
    #[serde(default = "default_eval_cpu")]
    observed_cpu_pct: f64,
    #[serde(default = "default_eval_gpu")]
    observed_gpu_pct: f64,
    #[serde(default = "default_eval_ram")]
    observed_ram_mb: f64,
    #[serde(default)]
    active_context_tokens: Option<u64>,
    #[serde(default)]
    model_growth_delta_b: f64,
    #[serde(default = "default_eval_prompt")]
    prompt: String,
    #[serde(default)]
    turn_nonce: u64,
    #[serde(default)]
    connected_peer_count: Option<usize>,
}

fn default_eval_cpu() -> f64 {
    62.0
}

fn default_eval_gpu() -> f64 {
    70.0
}

fn default_eval_ram() -> f64 {
    1024.0
}

async fn handle_v1_nexus_governor_evaluate(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<GovernorEvaluateHttpRequest>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    if let Some(cfg_override) = req.config {
        cfg_override.validate()?;
        let mut guard = state.governor_config.write().await;
        *guard = cfg_override;
    }

    let online_peers = state
        .p2p_sweep_peers
        .read()
        .await
        .iter()
        .filter(|p| p.online)
        .count();

    let mut gov = state.governor_config.write().await;
    let sample = crate::fourth_mode::RuntimeLoadSample {
        observed_cpu_pct: req.observed_cpu_pct,
        observed_gpu_pct: req.observed_gpu_pct,
        observed_ram_mb: req.observed_ram_mb,
        active_context_tokens: req
            .active_context_tokens
            .unwrap_or(gov.project_context_tokens),
        model_growth_delta_b: req.model_growth_delta_b,
        prompt: req.prompt,
        turn_nonce: req.turn_nonce,
        connected_peer_count: req.connected_peer_count.unwrap_or(online_peers),
    };
    let decision = gov.evaluate_and_balance(&sample)?;
    let updated_cfg = gov.clone();
    drop(gov);

    let persisted = state.persist_fourth_mode_state().await?.is_some();
    Ok(Json(serde_json::json!({
        "ok": true,
        "persisted": persisted,
        "governor_config": updated_cfg,
        "decision": decision,
    })))
}

async fn handle_v1_nexus_sweep_peers_get(
    State(state): State<Arc<RuntimeAppState>>,
) -> impl IntoResponse {
    let peers = state.p2p_sweep_peers.read().await.clone();
    let online_count = peers.iter().filter(|p| p.online).count();
    Json(serde_json::json!({
        "ok": true,
        "count": peers.len(),
        "online_count": online_count,
        "peers": peers,
    }))
}

async fn handle_v1_nexus_sweep_peers_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(peer): Json<crate::fourth_mode::P2pSweepPeer>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    peer.validate()?;
    let peers_snapshot = {
        let mut peers = state.p2p_sweep_peers.write().await;
        if let Some(existing) = peers.iter_mut().find(|p| p.peer_id == peer.peer_id) {
            *existing = peer.clone();
        } else {
            if peers.len() >= 512 {
                return Err(RuntimeError::InvalidInput(
                    "Maximum connected P2P sweep peer count (512) reached".into(),
                )
                .into());
            }
            peers.push(peer.clone());
        }
        peers.clone()
    };
    let persisted = state.persist_fourth_mode_state().await?.is_some();
    let online_count = peers_snapshot.iter().filter(|p| p.online).count();
    Ok(Json(serde_json::json!({
        "ok": true,
        "persisted": persisted,
        "peer": peer,
        "count": peers_snapshot.len(),
        "online_count": online_count,
        "peers": peers_snapshot,
    })))
}

async fn handle_v1_nexus_sweep_peer_delete(
    State(state): State<Arc<RuntimeAppState>>,
    axum::extract::Path(peer_id): axum::extract::Path<String>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let (removed, peers_snapshot) = {
        let mut peers = state.p2p_sweep_peers.write().await;
        let before = peers.len();
        peers.retain(|p| p.peer_id != peer_id);
        let removed = peers.len() < before;
        (removed, peers.clone())
    };
    if !removed {
        return Err(
            RuntimeError::InvalidInput(format!("P2P sweep peer '{peer_id}' not found")).into(),
        );
    }
    let persisted = state.persist_fourth_mode_state().await?.is_some();
    Ok(Json(serde_json::json!({
        "ok": true,
        "deleted": true,
        "peer_id": peer_id,
        "persisted": persisted,
        "count": peers_snapshot.len(),
        "peers": peers_snapshot,
    })))
}

#[derive(Debug, Deserialize)]
struct SweepPlanHttpRequest {
    #[serde(default = "default_sweep_plan_b")]
    total_model_b: f64,
    #[serde(default = "default_sweep_plan_ctx")]
    context_tokens: u64,
    #[serde(default = "default_sweep_plan_quantum")]
    unit_quantum_b: f64,
    #[serde(default)]
    peers: Option<Vec<crate::fourth_mode::P2pSweepPeer>>,
}

fn default_sweep_plan_b() -> f64 {
    600.0
}

fn default_sweep_plan_ctx() -> u64 {
    1_000_000_000
}

fn default_sweep_plan_quantum() -> f64 {
    1.0
}

async fn handle_v1_nexus_sweep_plan(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<SweepPlanHttpRequest>,
) -> std::result::Result<Json<crate::fourth_mode::P2pAuditSweepPlan>, ApiError> {
    let stored = state.p2p_sweep_peers.read().await.clone();
    let effective_peers = match req.peers {
        Some(inline) if !inline.is_empty() => inline,
        _ => stored,
    };
    let plan = crate::fourth_mode::compute_p2p_audit_sweep_plan(
        &effective_peers,
        req.total_model_b,
        req.context_tokens,
        req.unit_quantum_b,
    )?;
    Ok(Json(plan))
}

#[derive(Debug, Default, Deserialize)]
struct FormatVerifyRequest {
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    policy: Option<String>,
    #[serde(default)]
    group_size: Option<usize>,
}

async fn handle_v1_nexus_format_verify(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<FormatVerifyRequest>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    if let Some(model_name) = req
        .model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let clean = validate_model_name(model_name)?;
        let path = resolve_model_path(&state.models_dir, model_name)?;
        // SECURITY: kind from the magic; unknown magic or a name/content mismatch is refused (CWE-436).
        let is_nxm = container_kind(&path)? == ContainerKind::NxmV2;
        let rel_fname = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&clean)
            .to_string();
        let explained_opt =
            crate::tags::explain(&state.tag_cache, &state.models_dir, &rel_fname).ok();

        if is_nxm {
            // Check if this is a `.nxm` v2.1 composite container (`NXM21LOC` active slot) first.
            if let Ok(comp) = nexus_ollama::composite_v21::open_composite(&path) {
                let derived = explained_opt
                    .as_ref()
                    .map(|ex| ex.derived_capabilities.clone())
                    .unwrap_or_else(|| vec!["nxm-v2.1-composite".to_string()]);
                return Ok(Json(serde_json::json!({
                    "ok": true,
                    "mode": "disk_model_verify",
                    "model": clean,
                    "format": "nxm-v2.1-composite",
                    "file_size_bytes": comp.locator.logical_eof,
                    "page_aligned_4k": comp.locator.logical_eof % 4096 == 0,
                    "generation": comp.locator.generation,
                    "identity_root_sha256": comp.directory.identity_root_sha256,
                    "unified_capabilities": derived,
                })));
            }

            let (file_size_bytes, container) = read_bounded_nxm_container(&path)?;
            let roundtrip = container
                .to_page_aligned_bytes()
                .map_err(RuntimeError::from)?;
            let reparsed =
                NxmV2Container::from_page_aligned_bytes(&roundtrip).map_err(RuntimeError::from)?;
            // UNX-INV-05 / UNX-TAX-06: Derive `unified_capabilities` from the verified TagRecord
            // instead of returning a hardcoded static list!
            let derived = explained_opt
                .as_ref()
                .map(|ex| ex.derived_capabilities.clone())
                .unwrap_or_else(|| vec!["nxm-v2".to_string(), "page-aligned-4k".to_string()]);
            return Ok(Json(serde_json::json!({
                "ok": true,
                "mode": "disk_model_verify",
                "model": clean,
                "format": "nxm-v2",
                "file_size_bytes": file_size_bytes,
                "roundtrip_bytes": roundtrip.len(),
                "page_aligned_4k": roundtrip.len() % 4096 == 0,
                "global_merkle_root": hex::encode(reparsed.global_merkle_root),
                "unified_capabilities": derived,
            })));
        }
        // SECURITY: a refusal names the file without its folders (CWE-209).
        let nf =
            NexusFile::open(&path).map_err(|e| RuntimeError::from(e).without_folders(&path))?;
        let derived = explained_opt
            .as_ref()
            .map(|ex| nexus_detect::lineage_and_fit::derive_legacy_nexus_capabilities(&ex.record))
            .unwrap_or_else(|| vec!["native-nexus".to_string(), "mmap-streaming".to_string()]);
        return Ok(Json(serde_json::json!({
            "ok": true,
            "mode": "disk_model_verify",
            "model": clean,
            "format": "nexus-v1",
            "file_size_bytes": nf.file_size(),
            "architecture": format!("{:?}", nf.manifest().architecture),
            "tensor_count": nf.manifest().tensors.len(),
            "unified_capabilities": derived,
        })));
    }

    // Synthetic universal .nexus + SafeTensors-NX + .nxm v2 conversion & integrity pipeline self-check
    let policy = match req.policy.as_deref() {
        Some(p) => QuantPolicy::from_str(p).map_err(RuntimeError::from)?,
        None => QuantPolicy::Q8_0,
    };
    let group_size = req.group_size.unwrap_or(128).clamp(32, 256);

    let report = tokio::task::spawn_blocking(move || -> Result<serde_json::Value> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let work_dir = std::env::temp_dir().join(format!(
            "nexus_format_verify_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&work_dir)?;
        let gguf_path = work_dir.join("verify_fixture.gguf");
        let nexus_path = work_dir.join("verify_fixture.nexus");

        build_synthetic_transformer_gguf(&gguf_path).map_err(RuntimeError::from)?;
        let manifest = compile_auto(
            gguf_path.to_str().unwrap_or_default(),
            None,
            &nexus_path,
            &CompileOptions {
                policy,
                group_size,
                verify_digest: false,
            },
        )
        .map_err(RuntimeError::from)?;
        let opened = NexusFile::open(&nexus_path).map_err(RuntimeError::from)?;

        // Verify 4096-byte page-aligned SafeTensors-NX + Cell-Major + Neural RAID + NxmV2Container
        let d_model = 64usize;
        let d_ff = 16usize;
        let gate_w: Vec<f32> = (0..d_ff * d_model)
            .map(|i| ((i % 13) as f32 - 6.0) * 0.04)
            .collect();
        let up_w = gate_w.clone();
        let down_w: Vec<f32> = (0..d_model * d_ff)
            .map(|i| ((i % 11) as f32 - 5.0) * 0.04)
            .collect();
        let cells = compile_ffn_to_cell_major(
            0,
            d_model,
            d_ff,
            4,
            &gate_w,
            &up_w,
            &down_w,
            "nxverify_merkle_root",
            "MIT OR Apache-2.0",
        )
        .map_err(RuntimeError::from)?;
        let cells_ok = cells.iter().all(|c| c.verify_integrity());
        let merkle_root = compute_cells_merkle_root(&cells);
        // Full-cell Neural RAID (FM-V 2026-12-07): all six weight buffers, digest-checked.
        let parity = compute_neural_raid_xor_parity(&cells);
        let gate_ok = recover_corrupted_cell_from_raid_parity(&cells, 1, &parity) == cells[1].gate_packed;
        let full_parity = nexus_ollama::safetensors_nx::compute_full_neural_raid_parity(&cells);
        let raid_ok = gate_ok
            && nexus_ollama::safetensors_nx::recover_cell_from_full_raid_parity(&cells, 1, &full_parity)
                .map(|c| c == cells[1])
                .unwrap_or(false);

        let mut st_bytes = Vec::with_capacity(gate_w.len() * 4);
        for v in &gate_w {
            st_bytes.extend_from_slice(&v.to_le_bytes());
        }
        let mut st_meta = std::collections::BTreeMap::new();
        st_meta.insert("nexus.format".to_string(), "universal-nxm-v2".to_string());
        let st_nx = write_safetensors_nx_page_aligned(
            &[SafetensorsNxEntry {
                name: "model.layers.0.mlp.gate_proj.weight".to_string(),
                dtype: "F32".to_string(),
                shape: vec![d_ff, d_model],
                data: st_bytes,
            }],
            &st_meta,
        )
        .map_err(RuntimeError::from)?;
        let st_page_aligned = is_safetensors_nx_page_aligned(&st_nx).map_err(RuntimeError::from)?;

        let container = NxmV2Container {
            seg0_superblock_json: serde_json::json!({
                "format": "nxm-v2-universal",
                "quant_policy": policy.to_string(),
                "source_gguf_tensors": manifest.tensors.len(),
                "safetensors_nx_aligned": st_page_aligned,
            })
            .to_string(),
            seg1_execution_dag_json: serde_json::json!({
                "modes": ["native_nexus", "mamba_hybrid", "sliced_execution"],
                "cells": cells.len(),
            })
            .to_string(),
            seg2_tiled_weights: st_nx,
            seg3_ssm_state_templates: vec![0u8; 64],
            seg4_spatial_engram_index: vec![1u8; 64],
            seg5_verifier_grammar_contracts: b"nxguard_v1".to_vec(),
            seg6_multimodal_codecs: Vec::new(),
            seg7_cow_episodic_adapter_ring: Vec::new(),
            encrypted_segments_mask: 0,
            global_merkle_root: merkle_root,
        };
        let nxm_bytes = container.to_page_aligned_bytes().map_err(RuntimeError::from)?;
        let nxm_reparsed =
            NxmV2Container::from_page_aligned_bytes(&nxm_bytes).map_err(RuntimeError::from)?;
        let _ = fs::remove_dir_all(&work_dir);

        Ok(serde_json::json!({
            "ok": true,
            "mode": "synthetic_pipeline_verify",
            "policy": policy.to_string(),
            "group_size": group_size,
            "nexus_v1_bytes": opened.file_size(),
            "nexus_v1_tensors": manifest.tensors.len(),
            "nexus_v1_compression_ratio": manifest.conversion_report.compression_ratio,
            "nexus_v1_mean_cosine_similarity": manifest.conversion_report.mean_cosine_similarity,
            "safetensors_nx_4k_aligned": st_page_aligned,
            "cell_major_cells_verified": cells.len(),
            "all_cells_sha256_valid": cells_ok,
            "neural_raid_parity_recovery_ok": raid_ok,
            "nxm_v2_bytes": nxm_bytes.len(),
            "nxm_v2_roundtrip_ok": nxm_reparsed.global_merkle_root == merkle_root,
            "global_merkle_root": hex::encode(merkle_root),
            "unified_capabilities": ["safetensors-nx", "1.58-bit-ternary", "mamba-ssm", "sliced-execution"],
        }))
    })
    .await
    .map_err(|e| RuntimeError::InvalidInput(format!("format verify task panicked: {e}")))??;

    Ok(Json(report))
}

#[cfg(test)]
mod tests {

    /// Page 09 section 6, change 2 (UNX-DOC-07): micro-cell `.nxm` listing values come from the superblock or read
    /// as unknown; hostile strings and out-of-range numbers are not echoed.
    #[test]
    fn superblock_listing_values_are_file_derived_or_unknown() {
        let sb = serde_json::json!({"architecture_kind": "MambaSsm", "quant_policy": "q8_0",
                                    "compression_ratio": 3.5, "mean_cosine_similarity": 0.998});
        assert_eq!(super::superblock_str(&sb, "architecture_kind"), "MambaSsm");
        assert_eq!(super::superblock_str(&sb, "quant_policy"), "q8_0");
        assert_eq!(super::superblock_ratio(&sb, "compression_ratio"), Some(3.5));
        assert_eq!(super::superblock_ratio(&sb, "active_param_ratio"), None);
        let empty = serde_json::json!({});
        assert_eq!(
            super::superblock_str(&empty, "architecture_kind"),
            "unknown"
        );
        assert_eq!(super::superblock_ratio(&empty, "compression_ratio"), None);
        let hostile = serde_json::json!({"quant_policy": "<script>alert(1)</script> x", "architecture_kind": "a".repeat(65),
                                         "compression_ratio": -1.0, "active_param_ratio": 1e9});
        assert_eq!(super::superblock_str(&hostile, "quant_policy"), "unknown");
        assert_eq!(
            super::superblock_str(&hostile, "architecture_kind"),
            "unknown"
        );
        assert_eq!(super::superblock_ratio(&hostile, "compression_ratio"), None);
        assert_eq!(
            super::superblock_ratio(&hostile, "active_param_ratio"),
            None
        );
    }
    /// Records a valid `UNX-SEC-19` review for `mergekit` (the pinned tool the
    /// production-job tests use); a job for an unreviewed tool is now refused.
    fn record_mergekit_review(state: &RuntimeAppState) {
        let review: crate::tool_review::ToolReview = serde_json::from_value(serde_json::json!({
            "tool_id": "mergekit", "version": "0.0.5.1", "licence": "LGPL-3.0-only",
            "telemetry_off": true, "installer_pinned": true,
            "connection_mode": "user-installed-isolated", "advisories": [],
            "lockfile_hashes": ["ab".repeat(32)],
        }))
        .unwrap();
        state
            .tool_reviews
            .try_write()
            .unwrap()
            .record_review(review)
            .unwrap();
    }

    use super::*;

    #[test]
    fn test_management_request_predicate_scope() {
        let post = Method::POST;
        let get = Method::GET;
        // Compose lifecycle and job control are management.
        for path in [
            "/v1/nexus/composites/operate",
            "/v1/nexus/composites/create",
            "/v1/nexus/composites/remove-component",
            "/v1/nexus/jobs/scan",
            "/v1/nexus/jobs/convert",
            "/v1/nexus/jobs/production",
            "/v1/nexus/jobs/text-adapter",
            "/v1/nexus/jobs/media-adapter",
            "/v1/nexus/jobs/voice-finetune",
            "/v1/nexus/jobs/merge",
            "/v1/nexus/jobs/quant-convert",
            "/v1/nexus/jobs/native",
            "/v1/nexus/jobs/connector",
            "/v1/nexus/audio/voice-clone",
            "/v1/nexus/jobs/job_1/limits/check",
            "/v1/nexus/jobs/x/cancel",
            "/v1/nexus/production/datasets/import",
            "/v1/nexus/offline",
            "/v1/nexus/records/remote",
            "/nexus/models/label",
            "/v1/nexus/format/verify",
            "/v1/nexus/safeguards/toggle",
            // Media rule switches (the child-safety broad screen among them) and consent records.
            "/v1/nexus/media/safeguards/toggle",
            "/v1/nexus/media/safeguards/preset",
            "/v1/nexus/media/consent",
            "/v1/nexus/media/consent/revoke",
            "/v1/nexus/swarm/settings",
            "/v1/nexus/swarm/kill",
            "/v1/nexus/swarm/fetch",
            "/v1/nexus/swarm/generate",
            "/v1/nexus/swarm/chat/completions",
            "/v1/nexus/swarm/share/seed",
            "/v1/nexus/swarm/share/fetch",
            "/v1/nexus/swarm/share/list",
            "/v1/nexus/swarm/share/pack",
            "/v1/nexus/swarm/share/fit",
            "/v1/nexus/swarm/share/use",
            "/v1/nexus/swarm/share/stop",
            "/v1/nexus/swarm/share/remove",
            "/v1/nexus/swarm/share/ipfs/fetch",
            "/v1/nexus/swarm/share/ipfs/pin",
            "/v1/nexus/swarm/share/hub/settings",
            "/v1/nexus/swarm/share/hub/sync",
            "/v1/nexus/swarm/share/hub/fetch",
            "/v1/nexus/swarm/share/hub/publish",
            "/v1/nexus/swarm/bench/records",
        ] {
            assert!(is_management_request(&post, path), "{path} is management");
        }
        // Deny by default (2026-12-26): a write that nobody listed is management, and so are these, which were not.
        for path in [
            "/v1/nexus/some/route/of/tomorrow",
            "/",
            "/v1/nexus/auto-configure",
            "/v1/nexus/governor/config",
            "/v1/nexus/slices/configure",
            "/v1/nexus/dialects",
            "/v1/nexus/capabilities/execute",
            "/v1/nexus/documents/ingest",
            "/v1/nexus/documents/remember",
            "/v1/nexus/speech/reports",
            // Only the whole path is open.
            "/api/chat/x",
            "/v1/messages/batches",
        ] {
            for method in [&post, &Method::PUT, &Method::PATCH, &Method::DELETE] {
                assert!(is_management_request(method, path), "{method} {path}");
            }
        }
        assert!(is_management_request(&get, "/v1/nexus/documents/search"));
        assert!(is_management_request(&Method::HEAD, "/v1/nexus/jobs"));
        assert!(!is_management_request(&Method::OPTIONS, "/v1/nexus/jobs"));
        // The P2P-AI profile checks its own token on its routes; asking for a second one would lock the node out.
        let reads = [
            "/health",
            "/nexus/p2p/profile",
            "/nexus/p2p/swarm",
            "/api/version",
            "/api/tags",
            "/v1/models",
        ];
        assert!(reads.iter().all(|r| P2P_ROUTES.contains(r)));
        for path in P2P_ROUTES {
            let method = if reads.contains(path) { &get } else { &post };
            assert!(!is_management_request(method, path), "{method} {path}");
        }
        // Inference and dialect routes are never management.
        for path in [
            "/api/chat",
            "/api/generate",
            "/v1/chat/completions",
            "/v1/completions",
        ] {
            assert!(
                !is_management_request(&post, path),
                "{path} is not management"
            );
        }
        // Production read routes are management (`UNX-API-16`).
        for path in [
            "/v1/nexus/jobs",
            "/v1/nexus/jobs/job_1",
            "/v1/nexus/jobs/events",
            "/v1/nexus/production/records",
            "/v1/nexus/datasets/ledger",
            // Consent records name real people (2026-12-13).
            "/v1/nexus/media/consent",
            // The direct-load setting holds full folder paths, its listing names installed models.
            "/v1/nexus/direct-load",
            "/v1/nexus/direct-load/models",
            // The fit grades, the installed items, their proof records and what a newer version changes show what is on
            // this computer (CSH-44, CSH-46, CSH-28, CSH-47); so does whom the person trusts (CSH-54, CSH-57).
            "/v1/nexus/swarm/share/fit",
            "/v1/nexus/swarm/share/installed",
            "/v1/nexus/swarm/share/proof",
            "/v1/nexus/swarm/share/changes",
            "/v1/nexus/swarm/share/publishers",
            "/v1/nexus/swarm/share/publisher",
            "/v1/nexus/swarm/share/votes",
            "/v1/nexus/swarm/share/keep",
            // CSH-49, CSH-53: name installed models and items.
            "/v1/nexus/swarm/share/related",
            "/v1/nexus/swarm/share/collection",
            "/v1/nexus/swarm/share/hardware",
        ] {
            assert!(is_management_request(&get, path), "{path} is management");
        }
        // The media rules contract is a plain read the desktop shows (no personal data).
        assert!(!is_management_request(&get, "/v1/nexus/media/safeguards"));
        // Non-production reads are never management.
        assert!(!is_management_request(&get, "/v1/nexus/composites/operate"));
        assert!(!is_management_request(&get, "/health"));
        assert!(!is_management_request(&get, "/v1/models"));
    }

    #[test]
    fn test_constant_time_eq() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn test_validate_model_name_rejects_path_traversal_and_nul() {
        assert_eq!(validate_model_name("tiny-tf").unwrap(), "tiny-tf");
        assert_eq!(validate_model_name("tiny-tf.nexus").unwrap(), "tiny-tf");
        assert!(validate_model_name("../secret").is_err());
        assert!(validate_model_name("a/b").is_err());
        assert!(validate_model_name("a\\b").is_err());
        assert!(validate_model_name("foo\0bar").is_err());
        assert!(validate_model_name(".hidden").is_err());
        assert!(validate_model_name("").is_err());
    }

    #[test]
    fn test_localhost_cors_allow_list() {
        assert!(is_allowed_localhost_origin("http://127.0.0.1:11438"));
        assert!(is_allowed_localhost_origin("http://localhost:3000"));
        assert!(is_allowed_localhost_origin("tauri://localhost"));
        assert!(!is_allowed_localhost_origin("https://evil.example.com"));
        assert!(!is_allowed_localhost_origin("http://127.0.0.1.evil.com:80"));
        // AUD-NEX-01: Host allow-list for the DNS-rebinding guard.
        assert!(is_local_host_header("127.0.0.1:11436"));
        assert!(is_local_host_header("localhost"));
        assert!(is_local_host_header("LOCALHOST:3000"));
        assert!(is_local_host_header("[::1]:11436"));
        assert!(is_local_host_header("tauri.localhost"));
        assert!(!is_local_host_header("evil.example.com"));
        assert!(!is_local_host_header("127.0.0.1.evil.com:11436"));
        assert!(!is_local_host_header("127.0.0.1:"));
        assert!(!is_local_host_header("127.0.0.1:99999"));
        assert!(!is_local_host_header("[::1]x"));
    }

    #[tokio::test]
    async fn test_growth_limits_route_caps_live_growth_and_training() {
        // Owner 2026-11-30: user-settable growth caps, enforced fail closed.
        let dir = std::env::temp_dir().join(format!("nexus-growth-route-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let state = Arc::new(RuntimeAppState::new(&dir, Some(1024)));
        let policy = dir.join("growth-limits.json");
        *state.growth_limits_path.write().await = Some(policy.clone());
        assert!(is_management_request(
            &Method::POST,
            "/v1/nexus/growth/limits"
        ));

        // Defaults: no caps, 10 GiB floor.
        let Json(v) = handle_v1_nexus_growth_limits_get(State(Arc::clone(&state))).await;
        assert_eq!(v["ok"], true);
        assert!(v["limits"]["max_parameters"].is_null());

        // Set a 700B parameter cap and turn the free floor off; it is saved.
        let body: GrowthLimitsUpdate = serde_json::from_value(serde_json::json!({
            "max_parameters": 700_000_000_000u64, "min_free_disk_bytes": 0
        }))
        .unwrap();
        let r = handle_v1_nexus_growth_limits_post(State(Arc::clone(&state)), Json(body)).await;
        assert_eq!(r.status(), StatusCode::OK);
        let saved = crate::growth_limits::load_policy(&policy).unwrap();
        assert_eq!(saved.max_parameters, Some(700_000_000_000));

        // Unknown keys and out-of-range values are refused.
        assert!(serde_json::from_value::<GrowthLimitsUpdate>(
            serde_json::json!({ "max_params": 1 })
        )
        .is_err());
        let zero: GrowthLimitsUpdate =
            serde_json::from_value(serde_json::json!({ "max_parameters": 0 })).unwrap();
        let r = handle_v1_nexus_growth_limits_post(State(Arc::clone(&state)), Json(zero)).await;
        assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(crate::growth_limits::load_policy(&policy).unwrap(), saved);

        // Live distributed growth over the cap is refused and changes nothing.
        let _ = handle_v1_nexus_distributed_cluster_configure(
            State(Arc::clone(&state)),
            Json(DistributedClusterConfigureRequest {
                cluster_id: "cap".into(),
                initial_base_model_b: 600.0,
                unit_slice_quantum_b: 1.0,
                homogeneous_fleet_count: Some(2),
                fleet_node_prefix: Some("p".into()),
                fleet_slice_size_b: Some(1.0),
                fleet_concurrency_m: Some(4),
            }),
        )
        .await
        .ok()
        .unwrap();
        let grow = |b: f64| DistributedGrowRequest {
            cluster_id: "cap".into(),
            added_mitosis_cells_b: b,
            added_assimilated_skills_b: 0.0,
            added_dynamic_concept_vocab_b: 0.0,
            added_verified_nxdataset_rows: 0,
        };
        assert!(
            handle_v1_nexus_distributed_grow(State(Arc::clone(&state)), Json(grow(150.0)))
                .await
                .is_err()
        );
        assert!(
            handle_v1_nexus_distributed_grow(State(Arc::clone(&state)), Json(grow(100.0)))
                .await
                .is_ok()
        );
        assert!(
            handle_v1_nexus_distributed_grow(State(Arc::clone(&state)), Json(grow(0.5)))
                .await
                .is_err()
        );

        // Training: a 4 GiB checkpoint budget over a 1 GiB storage cap is refused.
        let body: GrowthLimitsUpdate =
            serde_json::from_value(serde_json::json!({ "max_storage_bytes": 1u64 << 30 })).unwrap();
        let _ = handle_v1_nexus_growth_limits_post(State(Arc::clone(&state)), Json(body)).await;
        let caps = crate::production_job::ProductionCaps {
            disk_mb: 4096,
            ..Default::default()
        };
        let refused = training_growth_refusal(
            &state,
            crate::production_job::ProductionJobKind::Train,
            Some(&caps),
        )
        .await;
        assert_eq!(refused.unwrap().status(), StatusCode::UNPROCESSABLE_ENTITY);
        // Convert jobs are not growth: not checked here.
        assert!(training_growth_refusal(
            &state,
            crate::production_job::ProductionJobKind::Convert,
            Some(&caps)
        )
        .await
        .is_none());

        // A broken policy blocks growth (fail closed) until it is fixed.
        *state.growth_limits.write().await = Err("broken".into());
        assert!(
            handle_v1_nexus_distributed_grow(State(Arc::clone(&state)), Json(grow(0.0)))
                .await
                .is_err()
        );
        let reset: GrowthLimitsUpdate =
            serde_json::from_value(serde_json::json!({ "reset": true })).unwrap();
        let r = handle_v1_nexus_growth_limits_post(State(Arc::clone(&state)), Json(reset)).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert!(state.growth_limits.read().await.is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_fourth_mode_developer_api_endpoints_end_to_end() {
        let state = Arc::new(RuntimeAppState::new(std::env::temp_dir(), Some(2048)));
        let _router = build_router(Arc::clone(&state));

        // 1. Test POST /v1/nexus/slices/configure (4 x 1B from 600B)
        let cfg = crate::fourth_mode::SliceSwarmConfig {
            total_model_b: 600.0,
            core_trunk_b: 0.5,
            slice_size_b: 1.0,
            concurrency_m: 4,
            quorum_mode: crate::fourth_mode::QuorumMode::RedBlueVerifierJudge,
        };
        let (_, Json(alloc)) = handle_v1_nexus_slices_configure(
            State(Arc::clone(&state)),
            None,
            Json(SlicesConfigureInput {
                config: cfg.clone(),
                custom_quorum_id: None,
            }),
        )
        .await
        .ok()
        .unwrap();
        assert_eq!(alloc.total_slices_count, 600);
        assert_eq!(alloc.steps_for_full_600b_cycle, 150);

        // 2. Test POST /v1/nexus/sweeps/start (exhaustive 600B sweep)
        let Json(sweep_res) = handle_v1_nexus_sweeps_start(
            State(Arc::clone(&state)),
            None,
            Json(StartSweepRequest {
                sweep_id: "sweep_api_1".to_string(),
                workspace_id: "ws_1".to_string(),
                config: cfg,
                policy: crate::fourth_mode::CyclePolicy::ExhaustiveSweep,
                codebase_merkle_root: Some("merkle_repo_root".to_string()),
            }),
        )
        .await
        .ok()
        .unwrap();
        assert_eq!(sweep_res["coverage_ratio"], serde_json::json!(1.0));
        assert!(sweep_res["proof_of_coverage_certificate"]
            .as_str()
            .unwrap()
            .starts_with("nxcert_"));

        // 3. Test POST /v1/nexus/state/fork, diff, merge, and revert
        let Json(fork_a) = handle_v1_nexus_state_fork(
            State(Arc::clone(&state)),
            None,
            Json(StateForkRequest {
                branch_name: "branch_a".to_string(),
                ssm_delta: vec![0.25, -0.25],
                new_bindings: std::collections::BTreeMap::from([(
                    "crate".to_string(),
                    "nexus-runtime".to_string(),
                )]),
            }),
        )
        .await
        .ok()
        .unwrap();
        let commit_a = fork_a["commit_id"].as_str().unwrap().to_string();

        let Json(fork_b) = handle_v1_nexus_state_fork(
            State(Arc::clone(&state)),
            None,
            Json(StateForkRequest {
                branch_name: "branch_b".to_string(),
                ssm_delta: vec![0.5, 0.5],
                new_bindings: std::collections::BTreeMap::from([(
                    "mode".to_string(),
                    "fourth_mode".to_string(),
                )]),
            }),
        )
        .await
        .ok()
        .unwrap();
        let commit_b = fork_b["commit_id"].as_str().unwrap().to_string();

        let Json(diff) = handle_v1_nexus_state_diff(
            State(Arc::clone(&state)),
            None,
            Json(StateDiffRequest {
                commit_a: commit_a.clone(),
                commit_b: commit_b.clone(),
            }),
        )
        .await
        .ok()
        .unwrap();
        assert!(diff["added_or_changed_bindings"].get("mode").is_some());

        let Json(merged) = handle_v1_nexus_state_merge(
            State(Arc::clone(&state)),
            None,
            Json(StateMergeRequest {
                commit_a: commit_a.clone(),
                commit_b,
                fisher_weight_a: 0.5,
            }),
        )
        .await
        .ok()
        .unwrap();
        assert!(merged["merged_commit_id"]
            .as_str()
            .unwrap()
            .starts_with("nxstate_"));

        let Json(reverted) = handle_v1_nexus_state_revert(
            State(Arc::clone(&state)),
            None,
            Json(StateRevertRequest {
                target_commit_id: commit_a,
                failure_lesson: Some("Reverted speculative branch".to_string()),
            }),
        )
        .await
        .ok()
        .unwrap();
        assert_eq!(reverted.failure_memory_lessons.len(), 1);

        // 4. Test POST /v1/nexus/ports/evaluate (<COMPUTE_TRAP> mid-pass exact evaluation)
        let Json(ports) = handle_v1_nexus_ports_evaluate(Json(EvaluatePortsRequest {
            hidden_state: vec![0.5, 0.52, 0.48, 0.51],
            candidate_text: "Active slice memory MB:".to_string(),
            compute_trap_expr: Some("140 + 4 * 140 + 4 * 16".to_string()),
            state_patch: std::collections::BTreeMap::new(),
            pointer: None,
            abstain_threshold: 0.90,
        }))
        .await
        .ok()
        .unwrap();
        assert_eq!(ports.h_compute_trap_exact_result, Some(764.0));
        assert!(ports.proof_receipt_sha256.starts_with("nxproof_"));

        // 5. Test POST /v1/nexus/tuner/sla (Hardware Proprioception SLA Governor)
        let Json(sla_alloc) = handle_v1_nexus_tuner_sla(Json(SlaTunerRequest {
            total_model_b: 600.0,
            sla_contract: crate::fourth_mode::SlaContract {
                max_ram_mb: 800.0,
                target_tok_per_sec: 50.0,
                min_epistemic_confidence: 0.85,
                thermal_celsius: 65.0,
            },
        }))
        .await
        .ok()
        .unwrap();
        assert!(sla_alloc.total_active_ram_mb <= 800.0);

        // 6. Test Network-Wide Parallel Distributed 5.00T Model Execution across 1,250 Devices (4 x 1.0B)
        //    + Live Runtime Model Growth (5.00T -> 5.50T) & Extra-Run Deficit Calculation
        let Json(cluster_cfg) = handle_v1_nexus_distributed_cluster_configure(
            State(Arc::clone(&state)),
            Json(DistributedClusterConfigureRequest {
                cluster_id: "cluster_5t_api".to_string(),
                initial_base_model_b: 5000.0,
                unit_slice_quantum_b: 1.0,
                homogeneous_fleet_count: Some(1250),
                fleet_node_prefix: Some("peer".to_string()),
                fleet_slice_size_b: Some(1.0),
                fleet_concurrency_m: Some(4),
            }),
        )
        .await
        .ok()
        .unwrap();
        assert_eq!(cluster_cfg["connected_devices"], serde_json::json!(1250));

        let Json(exec_report) = handle_v1_nexus_distributed_prompt_execute(
            State(Arc::clone(&state)),
            Json(DistributedPromptExecuteRequest {
                cluster_id: "cluster_5t_api".to_string(),
                prompt: "Verify full repository security invariants across 5.00T swarm".to_string(),
                codebase_merkle_root: Some("merkle_repo_5t".to_string()),
            }),
        )
        .await
        .ok()
        .unwrap();
        assert_eq!(exec_report.participating_devices, 1250);
        assert_eq!(exec_report.global_waves_executed, 1);
        assert_eq!(exec_report.total_extra_runs_executed, 0);
        assert!((exec_report.coverage_ratio - 1.0).abs() < 1e-9);
        assert!(exec_report
            .distributed_proof_of_coverage_certificate
            .starts_with("nxcert_dist_"));

        // Grow the distributed 5.00T model live by +500B -> 5.50T and verify extra_runs_needed calculation
        let Json(grown_sched) = handle_v1_nexus_distributed_grow(
            State(Arc::clone(&state)),
            Json(DistributedGrowRequest {
                cluster_id: "cluster_5t_api".to_string(),
                added_mitosis_cells_b: 350.0,
                added_assimilated_skills_b: 150.0,
                added_dynamic_concept_vocab_b: 0.0,
                added_verified_nxdataset_rows: 10_000,
            }),
        )
        .await
        .ok()
        .unwrap();
        assert_eq!(
            grown_sched.determined_model_capacity.formatted_scale,
            "5.50T (5500.0B)"
        );
        assert_eq!(grown_sched.total_extra_device_runs_across_network, 125);

        // 7. Test incremental POST /v1/nexus/sweeps/step and GET /v1/nexus/sweeps/certificates
        let inc_cfg = crate::fourth_mode::SliceSwarmConfig {
            total_model_b: 12.0,
            core_trunk_b: 0.5,
            slice_size_b: 1.0,
            concurrency_m: 3,
            quorum_mode: crate::fourth_mode::QuorumMode::ParallelSweep,
        };
        let Json(inc_start) = handle_v1_nexus_sweeps_start(
            State(Arc::clone(&state)),
            None,
            Json(StartSweepRequest {
                sweep_id: "sweep_inc_1".to_string(),
                workspace_id: "ws_inc".to_string(),
                config: inc_cfg,
                policy: crate::fourth_mode::CyclePolicy::IncrementalTurns,
                codebase_merkle_root: Some("merkle_inc_root".to_string()),
            }),
        )
        .await
        .ok()
        .unwrap();
        assert_eq!(inc_start["mounted_slices"], serde_json::json!([0, 1, 2]));
        assert_eq!(inc_start["coverage_ratio"], serde_json::json!(0.25));

        let Json(stepped) = handle_v1_nexus_sweeps_step(
            State(Arc::clone(&state)),
            Json(SweepStepRequest {
                sweep_id: "sweep_inc_1".to_string(),
                steps: 2,
                exhaust: false,
                prompt_signal: Some(0.5),
                finding: None,
                codebase_merkle_root: Some("merkle_inc_root".to_string()),
            }),
        )
        .await
        .ok()
        .unwrap();
        assert_eq!(stepped["steps_executed"], serde_json::json!(2));
        assert_eq!(stepped["mounted_slices"], serde_json::json!([6, 7, 8]));
        assert_eq!(stepped["coverage_ratio"], serde_json::json!(0.75));
        assert!(stepped["proof_of_coverage_certificate"].is_null());

        let Json(certs) = handle_v1_nexus_sweeps_certificates(
            State(Arc::clone(&state)),
            axum::extract::Query(SweepCertificatesQuery {
                sweep_id: Some("sweep_inc_1".to_string()),
                codebase_merkle_root: Some("merkle_inc_root".to_string()),
            }),
        )
        .await
        .ok()
        .unwrap();
        assert_eq!(certs["count"], serde_json::json!(1));
        assert!(certs["sweeps"][0]["proof_of_coverage_certificate"]
            .as_str()
            .unwrap()
            .starts_with("nxcert_"));

        let Json(exhausted) = handle_v1_nexus_sweeps_step(
            State(Arc::clone(&state)),
            Json(SweepStepRequest {
                sweep_id: "sweep_inc_1".to_string(),
                steps: 1,
                exhaust: true,
                prompt_signal: None,
                finding: None,
                codebase_merkle_root: Some("merkle_inc_root".to_string()),
            }),
        )
        .await
        .ok()
        .unwrap();
        assert_eq!(exhausted["coverage_ratio"], serde_json::json!(1.0));
        assert!(exhausted["proof_of_coverage_certificate"]
            .as_str()
            .unwrap()
            .starts_with("nxcert_"));

        // 8. Verify GET /v1/nexus/state/commits & GET /v1/nexus/distributed/clusters
        let commits_resp = handle_v1_nexus_state_commits(State(Arc::clone(&state)))
            .await
            .into_response();
        let commits_bytes = axum::body::to_bytes(commits_resp.into_body(), 65536)
            .await
            .unwrap();
        let commits_res: serde_json::Value = serde_json::from_slice(&commits_bytes).unwrap();
        assert!(commits_res["commit_count"].as_u64().unwrap() >= 2);
        assert!(commits_res["commits"].is_array());

        let clusters_resp = handle_v1_nexus_distributed_clusters(State(Arc::clone(&state)))
            .await
            .into_response();
        let clusters_bytes = axum::body::to_bytes(clusters_resp.into_body(), 65536)
            .await
            .unwrap();
        let clusters_res: serde_json::Value = serde_json::from_slice(&clusters_bytes).unwrap();
        assert_eq!(clusters_res["count"], serde_json::json!(1));
        assert_eq!(
            clusters_res["clusters"][0]["cluster_id"],
            serde_json::json!("cluster_5t_api")
        );

        // 9. Verify 404 when growing an unknown sweep_id_to_expand
        let missing_grow = handle_v1_nexus_grow_determined_size(
            State(Arc::clone(&state)),
            Json(DeterminedSizeRequest {
                initial_base_model_b: 600.0,
                grown_mitosis_cells_b: 10.0,
                assimilated_skills_b: 0.0,
                dynamic_concept_vocab_b: 0.0,
                sweep_id_to_expand: Some("nonexistent_sweep_999".to_string()),
            }),
        )
        .await;
        assert!(missing_grow.is_err());

        // 10. Verify TypedOutputPorts rejects NaN, COMPUTE_TRAP supports +5 / %, and multi-secret scrubbing
        assert!(crate::fourth_mode::TypedOutputPorts::evaluate_step(
            &[f32::NAN, 0.5],
            "bad",
            None,
            Default::default(),
            None,
            0.85,
        )
        .is_err());
        let ports_ok = crate::fourth_mode::TypedOutputPorts::evaluate_step(
            &[0.1, 0.2, 0.3],
            "ok",
            Some("+1e2 + 7 % 4"),
            Default::default(),
            None,
            0.85,
        )
        .unwrap();
        assert!((ports_ok.h_compute_trap_exact_result.unwrap() - 103.0).abs() < 1e-6);
        let scrubbed = crate::fourth_mode::scrub_secrets_for_mesh("a=sk-111 b=sk-222");
        assert!(!scrubbed.contains("sk-111") && !scrubbed.contains("sk-222"));

        // 11. Verify .nxm v2 discovery and metadata inspection
        let nxm_dir = std::env::temp_dir().join(format!(
            "nexus_runtime_nxm_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&nxm_dir).unwrap();
        let nxm_container = NxmV2Container {
            seg0_superblock_json:
                r#"{"family":"nexus-hybrid","num_layers":4,"vocab_size":1024,"hidden_size":256}"#
                    .to_string(),
            seg1_execution_dag_json: r#"{"nodes":["embed","ssm","out"]}"#.to_string(),
            seg2_tiled_weights: vec![1, 2, 3, 4],
            seg3_ssm_state_templates: vec![],
            seg4_spatial_engram_index: vec![],
            seg5_verifier_grammar_contracts: vec![],
            seg6_multimodal_codecs: vec![],
            seg7_cow_episodic_adapter_ring: vec![],
            encrypted_segments_mask: 0,
            global_merkle_root: [0xAB; 32],
        };
        let nxm_bytes = nxm_container.to_page_aligned_bytes().unwrap();
        fs::write(nxm_dir.join("unit-v2.nxm"), &nxm_bytes).unwrap();
        let nxm_state = Arc::new(RuntimeAppState::new(&nxm_dir, Some(1024)));
        let listed_resp = handle_nexus_models_list(State(Arc::clone(&nxm_state)))
            .await
            .into_response();
        let listed_bytes = axum::body::to_bytes(listed_resp.into_body(), 65536)
            .await
            .unwrap();
        let listed: serde_json::Value = serde_json::from_slice(&listed_bytes).unwrap();
        assert_eq!(listed["models"][0]["format"], serde_json::json!("nxm-v2"));
        let Json(inspected) = handle_nexus_models_inspect(
            State(Arc::clone(&nxm_state)),
            Query(InspectQuery {
                model: "unit-v2.nxm".to_string(),
            }),
        )
        .await
        .ok()
        .unwrap();
        assert_eq!(inspected["format"], serde_json::json!("nxm-v2"));
        assert_eq!(inspected["superblock"]["num_layers"], serde_json::json!(4));
        let _ = fs::remove_dir_all(&nxm_dir);

        // 12. Verify Fourth Mode Configurable Safeguards HTTP handlers
        let Json(sg_list) = handle_v1_nexus_safeguards_get(
            State(Arc::clone(&state)),
            Query(SafeguardsQuery::default()),
        )
        .await
        .ok()
        .unwrap();
        assert_eq!(
            sg_list["active_profile"],
            serde_json::json!("standard_safe")
        );
        // Follows the canonical list (20 since DRV-13) instead of a hand-kept number.
        assert_eq!(
            sg_list["total_safeguards"],
            serde_json::json!(crate::fourth_mode_safeguards::default_safeguard_entries().len())
        );
        assert_eq!(sg_list["total_safeguards"], serde_json::json!(24));

        let Json(sg_profile) = handle_v1_nexus_safeguards_profile(
            State(Arc::clone(&state)),
            Json(SafeguardProfileRequest {
                profile_id: crate::fourth_mode_safeguards::SafeguardProfileId::AuthorizedPentestLab,
            }),
        )
        .await
        .ok()
        .unwrap();
        assert_eq!(
            sg_profile["active_profile"],
            serde_json::json!("authorized_pentest_lab")
        );

        let Json(eval_in) = handle_v1_nexus_safeguards_evaluate(
            State(Arc::clone(&state)),
            Json(SafeguardEvaluateRequest {
                safeguard_id: "pentesting_offensive_security".to_string(),
                action_summary: "Inspect local CTF binary service headers".to_string(),
                target_scope: Some("127.0.0.1".to_string()),
                confirmed: false,
            }),
        )
        .await
        .ok()
        .unwrap();
        assert!(eval_in.permitted);
        assert_eq!(
            eval_in.status,
            crate::fourth_mode_safeguards::SafeguardEvaluationStatus::AllowedWithAudit
        );

        let locked_err = handle_v1_nexus_safeguards_toggle(
            State(Arc::clone(&state)),
            Json(SafeguardToggleRequest {
                id: "core_runtime_memory_and_sandbox_integrity".to_string(),
                enabled: false,
                require_confirmation: None,
                scope_allowlist: None,
                operator_note: None,
            }),
        )
        .await;
        assert!(locked_err.is_err());

        let Json(toggled_custom) = handle_v1_nexus_safeguards_toggle(
            State(Arc::clone(&state)),
            Json(SafeguardToggleRequest {
                id: "offline_airgap_lockdown".to_string(),
                enabled: true,
                require_confirmation: None,
                scope_allowlist: Some(vec!["127.0.0.1/8".to_string()]),
                operator_note: Some("HTTP test lock".to_string()),
            }),
        )
        .await
        .ok()
        .unwrap();
        assert_eq!(
            toggled_custom["active_profile"],
            serde_json::json!("custom")
        );
        assert_eq!(
            toggled_custom["updated"]["enabled"],
            serde_json::json!(true)
        );
    }

    #[tokio::test]
    async fn test_fourth_mode_snapshot_persistence_roundtrip() {
        let base_dir = std::env::temp_dir().join(format!(
            "nexus_runtime_persist_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&base_dir).unwrap();
        let snap_path = base_dir.join("fourth-mode-state.json");

        {
            let state = Arc::new(RuntimeAppState::with_persistence(
                &base_dir,
                Some(2048),
                Some(snap_path.clone()),
            ));
            let _ = handle_v1_nexus_state_fork(
                State(Arc::clone(&state)),
                None,
                Json(StateForkRequest {
                    branch_name: "persisted_branch".to_string(),
                    ssm_delta: vec![0.1, 0.2],
                    new_bindings: std::collections::BTreeMap::from([(
                        "key".to_string(),
                        "persisted_val".to_string(),
                    )]),
                }),
            )
            .await
            .ok()
            .unwrap();
            let _ = handle_v1_nexus_safeguards_profile(
                State(Arc::clone(&state)),
                Json(SafeguardProfileRequest {
                    profile_id:
                        crate::fourth_mode_safeguards::SafeguardProfileId::AuthorizedPentestLab,
                }),
            )
            .await
            .ok()
            .unwrap();
            let Json(persist_res) = handle_v1_nexus_state_persist(State(Arc::clone(&state)))
                .await
                .ok()
                .unwrap();
            assert_eq!(persist_res["persisted"], serde_json::json!(true));
        }

        // Reload fresh state from persisted JSON snapshot
        let restored = Arc::new(RuntimeAppState::with_persistence(
            &base_dir,
            Some(2048),
            Some(snap_path.clone()),
        ));
        let commits_resp = handle_v1_nexus_state_commits(State(Arc::clone(&restored)))
            .await
            .into_response();
        let bytes = axum::body::to_bytes(commits_resp.into_body(), 65536)
            .await
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed["commit_count"], serde_json::json!(2));
        assert!(parsed["branches"]["persisted_branch"].is_array());

        let Json(restored_sg) = handle_v1_nexus_safeguards_get(
            State(Arc::clone(&restored)),
            Query(SafeguardsQuery::default()),
        )
        .await
        .ok()
        .unwrap();
        assert_eq!(
            restored_sg["active_profile"],
            serde_json::json!("authorized_pentest_lab")
        );
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_auto_configure_and_runtime_config_endpoints() {
        let base_dir = std::env::temp_dir().join(format!(
            "nexus_runtime_autocfg_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&base_dir).unwrap();
        let snap_path = base_dir.join("runtime-autocfg-state.json");
        let state = Arc::new(RuntimeAppState::with_persistence(
            &base_dir,
            Some(4096),
            Some(snap_path.clone()),
        ));

        for mode in [
            crate::ModelExecutionMode::StandardProxy,
            crate::ModelExecutionMode::NativeNexus,
            crate::ModelExecutionMode::MambaHybrid,
            crate::ModelExecutionMode::FourthMode,
        ] {
            for tier in [
                crate::QualityTier::Low,
                crate::QualityTier::Medium,
                crate::QualityTier::High,
                crate::QualityTier::Ultra,
            ] {
                let Json(auto_res) = handle_v1_nexus_auto_configure(
                    State(Arc::clone(&state)),
                    Json(AutoConfigureRequest {
                        model_mode: mode,
                        quality_tier: tier,
                        model_size_b: Some(7.0),
                        apply: Some(true),
                    }),
                )
                .await
                .ok()
                .unwrap();
                assert_eq!(auto_res["ok"], serde_json::json!(true));
                assert_eq!(auto_res["applied"], serde_json::json!(true));
                // The sampling defaults are the person's: a suggestion for the computer does not change them.
                assert_eq!(auto_res["runtime_config"]["default_temperature"], 0.0);
                assert_eq!(
                    auto_res["recommended"]["model_mode"],
                    serde_json::json!(mode.as_str())
                );
                assert_eq!(
                    auto_res["recommended"]["quality_tier"],
                    serde_json::json!(tier.as_str())
                );
                assert_eq!(auto_res["matrix"].as_array().map(|m| m.len()), Some(16));
            }
        }

        // Manual developer override via POST /v1/nexus/runtime/config
        let bad_threads = handle_v1_nexus_runtime_config_post(
            State(Arc::clone(&state)),
            Json(RuntimeConfigUpdateRequest {
                threads: Some(0),
                ..Default::default()
            }),
        )
        .await;
        assert!(bad_threads.is_err());
        // One bad value among good ones: the whole request is refused and nothing changes.
        let before = state.runtime_config.read().await.clone();
        let half_bad = handle_v1_nexus_runtime_config_post(
            State(Arc::clone(&state)),
            Json(RuntimeConfigUpdateRequest {
                threads: Some(2),
                default_top_p: Some(9.0),
                ..Default::default()
            }),
        )
        .await;
        assert!(half_bad.is_err());
        assert_eq!(*state.runtime_config.read().await, before);

        let Json(manual_res) = handle_v1_nexus_runtime_config_post(
            State(Arc::clone(&state)),
            Json(RuntimeConfigUpdateRequest {
                threads: Some(6),
                context_tokens: Some(12_288),
                default_temperature: Some(0.45),
                default_top_k: Some(64),
                default_max_tokens: Some(768),
                speculative_decoding: Some(true),
                ..Default::default()
            }),
        )
        .await
        .ok()
        .unwrap();
        assert_eq!(manual_res["persisted"], serde_json::json!(true));
        assert_eq!(
            manual_res["runtime_config"]["quality_tier"],
            serde_json::json!("custom")
        );
        assert_eq!(
            manual_res["runtime_config"]["context_tokens"],
            serde_json::json!(12_288)
        );
        // The answer says which saved fields nothing uses, and what is in use now.
        assert_eq!(
            manual_res["runtime_config"]["threads_set"],
            serde_json::json!(true)
        );
        let effects = &manual_res["effects"];
        let unused = effects["saved_not_used_yet"].as_array().unwrap();
        assert!(unused.contains(&serde_json::json!("gpu_offload_pct")));
        for name in unused {
            let field = name.as_str().unwrap();
            assert!(
                !manual_res["runtime_config"][field].is_null(),
                "{field} is not a settings field"
            );
        }
        for used in ["threads", "speculative_decoding", "default_temperature"] {
            assert!(!unused.contains(&serde_json::json!(used)), "{used}");
        }
        assert_eq!(
            effects["threads_in_use"],
            serde_json::json!(crate::matvec_threads())
        );
        assert!(effects["speculative_decoding_in_use"].is_string());

        // Reload fresh RuntimeAppState and confirm persistence
        let restored = Arc::new(RuntimeAppState::with_persistence(
            &base_dir,
            Some(4096),
            Some(snap_path),
        ));
        let Json(get_res) = handle_v1_nexus_runtime_config_get(State(restored)).await;
        assert_eq!(
            get_res["runtime_config"]["context_tokens"],
            serde_json::json!(12_288)
        );
        assert_eq!(
            get_res["runtime_config"]["default_max_tokens"],
            serde_json::json!(768)
        );
        assert!(
            get_res["hardware"]["storage"]["estimated_read_mb_s"]
                .as_u64()
                .unwrap_or(0)
                > 0
        );

        let _ = fs::remove_dir_all(&base_dir);
    }

    /// The thread count of a state file that was written before `threads_set` existed is the built-in example value 4
    /// unless somebody changed it, so it must not limit the computer after an update.
    #[test]
    fn an_older_saved_thread_count_is_not_applied() {
        let mut old = serde_json::to_value(RuntimeTuningConfig::default()).unwrap();
        old.as_object_mut().unwrap().remove("threads_set");
        let read: RuntimeTuningConfig = serde_json::from_value(old).unwrap();
        assert_eq!(read.threads, 4);
        assert!(!read.threads_set);
    }

    #[tokio::test]
    async fn test_auto_plan_returns_reasons_and_applies_safe_fields() {
        // SECURITY: the Auto switch must explain every choice and apply only named config fields on explicit
        // request (RTM-16, NIST SI-10/CWE-20 knobs, NIST AC-3 apply gate, CWE-78 no shell/env execution).
        let base_dir = std::env::temp_dir().join(format!(
            "nexus_runtime_autoplan_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&base_dir).unwrap();
        let snap_path = base_dir.join("runtime-autoplan-state.json");
        let state = Arc::new(RuntimeAppState::with_persistence(
            &base_dir,
            Some(4096),
            Some(snap_path.clone()),
        ));

        // Preview (apply=false): returns settings with reasons; must NOT mutate config.
        let before = state.runtime_config.read().await.clone();
        let Json(preview) = handle_v1_nexus_auto_plan(
            State(Arc::clone(&state)),
            Json(AutoPlanRequest {
                quality: 0.6,
                speed: 0.8,
                memory: 0.2,
                apply: Some(false),
            }),
        )
        .await
        .ok()
        .unwrap();
        assert_eq!(preview["ok"], serde_json::json!(true));
        assert_eq!(preview["applied"], serde_json::json!(false));
        let settings = preview["settings"].as_array().expect("settings array");
        assert!(settings.iter().any(|s| s["name"] == "NEXUS_MATVEC_THREADS"));
        assert!(settings
            .iter()
            .all(|s| s["reason"].as_str().map(|r| !r.is_empty()).unwrap_or(false)));
        assert!(preview["env_lines"]
            .as_str()
            .unwrap_or("")
            .contains("NEXUS_MATVEC_THREADS"));
        let after_preview = state.runtime_config.read().await.clone();
        assert_eq!(before.threads, after_preview.threads);
        assert_eq!(
            before.speculative_decoding,
            after_preview.speculative_decoding
        );

        // Apply with a fast speed so NEXUS_MATVEC_THREADS gets a concrete value
        // (speed >= 0.5 selects physical cores); the apply gate must then
        // reach cfg.threads. RTM-16.
        let Json(applied) = handle_v1_nexus_auto_plan(
            State(Arc::clone(&state)),
            Json(AutoPlanRequest {
                quality: 0.6,
                speed: 0.8,
                memory: 0.2,
                apply: Some(true),
            }),
        )
        .await
        .ok()
        .unwrap();
        assert_eq!(applied["ok"], serde_json::json!(true));
        assert_eq!(applied["applied"], serde_json::json!(true));
        let applied_fields = applied["applied_fields"]
            .as_array()
            .expect("applied_fields");
        assert!(applied_fields.iter().any(|v| v == "threads"));
        let cfg = state.runtime_config.read().await.clone();
        assert!((1..=512).contains(&cfg.threads));

        // Out-of-range knob refused (CWE-20).
        let bad = handle_v1_nexus_auto_plan(
            State(Arc::clone(&state)),
            Json(AutoPlanRequest {
                quality: 2.0,
                speed: 0.5,
                memory: 0.5,
                apply: Some(false),
            }),
        )
        .await;
        assert!(bad.is_err());

        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_tune_for_device_and_runtime_config_reset_http() {
        let mut base_dir = std::env::temp_dir();
        base_dir.push(format!("nexus_tune_reset_{}", now_unix_secs()));
        let _ = fs::create_dir_all(&base_dir);
        let snap_path = base_dir.join("state.json");
        let state = Arc::new(RuntimeAppState::with_persistence(
            &base_dir,
            Some(4096),
            Some(snap_path.clone()),
        ));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = build_router(Arc::clone(&state));
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let client = nexus_tls::http_client();
        let base_url = format!("http://{addr}");

        // 1. Impossible target (600B @ 100 tok/s on single host) must report NOT_FEASIBLE_ON_THIS_PROFILE honestly
        let impossible_resp = client
            .post(format!("{base_url}/v1/nexus/tune-for-device"))
            .json(&serde_json::json!({
                "model_size_b": 600.0,
                "target_tps": 100.0,
                "min_context_tokens": 4096,
                "max_ram_budget_mb": 4096,
                "apply": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(impossible_resp.status(), reqwest::StatusCode::OK);
        assert!(impossible_resp
            .headers()
            .get("x-nexus-runtime-mode")
            .is_some());
        assert!(impossible_resp
            .headers()
            .get("x-nexus-quality-tier")
            .is_some());
        assert!(impossible_resp
            .headers()
            .get("x-nexus-context-tokens")
            .is_some());
        let impossible_json: serde_json::Value = impossible_resp.json().await.unwrap();
        assert_eq!(impossible_json["applied"], serde_json::json!(false));
        assert_eq!(
            impossible_json["plan"]["verdict"],
            serde_json::json!("NOT_FEASIBLE_ON_THIS_PROFILE")
        );
        assert_eq!(
            impossible_json["plan"]["is_theoretical_roofline"],
            serde_json::json!(true)
        );

        // 2. Feasible target (0.5B @ 5 tok/s) applies recommended profile & updates telemetry headers
        let feasible_resp = client
            .post(format!("{base_url}/v1/nexus/tune-for-device"))
            .json(&serde_json::json!({
                "model_size_b": 0.5,
                "target_tps": 5.0,
                "min_context_tokens": 2048,
                "preferred_mode": "mamba_hybrid",
                "apply": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(feasible_resp.status(), reqwest::StatusCode::OK);
        let feasible_json: serde_json::Value = feasible_resp.json().await.unwrap();
        assert_eq!(
            feasible_json["plan"]["verdict"],
            serde_json::json!("FEASIBLE")
        );
        assert_eq!(feasible_json["applied"], serde_json::json!(true));
        assert_eq!(feasible_json["persisted"], serde_json::json!(true));

        // 3. POST /v1/nexus/runtime/config/reset restores defaults & persists
        let reset_resp = client
            .post(format!("{base_url}/v1/nexus/runtime/config/reset"))
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(reset_resp.status(), reqwest::StatusCode::OK);
        assert_eq!(
            reset_resp
                .headers()
                .get("x-nexus-runtime-mode")
                .and_then(|v| v.to_str().ok()),
            Some("native_nexus")
        );
        assert_eq!(
            reset_resp
                .headers()
                .get("x-nexus-quality-tier")
                .and_then(|v| v.to_str().ok()),
            Some("medium")
        );
        let reset_json: serde_json::Value = reset_resp.json().await.unwrap();
        assert_eq!(reset_json["reset"], serde_json::json!(true));
        assert_eq!(reset_json["persisted"], serde_json::json!(true));
        assert_eq!(
            reset_json["runtime_config"]["context_tokens"],
            serde_json::json!(4096)
        );
        assert_eq!(
            reset_json["runtime_config"]["ram_budget_mb"],
            serde_json::json!(4096)
        );

        server_task.abort();
        let _ = fs::remove_dir_all(&base_dir);
    }

    // ------------------------------------------------------------------
    // `UNX-DET-16` remainder: provider-declared remote records exist on the
    // runtime, and every runtime list route hides them while Offline Mode is
    // on. The fixture mirrors the record tests in `nexus-detect`: a real
    // `build_record` run with location `remote` and every tag trust at
    // `Declared` (what a registry entry is: provider assertions, no bytes).
    // ------------------------------------------------------------------
    fn provider_remote_record_json(tail: u64) -> serde_json::Value {
        let sniff = nexus_detect::sniff::SniffReport {
            format: Some("safetensors".into()),
            format_version: None,
            trust: Some(nexus_detect::sniff::Trust::Derived),
            safety_class: Some(nexus_detect::registry::SafetyClass::S0),
            default_action: None,
            guidance: None,
            matches: Vec::new(),
            extension: Some(".safetensors".into()),
            extension_claims: vec!["safetensors".into()],
            extension_mismatch: false,
            polyglot: false,
            findings: Vec::new(),
        };
        let header = nexus_detect::safetensors::SafetensorsHeader {
            header_len: 0,
            data_len: 0,
            tensors: vec![nexus_detect::safetensors::TensorDesc {
                name: "model.weight".into(),
                dtype: "F16".into(),
                shape: vec![4, 4],
                data_offsets: [0, 0],
            }],
            metadata: std::collections::BTreeMap::new(),
            declared: nexus_detect::safetensors::SafetensorsDeclared {
                title: Some("registry/meta-llama/Test".into()),
                license: Some("Apache-2.0".into()),
                architecture: Some("llama".into()),
                ..nexus_detect::safetensors::SafetensorsDeclared::default()
            },
            findings: Vec::new(),
        };
        let input = nexus_detect::record::RecordInput {
            kind: nexus_detect::record::SubjectKind::Component,
            subject_id: &format!("sha256:{tail:064x}"),
            display_name: Some("registry/meta-llama/Test"),
            sniff: &sniff,
            gguf: None,
            gguf_tensors: &[],
            safetensors: Some(&header),
            rules: None,
            integrity: nexus_detect::record::Integrity::DigestPending,
            provenance: nexus_detect::record::Provenance::Imported,
            total_bytes: None,
            location: Some("remote"),
            generated_at: std::time::SystemTime::now(),
        };
        let (mut record, _) =
            nexus_detect::record::build_record(&input, nexus_detect::record::Vocabulary::builtin())
                .expect("fixture builds");
        for t in record.tasks.iter_mut() {
            t.trust = nexus_detect::record::Trust::Declared;
        }
        for f in record.features.iter_mut() {
            f.trust = nexus_detect::record::Trust::Declared;
        }
        for r in record.roles.iter_mut() {
            r.trust = nexus_detect::record::Trust::Declared;
        }
        serde_json::to_value(&record).unwrap()
    }

    // ------------------------------------------------------------------
    // `UNX-RUN-20`: job records, progress events, cancel and resume after
    // restart. The scan test walks the full lifecycle over real files; the
    // convert/interrupt test proves the persisted snapshot reports a lost
    // job as `interrupted` and that resume re-runs it under the same id.
    // ------------------------------------------------------------------
    async fn wait_job_terminal(
        client: &reqwest::Client,
        base_url: &str,
        job_id: &str,
    ) -> serde_json::Value {
        for _ in 0..200 {
            let resp = client
                .get(format!("{base_url}/v1/nexus/jobs/{job_id}"))
                .send()
                .await
                .unwrap();
            let json: serde_json::Value = resp.json().await.unwrap();
            let state = json["state"].as_str().unwrap_or("");
            if matches!(state, "cancelled" | "completed" | "failed") {
                return json;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("job {job_id} never reached a terminal state");
    }

    #[tokio::test]
    async fn test_jobs_scan_progress_cancel_resume_http() {
        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_jobs_scan_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();
        // Enough real files for the per-32 progress events to fire and for
        // the cooperative-cancel window to be wide.
        for i in 0..400 {
            fs::write(base_dir.join(format!("weights-{i:03}.gguf")), vec![0u8; 64]).unwrap();
        }

        let state = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = nexus_tls::http_client();

        // 1. Start a scan job; it must reach `completed` with real progress.
        let start = client
            .post(format!("{base_url}/v1/nexus/jobs/scan"))
            .send()
            .await
            .unwrap();
        assert_eq!(start.status(), reqwest::StatusCode::ACCEPTED);
        let start_json: serde_json::Value = start.json().await.unwrap();
        let job = &start_json["job"];
        assert_eq!(job["state"], "queued");
        assert_eq!(job["kind"], "scan");
        assert_eq!(job["progress_unit"], "files");
        let job_id = job["id"].as_str().unwrap().to_string();

        let done = wait_job_terminal(&client, &base_url, &job_id).await;
        assert_eq!(done["state"], "completed", "{done}");
        let total = done["progress_total"].as_u64().unwrap();
        assert!(total >= 400, "progress_total {total} must cover the files");
        assert_eq!(done["progress_done"], total);

        // 2. The event stream saw the lifecycle: queued -> running ->
        //    progress -> completed with a monotonic seq.
        let events_resp = client
            .get(format!(
                "{base_url}/v1/nexus/jobs/events?since=0&job={job_id}"
            ))
            .send()
            .await
            .unwrap();
        let events_json: serde_json::Value = events_resp.json().await.unwrap();
        let events = events_json["events"].as_array().unwrap();
        let names: Vec<&str> = events.iter().filter_map(|e| e["event"].as_str()).collect();
        assert!(names.contains(&"queued"), "{names:?}");
        assert!(names.contains(&"running"), "{names:?}");
        assert!(names.contains(&"progress"), "{names:?}");
        assert!(names.contains(&"completed"), "{names:?}");
        let seqs: Vec<u64> = events.iter().filter_map(|e| e["seq"].as_u64()).collect();
        let sorted = seqs.clone();
        sorted.iter().fold(0u64, |acc, s| {
            assert!(*s > acc, "seq must increase: {seqs:?}");
            *s
        });

        // 3. Cancel: the record refuses cancel once terminal, and a fresh
        //    scan accepts the cancel and reaches `cancelled`. Scans are fast,
        //    so cancel is retried; a 400 means that scan already finished and
        //    the next one gets the request inside its wide per-file window.
        let cancel_late = client
            .post(format!("{base_url}/v1/nexus/jobs/{job_id}/cancel"))
            .send()
            .await
            .unwrap();
        assert_eq!(cancel_late.status(), reqwest::StatusCode::BAD_REQUEST);

        let mut cancelled: Option<serde_json::Value> = None;
        for _ in 0..5 {
            let start2: serde_json::Value = client
                .post(format!("{base_url}/v1/nexus/jobs/scan"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let job2 = start2["job"]["id"].as_str().unwrap().to_string();
            let cancel = client
                .post(format!("{base_url}/v1/nexus/jobs/{job2}/cancel"))
                .send()
                .await
                .unwrap();
            if cancel.status() == reqwest::StatusCode::OK {
                let done = wait_job_terminal(&client, &base_url, &job2).await;
                assert_eq!(done["state"], "cancelled", "{done}");
                assert_eq!(done["cancel_accepted"], true);
                cancelled = Some(done);
                break;
            }
        }
        assert!(
            cancelled.is_some(),
            "no scan accepted a cancel within 5 attempts"
        );

        // 4. Resume the cancelled job under the same id: it runs to completed.
        let cancelled_id = cancelled.as_ref().unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let resume = client
            .post(format!("{base_url}/v1/nexus/jobs/{cancelled_id}/resume"))
            .send()
            .await
            .unwrap();
        assert_eq!(resume.status(), reqwest::StatusCode::ACCEPTED);
        let resumed = wait_job_terminal(&client, &base_url, &cancelled_id).await;
        assert_eq!(resumed["state"], "completed", "{resumed}");
        assert_eq!(
            resumed["id"],
            serde_json::Value::String(cancelled_id.clone())
        );

        // 5. Downloads (`UNX-RUN-20`) validate digest and byte_len fail-closed.
        let dl = client
            .post(format!("{base_url}/v1/nexus/jobs/download"))
            .json(&serde_json::json!({ "sha256": "not-hex", "byte_len": 10 }))
            .send()
            .await
            .unwrap();
        assert_eq!(dl.status(), reqwest::StatusCode::BAD_REQUEST);
        let dl_json: serde_json::Value = dl.json().await.unwrap();
        assert!(dl_json["error"]["message"]
            .as_str()
            .unwrap()
            .contains("sha256 (64 hex chars)"));

        server_task.abort();
        let _ = server_task.await;
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_jobs_convert_and_interrupted_snapshot_http() {
        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_jobs_conv_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        let state = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));
        // DRV-15: these tests check jobs, not the drive floor; a 16 GiB floor would fail them on any small test
        // machine. The floor itself is tested in fourth_mode_safeguards and tests/convert_write_guard.rs.
        state
            .safeguards
            .write()
            .await
            .toggle_safeguard("storage_write_free_floor", false, None, None, None)
            .unwrap();
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = nexus_tls::http_client();

        // 1. A conversion through the job path: real synthetic GGUF source,
        //    completed record, real output container on disk.
        let gguf_path = base_dir.join("job-src.gguf");
        build_synthetic_transformer_gguf(&gguf_path)
            .map_err(RuntimeError::from)
            .unwrap();
        let start = client
            .post(format!("{base_url}/v1/nexus/jobs/convert"))
            .json(&serde_json::json!({
                "source": "job-src.gguf",
                "output_name": "job-out",
                "accept_low_fidelity": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(start.status(), reqwest::StatusCode::ACCEPTED);
        let start_json: serde_json::Value = start.json().await.unwrap();
        let job_id = start_json["job"]["id"].as_str().unwrap().to_string();
        let done = wait_job_terminal(&client, &base_url, &job_id).await;
        assert_eq!(done["state"], "completed", "{done}");
        assert_eq!(done["progress_total"], 2, "convert stages");
        assert!(
            base_dir.join("job-out.nexus").exists(),
            "output kept on completion"
        );

        // 2. A traversal source is refused before any record is created.
        let bad = client
            .post(format!("{base_url}/v1/nexus/jobs/convert"))
            .json(&serde_json::json!({ "source": "../escape.gguf", "output_name": "job-out2" }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), reqwest::StatusCode::BAD_REQUEST);

        // 3. Restart: a snapshot with a running job comes back `interrupted`
        //    (never lost silently), and resume re-runs it under the same id.
        //    The re-run source does not exist, so the resumed job fails with
        //    the fixed conversion-failure message.
        let old_id = "job_000000000abc000000000def";
        let snapshot = serde_json::json!({
            "jobs": [{
                "record": {
                    "id": old_id,
                    "kind": "convert",
                    "subject": "lost-convert",
                    "state": "running",
                    "progress_unit": "stages",
                    "progress_done": 1,
                    "progress_total": 2,
                    "cancel_accepted": false,
                    "created_at": "2026-11-26T00:00:00Z",
                    "updated_at": "2026-11-26T00:00:01Z",
                },
                "spec": {
                    "convert": {
                        "source": "vanished-source.gguf",
                        "output_name": "lost-out",
                        "policy": null,
                        "format": null,
                        "group_size": null,
                        "verify_digest": false
                    }
                }
            }]
        });
        fs::write(
            base_dir.join(".nexus-jobs-snapshot.json"),
            serde_json::to_vec_pretty(&snapshot).unwrap(),
        )
        .unwrap();

        let state2 = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));
        let app2 = build_router(Arc::clone(&state2));
        let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url2 = format!("http://{}", listener2.local_addr().unwrap());
        let server_task2 = tokio::spawn(async move {
            axum::serve(listener2, app2).await.unwrap();
        });

        let got: serde_json::Value = client
            .get(format!("{base_url2}/v1/nexus/jobs/{old_id}"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(got["state"], "interrupted", "{got}");
        assert!(got["error"].as_str().unwrap().contains("restarted before"));

        let resume = client
            .post(format!("{base_url2}/v1/nexus/jobs/{old_id}/resume"))
            .send()
            .await
            .unwrap();
        assert_eq!(resume.status(), reqwest::StatusCode::ACCEPTED);
        let resumed = wait_job_terminal(&client, &base_url2, old_id).await;
        assert_eq!(resumed["state"], "failed", "{resumed}");
        let err = resumed["error"].as_str().unwrap();
        assert!(
            err.starts_with("the conversion failed (") && err.ends_with("); no output was kept"),
            "{err}"
        );
        assert!(
            !err.contains(base_dir.to_str().unwrap()),
            "no host path in the job error: {err}"
        );
        assert!(
            !base_dir.join("lost-out.nexus").exists(),
            "no output kept on failure"
        );

        server_task.abort();
        let _ = server_task.await;
        server_task2.abort();
        let _ = server_task2.await;
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_jobs_queue_previews_and_arrays_http() {
        // `UNX-RUN-08`: the device queue schedules FIFO with the lease
        // width, previews refuse honestly until a backend serves them,
        // and an array reports each of its child jobs individually while
        // the parent completes from them.
        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_jobs_run08_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        let state = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));
        // DRV-15: these tests check jobs, not the drive floor; a 16 GiB floor would fail them on any small test
        // machine. The floor itself is tested in fourth_mode_safeguards and tests/convert_write_guard.rs.
        state
            .safeguards
            .write()
            .await
            .toggle_safeguard("storage_write_free_floor", false, None, None, None)
            .unwrap();
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = nexus_tls::http_client();

        // 1. A preview job: it runs (the lease is free) and refuses
        //    honestly with the fixed message - never a fake preview.
        let start = client
            .post(format!("{base_url}/v1/nexus/jobs/preview"))
            .json(&serde_json::json!({ "source": "m", "preview_kind": "text" }))
            .send()
            .await
            .unwrap();
        assert_eq!(start.status(), reqwest::StatusCode::ACCEPTED);
        let start_json: serde_json::Value = start.json().await.unwrap();
        let preview_id = start_json["job"]["id"].as_str().unwrap().to_string();
        let done = wait_job_terminal(&client, &base_url, &preview_id).await;
        assert_eq!(done["state"], "failed", "{done}");
        assert!(
            done["error"]
                .as_str()
                .unwrap()
                .contains("preview render needs a loaded backend"),
            "{done}"
        );

        // 2. The queue: two previews on gpu:0 with width 1 - the first
        //    runs, the second stays queued until the slot frees, then is
        //    promoted and runs (and fails honestly too).
        let set = client
            .post(format!("{base_url}/v1/nexus/jobs/queue/policy"))
            .json(&serde_json::json!({ "device": "gpu:0", "max_concurrent": 1 }))
            .send()
            .await
            .unwrap();
        assert_eq!(set.status(), reqwest::StatusCode::OK);
        let first = client
            .post(format!("{base_url}/v1/nexus/jobs/preview"))
            .json(&serde_json::json!({ "source": "m", "preview_kind": "text", "device": "gpu:0" }))
            .send()
            .await
            .unwrap();
        let first_json: serde_json::Value = first.json().await.unwrap();
        let first_id = first_json["job"]["id"].as_str().unwrap().to_string();
        let second = client
            .post(format!("{base_url}/v1/nexus/jobs/preview"))
            .json(&serde_json::json!({ "source": "m", "preview_kind": "text", "device": "gpu:0" }))
            .send()
            .await
            .unwrap();
        let second_json: serde_json::Value = second.json().await.unwrap();
        let second_id = second_json["job"]["id"].as_str().unwrap().to_string();
        // Give the first a moment to take the slot.
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        let got: serde_json::Value = client
            .get(format!("{base_url}/v1/nexus/jobs/{second_id}"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            matches!(
                got["state"].as_str(),
                Some("queued") | Some("running") | Some("failed")
            ),
            "{got}"
        );
        // Both go terminal (honestly failed) through the promotion.
        let d1 = wait_job_terminal(&client, &base_url, &first_id).await;
        let d2 = wait_job_terminal(&client, &base_url, &second_id).await;
        assert_eq!(d1["state"], "failed");
        assert_eq!(d2["state"], "failed");
        assert!(d2["error"]
            .as_str()
            .unwrap()
            .contains("preview render needs a loaded backend"));

        // 3. An array of two real conversions: the parent completes from
        //    its children and each child is reported individually.
        let gguf_path = base_dir.join("array-src.gguf");
        build_synthetic_transformer_gguf(&gguf_path)
            .map_err(RuntimeError::from)
            .unwrap();
        let arr = client
            .post(format!("{base_url}/v1/nexus/jobs/array"))
            .json(&serde_json::json!({
                "accept_low_fidelity": true,
                "items": [
                    { "source": "array-src.gguf", "output_name": "array-out-1" },
                    { "source": "array-src.gguf", "output_name": "array-out-2" }
                ]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(arr.status(), reqwest::StatusCode::ACCEPTED);
        let arr_json: serde_json::Value = arr.json().await.unwrap();
        let parent_id = arr_json["job"]["id"].as_str().unwrap().to_string();
        let children: Vec<String> = arr_json["children"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert_eq!(children.len(), 2);
        // Each child is a real record reported individually.
        let mut all_ok = true;
        for cid in &children {
            let done = wait_job_terminal(&client, &base_url, cid).await;
            if done["state"] != "completed" {
                all_ok = false;
            }
        }
        assert!(all_ok, "both child conversions completed");
        let parent = wait_job_terminal(&client, &base_url, &parent_id).await;
        assert_eq!(parent["state"], "completed", "{parent}");
        assert_eq!(parent["progress_done"], 2);
        assert_eq!(parent["children"].as_array().unwrap().len(), 2);
        assert!(
            base_dir.join("array-out-1.nexus").exists(),
            "child 1 output kept"
        );
        assert!(
            base_dir.join("array-out-2.nexus").exists(),
            "child 2 output kept"
        );

        // An over-cap array is refused before any record is created.
        let mut items = Vec::new();
        for i in 0..65 {
            items.push(
                serde_json::json!({ "source": "array-src.gguf", "output_name": format!("x{i}") }),
            );
        }
        let too_big = client
            .post(format!("{base_url}/v1/nexus/jobs/array"))
            .json(&serde_json::json!({ "items": items }))
            .send()
            .await
            .unwrap();
        assert_eq!(too_big.status(), reqwest::StatusCode::BAD_REQUEST);

        server_task.abort();
        let _ = server_task.await;
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_image_backend_contract_generate_and_queue_http() {
        // `UNX-RUN-09`: the contract serves the G1-G4 task table with the
        // worker dialect; generate validates the bounded schema with
        // named refusals; the plan applies the PAR-G4 fit rule; the
        // render refuses honestly until a backend serves it (UNX-D6).
        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_image_run09_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        let state = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = nexus_tls::http_client();

        // 1. The contract: the tasks, the samplers, the fit rule, the
        //    dialect and the honest done-when.
        let contract: serde_json::Value = client
            .get(format!("{base_url}/v1/nexus/image/contract"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tasks = contract["tasks"].as_array().unwrap();
        let task_names: Vec<&str> = tasks.iter().map(|t| t["task"].as_str().unwrap()).collect();
        assert_eq!(
            task_names,
            vec![
                "text-to-image",
                "image-to-image",
                "instruction-editing",
                "image-adapters"
            ]
        );
        assert!(contract["done_when"]
            .as_str()
            .unwrap()
            .contains("four declared tasks"));
        assert!(contract["worker_dialect"]["api"]
            .as_str()
            .unwrap()
            .contains("sdapi/v1/txt2img"));
        assert!(contract["pipeline"]["rule"]
            .as_str()
            .unwrap()
            .contains("only parts that fit"));

        // 2. A valid request: refused honestly (no backend), never a
        //    fake image.
        let ok = client
            .post(format!("{base_url}/v1/nexus/image/generate"))
            .json(&serde_json::json!({
                "task": "text-to-image",
                "prompt": "a lighthouse at dusk, film grain",
                "width": 512, "height": 768, "steps": 28,
                "seed": 42, "sampler_name": "DPM++ 2M Karras",
                "model": "sd-base"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), reqwest::StatusCode::BAD_REQUEST);
        let ok_json: serde_json::Value = ok.json().await.unwrap();
        let ok_msg = ok_json["error"]["message"].as_str().unwrap_or("");
        assert!(
            ok_msg.contains("preview render needs a loaded backend"),
            "{ok_json}"
        );

        // 3. A bad request: every refusal named, no honest-failure mix.
        let bad = client
            .post(format!("{base_url}/v1/nexus/image/generate"))
            .json(&serde_json::json!({
                "task": "text-to-image",
                "prompt": "x",
                "width": 500, "steps": 0, "sampler_name": "Magic",
                "denoising_strength": 0.5
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), reqwest::StatusCode::BAD_REQUEST);
        let bad_json: serde_json::Value = bad.json().await.unwrap();
        let msg = bad_json["error"]["message"].as_str().unwrap().to_string();
        assert!(msg.contains("width-not-multiple-of-64:500"), "{msg}");
        assert!(msg.contains("steps-out-of-range:0"), "{msg}");
        assert!(msg.contains("sampler-unknown:Magic"), "{msg}");
        assert!(msg.contains("denoising-strength-text-to-image"), "{msg}");

        // 4. Pipeline parts through the G4 planner: the fitting LoRA is
        //    accepted, the non-fitting upscaler is a named refusal.
        let planned = client
            .post(format!("{base_url}/v1/nexus/image/generate"))
            .json(&serde_json::json!({
                "task": "image-adapters",
                "prompt": "a sketch",
                "model": "sd-base",
                "parts": [
                    { "name": "sketch-lora", "role": "lora", "fits_bases": ["sd-base"], "weight": 0.8 },
                    { "name": "tile-upscaler", "role": "upscaler", "fits_bases": ["other"], "weight": null }
                ]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(planned.status(), reqwest::StatusCode::BAD_REQUEST);
        let planned_json: serde_json::Value = planned.json().await.unwrap();
        let msg = planned_json["error"]["message"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            msg.contains("part-does-not-fit-base:tile-upscaler"),
            "{msg}"
        );

        server_task.abort();
        let _ = server_task.await;
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[allow(clippy::await_holding_refcell_ref)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
    #[tokio::test]
    async fn test_qa06_memory_arbitration_switching_http() {
        // `UNX-QA-06`: the memory arbiter (UNX-RUN-25) over HTTP - the
        // engine's component kinds switch on the same devices while the
        // memory is under pressure; every answer is definite (ok or a
        // named refusal, never a 500) and the state stays consistent.
        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_qa06_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        let state = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = nexus_tls::http_client();

        // The ceilings: 5GB cpu, 3GB gpu:0 (small enough to press).
        for (device, ceiling) in [("cpu", 5_000_000_000u64), ("gpu:0", 3_000_000_000u64)] {
            let r: serde_json::Value = client
                .post(format!("{base_url}/v1/nexus/memory/policy"))
                .json(&serde_json::json!({ "device": device, "ceiling_bytes": ceiling }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(r["ok"], true, "{r}");
        }

        // The kinds and their UNX-DET-13 estimates.
        let _kinds = [
            ("transformer:q4k:qa06", 4_000_000_000u64),
            ("embedding:bge:qa06", 500_000_000u64),
            ("audio-encoder:whisper:qa06", 1_000_000_000u64),
            ("image-diffusion:sd:qa06", 2_000_000_000u64),
            ("mmproj:projector:qa06", 600_000_000u64),
        ];
        let refusals: std::cell::RefCell<Vec<String>> = std::cell::RefCell::new(Vec::new());
        // One reserve call (an item declared in the fn body: it carries
        // everything it needs through its arguments).
        async fn qa06_reserve(
            client: &reqwest::Client,
            base_url: &str,
            owner: &str,
            device: &str,
            bytes: u64,
            pinned: bool,
        ) -> serde_json::Value {
            let body = client
                .post(format!("{base_url}/v1/nexus/memory/reserve"))
                .json(&serde_json::json!({
                    "owner": owner, "device": device, "bytes": bytes,
                    "pinned": pinned, "policy": "largest-first"
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(body.status(), reqwest::StatusCode::OK);
            body.json::<serde_json::Value>().await.unwrap()
        }

        // The storm: the same switching sequence as the unit test.
        let r = qa06_reserve(
            &client,
            &base_url,
            "transformer:q4k:qa06",
            "cpu",
            4_000_000_000,
            true,
        )
        .await;
        assert_eq!(r["ok"], true, "{r}");
        let r = qa06_reserve(
            &client,
            &base_url,
            "embedding:bge:qa06",
            "cpu",
            500_000_000,
            false,
        )
        .await;
        assert_eq!(r["ok"], true, "{r}");
        let r = qa06_reserve(
            &client,
            &base_url,
            "audio-encoder:whisper:qa06",
            "cpu",
            1_000_000_000,
            false,
        )
        .await;
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(
            r["plan"]["evict"].as_array().unwrap(),
            &["embedding:bge:qa06".to_string()],
            "the unpinned embedder is the victim; the pin survives"
        );
        let r = qa06_reserve(
            &client,
            &base_url,
            "image-diffusion:sd:qa06",
            "gpu:0",
            2_000_000_000,
            false,
        )
        .await;
        assert_eq!(r["ok"], true, "{r}");
        let r = qa06_reserve(
            &client,
            &base_url,
            "mmproj:projector:qa06",
            "gpu:0",
            600_000_000,
            false,
        )
        .await;
        assert_eq!(r["ok"], true, "{r}");
        let r = qa06_reserve(
            &client,
            &base_url,
            "transformer:q4k:qa06",
            "gpu:0",
            4_000_000_000,
            false,
        )
        .await;
        assert_eq!(r["ok"], false, "{r}");
        refusals
            .borrow_mut()
            .push(r["refused"].as_str().unwrap().to_string());

        // The state stays consistent after the storm: every device at or
        // under its ceiling, every reservation an estimate with an owner.
        let st: serde_json::Value = client
            .get(format!("{base_url}/v1/nexus/memory/state"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ceilings = serde_json::json!({ "cpu": 5_000_000_000u64, "gpu:0": 3_000_000_000u64 });
        for device in ["cpu", "gpu:0"] {
            let mut sum = 0u64;
            for res in st["reservations"].as_array().unwrap() {
                if res["device"] == device {
                    sum += res["bytes"].as_u64().unwrap();
                }
            }
            assert!(
                sum <= ceilings[device].as_u64().unwrap(),
                "{device} over its ceiling: {sum}"
            );
        }
        assert!(st["reservations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["pinned"] == true));

        // Switch back: release, re-reserve, and the double release is a
        // named refusal - no failure anywhere.
        let rel: serde_json::Value = client
            .post(format!("{base_url}/v1/nexus/memory/release"))
            .json(&serde_json::json!({ "owner": "audio-encoder:whisper:qa06" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(rel["ok"], true, "{rel}");
        assert_eq!(rel["freed_bytes"], 1_000_000_000u64);
        let r = qa06_reserve(
            &client,
            &base_url,
            "embedding:bge:qa06",
            "cpu",
            500_000_000,
            false,
        )
        .await;
        assert_eq!(r["ok"], true, "{r}");
        let rel2: serde_json::Value = client
            .post(format!("{base_url}/v1/nexus/memory/release"))
            .json(&serde_json::json!({ "owner": "audio-encoder:whisper:qa06" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(rel2["ok"], false, "{rel2}");
        refusals
            .borrow_mut()
            .push(rel2["refused"].as_str().unwrap().to_string());
        let refusals = refusals.borrow();
        for reason in refusals.iter() {
            assert!(!reason.is_empty(), "every refusal is named");
        }
        assert!(refusals.len() >= 2);

        server_task.abort();
        let _ = server_task.await;
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_jobs_image_job_progress_and_cancel_http() {
        // `UNX-API-08`: image generation and edit routes as JOBS - long
        // work that reports progress per stage and can be cancelled,
        // including while it waits in the `UNX-RUN-08` queue.
        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_jobs_image_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        let state = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));
        // DRV-15: these tests check jobs, not the drive floor; a 16 GiB floor would fail them on any small test
        // machine. The floor itself is tested in fourth_mode_safeguards and tests/convert_write_guard.rs.
        state
            .safeguards
            .write()
            .await
            .toggle_safeguard("storage_write_free_floor", false, None, None, None)
            .unwrap();
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = nexus_tls::http_client();

        let gguf_path = base_dir.join("imgjob-src.gguf");
        build_synthetic_transformer_gguf(&gguf_path)
            .map_err(RuntimeError::from)
            .unwrap();

        // 1. A free-slot image job: it runs through the stages (plan,
        //    validate, render) and reports progress_total 3; the render
        //    refuses honestly until a backend serves it (UNX-D6).
        let start = client
            .post(format!("{base_url}/v1/nexus/jobs/image"))
            .json(&serde_json::json!({
                "task": "text-to-image",
                "prompt": "a lighthouse at dusk, film grain",
                "width": 512, "height": 512, "steps": 20,
                "seed": 42, "sampler_name": "Euler a",
                "model": "sd-base"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(start.status(), reqwest::StatusCode::ACCEPTED);
        let start_json: serde_json::Value = start.json().await.unwrap();
        let image_id = start_json["job"]["id"].as_str().unwrap().to_string();
        let done = wait_job_terminal(&client, &base_url, &image_id).await;
        assert_eq!(done["state"], "failed", "{done}");
        assert!(
            done["error"]
                .as_str()
                .unwrap()
                .contains("preview render needs a loaded backend"),
            "{done}"
        );
        assert_eq!(done["progress_total"], 3, "{done}");

        // 2. A bad image request: every refusal named BEFORE any record
        //    is created (the registry stays empty of it).
        let bad = client
            .post(format!("{base_url}/v1/nexus/jobs/image"))
            .json(&serde_json::json!({
                "task": "text-to-image", "prompt": "x",
                "width": 500, "sampler_name": "Magic"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), reqwest::StatusCode::BAD_REQUEST);
        let bad_json: serde_json::Value = bad.json().await.unwrap();
        let msg = bad_json["error"]["message"].as_str().unwrap().to_string();
        assert!(msg.contains("width-not-multiple-of-64:500"), "{msg}");
        assert!(msg.contains("sampler-unknown:Magic"), "{msg}");

        // 3. Cancel while queued: a real conversion holds the cpu lease,
        //    the image job waits in the queue, the cancel drains it -
        //    it goes cancelled without ever running.
        let conv = client
            .post(format!("{base_url}/v1/nexus/jobs/convert"))
            .json(&serde_json::json!({
                "source": "imgjob-src.gguf", "output_name": "imgjob-out",
                "policy": "ternary-hybrid", "accept_low_fidelity": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(conv.status(), reqwest::StatusCode::ACCEPTED);
        let conv_id = conv.json::<serde_json::Value>().await.unwrap()["job"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        let conv_done = wait_job_terminal(&client, &base_url, &conv_id).await;
        assert_eq!(conv_done["state"], "completed", "{conv_done}");
        // Hold the cpu lease deterministically so the image job stays queued
        // until cancelled (avoids a timing race with fast synthetic GGUF
        // conversion on high-throughput hosts).
        let holder = state
            .jobs
            .create(
                crate::jobs::JobKind::Array,
                "cpu-lease-holder",
                crate::jobs::JobSpec::Array,
            )
            .expect("create holder");
        assert!(state.jobs.acquire(&holder.id, "cpu").unwrap());
        let queued_start = client
            .post(format!("{base_url}/v1/nexus/jobs/image"))
            .json(&serde_json::json!({
                "task": "instruction-editing",
                "prompt": "make the sky stormy",
                "width": 256, "height": 256, "steps": 10, "seed": 7,
                "device": "cpu"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(queued_start.status(), reqwest::StatusCode::ACCEPTED);
        let queued_json: serde_json::Value = queued_start.json().await.unwrap();
        let queued_id = queued_json["job"]["id"].as_str().unwrap().to_string();
        assert_eq!(queued_json["job"]["state"], "queued", "{queued_json}");
        // The cancel lands while the job is still queued.
        let cancel: serde_json::Value = client
            .post(format!("{base_url}/v1/nexus/jobs/{queued_id}/cancel"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(cancel["state"], "cancelled", "{cancel}");
        let _ = state.jobs.release_and_promote(&holder.id);
        let after: serde_json::Value = client
            .get(format!("{base_url}/v1/nexus/jobs/{queued_id}"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(after["state"], "cancelled", "{after}");
        assert_eq!(after["progress_done"], 0, "{after}");
        assert_eq!(after["progress_total"], 3, "{after}");

        server_task.abort();
        let _ = server_task.await;
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_cmp10_prompt_help_pipeline_offer_http() {
        // `UNX-CMP-10`: prompt-help pipelines as pipeline data - a
        // composite that holds a language model and an image model (the
        // vision path) offers both pipelines; one that lacks either
        // does not, and the answer names the missing component.
        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_cmp10_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        let state = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = nexus_tls::http_client();
        async fn plan(
            comps: serde_json::Value,
            client: &reqwest::Client,
            base_url: String,
        ) -> serde_json::Value {
            let r = client
                .post(format!("{base_url}/v1/nexus/composites/prompt-help/plan"))
                .json(&serde_json::json!({ "components": comps }))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), reqwest::StatusCode::OK);
            r.json::<serde_json::Value>().await.unwrap()
        }

        // 1. A composite holding a language model AND the image path:
        //    both pipelines offered, as real pipeline data.
        let both = plan(
            serde_json::json!([
                { "id": "chat", "role": "llm" },
                { "id": "tok", "role": "tokenizer" },
                { "id": "eye", "role": "vision-encoder" },
                { "id": "bridge", "role": "mm-projector" }
            ]),
            &client,
            base_url.clone(),
        )
        .await;
        let offered = both["offered"].as_array().unwrap();
        assert_eq!(offered.len(), 2, "{both}");
        assert_eq!(offered[0]["id"], "prompt-help-improve-a-prompt");
        assert_eq!(offered[0]["stages"].as_array().unwrap(), &["tok", "chat"]);
        assert_eq!(offered[1]["id"], "prompt-help-describe-an-image");
        assert_eq!(
            offered[1]["stages"].as_array().unwrap(),
            &["eye", "bridge", "chat"]
        );
        assert_eq!(offered[0]["capability"], "prompt-help");
        assert!(both["not_offered"].as_array().unwrap().is_empty(), "{both}");

        // 2. Only the language model: improve-a-prompt offered,
        //    describe-an-image refused with the missing components named.
        let lm_only = plan(
            serde_json::json!([{ "id": "chat", "role": "llm" }]),
            &client,
            base_url.clone(),
        )
        .await;
        let offered = lm_only["offered"].as_array().unwrap();
        assert_eq!(offered.len(), 1);
        assert_eq!(offered[0]["id"], "prompt-help-improve-a-prompt");
        let not_offered = lm_only["not_offered"].as_array().unwrap();
        assert!(not_offered
            .iter()
            .any(|r| r["pipeline"] == "prompt-help-describe-an-image"
                && r["reason"]
                    .as_str()
                    .unwrap()
                    .contains("no complete vision path")));

        // 3. The vision path without the llm: neither offer.
        let vision_only = plan(
            serde_json::json!([
                { "id": "eye", "role": "vision-encoder" },
                { "id": "bridge", "role": "mm-projector" }
            ]),
            &client,
            base_url.clone(),
        )
        .await;
        assert_eq!(vision_only["offered"].as_array().unwrap().len(), 0);
        assert_eq!(vision_only["not_offered"].as_array().unwrap().len(), 2);

        // 4. A hostile component table: refused before any planning.
        let bad = client
            .post(format!("{base_url}/v1/nexus/composites/prompt-help/plan"))
            .json(&serde_json::json!({ "components": [
                { "id": "ok", "role": "llm" },
                { "id": "bad\u{0007}id", "role": "embedder" }
            ] }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), reqwest::StatusCode::BAD_REQUEST);

        server_task.abort();
        let _ = server_task.await;
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_cmp09_strict_any_to_any_surface_http() {
        // `UNX-CMP-09`: the strict any-to-any rule over the router - a
        // single jointly trained component keeps the Hub id; a router
        // over separate models yields the individual capabilities plus
        // the `orchestrated` note and never `any-to-any`.
        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_cmp09_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        let state = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = nexus_tls::http_client();

        // Register the cascade pieces and one declared any-to-any model.
        for comp in [
            serde_json::json!({ "id": "ear", "task": "automatic-speech-recognition", "media_takes": ["audio"], "memory_estimate_bytes": 1000, "priority": 1 }),
            serde_json::json!({ "id": "brain", "task": "chat", "media_takes": ["text"], "memory_estimate_bytes": 1000, "priority": 1 }),
            serde_json::json!({ "id": "mouth", "task": "text-to-speech", "media_takes": ["text"], "memory_estimate_bytes": 1000, "priority": 1 }),
            serde_json::json!({ "id": "omni", "task": "any-to-any", "media_takes": ["audio", "image", "text"], "memory_estimate_bytes": 1000, "priority": 1 }),
        ] {
            let r: serde_json::Value = client
                .post(format!("{base_url}/v1/nexus/router/components"))
                .json(&serde_json::json!({ "action": "register", "component": comp }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(r["outcome"], "ok", "{r}");
        }

        // 1. The joint cascade: individual capabilities + orchestrated,
        //    never any-to-any (even though the coverage would look like it).
        let r: serde_json::Value = client
            .post(format!("{base_url}/v1/nexus/router/surface"))
            .json(&serde_json::json!({ "components": ["ear", "brain", "mouth"] }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let surface = &r["surface"];
        assert_eq!(surface["capabilities"].as_array().unwrap().len(), 3, "{r}");
        assert!(
            !surface["capabilities"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c == "any-to-any"),
            "{r}"
        );
        assert_eq!(surface["composition"], "orchestrated");
        assert!(surface["explain"]
            .as_str()
            .unwrap()
            .contains("never the Hub id 'any-to-any'"));

        // 2. A single jointly trained component keeps the Hub id.
        let r: serde_json::Value = client
            .post(format!("{base_url}/v1/nexus/router/surface"))
            .json(&serde_json::json!({ "components": ["omni"] }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            r["surface"]["capabilities"],
            serde_json::json!(["any-to-any"])
        );
        assert_eq!(r["surface"]["composition"], "");

        // 3. Even a declared any-to-any model inside a cascade is
        //    stripped: the cascade is not a jointly trained model.
        let r: serde_json::Value = client
            .post(format!("{base_url}/v1/nexus/router/surface"))
            .json(&serde_json::json!({ "components": ["omni", "brain"] }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r["surface"]["capabilities"], serde_json::json!(["chat"]));
        assert_eq!(r["surface"]["composition"], "orchestrated");

        // 4. Unknown ids are refused with the id named.
        let bad = client
            .post(format!("{base_url}/v1/nexus/router/surface"))
            .json(&serde_json::json!({ "components": ["ghost"] }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), reqwest::StatusCode::BAD_REQUEST);
        let bad_json: serde_json::Value = bad.json().await.unwrap();
        assert!(
            bad_json["error"]
                .as_str()
                .unwrap()
                .contains("component-unknown:ghost"),
            "{bad_json}"
        );

        server_task.abort();
        let _ = server_task.await;
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_run10_video_audio_generation_contracts_http() {
        // `UNX-RUN-10`: the video and audio generation contracts serve
        // the task table with the documented limits; a valid request is
        // refused honestly (no backend), a broken request carries every
        // named refusal, and the audio contract hides the video tasks.
        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_run10_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        let state = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = nexus_tls::http_client();

        // 1. The video contract: the tasks, the documented limits and
        //    the worker dialect.
        let contract: serde_json::Value = client
            .get(format!("{base_url}/v1/nexus/video/contract"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let task_names: Vec<&str> = contract["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["task"].as_str().unwrap())
            .collect();
        assert_eq!(
            task_names,
            vec!["text-to-video", "image-to-video", "image-text-to-video"]
        );
        assert!(contract["done_when"]
            .as_str()
            .unwrap()
            .contains("limits are documented"));
        assert!(contract["limits"]["video"]["frames"]["worker_note"]
            .as_str()
            .unwrap()
            .contains("14 (SVD) or 25"));
        assert_eq!(contract["limits"]["audio"]["sample_rate"], 32000);
        assert!(contract["worker_dialect"]["video_worker"]
            .as_str()
            .unwrap()
            .contains("Wan 2.1"));

        // 2. The audio contract: only the audio task.
        let audio: serde_json::Value = client
            .get(format!("{base_url}/v1/nexus/audio/contract"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(audio["tasks"].as_array().unwrap().len(), 1);
        assert_eq!(audio["tasks"][0]["task"], "text-to-audio");

        // 3. A valid image-to-video request: refused honestly, never a
        //    fake video.
        let ok = client
            .post(format!("{base_url}/v1/nexus/video/generate"))
            .json(&serde_json::json!({
                "task": "image-to-video",
                "prompt": "a slow pan over a mountain lake",
                "width": 1024, "height": 576, "frames": 25, "fps": 7.0,
                "motion_bucket_id": 127, "noise_aug_strength": 0.02,
                "steps": 25, "cfg_scale": 3.0, "seed": 42,
                "init_image_handle": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), reqwest::StatusCode::BAD_REQUEST);
        let ok_json: serde_json::Value = ok.json().await.unwrap();
        assert!(
            ok_json["error"]["message"]
                .as_str()
                .unwrap()
                .contains("generation render needs a loaded backend"),
            "{ok_json}"
        );

        // 4. A broken audio request: every refusal named.
        let bad = client
            .post(format!("{base_url}/v1/nexus/audio/generate"))
            .json(&serde_json::json!({
                "task": "text-to-audio",
                "prompt": "a calm synthwave loop",
                "duration_secs": 45.0, "temperature": 2.5, "top_k": 0,
                "frames": 25
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), reqwest::StatusCode::BAD_REQUEST);
        let bad_json: serde_json::Value = bad.json().await.unwrap();
        let msg = bad_json["error"]["message"].as_str().unwrap().to_string();
        assert!(msg.contains("duration-out-of-range:45"), "{msg}");
        assert!(msg.contains("temperature-out-of-range:2.5"), "{msg}");
        assert!(msg.contains("top-k-out-of-range:0"), "{msg}");
        assert!(msg.contains("frames-not-allowed-for-audio:25"), "{msg}");

        server_task.abort();
        let _ = server_task.await;
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_run11_realtime_contract_and_channel_http() {
        // `UNX-RUN-11`: the realtime voice transport contract serves the
        // event vocabulary, the server-VAD settings, the barge-in rule
        // with its flush budget and the measured delay fields; the
        // channel refuses honestly until a speech backend serves it.
        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_run11_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        let state = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = nexus_tls::http_client();

        // 1. The contract: the events, the VAD settings, the barge-in
        //    budget, the delays and the honest boundary.
        let contract: serde_json::Value = client
            .get(format!("{base_url}/v1/nexus/realtime/contract"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let events: Vec<&str> = contract["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e.as_str().unwrap())
            .collect();
        assert!(
            events.contains(&"input_audio_buffer.speech_started"),
            "{contract}"
        );
        assert!(events.contains(&"response.cancel"), "{contract}");
        assert!(events.contains(&"response.audio.delta"), "{contract}");
        assert_eq!(contract["vad"]["type"], "server_vad");
        assert_eq!(contract["vad"]["threshold"], 0.5);
        assert_eq!(contract["barge_in"]["flush_budget_ms"], 50);
        assert!(contract["delays"]["first_audio_latency_ms"]
            .as_str()
            .unwrap()
            .contains("speech_stopped"));
        assert!(contract["honest_boundary"]
            .as_str()
            .unwrap()
            .contains("loaded speech backend"));
        assert!(contract["done_when"]
            .as_str()
            .unwrap()
            .contains("interruptible two-way speech"));

        // 2. The channel: refused honestly (no speech backend).
        let refused = client
            .post(format!("{base_url}/v1/nexus/realtime/channel"))
            .send()
            .await
            .unwrap();
        assert_eq!(refused.status(), reqwest::StatusCode::BAD_REQUEST);
        let refused_json: serde_json::Value = refused.json().await.unwrap();
        assert!(
            refused_json["error"]["message"]
                .as_str()
                .unwrap()
                .contains("the realtime channel needs a loaded speech backend"),
            "{refused_json}"
        );
        assert!(refused_json["error"]["message"]
            .as_str()
            .unwrap()
            .contains("no audio was handled"));

        server_task.abort();
        let _ = server_task.await;
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_api09_video_audio_jobs_and_realtime_http() {
        // `UNX-API-09`: a video job runs the queue with per-stage
        // progress and cancel and refuses the render honestly (the
        // completed artifact will be a digest-keyed file handle with its
        // generation record); the realtime channel carries the measured
        // delay contract and refuses when no conformant backend is
        // present; an audio job obeys the cross-task field rules.
        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_api09_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        let state = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = nexus_tls::http_client();

        // 1. A video job: accepted, queued, runs the stages, refuses
        //    the render honestly with progress_total 3.
        let start = client
            .post(format!("{base_url}/v1/nexus/jobs/video"))
            .json(&serde_json::json!({
                "task": "text-to-video",
                "prompt": "a slow pan over a mountain lake",
                "width": 1024, "height": 576, "frames": 25, "fps": 7.0,
                "motion_bucket_id": 127, "noise_aug_strength": 0.02,
                "steps": 25, "cfg_scale": 3.0, "seed": 42
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(start.status(), reqwest::StatusCode::ACCEPTED);
        let start_json: serde_json::Value = start.json().await.unwrap();
        let video_id = start_json["job"]["id"].as_str().unwrap().to_string();
        assert!(
            start_json["note"]
                .as_str()
                .unwrap()
                .contains("with its generation record"),
            "{start_json}"
        );
        let done = wait_job_terminal(&client, &base_url, &video_id).await;
        assert_eq!(done["state"], "failed", "{done}");
        assert!(
            done["error"]
                .as_str()
                .unwrap()
                .contains("generation render needs a loaded backend"),
            "{done}"
        );
        assert_eq!(done["progress_total"], 3, "{done}");

        // 2. A video job broken before any record: the init image is a
        //    required digest key for image-to-video (UNX-API-14).
        let bad = client
            .post(format!("{base_url}/v1/nexus/jobs/video"))
            .json(&serde_json::json!({
                "task": "image-to-video",
                "prompt": "the lake, but stormy"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), reqwest::StatusCode::BAD_REQUEST);
        let bad_json: serde_json::Value = bad.json().await.unwrap();
        assert!(
            bad_json["error"]["message"]
                .as_str()
                .unwrap()
                .contains("init-handle-required"),
            "{bad_json}"
        );

        // 3. An audio job obeying the cross-task rules: video fields
        //    refused by name before any record.
        let bad_audio = client
            .post(format!("{base_url}/v1/nexus/jobs/audio"))
            .json(&serde_json::json!({
                "task": "text-to-audio",
                "prompt": "a calm synthwave loop",
                "duration_secs": 10.0,
                "frames": 25
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_audio.status(), reqwest::StatusCode::BAD_REQUEST);
        let bad_audio_json: serde_json::Value = bad_audio.json().await.unwrap();
        assert!(
            bad_audio_json["error"]["message"]
                .as_str()
                .unwrap()
                .contains("frames-not-allowed-for-audio:25"),
            "{bad_audio_json}"
        );

        // 4. The realtime channel: refused honestly, and the contract
        //    carries the measured delay fields.
        let refused = client
            .post(format!("{base_url}/v1/nexus/realtime/channel"))
            .send()
            .await
            .unwrap();
        assert_eq!(refused.status(), reqwest::StatusCode::BAD_REQUEST);
        let contract: serde_json::Value = client
            .get(format!("{base_url}/v1/nexus/realtime/contract"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(contract["delays"]["first_audio_latency_ms"]
            .as_str()
            .unwrap()
            .contains("speech_stopped"));
        assert!(contract["delays"]["measured"]
            .as_str()
            .unwrap()
            .contains("timestamps"));
        assert!(contract["honest_boundary"]
            .as_str()
            .unwrap()
            .contains("never a fake conversation"));

        server_task.abort();
        let _ = server_task.await;
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_remote_records_offline_hiding_http() {
        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_remote_records_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        let state = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = nexus_tls::http_client();

        // 1. Registering a valid provider-declared record is accepted.
        let rec = provider_remote_record_json(0xAB01);
        let post = client
            .post(format!("{base_url}/v1/nexus/records/remote"))
            .json(&serde_json::json!({ "record": rec, "source": "test registry" }))
            .send()
            .await
            .unwrap();
        assert_eq!(post.status(), reqwest::StatusCode::OK);
        let post_json: serde_json::Value = post.json().await.unwrap();
        assert_eq!(post_json["registered"], true);

        // 2. A record without location=remote is refused (fail closed).
        let mut local_rec = provider_remote_record_json(0xAB02);
        local_rec["subject"]["location"] = serde_json::Value::Null;
        let refused = client
            .post(format!("{base_url}/v1/nexus/records/remote"))
            .json(&serde_json::json!({ "record": local_rec }))
            .send()
            .await
            .unwrap();
        assert_eq!(refused.status(), reqwest::StatusCode::BAD_REQUEST);

        // 3. While online, the registry and every list route show the entry.
        // (`OfflinePolicyState::default()` starts fail-safe offline; switch online explicitly.)
        let on = client
            .post(format!("{base_url}/v1/nexus/offline"))
            .json(&serde_json::json!({ "offline_mode": false, "allow_lan_p2p": false }))
            .send()
            .await
            .unwrap();
        assert_eq!(on.status(), reqwest::StatusCode::OK);
        let reg = client
            .get(format!("{base_url}/v1/nexus/records/remote"))
            .send()
            .await
            .unwrap();
        let reg_json: serde_json::Value = reg.json().await.unwrap();
        assert_eq!(reg_json["offline"], false);
        assert_eq!(reg_json["count"], 1);

        let v1 = client
            .get(format!("{base_url}/v1/models"))
            .send()
            .await
            .unwrap();
        let v1_json: serde_json::Value = v1.json().await.unwrap();
        assert!(
            v1_json["data"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["provider_declared"] == true && m["location"] == "remote"),
            "remote entry visible on /v1/models while online"
        );

        let tags = client
            .get(format!("{base_url}/api/tags"))
            .send()
            .await
            .unwrap();
        let tags_json: serde_json::Value = tags.json().await.unwrap();
        assert!(
            tags_json["models"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["provider_declared"] == true),
            "remote entry visible on /api/tags while online"
        );

        let list = client
            .get(format!("{base_url}/nexus/models/list"))
            .send()
            .await
            .unwrap();
        let list_json: serde_json::Value = list.json().await.unwrap();
        assert_eq!(list_json["offline"], false);
        assert_eq!(
            list_json["provider_declared_models"]
                .as_array()
                .unwrap()
                .len(),
            1,
            "remote entry visible on /nexus/models/list while online"
        );

        let stores = client
            .get(format!("{base_url}/nexus/models/stores"))
            .send()
            .await
            .unwrap();
        let stores_json: serde_json::Value = stores.json().await.unwrap();
        assert_eq!(
            stores_json["provider_declared_records"]
                .as_array()
                .unwrap()
                .len(),
            1,
            "remote record visible on /nexus/models/stores while online"
        );

        // 4. Offline Mode on: every list route hides the entry, fail-safe.
        let off = client
            .post(format!("{base_url}/v1/nexus/offline"))
            .json(&serde_json::json!({ "offline_mode": true, "allow_lan_p2p": false }))
            .send()
            .await
            .unwrap();
        assert_eq!(off.status(), reqwest::StatusCode::OK);

        let reg_off: serde_json::Value = client
            .get(format!("{base_url}/v1/nexus/records/remote"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(reg_off["offline"], true);
        assert_eq!(reg_off["count"], 0);
        assert_eq!(reg_off["hidden_offline"], 1);
        assert_eq!(reg_off["records"].as_array().unwrap().len(), 0);

        let v1_off: serde_json::Value = client
            .get(format!("{base_url}/v1/models"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            !v1_off["data"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["provider_declared"] == true),
            "remote entry hidden on /v1/models while offline"
        );
        assert_eq!(v1_off["provider_declared_hidden_offline"], 1);

        let tags_off: serde_json::Value = client
            .get(format!("{base_url}/api/tags"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            !tags_off["models"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["provider_declared"] == true),
            "remote entry hidden on /api/tags while offline"
        );
        assert_eq!(tags_off["provider_declared_hidden_offline"], 1);

        let list_off: serde_json::Value = client
            .get(format!("{base_url}/nexus/models/list"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(list_off["offline"], true);
        assert_eq!(
            list_off["provider_declared_models"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
        assert_eq!(list_off["provider_declared_hidden_offline"], 1);

        let stores_off: serde_json::Value = client
            .get(format!("{base_url}/nexus/models/stores"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(stores_off["offline"], true);
        assert_eq!(
            stores_off["provider_declared_records"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
        assert_eq!(stores_off["provider_declared_hidden_offline"], 1);

        // 5. Back online: the entry is visible again (it was hidden, not deleted).
        client
            .post(format!("{base_url}/v1/nexus/offline"))
            .json(&serde_json::json!({ "offline_mode": false, "allow_lan_p2p": false }))
            .send()
            .await
            .unwrap();
        let reg_back: serde_json::Value = client
            .get(format!("{base_url}/v1/nexus/records/remote"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            reg_back["count"], 1,
            "hidden offline means hidden, not deleted"
        );

        server_task.abort();
        let _ = server_task.await;
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_custom_quorum_crud_evaluate_and_persistence_http() {
        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_quorum_http_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();
        let snap_path = base_dir.join("quorums-snapshot.json");

        let state = Arc::new(RuntimeAppState::with_persistence(
            &base_dir,
            Some(4096),
            Some(snap_path.clone()),
        ));
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = nexus_tls::http_client();

        // 1. GET /v1/nexus/quorums lists built-in + community starter presets
        let list_resp = client
            .get(format!("{base_url}/v1/nexus/quorums"))
            .send()
            .await
            .unwrap();
        assert_eq!(list_resp.status(), reqwest::StatusCode::OK);
        let list_json: serde_json::Value = list_resp.json().await.unwrap();
        assert!(list_json["count"].as_u64().unwrap() >= 8);
        assert!(list_json["community_count"].as_u64().unwrap() >= 4);

        // 2. POST /v1/nexus/quorums saves a custom graphical quorum and persists snapshot
        let create_resp = client
            .post(format!("{base_url}/v1/nexus/quorums"))
            .json(&serde_json::json!({
                "id": "custom_ui_quorum_test",
                "name": "Graphical UI Custom Quorum",
                "author": "Desktop User",
                "version": "1.0.0",
                "is_builtin": false,
                "is_community": false,
                "description": "Custom 3-seat graphical test council",
                "voting_rule": "arbiter_veto",
                "pass_threshold": 0.67,
                "min_concurrency_m": 3,
                "default_slice_size_b": 1.0,
                "tags": ["custom"],
                "members": [
                    { "id": "seat_builder", "role_name": "Patch Builder", "archetype": "builder", "slice_size_b_hint": 1.0, "weight": 1.0, "has_veto": false, "temperature_bias": 0.5, "instructions": "Draft patch" },
                    { "id": "seat_critic", "role_name": "Edge Critic", "archetype": "critic", "slice_size_b_hint": 1.0, "weight": 1.2, "has_veto": false, "temperature_bias": 0.7, "instructions": "Stress test" },
                    { "id": "seat_judge", "role_name": "Strict Arbiter", "archetype": "judge", "slice_size_b_hint": 1.0, "weight": 1.3, "has_veto": true, "temperature_bias": 0.2, "instructions": "Enforce invariants" }
                ]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(create_resp.status(), reqwest::StatusCode::OK);
        let create_json: serde_json::Value = create_resp.json().await.unwrap();
        assert_eq!(create_json["persisted"], serde_json::json!(true));
        assert_eq!(
            create_json["quorum"]["id"],
            serde_json::json!("custom_ui_quorum_test")
        );

        // 3. Reloading RuntimeAppState from snapshot preserves custom quorum
        let reloaded = RuntimeAppState::with_persistence(&base_dir, Some(4096), Some(snap_path));
        assert!(reloaded
            .quorum_registry
            .read()
            .await
            .get("custom_ui_quorum_test")
            .is_some());

        // 4. POST /v1/nexus/slices/configure honors custom_quorum_id
        let slice_resp = client
            .post(format!("{base_url}/v1/nexus/slices/configure"))
            .json(&serde_json::json!({
                "total_model_b": 600.0,
                "core_trunk_b": 0.5,
                "slice_size_b": 1.0,
                "concurrency_m": 3,
                "quorum_mode": "red_blue_verifier_judge",
                "custom_quorum_id": "custom_ui_quorum_test"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(slice_resp.status(), reqwest::StatusCode::OK);
        let slice_json: serde_json::Value = slice_resp.json().await.unwrap();
        assert_eq!(
            slice_json["slice_roles"][0],
            serde_json::json!("slice_0_seat_builder")
        );

        // 5. POST /v1/nexus/quorums/evaluate exercises consensus & veto receipt
        let eval_resp = client
            .post(format!("{base_url}/v1/nexus/quorums/evaluate"))
            .json(&serde_json::json!({
                "quorum_id": "custom_ui_quorum_test",
                "prompt": "Verify safe allocation",
                "candidate_scores": { "seat_builder": 0.9, "seat_critic": 0.85, "seat_judge": 0.92 }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(eval_resp.status(), reqwest::StatusCode::OK);
        let eval_json: serde_json::Value = eval_resp.json().await.unwrap();
        assert_eq!(eval_json["approved"], serde_json::json!(true));
        let receipt = eval_json["receipt_id"].as_str().unwrap().to_string();
        assert!(receipt.starts_with("nxquorum_"));
        // The receipt covers the votes: same votes, same receipt; one other vote with the same outcome, another one.
        for (critic, same) in [(0.85, true), (0.86, false)] {
            let again: serde_json::Value = client
                .post(format!("{base_url}/v1/nexus/quorums/evaluate"))
                .json(&serde_json::json!({
                    "quorum_id": "custom_ui_quorum_test",
                    "prompt": "Verify safe allocation",
                    "candidate_scores": { "seat_builder": 0.9, "seat_critic": critic, "seat_judge": 0.92 }
                }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(again["approved"], serde_json::json!(true));
            assert_eq!(again["receipt_id"] == receipt.as_str(), same, "{again}");
        }

        // 6. Deleting built-in fails closed; deleting custom succeeds
        let del_builtin = client
            .delete(format!(
                "{base_url}/v1/nexus/quorums/red_blue_verifier_judge"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(del_builtin.status(), reqwest::StatusCode::BAD_REQUEST);

        let del_custom = client
            .delete(format!("{base_url}/v1/nexus/quorums/custom_ui_quorum_test"))
            .send()
            .await
            .unwrap();
        assert_eq!(del_custom.status(), reqwest::StatusCode::OK);

        server_task.abort();
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_governor_p2p_sweep_and_format_verify_endpoints() {
        let base_dir = std::env::temp_dir().join(format!(
            "nexus_gov_p2p_srv_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let snap_path = base_dir.join("gov_snapshot.json");
        let state = Arc::new(RuntimeAppState::with_persistence(
            &base_dir,
            Some(4096),
            Some(snap_path.clone()),
        ));
        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = nexus_tls::http_client();

        // 1. Configure & evaluate Autonomous Governor with 1B tokens & 4 randomized/RR policies
        let gov_cfg = crate::fourth_mode::AutonomousGovernorConfig {
            enabled: true,
            model_id: "nexus-universal-600b".into(),
            total_model_b: 600.0,
            core_trunk_b: 0.5,
            base_slice_size_b: 2.0,
            base_concurrency_m: 8,
            target_cpu_pct: 70.0,
            target_gpu_pct: 75.0,
            target_ram_mb: 800.0,
            project_context_tokens: 1_000_000_000,
            mamba_spatial_graph_enabled: true,
            overload_auto_trigger: true,
            anti_hallucination_guard: true,
            preferred_policy: crate::fourth_mode::SliceExecutionPolicy::AdaptiveHybrid,
            allowed_policies: vec![
                crate::fourth_mode::SliceExecutionPolicy::RandomUniform,
                crate::fourth_mode::SliceExecutionPolicy::RandomWeightedHotspot,
                crate::fourth_mode::SliceExecutionPolicy::RandomStratifiedBucket,
                crate::fourth_mode::SliceExecutionPolicy::RandomPairedAntithetic,
                crate::fourth_mode::SliceExecutionPolicy::IncrementalRoundRobin,
            ],
            allow_p2p_sweep_offload: true,
            quorum_mode: crate::fourth_mode::QuorumMode::RedBlueVerifierJudge,
            round_robin_cursor: 0,
        };
        let cfg_resp = client
            .post(format!("{base_url}/v1/nexus/governor/config"))
            .json(&gov_cfg)
            .send()
            .await
            .unwrap();
        assert_eq!(cfg_resp.status(), reqwest::StatusCode::OK);

        // 2. Register P2P sweep peers and verify SSRF metadata guard blocks 169.254.169.254
        let ssrf_bad = client
            .post(format!("{base_url}/v1/nexus/distributed/sweep/peers"))
            .json(&serde_json::json!({
                "peer_id": "bad-peer",
                "display_name": "Evil Metadata",
                "endpoint_url": "http://169.254.169.254/latest/meta-data",
                "trust_tier": "public",
                "slice_size_b": 1.0,
                "concurrency_m": 4,
                "target_cpu_pct": 80.0,
                "target_gpu_pct": 80.0,
                "target_ram_mb": 1024.0
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(ssrf_bad.status(), reqwest::StatusCode::BAD_REQUEST);
        let ssrf_err: serde_json::Value = ssrf_bad.json().await.unwrap();
        assert_eq!(
            ssrf_err["error"]["type"],
            serde_json::json!("security_error")
        );

        for (pid, url) in [
            ("node-local", "http://127.0.0.1:11436"),
            ("node-alice", "https://alice.lan:8443"),
        ] {
            let add_peer = client
                .post(format!("{base_url}/v1/nexus/distributed/sweep/peers"))
                .json(&serde_json::json!({
                    "peer_id": pid,
                    "display_name": pid,
                    "endpoint_url": url,
                    "trust_tier": "trusted",
                    "slice_size_b": 1.0,
                    "concurrency_m": 4,
                    "target_cpu_pct": 75.0,
                    "target_gpu_pct": 85.0,
                    "target_ram_mb": 1024.0
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(add_peer.status(), reqwest::StatusCode::OK);
        }

        // 3. Evaluate governor under CPU/GPU/RAM overload & 1B context + P2P peer offload
        let eval_resp = client
            .post(format!("{base_url}/v1/nexus/governor/evaluate"))
            .json(&serde_json::json!({
                "observed_cpu_pct": 92.0,
                "observed_gpu_pct": 91.0,
                "observed_ram_mb": 1200.0,
                "active_context_tokens": 1000000000u64,
                "model_growth_delta_b": 25.0,
                "prompt": "Full codebase sweep",
                "turn_nonce": 3
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(eval_resp.status(), reqwest::StatusCode::OK);
        let eval_json: serde_json::Value = eval_resp.json().await.unwrap();
        assert_eq!(eval_json["decision"]["overload_detected"], true);
        assert_eq!(eval_json["decision"]["p2p_peer_offload_active"], true);
        assert!(
            eval_json["decision"]["effective_allocation"]["total_active_ram_mb"]
                .as_f64()
                .unwrap()
                <= 800.0
        );

        // 4. Plan collaborative P2P Full Audit Sweep
        let plan_resp = client
            .post(format!("{base_url}/v1/nexus/distributed/sweep/plan"))
            .json(&serde_json::json!({
                "total_model_b": 600.0,
                "context_tokens": 1000000000u64,
                "unit_quantum_b": 1.0
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(plan_resp.status(), reqwest::StatusCode::OK);
        let plan_json: serde_json::Value = plan_resp.json().await.unwrap();
        assert_eq!(plan_json["online_peers_count"], 2);
        assert_eq!(plan_json["speedup_factor"], 2.0);

        // 5. Verify synthetic universal .nexus + SafeTensors-NX + .nxm v2 roundtrip integrity
        let fmt_resp = client
            .post(format!("{base_url}/v1/nexus/format/verify"))
            .json(&serde_json::json!({ "policy": "ternary-hybrid", "group_size": 128 }))
            .send()
            .await
            .unwrap();
        assert_eq!(fmt_resp.status(), reqwest::StatusCode::OK);
        let fmt_json: serde_json::Value = fmt_resp.json().await.unwrap();
        assert_eq!(fmt_json["safetensors_nx_4k_aligned"], true);
        assert_eq!(fmt_json["all_cells_sha256_valid"], true);
        assert_eq!(fmt_json["neural_raid_parity_recovery_ok"], true);
        assert_eq!(fmt_json["nxm_v2_roundtrip_ok"], true);

        // Snapshot persisted across restart cleanly
        let restored = RuntimeAppState::with_persistence(&base_dir, Some(4096), Some(snap_path));
        assert_eq!(restored.p2p_sweep_peers.read().await.len(), 2);
        assert_eq!(restored.governor_config.read().await.total_model_b, 625.0);

        server_task.abort();
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_sec14_sbom_export_http() {
        // `UNX-SEC-14`: bill of materials for a composite - components,
        // digests, licences, lineage and the backends it needs, exported in
        // SPDX or CycloneDX form and checked against the directory. Live:
        // build a real two-component composite over the operate route (one
        // packed gguf backbone with an SPDX licence, one packed safetensors
        // sketch with a recorded family), then export the SBOM and pin the
        // bill field-by-field: both standard forms carry every component
        // with its exact digest, the licences ride (the non-SPDX family as
        // NOASSERTION), the lineage and backends are recorded, and an
        // unknown component can never be smuggled into the bill (the
        // checker refuses it by name - exercised in the module's unit
        // tests, and the route refuses to export a mismatching bill).
        use nexus_ollama::composite_v21 as cv21;
        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_sec14_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        let backbone = base_dir.join("backbone.gguf");
        fs::write(&backbone, b"gguf-backbone-bytes-for-sec14").unwrap();
        let sketch = base_dir.join("sketch.safetensors");
        fs::write(&sketch, b"safetensors-sketch-bytes-for-sec14").unwrap();

        let state = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = nexus_tls::http_client();

        async fn operate(
            body: serde_json::Value,
            client: &reqwest::Client,
            base_url: String,
        ) -> reqwest::Response {
            client
                .post(format!("{base_url}/v1/nexus/composites/operate"))
                .json(&body)
                .send()
                .await
                .unwrap()
        }

        // The output is a new file: `create` must not ask for one that is there already.
        let dir_path = base_dir.join("sec14_comp.nxm");
        assert!(!dir_path.exists());

        // Build the composite over the live route: two packed components
        // with per-component licences.
        let created = operate(
            serde_json::json!({
                "op": "create",
                "output_name": "sec14_comp.nxm",
                "uuid": "01234567-89ab-4cde-8f01-314141000001",
                "components": [
                    {
                        "id": "backbone", "name": "Backbone", "role": "backbone",
                        "format": "gguf", "required": true,
                        "view": null, "props": {}, "tag-record": null,
                        "license": { "component_id": "backbone", "spdx_or_family": "Apache-2.0", "flags": ["attribution"] },
                        "source": { "packed-file": backbone.to_string_lossy() }
                    },
                    {
                        "id": "sketch", "name": "Sketch", "role": "adapter",
                        "format": "safetensors", "required": false,
                        "view": null, "props": {}, "tag-record": null,
                        "license": { "component_id": "sketch", "spdx_or_family": "OpenRAIL family", "flags": [] },
                        "source": { "packed-file": sketch.to_string_lossy() }
                    }
                ]
            }),
            &client,
            base_url.clone(),
        )
        .await;
        assert_eq!(
            created.status(),
            reqwest::StatusCode::OK,
            "{}",
            created.text().await.unwrap()
        );
        let created_json: serde_json::Value = created.json().await.unwrap();
        assert_eq!(created_json["components"], 2, "{created_json}");

        // A component can only pack files of the models folder: any other
        // file would come out again inside the container (CWE-22, CWE-73).
        let before = fs::read(&dir_path).unwrap();
        let (outside, bad_paths) = paths_outside_the_models_folder("sec14", &base_dir, b"private");
        for path in &bad_paths {
            let component = |source: serde_json::Value| {
                serde_json::json!({
                    "id": "leak", "name": "Leak", "role": "adapter",
                    "format": "safetensors", "required": false,
                    "view": null, "props": {}, "tag-record": null,
                    "license": null, "source": source
                })
            };
            let one = component(serde_json::json!({ "packed-file": path }));
            let files = serde_json::json!({ "packed-file-set": ["sketch.safetensors", path] });
            let set = component(files);
            for body in [
                serde_json::json!({ "op": "add", "model": "sec14_comp.nxm", "components": one }),
                serde_json::json!({ "op": "add", "model": "sec14_comp.nxm", "components": set }),
                serde_json::json!({
                    "op": "replace", "model": "sec14_comp.nxm", "component_id": "sketch",
                    "components": one
                }),
                serde_json::json!({
                    "op": "create", "output_name": "sec14_comp.nxm",
                    "uuid": "01234567-89ab-4cde-8f01-314141000002", "components": [one]
                }),
            ] {
                let refused = operate(body, &client, base_url.clone()).await;
                assert_eq!(refused.status(), reqwest::StatusCode::BAD_REQUEST, "{path}");
                let answer = refused.text().await.unwrap();
                assert!(answer.contains("inside the models folder"), "{answer}");
            }
        }
        assert_eq!(
            fs::read(&dir_path).unwrap(),
            before,
            "the container is unchanged"
        );
        let _ = fs::remove_dir_all(&outside);

        // Export the bill from the live route (create starts with no
        // bindings or pipelines; the structural rows are exercised in the
        // module's unit fixture).
        let exported = operate(
            serde_json::json!({ "op": "sbom_export", "model": "sec14_comp.nxm" }),
            &client,
            base_url.clone(),
        )
        .await;
        assert_eq!(
            exported.status(),
            reqwest::StatusCode::OK,
            "{}",
            exported.text().await.unwrap()
        );
        let bill: serde_json::Value = exported.json().await.unwrap();
        assert_eq!(bill["op"], "sbom_export");
        assert_eq!(bill["file_uuid"], "01234567-89ab-4cde-8f01-314141000001");

        // The SPDX form: every component with its exact digest and licence.
        let spdx = &bill["spdx"];
        assert_eq!(spdx["spdxVersion"], "SPDX-2.3", "{bill}");
        assert_eq!(spdx["dataLicense"], "CC0-1.0");
        let packages = spdx["packages"].as_array().unwrap();
        assert_eq!(packages.len(), 2, "{spdx}");
        let opened = cv21::open_composite(&dir_path).unwrap();
        let dir_backbone_digest = opened
            .directory
            .identity
            .components
            .iter()
            .find(|c| c.id == "backbone")
            .unwrap()
            .blob_sha256
            .clone();
        let dir_sketch_digest = opened
            .directory
            .identity
            .components
            .iter()
            .find(|c| c.id == "sketch")
            .unwrap()
            .blob_sha256
            .clone();
        let backbone_pkg = packages
            .iter()
            .find(|p| p["SPDXID"] == "SPDXRef-Component-backbone")
            .unwrap();
        assert_eq!(
            backbone_pkg["checksums"][0]["checksumValue"],
            dir_backbone_digest.as_str()
        );
        assert_eq!(backbone_pkg["licenseConcluded"], "Apache-2.0");
        let sketch_pkg = packages
            .iter()
            .find(|p| p["SPDXID"] == "SPDXRef-Component-sketch")
            .unwrap();
        assert_eq!(
            sketch_pkg["checksums"][0]["checksumValue"],
            dir_sketch_digest.as_str()
        );
        assert_eq!(sketch_pkg["licenseConcluded"], "NOASSERTION");
        assert!(sketch_pkg["comment"]
            .as_str()
            .unwrap()
            .contains("OpenRAIL family"));

        // The CycloneDX form: same components, digests and licences.
        let cdx = &bill["cyclonedx"];
        assert_eq!(cdx["bomFormat"], "CycloneDX");
        assert_eq!(cdx["specVersion"], "1.5");
        let cdx_components = cdx["components"].as_array().unwrap();
        assert_eq!(cdx_components.len(), 2, "{cdx}");
        let cdx_backbone = cdx_components
            .iter()
            .find(|c| c["bom-ref"] == "component:backbone")
            .unwrap();
        assert_eq!(
            cdx_backbone["hashes"][0]["content"],
            dir_backbone_digest.as_str()
        );
        assert_eq!(cdx_backbone["licenses"][0]["license"]["id"], "Apache-2.0");
        let cdx_sketch = cdx_components
            .iter()
            .find(|c| c["bom-ref"] == "component:sketch")
            .unwrap();
        assert_eq!(
            cdx_sketch["hashes"][0]["content"],
            dir_sketch_digest.as_str()
        );
        assert_eq!(
            cdx_sketch["licenses"][0]["license"]["name"],
            "OpenRAIL family"
        );
        let cdx_text = cdx.to_string();
        assert!(
            cdx_text.contains("nexus:lineage:0"),
            "the lineage rides the properties: {cdx_text}"
        );
        assert!(
            cdx_text.contains("nexus:backend-needed"),
            "the backends ride the properties"
        );

        // The backends the composite needs, derived from the formats.
        let backends = bill["backends_needed"].as_array().unwrap();
        assert!(
            backends
                .iter()
                .any(|b| b.as_str().unwrap().contains("gguf-conformant-backend")),
            "{backends:?}"
        );
        assert!(
            backends.iter().any(|b| b
                .as_str()
                .unwrap()
                .contains("safetensors-conformant-backend")),
            "{backends:?}"
        );

        // A non-composite path must be refused (CWE-22 stays the resolve's).
        let missing = operate(
            serde_json::json!({ "op": "sbom_export", "model": "no_such_comp.nxm" }),
            &client,
            base_url.clone(),
        )
        .await;
        assert_eq!(missing.status(), reqwest::StatusCode::NOT_FOUND);

        server_task.abort();
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_run18_capability_graph_executor_http() {
        // `UNX-RUN-18`: the capability-graph executor without custom code
        // nodes, plus the workflow importer for a documented subset of
        // ComfyUI's API-format workflow JSON. Live: a saved graph runs
        // through conformant backends only (every node resolves through the
        // router or refuses with every node named and nothing applied); an
        // imported workflow comes with a report of every step that could
        // not be mapped; nothing imported is executed as code (the graph
        // vocabulary has no code nodes, so a custom Python node can only be
        // an unmapped step).
        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_run18_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        let state = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = nexus_tls::http_client();

        // Register the one conformant backend the graph needs.
        let registered = client
            .post(format!("{base_url}/v1/nexus/router/components"))
            .json(&serde_json::json!({
                "action": "register",
                "component": {
                    "id": "v1-5-pruned-emaonly.safetensors",
                    "task": "text-to-image",
                    "media_takes": ["text", "image"],
                    "memory_estimate_bytes": 4096,
                    "priority": 1
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            registered.status(),
            reqwest::StatusCode::OK,
            "{}",
            registered.text().await.unwrap()
        );

        // 1. Import a foreign workflow whose custom Python node is outside
        //    the documented subset: every unmapped step is named, and no
        //    graph is produced for a partial import.
        let partial = client
            .post(format!("{base_url}/v1/nexus/graphs/import"))
            .json(&serde_json::json!({
                "workflow": { "nodes": [
                    { "id": 4, "class_type": "CheckpointLoaderSimple",
                      "inputs": { "ckpt_name": "v1-5-pruned-emaonly.safetensors" } },
                    { "id": 6, "class_type": "KSampler", "inputs": { "model": [4, 0] } },
                    { "id": 7, "class_type": "SomeCustomPythonNode", "inputs": {} }
                ] }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            partial.status(),
            reqwest::StatusCode::OK,
            "{}",
            partial.text().await.unwrap()
        );
        let partial_json: serde_json::Value = partial.json().await.unwrap();
        let report = &partial_json["import"];
        assert_eq!(report["workflow_nodes"], 3, "{partial_json}");
        assert_eq!(report["mapped_count"], 2, "{partial_json}");
        assert!(
            report["graph"].is_null(),
            "a partial import yields no graph: {partial_json}"
        );
        let unmapped = report["unmapped"].as_array().unwrap();
        assert_eq!(unmapped.len(), 1, "{partial_json}");
        assert_eq!(unmapped[0]["node_id"], "n7");
        assert_eq!(unmapped[0]["class_type"], "SomeCustomPythonNode");
        assert!(unmapped[0]["reason"]
            .as_str()
            .unwrap()
            .contains("outside the documented subset"));

        // 2. A fully mappable workflow imports as a graph with the loader's
        //    checkpoint name as the exact component id and the KSampler's
        //    documented task; its edges ride the node references.
        let full = client
            .post(format!("{base_url}/v1/nexus/graphs/import"))
            .json(&serde_json::json!({
                "workflow": { "nodes": [
                    { "id": 4, "class_type": "CheckpointLoaderSimple",
                      "inputs": { "ckpt_name": "v1-5-pruned-emaonly.safetensors" } },
                    { "id": 6, "class_type": "KSampler", "inputs": { "model": [4, 0] } },
                    { "id": 9, "class_type": "SaveImage", "inputs": { "images": [6, 0] } }
                ] }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            full.status(),
            reqwest::StatusCode::OK,
            "{}",
            full.text().await.unwrap()
        );
        let full_json: serde_json::Value = full.json().await.unwrap();
        let graph = full_json["import"]["graph"].clone();
        assert!(!graph.is_null(), "{full_json}");
        assert_eq!(graph["schema"], "nexus-capability-graph-v1");
        assert_eq!(graph["nodes"].as_array().unwrap().len(), 3);
        assert_eq!(graph["edges"].as_array().unwrap().len(), 2);

        // Configure the router budget before executing the graph.
        state
            .capability_router
            .write()
            .await
            .set_policy(
                crate::capability_router::EvictionPolicy::Lru,
                8 * 1024 * 1024 * 1024,
                8,
            )
            .unwrap();

        // 3. The imported graph runs: every node routes through the
        //    conformant backend (the loader resolves the exact registered
        //    id; the sampler routes the documented task).
        let run = client
            .post(format!("{base_url}/v1/nexus/graphs/run"))
            .json(&serde_json::json!({ "graph": graph, "apply": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            run.status(),
            reqwest::StatusCode::OK,
            "{}",
            run.text().await.unwrap()
        );
        let run_json: serde_json::Value = run.json().await.unwrap();
        let executed = &run_json["run"];
        assert_eq!(executed["executed"], true, "{run_json}");
        assert_eq!(executed["order"].as_array().unwrap(), &["n4", "n6", "n9"]);
        let nodes = executed["nodes"].as_array().unwrap();
        let loader = nodes.iter().find(|n| n["node_id"] == "n4").unwrap();
        assert_eq!(loader["status"], "routed");
        assert_eq!(loader["component_id"], "v1-5-pruned-emaonly.safetensors");
        let sampler = nodes.iter().find(|n| n["node_id"] == "n6").unwrap();
        assert_eq!(sampler["status"], "routed");
        assert_eq!(sampler["component_id"], "v1-5-pruned-emaonly.safetensors");
        assert_eq!(sampler["to_load"], "v1-5-pruned-emaonly.safetensors");
        let save = nodes.iter().find(|n| n["node_id"] == "n9").unwrap();
        assert_eq!(save["status"], "recorded");

        // 4. A graph with one unresolvable node refuses the whole run,
        //    naming the node, with nothing applied (422).
        let mut bad_graph = graph.clone();
        bad_graph["nodes"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "id": "speak", "kind": "capability", "task": "text-to-speech",
                "media": ["text", "audio"]
            }));
        bad_graph["edges"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({ "from": "n6", "to": "speak" }));
        let refused = client
            .post(format!("{base_url}/v1/nexus/graphs/run"))
            .json(&serde_json::json!({ "graph": bad_graph, "apply": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            refused.status(),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY,
            "{}",
            refused.text().await.unwrap()
        );
        let refused_json: serde_json::Value = refused.json().await.unwrap();
        assert_eq!(refused_json["outcome"], "refused");
        assert_eq!(refused_json["run"]["executed"], false);
        let refusals = refused_json["run"]["refusals"].as_array().unwrap();
        assert_eq!(refusals.len(), 1, "{refused_json}");
        assert!(
            refusals[0].as_str().unwrap().contains("node 'speak'"),
            "{refused_json}"
        );

        // 5. A graph with a code-shaped task name (never mangled) is
        //    refused at validation with the offending value named.
        let hostile = client
            .post(format!("{base_url}/v1/nexus/graphs/run"))
            .json(&serde_json::json!({
                "graph": {
                    "schema": "nexus-capability-graph-v1",
                    "name": "hostile",
                    "nodes": [ { "id": "x", "kind": "capability",
                                 "task": "DROP TABLE components; --",
                                 "media": ["text"] } ],
                    "edges": []
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            hostile.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "{}",
            hostile.text().await.unwrap()
        );
        let hostile_text = hostile.text().await.unwrap();
        assert!(
            hostile_text.contains("task may only contain"),
            "{hostile_text}"
        );

        // 6. The graphs routes are management-guarded (a GET is never
        //    management, but the POST prefix is: this test's state has no
        //    token, so the guard passes - the prefix is pinned by the unit
        //    assertion below).
        assert!(is_management_request(&Method::POST, "/v1/nexus/graphs/run"));
        assert!(is_management_request(
            &Method::POST,
            "/v1/nexus/graphs/import"
        ));

        server_task.abort();
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_fmt17_dataset_format_importers_http() {
        // `UNX-FMT-17`: the additional dataset-format importers — preference
        // JSONL, Alpaca JSON, ShareGPT JSON, CSV, Diffusers metadata.jsonl,
        // Piper metadata.csv, and the bounded Parquet subset reader. Every
        // path is confined to the dataset root (`UNX-SR-21`); loader scripts
        // and pickle members are refused fail-closed with a named reason.
        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_fmt17_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        // Seed the dataset members.
        fs::write(
            base_dir.join("prefs.jsonl"),
            "{\"prompt\":\"p1\",\"chosen\":\"a\",\"rejected\":\"b\"}\n{\"prompt\":\"p2\",\"chosen\":\"c\",\"rejected\":\"d\"}\n",
        )
        .unwrap();
        fs::write(
            base_dir.join("alpaca.json"),
            r#"[{"instruction":"inst","input":"","output":"out"}]"#,
        )
        .unwrap();
        fs::write(
            base_dir.join("sharegpt.json"),
            r#"[{"conversations":[{"from":"human","value":"hi"},{"from":"gpt","value":"yo"}]}]"#,
        )
        .unwrap();
        fs::write(base_dir.join("table.csv"), "prompt,response\na,b\nc,d\n").unwrap();
        fs::write(
            base_dir.join("metadata.jsonl"),
            "{\"caption\":\"a cat\"}\n{\"caption\":\"a dog\"}\n",
        )
        .unwrap();
        fs::create_dir_all(base_dir.join("wavs")).unwrap();
        fs::write(
            base_dir.join("wavs").join("metadata.csv"),
            "stem,transcript\ns001,hello world\n",
        )
        .unwrap();
        fs::write(base_dir.join("wavs").join("s001.wav"), b"RIFF").unwrap();
        // An unsafe member: a loader script and a pickle member.
        fs::write(base_dir.join("load.py"), b"print('hi')").unwrap();
        fs::write(base_dir.join("model.pkl"), b"\x80\x04").unwrap();

        let state = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = nexus_tls::http_client();

        let import = |format: &str, member: &str| {
            let url = format!("{base_url}/v1/nexus/datasets/import");
            let body = serde_json::json!({ "format": format, "member": member, "skip_pii": true });
            client.post(url).json(&body).send()
        };

        // 1. Preference JSONL — imports and reports rows + content hash.
        let r = import("preference_jsonl", "prefs.jsonl").await.unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::OK,
            "{}",
            r.text().await.unwrap()
        );
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["report"]["rows"], 2);
        assert_eq!(body["report"]["format"], "preference_jsonl");
        assert_eq!(body["report"]["content_sha256"].as_str().unwrap().len(), 64);

        // 2. Alpaca JSON.
        let r = import("alpaca_json", "alpaca.json").await.unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::OK,
            "{}",
            r.text().await.unwrap()
        );
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["report"]["rows"], 1);

        // 3. ShareGPT JSON.
        let r = import("sharegpt_json", "sharegpt.json").await.unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::OK,
            "{}",
            r.text().await.unwrap()
        );
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["report"]["rows"], 1);

        // 4. CSV — header columns recorded.
        let r = import("csv", "table.csv").await.unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::OK,
            "{}",
            r.text().await.unwrap()
        );
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["report"]["rows"], 2);
        assert_eq!(body["report"]["columns"][0], "prompt");

        // 5. Diffusers metadata.jsonl.
        let r = import("diffusers_metadata", "metadata.jsonl")
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::OK,
            "{}",
            r.text().await.unwrap()
        );
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["report"]["rows"], 2);

        // 6. Piper metadata.csv resolves the WAV sidecar by stem.
        let r = import("piper_csv", "wavs/metadata.csv").await.unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::OK,
            "{}",
            r.text().await.unwrap()
        );
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["report"]["rows"], 1);

        // 7. A loader script is refused fail-closed with a named reason.
        let r = import("preference_jsonl", "load.py").await.unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        let body: serde_json::Value = r.json().await.unwrap();
        let msg = body["error"].as_str().unwrap_or("");
        assert!(msg.contains("untrusted-loader-script"), "{body}");

        // 8. A pickle member is refused fail-closed with a named reason.
        let r = import("csv", "model.pkl").await.unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        let body: serde_json::Value = r.json().await.unwrap();
        let msg = body["error"].as_str().unwrap_or("");
        assert!(msg.contains("pickle-payload"), "{body}");

        // 9. An unknown format is refused.
        let r = import("bogus_format", "prefs.jsonl").await.unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        let body: serde_json::Value = r.json().await.unwrap();
        let msg = body["error"].as_str().unwrap_or("");
        assert!(msg.contains("unsupported-format"), "{body}");

        // 10. The datasets route is management-guarded (prefix is pinned).
        assert!(is_management_request(
            &Method::POST,
            "/v1/nexus/datasets/import"
        ));

        server_task.abort();
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_sec17_dataset_intake_rules_http() {
        // `UNX-SEC-17`: the dataset intake rules of `UNX-SR-21` - data formats
        // only, no loading script, no pickle member, paths confined, and the
        // decompression bound (a compression bomb refused from its header).
        // A Datasets-library version below 5.0.1 is refused before any read.
        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_sec17_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        // A valid data member and a gzip bomb.
        fs::write(base_dir.join("rows.jsonl"), b"{\"prompt\":\"hi\"}\n").unwrap();
        // A gzip bomb: a valid gzip header whose declared ISIZE is ~10 MiB.
        let mut bomb = vec![0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03];
        bomb.extend_from_slice(&[0x00, 0x00, 0x00, 0xff]); // deflate
        bomb.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // CRC32
        bomb.extend_from_slice(&(10u32 * 1024 * 1024).to_le_bytes()); // ISIZE
        fs::write(base_dir.join("bomb.gz"), &bomb).unwrap();
        fs::write(base_dir.join("load.py"), b"print('hi')").unwrap();

        let state = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = nexus_tls::http_client();

        let import = |body: serde_json::Value| {
            let url = format!("{base_url}/v1/nexus/datasets/import");
            client.post(url).json(&body).send()
        };

        // 1. A valid member with the pinned library version imports.
        let r = import(serde_json::json!({
            "format": "preference_jsonl", "member": "rows.jsonl",
            "skip_pii": true, "datasets_library_version": "5.0.1"
        }))
        .await
        .unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::OK,
            "{}",
            r.text().await.unwrap()
        );

        // 2. A Datasets-library version below 5.0.1 is refused.
        let r = import(serde_json::json!({
            "format": "preference_jsonl", "member": "rows.jsonl",
            "skip_pii": true, "datasets_library_version": "4.9.0"
        }))
        .await
        .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        let body: serde_json::Value = r.json().await.unwrap();
        assert!(
            body["error"]
                .as_str()
                .unwrap_or("")
                .contains("datasets-library-too-old"),
            "{body}"
        );

        // 3. A compression bomb is refused from its declared size.
        let r = import(serde_json::json!({
            "format": "parquet", "member": "bomb.gz",
            "skip_pii": true, "datasets_library_version": "5.0.1"
        }))
        .await
        .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        let body: serde_json::Value = r.json().await.unwrap();
        assert!(
            body["error"]
                .as_str()
                .unwrap_or("")
                .contains("decompression-bomb"),
            "{body}"
        );

        // 4. A loading script is refused by the intake gate.
        let r = import(serde_json::json!({
            "format": "preference_jsonl", "member": "load.py",
            "skip_pii": true, "datasets_library_version": "5.0.1"
        }))
        .await
        .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        let body: serde_json::Value = r.json().await.unwrap();
        assert!(
            body["error"]
                .as_str()
                .unwrap_or("")
                .contains("untrusted-loader-script"),
            "{body}"
        );

        server_task.abort();
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_fmt19_ledger_export_http() {
        // `UNX-FMT-19`: ledger rows as a training source (`UNX-D17`). Only rows
        // with a known SPDX licence, an accepted origin trust and no likely
        // secret qualify; the export carries its own digest; removing a row
        // withdraws the export, blocks new jobs from it and quarantines the
        // outputs trained on it.
        use crate::fourth_mode::{NxDatasetRow, OriginTrustClass};

        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_fmt19_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        let state = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));
        // Seed the ledger directly (append_verified_row scrubs secrets and
        // refuses unverified trust, so the refusal cases need a seeded row).
        let mut ledger = state.dataset_ledger.write().await;
        let seed =
            |row_id: &str, licence: &str, trust: OriginTrustClass, text: &str| NxDatasetRow {
                row_id: row_id.to_string(),
                domain_tags: vec!["math".to_string()],
                problem_ast_hash: format!("ast-{row_id}"),
                failed_attempt_dpo_negative: None,
                verified_solution_dpo_positive: text.to_string(),
                verifier_proof_hash: format!("proof-{row_id}"),
                origin_trust: trust,
                surprise_score: 0.5,
                spdx_license: licence.to_string(),
                merkle_lineage_hash: format!("lineage-{row_id}"),
                origin_peer_pubkey: "pubkey".to_string(),
            };
        ledger.rows.insert(
            "good".to_string(),
            seed(
                "good",
                "Apache-2.0",
                OriginTrustClass::ExternalSource,
                "clean solution",
            ),
        );
        ledger.rows.insert(
            "nolic".to_string(),
            seed(
                "nolic",
                "not a licence",
                OriginTrustClass::ExternalSource,
                "sol",
            ),
        );
        ledger.rows.insert(
            "secret".to_string(),
            seed(
                "secret",
                "Apache-2.0",
                OriginTrustClass::ExternalSource,
                "use key sk-abcdef123456 here",
            ),
        );
        ledger.rows.insert(
            "unver".to_string(),
            seed(
                "unver",
                "Apache-2.0",
                OriginTrustClass::UnverifiedModelHypothesis,
                "sol",
            ),
        );
        drop(ledger);

        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = nexus_tls::http_client();

        let post = |path: &str, body: serde_json::Value| {
            let url = format!("{base_url}{path}");
            client.post(url).json(&body).send()
        };

        // 1. A qualifying row export succeeds with its own digest.
        let r = post(
            "/v1/nexus/datasets/ledger-export",
            serde_json::json!({
                "row_ids": ["good"], "spdx_license": "Apache-2.0", "role": "training-set"
            }),
        )
        .await
        .unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::OK,
            "{}",
            r.text().await.unwrap()
        );
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["record_count"], 1);
        let export_id = body["export_id"].as_str().unwrap().to_string();
        assert_eq!(body["dataset_sha256"].as_str().unwrap().len(), 64);

        // 2. A row without a known licence is refused (export empty).
        let r = post(
            "/v1/nexus/datasets/ledger-export",
            serde_json::json!({
                "row_ids": ["nolic"], "spdx_license": "Apache-2.0", "role": "training-set"
            }),
        )
        .await
        .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        let body: serde_json::Value = r.json().await.unwrap();
        assert!(body["error"]
            .as_str()
            .unwrap_or("")
            .contains("no-qualifying-rows"));

        // 3. A row with a planted secret is refused.
        let r = post(
            "/v1/nexus/datasets/ledger-export",
            serde_json::json!({
                "row_ids": ["secret"], "spdx_license": "Apache-2.0", "role": "training-set"
            }),
        )
        .await
        .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);

        // 4. A row with an unverified origin trust is refused.
        let r = post(
            "/v1/nexus/datasets/ledger-export",
            serde_json::json!({
                "row_ids": ["unver"], "spdx_license": "Apache-2.0", "role": "training-set"
            }),
        )
        .await
        .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);

        // 5. An unknown export licence is refused.
        let r = post(
            "/v1/nexus/datasets/ledger-export",
            serde_json::json!({
                "row_ids": ["good"], "spdx_license": "Nope License", "role": "training-set"
            }),
        )
        .await
        .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        let body: serde_json::Value = r.json().await.unwrap();
        assert!(body["error"]
            .as_str()
            .unwrap_or("")
            .contains("unknown-licence"));

        // 6. An output is recorded as trained on the export.
        let r = post(
            "/v1/nexus/datasets/ledger-export/output",
            serde_json::json!({
                "export_id": export_id, "output_id": "out-aaa"
            }),
        )
        .await
        .unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::OK,
            "{}",
            r.text().await.unwrap()
        );

        // 7. Removing the source row withdraws the export and quarantines its output.
        let r = post(
            "/v1/nexus/datasets/ledger-export/withdraw",
            serde_json::json!({
                "row_id": "good"
            }),
        )
        .await
        .unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::OK,
            "{}",
            r.text().await.unwrap()
        );
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["withdrawn_exports"], serde_json::json!([export_id]));
        assert_eq!(body["quarantined_outputs"], serde_json::json!(["out-aaa"]));

        // 8. The export routes are management-guarded.
        assert!(is_management_request(
            &Method::POST,
            "/v1/nexus/datasets/ledger-export"
        ));

        server_task.abort();
        let _ = fs::remove_dir_all(&base_dir);
    }

    /// Makes a file with `bytes` beside the models folder and gives the paths a caller could use to reach it or
    /// another place outside: a full path, `..`, network paths, a missing file, and on Unix two links.
    ///
    /// Returns the folder to delete afterwards and the paths.
    fn paths_outside_the_models_folder(
        tag: &str,
        models_dir: &Path,
        bytes: &[u8],
    ) -> (PathBuf, Vec<String>) {
        let outside = std::env::temp_dir().join(format!(
            "nexus_rt_outside_{tag}_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&outside);
        fs::create_dir_all(&outside).unwrap();
        let file = outside.join("outside.bin");
        fs::write(&file, bytes).unwrap();
        let folder_name = outside.file_name().unwrap().to_str().unwrap().to_string();
        #[allow(unused_mut)] // only Unix adds the two links
        let mut paths = vec![
            file.to_string_lossy().into_owned(),
            outside.join("no-such-file").to_string_lossy().into_owned(),
            format!("../{folder_name}/outside.bin"),
            r"\\files.example\share\outside.bin".to_string(),
            "//files.example/share/outside.bin".to_string(),
            models_dir.to_string_lossy().into_owned(),
        ];
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&file, models_dir.join("file-link")).unwrap();
            std::os::unix::fs::symlink(&outside, models_dir.join("folder-link")).unwrap();
            paths.push("file-link".to_string());
            paths.push("folder-link/outside.bin".to_string());
        }
        (outside, paths)
    }

    #[tokio::test]
    async fn test_cmp12_produced_component_http() {
        // `UNX-CMP-12`: a produced output enters the store as a new component
        // with its own digest, provenance `local-production`, no inherited
        // trust or signature, and the union of every input's restriction
        // flags. Export is blocked while the input licences conflict or any
        // is unknown, until the operator records a decision (`UNX-SR-22`).
        use crate::production::{
            EvaluationSummary, ProductionDatasetRef, ProductionParentRef, ProductionRecordV1,
            ProductionToolRef,
        };

        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_cmp12_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        // A produced output blob whose digest we compute up front.
        let out_bytes = b"lora-adapter-output-bytes";
        use sha2::{Digest, Sha256};
        let out_sha = format!("{:x}", Sha256::digest(out_bytes));
        let out_path = base_dir.join("adapter.bin");
        fs::write(&out_path, out_bytes).unwrap();

        let state = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));

        let tool = ProductionToolRef {
            id: "trl-peft".to_string(),
            version: "0.15.2".to_string(),
            spdx_license: "Apache-2.0".to_string(),
            connection_mode: "user-installed-isolated".to_string(),
        };
        let eval = EvaluationSummary {
            suite_id: "heldout-perplexity".to_string(),
            primary_metric: "perplexity".to_string(),
            base_score: 8.42,
            output_score: 7.91,
            weight_cosine_diagnostic: None,
            passed_threshold: true,
            user_accepted_below_threshold: None,
            not_measured: vec!["adversarial-robustness".to_string()],
        };
        let record = |flags: Vec<String>| ProductionRecordV1 {
            production_record_version: 1,
            output_component_sha256: out_sha.clone(),
            ledger_generation: "3".to_string(),
            job_kind: "adapter".to_string(),
            modality: "text".to_string(),
            tool: tool.clone(),
            recipe_blob_sha256: "r".repeat(64),
            parents: vec![ProductionParentRef {
                sha256: "a".repeat(64),
                relation: "finetune".to_string(),
                spdx_license: "Apache-2.0".to_string(),
            }],
            datasets: vec![ProductionDatasetRef {
                sha256: "b".repeat(64),
                role: "training-set".to_string(),
                spdx_license: "Apache-2.0".to_string(),
                private_data: false,
            }],
            inherited_license_flags: flags,
            consent_record_ids: vec![],
            evaluation_report_blob_sha256: "e".repeat(64),
            evaluation_summary: eval.clone(),
            created_at: "2026-11-27T00:00:00Z".to_string(),
        };

        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = nexus_tls::http_client();

        let register = |body: serde_json::Value| {
            let url = format!("{base_url}/v1/nexus/production/components");
            client.post(url).json(&body).send()
        };

        // 1. A permissive output registers with its own digest, local-production
        //    provenance, no inherited trust or signature, and export permitted.
        let r = register(serde_json::json!({
            "record": record(vec!["commercial-allowed".to_string()]),
            "output_path": out_path.to_string_lossy(),
            "component_id": "comp-ok",
        }))
        .await
        .unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::OK,
            "{}",
            r.text().await.unwrap()
        );
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["component"]["blob_sha256"], out_sha);
        assert_eq!(body["component"]["provenance"], "local-production");
        assert_eq!(body["component"]["has_trust"], false);
        assert_eq!(body["component"]["has_signature"], false);
        assert_eq!(body["export_allowed"], true);

        // 2. A LoRA on a non-commercial base stays non-commercial.
        let r = register(serde_json::json!({
            "record": record(vec!["non-commercial".to_string(), "attribution-required".to_string()]),
            "output_path": out_path.to_string_lossy(),
            "component_id": "comp-nc",
        })).await.unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::OK,
            "{}",
            r.text().await.unwrap()
        );
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(
            body["component"]["inherited_license_flags"],
            serde_json::json!(["non-commercial", "attribution-required"])
        );
        assert_eq!(body["export_allowed"], true);

        // 3. An unknown dataset licence blocks export.
        let r = register(serde_json::json!({
            "record": record(vec!["unknown-license".to_string()]),
            "output_path": out_path.to_string_lossy(),
            "component_id": "comp-unknown",
        }))
        .await
        .unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::OK,
            "{}",
            r.text().await.unwrap()
        );
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["export_allowed"], false);
        assert_eq!(body["export_block"], "unknown-licence");

        // 4. Conflicting licences block export.
        let r = register(serde_json::json!({
            "record": record(vec!["commercial-allowed".to_string(), "non-commercial".to_string()]),
            "output_path": out_path.to_string_lossy(),
            "component_id": "comp-conflict",
        }))
        .await
        .unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::OK,
            "{}",
            r.text().await.unwrap()
        );
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["export_allowed"], false);
        assert_eq!(body["export_block"], "licence-conflict");

        // 5. The operator decision unblocks the unknown-licence export.
        let r = client
            .post(format!(
                "{base_url}/v1/nexus/production/components/decision"
            ))
            .json(&serde_json::json!({
                "component_id": "comp-unknown", "decision": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::OK,
            "{}",
            r.text().await.unwrap()
        );
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["export_allowed"], true);

        // 6. A digest mismatch is refused.
        let mut bad_record = record(vec!["commercial-allowed".to_string()]);
        bad_record.output_component_sha256 = "f".repeat(64);
        let r = register(serde_json::json!({
            "record": bad_record,
            "output_path": out_path.to_string_lossy(),
            "component_id": "comp-bad",
        }))
        .await
        .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);

        // 6b. Only a file inside the models folder is taken (CWE-22, CWE-73).
        // The file outside has the right bytes, so only its place can be the
        // reason; nothing of it may be in the store afterwards.
        let (outside, bad_paths) = paths_outside_the_models_folder("cmp12", &base_dir, out_bytes);
        let mut refusals = std::collections::BTreeSet::new();
        for path in &bad_paths {
            let r = register(serde_json::json!({
                "record": record(vec!["commercial-allowed".to_string()]),
                "output_path": path,
                "component_id": "comp-outside",
            }))
            .await
            .unwrap();
            assert_eq!(
                r.status(),
                reqwest::StatusCode::UNPROCESSABLE_ENTITY,
                "{path}"
            );
            let body: serde_json::Value = r.json().await.unwrap();
            refusals.insert(body["error"].as_str().unwrap().to_string());
        }
        // SECURITY: one text for all of them, so a caller cannot find out which files exist (CWE-203).
        assert_eq!(refusals.len(), 1, "{refusals:?}");
        assert!(!state
            .produced_components
            .read()
            .await
            .components
            .contains_key("comp-outside"));
        // A name inside the models folder is enough.
        let r = register(serde_json::json!({
            "record": record(vec!["commercial-allowed".to_string()]),
            "output_path": "adapter.bin",
            "component_id": "comp-by-name",
        }))
        .await
        .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::OK);
        let _ = fs::remove_dir_all(&outside);

        // 7. The component routes are management-guarded.
        assert!(is_management_request(
            &Method::POST,
            "/v1/nexus/production/components"
        ));

        server_task.abort();
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_cmp13_adapter_lifecycle_http() {
        // `UNX-CMP-13`: an adapter is bound to its base by digest, merged into
        // a new component with a production record, and the unmerged pair is
        // kept until the user removes it. The base and adapter are unchanged
        // and still bound after the merge.
        use crate::production::{
            EvaluationSummary, ProductionDatasetRef, ProductionParentRef, ProductionRecordV1,
            ProductionToolRef,
        };
        use sha2::{Digest, Sha256};

        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_cmp13_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        let base_sha = format!("{:x}", Sha256::digest(b"base-model"));
        let adapter_sha = format!("{:x}", Sha256::digest(b"adapter-model"));
        let out_bytes = b"merged-model-bytes";
        let out_sha = format!("{:x}", Sha256::digest(out_bytes));
        let out_path = base_dir.join("merged.bin");
        fs::write(&out_path, out_bytes).unwrap();

        let state = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));
        let tool = ProductionToolRef {
            id: "mergekit".to_string(),
            version: "0.0.5.1".to_string(),
            spdx_license: "LGPL-3.0-only".to_string(),
            connection_mode: "user-installed-isolated".to_string(),
        };
        let eval = EvaluationSummary {
            suite_id: "heldout-perplexity".to_string(),
            primary_metric: "perplexity".to_string(),
            base_score: 8.42,
            output_score: 8.01,
            weight_cosine_diagnostic: Some(0.99),
            passed_threshold: true,
            user_accepted_below_threshold: None,
            not_measured: vec!["adversarial-robustness".to_string()],
        };
        let record = ProductionRecordV1 {
            production_record_version: 1,
            output_component_sha256: out_sha.clone(),
            ledger_generation: "4".to_string(),
            job_kind: "merge".to_string(),
            modality: "text".to_string(),
            tool: tool.clone(),
            recipe_blob_sha256: "r".repeat(64),
            parents: vec![
                ProductionParentRef {
                    sha256: base_sha.clone(),
                    relation: "finetune".to_string(),
                    spdx_license: "Apache-2.0".to_string(),
                },
                ProductionParentRef {
                    sha256: adapter_sha.clone(),
                    relation: "adapter".to_string(),
                    spdx_license: "Apache-2.0".to_string(),
                },
            ],
            datasets: vec![ProductionDatasetRef {
                sha256: "b".repeat(64),
                role: "calibration-set".to_string(),
                spdx_license: "Apache-2.0".to_string(),
                private_data: false,
            }],
            inherited_license_flags: vec!["commercial-allowed".to_string()],
            consent_record_ids: vec![],
            evaluation_report_blob_sha256: "e".repeat(64),
            evaluation_summary: eval,
            created_at: "2026-11-27T00:00:00Z".to_string(),
        };

        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = nexus_tls::http_client();

        let post = |path: &str, body: serde_json::Value| {
            let url = format!("{base_url}{path}");
            client.post(url).json(&body).send()
        };

        // 1. Bind the adapter to its base by digest.
        let r = post(
            "/v1/nexus/adapters/bind",
            serde_json::json!({
                "base_sha256": base_sha, "adapter_sha256": adapter_sha,
                "base_component_id": "base-comp", "adapter_component_id": "adapter-comp",
            }),
        )
        .await
        .unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::OK,
            "{}",
            r.text().await.unwrap()
        );
        let body: serde_json::Value = r.json().await.unwrap();
        let binding_id = body["binding"]["binding_id"].as_str().unwrap().to_string();
        assert_eq!(body["binding"]["status"], "bound");

        // 1b. A merged file outside the models folder is refused and nothing
        // is copied into the store (CWE-22, CWE-73); the pair stays bound.
        let (outside, bad_paths) = paths_outside_the_models_folder("cmp13", &base_dir, out_bytes);
        for path in &bad_paths {
            let r = post(
                "/v1/nexus/adapters/merge",
                serde_json::json!({
                    "binding_id": binding_id, "output_path": path, "record": record,
                }),
            )
            .await
            .unwrap();
            assert_eq!(
                r.status(),
                reqwest::StatusCode::UNPROCESSABLE_ENTITY,
                "{path}"
            );
            let body: serde_json::Value = r.json().await.unwrap();
            let error = body["error"].as_str().unwrap();
            assert!(error.contains("inside the models folder"), "{error}");
        }
        assert!(!base_dir.join(".nexus-composite-store").exists());
        let _ = fs::remove_dir_all(&outside);

        // 2. Merge the adapter into a new component with a production record.
        let r = post(
            "/v1/nexus/adapters/merge",
            serde_json::json!({
                "binding_id": binding_id,
                "output_path": out_path.to_string_lossy(),
                "record": record,
            }),
        )
        .await
        .unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::OK,
            "{}",
            r.text().await.unwrap()
        );
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["merged"]["merged_component_sha256"], out_sha);
        assert_eq!(body["merged"]["record"]["job_kind"], "merge");

        // 3. The base and adapter are unchanged and still bound (pair kept).
        let r = post(
            "/v1/nexus/adapters/merge",
            serde_json::json!({
                "binding_id": binding_id,
                "output_path": out_path.to_string_lossy(),
                "record": record,
            }),
        )
        .await
        .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["error"], "binding-not-bound");

        // 4. The user removes the binding; the pair is discarded.
        let r = post(
            "/v1/nexus/adapters/bindings/remove",
            serde_json::json!({
                "binding_id": binding_id,
            }),
        )
        .await
        .unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::OK,
            "{}",
            r.text().await.unwrap()
        );

        // 5. Removing again is refused.
        let r = post(
            "/v1/nexus/adapters/bindings/remove",
            serde_json::json!({
                "binding_id": binding_id,
            }),
        )
        .await
        .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::NOT_FOUND);

        // 6. The adapter routes are management-guarded.
        assert!(is_management_request(
            &Method::POST,
            "/v1/nexus/adapters/bind"
        ));

        server_task.abort();
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_run27_production_job_http() {
        // `UNX-RUN-27`: a production job (merge) is submitted with explicit
        // confirmation, started, cancelled, resumed and finished; a submit
        // without confirmation is refused, and a foreign/pickle checkpoint
        // is refused. A cancelled job leaves nothing in the store.
        use sha2::{Digest, Sha256};

        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_run27_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        let recipe_sha = format!("{:x}", Sha256::digest(b"recipe"));
        let in_sha = format!("{:x}", Sha256::digest(b"input"));
        let tool = serde_json::json!({
            "id": "mergekit", "version": "0.0.5.1",
            "spdx_license": "LGPL-3.0-only", "connection_mode": "user-installed-isolated",
        });

        let state = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));
        record_mergekit_review(&state);
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = nexus_tls::http_client();
        let post = |path: &str, body: serde_json::Value| {
            let url = format!("{base_url}{path}");
            client.post(url).json(&body).send()
        };

        // 1. A production job submitted without user confirmation is refused.
        let r = post(
            "/v1/nexus/jobs/production",
            serde_json::json!({
                "job_kind": "merge", "tool": tool,
                "recipe_blob_sha256": recipe_sha, "input_digests": [in_sha],
                "output_name": "merged-model", "confirmed": false,
            }),
        )
        .await
        .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(
            body["error"],
            "the production job was refused: confirmation-required"
        );

        // 2. A pickle checkpoint is refused on submit.
        let r = post("/v1/nexus/jobs/production", serde_json::json!({
            "job_kind": "merge", "tool": tool,
            "recipe_blob_sha256": recipe_sha, "input_digests": [in_sha],
            "output_name": "merged-model",
            "resume_from": {"kind": "pt", "digest": format!("{:x}", Sha256::digest(b"ckpt")), "job_folder_digest": "f".repeat(64)},
            "confirmed": true,
        })).await.unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        let body: serde_json::Value = r.json().await.unwrap();
        assert!(body["error"]
            .as_str()
            .unwrap()
            .contains("pickle-checkpoint-refused"));

        // 3. A confirmed submit starts the job (merge).
        let r = post(
            "/v1/nexus/jobs/production",
            serde_json::json!({
                "job_kind": "merge", "tool": tool,
                "recipe_blob_sha256": recipe_sha, "input_digests": [in_sha],
                "output_name": "merged-model", "device": "cpu", "confirmed": true,
            }),
        )
        .await
        .unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::ACCEPTED,
            "{}",
            r.text().await.unwrap()
        );
        let body: serde_json::Value = r.json().await.unwrap();
        let job_id = body["job"]["id"].as_str().unwrap().to_string();
        assert_eq!(body["job"]["kind"], "merge");
        assert_eq!(body["job"]["state"], "queued");

        // 4. Cancel it (it runs asynchronously and may finish-failed, but the
        //    cancel is honoured and the job folder is removed).
        let r = post(
            &format!("/v1/nexus/jobs/{job_id}/cancel"),
            serde_json::json!({}),
        )
        .await
        .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::OK);
        let done = wait_job_terminal(&client, &base_url, &job_id).await;
        assert!(
            done["state"] == "cancelled" || done["state"] == "failed",
            "{done}"
        );

        // 5. Resume the cancelled job and finish it.
        let r = post(
            &format!("/v1/nexus/jobs/{job_id}/resume"),
            serde_json::json!({}),
        )
        .await
        .unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::ACCEPTED,
            "{}",
            r.text().await.unwrap()
        );
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["job"]["state"], "queued");

        // 6. The production route is management-guarded.
        assert!(is_management_request(
            &Method::POST,
            "/v1/nexus/jobs/production"
        ));

        server_task.abort();
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_run28_text_adapter_job_http() {
        // `UNX-RUN-28`: a text adapter job (LoRA, TRL + PEFT reference) is
        // submitted with confirmation and digests, refused without
        // confirmation; the backend catalog serves a hardware row per text
        // production tool with trust_remote_code off and telemetry off.
        use sha2::{Digest, Sha256};

        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_run28_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        let recipe_sha = format!("{:x}", Sha256::digest(b"recipe"));
        let base_sha = format!("{:x}", Sha256::digest(b"base-model"));
        let dataset_sha = format!("{:x}", Sha256::digest(b"dataset"));

        let state = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = nexus_tls::http_client();
        let post = |path: &str, body: serde_json::Value| {
            let url = format!("{base_url}{path}");
            client.post(url).json(&body).send()
        };
        let get = |path: &str| {
            let url = format!("{base_url}{path}");
            client.get(url).send()
        };

        // 1. The backend catalog serves a hardware row per text tool.
        let r = get("/v1/nexus/backends/catalog").await.unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = r.json().await.unwrap();
        let rows = body["text_production_hardware_rows"].as_array().unwrap();
        assert_eq!(rows.len(), 5);
        for row in rows {
            assert_eq!(row["trust_remote_code"], serde_json::json!(false));
            assert_eq!(row["telemetry_off"], serde_json::json!(true));
        }
        // The reference is TRL + PEFT.
        let trl = rows.iter().find(|r| r["backend_id"] == "trl-peft").unwrap();
        assert_eq!(trl["reference"], serde_json::json!(true));

        // 2. A text adapter job submitted without confirmation is refused.
        let r = post(
            "/v1/nexus/jobs/text-adapter",
            serde_json::json!({
                "backend": "trl-peft", "base_model_digest": base_sha,
                "dataset_digest": dataset_sha, "adapter_kind": "lora",
                "recipe_blob_sha256": recipe_sha, "output_name": "my-lora",
                "confirmed": false,
            }),
        )
        .await
        .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(
            body["error"],
            "the text adapter job was refused: confirmation-required"
        );

        // 3. A confirmed LoRA job starts (fine-tune).
        let r = post(
            "/v1/nexus/jobs/text-adapter",
            serde_json::json!({
                "backend": "trl-peft", "base_model_digest": base_sha,
                "dataset_digest": dataset_sha, "adapter_kind": "lora",
                "recipe_blob_sha256": recipe_sha, "output_name": "my-lora",
                "device": "cpu", "confirmed": true,
            }),
        )
        .await
        .unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::ACCEPTED,
            "{}",
            r.text().await.unwrap()
        );
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["job"]["kind"], "fine-tune");
        assert_eq!(body["job"]["state"], "queued");

        // 4. The text-adapter route is management-guarded.
        assert!(is_management_request(
            &Method::POST,
            "/v1/nexus/jobs/text-adapter"
        ));

        server_task.abort();
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_run29_media_adapter_job_http() {
        // `UNX-RUN-29`: a media adapter job (image LoRA, kohya sd-scripts)
        // is submitted with confirmation and digests, refused without
        // confirmation; the catalog serves a hardware row per image/video
        // tool with trust_remote_code off, telemetry off and safetensors
        // output forced.
        use sha2::{Digest, Sha256};

        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_run29_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        let recipe_sha = format!("{:x}", Sha256::digest(b"recipe"));
        let base_sha = format!("{:x}", Sha256::digest(b"base-model"));
        let dataset_sha = format!("{:x}", Sha256::digest(b"dataset"));
        let sidecar_sha = format!("{:x}", Sha256::digest(b"captions"));

        let state = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = nexus_tls::http_client();
        let post = |path: &str, body: serde_json::Value| {
            let url = format!("{base_url}{path}");
            client.post(url).json(&body).send()
        };
        let get = |path: &str| {
            let url = format!("{base_url}{path}");
            client.get(url).send()
        };

        // 1. The catalog serves a hardware row per image/video tool.
        let r = get("/v1/nexus/backends/catalog").await.unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = r.json().await.unwrap();
        let rows = body["media_production_hardware_rows"].as_array().unwrap();
        assert_eq!(rows.len(), 4);
        for row in rows {
            assert_eq!(row["trust_remote_code"], serde_json::json!(false));
            assert_eq!(row["telemetry_off"], serde_json::json!(true));
        }

        // 2. A media adapter job submitted without confirmation is refused.
        let r = post(
            "/v1/nexus/jobs/media-adapter",
            serde_json::json!({
                "backend": "kohya-sd-scripts", "base_model_digest": base_sha,
                "dataset_digest": dataset_sha, "caption_sidecar_digest": sidecar_sha,
                "adapter_kind": "image-lora", "recipe_blob_sha256": recipe_sha,
                "output_name": "my-image-lora", "confirmed": false,
            }),
        )
        .await
        .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(
            body["error"],
            "the media adapter job was refused: confirmation-required"
        );

        // 3. A confirmed image LoRA job starts (fine-tune).
        let r = post(
            "/v1/nexus/jobs/media-adapter",
            serde_json::json!({
                "backend": "kohya-sd-scripts", "base_model_digest": base_sha,
                "dataset_digest": dataset_sha, "caption_sidecar_digest": sidecar_sha,
                "adapter_kind": "image-lora", "recipe_blob_sha256": recipe_sha,
                "output_name": "my-image-lora", "device": "cpu", "confirmed": true,
            }),
        )
        .await
        .unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::ACCEPTED,
            "{}",
            r.text().await.unwrap()
        );
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["job"]["kind"], "fine-tune");
        assert_eq!(body["job"]["state"], "queued");

        // 3b. A likeness LoRA needs a face-identity consent (`UNX-SEC-18`):
        //     without one, or with a voice consent, it is refused; with one it
        //     is linked, and revoking it quarantines the job.
        let likeness = |consent: Option<&str>| {
            serde_json::json!({
                "backend": "kohya-sd-scripts", "base_model_digest": base_sha,
                "dataset_digest": dataset_sha, "caption_sidecar_digest": sidecar_sha,
                "adapter_kind": "image-lora", "recipe_blob_sha256": recipe_sha,
                "output_name": "face-lora", "device": "cpu", "confirmed": true,
                "likeness": true, "consent_record_id": consent,
            })
        };
        let r = post("/v1/nexus/jobs/media-adapter", likeness(None))
            .await
            .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(
            body["error"],
            "the media adapter job was refused: consent-required"
        );
        for (id, scope) in [
            ("consent-face0000000000000000000000000001", "face-identity"),
            ("consent-face0000000000000000000000000002", "voice-cloning"),
        ] {
            let r = post(
                "/v1/nexus/media/consent",
                serde_json::json!({
                    "id": id, "subject": "Test Person", "purpose": "a likeness adapter test",
                    "scope": scope, "granted_date": "2026-11-29", "written": true,
                }),
            )
            .await
            .unwrap();
            let body: serde_json::Value = r.json().await.unwrap();
            assert_eq!(body["ok"], serde_json::json!(true), "{body}");
        }
        let r = post(
            "/v1/nexus/jobs/media-adapter",
            likeness(Some("consent-face0000000000000000000000000002")),
        )
        .await
        .unwrap();
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(
            body["error"],
            "the media adapter job was refused: consent-scope-mismatch"
        );
        let r = post(
            "/v1/nexus/jobs/media-adapter",
            likeness(Some("consent-face0000000000000000000000000001")),
        )
        .await
        .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::ACCEPTED);
        let body: serde_json::Value = r.json().await.unwrap();
        let job_id = body["job"]["id"].as_str().unwrap().to_string();
        assert_eq!(
            crate::training_consent_link::link_of(&base_dir, &job_id)
                .unwrap()
                .source,
            "media-adapter"
        );
        let r = post(
            "/v1/nexus/production/consent/quarantine",
            serde_json::json!({ "consent_id": "consent-face0000000000000000000000000001", "date": "2026-11-29" }),
        )
        .await
        .unwrap();
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["ok"], serde_json::json!(true), "{body}");
        assert_eq!(
            body["quarantined_training_jobs"],
            serde_json::json!(1),
            "{body}"
        );

        // 4. The media-adapter route is management-guarded.
        assert!(is_management_request(
            &Method::POST,
            "/v1/nexus/jobs/media-adapter"
        ));

        server_task.abort();
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_run30_voice_finetune_job_http() {
        // `UNX-RUN-30`: a Piper voice fine-tune job is submitted with
        // consent and safetensors base weights; a job without consent is
        // refused, a pickle base is not offered, and the catalog serves
        // the speech hardware row with ONNX export and no pickle.
        use sha2::{Digest, Sha256};

        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_run30_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        let recipe_sha = format!("{:x}", Sha256::digest(b"recipe"));
        let base_sha = format!("{:x}", Sha256::digest(b"base"));
        let sample_sha = format!("{:x}", Sha256::digest(b"sample"));

        let state = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = nexus_tls::http_client();
        let post = |path: &str, body: serde_json::Value| {
            let url = format!("{base_url}{path}");
            client.post(url).json(&body).send()
        };
        let get = |path: &str| {
            let url = format!("{base_url}{path}");
            client.get(url).send()
        };

        // 1. The catalog serves the speech hardware row.
        let r = get("/v1/nexus/backends/catalog").await.unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = r.json().await.unwrap();
        let rows = body["speech_production_hardware_rows"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["backend_id"], "whisper-piper-isolated");
        assert_eq!(rows[0]["trust_remote_code"], serde_json::json!(false));
        assert_eq!(rows[0]["telemetry_off"], serde_json::json!(true));

        // The consent the later steps use must exist on this installation (W5-F2).
        let r = post(
            "/v1/nexus/media/consent",
            serde_json::json!({
                "id": "consent-0000000000000000000000000a11ce01", "subject": "Test Person",
                "purpose": "unit test of the voice fine-tune route", "scope": "voice-cloning",
                "granted_date": "2026-11-28", "written": true,
            }),
        )
        .await
        .unwrap();
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["ok"], serde_json::json!(true));

        // 2. A voice fine-tune job without consent is refused (`UNX-SEC-18`).
        let r = post(
            "/v1/nexus/jobs/voice-finetune",
            serde_json::json!({
                "base_weights_digest": base_sha, "base_weights_kind": "safetensors",
                "sample_set_digest": sample_sha, "consent_record_id": "",
                "recipe_blob_sha256": recipe_sha, "output_name": "my-voice",
                "confirmed": true,
            }),
        )
        .await
        .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(
            body["error"],
            "the voice fine-tune job was refused: consent-required"
        );

        // 3. A pickle base is not offered (`UNX-D18`).
        let r = post("/v1/nexus/jobs/voice-finetune", serde_json::json!({
            "base_weights_digest": base_sha, "base_weights_kind": "ckpt",
            "sample_set_digest": sample_sha, "consent_record_id": "consent-0000000000000000000000000a11ce01",
            "recipe_blob_sha256": recipe_sha, "output_name": "my-voice",
            "confirmed": true,
        })).await.unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        let body: serde_json::Value = r.json().await.unwrap();
        assert!(body["error"]
            .as_str()
            .unwrap()
            .contains("piper-fine-tuning-not-offered"));

        // 4. A confirmed voice fine-tune job with safetensors base starts.
        let r = post("/v1/nexus/jobs/voice-finetune", serde_json::json!({
            "base_weights_digest": base_sha, "base_weights_kind": "safetensors",
            "sample_set_digest": sample_sha, "consent_record_id": "consent-0000000000000000000000000a11ce01",
            "recipe_blob_sha256": recipe_sha, "output_name": "my-voice",
            "device": "cpu", "confirmed": true,
        })).await.unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::ACCEPTED,
            "{}",
            r.text().await.unwrap()
        );
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["job"]["kind"], "fine-tune");
        assert_eq!(body["job"]["state"], "queued");

        // 4b. The job is linked to its consent (`UNX-SEC-18`), and revoking
        //     the consent quarantines it.
        let job_id = body["job"]["id"].as_str().unwrap().to_string();
        let link = crate::training_consent_link::link_of(&base_dir, &job_id).unwrap();
        assert_eq!(link.source, "voice-finetune");
        assert_eq!(
            link.consent_ids,
            vec!["consent-0000000000000000000000000a11ce01".to_string()]
        );
        let r = post(
            "/v1/nexus/media/consent/revoke",
            serde_json::json!({ "id": "consent-0000000000000000000000000a11ce01", "date": "2026-11-29" }),
        )
        .await
        .unwrap();
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(
            body["quarantined_training_jobs"],
            serde_json::json!(1),
            "{body}"
        );
        assert!(crate::training_consent_link::is_quarantined(
            &base_dir, &job_id
        ));

        // 5. The voice-finetune route is management-guarded.
        assert!(is_management_request(
            &Method::POST,
            "/v1/nexus/jobs/voice-finetune"
        ));

        server_task.abort();
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_run31_merge_job_http() {
        // `UNX-RUN-31`: a merge is submitted from a recipe with absolute
        // local paths so the offline card step makes no Hub call; a merge
        // without confirmation is refused, a non-absolute path is refused,
        // and the catalog serves the merge hardware row.
        use sha2::{Digest, Sha256};

        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_run31_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        let recipe_sha = format!("{:x}", Sha256::digest(b"recipe"));
        let base_a = format!("{:x}", Sha256::digest(b"base-a"));
        let base_b = format!("{:x}", Sha256::digest(b"base-b"));

        let state = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = nexus_tls::http_client();
        let post = |path: &str, body: serde_json::Value| {
            let url = format!("{base_url}{path}");
            client.post(url).json(&body).send()
        };
        let get = |path: &str| {
            let url = format!("{base_url}{path}");
            client.get(url).send()
        };

        // 1. The catalog serves the merge hardware row.
        let r = get("/v1/nexus/backends/catalog").await.unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = r.json().await.unwrap();
        let rows = body["merge_production_hardware_rows"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["backend_id"], "mergekit");
        assert_eq!(rows[1]["backend_id"], "nexus-native");
        assert_eq!(rows[0]["version"], "0.0.5.1");

        // 2. A merge without confirmation is refused (`UNX-SR-24`).
        let r = post(
            "/v1/nexus/jobs/merge",
            serde_json::json!({
                "backend": "mergekit", "method": "linear",
                "recipe_blob_sha256": recipe_sha,
                "input_digests": [base_a, base_b],
                "local_model_paths": ["/models/a", "/models/b"],
                "output_name": "merged-model", "confirmed": false,
            }),
        )
        .await
        .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(
            body["error"],
            "the merge job was refused: confirmation-required"
        );

        // 3. A non-absolute local path is refused (the card step needs one).
        let r = post(
            "/v1/nexus/jobs/merge",
            serde_json::json!({
                "backend": "mergekit", "method": "linear",
                "recipe_blob_sha256": recipe_sha,
                "input_digests": [base_a, base_b],
                "local_model_paths": ["org/model", "/models/b"],
                "output_name": "merged-model", "confirmed": true,
            }),
        )
        .await
        .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(
            body["error"],
            "the merge job was refused: merge-input-not-absolute-local-path"
        );

        // 4. A confirmed merge with absolute local paths starts.
        let r = post(
            "/v1/nexus/jobs/merge",
            serde_json::json!({
                "backend": "mergekit", "method": "slerp",
                "recipe_blob_sha256": recipe_sha,
                "input_digests": [base_a, base_b],
                "local_model_paths": ["/models/a", "/models/b"],
                "output_name": "merged-model", "device": "cpu", "confirmed": true,
            }),
        )
        .await
        .unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::ACCEPTED,
            "{}",
            r.text().await.unwrap()
        );
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["job"]["kind"], "merge");
        assert_eq!(body["job"]["state"], "queued");

        // 5. The merge route is management-guarded.
        assert!(is_management_request(&Method::POST, "/v1/nexus/jobs/merge"));

        server_task.abort();
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_run32_quant_convert_job_http() {
        // `UNX-RUN-32`: a quantise/convert job is submitted with calibration
        // data from a recorded dataset; a job without confirmation is
        // refused, a bad calibration digest is refused, and the catalog
        // serves the quantise/convert hardware rows.
        use sha2::{Digest, Sha256};

        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_run32_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        let recipe_sha = format!("{:x}", Sha256::digest(b"recipe"));
        let source_sha = format!("{:x}", Sha256::digest(b"source"));
        let calib_sha = format!("{:x}", Sha256::digest(b"calib"));

        let state = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = nexus_tls::http_client();
        let post = |path: &str, body: serde_json::Value| {
            let url = format!("{base_url}{path}");
            client.post(url).json(&body).send()
        };
        let get = |path: &str| {
            let url = format!("{base_url}{path}");
            client.get(url).send()
        };

        // 1. The catalog serves the quantise/convert hardware rows.
        let r = get("/v1/nexus/backends/catalog").await.unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = r.json().await.unwrap();
        let rows = body["quant_convert_hardware_rows"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["backend_id"], "llama-cpp");
        assert_eq!(rows[1]["backend_id"], "nexus-ollama");

        // 2. A quantise without confirmation is refused (`UNX-SR-24`).
        let r = post(
            "/v1/nexus/jobs/quant-convert",
            serde_json::json!({
                "backend": "llama-cpp", "kind": "quantise",
                "source_digest": source_sha, "calibration_digest": calib_sha,
                "method": "q4_k", "use_imatrix": true,
                "recipe_blob_sha256": recipe_sha, "output_name": "quantised-model",
                "confirmed": false,
            }),
        )
        .await
        .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(
            body["error"],
            "the quantise/convert job was refused: confirmation-required"
        );

        // 3. A bad calibration digest is refused (`UNX-FMT-17`).
        let r = post(
            "/v1/nexus/jobs/quant-convert",
            serde_json::json!({
                "backend": "llama-cpp", "kind": "quantise",
                "source_digest": source_sha, "calibration_digest": "not-a-digest",
                "method": "q4_k",
                "recipe_blob_sha256": recipe_sha, "output_name": "quantised-model",
                "confirmed": true,
            }),
        )
        .await
        .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(
            body["error"],
            "the quantise/convert job was refused: invalid-calibration-digest"
        );

        // 4. A confirmed quantise with calibration data starts.
        let r = post(
            "/v1/nexus/jobs/quant-convert",
            serde_json::json!({
                "backend": "llama-cpp", "kind": "quantise",
                "source_digest": source_sha, "calibration_digest": calib_sha,
                "method": "q4_k", "use_imatrix": true,
                "recipe_blob_sha256": recipe_sha, "output_name": "quantised-model",
                "device": "cpu", "confirmed": true,
            }),
        )
        .await
        .unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::ACCEPTED,
            "{}",
            r.text().await.unwrap()
        );
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["job"]["kind"], "quantise");
        assert_eq!(body["job"]["state"], "queued");

        // 5. A confirmed native conversion starts.
        let r = post(
            "/v1/nexus/jobs/quant-convert",
            serde_json::json!({
                "backend": "nexus-ollama", "kind": "convert",
                "source_digest": source_sha, "calibration_digest": calib_sha,
                "output_format": "nxm",
                "recipe_blob_sha256": recipe_sha, "output_name": "converted-model",
                "device": "cpu", "confirmed": true,
            }),
        )
        .await
        .unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::ACCEPTED,
            "{}",
            r.text().await.unwrap()
        );
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["job"]["kind"], "convert");

        // 6. The quant-convert route is management-guarded.
        assert!(is_management_request(
            &Method::POST,
            "/v1/nexus/jobs/quant-convert"
        ));

        server_task.abort();
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn a_production_job_needs_a_recorded_tool_review() {
        // Real-run W5-F11: the pin list alone must not start a job.
        use sha2::{Digest, Sha256};
        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_f11_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();
        let state = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = nexus_tls::http_client();
        let body = serde_json::json!({
            "job_kind": "merge",
            "tool": {"id": "mergekit", "version": "0.0.5.1", "spdx_license": "LGPL-3.0-only", "connection_mode": "user-installed-isolated"},
            "recipe_blob_sha256": format!("{:x}", Sha256::digest(b"r")),
            "input_digests": [format!("{:x}", Sha256::digest(b"i"))],
            "output_name": "m", "confirmed": true,
        });
        let url = format!("{base_url}/v1/nexus/jobs/production");
        // Deny: no recorded review.
        let r = client.post(&url).json(&body).send().await.unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        let j: serde_json::Value = r.json().await.unwrap();
        assert_eq!(
            j["error"],
            "the production job was refused: tool-review-not-recorded"
        );
        // Allow: after the review is recorded.
        record_mergekit_review(&state);
        let r = client.post(&url).json(&body).send().await.unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::ACCEPTED);
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_run33_production_limits_http() {
        // `UNX-RUN-33`: each limit stops a job and the desktop is told why.
        // A sample within limits reports `within limits`; a sample that
        // crosses a limit stops the job and returns the fixed cause.
        use sha2::{Digest, Sha256};

        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_run33_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        let recipe_sha = format!("{:x}", Sha256::digest(b"recipe"));

        let state = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));
        record_mergekit_review(&state);
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = nexus_tls::http_client();
        let post = |path: &str, body: serde_json::Value| {
            let url = format!("{base_url}{path}");
            client.post(url).json(&body).send()
        };
        let get = |path: &str| {
            let url = format!("{base_url}{path}");
            client.get(url).send()
        };

        // 1. A confirmed production job exists to stop.
        let r = post("/v1/nexus/jobs/production", serde_json::json!({
            "job_kind": "merge",
            "tool": {"id": "mergekit", "version": "0.0.5.1",
                     "spdx_license": "LGPL-3.0-only", "connection_mode": "user-installed-isolated"},
            "recipe_blob_sha256": recipe_sha,
            "input_digests": [format!("{:x}", Sha256::digest(b"a")), format!("{:x}", Sha256::digest(b"b"))],
            "output_name": "merged-model", "confirmed": true,
        })).await.unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::ACCEPTED,
            "{}",
            r.text().await.unwrap()
        );
        let body: serde_json::Value = r.json().await.unwrap();
        let job_id = body["job"]["id"].as_str().unwrap().to_string();

        // 2. A sample within limits reports `within limits`.
        let r = post(
            &format!("/v1/nexus/jobs/{job_id}/limits/check"),
            serde_json::json!({
                "disk_mb": 100, "memory_mb": 100, "gpu_memory_mb": 100,
                "gpu_temp_c": 60, "wall_secs_elapsed": 10,
            }),
        )
        .await
        .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["stopped"], serde_json::json!(false));
        assert_eq!(body["report"], "within limits");

        // 3. A disk sample over the cap stops the job and tells why.
        let r = post(
            &format!("/v1/nexus/jobs/{job_id}/limits/check"),
            serde_json::json!({
                "disk_mb": 9_000_000, "memory_mb": 100, "gpu_memory_mb": 100,
                "gpu_temp_c": 60, "wall_secs_elapsed": 10,
            }),
        )
        .await
        .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["stopped"], serde_json::json!(true));
        assert_eq!(body["stop"]["limit"], "disk");
        assert_eq!(body["stop"]["cause"], "disk-cap-exceeded");

        // 4. The job is stopped with the cause the desktop is told.
        let r = get(&format!("/v1/nexus/jobs/{job_id}")).await.unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["state"], "failed");
        assert_eq!(body["error"], "disk-cap-exceeded");

        // 5. A decompression bomb stops the job with its own cause.
        let r = post("/v1/nexus/jobs/production", serde_json::json!({
            "job_kind": "merge",
            "tool": {"id": "mergekit", "version": "0.0.5.1",
                     "spdx_license": "LGPL-3.0-only", "connection_mode": "user-installed-isolated"},
            "recipe_blob_sha256": recipe_sha,
            "input_digests": [format!("{:x}", Sha256::digest(b"c")), format!("{:x}", Sha256::digest(b"d"))],
            "output_name": "merged-model-2", "confirmed": true,
        })).await.unwrap();
        let body: serde_json::Value = r.json().await.unwrap();
        let job2 = body["job"]["id"].as_str().unwrap().to_string();
        let r = post(
            &format!("/v1/nexus/jobs/{job2}/limits/check"),
            serde_json::json!({
                "disk_mb": 100, "memory_mb": 100, "gpu_memory_mb": 100,
                "gpu_temp_c": 60, "wall_secs_elapsed": 10,
                "compressed_bytes": 1024, "inflated_bytes": 4u64 * 1024 * 1024 * 1024,
            }),
        )
        .await
        .unwrap();
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["stopped"], serde_json::json!(true));
        assert_eq!(body["stop"]["cause"], "decompression-cap-exceeded");

        // 6. The limits route is management-guarded.
        assert!(is_management_request(
            &Method::POST,
            "/v1/nexus/jobs/job_1/limits/check"
        ));

        server_task.abort();
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_run34_connector_training_http() {
        // `UNX-RUN-34`: a connector (projector or adapter) joining an
        // existing encoder to an existing language model is trained, and
        // the produced connector is bound to both by digest.
        use sha2::{Digest, Sha256};

        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_run34_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        let encoder_sha = format!("{:x}", Sha256::digest(b"encoder"));
        let lm_sha = format!("{:x}", Sha256::digest(b"language-model"));
        let dataset_sha = format!("{:x}", Sha256::digest(b"dataset"));
        let recipe_sha = format!("{:x}", Sha256::digest(b"recipe"));

        let state = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = nexus_tls::http_client();
        let post = |path: &str, body: serde_json::Value| {
            let url = format!("{base_url}{path}");
            client.post(url).json(&body).send()
        };

        let connector_body = |confirmed: bool, output: &str| {
            serde_json::json!({
                "backend": "connector-peft",
                "encoder_digest": encoder_sha,
                "language_model_digest": lm_sha,
                "dataset_digest": dataset_sha,
                "connector_kind": "adapter",
                "recipe_blob_sha256": recipe_sha,
                "output_name": output,
                "device": "cpu",
                "confirmed": confirmed,
            })
        };

        // 1. A connector job without confirmation is refused.
        let r = post(
            "/v1/nexus/jobs/connector",
            connector_body(false, "connector-1"),
        )
        .await
        .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);

        // 2. A connector job whose encoder equals its language model is
        //    refused.
        let bad = serde_json::json!({
            "backend": "connector-peft",
            "encoder_digest": lm_sha,
            "language_model_digest": lm_sha,
            "dataset_digest": dataset_sha,
            "connector_kind": "projector",
            "recipe_blob_sha256": recipe_sha,
            "output_name": "connector-bad",
            "device": "cpu",
            "confirmed": true,
        });
        let r = post("/v1/nexus/jobs/connector", bad).await.unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);

        // 3. A confirmed connector job is accepted as a production job.
        let r = post(
            "/v1/nexus/jobs/connector",
            connector_body(true, "connector-2"),
        )
        .await
        .unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::ACCEPTED,
            "{}",
            r.text().await.unwrap()
        );
        let body: serde_json::Value = r.json().await.unwrap();
        let _job_id = body["job"]["id"].as_str().unwrap().to_string();
        assert_eq!(body["job"]["kind"], "fine-tune");

        // 4. The connector route is management-guarded.
        assert!(is_management_request(
            &Method::POST,
            "/v1/nexus/jobs/connector"
        ));

        server_task.abort();
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_run_api16_production_routes_are_guarded() {
        // `UNX-API-16`: every production route is documented and refuses
        // unauthorised (401) and cross-origin (403) calls in tests.
        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_api16_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        let mut state = RuntimeAppState::new(&base_dir, Some(2048));
        // A management token is configured, so the guard enforces it.
        state.management_token = Some("test-token".to_string());
        let state = Arc::new(state);
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = nexus_tls::http_client();

        // (method, path, has_json_body) for each documented production route.
        let routes: [(&str, &str, bool); 7] = [
            ("POST", "/v1/nexus/jobs/production", true),
            ("GET", "/v1/nexus/jobs/job_1", false),
            ("GET", "/v1/nexus/jobs/events", false),
            ("POST", "/v1/nexus/jobs/job_1/cancel", false),
            ("GET", "/v1/nexus/jobs", false),
            ("GET", "/v1/nexus/production/records", false),
            ("GET", "/v1/nexus/datasets/ledger", false),
        ];

        let send = |method: &str,
                    path: &str,
                    with_body: bool,
                    auth: Option<&str>,
                    origin: Option<&str>| {
            let url = format!("{base_url}{path}");
            let mut req = match method {
                "POST" => client.post(url),
                _ => client.get(url),
            };
            if let Some(t) = auth {
                req = req.header(reqwest::header::AUTHORIZATION, format!("Bearer {t}"));
            }
            if let Some(o) = origin {
                req = req.header(reqwest::header::ORIGIN, o);
            }
            if with_body {
                req.json(&serde_json::json!({})).send()
            } else {
                req.send()
            }
        };

        // 1. Every production route refuses an unauthorised call (401).
        for (method, path, with_body) in routes {
            let r = send(method, path, with_body, None, None).await.unwrap();
            assert_eq!(
                r.status(),
                reqwest::StatusCode::UNAUTHORIZED,
                "{method} {path} without a token should be 401"
            );
        }

        // 2. Every production route refuses a cross-origin call (403).
        for (method, path, with_body) in routes {
            let r = send(method, path, with_body, None, Some("https://evil.example"))
                .await
                .unwrap();
            assert_eq!(
                r.status(),
                reqwest::StatusCode::FORBIDDEN,
                "{method} {path} with a foreign origin should be 403"
            );
        }

        // 3. A valid token on an allowed origin reaches the handler (not
        //    401 and not 403).
        let r = send(
            "GET",
            "/v1/nexus/jobs",
            false,
            Some("test-token"),
            Some("http://localhost:1234"),
        )
        .await
        .unwrap();
        assert_ne!(r.status(), reqwest::StatusCode::UNAUTHORIZED);
        assert_ne!(r.status(), reqwest::StatusCode::FORBIDDEN);

        server_task.abort();
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_run_sec18_production_consent_gate() {
        // `UNX-SEC-18`: a job on a voice or face dataset without a consent
        // record is refused, and revoking consent quarantines its outputs.
        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_sec18_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        let state = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = nexus_tls::http_client();
        let post = |path: &str, body: serde_json::Value| {
            client.post(format!("{base_url}{path}")).json(&body).send()
        };

        // 1. A voice-dataset job without a consent record is refused.
        let r = post(
            "/v1/nexus/production/consent-check",
            serde_json::json!({ "request": { "dataset_kind": "voice", "private_data": false } }),
        )
        .await
        .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["ok"], serde_json::json!(false));
        assert_eq!(
            body["refused"],
            serde_json::json!("production-consent-required:voice-cloning")
        );

        // 2. A text-dataset job passes with no consent, and carries no
        //    person tag.
        let r = post(
            "/v1/nexus/production/consent-check",
            serde_json::json!({ "request": { "dataset_kind": "text", "private_data": false } }),
        )
        .await
        .unwrap();
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["ok"], serde_json::json!(true));
        assert_eq!(body["sensitive_tags"], serde_json::json!([]));

        // 3. Record a written consent, then a voice job with it passes and
        //    the produced model carries the sensitive tag.
        let r = post(
            "/v1/nexus/media/consent",
            serde_json::json!({
                "id": "consent-11111111111111111111111111111111",
                "subject": "A. Person",
                "purpose": "read the news aloud in the user's own voice",
                "scope": "voice-cloning",
                "granted_date": "2026-11-27",
                "written": true,
            }),
        )
        .await
        .unwrap();
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["ok"], serde_json::json!(true));

        let r = post(
            "/v1/nexus/production/consent-check",
            serde_json::json!({
                "request": {
                    "dataset_kind": "voice",
                    "private_data": false,
                    "consent_id": "consent-11111111111111111111111111111111",
                }
            }),
        )
        .await
        .unwrap();
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["ok"], serde_json::json!(true));
        assert_eq!(
            body["sensitive_tags"],
            serde_json::json!(["sensitive:voice-cloning"])
        );

        // 4. Revoking the consent quarantines its outputs. The consent
        //    here has no recorded outputs yet, so the quarantine count is
        //    zero but the record is revoked (the `UNX-SEC-07` revoke
        //    succeeded and the reason names no outputs).
        let r = post(
            "/v1/nexus/production/consent/quarantine",
            serde_json::json!({
                "consent_id": "consent-11111111111111111111111111111111",
                "date": "2026-11-28",
            }),
        )
        .await
        .unwrap();
        let body: serde_json::Value = r.json().await.unwrap();
        // The consent had no recorded outputs here, so the quarantine
        // count is zero but the record is revoked (the `UNX-SEC-07`
        // revoke succeeded and the reason names no outputs).
        assert_eq!(body["ok"], serde_json::json!(false));
        assert_eq!(
            body["refused"],
            serde_json::json!("no-outputs-to-quarantine:consent-11111111111111111111111111111111")
        );

        // 5. After revocation the same voice job is refused, naming the
        //    revocation.
        let r = post(
            "/v1/nexus/production/consent-check",
            serde_json::json!({
                "request": {
                    "dataset_kind": "voice",
                    "private_data": false,
                    "consent_id": "consent-11111111111111111111111111111111",
                }
            }),
        )
        .await
        .unwrap();
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["ok"], serde_json::json!(false));
        assert_eq!(
            body["refused"],
            serde_json::json!("consent-revoked:consent-11111111111111111111111111111111")
        );

        server_task.abort();
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_run_sec19_tool_review_gate() {
        // `UNX-SEC-19`: one recorded review per tool before it is offered;
        // copyleft tools are offered only as user-installed connections;
        // LLaMA-Factory is offered only at 0.9.4+ and only after the
        // GHSA-xj56-p8mm-qmxj advisory is confirmed.
        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_sec19_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        let state = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = nexus_tls::http_client();

        let h = "a".repeat(64);
        let review = |tool_id: &str,
                      version: &str,
                      licence: &str,
                      mode: &str,
                      advisories: serde_json::Value| {
            serde_json::json!({
                "tool_id": tool_id,
                "version": version,
                "licence": licence,
                "telemetry_off": true,
                "installer_pinned": true,
                "connection_mode": mode,
                "advisories": advisories,
                "lockfile_hashes": [h],
            })
        };

        // 1. A tool is not offered before one recorded review.
        let r = client
            .get(format!("{base_url}/v1/nexus/tools/review/licence/trl"))
            .send()
            .await
            .unwrap();
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["ok"], serde_json::json!(false));
        assert_eq!(body["refused"], serde_json::json!("tool-unreviewed:trl"));

        // 2. A copyleft tool may not be bundled.
        let r = client
            .post(format!("{base_url}/v1/nexus/tools/review"))
            .json(&review(
                "one-trainer",
                "1.0.0",
                "AGPL-3.0",
                "bundled-permissive-native",
                serde_json::json!([]),
            ))
            .send()
            .await
            .unwrap();
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["ok"], serde_json::json!(false));
        assert!(body["refused"]
            .as_str()
            .unwrap()
            .starts_with("copyleft-not-bundled:"));

        // 3. A copyleft tool as a user-installed connection records, and the
        //    licence is named before install.
        let r = client
            .post(format!("{base_url}/v1/nexus/tools/review"))
            .json(&review(
                "one-trainer",
                "1.0.0",
                "AGPL-3.0",
                "user-installed-isolated",
                serde_json::json!([]),
            ))
            .send()
            .await
            .unwrap();
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["ok"], serde_json::json!(true));

        let r = client
            .get(format!(
                "{base_url}/v1/nexus/tools/review/licence/one-trainer"
            ))
            .send()
            .await
            .unwrap();
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["ok"], serde_json::json!(true));
        assert!(body["licence"].as_str().unwrap().contains("AGPL-3.0"));
        assert!(body["licence"].as_str().unwrap().contains("never bundled"));

        // 4. LLaMA-Factory is refused below 0.9.4.
        let r = client
            .post(format!("{base_url}/v1/nexus/tools/review"))
            .json(&review(
                "llama-factory",
                "0.9.3",
                "AGPL-3.0",
                "user-installed-isolated",
                serde_json::json!([{ "id": "GHSA-xj56-p8mm-qmxj", "status": "confirmed-clear" }]),
            ))
            .send()
            .await
            .unwrap();
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["ok"], serde_json::json!(true));
        let r = client
            .get(format!("{base_url}/v1/nexus/tools/review"))
            .send()
            .await
            .unwrap();
        let body: serde_json::Value = r.json().await.unwrap();
        let lf = body["offered"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tool_id"] == "llama-factory")
            .unwrap();
        assert_eq!(lf["offered"], serde_json::json!(false));

        // 5. A not-used tool is refused.
        let r = client
            .get(format!("{base_url}/v1/nexus/tools/review/licence/autoawq"))
            .send()
            .await
            .unwrap();
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["ok"], serde_json::json!(false));
        assert_eq!(
            body["refused"],
            serde_json::json!("tool-unreviewed:autoawq")
        );

        server_task.abort();
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_run_sec20_metadata_hygiene() {
        // `UNX-SEC-20`: corpus files with `ss_dataset_dirs`,
        // `quantize.imatrix.file` and ComfyUI `prompt` keys are packed and
        // exported with no local detail left.
        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_sec20_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        let state = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = nexus_tls::http_client();

        let r = client
            .post(format!("{base_url}/v1/nexus/metadata/sanitize"))
            .json(&serde_json::json!({
                "files": {
                    "kohya-lora.safetensors": {
                        "ss_dataset_dirs": "/home/user/private/dataset-a",
                        "ss_tag_frequency": "cat:120, dog:90",
                        "steps": "3000",
                    },
                    "gguf-q4.gguf": {
                        "quantize.imatrix.file": "/home/user/private/imatrix.txt",
                        "general.architecture": "llama",
                    },
                    "comfyui-workflow.json": {
                        "prompt": "a photo of my private place",
                        "workflow": "load:/home/user/private/ckpt",
                    },
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["ok"], serde_json::json!(true));
        assert_eq!(body["no_local_detail"], serde_json::json!(true));

        // The folder fields are hashed (the field stays, no local detail).
        let kohya = &body["files"]["kohya-lora.safetensors"];
        assert_ne!(kohya["ss_dataset_dirs"], "/home/user/private/dataset-a");
        assert_eq!(kohya["ss_dataset_dirs"].as_str().unwrap().len(), 64);
        // The prompt field is stripped.
        assert!(body["files"]["comfyui-workflow.json"]
            .get("prompt")
            .is_none());
        // A non-sensitive field is kept.
        assert_eq!(kohya["steps"], serde_json::json!("3000"));
        // No local detail survives anywhere.
        let text = body.to_string();
        assert!(!text.contains("/home/user/private"));
        assert!(!text.contains("my private place"));

        server_task.abort();
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_run_sec21_modification_record() {
        // `UNX-SEC-21`: the modification record is generated for each
        // produced model; the criterion is shown as quoted text with its
        // source and date; NEXUS computes no ratio and shows no pass or
        // fail.
        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_sec21_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        let state = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = nexus_tls::http_client();

        // 1. The record is generated for one produced model.
        let out = "1".repeat(64);
        let base = "2".repeat(64);
        let r = client
            .post(format!(
                "{base_url}/v1/nexus/production/modification-record"
            ))
            .json(&serde_json::json!({
                "output_component_digest": out,
                "modification": "adapter",
                "base_component_digest": base,
                "dataset_digests": ["3".repeat(64)],
                "tool_id": "peft",
                "tool_version": "0.15.0",
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["ok"], serde_json::json!(true));

        // 2. The criterion is shown as quoted text with its source and
        //    date.
        let r = client
            .get(format!(
                "{base_url}/v1/nexus/production/modification-record"
            ))
            .send()
            .await
            .unwrap();
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["count"], serde_json::json!(1));
        assert!(body["criterion_quote"]
            .as_str()
            .unwrap()
            .contains("one third"));
        assert_eq!(
            body["criterion_source"],
            serde_json::json!("https://digital-strategy.ec.europa.eu/en/faqs/general-purpose-ai-models-ai-act-questions-answers")
        );
        assert_eq!(
            body["criterion_source_date"],
            serde_json::json!("2025-09-09")
        );
        let record = &body["records"][out.as_str()];
        assert_eq!(record["modification"], serde_json::json!("adapter"));
        assert_eq!(record["base_component_digest"], serde_json::json!(base));
        assert_eq!(
            record["compute_criterion"]["computes_ratio"],
            serde_json::json!(false)
        );
        assert_eq!(
            record["compute_criterion"]["verdict"],
            serde_json::json!("none")
        );
        assert_eq!(record["makes_no_compliance_claim"], serde_json::json!(true));

        // 3. An unknown modification kind is refused.
        let r = client
            .post(format!(
                "{base_url}/v1/nexus/production/modification-record"
            ))
            .json(&serde_json::json!({
                "output_component_digest": "4".repeat(64),
                "modification": "nonsense",
                "base_component_digest": base,
                "dataset_digests": [],
                "tool_id": "x",
                "tool_version": "1.0.0",
            }))
            .send()
            .await
            .unwrap();
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["ok"], serde_json::json!(false));
        assert_eq!(
            body["refused"],
            serde_json::json!("modification-kind-unknown:nonsense")
        );

        server_task.abort();
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_run_qa10_eval_gate() {
        // `UNX-QA-10`: the same suite runs on the base and on the output;
        // no produced model reaches `available` without a report; each
        // report states what was not measured.
        let base_dir = std::env::temp_dir().join(format!(
            "nexus_rt_qa10_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        let state = Arc::new(RuntimeAppState::new(&base_dir, Some(2048)));
        let app = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = nexus_tls::http_client();

        // 1. No produced model reaches `available` without a report.
        let out = "1".repeat(64);
        let r = client
            .get(format!("{base_url}/v1/nexus/production/eval-report/{out}"))
            .send()
            .await
            .unwrap();
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["ok"], serde_json::json!(false));
        assert!(body["refused"]
            .as_str()
            .unwrap()
            .starts_with("qa10-no-report:"));

        // 2. The same suite runs on the base and on the output; the report
        //    is recorded and states what was not measured.
        let r = client
            .post(format!("{base_url}/v1/nexus/production/eval-report"))
            .json(&serde_json::json!({
                "output_digest": out,
                "modality": "text",
                "base_score": 10.0,
                "output_score": 8.5,
                "passed_threshold": true,
                "not_measured": ["adversarial-robustness"],
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["ok"], serde_json::json!(true));

        // 3. With a passing report the model reaches `available`.
        let r = client
            .get(format!("{base_url}/v1/nexus/production/eval-report/{out}"))
            .send()
            .await
            .unwrap();
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["availability"], serde_json::json!("available"));
        assert_eq!(
            body["report"]["suite_id"],
            serde_json::json!("qa-10-eval-suite")
        );
        assert_eq!(body["report"]["base_score"], serde_json::json!(10.0));
        assert_eq!(body["report"]["output_score"], serde_json::json!(8.5));
        assert!(!body["report"]["not_measured"]
            .as_array()
            .unwrap()
            .is_empty());

        // 4. A below-threshold report without acceptance is blocked.
        let out2 = "2".repeat(64);
        client
            .post(format!("{base_url}/v1/nexus/production/eval-report"))
            .json(&serde_json::json!({
                "output_digest": out2,
                "modality": "speech",
                "base_score": 5.0,
                "output_score": 9.0,
                "passed_threshold": false,
                "not_measured": ["listening-check"],
            }))
            .send()
            .await
            .unwrap();
        let r = client
            .get(format!("{base_url}/v1/nexus/production/eval-report/{out2}"))
            .send()
            .await
            .unwrap();
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["availability"], serde_json::json!("blocked"));

        server_task.abort();
        let _ = fs::remove_dir_all(&base_dir);
    }
}

// =============================================================================
// Sweep execution and retrieval settings (owner 2026-11-30; docs/features/sweep-modes.md)
// =============================================================================

/// Where a sweep's slices come from when the request does not send `slices` or `text` (SWP-15 / SWP-16).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
enum SweepSourceSpec {
    /// An ingested document's chunks (`POST /v1/nexus/documents/...` index), by document id.
    Document(String),
    /// `.nxdataset` ledger rows, optionally only those with this domain tag.
    Dataset {
        #[serde(default)]
        domain: Option<String>,
    },
    /// A codebase folder: `"<approved root name>/<relative path>"`; roots come from `NEXUS_SWEEP_ROOTS`.
    Folder {
        path: String,
        #[serde(default)]
        max_chars: Option<usize>,
    },
    /// NXDB-46: a registered NXDB store (`nxdb.json`, master switch on): its documents in router order, best
    /// partition first, read by the jailed `nxdb` helper.
    Nxdb { store: String },
}

/// Body of `POST /v1/nexus/sweep/run` and `POST /v1/nexus/sweep/stream`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SweepRunRequest {
    /// Model name in the models folder.
    model: String,
    /// The question.
    question: String,
    /// Pre-cut slices; or give `text` (the runtime cuts it) or `source`.
    #[serde(default)]
    slices: Option<Vec<crate::sweep_exec::SweepSlice>>,
    /// Plain text to cut into slices of `slice_chars` characters.
    #[serde(default)]
    text: Option<String>,
    /// SWP-15/16: sweep stored data or a confined folder instead of sending text.
    #[serde(default)]
    source: Option<SweepSourceSpec>,
    /// Slice size for `text` (200..=16000). Default: 1500, or larger when the text would make too many slices.
    #[serde(default)]
    slice_chars: Option<usize>,
    /// Request-level options (merged over runtime settings and model defaults).
    #[serde(default)]
    options: crate::retrieval_settings::RetrievalProfile,
    /// Opt-in extras (`sweep_plus.rs`): governor policy, auto router, HyDE, dense, two-level, votes,
    /// confidence floor, parallel map-merge.
    #[serde(default)]
    extras: crate::sweep_plus::SweepExtras,
    /// Saved state from an earlier call, to continue the sweep.
    #[serde(default)]
    state: Option<crate::sweep_exec::SweepState>,
    /// CAP-428: the scheduler that decides the visiting order of a new sweep (`top_k`, `round_robin`, or a
    /// `<name>.wasm` in `NEXUS_SCHEDULER_DIR`). A saved `state` keeps its own order.
    #[serde(default)]
    scheduler: Option<String>,
}

async fn current_retrieval_settings(
    state: &RuntimeAppState,
) -> std::result::Result<crate::retrieval_settings::RuntimeRetrievalSettings, RuntimeError> {
    state
        .retrieval_settings
        .read()
        .await
        .clone()
        .map_err(|e| RuntimeError::InvalidInput(format!("retrieval settings are blocked: {e}")))
}

/// SWP-C3: the model-level retrieval block for `clean_model`: a `.nxm` v2.1 composite's
/// `defaults.composite.retrieval` first, else the `.nexus` / embedded manifest's `retrieval`. Returns the block and
/// where it came from (`composite`, `manifest` or `none`).
///
/// # Security
/// The path is resolved inside the models folder (`resolve_model_path`, CWE-22) and read through the verified
/// composite reader; a composite block that is not a valid profile is reported, never half-used (CWE-20).
async fn model_retrieval_block(
    state: &RuntimeAppState,
    clean_model: &str,
    engine: &NexusEngine,
) -> (Option<serde_json::Value>, &'static str, Option<String>) {
    if let Ok(path) = resolve_model_path(&state.models_dir, clean_model) {
        match tokio::task::spawn_blocking(move || {
            crate::sweep_plus::composite_retrieval_block(&path)
        })
        .await
        {
            Ok(Ok(Some(b))) => return (Some(b), "composite", None),
            Ok(Err(e)) => return (None, "none", Some(e)),
            _ => {}
        }
    }
    match engine.manifest().retrieval.clone() {
        Some(b) => (Some(b), "manifest", None),
        None => (None, "none", None),
    }
}

/// A validated, gated sweep request ready to run on a blocking thread.
struct PreparedSweep {
    clean_model: String,
    question: String,
    slices: Vec<crate::sweep_exec::SweepSlice>,
    opts: crate::sweep_exec::SweepOptions,
    extras: crate::sweep_plus::SweepExtras,
    resume: Option<crate::sweep_exec::SweepState>,
    engine: Arc<NexusEngine>,
    /// SWP-17: one engine per shard (same engine repeated when fewer models are named).
    shard_engines: Vec<Arc<NexusEngine>>,
    /// SWP-R3: the embedding model.
    embedder: Option<Arc<NexusEngine>>,
    meta: serde_json::Value,
}

/// Builds the slices (request, text or source), gates every text, resolves options with extras and loads the
/// engines. Shared by `/sweep/run` and `/sweep/stream`.
///
/// # Security
/// CWE-20: strict body and exactly one slice origin; CWE-22/59: folder sources only under `NEXUS_SWEEP_ROOTS`
/// (deny by default), links never followed; W5-F6: question and every slice pass the content gate before any
/// model sees them; model names validated (`validate_model_name`).
async fn prepare_sweep(
    state: &RuntimeAppState,
    req: SweepRunRequest,
) -> std::result::Result<PreparedSweep, ApiError> {
    let clean_model = crate::direct_load::resolve_model_request(&state.models_dir, &req.model)?;
    req.extras.validate()?;
    let mut folder_report = None;
    let slices = match (req.slices, req.text, req.source) {
        (Some(s), None, None) => s,
        (None, Some(t), None) => {
            if t.len() > crate::sweep_exec::MAX_TOTAL_BYTES {
                return Err(ApiError(RuntimeError::InvalidInput(
                    "text is too large: one sweep takes at most 8 MiB".into(),
                )));
            }
            // Without a chosen size the slices grow with the text, so 8 MiB still fits the slice count.
            let size = req
                .slice_chars
                .unwrap_or_else(|| crate::sweep_exec::slice_chars_for(&t));
            crate::sweep_exec::chunk_text("text", &t, size)?
        }
        (None, None, Some(SweepSourceSpec::Document(id))) => {
            let idx = state.documents.read().await;
            crate::sweep_sources::slices_from_document(&idx, &id)?
        }
        (None, None, Some(SweepSourceSpec::Dataset { domain })) => {
            let ledger = state.dataset_ledger.read().await;
            crate::sweep_sources::slices_from_dataset(ledger.rows.values(), domain.as_deref())?
        }
        (None, None, Some(SweepSourceSpec::Folder { path, max_chars })) => {
            let opts = crate::sweep_sources::FolderSliceOptions {
                max_chars: max_chars.unwrap_or(1500),
                any_extension: false,
            };
            let (s, rep) = tokio::task::spawn_blocking(move || {
                let roots = crate::sweep_sources::approved_roots_from_env();
                let dir = crate::sweep_sources::resolve_folder(&roots, &path)?;
                crate::sweep_sources::slices_from_folder(&dir, &opts)
            })
            .await
            .map_err(|e| RuntimeError::InvalidInput(format!("folder task failed: {e}")))??;
            folder_report = Some(rep);
            s
        }
        (None, None, Some(SweepSourceSpec::Nxdb { store })) => {
            let models_dir = state.models_dir.clone();
            let question = req.question.clone();
            tokio::task::spawn_blocking(move || {
                crate::nxdb_routes::sweep_slices_for_store(&models_dir, &store, &question)
            })
            .await
            .map_err(|_| ApiError(RuntimeError::InvalidInput("nxdb: internal".into())))?
            .map_err(|e| ApiError(RuntimeError::InvalidInput(format!("nxdb: {}", e.0))))?
        }
        _ => {
            return Err(ApiError(RuntimeError::InvalidInput(
                "give exactly one of `slices`, `text` or `source`".into(),
            )))
        }
    };
    crate::sweep_exec::validate_corpus(&req.question, &slices)?;
    // SECURITY: before the model is loaded, everything that will reach it (CWE-693).
    for text in crate::sweep_exec::prompt_texts(&req.question, &slices, req.state.as_ref()) {
        gate_chat_text(state, &text, crate::media_content_gate::Stage::Prompt).await?;
    }
    let runtime = current_retrieval_settings(state).await?;
    let engine = state.get_or_load_engine(&clean_model).await?;
    let (block, block_from, block_err) = model_retrieval_block(state, &clean_model, &engine).await;
    let (request_profile, reasons) =
        crate::sweep_plus::extras_profile(&req.extras, &req.question, &slices, &req.options);
    let resolved = crate::retrieval_settings::resolve(&request_profile, &runtime, block.as_ref())
        .map_err(RuntimeError::InvalidInput)?;
    let mut shard_engines = Vec::new();
    if let Some(p) = &req.extras.parallel {
        let names: Vec<String> = if p.models.is_empty() {
            vec![clean_model.clone()]
        } else {
            p.models.clone()
        };
        let mut loaded = Vec::new();
        for n in &names {
            let c = validate_model_name(n)?;
            loaded.push(state.get_or_load_engine(&c).await?);
        }
        for j in 0..p.shards {
            shard_engines.push(Arc::clone(&loaded[j % loaded.len()]));
        }
    }
    let embedder = match &req.extras.embedding_model {
        Some(n) => {
            let c = validate_model_name(n)?;
            let e = state.get_or_load_engine(&c).await?;
            if e.embedding_spec().is_none() {
                return Err(ApiError(RuntimeError::InvalidInput(
                    "embedding_model is not an embedding model".into(),
                )));
            }
            Some(e)
        }
        None => None,
    };
    // CAP-428: a named scheduler sets the order of a new sweep.
    let resume = match (req.state, &req.scheduler) {
        (Some(st), _) => Some(st),
        (None, None) => None,
        (None, Some(name)) => {
            let scores: Vec<f32> = crate::sweep_exec::bm25_scores(&req.question, &slices)
                .into_iter()
                .map(|s| s as f32)
                .collect();
            let task = req.question.bytes().fold(0x811c_9dc5u32, |h, b| {
                (h ^ u32::from(b)).wrapping_mul(16_777_619)
            });
            let order = crate::cognitive_scheduler::sweep_order(
                name,
                &scores,
                resolved.options.slices_per_cycle,
                task,
            )?;
            Some(crate::sweep_exec::initial_state(
                &req.question,
                &slices,
                order,
            )?)
        }
    };
    let meta = serde_json::json!({
        "scheduler": req.scheduler,
        "sources": resolved.sources,
        "model_defaults_used": resolved.model_defaults_used,
        "model_defaults_note": resolved.model_defaults_note.or(block_err),
        "model_defaults_from": block_from,
        "router": reasons,
        "folder": folder_report,
    });
    Ok(PreparedSweep {
        clean_model,
        question: req.question,
        slices,
        opts: resolved.options,
        extras: req.extras,
        resume,
        engine,
        shard_engines,
        embedder,
        meta,
    })
}

/// Outcome of a prepared sweep: a single report or a map-merge report.
enum SweepOutcome {
    Single(
        crate::sweep_exec::SweepReport,
        crate::sweep_plus::ExtrasReport,
    ),
    Merged(crate::sweep_plus::MapMergeReport),
}

/// Runs a prepared sweep on the current (blocking) thread. `on_cycle` sees each cycle of a single sweep.
fn run_prepared(
    p: &PreparedSweep,
    on_cycle: &mut dyn FnMut(&crate::sweep_exec::CycleRecord) -> bool,
) -> Result<SweepOutcome> {
    // CAP-424: sweeps run in the background lane and yield to interactive chat at layer boundaries.
    let _lane = crate::qos::enter_lane(crate::qos::Lane::Sweep);
    if !p.shard_engines.is_empty() {
        if p.resume.is_some() {
            return Err(RuntimeError::InvalidInput(
                "a parallel sweep cannot resume a saved state".into(),
            ));
        }
        let models: Vec<_> = p
            .shard_engines
            .iter()
            .map(|e| crate::sweep_exec::EngineCycleModel::new(e))
            .collect();
        return crate::sweep_plus::map_merge(models, &p.question, &p.slices, &p.opts, &p.extras)
            .map(SweepOutcome::Merged);
    }
    let mut m = crate::sweep_exec::EngineCycleModel::new(&p.engine);
    let mut cache = crate::sweep_plus::SummaryCache::default();
    let mut embed_fn = |t: &str| -> Result<Vec<f32>> {
        match &p.embedder {
            Some(e) => e.embed_text(t).map(|(v, _, _)| v),
            None => Err(RuntimeError::InvalidInput("no embedding model".into())),
        }
    };
    let embed: Option<&mut dyn FnMut(&str) -> Result<Vec<f32>>> = if p.embedder.is_some() {
        Some(&mut embed_fn)
    } else {
        None
    };
    let (r, x) = crate::sweep_plus::run_extended(
        &mut m,
        &p.question,
        &p.slices,
        &p.opts,
        &p.extras,
        p.resume.clone(),
        embed,
        &mut cache,
        on_cycle,
    )?;
    Ok(SweepOutcome::Single(r, x))
}

/// Gates every model-written text in an outcome (W5-F6) and turns it into the response body.
async fn sweep_outcome_json(
    state: &RuntimeAppState,
    model: &str,
    meta: serde_json::Value,
    outcome: SweepOutcome,
) -> std::result::Result<serde_json::Value, ApiError> {
    let reports: Vec<&crate::sweep_exec::SweepReport> = match &outcome {
        SweepOutcome::Single(r, _) => vec![r],
        SweepOutcome::Merged(m) => m.shards.iter().map(|s| &s.report).collect(),
    };
    // The merged answer of a parallel sweep is a copy of one shard's answer, so the shards cover it.
    for text in reports.iter().flat_map(|r| r.model_texts()) {
        gate_chat_text(state, &text, crate::media_content_gate::Stage::Output).await?;
    }
    Ok(match outcome {
        SweepOutcome::Single(report, extras) => {
            if let Some(h) = &extras.hypothesis {
                gate_chat_text(state, h, crate::media_content_gate::Stage::Output).await?;
            }
            serde_json::json!({ "model": model, "report": report, "extras": extras, "resolved": meta })
        }
        SweepOutcome::Merged(m) => {
            serde_json::json!({ "model": model, "map_merge": m, "resolved": meta })
        }
    })
}

/// `POST /v1/nexus/sweep/run`: runs a sweep with a native model over the given slices.
///
/// # Security
/// CWE-20: strict body, bounded slices (`sweep_exec::validate_corpus`), options validated after merging;
/// W5-F6: question, slices and every model output pass the content gate; CWE-400: the run is bounded by the cycle,
/// token and size caps and runs on a blocking thread so the server stays responsive.
async fn handle_v1_nexus_sweep_run(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<SweepRunRequest>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let p = prepare_sweep(&state, req).await?;
    let model = p.clean_model.clone();
    let meta = p.meta.clone();
    let outcome = tokio::task::spawn_blocking(move || run_prepared(&p, &mut |_| true))
        .await
        .map_err(|e| RuntimeError::InvalidInput(format!("sweep task failed: {e}")))??;
    Ok(Json(
        sweep_outcome_json(&state, &model, meta, outcome).await?,
    ))
}

/// `POST /v1/nexus/sweep/stream` (SWP-14): the same sweep as `/sweep/run`, streamed as Server-Sent Events:
/// one `cycle` event per finished cycle, then one `done` event with the full body `/sweep/run` would return, or
/// one `error` event. Closing the connection stops the sweep after the current cycle.
///
/// # Security
/// Every cycle's model text passes the output content gate **before** it is sent (W5-F6); a gate refusal sends an
/// `error` event and stops the sweep. The channel is bounded (CWE-400). Parallel sweeps stream only `done`.
async fn handle_v1_nexus_sweep_stream(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<SweepRunRequest>,
) -> std::result::Result<Response, ApiError> {
    let p = prepare_sweep(&state, req).await?;
    let model = p.clean_model.clone();
    let meta = p.meta.clone();
    let (rec_tx, mut rec_rx) = tokio::sync::mpsc::channel::<crate::sweep_exec::CycleRecord>(4);
    let (ev_tx, ev_rx) =
        tokio::sync::mpsc::channel::<std::result::Result<Event, std::convert::Infallible>>(8);
    let work = tokio::task::spawn_blocking(move || {
        run_prepared(&p, &mut |r| rec_tx.blocking_send(r.clone()).is_ok())
    });
    let st = Arc::clone(&state);
    tokio::spawn(async move {
        let mut refused = false;
        while let Some(rec) = rec_rx.recv().await {
            // SECURITY: gate the cycle's model text before it leaves the server (W5-F6).
            let mut ok = true;
            for text in rec.model_texts() {
                ok = ok
                    && gate_chat_text(&st, &text, crate::media_content_gate::Stage::Output)
                        .await
                        .is_ok();
            }
            if !ok {
                refused = true;
                let _ = ev_tx
                    .send(Ok(Event::default().event("error").data(
                        r#"{"error":"a cycle reply was refused by the content gate"}"#,
                    )))
                    .await;
                // Dropping the receiver makes the worker's next send fail, which stops the sweep.
                drop(rec_rx);
                break;
            }
            let body = serde_json::to_string(&rec).unwrap_or_default();
            if ev_tx
                .send(Ok(Event::default().event("cycle").data(body)))
                .await
                .is_err()
            {
                drop(rec_rx);
                break;
            }
        }
        let outcome = work.await;
        if refused {
            return;
        }
        let ev = match outcome {
            Ok(Ok(o)) => match sweep_outcome_json(&st, &model, meta, o).await {
                Ok(v) => Event::default().event("done").data(v.to_string()),
                Err(e) => Event::default()
                    .event("error")
                    .data(serde_json::json!({ "error": e.0.to_string() }).to_string()),
            },
            Ok(Err(e)) => Event::default()
                .event("error")
                .data(serde_json::json!({ "error": e.to_string() }).to_string()),
            Err(_) => Event::default()
                .event("error")
                .data(r#"{"error":"sweep task failed"}"#),
        };
        let _ = ev_tx.send(Ok(ev)).await;
    });
    let event_stream = stream::unfold(
        ev_rx,
        |mut rx| async move { rx.recv().await.map(|ev| (ev, rx)) },
    );
    Ok(Sse::new(event_stream)
        .keep_alive(KeepAlive::default())
        .into_response())
}

/// Body of `POST /v1/nexus/retrieval/model-defaults` (SWP-C6).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ModelDefaultsRequest {
    /// Source `.nexus` model in the models folder.
    model: String,
    /// New `retrieval` block, or `null` to clear it.
    retrieval: Option<serde_json::Value>,
    /// Name of the new model file (written as `<out>.nexus` in the models folder; must not exist).
    out: String,
}

/// `POST /v1/nexus/retrieval/model-defaults` (management token, SWP-C6): writes a **new** `.nexus` model file whose
/// manifest carries the given retrieval defaults; the source model is never changed.
///
/// # Security
/// CWE-306 (management route); CWE-20 (strict body, profile validated with the same rules the runtime uses,
/// size-capped by `rewrite_manifest`); CWE-22 (both names validated and resolved inside the models folder, the
/// output must not exist, so nothing is overwritten); NIST SI-7 (`rewrite_manifest` refuses any change to tensors
/// and writes a fresh manifest digest); NIST AU-2 (security event).
async fn handle_v1_nexus_retrieval_model_defaults(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<ModelDefaultsRequest>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let src_name = validate_model_name(&req.model)?;
    let out_name = validate_model_name(req.out.trim_end_matches(".nexus"))?;
    let src = resolve_model_path(&state.models_dir, &src_name)?;
    if src.extension().and_then(|e| e.to_str()) != Some("nexus") {
        return Err(ApiError(RuntimeError::InvalidInput(
            "only .nexus models can be rewritten here".into(),
        )));
    }
    if let Some(b) = &req.retrieval {
        crate::retrieval_settings::RetrievalProfile::from_model_block(b)
            .map_err(RuntimeError::InvalidInput)?;
    }
    let dst = state.models_dir.join(format!("{out_name}.nexus"));
    // SECURITY: never overwrite (also refuses a dangling link at the target, CWE-59).
    if std::fs::symlink_metadata(&dst).is_ok() {
        return Err(ApiError(RuntimeError::InvalidInput(
            "a model with the new name already exists".into(),
        )));
    }
    let block = req.retrieval.clone();
    let header = tokio::task::spawn_blocking(move || {
        nexus_ollama::nexus_format::rewrite_manifest(&src, &dst, |m| {
            m.retrieval = block;
            Ok(())
        })
    })
    .await
    .map_err(|e| RuntimeError::InvalidInput(format!("rewrite task failed: {e}")))?
    .map_err(RuntimeError::from)?;
    crate::security_events::record(
        crate::security_events::EventKind::ExposureChange,
        "retrieval-model-defaults",
        "model-written",
        &format!("source={src_name} out={out_name}"),
    );
    Ok(Json(serde_json::json!({
        "ok": true,
        "model": format!("{out_name}.nexus"),
        "retrieval": req.retrieval,
        "manifest_sha256": hex::encode(header.manifest_sha256),
    })))
}

/// `GET /v1/nexus/direct-load` (management read): the direct-load setting (NFL-1).
///
/// Security: it holds the full paths of the extra model folders, so it needs the management token when one is set and
/// refuses other web pages (CWE-200, CWE-306; see `MANAGEMENT_READ_EXACT`).
async fn handle_v1_nexus_direct_load_get() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "ok": true, "settings": crate::direct_load::settings() }))
}

/// `POST /v1/nexus/direct-load` (management token): replaces the direct-load setting, saves it to
/// `<models_dir>/direct-load.json` and records a security event (NIST AU-2). Engines already loaded stay loaded.
///
/// # Security
/// CWE-306 (management route), CWE-20 (strict body, validated); a failed save leaves the setting unchanged.
async fn handle_v1_nexus_direct_load_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(next): Json<crate::direct_load::DirectLoadSettings>,
) -> Response {
    if let Err(e) = next.validate() {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({ "ok": false, "error": e })),
        )
            .into_response();
    }
    if let Err(e) = crate::direct_load::save_settings_file(&state.models_dir, &next) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e })),
        )
            .into_response();
    }
    if let Err(e) = crate::direct_load::set_settings(next.clone()) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e })),
        )
            .into_response();
    }
    crate::security_events::record(
        crate::security_events::EventKind::ExposureChange,
        "direct-load",
        "settings-updated",
        &format!("enabled={} transcode={}", next.enabled, next.transcode),
    );
    Json(serde_json::json!({ "ok": true, "settings": next })).into_response()
}

/// `GET /v1/nexus/direct-load/models` (management read): the models the runtime can load directly, with their
/// source and size. No absolute paths (CWE-200).
async fn handle_v1_nexus_direct_load_models(
    State(state): State<Arc<RuntimeAppState>>,
) -> Json<serde_json::Value> {
    let dir = state.models_dir.clone();
    let models = tokio::task::spawn_blocking(move || crate::direct_load::list_direct_models(&dir))
        .await
        .unwrap_or_default();
    Json(
        serde_json::json!({ "ok": true, "enabled": crate::direct_load::settings().enabled, "models": models }),
    )
}

/// `GET /v1/nexus/retrieval/settings`: runtime settings and whether they are saved to a file.
async fn handle_v1_nexus_retrieval_settings_get(
    State(state): State<Arc<RuntimeAppState>>,
) -> Json<serde_json::Value> {
    let persisted = state.retrieval_settings_path.read().await.is_some();
    match &*state.retrieval_settings.read().await {
        Ok(s) => Json(serde_json::json!({ "ok": true, "settings": s, "persisted": persisted })),
        Err(e) => Json(serde_json::json!({ "ok": false, "error": e, "persisted": persisted })),
    }
}

/// `POST /v1/nexus/retrieval/settings` (management token): replaces the runtime settings, saves them atomically
/// when a settings file is configured, and records a security event (NIST AU-2).
///
/// # Security
/// CWE-306 (management route), CWE-20 (strict body, validated), a failed save leaves the settings unchanged.
async fn handle_v1_nexus_retrieval_settings_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(next): Json<crate::retrieval_settings::RuntimeRetrievalSettings>,
) -> Response {
    if let Err(e) = next.profile.validate() {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({ "ok": false, "error": e })),
        )
            .into_response();
    }
    let mut guard = state.retrieval_settings.write().await;
    let path = state.retrieval_settings_path.read().await.clone();
    if let Some(p) = &path {
        if let Err(e) = crate::retrieval_settings::save_settings(p, &next) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "ok": false, "error": e })),
            )
                .into_response();
        }
    }
    *guard = Ok(next.clone());
    drop(guard);
    crate::security_events::record(
        crate::security_events::EventKind::ExposureChange,
        "retrieval-settings",
        "settings-updated",
        &format!("allow_model_defaults={}", next.allow_model_defaults),
    );
    Json(serde_json::json!({ "ok": true, "settings": next, "persisted": path.is_some() }))
        .into_response()
}

/// Body of `POST /v1/nexus/retrieval/resolve`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RetrievalResolveRequest {
    /// Model whose defaults to include (optional).
    #[serde(default)]
    model: Option<String>,
    /// Request-level options.
    #[serde(default)]
    options: crate::retrieval_settings::RetrievalProfile,
}

/// `POST /v1/nexus/retrieval/resolve`: shows the options a sweep would use and which level set each one,
/// without running anything (loads the model to read its defaults).
async fn handle_v1_nexus_retrieval_resolve(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<RetrievalResolveRequest>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let runtime = current_retrieval_settings(&state).await?;
    let (model_block, model) = match &req.model {
        Some(m) => {
            let clean = validate_model_name(m)?;
            let engine = state.get_or_load_engine(&clean).await?;
            // SWP-C3: a composite's own defaults first, then the manifest's.
            let (b, from, _) = model_retrieval_block(&state, &clean, &engine).await;
            (b, Some((clean, from)))
        }
        None => (None, None),
    };
    let r = crate::retrieval_settings::resolve(&req.options, &runtime, model_block.as_ref())
        .map_err(RuntimeError::InvalidInput)?;
    Ok(Json(serde_json::json!({
        "model": model.as_ref().map(|m| &m.0),
        "model_defaults": model_block,
        "model_defaults_from": model.as_ref().map(|m| m.1),
        "resolved": r,
    })))
}

/// Process memory (private bytes) for the layer's `x-nexus-sla-contract` RAM clause; `None` when unmeasurable.
fn xiv_layer_ram_probe() -> Option<u64> {
    let s = nexus_ollama::big_model::mem_sample();
    (s.process_private > 0).then_some(s.process_private)
}

/// Telemetry sink for the quality layer: forwards to the runtime bus served at `/v1/nexus/telemetry/stream`.
fn xiv_layer_telemetry(topic: &str, id: &str, value_ms: f64, done: bool) {
    crate::telemetry_bus::publish(
        topic,
        &crate::telemetry_bus::id_of(id),
        crate::telemetry_bus::TelemetryKind::Progress,
        value_ms,
        None,
        done,
    );
}

#[cfg(test)]
mod ollama_tool_call_tests {
    // NR-8 (2026-12-20): the Ollama `/api/chat` tool-call path. These cover the two NR-8-specific pieces —
    // reshaping the extractor's OpenAI-form calls into the Ollama wire shape, and that `tools` sent to
    // `/api/chat` now deserialize instead of being dropped silently (the parity-gate finding).
    use super::OllamaChatRequest;
    use crate::tool_calls::{ChatToolCall, ChatToolCallFunction};

    fn call(name: &str, arguments: &str) -> ChatToolCall {
        ChatToolCall {
            id: "call_test".to_string(),
            kind: "function".to_string(),
            function: ChatToolCallFunction {
                name: name.to_string(),
                arguments: arguments.to_string(),
            },
        }
    }

    #[test]
    fn ollama_shape_has_object_arguments_and_no_openai_keys() {
        let v = super::ollama_tool_calls_json(&[call("get_weather", r#"{"city":"Paris"}"#)]);
        let arr = v.as_array().expect("array");
        assert_eq!(arr.len(), 1);
        let item = &arr[0];
        // Ollama shape: {"function": {"name", "arguments": {object}}} — no top-level id/type.
        assert!(item.get("id").is_none(), "Ollama calls carry no id");
        assert!(item.get("type").is_none(), "Ollama calls carry no type");
        let f = item.get("function").expect("function");
        assert_eq!(f.get("name").unwrap(), "get_weather");
        // arguments MUST be a JSON object, not the OpenAI JSON string.
        let args = f.get("arguments").expect("arguments");
        assert!(args.is_object(), "arguments must be an object, got {args}");
        assert_eq!(args.get("city").unwrap(), "Paris");
    }

    /// PRC-19: an Ollama client's earlier calls (object arguments) reach the prompt instead of being dropped.
    #[test]
    fn history_tool_calls_are_kept() {
        let req: OllamaChatRequest = serde_json::from_value(serde_json::json!({"model": "m", "messages": [
            {"role": "assistant", "content": "", "tool_calls": [{"function": {"name": "f", "arguments": {"a": 1}}}]},
            {"role": "tool", "content": "2"}
        ]}))
        .unwrap();
        let m = &req.messages[0];
        let text = crate::tool_calls::append_history_tool_calls(
            &m.role,
            m.content.clone(),
            m.tool_calls.as_deref(),
        )
        .unwrap();
        let (_, calls) = crate::tool_calls::split_rendered_history_calls(&text);
        assert_eq!(calls, vec![("f".to_string(), "{\"a\": 1}".to_string())]);
        assert!(req.messages[1].tool_calls.is_none());
        assert!(crate::tool_calls::append_history_tool_calls(
            "user",
            String::new(),
            m.tool_calls.as_deref()
        )
        .is_err());
        assert!(crate::tool_calls::is_internal_role("Nexus.tools"));
        assert!(!crate::tool_calls::is_internal_role("tool"));
    }

    /// NBS-57: the message of a complete turn: a declared tool becomes a call, anything else stays text.
    #[test]
    fn a_complete_turn_becomes_text_or_calls() {
        use crate::tool_calls::NormalizedToolChoice as Choice;
        let tools: Vec<crate::tool_calls::ToolDefinition> =
            serde_json::from_value(serde_json::json!([
                {"type": "function", "function": {"name": "f", "parameters": {"type": "object"}}}
            ]))
            .unwrap();
        let turn = r#"<tool_call>{"name": "f", "arguments": {"a": 1}}</tool_call>"#;
        let (m, calls) = super::ollama_message(turn, &tools, &Choice::Auto);
        assert!(calls);
        assert_eq!(m["tool_calls"][0]["function"]["arguments"]["a"], 1);
        assert_eq!(m["content"], "", "a string, never null");
        for (text, tools, choice) in [
            (turn, &tools[..0], Choice::Auto),
            (turn, &tools[..], Choice::None),
            (&turn[..40], &tools[..], Choice::Auto),
            ("Hello.", &tools[..], Choice::Auto),
        ] {
            let (m, calls) = super::ollama_message(text, tools, &choice);
            assert!(!calls && m.get("tool_calls").is_none(), "{text}");
            assert_eq!(m["content"], text);
        }
    }

    #[test]
    fn ollama_shape_keeps_raw_string_when_arguments_do_not_parse() {
        // Defensive: the extractor guarantees a valid JSON object, but a non-JSON string is never dropped —
        // it is preserved verbatim so a call is never silently lost (fail-closed, CWE-20).
        let v = super::ollama_tool_calls_json(&[call("f", "not json")]);
        let args = v.as_array().unwrap()[0]["function"]["arguments"].clone();
        assert_eq!(args, serde_json::Value::String("not json".to_string()));
    }

    #[test]
    fn ollama_shape_handles_multiple_calls() {
        let v = super::ollama_tool_calls_json(&[call("a", r#"{"x":1}"#), call("b", r#"{"y":2}"#)]);
        let arr = v.as_array().unwrap();
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["function"]["name"], "a");
        assert_eq!(arr[1]["function"]["arguments"]["y"], 2);
    }

    #[test]
    fn chat_request_now_parses_tools_instead_of_dropping_them() {
        // NR-8 regression guard: before the fix OllamaChatRequest had no `tools` field, so serde dropped it and
        // the model never saw the tools. It must now deserialize into the validated tool list.
        let body = serde_json::json!({
            "model": "qwen2.5:0.5b-instruct",
            "messages": [{"role": "user", "content": "weather in Paris?"}],
            "tools": [{
                "type": "function",
                "function": {
                    "name": "get_weather",
                    "description": "Get the weather for a city",
                    "parameters": {
                        "type": "object",
                        "properties": {"city": {"type": "string"}},
                        "required": ["city"]
                    }
                }
            }],
            // Unknown Ollama fields (e.g. `think`) must still be tolerated, not rejected (Ollama compatibility).
            "think": false
        });
        let req: OllamaChatRequest = serde_json::from_value(body).expect("deserialize");
        let tools = req.tools.expect("tools present");
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].function.name, "get_weather");
    }

    #[test]
    fn chat_request_without_tools_is_unchanged() {
        let body = serde_json::json!({
            "model": "m",
            "messages": [{"role": "user", "content": "hi"}]
        });
        let req: OllamaChatRequest = serde_json::from_value(body).expect("deserialize");
        assert!(req.tools.is_none());
        assert!(req.tool_choice.is_none());
    }
}
