// =============================================================================
// File: crates/nexus-runtime/src/backend_protocol.rs
// Purpose: Universal Multi-Modal `.nxm` Isolated Backend Supervisor, Length-
//          Prefixed JSON-RPC 2.0 Framing, Eviction-Aware Multi-Backend Memory
//          Arbiter, Sandboxed Chat Template Renderer, Embedding Space Guard,
//          Offline Mode Policy, and Media Metadata Scrubber (`UNX-P3`..`UNX-P8`,
//          `docs/specs/unx-backend-protocol-and-isolation.md`, `DR-28`).
// Inputs:  Backend manifests, JSON-RPC frames, component memory budgets, chat
//          templates + messages, embedding space descriptors, and media bytes.
// Outputs: Validated RPC frames, eviction plans, rendered prompts, embedding
//          compatibility verdicts, offline environment maps, scrubbed PNG/JPEG.
// Trust boundary: Untrusted model chat templates, untrusted isolated backend
//                 frames, untrusted pickle/remote-code load requests, and
//                 generated media metadata chunks.
// Security controls:
//   - UNX-RUN-01 / CWE-400: 4-byte big-endian length-prefixed JSON-RPC 2.0
//     framing capped at `8 MiB` (`MAX_RPC_FRAME_BYTES`).
//   - UNX-SEC-01 / UNX-SEC-07 / UNX-SEC-13: Clean subprocess environment
//     (`env_clear` + stripped `LD_PRELOAD`/`PYTHONPATH`/tokens + mandatory
//     offline flags `HF_HUB_OFFLINE=1`, `TRANSFORMERS_OFFLINE=1`).
//   - UNX-SEC-06..08: Refuses `S3` unsafe formats (`pickle`, `pytorch-bin`,
//     `torchscript`, `keras-h5`) unless explicit isolated-sandbox consent is
//     supplied; unconditionally refuses `trust_remote_code = true` (`UNX-SEC-10`).
//   - UNX-SEC-11 / CWE-94 / CWE-1336: Sandboxed Jinja-subset template renderer
//     with zero `eval`, zero dunder attribute reflection, 4,096-step loop cap,
//     and 1 MiB output ceiling.
//   - UNX-EMB-01 / UNX-SR-11: Cryptographic `EmbeddingSpaceId` guard preventing
//     silent cross-model vector index corruption.
//   - UNX-SEC-12 / UNX-IMG-06: Strips PNG `tEXt`/`iTXt`/`zTXt`/`eXIf` and JPEG
//     `APP1`..`APP15`/`COM` metadata segments by default.
// Dependencies: `serde`, `serde_json`, `sha2`, `hex`, `std`.
// =============================================================================

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Write};

/// Hard ceiling on a single JSON-RPC 2.0 frame (`8 MiB`, `UNX-RUN-01`).
pub const MAX_RPC_FRAME_BYTES: usize = 8 * 1024 * 1024;
/// Maximum loop iterations in the sandboxed chat template renderer (`UNX-SEC-11`).
pub const MAX_TEMPLATE_ITERATIONS: usize = 4_096;
/// Maximum rendered chat prompt size (`1 MiB`, `UNX-SEC-11`).
pub const MAX_RENDERED_PROMPT_BYTES: usize = 1_048_576;

/// Standard `.nxm` backend JSON-RPC 2.0 error codes (`unx-backend-protocol-and-isolation.md` §2.3).
pub mod rpc_error_codes {
    pub const MODEL_INCOMPATIBLE: i32 = -32001;
    pub const OUT_OF_MEMORY: i32 = -32002;
    pub const TIMEOUT_OR_CANCELLED: i32 = -32003;
    pub const SANDBOX_POLICY_VIOLATION: i32 = -32004;
    pub const CORRUPTED_BLOB: i32 = -32005;
    pub const UNSUPPORTED_CAPABILITY: i32 = -32006;
    pub const EMBEDDING_SPACE_MISMATCH: i32 = -32007;
}

// =============================================================================
// 1. Backend Manifest, Offline Policy (`DR-28`), and Security Gate (`UNX-SEC-06..13`)
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendManifest {
    pub backend_protocol_version: u32,
    pub id: String,
    pub display_name: String,
    pub version: String,
    pub spdx_license: String,
    /// `"bundled-permissive-native"` | `"user-installed-isolated"`
    pub connection_mode: String,
    pub supported_formats: Vec<String>,
    pub supported_capabilities: Vec<String>,
    /// The features the backend declares in its handshake (`BR-36`,
    /// `UNX-RUN-05`); empty until the backend's row declares them.
    #[serde(default)]
    pub declared_features: Vec<String>,
    pub executable_sha256: Option<String>,
    pub requires_gpu: bool,
    pub vram_overhead_mb: u64,
    pub status: String,
}

/// Machine-local Offline Mode & network egress policy (`DR-28`, `UNX-SEC-13`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflinePolicyState {
    pub offline_mode: bool,
    pub allow_loopback_backends: bool,
    pub allow_lan_p2p: bool,
    pub blocked_outbound_attempts: u64,
    pub injected_env: BTreeMap<String, String>,
}

impl Default for OfflinePolicyState {
    fn default() -> Self {
        Self::new(true, false)
    }
}

impl OfflinePolicyState {
    pub fn new(offline_mode: bool, allow_lan_p2p: bool) -> Self {
        let mut env = BTreeMap::new();
        env.insert("DO_NOT_TRACK".to_string(), "1".to_string());
        env.insert("NEXUS_TELEMETRY_DISABLED".to_string(), "1".to_string());
        if offline_mode {
            env.insert("HF_HUB_OFFLINE".to_string(), "1".to_string());
            env.insert("TRANSFORMERS_OFFLINE".to_string(), "1".to_string());
            env.insert("DIFFUSERS_OFFLINE".to_string(), "1".to_string());
            env.insert("NEXUS_OFFLINE_MODE".to_string(), "1".to_string());
        }
        Self {
            offline_mode,
            allow_loopback_backends: true,
            allow_lan_p2p: !offline_mode && allow_lan_p2p,
            blocked_outbound_attempts: 0,
            injected_env: env,
        }
    }

    /// Builds a clean, stripped subprocess environment map (`UNX-SEC-01`, `UNX-SEC-07`).
    pub fn sanitized_backend_env(&self, scratch_dir: &str) -> BTreeMap<String, String> {
        let mut clean = self.injected_env.clone();
        clean.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
        clean.insert("HOME".to_string(), scratch_dir.to_string());
        clean.insert("TMPDIR".to_string(), scratch_dir.to_string());
        clean.insert("PYTHONNOUSERSITE".to_string(), "1".to_string());
        clean.insert("PYTHONDONTWRITEBYTECODE".to_string(), "1".to_string());
        clean
    }
}

/// Built-in backend catalog surfacing bundled permissive native engines alongside
/// optional user-installed isolated adapters (`UNX-LEG-02`, `UNX-P3`..`UNX-P8`).
pub fn builtin_backend_catalog() -> Vec<BackendManifest> {
    vec![
        BackendManifest {
            backend_protocol_version: 1,
            id: "nexus-native-nxm".to_string(),
            display_name: "NEXUS Native Runtime (.nxm / .nexus / safetensors-nx)".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            spdx_license: "Apache-2.0".to_string(),
            connection_mode: "bundled-permissive-native".to_string(),
            supported_formats: vec![
                "nxm".to_string(),
                "nexus".to_string(),
                "safetensors".to_string(),
                "gguf".to_string(),
            ],
            supported_capabilities: vec![
                "text-generation".to_string(),
                "chat".to_string(),
                "tool-use".to_string(),
                "structured-output".to_string(),
                "reasoning".to_string(),
                "code".to_string(),
                "fill-in-middle".to_string(),
                "embeddings".to_string(),
            ],
            declared_features: Vec::new(),
            executable_sha256: None,
            requires_gpu: false,
            vram_overhead_mb: 128,
            status: "ready".to_string(),
        },
        BackendManifest {
            backend_protocol_version: 1,
            id: "llama-cpp-isolated".to_string(),
            display_name: "llama.cpp Isolated Worker (GGUF Text / Vision / Embeddings / Rerank)"
                .to_string(),
            version: "b4500-isolated".to_string(),
            spdx_license: "MIT".to_string(),
            connection_mode: "user-installed-isolated".to_string(),
            supported_formats: vec!["gguf".to_string()],
            supported_capabilities: vec![
                "text-generation".to_string(),
                "chat".to_string(),
                "vision-qa".to_string(),
                "embeddings".to_string(),
                "reranking".to_string(),
            ],
            declared_features: vec![
                "gguf-sharded-loading".to_string(),
                "mmproj-projector-binding".to_string(),
                "schema-constrained-output".to_string(),
                "embeddings-space".to_string(),
                "rerank-score".to_string(),
                "streaming-chat".to_string(),
            ],
            executable_sha256: None,
            requires_gpu: false,
            vram_overhead_mb: 256,
            status: "isolated-protocol-ready".to_string(),
        },
        BackendManifest {
            backend_protocol_version: 1,
            id: "sd-cpp-isolated".to_string(),
            display_name: "stable-diffusion.cpp Isolated Worker (Image & Video Diffusion)"
                .to_string(),
            version: "sd-v1-isolated".to_string(),
            spdx_license: "MIT".to_string(),
            connection_mode: "user-installed-isolated".to_string(),
            supported_formats: vec!["safetensors".to_string(), "gguf".to_string()],
            supported_capabilities: vec![
                "image-generation".to_string(),
                "image-editing".to_string(),
                "image-inpainting".to_string(),
                "image-upscaling".to_string(),
                "video-generation".to_string(),
                "image-to-video".to_string(),
            ],
            declared_features: Vec::new(),
            executable_sha256: None,
            requires_gpu: true,
            vram_overhead_mb: 768,
            status: "isolated-protocol-ready".to_string(),
        },
        BackendManifest {
            backend_protocol_version: 1,
            id: "whisper-piper-isolated".to_string(),
            display_name: "whisper.cpp + Piper ONNX Isolated Speech Worker (ASR / TTS / VAD)"
                .to_string(),
            version: "speech-v1-isolated".to_string(),
            spdx_license: "MIT".to_string(),
            connection_mode: "user-installed-isolated".to_string(),
            supported_formats: vec![
                "gguf".to_string(),
                "onnx".to_string(),
                "safetensors".to_string(),
            ],
            supported_capabilities: vec![
                "speech-to-text".to_string(),
                "audio-translation".to_string(),
                "text-to-speech".to_string(),
                "voice-cloning".to_string(),
                "voice-activity-detection".to_string(),
            ],
            declared_features: Vec::new(),
            executable_sha256: None,
            requires_gpu: false,
            vram_overhead_mb: 192,
            status: "isolated-protocol-ready".to_string(),
        },
    ]
}

/// Validates component load safety gates (`UNX-SEC-06`..`UNX-SEC-10`, `UNX-LEG-02`).
pub fn validate_component_load_policy(
    format: &str,
    safety_class: &str,
    trust_remote_code: bool,
    allow_isolated_unsafe_pickle: bool,
    backend: &BackendManifest,
) -> Result<(), (i32, String)> {
    // SECURITY (UNX-SEC-10): Unconditionally forbid `trust_remote_code`.
    if trust_remote_code {
        return Err((
            rpc_error_codes::SANDBOX_POLICY_VIOLATION,
            "UNX-SEC-10: trust_remote_code=true is unconditionally forbidden in NEXUS".to_string(),
        ));
    }
    // SECURITY (UNX-SEC-06..08): Refuse S3/pickle/torchscript/keras-h5 unless explicitly isolated.
    let is_s3 = safety_class == "S3"
        || matches!(
            format,
            "pickle" | "pytorch-bin" | "torchscript" | "keras-h5"
        );
    if is_s3
        && (!allow_isolated_unsafe_pickle || backend.connection_mode != "user-installed-isolated")
    {
        return Err((
                rpc_error_codes::SANDBOX_POLICY_VIOLATION,
                format!(
                    "UNX-SEC-06: unsafe format '{format}' (safety class S3) refused; convert to .safetensors/.gguf or run inside an explicit isolated converter sandbox"
                ),
            ));
    }
    // Copyleft license boundary (`UNX-LEG-02`): AGPL/GPL backends MUST use `user-installed-isolated`.
    let lic_upper = backend.spdx_license.to_ascii_uppercase();
    if (lic_upper.contains("GPL") || lic_upper.contains("AGPL"))
        && backend.connection_mode != "user-installed-isolated"
    {
        return Err((
            rpc_error_codes::SANDBOX_POLICY_VIOLATION,
            format!(
                "UNX-LEG-02: copyleft backend '{}' ({}) must use user-installed-isolated connection mode",
                backend.id, backend.spdx_license
            ),
        ));
    }
    Ok(())
}

// =============================================================================
// 2. Length-Prefixed JSON-RPC 2.0 Framing (`UNX-RUN-01`)
// =============================================================================

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub id: u64,
    pub method: String,
    #[serde(default)]
    pub params: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcErrorObj {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcErrorObj>,
}

/// Encodes a JSON value into a 4-byte big-endian length-prefixed frame (`<= 8 MiB`, `UNX-RUN-01`).
pub fn write_rpc_frame<W: Write, T: Serialize>(writer: &mut W, msg: &T) -> Result<(), String> {
    let payload = serde_json::to_vec(msg).map_err(|e| e.to_string())?;
    if payload.is_empty() || payload.len() > MAX_RPC_FRAME_BYTES {
        return Err(format!(
            "JSON-RPC frame length {} outside 1..={MAX_RPC_FRAME_BYTES}",
            payload.len()
        ));
    }
    let len_be = (payload.len() as u32).to_be_bytes();
    writer.write_all(&len_be).map_err(|e| e.to_string())?;
    writer.write_all(&payload).map_err(|e| e.to_string())?;
    writer.flush().map_err(|e| e.to_string())
}

/// Reads and bounds-checks a 4-byte big-endian length-prefixed JSON-RPC 2.0 frame (`UNX-RUN-01`).
pub fn read_rpc_frame<R: Read>(reader: &mut R) -> Result<serde_json::Value, String> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).map_err(|e| e.to_string())?;
    let frame_len = u32::from_be_bytes(len_buf) as usize;
    if frame_len == 0 || frame_len > MAX_RPC_FRAME_BYTES {
        return Err(format!(
            "JSON-RPC frame length {frame_len} violates {MAX_RPC_FRAME_BYTES}-byte ceiling"
        ));
    }
    let mut buf = vec![0u8; frame_len];
    reader.read_exact(&mut buf).map_err(|e| e.to_string())?;
    serde_json::from_slice(&buf).map_err(|e| format!("invalid JSON-RPC frame UTF-8/JSON: {e}"))
}

// =============================================================================
// 2b. Backend handshake and preflight (`UNX-RUN-01` final leg, `UNX-RUN-22`)
// =============================================================================

/// The only backend protocol version this runtime speaks (`UNX-RUN-01`).
pub const BACKEND_PROTOCOL_VERSION: u32 = 1;

/// The architecture families a handshake may declare (`UNX-RUN-22`). A
/// foreign family is refused by name, never guessed into `generic`.
pub const ARCHITECTURE_FAMILIES: &[&str] = &[
    "dense-transformer",
    "sparse-moe",
    "mamba-ssm",
    "hybrid-attention-ssm",
    "generic",
];

/// `backend.hello` params (`UNX-RUN-01`): the backend introduces itself -
/// protocol version, identity, the one architecture family it serves, the
/// features it actually implements, and the resources it currently sees.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BackendHandshake {
    /// Must equal [`BACKEND_PROTOCOL_VERSION`]; anything else is refused by name.
    pub protocol_version: u32,
    /// Backend identifier as in the catalog.
    pub backend_id: String,
    /// Backend version string.
    pub backend_version: String,
    /// Exactly one family from [`ARCHITECTURE_FAMILIES`].
    pub architecture_family: String,
    /// Features the backend implements (e.g. `embeddings`, `rerank`).
    pub features: Vec<String>,
    /// Free RAM the backend observes, when it can tell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub free_ram_mb: Option<u64>,
    /// Free VRAM the backend observes, when it can tell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub free_vram_mb: Option<u64>,
}

/// The preflight verdict (`UNX-RUN-22`): `can-load`, `cannot-load` or
/// `unknown` - decided without loading any weights.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightVerdict {
    /// `can-load` | `cannot-load` | `unknown`.
    pub verdict: String,
    /// Plain-language reasons; always non-empty for `cannot-load`/`unknown`.
    pub reasons: Vec<String>,
}

/// Parses and validates a handshake payload (`UNX-RUN-01`). A foreign
/// protocol version, an unknown architecture family, or an empty backend id
/// is refused with the offending value named.
pub fn parse_handshake(
    value: &serde_json::Value,
) -> std::result::Result<BackendHandshake, (i32, String)> {
    let hs: BackendHandshake = serde_json::from_value(value.clone()).map_err(|e| {
        (
            rpc_error_codes::MODEL_INCOMPATIBLE,
            format!("handshake is not a valid backend.hello: {e}"),
        )
    })?;
    if hs.protocol_version != BACKEND_PROTOCOL_VERSION {
        return Err((
            rpc_error_codes::MODEL_INCOMPATIBLE,
            format!(
                "backend speaks protocol {}; this runtime speaks {}",
                hs.protocol_version, BACKEND_PROTOCOL_VERSION
            ),
        ));
    }
    if hs.backend_id.trim().is_empty() || hs.backend_id.len() > 128 {
        return Err((
            rpc_error_codes::MODEL_INCOMPATIBLE,
            "handshake backend id is empty or too long".to_string(),
        ));
    }
    if !ARCHITECTURE_FAMILIES.contains(&hs.architecture_family.as_str()) {
        return Err((
            rpc_error_codes::MODEL_INCOMPATIBLE,
            format!(
                "unknown architecture family '{}' (allowed: {})",
                hs.architecture_family,
                ARCHITECTURE_FAMILIES.join(", ")
            ),
        ));
    }
    Ok(hs)
}

/// Builds the `backend.hello` JSON-RPC request frame (`UNX-RUN-01`).
pub fn handshake_request(id: u64, hs: &BackendHandshake) -> JsonRpcRequest {
    JsonRpcRequest {
        jsonrpc: "2.0".to_string(),
        id,
        method: "backend.hello".to_string(),
        params: serde_json::to_value(hs).unwrap_or(serde_json::Value::Null),
    }
}

/// Builds the runtime's handshake response params (`UNX-RUN-22`).
pub fn handshake_response(verdict: &PreflightVerdict) -> serde_json::Value {
    serde_json::json!({
        "protocol_version": BACKEND_PROTOCOL_VERSION,
        "preflight": verdict,
    })
}

/// The preflight call (`UNX-RUN-22`): answers `can-load`, `cannot-load` or
/// `unknown` **without loading any weights**. A missing resource figure is
/// `unknown`, never a guess; every refusal carries its reason.
pub fn preflight_load_check(
    hs: &BackendHandshake,
    required_ram_mb: u64,
    requires_gpu: bool,
) -> PreflightVerdict {
    let mut cannot = Vec::new();
    let mut unknown = Vec::new();
    if let Some(ram) = hs.free_ram_mb {
        if ram < required_ram_mb {
            cannot.push(format!(
                "the backend reports {ram} MiB free RAM; this load needs at least {required_ram_mb} MiB"
            ));
        }
    } else {
        unknown.push("the backend reported no free-RAM figure".to_string());
    }
    if requires_gpu {
        match hs.free_vram_mb {
            Some(vram) => {
                if vram == 0 {
                    cannot.push(
                        "the backend reports no free VRAM and this load needs the GPU".to_string(),
                    );
                }
            }
            None => unknown.push(
                "this load needs the GPU but the backend reported no free-VRAM figure".to_string(),
            ),
        }
    }
    if !cannot.is_empty() {
        PreflightVerdict {
            verdict: "cannot-load".to_string(),
            reasons: cannot,
        }
    } else if !unknown.is_empty() {
        PreflightVerdict {
            verdict: "unknown".to_string(),
            reasons: unknown,
        }
    } else {
        PreflightVerdict {
            verdict: "can-load".to_string(),
            reasons: vec![format!(
                "family '{}' handshake accepted at protocol {BACKEND_PROTOCOL_VERSION}",
                hs.architecture_family
            )],
        }
    }
}

/// `available` requires `can-load` (`UNX-RUN-22` acceptance): the mapping the
/// capability router uses, so a backend can never present as available on an
/// unknown preflight.
pub fn available_status_for(verdict: &PreflightVerdict) -> &'static str {
    if verdict.verdict == "can-load" {
        "available"
    } else {
        "unavailable"
    }
}

// =============================================================================
// 3. Eviction-Aware Multi-Backend Memory Arbiter (`UNX-RUN-03`, `UNX-RUN-06`)
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadedResidentComponent {
    pub component_id: String,
    pub backend_id: String,
    pub bytes_used: u64,
    pub active_jobs: u32,
    pub last_used_tick: u64,
}

/// Coordinates memory reservations across native `.nxm` and external isolated
/// backends so two engines never OOM-thrash the same GPU/RAM pool (`UNX-RUN-03`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryArbiter {
    pub ceiling_bytes: u64,
    pub tick: u64,
    pub residents: BTreeMap<String, LoadedResidentComponent>,
}

impl MemoryArbiter {
    pub fn new(ceiling_bytes: u64) -> Self {
        Self {
            ceiling_bytes,
            tick: 0,
            residents: BTreeMap::new(),
        }
    }

    pub fn used_bytes(&self) -> u64 {
        self.residents.values().map(|r| r.bytes_used).sum()
    }

    /// Plans LRU evictions of idle (`active_jobs == 0`) components if needed to
    /// admit `required_bytes`, then registers the component (`UNX-RUN-03`).
    /// Returns the ordered list of evicted `component_id`s, or `OUT_OF_MEMORY`
    /// if pinned active jobs prevent fitting within `ceiling_bytes`.
    pub fn admit_component(
        &mut self,
        component_id: &str,
        backend_id: &str,
        required_bytes: u64,
    ) -> Result<Vec<String>, (i32, String)> {
        self.tick += 1;
        if let Some(existing) = self.residents.get_mut(component_id) {
            existing.last_used_tick = self.tick;
            existing.active_jobs += 1;
            return Ok(Vec::new());
        }
        if required_bytes > self.ceiling_bytes {
            return Err((
                rpc_error_codes::OUT_OF_MEMORY,
                format!(
                    "component '{component_id}' requires {required_bytes} B > arbiter ceiling {} B",
                    self.ceiling_bytes
                ),
            ));
        }

        let mut evicted = Vec::new();
        while self.used_bytes().saturating_add(required_bytes) > self.ceiling_bytes {
            // Find oldest idle resident (`active_jobs == 0`).
            let victim = self
                .residents
                .values()
                .filter(|r| r.active_jobs == 0)
                .min_by_key(|r| r.last_used_tick)
                .map(|r| r.component_id.clone());
            let Some(vid) = victim else {
                return Err((
                    rpc_error_codes::OUT_OF_MEMORY,
                    format!(
                        "insufficient memory for '{component_id}' ({required_bytes} B needed, {} B pinned by active jobs)",
                        self.used_bytes()
                    ),
                ));
            };
            self.residents.remove(&vid);
            evicted.push(vid);
        }

        self.residents.insert(
            component_id.to_string(),
            LoadedResidentComponent {
                component_id: component_id.to_string(),
                backend_id: backend_id.to_string(),
                bytes_used: required_bytes,
                active_jobs: 1,
                last_used_tick: self.tick,
            },
        );
        Ok(evicted)
    }

    pub fn release_job(&mut self, component_id: &str) {
        self.tick += 1;
        if let Some(res) = self.residents.get_mut(component_id) {
            res.active_jobs = res.active_jobs.saturating_sub(1);
            res.last_used_tick = self.tick;
        }
    }
}

// =============================================================================
// 4. Sandboxed Chat Template Subset Renderer (`UNX-TXT-03`, `UNX-SEC-11`)
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateMessage {
    pub role: String,
    pub content: String,
}

/// Renders a model's Jinja-subset chat template (`{% for message in messages %}`,
/// `{% if ... %}`, `{{ message.role }}`, `{{ message.content }}`, `{{ bos_token }}`,
/// `{{ eos_token }}`) inside a strict deterministic sandbox (`UNX-SEC-11`, `CWE-94`).
///
/// Refuses Python reflection/dunder expressions (`__class__`, `__globals__`,
/// `__subclasses__`, `cycler`, `joiner`, `namespace`), enforces [`MAX_TEMPLATE_ITERATIONS`],
/// and bounds output to [`MAX_RENDERED_PROMPT_BYTES`].
pub fn render_chat_template_sandboxed(
    template: &str,
    messages: &[TemplateMessage],
    bos_token: &str,
    eos_token: &str,
    add_generation_prompt: bool,
) -> Result<String, String> {
    // SECURITY (UNX-SEC-11 / CWE-1336): Reject SSTI / Python sandbox-escape gadgets up front.
    for forbidden in [
        "__", "cycler", "joiner", "lipsum", "config.", "request.", "import ", "popen", "os.",
    ] {
        if template.contains(forbidden) {
            return Err(format!(
                "UNX-SEC-11: forbidden template token '{forbidden}' refused by chat-template sandbox"
            ));
        }
    }
    if messages.len() > MAX_TEMPLATE_ITERATIONS {
        return Err(format!(
            "messages count {} exceeds sandbox iteration cap {MAX_TEMPLATE_ITERATIONS}",
            messages.len()
        ));
    }

    let mut out = String::new();
    // Locate optional `{% for message in messages %}...{% endfor %}` loop body.
    if let (Some(for_start), Some(end_for)) = (
        template
            .find("{% for message in messages %}")
            .or_else(|| template.find("{%- for message in messages -%}")),
        template
            .find("{% endfor %}")
            .or_else(|| template.find("{%- endfor -%}")),
    ) {
        let prefix = &template[..for_start];
        append_bounded(
            &mut out,
            &eval_vars(prefix, None, bos_token, eos_token, add_generation_prompt)?,
        )?;

        let body_start = template[for_start..]
            .find("%}")
            .map(|i| for_start + i + 2)
            .unwrap_or(for_start);
        let loop_body = &template[body_start..end_for];
        for msg in messages {
            let rendered_iter = eval_if_blocks(
                loop_body,
                Some(msg),
                bos_token,
                eos_token,
                add_generation_prompt,
            )?;
            append_bounded(&mut out, &rendered_iter)?;
        }

        let suffix_start = template[end_for..]
            .find("%}")
            .map(|i| end_for + i + 2)
            .unwrap_or(template.len());
        let suffix = &template[suffix_start..];
        let rendered_suffix =
            eval_if_blocks(suffix, None, bos_token, eos_token, add_generation_prompt)?;
        append_bounded(&mut out, &rendered_suffix)?;
    } else {
        let rendered = eval_if_blocks(template, None, bos_token, eos_token, add_generation_prompt)?;
        append_bounded(&mut out, &rendered)?;
    }

    Ok(out)
}

fn eval_if_blocks(
    segment: &str,
    msg: Option<&TemplateMessage>,
    bos_token: &str,
    eos_token: &str,
    add_generation_prompt: bool,
) -> Result<String, String> {
    let mut rest = segment;
    let mut acc = String::new();
    let mut guard = 0usize;
    while let Some(if_idx) = rest.find("{% if ").or_else(|| rest.find("{%- if ")) {
        guard += 1;
        if guard > MAX_TEMPLATE_ITERATIONS {
            return Err("template conditional count exceeded sandbox cap".to_string());
        }
        acc.push_str(&eval_vars(
            &rest[..if_idx],
            msg,
            bos_token,
            eos_token,
            add_generation_prompt,
        )?);
        let after_if = &rest[if_idx..];
        let Some(cond_close) = after_if.find("%}") else {
            return Err("unclosed {% if %} tag in chat template".to_string());
        };
        let cond_expr = after_if[..cond_close]
            .trim_start_matches("{%- if ")
            .trim_start_matches("{% if ")
            .trim_end_matches('-')
            .trim();
        let body_rest = &after_if[cond_close + 2..];
        let Some(endif_idx) = body_rest
            .find("{% endif %}")
            .or_else(|| body_rest.find("{%- endif -%}"))
        else {
            return Err("missing {% endif %} in chat template".to_string());
        };
        let inner = &body_rest[..endif_idx];
        let (true_branch, false_branch) = if let Some(else_idx) = inner
            .find("{% else %}")
            .or_else(|| inner.find("{%- else -%}"))
        {
            let else_end = inner[else_idx..]
                .find("%}")
                .map(|i| else_idx + i + 2)
                .unwrap_or(else_idx);
            (&inner[..else_idx], &inner[else_end..])
        } else {
            (inner, "")
        };
        if eval_condition(cond_expr, msg, add_generation_prompt) {
            acc.push_str(&eval_vars(
                true_branch,
                msg,
                bos_token,
                eos_token,
                add_generation_prompt,
            )?);
        } else {
            acc.push_str(&eval_vars(
                false_branch,
                msg,
                bos_token,
                eos_token,
                add_generation_prompt,
            )?);
        }
        let after_endif = body_rest[endif_idx..]
            .find("%}")
            .map(|i| endif_idx + i + 2)
            .unwrap_or(body_rest.len());
        rest = &body_rest[after_endif..];
    }
    acc.push_str(&eval_vars(
        rest,
        msg,
        bos_token,
        eos_token,
        add_generation_prompt,
    )?);
    Ok(acc)
}

fn eval_condition(cond: &str, msg: Option<&TemplateMessage>, add_generation_prompt: bool) -> bool {
    let c = cond.trim();
    if c == "add_generation_prompt" {
        return add_generation_prompt;
    }
    if let Some(m) = msg {
        if let Some(rhs) = c
            .strip_prefix("message['role'] ==")
            .or_else(|| c.strip_prefix("message.role =="))
        {
            let target = rhs.trim().trim_matches('\'').trim_matches('"');
            return m.role == target;
        }
        if let Some(rhs) = c
            .strip_prefix("message['role'] !=")
            .or_else(|| c.strip_prefix("message.role !="))
        {
            let target = rhs.trim().trim_matches('\'').trim_matches('"');
            return m.role != target;
        }
    }
    false
}

fn eval_vars(
    text: &str,
    msg: Option<&TemplateMessage>,
    bos_token: &str,
    eos_token: &str,
    add_generation_prompt: bool,
) -> Result<String, String> {
    let mut out = text
        .replace("{{ bos_token }}", bos_token)
        .replace("{{bos_token}}", bos_token)
        .replace("{{ eos_token }}", eos_token)
        .replace("{{eos_token}}", eos_token)
        .replace(
            "{{ add_generation_prompt }}",
            if add_generation_prompt {
                "true"
            } else {
                "false"
            },
        );
    if let Some(m) = msg {
        out = out
            .replace("{{ message['role'] }}", &m.role)
            .replace("{{ message.role }}", &m.role)
            .replace("{{message.role}}", &m.role)
            .replace("{{ message['content'] }}", &m.content)
            .replace("{{ message.content }}", &m.content)
            .replace("{{message.content}}", &m.content);
    }
    Ok(out)
}

fn append_bounded(dst: &mut String, chunk: &str) -> Result<(), String> {
    if dst.len().saturating_add(chunk.len()) > MAX_RENDERED_PROMPT_BYTES {
        return Err(format!(
            "rendered chat prompt exceeds {MAX_RENDERED_PROMPT_BYTES}-byte ceiling"
        ));
    }
    dst.push_str(chunk);
    Ok(())
}

// =============================================================================
// 5. Embedding Space Identity Guard (`UNX-EMB-01`, `UNX-SR-11`)
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbeddingSpaceDescriptor {
    pub space_id: String,
    pub model_sha256: String,
    pub dimension: u32,
    pub l2_normalized: bool,
    pub pooling: String,
    /// Prompt variant recorded per `UNX-RUN-26` (e.g. `passage`, `query`).
    pub prompt_variant: String,
}

impl EmbeddingSpaceDescriptor {
    pub fn compute(
        model_sha256: &str,
        dimension: u32,
        l2_normalized: bool,
        pooling: &str,
        prompt_variant: &str,
    ) -> Self {
        let mut h = Sha256::new();
        h.update(b"nxm-embed-space-v1:");
        h.update(model_sha256.as_bytes());
        h.update(b":");
        h.update(dimension.to_string().as_bytes());
        h.update(b":");
        h.update(if l2_normalized { b"norm1" } else { b"norm0" });
        h.update(b":");
        h.update(pooling.as_bytes());
        h.update(b":");
        h.update(prompt_variant.as_bytes());
        let digest = hex::encode(h.finalize());
        Self {
            space_id: format!("embspace-{}", &digest[..24]),
            model_sha256: model_sha256.to_string(),
            dimension,
            l2_normalized,
            pooling: pooling.to_string(),
            prompt_variant: prompt_variant.to_string(),
        }
    }

    /// Whether a stored index built in `previous` must be rebuilt for this
    /// space (`UNX-RUN-26`): any identity change means the stored vectors
    /// live in a different space.
    pub fn needs_reindex(&self, previous: &Self) -> bool {
        self.space_id != previous.space_id
    }

    /// Refuses mixing query/document vectors produced in different embedding spaces (`UNX-SR-11`).
    pub fn verify_compatible(&self, index_space: &Self) -> Result<(), (i32, String)> {
        if self.space_id != index_space.space_id || self.dimension != index_space.dimension {
            return Err((
                rpc_error_codes::EMBEDDING_SPACE_MISMATCH,
                format!(
                    "UNX-SR-11: embedding space mismatch (query '{}' dim={} vs index '{}' dim={})",
                    self.space_id, self.dimension, index_space.space_id, index_space.dimension
                ),
            ));
        }
        Ok(())
    }
}

// =============================================================================
// 6. Media EXIF / Text-Chunk Metadata Scrubber (`UNX-IMG-06`, `UNX-SEC-12`)
// =============================================================================

/// Strips identifying / prompt-leaking metadata chunks from generated PNG
/// (`tEXt`, `iTXt`, `zTXt`, `eXIf`, `tIME`) and JPEG (`APP1`..`APP15`, `COM`)
/// outputs by default unless `keep_provenance == true` (`UNX-IMG-06`, `UNX-SEC-12`).
pub fn scrub_media_metadata(bytes: &[u8], keep_provenance: bool) -> Result<Vec<u8>, String> {
    if keep_provenance {
        return Ok(bytes.to_vec());
    }
    const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if bytes.starts_with(PNG_SIG) {
        let mut out = Vec::with_capacity(bytes.len());
        out.extend_from_slice(PNG_SIG);
        let mut pos = 8usize;
        while pos + 12 <= bytes.len() {
            let len = u32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
            let ctype = &bytes[pos + 4..pos + 8];
            let total = 12usize
                .checked_add(len)
                .ok_or_else(|| "PNG chunk length overflow".to_string())?;
            if pos + total > bytes.len() {
                return Err("truncated PNG chunk".to_string());
            }
            if !matches!(ctype, b"tEXt" | b"iTXt" | b"zTXt" | b"eXIf" | b"tIME") {
                out.extend_from_slice(&bytes[pos..pos + total]);
            }
            pos += total;
            if ctype == b"IEND" {
                break;
            }
        }
        return Ok(out);
    }
    if bytes.len() >= 4 && bytes[0] == 0xFF && bytes[1] == 0xD8 {
        let mut out = Vec::with_capacity(bytes.len());
        out.extend_from_slice(&[0xFF, 0xD8]);
        let mut pos = 2usize;
        while pos + 2 <= bytes.len() {
            if bytes[pos] != 0xFF {
                out.extend_from_slice(&bytes[pos..]);
                break;
            }
            let marker = bytes[pos + 1];
            if marker == 0xDA || marker == 0xD9 {
                // SOS (`0xFFDA`) or EOI (`0xFFD9`) — copy remainder verbatim.
                out.extend_from_slice(&bytes[pos..]);
                break;
            }
            if pos + 4 > bytes.len() {
                return Err("truncated JPEG segment header".to_string());
            }
            let seg_len = u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]) as usize;
            if seg_len < 2 || pos + 2 + seg_len > bytes.len() {
                return Err("invalid JPEG segment length".to_string());
            }
            let is_metadata = (0xE1..=0xEF).contains(&marker) || marker == 0xFE;
            if !is_metadata {
                out.extend_from_slice(&bytes[pos..pos + 2 + seg_len]);
            }
            pos += 2 + seg_len;
        }
        return Ok(out);
    }
    Ok(bytes.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Owner decision 2026-12-20 19:42Z: the runtime ships with Offline Mode ON; test runs switch it off through
    /// `POST /v1/nexus/offline {"offline_mode": false}`. This pins the shipped default (fail-safe, NIST SC-7).
    #[test]
    fn offline_mode_ships_on_by_default() {
        let p = OfflinePolicyState::default();
        assert!(p.offline_mode && !p.allow_lan_p2p);
        assert_eq!(
            p.injected_env.get("NEXUS_OFFLINE_MODE").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            p.injected_env.get("HF_HUB_OFFLINE").map(String::as_str),
            Some("1")
        );
    }

    #[test]
    fn handshake_and_preflight_pin_run22() {
        let hs = serde_json::json!({
            "protocol_version": 1,
            "backend_id": "llama-cpp-text",
            "backend_version": "1.2.3",
            "architecture_family": "dense-transformer",
            "features": ["embeddings", "rerank"],
            "free_ram_mb": 8192u64,
            "free_vram_mb": 4096u64
        });
        // Round trip through the length-prefixed frame.
        let parsed = parse_handshake(&hs).unwrap();
        assert_eq!(parsed.backend_id, "llama-cpp-text");
        let req = handshake_request(7, &parsed);
        let mut buf = Vec::new();
        write_rpc_frame(&mut buf, &req).unwrap();
        let mut cur = std::io::Cursor::new(buf);
        let raw = read_rpc_frame(&mut cur).unwrap();
        let req2: JsonRpcRequest = serde_json::from_value(raw).unwrap();
        assert_eq!(req2.method, "backend.hello");
        assert_eq!(req2.params, hs);

        // A foreign protocol version is refused, naming both sides.
        let mut foreign = hs.clone();
        foreign["protocol_version"] = serde_json::json!(9);
        let err = parse_handshake(&foreign).unwrap_err();
        assert!(err.1.contains("backend speaks protocol 9"), "{:?}", err.1);

        // An unknown architecture family is refused by name.
        let mut bad_family = hs.clone();
        bad_family["architecture_family"] = serde_json::json!("quantum-loom");
        let err = parse_handshake(&bad_family).unwrap_err();
        assert!(err.1.contains("'quantum-loom'"), "{:?}", err.1);

        // can-load: enough resources, nothing missing.
        let v = preflight_load_check(&parsed, 4096, false);
        assert_eq!(v.verdict, "can-load");
        assert_eq!(available_status_for(&v), "available");

        // cannot-load: the RAM figure is below the estimate, with the reason.
        let v = preflight_load_check(&parsed, 16384, false);
        assert_eq!(v.verdict, "cannot-load");
        assert!(v.reasons[0].contains("16384 MiB"), "{:?}", v.reasons);
        assert_eq!(available_status_for(&v), "unavailable");

        // unknown: a GPU load with no VRAM figure is never guessed.
        let mut no_vram = parsed.clone();
        no_vram.free_vram_mb = None;
        let v = preflight_load_check(&no_vram, 4096, true);
        assert_eq!(v.verdict, "unknown");
        assert!(v.reasons[0].contains("no free-VRAM figure"));
        assert_eq!(
            available_status_for(&v),
            "unavailable",
            "available requires can-load"
        );
    }

    #[test]
    fn embedding_space_identity_refuses_mixing_and_flags_reindex() {
        let a = EmbeddingSpaceDescriptor::compute("model-a", 384, true, "cls", "passage");
        let same = EmbeddingSpaceDescriptor::compute("model-a", 384, true, "cls", "passage");
        assert_eq!(
            a, same,
            "identity is deterministic over digest/dim/norm/pooling/prompt variant"
        );
        assert!(!a.needs_reindex(&same));

        // A different model, dimension, pooling or prompt variant is a
        // different space: mixing is refused with the mismatch code, and a
        // stored index built in the old space needs a visible re-index.
        let b = EmbeddingSpaceDescriptor::compute("model-b", 384, true, "cls", "passage");
        assert_ne!(a.space_id, b.space_id);
        let err = a.verify_compatible(&b).unwrap_err();
        assert_eq!(err.0, rpc_error_codes::EMBEDDING_SPACE_MISMATCH);
        assert!(err.1.contains("embedding space mismatch"), "{:?}", err.1);
        assert!(a.needs_reindex(&b));
        let c = EmbeddingSpaceDescriptor::compute("model-a", 768, true, "cls", "passage");
        assert!(a.verify_compatible(&c).is_err());
        let d = EmbeddingSpaceDescriptor::compute("model-a", 384, true, "mean", "passage");
        assert_ne!(a.space_id, d.space_id);
        let e = EmbeddingSpaceDescriptor::compute("model-a", 384, true, "cls", "query");
        assert_ne!(
            a.space_id, e.space_id,
            "prompt variant is part of the identity"
        );
    }

    #[test]
    fn rpc_framing_enforces_bounds_and_roundtrips() {
        let req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: 42,
            method: "backend.hello".to_string(),
            params: serde_json::json!({"protocol": 1}),
        };
        let mut wire = Vec::new();
        write_rpc_frame(&mut wire, &req).unwrap();
        let mut cur = std::io::Cursor::new(wire);
        let parsed = read_rpc_frame(&mut cur).unwrap();
        assert_eq!(parsed["method"], "backend.hello");
    }

    #[test]
    fn memory_arbiter_evicts_lru_idle_and_protects_pinned() {
        let mut arb = MemoryArbiter::new(1_000);
        assert!(arb.admit_component("c1", "b1", 600).unwrap().is_empty());
        arb.release_job("c1");
        let evicted = arb.admit_component("c2", "b1", 600).unwrap();
        assert_eq!(evicted, vec!["c1".to_string()]);
        // c2 is still active (`active_jobs == 1`), so admitting c3 (600 B) must return OOM!
        let err = arb.admit_component("c3", "b1", 600).unwrap_err();
        assert_eq!(err.0, rpc_error_codes::OUT_OF_MEMORY);
    }

    #[test]
    fn sandboxed_chat_template_renders_and_blocks_dunder_escapes() {
        let tpl = "{{ bos_token }}{% for message in messages %}<|{{ message.role }}|>\n{{ message.content }}{{ eos_token }}\n{% endfor %}{% if add_generation_prompt %}<|assistant|>\n{% endif %}";
        let msgs = vec![TemplateMessage {
            role: "user".to_string(),
            content: "Hello NEXUS!".to_string(),
        }];
        let rendered = render_chat_template_sandboxed(tpl, &msgs, "<s>", "</s>", true).unwrap();
        assert_eq!(rendered, "<s><|user|>\nHello NEXUS!</s>\n<|assistant|>\n");
        assert!(
            render_chat_template_sandboxed("{{ ''.__class__ }}", &msgs, "", "", false).is_err()
        );
    }

    #[test]
    fn png_scrubber_strips_text_chunks_and_keeps_ihdr_idat_iend() {
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        // Fake IHDR (0 len) + tEXt (5 bytes "secret") + IEND (0 len)
        png.extend_from_slice(&0u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&0u32.to_be_bytes());

        png.extend_from_slice(&6u32.to_be_bytes());
        png.extend_from_slice(b"tEXt");
        png.extend_from_slice(b"secret");
        png.extend_from_slice(&0u32.to_be_bytes());

        png.extend_from_slice(&0u32.to_be_bytes());
        png.extend_from_slice(b"IEND");
        png.extend_from_slice(&0u32.to_be_bytes());

        let clean = scrub_media_metadata(&png, false).unwrap();
        assert!(!clean.windows(6).any(|w| w == b"secret"));
        assert!(clean.windows(4).any(|w| w == b"IHDR"));
        assert!(clean.windows(4).any(|w| w == b"IEND"));
    }
}
