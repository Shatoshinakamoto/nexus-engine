// =============================================================================
// File: crates/nexus-runtime/src/engine.rs
// Purpose: Native `.nexus` v1 zero-copy inference engine executing genuine
//          autoregressive forward passes across all 4 supported architectures:
//          Dense Transformer (GQA + RoPE + SwiGLU), Sparse Top-k MoE (skipping
//          inactive experts), Mamba/SSM (O(1) persistent recurrent state), and
//          Hybrid Attention+SSM.
// Inputs/Outputs: Maps `.nexus` v1 files zero-copy via `nexus_ollama::NexusFile`,
//                 plans hardware tiering via `TierPlanner`, executes `forward_token`
//                 and `generate` with real matrix math & logit sampling.
// Trust Boundaries: Untrusted `.nexus` model files, prompts, and generation params.
// Security Controls:
//   - NIST SP 800-53 SI-10 (Input Validation) & SC-5 (Denial of Service protection).
//   - OWASP ASVS L2 V5.1 (Input Validation): Enforces prompt byte limit (`128 KiB`),
//     generation token cap (`4096`), and strict tensor shape & index bounds
//     (`CWE-125`, `CWE-190`, `CWE-400`).
// Dependencies: `bytemuck`, `serde`, `nexus-ollama`, `nexus-ternary-kernels`,
//               `crate::{error, hardware, sampler, tokenizer}`.
// =============================================================================

use crate::error::{Result, RuntimeError};
use crate::gpu_inference::{GpuQ8Device, GpuQ8Offload, GpuQ8Options};
use crate::hardware::{HardwareProfile, TierPlan, TierPlanner};
use crate::input_panel::InputPanel;
use crate::sampler::{GenParams, Sampler};
use crate::speculative::{PromptLookupConfig, PromptLookupDrafter};
use crate::stream::OutputBuffer;
use crate::tokenizer::{ChatMessageInput, RuntimeTokenizer};
use nexus_ollama::{LayerDescriptor, LayerKind, NexusFile, NexusManifest, NexusTensorDtype};
use nexus_ternary_kernels::{
    f16_to_f32, geglu_elementwise, gqa_attention_step_paged_ext, gqa_attention_step_paged_heads,
    mamba2_step, matmul_packed_bytes, matvec_f16, matvec_f32, matvec_q4_0, matvec_q8_0,
    moe_topk_select, rmsnorm, rope_apply, ssm_step, swiglu_elementwise, AttentionOptions,
    Mamba2Weights, RopeSpec, SsmLayerState, SsmWeights, TernaryValue,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::time::Instant;

// PRC-21b: the Gemma 3n text graph (AltUp, Laurel, Gaussian top-k) lives in its own file as a child module, so it can
// use the engine's private helpers without widening their visibility.
#[path = "gemma3n.rs"]
mod gemma3n;

/// Maximum UTF-8 prompt size accepted by `NexusEngine::generate` (`128 KiB`, `CWE-400`).
pub const MAX_PROMPT_BYTES: usize = 128 * 1024;

/// One token of a batched forward pass: which sequence state it extends, the token, its position, and whether the
/// caller needs its logits (prefill needs only the last token's).
/// NNS-5: how the predicted-neuron FFN ranks its neurons (`pred`, `lpred`, `tpred`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PredKind {
    /// Exact `gate_proj` activation (CATS style).
    Gate,
    /// Training-free low-rank copy of `gate_proj` / `up_proj`.
    LowRank,
    /// Predictor trained in this process (Deja Vu style).
    Trained,
}

#[derive(Debug, Clone, Copy)]
pub struct BatchToken {
    pub state: usize,
    pub token: u32,
    pub pos: usize,
    pub want_logits: bool,
}

/// Most embedding vectors one `forward_embeddings_block` call accepts (`CWE-400`); a Gemma 3 image is 256.
pub const MAX_EMBED_BLOCK: usize = 4096;

/// Most pictures one chat request may carry (`CWE-400`; each costs a full vision-encoder pass).
pub const MAX_CHAT_IMAGES: usize = 8;

/// Most audio clips one chat request may carry (`CWE-400`; each costs up to four encoder windows, NRT-8).
pub const MAX_CHAT_AUDIO: usize = 4;

/// LAT-19: most prompt tokens per pass, `NEXUS_PREFILL_SUBCHUNK` (8 to 512; at most 128 for a model without experts that
/// fits in memory). `None` = not set, then [`crate::prompt_blocks::PassRule`] chooses. The size of the passes never
/// changes results (batched forward is bit-identical to token-by-token).
fn prefill_subchunk() -> Option<usize> {
    std::env::var("NEXUS_PREFILL_SUBCHUNK")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
}

/// NRT-4: most threads [`NexusEngine::prefetch_tensors`] uses to page weights in (reads in flight, `CWE-400`).
const PREFETCH_THREADS: usize = 32;
/// SWP-W5: most items of one batch whose experts are guessed ahead (bounds the extra router work, CWE-400).
const MAX_GUESSING_ITEMS: usize = 16;
/// NRT-4: size of one prefetch work item.
const PREFETCH_PIECE_BYTES: usize = 1 << 20;

/// NRT-4 layer profiling (`NEXUS_LAYER_PROFILE=1`): wall time spent in attention, whole MoE blocks, the routed experts
/// inside them, and dense FFNs, summed over the process, plus how many expert matvec passes ran.
/// Off by default (one relaxed atomic load per block when off). Diagnostics only: holds no data, only counters.
pub mod layer_profile {
    use std::sync::atomic::{AtomicU64, Ordering};
    pub(crate) static ATTN_NS: AtomicU64 = AtomicU64::new(0);
    pub(crate) static EXPERT_NS: AtomicU64 = AtomicU64::new(0);
    pub(crate) static MOE_NS: AtomicU64 = AtomicU64::new(0);
    pub(crate) static DENSE_NS: AtomicU64 = AtomicU64::new(0);
    pub(crate) static EXPERT_PASSES: AtomicU64 = AtomicU64::new(0);
    /// LAT: time inside the attention score/softmax/value kernel alone (part of `ATTN_NS`).
    pub(crate) static ATTN_KERNEL_NS: AtomicU64 = AtomicU64::new(0);

    /// Whether profiling is on (read once).
    pub fn enabled() -> bool {
        static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ON.get_or_init(|| {
            matches!(
                std::env::var("NEXUS_LAYER_PROFILE").as_deref(),
                Ok("1") | Ok("on")
            )
        })
    }

    /// Starts a timer when profiling is on.
    pub(crate) fn start() -> Option<std::time::Instant> {
        enabled().then(std::time::Instant::now)
    }

    /// Adds the time since `t0` to `counter`.
    pub(crate) fn add(counter: &AtomicU64, t0: Option<std::time::Instant>) {
        if let Some(t) = t0 {
            counter.fetch_add(t.elapsed().as_nanos() as u64, Ordering::Relaxed);
        }
    }

    /// One line with the totals in seconds, or `None` when profiling is off.
    pub fn report() -> Option<String> {
        enabled().then(|| {
            let s = |c: &AtomicU64| c.load(Ordering::Relaxed) as f64 / 1e9;
            format!(
                "layer_profile attention_s={:.2} attention_kernel_s={:.2} moe_block_s={:.2} routed_experts_s={:.2} dense_ffn_s={:.2} expert_passes={}",
                s(&ATTN_NS),
                s(&ATTN_KERNEL_NS),
                s(&MOE_NS),
                s(&EXPERT_NS),
                s(&DENSE_NS),
                EXPERT_PASSES.load(Ordering::Relaxed)
            )
        })
    }
}

/// LAT-1: attention work (attended tokens x query width) below which one step stays on the calling thread.
/// LAT-22: lowered from 1<<18 to 1<<14 (about 18 tokens of context for a 14-head, 64-wide model) once the spinning
/// pool made a dispatch cost microseconds; measured faster long-context decode and prefill, same tokens.
const ATTN_PARALLEL_MIN_WORK: usize = 1 << 14;

/// LAT-22: `NEXUS_ATTN_PARALLEL_MIN_WORK` overrides [`ATTN_PARALLEL_MIN_WORK`] (4096..=1<<24). Read once.
///
/// Security: bounded (`CWE-400`); only decides whether the bit-identical head split runs.
fn attn_parallel_min_work() -> usize {
    static N: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *N.get_or_init(|| {
        std::env::var("NEXUS_ATTN_PARALLEL_MIN_WORK")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            // SECURITY: clamp to a sane range (CWE-400, CWE-20).
            .map_or(ATTN_PARALLEL_MIN_WORK, |n| n.clamp(4096, 1 << 24))
    })
}

/// LAT-1: `NEXUS_PARALLEL_ATTENTION=0` keeps attention on one thread (A/B measurements); on by default because the
/// split is bit-identical. Read once per process.
/// LAT-11: `NEXUS_PREFILL_ATTN_ITEMS=0` keeps prefill attention item by item (A/B switch). On by default after a
/// measured win (attention kernel time -25 % on a 1,578-token SmolLM2 prefill, bit-identical); read once.
pub fn prefill_attn_items_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| {
        !matches!(
            std::env::var("NEXUS_PREFILL_ATTN_ITEMS").as_deref(),
            Ok("0") | Ok("off")
        )
    })
}

/// LAT-11: smallest estimated attention work (`n * n * q_dim / 2` for a block of `n` prompt items) that takes the
/// all-items path. `NEXUS_PREFILL_ATTN_ITEMS_MIN_WORK` overrides it (0..=1<<26; tests use 0 so tiny fixtures take
/// the path). Defaults to the LAT-22 attention threshold. Read once.
///
/// Security: bounded (`CWE-400`); it only chooses between two bit-identical paths.
fn prefill_attn_items_min_work() -> usize {
    static N: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *N.get_or_init(|| {
        std::env::var("NEXUS_PREFILL_ATTN_ITEMS_MIN_WORK")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            // SECURITY: clamp to a sane range (CWE-400, CWE-20).
            .map_or_else(attn_parallel_min_work, |n| n.min(1 << 26))
    })
}

/// LAT-11: how many prefill layer passes took the all-items attention path in this process (tests check that
/// the path under test really ran).
static PREFILL_ATTN_ITEMS_RUNS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// LAT-11: number of layer passes that used the all-items prefill attention path so far (for tests and labs).
#[doc(hidden)]
pub fn prefill_attn_items_runs() -> u64 {
    PREFILL_ATTN_ITEMS_RUNS.load(std::sync::atomic::Ordering::Relaxed)
}

/// LAT-9: `NEXUS_MLA_POOL=0` runs DeepSeek MLA attention heads on scoped OS threads as before (A/B switch);
/// by default they run on the persistent matvec pool. Read once.
pub fn mla_pool_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| {
        !matches!(
            std::env::var("NEXUS_MLA_POOL").as_deref(),
            Ok("0") | Ok("off")
        )
    })
}

/// Shared-prefix attention tiles (arena NX-15): `NEXUS_ATTN_SHARED_TILES=0` keeps the per-item attention loop
/// (A/B switch). Bit-identical either way. Read once per process.
/// Shared-prefix tile shards that had shared pages to tile (tests check the path really ran).
static SHARED_TILE_RUNS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Number of attention shards so far that read shared pages through tiles (tests and labs).
#[doc(hidden)]
pub fn shared_tile_runs() -> u64 {
    SHARED_TILE_RUNS.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn shared_tiles_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| {
        !matches!(
            std::env::var("NEXUS_ATTN_SHARED_TILES").as_deref(),
            Ok("0") | Ok("off")
        )
    })
}

pub fn parallel_attention_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| {
        !matches!(
            std::env::var("NEXUS_PARALLEL_ATTENTION").as_deref(),
            Ok("0") | Ok("off")
        )
    })
}

/// LAT-8: `NEXUS_GROUP_PROJECTIONS=1` runs q/k/v and gate/up as one pool dispatch each. Off by default: on the
/// 4-vCPU cloud box it measured no gain (same tokens); it stays opt-in until a many-core run shows one. Read once.
pub fn group_projections_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| {
        matches!(
            std::env::var("NEXUS_GROUP_PROJECTIONS").as_deref(),
            Ok("1") | Ok("on")
        )
    })
}

/// `NEXUS_BATCHED_FORWARD=0` forces the one-token-at-a-time path (A/B measurements, bisecting); on by default.
pub fn batched_forward_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| {
        !matches!(
            std::env::var("NEXUS_BATCHED_FORWARD").as_deref(),
            Ok("0") | Ok("off") | Ok("false")
        )
    })
}

/// BML-3: longest chain [`NexusEngine::forward_chain`] treats as a short verify window (the multi-input kernels
/// serve up to 8 items per weight read).
pub const BML3_SHORT_CHAIN_MAX: usize = 8;

/// BML-3: `NEXUS_BATCHED_VERIFY=1` lets short chains of models larger than RAM/2 use the batched pass, so a
/// speculative verify reads each distinct routed expert once instead of once per token. Off by default until the
/// PC pass measures it on a model larger than RAM (only the read order changes; outputs are identical).
///
/// # Security
/// A fixed switch value (exactly `1`), read once (CWE-20).
pub fn batched_verify_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var("NEXUS_BATCHED_VERIFY").is_ok_and(|v| v == "1"))
}

/// BML-3: whether [`NexusEngine::forward_chain`] runs a chain of `len` tokens through the batched pass.
///
/// * `forward_on` - `NEXUS_BATCHED_FORWARD` is not off.
/// * `supported` - the model's architecture has a batched pass.
/// * `shortest` - the shortest chain for which a pass pays off for this model on this machine
///   ([`crate::prompt_blocks::PassRule`]): 1 when the weights fit in half the RAM or `NEXUS_BATCHED_FORWARD=1` forces it.
/// * `verify_on` - `NEXUS_BATCHED_VERIFY=1`: chains of 2..=[`BML3_SHORT_CHAIN_MAX`] tokens also batch when they are
///   shorter than that, so a verify window reads each distinct expert once.
///
/// Pure function so the rule is unit-tested without a model larger than RAM. Outputs do not depend on the answer.
pub fn chain_takes_batched_pass(
    len: usize,
    forward_on: bool,
    supported: bool,
    shortest: usize,
    verify_on: bool,
) -> bool {
    let short_chain = verify_on && (2..=BML3_SHORT_CHAIN_MAX).contains(&len);
    forward_on && supported && (len >= shortest || short_chain)
}

/// One cached prompt prefix: whole pages of KV for `tokens`, shared (not copied) with sessions that reuse it.
struct PrefixEntry {
    tokens: Vec<u32>,
    kv: Vec<Option<KvLayerCache>>,
    used: u64,
    /// LC-40: upper bound of this entry's KV bytes (f32 keys and values of every cached token), for the byte cap.
    bytes: usize,
    /// NXDB-32: already on disk (or handed to the disk writer), so it is not written again.
    persisted: bool,
}

/// LC-40: whether the HTTP server turns the prefix cache on for the models it loads when `NEXUS_PREFIX_CACHE` is
/// not set (a chat re-sends its whole history every turn; with the cache, turn 2 onwards re-used about 0.9 s instead
/// of re-running a 10 s prefill on Qwen2.5 0.5B). Engines loaded directly (library use, tests) keep it off unless
/// asked. `main` turns this off for the `p2p-ai` profile, where requests from different people share one runtime:
/// a cache hit is visible in the time to first token, which would tell one user that another sent the same prompt
/// prefix (timing side channel, CWE-208).
static PREFIX_CACHE_SERVER_DEFAULT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(true);

/// Set once a request named a tenant or a workspace; this process then serves callers that must stay apart.
static SEVERAL_CALLERS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The HTTP server calls this for a request with `x-nexus-tenant` or `x-nexus-workspace`. From then on no cache that
/// is on by default keeps or reuses a prompt, until the process ends.
///
/// # Security
/// Cached prompts are matched by their tokens alone, so one caller could learn from the answer time what another
/// sent (CWE-524, CWE-208). The runtime cannot check who a caller is, so it closes the cache for everybody rather
/// than trusting a name a caller chose. An explicit `NEXUS_PREFIX_CACHE` keeps it on.
#[doc(hidden)]
pub fn keep_callers_apart() {
    SEVERAL_CALLERS.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// Sets whether the server turns the prefix cache on by default for models it loads after this call (an explicit
/// `NEXUS_PREFIX_CACHE` wins either way).
///
/// # Security
/// Call with `false` before serving whenever the runtime serves more than one person (CWE-208).
pub fn set_prefix_cache_default(on: bool) {
    PREFIX_CACHE_SERVER_DEFAULT.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// Entries of the server's default prefix cache (LC-40).
#[doc(hidden)]
pub const PREFIX_CACHE_DEFAULT_ENTRIES: usize = 8;

/// LC-40: true when the server should turn the prefix cache on for a model it just loaded: no explicit
/// `NEXUS_PREFIX_CACHE`, the server default is on (not the `p2p-ai` profile), and continuous batching is off (the
/// batching scheduler's KV budget does not count cached pages, so there it stays an explicit choice). Always false
/// in ephemeral mode, which keeps no prompt.
#[doc(hidden)]
pub fn server_prefix_cache_default(batching: bool) -> bool {
    !crate::fourth_mode_assurance::ephemeral_mode_enabled()
        && std::env::var_os("NEXUS_PREFIX_CACHE").is_none()
        && !batching
        && PREFIX_CACHE_SERVER_DEFAULT.load(std::sync::atomic::Ordering::Relaxed)
}
/// Cap on the prompt tokens that all cached prefixes hold together, from the text of `NEXUS_PREFIX_CACHE_TOKENS`:
/// 16,384 when it is not set or not a number, else kept between one page and 1,048,576 (CWE-400).
fn prefix_cache_tokens(value: Option<&str>) -> usize {
    value
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(16_384)
        .clamp(KV_PAGE_TOKENS, 1_048_576)
}

/// The token cap of this process. The server uses it for the cache that it turns on by itself, so the setting counts
/// there as well.
#[doc(hidden)]
pub fn prefix_cache_tokens_from_env() -> usize {
    prefix_cache_tokens(std::env::var("NEXUS_PREFIX_CACHE_TOKENS").ok().as_deref())
}

/// Default byte cap of all cached prefixes, in MiB (`NEXUS_PREFIX_CACHE_MIB`, 16..=65536).
const PREFIX_CACHE_DEFAULT_MIB: usize = 512;

/// BML-7: most bytes a server keeps for prompt beginnings by itself, however large the computer is.
const PREFIX_CACHE_SERVER_MAX_BYTES: u64 = 8 << 30;
/// BML-7: token cap of a server when `NEXUS_PREFIX_CACHE_TOKENS` is not set; the byte cap is the real limit there.
const PREFIX_CACHE_SERVER_TOKENS: usize = 131_072;
/// BML-7: free memory below which cached prefixes beyond the default 512 MiB are given up.
const PREFIX_CACHE_FREE_FLOOR: u64 = 2 << 30;

/// BML-7: the byte cap of a server's prefix cache when `NEXUS_PREFIX_CACHE_MIB` is not set.
///
/// Long agent sessions re-send a long history with every turn. 512 MiB holds only a few thousand tokens of a model of
/// 7 billion parameters or more, so such a history was read again every time. A model that leaves at least half of the
/// memory free gets one eighth of the memory (at least 512 MiB, at most 8 GiB). A larger model keeps 512 MiB, because
/// its weights need the rest as file cache. `total_ram` 0 (unknown) also keeps 512 MiB.
///
/// # Security
/// The cap bounds memory held by finished prompts (CWE-400, CWE-770); plain integer arithmetic on two sizes.
fn server_prefix_cache_bytes(total_ram: u64, weights: u64) -> usize {
    let least = (PREFIX_CACHE_DEFAULT_MIB as u64) << 20;
    if total_ram == 0 || weights > total_ram / 2 {
        return least as usize;
    }
    (total_ram / 8).clamp(least, PREFIX_CACHE_SERVER_MAX_BYTES) as usize
}

/// The log line for a prompt beginning that is too large to keep, or `None` when it fits both limits.
///
/// `tokens` and `bytes` are the beginning's length and the most its keys and values can need; `max_tokens` and
/// `max_bytes` are the limits of the cache (`max_bytes` 0 = no byte limit).
/// SECURITY: the line holds sizes only, never a token or a word of the prompt (CWE-532).
fn prefix_too_large_note(
    tokens: usize,
    bytes: usize,
    max_tokens: usize,
    max_bytes: usize,
) -> Option<String> {
    const MIB: usize = 1024 * 1024;
    let why = if tokens > max_tokens {
        format!("the limit is {max_tokens} tokens (NEXUS_PREFIX_CACHE_TOKENS)")
    } else if max_bytes > 0 && bytes > max_bytes {
        format!(
            "it can need {} MiB and the limit is {} MiB (NEXUS_PREFIX_CACHE_MIB)",
            bytes.div_ceil(MIB),
            max_bytes / MIB
        )
    } else {
        return None;
    };
    Some(format!(
        "[nexus-runtime] prefix cache: a prompt beginning of {tokens} tokens was not kept: {why}. \
         The next request with the same beginning reads it again. This is said once per loaded model."
    ))
}

/// Counters of the prefix cache (`/api/ps` -> `nexus_serving.prefix_cache`).
#[derive(Debug, Clone, Copy, Default, serde::Serialize)]
pub struct PrefixCacheStats {
    pub entries: usize,
    pub cached_tokens: usize,
    /// BML-7: the most the kept keys and values can need (counted as f32), and the two limits in force.
    pub cached_bytes: usize,
    pub limit_bytes: usize,
    pub limit_tokens: usize,
    pub hits: u64,
    pub misses: u64,
    pub reused_tokens: u64,
    /// AR-02 (arena ch.53 patch B): hits found by the late lookup, i.e. a cold session whose prefix another
    /// request finished caching after this session was created but before it ran its first prefill chunk.
    pub late_hits: u64,
    /// AR-20 instrumentation (arena ch.53 patch A): sessions that missed while another session with the same
    /// whole-page prefix was still filling it (cold same-key overlap), and the prefix tokens they had in common.
    pub cold_overlaps: u64,
    pub overlap_tokens: u64,
    /// Of those, sessions that still missed at their first prefill chunk (the late lookup could not help) and so
    /// computed a prefix another session was computing at the same time: the work a prefix flight could save.
    pub duplicate_fills: u64,
    pub duplicate_tokens: u64,
    /// Time from a cold session's creation to its prefix being published in the cache (time-to-ready).
    pub ready_count: u64,
    pub ready_ms_total: u64,
    pub ready_ms_max: u64,
    /// AR-20 prefix flights: sessions that waited for an earlier fill of the same prefix instead of duplicating it,
    /// and the scheduler ticks they spent waiting.
    pub flight_followers: u64,
    pub flight_wait_ticks: u64,
}

/// AR-20: one cold prefix fill in progress (a session that missed and is computing its prompt). Holds the session's
/// whole-page prompt prefix only in memory, to count overlaps; never logged or exported (CWE-532).
struct PrefixFlight {
    id: u64,
    tokens: Vec<u32>,
    started: std::time::Instant,
    /// Prompt length of the filling session and how many of its tokens it has processed (AR-20 wait rule).
    total: usize,
    done: usize,
}

/// AR-20: a follower waits only when the earlier fill shares at least this many tokens beyond what it has.
const PREFIX_FLIGHT_MIN_SHARED: usize = 64;
/// AR-20: a follower waits at most this many scheduler ticks (bounded wait, no deadlock: CWE-833/CWE-400).
pub const PREFIX_FLIGHT_MAX_WAIT_TICKS: u32 = 4096;

/// Whether AR-20 prefix flights are on (default on; `NEXUS_PREFIX_FLIGHTS=0` turns them off). They only act when
/// the prefix cache is on, and a follower only ever attaches pages through the existing late lookup.
pub fn prefix_flights_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var("NEXUS_PREFIX_FLIGHTS").map_or(true, |v| v.trim() != "0"))
}

/// Bound on tracked cold fills (CWE-400); the oldest is dropped first. A flight older than this is ignored too, so
/// a cancelled session that never publishes cannot be counted for ever.
const MAX_PREFIX_FLIGHTS: usize = 64;
const PREFIX_FLIGHT_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(600);

/// AR-20: a session's handle on its cold fill. Dropping it (the session ended or was dropped before its prompt
/// finished) removes the fill, so no one waits for work that will never be published.
pub(crate) struct FlightGuard<'e> {
    id: u64,
    engine: &'e NexusEngine,
}

impl Drop for FlightGuard<'_> {
    fn drop(&mut self) {
        self.engine
            .prefix_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .abandon_flight(self.id);
    }
}

/// AR-20: the flight slot of a session. A cloned (forked) session does not own its parent's fill, so a clone holds
/// no flight: only the original publishes, finishes or abandons it.
pub(crate) struct FlightSlot<'e>(Option<FlightGuard<'e>>);

impl Clone for FlightSlot<'_> {
    fn clone(&self) -> Self {
        Self(None)
    }
}

/// Whole-page common prefix length of two token lists, at most `limit` tokens.
fn common_whole_pages(a: &[u32], b: &[u32], limit: usize) -> usize {
    let common = a
        .iter()
        .zip(b)
        .take(limit)
        .take_while(|(x, y)| x == y)
        .count();
    common / KV_PAGE_TOKENS * KV_PAGE_TOKENS
}

/// Cache of prompt-prefix KV pages (prefix sharing). Off unless `NEXUS_PREFIX_CACHE=<entries>` (1..=64) or
/// `enable_prefix_cache` is used; since LC-40 (2026-12-07) the HTTP server turns it on (8 entries) for the models
/// it serves unless the `p2p-ai` profile or batching is on ([`server_prefix_cache_default`]). Its bytes are capped
/// by `NEXUS_PREFIX_CACHE_MIB` (default 512). Only whole pages of an attention-only model are shared; the last prompt token is
/// always recomputed so a session has logits to start from.
#[derive(Default)]
pub(crate) struct PrefixCache {
    max_entries: usize,
    max_tokens: usize,
    /// LC-40: cap on the summed `PrefixEntry::bytes` (0 = no byte cap, only the token cap).
    max_bytes: usize,
    entries: Vec<PrefixEntry>,
    tick: u64,
    hits: u64,
    misses: u64,
    reused_tokens: u64,
    late_hits: u64,
    flights: Vec<PrefixFlight>,
    next_flight: u64,
    cold_overlaps: u64,
    overlap_tokens: u64,
    duplicate_fills: u64,
    duplicate_tokens: u64,
    ready_count: u64,
    ready_ms_total: u64,
    ready_ms_max: u64,
    flight_followers: u64,
    flight_wait_ticks: u64,
    /// MPX-10: finished sessions kept for a short time under a random id (cleared with the prefix cache, since
    /// both hold KV computed with the current weights).
    pub(crate) linger: crate::linger::LingerStore,
    /// SWP-R5: whole session states after a prompt prefix, for prompts that grow from call to call.
    snapshots: StateSnapshots,
    /// NXDB-32: persistent prefix folder for this model (opt-in, `NEXUS_PREFIX_DISK_DIR`). Dropped by `clear`, so an
    /// engine whose weights, adapter or gate changed never reads or writes disk prefixes again.
    disk: Option<std::sync::Arc<crate::prefix_disk::PrefixDisk>>,
    /// Whether the log already says that a beginning was too large to keep (once per loaded model, so a busy server
    /// does not fill its log).
    too_large_said: bool,
    /// The person set `NEXUS_PREFIX_CACHE`, so their choice stands when callers name tenants.
    chosen: bool,
    /// BML-7: reads the free memory of the computer. Only tests replace it.
    free_memory: Option<fn() -> u64>,
}

/// NXDB-32: hands a RAM prefix entry's (shared, immutable) pages to a background thread that writes them to disk.
/// The rows are exported on that thread, so the prefix-cache lock is held only for the `Arc` clones.
fn persist_prefix(
    disk: std::sync::Arc<crate::prefix_disk::PrefixDisk>,
    tokens: Vec<u32>,
    kv: Vec<Option<KvLayerCache>>,
) {
    let spawned = std::thread::Builder::new()
        .name("nexus-prefix-disk".into())
        .spawn(move || {
            let n = tokens.len();
            let mut layers = Vec::with_capacity(kv.len());
            for c in &kv {
                match c {
                    None => layers.push(None),
                    Some(c) => match c.export_prefix(n) {
                        Some(l) => layers.push(Some(l)),
                        // A layer that cannot come back exactly (freed pages, a widened k8v5 page): no file.
                        None => return,
                    },
                }
            }
            disk.write(&tokens, layers);
        });
    // A thread that cannot start only means this prefix is not persisted (fail-safe; the RAM cache is unaffected).
    drop(spawned);
}

/// SWP-R5: most states [`StateSnapshots`] keeps (one per growing prompt that is in use at a time).
const MAX_STATE_SNAPSHOTS: usize = 4;
/// SWP-R5: most bytes of recurrent state and KV the kept states may hold together.
const MAX_SNAPSHOT_BYTES: usize = 1024 * 1024 * 1024;

/// SWP-R5: complete inference states (KV pages and recurrent states) right after a known list of tokens. A recurrent
/// state cannot be cut back to a shared prefix, so [`PrefixCache`]'s pages never serve Mamba or hybrid models; a state
/// saved exactly at the point where the next prompt continues does.
///
/// # Security
/// A state is only handed out for a prompt that starts with exactly its tokens (compared in full, CWE-345), never
/// leaves the process, and count and bytes are capped, oldest first (CWE-400). Cleared with the prefix cache when
/// weights, adapter or KV format change.
#[derive(Default)]
struct StateSnapshots {
    entries: Vec<(Vec<u32>, InferenceState)>,
}

impl StateSnapshots {
    fn bytes(state: &InferenceState) -> usize {
        let kv: usize = state
            .kv_caches
            .iter()
            .flatten()
            .map(KvLayerCache::stored_bytes)
            .sum();
        let ssm: usize = state
            .ssm_states
            .iter()
            .flatten()
            .map(|s| (s.conv_state.len() + s.ssm_state.len()) * std::mem::size_of::<f32>())
            .sum();
        kv + ssm
    }

    /// The state after the longest saved prefix of `prompt` (at least one token is always left to run, for logits).
    fn lookup(&mut self, prompt: &[u32]) -> Option<(usize, InferenceState)> {
        let (i, _) = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, (t, _))| t.len() < prompt.len() && prompt.starts_with(t))
            .max_by_key(|(_, (t, _))| t.len())?;
        // Most recently used last.
        let e = self.entries.remove(i);
        let found = (e.0.len(), e.1.clone());
        self.entries.push(e);
        Some(found)
    }

    /// Saves `state` for `tokens`. A state whose tokens are a prefix of the new one is replaced: the growing prompt
    /// has moved past it.
    fn insert(&mut self, tokens: &[u32], state: &InferenceState) {
        let size = Self::bytes(state);
        if tokens.is_empty() || size > MAX_SNAPSHOT_BYTES {
            return;
        }
        self.entries.retain(|(t, _)| !tokens.starts_with(t));
        self.entries.push((tokens.to_vec(), state.clone()));
        let mut total: usize = self.entries.iter().map(|(_, s)| Self::bytes(s)).sum();
        while self.entries.len() > MAX_STATE_SNAPSHOTS || total > MAX_SNAPSHOT_BYTES {
            total -= Self::bytes(&self.entries.remove(0).1);
        }
    }
}

impl PrefixCache {
    /// Drops every cached prefix and lingering session (their KV was computed with weights that are about to change).
    fn clear(&mut self) {
        self.entries.clear();
        self.linger.clear();
        self.snapshots.entries.clear();
        self.flights.clear();
        // NXDB-32: KV on disk was computed with the weights that are about to change; stop using it for this engine.
        self.disk = None;
    }

    fn from_env() -> Self {
        let num = |k: &str| {
            std::env::var(k)
                .ok()
                .and_then(|v| v.trim().parse::<usize>().ok())
        };
        // SECURITY: ephemeral mode keeps no prompt in memory, whatever the environment asks for (CWE-524, NIST SC-4).
        let entries = if crate::fourth_mode_assurance::ephemeral_mode_enabled() {
            0
        } else {
            num("NEXUS_PREFIX_CACHE").unwrap_or(0).min(64)
        };
        // SECURITY: the byte cap bounds memory held by finished prompts on any model size (CWE-400, CWE-770).
        let mib = num("NEXUS_PREFIX_CACHE_MIB")
            .unwrap_or(PREFIX_CACHE_DEFAULT_MIB)
            .clamp(16, 65_536);
        Self {
            max_entries: entries,
            max_tokens: prefix_cache_tokens_from_env(),
            max_bytes: mib * 1024 * 1024,
            chosen: std::env::var_os("NEXUS_PREFIX_CACHE").is_some(),
            ..Self::default()
        }
    }

    /// Whether a prompt beginning of `tokens` tokens that can need `bytes` bytes fits the limits. The first one that
    /// does not is named in the log, so nobody waits for a reuse that cannot come.
    fn fits_limits(&mut self, tokens: usize, bytes: usize) -> bool {
        match prefix_too_large_note(tokens, bytes, self.max_tokens, self.max_bytes) {
            None => true,
            Some(note) => {
                if !self.too_large_said {
                    self.too_large_said = true;
                    eprintln!("{note}");
                }
                false
            }
        }
    }

    fn lookup(&mut self, prompt: &[u32]) -> Option<(Vec<Option<KvLayerCache>>, usize)> {
        self.lookup_aligned(prompt, KV_PAGE_TOKENS)
    }

    /// [`Self::lookup`] with the reused length rounded down to a multiple of `align` (pages for text prompts; BSL-17
    /// media keys use 1: a partial last page is safe because pages are copy-on-write, as in speculative rollback).
    fn lookup_aligned(
        &mut self,
        prompt: &[u32],
        align: usize,
    ) -> Option<(Vec<Option<KvLayerCache>>, usize)> {
        let align = align.max(1);
        if self.close_if_needed() || self.max_entries == 0 {
            return None;
        }
        let usable = prompt.len().saturating_sub(1);
        let mut best: Option<(usize, usize)> = None; // (entry, whole-page tokens)
        for (i, e) in self.entries.iter().enumerate() {
            let common = e
                .tokens
                .iter()
                .zip(prompt)
                .take(usable)
                .take_while(|(a, b)| a == b)
                .count();
            let k = common / align * align;
            if k > 0 && best.is_none_or(|(_, bk)| k > bk) {
                best = Some((i, k));
            }
        }
        match best {
            Some((i, k)) => {
                self.tick += 1;
                self.entries[i].used = self.tick;
                self.hits += 1;
                self.reused_tokens += k as u64;
                // NXDB-32: a prefix served from RAM has proven it repeats: write it to disk once (admission rule).
                if let Some(d) = &self.disk {
                    let e = &mut self.entries[i];
                    if !e.persisted && e.tokens.len() >= d.cfg().min_tokens {
                        e.persisted = true;
                        persist_prefix(std::sync::Arc::clone(d), e.tokens.clone(), e.kv.clone());
                    }
                }
                let mut kv = self.entries[i].kv.clone();
                for c in kv.iter_mut().flatten() {
                    c.truncate(k);
                }
                Some((kv, k))
            }
            None => {
                self.misses += 1;
                None
            }
        }
    }

    fn insert(&mut self, prompt: &[u32], state: &InferenceState) {
        // BSL-17: media-keyed prompts keep every row (a picture often ends mid-page); text keeps whole pages.
        let align = if crate::prefix_media::has_media(prompt) {
            1
        } else {
            KV_PAGE_TOKENS
        };
        self.insert_aligned(prompt, state, align);
    }

    fn insert_aligned(&mut self, prompt: &[u32], state: &InferenceState, align: usize) {
        let align = align.max(1);
        // SECURITY: a closed cache takes nothing, so nothing reaches the disk folder either (CWE-524).
        if self.close_if_needed() || self.max_entries == 0 {
            return;
        }
        let n = prompt.len() / align * align;
        if n == 0 {
            return;
        }
        // AR-07: a cache with freed pages cannot be rewound to an arbitrary prefix; do not share it.
        if state
            .kv_caches
            .iter()
            .flatten()
            .any(|c| c.reclaimed_tokens() > 0)
        {
            return;
        }
        // f32 keys and values of every attention layer: an upper bound (compressed pages are smaller).
        let per_token: usize = state
            .kv_caches
            .iter()
            .flatten()
            .map(KvLayerCache::max_token_bytes)
            .sum();
        let bytes = per_token.saturating_mul(n);
        if !self.fits_limits(n, bytes) {
            return;
        }
        let tokens = &prompt[..n];
        self.tick += 1;
        if let Some(e) = self
            .entries
            .iter_mut()
            .find(|e| e.tokens.starts_with(tokens))
        {
            e.used = self.tick; // already covered by a longer or equal entry
            return;
        }
        // The new entry supersedes entries that are strict prefixes of it (their pages are shared anyway).
        self.entries.retain(|e| !tokens.starts_with(&e.tokens));
        let mut kv = state.kv_caches.clone();
        for c in kv.iter_mut().flatten() {
            c.truncate(n);
        }
        // NXDB-32: `NEXUS_PREFIX_DISK_ADMIT=always` writes at the first insert instead of the first reuse.
        // BSL-17: entries keyed by pictures stay in RAM (marked persisted so neither path ever writes them).
        let persisted = match &self.disk {
            _ if crate::prefix_media::has_media(tokens) => true,
            Some(d) if d.cfg().admit_always && n >= d.cfg().min_tokens => {
                persist_prefix(std::sync::Arc::clone(d), tokens.to_vec(), kv.clone());
                true
            }
            _ => false,
        };
        self.entries.push(PrefixEntry {
            tokens: tokens.to_vec(),
            kv,
            used: self.tick,
            bytes,
            persisted,
        });
        self.evict();
    }

    /// BSL-17: a media lookup reused `used` of the `matched` tokens it was counted for (the rest ended inside a
    /// picture); keeps the hit / reuse counters honest.
    fn media_adjust(&mut self, matched: usize, used: usize) {
        self.reused_tokens = self
            .reused_tokens
            .saturating_sub(matched.saturating_sub(used) as u64);
        if used == 0 {
            self.hits = self.hits.saturating_sub(1);
            self.misses += 1;
        }
    }

    /// NXDB-32: adds a prefix read from disk (already checked) as a RAM entry, so later sessions hit RAM.
    fn adopt(&mut self, tokens: Vec<u32>, kv: Vec<Option<KvLayerCache>>) {
        if self.max_entries == 0 || tokens.len() > self.max_tokens {
            return;
        }
        let per_token: usize = kv.iter().flatten().map(KvLayerCache::max_token_bytes).sum();
        let bytes = per_token.saturating_mul(tokens.len());
        if self.max_bytes > 0 && bytes > self.max_bytes {
            return;
        }
        if self.entries.iter().any(|e| e.tokens.starts_with(&tokens)) {
            return;
        }
        self.entries.retain(|e| !tokens.starts_with(&e.tokens));
        self.tick += 1;
        self.entries.push(PrefixEntry {
            tokens,
            kv,
            used: self.tick,
            bytes,
            persisted: true,
        });
        self.evict();
    }

    /// True when callers must be kept apart and the cache is only on by default ([`keep_callers_apart`]).
    fn closed(&self) -> bool {
        !self.chosen && SEVERAL_CALLERS.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Drops everything kept when the cache is closed, and says whether it is.
    fn close_if_needed(&mut self) -> bool {
        let closed = self.closed();
        if closed {
            self.entries.clear();
        }
        closed
    }

    /// The byte cap that counts now. BML-7: a cap above the default 512 MiB holds only while the computer has at
    /// least 2 GiB of free memory; below that the cache goes back to 512 MiB at its next change.
    ///
    /// SECURITY: a larger cache never takes the last free memory from other programs (CWE-400).
    fn byte_cap_now(&self) -> usize {
        let least = PREFIX_CACHE_DEFAULT_MIB << 20;
        if self.max_bytes <= least || self.entries.iter().map(|e| e.bytes).sum::<usize>() <= least {
            return self.max_bytes;
        }
        let free = match self.free_memory {
            Some(read) => read(),
            None => crate::hardware::probe_system_ram().1,
        };
        if free < PREFIX_CACHE_FREE_FLOOR {
            least
        } else {
            self.max_bytes
        }
    }

    /// Bounded by entry count, total cached tokens and total bytes (CWE-400): evict least recently used.
    fn evict(&mut self) {
        // SECURITY: also what was read from disk just now goes once callers must be kept apart (CWE-524).
        self.close_if_needed();
        let max_bytes = self.byte_cap_now();
        while self.entries.len() > self.max_entries
            || self.entries.iter().map(|e| e.tokens.len()).sum::<usize>() > self.max_tokens
            || (max_bytes > 0 && self.entries.iter().map(|e| e.bytes).sum::<usize>() > max_bytes)
        {
            let Some(old) = self
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| e.used)
                .map(|(i, _)| i)
            else {
                break;
            };
            self.entries.remove(old);
        }
    }

    fn stats(&self) -> PrefixCacheStats {
        PrefixCacheStats {
            entries: self.entries.len(),
            cached_tokens: self.entries.iter().map(|e| e.tokens.len()).sum(),
            cached_bytes: self.entries.iter().map(|e| e.bytes).sum(),
            limit_bytes: self.max_bytes,
            limit_tokens: self.max_tokens,
            hits: self.hits,
            misses: self.misses,
            reused_tokens: self.reused_tokens,
            late_hits: self.late_hits,
            cold_overlaps: self.cold_overlaps,
            overlap_tokens: self.overlap_tokens,
            duplicate_fills: self.duplicate_fills,
            duplicate_tokens: self.duplicate_tokens,
            ready_count: self.ready_count,
            ready_ms_total: self.ready_ms_total,
            ready_ms_max: self.ready_ms_max,
            flight_followers: self.flight_followers,
            flight_wait_ticks: self.flight_wait_ticks,
        }
    }

    /// Longest whole-page prefix (beyond `have` tokens already attached) that `prompt` shares with a cold fill that
    /// started before flight `own` (any fill when `own` is `None`) and is still in progress. Flights older than [`PREFIX_FLIGHT_MAX_AGE`] are dropped first.
    fn inflight_overlap(&mut self, prompt: &[u32], own: Option<u64>, have: usize) -> usize {
        self.flights
            .retain(|f| f.started.elapsed() < PREFIX_FLIGHT_MAX_AGE);
        let usable = prompt.len().saturating_sub(1);
        self.flights
            .iter()
            // Only fills that started earlier count: the earliest one is the producer, later ones duplicate it.
            .filter(|f| own.is_none_or(|o| f.id < o))
            .map(|f| common_whole_pages(&f.tokens, prompt, usable))
            .max()
            .unwrap_or(0)
            .saturating_sub(have)
    }

    /// AR-20 instrumentation: records a session that starts a cold fill (it attached `have` cached tokens, fewer
    /// than its whole-page prompt). Counts a cold same-key overlap when another fill in progress shares more of the
    /// prompt. Returns the flight id the session passes to [`Self::finish_flight`]; `None` when the cache is off or
    /// nothing is left to fill. Counters only; no prompt content leaves the engine.
    fn start_flight(&mut self, prompt: &[u32], have: usize) -> Option<u64> {
        if self.max_entries == 0 {
            return None;
        }
        let pages = prompt.len().saturating_sub(1) / KV_PAGE_TOKENS * KV_PAGE_TOKENS;
        if pages <= have {
            return None;
        }
        let extra = self.inflight_overlap(prompt, None, have);
        if extra > 0 {
            self.cold_overlaps += 1;
            self.overlap_tokens += extra as u64;
        }
        self.next_flight += 1;
        let id = self.next_flight;
        if self.flights.len() >= MAX_PREFIX_FLIGHTS {
            self.flights.remove(0);
        }
        self.flights.push(PrefixFlight {
            id,
            tokens: prompt[..pages].to_vec(),
            started: std::time::Instant::now(),
            total: prompt.len(),
            done: have,
        });
        Some(id)
    }

    /// AR-20: a session about to run its first prefill chunk with `have` cached tokens; counts the tokens it will
    /// compute although another fill in progress is computing them too.
    fn note_first_chunk(&mut self, prompt: &[u32], id: Option<u64>, have: usize) {
        let Some(id) = id else { return };
        let extra = self.inflight_overlap(prompt, Some(id), have);
        if extra > 0 {
            self.duplicate_fills += 1;
            self.duplicate_tokens += extra as u64;
        }
    }

    /// AR-20: records how many prompt tokens the filling session `id` has processed.
    fn flight_progress(&mut self, id: u64, done: usize) {
        if let Some(f) = self.flights.iter_mut().find(|f| f.id == id) {
            f.done = done;
        }
    }

    /// AR-20 wait rule: should session `own` (with `have` tokens attached) wait for an earlier fill instead of
    /// computing its prefix now? Yes when an earlier fill still in progress shares at least
    /// [`PREFIX_FLIGHT_MIN_SHARED`] more tokens and has at most twice that many tokens left to compute (waiting
    /// then costs no more than duplicating the shared part on a host that runs the fills one after another).
    fn should_wait(&mut self, prompt: &[u32], own: u64, have: usize) -> bool {
        self.flights
            .retain(|f| f.started.elapsed() < PREFIX_FLIGHT_MAX_AGE);
        let usable = prompt.len().saturating_sub(1);
        self.flights.iter().filter(|f| f.id < own).any(|f| {
            let extra = common_whole_pages(&f.tokens, prompt, usable).saturating_sub(have);
            extra >= PREFIX_FLIGHT_MIN_SHARED && f.total.saturating_sub(f.done) <= 2 * extra
        })
    }

    /// AR-20: counts one waiting tick (and one follower on its first wait).
    fn note_wait(&mut self, first: bool) {
        self.flight_wait_ticks += 1;
        if first {
            self.flight_followers += 1;
        }
    }

    /// AR-20: a session dropped before finishing its prompt stops being a fill others can wait for.
    fn abandon_flight(&mut self, id: u64) {
        self.flights.retain(|f| f.id != id);
    }

    /// AR-20: the session's prompt is fully processed (its prefix is published if eligible): records time-to-ready
    /// and stops tracking the flight.
    fn finish_flight(&mut self, id: Option<u64>) {
        let Some(id) = id else { return };
        if let Some(i) = self.flights.iter().position(|f| f.id == id) {
            let f = self.flights.remove(i);
            let ms = f.started.elapsed().as_millis() as u64;
            self.ready_count += 1;
            self.ready_ms_total += ms;
            self.ready_ms_max = self.ready_ms_max.max(ms);
        }
    }

    /// AR-02 late lookup: like [`Self::lookup`] but a miss is not counted again (the session's first lookup at
    /// creation already counted it); a hit is counted in `hits`, `reused_tokens` and `late_hits`.
    fn late_lookup(&mut self, prompt: &[u32]) -> Option<(Vec<Option<KvLayerCache>>, usize)> {
        let misses = self.misses;
        let r = self.lookup(prompt);
        self.misses = misses;
        if r.is_some() {
            self.late_hits += 1;
        }
        r
    }
}

/// Tokens per KV page. A page is the unit of allocation, truncation and (in the batching scheduler) accounting.
pub const KV_PAGE_TOKENS: usize = 16;

/// Per-layer paged Key/Value cache allocated exclusively for Attention layers (PagedAttention layout).
///
/// Keys and values live in fixed pages of [`KV_PAGE_TOKENS`] tokens instead of one ever-growing buffer, so a
/// sequence never reallocates-and-copies its history, a rejected speculative draft is rolled back by
/// [`KvLayerCache::truncate`] without recomputing, and memory is claimed page by page.
#[derive(Debug, Clone)]
pub struct KvLayerCache {
    k_pages: Vec<std::sync::Arc<crate::kv_store::KvPageBuf>>,
    v_pages: Vec<std::sync::Arc<crate::kv_store::KvPageBuf>>,
    /// Current cached token count.
    pub seq_len: usize,
    /// Stride per token (`num_kv_heads * head_dim`).
    pub kv_stride: usize,
    /// Page format (opt-in compression, see [`crate::kv_store`]); `F32` is the exact default.
    store: crate::kv_store::KvStore,
    /// Values per int8 scale (the head size); equals `kv_stride` for the f32/f16 formats.
    group: usize,
    /// int8c: mean key of page 0, subtracted before quantizing pages 1.. and added back on read.
    centre: Option<std::sync::Arc<Vec<f32>>>,
    /// AR-07: pages dropped from the front of a sliding-window layer (`NEXUS_KV_SWA_RECLAIM=1`). Token `t` lives in
    /// page `t / KV_PAGE_TOKENS - base`; tokens below `base * KV_PAGE_TOKENS` are gone.
    base: usize,
    /// AR-07: the layer's attention window when reclaiming is on for it, else `None` (never reclaims).
    reclaim_window: Option<usize>,
    /// BML-6: a multi-head latent attention (MLA) cache. One row per token (`[latent ; shared rotary key]`) serves as
    /// both key and value, so it is stored once, in `k_pages`; `v_pages` stays empty.
    latent: bool,
    /// SWP-R6: key bounds of the first full pages, built on demand when page selection is on (empty otherwise).
    key_bounds: Vec<std::sync::Arc<Vec<f32>>>,
}

/// SWP-R6 / RCR-9: attention of one query over the pages [`crate::kv_page_select`] picks per head, with only the
/// draft pass's heads active. The softmax runs over the attended tokens. Returns `None` when nothing would be left
/// out (short context, all heads), so the caller takes the exact path.
///
/// # Errors
/// The kernel's own shape errors.
///
/// # Security
/// Page numbers come from [`KvLayerCache::key_bounds`], which never counts past the pages held, and the kernel checks
/// every page it gets (CWE-125); each head writes its own output slice (CWE-362).
fn attend_selected(
    q: &[f32],
    cache: &mut KvLayerCache,
    live_len: usize,
    (n_q, n_kv, head_dim): (usize, usize, usize),
    opts: AttentionOptions<'_>,
    draft: Option<WidthDraftPass>,
    percent: u8,
) -> Result<Option<Vec<f32>>> {
    if n_kv == 0 || head_dim == 0 || !n_q.is_multiple_of(n_kv) || q.len() != n_q * head_dim {
        return Ok(None);
    }
    let group = n_q / n_kv;
    let active = draft.map_or(n_q, |d| d.kv_heads.clamp(1, n_kv) * group);
    let select = percent > 0
        && opts.window.is_none()
        && live_len == cache.seq_len
        && live_len >= crate::kv_page_select::MIN_TOKENS;
    let bounds: Vec<std::sync::Arc<Vec<f32>>> = if select {
        cache
            .key_bounds(head_dim)
            .map(<[_]>::to_vec)
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    if bounds.is_empty() && active == n_q {
        return Ok(None);
    }
    let (kc, vc) = cache.page_views();
    let kp: Vec<&[f32]> = kc.iter().map(|c| c.as_ref()).collect();
    let vp: Vec<&[f32]> = vc.iter().map(|c| c.as_ref()).collect();
    let full = bounds.len();
    // Tokens after the last full page are always attended.
    let rest = if full > 0 {
        live_len - full * KV_PAGE_TOKENS
    } else {
        live_len
    };
    let run_head = |h: usize, chunk: &mut [f32]| -> Result<()> {
        let (k, v, len) = if full > 0 {
            let pages = crate::kv_page_select::select_pages(
                &q[h * head_dim..(h + 1) * head_dim],
                &bounds,
                h / group,
                percent,
            );
            let tail = full..kp.len();
            let k: Vec<&[f32]> = pages
                .iter()
                .copied()
                .chain(tail.clone())
                .map(|p| kp[p])
                .collect();
            let v: Vec<&[f32]> = pages.iter().copied().chain(tail).map(|p| vp[p]).collect();
            (k, v, pages.len() * KV_PAGE_TOKENS + rest)
        } else {
            (kp.clone(), vp.clone(), live_len)
        };
        gqa_attention_step_paged_heads(
            q,
            &k,
            &v,
            KV_PAGE_TOKENS,
            len,
            n_q,
            n_kv,
            head_dim,
            opts,
            h..h + 1,
            chunk,
        )
        .map_err(RuntimeError::from)
    };
    let mut out = vec![0.0f32; n_q * head_dim];
    let shards: Vec<(usize, &mut [f32])> = out
        .chunks_exact_mut(head_dim)
        .enumerate()
        .take(active)
        .collect();
    if crate::matvec_threads() > 1
        && parallel_attention_enabled()
        && live_len * active * head_dim >= attn_parallel_min_work()
    {
        crate::matvec_pool::run_shards(shards, |(h, chunk)| run_head(h, chunk))?;
    } else {
        for (h, chunk) in shards {
            run_head(h, chunk)?;
        }
    }
    Ok(Some(out))
}

/// AR-07: tokens kept beyond the attention window, so a speculative rollback or a short rewind still finds the
/// keys it needs (bigger rewinds fail closed with an error instead of attending over missing history).
pub const SWA_RECLAIM_MARGIN: usize = 64;

/// AR-07: `NEXUS_KV_SWA_RECLAIM=1` frees KV pages of sliding-window layers that fall out of the window (opt-in,
/// default off). Read once per process.
pub fn swa_reclaim_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| {
        matches!(
            std::env::var("NEXUS_KV_SWA_RECLAIM").as_deref(),
            Ok("1") | Ok("on") | Ok("true")
        )
    })
}

impl KvLayerCache {
    /// Creates an empty KV cache for a layer with `kv_stride = num_kv_heads * head_dim`.
    pub fn new(kv_stride: usize) -> Self {
        Self::with_store(kv_stride, kv_stride, crate::kv_store::KvStore::F32)
    }

    /// Creates an empty cache with page format `store`; `group` is the head size (one int8 scale per token and
    /// head). A `group` that does not divide `kv_stride` falls back to one scale per token (`group = kv_stride`).
    pub fn with_store(kv_stride: usize, group: usize, store: crate::kv_store::KvStore) -> Self {
        let group = if group > 0 && kv_stride.is_multiple_of(group) {
            group
        } else {
            kv_stride
        };
        Self {
            k_pages: Vec::new(),
            v_pages: Vec::new(),
            seq_len: 0,
            kv_stride,
            store,
            group,
            centre: None,
            base: 0,
            reclaim_window: None,
            latent: false,
            key_bounds: Vec::new(),
        }
    }

    /// SWP-R6: brings the per-page key bounds up to the last full page and returns them, or `None` when this cache
    /// cannot select pages (compressed or latent rows, freed front pages, or an odd head size). Full pages never
    /// change while they are in the cache ([`Self::truncate`] and [`Self::reset`] drop their bounds), so each page is
    /// scanned once.
    fn key_bounds(&mut self, head_dim: usize) -> Option<&[std::sync::Arc<Vec<f32>>]> {
        if self.latent || self.base > 0 || self.store != crate::kv_store::KvStore::F32 {
            return None;
        }
        let full = (self.seq_len / KV_PAGE_TOKENS).min(self.k_pages.len());
        for p in self.key_bounds.len()..full {
            let b = crate::kv_page_select::page_bounds(
                self.k_pages[p].as_f32()?,
                KV_PAGE_TOKENS,
                self.kv_stride,
                head_dim,
            )?;
            self.key_bounds.push(std::sync::Arc::new(b));
        }
        self.key_bounds.get(..full)
    }

    /// BML-6: creates an empty MLA cache: one row of `rank` latent values plus `rope_dim` shared rotary key values per
    /// token, stored once, in page format `store`.
    ///
    /// int8 scales are per token and [`crate::kv_store::mla_group`] values, so the latent and the rotary key never
    /// share a scale on the published geometries (512 + 64). `k8v5` has separate key and value layouts, which one
    /// shared row cannot use, so it becomes `f16` here (the same fallback as for unsupported head sizes).
    pub fn new_latent(rank: usize, rope_dim: usize, store: crate::kv_store::KvStore) -> Self {
        use crate::kv_store::{mla_group, KvStore};
        let store = match store {
            KvStore::K8V5 => KvStore::F16,
            s => s,
        };
        let group = mla_group(rank, rope_dim);
        let mut c = Self::with_store(rank.saturating_add(rope_dim), group, store);
        c.latent = true;
        c
    }

    /// Upper bound of the bytes one token takes in this cache (its `f32` size; compressed pages are smaller).
    fn max_token_bytes(&self) -> usize {
        self.kv_stride
            .saturating_mul(if self.latent { 4 } else { 8 })
    }

    /// AR-07: lets this cache drop pages older than `window + SWA_RECLAIM_MARGIN` tokens (sliding-window layers
    /// only; the caller checks). A zero window is ignored (fail closed: nothing is ever dropped).
    pub fn set_reclaim_window(&mut self, window: usize) {
        self.reclaim_window = (window > 0).then_some(window);
    }

    /// AR-07: tokens dropped from the front (always whole pages).
    pub fn reclaimed_tokens(&self) -> usize {
        self.base * KV_PAGE_TOKENS
    }

    /// AR-07: drops whole pages that no query from position `seq_len` on can see (older than the window plus
    /// [`SWA_RECLAIM_MARGIN`]). Call it before a forward step appends, never between the appends and the attention
    /// of one step. Returns the number of pages freed. A page shared with another holder is only released here
    /// (the `Arc` keeps it alive for the other owner).
    pub fn reclaim(&mut self) -> usize {
        let Some(w) = self.reclaim_window else {
            return 0;
        };
        let keep_from = self
            .seq_len
            .saturating_sub(w.saturating_add(SWA_RECLAIM_MARGIN));
        let target = keep_from / KV_PAGE_TOKENS;
        if target <= self.base {
            return 0;
        }
        // SECURITY: never drains past the pages held (CWE-125); `target` is below `seq_len / KV_PAGE_TOKENS`.
        let n = (target - self.base).min(self.k_pages.len());
        self.k_pages.drain(..n);
        // BML-6: a latent cache holds no value pages.
        self.v_pages.drain(..n.min(self.v_pages.len()));
        self.base += n;
        n
    }

    /// AR-07: the kernel-side length for an attention call that sees the first `abs_len` cached tokens with
    /// `window`: `abs_len` minus the dropped tokens.
    ///
    /// # Errors
    /// When the call needs a token that was dropped (a global read of a reclaimed cache, or a rewind deeper than
    /// the margin). Fails closed instead of attending over missing history (CWE-125, NIST SI-10).
    pub fn view_len(&self, abs_len: usize, window: Option<usize>) -> Result<usize> {
        let off = self.reclaimed_tokens();
        if off == 0 {
            return Ok(abs_len);
        }
        match window {
            Some(w) if abs_len.saturating_sub(w) >= off => Ok(abs_len - off),
            _ => Err(RuntimeError::InvalidInput(format!(
                "sliding-window KV before token {off} was freed (NEXUS_KV_SWA_RECLAIM=1); this step needs it"
            ))),
        }
    }

    /// The page format of this cache.
    pub fn store(&self) -> crate::kv_store::KvStore {
        self.store
    }

    /// BML-6: true for a cache made by [`Self::new_latent`] (one row per token serves as key and value).
    pub fn is_latent(&self) -> bool {
        self.latent
    }

    /// Appends one token's `(k_vec, v_vec)` slices, claiming a new page when the last one is full.
    pub fn append(&mut self, k_vec: &[f32], v_vec: &[f32]) -> Result<()> {
        // SECURITY: separate keys and values have no place in a latent cache; refuse instead of dropping one.
        if self.latent {
            return Err(RuntimeError::Format(
                "a latent (MLA) KV cache takes one row per token".into(),
            ));
        }
        self.append_rows(k_vec, Some(v_vec))
    }

    /// BML-6: appends one token's MLA row (`[latent ; rotated shared key]`) to a cache made by [`Self::new_latent`].
    ///
    /// # Errors
    /// Not a latent cache, a wrong row length, or (compressed formats) a non-finite value.
    ///
    /// # Security
    /// int8 codes cannot hold NaN or infinity and would turn them into zeros, hiding an overflow that the `f32` path
    /// reports as a non-finite score. Refusing the row here keeps that fail-closed behaviour (CWE-754).
    pub fn append_latent(&mut self, row: &[f32]) -> Result<()> {
        if !self.latent {
            return Err(RuntimeError::Format(
                "this KV cache needs separate keys and values".into(),
            ));
        }
        if self.store != crate::kv_store::KvStore::F32 && row.iter().any(|x| !x.is_finite()) {
            return Err(RuntimeError::Format("non-finite MLA latent".into()));
        }
        self.append_rows(row, None)
    }

    /// Shared body of [`Self::append`] and [`Self::append_latent`] (`v_vec` is `None` exactly for latent caches).
    fn append_rows(&mut self, k_vec: &[f32], v_vec: Option<&[f32]>) -> Result<()> {
        // SECURITY: both rows must be exactly one stride before any page is written (CWE-787).
        let v_len = v_vec.map_or(self.kv_stride, <[f32]>::len);
        if k_vec.len() != self.kv_stride || v_len != self.kv_stride {
            return Err(RuntimeError::Format(format!(
                "KV cache append stride mismatch: expected {}, got k={} v={}",
                self.kv_stride,
                k_vec.len(),
                v_len
            )));
        }
        use crate::kv_store::{KvPageBuf, KvStore};
        // SECURITY: after a rewind below the freed pages there is nowhere valid to write (AR-07); fail closed.
        if self.seq_len < self.reclaimed_tokens() {
            return Err(RuntimeError::InvalidInput(
                "sliding-window KV was freed below this position (NEXUS_KV_SWA_RECLAIM=1)".into(),
            ));
        }
        let slot = self.seq_len % KV_PAGE_TOKENS;
        if slot == 0 && (self.k_pages.len() + self.base) * KV_PAGE_TOKENS == self.seq_len {
            // int8c (and k8v5) keep page 0 exact: its mean becomes the key centre for every later page.
            // BSL-16: k8v5 centres its keys the same way.
            let centred = matches!(self.store, KvStore::Int8Centered | KvStore::K8V5);
            let fmt = if centred && self.k_pages.is_empty() && self.base == 0 {
                KvStore::F32
            } else {
                self.store
            };
            let (stride, group) = (self.kv_stride, self.group);
            self.k_pages
                .push(std::sync::Arc::new(KvPageBuf::new(fmt, stride, group)));
            // BSL-16: K8V5 stores values in their own (Q5_1) layout; every other format uses one layout for both.
            if v_vec.is_some() {
                self.v_pages.push(std::sync::Arc::new(KvPageBuf::new_value(
                    fmt, stride, group,
                )));
            }
        }
        let page = self.seq_len / KV_PAGE_TOKENS - self.base;
        let (stride, group) = (self.kv_stride, self.group);
        let centre = self.centre.clone();
        // Copy-on-write: a page shared with the prefix cache or another session is copied before it is changed, so
        // sharing can never leak one sequence's tokens into another's cache.
        std::sync::Arc::make_mut(&mut self.k_pages[page]).write_row(
            slot,
            stride,
            group,
            k_vec,
            centre.as_deref().map(|c| c.as_slice()),
        );
        if let Some(v) = v_vec {
            std::sync::Arc::make_mut(&mut self.v_pages[page])
                .write_row(slot, stride, group, v, None);
        }
        self.seq_len += 1;
        if matches!(self.store, KvStore::Int8Centered | KvStore::K8V5)
            && self.seq_len == KV_PAGE_TOKENS
            && self.centre.is_none()
            && self.base == 0
        {
            self.centre = self.page0_mean();
        }
        Ok(())
    }

    /// int8c and k8v5: the mean key of page 0, which later keys are centred on. `None` when page 0 is not exact or
    /// the mean is not finite.
    ///
    /// NXDB-81: a prefix read from disk derives its centre here too, from the same exact rows, so it gets the same
    /// bits as the session that wrote it.
    fn page0_mean(&self) -> Option<std::sync::Arc<Vec<f32>>> {
        let stride = self.kv_stride;
        let p0 = self.k_pages.first()?.as_f32()?;
        let mut c = vec![0f32; stride];
        for t in 0..KV_PAGE_TOKENS {
            for (ci, &x) in c.iter_mut().zip(p0.get(t * stride..(t + 1) * stride)?) {
                *ci += x;
            }
        }
        for ci in &mut c {
            *ci /= KV_PAGE_TOKENS as f32;
        }
        // SECURITY: a non-finite centre (overflowed activations) is not used; pages then quantize uncentred.
        c.iter()
            .all(|x| x.is_finite())
            .then(|| std::sync::Arc::new(c))
    }

    /// Rolls the cache back to `new_len` tokens and releases pages no longer needed (speculative rollback).
    /// A `new_len` at or beyond the current length is a no-op.
    pub fn truncate(&mut self, new_len: usize) {
        if new_len >= self.seq_len {
            return;
        }
        // AR-07: page indices are relative to the dropped front pages; a rewind below them keeps no pages and the
        // next append or attention fails closed (`view_len`, `append`).
        let pages = new_len.div_ceil(KV_PAGE_TOKENS).saturating_sub(self.base);
        self.k_pages.truncate(pages);
        self.v_pages.truncate(pages);
        self.seq_len = new_len;
        // SWP-R6: a page that is no longer full will be written again, so its bounds are stale.
        self.key_bounds.truncate(new_len / KV_PAGE_TOKENS);
        // Page 0 is being rewritten: the centre is recomputed when it fills again (later pages were dropped).
        if new_len < KV_PAGE_TOKENS {
            self.centre = None;
        }
    }

    /// BML-14: the first `rows` rows of page `page` of a latent cache as `f32`, one after the other. An `f32` page (the
    /// default) is borrowed; the rows of a compressed one are decoded into `space`.
    ///
    /// # Errors
    /// Not a latent cache, a page that does not exist or was dropped, more rows than a page has, or a page that does
    /// not fit the cache's own layout.
    ///
    /// # Security
    /// Every size is checked before the page is read (CWE-125).
    pub(crate) fn latent_page<'a>(
        &'a self,
        page: usize,
        rows: usize,
        space: &'a mut Vec<f32>,
    ) -> Result<&'a [f32]> {
        let (stride, group) = (self.kv_stride, self.group);
        let centre = self.centre.as_deref().map(Vec::as_slice);
        let whole = self.latent && self.base == 0 && stride > 0 && rows <= KV_PAGE_TOKENS;
        let buf = self
            .k_pages
            .get(page)
            .filter(|p| whole && p.fits(stride, group))
            .filter(|_| centre.is_none_or(|c| c.len() == stride))
            .ok_or_else(|| {
                RuntimeError::Format("latent cache page does not match its layout".into())
            })?;
        if let Some(stored) = buf.as_f32() {
            return Ok(&stored[..rows * stride]);
        }
        space.resize(rows * stride, 0.0);
        for (slot, row) in space.chunks_exact_mut(stride).enumerate() {
            buf.decode_head_into(slot, stride, group, 0, centre, row);
        }
        Ok(space)
    }

    /// Pages in block-table order as `f32`, for the attention kernel: `f32` pages are borrowed (zero copy, the
    /// default path), compressed pages are rebuilt (see [`crate::kv_store`]).
    pub(crate) fn page_views(
        &self,
    ) -> (
        Vec<std::borrow::Cow<'_, [f32]>>,
        Vec<std::borrow::Cow<'_, [f32]>>,
    ) {
        use std::borrow::Cow;
        let centre = self.centre.as_deref().map(|c| c.as_slice());
        fn view<'a>(
            pages: &'a [std::sync::Arc<crate::kv_store::KvPageBuf>],
            c: Option<&[f32]>,
            seq_len: usize,
            stride: usize,
            group: usize,
        ) -> Vec<Cow<'a, [f32]>> {
            pages
                .iter()
                .enumerate()
                .map(|(i, p)| match p.as_f32() {
                    Some(s) => Cow::Borrowed(s),
                    None => {
                        // `seq_len` here is the live length (dropped front pages excluded, AR-07).
                        let tokens = seq_len.saturating_sub(i * KV_PAGE_TOKENS);
                        let mut out = Vec::new();
                        p.dequant_into(tokens, stride, group, c, &mut out);
                        Cow::Owned(out)
                    }
                })
                .collect()
        }
        let (n, st, g) = (
            self.seq_len - self.reclaimed_tokens().min(self.seq_len),
            self.kv_stride,
            self.group,
        );
        (
            view(&self.k_pages, centre, n, st, g),
            view(&self.v_pages, None, n, st, g),
        )
    }

    /// Bytes the pages actually hold in their stored format (compressed pages count their real size).
    pub fn stored_bytes(&self) -> usize {
        self.k_pages
            .iter()
            .chain(self.v_pages.iter())
            .map(|p| p.bytes())
            .sum()
    }

    /// Number of pages this cache shares with another holder (prefix cache or another session).
    pub fn shared_page_count(&self) -> usize {
        self.k_pages
            .iter()
            .filter(|p| std::sync::Arc::strong_count(p) > 1)
            .count()
    }

    /// Number of pages currently held.
    pub fn page_count(&self) -> usize {
        self.k_pages.len()
    }

    /// Bytes of K and V (or of the one latent row, MLA) actually holding tokens (`seq_len`-based, matches the pre-paging figure).
    pub fn memory_bytes(&self) -> usize {
        if self.store == crate::kv_store::KvStore::F32 {
            // AR-07: dropped front pages hold nothing.
            self.seq_len.saturating_sub(self.reclaimed_tokens()) * self.max_token_bytes()
        } else {
            // Compressed formats: the stored page bytes (includes tail-page slack).
            self.stored_bytes()
        }
    }

    /// Bytes allocated in pages (>= [`Self::memory_bytes`]; the difference is the tail-page slack).
    pub fn allocated_bytes(&self) -> usize {
        self.stored_bytes()
    }

    /// Clears all cached keys and values and frees the pages.
    pub fn reset(&mut self) {
        self.k_pages.clear();
        self.v_pages.clear();
        self.key_bounds.clear();
        self.seq_len = 0;
        self.centre = None;
        self.base = 0;
    }

    /// Token `t`'s key row (test and diagnostics helper). `None` past the end or for a compressed page.
    pub fn key_row(&self, t: usize) -> Option<&[f32]> {
        if t >= self.seq_len || t < self.reclaimed_tokens() {
            return None;
        }
        let off = (t % KV_PAGE_TOKENS) * self.kv_stride;
        self.k_pages
            .get(t / KV_PAGE_TOKENS - self.base)
            .and_then(|p| p.as_f32())
            .map(|p| &p[off..off + self.kv_stride])
    }

    /// The key and value rows of the first `n` tokens decoded to `f32` (`n * kv_stride` values each; a latent cache
    /// gives its one row for both), whatever the page format.
    ///
    /// For comparing a prefix read from disk with KV just recomputed from the weights (`NexusEngine::disk_prefix`).
    /// It is not a way to store a compressed cache: quantizing decoded rows rounds a second time and gives other
    /// pages, so [`Self::export_prefix`] copies the pages instead.
    ///
    /// Returns `None` when `n` is 0 or past the cached tokens, or when pages were freed (AR-07).
    pub(crate) fn decoded_rows(&self, n: usize) -> Option<(Vec<f32>, Vec<f32>)> {
        if n == 0 || n > self.seq_len || self.reclaimed_tokens() > 0 {
            return None;
        }
        let centre = self.centre.as_deref().map(|c| c.as_slice());
        let take = |pages: &[std::sync::Arc<crate::kv_store::KvPageBuf>], c: Option<&[f32]>| {
            let mut out = Vec::with_capacity(n * self.kv_stride);
            let mut page = Vec::new();
            // Only the pages asked for are decoded: the caller compares one page of a prefix that may be thousands
            // of tokens long.
            for (i, p) in pages.iter().take(n.div_ceil(KV_PAGE_TOKENS)).enumerate() {
                let used = (n - i * KV_PAGE_TOKENS).min(KV_PAGE_TOKENS);
                p.dequant_into(used, self.kv_stride, self.group, c, &mut page);
                out.extend_from_slice(page.get(..used * self.kv_stride)?);
            }
            (out.len() == n * self.kv_stride).then_some(out)
        };
        let k = take(&self.k_pages, centre)?;
        let v = if self.latent {
            k.clone()
        } else {
            take(&self.v_pages, None)?
        };
        Some((k, v))
    }

    /// NXDB-32/NXDB-81: the first `n` tokens of this cache in the form a prefix file stores them
    /// ([`crate::prefix_disk`]): the pages' own halves, codes and scales, with page 0 as exact `f32` where the format
    /// keeps it so. A latent cache gives one side.
    ///
    /// Returns `None` when [`Self::from_prefix`] could not rebuild the same pages from it: `n` is 0 or past the
    /// cached tokens, pages were freed (AR-07), or a `k8v5` page was widened because a row did not fit it.
    ///
    /// # Security
    /// Nothing is decoded and quantized again, so a prefix file can never hold KV that reads back differently from
    /// the session it came from (NIST SI-7). An `f16` cache with a widened page goes out as exact `f32` rows.
    pub fn export_prefix(&self, n: usize) -> Option<crate::prefix_disk::LayerRows> {
        use crate::kv_store::{k8v5_supported, push_le, KvPageBuf, KvStore, RowForm};
        use crate::prefix_disk::{LayerHead, LayerRows, Side};
        if n == 0 || n > self.seq_len || self.reclaimed_tokens() > 0 {
            return None;
        }
        let used = n.div_ceil(KV_PAGE_TOKENS);
        let mut head = LayerHead {
            stride: self.kv_stride,
            store: self.store.name().to_string(),
            group: 0,
            latent: self.latent,
            half: false,
        };
        match self.store {
            KvStore::F32 => {}
            // Halves only when every page still holds halves; one widened page sends the layer out as `f32` rows.
            KvStore::F16 => {
                let mut pages = self
                    .k_pages
                    .iter()
                    .take(used)
                    .chain(self.v_pages.iter().take(used));
                head.half = pages.all(|p| p.form() == RowForm::Half);
            }
            KvStore::Int8Centered => head.group = self.group,
            // A head size the rotation cannot use keeps `f16` pages (see `KvPageBuf::new`).
            KvStore::K8V5 if k8v5_supported(self.kv_stride, self.group) => head.group = self.group,
            KvStore::K8V5 => head.half = true,
        }
        let forms = head.forms()?;
        let side = |pages: &[std::sync::Arc<KvPageBuf>], form: RowForm| -> Option<Side> {
            let widths = form.widths(self.kv_stride, self.group)?;
            let mut out = Side {
                exact: Vec::new(),
                cols: widths.iter().map(|w| Vec::with_capacity(w * n)).collect(),
            };
            for (i, p) in pages.get(..used)?.iter().enumerate() {
                let tokens = (n - i * KV_PAGE_TOKENS).min(KV_PAGE_TOKENS);
                if i == 0 && forms.page0_exact {
                    let rows = p.as_f32()?.get(..tokens * self.kv_stride)?;
                    push_le(&mut out.exact, rows, f32::to_le_bytes);
                } else if !p.push_rows(form, tokens, self.kv_stride, self.group, &mut out.cols) {
                    return None;
                }
            }
            Some(out)
        };
        let k = side(&self.k_pages, forms.key)?;
        let v = if self.latent {
            None
        } else {
            Some(side(&self.v_pages, forms.value)?)
        };
        Some(LayerRows { head, k, v })
    }

    /// NXDB-32/NXDB-81: a cache with this cache's settings (stride, format, scale group, sliding-window reclaim)
    /// holding the `n` tokens of a prefix-file layer, page for page what [`Self::export_prefix`] took them from.
    ///
    /// # Errors
    /// A layer of another stride, format or scale group, rows that do not match `n`, a latent layer whose two stored
    /// copies differ (files from before 2026-12-26 hold the row twice), or a value no page of that format can hold.
    ///
    /// # Security
    /// The rows come from a file. The layer must match this session's own geometry, never the other way round
    /// (CWE-345), every length is checked before a page is built (CWE-20, CWE-131), and the caller still recomputes
    /// the first page with the loaded weights before it uses any of this (NIST SI-7).
    // A constructor that reuses this cache's shape (`self`), hence `from_*` with a receiver.
    #[allow(clippy::wrong_self_convention)]
    pub fn from_prefix(&self, l: &crate::prefix_disk::LayerRows, n: usize) -> Result<Self> {
        use crate::kv_store::{KvPageBuf, KvStore, RowForm};
        use crate::prefix_disk::Side;
        let bad = |m: &str| RuntimeError::InvalidInput(m.into());
        let misfit = || bad("prefix rows do not match the layer");
        let (stride, group) = (self.kv_stride, self.group);
        let forms = l.head.forms().ok_or_else(misfit)?;
        // A file whose scales are grouped differently, or that has one side for a layer with keys and values, is
        // refused here; its bytes are never read with this session's group.
        if n == 0
            || l.head.stride != stride
            || l.head.store != self.store.name()
            || (l.head.group != 0 && l.head.group != group)
            || (l.head.latent && !self.latent)
            || l.head.latent != l.v.is_none()
        {
            return Err(misfit());
        }
        // SECURITY: the two sides of an older latent file are copies of one row; a file where they differ is refused
        // instead of silently ignoring one of them (NIST SI-7).
        if self.latent && l.v.as_ref().is_some_and(|v| *v != l.k) {
            return Err(bad("latent prefix rows disagree"));
        }
        // Tokens in an exact page 0, and tokens in the columns.
        let exact = if forms.page0_exact {
            n.min(KV_PAGE_TOKENS)
        } else {
            0
        };
        let page = |form: RowForm, tokens: usize, cols: &[&[u8]]| -> Option<KvPageBuf> {
            let p = KvPageBuf::from_rows(form, tokens, stride, group, cols)?;
            // SECURITY: a compressed latent cache never takes a non-finite row (see `append_latent`), so rows that
            // hold one are not from such a session (CWE-754).
            if self.latent
                && self.store != KvStore::F32
                && p.as_f32().is_some_and(|v| v.iter().any(|x| !x.is_finite()))
            {
                return None;
            }
            // `f32` rows of an `f16` cache (an older file, or a layer with a widened page) become halves again
            // wherever that changes no value.
            Some(if self.store == KvStore::F16 {
                p.narrowed()
            } else {
                p
            })
        };
        let pages = |side: &Side, form: RowForm| -> Option<Vec<std::sync::Arc<KvPageBuf>>> {
            let widths = form.widths(stride, group)?;
            if side.exact.len() != exact.checked_mul(stride)?.checked_mul(4)?
                || side.cols.len() != widths.len()
                || side
                    .cols
                    .iter()
                    .zip(&widths)
                    .any(|(c, w)| Some(c.len()) != w.checked_mul(n - exact))
            {
                return None;
            }
            let mut out = Vec::with_capacity(n.div_ceil(KV_PAGE_TOKENS));
            if exact > 0 {
                out.push(page(RowForm::F32, exact, &[side.exact.as_slice()])?);
            }
            let mut done = exact;
            while done < n {
                let tokens = (n - done).min(KV_PAGE_TOKENS);
                let at = done - exact;
                let cols: Vec<&[u8]> = side
                    .cols
                    .iter()
                    .zip(&widths)
                    .map(|(c, w)| &c[at * w..(at + tokens) * w])
                    .collect();
                out.push(page(form, tokens, &cols)?);
                done += tokens;
            }
            Some(out.into_iter().map(std::sync::Arc::new).collect())
        };
        let mut c = Self::with_store(stride, group, self.store);
        c.reclaim_window = self.reclaim_window;
        c.latent = self.latent;
        let k = pages(&l.k, forms.key).ok_or_else(misfit)?;
        let v = match &l.v {
            Some(v) if !self.latent => pages(v, forms.value).ok_or_else(misfit)?,
            _ => Vec::new(),
        };
        c.k_pages = k;
        c.v_pages = v;
        c.seq_len = n;
        if forms.page0_exact && n >= KV_PAGE_TOKENS {
            c.centre = c.page0_mean();
        }
        Ok(c)
    }
}

/// Persistent inference state spanning a single sequence/generation session.
///
/// - Attention layers (`AttentionMlp`, `AttentionMoe`) allocate a [`KvLayerCache`]
///   and `None` for SSM state.
/// - Mamba/SSM layers (`MambaSsm`) allocate an $O(1)$-memory [`SsmLayerState`]
///   and `None` for KV cache, proving zero KV growth for SSM layers.
#[derive(Debug, Clone)]
pub struct InferenceState {
    /// Per-layer KV cache (populated ONLY for Attention layers).
    pub kv_caches: Vec<Option<KvLayerCache>>,
    /// Per-layer recurrent SSM state (populated ONLY for Mamba/SSM layers).
    pub ssm_states: Vec<Option<SsmLayerState>>,
    /// Cumulative MoE experts evaluated across all tokens in this session.
    pub experts_evaluated: u64,
    /// Cumulative MoE experts skipped by sparse top-k routing in this session.
    pub experts_skipped: u64,
    /// Total tokens processed through `forward_token` in this session.
    pub tokens_processed: usize,
    /// Successfully completed Q8 matvecs on the explicitly selected GPU tensor.
    pub gpu_q8_matvecs: u64,
    /// Successfully completed matvecs on CPU, including all unsupported formats.
    pub cpu_matvecs: u64,
    /// RCR-5: this session's own LoRA adapter; when set it replaces the engine-wide adapter for this state only,
    /// so sessions with different adapters can share one batched pass over the same base weights.
    pub(crate) adapter: Option<std::sync::Arc<crate::lora_overlay::LoraOverlay>>,
    /// NRT-5 multimodal RoPE: what to add to a cache position to get the rotary position of a text token. Zero until
    /// a Qwen2-VL picture is fed; each picture of `rows x cols` tokens then moves the text positions after it by
    /// `max(rows, cols) - rows * cols` (Hugging Face `get_rope_index`).
    pub(crate) rope_shift: i64,
    /// NRT-5: while a picture block is fed, its first cache position and the `[t, h, w]` rotary position of each of
    /// its tokens.
    pub(crate) mrope_block: Option<(usize, Vec<[usize; 3]>)>,
    /// PRC-18 Qwen3-VL: while a picture block is fed, its DeepStack features (per text layer, per picture token).
    pub(crate) deepstack_block: Option<Vec<Vec<Vec<f32>>>>,
    /// NRT-3 Gemma 4 PLE: the per-layer inputs (`layers x ple_dim`) of the token at the given cache position, built
    /// by [`NexusEngine::prepare_ple`] before its layers run. Layers check the position, so a stale vector is never
    /// used for another token (fail closed).
    pub(crate) ple: Option<(usize, Vec<f32>)>,
    /// PRC-21b Gemma 3n AltUp: the residual copies (`inputs x hidden`) of the token at the given cache position while
    /// its layers run (`gemma3n::altup_*`). Layers check the position, so copies of another token are never mixed in.
    pub(crate) altup: Option<(usize, Vec<f32>)>,
    /// SWM-17: this state's own activation gate; when set it replaces the engine-wide gate for this state only, so
    /// a peer stage can run the gate the requesting node chose without changing the engine for anyone else. Set
    /// only by crate code for states that never use the prefix cache (cached KV pages assume the engine gate).
    pub(crate) gate: Option<crate::neuro_gate::ActivationGate>,
    /// SWM-17: this state's own calibrated gate profile for `GateMode::Profile` (`None` = the engine's profile),
    /// so a peer stage can run a profile the requesting node chose. Same rules as `gate`.
    pub(crate) gate_profile: Option<std::sync::Arc<crate::neuro_gate::GateProfile>>,
    /// PRC-35 (`SWM-17` expert-sharded stages): routed experts held by peers; `None` = every expert runs here.
    /// Set only by `swarm_stage` for states that never use the prefix cache or the batched pass.
    pub(crate) expert_offload: Option<ExpertOffloadRef>,
    /// BSL-4 step 2a: while a speculative verify window runs on a model with Gated DeltaNet layers, the recurrent
    /// state each layer had right after each verified position, so a rejected draft can be undone exactly (the
    /// attention KV is cut back as before; a recurrent state cannot be cut back). `None` outside verify windows.
    pub(crate) ssm_trail: Option<SsmTrail>,
    /// BSL-4 step 2b: while the MTP drafter is on, the final residual (before the output norm) of every position this
    /// state runs, newest last, for the drafter's own history. Bounded by [`MTP_TAP_MAX`]. `None` when off.
    pub(crate) hidden_tap: Option<std::collections::VecDeque<(usize, Vec<f32>)>>,
    /// BSL-13: true while `forward_chain` runs over 2+ tokens (prompt processing, speculative verification), where
    /// the lossy route tail skip must never apply.
    pub(crate) in_chain: bool,
    /// RCR-9: while a width draft runs, how many of the first query heads attend (the others give zeros) and the
    /// share of KV pages they read. `None` for every normal pass.
    pub(crate) width_draft: Option<WidthDraftPass>,
    /// SWP-W5: while set, each sparse MoE block writes the experts it picked here ([`crate::layer_probe`]).
    pub(crate) route_tap: Option<Vec<usize>>,
}

/// RCR-9: the attention side of one draft pass at reduced width (see [`NexusEngine::width_drafts`]).
#[derive(Debug, Clone, Copy)]
pub(crate) struct WidthDraftPass {
    /// Key heads that stay active, counted from the first; each keeps all its query heads.
    pub(crate) kv_heads: usize,
    /// Share of KV pages attended, percent ([`crate::kv_page_select`]); `0` = every page.
    pub(crate) page_percent: u8,
}

/// BSL-4 step 2b: most positions [`InferenceState::hidden_tap`] keeps between two drafter syncs (oldest dropped
/// first; a missing position only lowers the drafter's hit rate, never changes the output). Bounds memory (CWE-400).
pub const MTP_TAP_MAX: usize = 8192;

impl InferenceState {
    /// BSL-4 step 2a: arms the recurrent-state trail for positions `from..upto` (what a speculative verify window
    /// does); public for the cost study `examples/bsl4_verify_cost.rs` and tests. `upto <= from` disarms it.
    pub fn arm_ssm_trail(&mut self, from: usize, upto: usize) {
        self.ssm_trail = (upto > from).then(|| SsmTrail {
            from,
            upto,
            at: Default::default(),
        });
    }

    /// BSL-4 step 2b: records `hidden` (one position's final residual) when the tap is on.
    fn tap_hidden(&mut self, pos: usize, hidden: &[f32]) {
        if let Some(tap) = self.hidden_tap.as_mut() {
            if tap.len() >= MTP_TAP_MAX {
                tap.pop_front();
            }
            tap.push_back((pos, hidden.to_vec()));
        }
    }
}

/// BSL-4 step 2a: recurrent-state snapshots taken during one verify window (see [`InferenceState::ssm_trail`]).
///
/// # Security
/// Bounded: only positions `from..upto` are recorded, and `upto - from` is the window's draft count, itself capped by
/// the drafters (`PROMPT_LOOKUP_MAX_DRAFT_M`), so memory is at most drafts x recurrent state (CWE-400).
#[derive(Debug, Clone, Default)]
pub struct SsmTrail {
    /// First cache position to record (the window's `tok`).
    pub(crate) from: usize,
    /// One past the last position to record (the last draft is never needed: when it is accepted, the live state is
    /// already right).
    pub(crate) upto: usize,
    /// Position -> per-layer state after that position (only recurrent layers are `Some`).
    pub(crate) at: std::collections::BTreeMap<usize, Vec<Option<SsmLayerState>>>,
}

impl SsmTrail {
    /// Records layer `layer_pos`'s state after position `pos` when the position is inside the window.
    fn record(&mut self, pos: usize, layer_pos: usize, layers: usize, st: &SsmLayerState) {
        if pos < self.from || pos >= self.upto || layer_pos >= layers {
            return;
        }
        let row = self.at.entry(pos).or_insert_with(|| vec![None; layers]);
        row[layer_pos] = Some(st.clone());
    }
}

/// Most routed experts one remote expert call may name (CWE-400). Larger than any shipped `top_k`.
pub const MAX_REMOTE_EXPERTS: usize = 16;

/// PRC-35 (`SWM-17` expert-sharded MoE stages), requesting side: who computes which routed experts.
///
/// The engine calls [`ExpertOffload::run`] from inside a sparse MoE layer with the layer's normed input row and the
/// selected experts this offload [`ExpertOffload::owns`]; the answer is their unweighted outputs in the given order.
/// The engine adds every expert's output in routing order, so the result equals one node computing all of them.
pub trait ExpertOffload: Send + Sync {
    /// Whether expert `expert` of layer `layer` is computed elsewhere.
    fn owns(&self, layer: usize, expert: usize) -> bool;
    /// The outputs of `experts` (all owned) of `layer` for the normed row `x`: `experts.len() x x.len()` values.
    ///
    /// # Errors
    /// Any failure ends the token (fail closed); the engine never mixes in a partial answer.
    fn run(&self, layer: usize, x: &[f32], experts: &[usize]) -> Result<Vec<f32>>;
}

/// A shared [`ExpertOffload`] (newtype so [`InferenceState`] keeps `Debug` and `Clone`).
#[derive(Clone)]
pub struct ExpertOffloadRef(pub std::sync::Arc<dyn ExpertOffload>);

impl std::fmt::Debug for ExpertOffloadRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ExpertOffload")
    }
}

impl InferenceState {
    /// PRC-35: route the experts `offload` owns to it (`None` = all experts here). Crate-internal: only stage
    /// drivers set it.
    pub(crate) fn set_expert_offload(&mut self, offload: Option<ExpertOffloadRef>) {
        self.expert_offload = offload;
    }

    /// Whether this state sends some experts to peers (the batched pass is then not used).
    pub fn has_expert_offload(&self) -> bool {
        self.expert_offload.is_some()
    }

    /// Sets this state's own activation gate (SWM-17), or `None` to follow the engine-wide gate. Set it before the
    /// first token: KV rows already computed under another gate are not recomputed.
    ///
    /// # Security
    /// Crate-internal on purpose: a state with its own gate must not feed the shared prefix cache (its KV would be
    /// reused by sessions running the engine gate), and only `swarm_stage` states, which never do, set it.
    pub(crate) fn set_gate(&mut self, gate: Option<crate::neuro_gate::ActivationGate>) {
        self.gate = gate;
    }

    /// SWM-17: use `profile` for `GateMode::Profile` on this state only (`None` = the engine's profile).
    pub(crate) fn set_gate_profile(
        &mut self,
        profile: Option<std::sync::Arc<crate::neuro_gate::GateProfile>>,
    ) {
        self.gate_profile = profile;
    }

    /// AR-07: frees the out-of-window pages of the sliding-window caches of layers `layers` (only caches that
    /// opted in, see [`KvLayerCache::set_reclaim_window`]). Must run before a step appends its tokens.
    pub(crate) fn reclaim_sliding(&mut self, layers: std::ops::Range<usize>) {
        let end = layers.end.min(self.kv_caches.len());
        for c in self.kv_caches[layers.start.min(end)..end]
            .iter_mut()
            .flatten()
        {
            c.reclaim();
        }
    }

    /// The rotary position of the token at cache position `pos` (NRT-5 M-RoPE shift applied).
    ///
    /// # Security
    /// Checked arithmetic: a shift that would give a negative or overflowing position is an error (CWE-190).
    /// Starts this state's rotary positions at `offset` instead of 0 (cache positions are unchanged). For reference
    /// checks of position-dependent rules (PRC-18b: the Ministral 3 attention temperature only acts past the YaRN
    /// original context, 16384 positions, which a float64 reference cannot reach with a real prompt). Only valid on a
    /// fresh state; the KV cache still holds what was fed.
    ///
    /// # Errors
    /// The state already has a rotary shift (a picture was fed) or `offset` is above 2^24 (CWE-20, CWE-190).
    #[doc(hidden)]
    pub fn start_rotary_positions_at(&mut self, offset: usize) -> Result<()> {
        if self.rope_shift != 0 || self.mrope_block.is_some() || offset > (1 << 24) {
            return Err(RuntimeError::InvalidInput(
                "rotary offset only on a fresh state, at most 2^24".into(),
            ));
        }
        self.rope_shift = offset as i64;
        Ok(())
    }

    pub(crate) fn rope_pos(&self, pos: usize) -> Result<usize> {
        i64::try_from(pos)
            .ok()
            .and_then(|p| p.checked_add(self.rope_shift))
            .and_then(|p| usize::try_from(p).ok())
            .ok_or_else(|| RuntimeError::InvalidInput("rotary position out of range".into()))
    }

    /// The `[t, h, w]` positions of the picture token at cache position `pos`, while a picture block is fed.
    fn mrope_pos(&self, pos: usize) -> Option<[usize; 3]> {
        let (start, ps) = self.mrope_block.as_ref()?;
        ps.get(pos.checked_sub(*start)?).copied()
    }

    /// Sets this state's own LoRA adapter (RCR-5), or `None` to follow the engine-wide adapter again.
    /// Set it before the first token: KV rows already computed under another adapter are not recomputed.
    ///
    /// # Security
    /// The overlay must have been built against the same base (`LoraOverlay::from_nxu` / `from_tensors` check
    /// every shape); the matvec paths check lengths again before adding a correction (CWE-787).
    pub fn set_adapter(
        &mut self,
        adapter: Option<std::sync::Arc<crate::lora_overlay::LoraOverlay>>,
    ) {
        self.adapter = adapter;
    }

    /// This state's own adapter, if any.
    pub fn adapter(&self) -> Option<&std::sync::Arc<crate::lora_overlay::LoraOverlay>> {
        self.adapter.as_ref()
    }

    /// Returns total bytes currently held across all Attention KV caches (`0` for pure Mamba SSM).
    pub fn kv_cache_bytes(&self) -> usize {
        self.kv_caches
            .iter()
            .filter_map(|opt| opt.as_ref())
            .map(KvLayerCache::memory_bytes)
            .sum()
    }

    /// Returns total bytes held across all persistent Mamba/SSM states (strictly $O(1)$ per sequence).
    pub fn ssm_state_bytes(&self) -> usize {
        self.ssm_states
            .iter()
            .filter_map(|opt| opt.as_ref())
            .map(|s| (s.conv_state.len() + s.ssm_state.len()) * std::mem::size_of::<f32>())
            .sum()
    }

    /// Resets KV caches, SSM states, and telemetry counters for a fresh prompt.
    pub fn reset(&mut self) {
        for kv in self.kv_caches.iter_mut().flatten() {
            kv.reset();
        }
        for ssm in self.ssm_states.iter_mut().flatten() {
            ssm.reset();
        }
        self.experts_evaluated = 0;
        self.experts_skipped = 0;
        self.tokens_processed = 0;
        self.gpu_q8_matvecs = 0;
        self.cpu_matvecs = 0;
        self.rope_shift = 0;
        self.mrope_block = None;
        self.ple = None;
        self.altup = None;
    }
}

/// Owned FP32 buffers for small sensitive Mamba/SSM layer parameters (`conv1d`, `x_proj`, `dt_proj`, `A_log`, `D`).
#[derive(Debug, Clone)]
struct OwnedSsmLayerWeights {
    conv_weight: Vec<f32>,
    conv_bias: Option<Vec<f32>>,
    x_proj_weight: Vec<f32>,
    dt_proj_weight: Vec<f32>,
    dt_proj_bias: Option<Vec<f32>>,
    a_log: Vec<f32>,
    d_skip: Vec<f32>,
    d_inner: usize,
    d_conv: usize,
    d_state: usize,
    dt_rank: usize,
}

/// Small FP32 parameters of one Mamba-2 mixer, kept in RAM (mock audit MA-25, Granite 4 hybrid).
#[derive(Debug, Clone)]
struct OwnedMamba2Weights {
    conv_weight: Vec<f32>,
    conv_bias: Option<Vec<f32>>,
    dt_bias: Vec<f32>,
    a: Vec<f32>,
    d_skip: Vec<f32>,
    norm_weight: Vec<f32>,
    d_inner: usize,
    conv_channels: usize,
    d_conv: usize,
    d_state: usize,
    n_head: usize,
    n_group: usize,
}

impl OwnedSsmLayerWeights {
    fn as_ref(&self) -> SsmWeights<'_> {
        SsmWeights {
            conv_weight: &self.conv_weight,
            conv_bias: self.conv_bias.as_deref(),
            x_proj_weight: &self.x_proj_weight,
            dt_proj_weight: &self.dt_proj_weight,
            dt_proj_bias: self.dt_proj_bias.as_deref(),
            a_log: &self.a_log,
            d_skip: &self.d_skip,
            dt_rank: self.dt_rank,
        }
    }
}

/// End-to-end generation result and genuine runtime telemetry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenerationResult {
    /// Decoded generated text.
    pub text: String,
    /// Generated token IDs.
    pub token_ids: Vec<u32>,
    /// Number of prompt tokens evaluated during prefill.
    pub prompt_tokens: usize,
    /// NR-9: how many of `prompt_tokens` were served from the KV prefix cache (RAM/disk/media/late/flight) rather
    /// than prefilled in this request. `0` when the prefix cache was off or missed. Honest cache-hit telemetry:
    /// never exceeds `prompt_tokens`; surfaced to clients as `prompt_cache_hit_tokens`.
    #[serde(default)]
    pub cached_prompt_tokens: usize,
    /// Number of new tokens autoregressively generated.
    pub generated_tokens: usize,
    /// Measured time-to-first-token in milliseconds (prefill + first decode sample).
    pub ttft_ms: f64,
    /// Measured total wall-clock generation time in milliseconds.
    pub total_ms: f64,
    /// Measured generation throughput in generated tokens per second.
    pub tokens_per_sec: f64,
    /// Fraction of model weight parameters active per token (`< 1.0` for Sparse MoE).
    pub active_param_ratio: f64,
    /// Total MoE experts evaluated during prefill + decode.
    pub experts_evaluated: u64,
    /// Total MoE experts skipped by sparse top-k routing during prefill + decode.
    pub experts_skipped: u64,
    /// Peak Attention KV-cache memory footprint in bytes (`0` for pure Mamba SSM).
    pub kv_cache_bytes: usize,
    /// Persistent Mamba/SSM recurrent state memory footprint in bytes ($O(1)$).
    pub ssm_state_bytes: usize,
    /// Termination reason (`"stop"`, `"length"`, or `"cancelled"`).
    pub finish_reason: String,
    /// Number of Q8 matvecs actually executed on the selected GPU tensor.
    #[serde(default)]
    pub gpu_q8_matvecs: u64,
    /// Number of matvecs actually executed on CPU.
    #[serde(default)]
    pub cpu_matvecs: u64,
    /// Selected adapter identity, even if the tensor was never reached.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_q8_device: Option<GpuQ8Device>,
    /// Speculative-decoding counters (all zero when speculation was off).
    #[serde(default)]
    pub speculative: SpecReport,
    /// Top-1 probability summary of the sampled steps (arena lab L9 escalation signal); `None` if no step sampled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<crate::confidence::ConfidenceReport>,
}

/// Whether the sidecar setting was consulted, and the open sidecar (NNS-9 part 2).
type SidecarSlot = std::sync::Mutex<(
    bool,
    Option<std::sync::Arc<crate::neuro_q2a_sidecar::Q2aSidecar>>,
)>;

/// Native zero-copy `.nexus` v1 inference engine.
pub struct NexusEngine {
    file: NexusFile,
    tokenizer: RuntimeTokenizer,
    hardware: HardwareProfile,
    tier_plan: TierPlan,
    /// Pre-loaded tiny 1D RMSNorm vectors keyed by canonical tensor name.
    norm_cache: HashMap<String, Vec<f32>>,
    /// Optional GGUF per-frequency RoPE divisors (Llama 3 `rope_freqs`, or the Phi-3 LongRoPE short/long set).
    rope_factors: Option<Vec<f32>>,
    /// Highest usable position + 1 when the active RoPE factors are only valid for a shorter context than the
    /// declared one (LongRoPE short factors: the original training context, MA-22).
    rope_ctx_limit: Option<usize>,
    /// Pre-loaded sensitive SSM parameters indexed by layer position in `manifest.layers`.
    ssm_weights: HashMap<usize, OwnedSsmLayerWeights>,
    mamba2_weights: HashMap<usize, OwnedMamba2Weights>,
    /// Small parameters of each Gated DeltaNet layer (Qwen3.5), by layer position.
    gdn_weights: HashMap<usize, crate::gated_delta::GdnWeights>,
    /// LFM2 short-conv kernels per layer position: `(weights [hidden * L], L)` (NRT-3).
    shortconv_weights: HashMap<usize, (Vec<f32>, usize)>,
    gpu_q8: Option<GpuQ8Offload>,
    /// CAP-436: the known-answer kernel probe that ran when this model was mounted.
    mount_probe: nexus_ternary_kernels::mount_probe::MountProbeReport,
    /// CAP-436: why the GPU Q8 tensor was kept on the CPU (its known-answer probe failed), if it was.
    gpu_q8_probe_failure: Option<String>,
    /// Continuous-batching front end, when enabled (`serving.rs`).
    pub(crate) batcher: std::sync::OnceLock<crate::serving::BatchHandle>,
    prefix_cache: std::sync::Mutex<PrefixCache>,
    /// KV page format for new sessions (`crate::kv_store::KvStore` as u8); from `NEXUS_KV_DTYPE`, default f32.
    kv_store: std::sync::atomic::AtomicU8,
    /// SWP-R6: share of KV pages one decode step attends, percent (`0` = all); from `NEXUS_KV_PAGE_SELECT`.
    kv_page_select: std::sync::atomic::AtomicU8,
    /// AR-07: free out-of-window KV pages of sliding-window layers in new sessions; from `NEXUS_KV_SWA_RECLAIM`.
    swa_reclaim: std::sync::atomic::AtomicBool,
    /// RTM-6: measured verification pass time per width, shared by this model's sessions (adaptive drafting).
    width_costs: std::sync::Mutex<crate::spec_adaptive::CostTable>,
    /// RCR-5 part 2: verified adapters a request can name (`nexus_adapter`); bounded.
    pub(crate) adapter_library: std::sync::Mutex<crate::adapter_library::AdapterLibrary>,
    /// Native vision encoder (Gemma 3 SigLIP + projector), built on the first image a request carries; `Err` keeps
    /// the load failure so it is reported once per request instead of retried (NRT-1).
    vision: std::sync::OnceLock<std::result::Result<VisionTower, String>>,
    /// Native audio encoder (Voxtral), built on the first clip a request carries; `Err` keeps the load failure
    /// (NRT-8).
    audio: std::sync::OnceLock<std::result::Result<crate::audio_gemma3n::AudioTower, String>>,
    /// Native BERT-family text encoder (NRT-2b), built on the first text to embed; `Err` keeps the load failure.
    encoder: std::sync::OnceLock<std::result::Result<crate::encoder_bert::BertEncoder, String>>,
    /// LoRA adapter added on top of the frozen base inside every projection (`NRT-9`); `None` runs the base alone.
    adapter: std::sync::RwLock<Option<std::sync::Arc<crate::lora_overlay::LoraOverlay>>>,
    /// UNX-RUN-15 / NXLLM N3: an attached `draft-model` component. Greedy sessions that may speculate draft their
    /// next tokens with it and this engine verifies them, so the output equals plain greedy decoding.
    draft_model: std::sync::RwLock<Option<std::sync::Arc<NexusEngine>>>,
    /// UNX-RUN-15: `(rounds, proposed, accepted)` of draft-model speculation since start (diagnostics only).
    draft_counters: [std::sync::atomic::AtomicU64; 3],
    /// Dequantised `kv_b_proj` matrices of multi-head latent attention layers (NRT-3), with any adapter correction
    /// merged in, kept while their total stays under [`MLA_KV_B_CACHE_BYTES`]; larger models re-read them per token.
    mla_kv_b: std::sync::Mutex<(usize, HashMap<String, std::sync::Arc<Vec<f32>>>)>,
    /// RCR-5 part 3: merged `kv_b_proj` matrices for per-session adapters, keyed by `(update digest, tensor)`, under
    /// their own [`MLA_KV_B_CACHE_BYTES`] budget. Only adapters with a verified `.nxu` digest are cached (the digest
    /// fixes the content); entries of an adapter leave with it ([`Self::forget_session_adapter`]).
    mla_kv_b_session:
        std::sync::Mutex<(usize, HashMap<(String, String), std::sync::Arc<Vec<f32>>>)>,
    /// Neuro-Synaptic activation gate for dense FFN down projections (`NNS-1`); off unless `NEXUS_NNS_GATE` or
    /// [`NexusEngine::set_activation_gate`] turns it on.
    nns_gate: std::sync::RwLock<crate::neuro_gate::ActivationGate>,
    /// Input-major Q8_0 copies of FFN projections, built on first use by the `sdown` / `sffn` modes (`NNS-1b`).
    nns_input_major:
        std::sync::Mutex<HashMap<String, std::sync::Arc<crate::neuro_gate::InputMajorQ8>>>,
    /// NNS-3 expert mass (`None` = every routed expert runs, the default). See [`crate::neuro_gate::trim_experts`].
    nns_expert_mass: std::sync::RwLock<Option<f32>>,
    /// NNS-9 elastic precision (`None` = off, the default): cold routed experts run from 4-bit RAM copies.
    nns_elastic: std::sync::Mutex<Option<crate::neuro_elastic::ElasticExperts>>,
    /// NNS-9 part 2: the 2-bit expert sidecar. `.0` = `NEXUS_NNS_ELASTIC_SIDECAR` already consulted (lazily, on
    /// the first elastic expert, so engines without elastic precision never touch it).
    nns_elastic_sidecar: SidecarSlot,
    /// NNS-9 part 3 (opt-in): sidecar experts start cold until the first rebalance. `None` = read
    /// `NEXUS_NNS_ELASTIC_COLD_START` on first use.
    nns_elastic_cold_start: std::sync::Mutex<Option<bool>>,
    /// Bytes held by `nns_input_major`, kept under [`crate::neuro_gate::MAX_INPUT_MAJOR_CACHE_BYTES`] (NNS-2).
    nns_input_major_bytes: std::sync::atomic::AtomicUsize,
    /// NNS-5 low-rank FFN predictors, built per dense layer on first use of the `pred=<keep>` gate. `None` marks a
    /// layer that cannot use one (not Q8_0, cap reached, odd shape), so the build is not retried every token.
    nns_predictors: std::sync::Mutex<
        HashMap<usize, Option<std::sync::Arc<crate::neuro_predictor::FfnPredictor>>>,
    >,
    /// Bytes held by `nns_predictors`, kept under [`crate::neuro_predictor::MAX_PREDICTOR_CACHE_BYTES`] (CWE-400).
    nns_predictor_bytes: std::sync::atomic::AtomicUsize,
    /// NNS-5 trained predictors (`tpred`), per dense layer index; empty until `train_ffn_predictors` runs.
    nns_trained: std::sync::RwLock<
        HashMap<usize, std::sync::Arc<crate::neuro_trained_predictor::TrainedPredictor>>,
    >,
    /// NNS-5 FFN input capture for predictor training: off unless `set_ffn_capture(true)` (checked with one atomic
    /// load per layer, so the hot path pays nothing when off).
    nns_capture_on: std::sync::atomic::AtomicBool,
    /// Captured FFN inputs per dense layer index and their total bytes (capped, CWE-400).
    nns_capture: std::sync::Mutex<(HashMap<usize, Vec<f32>>, usize)>,
    /// Calibrated per-layer keep fractions used by `GateMode::Profile` (`NNS-1c`).
    nns_profile: std::sync::RwLock<Option<std::sync::Arc<crate::neuro_gate::GateProfile>>>,
    /// Samples collected during `calibrate_gate`: layer index -> (FFN input keeps, intermediate keeps).
    nns_calib: std::sync::Mutex<HashMap<usize, (Vec<f32>, Vec<f32>)>>,
    /// Near-duplicate frame reuse (NNS-11), off unless `NEXUS_NNS_FRAME_REUSE` or `set_frame_reuse`.
    nns_frames: std::sync::Mutex<crate::neuro_frame_reuse::FrameReuse>,
    /// Exact reuse cache of image soft tokens (NNS-4), keyed by SHA-256 of the decoded picture.
    reuse_images: crate::reuse_cache::ExactCache<std::sync::Arc<Vec<Vec<f32>>>>,
    /// NXDB-42: optional on-disk cache of image soft tokens in an NXDB folder (survives restarts), with this
    /// model's encoder id. Off (`None`) unless [`Self::attach_nxdb_encoder_cache`] is called.
    nxdb_images: std::sync::Mutex<Option<(String, nexus_nxdb::vision::EncoderCache)>>,
    /// Exact per-window cache of audio soft tokens (NNS-11), keyed by SHA-256 of the window's log-mel values.
    reuse_audio: crate::reuse_cache::ExactCache<std::sync::Arc<Vec<Vec<f32>>>>,
    /// Exact reuse cache of `embed_text` results (NNS-4), keyed by SHA-256 of the prompt text.
    reuse_texts: crate::reuse_cache::ExactCache<(Vec<f32>, usize, bool)>,
    /// LAT-A9: [`Self::pass_rule`], decided once (it summed every manifest tensor on each forward call, which is once
    /// per decode step and ~44k tensors on the 671B). The manifest and RAM size never change for a loaded engine, so
    /// the cached answer is the same answer.
    pass_rule: std::sync::OnceLock<crate::prompt_blocks::PassRule>,
    /// DRV-6 (opt-in, `NEXUS_ORDERED_READER`): one background reader that pages the next layer's weights in, in
    /// file order. Started on first use; `None` inside = off. Shut down in `Drop` before `file` is unmapped.
    ordered_reader: std::sync::OnceLock<Option<crate::ordered_reader::OrderedReader>>,
    /// BSL-9 / BSL-10 (opt-in, `NEXUS_EXPERT_TIER` / `NEXUS_EXPERT_TRACE`): the decaying hot-expert tier and the
    /// routing trace. Decided on the first MoE routing step; `None` inside = both off.
    expert_tier: std::sync::OnceLock<Option<std::sync::Mutex<ExpertTierRuntime>>>,
    /// BSL-13: lossy route tail skip settings (`NEXUS_ROUTE_TAIL_SKIP`, read once), `None` = off (default).
    route_tail: std::sync::OnceLock<Option<crate::route_tail::RouteTailConfig>>,
    /// BSL-13 counters.
    route_tail_counters: crate::route_tail::RouteTailCounters,
    /// BSL-4 step 2b: the MTP block as a layer descriptor (`mtp.*` tensors), when the model has a usable one.
    mtp_layer: std::sync::OnceLock<Option<LayerDescriptor>>,
    /// The runtime's saved `speculative_decoding` setting ([`NexusEngine::set_saved_speculation`]); it counts only
    /// while `NEXUS_SPECULATIVE` is not set.
    saved_speculation: std::sync::atomic::AtomicBool,
}

/// BSL-9: the tier policy plus what the engine needs to act on it.
pub(crate) struct ExpertTierRuntime {
    policy: Option<crate::expert_tier::TierPolicy>,
    release: bool,
    trace: Option<crate::expert_tier::RoutingTrace>,
}

impl Drop for NexusEngine {
    /// Stops the DRV-6 ordered reader before the fields (and with them the weight mapping) are dropped.
    ///
    /// # Security
    /// The reader thread holds raw addresses into `file`'s mapping; joining it here, before field drop, is what keeps
    /// those addresses valid for its whole life (CWE-416).
    fn drop(&mut self) {
        if let Some(Some(r)) = self.ordered_reader.get_mut() {
            r.shutdown();
        }
    }
}

/// Upper bound on the dequantised MLA `kv_b_proj` cache (NRT-3). DeepSeek-V2-Lite needs about 216 MiB for all 27
/// layers; the 671B needs about 4 GiB, so it reads each layer's matrix when the token reaches it instead.
const MLA_KV_B_CACHE_BYTES: usize = 1 << 30;

/// The native vision encoder of a model (NRT-1, NRT-5), chosen by the projector type.
pub(crate) enum VisionTower {
    /// SigLIP with the Gemma 3 or Idefics3 projector: a fixed number of tokens per picture.
    Siglip(crate::vision_gemma3::Gemma3Vision),
    /// Qwen2-VL: dynamic resolution, a `rows x cols` token grid per picture.
    Qwen2Vl(crate::vision_qwen2vl::Qwen2VlVision),
    /// Pixtral (PRC-18): one token per patch of a size-dependent grid, `[IMG_BREAK]` after every row but the last.
    Pixtral(crate::vision_pixtral::PixtralVision),
}

/// NRT-5 multimodal RoPE for one token: rotary pair `i` (NeoX split-half pairing over `spec.rope_dim`) takes its
/// position from axis `t`, `h` or `w` by `sections` (counted in pairs, Hugging Face `apply_multimodal_rotary_pos_emb`).
/// Implemented as three ordinary rotations whose pairs are then picked per section, so every pair gets exactly the
/// rotation `rope_apply` gives at that position. With all three positions equal it is `rope_apply` itself.
///
/// # Security
/// Section sizes must add up to the rotary pairs (checked here as well as at conversion, CWE-129); lengths are
/// checked by `rope_apply` (CWE-125).
///
/// `interleaved` (Qwen3-VL, PRC-18): pair `i` takes axis `h` when `i % 3 == 1 && i < 3 * sections[1]`, axis `w` when
/// `i % 3 == 2 && i < 3 * sections[2]`, axis `t` otherwise (Hugging Face `apply_interleaved_mrope`).
fn mrope_apply(
    vec: &mut [f32],
    heads: usize,
    p: [usize; 3],
    sections: [usize; 3],
    interleaved: bool,
    spec: &RopeSpec<'_>,
) -> Result<()> {
    if p[0] == p[1] && p[1] == p[2] {
        return Ok(rope_apply(vec, heads, p[0], spec)?);
    }
    let half = spec.rope_dim / 2;
    if sections.iter().sum::<usize>() != half || spec.interleaved {
        return Err(RuntimeError::Format(
            "M-RoPE sections do not match the rotary size".into(),
        ));
    }
    let mut rotated: Vec<Vec<f32>> = Vec::with_capacity(3);
    for &axis_pos in &p {
        let mut r = vec.to_vec();
        rope_apply(&mut r, heads, axis_pos, spec)?;
        rotated.push(r);
    }
    for h in 0..heads {
        let base = h * spec.head_dim;
        for i in 0..half {
            let axis = if interleaved {
                if i % 3 == 1 && i < 3 * sections[1] {
                    1
                } else if i % 3 == 2 && i < 3 * sections[2] {
                    2
                } else {
                    0
                }
            } else if i < sections[0] {
                0
            } else if i < sections[0] + sections[1] {
                1
            } else {
                2
            };
            vec[base + i] = rotated[axis][base + i];
            vec[base + i + half] = rotated[axis][base + i + half];
        }
    }
    Ok(())
}

/// A run of image soft tokens inside a prompt: `embeds.len()` positions starting at prompt index `start`, fed to
/// the model as embeddings (not token ids) with bidirectional attention among themselves.
#[derive(Debug, Clone)]
pub struct ImageSpan {
    pub start: usize,
    pub embeds: Vec<Vec<f32>>,
    /// NRT-5: the merged token grid `(rows, cols)` of a dynamic-resolution picture (Qwen2-VL), which gives its
    /// tokens their M-RoPE positions. `None` for fixed-size encoders.
    pub grid: Option<(usize, usize)>,
    /// PRC-18 Qwen3-VL DeepStack: for text layer `k` (`k < deepstack.len()`), one vector per picture token, added to
    /// that token's residual stream after layer `k`. Empty for every other model.
    pub deepstack: Vec<Vec<Vec<f32>>>,
}

/// Opens the text model inside a compiled container (`.nexus`, `.nxm` or `.dbrt`). Answers the model and whether its
/// weights were already checked tensor by tensor (a `.dbrt` file carries no digest over the whole payload).
///
/// `check` = `true` reads and checks every weight of a `.dbrt` file before it is handed out. A caller that only looks
/// at names and shapes passes `false`.
///
/// # Errors
/// A malformed container, one without weights for text generation, or a weight that does not match its digest.
///
/// # Security
/// SHA-256 of every weight extent before first use (CWE-345, NIST SI-7); the engine loader passes `false` only when
/// the operator turned weight verification off (`NEXUS_VERIFY_WEIGHTS=0`, trusted files).
pub(crate) fn open_container(path: &Path, check: bool) -> Result<(NexusFile, bool)> {
    match nexus_ollama::UniversalContainer::open(path)? {
        nexus_ollama::UniversalContainer::NexusV1 { file, .. } => Ok((file, false)),
        // DBRT-NX-1: a `.dbrt` file is verified per tensor (it carries no `.nexus` payload digest).
        nexus_ollama::UniversalContainer::Dbrt(m) => {
            if check {
                m.verify_tensors()?;
            }
            Ok((m.into_file(), true))
        }
        nexus_ollama::UniversalContainer::NxmV2(nxm) => match nxm.embedded_nexus {
            Some(file) => Ok((file, false)),
            None => {
                // RRB-013: a v2.1 composite may pack a `.nexus` text model as one of its components. A plain v2 file
                // has no composite directory and keeps the message below; a damaged composite says what is wrong.
                let composite = serde_json::from_str::<serde_json::Value>(&nxm.seg0_superblock_json)
                    .is_ok_and(|v| v["nxm_profile"] == "2.1-composite");
                if composite {
                    if let Some(file) =
                        nexus_ollama::composite_v21::open_runnable_component(path, check)?
                    {
                        // `check` hashed every byte of the component, so the payload is not hashed again.
                        return Ok((file, check));
                    }
                }
                Err(RuntimeError::InvalidInput(format!(
                    "Model '{}' uses .nxm v2 Micro-Cell metadata without compiled text-generation weights (inspect via /nexus/models/inspect or compile with `nexus-ollama compile --format nxm-v2`)",
                    path.display()
                )))
            }
        },
        nexus_ollama::UniversalContainer::SafetensorsNx { .. } => Err(RuntimeError::InvalidInput(format!(
            "Model '{}' is a raw SafeTensors-NX tensor shard without a compiled runtime manifest; compile with `nexus-ollama compile` first",
            path.display()
        ))),
    }
}

/// Weight verification at load is ON unless `NEXUS_VERIFY_WEIGHTS` is `0`, `off` or `false`.
fn verify_weights_enabled() -> bool {
    !matches!(
        std::env::var("NEXUS_VERIFY_WEIGHTS")
            .ok()
            .as_deref()
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("0" | "off" | "false")
    )
}

impl NexusEngine {
    /// RTM-6: the verification pass time per width (ms, index = width, 0 = not measured) this model's sessions
    /// have measured so far with adaptive drafting on.
    pub fn width_costs(&self) -> crate::spec_adaptive::CostTable {
        *self.width_costs.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// RTM-6 (PRC-45b): seeds this model's shared width-cost table from a stored measurement (milliseconds per
    /// width, e.g. `fit_card::width_cost_table` of a measured card), so the first adaptive session skips its probes.
    /// Only finite, positive entries under 10 minutes are taken; existing measurements of this process are kept.
    ///
    /// # Security
    /// Values are range-checked (CWE-20); they only steer draft length, never sizes or memory.
    pub fn seed_width_costs(&self, table: &crate::spec_adaptive::CostTable) {
        let mut shared = self.width_costs.lock().unwrap_or_else(|p| p.into_inner());
        for (w, &ms) in table.iter().enumerate().skip(1) {
            if shared[w] == 0.0 && ms.is_finite() && ms > 0.0 && ms < 600_000.0 {
                shared[w] = ms;
            }
        }
    }

    /// Opens a `.nexus` v1 model container zero-copy via `memmap2`, probes host
    /// hardware, plans layer tiering, and prepares norm/SSM parameter views.
    ///
    /// # Arguments
    /// * `path` - Filesystem path to the `.nexus` v1 binary model.
    /// * `ram_budget_mb` - Optional explicit RAM budget in MiB for [`TierPlanner`].
    ///
    /// # Security
    /// Delegates header bounds and FIPS 180-4 manifest SHA-256 verification to
    /// [`NexusFile::open`] before inspecting any tensors (`CWE-125`, `NIST SC-13`).
    pub fn load(path: impl AsRef<Path>, ram_budget_mb: Option<u64>) -> Result<Self> {
        Self::load_universal(path, ram_budget_mb)
    }

    /// Unified loader (`UNX-FMT-02`, Consolidation Stage 2.1) that sniffs container magic
    /// bytes (`NEXUS\x00\x01\x00` vs `NXM\x00\x02\x00\x00\x00` vs `SafeTensors-NX`) via a
    /// single file handle and maps executable model weights zero-copy.
    pub fn load_universal(path: impl AsRef<Path>, ram_budget_mb: Option<u64>) -> Result<Self> {
        let path_ref = path.as_ref();
        // NFL-1: GGUF files, Ollama / LM Studio models and safetensors checkpoints load directly, with no
        // conversion step and no external runtime. `.nexus` / `.nxm` files take the path below.
        if let Some(file) = crate::direct_load::open_if_direct(path_ref)? {
            return Self::from_nexus_file(file, ram_budget_mb);
        }
        let (file, verified_per_tensor) = open_container(path_ref, verify_weights_enabled())?;
        // SECURITY: weights are verified against the payload SHA-256 recorded by the compiler before first use, so a
        // flipped byte fails closed instead of silently producing wrong output (CWE-345, NIST SI-7). Files from older
        // compilers carry no digest: they still load, with a warning. Setting NEXUS_VERIFY_WEIGHTS=0 skips the check
        // (INSECURE, trusted local files only); the cost is one sequential read of the model file.
        if verify_weights_enabled() && !verified_per_tensor {
            match file.verify_payload_digest()? {
                nexus_ollama::nexus_format::PayloadVerification::Verified => {}
                nexus_ollama::nexus_format::PayloadVerification::NotRecorded => eprintln!(
                    "[nexus-runtime] warning: '{}' records no payload digest (older compiler); weights were not verified. Recompile to enable verification.",
                    path_ref.display()
                ),
            }
        }
        let engine = Self::from_nexus_file(file, ram_budget_mb)?;
        engine.autoload_nxn(path_ref);
        engine.autoload_hot_expert_cache();
        Ok(engine)
    }

    /// Loads the `.nxn` profile that `NEXUS_NNS_NXN` names for this model (NNS-6 auto-loading). Off unless the
    /// variable is set. Never fails the model load and never turns the gate on (NNS-D3): a missing, refused or
    /// untrusted file prints one warning with its refusal code and the model runs without the profile.
    ///
    /// # Security
    /// The file is untrusted input: size-capped read, then [`Self::load_nxn`] (signature by a trusted key, base
    /// digest, strict layout; NNS-SR-3). Trust is this installation's existing update key plus the ids an operator
    /// lists in `NEXUS_NNS_NXN_TRUST`; a malformed trust list trusts nobody (CWE-20, CWE-345).
    fn autoload_nxn(&self, model: &Path) {
        let Some(nxn_path) =
            crate::nxn::autoload_path(std::env::var(crate::nxn::ENV_NXN).ok().as_deref(), model)
        else {
            return;
        };
        let outcome = crate::nxn::autoload_trusted_keys().and_then(|trusted| {
            let bytes = crate::nxn::read_capped(&nxn_path)?;
            self.load_nxn(&bytes, &trusted).map_err(|e| e.to_string())
        });
        // SECURITY: the log names the file and the refusal code only, no contents (CWE-532); a refused profile is
        // an audit event (NIST AU-2).
        match outcome {
            Ok(p) => eprintln!(
                "[nexus-runtime] loaded .nxn profile '{}' (signer {}, suggested {}); the gate stays off until set",
                nxn_path.display(),
                p.key_id,
                p.suggestion.gate_setting()
            ),
            Err(e) => eprintln!(
                "[nexus-runtime] warning: .nxn profile '{}' not loaded: {e}",
                nxn_path.display()
            ),
        }
    }

    /// Builds an engine over a model opened directly from a GGUF / safetensors source (`NFL-1`, see
    /// [`crate::direct_load`]).
    pub fn from_direct_file(file: NexusFile, ram_budget_mb: Option<u64>) -> Result<Self> {
        Self::from_nexus_file(file, ram_budget_mb)
    }

    fn from_nexus_file(file: NexusFile, ram_budget_mb: Option<u64>) -> Result<Self> {
        // CAP-436: known-answer micro-probe of the kernels this process will use, on every mount.
        // SECURITY (NIST SI-6, SC-24): a SIMD mismatch switches the process to the verified scalar
        // kernels; a scalar mismatch refuses the mount instead of serving wrong numbers.
        let mount_probe = nexus_ternary_kernels::mount_probe::probe_on_mount();
        if !mount_probe.mount_allowed() {
            return Err(RuntimeError::InvalidInput(format!(
                "kernel self-test failed on this machine (known-answer probe: {:?}); refusing to mount the model",
                mount_probe.mismatches
            )));
        }
        nexus_ollama::nexus_format::validate_stop_sequences(
            &file.manifest().tokenizer.stop_sequences,
        )
        .map_err(|e| RuntimeError::Format(format!("invalid model stop sequences: {e}")))?;
        let hardware = HardwareProfile::probe_cached();
        let tier_plan = TierPlanner::plan(&hardware, ram_budget_mb, file.manifest());
        let tokenizer = RuntimeTokenizer::from_manifest(
            &file.manifest().tokenizer,
            file.manifest().architecture.vocab_size,
        );
        if !tokenizer.chat_renderer_ready() {
            return Err(RuntimeError::Format(
                "qwen3-coder chat renderer requires a GPT-2 byte vocabulary with <|im_start|> and <|im_end|> tokens".into(),
            ));
        }

        let arch = &file.manifest().architecture;
        // Gemma 4 dense runs natively (MA-23 follow-up); the converter refuses the E2B/E4B and MoE variants, and a
        // manifest without the Gemma 4 variant fields (written by an older converter) is refused here.
        if arch.family == "gemma4" && !arch.variant.v_norm {
            return Err(RuntimeError::Format(
                "this Gemma 4 file was converted by an older version; convert it again".into(),
            ));
        }
        if arch.family == "qwen3moe" || arch.family == "qwen3" {
            for layer in &file.manifest().layers {
                for role in ["q_norm", "k_norm"] {
                    if !layer.tensors.contains_key(role) {
                        return Err(RuntimeError::Format(format!(
                            "{} layer {} missing required {role}; recompile the model with a compiler that maps Q/K norms",
                            arch.family, layer.index
                        )));
                    }
                }
            }
        }
        if arch.hidden_size == 0 || arch.vocab_size == 0 {
            return Err(RuntimeError::Format(format!(
                "invalid model dimensions: hidden_size={}, vocab_size={}",
                arch.hidden_size, arch.vocab_size
            )));
        }

        // Pre-load small 1D RMSNorm vectors (each is only `hidden_size * 4` bytes).
        let mut norm_cache = HashMap::new();
        if file.tensor_entry("output_norm.weight").is_some() {
            let out_norm = file.read_tensor_f32("output_norm.weight")?;
            // SECURITY: fail fast on zeroed or non-finite output norms (e.g., corrupted/truncated GGUF blobs
            // such as zero-tailed Ollama downloads) instead of silently emitting uniform `1/vocab` logits (CWE-754).
            if out_norm.is_empty() || !out_norm.iter().any(|v| v.is_finite() && *v != 0.0) {
                return Err(RuntimeError::Format(
                    "output_norm.weight is all zeros or non-finite (corrupted or zero-tailed model blob); verify SHA-256 and re-download the model".into(),
                ));
            }
            norm_cache.insert("output_norm.weight".to_string(), out_norm);
        }

        // SECURITY: refuse model semantics this engine cannot execute instead of running something else (CWE-754).
        let variant = &arch.variant;
        if let Some(act) = variant.expert_activation.as_deref() {
            let params_ok = variant
                .expert_activation_params
                .is_some_and(|(a, l)| a.is_finite() && a > 0.0 && l.is_finite() && l > 0.0);
            if act != "swiglu_oai" || !params_ok {
                return Err(RuntimeError::Format(format!(
                    "unsupported expert activation '{act}' in the model manifest"
                )));
            }
        }
        if let Some(act) = variant.ffn_activation.as_deref() {
            if act != "gelu_tanh" {
                return Err(RuntimeError::Format(format!(
                    "unsupported MLP activation '{act}' in the model manifest"
                )));
            }
        }
        if variant.sliding_window == Some(0) || variant.sliding_window_pattern == Some(0) {
            return Err(RuntimeError::Format(
                "invalid sliding-window settings".into(),
            ));
        }
        for (name, val) in [
            ("rope_freq_scale", variant.rope_freq_scale),
            ("rope_attn_factor", variant.rope_attn_factor),
            ("rope_theta_local", variant.rope_theta_local),
            ("attn_scale", variant.attn_scale),
            ("attn_softcap", variant.attn_softcap),
            ("final_softcap", variant.final_softcap),
            ("embed_scale", variant.embed_scale),
            ("residual_scale", variant.residual_scale),
            ("logit_scale", variant.logit_scale),
        ] {
            if val.is_some_and(|v| !v.is_finite() || v <= 0.0) {
                return Err(RuntimeError::Format(format!(
                    "invalid {name} in the model manifest"
                )));
            }
        }
        // NRT-3: multi-head latent attention and DeepSeek routing. SECURITY: geometry bounds and every required tensor
        // role are checked before the first token, so a crafted manifest fails closed (CWE-754, CWE-400).
        if let Some(mla) = &variant.mla {
            mla.validate(arch.head_dim)
                .map_err(|e| RuntimeError::Format(format!("invalid MLA settings: {e}")))?;
            for layer in &file.manifest().layers {
                if !matches!(
                    layer.kind,
                    LayerKind::AttentionMlp | LayerKind::AttentionMoe
                ) {
                    continue;
                }
                let q_roles: &[&str] = if mla.q_lora_rank.is_some() {
                    &["q_a_proj", "q_a_norm", "q_b_proj"]
                } else {
                    &["q_proj"]
                };
                for role in q_roles.iter().chain(&[
                    "kv_a_proj_with_mqa",
                    "kv_a_norm",
                    "kv_b_proj",
                    "o_proj",
                ]) {
                    if !layer.tensors.contains_key(*role) {
                        return Err(RuntimeError::Format(format!(
                            "MLA layer {} is missing its '{role}' tensor",
                            layer.index
                        )));
                    }
                }
            }
        }
        if let Some(r) = &variant.moe_routing {
            let experts = arch.num_experts.unwrap_or(0);
            let groups_ok = match r.groups {
                None => true,
                Some((g, k)) => g > 1 && k >= 1 && k <= g && experts.is_multiple_of(g),
            };
            if !matches!(r.gating.as_str(), "softmax" | "sigmoid")
                || !r.scale.is_finite()
                || r.scale <= 0.0
                || !groups_ok
            {
                return Err(RuntimeError::Format(
                    "unsupported MoE routing settings in the model manifest".into(),
                ));
            }
        }
        let rot_dim = variant.rope_dim.unwrap_or(arch.head_dim);
        if [variant.global_head_dim, variant.global_kv_heads].contains(&Some(0))
            || variant
                .global_head_dim
                .is_some_and(|d| d % 2 != 0 || d > 4096)
        {
            return Err(RuntimeError::Format(
                "invalid global-layer attention geometry".into(),
            ));
        }
        if arch.num_attention_heads > 0
            && (rot_dim == 0 || rot_dim & 1 != 0 || rot_dim > arch.head_dim)
        {
            return Err(RuntimeError::Format(format!(
                "invalid rotary dimension {rot_dim} for head_dim {}",
                arch.head_dim
            )));
        }
        // LongRoPE (Phi-3 128K, Phi-4-mini) ships a short factor set, valid up to the original training context, and
        // a long one. A sequence must use ONE set for all of its positions (the cached keys were rotated with it), so
        // the short set is used and positions are limited to the original context, unless NEXUS_ROPE_LONG=1 selects
        // the long set for the whole declared context (better for long documents, slightly worse for short chats).
        let long_rope = std::env::var("NEXUS_ROPE_LONG").ok().as_deref() == Some("1");
        let (factor_name, rope_ctx_limit) =
            if file.tensor_entry("rope_factors_short.weight").is_some() {
                if long_rope {
                    ("rope_factors_long.weight", None)
                } else {
                    ("rope_factors_short.weight", variant.rope_original_ctx)
                }
            } else {
                ("rope_freqs.weight", None)
            };
        // Gemma 4's proportional-RoPE divisors cover the global layers' head (`global_head_dim`).
        let factor_dim = if variant.rope_factors_global_only {
            variant.global_head_dim.unwrap_or(rot_dim)
        } else {
            rot_dim
        };
        let rope_factors = if file.tensor_entry(factor_name).is_some() {
            let factors = file.read_tensor_f32(factor_name)?;
            if factor_dim == 0
                || factors.len() != factor_dim / 2
                || factors.iter().any(|v| !v.is_finite() || *v <= 0.0)
            {
                return Err(RuntimeError::Format(format!(
                    "invalid {factor_name} tensor"
                )));
            }
            Some(factors)
        } else if factor_name != "rope_freqs.weight" {
            return Err(RuntimeError::Format(format!(
                "missing {factor_name} tensor"
            )));
        } else {
            None
        };

        // NRT-3 Gemma 4 E2B/E4B: per-layer embeddings and KV-shared layers.
        // SECURITY: every shape is checked here, before any token is run, so the per-token code can index the
        // per-layer slices without overflow (CWE-125, CWE-20, NIST SI-10).
        let n_layers = file.manifest().layers.len();
        if let Some(p) = variant.ple_dim {
            let lp = p
                .checked_mul(n_layers)
                .filter(|&x| p > 0 && p <= 4096 && x > 0);
            let lp =
                lp.ok_or_else(|| RuntimeError::Format("invalid per-layer embedding width".into()))?;
            let shape = |name: &str| file.tensor_entry(name).map(|e| e.shape.clone());
            let want = |name: &str, dims: &[usize]| -> Result<()> {
                if shape(name).as_deref() == Some(dims) {
                    Ok(())
                } else {
                    Err(RuntimeError::Format(format!(
                        "per-layer embedding tensor '{name}' is missing or has the wrong shape"
                    )))
                }
            };
            want("per_layer_token_embd.weight", &[arch.vocab_size, lp]).or_else(|_| {
                // The table may hold fewer rows than the padded vocabulary; never more.
                match shape("per_layer_token_embd.weight") {
                    Some(d)
                        if d.len() == 2 && d[1] == lp && d[0] > 0 && d[0] <= arch.vocab_size =>
                    {
                        Ok(())
                    }
                    _ => Err(RuntimeError::Format(
                        "per-layer embedding table has the wrong shape".into(),
                    )),
                }
            })?;
            want("per_layer_model_proj.weight", &[lp, arch.hidden_size])?;
            want("per_layer_proj_norm.weight", &[p])?;
            norm_cache.insert(
                "per_layer_proj_norm.weight".to_string(),
                file.read_tensor_f32("per_layer_proj_norm.weight")?,
            );
            for layer in &file.manifest().layers {
                let role = |r: &str| layer.tensors.get(r).map(|n| n.as_str());
                let ok = role("ple_gate").and_then(shape).as_deref()
                    == Some(&[p, arch.hidden_size][..])
                    && role("ple_proj").and_then(shape).as_deref()
                        == Some(&[arch.hidden_size, p][..])
                    && role("ple_post_norm").and_then(shape).as_deref()
                        == Some(&[arch.hidden_size][..]);
                if !ok {
                    return Err(RuntimeError::Format(format!(
                        "layer {} lacks its per-layer embedding tensors or they have the wrong shape",
                        layer.index
                    )));
                }
            }
        }
        if let Some(first) = variant.kv_shared_from {
            if first < 2 || first >= n_layers {
                return Err(RuntimeError::Format("invalid first KV-shared layer".into()));
            }
            for (pos, layer) in file.manifest().layers.iter().enumerate() {
                let own = layer.tensors.contains_key("k_proj");
                // SECURITY: a shared layer must not carry K/V (they would be ignored) and must read a layer of its
                // own kind that keeps a cache; anything else is refused (CWE-754).
                let src_ok = match variant.kv_source_layer(layer.index) {
                    Some(src) if src == layer.index => own,
                    Some(src) => {
                        !own && src < pos
                            && file.manifest().layers[src].tensors.contains_key("k_proj")
                            && variant.is_sliding_layer(src)
                                == variant.is_sliding_layer(layer.index)
                    }
                    None => false,
                };
                if layer.index != pos || !src_ok {
                    return Err(RuntimeError::Format(format!(
                        "layer {} has an invalid shared-KV layout",
                        layer.index
                    )));
                }
            }
        }

        // PRC-21b: Gemma 3n AltUp geometry and every per-layer tensor shape, checked before any token runs.
        gemma3n::validate_altup(&file)?;
        let mut ssm_weights = HashMap::new();
        let mut mamba2_weights = HashMap::new();
        let mut gdn_weights = HashMap::new();
        let mut shortconv_weights = HashMap::new();
        for (layer_pos, layer) in file.manifest().layers.iter().enumerate() {
            for role in [
                "attn_norm",
                "ffn_norm",
                "post_attn_norm",
                "post_ffn_norm",
                "ssm_norm",
                "q_norm",
                "k_norm",
                "q_bias",
                "k_bias",
                "v_bias",
                "o_bias",
                "gate_bias",
                "up_bias",
                "down_bias",
                "attn_sinks",
                "router_bias",
                "out_scale",
                "ple_post_norm",
                "q_a_norm",
                "kv_a_norm",
                "expert_select_bias",
                "shared.gate_inp",
                "router_scale",
                "expert_scale",
                "pre_ffn_norm_2",
                "post_ffn_norm_1",
                "post_ffn_norm_2",
                // PRC-21b Gemma 3n: AltUp router norm, correction scale and 4x4 / 16x4 coefficient tables, Laurel norm.
                "altup_router_norm",
                "altup_correct_scale",
                "altup_predict_coef",
                "altup_correct_coef",
                "laurel_post_norm",
            ] {
                if let Some(tname) = layer.tensors.get(role) {
                    if !norm_cache.contains_key(tname) {
                        norm_cache.insert(tname.clone(), file.read_tensor_f32(tname)?);
                    }
                }
            }
            // NRT-3 Gemma 4 26B-A4B: a layer with `pre_ffn_norm_2` runs the dense MLP and the expert block side by
            // side. SECURITY: every vector it reads is checked against the hidden size and the router's expert count
            // here, and every routed expert's three projections must exist, so the token path can index them without
            // overflow and a half-converted file is refused before any token runs (CWE-125, CWE-754, NIST SI-10).
            if layer.tensors.contains_key("pre_ffn_norm_2") {
                let bad = |what: &str| {
                    RuntimeError::Format(format!("Gemma 4 MoE layer {}: {what}", layer.index))
                };
                let vec_len = |role: &str| -> Result<usize> {
                    let name = layer
                        .tensors
                        .get(role)
                        .ok_or_else(|| bad(&format!("missing '{role}'")))?;
                    Ok(norm_cache.get(name).map_or(0, Vec::len))
                };
                let h = arch.hidden_size;
                for role in [
                    "ffn_norm",
                    "post_ffn_norm",
                    "post_ffn_norm_1",
                    "pre_ffn_norm_2",
                    "post_ffn_norm_2",
                    "router_scale",
                ] {
                    if vec_len(role)? != h {
                        return Err(bad(&format!("'{role}' does not match the hidden size")));
                    }
                }
                for role in ["gate_proj", "up_proj", "down_proj"] {
                    if !layer.tensors.contains_key(role) {
                        return Err(bad(&format!("missing dense '{role}'")));
                    }
                }
                let router = layer
                    .tensors
                    .get("router")
                    .ok_or_else(|| bad("missing 'router'"))?;
                let rshape = file
                    .tensor_entry(router)
                    .map(|e| e.shape.clone())
                    .unwrap_or_default();
                let n_exp = match rshape.as_slice() {
                    [e, cols] if *cols == h && *e > 0 && *e <= 4096 => *e,
                    _ => return Err(bad("router shape is not [experts, hidden]")),
                };
                if vec_len("expert_scale")? != n_exp {
                    return Err(bad("'expert_scale' does not match the expert count"));
                }
                for e in 0..n_exp {
                    for part in ["gate_proj", "up_proj", "down_proj"] {
                        if !layer.tensors.contains_key(&format!("expert.{e}.{part}")) {
                            return Err(bad(&format!("expert {e} has no {part}")));
                        }
                    }
                }
            }
            // gpt-oss per-expert biases (`expert.{e}.{gate,up,down}_bias`, MA-24): small vectors, kept in RAM.
            for (role, tname) in &layer.tensors {
                if role.starts_with("expert.")
                    && role.ends_with("_bias")
                    && !norm_cache.contains_key(tname)
                {
                    norm_cache.insert(tname.clone(), file.read_tensor_f32(tname)?);
                }
            }
            if layer.kind == LayerKind::MambaSsm {
                let sw = load_ssm_layer_weights(&file, layer)?;
                ssm_weights.insert(layer_pos, sw);
            }
            if layer.kind == LayerKind::Mamba2 {
                mamba2_weights.insert(layer_pos, load_mamba2_layer_weights(&file, layer)?);
            }
            if layer.kind == LayerKind::GatedDeltaNet {
                gdn_weights.insert(layer_pos, load_gdn_layer_weights(&file, layer)?);
            }
            if layer.kind == LayerKind::ShortConv {
                shortconv_weights.insert(layer_pos, load_shortconv_layer_weights(&file, layer)?);
            }
        }
        // BSL-4 step 2b: the MTP block's small vectors (norms), present only when it was kept at load (`NEXUS_MTP`).
        let mtp_vectors: Vec<String> = file
            .manifest()
            .tensors
            .iter()
            .filter(|t| t.name.starts_with("mtp.") && t.shape.len() == 1)
            .map(|t| t.name.clone())
            .collect();
        for name in mtp_vectors {
            norm_cache.insert(name.clone(), file.read_tensor_f32(&name)?);
        }

        Ok(Self {
            file,
            tokenizer,
            hardware,
            tier_plan,
            norm_cache,
            rope_factors,
            rope_ctx_limit,
            ssm_weights,
            mamba2_weights,
            gdn_weights,
            shortconv_weights,
            gpu_q8: None,
            mount_probe,
            gpu_q8_probe_failure: None,
            batcher: std::sync::OnceLock::new(),
            prefix_cache: std::sync::Mutex::new(PrefixCache::from_env()),
            kv_page_select: std::sync::atomic::AtomicU8::new(
                crate::kv_page_select::percent_from_env(),
            ),
            kv_store: std::sync::atomic::AtomicU8::new(
                crate::kv_store::KvStore::from_env().as_u8(),
            ),
            swa_reclaim: std::sync::atomic::AtomicBool::new(swa_reclaim_enabled()),
            width_costs: std::sync::Mutex::new([0.0; crate::spec_adaptive::MAX_WIDTH + 1]),
            adapter_library: std::sync::Mutex::new(Default::default()),
            vision: std::sync::OnceLock::new(),
            audio: std::sync::OnceLock::new(),
            encoder: std::sync::OnceLock::new(),
            adapter: std::sync::RwLock::new(None),
            draft_model: std::sync::RwLock::new(None),
            draft_counters: Default::default(),
            mla_kv_b: std::sync::Mutex::new((0, HashMap::new())),
            mla_kv_b_session: std::sync::Mutex::new((0, HashMap::new())),
            nns_gate: std::sync::RwLock::new(crate::neuro_gate::ActivationGate::from_env()),
            nns_input_major: std::sync::Mutex::new(HashMap::new()),
            nns_input_major_bytes: std::sync::atomic::AtomicUsize::new(0),
            nns_predictors: std::sync::Mutex::new(HashMap::new()),
            nns_predictor_bytes: std::sync::atomic::AtomicUsize::new(0),
            nns_trained: std::sync::RwLock::new(HashMap::new()),
            nns_capture_on: std::sync::atomic::AtomicBool::new(false),
            nns_capture: std::sync::Mutex::new((HashMap::new(), 0)),
            nns_expert_mass: std::sync::RwLock::new(crate::neuro_gate::expert_mass_from_env()),
            nns_elastic_sidecar: std::sync::Mutex::new((false, None)),
            nns_elastic_cold_start: std::sync::Mutex::new(None),
            nns_elastic: std::sync::Mutex::new(
                crate::neuro_elastic::setting_from_env()
                    .map(|(b, bits)| crate::neuro_elastic::ElasticExperts::new(b).with_bits(bits)),
            ),
            nns_profile: std::sync::RwLock::new(None),
            nns_calib: std::sync::Mutex::new(HashMap::new()),
            nns_frames: std::sync::Mutex::new(crate::neuro_frame_reuse::FrameReuse::new(
                crate::neuro_frame_reuse::tolerance_from_env(),
            )),
            reuse_images: crate::reuse_cache::ExactCache::new(
                crate::reuse_cache::DEFAULT_IMAGE_CACHE_BYTES,
                crate::reuse_cache::MAX_ENTRIES,
                crate::reuse_cache::enabled_from_env(),
            ),
            nxdb_images: std::sync::Mutex::new(None),
            reuse_audio: crate::reuse_cache::ExactCache::new(
                crate::reuse_cache::DEFAULT_AUDIO_CACHE_BYTES,
                crate::reuse_cache::MAX_ENTRIES,
                crate::reuse_cache::enabled_from_env(),
            ),
            reuse_texts: crate::reuse_cache::ExactCache::new(
                crate::reuse_cache::DEFAULT_TEXT_CACHE_BYTES,
                crate::reuse_cache::MAX_ENTRIES,
                crate::reuse_cache::enabled_from_env(),
            ),
            pass_rule: std::sync::OnceLock::new(),
            ordered_reader: std::sync::OnceLock::new(),
            expert_tier: std::sync::OnceLock::new(),
            route_tail: std::sync::OnceLock::new(),
            route_tail_counters: Default::default(),
            mtp_layer: std::sync::OnceLock::new(),
            saved_speculation: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Enable experimental strict GPU execution for one named Q8 matrix.
    ///
    /// This is a hybrid CPU/GPU path, not full GPU inference. The selected
    /// tensor is uploaded lazily on its first use and reused thereafter; all
    /// other matvecs remain CPU. GPU errors are returned without CPU fallback.
    pub fn with_gpu_q8(mut self, options: GpuQ8Options) -> Result<Self> {
        let offload = GpuQ8Offload::new(&self.file, options)?;
        // CAP-436: known-answer probe of the GPU Q8 kernel on this adapter before any model tensor
        // uses it. The operator already enabled GPU offload for this adapter (GPU rule); the probe is
        // one tiny bounded job (8 x 64). SECURITY (NIST SI-6): on a wrong answer the tensor stays on
        // the verified CPU kernels and the reason is kept for status and logged once (AU-3).
        match offload.known_answer_probe() {
            Ok(()) => {
                self.gpu_q8 = Some(offload);
                self.gpu_q8_probe_failure = None;
            }
            Err(reason) => {
                eprintln!(
                    "[nexus-runtime] GPU Q8 known-answer probe failed ({reason}); tensor '{}' stays on the verified CPU kernels",
                    offload.device().tensor
                );
                self.gpu_q8 = None;
                self.gpu_q8_probe_failure = Some(reason);
            }
        }
        Ok(self)
    }

    /// CAP-436: the known-answer kernel probe report from this model's mount.
    pub fn mount_probe(&self) -> &nexus_ternary_kernels::mount_probe::MountProbeReport {
        &self.mount_probe
    }

    /// CAP-436: why GPU Q8 offload was refused at enable time (wrong known answers), if it was.
    pub fn gpu_q8_probe_failure(&self) -> Option<&str> {
        self.gpu_q8_probe_failure.as_deref()
    }

    /// Release this engine's prepared GPU tensor, if present. A later use
    /// uploads it again. This does not guarantee GPU-memory scrubbing.
    pub fn clear_gpu_q8_cache(&self) -> Result<bool> {
        match &self.gpu_q8 {
            Some(gpu) => gpu.clear(),
            None => Ok(false),
        }
    }

    fn linear(
        &self,
        name: &str,
        x: &[f32],
        out: &mut [f32],
        state: &mut InferenceState,
    ) -> Result<()> {
        // BSL-8: weight matvec time (no-op unless NEXUS_STEP_CLOCK=1).
        let _clock = crate::step_clock::part(crate::step_clock::Part::Matvec);
        if let Some(gpu) = &self.gpu_q8 {
            if gpu.matches(name) {
                gpu.matvec(&self.file, x, out)?;
                state.gpu_q8_matvecs = state.gpu_q8_matvecs.saturating_add(1);
                return self.apply_adapter(name, x, out, state.adapter.as_ref());
            }
        }
        matvec_tensor(&self.file, name, x, out)?;
        state.cpu_matvecs = state.cpu_matvecs.saturating_add(1);
        self.apply_adapter(name, x, out, state.adapter.as_ref())
    }

    /// LAT-8: several projections of the same input (`q/k/v`, `gate/up`) in one pool dispatch when they all run on
    /// the CPU ([`matvec_tensor_group`]); otherwise one [`Self::linear`] each. Adapters are applied per projection
    /// afterwards, exactly as `linear` does, so results are bit-identical either way.
    ///
    /// # Errors
    /// A missing tensor or a shape mismatch, as for `linear`.
    fn linear_group(
        &self,
        names: &[&str],
        x: &[f32],
        outs: &mut [&mut [f32]],
        state: &mut InferenceState,
    ) -> Result<()> {
        let on_gpu = self
            .gpu_q8
            .as_ref()
            .is_some_and(|g| names.iter().any(|n| g.matches(n)));
        if group_projections_enabled()
            && !on_gpu
            && matvec_tensor_group(&self.file, names, x, outs)?
        {
            for (name, out) in names.iter().zip(outs.iter_mut()) {
                state.cpu_matvecs = state.cpu_matvecs.saturating_add(1);
                self.apply_adapter(name, x, out, state.adapter.as_ref())?;
            }
            return Ok(());
        }
        for (name, out) in names.iter().zip(outs.iter_mut()) {
            self.linear(name, x, out, state)?;
        }
        Ok(())
    }

    /// `out = W[name] * x` for a sparse `x` whose non-zero entries are listed in `idx` (NNS-1b), using a cached
    /// input-major Q8_0 copy of the projection that reads only those rows. Falls back to [`Self::linear`] (same
    /// input, dense kernel) when the projection is on the GPU or cannot be copied (output size not a multiple of 32).
    ///
    /// # Security
    /// The copy is built from the verified, loaded tensor with size caps (CWE-400); the kernel bounds-checks `idx`
    /// (CWE-125); the adapter correction is applied to the same sparse input.
    fn linear_input_major(
        &self,
        name: &str,
        x: &[f32],
        idx: &[u32],
        out: &mut [f32],
        state: &mut InferenceState,
    ) -> Result<()> {
        if self.gpu_q8.as_ref().is_some_and(|g| g.matches(name)) {
            return self.linear(name, x, out, state);
        }
        let cached = self
            .nns_input_major
            .lock()
            .ok()
            .and_then(|c| c.get(name).cloned());
        let im = match cached {
            Some(im) => im,
            None => {
                // SECURITY: the copies of all projections together stay under a byte cap (CWE-400). An MoE model
                // has hundreds of expert projections; once the cap is reached the rest run the dense kernel on the
                // same sparsified input (same output, no speed-up) instead of building more copies.
                let planned = crate::neuro_gate::InputMajorQ8::planned_bytes(&self.file, name);
                let held = self
                    .nns_input_major_bytes
                    .load(std::sync::atomic::Ordering::Relaxed);
                match planned {
                    // SECURITY: DRV-9 paging guard — skip the optional copy when it would push the machine
                    // into the page file or past its commit limit (os error 1455, CWE-400). Same output.
                    Some(b)
                        if held.saturating_add(b)
                            <= crate::neuro_gate::MAX_INPUT_MAJOR_CACHE_BYTES
                            && nexus_ollama::paging_guard::allow_optional_copy(b as u64) => {}
                    _ => return self.linear(name, x, out, state),
                }
                match crate::neuro_gate::InputMajorQ8::build(&self.file, name) {
                    Ok(im) => {
                        let im = std::sync::Arc::new(im);
                        // Kept only while a gate still wants it: this request may have started its layer before the
                        // gate was switched off, and a copy stored after that would stay for nothing. The check runs
                        // under the lock that `free_unused_gate_copies` empties the map under (CWE-362, CWE-401).
                        if let Ok(mut c) = self.nns_input_major.lock() {
                            if self.gate_for(state).uses_weight_copies()
                                && c.insert(name.to_string(), im.clone()).is_none()
                            {
                                self.nns_input_major_bytes
                                    .fetch_add(im.bytes(), std::sync::atomic::Ordering::Relaxed);
                            }
                        }
                        im
                    }
                    Err(_) => return self.linear(name, x, out, state),
                }
            }
        };
        let threads = if im.in_dim * im.out_dim >= crate::matvec_parallel_min_elems() {
            crate::matvec_threads()
        } else {
            1
        };
        im.matvec_sparse(x, idx, out, threads)?;
        state.cpu_matvecs = state.cpu_matvecs.saturating_add(1);
        self.apply_adapter(name, x, out, state.adapter.as_ref())
    }

    /// Keep fractions `(ffn input, ffn intermediate)` for one layer under the current gate: the fixed `sdown` /
    /// `sffn` fractions, or the calibrated profile's row (NNS-1c). `None` means dense for that site.
    fn nns_keeps(
        &self,
        nns: &crate::neuro_gate::ActivationGate,
        index: usize,
        own: Option<&crate::neuro_gate::GateProfile>,
    ) -> (Option<f32>, Option<f32>) {
        use crate::neuro_gate::GateMode;
        match nns.mode {
            GateMode::Profile => {
                let guard = self.nns_profile.read().unwrap_or_else(|e| e.into_inner());
                // SWM-17: a state's own profile wins over the engine's.
                match own.or(guard.as_deref()).and_then(|p| p.keeps(index)) {
                    // A keep of (almost) 1 gains nothing and only adds re-quantisation error: run dense.
                    Some(k) => (
                        (k.in_keep < 0.999).then_some(k.in_keep),
                        (k.down_keep < 0.999).then_some(k.down_keep),
                    ),
                    None => (None, None),
                }
            }
            _ => (nns.sparse_in_keep(), nns.sparse_down_keep()),
        }
    }

    /// Smallest keep fraction (from a fixed grid) whose dropped part changes the projection's output by at most
    /// `eps` relative to the dense output: `||W (x - sparse(x))|| <= eps * ||W x||` (NNS-1c calibration).
    fn needed_keep_output(&self, name: &str, x: &[f32], eps: f32) -> Result<f32> {
        let rows = self.tensor_out_rows(name)?;
        let mut full = vec![0.0f32; rows];
        matvec_tensor(&self.file, name, x, &mut full)?;
        let norm = full.iter().map(|v| v * v).sum::<f32>().sqrt();
        if !(norm > 0.0 && norm.is_finite()) {
            return Ok(1.0);
        }
        let mut r = vec![0.0f32; rows];
        for keep in [0.1f32, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9] {
            let mut xs = x.to_vec();
            crate::neuro_gate::sparsify_top(&mut xs, keep, None);
            // Residual = dropped part of x.
            for (d, a) in xs.iter_mut().zip(x.iter()) {
                *d = a - *d;
            }
            matvec_tensor(&self.file, name, &xs, &mut r)?;
            let err = r.iter().map(|v| v * v).sum::<f32>().sqrt();
            if err <= eps * norm {
                return Ok(keep);
            }
        }
        Ok(1.0)
    }

    /// Records one calibration sample (NNS-1c); `input` selects the FFN-input site, else the intermediate.
    fn nns_calib_record(&self, index: usize, input: bool, keep: f32) {
        if let Ok(mut c) = self.nns_calib.lock() {
            // SECURITY: bounded by the layer count of the loaded model and the caller's token cap (CWE-400).
            let e = c.entry(index).or_default();
            if input {
                e.0.push(keep);
            } else {
                e.1.push(keep);
            }
        }
    }

    /// The payload SHA-256 the compiler recorded for this model's weights, as raw bytes; `None` for files from older
    /// compilers and direct loads, which carry none. A `.nxn` profile (NNS-6) binds to this digest.
    pub fn base_payload_sha256(&self) -> Option<[u8; 32]> {
        self.file
            .manifest()
            .payload_sha256
            .as_deref()
            .and_then(crate::nxn::parse_sha256_hex)
    }

    /// Verifies a `.nxn` profile (NNS-6) against this model and installs its per-layer gate keeps. It does NOT turn
    /// the gate on (NNS-D3): the returned profile carries the suggested level, which the caller may apply with
    /// [`Self::set_activation_gate`].
    ///
    /// # Errors
    /// The model records no payload digest (fail closed: nothing to bind to), or any [`crate::nxn::Refusal`].
    ///
    /// # Security
    /// Signature by a trusted key, base digest equal to this model's verified payload digest, strict layout and
    /// range checks (`crate::nxn::parse_and_verify`, NNS-SR-3).
    pub fn load_nxn(
        &self,
        bytes: &[u8],
        trusted_keys: &std::collections::BTreeSet<String>,
    ) -> Result<crate::nxn::NxnProfile> {
        let base = self.base_payload_sha256().ok_or_else(|| {
            RuntimeError::InvalidInput(
                "nxn-base-digest-not-recorded: recompile the model to record its digest".into(),
            )
        })?;
        let p = crate::nxn::parse_and_verify(bytes, &base, trusted_keys)
            .map_err(|r| RuntimeError::Security(r.code().to_string()))?;
        self.set_gate_profile(Some(p.gate.clone()));
        Ok(p)
    }

    /// Sets the NNS-3 expert mass: `None` runs every routed expert (default); `Some(m)` keeps the strongest routed
    /// experts holding `m` of the router weight on each token. Clears the prefix and text-embedding caches, which
    /// depend on it.
    ///
    /// # Errors
    /// `m` outside [`crate::neuro_gate::MIN_EXPERT_MASS`]..=1 or not finite (NNS-SR-2, CWE-20).
    pub fn set_expert_mass(&self, mass: Option<f32>) -> Result<()> {
        if let Some(m) = mass {
            if !(m.is_finite() && (crate::neuro_gate::MIN_EXPERT_MASS..=1.0).contains(&m)) {
                return Err(RuntimeError::InvalidInput(
                    "expert mass must be between 0.5 and 1".into(),
                ));
            }
        }
        *self
            .nns_expert_mass
            .write()
            .unwrap_or_else(|e| e.into_inner()) = mass;
        if let Ok(mut c) = self.prefix_cache.lock() {
            c.clear();
        }
        // NNS-4: cached text embeddings were computed with the previous expert set.
        self.reuse_texts.clear();
        Ok(())
    }

    /// Sets NNS-9 elastic precision: `None` (default) runs every expert from the model file; `Some(bytes)` is the
    /// expert-memory budget: the most used routed experts within half of it run at full precision, the rest from
    /// 4-bit copies held within the other half. Resets the
    /// counters and copies, and clears the prefix and text-embedding caches, which depend on it.
    ///
    /// # Errors
    /// A budget under 64 KiB or over 4096 GiB (CWE-20).
    pub fn set_elastic_budget(&self, budget: Option<u64>) -> Result<()> {
        self.set_elastic(budget, 4)
    }

    /// [`Self::set_elastic_budget`] with the precision of copies of `Q8_0` experts: `bits` 4 (`Q4_0`) or 2 (`Q2A`).
    /// At 4, `Q4_0` and K-quant experts get `CQ3` copies (2026-12-21 default, when widths are whole 128-groups).
    /// Copies of `Q4_0` experts are always 2-bit.
    ///
    /// # Errors
    /// A budget under 64 KiB or over 4096 GiB, or `bits` other than 2 or 4 (CWE-20).
    pub fn set_elastic(&self, budget: Option<u64>, bits: u8) -> Result<()> {
        if bits != 2 && bits != 4 {
            return Err(RuntimeError::InvalidInput(
                "elastic bits must be 2 or 4".into(),
            ));
        }
        if let Some(b) = budget {
            let gib = b as f64 / (1u64 << 30) as f64;
            if b < crate::neuro_elastic::MIN_BUDGET_BYTES
                || gib > crate::neuro_elastic::MAX_BUDGET_GIB
            {
                return Err(RuntimeError::InvalidInput(
                    "elastic budget must be 64 KiB to 4096 GiB".into(),
                ));
            }
        }
        if budget.is_some() && self.file.hot_cache_stats().is_some() {
            // DRV-5 and NNS-9 answer the same RAM question differently; see `enable_hot_expert_cache`.
            return Err(RuntimeError::InvalidInput(
                "elastic precision cannot be turned on while the hot expert cache is on".into(),
            ));
        }
        *self.nns_elastic.lock().unwrap_or_else(|e| e.into_inner()) =
            budget.map(|b| crate::neuro_elastic::ElasticExperts::new(b).with_bits(bits));
        if let Ok(mut c) = self.prefix_cache.lock() {
            c.clear();
        }
        self.reuse_texts.clear();
        Ok(())
    }

    /// Sets (or with `None` removes) the 2-bit expert sidecar cold experts read from when elastic precision is on
    /// (NNS-9 part 2). Overrides `NEXUS_NNS_ELASTIC_SIDECAR`.
    ///
    /// # Errors
    /// The file is refused by [`crate::neuro_q2a_sidecar::Q2aSidecar::open`] (wrong model, damaged index, bad
    /// ranges); the previous setting stays.
    pub fn set_elastic_sidecar(&self, path: Option<&Path>) -> Result<()> {
        let sc = match path {
            Some(p) => Some(std::sync::Arc::new(
                crate::neuro_q2a_sidecar::Q2aSidecar::open(p, &self.file)
                    .map_err(RuntimeError::InvalidInput)?,
            )),
            None => None,
        };
        *self
            .nns_elastic_sidecar
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = (true, sc);
        Ok(())
    }

    /// NNS-9 part 3: when on, experts the sidecar holds start cold (2-bit, from the sidecar) until the first
    /// rebalance, so the first tokens of a huge model skip reading the full-precision experts. Off by default
    /// (NNS-SR-1): on Granite it costs perplexity (12.40 vs 11.87 at 2 GiB). Overrides `NEXUS_NNS_ELASTIC_COLD_START`.
    pub fn set_elastic_cold_start(&self, on: bool) {
        *self
            .nns_elastic_cold_start
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(on);
    }

    /// The cold-start switch, consulting `NEXUS_NNS_ELASTIC_COLD_START` on first call.
    fn elastic_cold_start(&self) -> bool {
        let mut g = self
            .nns_elastic_cold_start
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *g.get_or_insert_with(crate::neuro_elastic::cold_start_from_env)
    }

    /// The open sidecar, consulting `NEXUS_NNS_ELASTIC_SIDECAR` on first call.
    fn elastic_sidecar(&self) -> Option<std::sync::Arc<crate::neuro_q2a_sidecar::Q2aSidecar>> {
        let mut g = self
            .nns_elastic_sidecar
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !g.0 {
            *g = (true, crate::neuro_q2a_sidecar::from_env(&self.file));
        }
        g.1.clone()
    }

    /// NNS-9 counters, or `None` when elastic precision is off.
    pub fn elastic_stats(&self) -> Option<crate::neuro_elastic::ElasticStats> {
        self.nns_elastic
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|e| e.stats())
    }

    /// NNS-9: the 4-bit copy to run `(layer, expert)` from, or `None` to run it from the model file. `None` whenever
    /// elastic precision is off, the expert is hot, a NNS-2 gate needs the full-precision tensors, or any projection
    /// is not `Q8_0`. Builds the copy on first cold use and hands the full-precision pages back to the OS.
    fn elastic_copy(
        &self,
        layer: usize,
        expert: usize,
        names: [&str; 3],
    ) -> Result<Option<std::sync::Arc<crate::neuro_elastic::ExpertCopy>>> {
        let mut guard = self.nns_elastic.lock().unwrap_or_else(|e| e.into_inner());
        let Some(el) = guard.as_mut() else {
            return Ok(None);
        };
        if !el.primed {
            // Loading may have read every page (digest checks); start from no routed-expert pages resident, so
            // only the experts this text uses come back, hot ones from the file and cold ones as copies.
            el.primed = true;
            let mut freed = 0u64;
            for l in &self.file.manifest().layers {
                for (role, name) in &l.tensors {
                    if role.starts_with("expert.") && role.ends_with("_proj") {
                        // SECURITY: only file-backed pages are dropped; RAM buffers (tensors transcoded at load)
                        // would read back as zeros (CWE-119).
                        if let Some(e) = self
                            .file
                            .tensor_entry(name)
                            .filter(|e| self.file.tensor_is_file_backed(e))
                        {
                            // SECURITY: the mapped bytes, never a DRV-5 RAM copy (CWE-119).
                            if let Ok(b) = self.file.tensor_file_bytes(e) {
                                freed += crate::neuro_elastic::release_pages(b);
                            }
                        }
                    }
                }
            }
            el.count_released(freed);
        }
        let mut slices: [&[u8]; 3] = [&[], &[], &[]];
        let mut cols = [0usize; 3];
        let mut bytes = 0u64;
        let mut file_backed = true;
        // All three projections share one source type: `Q8_0` (4- or 2-bit copies) or `Q4_0` (2-bit copies).
        let mut source = None;
        let mut dtypes = [NexusTensorDtype::F32; 3];
        // MRG-R1 follow-up: `bits=3` (CQ3 copies) also takes K-quant experts, mixed per projection (`Q4_K_M` files
        // keep `down` in `Q6_K`); their widths must be multiples of 128 (K-quant blocks are 256 wide).
        // Since 2026-12-21 the default `bits=4` also makes CQ3 copies of `Q4_0` / K-quant experts (measured win on
        // the PC, see `neuro_elastic::build_copy_shaped`); only `Q8_0` experts keep `Q4_0` copies there.
        let cq3 = el.bits == 3 || el.bits == 4;
        for (i, n) in names.iter().enumerate() {
            let Some(e) = self.file.tensor_entry(n) else {
                return Ok(None);
            };
            let kq = matches!(
                e.dtype,
                NexusTensorDtype::Q4_K | NexusTensorDtype::Q5_K | NexusTensorDtype::Q6_K
            );
            if !(matches!(e.dtype, NexusTensorDtype::Q8_0 | NexusTensorDtype::Q4_0) || (cq3 && kq))
                || (!cq3 && source.is_some_and(|d| d != e.dtype))
                || e.shape.len() != 2
                || e.shape[1] % 32 != 0
                || (cq3 && kq && e.shape[1] % 128 != 0)
            {
                return Ok(None);
            }
            dtypes[i] = e.dtype;
            source = Some(e.dtype);
            cols[i] = e.shape[1];
            file_backed &= self.file.tensor_is_file_backed(e);
            // SECURITY: the mapped bytes, never a DRV-5 RAM copy: these ranges may be advised away (CWE-119).
            slices[i] = self.file.tensor_file_bytes(e)?;
            bytes = bytes.saturating_add(slices[i].len() as u64);
        }
        // SECURITY: RAM-held experts (transcoded at load) record empty ranges, so nothing of theirs is ever advised
        // away (CWE-119); they still run cold from copies, which saves nothing but stays correct.
        let ranges = if file_backed {
            slices.map(|s| (s.as_ptr() as usize, s.len()))
        } else {
            [(0usize, 0usize); 3]
        };
        // NNS-9 part 3 (opt-in): when the sidecar holds this expert, it starts cold (runs from the sidecar) and only
        // turns hot at the first rebalance, so first uses never read the full-precision expert.
        let sidecar = self.elastic_sidecar();
        let cold_first =
            sidecar.as_ref().is_some_and(|sc| sc.has(layer, expert)) && self.elastic_cold_start();
        let hot = el.note_with(layer, expert, bytes, ranges, cold_first);
        // Experts that just left the hot set give their full-precision pages back (ranges of this engine's own
        // mapping, still mapped).
        let demoted = el.take_demoted();
        if !demoted.is_empty() {
            let freed: u64 = demoted
                .iter()
                .map(|&(a, l)| crate::neuro_elastic::release_range(a, l))
                .sum();
            el.count_released(freed);
        }
        if hot {
            return Ok(None);
        }
        // NNS-9 part 2: a cold expert in the 2-bit sidecar reads its copy from there (validated ranges of a
        // read-only mapping; nothing is built or held in RAM).
        if let Some(c) = sidecar.and_then(|sc| sc.copy(layer, expert)) {
            el.count_sidecar();
            return Ok(Some(std::sync::Arc::new(c)));
        }
        if let Some(c) = el.copy(layer, expert) {
            return Ok(Some(c));
        }
        // MRG-R1: `bits=3` builds CQ3 copies (needs the input widths; falls back to 2-bit when not 128-aligned).
        let mixed_or_k = dtypes
            .iter()
            .any(|d| !matches!(d, NexusTensorDtype::Q8_0 | NexusTensorDtype::Q4_0))
            || dtypes.iter().any(|d| *d != dtypes[0]);
        // At `bits=4` a pure `Q8_0` expert is not "mixed or K", so it still takes the `Q4_0`-copy path below.
        let copy = if cq3 && mixed_or_k {
            crate::neuro_elastic::build_copy_cq3_mixed(dtypes, slices, cols)
        } else {
            crate::neuro_elastic::build_copy_shaped(
                source == Some(NexusTensorDtype::Q8_0),
                el.bits,
                slices,
                cols,
            )
        }
        .map_err(RuntimeError::Format)?;
        let released: u64 = if file_backed {
            slices
                .iter()
                .map(|s| crate::neuro_elastic::release_pages(s))
                .sum()
        } else {
            0
        };
        Ok(Some(el.insert(layer, expert, copy, released)))
    }

    /// The current NNS-3 expert mass (`None` = off).
    pub fn expert_mass(&self) -> Option<f32> {
        *self
            .nns_expert_mass
            .read()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// The installed calibrated gate profile, if any (NNS-1c / NNS-6); a copy, so callers cannot change it in place.
    pub fn gate_profile(&self) -> Option<crate::neuro_gate::GateProfile> {
        self.nns_profile
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_deref()
            .cloned()
    }

    /// Installs (or removes) a calibrated gate profile (NNS-1c). Takes effect in `GateMode::Profile`.
    pub fn set_gate_profile(&self, profile: Option<crate::neuro_gate::GateProfile>) {
        *self.nns_profile.write().unwrap_or_else(|e| e.into_inner()) =
            profile.map(std::sync::Arc::new);
        if let Ok(mut c) = self.prefix_cache.lock() {
            c.clear();
        }
        // NNS-4: pooled text embeddings depend on the adapter and the gate; drop them so none is stale.
        self.reuse_texts.clear();
    }

    /// Calibrates per-layer keep fractions (NNS-1c): runs `ids` densely, records for every dense FFN layer and token
    /// the keep fraction that retains `1 - eps` of the activation energy, and returns the `percentile` of each.
    /// The previous gate setting is restored afterwards.
    ///
    /// # Errors
    /// Empty input, more than 4096 tokens, `eps` outside `0..=0.5` or `percentile` outside `0..=1`.
    ///
    /// # Security
    /// Token count capped (CWE-400); arguments range-checked (CWE-20).
    pub fn calibrate_gate(
        &self,
        ids: &[u32],
        eps: f32,
        percentile: f32,
    ) -> Result<crate::neuro_gate::GateProfile> {
        if ids.is_empty() || ids.len() > 4096 {
            return Err(RuntimeError::InvalidInput(
                "calibration needs 1 to 4096 tokens".into(),
            ));
        }
        if !(0.0..=0.5).contains(&eps) || !(0.0..=1.0).contains(&percentile) {
            return Err(RuntimeError::InvalidInput(
                "calibration eps must be 0..=0.5, percentile 0..=1".into(),
            ));
        }
        let previous = self.activation_gate();
        if let Ok(mut c) = self.nns_calib.lock() {
            c.clear();
        }
        self.set_activation_gate(crate::neuro_gate::ActivationGate {
            mode: crate::neuro_gate::GateMode::Calibrate(eps),
            profile: false,
        });
        let run = (|| -> Result<()> {
            let mut st = self.new_state()?;
            for (p, &t) in ids.iter().enumerate() {
                self.forward_token(t, p, &mut st)?;
            }
            Ok(())
        })();
        self.set_activation_gate(previous);
        run?;
        let mut samples: Vec<(usize, Vec<f32>, Vec<f32>)> = self
            .nns_calib
            .lock()
            .map(|mut c| c.drain().map(|(k, (a, b))| (k, a, b)).collect())
            .unwrap_or_default();
        samples.sort_by_key(|s| s.0);
        Ok(crate::neuro_gate::GateProfile::from_samples(
            eps,
            percentile,
            ids.len(),
            &samples,
        ))
    }

    /// Heap bytes held by the NNS-1b input-major projection copies built so far.
    pub fn input_major_bytes(&self) -> usize {
        self.nns_input_major
            .lock()
            .map(|c| c.values().map(|m| m.bytes()).sum())
            .unwrap_or(0)
    }

    /// Adds the LoRA correction for projection `name`, if any (`NRT-9`): the session's own adapter when it has one
    /// (RCR-5), otherwise the engine-wide adapter.
    fn apply_adapter(
        &self,
        name: &str,
        x: &[f32],
        out: &mut [f32],
        session: Option<&std::sync::Arc<crate::lora_overlay::LoraOverlay>>,
    ) -> Result<()> {
        if let Some(ov) = session {
            return ov.apply(name, x, out);
        }
        let guard = self.adapter.read().unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(ov) => ov.apply(name, x, out),
            None => Ok(()),
        }
    }

    /// Installs a LoRA adapter on top of the frozen base (or removes it with `None`). The base file is untouched,
    /// so removing the adapter restores the base exactly. Clears the prompt prefix cache, whose entries were
    /// computed without (or with another) adapter.
    ///
    /// # Security
    /// Overlays are built only from verified `.nxu` updates or in-process training, with every shape checked
    /// against this base ([`crate::lora_overlay::LoraOverlay`]); this call itself only swaps the pointer.
    pub fn set_adapter(&self, adapter: Option<crate::lora_overlay::LoraOverlay>) {
        *self.adapter.write().unwrap_or_else(|e| e.into_inner()) = adapter.map(std::sync::Arc::new);
        if let Ok(mut c) = self.prefix_cache.lock() {
            c.clear();
        }
        // NNS-4: pooled text embeddings depend on the adapter and the gate; drop them so none is stale.
        self.reuse_texts.clear();
        // The cached MLA `kv_b_proj` matrices carry the previous adapter's correction.
        if let Ok(mut c) = self.mla_kv_b.lock() {
            *c = (0, HashMap::new());
        }
    }

    /// Sets the Neuro-Synaptic activation gate (`NNS-1`). The weights are untouched; turning the gate off restores
    /// the dense result exactly. Clears the prompt prefix cache, whose entries were computed under the old gate.
    /// Weight copies and low-rank predictors that the new setting does not use are given back: a request that is
    /// inside a gated layer at that moment holds its copy until the layer is done, then the memory is free.
    ///
    /// # Security
    /// Values come from [`crate::neuro_gate::ActivationGate::parse_mode`] (range-checked, NNS-SR-2); the gate
    /// only selects which activation blocks the down projection reads and never bypasses a safety gate.
    pub fn set_activation_gate(&self, gate: crate::neuro_gate::ActivationGate) {
        *self.nns_gate.write().unwrap_or_else(|e| e.into_inner()) = gate;
        self.free_unused_gate_copies(&gate);
        if let Ok(mut c) = self.prefix_cache.lock() {
            c.clear();
        }
        // NNS-4: pooled text embeddings depend on the adapter and the gate; drop them so none is stale.
        self.reuse_texts.clear();
    }

    /// Gives back the second weight copies (`sdown`, `sffn`, `profile`, `pred`, `lpred`, `tpred`) and the low-rank
    /// predictors (`lpred`) that `gate`, the setting just stored, does not use. They are built again on first use.
    ///
    /// # Security
    /// Memory that nothing reads is not kept (CWE-401, CWE-400). The maps hold shared pointers, so a request that is
    /// using a copy right now keeps it alive and never reads freed memory (CWE-416).
    fn free_unused_gate_copies(&self, gate: &crate::neuro_gate::ActivationGate) {
        // A calibration run changes the gate for a moment and puts the old one back; that call decides.
        if matches!(gate.mode, crate::neuro_gate::GateMode::Calibrate(_)) {
            return;
        }
        if !gate.uses_weight_copies() {
            let mut copies = self
                .nns_input_major
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            *copies = HashMap::new();
            self.nns_input_major_bytes
                .store(0, std::sync::atomic::Ordering::Relaxed);
        }
        if !matches!(gate.mode, crate::neuro_gate::GateMode::LowRankPredict(_)) {
            let mut predictors = self
                .nns_predictors
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            *predictors = HashMap::new();
            self.nns_predictor_bytes
                .store(0, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// NNS-5: starts (`true`, clearing any earlier capture) or stops recording the input of every dense FFN layer.
    /// While on, every token that runs records `hidden` floats per dense layer, up to
    /// [`crate::neuro_trained_predictor::MAX_CAPTURE_BYTES`] in total; later rows are dropped.
    ///
    /// # Security
    /// The capture holds activations of whatever text runs while it is on and stays in RAM only; turn it on only
    /// for an operator-chosen calibration text (CWE-200), never while serving requests.
    pub fn set_ffn_capture(&self, on: bool) {
        if on {
            if let Ok(mut c) = self.nns_capture.lock() {
                *c = (HashMap::new(), 0);
            }
        }
        self.nns_capture_on
            .store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// NNS-5: stops the capture and returns what it recorded (layer index -> rows of `hidden` floats, row-major).
    pub fn take_ffn_capture(&self) -> HashMap<usize, Vec<f32>> {
        self.nns_capture_on
            .store(false, std::sync::atomic::Ordering::Relaxed);
        self.nns_capture
            .lock()
            .map(|mut c| std::mem::take(&mut *c).0)
            .unwrap_or_default()
    }

    /// NNS-5: trains one predictor per dense layer in `inputs` (from [`Self::take_ffn_capture`]) and installs them
    /// for the `tpred=<keep>` gate, replacing any earlier ones. Layers whose `gate_proj` / `up_proj` cannot be read
    /// as f32, or that would pass [`crate::neuro_trained_predictor::MAX_TRAINED_BYTES`], are skipped (they run dense).
    /// A layer whose fit fails (too few rows, diverged) is skipped too. Returns the per-layer training report of the
    /// installed layers. Clears the prompt prefix cache.
    ///
    /// # Errors
    /// Bad options (nothing is installed then).
    ///
    /// # Security
    /// Weights come from the verified, loaded file; sizes are checked (CWE-190, CWE-400); the predictor only picks
    /// which FFN rows run and never bypasses a safety gate.
    pub fn train_ffn_predictors(
        &self,
        inputs: &HashMap<usize, Vec<f32>>,
        opts: crate::neuro_trained_predictor::TrainOptions,
    ) -> Result<Vec<(usize, crate::neuro_trained_predictor::TrainReport)>> {
        let opts = opts.checked()?;
        let gelu = self
            .file
            .manifest()
            .architecture
            .variant
            .ffn_activation
            .as_deref()
            == Some("gelu_tanh");
        let mut built = HashMap::new();
        let mut reports = Vec::new();
        let mut bytes = 0usize;
        let mut layers: Vec<&usize> = inputs.keys().collect();
        layers.sort();
        for &index in layers {
            let Some(layer) = self
                .file
                .manifest()
                .layers
                .iter()
                .find(|l| l.index == index)
            else {
                continue;
            };
            let (Some(g), Some(u)) = (layer.tensors.get("gate_proj"), layer.tensors.get("up_proj"))
            else {
                continue;
            };
            let (Ok(gw), Ok(uw)) = (self.file.read_tensor_f32(g), self.file.read_tensor_f32(u))
            else {
                continue;
            };
            let hidden = self.file.manifest().architecture.hidden_size;
            if hidden == 0 || gw.len() % hidden != 0 || gw.len() != uw.len() {
                continue;
            }
            let inter = gw.len() / hidden;
            // A layer whose fit fails (too few rows, diverged) is skipped and runs dense.
            let Ok((p, r)) = crate::neuro_trained_predictor::TrainedPredictor::train(
                &inputs[&index],
                &gw,
                &uw,
                hidden,
                inter,
                gelu,
                opts,
            ) else {
                continue;
            };
            // SECURITY: total predictor bytes stay under the cap (CWE-400).
            if bytes.saturating_add(p.bytes()) > crate::neuro_trained_predictor::MAX_TRAINED_BYTES {
                continue;
            }
            bytes += p.bytes();
            built.insert(index, std::sync::Arc::new(p));
            reports.push((index, r));
        }
        *self.nns_trained.write().unwrap_or_else(|e| e.into_inner()) = built;
        if let Ok(mut c) = self.prefix_cache.lock() {
            c.clear();
        }
        Ok(reports)
    }

    /// NNS-5: number of layers with a trained predictor installed.
    pub fn trained_predictor_layers(&self) -> usize {
        self.nns_trained.read().map(|m| m.len()).unwrap_or(0)
    }

    /// The current activation gate settings.
    pub fn activation_gate(&self) -> crate::neuro_gate::ActivationGate {
        *self.nns_gate.read().unwrap_or_else(|e| e.into_inner())
    }

    /// The gate that applies to `state`: its own (SWM-17 peer stages) or the engine-wide one.
    fn gate_for(&self, state: &InferenceState) -> crate::neuro_gate::ActivationGate {
        state.gate.unwrap_or_else(|| self.activation_gate())
    }

    /// The `.nxu` content address of the active adapter, when one from an update is installed.
    pub fn adapter_id(&self) -> Option<String> {
        self.adapter
            .read()
            .ok()
            .and_then(|g| g.as_ref().and_then(|a| a.update_id.clone()))
    }

    /// Whether any adapter is installed.
    pub fn has_adapter(&self) -> bool {
        self.adapter.read().map(|g| g.is_some()).unwrap_or(false)
    }

    /// UNX-RUN-15 / NXLLM N3: attaches (`Some`) or detaches (`None`) a `draft-model` component without reloading
    /// either model. Sessions started afterwards with speculation allowed (the serial path; temperature 0, no
    /// repetition penalty, attention-only target) draft with it; this engine verifies every draft, so the tokens
    /// are exactly those of plain greedy decoding. Sessions already running keep what they started with.
    ///
    /// # Security
    /// Fails closed (CWE-20) unless the draft passes [`crate::adapters::validate_draft_model`] (same vocabulary, so
    /// every draft id is a valid target id, CWE-125; the caller assigns the `draft-model` role) and is
    /// attention-only (a recurrent state cannot be rolled back after a rejected draft, CWE-664). A draft is never
    /// attached to itself or to an engine that is itself someone's draft chain head (no cycles).
    pub fn set_draft_model(&self, draft: Option<std::sync::Arc<NexusEngine>>) -> Result<()> {
        if let Some(d) = &draft {
            if std::ptr::eq(d.as_ref(), self) {
                return Err(RuntimeError::InvalidInput(
                    "a model cannot be its own draft".into(),
                ));
            }
            let facts = |e: &NexusEngine| {
                let a = &e.file.manifest().architecture;
                crate::adapters::ArchFacts {
                    vocab_size: a.vocab_size,
                    hidden_size: a.hidden_size,
                    intermediate_size: a.intermediate_size,
                    num_layers: e.file.manifest().layers.len(),
                }
            };
            crate::adapters::validate_draft_model(
                &facts(self),
                &facts(d),
                &["draft-model".to_string()],
            )
            .map_err(RuntimeError::InvalidInput)?;
            if d.new_state()?.ssm_states.iter().any(Option::is_some) {
                return Err(RuntimeError::InvalidInput(
                    "the draft model has recurrent (SSM) layers, whose state cannot be rolled back after a rejected draft".into(),
                ));
            }
            if d.draft_model().is_some() {
                return Err(RuntimeError::InvalidInput(
                    "the draft model has a draft of its own; chains are refused".into(),
                ));
            }
        }
        *self.draft_model.write().unwrap_or_else(|e| e.into_inner()) = draft;
        Ok(())
    }

    /// UNX-RUN-15: `(rounds, proposed, accepted)` of draft-model speculation on this engine since it loaded.
    pub fn draft_stats(&self) -> (u64, u64, u64) {
        let g = |i: usize| self.draft_counters[i].load(std::sync::atomic::Ordering::Relaxed);
        (g(0), g(1), g(2))
    }

    /// UNX-RUN-15: the attached draft model, if any.
    pub fn draft_model(&self) -> Option<std::sync::Arc<NexusEngine>> {
        self.draft_model.read().ok().and_then(|g| g.clone())
    }

    /// Returns the underlying zero-copy [`NexusFile`].
    pub fn file(&self) -> &NexusFile {
        &self.file
    }

    /// Returns the verified [`NexusManifest`].
    pub fn manifest(&self) -> &NexusManifest {
        self.file.manifest()
    }

    /// Returns the loaded [`RuntimeTokenizer`].
    pub fn tokenizer(&self) -> &RuntimeTokenizer {
        &self.tokenizer
    }

    /// Returns the probed [`HardwareProfile`].
    pub fn hardware(&self) -> &HardwareProfile {
        &self.hardware
    }

    /// Returns the bytes the runtime actually keeps on the heap after load:
    /// the pre-loaded 1D RMSNorm vectors, the GGUF RoPE divisors and the
    /// owned sensitive SSM parameters (`UNX-DET-13`). The weight tensors
    /// themselves are memory-mapped, not copied, so they are not counted
    /// here - the container length is the honest figure for those. This is
    /// the *measured load* half of the fit-estimate comparison: the estimate
    /// floors runtime overhead at 128 MiB, and this accessor records what
    /// the runtime really allocated, so the error between the two is a
    /// number, not a guess.
    pub fn resident_bytes(&self) -> u64 {
        let norm: u64 = self
            .norm_cache
            .values()
            .map(|v| (v.len() as u64).saturating_mul(4))
            .sum();
        let rope: u64 = self
            .rope_factors
            .as_ref()
            .map(|v| (v.len() as u64).saturating_mul(4))
            .unwrap_or(0);
        let f32_bytes = |v: &Vec<f32>| (v.len() as u64).saturating_mul(4);
        let ssm: u64 = self
            .ssm_weights
            .values()
            .map(|w| {
                f32_bytes(&w.conv_weight)
                    + w.conv_bias.as_ref().map(f32_bytes).unwrap_or(0)
                    + f32_bytes(&w.x_proj_weight)
                    + f32_bytes(&w.dt_proj_weight)
                    + w.dt_proj_bias.as_ref().map(f32_bytes).unwrap_or(0)
                    + f32_bytes(&w.a_log)
                    + f32_bytes(&w.d_skip)
            })
            .sum();
        norm.saturating_add(rope).saturating_add(ssm)
    }

    /// Returns the computed [`TierPlan`].
    pub fn tier_plan(&self) -> &TierPlan {
        &self.tier_plan
    }

    /// MDC-9: advisory N-device placement plan (planning-only).
    ///
    /// This is derived from read-only device facts at load time and is surfaced
    /// for diagnostics/routing decisions. It does NOT create a GPU device and it
    /// does NOT change execution: legacy `tier_plan.assignments` and the existing
    /// single-tensor `gpu_q8` path remain authoritative until an owner-consented,
    /// parity-gated multi-device executor consumes it.
    pub fn placement_plan(&self) -> Option<&crate::placement::PlacementPlan> {
        self.tier_plan.placement.as_ref()
    }

    /// MDC-9: compact advisory routing report for logs/CLI/server.
    /// `execution_consumed` is always false in this build (planning-only wiring).
    pub fn placement_routing_report(&self) -> crate::placement::PlacementRoutingReport {
        crate::placement::PlacementRoutingReport::from_plan(self.tier_plan.placement.as_ref())
    }

    /// MDC-9: advisory per-layer execution routing plan (scaffolding).
    ///
    /// Consumes the placement plan under an explicit [`ExecutionGate`] and returns
    /// per-layer decisions. This NEVER creates a GPU device, never uploads tensors,
    /// and never marks execution consumed: every GPU-resident layer is blocked by
    /// gate checks / the scaffolding until a parity-gated, owner-consented
    /// per-device executor is implemented (MDC-D5/MDC-SR-4/MDC-SR-5).
    pub fn placement_execution_plan(
        &self,
        gate: crate::placement_executor::ExecutionGate,
    ) -> crate::placement_executor::ExecutionRoutingPlan {
        crate::placement_executor::ExecutionRoutingPlan::from_plan(
            self.tier_plan.placement.as_ref(),
            gate,
        )
    }

    /// Allocates a fresh [`InferenceState`] with KV caches ONLY for Attention layers
    /// and persistent $O(1)$ [`SsmLayerState`]s ONLY for `MambaSsm` layers.
    pub fn new_state(&self) -> Result<InferenceState> {
        let arch = &self.file.manifest().architecture;
        let kv_stride = arch.num_kv_heads.saturating_mul(arch.head_dim);

        let mut kv_caches = Vec::with_capacity(self.file.manifest().layers.len());
        let mut ssm_states = Vec::with_capacity(self.file.manifest().layers.len());

        for (layer_pos, layer) in self.file.manifest().layers.iter().enumerate() {
            match layer.kind {
                // NRT-3 Gemma 4: a KV-shared layer reads another layer's cache and keeps none of its own.
                LayerKind::AttentionMlp | LayerKind::AttentionMoe
                    if arch.variant.kv_source_layer(layer.index) != Some(layer.index) =>
                {
                    kv_caches.push(None);
                    ssm_states.push(None);
                }
                LayerKind::AttentionMlp | LayerKind::AttentionMoe => {
                    let (_, layer_kv, layer_hd) = self.attn_geometry(layer);
                    // MLA caches one compressed latent plus one shared rotary key per token (NRT-3).
                    let kv_stride = if let Some(mla) = &arch.variant.mla {
                        mla.kv_lora_rank + mla.qk_rope_dim
                    } else if (layer_kv, layer_hd) == (arch.num_kv_heads, arch.head_dim) {
                        kv_stride
                    } else {
                        layer_kv.saturating_mul(layer_hd)
                    };
                    if kv_stride == 0 {
                        return Err(RuntimeError::Format(
                            "attention layer present but num_kv_heads * head_dim == 0".into(),
                        ));
                    }
                    // Opt-in compressed KV pages (NEXUS_KV_DTYPE / set_kv_store), MLA latents included (BML-6).
                    let mut cache = match &arch.variant.mla {
                        Some(mla) => KvLayerCache::new_latent(
                            mla.kv_lora_rank,
                            mla.qk_rope_dim,
                            self.kv_store(),
                        ),
                        None => KvLayerCache::with_store(kv_stride, layer_hd, self.kv_store()),
                    };
                    // AR-07 (opt-in): sliding-window layers may free pages that fall out of the window.
                    if self.swa_reclaim()
                        && arch.variant.mla.is_none()
                        && arch.variant.is_sliding_layer(layer.index)
                    {
                        if let Some(w) = arch.variant.sliding_window {
                            cache.set_reclaim_window(w);
                        }
                    }
                    kv_caches.push(Some(cache));
                    ssm_states.push(None);
                }
                LayerKind::MambaSsm => {
                    let sw = self.ssm_weights.get(&layer_pos).ok_or_else(|| {
                        RuntimeError::Format(format!(
                            "missing SSM weights for layer {}",
                            layer.index
                        ))
                    })?;
                    kv_caches.push(None);
                    ssm_states.push(Some(SsmLayerState::new(sw.d_inner, sw.d_conv, sw.d_state)?));
                }
                LayerKind::Mamba2 => {
                    let mw = self.mamba2_weights.get(&layer_pos).ok_or_else(|| {
                        RuntimeError::Format(format!(
                            "missing Mamba-2 weights for layer {}",
                            layer.index
                        ))
                    })?;
                    kv_caches.push(None);
                    ssm_states.push(Some(SsmLayerState::new_mamba2(
                        mw.d_inner,
                        mw.conv_channels,
                        mw.d_conv,
                        mw.d_state,
                    )?));
                }
                LayerKind::GatedDeltaNet => {
                    let gw = self.gdn_weights.get(&layer_pos).ok_or_else(|| {
                        RuntimeError::Format(format!(
                            "missing Gated DeltaNet weights for layer {}",
                            layer.index
                        ))
                    })?;
                    let s = &gw.spec;
                    // conv history: K-1 inputs per channel; recurrent state: v_heads x dk x dv (bounded by the spec).
                    let mut st = SsmLayerState::new_mamba2(
                        s.value_dim(),
                        s.conv_dim(),
                        s.conv_kernel - 1,
                        s.head_k_dim,
                    )?;
                    st.conv_state
                        .resize(crate::gated_delta::conv_state_len(s), 0.0);
                    st.ssm_state
                        .resize(crate::gated_delta::ssm_state_len(s), 0.0);
                    kv_caches.push(None);
                    ssm_states.push(Some(st));
                }
                LayerKind::ShortConv => {
                    let (_, l) = self.shortconv_weights.get(&layer_pos).ok_or_else(|| {
                        RuntimeError::Format(format!(
                            "missing short-conv weights for layer {}",
                            layer.index
                        ))
                    })?;
                    let h = self.file.manifest().architecture.hidden_size;
                    // The last `L - 1` gated inputs `B * x` per channel, oldest first (zero before the first token).
                    kv_caches.push(None);
                    ssm_states.push(Some(SsmLayerState {
                        d_inner: h,
                        d_conv: *l,
                        d_state: 1,
                        conv_state: vec![0.0f32; (l - 1) * h],
                        ssm_state: Vec::new(),
                    }));
                }
            }
        }

        Ok(InferenceState {
            kv_caches,
            ssm_states,
            experts_evaluated: 0,
            experts_skipped: 0,
            tokens_processed: 0,
            gpu_q8_matvecs: 0,
            cpu_matvecs: 0,
            adapter: None,
            rope_shift: 0,
            mrope_block: None,
            deepstack_block: None,
            ple: None,
            altup: None,
            gate: None,
            gate_profile: None,
            expert_offload: None,
            width_draft: None,
            route_tap: None,
            ssm_trail: None,
            hidden_tap: None,
            in_chain: false,
        })
    }

    /// Executes one genuine autoregressive forward pass for `token_id` at sequence
    /// position `pos`, updating `state` in place and returning FP32 logits `[vocab_size]`.
    ///
    /// By default 2D projections read `memmap2` slices on CPU. An explicitly
    /// configured Q8 tensor can instead use the experimental GPU path.
    ///
    /// # Security
    /// Bounds-checks `token_id < vocab_size` and `pos < max_seq_len` (`CWE-125`, `CWE-400`).
    pub fn forward_token(
        &self,
        token_id: u32,
        pos: usize,
        state: &mut InferenceState,
    ) -> Result<Vec<f32>> {
        let hidden = self.forward_token_hidden(token_id, pos, state)?;
        state.tap_hidden(pos, &hidden); // BSL-4 step 2b (no-op unless the MTP drafter is on)
                                        // 3./4. Final RMSNorm, LM head, Granite logit scale, Gemma 2 soft-cap, padding of unproducible rows.
        let logits = self.logits_from_hidden(&hidden, state)?;
        state.tokens_processed += 1;
        Ok(logits)
    }

    /// LAT-A1: exactly [`Self::forward_token`] without the final norm and LM head, for a prompt token whose logits
    /// would be discarded. The KV cache / recurrent state it leaves behind is bit-identical to `forward_token`'s,
    /// because both run [`Self::forward_token_hidden`]; the LM head reads that state and never writes it.
    ///
    /// # Security
    /// Same validation as `forward_token` (token id, position, RoPE limit, state shape; `CWE-20`, `CWE-125`,
    /// `CWE-400`), done by the shared helper before any weight is read.
    pub fn forward_token_no_logits(
        &self,
        token_id: u32,
        pos: usize,
        state: &mut InferenceState,
    ) -> Result<()> {
        let hidden = self.forward_token_hidden(token_id, pos, state)?;
        state.tap_hidden(pos, &hidden); // BSL-4 step 2b (no-op unless the MTP drafter is on)
        state.tokens_processed += 1;
        Ok(())
    }

    /// Validation, embedding and every layer of one token: the shared front of [`Self::forward_token`] and
    /// [`Self::forward_token_no_logits`]. Returns the final residual stream (before the output norm).
    ///
    /// # Security
    /// Bounds-checks `token_id < vocab_size`, `pos < max_seq_len`, the RoPE limit and the state's layer count
    /// before any weight is read (`CWE-125`, `CWE-400`, `CWE-20`).
    fn forward_token_hidden(
        &self,
        token_id: u32,
        pos: usize,
        state: &mut InferenceState,
    ) -> Result<Vec<f32>> {
        let manifest = self.file.manifest();
        let arch = &manifest.architecture;
        let vocab_size = arch.vocab_size;

        // SECURITY: id and position bounds before any table lookup (CWE-125, CWE-400).
        if (token_id as usize) >= vocab_size {
            return Err(RuntimeError::InvalidInput(format!(
                "token_id {token_id} out of range for vocab_size {vocab_size}"
            )));
        }
        if pos >= arch.max_seq_len {
            return Err(RuntimeError::InvalidInput(format!(
                "sequence position {pos} exceeds max_seq_len {}",
                arch.max_seq_len
            )));
        }
        self.check_rope_limit(pos)?;
        if state.kv_caches.len() != manifest.layers.len()
            || state.ssm_states.len() != manifest.layers.len()
        {
            return Err(RuntimeError::InvalidInput(
                "InferenceState layer count does not match model manifest".into(),
            ));
        }

        // 1. Embedding lookup (zero-copy single-row extraction from `token_embd.weight`); Gemma multiplies the
        //    embedding by sqrt(hidden_size) (MA-23). `token_embedding` re-checks the id bound (CWE-125).
        let mut hidden = self.token_embedding(token_id)?;
        // NRT-3 Gemma 4 E2B/E4B: the token's per-layer inputs, from its id and its scaled embedding.
        self.prepare_ple(token_id, pos, &hidden, state)?;

        // 2. Every layer of the heterogeneous graph, through the same layer-range entry point the Rubik's Cube
        //    slice lattice uses (RCR-1), so a whole pass and a pass cut into slices run identical arithmetic.
        self.forward_token_layers(pos, state, &mut hidden, 0..manifest.layers.len())?;
        Ok(hidden)
    }

    /// Runs ONE token's residual stream through layers `layers` (a contiguous range of `manifest.layers`) and
    /// leaves the result in `hidden` (RCR-1, the depth axis of the Rubik's Cube runtime).
    ///
    /// `forward_token` is exactly: [`Self::token_embedding`], this function over `0..L`, then the output norm and
    /// LM head. Cutting `0..L` into consecutive ranges and calling this once per range gives bit-identical results,
    /// because every layer reads only `hidden` and its own per-layer state (KV cache or SSM state) in `state`.
    ///
    /// # Arguments
    /// * `pos` - sequence position of the token (already validated by the caller's entry point).
    /// * `state` - the sequence's inference state; only layers inside `layers` are touched.
    /// * `hidden` - residual stream, length `hidden_size`; read and written in place.
    /// * `layers` - half-open layer range; must lie inside `0..L` and be non-empty.
    ///
    /// # Security
    /// Range, state shape and residual length are checked before any weight is read (`CWE-125`, `CWE-20`);
    /// a bad range fails closed with a fixed message instead of panicking on a slice index.
    pub fn forward_token_layers(
        &self,
        pos: usize,
        state: &mut InferenceState,
        hidden: &mut [f32],
        layers: std::ops::Range<usize>,
    ) -> Result<()> {
        let manifest = self.file.manifest();
        let hidden_size = manifest.architecture.hidden_size;
        // SECURITY: validate the slice coordinates and buffers before indexing (CWE-125, CWE-20).
        if layers.start >= layers.end || layers.end > manifest.layers.len() {
            return Err(RuntimeError::InvalidInput(format!(
                "layer range {}..{} is empty or outside 0..{}",
                layers.start,
                layers.end,
                manifest.layers.len()
            )));
        }
        if hidden.len() != hidden_size {
            return Err(RuntimeError::InvalidInput(
                "residual length does not match hidden_size".into(),
            ));
        }
        if state.kv_caches.len() != manifest.layers.len()
            || state.ssm_states.len() != manifest.layers.len()
        {
            return Err(RuntimeError::InvalidInput(
                "InferenceState layer count does not match model manifest".into(),
            ));
        }
        // AR-07: free sliding-window pages before this step appends (no-op unless NEXUS_KV_SWA_RECLAIM=1).
        state.reclaim_sliding(layers.clone());
        // PRC-21b Gemma 3n: the AltUp graph keeps several residual copies per token; it has its own layer loop.
        if manifest.architecture.variant.altup.is_some() {
            return self.gemma3n_token_layers(pos, state, hidden, layers);
        }
        let mut norm_buf = vec![0.0f32; hidden_size];
        let mut proj_buf = vec![0.0f32; hidden_size];
        // Iterate the heterogeneous layer graph (`AttentionMlp`, `AttentionMoe`, `MambaSsm`, `Mamba2`) inside the
        // requested range only. `layer_pos` stays the absolute index so KV / SSM state lookups are unchanged.
        for (layer_pos, layer) in manifest
            .layers
            .iter()
            .enumerate()
            .skip(layers.start)
            .take(layers.end - layers.start)
        {
            // CAP-424: background lanes (sweeps, dreaming) park here while interactive chat runs; a relaxed
            // atomic load when nothing interactive is in flight.
            crate::qos::layer_boundary();
            // NRT-4: page this layer's attention / router / shared weights in with a deep read queue first (only for
            // models larger than RAM, see `prefetch_on`).
            let next = manifest.layers[..layers.end].get(layer_pos + 1);
            self.prefetch_layer(layer, next, false);
            if self.guesses_experts(layer) {
                let guess = self.guess_experts(layer, hidden, state);
                self.read_ahead_experts(layer, guess.ok().flatten().into_iter().flatten());
            }
            match layer.kind {
                LayerKind::AttentionMlp => {
                    let t0 = layer_profile::start();
                    self.run_attention_block(
                        layer,
                        layer_pos,
                        pos,
                        hidden,
                        &mut norm_buf,
                        &mut proj_buf,
                        state,
                    )?;
                    layer_profile::add(&layer_profile::ATTN_NS, t0);
                    let t0 = layer_profile::start();
                    self.run_dense_mlp_block(layer, hidden, &mut norm_buf, &mut proj_buf, state)?;
                    layer_profile::add(&layer_profile::DENSE_NS, t0);
                }
                LayerKind::AttentionMoe => {
                    let t0 = layer_profile::start();
                    self.run_attention_block(
                        layer,
                        layer_pos,
                        pos,
                        hidden,
                        &mut norm_buf,
                        &mut proj_buf,
                        state,
                    )?;
                    layer_profile::add(&layer_profile::ATTN_NS, t0);
                    let t0 = layer_profile::start();
                    if layer.tensors.contains_key("pre_ffn_norm_2") {
                        // NRT-3 Gemma 4 26B-A4B: dense GeGLU MLP plus the expert block, summed.
                        self.run_gemma4_moe_ffn(
                            layer,
                            hidden,
                            &mut norm_buf,
                            &mut proj_buf,
                            state,
                        )?;
                    } else {
                        self.run_sparse_moe_block(
                            layer,
                            hidden,
                            &mut norm_buf,
                            &mut proj_buf,
                            state,
                        )?;
                    }
                    layer_profile::add(&layer_profile::MOE_NS, t0);
                }
                LayerKind::MambaSsm => {
                    self.run_mamba_ssm_block(
                        layer,
                        layer_pos,
                        hidden,
                        &mut norm_buf,
                        &mut proj_buf,
                        state,
                    )?;
                }
                LayerKind::Mamba2 => {
                    self.run_mamba2_block(
                        layer,
                        layer_pos,
                        hidden,
                        &mut norm_buf,
                        &mut proj_buf,
                        state,
                    )?;
                    // The FFN after the mixer: MoE when the layer has a router, dense SwiGLU when it has a gate,
                    // none for a pure Mamba-2 model.
                    if layer.tensors.contains_key("router") {
                        self.run_sparse_moe_block(
                            layer,
                            hidden,
                            &mut norm_buf,
                            &mut proj_buf,
                            state,
                        )?;
                    } else if layer.tensors.contains_key("gate_proj") {
                        self.run_dense_mlp_block(
                            layer,
                            hidden,
                            &mut norm_buf,
                            &mut proj_buf,
                            state,
                        )?;
                    }
                }
                LayerKind::ShortConv => {
                    self.run_shortconv_block(
                        layer,
                        layer_pos,
                        hidden,
                        &mut norm_buf,
                        &mut proj_buf,
                        state,
                    )?;
                    self.run_dense_mlp_block(layer, hidden, &mut norm_buf, &mut proj_buf, state)?;
                }
                LayerKind::GatedDeltaNet => {
                    let t0 = layer_profile::start();
                    self.run_gated_delta_block(
                        layer,
                        layer_pos,
                        pos,
                        hidden,
                        &mut norm_buf,
                        state,
                    )?;
                    layer_profile::add(&layer_profile::ATTN_NS, t0);
                    let t0 = layer_profile::start();
                    if layer.tensors.contains_key("router") {
                        self.run_sparse_moe_block(
                            layer,
                            hidden,
                            &mut norm_buf,
                            &mut proj_buf,
                            state,
                        )?;
                        layer_profile::add(&layer_profile::MOE_NS, t0);
                    } else {
                        self.run_dense_mlp_block(
                            layer,
                            hidden,
                            &mut norm_buf,
                            &mut proj_buf,
                            state,
                        )?;
                        layer_profile::add(&layer_profile::DENSE_NS, t0);
                    }
                }
            }
            // NRT-3 Gemma 4 E2B/E4B: the per-layer embedding is added after the FFN, before the output scale.
            if layer.tensors.contains_key("ple_gate") {
                self.apply_ple(layer, layer_pos, pos, hidden, state)?;
            }
            // Gemma 4 layer output scale: one scalar times the whole residual stream.
            if let Some(name) = layer.tensors.get("out_scale") {
                let scale = self.get_norm(name)?;
                if scale.len() != 1 || !scale[0].is_finite() {
                    return Err(RuntimeError::Format(format!(
                        "invalid layer output scale in layer {}",
                        layer.index
                    )));
                }
                hidden.iter_mut().for_each(|h| *h *= scale[0]);
            }
        }
        Ok(())
    }

    /// Runs consecutive tokens of ONE sequence starting at `start_pos` through the model and returns logits for the
    /// last token (`all_logits = false`) or for every token (`true`). Uses the batched weight pass unless it is
    /// disabled with `NEXUS_BATCHED_FORWARD=0` or the model does not support it; results are identical either way.
    ///
    /// # Security
    /// Chunk size is bounded by [`crate::MAX_PROMPT_BLOCK`] (`CWE-400`); all inputs are validated by `forward_batch`.
    pub fn forward_chain(
        &self,
        tokens: &[u32],
        start_pos: usize,
        state: &mut InferenceState,
        all_logits: bool,
    ) -> Result<Vec<Vec<f32>>> {
        self.forward_chain_opt(tokens, start_pos, state, all_logits, true)
    }

    /// LAT-A1/LAT-A2: [`Self::forward_chain`] that may also skip the last token's logits (`want_last = false`), for
    /// prompt chunks whose logits are thrown away (every prefill sub-chunk except the one that ends the prompt).
    /// Tokens that need no logits only fill the KV cache / recurrent state: no final norm, no LM head. The layer
    /// arithmetic is the same code either way, so the cache, and every later logit, is bit-identical; only the
    /// discarded logit vectors are no longer computed.
    ///
    /// Returns one logit vector per token when `all_logits`, else the last token's when `want_last`, else none.
    ///
    /// # Security
    /// Same bounds as [`Self::forward_chain`] (`CWE-400`); inputs are validated by `forward_batch` /
    /// `forward_token_no_logits` before any weight is read (`CWE-20`, `CWE-125`).
    pub fn forward_chain_opt(
        &self,
        tokens: &[u32],
        start_pos: usize,
        state: &mut InferenceState,
        all_logits: bool,
        want_last: bool,
    ) -> Result<Vec<Vec<f32>>> {
        // BSL-13: the lossy route tail skip never applies to chains of 2+ tokens (prompt, speculative verification);
        // a one-token chain is a plain decode step. Restored on every exit.
        let was = state.in_chain;
        state.in_chain = was || tokens.len() > 1;
        let r = self.forward_chain_inner(tokens, start_pos, state, all_logits, want_last);
        state.in_chain = was;
        r
    }

    fn forward_chain_inner(
        &self,
        tokens: &[u32],
        start_pos: usize,
        state: &mut InferenceState,
        all_logits: bool,
        want_last: bool,
    ) -> Result<Vec<Vec<f32>>> {
        let mut out: Vec<Vec<f32>> = Vec::with_capacity(if all_logits { tokens.len() } else { 1 });
        // One pass for many tokens reads each weight matrix once, and each expert that any of them chose once
        // (`batch_moe_block`); one token at a time reads them again for every token. For a model larger than RAM/2 a
        // chain must be long enough to be worth it (BML-13, `prompt_blocks.rs`), and `NEXUS_BATCHED_VERIFY=1` adds the
        // short chains of speculative verification (BML-3). Results are identical either way; this only changes the
        // read order and count.
        let batched = self.takes_batched_pass(tokens.len());
        // SECURITY: bounded tokens per pass (CWE-400).
        let most = self.pass_rule().longest.max(crate::MAX_BATCH_ITEMS);
        let mut done = 0usize;
        while done < tokens.len() {
            let end = if batched {
                (done + most).min(tokens.len())
            } else {
                done + 1
            };
            let items: Vec<BatchToken> = (done..end)
                .map(|i| BatchToken {
                    state: 0,
                    token: tokens[i],
                    pos: start_pos + i,
                    want_logits: all_logits || (want_last && i + 1 == tokens.len()),
                })
                .collect();
            let res = if batched {
                self.forward_batch(&mut [&mut *state], &items)?
            } else if items[0].want_logits {
                vec![Some(self.forward_token(
                    items[0].token,
                    items[0].pos,
                    state,
                )?)]
            } else {
                // LAT-A1: a prompt token whose logits nobody reads skips the final norm and the LM head.
                self.forward_token_no_logits(items[0].token, items[0].pos, state)?;
                vec![None]
            };
            out.extend(res.into_iter().flatten());
            done = end;
        }
        Ok(out)
    }

    /// The embedding-model spec when this `.nexus` is a text-embedding model (NRT-2).
    pub fn embedding_spec(&self) -> Option<&nexus_ollama::EmbeddingSpec> {
        self.file.manifest().architecture.variant.embedding.as_ref()
    }

    /// Width of the vectors [`Self::embed_text`] returns (the last `dense` projection, else the model width).
    pub fn embedding_dim(&self) -> usize {
        let hs = self.file.manifest().architecture.hidden_size;
        self.embedding_spec()
            .and_then(|s| s.dense.last())
            .and_then(|n| self.file.tensor_entry(n))
            .map(|e| e.shape[0])
            .unwrap_or(hs)
    }

    /// Embeds one text with a real embedding model (NRT-2): the full forward pass (bidirectional for
    /// EmbeddingGemma, causal for Qwen3-Embedding), the final norm, the model's pooling, its `dense` projections and
    /// L2 normalisation. Returns the vector, the tokens used and whether the input was truncated to the length the
    /// model computes exactly.
    ///
    /// # Errors
    /// The model is not an embedding model, or the text exceeds `MAX_PROMPT_BYTES` (CWE-400).
    pub fn embed_text(&self, text: &str) -> Result<(Vec<f32>, usize, bool)> {
        // NNS-4: an exact repeat of the same prompt returns the stored result (bit-identical). Inputs over the
        // size limit go straight to the checks below and are never hashed or cached.
        if text.len() > MAX_PROMPT_BYTES {
            return self.embed_text_uncached(text);
        }
        let key = crate::reuse_cache::key("embed_text/v1", &[text.as_bytes()]);
        self.reuse_texts.get_or_compute(
            key,
            |v| v.0.len() * 4 + 32,
            || self.embed_text_uncached(text),
        )
    }

    /// The loaded BERT-family encoder of this model (built once, on first use).
    fn bert_encoder(
        &self,
        enc_spec: &nexus_ollama::EncoderSpec,
    ) -> Result<&crate::encoder_bert::BertEncoder> {
        let enc = self.encoder.get_or_init(|| {
            crate::encoder_bert::BertEncoder::load(
                &self.file,
                enc_spec,
                self.file.manifest().architecture.vocab_size,
            )
            .map_err(|e| e.to_string())
        });
        enc.as_ref().map_err(|e| RuntimeError::Format(e.clone()))
    }

    /// True when this model scores query/document pairs: a cross-encoder (PRC-14) or a decoder reranker
    /// (Qwen3-Reranker, [`Self::is_yes_no_reranker`]).
    pub fn is_reranker(&self) -> bool {
        if self.is_yes_no_reranker() {
            return true;
        }
        self.file
            .manifest()
            .architecture
            .variant
            .encoder
            .as_ref()
            .is_some_and(|e| e.rank_head.is_some())
    }

    /// True for a decoder that judges a pair with "yes" or "no" (Qwen3-Reranker). Its score is the probability of
    /// "yes", from 0 to 1, where a cross-encoder gives a raw logit.
    pub fn is_yes_no_reranker(&self) -> bool {
        self.embedding_spec()
            .is_some_and(|s| s.rank_template.is_some())
    }

    /// Scores one pair with a decoder reranker: the model's own prompt with the query and the document in it, the
    /// final norm of the last token, the two-row head, and the softmax over "yes" and "no". Returns the probability
    /// of "yes", the tokens used and whether the document was shortened to fit.
    ///
    /// # Errors
    /// A template the vocabulary cannot spell, a query too long to leave room for a document (CWE-400), or a
    /// non-finite score (CWE-754).
    fn rerank_pair_yes_no(
        &self,
        template: &str,
        max_tokens: usize,
        query: &str,
        document: &str,
    ) -> Result<(Vec<f32>, usize, bool)> {
        let (mut ids, mut doc, tail) = self
            .tokenizer
            .encode_rank_prompt(template, query, document)
            .ok_or_else(|| {
                RuntimeError::Format("reranker prompt does not fit the vocabulary".into())
            })?;
        let limit = max_tokens.min(MAX_EMBED_BLOCK);
        let room = limit
            .checked_sub(ids.len() + tail.len())
            .filter(|&r| r > 0)
            .ok_or_else(|| {
                RuntimeError::InvalidInput(format!(
                    "the query is too long for this reranker ({limit} tokens for the whole prompt)"
                ))
            })?;
        let truncated = doc.len() > room;
        doc.truncate(room);
        ids.extend(doc);
        ids.extend(tail);
        let embeds: Vec<Vec<f32>> = ids
            .iter()
            .map(|&t| self.token_embedding(t))
            .collect::<Result<_>>()?;
        let mut state = self.new_state()?;
        let hidden = self.embeddings_block_hidden(&embeds, 0, &mut state, false)?;
        let last = hidden
            .last()
            .ok_or_else(|| RuntimeError::Format("reranker prompt is empty".into()))?;
        let out_norm = self.norm_cache.get("output_norm.weight").ok_or_else(|| {
            RuntimeError::Format("missing required tensor 'output_norm.weight'".into())
        })?;
        let mut h = vec![0.0f32; last.len()];
        let eps = self.file.manifest().architecture.rms_norm_eps;
        rmsnorm(last, out_norm, eps, &mut h)?;
        // Row 0 is "yes", row 1 "no" (checked at conversion).
        let mut logits = [0.0f32; 2];
        matvec_tensor(&self.file, nexus_ollama::DECODER_RANK_HEAD, &h, &mut logits)?;
        let yes = 1.0 / (1.0 + (logits[1] - logits[0]).exp());
        // SECURITY: a non-finite score is refused rather than ranked (CWE-754).
        if !yes.is_finite() {
            return Err(RuntimeError::Format("reranker score is not finite".into()));
        }
        Ok((vec![yes], ids.len(), truncated))
    }

    /// Scores one query/document pair with a cross-encoder reranker (PRC-14, 2026-12-12): builds the pair input
    /// `BOS query SEP [SEP] document EOS` (token type 1 on the document for BERT), runs the encoder and the
    /// classification head and returns the raw logits, the tokens used and whether the pair was truncated (the
    /// document is shortened first, then the query, so the pair fits the model's exact length).
    ///
    /// # Errors
    /// The model is not a reranker; either text exceeds `MAX_PROMPT_BYTES` (CWE-400); a non-finite score.
    pub fn rerank_pair(&self, query: &str, document: &str) -> Result<(Vec<f32>, usize, bool)> {
        // SECURITY: both texts are bounded before tokenisation (CWE-400).
        if query.len() > MAX_PROMPT_BYTES || document.len() > MAX_PROMPT_BYTES {
            return Err(RuntimeError::Security(
                "rerank input exceeds safety limit".into(),
            ));
        }
        if let Some((template, max_tokens)) = self
            .embedding_spec()
            .and_then(|s| Some((s.rank_template.as_deref()?, s.max_tokens)))
        {
            return self.rerank_pair_yes_no(template, max_tokens, query, document);
        }
        let arch = &self.file.manifest().architecture;
        let (Some(enc_spec), Some(spec)) = (
            arch.variant.encoder.as_ref(),
            arch.variant.embedding.as_ref(),
        ) else {
            return Err(RuntimeError::InvalidInput(
                "this model is not a reranker".into(),
            ));
        };
        let Some(head) = enc_spec.rank_head.as_ref() else {
            return Err(RuntimeError::InvalidInput(
                "this model is not a reranker".into(),
            ));
        };
        let bos = self.tokenizer.bos_token_id().unwrap_or(0);
        let sep = self.tokenizer.eos_token_id().ok_or_else(|| {
            RuntimeError::Format("reranker tokenizer has no separator token".into())
        })?;
        let mut q = self.tokenizer.encode(query, false);
        let mut d = self.tokenizer.encode(document, false);
        let specials = 3 + usize::from(head.double_sep);
        let limit = spec.max_tokens.clamp(specials + 2, MAX_EMBED_BLOCK);
        let truncated = q.len() + d.len() + specials > limit;
        // Keep at least one token of each text; shorten the document first (Hugging Face `longest_first` cuts the
        // longer side; the document is usually the longer one).
        while q.len() + d.len() + specials > limit {
            if d.len() >= q.len() && d.len() > 1 {
                d.pop();
            } else if q.len() > 1 {
                q.pop();
            } else {
                d.pop();
            }
        }
        let mut ids = Vec::with_capacity(q.len() + d.len() + specials);
        ids.push(bos);
        ids.extend(&q);
        ids.push(sep);
        if head.double_sep {
            ids.push(sep);
        }
        let first = ids.len();
        ids.extend(&d);
        ids.push(sep);
        let types: Option<Vec<u32>> = head
            .type_b
            .then(|| (0..ids.len()).map(|i| u32::from(i >= first)).collect());
        let embeds: Vec<Vec<f32>> = ids
            .iter()
            .map(|&t| self.token_embedding(t))
            .collect::<Result<_>>()?;
        let enc = self.bert_encoder(enc_spec)?;
        let hidden = enc.forward_typed(&embeds, types.as_deref())?;
        Ok((enc.score(&hidden)?, ids.len(), truncated))
    }

    /// The pooled-embedding computation behind [`Self::embed_text`], without the reuse cache.
    fn embed_text_uncached(&self, text: &str) -> Result<(Vec<f32>, usize, bool)> {
        let spec = self.embedding_spec().ok_or_else(|| {
            RuntimeError::InvalidInput("this model is not an embedding model".into())
        })?;
        if spec.pooling == "rank" {
            return Err(RuntimeError::InvalidInput(
                "this model is a reranker: score query/document pairs with /v1/rerank".into(),
            ));
        }
        if text.len() > MAX_PROMPT_BYTES {
            return Err(RuntimeError::Security(
                "embedding input exceeds safety limit".into(),
            ));
        }
        let mut ids = self.tokenizer.encode(text, spec.add_bos);
        let eos = self.tokenizer.eos_token_id();
        let limit = spec.max_tokens.clamp(1, MAX_EMBED_BLOCK);
        let reserve = usize::from(spec.add_eos && eos.is_some());
        let truncated = ids.len() + reserve > limit;
        ids.truncate(limit - reserve.min(limit - 1));
        if let (true, Some(e)) = (spec.add_eos, eos) {
            ids.push(e);
        }
        if ids.is_empty() {
            ids.push(self.tokenizer.bos_token_id().unwrap_or(0));
        }
        let embeds: Vec<Vec<f32>> = ids
            .iter()
            .map(|&t| self.token_embedding(t))
            .collect::<Result<_>>()?;
        // NRT-2b: BERT-family encoders run their own post-LayerNorm graph; the last block's LayerNorm is the final
        // norm, so the hidden states are pooled as they are.
        if let Some(enc_spec) = self.file.manifest().architecture.variant.encoder.as_ref() {
            let enc = self.bert_encoder(enc_spec)?;
            let hidden = enc.forward(&embeds)?;
            let mut v = match spec.pooling.as_str() {
                "mean" => {
                    let mut acc = vec![0.0f32; enc_spec.hidden];
                    for h in &hidden {
                        acc.iter_mut().zip(h).for_each(|(a, b)| *a += b);
                    }
                    let n = hidden.len() as f32;
                    acc.iter_mut().for_each(|a| *a /= n);
                    acc
                }
                "cls" => hidden[0].clone(),
                other => {
                    return Err(RuntimeError::Format(format!(
                        "encoder pooling '{other}' is not supported"
                    )))
                }
            };
            let len = v.iter().map(|x| x * x).sum::<f32>().sqrt();
            // SECURITY: a zero or non-finite vector is refused rather than returned as a fake direction (CWE-754).
            if !len.is_finite() || len == 0.0 {
                return Err(RuntimeError::Format(
                    "embedding is zero or not finite".into(),
                ));
            }
            v.iter_mut().for_each(|x| *x /= len);
            return Ok((v, ids.len(), truncated));
        }
        let mut state = self.new_state()?;
        let hidden = self.embeddings_block_hidden(&embeds, 0, &mut state, !spec.causal)?;
        let arch = &self.file.manifest().architecture;
        let out_norm = self.norm_cache.get("output_norm.weight").ok_or_else(|| {
            RuntimeError::Format("missing required tensor 'output_norm.weight'".into())
        })?;
        let norm = |h: &[f32]| -> Result<Vec<f32>> {
            let mut o = vec![0.0f32; h.len()];
            rmsnorm(h, out_norm, arch.rms_norm_eps, &mut o)?;
            Ok(o)
        };
        let mut v = match spec.pooling.as_str() {
            "mean" => {
                let mut acc = vec![0.0f32; arch.hidden_size];
                for h in &hidden {
                    acc.iter_mut().zip(norm(h)?).for_each(|(a, b)| *a += b);
                }
                let n = hidden.len() as f32;
                acc.iter_mut().for_each(|a| *a /= n);
                acc
            }
            "last" => norm(&hidden[hidden.len() - 1])?,
            "cls" => norm(&hidden[0])?,
            other => {
                return Err(RuntimeError::Format(format!(
                    "pooling '{other}' is not supported"
                )));
            }
        };
        for name in &spec.dense {
            let rows = self.tensor_out_rows(name)?;
            let mut o = vec![0.0f32; rows];
            matvec_tensor(&self.file, name, &v, &mut o)?;
            v = o;
        }
        let len = v.iter().map(|x| x * x).sum::<f32>().sqrt();
        // SECURITY: a zero or non-finite vector is refused rather than returned as a fake direction (CWE-754).
        if !len.is_finite() || len == 0.0 {
            return Err(RuntimeError::Format(
                "embedding is zero or not finite".into(),
            ));
        }
        v.iter_mut().for_each(|x| *x /= len);
        Ok((v, ids.len(), truncated))
    }

    /// True when this model carries a native vision encoder (a `.nexus` converted with a Gemma 3 or Idefics3 projector).
    pub fn supports_vision(&self) -> bool {
        self.file.manifest().architecture.variant.vision.is_some()
    }

    /// Whether one picture's soft tokens attend to each other in both directions (Gemma 3) or causally like text
    /// (Idefics3 / SmolVLM, NRT-5). `false` without a vision encoder.
    pub fn image_tokens_bidirectional(&self) -> bool {
        self.file
            .manifest()
            .architecture
            .variant
            .vision
            .as_ref()
            .is_some_and(|v| v.bidirectional_image_tokens())
    }

    /// Soft tokens one image becomes for this model, when it has a vision encoder.
    pub fn image_tokens(&self) -> Option<usize> {
        self.file
            .manifest()
            .architecture
            .variant
            .vision
            .as_ref()
            .map(|v| v.tokens_per_image)
    }

    /// MPI-3: the ids and picture span of an injected user turn that carries `image` and `content` (see
    /// [`GenSession::inject_image`]); used by sessions and by the HTTP inject route, which encodes the picture
    /// before it queues the turn for a running stream.
    ///
    /// # Errors
    /// Text too large, no vision encoder, no image markers in the chat format, or the picture cannot be encoded.
    ///
    /// # Security
    /// Text is encoded as text; markers come only from the template's own rendering (CWE-74, OWASP LLM01).
    pub fn image_turn_injection(
        &self,
        content: &str,
        image: &crate::image_codec::Rgb,
    ) -> Result<(Vec<u32>, Vec<ImageSpan>)> {
        if content.len() > MAX_PROMPT_BYTES {
            return Err(RuntimeError::InvalidInput("injected text too large".into()));
        }
        let n_tokens = self.image_token_count(image)?;
        let msg = |r: &str, c: &str| ChatMessageInput {
            role: r.into(),
            content: c.into(),
        };
        let render = |a: &str| {
            self.tokenizer.encode_chat_with_images(
                &[msg("user", "x"), msg("assistant", a), msg("user", content)],
                &[0, 0, 1],
                &[n_tokens],
            )
        };
        let no_markers = || {
            RuntimeError::InvalidInput(
                "this model's chat format has no image markers for injection".into(),
            )
        };
        let (a, sa) = render("1").ok_or_else(no_markers)?;
        let (b, sb) = render("2").ok_or_else(no_markers)?;
        let suffix = a
            .iter()
            .rev()
            .zip(b.iter().rev())
            .take_while(|(x, y)| x == y)
            .count();
        let prefix = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
        let (Some(&start_a), Some(&start_b)) = (sa.last(), sb.last()) else {
            return Err(no_markers());
        };
        // The two renderings must differ in exactly one place and the picture must sit inside the shared tail.
        if suffix == 0 || prefix + suffix >= a.len().min(b.len()) || start_a < a.len() - suffix {
            return Err(no_markers());
        }
        let mut tail = a[a.len() - suffix..].to_vec();
        let offset = start_a - (a.len() - suffix);
        if start_b - (b.len() - suffix) != offset || offset + n_tokens > tail.len() {
            return Err(no_markers());
        }
        let (embeds, grid, deepstack) = self.encode_image_full(image)?;
        self.pixtral_mark_breaks(&mut tail, offset, image)?;
        Ok((
            tail,
            vec![ImageSpan {
                start: offset,
                embeds,
                grid,
                deepstack,
            }],
        ))
    }

    /// Encodes one picture with the model's native vision encoder into soft-token embeddings of the text width
    /// (NRT-1). The encoder is built on first use and kept for the life of the engine.
    ///
    /// # Errors
    /// The model has no vision encoder, or its vision tensors are missing or malformed (fail closed, CWE-754).
    pub fn encode_image(&self, img: &crate::image_codec::Rgb) -> Result<Vec<Vec<f32>>> {
        Ok(self.encode_image_span(img)?.0)
    }

    /// Pixtral (PRC-18): writes `[IMG_BREAK]` at the end of every patch row but the last inside the placeholder run
    /// that starts at `start`, so the prompt ids are exactly the reference processor's. The span's embeddings already
    /// carry the break vectors; this only makes the ids (and anything that reads them) agree. A no-op for every other
    /// tower.
    ///
    /// # Security
    /// Every index is checked against the run length and `ids` (CWE-129); a mismatch is refused, not skipped.
    fn pixtral_mark_breaks(
        &self,
        ids: &mut [u32],
        start: usize,
        img: &crate::image_codec::Rgb,
    ) -> Result<()> {
        let (VisionTower::Pixtral(v), Some(brk)) =
            (self.vision_tower()?, self.tokenizer.pixtral_break_id())
        else {
            return Ok(());
        };
        let (rows, cols) = v.grid_for(img.width as usize, img.height as usize)?;
        let n = rows * cols + rows - 1;
        if start.checked_add(n).is_none_or(|end| end > ids.len()) {
            return Err(RuntimeError::Format(
                "picture placeholders do not fit the prompt".into(),
            ));
        }
        for r in 0..rows.saturating_sub(1) {
            ids[start + r * (cols + 1) + cols] = brk;
        }
        Ok(())
    }

    /// The vision tower, built on first use (NRT-1, NRT-5).
    fn vision_tower(&self) -> Result<&VisionTower> {
        let arch = &self.file.manifest().architecture;
        let spec = arch.variant.vision.as_ref().ok_or_else(|| {
            RuntimeError::InvalidInput(
                "this model has no vision encoder; it cannot read images".into(),
            )
        })?;
        let enc = self.vision.get_or_init(|| {
            // SECURITY: the projector type is one of the validated allow-list; each tower checks its own tensors.
            let tower = if spec.projector == "pixtral" {
                crate::vision_pixtral::PixtralVision::load(&self.file, spec, arch.hidden_size)
                    .map(VisionTower::Pixtral)
            } else if spec.dynamic_resolution() {
                crate::vision_qwen2vl::Qwen2VlVision::load(&self.file, spec, arch.hidden_size)
                    .map(VisionTower::Qwen2Vl)
            } else {
                crate::vision_gemma3::Gemma3Vision::load(&self.file, spec, arch.hidden_size)
                    .map(VisionTower::Siglip)
            };
            tower.map_err(|e| e.to_string())
        });
        enc.as_ref().map_err(|e| RuntimeError::Format(e.clone()))
    }

    /// Soft tokens `img` becomes for this model: fixed for SigLIP towers, `rows * cols` of its resized grid for
    /// Qwen2-VL (computed from the size alone, without encoding).
    pub fn image_token_count(&self, img: &crate::image_codec::Rgb) -> Result<usize> {
        match self.vision_tower()? {
            VisionTower::Siglip(v) => Ok(v.tokens_per_image()),
            VisionTower::Qwen2Vl(v) => {
                let (r, c) = v.grid_for(img.width as usize, img.height as usize)?;
                Ok(r * c)
            }
            VisionTower::Pixtral(v) => v.span_len(img.width as usize, img.height as usize),
        }
    }

    /// Encodes one picture with the model's native vision encoder into soft-token embeddings of the text width and,
    /// for dynamic-resolution towers, their grid (NRT-5). The encoder is built on first use.
    ///
    /// # Errors
    /// The model has no vision encoder, or its vision tensors are missing or malformed (fail closed, CWE-754).
    pub fn encode_image_span(
        &self,
        img: &crate::image_codec::Rgb,
    ) -> Result<(Vec<Vec<f32>>, Option<(usize, usize)>)> {
        let tower = self.vision_tower()?;
        // Qwen3-VL (PRC-18): the DeepStack features are part of the result, so the token-only reuse caches are not
        // used for it; everything else goes through them as before.
        if let VisionTower::Qwen2Vl(v) = tower {
            if v.has_deepstack() {
                let (t, g, _) = v.encode_full(img)?;
                return Ok((t, Some(g)));
            }
        }
        let grid = match tower {
            // Pixtral's span is fed as plain 1-D positions (its text model is Mistral Nemo, no M-RoPE).
            VisionTower::Siglip(_) | VisionTower::Pixtral(_) => None,
            VisionTower::Qwen2Vl(v) => Some(v.grid_for(img.width as usize, img.height as usize)?),
        };
        // NNS-11: a near-duplicate of a recent frame (every 32 x 32 patch within the tolerance, same size, so the
        // same grid) reuses that frame's tokens. Off by default (NNS-SR-1).
        if let Some(t) = self.nns_frames.lock().ok().and_then(|mut f| f.lookup(img)) {
            return Ok(((*t).clone(), grid));
        }
        // NNS-4: the same picture (same size and pixels) gives the same soft tokens; return the stored ones.
        // SECURITY: the key covers width, height and every pixel byte (SHA-256, CWE-328); the value is the
        // encoder's own output, never client data (CWE-345). The grid is a pure function of the size.
        let key = crate::reuse_cache::key(
            "encode_image/v1",
            &[
                &img.width.to_le_bytes(),
                &img.height.to_le_bytes(),
                &img.pixels,
            ],
        );
        let tokens = self.reuse_images.get_or_compute(
            key,
            |v| v.iter().map(|r| r.len() * 4 + 24).sum::<usize>() + 24,
            || {
                // NXDB-42: a picture this model encoded before (even in an earlier run) is read from disk.
                if let Some(t) = self.nxdb_encoder_get(img) {
                    return Ok::<_, RuntimeError>(std::sync::Arc::new(t));
                }
                let t = match tower {
                    VisionTower::Siglip(v) => v.encode(img)?,
                    VisionTower::Qwen2Vl(v) => v.encode(img)?.0,
                    VisionTower::Pixtral(v) => v.encode(img)?.0,
                };
                self.nxdb_encoder_put(img, &t);
                Ok(std::sync::Arc::new(t))
            },
        )?;
        if let Ok(mut f) = self.nns_frames.lock() {
            f.store(img, tokens.clone());
        }
        Ok(((*tokens).clone(), grid))
    }

    /// [`Self::encode_image_span`] plus the Qwen3-VL DeepStack token lists (PRC-18; empty for other towers).
    ///
    /// # Errors
    /// As [`Self::encode_image_span`].
    pub fn encode_image_full(
        &self,
        img: &crate::image_codec::Rgb,
    ) -> Result<crate::vision_qwen2vl::EncodedPictureOpt> {
        if let VisionTower::Qwen2Vl(v) = self.vision_tower()? {
            if v.has_deepstack() {
                let (t, g, d) = v.encode_full(img)?;
                return Ok((t, Some(g), d));
            }
        }
        let (t, g) = self.encode_image_span(img)?;
        Ok((t, g, Vec::new()))
    }

    /// Feeds one picture span at cache position `start` (NRT-1, NRT-5): bidirectionally for Gemma 3, causally
    /// otherwise, and with M-RoPE grid positions for Qwen2-VL, after which the text positions move by
    /// `max(rows, cols) - rows * cols`. Returns the logits after the last picture token.
    ///
    /// # Security
    /// The grid must match the span length exactly (CWE-20); positions use checked arithmetic (CWE-190).
    pub(crate) fn forward_image_span(
        &self,
        sp: &ImageSpan,
        start: usize,
        state: &mut InferenceState,
    ) -> Result<Vec<f32>> {
        let both_ways = self.image_tokens_bidirectional();
        let mrope = self
            .file
            .manifest()
            .architecture
            .variant
            .mrope_sections
            .is_some();
        let Some((rows, cols)) = sp.grid.filter(|_| mrope) else {
            return self.forward_embeddings_block(&sp.embeds, start, state, both_ways);
        };
        let n = sp.embeds.len();
        if rows.checked_mul(cols) != Some(n) || n == 0 {
            return Err(RuntimeError::InvalidInput(
                "picture grid does not match its tokens".into(),
            ));
        }
        let base = state.rope_pos(start)?;
        let positions: Vec<[usize; 3]> = (0..rows)
            .flat_map(|r| (0..cols).map(move |c| [base, base + r, base + c]))
            .collect();
        // PRC-18 DeepStack: at most one list per text layer, each exactly one vector per picture token (CWE-20).
        let layers = self.file.manifest().layers.len();
        let hs = self.file.manifest().architecture.hidden_size;
        if sp.deepstack.len() > layers
            || sp.deepstack.iter().any(|d| {
                d.len() != n
                    || d.iter()
                        .any(|v| v.len() != hs || v.iter().any(|x| !x.is_finite()))
            })
        {
            return Err(RuntimeError::InvalidInput(
                "picture DeepStack features do not match its tokens".into(),
            ));
        }
        state.mrope_block = Some((start, positions));
        state.deepstack_block = (!sp.deepstack.is_empty()).then(|| sp.deepstack.clone());
        let out = self.forward_embeddings_block(&sp.embeds, start, state, both_ways);
        state.mrope_block = None;
        state.deepstack_block = None;
        let out = out?;
        // The next text token sits at rotary position base + max(rows, cols), cache position start + n.
        state.rope_shift = state
            .rope_shift
            .checked_add(rows.max(cols) as i64 - n as i64)
            .ok_or_else(|| RuntimeError::InvalidInput("rotary position out of range".into()))?;
        Ok(out)
    }

    /// Turns the exact reuse caches (NNS-4) on or off; off drops every cached entry. They start off unless
    /// `NEXUS_NNS_REUSE=on` (NNS-SR-1).
    pub fn set_reuse_caches(&self, on: bool) {
        self.reuse_images.set_enabled(on);
        self.reuse_texts.set_enabled(on);
        self.reuse_audio.set_enabled(on);
    }

    /// Sets the near-duplicate frame reuse tolerance (NNS-11): `None` turns it off and drops the stored frames;
    /// a value outside `0.5..=32` also turns it off (fail safe).
    pub fn set_frame_reuse(&self, tolerance: Option<f32>) {
        if let Ok(mut f) = self.nns_frames.lock() {
            f.set_tolerance(tolerance);
        }
    }

    /// Sets patch-level reuse inside the SigLIP vision encoder (NNS-11, `neuro_token_reuse.rs`): `Some(relative
    /// tolerance)` in `0.001..=1` or `None` for off (drops the stored frame). Builds the encoder if needed.
    ///
    /// # Errors
    /// No vision encoder, a dynamic-resolution (Qwen2-VL) encoder, which this does not cover, or a tolerance out of
    /// range (CWE-20).
    pub fn set_token_reuse(&self, tolerance: Option<f32>) -> Result<()> {
        match self.vision_tower()? {
            VisionTower::Siglip(v) => v.set_token_reuse(tolerance),
            VisionTower::Qwen2Vl(_) | VisionTower::Pixtral(_) => Err(RuntimeError::InvalidInput(
                "patch-level reuse covers SigLIP encoders only".into(),
            )),
        }
    }

    /// Counters of patch-level reuse (NNS-11); zero when there is no SigLIP encoder yet.
    pub fn token_reuse_stats(&self) -> crate::neuro_token_reuse::TokenReuseStats {
        match self.vision.get() {
            Some(Ok(VisionTower::Siglip(v))) => v.token_reuse_stats(),
            _ => Default::default(),
        }
    }

    /// Counters of the frame reuse (NNS-11): frames reused and frames encoded while it was on.
    pub fn frame_reuse_stats(&self) -> crate::neuro_frame_reuse::FrameReuseStats {
        self.nns_frames
            .lock()
            .map(|f| f.stats())
            .unwrap_or_default()
    }

    /// Counters of the exact reuse caches (NNS-4): `(images, texts)`. Counts and times only, no content.
    pub fn reuse_cache_stats(
        &self,
    ) -> (
        crate::reuse_cache::CacheStats,
        crate::reuse_cache::CacheStats,
    ) {
        (self.reuse_images.stats(), self.reuse_texts.stats())
    }

    /// NXDB-42: keeps this model's image soft tokens in the NXDB encoder cache folder `dir` (created owner-only by
    /// nexus-database `vision::EncoderCache`), so a picture is encoded once even across restarts. At most
    /// `max_total_bytes` on disk (oldest evicted).
    ///
    /// The encoder id is SHA-256 over the vision spec and every vision tensor (`v.*`, `mm.*`: name, dtype, bytes),
    /// so another model, another projector or changed weights can never hit an entry (CWE-345). Answers are the
    /// same as without the cache: the f32 tokens are stored bit for bit, and every read is chunk-verified.
    ///
    /// # Errors
    /// No vision encoder, or the folder cannot be opened.
    pub fn attach_nxdb_encoder_cache(
        &self,
        dir: &std::path::Path,
        max_total_bytes: u64,
    ) -> Result<()> {
        use sha2::{Digest, Sha256};
        let spec = self
            .file
            .manifest()
            .architecture
            .variant
            .vision
            .as_ref()
            .ok_or_else(|| {
                RuntimeError::InvalidInput(
                    "this model has no vision encoder; it cannot read images".into(),
                )
            })?;
        let mut h = Sha256::new();
        h.update(b"nexus-encoder-id-v1");
        let spec_json =
            serde_json::to_vec(spec).map_err(|e| RuntimeError::Format(e.to_string()))?;
        h.update((spec_json.len() as u64).to_le_bytes());
        h.update(&spec_json);
        let mut n = 0usize;
        for t in &self.file.manifest().tensors {
            if !(t.name.starts_with("v.") || t.name.starts_with("mm.")) {
                continue;
            }
            let b = self.file.tensor_bytes(t)?;
            for f in [t.name.as_bytes(), format!("{:?}", t.dtype).as_bytes(), b] {
                h.update((f.len() as u64).to_le_bytes());
                h.update(f);
            }
            n += 1;
        }
        if n == 0 {
            return Err(RuntimeError::InvalidInput(
                "no vision tensors to identify the encoder".into(),
            ));
        }
        let id = format!("nexus-enc:{}", hex::encode(h.finalize()));
        let limits = nexus_nxdb::imagegen::CacheLimits {
            // SECURITY: one entry is at most 256 MiB of tokens (CWE-400); the total is the caller's cap.
            max_entry_bytes: 256 << 20,
            max_total_bytes,
        };
        // SECURITY: the folder holds features derived from the person's pictures: owner-only, created before the
        // cache writes anything (0700 on Unix, one owner ACE on Windows; CWE-732, NIST AC-3). A link is refused.
        if std::fs::symlink_metadata(dir).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(RuntimeError::InvalidInput(
                "the encoder cache folder is a link".into(),
            ));
        }
        std::fs::create_dir_all(dir)
            .map_err(|e| RuntimeError::Format(format!("NXDB encoder cache: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| RuntimeError::Format(format!("NXDB encoder cache: {e}")))?;
        }
        #[cfg(windows)]
        crate::winacl::restrict_dir_to_owner(dir)
            .map_err(|e| RuntimeError::Format(format!("NXDB encoder cache: {e}")))?;
        let cache = nexus_nxdb::vision::EncoderCache::open(dir, limits)
            .map_err(|e| RuntimeError::Format(format!("NXDB encoder cache: {e}")))?;
        if let Ok(mut g) = self.nxdb_images.lock() {
            *g = Some((id, cache));
        }
        Ok(())
    }

    /// NXDB-42: counters of the on-disk encoder cache (`None` when none is attached). Counts only, no content.
    pub fn nxdb_encoder_cache_stats(&self) -> Option<nexus_nxdb::imagegen::CacheCounters> {
        self.nxdb_images
            .lock()
            .ok()?
            .as_ref()
            .map(|(_, c)| c.counters())
    }

    /// Image id for the encoder cache: SHA-256 over the decoded picture (size and pixels), the same picture the
    /// encoder sees.
    fn nxdb_image_id(img: &crate::image_codec::Rgb) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"nexus-picture-v1");
        h.update(img.width.to_le_bytes());
        h.update(img.height.to_le_bytes());
        h.update(&img.pixels);
        hex::encode(h.finalize())
    }

    /// NXDB-42: the cached tokens of `img`, or `None` (no cache, a miss, or an entry that fails its checks).
    ///
    /// Security: the entry is untrusted bytes: chunk hashes are checked by the cache, then the shape header must
    /// match the bytes exactly and the width must equal the model's hidden size (CWE-20, CWE-130); a bad entry is
    /// a miss, so the encoder runs (fail safe).
    fn nxdb_encoder_get(&self, img: &crate::image_codec::Rgb) -> Option<Vec<Vec<f32>>> {
        let mut g = self.nxdb_images.lock().ok()?;
        let (id, cache) = g.as_mut()?;
        let b = cache.get(id, &Self::nxdb_image_id(img))?;
        let rows = u32::from_le_bytes(b.get(0..4)?.try_into().ok()?) as usize;
        let dim = u32::from_le_bytes(b.get(4..8)?.try_into().ok()?) as usize;
        if rows == 0 || dim != self.file.manifest().architecture.hidden_size {
            return None;
        }
        if rows.checked_mul(dim)?.checked_mul(4)?.checked_add(8)? != b.len() {
            return None;
        }
        Some(
            b[8..]
                .chunks_exact(dim * 4)
                .map(|r| {
                    // as_chunks gives fixed 4-byte arrays (no index math); `rows*dim*4+8 == len` is checked above.
                    r.as_chunks::<4>()
                        .0
                        .iter()
                        .map(|f| f32::from_le_bytes(*f))
                        .collect()
                })
                .collect(),
        )
    }

    /// NXDB-42: stores `tokens` for `img` when a cache is attached; a failed write only costs a later re-encode.
    fn nxdb_encoder_put(&self, img: &crate::image_codec::Rgb, tokens: &[Vec<f32>]) {
        let Ok(mut g) = self.nxdb_images.lock() else {
            return;
        };
        let Some((id, cache)) = g.as_mut() else {
            return;
        };
        let dim = tokens.first().map_or(0, Vec::len);
        if dim == 0 || tokens.iter().any(|r| r.len() != dim) {
            return;
        }
        let (Ok(r32), Ok(d32)) = (u32::try_from(tokens.len()), u32::try_from(dim)) else {
            return;
        };
        let mut b = Vec::with_capacity(8 + tokens.len() * dim * 4);
        b.extend_from_slice(&r32.to_le_bytes());
        b.extend_from_slice(&d32.to_le_bytes());
        for r in tokens {
            for v in r {
                b.extend_from_slice(&v.to_le_bytes());
            }
        }
        let _ = cache.put(id, &Self::nxdb_image_id(img), &b);
    }

    /// Counters of the exact audio window cache (NNS-11). Counts and times only, no content.
    pub fn audio_reuse_stats(&self) -> crate::reuse_cache::CacheStats {
        self.reuse_audio.stats()
    }

    /// Runs a block of input EMBEDDINGS (not token ids) through the model at positions `start_pos..`, appending to
    /// `state`, and returns the logits after the last one. With `bidirectional`, every position of the block
    /// attends to every other one (all keys of a layer are appended before any query attends): the Gemma 3 rule
    /// for the soft tokens of one image. Without it, the result equals feeding the same vectors causally.
    ///
    /// The embeddings are used as given: no `embed_scale` (Gemma scales token embeddings only, not image
    /// features). Weight matrices are read once per layer for the whole block.
    ///
    /// # Security
    /// Validates block size, widths, finiteness and positions before computing (`CWE-20`, `CWE-400`,
    /// `CWE-125`). Layer kinds other than dense attention are refused by name (`CWE-754`).
    pub fn forward_embeddings_block(
        &self,
        embeds: &[Vec<f32>],
        start_pos: usize,
        state: &mut InferenceState,
        bidirectional: bool,
    ) -> Result<Vec<f32>> {
        let hidden = self.embeddings_block_hidden(embeds, start_pos, state, bidirectional)?;
        let last = hidden
            .last()
            .ok_or_else(|| RuntimeError::InvalidInput("empty embedding block".into()))?;
        self.logits_from_hidden(last, state)
    }

    /// The residual stream after the last layer (before the final norm) for every position of an embedding block;
    /// the shared body of [`Self::forward_embeddings_block`] and the embedding-model path.
    pub(crate) fn embeddings_block_hidden(
        &self,
        embeds: &[Vec<f32>],
        start_pos: usize,
        state: &mut InferenceState,
        bidirectional: bool,
    ) -> Result<Vec<Vec<f32>>> {
        let manifest = self.file.manifest();
        let arch = &manifest.architecture;
        let hs = arch.hidden_size;
        let n = embeds.len();
        if n == 0 || n > MAX_EMBED_BLOCK {
            return Err(RuntimeError::InvalidInput(
                "embedding block must hold 1..=4096 vectors".into(),
            ));
        }
        if embeds
            .iter()
            .any(|e| e.len() != hs || e.iter().any(|v| !v.is_finite()))
        {
            return Err(RuntimeError::InvalidInput(
                "every embedding must be finite and as wide as the model".into(),
            ));
        }
        let end = start_pos
            .checked_add(n)
            .filter(|&e| e <= arch.max_seq_len)
            .ok_or_else(|| {
                RuntimeError::InvalidInput("embedding block runs past max_seq_len".into())
            })?;
        self.check_rope_limit(end - 1)?;
        if state.kv_caches.len() != manifest.layers.len() {
            return Err(RuntimeError::InvalidInput(
                "InferenceState layer count does not match model manifest".into(),
            ));
        }
        // PRC-21b Gemma 3n: soft tokens (audio) run causally, one position at a time through the AltUp layer loop.
        // Their per-layer inputs use row 0 of the per-layer table (Hugging Face maps ids past the table there) and
        // the soft embedding itself for the projection half.
        if arch.variant.altup.is_some() {
            if bidirectional {
                return Err(RuntimeError::InvalidInput(
                    "Gemma 3n soft tokens are causal; bidirectional blocks are not supported"
                        .into(),
                ));
            }
            let mut out = Vec::with_capacity(n);
            for (i, e) in embeds.iter().enumerate() {
                let pos = start_pos + i;
                let mut h = e.clone();
                self.prepare_ple(0, pos, &h, state)?;
                self.forward_token_layers(pos, state, &mut h, 0..manifest.layers.len())?;
                out.push(h);
            }
            state.tokens_processed += n;
            return Ok(out);
        }
        if let Some(l) = manifest
            .layers
            .iter()
            .find(|l| l.kind != LayerKind::AttentionMlp)
        {
            return Err(RuntimeError::InvalidInput(format!(
                "embedding input is implemented for dense attention layers only (layer {} is {:?})",
                l.index, l.kind
            )));
        }
        let mut hidden: Vec<Vec<f32>> = embeds.to_vec();
        self.embeddings_block_layers(
            &mut hidden,
            start_pos,
            state,
            bidirectional,
            0..manifest.layers.len(),
        )?;
        state.tokens_processed += n;
        Ok(hidden)
    }

    /// The model's last hidden states (after the final norm) for `token_ids` at positions `start_pos..`, appending to
    /// `state`: what Hugging Face calls `last_hidden_state`. LTX-E31: a picture model reads its prompt this way. The
    /// answer has one row of `hidden_size` numbers per token; nothing is generated.
    ///
    /// # Security
    /// Ids, block size and positions are checked before any weight is read ([`Self::token_embedding`],
    /// [`Self::embeddings_block_hidden`]; `CWE-125`, `CWE-400`).
    pub fn final_hidden_states(
        &self,
        token_ids: &[u32],
        start_pos: usize,
        state: &mut InferenceState,
    ) -> Result<Vec<Vec<f32>>> {
        // SECURITY: refuse an oversized block before an embedding is made for it (CWE-400).
        if token_ids.len() > MAX_EMBED_BLOCK {
            return Err(RuntimeError::InvalidInput(
                "a block holds at most 4096 tokens".into(),
            ));
        }
        let embeds = token_ids
            .iter()
            .map(|&id| self.token_embedding(id))
            .collect::<Result<Vec<_>>>()?;
        let hidden = self.embeddings_block_hidden(&embeds, start_pos, state, false)?;
        let norm = self.norm_cache.get("output_norm.weight").ok_or_else(|| {
            RuntimeError::Format("missing required tensor 'output_norm.weight'".into())
        })?;
        let eps = self.file.manifest().architecture.rms_norm_eps;
        hidden
            .iter()
            .map(|h| {
                let mut row = vec![0.0f32; h.len()];
                rmsnorm(h, norm, eps, &mut row)?;
                Ok(row)
            })
            .collect()
    }

    /// Layer-range form of the embedding-block pass (RCR-3 part 2): runs the residual streams `hidden` of one block
    /// (one per position `start_pos..start_pos + hidden.len()`) through layers `layers` only, appending to `state`'s
    /// KV caches for those layers. An image's soft tokens can therefore enter a Rubik's Cube slice lattice: running
    /// `0..L` as consecutive ranges is bit-identical to one whole [`Self::forward_embeddings_block`], because each
    /// layer reads only `hidden` and its own KV cache. Bidirectional attention stays inside each layer (all keys of
    /// the block are appended before any query of that layer attends).
    ///
    /// Call [`Self::finish_embeddings_block`] after the last range for the logits.
    ///
    /// # Arguments
    /// * `hidden` - the block's residual streams, each `hidden_size` wide and finite (image features as given, no
    ///   `embed_scale`); updated in place.
    /// * `start_pos` - position of the first vector; the same for every range of one block.
    /// * `layers` - non-empty half-open range inside `0..L`; ranges must be applied in order, each once.
    ///
    /// # Security
    /// Range, block size, widths, finiteness, positions and state shape are checked before any weight is read
    /// (`CWE-125`, `CWE-20`, `CWE-400`); layers other than dense attention inside the range are refused by name
    /// (`CWE-754`). Like the token slice API, the caller must not repeat or skip a range (the KV cache is appended).
    pub fn embeddings_block_layers(
        &self,
        hidden: &mut [Vec<f32>],
        start_pos: usize,
        state: &mut InferenceState,
        bidirectional: bool,
        layers: std::ops::Range<usize>,
    ) -> Result<()> {
        let manifest = self.file.manifest();
        let arch = &manifest.architecture;
        let hs = arch.hidden_size;
        let n = hidden.len();
        // SECURITY: validate every coordinate and buffer before indexing or reading weights (CWE-125, CWE-20).
        if layers.start >= layers.end || layers.end > manifest.layers.len() {
            return Err(RuntimeError::InvalidInput(format!(
                "layer range {}..{} is empty or outside 0..{}",
                layers.start,
                layers.end,
                manifest.layers.len()
            )));
        }
        if n == 0 || n > MAX_EMBED_BLOCK {
            return Err(RuntimeError::InvalidInput(
                "embedding block must hold 1..=4096 vectors".into(),
            ));
        }
        if hidden
            .iter()
            .any(|e| e.len() != hs || e.iter().any(|v| !v.is_finite()))
        {
            return Err(RuntimeError::InvalidInput(
                "every embedding must be finite and as wide as the model".into(),
            ));
        }
        let end = start_pos
            .checked_add(n)
            .filter(|&e| e <= arch.max_seq_len)
            .ok_or_else(|| {
                RuntimeError::InvalidInput("embedding block runs past max_seq_len".into())
            })?;
        self.check_rope_limit(end - 1)?;
        if state.kv_caches.len() != manifest.layers.len() {
            return Err(RuntimeError::InvalidInput(
                "InferenceState layer count does not match model manifest".into(),
            ));
        }
        // PRC-21b: Gemma 3n soft tokens take the whole-model path in `embeddings_block_hidden` only.
        if arch.variant.altup.is_some() {
            return Err(RuntimeError::InvalidInput(
                "layer slices of an embedding block are not supported for Gemma 3n".into(),
            ));
        }
        // AR-07: free sliding-window pages before the block appends (every query of the block is at start_pos on).
        state.reclaim_sliding(layers.clone());
        if let Some(l) = manifest
            .layers
            .iter()
            .skip(layers.start)
            .take(layers.end - layers.start)
            .find(|l| l.kind != LayerKind::AttentionMlp)
        {
            return Err(RuntimeError::InvalidInput(format!(
                "embedding input is implemented for dense attention layers only (layer {} is {:?})",
                l.index, l.kind
            )));
        }
        // Batched projection when no GPU tensor is selected; otherwise one `linear` per row (same arithmetic).
        let lin_many =
            |name: &str, xs: &[Vec<f32>], state: &mut InferenceState| -> Result<Vec<Vec<f32>>> {
                if self.gpu_q8.as_ref().is_some_and(|g| g.matches(name)) {
                    let rows = self.tensor_out_rows(name)?;
                    let mut outs = Vec::with_capacity(xs.len());
                    for x in xs {
                        let mut o = vec![0.0f32; rows];
                        self.linear(name, x, &mut o, state)?;
                        outs.push(o);
                    }
                    return Ok(outs);
                }
                let refs: Vec<&[f32]> = xs.iter().map(|v| v.as_slice()).collect();
                let mut outs = Vec::with_capacity(xs.len());
                for chunk in refs.chunks(crate::MAX_BATCH_ITEMS) {
                    let ads = vec![state.adapter.clone(); chunk.len()];
                    outs.extend(self.linear_batch(name, chunk, &ads)?);
                }
                state.cpu_matvecs = state.cpu_matvecs.saturating_add(xs.len() as u64);
                Ok(outs)
            };
        let rs = arch.variant.residual_scale.unwrap_or(1.0);
        let mut scratch = vec![0.0f32; hs];
        for (layer_pos, layer) in manifest
            .layers
            .iter()
            .enumerate()
            .skip(layers.start)
            .take(layers.end - layers.start)
        {
            // --- attention ---
            let attn_norm = self.get_norm(require_role(layer, "attn_norm")?)?;
            let mut norms = Vec::with_capacity(n);
            for h in hidden.iter() {
                let mut nb = vec![0.0f32; hs];
                rmsnorm(h, attn_norm, arch.rms_norm_eps, &mut nb)?;
                norms.push(nb);
            }
            let qs = lin_many(require_role(layer, "q_proj")?, &norms, state)?;
            let ks = lin_many(require_role(layer, "k_proj")?, &norms, state)?;
            let vs = match layer.tensors.get("v_proj") {
                Some(name) => lin_many(name, &norms, state)?,
                None if arch.family == "gemma4" => ks.clone(),
                None => {
                    return Err(RuntimeError::Format(format!(
                        "layer {} missing required tensor role 'v_proj'",
                        layer.index
                    )))
                }
            };
            let mut attn_outs = Vec::with_capacity(n);
            let mut rotated = Vec::with_capacity(n);
            for (i, ((q, k), v)) in qs.into_iter().zip(ks).zip(vs).enumerate() {
                let q = self.attn_prepare(layer, layer_pos, start_pos + i, q, k, v, state)?;
                if bidirectional {
                    rotated.push(q);
                } else {
                    attn_outs.push(self.attn_attend(layer, layer_pos, &q, state)?);
                }
            }
            // Bidirectional: every key of the block is in the cache now, so each query sees the whole block.
            for q in &rotated {
                attn_outs.push(self.attn_attend(layer, layer_pos, q, state)?);
            }
            let projs = lin_many(require_role(layer, "o_proj")?, &attn_outs, state)?;
            for (h, mut p) in hidden.iter_mut().zip(projs) {
                self.add_bias(layer, "o_bias", &mut p)?;
                self.apply_post_norm(layer, "post_attn_norm", &mut p, &mut scratch)?;
                h.iter_mut().zip(&p).for_each(|(a, b)| *a += rs * b);
            }
            // --- dense MLP ---
            let ffn_norm = self.get_norm(require_role(layer, "ffn_norm")?)?;
            let mut norms = Vec::with_capacity(n);
            for h in hidden.iter() {
                let mut nb = vec![0.0f32; hs];
                rmsnorm(h, ffn_norm, arch.rms_norm_eps, &mut nb)?;
                norms.push(nb);
            }
            // NNS-5: record the batched FFN inputs too when a predictor-training capture is on (off by default).
            if self
                .nns_capture_on
                .load(std::sync::atomic::Ordering::Relaxed)
            {
                for nb in &norms {
                    self.nns_capture_record(layer.index, nb);
                }
            }
            let mut gates = lin_many(require_role(layer, "gate_proj")?, &norms, state)?;
            let mut ups = lin_many(require_role(layer, "up_proj")?, &norms, state)?;
            let mut acts = Vec::with_capacity(n);
            for (g, u) in gates.iter_mut().zip(ups.iter_mut()) {
                self.add_bias(layer, "gate_bias", g)?;
                self.add_bias(layer, "up_bias", u)?;
                let mut a = vec![0.0f32; g.len()];
                if arch.variant.ffn_activation.as_deref() == Some("gelu_tanh") {
                    geglu_elementwise(g, u, &mut a)?;
                } else {
                    swiglu_elementwise(g, u, &mut a)?;
                }
                acts.push(a);
            }
            let downs = lin_many(require_role(layer, "down_proj")?, &acts, state)?;
            for (h, mut p) in hidden.iter_mut().zip(downs) {
                self.add_bias(layer, "down_bias", &mut p)?;
                self.apply_post_norm(layer, "post_ffn_norm", &mut p, &mut scratch)?;
                h.iter_mut().zip(&p).for_each(|(a, b)| *a += rs * b);
            }
            if let Some(name) = layer.tensors.get("out_scale") {
                let scale = self.get_norm(name)?;
                if scale.len() != 1 || !scale[0].is_finite() {
                    return Err(RuntimeError::Format(format!(
                        "invalid layer output scale in layer {}",
                        layer.index
                    )));
                }
                hidden.iter_mut().flatten().for_each(|h| *h *= scale[0]);
            }
            // PRC-18 Qwen3-VL DeepStack: the picture's features for this layer join the residual stream after the
            // layer (Hugging Face `_deepstack_process`). Shapes were checked by `forward_image_span`.
            if let Some(ds) = state
                .deepstack_block
                .as_ref()
                .and_then(|d| d.get(layer_pos))
            {
                for (h, add) in hidden.iter_mut().zip(ds) {
                    h.iter_mut().zip(add).for_each(|(a, b)| *a += b);
                }
            }
        }
        Ok(())
    }

    /// Ends an embedding block run through [`Self::embeddings_block_layers`] (RCR-3 part 2): counts the block's
    /// positions on `state` and returns the logits after its last vector, exactly as the tail of
    /// [`Self::forward_embeddings_block`].
    ///
    /// # Security
    /// An empty block or a vector of the wrong width is refused (`CWE-20`, `CWE-125`).
    pub fn finish_embeddings_block(
        &self,
        hidden: &[Vec<f32>],
        state: &mut InferenceState,
    ) -> Result<Vec<f32>> {
        let hs = self.file.manifest().architecture.hidden_size;
        let last = hidden
            .last()
            .filter(|h| h.len() == hs)
            .ok_or_else(|| RuntimeError::InvalidInput("empty embedding block".into()))?;
        let logits = self.logits_from_hidden(last, state)?;
        state.tokens_processed += hidden.len();
        Ok(logits)
    }

    /// RCR-8 cube folding: proposes up to `n` greedy draft tokens after `first` (at position `pos`) by running only
    /// layers `0..exit` and reading the LM head off the partial residual (an early exit). The drafts' KV rows in
    /// those layers are discarded before returning, so `state` is exactly as it was and the caller verifies
    /// `first` and the drafts with the full model in one chain.
    ///
    /// # Preconditions
    /// Attention-only model (the session checks this: an SSM state could not be rolled back) and `1 <= exit < L`.
    ///
    /// # Security
    /// Positions are checked against `max_seq_len` and the RoPE limit before each pass (`CWE-20`, `CWE-125`); the
    /// draft count is bounded by the caller ([`MAX_EARLY_EXIT_DRAFT`], `CWE-400`).
    pub(crate) fn early_exit_drafts(
        &self,
        first: u32,
        pos: usize,
        state: &mut InferenceState,
        exit: usize,
        n: usize,
    ) -> Result<Vec<u32>> {
        let arch = &self.file.manifest().architecture;
        let mut drafts = Vec::with_capacity(n);
        let mut t = first;
        let mut result = Ok(());
        for i in 0..n {
            let p = pos + i;
            // The last draft must still fit the context together with `first`.
            if p + 1 >= arch.max_seq_len || self.check_rope_limit(p + 1).is_err() {
                break;
            }
            let mut h = match self.token_embedding(t) {
                Ok(h) => h,
                Err(e) => {
                    result = Err(e);
                    break;
                }
            };
            if let Err(e) = self.prepare_ple(t, p, &h, state) {
                result = Err(e);
                break;
            }
            if let Err(e) = self.forward_token_layers(p, state, &mut h, 0..exit) {
                result = Err(e);
                break;
            }
            let logits = match self.logits_from_hidden(&h, state) {
                Ok(l) => l,
                Err(e) => {
                    result = Err(e);
                    break;
                }
            };
            // Greedy draft over finite logits (padded rows are -inf and never chosen).
            let Some((best, _)) = logits
                .iter()
                .enumerate()
                .filter(|(_, v)| v.is_finite())
                .fold(None, |acc: Option<(usize, f32)>, (i, &v)| match acc {
                    Some((_, bv)) if bv >= v => acc,
                    _ => Some((i, v)),
                })
            else {
                break;
            };
            t = best as u32;
            drafts.push(t);
        }
        // Discard the drafts' rows in the exit layers whatever happened, so the state is unchanged (CWE-664).
        for kv in state.kv_caches.iter_mut().take(exit).flatten() {
            kv.truncate(pos);
        }
        result.map(|()| drafts)
    }

    /// RCR-9: greedy drafts from this model at reduced width: every layer runs, but only the plan's first key heads
    /// attend (over `page_percent` of the KV pages) and only the strongest neurons of each dense FFN run (the NNS-5
    /// predicted FFN; layers it does not support run in full). The state is back at `pos` when this returns.
    ///
    /// # Security
    /// Draft-only (plan Decision 3): the tokens are proposals for the full-width pass that follows. The narrow
    /// settings live on the state and are removed whatever happens, so no later pass can inherit them (CWE-664).
    pub(crate) fn width_drafts(
        &self,
        first: u32,
        pos: usize,
        state: &mut InferenceState,
        plan: &crate::width_submodel::WidthSubmodelPlan,
        page_percent: u8,
        n: usize,
    ) -> Result<Vec<u32>> {
        let gate = state.gate;
        if plan.ffn_fraction < 1.0 {
            state.gate = Some(crate::neuro_gate::ActivationGate {
                mode: crate::neuro_gate::GateMode::Predict(plan.ffn_fraction.max(0.05) as f32),
                profile: false,
            });
        }
        state.width_draft = Some(WidthDraftPass {
            kv_heads: plan.active_kv_heads.len(),
            page_percent,
        });
        let layers = self.file.manifest().layers.len();
        let r = self.early_exit_drafts(first, pos, state, layers, n);
        state.width_draft = None;
        state.gate = gate;
        r
    }

    /// Final RMSNorm, LM head, logit scale and soft-cap for one hidden state (the tail of `forward_token`).
    pub(crate) fn logits_from_hidden(
        &self,
        hidden: &[f32],
        state: &mut InferenceState,
    ) -> Result<Vec<f32>> {
        let _clock = crate::step_clock::absorbing(crate::step_clock::Part::Head); // BSL-8
        let arch = &self.file.manifest().architecture;
        let out_norm = self.norm_cache.get("output_norm.weight").ok_or_else(|| {
            RuntimeError::Format("missing required tensor 'output_norm.weight'".into())
        })?;
        let mut norm_buf = vec![0.0f32; arch.hidden_size];
        rmsnorm(hidden, out_norm, arch.rms_norm_eps, &mut norm_buf)?;
        let lm_head_name =
            if !arch.tie_word_embeddings && self.file.tensor_entry("output.weight").is_some() {
                "output.weight"
            } else {
                "token_embd.weight"
            };
        let head_rows = self.lm_head_rows(lm_head_name, arch.vocab_size)?;
        let mut logits = vec![0.0f32; head_rows];
        self.linear(lm_head_name, &norm_buf, &mut logits, state)?;
        if let Some(div) = arch.variant.logit_scale {
            logits.iter_mut().for_each(|l| *l /= div);
        }
        if let Some(cap) = arch.variant.final_softcap {
            logits.iter_mut().for_each(|l| *l = cap * (*l / cap).tanh());
        }
        pad_unproducible_logits(&mut logits, arch.vocab_size);
        Ok(logits)
    }

    /// Builds the Gemma 4 per-layer inputs of one token (NRT-3; Hugging Face `get_per_layer_inputs` +
    /// `project_per_layer_inputs`, llama.cpp `build_inp_per_layer` + `project_per_layer_inputs`) and stores them in
    /// `state` for position `pos`. Does nothing for a model without per-layer embeddings.
    ///
    /// For layer `l`: `ple_l = (RMSNorm(P_l * hidden / sqrt(H)) * w + E[token]_l * sqrt(P)) / sqrt(2)`, where `hidden` is
    /// the scaled token embedding, `P_l` the layer's rows of `per_layer_model_proj`, `w` `per_layer_proj_norm` and
    /// `E` `per_layer_token_embd`.
    ///
    /// # Security
    /// The token id is bounds-checked against the table (CWE-125); all shapes were checked at load.
    pub(crate) fn prepare_ple(
        &self,
        token_id: u32,
        pos: usize,
        hidden: &[f32],
        state: &mut InferenceState,
    ) -> Result<()> {
        let arch = &self.file.manifest().architecture;
        let Some(p) = arch.variant.ple_dim else {
            return Ok(());
        };
        let n_layers = self.file.manifest().layers.len();
        let lp = p * n_layers; // checked at load
        if hidden.len() != arch.hidden_size {
            return Err(RuntimeError::InvalidInput(
                "residual length does not match hidden_size".into(),
            ));
        }
        let mut proj = vec![0.0f32; lp];
        self.linear("per_layer_model_proj.weight", hidden, &mut proj, state)?;
        self.finish_ple_inputs(token_id, &mut proj)?;
        state.ple = Some((pos, proj));
        Ok(())
    }

    /// The token-dependent half of [`Self::prepare_ple`]: turns `proj = per_layer_model_proj * hidden` into the
    /// per-layer inputs of `token_id` in place. Shared by the token path and the batched pass (NRT-4, 2026-12-07),
    /// so both run the same arithmetic.
    ///
    /// # Security
    /// `proj` must be `ple_dim * layers` long (checked, CWE-125); the token id is bounds-checked by the table lookup.
    fn finish_ple_inputs(&self, token_id: u32, proj: &mut [f32]) -> Result<()> {
        let arch = &self.file.manifest().architecture;
        let Some(p) = arch.variant.ple_dim else {
            return Err(RuntimeError::Format(
                "per-layer inputs in a model without PLE".into(),
            ));
        };
        let n_layers = self.file.manifest().layers.len();
        let lp = p * n_layers;
        if proj.len() != lp {
            return Err(RuntimeError::InvalidInput(
                "per-layer input projection has the wrong length".into(),
            ));
        }
        let mut table = vec![0.0f32; lp];
        // PRC-21b Gemma 3n: ids past the per-layer table (the audio / vision soft-token ids) read row 0, the padding
        // row (Hugging Face `get_per_layer_inputs`). Other families keep the strict bound (an error).
        let token_id = if arch.variant.altup.is_some()
            && self
                .file
                .tensor_entry("per_layer_token_embd.weight")
                .is_some_and(|e| e.shape.first().is_some_and(|&r| token_id as usize >= r))
        {
            0
        } else {
            token_id
        };
        embed_lookup_named(
            &self.file,
            "per_layer_token_embd.weight",
            token_id,
            &mut table,
        )?;
        let norm_w = self.get_norm("per_layer_proj_norm.weight")?;
        let proj_scale = 1.0 / (arch.hidden_size as f32).sqrt();
        let table_scale = (p as f32).sqrt();
        let half = std::f32::consts::FRAC_1_SQRT_2;
        let mut normed = vec![0.0f32; p];
        for l in 0..n_layers {
            let chunk = &mut proj[l * p..(l + 1) * p];
            chunk.iter_mut().for_each(|x| *x *= proj_scale);
            rmsnorm(chunk, norm_w, arch.rms_norm_eps, &mut normed)?;
            for (j, out) in chunk.iter_mut().enumerate() {
                *out = (normed[j] + table[l * p + j] * table_scale) * half;
            }
        }
        Ok(())
    }

    /// Adds layer `layer_pos`'s per-layer embedding to the residual stream (NRT-3 Gemma 4 E2B/E4B):
    /// `hidden += RMSNorm(W_proj (gelu_tanh(W_gate hidden) * ple_l))`.
    ///
    /// # Security
    /// Fails closed when the stored per-layer inputs belong to another position or have the wrong length, so a
    /// stale vector is never applied (CWE-754, CWE-125).
    fn apply_ple(
        &self,
        layer: &LayerDescriptor,
        layer_pos: usize,
        pos: usize,
        hidden: &mut [f32],
        state: &mut InferenceState,
    ) -> Result<()> {
        let arch = &self.file.manifest().architecture;
        let p = arch.variant.ple_dim.ok_or_else(|| {
            RuntimeError::Format("per-layer embedding tensors in a model without PLE".into())
        })?;
        let slice = match &state.ple {
            Some((at, v)) if *at == pos && v.len() >= (layer_pos + 1) * p => {
                v[layer_pos * p..(layer_pos + 1) * p].to_vec()
            }
            _ => {
                return Err(RuntimeError::InvalidInput(
                    "per-layer embedding inputs were not prepared for this token".into(),
                ))
            }
        };
        let mut g = vec![0.0f32; p];
        self.linear(require_role(layer, "ple_gate")?, hidden, &mut g, state)?;
        let mut out = vec![0.0f32; arch.hidden_size];
        let mut gated = vec![0.0f32; p];
        geglu_elementwise(&g, &slice, &mut gated)?;
        self.linear(require_role(layer, "ple_proj")?, &gated, &mut out, state)?;
        self.add_ple_output(layer, &out, hidden)
    }

    /// `hidden += RMSNorm(out)` with the layer's `ple_post_norm` (the last step of [`Self::apply_ple`], shared with
    /// the batched pass).
    fn add_ple_output(
        &self,
        layer: &LayerDescriptor,
        out: &[f32],
        hidden: &mut [f32],
    ) -> Result<()> {
        let arch = &self.file.manifest().architecture;
        let mut normed = vec![0.0f32; arch.hidden_size];
        rmsnorm(
            out,
            self.get_norm(require_role(layer, "ple_post_norm")?)?,
            arch.rms_norm_eps,
            &mut normed,
        )?;
        hidden.iter_mut().zip(&normed).for_each(|(h, x)| *h += x);
        Ok(())
    }

    /// NRT-4 (2026-12-07): the per-layer embedding step of the batched pass, the same arithmetic as
    /// [`Self::apply_ple`] per item (gate and projection weights read once for the whole batch).
    ///
    /// # Security
    /// `ple` holds one prepared vector per item, each `ple_dim * layers` long (checked, CWE-125).
    fn batch_apply_ple(
        &self,
        layer: &LayerDescriptor,
        layer_pos: usize,
        ple: &[Vec<f32>],
        hidden: &mut [Vec<f32>],
        ads: &[Option<std::sync::Arc<crate::lora_overlay::LoraOverlay>>],
    ) -> Result<()> {
        let p = self
            .file
            .manifest()
            .architecture
            .variant
            .ple_dim
            .ok_or_else(|| {
                RuntimeError::Format("per-layer embedding tensors in a model without PLE".into())
            })?;
        if ple.len() != hidden.len() || ple.iter().any(|v| v.len() < (layer_pos + 1) * p) {
            return Err(RuntimeError::InvalidInput(
                "per-layer embedding inputs do not match the batch".into(),
            ));
        }
        let hrefs: Vec<&[f32]> = hidden.iter().map(|v| v.as_slice()).collect();
        let gs = self.linear_batch(require_role(layer, "ple_gate")?, &hrefs, ads)?;
        let mut gated: Vec<Vec<f32>> = Vec::with_capacity(hidden.len());
        for (g, v) in gs.iter().zip(ple) {
            let mut a = vec![0.0f32; p];
            geglu_elementwise(g, &v[layer_pos * p..(layer_pos + 1) * p], &mut a)?;
            gated.push(a);
        }
        let grefs: Vec<&[f32]> = gated.iter().map(|v| v.as_slice()).collect();
        let outs = self.linear_batch(require_role(layer, "ple_proj")?, &grefs, ads)?;
        for (h, o) in hidden.iter_mut().zip(&outs) {
            self.add_ple_output(layer, o, h)?;
        }
        Ok(())
    }

    /// The scaled input embedding of one token id, exactly as `forward_token` builds it (tests and image prompts).
    pub fn token_embedding(&self, token_id: u32) -> Result<Vec<f32>> {
        let arch = &self.file.manifest().architecture;
        if (token_id as usize) >= arch.vocab_size {
            return Err(RuntimeError::InvalidInput("token id out of range".into()));
        }
        let mut h = vec![0.0f32; arch.hidden_size];
        embed_lookup(&self.file, token_id, &mut h)?;
        if let Some(scale) = arch.variant.embed_scale {
            h.iter_mut().for_each(|v| *v *= scale);
        }
        Ok(h)
    }

    /// BML-13 / NRT-4: how chains of tokens go through this model on this machine: from which length as a block, and how
    /// many tokens per pass. Weights larger than half the physical RAM may come from the disk through the memory map
    /// again for every pass, so there the length decides (measurements in `prompt_blocks.rs`).
    pub(crate) fn pass_rule(&self) -> crate::prompt_blocks::PassRule {
        // LAT-A9: decided once per engine (environment, RAM and manifest are fixed once loaded).
        *self.pass_rule.get_or_init(|| {
            let manifest = self.file.manifest();
            crate::prompt_blocks::PassRule::new(
                self.weight_bytes(),
                self.hardware.total_ram_bytes,
                manifest.architecture.num_experts.unwrap_or(0),
                manifest.architecture.num_experts_per_tok.unwrap_or(0),
                matches!(
                    std::env::var("NEXUS_BATCHED_FORWARD").as_deref(),
                    Ok("1") | Ok("on") | Ok("true")
                ),
                prefill_subchunk(),
            )
        })
    }

    /// Whether a chain of `len` tokens of one sequence goes through the model as blocks ([`chain_takes_batched_pass`]
    /// with this engine's switches and [`Self::pass_rule`]).
    pub(crate) fn takes_batched_pass(&self, len: usize) -> bool {
        chain_takes_batched_pass(
            len,
            batched_forward_enabled(),
            self.batched_forward_supported(),
            self.pass_rule().shortest,
            batched_verify_enabled(),
        )
    }

    /// BML-13: whether a pass with `tokens` tokens over a model from the disk needs nearly every weight of each layer.
    /// The ordered reader can then fetch the next layer whole, before the router has chosen its experts.
    fn reads_whole_layers(&self, tokens: usize) -> bool {
        let arch = &self.file.manifest().architecture;
        self.pass_rule().from_disk
            && crate::prompt_blocks::expert_share(
                tokens,
                arch.num_experts.unwrap_or(0),
                arch.num_experts_per_tok.unwrap_or(0),
            ) >= 0.9
    }

    /// How many of the `rest` prompt tokens [`GenSession::prefill`] hands to one [`Self::forward_chain_opt`]. When they
    /// would go one at a time anyway, a short run lets it look for a client that has gone more often (NTI-115).
    fn next_prompt_pass(&self, rest: usize) -> usize {
        let n = self.pass_rule().next_pass(rest);
        if self.takes_batched_pass(n) {
            n
        } else {
            n.min(crate::prompt_blocks::SHORT_PASS)
        }
    }

    /// BSL-4 step 2a (opt-in `NEXUS_SPEC_RECURRENT=1`): whether greedy draft-and-verify may run on this model although
    /// it has recurrent layers. Only Gated DeltaNet layers qualify (their whole state is snapshotted per verified
    /// position, see [`SsmTrail`]); Mamba, Mamba-2 and short-convolution layers keep the old refusal.
    pub fn spec_recurrent_ok(&self) -> bool {
        // The MTP drafter (`NEXUS_SPECULATIVE=mtp`) exists for exactly these models, so it implies the rollback.
        let on = matches!(
            std::env::var("NEXUS_SPEC_RECURRENT").as_deref(),
            Ok("1") | Ok("on") | Ok("true")
        ) || crate::engine::mtp_selected();
        on && self.file.manifest().layers.iter().all(|l| {
            matches!(
                l.kind,
                LayerKind::AttentionMlp | LayerKind::AttentionMoe | LayerKind::GatedDeltaNet
            )
        })
    }

    /// BSL-4 step 2b: the model's multi-token-prediction block as a layer descriptor, when the `mtp.*` tensors were
    /// kept at load (`NEXUS_MTP=1` or `NEXUS_SPECULATIVE=mtp`) and every tensor the drafter runs is present. Only the
    /// Qwen3.5 layout is recognised (gated attention, per-head q/k norms, dense SwiGLU FFN); anything else returns
    /// `None` and the session decodes without this drafter.
    ///
    /// Design credit: running the checkpoint's own MTP layer as the drafter follows Basalt (MIT, Jesús Gulfo,
    /// <https://github.com/jesdga95/basalt>, `src/models/qwen35/loaded.cpp`, `src/dense/forward_chunk.cpp`); no code
    /// was copied.
    pub fn mtp_layer(&self) -> Option<&LayerDescriptor> {
        self.mtp_layer
            .get_or_init(|| {
                let arch = &self.file.manifest().architecture;
                if !arch.variant.attn_output_gate {
                    return None;
                }
                let roles = [
                    ("attn_norm", "mtp.attn_norm.weight"),
                    ("q_proj", "mtp.attn_q.weight"),
                    ("k_proj", "mtp.attn_k.weight"),
                    ("v_proj", "mtp.attn_v.weight"),
                    ("o_proj", "mtp.attn_output.weight"),
                    ("q_norm", "mtp.attn_q_norm.weight"),
                    ("k_norm", "mtp.attn_k_norm.weight"),
                    ("ffn_norm", "mtp.post_attention_norm.weight"),
                    ("gate_proj", "mtp.ffn_gate.weight"),
                    ("up_proj", "mtp.ffn_up.weight"),
                    ("down_proj", "mtp.ffn_down.weight"),
                ];
                let extra = [
                    "mtp.nextn.eh_proj.weight",
                    "mtp.nextn.enorm.weight",
                    "mtp.nextn.hnorm.weight",
                    "mtp.nextn.shared_head_norm.weight",
                ];
                // SECURITY: every tensor must exist before the drafter is offered (fail closed, CWE-20).
                if roles
                    .iter()
                    .any(|(_, t)| self.file.tensor_entry(t).is_none())
                    || extra.iter().any(|t| self.file.tensor_entry(t).is_none())
                {
                    return None;
                }
                let hs = arch.hidden_size;
                // SECURITY: the fusing projection must map [embedding | hidden] (2 x hidden) to hidden (CWE-125).
                let eh_shape = self
                    .file
                    .tensor_entry("mtp.nextn.eh_proj.weight")
                    .map(|e| e.shape.clone());
                if eh_shape != Some(vec![hs, 2 * hs]) {
                    return None;
                }
                Some(LayerDescriptor {
                    index: self.file.manifest().layers.len(),
                    kind: LayerKind::AttentionMlp,
                    tensors: roles
                        .iter()
                        .map(|(r, t)| (r.to_string(), t.to_string()))
                        .collect(),
                    num_experts: None,
                    top_k: None,
                    ssm_d_inner: None,
                    ssm_d_conv: None,
                    ssm_d_state: None,
                    ssm_dt_rank: None,
                })
            })
            .as_ref()
    }

    /// BSL-4 step 2b: a state for the MTP block: one KV cache at layer position `layers` (the block's own), nothing
    /// else. The block's attention reads only this cache.
    pub(crate) fn mtp_new_state(&self) -> Result<InferenceState> {
        let layer = self
            .mtp_layer()
            .ok_or_else(|| RuntimeError::InvalidInput("this model has no MTP block".into()))?;
        let mut st = self.new_state()?;
        st.kv_caches.iter_mut().for_each(|c| *c = None);
        st.ssm_states.iter_mut().for_each(|c| *c = None);
        let (_, n_kv, hd) = self.attn_geometry(layer);
        let stride = n_kv.saturating_mul(hd);
        if stride == 0 {
            return Err(RuntimeError::Format(
                "MTP block has no key/value heads".into(),
            ));
        }
        st.kv_caches
            .push(Some(KvLayerCache::with_store(stride, hd, self.kv_store())));
        st.ssm_states.push(None);
        Ok(st)
    }

    /// BSL-4 step 2b: one MTP position. `h_normed` is the main model's final hidden after its output norm at cache
    /// position `pos` (or, for a chained draft, the block's own normed output), `next` the token at `pos + 1`. Runs
    /// `enorm(embed(next)) | hnorm(h)`, `eh_proj`, the block's attention (appending at `pos` to its own cache) and FFN.
    /// Returns the block's normed output and, when `want_token`, the greedy token it predicts for `pos + 2` with its
    /// stated chance (softmax probability of that pick over the scored rows; BSL-3 uses it to size draft windows).
    ///
    /// # Security
    /// Ids, positions and widths are checked by the helpers it calls (CWE-125, CWE-20); the LM head is the model's
    /// own and argmax only looks at producible rows.
    pub(crate) fn mtp_step(
        &self,
        h_normed: &[f32],
        next: u32,
        pos: usize,
        state: &mut InferenceState,
        want_token: bool,
    ) -> Result<(Vec<f32>, Option<(u32, f32)>)> {
        let layer = self
            .mtp_layer()
            .ok_or_else(|| RuntimeError::InvalidInput("this model has no MTP block".into()))?;
        let arch = &self.file.manifest().architecture;
        let hs = arch.hidden_size;
        let eps = arch.rms_norm_eps;
        // SECURITY: one hidden row of the model width (CWE-125).
        if h_normed.len() != hs || pos >= arch.max_seq_len {
            return Err(RuntimeError::InvalidInput(
                "MTP input does not fit the model".into(),
            ));
        }
        let emb = self.token_embedding(next)?;
        let mut cat = vec![0.0f32; 2 * hs];
        rmsnorm(
            &emb,
            self.get_norm("mtp.nextn.enorm.weight")?,
            eps,
            &mut cat[..hs],
        )?;
        rmsnorm(
            h_normed,
            self.get_norm("mtp.nextn.hnorm.weight")?,
            eps,
            &mut cat[hs..],
        )?;
        let mut z = vec![0.0f32; hs];
        self.linear("mtp.nextn.eh_proj.weight", &cat, &mut z, state)?;
        let mut norm_buf = vec![0.0f32; hs];
        let mut proj_buf = vec![0.0f32; hs];
        let lp = layer.index;
        self.run_attention_block(layer, lp, pos, &mut z, &mut norm_buf, &mut proj_buf, state)?;
        self.run_dense_mlp_block(layer, &mut z, &mut norm_buf, &mut proj_buf, state)?;
        let mut out = vec![0.0f32; hs];
        rmsnorm(
            &z,
            self.get_norm("mtp.nextn.shared_head_norm.weight")?,
            eps,
            &mut out,
        )?;
        if !want_token {
            return Ok((out, None));
        }
        let head = if !arch.tie_word_embeddings && self.file.tensor_entry("output.weight").is_some()
        {
            "output.weight"
        } else {
            "token_embd.weight"
        };
        let rows = self.lm_head_rows(head, arch.vocab_size)?;
        // Draft vocabulary: score only the first `NEXUS_MTP_VOCAB` token ids (BPE ids roughly follow frequency), so a
        // draft costs a fraction of the head. Exact either way: the main model verifies every draft.
        let keep = mtp_draft_vocab().map_or(rows, |v| v.min(rows));
        let mut logits = vec![0.0f32; keep];
        if keep == rows || !matvec_tensor_row_prefix(&self.file, head, &out, &mut logits)? {
            logits.resize(rows, 0.0);
            self.linear(head, &out, &mut logits, state)?;
        }
        let mut best = 0usize;
        for (i, &x) in logits.iter().enumerate() {
            if x > logits[best] {
                best = i;
            }
        }
        // BSL-3: the pick's stated chance (over the scored rows only when `NEXUS_MTP_VOCAB` trims the head, so it can
        // read high; the chance bins learn the real acceptance either way).
        let chance = crate::spec_chance::top_chance(&logits);
        Ok((out, Some((best as u32, chance))))
    }

    /// BSL-4 step 2b: the model's output norm applied to one final residual (the MTP block's hidden input).
    pub(crate) fn output_normed(&self, hidden: &[f32]) -> Result<Vec<f32>> {
        let arch = &self.file.manifest().architecture;
        let out_norm = self.get_norm("output_norm.weight")?;
        let mut o = vec![0.0f32; hidden.len()];
        rmsnorm(hidden, out_norm, arch.rms_norm_eps, &mut o)?;
        Ok(o)
    }

    /// True when [`Self::forward_batch`] can run this model: every layer is an attention layer with a dense MLP or a
    /// sparse MoE block, and no GPU tensor is selected. Other models (SSM, GPU offload, variants) fall back to one
    /// `forward_token` per item.
    pub fn batched_forward_supported(&self) -> bool {
        // RCR-3: the batched layers run every per-family step of the token path (biases, sandwich norms, GeGLU,
        // residual / embedding / logit scales, soft-caps, sliding windows, Gemma 4 layer scale, model-specific
        // expert routing and activation) and MLA attention (NRT-4).
        // NRT-4: MLA attention (DeepSeek) batches too: projections shared, each token then appended and attended
        // in order (`mla_project` + `mla_attend_token`).
        // NRT-4 (2026-12-07): Gemma 4 per-layer embeddings and KV-shared layers batch too (`batch_apply_ple`, and
        // shared layers attend with the cache lengths their source layer recorded for each item).
        // PRC-21b: Gemma 3n's AltUp copies run on the token path only (no batched AltUp yet).
        self.gpu_q8.is_none()
            && self.file.manifest().architecture.variant.altup.is_none()
            && self.file.manifest().layers.iter().all(|l| {
                // RCR-3: sparse MoE layers batch too (expert-major, `batch_moe_block`). NRT-4 (2026-12-07): the
                // Gemma 4 26B-A4B dense + expert layer (`pre_ffn_norm_2`) batches via `batch_gemma4_moe_ffn`.
                // BSL-4 step 1 (2026-12-13): Gated DeltaNet mixers (Qwen3.5) batch too: projections shared, the
                // recurrence runs item by item in order on each sequence's own state (`batch_gated_delta_block`).
                matches!(
                    l.kind,
                    LayerKind::AttentionMlp | LayerKind::AttentionMoe | LayerKind::GatedDeltaNet
                )
            })
    }

    /// `outs[i] = W * xs[i]` for a named projection through the weight-sharing batched kernel; counts one CPU
    /// matvec per input on its state, exactly like `linear`.
    /// `adapters[i]` is item `i`'s own adapter (RCR-5): the base matvec is shared, each item gets its correction.
    fn linear_batch(
        &self,
        name: &str,
        xs: &[&[f32]],
        adapters: &[Option<std::sync::Arc<crate::lora_overlay::LoraOverlay>>],
    ) -> Result<Vec<Vec<f32>>> {
        let _clock = crate::step_clock::part(crate::step_clock::Part::Matvec); // BSL-8
                                                                               // SECURITY: one adapter slot per input, checked before any matvec (CWE-129).
        if adapters.len() != xs.len() {
            return Err(RuntimeError::InvalidInput(
                "adapter list does not match the batch".into(),
            ));
        }
        let rows = self.tensor_out_rows(name)?;
        let mut outs: Vec<Vec<f32>> = (0..xs.len()).map(|_| vec![0.0f32; rows]).collect();
        // LAT-4: the work is the whole batch (items x rows x cols), not one item, so small projections such as K and
        // V (128 x 896 on Qwen2.5 0.5B) shard over the pool during prefill instead of running on one thread.
        let big = xs.first().is_some_and(|x| {
            x.len().saturating_mul(rows).saturating_mul(xs.len())
                >= crate::matvec_parallel_min_elems()
        });
        matvec_tensor_batch(
            &self.file,
            name,
            xs,
            &mut outs,
            if big { crate::matvec_threads() } else { 1 },
        )?;
        for ((x, o), ad) in xs.iter().zip(outs.iter_mut()).zip(adapters) {
            self.apply_adapter(name, x, o, ad.as_ref())?;
        }
        Ok(outs)
    }

    /// Batched forward pass: runs every item through the model layer by layer, so each weight matrix is read once
    /// per layer for the whole batch instead of once per token (the CPU form of continuous batching, parallel
    /// prefill and speculative verification). Items of the same sequence must appear in position order; they
    /// share that sequence's KV cache, so a chunk of consecutive prompt tokens or a speculative draft chain is one
    /// call. Results are bit-identical to calling [`Self::forward_token`] on each item in order.
    ///
    /// Returns `Some(logits)` for items with `want_logits` and `None` otherwise (prefill needs only the last).
    ///
    /// # Security
    /// Validates batch size, token ids, positions and state indices before computing anything (`CWE-20`,
    /// `CWE-400`, `CWE-125`). Unsupported models run the items one by one through `forward_token`.
    pub fn forward_batch(
        &self,
        states: &mut [&mut InferenceState],
        items: &[BatchToken],
    ) -> Result<Vec<Option<Vec<f32>>>> {
        let manifest = self.file.manifest();
        let arch = &manifest.architecture;
        // SECURITY: bounded work per call (CWE-400). Only a prompt may be longer, and it has one sequence (BML-13).
        let most = if states.len() == 1 {
            crate::MAX_PROMPT_BLOCK
        } else {
            crate::MAX_BATCH_ITEMS
        };
        if items.is_empty() || items.len() > most {
            return Err(RuntimeError::InvalidInput(format!(
                "batch must hold 1..={most} items"
            )));
        }
        for it in items {
            if it.state >= states.len() {
                return Err(RuntimeError::InvalidInput(
                    "batch item names an unknown state".into(),
                ));
            }
            if (it.token as usize) >= arch.vocab_size {
                return Err(RuntimeError::InvalidInput(format!(
                    "token_id {} out of range for vocab_size {}",
                    it.token, arch.vocab_size
                )));
            }
            if it.pos >= arch.max_seq_len {
                return Err(RuntimeError::InvalidInput(format!(
                    "sequence position {} exceeds max_seq_len {}",
                    it.pos, arch.max_seq_len
                )));
            }
            self.check_rope_limit(it.pos)?;
        }
        for st in states.iter() {
            if st.kv_caches.len() != manifest.layers.len()
                || st.ssm_states.len() != manifest.layers.len()
            {
                return Err(RuntimeError::InvalidInput(
                    "InferenceState layer count does not match model manifest".into(),
                ));
            }
        }
        // NRT-4: KV-shared layers attend through `attn_attend_items`, which reads exact F32 pages only; a compressed
        // KV store keeps such models on the token path (same results, just not batched).
        let shared_kv_needs_f32 = arch.variant.kv_shared_from.is_some()
            && states.iter().any(|st| {
                st.kv_caches
                    .iter()
                    .flatten()
                    .any(|c| c.store() != crate::kv_store::KvStore::F32)
            });
        if !self.batched_forward_supported() || items.len() == 1 || shared_kv_needs_f32 {
            let mut out = Vec::with_capacity(items.len());
            for it in items {
                // LAT-A1: items that want no logits skip the LM head (same KV / state, see forward_token_no_logits).
                if it.want_logits {
                    out.push(Some(self.forward_token(
                        it.token,
                        it.pos,
                        states[it.state],
                    )?));
                } else {
                    self.forward_token_no_logits(it.token, it.pos, states[it.state])?;
                    out.push(None);
                }
            }
            return Ok(out);
        }
        let n = items.len();
        let mut hidden: Vec<Vec<f32>> = Vec::with_capacity(n);
        for it in items {
            // Same scaled embedding as `forward_token` (Gemma / Granite `embed_scale`).
            hidden.push(self.token_embedding(it.token)?);
        }
        self.forward_batch_layers(states, items, &mut hidden, 0..manifest.layers.len())?;
        self.forward_batch_head(states, items, &hidden)
    }

    /// Final norm and LM head of the batched path for items with `want_logits`, plus the per-state token counters
    /// (RCR-1: shared by [`Self::forward_batch`] and the slice lattice in `cube.rs`).
    ///
    /// # Security
    /// `hidden` must hold one residual per item (checked, `CWE-125`).
    pub(crate) fn forward_batch_head(
        &self,
        states: &mut [&mut InferenceState],
        items: &[BatchToken],
        hidden: &[Vec<f32>],
    ) -> Result<Vec<Option<Vec<f32>>>> {
        let _clock = crate::step_clock::absorbing(crate::step_clock::Part::Head); // BSL-8
        let arch = &self.file.manifest().architecture;
        let hs = arch.hidden_size;
        let n = items.len();
        if hidden.len() != n {
            return Err(RuntimeError::InvalidInput(
                "residual batch does not match items".into(),
            ));
        }
        // BSL-4 step 2b: every item's final residual for the MTP drafter's history (no-op unless it is on).
        for (it, h) in items.iter().zip(hidden) {
            if let Some(st) = states.get_mut(it.state) {
                st.tap_hidden(it.pos, h);
            }
        }
        // Final norm and LM head, only for items that need logits.
        let out_norm = self.norm_cache.get("output_norm.weight").ok_or_else(|| {
            RuntimeError::Format("missing required tensor 'output_norm.weight'".into())
        })?;
        let want: Vec<usize> = (0..n).filter(|&i| items[i].want_logits).collect();
        let mut result: Vec<Option<Vec<f32>>> = vec![None; n];
        if !want.is_empty() {
            let mut norms: Vec<Vec<f32>> = Vec::with_capacity(want.len());
            for &i in &want {
                let mut nb = vec![0.0f32; hs];
                rmsnorm(&hidden[i], out_norm, arch.rms_norm_eps, &mut nb)?;
                norms.push(nb);
            }
            let lm_head_name =
                if !arch.tie_word_embeddings && self.file.tensor_entry("output.weight").is_some() {
                    "output.weight"
                } else {
                    "token_embd.weight"
                };
            let nrefs: Vec<&[f32]> = norms.iter().map(|v| v.as_slice()).collect();
            self.lm_head_rows(lm_head_name, arch.vocab_size)?;
            let head_ads: Vec<_> = want
                .iter()
                .map(|&i| states[items[i].state].adapter.clone())
                .collect();
            let logits = self.linear_batch(lm_head_name, &nrefs, &head_ads)?;
            for (&i, mut l) in want.iter().zip(logits) {
                // Granite logit scale and Gemma 2 final soft-cap, in the order of `logits_from_hidden`.
                if let Some(div) = arch.variant.logit_scale {
                    l.iter_mut().for_each(|x| *x /= div);
                }
                if let Some(cap) = arch.variant.final_softcap {
                    l.iter_mut().for_each(|x| *x = cap * (*x / cap).tanh());
                }
                pad_unproducible_logits(&mut l, arch.vocab_size);
                states[items[i].state].cpu_matvecs =
                    states[items[i].state].cpu_matvecs.saturating_add(1);
                result[i] = Some(l);
            }
        }
        for it in items {
            states[it.state].tokens_processed += 1;
        }
        Ok(result)
    }

    /// Batched form of [`Self::forward_token_layers`] (RCR-1): runs the residual streams `hidden` (one per item, in
    /// item order) through layers `layers` only. [`Self::forward_batch`] is embed + this over `0..L` + head, so
    /// cutting the range into consecutive slices is bit-identical to one whole pass.
    ///
    /// # Preconditions
    /// The caller validated `items` against `states` (ids, positions, state indices) and the model supports the
    /// batched path ([`Self::batched_forward_supported`]).
    ///
    /// # Security
    /// Range and buffer shapes are re-checked here so a bad slice fails closed (`CWE-125`, `CWE-20`).
    pub(crate) fn forward_batch_layers(
        &self,
        states: &mut [&mut InferenceState],
        items: &[BatchToken],
        hidden: &mut [Vec<f32>],
        layers: std::ops::Range<usize>,
    ) -> Result<()> {
        let manifest = self.file.manifest();
        let arch = &manifest.architecture;
        let hs = arch.hidden_size;
        let n = items.len();
        // SECURITY: slice coordinates and residual shapes checked before any weight read (CWE-125, CWE-20).
        if layers.start >= layers.end || layers.end > manifest.layers.len() {
            return Err(RuntimeError::InvalidInput(format!(
                "layer range {}..{} is empty or outside 0..{}",
                layers.start,
                layers.end,
                manifest.layers.len()
            )));
        }
        if hidden.len() != n || hidden.iter().any(|h| h.len() != hs) {
            return Err(RuntimeError::InvalidInput(
                "residual batch does not match items or hidden_size".into(),
            ));
        }
        let count_matvecs = |states: &mut [&mut InferenceState], k: u64| {
            for it in items {
                states[it.state].cpu_matvecs = states[it.state].cpu_matvecs.saturating_add(k);
            }
        };
        // AR-07: free sliding-window pages of every sequence before this batch appends (no-op unless opted in).
        for st in states.iter_mut() {
            st.reclaim_sliding(layers.clone());
        }
        // RCR-5: each item's own adapter, in item order (the order of every per-item vector below).
        let ads: Vec<_> = items
            .iter()
            .map(|it| states[it.state].adapter.clone())
            .collect();
        // NRT-4 Gemma 4 E2B/E4B: each item's per-layer inputs, from its id and its scaled embedding, exactly as
        // `prepare_ple` builds them on the token path. They need the embedding, so a PLE batch must start at layer 0.
        let ple_inputs: Option<Vec<Vec<f32>>> = match arch.variant.ple_dim {
            Some(p) => {
                if layers.start != 0 {
                    return Err(RuntimeError::InvalidInput(
                        "a per-layer-embedding batch must start at layer 0".into(),
                    ));
                }
                let lp = p * manifest.layers.len();
                let hrefs: Vec<&[f32]> = hidden.iter().map(|v| v.as_slice()).collect();
                let mut projs = self.linear_batch("per_layer_model_proj.weight", &hrefs, &ads)?;
                count_matvecs(states, 1);
                for (it, proj) in items.iter().zip(projs.iter_mut()) {
                    if proj.len() != lp {
                        return Err(RuntimeError::Format(
                            "per_layer_model_proj has the wrong width".into(),
                        ));
                    }
                    self.finish_ple_inputs(it.token, proj)?;
                }
                Some(projs)
            }
            None => None,
        };
        // NRT-4 Gemma 4 KV-shared layers: the cache length each item saw right after its own append in a source
        // layer, so a later shared layer attends over exactly the keys the token path would have (no item sees a
        // later item of its sequence). Keyed by the source layer's absolute position.
        let shared_kv = arch.variant.kv_shared_from.is_some();
        let mut source_lens: std::collections::HashMap<usize, Vec<usize>> =
            std::collections::HashMap::new();
        let whole = self.reads_whole_layers(n);
        // BML-13: a prompt this long can take minutes, more so when the weights come from the disk for it.
        let slow =
            n > crate::MAX_BATCH_ITEMS || (n > BML3_SHORT_CHAIN_MAX && self.pass_rule().from_disk);
        // `layer_pos` stays absolute so each layer finds its own KV cache in every state.
        for (layer_pos, layer) in manifest
            .layers
            .iter()
            .enumerate()
            .skip(layers.start)
            .take(layers.end - layers.start)
        {
            // CAP-424: the same yield point as on the token path. A background sweep or dream that reads a long
            // prompt parks here while interactive chat runs (CWE-400); no lock is held at this point (CWE-833).
            crate::qos::layer_boundary();
            // A client that has gone stops a slow pass between two layers. The check comes after the yield point, so a
            // request that was abandoned while it was parked does not run another layer. The error ends the session, so
            // nobody uses its unfinished cache.
            // SECURITY: abandoned requests do not keep the disk and the processor busy (CWE-400).
            if slow && crate::request_cancel::requested() {
                return Err(crate::request_cancel::cancelled_error());
            }
            // --- attention block ---
            let attn_norm = self.get_norm(require_role(layer, "attn_norm")?)?;
            let mut norms: Vec<Vec<f32>> = Vec::with_capacity(n);
            for h in hidden.iter() {
                let mut nb = vec![0.0f32; hs];
                rmsnorm(h, attn_norm, arch.rms_norm_eps, &mut nb)?;
                norms.push(nb);
            }
            let nrefs: Vec<&[f32]> = norms.iter().map(|v| v.as_slice()).collect();
            let rs = arch.variant.residual_scale.unwrap_or(1.0);
            let mut scratch = vec![0.0f32; hs];
            let t_attn = layer_profile::start();
            let next = manifest.layers[..layers.end].get(layer_pos + 1);
            self.prefetch_layer(layer, next, whole);
            // With `whole` the reader already has every expert of this layer on its list, so nothing is guessed.
            if !whole && self.guesses_experts(layer) {
                let mut union = std::collections::BTreeSet::new();
                for (it, h) in items.iter().zip(hidden.iter()).take(MAX_GUESSING_ITEMS) {
                    let guess = self.guess_experts(layer, h, states[it.state]);
                    union.extend(guess.ok().flatten().into_iter().flatten());
                }
                self.read_ahead_experts(layer, union);
            }
            if layer.kind == LayerKind::GatedDeltaNet {
                // BSL-4 step 1: Gated DeltaNet mixer, same arithmetic per item as `run_gated_delta_block`.
                self.batch_gated_delta_block(
                    layer, layer_pos, states, items, &nrefs, hidden, &ads,
                )?;
            } else if arch.variant.mla.is_some() {
                // NRT-4: multi-head latent attention, projections batched, then the attention of all items.
                let which: Vec<usize> = items.iter().map(|it| it.state).collect();
                let proj = self.mla_project(layer, &nrefs, states, &which)?;
                let places: Vec<(usize, usize)> =
                    items.iter().map(|it| (it.pos, it.state)).collect();
                let attn_outs = self.mla_attend_tokens(layer, layer_pos, &places, proj, states)?;
                let arefs: Vec<&[f32]> = attn_outs.iter().map(|v| v.as_slice()).collect();
                let out = self.linear_batch(require_role(layer, "o_proj")?, &arefs, &ads)?;
                count_matvecs(states, 1);
                for (h, p) in hidden.iter_mut().zip(&out) {
                    for (a, b) in h.iter_mut().zip(p) {
                        *a += rs * *b;
                    }
                }
            } else if shared_kv && arch.variant.kv_source_layer(layer.index) != Some(layer.index) {
                // NRT-4: KV-shared layer. Only the query is projected and rotated (no append, as on the token path);
                // each item attends with the length its source layer recorded for it.
                let src = arch
                    .variant
                    .kv_source_layer(layer.index)
                    .filter(|&s| s < layer_pos)
                    .ok_or_else(|| {
                        RuntimeError::Format(format!("no KV source for layer {}", layer.index))
                    })?;
                let lens = source_lens.get(&src).cloned().ok_or_else(|| {
                    RuntimeError::InvalidInput(format!(
                        "KV-shared layer {} ran before its source layer in this batch",
                        layer.index
                    ))
                })?;
                if lens.len() != n {
                    return Err(RuntimeError::InvalidInput(
                        "recorded KV lengths do not match the batch".into(),
                    ));
                }
                let qs = self.linear_batch(require_role(layer, "q_proj")?, &nrefs, &ads)?;
                count_matvecs(states, 1);
                let mut rotated = Vec::with_capacity(n);
                for ((it, q), &len) in items.iter().zip(qs).zip(&lens) {
                    let q = self.attn_prepare(
                        layer,
                        layer_pos,
                        it.pos,
                        q,
                        Vec::new(),
                        Vec::new(),
                        states[it.state],
                    )?;
                    rotated.push((it.state, len, q));
                }
                let attn_outs = self.attn_attend_items(layer, layer_pos, &rotated, states)?;
                let arefs: Vec<&[f32]> = attn_outs.iter().map(|v| v.as_slice()).collect();
                let proj = self.linear_batch(require_role(layer, "o_proj")?, &arefs, &ads)?;
                count_matvecs(states, 1);
                for (h, mut p) in hidden.iter_mut().zip(proj) {
                    self.add_bias(layer, "o_bias", &mut p)?;
                    self.apply_post_norm(layer, "post_attn_norm", &mut p, &mut scratch)?;
                    for (a, b) in h.iter_mut().zip(&p) {
                        *a += rs * *b;
                    }
                }
            } else {
                // BSL-4 step 1: Qwen3.5 gated attention. `q_proj` yields `[q_h | gate_h]` per head (as on the token path in
                // `run_attention_block`); split each item's row into its query and its output gate.
                let (qs, out_gates) = if arch.variant.attn_output_gate {
                    let (n_q, _, head_dim) = self.attn_geometry(layer);
                    let q_dim = n_q * head_dim;
                    let qgs = self.linear_batch(require_role(layer, "q_proj")?, &nrefs, &ads)?;
                    let mut qs = Vec::with_capacity(n);
                    let mut gs = Vec::with_capacity(n);
                    for qg in &qgs {
                        // SECURITY: the gated projection must hold exactly two halves per head (CWE-125).
                        if qg.len() != 2 * q_dim {
                            return Err(RuntimeError::Format(
                                "gated q_proj has the wrong width".into(),
                            ));
                        }
                        let mut q = vec![0.0f32; q_dim];
                        let mut g = vec![0.0f32; q_dim];
                        for h in 0..n_q {
                            let src = &qg[2 * h * head_dim..2 * (h + 1) * head_dim];
                            q[h * head_dim..(h + 1) * head_dim].copy_from_slice(&src[..head_dim]);
                            g[h * head_dim..(h + 1) * head_dim].copy_from_slice(&src[head_dim..]);
                        }
                        qs.push(q);
                        gs.push(g);
                    }
                    (qs, Some(gs))
                } else {
                    (
                        self.linear_batch(require_role(layer, "q_proj")?, &nrefs, &ads)?,
                        None,
                    )
                };
                let ks = self.linear_batch(require_role(layer, "k_proj")?, &nrefs, &ads)?;
                let vs = match layer.tensors.get("v_proj") {
                    Some(name) => {
                        count_matvecs(states, 1);
                        self.linear_batch(name, &nrefs, &ads)?
                    }
                    // Gemma 4 global layers have no V projection: V is the raw K projection (as in the token path).
                    None if arch.family == "gemma4" => ks.clone(),
                    None => {
                        return Err(RuntimeError::Format(format!(
                            "layer {} missing required tensor role 'v_proj'",
                            layer.index
                        )))
                    }
                };
                count_matvecs(states, 2);
                let mut attn_outs: Vec<Vec<f32>> = Vec::with_capacity(n);
                if self.prefill_attention_all_items(layer, items, states) {
                    // LAT-11: append every item's key/value first (in order, recording the cache length each item
                    // would have seen), then attend all items at once over the pool, items x head ranges.
                    let mut rotated = Vec::with_capacity(n);
                    for (((it, q), k), v) in items.iter().zip(qs).zip(ks).zip(vs) {
                        let q =
                            self.attn_prepare(layer, layer_pos, it.pos, q, k, v, states[it.state])?;
                        let len = self.attn_cache_len(layer, layer_pos, states[it.state])?;
                        rotated.push((it.state, len, q));
                    }
                    if shared_kv {
                        source_lens.insert(layer_pos, rotated.iter().map(|r| r.1).collect());
                    }
                    attn_outs = self.attn_attend_items(layer, layer_pos, &rotated, states)?;
                } else {
                    let mut lens = Vec::with_capacity(if shared_kv { n } else { 0 });
                    for (((it, q), k), v) in items.iter().zip(qs).zip(ks).zip(vs) {
                        // Items of one sequence run here in order: append, then attend over the prefix (the same two
                        // halves `attn_post_qkv` runs; split so a KV source can record each item's length).
                        let q =
                            self.attn_prepare(layer, layer_pos, it.pos, q, k, v, states[it.state])?;
                        if shared_kv {
                            lens.push(self.attn_cache_len(layer, layer_pos, states[it.state])?);
                        }
                        attn_outs.push(self.attn_attend(layer, layer_pos, &q, states[it.state])?);
                    }
                    if shared_kv {
                        source_lens.insert(layer_pos, lens);
                    }
                }
                if let Some(gs) = out_gates {
                    // Qwen3.5 output gate: sigmoid(gate) times each head's output, exactly as `run_attention_block`.
                    for (o, g) in attn_outs.iter_mut().zip(&gs) {
                        // SECURITY: lengths checked before the elementwise gate (CWE-125).
                        if g.len() != o.len() {
                            return Err(RuntimeError::Format(
                                "attention output gate does not match the heads".into(),
                            ));
                        }
                        for (x, &y) in o.iter_mut().zip(g) {
                            *x *= 1.0 / (1.0 + (-y).exp());
                        }
                    }
                }
                let arefs: Vec<&[f32]> = attn_outs.iter().map(|v| v.as_slice()).collect();
                let proj = self.linear_batch(require_role(layer, "o_proj")?, &arefs, &ads)?;
                count_matvecs(states, 1);
                for (h, mut p) in hidden.iter_mut().zip(proj) {
                    // Output bias, Gemma sandwich norm and Granite residual scale, exactly as `run_attention_block`.
                    self.add_bias(layer, "o_bias", &mut p)?;
                    self.apply_post_norm(layer, "post_attn_norm", &mut p, &mut scratch)?;
                    for (a, b) in h.iter_mut().zip(&p) {
                        *a += rs * *b;
                    }
                }
            }
            layer_profile::add(&layer_profile::ATTN_NS, t_attn);
            // --- feed-forward block: sparse MoE (RCR-3) or dense MLP ---
            // BSL-4 step 1: a Gated DeltaNet layer with a router has a sparse MoE FFN (Qwen3.5 MoE), as on the
            // token path.
            let moe_ffn = layer.kind == LayerKind::AttentionMoe
                || (layer.kind == LayerKind::GatedDeltaNet && layer.tensors.contains_key("router"));
            if moe_ffn {
                let t0 = layer_profile::start();
                if layer.tensors.contains_key("pre_ffn_norm_2") {
                    // NRT-4: Gemma 4 26B-A4B dense GeGLU + expert block, batched.
                    self.batch_gemma4_moe_ffn(layer, states, items, hidden, &ads)?;
                } else {
                    self.batch_moe_block(layer, states, items, hidden, &ads)?;
                }
                layer_profile::add(&layer_profile::MOE_NS, t0);
                if let Some(ple) = ple_inputs
                    .as_ref()
                    .filter(|_| layer.tensors.contains_key("ple_gate"))
                {
                    self.batch_apply_ple(layer, layer_pos, ple, hidden, &ads)?;
                }
                self.apply_out_scale(layer, hidden)?;
                continue;
            }
            // With the activation gate on (NNS-1), each token chooses its own kept inputs / blocks, so the shared
            // dense matvec below would ignore the gate and differ from `forward_token`. Run the token-by-token MLP
            // block per item instead: identical results, gate applied on prefill as on decode.
            // SWM-17: each item's own gate (a peer stage's state may carry one).
            let gated = items.iter().any(|it| {
                let g = self.gate_for(states[it.state]);
                g.is_on() || g.profile
            });
            if gated {
                let mut norm_buf = vec![0.0f32; hs];
                let mut proj_buf = vec![0.0f32; hs];
                for (it, h) in items.iter().zip(hidden.iter_mut()) {
                    self.run_dense_mlp_block(
                        layer,
                        h,
                        &mut norm_buf,
                        &mut proj_buf,
                        states[it.state],
                    )?;
                }
                if let Some(ple) = ple_inputs
                    .as_ref()
                    .filter(|_| layer.tensors.contains_key("ple_gate"))
                {
                    self.batch_apply_ple(layer, layer_pos, ple, hidden, &ads)?;
                }
                self.apply_out_scale(layer, hidden)?;
                continue;
            }
            let ffn_norm = self.get_norm(require_role(layer, "ffn_norm")?)?;
            let mut norms: Vec<Vec<f32>> = Vec::with_capacity(n);
            for h in hidden.iter() {
                let mut nb = vec![0.0f32; hs];
                rmsnorm(h, ffn_norm, arch.rms_norm_eps, &mut nb)?;
                norms.push(nb);
            }
            // NNS-5: record the batched FFN inputs too when a predictor-training capture is on (off by default).
            if self
                .nns_capture_on
                .load(std::sync::atomic::Ordering::Relaxed)
            {
                for nb in &norms {
                    self.nns_capture_record(layer.index, nb);
                }
            }
            let nrefs: Vec<&[f32]> = norms.iter().map(|v| v.as_slice()).collect();
            let mut gates = self.linear_batch(require_role(layer, "gate_proj")?, &nrefs, &ads)?;
            let mut ups = self.linear_batch(require_role(layer, "up_proj")?, &nrefs, &ads)?;
            let gelu = arch.variant.ffn_activation.as_deref() == Some("gelu_tanh");
            let mut acts: Vec<Vec<f32>> = Vec::with_capacity(n);
            for (g, u) in gates.iter_mut().zip(ups.iter_mut()) {
                // Biased MLPs (Granite Code) add each bias before the activation; Gemma uses GeGLU.
                self.add_bias(layer, "gate_bias", g)?;
                self.add_bias(layer, "up_bias", u)?;
                let mut a = vec![0.0f32; g.len()];
                if gelu {
                    geglu_elementwise(g, u, &mut a)?;
                } else {
                    swiglu_elementwise(g, u, &mut a)?;
                }
                acts.push(a);
            }
            let arefs: Vec<&[f32]> = acts.iter().map(|v| v.as_slice()).collect();
            let downs = self.linear_batch(require_role(layer, "down_proj")?, &arefs, &ads)?;
            count_matvecs(states, 3);
            for (h, mut p) in hidden.iter_mut().zip(downs) {
                self.add_bias(layer, "down_bias", &mut p)?;
                self.apply_post_norm(layer, "post_ffn_norm", &mut p, &mut scratch)?;
                for (a, b) in h.iter_mut().zip(&p) {
                    *a += rs * *b;
                }
            }
            if let Some(ple) = ple_inputs
                .as_ref()
                .filter(|_| layer.tensors.contains_key("ple_gate"))
            {
                self.batch_apply_ple(layer, layer_pos, ple, hidden, &ads)?;
            }
            self.apply_out_scale(layer, hidden)?;
        }
        Ok(())
    }

    /// NRT-4 (2026-12-07): the Gemma 4 26B-A4B feed-forward (dense GeGLU + routed experts, `pre_ffn_norm_2`) for a
    /// whole batch. Same arithmetic per item as [`Self::run_gemma4_moe_ffn`]: the dense branch, router and every
    /// expert projection go through [`Self::linear_batch`] (one weight read for all items; the multi-input kernels
    /// are bit-identical to the single-input ones), experts are grouped expert-major as in
    /// [`Self::batch_moe_block`], and each item sums its experts in its own routing order. Per-state counters
    /// (`cpu_matvecs`, `experts_evaluated`, `experts_skipped`) advance exactly as on the token path.
    ///
    /// # Security
    /// `hidden` and `ads` must hold one entry per item (checked, `CWE-125`); the router's choices are checked
    /// against its row count and the expert-scale vector before use (`CWE-129`); expert tensors are looked up by
    /// role and fail closed when missing (`CWE-20`); worker threads are bounded by `matvec_threads()` and joined
    /// before return (`CWE-400`, `CWE-362`).
    fn batch_gemma4_moe_ffn(
        &self,
        layer: &LayerDescriptor,
        states: &mut [&mut InferenceState],
        items: &[BatchToken],
        hidden: &mut [Vec<f32>],
        ads: &[Option<std::sync::Arc<crate::lora_overlay::LoraOverlay>>],
    ) -> Result<()> {
        let arch = &self.file.manifest().architecture;
        let eps = arch.rms_norm_eps;
        let h = arch.hidden_size;
        let n = items.len();
        // SECURITY: one residual and one adapter slot per item, each hidden-sized, before any indexing (CWE-125).
        if hidden.len() != n || ads.len() != n || hidden.iter().any(|v| v.len() != h) {
            return Err(RuntimeError::InvalidInput(
                "Gemma 4 MoE batch does not match its items".into(),
            ));
        }
        let bump = |states: &mut [&mut InferenceState], i: usize, k: u64| {
            let st = &mut *states[items[i].state];
            st.cpu_matvecs = st.cpu_matvecs.saturating_add(k);
        };

        // Dense GeGLU branch, shared weight reads.
        let ffn_norm = self.get_norm(require_role(layer, "ffn_norm")?)?;
        let mut norms: Vec<Vec<f32>> = Vec::with_capacity(n);
        for hv in hidden.iter() {
            let mut nb = vec![0.0f32; h];
            rmsnorm(hv, ffn_norm, eps, &mut nb)?;
            norms.push(nb);
        }
        let nrefs: Vec<&[f32]> = norms.iter().map(|v| v.as_slice()).collect();
        let gates = self.linear_batch(require_role(layer, "gate_proj")?, &nrefs, ads)?;
        let ups = self.linear_batch(require_role(layer, "up_proj")?, &nrefs, ads)?;
        let mut acts: Vec<Vec<f32>> = Vec::with_capacity(n);
        for (g, u) in gates.iter().zip(&ups) {
            let mut a = vec![0.0f32; g.len()];
            geglu_elementwise(g, u, &mut a)?;
            acts.push(a);
        }
        let arefs: Vec<&[f32]> = acts.iter().map(|v| v.as_slice()).collect();
        let mut mixed = self.linear_batch(require_role(layer, "down_proj")?, &arefs, ads)?;
        let mut scratch = vec![0.0f32; h];
        for (i, m) in mixed.iter_mut().enumerate() {
            bump(states, i, 3);
            self.apply_post_norm(layer, "post_ffn_norm_1", m, &mut scratch)?;
        }

        // Router input per item: weightless RMS of the residual times router_scale / sqrt(hidden) (f64 mean square,
        // exactly as the token path).
        let router_name = require_role(layer, "router")?;
        let num_experts = self.tensor_out_rows(router_name)?;
        let rscale = self.get_norm(require_role(layer, "router_scale")?)?;
        let mut rins: Vec<Vec<f32>> = Vec::with_capacity(n);
        for hv in hidden.iter() {
            let ms = hv.iter().map(|&v| f64::from(v) * f64::from(v)).sum::<f64>() / h as f64;
            let inv = (1.0 / (ms + f64::from(eps)).sqrt() / (h as f64).sqrt()) as f32;
            let mut r = vec![0.0f32; h];
            for ((o, &x), &s) in r.iter_mut().zip(hv.iter()).zip(rscale) {
                *o = x * inv * s;
            }
            rins.push(r);
        }
        let rrefs: Vec<&[f32]> = rins.iter().map(|v| v.as_slice()).collect();
        let logits = self.linear_batch(router_name, &rrefs, ads)?;
        let top_k = layer
            .top_k
            .or(arch.num_experts_per_tok)
            .unwrap_or(2)
            .clamp(1, num_experts);
        let escale = self.get_norm(require_role(layer, "expert_scale")?)?;
        let mut selected: Vec<Vec<(usize, f32)>> = Vec::with_capacity(n);
        let mut groups: std::collections::BTreeMap<usize, Vec<usize>> =
            std::collections::BTreeMap::new();
        for (i, lg) in logits.iter().enumerate() {
            bump(states, i, 1);
            let sel = moe_topk_select(lg, top_k);
            let st = &mut *states[items[i].state];
            st.experts_evaluated = st.experts_evaluated.saturating_add(sel.len() as u64);
            st.experts_skipped = st
                .experts_skipped
                .saturating_add(num_experts.saturating_sub(sel.len()) as u64);
            for &(e, _) in &sel {
                // SECURITY: the router picks from its own rows and each expert needs a scale; refuse anything else
                // before an expert name is built or a scale indexed (CWE-129).
                if e >= num_experts || e >= escale.len() {
                    return Err(RuntimeError::Format(format!(
                        "router chose expert {e} outside 0..{num_experts} in layer {}",
                        layer.index
                    )));
                }
                groups.entry(e).or_default().push(i);
            }
            selected.push(sel);
        }

        // Expert branch on its own pre-norm, expert-major.
        let pre2 = self.get_norm(require_role(layer, "pre_ffn_norm_2")?)?;
        let mut norms2: Vec<Vec<f32>> = Vec::with_capacity(n);
        for hv in hidden.iter() {
            let mut nb = vec![0.0f32; h];
            rmsnorm(hv, pre2, eps, &mut nb)?;
            norms2.push(nb);
        }
        let t_experts = layer_profile::start();
        layer_profile::EXPERT_PASSES
            .fetch_add(groups.len() as u64, std::sync::atomic::Ordering::Relaxed);
        self.prefetch_experts(layer, groups.keys().copied(), self.reads_whole_layers(n));
        let run_expert = |e: usize, members: &[usize]| -> Result<Vec<(usize, Vec<f32>)>> {
            let xs: Vec<&[f32]> = members.iter().map(|&i| norms2[i].as_slice()).collect();
            let mads: Vec<_> = members.iter().map(|&i| ads[i].clone()).collect();
            let g = self.linear_batch(
                require_role(layer, &format!("expert.{e}.gate_proj"))?,
                &xs,
                &mads,
            )?;
            let u = self.linear_batch(
                require_role(layer, &format!("expert.{e}.up_proj"))?,
                &xs,
                &mads,
            )?;
            let mut a: Vec<Vec<f32>> = Vec::with_capacity(members.len());
            for (gv, uv) in g.iter().zip(&u) {
                let mut o = vec![0.0f32; gv.len()];
                geglu_elementwise(gv, uv, &mut o)?;
                a.push(o);
            }
            let ar: Vec<&[f32]> = a.iter().map(|v| v.as_slice()).collect();
            let d = self.linear_batch(
                require_role(layer, &format!("expert.{e}.down_proj"))?,
                &ar,
                &mads,
            )?;
            Ok(members.iter().copied().zip(d).collect())
        };
        // Experts are independent: several run at once (RCR-14 pattern); each expert's matvecs stay on its thread.
        // Largest groups first: with the shared task counter of `run_claimed` that keeps the load even (BML-13).
        let mut work: Vec<(usize, &[usize])> =
            groups.iter().map(|(&e, m)| (e, m.as_slice())).collect();
        work.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then(a.0.cmp(&b.0)));
        // SECURITY: at most `matvec_threads()` pool threads, all done before this returns (CWE-400, CWE-362).
        let per_expert = crate::matvec_pool::run_claimed(work.len(), |k| {
            let (e, members) = work[k];
            run_expert(e, members).map(|o| (e, o))
        })?;
        let mut outputs: Vec<std::collections::HashMap<usize, Vec<f32>>> =
            (0..n).map(|_| Default::default()).collect();
        for (e, outs) in per_expert {
            for (i, d) in outs {
                bump(states, i, 3);
                outputs[i].insert(e, d);
            }
        }
        layer_profile::add(&layer_profile::EXPERT_NS, t_experts);

        // Per item: sum experts in routing order, then the norms and the residual, exactly as the token path.
        for (i, hv) in hidden.iter_mut().enumerate() {
            let mut moe = vec![0.0f32; h];
            for &(e, w) in &selected[i] {
                let d = outputs[i].get(&e).ok_or_else(|| {
                    RuntimeError::Format(format!(
                        "expert {e} output missing in layer {}",
                        layer.index
                    ))
                })?;
                let ws = w * escale[e];
                for (acc, &v) in moe.iter_mut().zip(d.iter()) {
                    *acc += ws * v;
                }
            }
            self.apply_post_norm(layer, "post_ffn_norm_2", &mut moe, &mut scratch)?;
            let m = &mut mixed[i];
            for (a, &x) in m.iter_mut().zip(moe.iter()) {
                *a += x;
            }
            self.apply_post_norm(layer, "post_ffn_norm", m, &mut scratch)?;
            for (a, &x) in hv.iter_mut().zip(m.iter()) {
                *a += x;
            }
        }
        Ok(())
    }

    /// Sparse MoE block of the batched pass (RCR-3), expert-major: items are grouped by the experts their router
    /// chose, and each selected expert's gate / up / down weights are read once for all items routed to it. Each
    /// item's expert outputs are then summed in that item's own routing order, so the result is bit-identical to
    /// [`Self::run_sparse_moe_block`] on each item (same kernels, same additions in the same order), and the
    /// per-state counters (`cpu_matvecs`, `experts_evaluated`, `experts_skipped`) advance exactly as there.
    ///
    /// When the activation gate (NNS-1/2) or the adaptive expert count (NNS-3) is on, every item runs through
    /// `run_sparse_moe_block` instead, so gating behaves exactly as on the token-by-token path.
    ///
    /// # Security
    /// `hidden` and `ads` must hold one entry per item (checked, `CWE-125`); expert indices come from the router
    /// and each expert's tensors are looked up by role with `require_role`, failing closed on a missing one
    /// (`CWE-20`); per-expert batches are bounded by the batch size (`CWE-400`).
    fn batch_moe_block(
        &self,
        layer: &LayerDescriptor,
        states: &mut [&mut InferenceState],
        items: &[BatchToken],
        hidden: &mut [Vec<f32>],
        ads: &[Option<std::sync::Arc<crate::lora_overlay::LoraOverlay>>],
    ) -> Result<()> {
        let arch = &self.file.manifest().architecture;
        let hs = arch.hidden_size;
        let n = items.len();
        // SECURITY: one residual and one adapter slot per item before any indexing (CWE-125).
        if hidden.len() != n || ads.len() != n {
            return Err(RuntimeError::InvalidInput(
                "MoE batch does not match its items".into(),
            ));
        }
        let gated = items.iter().any(|it| {
            let g = self.gate_for(states[it.state]);
            g.is_on() || g.profile
        });
        if gated || self.expert_mass().is_some() {
            // Gated MoE has per-token sparsity decisions; run the token-by-token block for identical results.
            let mut norm_buf = vec![0.0f32; hs];
            let mut proj_buf = vec![0.0f32; hs];
            for (it, h) in items.iter().zip(hidden.iter_mut()) {
                self.run_sparse_moe_block(
                    layer,
                    h,
                    &mut norm_buf,
                    &mut proj_buf,
                    states[it.state],
                )?;
            }
            return Ok(());
        }
        let ffn_norm = self.get_norm(require_role(layer, "ffn_norm")?)?;
        let mut norms: Vec<Vec<f32>> = Vec::with_capacity(n);
        for h in hidden.iter() {
            let mut nb = vec![0.0f32; hs];
            rmsnorm(h, ffn_norm, arch.rms_norm_eps, &mut nb)?;
            norms.push(nb);
        }
        let router_name = require_role(layer, "router")?;
        let num_experts = self.tensor_out_rows(router_name)?;
        let top_k = layer
            .top_k
            .or(arch.num_experts_per_tok)
            .unwrap_or(2)
            .min(num_experts)
            .max(1);
        let nrefs: Vec<&[f32]> = norms.iter().map(|v| v.as_slice()).collect();
        let mut logits = self.linear_batch(router_name, &nrefs, ads)?;
        // Routing per item, exactly as the token-by-token block does it.
        let mut selected: Vec<Vec<(usize, f32)>> = Vec::with_capacity(n);
        for (it, lg) in items.iter().zip(logits.iter_mut()) {
            self.add_bias(layer, "router_bias", lg)?;
            let sel = self.route_experts(layer, lg, top_k)?;
            let st = &mut *states[it.state];
            st.cpu_matvecs = st.cpu_matvecs.saturating_add(1);
            st.experts_evaluated = st.experts_evaluated.saturating_add(sel.len() as u64);
            st.experts_skipped = st
                .experts_skipped
                .saturating_add(num_experts.saturating_sub(sel.len()) as u64);
            selected.push(sel);
        }
        // Group items by expert (ascending expert index; items in batch order inside each group).
        let mut groups: std::collections::BTreeMap<usize, Vec<usize>> =
            std::collections::BTreeMap::new();
        for (i, sel) in selected.iter().enumerate() {
            for &(e, _) in sel {
                // SECURITY: the router chose `e` from its own `num_experts` rows; refuse anything else (CWE-129).
                if e >= num_experts {
                    return Err(RuntimeError::Format(format!(
                        "router chose expert {e} outside 0..{num_experts} in layer {}",
                        layer.index
                    )));
                }
                groups.entry(e).or_default().push(i);
            }
        }
        // outputs[i] holds (expert, down output) for item i, filled expert by expert.
        let mut outputs: Vec<Vec<(usize, Vec<f32>)>> = (0..n).map(|_| Vec::new()).collect();
        let t_experts = layer_profile::start();
        layer_profile::EXPERT_PASSES
            .fetch_add(groups.len() as u64, std::sync::atomic::Ordering::Relaxed);
        self.prefetch_experts(layer, groups.keys().copied(), self.reads_whole_layers(n));
        // One expert's SwiGLU over every item routed to it: one read of its weights for all of them.
        let run_expert = |e: usize, members: &[usize]| -> Result<Vec<(usize, Vec<f32>)>> {
            let gate_name = require_role(layer, &format!("expert.{e}.gate_proj"))?;
            let up_name = require_role(layer, &format!("expert.{e}.up_proj"))?;
            let down_name = require_role(layer, &format!("expert.{e}.down_proj"))?;
            let xs: Vec<&[f32]> = members.iter().map(|&i| norms[i].as_slice()).collect();
            let mads: Vec<_> = members.iter().map(|&i| ads[i].clone()).collect();
            let mut gates = self.linear_batch(gate_name, &xs, &mads)?;
            let mut ups = self.linear_batch(up_name, &xs, &mads)?;
            let mut acts: Vec<Vec<f32>> = Vec::with_capacity(members.len());
            for (g, u) in gates.iter_mut().zip(ups.iter_mut()) {
                self.add_bias(layer, &format!("expert.{e}.gate_bias"), g)?;
                self.add_bias(layer, &format!("expert.{e}.up_bias"), u)?;
                let mut a = vec![0.0f32; g.len()];
                match (
                    arch.variant.expert_activation.as_deref(),
                    arch.variant.expert_activation_params,
                ) {
                    (Some("swiglu_oai"), Some((alpha, limit))) => {
                        for ((o, &gv), &uv) in a.iter_mut().zip(g.iter()).zip(u.iter()) {
                            let gv = gv.min(limit);
                            let uv = uv.clamp(-limit, limit);
                            *o = gv / (1.0 + (-alpha * gv).exp()) * (uv + 1.0);
                        }
                    }
                    _ => swiglu_elementwise(g, u, &mut a)?,
                }
                acts.push(a);
            }
            let arefs: Vec<&[f32]> = acts.iter().map(|v| v.as_slice()).collect();
            let downs = self.linear_batch(down_name, &arefs, &mads)?;
            let mut out = Vec::with_capacity(members.len());
            for (&i, mut d) in members.iter().zip(downs) {
                self.add_bias(layer, &format!("expert.{e}.down_bias"), &mut d)?;
                out.push((i, d));
            }
            Ok(out)
        };
        // RCR-14 follow-up: experts are independent, so they run on several threads at once (each expert's matvecs
        // stay on its thread). Small expert matrices are below the row-sharding threshold, so without this one core
        // did all expert work while the others idled. Every expert's arithmetic is unchanged and outputs are summed
        // in routing order below, so the result is bit-identical to the serial loop.
        // BML-13: they run on the persistent pool, largest group first, and a thread takes the next expert when it is
        // done with one. Fresh threads with a fixed share of the experts left cores idle at the end of every layer.
        let mut work: Vec<(usize, &[usize])> =
            groups.iter().map(|(&e, m)| (e, m.as_slice())).collect();
        work.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then(a.0.cmp(&b.0)));
        // SECURITY: at most `matvec_threads()` pool threads, all done before this returns (CWE-400, CWE-362).
        let per_expert = crate::matvec_pool::run_claimed(work.len(), |k| {
            let (e, members) = work[k];
            run_expert(e, members).map(|o| (e, o))
        })?;
        for (e, outs) in per_expert {
            for (i, d) in outs {
                let st = &mut *states[items[i].state];
                st.cpu_matvecs = st.cpu_matvecs.saturating_add(3);
                outputs[i].push((e, d));
            }
        }
        layer_profile::add(&layer_profile::EXPERT_NS, t_experts);
        // Shared expert (Granite 4 hybrid MoE): one dense SwiGLU over every item, added unweighted.
        let shared = match layer.tensors.get("shared.gate_proj") {
            Some(gate_name) => {
                let up_name = require_role(layer, "shared.up_proj")?;
                let down_name = require_role(layer, "shared.down_proj")?;
                let gates = self.linear_batch(gate_name, &nrefs, ads)?;
                let ups = self.linear_batch(up_name, &nrefs, ads)?;
                let mut acts: Vec<Vec<f32>> = Vec::with_capacity(n);
                for (g, u) in gates.iter().zip(&ups) {
                    let mut a = vec![0.0f32; g.len()];
                    swiglu_elementwise(g, u, &mut a)?;
                    acts.push(a);
                }
                let arefs: Vec<&[f32]> = acts.iter().map(|v| v.as_slice()).collect();
                for it in items {
                    let st = &mut *states[it.state];
                    st.cpu_matvecs = st.cpu_matvecs.saturating_add(3);
                }
                Some(self.linear_batch(down_name, &arefs, ads)?)
            }
            None => None,
        };
        let rs = arch.variant.residual_scale.unwrap_or(1.0);
        for i in 0..n {
            // Same accumulation order as the token-by-token block: routed experts in routing order, then shared.
            let mut acc = vec![0.0f32; hs];
            for &(e, w) in &selected[i] {
                let d = outputs[i]
                    .iter()
                    .find(|(x, _)| *x == e)
                    .map(|(_, d)| d)
                    .ok_or_else(|| RuntimeError::Format("routed expert output missing".into()))?;
                for (a, &v) in acc.iter_mut().zip(d.iter()) {
                    *a += w * v;
                }
            }
            if let Some(sh) = &shared {
                let sg = self.shared_expert_gate(layer, nrefs[i])?;
                for (a, &v) in acc.iter_mut().zip(sh[i].iter()) {
                    *a += sg * v;
                }
            }
            for (h, &m) in hidden[i].iter_mut().zip(acc.iter()) {
                *h += rs * m;
            }
        }
        Ok(())
    }

    /// Everything between the Q/K/V projections and the output projection for ONE token: projection biases, per-head
    /// norms, RoPE, KV-cache append and attention over the paged cache. Shared by `run_attention_block` and the
    /// batched forward pass so both execute the identical arithmetic.
    #[allow(clippy::too_many_arguments)]
    /// `(query heads, KV heads, head size)` of an attention layer: the model's values, or the global-layer values
    /// for a non-sliding layer of a model that declares them (Gemma 4).
    fn attn_geometry(&self, layer: &LayerDescriptor) -> (usize, usize, usize) {
        let arch = &self.file.manifest().architecture;
        let v = &arch.variant;
        if v.sliding_window.is_some() && !v.is_sliding_layer(layer.index) {
            (
                arch.num_attention_heads,
                v.global_kv_heads.unwrap_or(arch.num_kv_heads),
                v.global_head_dim.unwrap_or(arch.head_dim),
            )
        } else {
            (arch.num_attention_heads, arch.num_kv_heads, arch.head_dim)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn attn_post_qkv(
        &self,
        layer: &LayerDescriptor,
        layer_pos: usize,
        pos: usize,
        q: Vec<f32>,
        k: Vec<f32>,
        v: Vec<f32>,
        state: &mut InferenceState,
    ) -> Result<Vec<f32>> {
        let q = self.attn_prepare(layer, layer_pos, pos, q, k, v, state)?;
        self.attn_attend(layer, layer_pos, &q, state)
    }

    /// First half of attention for ONE token: projection biases, per-head norms, RoPE and the KV-cache append.
    /// Returns the rotated query. Split from [`Self::attn_attend`] so a block of image tokens can append all of its
    /// keys before any of its queries attends (bidirectional attention inside an image, Gemma 3).
    #[allow(clippy::too_many_arguments)]
    fn attn_prepare(
        &self,
        layer: &LayerDescriptor,
        layer_pos: usize,
        pos: usize,
        mut q: Vec<f32>,
        mut k: Vec<f32>,
        v: Vec<f32>,
        state: &mut InferenceState,
    ) -> Result<Vec<f32>> {
        let arch = &self.file.manifest().architecture;
        let (n_q, n_kv, head_dim) = self.attn_geometry(layer);
        let mut v = v;
        // NRT-3 Gemma 4 KV-shared layer: only the query is normed and rotated; nothing is appended.
        let shared = arch.variant.kv_source_layer(layer.index) != Some(layer.index);
        if shared && !(k.is_empty() && v.is_empty()) {
            return Err(RuntimeError::Format(format!(
                "KV-shared layer {} was given keys or values",
                layer.index
            )));
        }
        // Qwen2/Qwen2.5-style attention adds a learned bias to the Q/K/V projections. Without it the
        // model produces fluent-looking garbage, so a bias present in the file is always applied and a
        // bias of the wrong length is refused (fail closed, CWE-20).
        for (role, buf) in [("q_bias", &mut q), ("k_bias", &mut k), ("v_bias", &mut v)] {
            if let Some(name) = layer.tensors.get(role) {
                let bias = self.get_norm(name)?;
                if bias.len() != buf.len() {
                    return Err(RuntimeError::Format(format!(
                        "{role} length {} does not match projection width {} in layer {}",
                        bias.len(),
                        buf.len(),
                        layer.index
                    )));
                }
                for (o, b) in buf.iter_mut().zip(bias) {
                    *o += *b;
                }
            }
        }

        // Some architectures (including Qwen3-MoE) apply RMSNorm independently
        // to each query/key head before rotary position encoding.
        if let Some(name) = layer.tensors.get("q_norm") {
            normalize_attention_heads(&mut q, head_dim, self.get_norm(name)?, arch.rms_norm_eps)?;
        }
        if let Some(name) = layer.tensors.get("k_norm").filter(|_| !shared) {
            normalize_attention_heads(&mut k, head_dim, self.get_norm(name)?, arch.rms_norm_eps)?;
        }
        // Gemma 4: V is RMS-normalised per head with no weight.
        if arch.variant.v_norm && !shared {
            let ones = vec![1.0f32; head_dim];
            normalize_attention_heads(&mut v, head_dim, &ones, arch.rms_norm_eps)?;
        }

        // RoPE: partial rotary, LongRoPE factors and attention factor, linear scaling, and the Gemma 3 local base on
        // sliding-window layers (MA-22, MA-23). `rope_apply` equals the old full-rotary kernels bit for bit.
        let variant = &arch.variant;
        let sliding = variant.is_sliding_layer(layer.index);
        let (theta, freq_scale) = match (sliding, variant.rope_theta_local) {
            (true, Some(local)) => (local, 1.0),
            _ => (arch.rope_theta, variant.rope_freq_scale.unwrap_or(1.0)),
        };
        let spec = RopeSpec {
            head_dim,
            rope_dim: variant.rope_dim.unwrap_or(head_dim),
            theta,
            freq_scale,
            // Gemma 4 proportional RoPE: the divisors belong to the global layers only.
            factors: if variant.rope_factors_global_only && sliding {
                None
            } else {
                self.rope_factors.as_deref()
            },
            interleaved: arch.rope_interleaved,
            mscale: variant.rope_attn_factor.unwrap_or(1.0),
            yarn: variant.rope_yarn_factor.map(|factor| {
                let (bf, bs) = variant.rope_yarn_beta.unwrap_or((32.0, 1.0));
                (factor, variant.rope_original_ctx.unwrap_or(4096), bf, bs)
            }),
        };
        // Granite 4 hybrid attention layers carry no position embedding (`no_rope`, MA-25).
        if !variant.no_rope {
            match (variant.mrope_sections, state.mrope_pos(pos)) {
                // NRT-5: a Qwen2-VL picture token rotates each section by its own axis position.
                (Some(secs), Some(p3)) => {
                    mrope_apply(&mut q, n_q, p3, secs, variant.mrope_interleaved, &spec)?;
                    mrope_apply(&mut k, n_kv, p3, secs, variant.mrope_interleaved, &spec)?;
                }
                _ => {
                    let rp = state.rope_pos(pos)?;
                    rope_apply(&mut q, n_q, rp, &spec)?;
                    if !shared {
                        rope_apply(&mut k, n_kv, rp, &spec)?;
                    }
                }
            }
        }
        // PRC-18b Llama-4 style attention temperature (Ministral 3): queries at rotary position p are scaled by
        // 1 + beta * ln(1 + floor(p / floor)); exactly 1 inside the first window, so short prompts are untouched.
        // SECURITY: beta was bounded to (0, 10] and floor > 0 at load (CWE-20); the factor is finite for any p.
        if let Some((beta, floor)) = variant.attn_temperature.filter(|(_, f)| *f > 0) {
            let windows = (state.rope_pos(pos)? / floor) as f64;
            if windows > 0.0 {
                let s = (1.0 + beta as f64 * (1.0 + windows).ln()) as f32;
                q.iter_mut().for_each(|x| *x *= s);
            }
        }
        if shared {
            return Ok(q);
        }

        let kv_cache = state.kv_caches[layer_pos].as_mut().ok_or_else(|| {
            RuntimeError::Format(format!(
                "missing KV cache for attention layer {}",
                layer.index
            ))
        })?;
        kv_cache.append(&k, &v)?;
        Ok(q)
    }

    /// LAT-11: true when a prefill block's attention may run for all items at once (bit-identical to the
    /// item-by-item path): parallel attention on, several items, more than one pool thread, enough total work,
    /// and every involved cache in the exact `F32` page format (compressed pages keep the item-by-item path).
    /// `NEXUS_PREFILL_ATTN_ITEMS=0` turns it off for A/B runs.
    fn prefill_attention_all_items(
        &self,
        layer: &LayerDescriptor,
        items: &[BatchToken],
        states: &[&mut InferenceState],
    ) -> bool {
        let n = items.len();
        if n < 2
            || !prefill_attn_items_enabled()
            || !parallel_attention_enabled()
            || crate::matvec_threads() < 2
            // SWP-R6: page selection works per query on the item-by-item path.
            || self.kv_page_select() > 0
        {
            return false;
        }
        let variant = &self.file.manifest().architecture.variant;
        let Some(cache_pos) = variant.kv_source_layer(layer.index) else {
            return false;
        };
        // Attended tokens: every item reads what its sequence already holds (RTM-10: a decode batch of a few sessions
        // on a long shared prompt is large work, not `n * n`), and a prompt block grows its own span by n.
        let held: usize = items
            .iter()
            .filter_map(|it| states.get(it.state)?.kv_caches.get(cache_pos)?.as_ref())
            .fold(0usize, |sum, c| sum.saturating_add(c.seq_len));
        let grown = n.saturating_mul(n) / 2;
        let (n_q, _, head_dim) = self.attn_geometry(layer);
        let work = held.saturating_add(grown).saturating_mul(n_q * head_dim);
        if work < prefill_attn_items_min_work() {
            return false;
        }
        states.iter().all(|st| {
            st.kv_caches
                .get(cache_pos)
                .and_then(|c| c.as_ref())
                .is_some_and(|c| c.store() == crate::kv_store::KvStore::F32)
        })
    }

    /// The length of the KV cache an attention layer reads (its own, or its KV source layer's), as
    /// [`Self::attn_attend`] would see it right now.
    fn attn_cache_len(
        &self,
        layer: &LayerDescriptor,
        layer_pos: usize,
        state: &InferenceState,
    ) -> Result<usize> {
        let variant = &self.file.manifest().architecture.variant;
        let cache_pos = variant
            .kv_source_layer(layer.index)
            .filter(|&src| src <= layer_pos)
            .ok_or_else(|| {
                RuntimeError::Format(format!("no KV source for layer {}", layer.index))
            })?;
        state
            .kv_caches
            .get(cache_pos)
            .and_then(|c| c.as_ref())
            .map(|c| c.seq_len)
            .ok_or_else(|| {
                RuntimeError::Format(format!(
                    "missing KV cache for attention layer {}",
                    layer.index
                ))
            })
    }

    /// LAT-11: attention for several rotated queries at once. Each entry is `(state index, cache length, query)`;
    /// the length is the one the item-by-item path saw right after that item's own append, so every item attends
    /// over exactly the same keys and values with the same kernel and the output is bit-identical. Work is split
    /// into (item, head range) shards on the matvec pool so short prompts with few heads still use every core.
    ///
    /// # Security
    /// Every recorded length is checked against its cache before any read (CWE-125); each shard writes only its
    /// own disjoint output slice (CWE-362); the kernel bounds-checks the page gather.
    fn attn_attend_items(
        &self,
        layer: &LayerDescriptor,
        layer_pos: usize,
        rotated: &[(usize, usize, Vec<f32>)],
        states: &[&mut InferenceState],
    ) -> Result<Vec<Vec<f32>>> {
        let _clock = crate::step_clock::absorbing(crate::step_clock::Part::Attention); // BSL-8
        let variant = &self.file.manifest().architecture.variant;
        let (n_q, n_kv, head_dim) = self.attn_geometry(layer);
        let q_dim = n_q * head_dim;
        let sliding = variant.is_sliding_layer(layer.index);
        let cache_pos = variant
            .kv_source_layer(layer.index)
            .filter(|&src| src <= layer_pos)
            .ok_or_else(|| {
                RuntimeError::Format(format!("no KV source for layer {}", layer.index))
            })?;
        let opts = AttentionOptions {
            window: if sliding {
                variant.sliding_window
            } else {
                None
            },
            scale: variant.attn_scale,
            softcap: variant.attn_softcap,
            sinks: match layer.tensors.get("attn_sinks") {
                Some(name) => Some(self.get_norm(name)?),
                None => None,
            },
        };
        // One page view per involved state (a batch may mix sequences).
        type Pages<'a> = Vec<std::borrow::Cow<'a, [f32]>>;
        let mut views: Vec<Option<(Pages<'_>, Pages<'_>)>> =
            (0..states.len()).map(|_| None).collect();
        for &(si, len, ref q) in rotated {
            let cache = states
                .get(si)
                .and_then(|st| st.kv_caches.get(cache_pos))
                .and_then(|c| c.as_ref())
                .ok_or_else(|| {
                    RuntimeError::Format(format!(
                        "missing KV cache for attention layer {}",
                        layer.index
                    ))
                })?;
            // SECURITY: a recorded length can never exceed what the cache holds (CWE-125); queries are full width.
            if len == 0
                || len > cache.seq_len
                || q.len() != q_dim
                || cache.store() != crate::kv_store::KvStore::F32
            {
                return Err(RuntimeError::InvalidInput(
                    "attention item does not match its KV cache".into(),
                ));
            }
            // AR-07: the item's span must not reach freed pages (fails closed).
            cache.view_len(len, opts.window)?;
            if views[si].is_none() {
                views[si] = Some(cache.page_views());
            }
        }
        let refs: Vec<Option<(Vec<&[f32]>, Vec<&[f32]>)>> = views
            .iter()
            .map(|v| {
                v.as_ref().map(|(k, v)| {
                    (
                        k.iter().map(|c| c.as_ref()).collect(),
                        v.iter().map(|c| c.as_ref()).collect(),
                    )
                })
            })
            .collect();
        let t_kernel = layer_profile::start();
        let threads = crate::matvec_threads().max(1);
        let n = rotated.len();
        // Shared-prefix tiles (arena NX-15): items whose caches hold the same pages (one sequence's prompt tokens,
        // or several requests on one cached system prompt) read those pages once per tile for all of them.
        if shared_tiles_enabled() && opts.window.is_none() && n >= 2 {
            let mut prepared: Vec<(&[f32], &[&[f32]], &[&[f32]], usize)> = Vec::with_capacity(n);
            for (si, len, q) in rotated {
                let (kp, vp) = refs[*si]
                    .as_ref()
                    .ok_or_else(|| RuntimeError::Format("attention view missing".into()))?;
                let off = states[*si]
                    .kv_caches
                    .get(cache_pos)
                    .and_then(|c| c.as_ref())
                    .map_or(0, |c| c.reclaimed_tokens());
                prepared.push((q.as_slice(), kp.as_slice(), vp.as_slice(), *len - off));
            }
            // Group by the first key page (same slice = same cache pages); then the common page run of each group.
            let mut groups: Vec<(usize, Vec<usize>)> = Vec::new();
            for (i, p) in prepared.iter().enumerate() {
                let key = p.1.first().map_or(0, |pg| pg.as_ptr() as usize);
                match groups.iter_mut().find(|(k, _)| *k == key && key != 0) {
                    Some((_, g)) => g.push(i),
                    None => groups.push((key, vec![i])),
                }
            }
            let same =
                |a: &[f32], b: &[f32]| std::ptr::eq(a.as_ptr(), b.as_ptr()) && a.len() == b.len();
            let shared_of = |g: &[usize]| -> usize {
                let lead = &prepared[g[0]];
                let max_pages = g
                    .iter()
                    .map(|&i| prepared[i].3 / KV_PAGE_TOKENS)
                    .min()
                    .unwrap_or(0);
                let pages = (0..max_pages)
                    .take_while(|&p| {
                        g.iter().all(|&i| {
                            same(prepared[i].1[p], lead.1[p]) && same(prepared[i].2[p], lead.2[p])
                        })
                    })
                    .count();
                pages * KV_PAGE_TOKENS
            };
            let hs = (n_q * groups.len() / (2 * threads)).clamp(1, n_q);
            let mut outs: Vec<Vec<f32>> = (0..n).map(|_| vec![0.0f32; q_dim]).collect();
            // SECURITY: each item's output is split into disjoint head chunks before any worker starts (CWE-362).
            let mut chunks: Vec<std::vec::IntoIter<&mut [f32]>> = outs
                .iter_mut()
                .map(|o| o.chunks_mut(hs * head_dim).collect::<Vec<_>>().into_iter())
                .collect();
            type TPart<'a> = (
                &'a [f32],
                &'a [&'a [f32]],
                &'a [&'a [f32]],
                usize,
                &'a mut [f32],
            );
            let mut shards: Vec<(std::ops::Range<usize>, usize, Vec<TPart<'_>>)> = Vec::new();
            for (_, g) in &groups {
                let shared = shared_of(g);
                for h0 in (0..n_q).step_by(hs) {
                    let mut parts = Vec::with_capacity(g.len());
                    for &i in g {
                        let (q, kp, vp, len) = prepared[i];
                        let chunk = chunks[i].next().ok_or_else(|| {
                            RuntimeError::Format("attention chunk missing".into())
                        })?;
                        parts.push((q, kp, vp, len, chunk));
                    }
                    shards.push((h0..(h0 + hs).min(n_q), shared, parts));
                }
            }
            crate::matvec_pool::run_shards(shards, |(heads, shared, parts)| {
                if shared > 0 && parts.len() > 1 {
                    SHARED_TILE_RUNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                let mut items: Vec<nexus_ternary_kernels::SharedPrefixQuery<'_>> = parts
                    .into_iter()
                    .map(|(q, k_pages, v_pages, seq_len, out)| {
                        nexus_ternary_kernels::SharedPrefixQuery {
                            q,
                            k_pages,
                            v_pages,
                            seq_len,
                            out,
                        }
                    })
                    .collect();
                nexus_ternary_kernels::gqa_attention_multi_shared(
                    &mut items,
                    shared,
                    KV_PAGE_TOKENS,
                    n_q,
                    n_kv,
                    head_dim,
                    opts,
                    heads,
                )
                .map_err(RuntimeError::from)
            })?;
            layer_profile::add(&layer_profile::ATTN_KERNEL_NS, t_kernel);
            PREFILL_ATTN_ITEMS_RUNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return Ok(outs);
        }
        // Shards are (KV head group, every `strides`-th item): one worker keeps one KV head's pages hot across many
        // items, and striding spreads the causal (growing) spans evenly. About two shards per thread.
        let groups = if n_kv > 0 && n_q % n_kv == 0 { n_kv } else { 1 };
        let per = n_q / groups;
        let strides = (2 * threads).div_ceil(groups).clamp(1, n);
        let mut outs: Vec<Vec<f32>> = (0..n).map(|_| vec![0.0f32; q_dim]).collect();
        type Part<'a> = (
            &'a [f32],
            &'a [&'a [f32]],
            &'a [&'a [f32]],
            usize,
            &'a mut [f32],
        );
        let mut shards: Vec<(std::ops::Range<usize>, Vec<Part<'_>>)> = (0..groups * strides)
            .map(|k| ((k / strides) * per..(k / strides + 1) * per, Vec::new()))
            .collect();
        for (i, ((si, len, q), out)) in rotated.iter().zip(outs.iter_mut()).enumerate() {
            let (kp, vp) = refs[*si]
                .as_ref()
                .ok_or_else(|| RuntimeError::Format("attention view missing".into()))?;
            // AR-07: kernel length relative to the live pages (checked above).
            let off = states[*si]
                .kv_caches
                .get(cache_pos)
                .and_then(|c| c.as_ref())
                .map_or(0, |c| c.reclaimed_tokens());
            let len = &(*len - off);
            // SECURITY: disjoint output slices per (item, head group), so workers never alias (CWE-362).
            for (g, chunk) in out.chunks_mut(per * head_dim).enumerate() {
                shards[g * strides + i % strides].1.push((
                    q.as_slice(),
                    kp.as_slice(),
                    vp.as_slice(),
                    *len,
                    chunk,
                ));
            }
        }
        shards.retain(|s| !s.1.is_empty());
        crate::matvec_pool::run_shards(shards, |(heads, parts)| {
            for (q, kp, vp, len, chunk) in parts {
                gqa_attention_step_paged_heads(
                    q,
                    kp,
                    vp,
                    KV_PAGE_TOKENS,
                    len,
                    n_q,
                    n_kv,
                    head_dim,
                    opts,
                    heads.clone(),
                    chunk,
                )?;
            }
            Ok(())
        })?;
        layer_profile::add(&layer_profile::ATTN_KERNEL_NS, t_kernel);
        PREFILL_ATTN_ITEMS_RUNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(outs)
    }

    /// Second half of attention for ONE rotated query: attends over every entry currently in the layer's KV cache.
    fn attn_attend(
        &self,
        layer: &LayerDescriptor,
        layer_pos: usize,
        q: &[f32],
        state: &mut InferenceState,
    ) -> Result<Vec<f32>> {
        let _clock = crate::step_clock::absorbing(crate::step_clock::Part::Attention); // BSL-8
        let variant = &self.file.manifest().architecture.variant;
        let (n_q, n_kv, head_dim) = self.attn_geometry(layer);
        let q_dim = n_q * head_dim;
        let sliding = variant.is_sliding_layer(layer.index);
        // NRT-3 Gemma 4: a KV-shared layer reads its source layer's cache (checked at load to exist, come earlier
        // and be of the same kind); every other layer reads its own.
        let cache_pos = variant
            .kv_source_layer(layer.index)
            .filter(|&src| src <= layer_pos)
            .ok_or_else(|| {
                RuntimeError::Format(format!("no KV source for layer {}", layer.index))
            })?;
        let kv_cache = state
            .kv_caches
            .get_mut(cache_pos)
            .and_then(|c| c.as_mut())
            .ok_or_else(|| {
                RuntimeError::Format(format!(
                    "missing KV cache for attention layer {}",
                    layer.index
                ))
            })?;
        let mut attn_out = vec![0.0f32; q_dim];
        let opts = AttentionOptions {
            window: if sliding {
                variant.sliding_window
            } else {
                None
            },
            scale: variant.attn_scale,
            softcap: variant.attn_softcap,
            sinks: match layer.tensors.get("attn_sinks") {
                Some(name) => Some(self.get_norm(name)?),
                None => None,
            },
        };
        // AR-21b: compressed pages are read in place (bit-identical to rebuilding them, without the rebuild).
        // AR-07: the kernels see only the live pages; fails closed if this step needs a freed token.
        let live_len = kv_cache.view_len(kv_cache.seq_len, opts.window)?;
        if kv_cache.store() != crate::kv_store::KvStore::F32 {
            let geo = crate::kv_attention::KvGeometry {
                seq_len: live_len,
                n_q,
                n_kv,
                head_dim,
                stride: kv_cache.kv_stride,
                group: kv_cache.group,
            };
            let centre = kv_cache.centre.as_deref().map(|c| c.as_slice());
            // LAT-1 split for compressed pages too: long spans are cut by query head over the matvec pool. Each
            // head runs the same arithmetic as the one-call kernel, so the output is bit-identical.
            let span = opts.window.map_or(geo.seq_len, |w| geo.seq_len.min(w));
            let threads = crate::matvec_threads().min(n_q);
            if threads > 1
                && parallel_attention_enabled()
                && span * q_dim >= attn_parallel_min_work()
            {
                let per = n_q.div_ceil(threads);
                let mut items = Vec::with_capacity(threads);
                let mut rest: &mut [f32] = &mut attn_out;
                let mut h0 = 0;
                while h0 < n_q {
                    let h1 = (h0 + per).min(n_q);
                    // SECURITY: disjoint output slices per head range, so workers never alias (CWE-362).
                    let (chunk, tail) = rest.split_at_mut((h1 - h0) * head_dim);
                    rest = tail;
                    items.push((h0..h1, chunk));
                    h0 = h1;
                }
                let (kp, vp) = (&kv_cache.k_pages, &kv_cache.v_pages);
                crate::matvec_pool::run_shards(items, |(heads, chunk)| {
                    crate::kv_attention::attend_compressed_heads(
                        q, kp, vp, centre, geo, opts, heads, chunk,
                    )
                })?;
            } else {
                crate::kv_attention::attend_compressed(
                    q,
                    &kv_cache.k_pages,
                    &kv_cache.v_pages,
                    centre,
                    geo,
                    opts,
                    &mut attn_out,
                )?;
            }
            return Ok(attn_out);
        }
        // SWP-R6 / RCR-9: a decode step on a long context may read only the best pages, and a draft pass only some
        // heads. A chain of 2+ tokens (prompt, verification) always gets full attention.
        let draft = state.width_draft;
        let percent = match draft {
            Some(d) => d.page_percent,
            None if state.in_chain => 0,
            None => self.kv_page_select(),
        };
        if draft.is_some() || percent > 0 {
            if let Some(out) = attend_selected(
                q,
                kv_cache,
                live_len,
                (n_q, n_kv, head_dim),
                opts,
                draft,
                percent,
            )? {
                return Ok(out);
            }
        }
        // SECURITY: page gather is bounds-checked inside the kernel (CWE-125); same arithmetic as contiguous.
        let (kc, vc) = kv_cache.page_views();
        let kp: Vec<&[f32]> = kc.iter().map(|c| c.as_ref()).collect();
        let vp: Vec<&[f32]> = vc.iter().map(|c| c.as_ref()).collect();
        // LAT-1 (latency plan): long attention spans are split by query head over the matvec pool. Each head runs
        // the same arithmetic as the one-thread kernel, so the output is bit-identical; short spans stay on this
        // thread because waking workers would cost more than the work.
        let t_kernel = layer_profile::start();
        let seq_len = live_len;
        let span = opts.window.map_or(seq_len, |w| seq_len.min(w));
        let threads = crate::matvec_threads().min(n_q);
        if threads > 1 && parallel_attention_enabled() && span * q_dim >= attn_parallel_min_work() {
            let per = n_q.div_ceil(threads);
            let mut items = Vec::with_capacity(threads);
            let mut rest: &mut [f32] = &mut attn_out;
            let mut h0 = 0;
            while h0 < n_q {
                let h1 = (h0 + per).min(n_q);
                // SECURITY: disjoint output slices per head range, so workers never alias (CWE-362).
                let (chunk, tail) = rest.split_at_mut((h1 - h0) * head_dim);
                rest = tail;
                items.push((h0..h1, chunk));
                h0 = h1;
            }
            let (kp, vp) = (&kp, &vp);
            crate::matvec_pool::run_shards(items, |(heads, chunk)| {
                gqa_attention_step_paged_heads(
                    q,
                    kp,
                    vp,
                    KV_PAGE_TOKENS,
                    seq_len,
                    n_q,
                    n_kv,
                    head_dim,
                    opts,
                    heads,
                    chunk,
                )
                .map_err(RuntimeError::from)
            })?;
        } else {
            gqa_attention_step_paged_ext(
                q,
                &kp,
                &vp,
                KV_PAGE_TOKENS,
                seq_len,
                n_q,
                n_kv,
                head_dim,
                opts,
                &mut attn_out,
            )?;
        }
        layer_profile::add(&layer_profile::ATTN_KERNEL_NS, t_kernel);

        Ok(attn_out)
    }

    /// Executes the GQA self-attention block with RoPE and KV-cache update + residual.
    #[allow(clippy::too_many_arguments)]
    fn run_attention_block(
        &self,
        layer: &LayerDescriptor,
        layer_pos: usize,
        pos: usize,
        hidden: &mut [f32],
        norm_buf: &mut [f32],
        proj_buf: &mut [f32],
        state: &mut InferenceState,
    ) -> Result<()> {
        let arch = &self.file.manifest().architecture;
        if arch.variant.mla.is_some() {
            return self
                .run_mla_attention_block(layer, layer_pos, pos, hidden, norm_buf, proj_buf, state);
        }
        let (n_q, n_kv, head_dim) = self.attn_geometry(layer);
        let q_dim = n_q * head_dim;
        let kv_dim = n_kv * head_dim;

        let attn_norm_name = require_role(layer, "attn_norm")?;
        let attn_norm = self.get_norm(attn_norm_name)?;
        rmsnorm(hidden, attn_norm, arch.rms_norm_eps, norm_buf)?;

        let mut q = vec![0.0f32; q_dim];
        let mut k = vec![0.0f32; kv_dim];
        let mut v = vec![0.0f32; kv_dim];

        // Qwen3.5 gated attention: `q_proj` yields `[q_h | gate_h]` per head; the gate scales the output below.
        let gate = if arch.variant.attn_output_gate {
            let mut qg = vec![0.0f32; 2 * q_dim];
            self.linear(require_role(layer, "q_proj")?, norm_buf, &mut qg, state)?;
            let mut g = vec![0.0f32; q_dim];
            for h in 0..n_q {
                let src = &qg[2 * h * head_dim..2 * (h + 1) * head_dim];
                q[h * head_dim..(h + 1) * head_dim].copy_from_slice(&src[..head_dim]);
                g[h * head_dim..(h + 1) * head_dim].copy_from_slice(&src[head_dim..]);
            }
            Some(g)
        } else if let Some(v_name) = layer.tensors.get("v_proj") {
            // LAT-8: q, k and v share the normalised input: one pool dispatch for all three.
            let names = [
                require_role(layer, "q_proj")?,
                require_role(layer, "k_proj")?,
                v_name.as_str(),
            ];
            self.linear_group(
                &names,
                norm_buf,
                &mut [&mut q[..], &mut k[..], &mut v[..]],
                state,
            )?;
            None
        } else {
            self.linear(require_role(layer, "q_proj")?, norm_buf, &mut q, state)?;
            None
        };
        // NRT-3 Gemma 4: a KV-shared layer projects only its query (it has no K/V tensors, so the grouped q/k/v
        // dispatch above did not run); it attends over its source layer's cache.
        if arch.variant.kv_source_layer(layer.index) != Some(layer.index) {
            k.clear();
            v.clear();
        } else {
            let grouped_kv = gate.is_none() && layer.tensors.contains_key("v_proj");
            if !grouped_kv {
                self.linear(require_role(layer, "k_proj")?, norm_buf, &mut k, state)?;
            }
            match layer.tensors.get("v_proj") {
                Some(_) if grouped_kv => {}
                Some(name) => self.linear(name, norm_buf, &mut v, state)?,
                // Gemma 4 global layers have no V projection: V is the raw K projection (before the K norm and RoPE).
                None if arch.family == "gemma4" => v.copy_from_slice(&k),
                None => {
                    return Err(RuntimeError::Format(format!(
                        "layer {} missing required tensor role 'v_proj'",
                        layer.index
                    )))
                }
            }
        }

        let mut attn_out = self.attn_post_qkv(layer, layer_pos, pos, q, k, v, state)?;
        if let Some(g) = gate {
            // SECURITY: lengths checked before the elementwise gate (CWE-125).
            if g.len() != attn_out.len() {
                return Err(RuntimeError::Format(
                    "attention output gate does not match the heads".into(),
                ));
            }
            for (o, &x) in attn_out.iter_mut().zip(&g) {
                *o *= 1.0 / (1.0 + (-x).exp());
            }
        }

        self.linear(require_role(layer, "o_proj")?, &attn_out, proj_buf, state)?;
        self.add_bias(layer, "o_bias", proj_buf)?;
        self.apply_post_norm(layer, "post_attn_norm", proj_buf, norm_buf)?;
        let rs = arch.variant.residual_scale.unwrap_or(1.0);
        for (h, &p) in hidden.iter_mut().zip(proj_buf.iter()) {
            *h += rs * p;
        }
        Ok(())
    }

    /// The dequantised `kv_b_proj` matrix of an MLA layer with the active adapter's correction merged in, from the
    /// bounded cache when it fits (NRT-3).
    fn mla_kv_b(
        &self,
        name: &str,
        session: Option<&std::sync::Arc<crate::lora_overlay::LoraOverlay>>,
    ) -> Result<std::sync::Arc<Vec<f32>>> {
        // RCR-5: a session adapter that touches this matrix gets its own merged copy, cached per adapter digest
        // (part 3) so a session does not re-read and re-merge it every token. A session adapter that does not touch
        // it gets the base matrix.
        if let Some(ov) = session {
            let key = ov.update_id.clone().map(|id| (id, name.to_string()));
            if let Some(k) = &key {
                if let Some(w) = self
                    .mla_kv_b_session
                    .lock()
                    .ok()
                    .and_then(|c| c.1.get(k).cloned())
                {
                    return Ok(w);
                }
            }
            let mut w = self.file.read_tensor_f32(name)?;
            if let Some(d) = ov.delta_matrix(name)? {
                // SECURITY: length checked before the add (CWE-787).
                if d.len() != w.len() {
                    return Err(RuntimeError::Format(format!(
                        "adapter shape does not match '{name}'"
                    )));
                }
                w.iter_mut().zip(&d).for_each(|(a, b)| *a += b);
            }
            let w = std::sync::Arc::new(w);
            if let (Some(k), Ok(mut c)) = (key, self.mla_kv_b_session.lock()) {
                // SECURITY: bounded cache (CWE-400); over budget the merge is simply not kept.
                let bytes = w.len() * std::mem::size_of::<f32>();
                if c.0 + bytes <= MLA_KV_B_CACHE_BYTES && !c.1.contains_key(&k) {
                    c.0 += bytes;
                    c.1.insert(k, w.clone());
                }
            }
            return Ok(w);
        }
        if let Some(w) = self
            .mla_kv_b
            .lock()
            .ok()
            .and_then(|c| c.1.get(name).cloned())
        {
            return Ok(w);
        }
        let mut w = self.file.read_tensor_f32(name)?;
        let delta = {
            let guard = self.adapter.read().unwrap_or_else(|e| e.into_inner());
            match guard.as_ref() {
                Some(ov) => ov.delta_matrix(name)?,
                None => None,
            }
        };
        if let Some(d) = delta {
            // SECURITY: the overlay was shape-checked against this base; the length is checked again here (CWE-787).
            if d.len() != w.len() {
                return Err(RuntimeError::Format(format!(
                    "adapter shape does not match '{name}'"
                )));
            }
            w.iter_mut().zip(&d).for_each(|(a, b)| *a += b);
        }
        let w = std::sync::Arc::new(w);
        if let Ok(mut c) = self.mla_kv_b.lock() {
            let bytes = w.len() * std::mem::size_of::<f32>();
            if c.0 + bytes <= MLA_KV_B_CACHE_BYTES {
                c.0 += bytes;
                c.1.insert(name.to_string(), w.clone());
            }
        }
        Ok(w)
    }

    /// Drops the cached MLA merges of the session adapter with update digest `id` (RCR-5 part 3), returning their
    /// bytes to the cache budget. Called when the adapter leaves the library.
    pub(crate) fn forget_session_adapter(&self, id: &str) {
        if let Ok(mut c) = self.mla_kv_b_session.lock() {
            let gone: usize =
                c.1.iter()
                    .filter(|((d, _), _)| d == id)
                    .map(|(_, w)| w.len() * std::mem::size_of::<f32>())
                    .sum();
            c.1.retain(|(d, _), _| d != id);
            c.0 = c.0.saturating_sub(gone);
        }
    }

    /// BML-14: bytes held by decoded copies of `kv_b_proj` ([`Self::mla_kv_b`]). Zero for models whose packed weights
    /// are read in place (diagnostics and tests).
    pub fn latent_weight_copy_bytes(&self) -> usize {
        self.mla_kv_b.lock().map(|c| c.0).unwrap_or(0)
    }

    /// Bytes held by the per-adapter MLA merge cache (RCR-5 part 3; diagnostics and tests).
    pub fn session_adapter_cache_bytes(&self) -> usize {
        self.mla_kv_b_session.lock().map(|c| c.0).unwrap_or(0)
    }

    /// Multi-head latent attention for ONE token (NRT-3; DeepSeek-V2 paper section 2.1, llama.cpp
    /// `build_deepseek2`), computed in the absorbed form: the cache holds only the normalised latent `c_kv` and the
    /// rotated shared key `k_pe` per token, each head's query is mapped into latent space through its key half of
    /// `kv_b_proj`, and the weighted latent is mapped out through its value half. The result equals expanding every
    /// cached latent into full keys and values (`tests/mla_native.rs` checks this) at a fraction of the memory.
    ///
    /// The work is split into the input projections ([`Self::mla_project`] in the batched path), [`Self::mla_attend_token`] (RoPE, cache
    /// append, attention) and the output projection, so the batched prefill (NRT-4) runs the identical arithmetic
    /// with each weight matrix read once for the whole batch.
    #[allow(clippy::too_many_arguments)]
    fn run_mla_attention_block(
        &self,
        layer: &LayerDescriptor,
        layer_pos: usize,
        pos: usize,
        hidden: &mut [f32],
        norm_buf: &mut [f32],
        proj_buf: &mut [f32],
        state: &mut InferenceState,
    ) -> Result<()> {
        let arch = &self.file.manifest().architecture;
        rmsnorm(
            hidden,
            self.get_norm(require_role(layer, "attn_norm")?)?,
            arch.rms_norm_eps,
            norm_buf,
        )?;
        let mla = arch
            .variant
            .mla
            .as_ref()
            .ok_or_else(|| RuntimeError::Format("MLA block without MLA settings".into()))?;
        // Queries: plain `q_proj` (V2-Lite) or the low-rank pair with its norm (V2, V3). The single-token path keeps
        // `linear` (GPU offload when configured); the batched path uses `mla_project`, the same per-row kernels.
        let mut q = vec![0.0f32; arch.num_attention_heads * (mla.qk_nope_dim + mla.qk_rope_dim)];
        if let Some(qa) = layer.tensors.get("q_a_proj") {
            let mut ca = vec![0.0f32; self.tensor_out_rows(qa)?];
            self.linear(qa, norm_buf, &mut ca, state)?;
            let mut cq = vec![0.0f32; ca.len()];
            rmsnorm(
                &ca,
                self.get_norm(require_role(layer, "q_a_norm")?)?,
                arch.rms_norm_eps,
                &mut cq,
            )?;
            self.linear(require_role(layer, "q_b_proj")?, &cq, &mut q, state)?;
        } else {
            self.linear(require_role(layer, "q_proj")?, norm_buf, &mut q, state)?;
        }
        let mut kva = vec![0.0f32; mla.kv_lora_rank + mla.qk_rope_dim];
        self.linear(
            require_role(layer, "kv_a_proj_with_mqa")?,
            norm_buf,
            &mut kva,
            state,
        )?;
        let attn_out = self
            .mla_attend_tokens(
                layer,
                layer_pos,
                &[(pos, 0)],
                vec![(q, kva)],
                &mut [&mut *state],
            )?
            .swap_remove(0);
        self.linear(require_role(layer, "o_proj")?, &attn_out, proj_buf, state)?;
        let rs = arch.variant.residual_scale.unwrap_or(1.0);
        for (h, &p) in hidden.iter_mut().zip(proj_buf.iter()) {
            *h += rs * p;
        }
        Ok(())
    }

    /// MLA input projections for a batch of normalised inputs: the query (`q_proj`, or `q_a_proj` -> `q_a_norm` ->
    /// `q_b_proj`) and `kv_a_proj_with_mqa` (latent plus shared rotary key), each weight matrix read once for all
    /// inputs. `which[i]` is the index in `states` of input `i` (its adapter and matvec counter). One input gives
    /// bit-identical results to the single-token kernels (`matvec_tensor_batch` runs the same per-row kernel).
    ///
    /// # Security
    /// `which` must index `states` and match `xs` (checked, `CWE-125`); the adapter list is built per input
    /// (`CWE-129`, RCR-5).
    fn mla_project(
        &self,
        layer: &LayerDescriptor,
        xs: &[&[f32]],
        states: &mut [&mut InferenceState],
        which: &[usize],
    ) -> Result<Vec<(Vec<f32>, Vec<f32>)>> {
        // SECURITY: one state index per input, inside `states` (CWE-125).
        if which.len() != xs.len() || which.iter().any(|&w| w >= states.len()) {
            return Err(RuntimeError::InvalidInput(
                "MLA batch does not match its states".into(),
            ));
        }
        let eps = self.file.manifest().architecture.rms_norm_eps;
        let ads: Vec<_> = which.iter().map(|&w| states[w].adapter.clone()).collect();
        let count = |states: &mut [&mut InferenceState], k: u64| {
            for &w in which {
                states[w].cpu_matvecs = states[w].cpu_matvecs.saturating_add(k);
            }
        };
        let qs = if let Some(qa) = layer.tensors.get("q_a_proj") {
            let ca = self.linear_batch(qa, xs, &ads)?;
            let qn = self.get_norm(require_role(layer, "q_a_norm")?)?;
            let mut cq: Vec<Vec<f32>> = Vec::with_capacity(ca.len());
            for c in &ca {
                let mut o = vec![0.0f32; c.len()];
                rmsnorm(c, qn, eps, &mut o)?;
                cq.push(o);
            }
            let crefs: Vec<&[f32]> = cq.iter().map(|v| v.as_slice()).collect();
            count(states, 2);
            self.linear_batch(require_role(layer, "q_b_proj")?, &crefs, &ads)?
        } else {
            count(states, 1);
            self.linear_batch(require_role(layer, "q_proj")?, xs, &ads)?
        };
        let kvas = self.linear_batch(require_role(layer, "kv_a_proj_with_mqa")?, xs, &ads)?;
        count(states, 1);
        Ok(qs.into_iter().zip(kvas).collect())
    }

    /// The rest of MLA attention for one or more tokens after their projections. `items` holds each token's position
    /// and the index of its sequence in `states`, `proj` its query and its latent with the rotary key
    /// ([`Self::mla_project`]). Tokens of one sequence must come in position order. Returns the per-head values
    /// (`heads * v_head_dim`) of every token before `o_proj`.
    ///
    /// BML-14: all tokens are appended to their caches first, then one step of `latent_attention.rs` serves all of
    /// them. Each token still sees only the rows up to its own, so the results are those of one token at a time.
    ///
    /// # Security
    /// Projection lengths, state indexes and the `kv_b_proj` shape are checked before any slicing (`CWE-125`).
    fn mla_attend_tokens(
        &self,
        layer: &LayerDescriptor,
        layer_pos: usize,
        items: &[(usize, usize)],
        proj: Vec<(Vec<f32>, Vec<f32>)>,
        states: &mut [&mut InferenceState],
    ) -> Result<Vec<Vec<f32>>> {
        // SECURITY: one projection per token and a sequence for each (CWE-125).
        if proj.len() != items.len() || items.iter().any(|&(_, s)| s >= states.len()) {
            return Err(RuntimeError::InvalidInput(
                "MLA batch does not match its states".into(),
            ));
        }
        if !crate::latent_attention::enabled() {
            // The way back: append and attend token by token, head by head.
            return items
                .iter()
                .zip(proj)
                .map(|(&(pos, s), (q, kva))| {
                    let q_pe = self.mla_append_token(layer, layer_pos, pos, &q, &kva, states[s])?;
                    self.mla_attend_token(layer, layer_pos, &q, &q_pe, states[s])
                })
                .collect();
        }
        let missing_cache = || {
            RuntimeError::Format(format!(
                "missing KV cache for attention layer {}",
                layer.index
            ))
        };
        // What each token brings to the attention: its query, the rotated part of it and how many rows it sees.
        let mut ready = Vec::with_capacity(items.len());
        for (&(pos, s), (q, kva)) in items.iter().zip(proj) {
            let q_pe = self.mla_append_token(layer, layer_pos, pos, &q, &kva, states[s])?;
            let seen = states[s].kv_caches[layer_pos]
                .as_ref()
                .map(|c| c.seq_len)
                .ok_or_else(missing_cache)?;
            ready.push((q, q_pe, seen));
        }
        let arch = &self.file.manifest().architecture;
        let mla = arch
            .variant
            .mla
            .as_ref()
            .ok_or_else(|| RuntimeError::Format("MLA block without MLA settings".into()))?;
        let geo = MlaHeadGeometry {
            dn: mla.qk_nope_dim,
            dr: mla.qk_rope_dim,
            dv: mla.v_head_dim,
            r: mla.kv_lora_rank,
        };
        let scale = arch
            .variant
            .attn_scale
            .unwrap_or(1.0 / ((geo.dn + geo.dr) as f32).sqrt());
        let mut out = vec![Vec::new(); items.len()];
        // RCR-5: sequences may carry different adapters, and an adapter may change the weights. One step per adapter.
        let adapter = |i: usize| states[items[i].1].adapter.as_ref();
        let mut open: Vec<usize> = (0..items.len()).collect();
        while let Some(&first) = open.first() {
            let address = adapter(first).map(std::sync::Arc::as_ptr);
            let (group, rest): (Vec<usize>, Vec<usize>) = open
                .into_iter()
                .partition(|&i| adapter(i).map(std::sync::Arc::as_ptr) == address);
            open = rest;
            let step = crate::latent_attention::LatentLayer {
                geo,
                heads: arch.num_attention_heads,
                scale,
                weights: self.mla_weights(require_role(layer, "kv_b_proj")?, adapter(first))?,
            };
            let tokens = group
                .iter()
                .map(|&i| {
                    let (q, q_pe, seen) = &ready[i];
                    Ok(crate::latent_attention::LatentToken {
                        q,
                        q_pe,
                        cache: states[items[i].1].kv_caches[layer_pos]
                            .as_ref()
                            .ok_or_else(missing_cache)?,
                        seen: *seen,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            for (i, values) in group
                .iter()
                .zip(crate::latent_attention::attend(&step, &tokens)?)
            {
                out[*i] = values;
            }
        }
        Ok(out)
    }

    /// BML-14: the `kv_b_proj` weights `name` for `latent_attention.rs`: the packed rows of the file when no adapter
    /// changes them and this processor decodes their format quickly, else the decoded copy of [`Self::mla_kv_b`].
    fn mla_weights(
        &self,
        name: &str,
        session: Option<&std::sync::Arc<crate::lora_overlay::LoraOverlay>>,
    ) -> Result<crate::latent_attention::LatentWeights<'_>> {
        use crate::latent_attention::LatentWeights;
        // As in `mla_kv_b`: a sequence with its own adapter uses that one, every other the engine's.
        let changed = match session {
            Some(own) => own.covers(name),
            None => self
                .adapter
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .is_some_and(|all| all.covers(name)),
        };
        let entry = self
            .file
            .tensor_entry(name)
            .ok_or_else(|| RuntimeError::Format(format!("missing required tensor '{name}'")))?;
        if let (false, Some(ty), [_, width]) = (changed, entry.dtype.ggml_type(), &entry.shape[..])
        {
            // A row that is not a whole number of blocks cannot be decoded on its own.
            if let (true, Ok(row_bytes)) =
                (nexus_ollama::quant::decodes_fast(ty), ty.byte_size(*width))
            {
                return Ok(LatentWeights::Packed {
                    ty,
                    row_bytes,
                    data: self.file.tensor_bytes(entry)?,
                });
            }
        }
        Ok(LatentWeights::Floats(self.mla_kv_b(name, session)?))
    }

    /// The part of MLA attention that belongs to one token: normalise its latent, RoPE on the rotary parts, append
    /// both to the cache. Returns the rotated query parts (`heads * qk_rope_dim`).
    ///
    /// # Security
    /// Projection lengths are checked before any slicing (`CWE-125`).
    fn mla_append_token(
        &self,
        layer: &LayerDescriptor,
        layer_pos: usize,
        pos: usize,
        q: &[f32],
        kva: &[f32],
        state: &mut InferenceState,
    ) -> Result<Vec<f32>> {
        let arch = &self.file.manifest().architecture;
        let variant = &arch.variant;
        let mla = variant
            .mla
            .as_ref()
            .ok_or_else(|| RuntimeError::Format("MLA block without MLA settings".into()))?;
        let n_h = arch.num_attention_heads;
        let (dn, dr, r) = (mla.qk_nope_dim, mla.qk_rope_dim, mla.kv_lora_rank);
        let hd = dn + dr;
        let eps = arch.rms_norm_eps;
        // SECURITY: projection widths must match the MLA geometry before any slicing (CWE-125).
        if q.len() != n_h * hd || kva.len() != r + dr {
            return Err(RuntimeError::Format(format!(
                "MLA projections of layer {} do not match the MLA geometry",
                layer.index
            )));
        }

        // Compressed latent and shared rotary key.
        let mut entry = vec![0.0f32; r + dr];
        rmsnorm(
            &kva[..r],
            self.get_norm(require_role(layer, "kv_a_norm")?)?,
            eps,
            &mut entry[..r],
        )?;
        entry[r..].copy_from_slice(&kva[r..]);

        // RoPE on the rotary parts only (YaRN magnitude cancelled by `rope_attn_factor`, see the converter).
        let spec = RopeSpec {
            head_dim: dr,
            rope_dim: dr,
            theta: arch.rope_theta,
            freq_scale: 1.0,
            factors: None,
            interleaved: arch.rope_interleaved,
            mscale: variant.rope_attn_factor.unwrap_or(1.0),
            yarn: variant.rope_yarn_factor.map(|factor| {
                let (bf, bs) = variant.rope_yarn_beta.unwrap_or((32.0, 1.0));
                (factor, variant.rope_original_ctx.unwrap_or(4096), bf, bs)
            }),
        };
        let mut q_pe = vec![0.0f32; n_h * dr];
        for h in 0..n_h {
            q_pe[h * dr..(h + 1) * dr].copy_from_slice(&q[h * hd + dn..(h + 1) * hd]);
        }
        rope_apply(&mut q_pe, n_h, pos, &spec)?;
        rope_apply(&mut entry[r..], 1, pos, &spec)?;

        state.kv_caches[layer_pos]
            .as_mut()
            .ok_or_else(|| {
                RuntimeError::Format(format!(
                    "missing KV cache for attention layer {}",
                    layer.index
                ))
            })?
            .append_latent(&entry)?;
        Ok(q_pe)
    }

    /// `NEXUS_MLA_BLOCK=0`: MLA attention for ONE token that [`Self::mla_append_token`] has just appended, head by head
    /// (absorbed form). Returns the per-head values (`heads * v_head_dim`) before `o_proj`.
    ///
    /// # Security
    /// The `kv_b_proj` shape is checked before any slicing (`CWE-125`).
    fn mla_attend_token(
        &self,
        layer: &LayerDescriptor,
        layer_pos: usize,
        q: &[f32],
        q_pe: &[f32],
        state: &mut InferenceState,
    ) -> Result<Vec<f32>> {
        let arch = &self.file.manifest().architecture;
        let variant = &arch.variant;
        let mla = variant
            .mla
            .as_ref()
            .ok_or_else(|| RuntimeError::Format("MLA block without MLA settings".into()))?;
        let n_h = arch.num_attention_heads;
        let (dn, dr, dv, r) = (
            mla.qk_nope_dim,
            mla.qk_rope_dim,
            mla.v_head_dim,
            mla.kv_lora_rank,
        );
        let hd = dn + dr;

        let w = self.mla_kv_b(require_role(layer, "kv_b_proj")?, state.adapter.as_ref())?;
        // SECURITY: the matrix must be exactly [heads * (nope + v), rank] before any row is sliced (CWE-125).
        if w.len() != n_h * (dn + dv) * r {
            return Err(RuntimeError::Format(format!(
                "kv_b_proj of layer {} does not match the MLA geometry",
                layer.index
            )));
        }
        let scale = variant.attn_scale.unwrap_or(1.0 / (hd as f32).sqrt());
        let kv_cache = state.kv_caches[layer_pos].as_mut().ok_or_else(|| {
            RuntimeError::Format(format!(
                "missing KV cache for attention layer {}",
                layer.index
            ))
        })?;
        // f32 pages (the default) are borrowed without copying; `None` means compressed pages, which are decoded one
        // page at a time instead (BML-6).
        let pages: Option<Vec<&[f32]>> = kv_cache.k_pages.iter().map(|p| p.as_f32()).collect();
        let centre = kv_cache.centre.as_deref().map(|c| c.as_slice());
        let seq = kv_cache.seq_len;
        let geo = MlaHeadGeometry { dn, dr, dv, r };
        let mut attn_out = vec![0.0f32; n_h * dv];
        let work = n_h * seq * (r + dr);
        let threads = if work >= crate::matvec_parallel_min_elems() {
            crate::matvec_threads().clamp(1, n_h)
        } else {
            1
        };
        let per = n_h.div_ceil(threads);
        // The heads `chunk_idx * per ..` whose outputs `out_chunk` holds.
        let head_range = |chunk_idx: usize, out_chunk: &mut [f32]| -> Result<()> {
            let first = chunk_idx * per;
            let heads: Vec<MlaHead<'_>> = (first..first + out_chunk.len() / dv)
                .map(|h| MlaHead {
                    q_nope: &q[h * hd..h * hd + dn],
                    q_pe: &q_pe[h * dr..(h + 1) * dr],
                    w_h: &w[h * (dn + dv) * r..(h + 1) * (dn + dv) * r],
                })
                .collect();
            match &pages {
                Some(pages) => {
                    for (hq, out_h) in heads.iter().zip(out_chunk.chunks_mut(dv)) {
                        mla_attend_head(
                            hq.q_nope, hq.q_pe, hq.w_h, pages, seq, &geo, scale, out_h,
                        )?;
                    }
                    Ok(())
                }
                None => mla_attend_heads_compressed(
                    &heads,
                    &kv_cache.k_pages,
                    kv_cache.group,
                    centre,
                    seq,
                    &geo,
                    scale,
                    out_chunk,
                ),
            }
        };
        if threads > 1 && mla_pool_enabled() {
            // LAT-9: head ranges on the persistent matvec pool instead of new OS threads for every layer of every
            // token (a thread spawn costs tens of microseconds; DeepSeek has 27-61 MLA layers). Each head runs the
            // same arithmetic as before, so the output is bit-identical.
            // SECURITY: disjoint output chunks per head range, so workers never alias (CWE-362).
            let items: Vec<(usize, &mut [f32])> =
                attn_out.chunks_mut(per * dv).enumerate().collect();
            crate::matvec_pool::run_shards(items, |(chunk_idx, out_chunk)| {
                head_range(chunk_idx, out_chunk)
            })?;
            return Ok(attn_out);
        }
        std::thread::scope(|sc| -> Result<()> {
            let mut handles = Vec::new();
            for (chunk_idx, out_chunk) in attn_out.chunks_mut(per * dv).enumerate() {
                let head_range = &head_range;
                let mut run = move || head_range(chunk_idx, out_chunk);
                if threads == 1 {
                    run()?;
                } else {
                    handles.push(sc.spawn(run));
                }
            }
            for hd in handles {
                hd.join()
                    .map_err(|_| RuntimeError::Format("MLA attention worker panicked".into()))??;
            }
            Ok(())
        })?;
        Ok(attn_out)
    }

    /// NRT-4: whether to page weights in ahead of use ([`Self::prefetch_tensors`]). Off unless
    /// `NEXUS_EXPERT_PREFETCH=1|on|true`.
    ///
    /// It was on by default for models larger than half the RAM, but the A/B on the owner's PC (DeepSeek 671B from
    /// disk, 2026-12-01) showed it is a net loss: batched prefill took 472 s to the first token with prefetch against
    /// 346 s without, and token-by-token with prefetch produced no token in 1500 s. The extra readers compete with the
    /// demand page faults instead of hiding them. It stays available as an opt-in for other disks.
    fn prefetch_on(&self) -> bool {
        // LAT-A9: read once per process; this is asked for every layer of every token.
        static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ON.get_or_init(|| {
            matches!(
                std::env::var("NEXUS_EXPERT_PREFETCH").as_deref(),
                Ok("1") | Ok("on") | Ok("true")
            )
        })
    }

    /// NRT-4: pages the named weight tensors in with many reads in flight at once, before they are used.
    ///
    /// The 671B profile (owner's PC, 2026-12-01) showed prefill bound by page faults at about 1 GB/s on an NVMe that
    /// reads several times faster, with 6-8 % CPU: each matvec faults its pages in a few at a time. This touches one
    /// byte per 4 KiB page of every listed tensor from up to [`PREFETCH_THREADS`] threads, so the disk sees a deep
    /// queue, and the following matvecs find the pages resident. The result of the computation is unchanged (only
    /// reads; nothing is written).
    ///
    /// # Security
    /// Read-only access to slices the file already validated (`tensor_bytes` bounds-checks each entry, `CWE-125`);
    /// thread count bounded (`CWE-400`); unknown names are skipped (a later matvec reports them).
    fn prefetch_tensors<S: AsRef<str>>(&self, names: &[S]) {
        let mut pieces: Vec<&[u8]> = Vec::new();
        for n in names {
            if let Some(e) = self.file.tensor_entry(n.as_ref()) {
                if let Ok(b) = self.file.tensor_bytes(e) {
                    pieces.extend(b.chunks(PREFETCH_PIECE_BYTES));
                }
            }
        }
        if pieces.is_empty() {
            return;
        }
        let threads = PREFETCH_THREADS.min(pieces.len());
        let next = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|sc| {
            for _ in 0..threads {
                sc.spawn(|| {
                    let mut acc = 0u8;
                    loop {
                        let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some(p) = pieces.get(i) else { break };
                        let mut k = 0;
                        while k < p.len() {
                            acc ^= p[k];
                            k += 4096;
                        }
                    }
                    std::hint::black_box(acc);
                });
            }
        });
    }

    /// DRV-6: the ordered reader, started on first use when `NEXUS_ORDERED_READER=1|on|true`. BML-13: for a model larger
    /// than half the memory it also starts without the switch on Linux, where it was measured faster (Windows waits for
    /// its measurement), unless the person asked for the many readers of [`Self::prefetch_on`]. `None` = off.
    fn ordered_reader(&self) -> Option<&crate::ordered_reader::OrderedReader> {
        self.ordered_reader
            .get_or_init(|| {
                let automatic =
                    cfg!(target_os = "linux") && self.pass_rule().from_disk && !self.prefetch_on();
                crate::ordered_reader::ReaderConfig::from_env(automatic)
                    .and_then(crate::ordered_reader::OrderedReader::start)
            })
            .as_ref()
    }

    /// DRV-6: turns the ordered reader on with `cfg` for this engine, as `NEXUS_ORDERED_READER` would. Returns
    /// `false` when the reader was already decided (on or off) for this engine; the first decision stands, so a
    /// running reader is never replaced under the compute.
    pub fn enable_ordered_reader(&self, cfg: crate::ordered_reader::ReaderConfig) -> bool {
        self.ordered_reader
            .set(crate::ordered_reader::OrderedReader::start(cfg))
            .is_ok()
    }

    /// DRV-5: keeps RAM copies of hot routed-expert weights (`expert.*` roles) up to `budget` bytes, copying an expert
    /// tensor on its `min_hits`-th read. Returns `false` when a cache was already installed for this model.
    ///
    /// Not combined with NNS-9 elastic precision: elastic experts hand their mapped pages back to the OS and run cold
    /// experts from copies, which is a different answer to the same RAM question; turning both on is refused.
    ///
    /// # Security
    /// The budget is clamped to half the machine's RAM (CWE-400); only file-backed tensors are copied.
    pub fn enable_hot_expert_cache(&self, budget: u64, min_hits: u32) -> Result<bool> {
        if self
            .nns_elastic
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
        {
            return Err(RuntimeError::Format(
                "hot expert cache and elastic precision cannot both be on".into(),
            ));
        }
        let total = nexus_ollama::big_model::mem_sample().total_phys;
        let budget = if total > 0 {
            budget.min(total / 2)
        } else {
            budget
        };
        let names: Vec<&str> = self
            .file
            .manifest()
            .layers
            .iter()
            .flat_map(|l| l.tensors.iter())
            .filter(|(role, _)| role.starts_with("expert."))
            .map(|(_, n)| n.as_str())
            .collect();
        Ok(self.file.enable_hot_cache(&names, budget, min_hits))
    }

    /// DRV-5: `NEXUS_HOT_EXPERT_CACHE=<GiB>` (and `NEXUS_HOT_EXPERT_CACHE_MIN_HITS`) at load. Off when unset; a bad
    /// value or a clash with elastic precision prints one warning and leaves it off (fail safe).
    fn autoload_hot_expert_cache(&self) {
        let gib = std::env::var("NEXUS_HOT_EXPERT_CACHE").ok();
        let hits = std::env::var("NEXUS_HOT_EXPERT_CACHE_MIN_HITS").ok();
        let Some(raw) = gib
            .as_deref()
            .filter(|v| !v.trim().is_empty() && v.trim() != "0" && v.trim() != "off")
        else {
            return;
        };
        match nexus_ollama::hot_cache::parse_env(Some(raw), hits.as_deref()) {
            Some((budget, min_hits)) => {
                if let Err(e) = self.enable_hot_expert_cache(budget, min_hits) {
                    eprintln!("[nexus-runtime] NEXUS_HOT_EXPERT_CACHE ignored: {e}");
                }
            }
            None => eprintln!(
                "[nexus-runtime] NEXUS_HOT_EXPERT_CACHE ignored: expected a whole number of GiB"
            ),
        }
    }

    /// BSL-9 / BSL-10: the tier and trace, built on the first routing step from the environment. `None` when both
    /// are off, or when the tier would clash with DRV-5 copies or NNS-9 elastic precision (one log line).
    fn expert_tier(&self) -> Option<&std::sync::Mutex<ExpertTierRuntime>> {
        self.expert_tier
            .get_or_init(|| self.build_expert_tier())
            .as_ref()
    }

    fn build_expert_tier(&self) -> Option<std::sync::Mutex<ExpertTierRuntime>> {
        let trace = crate::expert_tier::RoutingTrace::from_env();
        let mut cfg = crate::expert_tier::TierConfig::from_env();
        if cfg.is_some() {
            let elastic = self
                .nns_elastic
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_some();
            if elastic || self.file.hot_cache_stats().is_some() {
                // SECURITY / correctness: the three answer the same RAM question differently; never two at once.
                eprintln!("[nexus-runtime] NEXUS_EXPERT_TIER ignored: the hot expert cache or elastic precision is on");
                cfg = None;
            }
        }
        if cfg.is_none() && trace.is_none() {
            return None;
        }
        let policy = cfg.as_ref().map(|c| {
            // Experts and the bytes of one expert (gate + up + down) per layer index, from the manifest.
            let layers = &self.file.manifest().layers;
            let n_layers = layers.iter().map(|l| l.index + 1).max().unwrap_or(0);
            let mut experts = vec![0usize; n_layers];
            let mut bytes = vec![0u64; n_layers];
            for l in layers {
                let n = (0..)
                    .take_while(|e| l.tensors.contains_key(&format!("expert.{e}.gate_proj")))
                    .count();
                if n == 0 {
                    continue;
                }
                let one: u64 = ["gate_proj", "up_proj", "down_proj"]
                    .iter()
                    .filter_map(|p| l.tensors.get(&format!("expert.0.{p}")))
                    .filter_map(|n| self.file.tensor_entry(n))
                    .map(|e| e.byte_len)
                    .sum();
                experts[l.index] = n;
                bytes[l.index] = one;
            }
            let slots =
                crate::expert_tier::TierPolicy::slots_for_budget(c.budget_bytes, &experts, &bytes);
            let mut p =
                crate::expert_tier::TierPolicy::new(&experts, &slots, c.promote_uses, c.half_life);
            // BSL-10: warm start from a profile when one is named (a bad file prints one line; the tier still runs).
            if let Some(path) = std::env::var_os("NEXUS_EXPERT_PROFILE").filter(|v| !v.is_empty()) {
                match crate::expert_tier::read_profile(std::path::Path::new(&path)) {
                    Ok(prof) => {
                        let seeded: usize = prof.iter().map(|(l, ranked)| p.seed(*l, ranked)).sum();
                        eprintln!(
                            "[nexus-runtime] expert tier: {seeded} experts seeded from the profile"
                        );
                    }
                    Err(e) => eprintln!("[nexus-runtime] NEXUS_EXPERT_PROFILE ignored: {e}"),
                }
            }
            let s = p.stats();
            eprintln!(
                "[nexus-runtime] expert tier on: {} places over {} MoE layers ({} MiB budget)",
                s.slots,
                experts.iter().filter(|n| **n > 0).count(),
                c.budget_bytes >> 20
            );
            p
        });
        let release = cfg
            .as_ref()
            .is_some_and(|c| c.release == crate::expert_tier::ReleaseMode::Cold);
        Some(std::sync::Mutex::new(ExpertTierRuntime {
            policy,
            release,
            trace,
        }))
    }

    /// BSL-9: tells the tier (and the trace) which experts `layer` routes to now, then hands back the pages of the
    /// experts the tier says may go: file-backed tensors only, through `tensor_file_bytes` (CWE-119 / CWE-1188).
    /// Dropping clean pages of a read-only file map changes no result: the next read faults them back in.
    fn expert_tier_observe(&self, layer: &LayerDescriptor, experts: &[usize]) {
        let Some(m) = self.expert_tier() else { return };
        let mut rt = m.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(t) = rt.trace.as_mut() {
            t.record(layer.index, experts);
        }
        let release = rt.release;
        let Some(p) = rt.policy.as_mut() else { return };
        let gone = p.observe(layer.index, experts);
        if !release || gone.is_empty() {
            return;
        }
        let mut freed = 0u64;
        for e in gone {
            for part in ["gate_proj", "up_proj", "down_proj"] {
                let Some(name) = layer.tensors.get(&format!("expert.{e}.{part}")) else {
                    continue;
                };
                // SECURITY: only pages of a read-only file map are advised away, never RAM buffers (CWE-119).
                if let Some(entry) = self
                    .file
                    .tensor_entry(name)
                    .filter(|en| self.file.tensor_is_file_backed(en))
                {
                    if let Ok(b) = self.file.tensor_file_bytes(entry) {
                        freed += crate::neuro_elastic::release_pages(b);
                    }
                }
            }
        }
        p.add_released_bytes(freed);
    }

    /// BSL-13: the route tail skip settings, read from the environment once (`None` = off, the default).
    fn route_tail_config(&self) -> Option<crate::route_tail::RouteTailConfig> {
        *self
            .route_tail
            .get_or_init(crate::route_tail::RouteTailConfig::from_env)
    }

    /// BSL-13: sets (or clears) the route tail skip for this engine before its first MoE step; later calls are
    /// ignored (the setting is fixed once read). Returns whether it took effect.
    pub fn set_route_tail(&self, cfg: Option<crate::route_tail::RouteTailConfig>) -> bool {
        self.route_tail.set(cfg).is_ok()
    }

    /// BSL-13: whether expert `e` of `layer` would have to be read from disk (see `route_tail.rs` residency).
    fn route_tail_missing(
        &self,
        layer: &LayerDescriptor,
        e: usize,
        cfg: crate::route_tail::RouteTailConfig,
    ) -> bool {
        use crate::route_tail::Residency;
        match cfg.residency {
            Residency::None => true,
            Residency::Tier => {
                // Fail safe: with the tier off nothing counts as missing (no drops).
                let Some(m) = self.expert_tier() else {
                    return false;
                };
                let rt = m.lock().unwrap_or_else(|p| p.into_inner());
                rt.policy
                    .as_ref()
                    .is_some_and(|p| !p.is_member(layer.index, e))
            }
            Residency::Os => ["gate_proj", "up_proj", "down_proj"].iter().any(|part| {
                let Some(name) = layer.tensors.get(&format!("expert.{e}.{part}")) else {
                    return false;
                };
                // SECURITY: only read-only file-backed tensors are queried; RAM copies are resident (CWE-125).
                match self
                    .file
                    .tensor_entry(name)
                    .filter(|en| self.file.tensor_is_file_backed(en))
                {
                    Some(entry) => self
                        .file
                        .tensor_file_bytes(entry)
                        .is_ok_and(|b| !crate::route_tail::pages_resident(b)),
                    None => false,
                }
            }),
        }
    }

    /// BSL-13: route tail skip counters, or `None` when the skip is off.
    pub fn route_tail_stats(&self) -> Option<crate::route_tail::RouteTailStats> {
        self.route_tail
            .get()
            .copied()
            .flatten()
            .map(|_| self.route_tail_counters.snapshot())
    }

    /// BSL-9: tier counters (`null` members when only the trace is on), or `None` when off.
    pub fn expert_tier_stats(&self) -> Option<crate::expert_tier::TierStats> {
        let m = self.expert_tier.get()?.as_ref()?;
        let rt = m.lock().unwrap_or_else(|e| e.into_inner());
        rt.policy.as_ref().map(|p| p.stats())
    }

    /// BSL-9: writes buffered routing trace lines out (the trace also flushes when the engine drops).
    pub fn flush_expert_trace(&self) {
        if let Some(Some(m)) = self.expert_tier.get() {
            if let Some(t) = m.lock().unwrap_or_else(|e| e.into_inner()).trace.as_mut() {
                t.flush();
            }
        }
    }

    /// DRV-5: counters of the hot expert cache, or `None` when it is off.
    pub fn hot_expert_cache_stats(&self) -> Option<nexus_ollama::hot_cache::HotCacheStats> {
        self.file.hot_cache_stats()
    }

    /// DRV-6: counters of the ordered reader, or `None` when it is off.
    pub fn ordered_reader_stats(&self) -> Option<crate::ordered_reader::ReaderSnapshot> {
        self.ordered_reader
            .get()
            .and_then(|r| r.as_ref())
            .map(|r| r.stats())
    }

    /// DRV-6: `(address, length)` of each named tensor inside this engine's own weight mapping.
    ///
    /// # Security
    /// Only slices returned by `tensor_bytes` (bounds-checked against the mapping, CWE-125) are used; unknown names
    /// are skipped. The addresses stay valid until `Drop` shuts the reader down (CWE-416).
    fn tensor_ranges<S: AsRef<str>>(&self, names: &[S]) -> Vec<(usize, usize)> {
        names
            .iter()
            .filter_map(|n| self.file.tensor_entry(n.as_ref()))
            .filter_map(|e| self.file.tensor_bytes(e).ok())
            .map(|b| (b.as_ptr() as usize, b.len()))
            .collect()
    }

    /// NRT-4: pages in every non-expert weight of `layer` (attention, norms, router, shared expert) when
    /// [`Self::prefetch_on`]. When the ordered reader is on, it reads those of the `next` layer of this pass instead, and
    /// with `whole` (BML-13) also its experts.
    pub(crate) fn prefetch_layer(
        &self,
        layer: &LayerDescriptor,
        next: Option<&LayerDescriptor>,
        whole: bool,
    ) {
        let names = |layer: &'_ LayerDescriptor, whole: bool| -> Vec<String> {
            layer
                .tensors
                .iter()
                .filter(|(role, _)| whole || !role.starts_with("expert."))
                .map(|(_, n)| n.clone())
                .collect()
        };
        if let Some(reader) = self.ordered_reader() {
            // DRV-6: the single ordered reader replaces the many-thread prefetch (they would compete). While this
            // layer runs, it reads the NEXT layer's weights in file order, unless it rests (all weights in memory).
            if let Some(next) = next.filter(|_| reader.wants_job()) {
                reader.submit(self.tensor_ranges(&names(next, whole)));
            }
        } else if self.prefetch_on() {
            self.prefetch_tensors(&names(layer, false));
        }
    }

    /// NRT-4: pages in the gate / up / down weights of the chosen `experts` of `layer` when [`Self::prefetch_on`].
    ///
    /// Every MoE routing path calls this once per routing step with the experts it is about to run, so it is also
    /// where the BSL-9 tier and the routing trace observe the choice (both off by default). With `whole` (BML-13) the
    /// ordered reader already has all experts of this layer on its list ([`Self::prefetch_layer`]).
    fn prefetch_experts(
        &self,
        layer: &LayerDescriptor,
        experts: impl Iterator<Item = usize>,
        whole: bool,
    ) {
        let experts: Vec<usize> = experts.collect();
        self.expert_tier_observe(layer, &experts);
        let experts = experts.into_iter();
        let reader = self.ordered_reader();
        // Nothing to do either while the reader rests because all weights are in memory.
        if reader.is_some_and(|r| whole || !r.wants_job()) {
            return;
        }
        if reader.is_some() || self.prefetch_on() {
            let mut names: Vec<&str> = Vec::new();
            for e in experts {
                for p in ["gate_proj", "up_proj", "down_proj"] {
                    if let Some(n) = layer.tensors.get(&format!("expert.{e}.{p}")) {
                        names.push(n.as_str());
                    }
                }
            }
            match reader {
                // DRV-6: the chosen experts, merged and in file order, read by the one reader while the
                // compute works through them in turn.
                Some(r) => r.submit(self.tensor_ranges(&names)),
                None => self.prefetch_tensors(&names),
            }
        }
    }

    /// Chooses the experts for one token and their weights: the default softmax / top-k / renormalise rule, or the
    /// model's own routing (NRT-3, DeepSeek; llama.cpp `build_moe_ffn`).
    fn route_experts(
        &self,
        layer: &LayerDescriptor,
        logits: &[f32],
        top_k: usize,
    ) -> Result<Vec<(usize, f32)>> {
        let Some(routing) = &self.file.manifest().architecture.variant.moe_routing else {
            return Ok(moe_topk_select(logits, top_k));
        };
        let bias = match layer.tensors.get("expert_select_bias") {
            Some(name) => Some(self.get_norm(name)?),
            None => None,
        };
        route_experts_with(routing, logits, bias, top_k)
    }

    /// SWP-W5: whether the ordered reader (DRV-6) fetches the experts `layer` will probably pick while its attention
    /// still runs. Off unless `NEXUS_EXPERT_GUESS=1|on|true` and the reader is on. Only what is read ahead changes, never
    /// a result: the router still decides after the attention, and an expert that was not guessed is read then.
    fn guesses_experts(&self, layer: &LayerDescriptor) -> bool {
        static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        let on = *ON.get_or_init(|| {
            matches!(
                std::env::var("NEXUS_EXPERT_GUESS").as_deref(),
                Ok("1") | Ok("on") | Ok("true")
            )
        });
        on && layer.tensors.contains_key("router") && self.ordered_reader().is_some()
    }

    /// SWP-W5: gives the guessed `experts` of `layer` to the ordered reader as one job. An empty guess (also what a
    /// failed one becomes: the layer reports a real fault itself) reads nothing.
    fn read_ahead_experts(
        &self,
        layer: &LayerDescriptor,
        experts: impl IntoIterator<Item = usize>,
    ) {
        let names: Vec<&str> = experts
            .into_iter()
            .flat_map(|e| ["gate_proj", "up_proj", "down_proj"].map(|p| format!("expert.{e}.{p}")))
            .filter_map(|role| layer.tensors.get(&role).map(String::as_str))
            .collect();
        if let (false, Some(reader)) = (names.is_empty(), self.ordered_reader()) {
            reader.submit(self.tensor_ranges(&names));
        }
    }

    /// SWP-W5: the experts `layer` would pick for this residual stream, or `None` for a layer without a router. It is
    /// a guess when `hidden` does not hold the layer's own attention yet; nothing is run or changed.
    ///
    /// # Errors
    /// Missing tensors, or a hidden vector of the wrong length.
    pub(crate) fn guess_experts(
        &self,
        layer: &LayerDescriptor,
        hidden: &[f32],
        state: &mut InferenceState,
    ) -> Result<Option<Vec<usize>>> {
        let Some(router) = layer.tensors.get("router") else {
            return Ok(None);
        };
        let arch = &self.file.manifest().architecture;
        let experts = self.tensor_out_rows(router)?;
        let top_k = layer
            .top_k
            .or(arch.num_experts_per_tok)
            .unwrap_or(2)
            .min(experts)
            .max(1);
        let mut normed = vec![0.0f32; arch.hidden_size];
        let ffn_norm = self.get_norm(require_role(layer, "ffn_norm")?)?;
        rmsnorm(hidden, ffn_norm, arch.rms_norm_eps, &mut normed)?;
        let mut logits = vec![0.0f32; experts];
        self.linear(router, &normed, &mut logits, state)?;
        self.add_bias(layer, "router_bias", &mut logits)?;
        let picked = self.route_experts(layer, &logits, top_k)?;
        Ok(Some(picked.into_iter().map(|(e, _)| e).collect()))
    }

    /// Executes the dense SwiGLU MLP block + residual.
    fn run_dense_mlp_block(
        &self,
        layer: &LayerDescriptor,
        hidden: &mut [f32],
        norm_buf: &mut [f32],
        proj_buf: &mut [f32],
        state: &mut InferenceState,
    ) -> Result<()> {
        let arch = &self.file.manifest().architecture;
        let ffn_norm_name = require_role(layer, "ffn_norm")?;
        let ffn_norm = self.get_norm(ffn_norm_name)?;
        rmsnorm(hidden, ffn_norm, arch.rms_norm_eps, norm_buf)?;
        // NNS-5: record the FFN input for predictor training when a capture is on (off by default).
        if self
            .nns_capture_on
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            self.nns_capture_record(layer.index, norm_buf);
        }

        let gate_name = require_role(layer, "gate_proj")?;
        let up_name = require_role(layer, "up_proj")?;
        let down_name = require_role(layer, "down_proj")?;

        let inter = self.tensor_out_rows(gate_name)?;
        let mut gate = vec![0.0f32; inter];
        let mut up = vec![0.0f32; inter];
        let mut swiglu = vec![0.0f32; inter];

        let nns = self.gate_for(state);
        // NNS-1b / NNS-1c: keep fractions for this layer (fixed modes or the calibrated profile).
        let own_profile = state.gate_profile.clone();
        let (in_keep, down_keep) = self.nns_keeps(&nns, layer.index, own_profile.as_deref());
        if let crate::neuro_gate::GateMode::Calibrate(eps) = nns.mode {
            let k = self.needed_keep_output(gate_name, norm_buf, eps)?;
            self.nns_calib_record(layer.index, true, k);
        }
        // NNS-5 `pred`: a low-rank predictor picks the neurons; only their gate/up rows and down columns run.
        let predict = match nns.mode {
            crate::neuro_gate::GateMode::Predict(k) => Some((k, PredKind::Gate)),
            crate::neuro_gate::GateMode::LowRankPredict(k) => Some((k, PredKind::LowRank)),
            crate::neuro_gate::GateMode::TrainedPredict(k) => Some((k, PredKind::Trained)),
            _ => None,
        };
        // PRC-21b: the predicted-neuron path has no Gaussian top-k step, so sparse Gemma 3n layers stay dense here.
        let predict = predict.filter(|_| gemma3n::sparsity_multiplier(arch, layer.index).is_none());
        if let Some((keep, kind)) = predict {
            let gelu = arch.variant.ffn_activation.as_deref() == Some("gelu_tanh");
            if self.nns_predicted_ffn(layer, norm_buf, keep, gelu, kind, proj_buf, state)? {
                self.add_bias(layer, "down_bias", proj_buf)?;
                self.apply_post_norm(layer, "post_ffn_norm", proj_buf, norm_buf)?;
                let rs = arch.variant.residual_scale.unwrap_or(1.0);
                for (h, &p) in hidden.iter_mut().zip(proj_buf.iter()) {
                    *h += rs * p;
                }
                return Ok(());
            }
        }
        // NNS-1b `sffn`: sparsify the normalised input and run gate/up from input-major copies that read only the
        // rows of the kept inputs. Every other mode runs the dense projections unchanged.
        if let Some(keep) = in_keep {
            let mut xs = norm_buf.to_vec();
            let mut idx = Vec::new();
            crate::neuro_gate::sparsify_top(&mut xs, keep, Some(&mut idx));
            self.linear_input_major(gate_name, &xs, &idx, &mut gate, state)?;
            self.linear_input_major(up_name, &xs, &idx, &mut up, state)?;
        } else {
            // LAT-8: gate and up share the normalised input: one pool dispatch for both.
            self.linear_group(
                &[gate_name, up_name],
                norm_buf,
                &mut [&mut gate[..], &mut up[..]],
                state,
            )?;
        }
        // Biased dense MLPs (Granite Code): each bias is added right after its projection, before the activation.
        // SECURITY: add_bias checks each length against the projection width (CWE-787).
        self.add_bias(layer, "gate_bias", &mut gate)?;
        self.add_bias(layer, "up_bias", &mut up)?;
        // PRC-21b Gemma 3n: Gaussian top-k on the gate of the first layers (before GeGLU), exactly as Hugging Face.
        if let Some(mult) = gemma3n::sparsity_multiplier(arch, layer.index) {
            gemma3n::gaussian_topk(&mut gate, mult);
        }
        if arch.variant.ffn_activation.as_deref() == Some("gelu_tanh") {
            geglu_elementwise(&gate, &up, &mut swiglu)?;
        } else {
            swiglu_elementwise(&gate, &up, &mut swiglu)?;
        }
        // NNS-0 / NNS-1: profile the intermediate's block energies and, when the gate is on, let the down
        // projection read only the strongest blocks. Off by default (NNS-D3).
        if nns.profile {
            crate::neuro_gate::record_profile(&swiglu);
        }
        // Fourth mode CAP-114: live neural firing capture (off by default; one atomic load when off).
        crate::firing_capture::observe(layer.index, &swiglu);
        // Element-level measurement mode (dense kernel on a sparsified input); a no-op in every other mode.
        crate::neuro_gate::apply_elements(&nns, &mut swiglu);
        let mut active = Vec::new();
        if let crate::neuro_gate::GateMode::Calibrate(eps) = nns.mode {
            let k = self.needed_keep_output(down_name, &swiglu, eps)?;
            self.nns_calib_record(layer.index, false, k);
        }
        if let Some(keep) = down_keep {
            // NNS-1b: keep the largest elements and read only their rows of the input-major down projection.
            crate::neuro_gate::sparsify_top(&mut swiglu, keep, Some(&mut active));
            self.linear_input_major(down_name, &swiglu, &active, proj_buf, state)?;
        } else if nns.select(&swiglu, &mut active) {
            // Zeroing first keeps every fallback (GPU offload, ternary kernel, adapter) on the same input.
            crate::neuro_gate::zero_inactive(&mut swiglu, &active);
            let on_gpu = self.gpu_q8.as_ref().is_some_and(|g| g.matches(down_name));
            let threads = if swiglu.len() * proj_buf.len() >= crate::matvec_parallel_min_elems() {
                crate::matvec_threads()
            } else {
                1
            };
            // SECURITY: the block-masked path checks shapes and byte lengths itself (CWE-125, CWE-190).
            if !on_gpu
                && crate::neuro_gate::matvec_tensor_active_blocks(
                    &self.file, down_name, &swiglu, &active, proj_buf, threads,
                )?
            {
                state.cpu_matvecs = state.cpu_matvecs.saturating_add(1);
                self.apply_adapter(down_name, &swiglu, proj_buf, state.adapter.as_ref())?;
            } else {
                self.linear(down_name, &swiglu, proj_buf, state)?;
            }
        } else {
            self.linear(down_name, &swiglu, proj_buf, state)?;
        }
        self.add_bias(layer, "down_bias", proj_buf)?;
        self.apply_post_norm(layer, "post_ffn_norm", proj_buf, norm_buf)?;

        let rs = arch.variant.residual_scale.unwrap_or(1.0);
        for (h, &p) in hidden.iter_mut().zip(proj_buf.iter()) {
            *h += rs * p;
        }
        Ok(())
    }

    /// NNS-5: the predicted-neuron FFN of one dense layer. Ranks the neurons by the exact `gate_proj` activation
    /// (`low_rank == false`, `pred`) or by the layer's low-rank predictor (`lpred`), computes the selected rows of
    /// `up_proj` (and of `gate_proj` for `lpred` / `tpred`) exactly, and runs `down_proj` over those neurons only.
    /// `tpred` uses the layer's trained predictor (`train_ffn_predictors`).
    /// Writes the FFN output (before `down_bias`) into `out` and returns `true`; returns `false` without touching
    /// `out` when the layer cannot use the predictor (projection not Q8_0, on the GPU, an adapter is active, odd
    /// shape, or the predictor cache is full), so the caller runs the dense path.
    ///
    /// # Security
    /// Predictors are built from the verified, loaded weights with checked sizes under a byte cap (CWE-190,
    /// CWE-400); row indices come from `select_top` over the layer's own width and are re-checked by the row kernel
    /// (CWE-125).
    fn nns_predicted_ffn(
        &self,
        layer: &LayerDescriptor,
        x: &[f32],
        keep: f32,
        gelu: bool,
        kind: PredKind,
        out: &mut [f32],
        state: &mut InferenceState,
    ) -> Result<bool> {
        let (Some(gate_name), Some(up_name), Some(down_name)) = (
            layer.tensors.get("gate_proj"),
            layer.tensors.get("up_proj"),
            layer.tensors.get("down_proj"),
        ) else {
            return Ok(false);
        };
        if state.adapter.is_some()
            || self
                .gpu_q8
                .as_ref()
                .is_some_and(|g| g.matches(gate_name) || g.matches(up_name))
        {
            return Ok(false);
        }
        let (Some(ge), Some(ue)) = (
            self.file.tensor_entry(gate_name),
            self.file.tensor_entry(up_name),
        ) else {
            return Ok(false);
        };
        if ge.dtype != NexusTensorDtype::Q8_0
            || ue.dtype != NexusTensorDtype::Q8_0
            || ge.shape.len() != 2
            || ge.shape != ue.shape
            || ge.shape[1] != x.len()
            || ge.shape[1] % 32 != 0
        {
            return Ok(false);
        }
        let (inter, hidden) = (ge.shape[0], ge.shape[1]);
        let mut gv;
        let idx;
        if kind != PredKind::Gate {
            let scores = if kind == PredKind::LowRank {
                let Some(pred) =
                    self.nns_predictor(layer.index, gate_name, up_name, inter, hidden, state)
                else {
                    return Ok(false);
                };
                pred.scores(x, gelu)?
            } else {
                // SECURITY: a predictor trained for another shape is never used (CWE-125); the layer runs dense.
                let trained = self
                    .nns_trained
                    .read()
                    .ok()
                    .and_then(|m| m.get(&layer.index).cloned());
                match trained {
                    Some(p) if p.hidden() == hidden && p.inter() == inter => p.scores(x)?,
                    _ => return Ok(false),
                }
            };
            idx = crate::neuro_predictor::select_top(&scores, keep);
            gv = vec![0.0f32; idx.len()];
            let threads = if idx.len() * hidden >= crate::matvec_parallel_min_elems() {
                crate::matvec_threads()
            } else {
                1
            };
            crate::neuro_predictor::rows_q8_0(
                self.file.tensor_bytes(ge)?,
                inter,
                hidden,
                &idx,
                x,
                &mut gv,
                threads,
            )?;
            state.cpu_matvecs = state.cpu_matvecs.saturating_add(1);
        } else {
            // Gate-guided (CATS-style): the exact gate output, before any bias, ranks the neurons by |act(g)|.
            let mut full = vec![0.0f32; inter];
            self.linear(gate_name, x, &mut full, state)?;
            let scores: Vec<f32> = full
                .iter()
                .map(|&a| {
                    let v = if gelu {
                        0.5 * a * (1.0 + (0.797_884_6 * (a + 0.044_715 * a * a * a)).tanh())
                    } else {
                        a / (1.0 + (-a).exp())
                    };
                    if v.is_finite() {
                        v.abs()
                    } else {
                        0.0
                    }
                })
                .collect();
            idx = crate::neuro_predictor::select_top(&scores, keep);
            gv = idx.iter().map(|&i| full[i as usize]).collect();
        }
        let threads = if idx.len() * hidden >= crate::matvec_parallel_min_elems() {
            crate::matvec_threads()
        } else {
            1
        };
        let mut uv = vec![0.0f32; idx.len()];
        crate::neuro_predictor::rows_q8_0(
            self.file.tensor_bytes(ue)?,
            inter,
            hidden,
            &idx,
            x,
            &mut uv,
            threads,
        )?;
        state.cpu_matvecs = state.cpu_matvecs.saturating_add(1);
        // Scatter into full-width vectors so biases (Granite Code) and the activation use the dense helpers.
        let mut gate = vec![0.0f32; inter];
        let mut up = vec![0.0f32; inter];
        for ((&i, &g), &u) in idx.iter().zip(&gv).zip(&uv) {
            gate[i as usize] = g;
            up[i as usize] = u;
        }
        self.add_bias(layer, "gate_bias", &mut gate)?;
        self.add_bias(layer, "up_bias", &mut up)?;
        let mut act = vec![0.0f32; inter];
        if gelu {
            geglu_elementwise(&gate, &up, &mut act)?;
        } else {
            swiglu_elementwise(&gate, &up, &mut act)?;
        }
        // Neurons that were not computed contribute nothing (a bias alone could make them non-zero).
        let mut sparse = vec![0.0f32; inter];
        for &i in &idx {
            sparse[i as usize] = act[i as usize];
        }
        self.linear_input_major(down_name, &sparse, &idx, out, state)?;
        Ok(true)
    }

    /// Appends one FFN input to the capture, dropping it once the capture holds
    /// [`crate::neuro_trained_predictor::MAX_CAPTURE_BYTES`] (CWE-400).
    fn nns_capture_record(&self, index: usize, x: &[f32]) {
        if let Ok(mut c) = self.nns_capture.lock() {
            let add = x.len() * 4;
            if c.1.saturating_add(add) <= crate::neuro_trained_predictor::MAX_CAPTURE_BYTES {
                c.1 += add;
                c.0.entry(index).or_default().extend_from_slice(x);
            }
        }
    }

    /// The NNS-5 predictor of one dense layer, built on first use and cached; `None` when it cannot be built or the
    /// cache cap is reached (the result is remembered so the build is not retried).
    fn nns_predictor(
        &self,
        index: usize,
        gate_name: &str,
        up_name: &str,
        inter: usize,
        hidden: usize,
        state: &InferenceState,
    ) -> Option<std::sync::Arc<crate::neuro_predictor::FfnPredictor>> {
        use std::sync::atomic::Ordering;
        if let Some(hit) = self.nns_predictors.lock().ok()?.get(&index) {
            return hit.clone();
        }
        let r = crate::neuro_predictor::PRED_RANK;
        // SECURITY: planned size checked against the cap before decoding anything (CWE-400, CWE-190).
        let planned = inter.checked_add(hidden)?.checked_mul(r)?.checked_mul(8)?;
        let held = self.nns_predictor_bytes.load(Ordering::Relaxed);
        let built =
            if held.saturating_add(planned) <= crate::neuro_predictor::MAX_PREDICTOR_CACHE_BYTES {
                let g = self.file.read_tensor_f32(gate_name).ok();
                let u = self.file.read_tensor_f32(up_name).ok();
                match (g, u) {
                    (Some(g), Some(u)) => crate::neuro_predictor::FfnPredictor::build(
                        &g,
                        &u,
                        inter,
                        hidden,
                        0x4E4E_535F_0005_0000 ^ index as u64,
                    )
                    .ok()
                    .map(std::sync::Arc::new),
                    _ => None,
                }
            } else {
                None
            };
        let mut cache = self.nns_predictors.lock().ok()?;
        // The gate was changed while this one was built: use it for this layer, but do not keep it (CWE-401).
        if !matches!(
            self.gate_for(state).mode,
            crate::neuro_gate::GateMode::LowRankPredict(_)
        ) {
            return built;
        }
        let entry = cache.entry(index).or_insert_with(|| {
            if let Some(p) = &built {
                self.nns_predictor_bytes
                    .fetch_add(p.bytes(), Ordering::Relaxed);
            }
            built.clone()
        });
        entry.clone()
    }

    /// Gate and up projections of one SwiGLU FFN (an MoE expert or the shared expert, NNS-2): dense when
    /// `sparse_in` is `None`, otherwise from the input-major copies over the kept inputs only.
    #[allow(clippy::too_many_arguments)]
    fn nns_gate_up(
        &self,
        gate_name: &str,
        up_name: &str,
        x: &[f32],
        sparse_in: Option<&(Vec<f32>, Vec<u32>)>,
        gate: &mut [f32],
        up: &mut [f32],
        state: &mut InferenceState,
    ) -> Result<()> {
        match sparse_in {
            Some((xs, idx)) => {
                self.linear_input_major(gate_name, xs, idx, gate, state)?;
                self.linear_input_major(up_name, xs, idx, up, state)
            }
            None => {
                self.linear(gate_name, x, gate, state)?;
                self.linear(up_name, x, up, state)
            }
        }
    }

    /// Down projection of one SwiGLU FFN (NNS-2): the element-level measurement mode (`ekeep`) applies first; with
    /// a down keep the largest intermediate elements are kept and only their rows of the input-major copy are read.
    fn nns_down(
        &self,
        nns: &crate::neuro_gate::ActivationGate,
        down_keep: Option<f32>,
        down_name: &str,
        swiglu: &mut [f32],
        out: &mut [f32],
        state: &mut InferenceState,
    ) -> Result<()> {
        crate::neuro_gate::apply_elements(nns, swiglu);
        match down_keep {
            Some(keep) => {
                let mut active = Vec::new();
                crate::neuro_gate::sparsify_top(swiglu, keep, Some(&mut active));
                self.linear_input_major(down_name, swiglu, &active, out, state)
            }
            None => self.linear(down_name, swiglu, out, state),
        }
    }

    /// Executes TRUE sparse Top-k Mixture-of-Experts routing: ONLY evaluates
    /// `expert.{e}.{gate,up,down}_proj` for the selected `top_k` experts,
    /// skipping all inactive experts in both compute and memory access.
    fn run_sparse_moe_block(
        &self,
        layer: &LayerDescriptor,
        hidden: &mut [f32],
        norm_buf: &mut [f32],
        proj_buf: &mut [f32],
        state: &mut InferenceState,
    ) -> Result<()> {
        let arch = &self.file.manifest().architecture;
        let ffn_norm_name = require_role(layer, "ffn_norm")?;
        let ffn_norm = self.get_norm(ffn_norm_name)?;
        rmsnorm(hidden, ffn_norm, arch.rms_norm_eps, norm_buf)?;

        let router_name = require_role(layer, "router")?;
        let num_experts = self.tensor_out_rows(router_name)?;
        let top_k = layer
            .top_k
            .or(arch.num_experts_per_tok)
            .unwrap_or(2)
            .min(num_experts)
            .max(1);

        let mut router_logits = vec![0.0f32; num_experts];
        self.linear(router_name, norm_buf, &mut router_logits, state)?;
        self.add_bias(layer, "router_bias", &mut router_logits)?;

        let mut selected = self.route_experts(layer, &router_logits, top_k)?;
        if let Some(tap) = state.route_tap.as_mut() {
            tap.clear();
            tap.extend(selected.iter().map(|(e, _)| *e));
        }
        // NNS-3: optionally skip the weakest routed experts of this token (off by default).
        if let Some(mass) = self.expert_mass() {
            crate::neuro_gate::trim_experts(&mut selected, mass);
        }
        // BSL-13 (opt-in, lossy): on single-token decode steps, leave out tail-ranked experts that are not in RAM.
        if !state.in_chain {
            if let Some(cfg) = self.route_tail_config() {
                if let Some(first) = cfg.first_rank(selected.len()) {
                    let n = selected.len() as u64;
                    let c = crate::route_tail::apply(&mut selected, first, |e| {
                        self.route_tail_missing(layer, e, cfg)
                    });
                    self.route_tail_counters.add(n, c);
                }
            }
        }
        let evaluated = selected.len() as u64;
        let skipped = (num_experts.saturating_sub(selected.len())) as u64;
        state.experts_evaluated = state.experts_evaluated.saturating_add(evaluated);
        state.experts_skipped = state.experts_skipped.saturating_add(skipped);

        let mut moe_accum = vec![0.0f32; hidden.len()];

        // NNS-2: the same keep fractions as a dense layer (fixed `sdown` / `sffn`, or this layer's profile row). The
        // sparsified input is computed once and shared by every selected expert and the shared expert. Block modes
        // (`keep=` / `tau=`) stay dense-layer only: they lost too much quality there (plan section 7.1).
        let nns = self.gate_for(state);
        let own_profile = state.gate_profile.clone();
        let (in_keep, down_keep) = self.nns_keeps(&nns, layer.index, own_profile.as_deref());
        let sparse_in = in_keep.map(|keep| {
            let mut xs = norm_buf.to_vec();
            let mut idx = Vec::new();
            crate::neuro_gate::sparsify_top(&mut xs, keep, Some(&mut idx));
            (xs, idx)
        });

        // TRUE sparse execution: inactive expert weight tensors are never touched!
        let t_experts = layer_profile::start();
        // SWM-17 / PRC-35 expert-sharded stages: the selected experts this state's offload holds (on peers) are
        // asked in one call per peer; only the peers holding a selected expert are asked. Every expert output is
        // then added in routing order, so the sum is bit-identical to one node computing all of them.
        let remote: Vec<usize> = match &state.expert_offload {
            Some(o) => selected
                .iter()
                .map(|&(e, _)| e)
                .filter(|&e| o.0.owns(layer.index, e))
                .collect(),
            None => Vec::new(),
        };
        let remote_out = match (&state.expert_offload, remote.is_empty()) {
            (Some(o), false) => {
                let o = std::sync::Arc::clone(&o.0);
                let out = o.run(layer.index, norm_buf, &remote)?;
                // SECURITY: exact length before any row is read (CWE-125, CWE-20).
                if out.len() != remote.len() * proj_buf.len() || out.iter().any(|v| !v.is_finite())
                {
                    return Err(RuntimeError::InvalidInput(
                        "remote expert answer has the wrong shape".into(),
                    ));
                }
                out
            }
            _ => Vec::new(),
        };
        self.prefetch_experts(
            layer,
            selected
                .iter()
                .map(|&(e, _)| e)
                .filter(|e| !remote.contains(e)),
            false,
        );
        layer_profile::EXPERT_PASSES
            .fetch_add(selected.len() as u64, std::sync::atomic::Ordering::Relaxed);
        for (expert_idx, weight) in selected {
            match remote.iter().position(|&e| e == expert_idx) {
                Some(k) => proj_buf
                    .copy_from_slice(&remote_out[k * proj_buf.len()..(k + 1) * proj_buf.len()]),
                None => self.moe_expert_forward(
                    layer,
                    expert_idx,
                    norm_buf,
                    sparse_in.as_ref(),
                    down_keep,
                    &nns,
                    proj_buf,
                    state,
                )?,
            }
            for (acc, &v) in moe_accum.iter_mut().zip(proj_buf.iter()) {
                *acc += weight * v;
            }
        }

        layer_profile::add(&layer_profile::EXPERT_NS, t_experts);
        // Shared expert (Granite 4 hybrid MoE): one dense SwiGLU over the same normed input, added unweighted.
        if let Some(gate_name) = layer.tensors.get("shared.gate_proj") {
            let up_name = require_role(layer, "shared.up_proj")?;
            let down_name = require_role(layer, "shared.down_proj")?;
            let inter = self.tensor_out_rows(gate_name)?;
            let mut gate = vec![0.0f32; inter];
            let mut up = vec![0.0f32; inter];
            let mut swiglu = vec![0.0f32; inter];
            self.nns_gate_up(
                gate_name,
                up_name,
                norm_buf,
                sparse_in.as_ref(),
                &mut gate,
                &mut up,
                state,
            )?;
            swiglu_elementwise(&gate, &up, &mut swiglu)?;
            self.nns_down(&nns, down_keep, down_name, &mut swiglu, proj_buf, state)?;
            // Qwen2/3.5-MoE: the shared expert is scaled by `sigmoid(w . x)` when the layer has a gate vector.
            let sg = self.shared_expert_gate(layer, norm_buf)?;
            for (acc, &v) in moe_accum.iter_mut().zip(proj_buf.iter()) {
                *acc += sg * v;
            }
        }

        let rs = arch.variant.residual_scale.unwrap_or(1.0);
        for (h, &m) in hidden.iter_mut().zip(moe_accum.iter()) {
            *h += rs * m;
        }
        Ok(())
    }

    /// One routed expert of a sparse MoE layer on the normed input `norm_buf`, written to `proj_buf` (unweighted):
    /// the exact per-expert work of [`Self::run_sparse_moe_block`] (same kernels, gates and biases), shared with the
    /// peer side of expert-sharded stages ([`Self::moe_expert_outputs`]) so both give the same bits.
    #[allow(clippy::too_many_arguments)]
    fn moe_expert_forward(
        &self,
        layer: &LayerDescriptor,
        expert_idx: usize,
        norm_buf: &[f32],
        sparse_in: Option<&(Vec<f32>, Vec<u32>)>,
        down_keep: Option<f32>,
        nns: &crate::neuro_gate::ActivationGate,
        proj_buf: &mut [f32],
        state: &mut InferenceState,
    ) -> Result<()> {
        let arch = &self.file.manifest().architecture;
        let gate_role = format!("expert.{expert_idx}.gate_proj");
        let up_role = format!("expert.{expert_idx}.up_proj");
        let down_role = format!("expert.{expert_idx}.down_proj");

        let gate_name = require_role(layer, &gate_role)?;
        let up_name = require_role(layer, &up_role)?;
        let down_name = require_role(layer, &down_role)?;

        let inter = self.tensor_out_rows(gate_name)?;
        let mut gate = vec![0.0f32; inter];
        let mut up = vec![0.0f32; inter];
        let mut swiglu = vec![0.0f32; inter];

        // NNS-9: a cold expert runs from its 4-bit copy (only when no NNS-2 gate needs the full tensors).
        let cold = if sparse_in.is_none() && down_keep.is_none() && !nns.is_on() {
            self.elastic_copy(layer.index, expert_idx, [gate_name, up_name, down_name])?
        } else {
            None
        };
        let kerr = |e: String| RuntimeError::Format(format!("elastic expert: {e}"));
        if let Some(c) = &cold {
            let mv = crate::neuro_elastic::copy_matvec;
            mv(c.kind, inter, norm_buf.len(), c.gate(), norm_buf, &mut gate).map_err(kerr)?;
            mv(c.kind, inter, norm_buf.len(), c.up(), norm_buf, &mut up).map_err(kerr)?;
        } else {
            // NNS-2: under `sffn` (or a profile row with an input keep) every expert reads only the kept inputs.
            self.nns_gate_up(
                gate_name, up_name, norm_buf, sparse_in, &mut gate, &mut up, state,
            )?;
        }
        self.add_bias(layer, &format!("expert.{expert_idx}.gate_bias"), &mut gate)?;
        self.add_bias(layer, &format!("expert.{expert_idx}.up_bias"), &mut up)?;
        match (
            arch.variant.expert_activation.as_deref(),
            arch.variant.expert_activation_params,
        ) {
            (Some("swiglu_oai"), Some((alpha, limit))) => {
                // gpt-oss: clamped SwiGLU with a +1 on the linear half (llama.cpp `ggml_swiglu_oai`).
                for ((o, &g), &u) in swiglu.iter_mut().zip(&gate).zip(&up) {
                    let g = g.min(limit);
                    let u = u.clamp(-limit, limit);
                    *o = g / (1.0 + (-alpha * g).exp()) * (u + 1.0);
                }
            }
            _ => swiglu_elementwise(&gate, &up, &mut swiglu)?,
        }
        match &cold {
            Some(c) => crate::neuro_elastic::copy_matvec(
                c.kind,
                proj_buf.len(),
                inter,
                c.down(),
                &swiglu,
                proj_buf,
            )
            .map_err(kerr)?,
            None => self.nns_down(nns, down_keep, down_name, &mut swiglu, proj_buf, state)?,
        }
        self.add_bias(layer, &format!("expert.{expert_idx}.down_bias"), proj_buf)?;

        Ok(())
    }

    /// PRC-35: the plain sparse MoE layers of this model and their routed expert counts, `(layer index, experts)`
    /// (the layers [`Self::moe_expert_outputs`] serves; Gemma 4's combined block is left out).
    ///
    /// # Errors
    /// A router tensor missing from the file.
    pub fn moe_layer_experts(&self) -> Result<Vec<(usize, usize)>> {
        let mut v = Vec::new();
        for l in &self.file.manifest().layers {
            if let Some(r) = l
                .tensors
                .get("router")
                .filter(|_| !l.tensors.contains_key("pre_ffn_norm_2"))
            {
                v.push((l.index, self.tensor_out_rows(r)?));
            }
        }
        Ok(v)
    }

    /// PRC-35 (`SWM-17` expert-sharded stages), serving side: the unweighted outputs of routed experts `experts` of
    /// sparse MoE layer `layer_index` for one normed input row `x` (`experts.len() x hidden`, in the given order),
    /// computed exactly as one node computes them inside the layer, with `state`'s gate.
    ///
    /// # Errors
    /// `InvalidInput` for a layer that is not a plain sparse MoE layer (Gemma 4's combined block is not sharded), an
    /// expert index past the router's rows, a repeated expert, more than [`MAX_REMOTE_EXPERTS`] experts or a row of
    /// the wrong width.
    ///
    /// # Security
    /// Every index is checked against the loaded model before a tensor name is built (CWE-129, CWE-125); the work
    /// per call is bounded by [`MAX_REMOTE_EXPERTS`] (CWE-400).
    pub fn moe_expert_outputs(
        &self,
        layer_index: usize,
        x: &[f32],
        experts: &[usize],
        state: &mut InferenceState,
    ) -> Result<Vec<f32>> {
        let bad = |m: &str| RuntimeError::InvalidInput(m.to_string());
        let layer = self
            .file
            .manifest()
            .layers
            .iter()
            .find(|l| l.index == layer_index)
            .ok_or_else(|| bad("expert layer out of range"))?;
        let dim = self.embedding_dim();
        if x.len() != dim || experts.is_empty() || experts.len() > MAX_REMOTE_EXPERTS {
            return Err(bad("expert request has the wrong shape"));
        }
        // SECURITY: only plain sparse MoE layers (the per-expert path above) are sharded (CWE-20).
        if !layer.tensors.contains_key("router") || layer.tensors.contains_key("pre_ffn_norm_2") {
            return Err(bad("layer has no sharded experts"));
        }
        let num_experts = self.tensor_out_rows(require_role(layer, "router")?)?;
        for (i, &e) in experts.iter().enumerate() {
            if e >= num_experts || experts[..i].contains(&e) {
                return Err(bad("expert index out of range or repeated"));
            }
        }
        let nns = self.gate_for(state);
        let own_profile = state.gate_profile.clone();
        let (in_keep, down_keep) = self.nns_keeps(&nns, layer.index, own_profile.as_deref());
        let sparse_in = in_keep.map(|keep| {
            let mut xs = x.to_vec();
            let mut idx = Vec::new();
            crate::neuro_gate::sparsify_top(&mut xs, keep, Some(&mut idx));
            (xs, idx)
        });
        let mut out = vec![0.0f32; experts.len() * dim];
        for (row, &e) in out.chunks_exact_mut(dim).zip(experts) {
            self.moe_expert_forward(layer, e, x, sparse_in.as_ref(), down_keep, &nns, row, state)?;
        }
        Ok(out)
    }

    /// NRT-3 Gemma 4 26B-A4B feed-forward (llama.cpp `llm_build_gemma4`, Hugging Face `Gemma4TextDecoderLayer`):
    ///
    /// * `m1 = post_ffn_norm_1(GeGLU_dense(ffn_norm(x)))`;
    /// * router logits `= W_router . (rms(x) * router_scale / sqrt(hidden))` (the RMS norm has no weight), softmax
    ///   over every expert, top-k, renormalised to sum one ([`moe_topk_select`]);
    /// * `m2 = post_ffn_norm_2(sum_e w_e * expert_scale[e] * down_e(gelu_tanh(gate_e . x2) * (up_e . x2)))` with
    ///   `x2 = pre_ffn_norm_2(x)`;
    /// * `x += post_ffn_norm(m1 + m2)`.
    ///
    /// `hidden` is the residual stream after attention; `norm_buf` and `proj_buf` are hidden-sized scratch.
    ///
    /// # Security
    /// Every vector and the expert set were checked at load (see `NexusEngine::open`); the router's choices are
    /// checked again against its row count before an expert name is built (CWE-129, CWE-125).
    fn run_gemma4_moe_ffn(
        &self,
        layer: &LayerDescriptor,
        hidden: &mut [f32],
        norm_buf: &mut [f32],
        proj_buf: &mut [f32],
        state: &mut InferenceState,
    ) -> Result<()> {
        let arch = &self.file.manifest().architecture;
        let eps = arch.rms_norm_eps;
        let h = hidden.len();
        // SECURITY: the scratch buffers must be hidden-sized before the norms write into them (CWE-787).
        if norm_buf.len() != h || proj_buf.len() != h {
            return Err(RuntimeError::Format(
                "Gemma 4 MoE scratch size mismatch".into(),
            ));
        }

        // Dense GeGLU branch.
        rmsnorm(
            hidden,
            self.get_norm(require_role(layer, "ffn_norm")?)?,
            eps,
            norm_buf,
        )?;
        let gate_name = require_role(layer, "gate_proj")?;
        let inter = self.tensor_out_rows(gate_name)?;
        let (mut gate, mut up, mut act) = (
            vec![0.0f32; inter],
            vec![0.0f32; inter],
            vec![0.0f32; inter],
        );
        self.linear(gate_name, norm_buf, &mut gate, state)?;
        self.linear(require_role(layer, "up_proj")?, norm_buf, &mut up, state)?;
        geglu_elementwise(&gate, &up, &mut act)?;
        let mut mixed = vec![0.0f32; h];
        self.linear(require_role(layer, "down_proj")?, &act, &mut mixed, state)?;
        self.apply_post_norm(layer, "post_ffn_norm_1", &mut mixed, norm_buf)?;

        // Router: weightless RMS norm of the residual, times router_scale / sqrt(hidden).
        let router_name = require_role(layer, "router")?;
        let num_experts = self.tensor_out_rows(router_name)?;
        let rscale = self.get_norm(require_role(layer, "router_scale")?)?;
        let ms = hidden
            .iter()
            .map(|&v| f64::from(v) * f64::from(v))
            .sum::<f64>()
            / h as f64;
        let inv = (1.0 / (ms + f64::from(eps)).sqrt() / (h as f64).sqrt()) as f32;
        for ((o, &x), &s) in norm_buf.iter_mut().zip(hidden.iter()).zip(rscale) {
            *o = x * inv * s;
        }
        let mut logits = vec![0.0f32; num_experts];
        self.linear(router_name, norm_buf, &mut logits, state)?;
        let top_k = layer
            .top_k
            .or(arch.num_experts_per_tok)
            .unwrap_or(2)
            .clamp(1, num_experts);
        let selected = moe_topk_select(&logits, top_k);
        state.experts_evaluated = state
            .experts_evaluated
            .saturating_add(selected.len() as u64);
        state.experts_skipped = state
            .experts_skipped
            .saturating_add(num_experts.saturating_sub(selected.len()) as u64);

        // Expert branch on its own pre-norm.
        rmsnorm(
            hidden,
            self.get_norm(require_role(layer, "pre_ffn_norm_2")?)?,
            eps,
            norm_buf,
        )?;
        let escale = self.get_norm(require_role(layer, "expert_scale")?)?;
        let t_experts = layer_profile::start();
        self.prefetch_experts(layer, selected.iter().map(|&(e, _)| e), false);
        layer_profile::EXPERT_PASSES
            .fetch_add(selected.len() as u64, std::sync::atomic::Ordering::Relaxed);
        let mut moe = vec![0.0f32; h];
        for (e, w) in selected {
            // SECURITY: the router picks from its own rows; refuse anything else before indexing (CWE-129).
            let s = *escale.get(e).ok_or_else(|| {
                RuntimeError::Format(format!(
                    "router chose expert {e} outside 0..{num_experts} in layer {}",
                    layer.index
                ))
            })?;
            let g_name = require_role(layer, &format!("expert.{e}.gate_proj"))?;
            let ei = self.tensor_out_rows(g_name)?;
            let (mut g, mut u, mut a) = (vec![0.0f32; ei], vec![0.0f32; ei], vec![0.0f32; ei]);
            self.linear(g_name, norm_buf, &mut g, state)?;
            self.linear(
                require_role(layer, &format!("expert.{e}.up_proj"))?,
                norm_buf,
                &mut u,
                state,
            )?;
            geglu_elementwise(&g, &u, &mut a)?;
            self.linear(
                require_role(layer, &format!("expert.{e}.down_proj"))?,
                &a,
                proj_buf,
                state,
            )?;
            let ws = w * s;
            for (acc, &v) in moe.iter_mut().zip(proj_buf.iter()) {
                *acc += ws * v;
            }
        }
        layer_profile::add(&layer_profile::EXPERT_NS, t_experts);
        self.apply_post_norm(layer, "post_ffn_norm_2", &mut moe, norm_buf)?;

        for (m, &x) in mixed.iter_mut().zip(moe.iter()) {
            *m += x;
        }
        self.apply_post_norm(layer, "post_ffn_norm", &mut mixed, norm_buf)?;
        for (hv, &m) in hidden.iter_mut().zip(mixed.iter()) {
            *hv += m;
        }
        Ok(())
    }

    /// Runs one Mamba-2 mixer (`attn_norm` pre-norm, `in_proj`, [`mamba2_step`], `out_proj`) and adds it to the
    /// residual stream times `residual_scale` (Granite 4 hybrid, llama.cpp `build_granite_hybrid`; MA-25).
    fn run_mamba2_block(
        &self,
        layer: &LayerDescriptor,
        layer_pos: usize,
        hidden: &mut [f32],
        norm_buf: &mut [f32],
        proj_buf: &mut [f32],
        state: &mut InferenceState,
    ) -> Result<()> {
        let arch = &self.file.manifest().architecture;
        let norm = self.get_norm(require_role(layer, "attn_norm")?)?;
        rmsnorm(hidden, norm, arch.rms_norm_eps, norm_buf)?;
        let mw = self.mamba2_weights.get(&layer_pos).ok_or_else(|| {
            RuntimeError::Format(format!("missing Mamba-2 weights for layer {}", layer.index))
        })?;
        let in_name = require_role(layer, "in_proj")?;
        let mut zxbcdt = vec![0.0f32; self.tensor_out_rows(in_name)?];
        self.linear(in_name, norm_buf, &mut zxbcdt, state)?;
        let weights = Mamba2Weights {
            conv_weight: &mw.conv_weight,
            conv_bias: mw.conv_bias.as_deref(),
            dt_bias: &mw.dt_bias,
            a: &mw.a,
            d_skip: &mw.d_skip,
            norm_weight: &mw.norm_weight,
            n_head: mw.n_head,
            n_group: mw.n_group,
            eps: arch.rms_norm_eps,
        };
        let ssm_state = state.ssm_states[layer_pos].as_mut().ok_or_else(|| {
            RuntimeError::Format(format!("missing Mamba-2 state for layer {}", layer.index))
        })?;
        let mut y = vec![0.0f32; mw.d_inner];
        mamba2_step(&zxbcdt, &weights, ssm_state, &mut y)?;
        self.linear(require_role(layer, "out_proj")?, &y, proj_buf, state)?;
        let rs = arch.variant.residual_scale.unwrap_or(1.0);
        for (h, &p) in hidden.iter_mut().zip(proj_buf.iter()) {
            *h += rs * p;
        }
        Ok(())
    }

    /// Runs one LFM2 gated short convolution (NRT-3; Hugging Face `Lfm2ShortConv.slow_forward`, llama.cpp
    /// `build_shortconv_block`): `attn_norm`, `in_proj` into `B, C, x`, `B * x` through a causal depthwise conv of
    /// kernel `L` over this sequence's last `L - 1` inputs, times `C`, `out_proj`, and the residual add.
    ///
    /// # Security
    /// Every length is checked against the hidden size before indexing (CWE-125, CWE-787); the kernel and the state
    /// were sized from the same validated tensor shape at load and at `new_state`.
    fn run_shortconv_block(
        &self,
        layer: &LayerDescriptor,
        layer_pos: usize,
        hidden: &mut [f32],
        norm_buf: &mut [f32],
        proj_buf: &mut [f32],
        state: &mut InferenceState,
    ) -> Result<()> {
        let arch = &self.file.manifest().architecture;
        let h = arch.hidden_size;
        let norm = self.get_norm(require_role(layer, "attn_norm")?)?;
        rmsnorm(hidden, norm, arch.rms_norm_eps, norm_buf)?;
        let (kernel, l) = self.shortconv_weights.get(&layer_pos).ok_or_else(|| {
            RuntimeError::Format(format!(
                "missing short-conv weights for layer {}",
                layer.index
            ))
        })?;
        let mut bcx = vec![0.0f32; 3 * h];
        self.linear(require_role(layer, "sc_in")?, norm_buf, &mut bcx, state)?;
        let st = state.ssm_states[layer_pos].as_mut().ok_or_else(|| {
            RuntimeError::Format(format!(
                "missing short-conv state for layer {}",
                layer.index
            ))
        })?;
        // SECURITY: the state must match the kernel it was built for (CWE-125).
        if st.conv_state.len() != (l - 1) * h || kernel.len() != l * h {
            return Err(RuntimeError::Format(
                "short-conv state does not match its kernel".into(),
            ));
        }
        let (b, rest) = bcx.split_at(h);
        let (c, x) = rest.split_at(h);
        let mut y = vec![0.0f32; h];
        for ch in 0..h {
            let bx = b[ch] * x[ch];
            let w = &kernel[ch * l..(ch + 1) * l];
            // Window oldest first: state[0..l-1] then the current input, which meets the last tap.
            let mut acc = w[l - 1] * bx;
            for k in 0..l - 1 {
                acc += w[k] * st.conv_state[k * h + ch];
            }
            y[ch] = c[ch] * acc;
            // Shift the window by one token.
            for k in 0..l.saturating_sub(2) {
                st.conv_state[k * h + ch] = st.conv_state[(k + 1) * h + ch];
            }
            st.conv_state[(l - 2) * h + ch] = bx;
        }
        self.linear(require_role(layer, "sc_out")?, &y, proj_buf, state)?;
        for (hv, &p) in hidden.iter_mut().zip(proj_buf.iter()) {
            *hv += p;
        }
        Ok(())
    }

    /// Runs one Gated DeltaNet mixer (Qwen3.5, llama.cpp `build_layer_attn_linear`): `attn_norm`, the input
    /// projections (`gdn_qkv`, `gdn_z`, `gdn_beta`, `gdn_alpha`), [`crate::gated_delta::gdn_step`] on this sequence's
    /// state, `out_proj`, and the residual add.
    ///
    /// # Security
    /// The step checks every length against the layer geometry (CWE-125, CWE-787); the state was sized from the same
    /// validated geometry at `new_state`.
    fn run_gated_delta_block(
        &self,
        layer: &LayerDescriptor,
        layer_pos: usize,
        pos: usize,
        hidden: &mut [f32],
        norm_buf: &mut [f32],
        state: &mut InferenceState,
    ) -> Result<()> {
        let arch = &self.file.manifest().architecture;
        rmsnorm(
            hidden,
            self.get_norm(require_role(layer, "attn_norm")?)?,
            arch.rms_norm_eps,
            norm_buf,
        )?;
        let gw = self.gdn_weights.get(&layer_pos).ok_or_else(|| {
            RuntimeError::Format(format!(
                "missing Gated DeltaNet weights for layer {}",
                layer.index
            ))
        })?;
        let s = &gw.spec;
        let mut qkv = vec![0.0f32; s.conv_dim()];
        let mut z = vec![0.0f32; s.value_dim()];
        let mut b = vec![0.0f32; s.v_heads];
        let mut a = vec![0.0f32; s.v_heads];
        self.linear(require_role(layer, "gdn_qkv")?, norm_buf, &mut qkv, state)?;
        self.linear(require_role(layer, "gdn_z")?, norm_buf, &mut z, state)?;
        self.linear(require_role(layer, "gdn_beta")?, norm_buf, &mut b, state)?;
        self.linear(require_role(layer, "gdn_alpha")?, norm_buf, &mut a, state)?;
        let st = state.ssm_states[layer_pos].as_mut().ok_or_else(|| {
            RuntimeError::Format(format!(
                "missing Gated DeltaNet state for layer {}",
                layer.index
            ))
        })?;
        let mut o = vec![0.0f32; s.value_dim()];
        crate::gated_delta::gdn_step(
            gw,
            &qkv,
            &z,
            &b,
            &a,
            arch.rms_norm_eps,
            &mut st.conv_state,
            &mut st.ssm_state,
            &mut o,
        )
        .map_err(|e| RuntimeError::Format(format!("layer {}: {e}", layer.index)))?;
        // BSL-4 step 2a: inside a verify window, keep this position's state so a rejected draft can be undone.
        let layers = state.ssm_states.len();
        if let (Some(trail), Some(Some(st))) =
            (state.ssm_trail.as_mut(), state.ssm_states.get(layer_pos))
        {
            trail.record(pos, layer_pos, layers, st);
        }
        let mut proj = vec![0.0f32; hidden.len()];
        self.linear(require_role(layer, "out_proj")?, &o, &mut proj, state)?;
        let rs = arch.variant.residual_scale.unwrap_or(1.0);
        for (h, &p) in hidden.iter_mut().zip(proj.iter()) {
            *h += rs * p;
        }
        Ok(())
    }

    /// BSL-4 step 1 (2026-12-13): the Gated DeltaNet mixer for a whole batch. The four input projections and
    /// `out_proj` go through [`Self::linear_batch`] (one weight read for every item; the multi-input kernels are
    /// bit-identical to the single-input ones), and [`crate::gated_delta::gdn_step`] runs item by item in item order
    /// on each item's own sequence state, so items of one sequence see the state their predecessor left, exactly as
    /// on the token path ([`Self::run_gated_delta_block`]). `nrefs` are the items' `attn_norm` outputs.
    ///
    /// Design credit: batching the recurrent layers so that prefill and multi-token verification share one weight
    /// pass follows Basalt (MIT, Jesús Gulfo, <https://github.com/jesdga95/basalt>); no code was copied.
    ///
    /// # Security
    /// One input, adapter and residual per item (checked, CWE-125); projection widths are checked against the layer
    /// geometry before the step, which checks every length again (CWE-787); a missing state fails closed (CWE-20).
    #[allow(clippy::too_many_arguments)]
    fn batch_gated_delta_block(
        &self,
        layer: &LayerDescriptor,
        layer_pos: usize,
        states: &mut [&mut InferenceState],
        items: &[BatchToken],
        nrefs: &[&[f32]],
        hidden: &mut [Vec<f32>],
        ads: &[Option<std::sync::Arc<crate::lora_overlay::LoraOverlay>>],
    ) -> Result<()> {
        let arch = &self.file.manifest().architecture;
        let n = items.len();
        // SECURITY: one normalised input and one residual per item (CWE-125).
        if nrefs.len() != n || hidden.len() != n || ads.len() != n {
            return Err(RuntimeError::InvalidInput(
                "Gated DeltaNet batch does not match the items".into(),
            ));
        }
        let gw = self.gdn_weights.get(&layer_pos).ok_or_else(|| {
            RuntimeError::Format(format!(
                "missing Gated DeltaNet weights for layer {}",
                layer.index
            ))
        })?;
        let s = &gw.spec;
        let qkv = self.linear_batch(require_role(layer, "gdn_qkv")?, nrefs, ads)?;
        let z = self.linear_batch(require_role(layer, "gdn_z")?, nrefs, ads)?;
        let b = self.linear_batch(require_role(layer, "gdn_beta")?, nrefs, ads)?;
        let a = self.linear_batch(require_role(layer, "gdn_alpha")?, nrefs, ads)?;
        let mut outs: Vec<Vec<f32>> = Vec::with_capacity(n);
        for (i, it) in items.iter().enumerate() {
            // SECURITY: widths from the weights must match the validated geometry (CWE-125).
            if qkv[i].len() != s.conv_dim()
                || z[i].len() != s.value_dim()
                || b[i].len() != s.v_heads
                || a[i].len() != s.v_heads
            {
                return Err(RuntimeError::Format(format!(
                    "Gated DeltaNet projections do not match the geometry of layer {}",
                    layer.index
                )));
            }
            let st = states
                .get_mut(it.state)
                .and_then(|st| st.ssm_states.get_mut(layer_pos))
                .and_then(Option::as_mut)
                .ok_or_else(|| {
                    RuntimeError::Format(format!(
                        "missing Gated DeltaNet state for layer {}",
                        layer.index
                    ))
                })?;
            let mut o = vec![0.0f32; s.value_dim()];
            crate::gated_delta::gdn_step(
                gw,
                &qkv[i],
                &z[i],
                &b[i],
                &a[i],
                arch.rms_norm_eps,
                &mut st.conv_state,
                &mut st.ssm_state,
                &mut o,
            )
            .map_err(|e| RuntimeError::Format(format!("layer {}: {e}", layer.index)))?;
            // BSL-4 step 2a: inside a verify window, keep this position's state so a rejected draft can be undone.
            if let Some(stt) = states.get_mut(it.state) {
                let layers = stt.ssm_states.len();
                if let (Some(trail), Some(Some(cur))) =
                    (stt.ssm_trail.as_mut(), stt.ssm_states.get(layer_pos))
                {
                    trail.record(it.pos, layer_pos, layers, cur);
                }
            }
            outs.push(o);
        }
        let orefs: Vec<&[f32]> = outs.iter().map(|v| v.as_slice()).collect();
        let proj = self.linear_batch(require_role(layer, "out_proj")?, &orefs, ads)?;
        // Five matvecs per item, as the token path counts them (four inputs + out_proj).
        for it in items {
            if let Some(st) = states.get_mut(it.state) {
                st.cpu_matvecs = st.cpu_matvecs.saturating_add(5);
            }
        }
        let rs = arch.variant.residual_scale.unwrap_or(1.0);
        for (h, p) in hidden.iter_mut().zip(&proj) {
            for (x, &y) in h.iter_mut().zip(p) {
                *x += rs * y;
            }
        }
        Ok(())
    }

    /// Executes a genuine Mamba Selective State-Space Model (SSM) layer with
    /// persistent $O(1)$ recurrent state (`conv_state`, `ssm_state`) + residual.
    fn run_mamba_ssm_block(
        &self,
        layer: &LayerDescriptor,
        layer_pos: usize,
        hidden: &mut [f32],
        norm_buf: &mut [f32],
        proj_buf: &mut [f32],
        state: &mut InferenceState,
    ) -> Result<()> {
        let arch = &self.file.manifest().architecture;
        let ssm_norm_name = require_role(layer, "ssm_norm")?;
        let ssm_norm = self.get_norm(ssm_norm_name)?;
        rmsnorm(hidden, ssm_norm, arch.rms_norm_eps, norm_buf)?;

        let sw = self.ssm_weights.get(&layer_pos).ok_or_else(|| {
            RuntimeError::Format(format!("missing SSM weights for layer {}", layer.index))
        })?;
        let d_inner = sw.d_inner;
        let mut xz = vec![0.0f32; 2 * d_inner];
        self.linear(require_role(layer, "in_proj")?, norm_buf, &mut xz, state)?;
        let (x_branch, z_branch) = xz.split_at(d_inner);

        let mut ssm_out = vec![0.0f32; d_inner];
        let ssm_state = state.ssm_states[layer_pos].as_mut().ok_or_else(|| {
            RuntimeError::Format(format!("missing SSM state for layer {}", layer.index))
        })?;
        ssm_step(x_branch, z_branch, &sw.as_ref(), ssm_state, &mut ssm_out)?;

        self.linear(require_role(layer, "out_proj")?, &ssm_out, proj_buf, state)?;
        for (h, &p) in hidden.iter_mut().zip(proj_buf.iter()) {
            *h += p;
        }
        Ok(())
    }

    /// Tokenizes a raw prompt exactly as native generation does, including its
    /// fallback token for an otherwise empty prompt. This exposes potentially
    /// sensitive prompt information and should only be logged deliberately.
    pub fn prompt_token_ids(&self, prompt: &str) -> Result<Vec<u32>> {
        if prompt.len() > MAX_PROMPT_BYTES {
            return Err(RuntimeError::Security(format!(
                "prompt length {} bytes exceeds safety limit {} bytes",
                prompt.len(),
                MAX_PROMPT_BYTES
            )));
        }
        Ok(self.ensure_nonempty_prompt(self.tokenizer.encode(prompt, true)))
    }

    /// Fill-in-the-middle prompt ids (`UNX-QA-03` fill-in-middle, 2026-12-07): the model's own FIM control tokens
    /// around the prefix and suffix, prefix-suffix-middle order. Families recognised by exact vocabulary entries:
    /// Qwen2.5 / Qwen2.5-Coder (`<|fim_prefix|>`, `<|fim_suffix|>`, `<|fim_middle|>`), StarCoder / SmolLM
    /// (`<fim_prefix>`, `<fim_suffix>`, `<fim_middle>`) and DeepSeek-Coder (`<|fim▁begin|>`, `<|fim▁hole|>`,
    /// `<|fim▁end|>`).
    ///
    /// # Errors
    /// `InvalidInput("fim-unsupported...")` when the vocabulary has none of these triples; `Security` when the
    /// prefix and suffix together exceed the prompt limit.
    ///
    /// Security: the control tokens come only from the vocabulary by exact match; the user's text is encoded as
    /// plain text, so it cannot inject control tokens of its own (CWE-74); size-capped (CWE-400).
    pub fn fim_prompt_ids(&self, prefix: &str, suffix: &str) -> Result<Vec<u32>> {
        if prefix.len().saturating_add(suffix.len()) > MAX_PROMPT_BYTES {
            return Err(RuntimeError::Security(format!(
                "fill-in-middle prefix and suffix exceed the safety limit of {MAX_PROMPT_BYTES} bytes"
            )));
        }
        const FAMILIES: [[&str; 3]; 3] = [
            ["<|fim_prefix|>", "<|fim_suffix|>", "<|fim_middle|>"],
            ["<fim_prefix>", "<fim_suffix>", "<fim_middle>"],
            [
                "<|fim\u{2581}begin|>",
                "<|fim\u{2581}hole|>",
                "<|fim\u{2581}end|>",
            ],
        ];
        for [pre, suf, mid] in FAMILIES {
            let ids = (
                self.tokenizer.exact_token_id(pre),
                self.tokenizer.exact_token_id(suf),
                self.tokenizer.exact_token_id(mid),
            );
            if let (Some(p), Some(s), Some(m)) = ids {
                let mut out = Vec::with_capacity(prefix.len() / 3 + suffix.len() / 3 + 3);
                out.push(p);
                out.extend(self.tokenizer.encode(prefix, false));
                out.push(s);
                out.extend(self.tokenizer.encode(suffix, false));
                out.push(m);
                return Ok(out);
            }
        }
        Err(RuntimeError::InvalidInput(
            "fim-unsupported: this model's vocabulary has no fill-in-the-middle tokens".into(),
        ))
    }

    /// Plain generation, or fill-in-the-middle when `suffix` is given (`/v1/completions` `suffix`).
    pub fn generate_maybe_fim<F>(
        &self,
        prompt: &str,
        suffix: Option<&str>,
        params: &GenParams,
        on_token: F,
    ) -> Result<GenerationResult>
    where
        F: FnMut(u32, &str) -> bool,
    {
        match suffix {
            None => self.generate(prompt, params, on_token),
            Some(sfx) => {
                params.validate()?;
                let ids = self.fim_prompt_ids(prompt, sfx)?;
                self.generate_token_ids(ids, params, on_token)
            }
        }
    }

    /// Tokenizes chat messages exactly as native chat generation does.
    /// The returned IDs can reveal the contents of the messages.
    pub fn chat_prompt_token_ids(&self, messages: &[ChatMessageInput]) -> Result<Vec<u32>> {
        let input_len = self.tokenizer.chat_size_upper_bound(messages);
        if input_len.is_none() || input_len.unwrap_or(usize::MAX) > MAX_PROMPT_BYTES {
            return Err(RuntimeError::Security(
                "chat prompt exceeds safety limit".into(),
            ));
        }
        if self.tokenizer.format_chat(messages).len() > MAX_PROMPT_BYTES {
            return Err(RuntimeError::Security(
                "formatted chat prompt exceeds safety limit".into(),
            ));
        }
        Ok(self.ensure_nonempty_prompt(self.tokenizer.encode_chat(messages)))
    }

    fn ensure_nonempty_prompt(&self, mut ids: Vec<u32>) -> Vec<u32> {
        if ids.is_empty() {
            ids.push(self.tokenizer.bos_token_id().unwrap_or(0));
        }
        ids
    }

    /// Runs full prompt prefill and autoregressive token generation, streaming
    /// each newly sampled token through `on_token(token_id, piece)`. Callbacks
    /// may be delayed and earlier pieces empty while UTF-8 or stop prefixes are
    /// buffered; concatenating pieces yields the returned text.
    ///
    /// Returning `false` from `on_token` cancels generation cleanly.
    ///
    /// # Security
    /// Enforces `MAX_PROMPT_BYTES` (`128 KiB`) and `GenParams::validate()` (`CWE-400`).
    pub fn generate<F>(
        &self,
        prompt: &str,
        params: &GenParams,
        on_token: F,
    ) -> Result<GenerationResult>
    where
        F: FnMut(u32, &str) -> bool,
    {
        params.validate()?;
        let prompt_ids = self.prompt_token_ids(prompt)?;
        self.generate_token_ids(prompt_ids, params, on_token)
    }

    /// Keeps the runtime's saved `speculative_decoding` setting for the next generations of this engine. The server
    /// calls it each time a request picks the engine, so a changed setting counts from the next request on.
    ///
    /// Security: the switch only chooses whether greedy answers are drafted and checked; the tokens stay the same.
    pub fn set_saved_speculation(&self, on: bool) {
        self.saved_speculation
            .store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// Speculation options of a generation that names none: `NEXUS_SPECULATIVE` when it is set, else the saved
    /// setting ([`Self::set_saved_speculation`]), else off.
    fn default_spec_options(&self) -> SpecOptions {
        SpecOptions::from_env_or_saved(
            self.saved_speculation
                .load(std::sync::atomic::Ordering::Relaxed),
        )
    }

    fn generate_token_ids<F>(
        &self,
        prompt_ids: Vec<u32>,
        params: &GenParams,
        mut on_token: F,
    ) -> Result<GenerationResult>
    where
        F: FnMut(u32, &str) -> bool,
    {
        if let Some(batch) = self
            .batcher
            .get()
            .filter(|_| !crate::json_constraint::installed())
        {
            // Served through the continuous-batching scheduler (`serving.rs`); same session logic, same tokens.
            // A `response_format` constraint is request-scoped on this thread, so those requests run here instead.
            params.validate()?;
            return batch.run(prompt_ids, params, on_token);
        }
        let mut session = self.begin_session(prompt_ids, params, self.default_spec_options())?;
        session.prefill(usize::MAX)?;
        while !session.is_done() {
            session.step(&mut on_token)?;
        }
        Ok(session.finish(&mut on_token))
    }

    /// SWP-R5: generates for a prompt whose first `stable` tokens will also start later prompts. The state right after
    /// those tokens is kept, and a kept state of an earlier, shorter prompt is continued, so only new tokens are read.
    /// Works for recurrent and hybrid models, whose state the prefix cache cannot share. The answer equals
    /// [`Self::generate`]'s for the same tokens; `cached_prompt_tokens` says how many were not read again.
    ///
    /// # Errors
    /// The same as [`Self::begin_session`].
    pub fn generate_with_snapshot(
        &self,
        prompt_ids: Vec<u32>,
        stable: usize,
        params: &GenParams,
    ) -> Result<GenerationResult> {
        let mut s = self.begin_session_inner(prompt_ids, params, SpecOptions::off(), false)?;
        // SECURITY: a state computed under a request adapter is another model's state; it is neither used nor kept.
        let share = s.state.adapter.is_none();
        let lock = || self.prefix_cache.lock().unwrap_or_else(|p| p.into_inner());
        if share {
            if let Some((n, st)) = lock().snapshots.lookup(&s.prompt_ids) {
                s.state = st;
                s.prefill_pos = n;
                s.cached_prefix_tokens = n;
            }
        }
        let stable = stable.min(s.prompt_ids.len().saturating_sub(1));
        if stable > s.prefill_pos {
            s.prefill(stable - s.prefill_pos)?;
            if share {
                lock().snapshots.insert(&s.prompt_ids[..stable], &s.state);
            }
        }
        while !s.prefill(usize::MAX)? {}
        let mut quiet = |_: u32, _: &str| true;
        while !s.is_done() {
            s.step(&mut quiet)?;
        }
        Ok(s.finish(&mut quiet))
    }

    /// Starts a stepwise generation [`GenSession`]. The serial `generate*` calls and the continuous-batching
    /// scheduler both drive this one implementation, so their token streams cannot diverge.
    /// Turns the prefix cache on (`entries` 1..=64, at most `max_tokens` cached prompt tokens in total) or off (`0`).
    /// In ephemeral mode it stays off whatever `entries` says.
    pub fn enable_prefix_cache(&self, entries: usize, max_tokens: usize) {
        let mut c = self.prefix_cache.lock().unwrap_or_else(|p| p.into_inner());
        // SECURITY: no prompt stays in memory after its answer in ephemeral mode (CWE-524, NIST SC-4).
        c.max_entries = if crate::fourth_mode_assurance::ephemeral_mode_enabled() {
            0
        } else {
            entries.min(64)
        };
        c.max_tokens = max_tokens.clamp(KV_PAGE_TOKENS, 1_048_576);
        if c.max_entries == 0 {
            c.entries.clear();
        }
    }

    /// BML-7: sizes the prefix cache of a served model for long agent sessions: the byte cap from the memory of the
    /// computer ([`server_prefix_cache_bytes`]) and a token cap of 131,072. `NEXUS_PREFIX_CACHE_MIB` and
    /// `NEXUS_PREFIX_CACHE_TOKENS` win when set. Does nothing while the cache is off. Library use keeps the small caps.
    #[doc(hidden)]
    pub fn size_prefix_cache_for_server(&self) {
        let weights = self.weight_bytes();
        let mut c = self.prefix_cache.lock().unwrap_or_else(|p| p.into_inner());
        if c.max_entries == 0 {
            return;
        }
        if std::env::var_os("NEXUS_PREFIX_CACHE_MIB").is_none() {
            c.max_bytes = server_prefix_cache_bytes(self.hardware.total_ram_bytes, weights);
        }
        if std::env::var_os("NEXUS_PREFIX_CACHE_TOKENS").is_none() {
            c.max_tokens = PREFIX_CACHE_SERVER_TOKENS;
        }
    }

    /// Bytes of all weights of the loaded model, from its manifest.
    fn weight_bytes(&self) -> u64 {
        // SECURITY: saturating sum; a manifest cannot overflow the comparisons made with it (CWE-190).
        self.file
            .manifest()
            .tensors
            .iter()
            .fold(0u64, |a, t| a.saturating_add(t.byte_len))
    }

    /// True when the prompt prefix cache is on for this engine.
    pub fn prefix_cache_enabled(&self) -> bool {
        self.prefix_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .max_entries
            > 0
    }

    /// NXDB-32: attaches a persistent prefix folder for this model (opt-in, `NEXUS_PREFIX_DISK_DIR`). Ignored while
    /// the prefix cache is off. The server attaches it right after loading; it is dropped for good when the
    /// weights, adapter or gate change (the prefix cache is cleared then).
    pub fn attach_prefix_disk(&self, disk: std::sync::Arc<crate::prefix_disk::PrefixDisk>) {
        let mut c = self.prefix_cache.lock().unwrap_or_else(|p| p.into_inner());
        if c.max_entries > 0 {
            c.disk = Some(disk);
        }
    }

    /// NXDB-32: counters of the persistent prefix folder, when one is attached.
    pub fn prefix_disk_stats(&self) -> Option<crate::prefix_disk::DiskStats> {
        let d = self
            .prefix_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .disk
            .clone();
        d.map(|d| d.stats())
    }

    /// NXDB-32: the longest whole-page prefix of `prompt` stored on disk, when it is longer than `have` tokens (what
    /// the RAM cache already gave), as KV caches truncated to that length. The file is size-capped and hash-checked
    /// by `prefix_disk`, its layers must match this model's layout and KV format, and **the first page is
    /// recomputed with the current weights and must match bit for bit**: any other model, weights precision or KV
    /// format is refused and the file deleted (NIST SI-7). The prefix-cache lock is not held while reading or
    /// recomputing. A served prefix is also added to the RAM cache.
    fn disk_prefix(
        &self,
        prompt: &[u32],
        have: usize,
    ) -> Option<(Vec<Option<KvLayerCache>>, usize)> {
        let disk = self
            .prefix_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .disk
            .clone()?;
        let (k, name) = disk.best(prompt, prompt.len().saturating_sub(1))?;
        if k <= have {
            return None;
        }
        let t0 = std::time::Instant::now();
        let loaded = match disk.load(&name) {
            Ok(l) => l,
            Err(_) => {
                disk.reject(&name);
                return None;
            }
        };
        let mut fresh = self.new_state().ok()?;
        let n = loaded.tokens.len();
        let fits = loaded.layers.len() == fresh.kv_caches.len() && n >= KV_PAGE_TOKENS && n >= k;
        let mut kv = Vec::with_capacity(loaded.layers.len());
        if fits {
            for (l, t) in loaded.layers.iter().zip(&fresh.kv_caches) {
                match (l, t) {
                    (None, None) => kv.push(None),
                    // SECURITY: `from_prefix` refuses a layer of another stride, KV format or scale group (CWE-345).
                    (Some(l), Some(tc)) => match tc.from_prefix(l, n) {
                        Ok(c) => kv.push(Some(c)),
                        Err(_) => break,
                    },
                    _ => break,
                }
            }
        }
        if !fits || kv.len() != loaded.layers.len() {
            disk.reject(&name);
            return None;
        }
        // SECURITY: recompute the first page with the current weights and compare exactly before trusting the rest.
        let same = self
            .forward_chain_opt(
                &loaded.tokens[..KV_PAGE_TOKENS],
                0,
                &mut fresh,
                false,
                false,
            )
            .is_ok()
            && fresh.kv_caches.iter().zip(&kv).all(|(a, b)| match (a, b) {
                (None, None) => true,
                (Some(a), Some(b)) => {
                    match (
                        a.decoded_rows(KV_PAGE_TOKENS),
                        b.decoded_rows(KV_PAGE_TOKENS),
                    ) {
                        (Some((ak, av)), Some((bk, bv))) => {
                            ak.iter().zip(&bk).all(|(x, y)| x.to_bits() == y.to_bits())
                                && av.iter().zip(&bv).all(|(x, y)| x.to_bits() == y.to_bits())
                        }
                        _ => false,
                    }
                }
                _ => false,
            });
        if !same {
            disk.reject(&name);
            return None;
        }
        disk.note_hit(&name, k, t0.elapsed().as_millis() as u64);
        let mut out = kv.clone();
        self.prefix_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .adopt(loaded.tokens, kv);
        for c in out.iter_mut().flatten() {
            c.truncate(k);
        }
        Some((out, k))
    }

    /// MPX-10: counters of lingering (hot) sessions of this model.
    pub fn linger_stats(&self) -> crate::linger::LingerStats {
        self.prefix_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .linger
            .stats()
    }

    /// KV page format used by sessions created from now on (see [`crate::kv_store`]).
    pub fn kv_store(&self) -> crate::kv_store::KvStore {
        crate::kv_store::KvStore::from_u8(self.kv_store.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// AR-07: whether new sessions free out-of-window pages of sliding-window layers.
    pub fn swa_reclaim(&self) -> bool {
        self.swa_reclaim.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// AR-07: turns sliding-window page freeing on or off for new sessions (existing sessions keep theirs).
    pub fn set_swa_reclaim(&self, on: bool) {
        self.swa_reclaim
            .store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// SWP-R6: the share of KV pages one decode step attends, percent; `0` means all of them (exact, the default).
    pub fn kv_page_select(&self) -> u8 {
        self.kv_page_select
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// SWP-R6: attends only the `percent` best KV pages per head in decode steps on long contexts (opt-in; it can
    /// change the answer). Values outside `5..=99` turn it off. Prompts are always read with full attention.
    pub fn set_kv_page_select(&self, percent: u8) {
        self.kv_page_select.store(
            crate::kv_page_select::normalise_percent(percent),
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    /// Selects the KV page format for new sessions (opt-in compression; existing sessions keep theirs).
    pub fn set_kv_store(&self, store: crate::kv_store::KvStore) {
        let old = self
            .kv_store
            .swap(store.as_u8(), std::sync::atomic::Ordering::Relaxed);
        if old != store.as_u8() {
            // LC-40: cached prefixes hold pages in the old format; a new session must get pages of the format it
            // asked for (memory accounting and the compressed store's guarantees), so drop them.
            let mut c = self.prefix_cache.lock().unwrap_or_else(|p| p.into_inner());
            c.entries.clear();
            c.snapshots.entries.clear();
        }
    }

    /// Prefix cache counters.
    pub fn prefix_cache_stats(&self) -> PrefixCacheStats {
        let mut cache = self.prefix_cache.lock().unwrap_or_else(|p| p.into_inner());
        // What was kept before the cache closed is dropped here at the latest.
        cache.close_if_needed();
        cache.stats()
    }

    /// UNX-RUN-05: the JSON guide for a session started while a `response_format` constraint is installed on this
    /// thread (`json_constraint::ConstraintGuard`), or `None`. The vocabulary's raw bytes are built per request.
    fn json_guide_for_request(&self) -> Option<crate::json_constraint::JsonGuide> {
        let schema = crate::json_constraint::installed_schema()?;
        let n = self.tokenizer.vocab_size();
        let vocab: Vec<Option<Box<[u8]>>> = (0..n as u32)
            .map(|id| {
                self.tokenizer
                    .constraint_bytes(id)
                    .map(Vec::into_boxed_slice)
            })
            .collect();
        Some(crate::json_constraint::JsonGuide {
            machine: crate::json_constraint::JsonMachine::new(schema),
            vocab: std::sync::Arc::new(vocab),
        })
    }

    pub fn begin_session<'e>(
        &'e self,
        prompt_ids: Vec<u32>,
        params: &GenParams,
        spec: SpecOptions,
    ) -> Result<GenSession<'e>> {
        self.begin_session_inner(prompt_ids, params, spec, true)
    }

    /// [`Self::begin_session`] with this session's own LoRA adapter (RCR-5): the session runs as if the adapter
    /// were installed, while other sessions on the same engine (and in the same batched pass) keep theirs. The
    /// prompt prefix cache is not used for it in either direction, since its KV differs from the base's.
    ///
    /// # Security
    /// The overlay was shape-checked against this base when it was built (`LoraOverlay::from_nxu` verifies the
    /// signature and base digest of an update first); it is shared read-only (`Arc`), never mutated here.
    pub fn begin_session_with_adapter<'e>(
        &'e self,
        prompt_ids: Vec<u32>,
        params: &GenParams,
        spec: SpecOptions,
        adapter: std::sync::Arc<crate::lora_overlay::LoraOverlay>,
    ) -> Result<GenSession<'e>> {
        let mut s = self.begin_session_inner(prompt_ids, params, spec, false)?;
        s.state.adapter = Some(adapter);
        Ok(s)
    }

    fn begin_session_inner<'e>(
        &'e self,
        prompt_ids: Vec<u32>,
        params: &GenParams,
        spec: SpecOptions,
        use_prefix_cache: bool,
    ) -> Result<GenSession<'e>> {
        params.validate()?;
        // RCR-5 part 2: an adapter scoped to this request (`RequestAdapterGuard`) becomes the session's own adapter;
        // its KV is then never shared through the prefix cache.
        let request_adapter = crate::adapter_library::request_adapter();
        let use_prefix_cache = use_prefix_cache && request_adapter.is_none();
        // SECURITY: an embedding model has no trained language-model head; generating from it gives garbage, so it
        // is refused by name (CWE-754).
        if self.embedding_spec().is_some() {
            return Err(RuntimeError::InvalidInput(
                "this is an embedding model: it turns text into vectors (use /v1/embeddings) and cannot chat".into(),
            ));
        }
        let stops = combined_stop_sequences(
            &self.file.manifest().tokenizer.stop_sequences,
            &params.stop_sequences,
        )?;
        let arch = &self.file.manifest().architecture;
        if prompt_ids.len() >= arch.max_seq_len {
            return Err(RuntimeError::InvalidInput(format!(
                "prompt length ({} tokens) exceeds model max_seq_len ({})",
                prompt_ids.len(),
                arch.max_seq_len
            )));
        }
        let mut state = self.new_state()?;
        state.adapter = request_adapter;
        // Prefix sharing: reuse whole KV pages of an earlier prompt that starts the same way (attention-only models;
        // an SSM state cannot be shared page-wise).
        let mut prefill_start = 0usize;
        // Also no prefix from disk and no shared fill once callers must be kept apart.
        let late_prefix_eligible = use_prefix_cache
            && state.ssm_states.iter().all(Option::is_none)
            && !self
                .prefix_cache
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .close_if_needed();
        if late_prefix_eligible {
            let hit = self
                .prefix_cache
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .lookup(&prompt_ids);
            if let Some((kv, k)) = hit {
                if kv.len() == state.kv_caches.len() {
                    state.kv_caches = kv;
                    state.tokens_processed = k;
                    prefill_start = k;
                }
            }
            // NXDB-32: a longer prefix kept on disk (after a restart, or evicted from RAM) beats recomputing it.
            if let Some((kv, k)) = self.disk_prefix(&prompt_ids, prefill_start) {
                if kv.len() == state.kv_caches.len() {
                    state.kv_caches = kv;
                    state.tokens_processed = k;
                    prefill_start = k;
                }
            }
        }
        // AR-20 instrumentation: track this session's cold fill (counters only).
        let prefix_flight = if late_prefix_eligible {
            self.prefix_cache
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .start_flight(&prompt_ids, prefill_start)
                .map(|id| FlightGuard { id, engine: self })
        } else {
            None
        };
        let prefix_flight = FlightSlot(prefix_flight);
        // Speculation is lossless only for deterministic greedy decoding (argmax) over an attention-only model
        // (SSM state cannot be rolled back). Anything else silently decodes plainly.
        // BSL-4 step 2a: a model whose only recurrent layers are Gated DeltaNet (Qwen3.5) may draft too when
        // `NEXUS_SPEC_RECURRENT=1`: its states are snapshotted per verified position and restored on a rejection.
        let attention_only = state.ssm_states.iter().all(Option::is_none);
        let spec_enabled = spec.enabled
            && params.temperature <= 0.0
            && (params.repetition_penalty - 1.0).abs() <= 1e-6
            && (attention_only || self.spec_recurrent_ok());
        // RCR-8: an early-exit draft needs at least one layer after the exit to differ from the full model.
        let layers_n = self.file.manifest().layers.len();
        // An early-exit draft runs the first layers on the live state, which a recurrent layer cannot undo.
        if early_exit_replaced(spec_enabled, attention_only, spec.early_exit) {
            // Said once per process: the person asked for one drafter and gets another. No model name, no prompt text.
            static SAID: std::sync::Once = std::sync::Once::new();
            SAID.call_once(|| eprintln!("{EARLY_EXIT_REPLACED_NOTE}"));
        }
        let early_exit = match (spec_enabled && attention_only, spec.early_exit) {
            (true, Some(n)) => {
                let exit = if n == 0 { (layers_n * 3 / 4).max(1) } else { n };
                // SECURITY: exit depth and draft length range-checked before use (CWE-20, CWE-400).
                if exit == 0 || exit >= layers_n {
                    return Err(RuntimeError::InvalidInput(format!(
                        "early-exit layers must be 1..{layers_n} for this model"
                    )));
                }
                spec.lookup.validate().map_err(RuntimeError::InvalidInput)?;
                Some((exit, spec.lookup.draft_m.min(MAX_EARLY_EXIT_DRAFT)))
            }
            _ => None,
        };
        // RCR-9: a width draft runs every layer on the live state, so it needs a state that can be cut back.
        let width = match (
            spec_enabled && attention_only && early_exit.is_none(),
            spec.width,
        ) {
            (true, Some(w)) => {
                spec.lookup.validate().map_err(RuntimeError::InvalidInput)?;
                WidthRun::new(
                    w,
                    arch.num_attention_heads,
                    arch.num_kv_heads,
                    spec.lookup.draft_m.min(MAX_EARLY_EXIT_DRAFT),
                )
                // MLA models have no key heads to cut, and a full-width "draft" would only repeat the real pass.
                .filter(|r| arch.variant.mla.is_none() && !r.plan.is_full_width)
            }
            _ => None,
        };
        // UNX-RUN-15 / N3: an attached draft model takes the drafting role when speculation is otherwise lossless
        // (greedy, no penalty, attention-only) and no explicit early-exit mode was asked for.
        let greedy_ok = params.temperature <= 0.0
            && (params.repetition_penalty - 1.0).abs() <= 1e-6
            && state.ssm_states.iter().all(Option::is_none);
        let draft_run = match (
            spec.allow_draft_model && greedy_ok && early_exit.is_none() && width.is_none(),
            self.draft_model(),
        ) {
            (true, Some(engine)) => {
                let st = engine.new_state()?;
                let m = if spec.enabled {
                    spec.lookup.draft_m
                } else {
                    DRAFT_MODEL_DEFAULT_K
                };
                Some(DraftRun {
                    engine,
                    state: st,
                    fed: Vec::new(),
                    k: m.clamp(1, MAX_EARLY_EXIT_DRAFT),
                })
            }
            _ => None,
        };
        // BSL-1 (Basalt plan): `NEXUS_SPECULATIVE=suffix` swaps the linear-scan drafter for the indexed suffix drafter.
        let use_suffix = spec_enabled
            && early_exit.is_none()
            && spec.width.is_none()
            && draft_run.is_none()
            && crate::spec_suffix::selected();
        // BSL-4 step 2b: `NEXUS_SPECULATIVE=mtp` drafts with the model's own MTP block when it has one (else plain).
        let use_mtp = spec_enabled
            && early_exit.is_none()
            && spec.width.is_none()
            && draft_run.is_none()
            && mtp_selected();
        let mtp = if use_mtp && self.mtp_layer().is_some() {
            let m = spec.lookup.draft_m;
            // SECURITY: draft length range-checked (CWE-20, CWE-400).
            if m == 0 || m > crate::speculative::PROMPT_LOOKUP_MAX_DRAFT_M {
                return Err(RuntimeError::InvalidInput(
                    "draft length out of range".into(),
                ));
            }
            state.hidden_tap = Some(Default::default());
            // BSL-3: opt-in chance-binned windows, seeded with this model's measured widths (RTM-6 table).
            let policy = crate::spec_chance::enabled().then(|| {
                let costs = self.width_costs.lock().unwrap_or_else(|p| p.into_inner());
                crate::spec_chance::ChancePolicy::with_costs(&costs)
            });
            Some(MtpRun {
                state: self.mtp_new_state()?,
                pending: Default::default(),
                entries: 0,
                last: None,
                k: m,
                policy,
                chances: Vec::new(),
            })
        } else {
            None
        };
        let draft_m = spec.lookup.draft_m;
        let drafter = if spec_enabled
            && early_exit.is_none()
            && spec.width.is_none()
            && draft_run.is_none()
            && !use_suffix
            && !use_mtp
        {
            Some(PromptLookupDrafter::new(spec.lookup).map_err(RuntimeError::InvalidInput)?)
        } else {
            None
        };
        let suffix = if use_suffix {
            // SECURITY: draft length range-checked (CWE-20, CWE-400).
            if draft_m == 0 || draft_m > crate::speculative::PROMPT_LOOKUP_MAX_DRAFT_M {
                return Err(RuntimeError::InvalidInput(
                    "draft length out of range".into(),
                ));
            }
            Some(crate::spec_suffix::SuffixRun {
                drafter: crate::spec_suffix::SuffixDrafter::new(),
                // BSL-2: opt-in match-length policy, seeded with this model's measured widths (RTM-6 table).
                policy: crate::spec_suffix::policy_enabled().then(|| {
                    crate::spec_suffix::BucketPolicy::with_costs(
                        &self.width_costs.lock().unwrap_or_else(|p| p.into_inner()),
                    )
                }),
                max_k: draft_m,
            })
        } else {
            None
        };
        let max_gen = params
            .max_tokens
            .min(arch.max_seq_len.saturating_sub(prompt_ids.len()));
        Ok(GenSession {
            engine: self,
            params: params.clone(),
            history: prompt_ids.clone(),
            prompt_ids,
            state,
            sampler: Sampler::new(params.seed),
            output: OutputBuffer::new_owned(stops),
            decoder: self.tokenizer.stream_decoder(),
            start: Instant::now(),
            ttft_ms: 0.0,
            finish_reason: "length".to_string(),
            matched_stop: false,
            prefill_pos: prefill_start,
            // NR-9: the construction-time prefix match (RAM/disk) is the first source of cached prompt tokens.
            cached_prefix_tokens: prefill_start,
            last_logits: Vec::new(),
            step: 0,
            max_gen,
            done: false,
            // RTM-6: opt-in adaptive draft length, only with the prompt-lookup drafter.
            // RTM-6 (2026-12-12): seeded with the widths earlier sessions of this model measured.
            draft_tuner: (drafter.is_some() && crate::spec_adaptive::enabled()).then(|| {
                crate::spec_adaptive::DraftTuner::with_costs(
                    &self.width_costs.lock().unwrap_or_else(|p| p.into_inner()),
                )
            }),
            drafter,
            suffix,
            mtp,
            width,
            early_exit,
            draft_run,
            spec_report: SpecReport::default(),
            prefix_offered: false,
            prefix_key: None,
            late_prefix: late_prefix_eligible && prefill_start == 0,
            prefix_flight,
            first_chunk_seen: false,
            flight_waits: 0,
            confidence: Default::default(),
            image_spans: Vec::new(),
            pending_inject: Vec::new(),
            pending_inject_images: Vec::new(),
            injected: 0,
            ended_on_stop_token: false,
            answer_budget: max_gen,
            answer_start: 0,
            pending_answer_mark: None,
            min_think: 0,
            max_think: 0,
            think_caps: 0,
            think_markers: self.tokenizer.think_markers(),
            in_think: false,
            think_tokens: 0,
            think_extensions: 0,
            forced: std::collections::VecDeque::new(),
            logit_bias: Vec::new(),
            json: self.json_guide_for_request(),
            live_updates: 0,
            base_params: params.clone(),
            compact: None,
            compact_left: 0,
            compactions: 0,
        })
    }

    /// Starts a [`GenSession`] whose prompt holds image soft-token runs (`spans`, sorted, inside the prompt,
    /// non-overlapping). The ids at those positions are placeholders; prefill feeds the span embeddings instead.
    /// The prefix cache and the batching scheduler are not used for such prompts (placeholder ids are the same for
    /// every image, so a cached prefix could belong to another picture).
    ///
    /// # Security
    /// Spans are checked against the prompt bounds and the model width before any work (`CWE-20`, `CWE-125`).
    pub fn begin_session_with_images<'e>(
        &'e self,
        prompt_ids: Vec<u32>,
        spans: Vec<ImageSpan>,
        params: &GenParams,
        spec: SpecOptions,
    ) -> Result<GenSession<'e>> {
        let hs = self.file.manifest().architecture.hidden_size;
        let mut last_end = 0usize;
        for sp in &spans {
            let end = sp.start.checked_add(sp.embeds.len());
            if sp.embeds.is_empty()
                || sp.start < last_end
                || end.is_none_or(|e| e > prompt_ids.len())
                || sp.embeds.iter().any(|e| e.len() != hs)
            {
                return Err(RuntimeError::InvalidInput(
                    "image spans do not fit the prompt".into(),
                ));
            }
            last_end = end.unwrap_or(0);
        }
        let use_cache = spans.is_empty();
        let mut session = self.begin_session_inner(prompt_ids, params, spec, use_cache)?;
        if !use_cache {
            session.prefix_offered = true; // never insert an image prompt into the prefix cache
                                           // BSL-17 (opt-in): key the prompt by its pictures' content, so a follow-up with the same pictures reuses
                                           // their KV rows. Same gates as text prompts (attention-only, no adapter) plus a fresh session.
            if crate::prefix_media::enabled()
                && self.prefix_cache_enabled()
                && session.state.ssm_states.iter().all(Option::is_none)
                && session.state.adapter.is_none()
                && session.prefill_pos == 0
            {
                self.media_prefix_attach(&mut session, &spans);
            }
        }
        session.image_spans = spans;
        Ok(session)
    }

    /// BSL-17: builds the media key of `session`'s prompt and attaches the longest cached prefix that does not end
    /// inside a picture. On any refusal (short span, odd ids) the session stays a plain uncached image prompt.
    ///
    /// # Security
    /// Pictures are matched by a SHA-256 of their exact rows (`prefix_media`), the match is cut back to whole
    /// pictures and whole pages, and pages are copies of immutable shared pages (CWE-345, CWE-664, CWE-362).
    fn media_prefix_attach(&self, session: &mut GenSession<'_>, spans: &[ImageSpan]) {
        let views: Vec<crate::prefix_media::SpanView<'_>> = spans
            .iter()
            .map(|s| crate::prefix_media::SpanView {
                start: s.start,
                embeds: &s.embeds,
                grid: s.grid,
                deepstack: &s.deepstack,
            })
            .collect();
        let Some(key) = crate::prefix_media::media_key(&session.prompt_ids, &views) else {
            return;
        };
        let ranges: Vec<(usize, usize)> = spans
            .iter()
            .map(|s| (s.start, s.start + s.embeds.len()))
            .collect();
        let mut cache = self.prefix_cache.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((mut kv, k)) = cache.lookup_aligned(&key, 1) {
            let used = crate::prefix_media::snap_to_spans(k, &ranges, 1);
            cache.media_adjust(k, used);
            if used > 0 && kv.len() == session.state.kv_caches.len() {
                for c in kv.iter_mut().flatten() {
                    c.truncate(used);
                }
                session.state.kv_caches = kv;
                session.state.tokens_processed = used;
                session.prefill_pos = used;
                // NR-9: record the picture-prefix hit (whole-page, whole-picture cut) as cached prompt tokens.
                session.cached_prefix_tokens = session.cached_prefix_tokens.max(used);
            }
        }
        drop(cache);
        session.prefix_key = Some(key);
        session.prefix_offered = false;
    }

    /// Formats `messages` via the embedded chat template and runs [`Self::generate`].
    pub fn generate_chat<F>(
        &self,
        messages: &[ChatMessageInput],
        params: &GenParams,
        on_token: F,
    ) -> Result<GenerationResult>
    where
        F: FnMut(u32, &str) -> bool,
    {
        params.validate()?;
        let prompt_ids = self.chat_prompt_token_ids(messages)?;
        self.generate_token_ids(prompt_ids, params, on_token)
    }

    /// Chat generation with pictures (NRT-1): `images` holds `(ordinal, picture)` pairs, where `ordinal` counts the
    /// non-system messages from 0, in message order. Each picture is encoded by the model's native vision encoder
    /// and placed ahead of that message's text. With no images this is exactly [`Self::generate_chat`].
    ///
    /// # Errors
    /// The model has no vision encoder or no image-capable chat format, a picture names a message that does not
    /// exist, or more than [`MAX_CHAT_IMAGES`] pictures are sent (CWE-400).
    pub fn generate_chat_images<F>(
        &self,
        messages: &[ChatMessageInput],
        images: &[(usize, crate::image_codec::Rgb)],
        params: &GenParams,
        mut on_token: F,
    ) -> Result<GenerationResult>
    where
        F: FnMut(u32, &str) -> bool,
    {
        if images.is_empty() {
            return self.generate_chat(messages, params, on_token);
        }
        params.validate()?;
        let (ids, spans) = self.chat_prompt_with_images(messages, images)?;
        let mut session =
            self.begin_session_with_images(ids, spans, params, self.default_spec_options())?;
        session.prefill(usize::MAX)?;
        while !session.is_done() {
            session.step(&mut on_token)?;
        }
        Ok(session.finish(&mut on_token))
    }

    /// Token ids and encoded image spans for a chat with pictures (see [`Self::generate_chat_images`]).
    pub fn chat_prompt_with_images(
        &self,
        messages: &[ChatMessageInput],
        images: &[(usize, crate::image_codec::Rgb)],
    ) -> Result<(Vec<u32>, Vec<ImageSpan>)> {
        if images.len() > MAX_CHAT_IMAGES {
            return Err(RuntimeError::InvalidInput(format!(
                "at most {MAX_CHAT_IMAGES} images are accepted per request"
            )));
        }
        if self.image_tokens().is_none() {
            return Err(RuntimeError::InvalidInput(
                "this model has no vision encoder; it cannot read images".into(),
            ));
        }
        // Size gates run before any image is encoded (same caps as text prompts, CWE-400).
        self.chat_prompt_token_ids(messages)?;
        let turns = messages
            .iter()
            .filter(|m| !m.role.eq_ignore_ascii_case("system"))
            .count();
        let mut counts = vec![0usize; turns];
        for (ord, _) in images {
            *counts.get_mut(*ord).ok_or_else(|| {
                RuntimeError::InvalidInput(
                    "an image belongs to a message that does not exist".into(),
                )
            })? += 1;
        }
        // Images in message order (stable for several pictures in one message); each picture's token count (fixed,
        // or from its size for dynamic-resolution towers) is known before encoding.
        let mut ordered: Vec<&(usize, crate::image_codec::Rgb)> = images.iter().collect();
        ordered.sort_by_key(|(ord, _)| *ord);
        // PRC-13 Gemma 3 pan-and-scan (opt-in, NEXUS_GEMMA3_PAN_AND_SCAN=1): each wide or tall picture is followed by
        // up to 4 crops of itself, each encoded as a picture of its own (`vision_pan_scan.rs`).
        let pas = crate::vision_pan_scan::enabled()
            && matches!(self.vision_tower()?, VisionTower::Siglip(_))
            && self.file.manifest().architecture.family == "gemma3";
        let mut crop_counts = Vec::new();
        let mut expanded: Vec<std::borrow::Cow<'_, crate::image_codec::Rgb>> =
            Vec::with_capacity(ordered.len());
        for (_, img) in &ordered {
            expanded.push(std::borrow::Cow::Borrowed(img));
            if pas {
                // SECURITY: at most MAX_CROPS crops per picture, so at most 5 x MAX_CHAT_IMAGES pictures (CWE-400).
                let crops = crate::vision_pan_scan::crops(img)
                    .map_err(|e| RuntimeError::InvalidInput(e.into()))?;
                crop_counts.push(crops.len());
                expanded.extend(crops.into_iter().map(std::borrow::Cow::Owned));
            }
        }
        let n_tokens: Vec<usize> = expanded
            .iter()
            .map(|img| self.image_token_count(img))
            .collect::<Result<_>>()?;
        let encoded = if pas {
            self.tokenizer
                .encode_chat_with_images_pas(messages, &counts, &n_tokens, &crop_counts)
        } else {
            self.tokenizer
                .encode_chat_with_images(messages, &counts, &n_tokens)
        };
        let (mut ids, starts) = encoded.ok_or_else(|| {
            RuntimeError::InvalidInput("this model's chat format has no image markers".into())
        })?;
        if starts.len() != expanded.len() {
            return Err(RuntimeError::Format(
                "image marker count does not match the images".into(),
            ));
        }
        let mut spans = Vec::with_capacity(expanded.len());
        for ((start, img), n) in starts.into_iter().zip(expanded).zip(n_tokens) {
            let (embeds, grid, deepstack) = self.encode_image_full(&img)?;
            // SECURITY: the placeholder run and the encoder output must agree exactly (CWE-20).
            if embeds.len() != n {
                return Err(RuntimeError::Format(
                    "picture token count does not match its placeholders".into(),
                ));
            }
            self.pixtral_mark_breaks(&mut ids, start, &img)?;
            spans.push(ImageSpan {
                start,
                embeds,
                grid,
                deepstack,
            });
        }
        Ok((ids, spans))
    }

    /// Whether this model reads audio natively (it was loaded with an audio projector, NRT-8).
    pub fn has_audio_encoder(&self) -> bool {
        self.file.manifest().architecture.variant.audio.is_some()
    }

    /// The audio tower, built on first use (NRT-8).
    fn audio_tower(&self) -> Result<&crate::audio_gemma3n::AudioTower> {
        let arch = &self.file.manifest().architecture;
        let spec = arch.variant.audio.as_ref().ok_or_else(|| {
            RuntimeError::InvalidInput(
                "this model has no audio encoder; it cannot listen to audio".into(),
            )
        })?;
        let enc = self.audio.get_or_init(|| {
            crate::audio_gemma3n::AudioTower::load(&self.file, spec, arch.hidden_size)
                .map_err(|e| e.to_string())
        });
        enc.as_ref().map_err(|e| RuntimeError::Format(e.clone()))
    }

    /// Soft tokens a clip of `n_samples` 16 kHz samples becomes (Voxtral: 375 per started 30 s window).
    pub fn audio_token_count(&self, n_samples: usize) -> Result<usize> {
        self.audio_tower()?.token_count(n_samples)
    }

    /// Encodes 16 kHz mono samples with the model's native audio encoder into soft tokens of the text width
    /// (NRT-8). The encoder is built on first use and kept for the life of the engine.
    ///
    /// # Errors
    /// No audio encoder, an empty, too long or non-finite clip, or malformed encoder tensors (fail closed).
    pub fn encode_audio(&self, samples: &[f32]) -> Result<Vec<Vec<f32>>> {
        // NNS-11: identical 30 s windows (same log-mel values) reuse their tokens when the reuse caches are on.
        self.audio_tower()?
            .encode_cached(samples, Some(&self.reuse_audio))
    }

    /// The log-mel features the audio encoder computes for `samples` (`n_mels x frames`, row-major), for tests.
    pub fn audio_features(&self, samples: &[f32]) -> Result<(Vec<f32>, usize)> {
        self.audio_tower()?.features(samples)
    }

    /// Chat generation with audio (NRT-8): `clips` holds `(ordinal, samples)` pairs (16 kHz mono), where `ordinal`
    /// counts the non-system messages from 0. Each clip is encoded natively and placed ahead of that message's
    /// text (`[BEGIN_AUDIO]` + soft tokens). With no clips this is exactly [`Self::generate_chat`].
    ///
    /// # Errors
    /// The model has no audio encoder, a clip names a message that does not exist, a clip is empty or too long,
    /// or more than [`MAX_CHAT_AUDIO`] clips are sent (CWE-400).
    pub fn generate_chat_audio<F>(
        &self,
        messages: &[ChatMessageInput],
        clips: &[(usize, Vec<f32>)],
        params: &GenParams,
        mut on_token: F,
    ) -> Result<GenerationResult>
    where
        F: FnMut(u32, &str) -> bool,
    {
        if clips.is_empty() {
            return self.generate_chat(messages, params, on_token);
        }
        params.validate()?;
        let (ids, spans) = self.chat_prompt_with_audio(messages, clips)?;
        let mut session =
            self.begin_session_with_images(ids, spans, params, self.default_spec_options())?;
        session.prefill(usize::MAX)?;
        while !session.is_done() {
            session.step(&mut on_token)?;
        }
        Ok(session.finish(&mut on_token))
    }

    /// Chat generation with pictures or audio clips (NRT-1, NRT-8): audio goes to [`Self::generate_chat_audio`],
    /// pictures to [`Self::generate_chat_images`]. One request carries one kind: mixing is refused (no model this
    /// runtime implements reads both, CWE-20).
    pub fn generate_chat_media<F>(
        &self,
        messages: &[ChatMessageInput],
        pictures: &[(usize, crate::image_codec::Rgb)],
        clips: &[(usize, Vec<f32>)],
        params: &GenParams,
        on_token: F,
    ) -> Result<GenerationResult>
    where
        F: FnMut(u32, &str) -> bool,
    {
        match (pictures.is_empty(), clips.is_empty()) {
            (_, true) => self.generate_chat_images(messages, pictures, params, on_token),
            (true, false) => self.generate_chat_audio(messages, clips, params, on_token),
            (false, false) => Err(RuntimeError::InvalidInput(
                "a request may carry pictures or audio, not both".into(),
            )),
        }
    }

    /// Token ids and encoded audio spans for a chat with audio clips (see [`Self::generate_chat_audio`]). The spans
    /// reuse the picture span machinery: causal embeddings fed in place of placeholder ids.
    pub fn chat_prompt_with_audio(
        &self,
        messages: &[ChatMessageInput],
        clips: &[(usize, Vec<f32>)],
    ) -> Result<(Vec<u32>, Vec<ImageSpan>)> {
        if clips.len() > MAX_CHAT_AUDIO {
            return Err(RuntimeError::InvalidInput(format!(
                "at most {MAX_CHAT_AUDIO} audio clips are accepted per request"
            )));
        }
        if !self.has_audio_encoder() {
            return Err(RuntimeError::InvalidInput(
                "this model has no audio encoder; it cannot listen to audio".into(),
            ));
        }
        // Size gates run before any clip is encoded (same caps as text prompts, CWE-400).
        self.chat_prompt_token_ids(messages)?;
        let turns = messages
            .iter()
            .filter(|m| !m.role.eq_ignore_ascii_case("system"))
            .count();
        let mut counts = vec![0usize; turns];
        for (ord, _) in clips {
            *counts.get_mut(*ord).ok_or_else(|| {
                RuntimeError::InvalidInput(
                    "an audio clip belongs to a message that does not exist".into(),
                )
            })? += 1;
        }
        let mut ordered: Vec<&(usize, Vec<f32>)> = clips.iter().collect();
        ordered.sort_by_key(|(ord, _)| *ord);
        let n_tokens: Vec<usize> = ordered
            .iter()
            .map(|(_, pcm)| self.audio_token_count(pcm.len()))
            .collect::<Result<_>>()?;
        let (ids, starts) = self
            .tokenizer
            .encode_chat_with_audio(messages, &counts, &n_tokens)
            .ok_or_else(|| {
                RuntimeError::InvalidInput("this model's chat format has no audio markers".into())
            })?;
        if starts.len() != clips.len() {
            return Err(RuntimeError::Format(
                "audio marker count does not match the clips".into(),
            ));
        }
        let mut spans = Vec::with_capacity(clips.len());
        for ((start, (_, pcm)), n) in starts.into_iter().zip(ordered).zip(n_tokens) {
            let embeds = self.encode_audio(pcm)?;
            // SECURITY: the placeholder run and the encoder output must agree exactly (CWE-20).
            if embeds.len() != n {
                return Err(RuntimeError::Format(
                    "audio token count does not match its placeholders".into(),
                ));
            }
            spans.push(ImageSpan {
                start,
                embeds,
                grid: None,
                deepstack: Vec::new(),
            });
        }
        Ok((ids, spans))
    }

    /// Gemma 2/3 sandwich norm: when the layer has `role`, `out = rmsnorm(out)` before the residual add (MA-23).
    /// Gemma 4 layer output scale for a batch of residual streams: one scalar times each whole stream, exactly as
    /// the end of a layer in `forward_token_layers`. A malformed scale tensor fails closed (`CWE-20`).
    fn apply_out_scale(&self, layer: &LayerDescriptor, hidden: &mut [Vec<f32>]) -> Result<()> {
        if let Some(name) = layer.tensors.get("out_scale") {
            let scale = self.get_norm(name)?;
            if scale.len() != 1 || !scale[0].is_finite() {
                return Err(RuntimeError::Format(format!(
                    "invalid layer output scale in layer {}",
                    layer.index
                )));
            }
            hidden.iter_mut().flatten().for_each(|h| *h *= scale[0]);
        }
        Ok(())
    }

    fn apply_post_norm(
        &self,
        layer: &LayerDescriptor,
        role: &str,
        out: &mut [f32],
        scratch: &mut [f32],
    ) -> Result<()> {
        if let Some(name) = layer.tensors.get(role) {
            let w = self.get_norm(name)?;
            rmsnorm(
                out,
                w,
                self.file.manifest().architecture.rms_norm_eps,
                scratch,
            )?;
            out.copy_from_slice(scratch);
        }
        Ok(())
    }

    /// Adds the bias of `role` to `out` when the layer has one; a bias of the wrong length is refused (CWE-20).
    fn add_bias(&self, layer: &LayerDescriptor, role: &str, out: &mut [f32]) -> Result<()> {
        if let Some(name) = layer.tensors.get(role) {
            let b = self.get_norm(name)?;
            if b.len() != out.len() {
                return Err(RuntimeError::Format(format!(
                    "{role} length {} does not match width {} in layer {}",
                    b.len(),
                    out.len(),
                    layer.index
                )));
            }
            out.iter_mut().zip(b).for_each(|(o, b)| *o += *b);
        }
        Ok(())
    }

    /// Refuses a position the active RoPE factors are not valid for (LongRoPE short factors, MA-22).
    pub(crate) fn check_rope_limit(&self, pos: usize) -> Result<()> {
        if let Some(limit) = self.rope_ctx_limit {
            if pos >= limit {
                return Err(RuntimeError::InvalidInput(format!(
                    "sequence position {pos} is past the {limit}-token context of this model's short RoPE factors; \
                     start the runtime with NEXUS_ROPE_LONG=1 to use its long-context factors"
                )));
            }
        }
        Ok(())
    }

    /// Rows of the LM head. A head may have FEWER rows than the tokenizer (Ollama's Gemma 3 lists the image
    /// placeholder `<image_soft_token>` as token 262144 while the embedding and head keep 262144 rows): those ids are
    /// input-only and can never be generated. A head with MORE rows than the vocabulary is refused (CWE-125).
    fn lm_head_rows(&self, lm_head_name: &str, vocab_size: usize) -> Result<usize> {
        let rows = self.tensor_out_rows(lm_head_name)?;
        if rows == 0 || rows > vocab_size {
            return Err(RuntimeError::Format(format!(
                "LM head '{lm_head_name}' has {rows} rows for a vocabulary of {vocab_size}"
            )));
        }
        Ok(rows)
    }

    fn get_norm(&self, tensor_name: &str) -> Result<&[f32]> {
        self.norm_cache
            .get(tensor_name)
            .map(Vec::as_slice)
            .ok_or_else(|| RuntimeError::Format(format!("missing norm tensor '{tensor_name}'")))
    }

    /// `sigmoid(w . x)` for a layer with a shared-expert gate vector (`shared.gate_inp`), else `1.0`.
    ///
    /// # Security
    /// The vector length must equal the input length (CWE-125).
    fn shared_expert_gate(&self, layer: &LayerDescriptor, x: &[f32]) -> Result<f32> {
        let Some(name) = layer.tensors.get("shared.gate_inp") else {
            return Ok(1.0);
        };
        let w = self.get_norm(name)?;
        if w.len() != x.len() {
            return Err(RuntimeError::Format(format!(
                "shared expert gate in layer {} has {} values, expected {}",
                layer.index,
                w.len(),
                x.len()
            )));
        }
        let d: f32 = w.iter().zip(x).map(|(a, b)| a * b).sum();
        Ok(1.0 / (1.0 + (-d).exp()))
    }

    fn tensor_out_rows(&self, tensor_name: &str) -> Result<usize> {
        let entry = self.file.tensor_entry(tensor_name).ok_or_else(|| {
            RuntimeError::Format(format!("missing required tensor '{tensor_name}'"))
        })?;
        if entry.shape.len() != 2 || entry.shape[0] == 0 {
            return Err(RuntimeError::Format(format!(
                "expected 2D tensor for '{tensor_name}', got shape {:?}",
                entry.shape
            )));
        }
        Ok(entry.shape[0])
    }
}

/// Extends head logits to the full vocabulary with `-inf` for the ids the head has no row for, after any scaling or
/// soft-cap, so sampling can never pick them (and a soft-cap cannot turn `-inf` into a finite value).
fn pad_unproducible_logits(logits: &mut Vec<f32>, vocab_size: usize) {
    if logits.len() < vocab_size {
        logits.resize(vocab_size, f32::NEG_INFINITY);
    }
}

/// UNX-RUN-15 / N3: draft tokens per round when a draft model is attached and `NEXUS_SPECULATIVE` is not set.
pub const DRAFT_MODEL_DEFAULT_K: usize = 4;

/// UNX-RUN-15 / NXLLM N3: one session's view of an attached draft model: its own KV state and the tokens that
/// state holds. Every round it catches up with the session's history (batched), proposes up to `k` greedy tokens,
/// then cuts its KV back to the history so rejected drafts leave nothing behind.
#[derive(Clone)]
struct DraftRun {
    engine: std::sync::Arc<NexusEngine>,
    state: InferenceState,
    /// The token ids the draft KV currently holds (positions `0..fed.len()`).
    fed: Vec<u32>,
    /// Most draft tokens per round (1..=[`MAX_EARLY_EXIT_DRAFT`]).
    k: usize,
}

impl DraftRun {
    /// Proposes up to `min(k, remaining)` draft tokens following `history`.
    ///
    /// # Security
    /// Draft ids come from the draft's own logits over a vocabulary checked equal to the target's at attach time,
    /// and are verified by the target before use (CWE-20); counts are bounded by `k` (CWE-400); the draft KV is cut
    /// back on every path, including errors (CWE-664).
    fn propose(&mut self, history: &[u32], remaining: usize) -> Result<Vec<u32>> {
        let n = self.k.min(remaining);
        if n == 0 || history.is_empty() {
            return Ok(Vec::new());
        }
        let max_seq = self.engine.file.manifest().architecture.max_seq_len;
        // Keep only what still matches the history (a rollback or an edit may have changed the tail).
        let common = self
            .fed
            .iter()
            .zip(history)
            .take_while(|(a, b)| a == b)
            .count();
        let common = common.min(history.len() - 1);
        self.cut(common);
        let end = history.len();
        if end + n >= max_seq {
            return Ok(Vec::new());
        }
        // Catch up with the history in batched chunks; only the last item needs logits.
        let mut logits: Vec<f32> = Vec::new();
        let mut p = common;
        let result = (|| -> Result<Vec<u32>> {
            while p < end {
                let stop = (p + crate::MAX_BATCH_ITEMS).min(end);
                let items: Vec<BatchToken> = (p..stop)
                    .map(|q| BatchToken {
                        state: 0,
                        token: history[q],
                        pos: q,
                        want_logits: q + 1 == end,
                    })
                    .collect();
                let mut states = [&mut self.state];
                let out = self.engine.forward_batch(&mut states, &items)?;
                if let Some(Some(l)) = out.into_iter().last() {
                    logits = l;
                }
                self.fed.extend_from_slice(&history[p..stop]);
                p = stop;
            }
            let mut drafts = Vec::with_capacity(n);
            for i in 0..n {
                let Some(best) = argmax_finite(&logits) else {
                    break;
                };
                let t = best as u32;
                drafts.push(t);
                if i + 1 < n {
                    logits = self.engine.forward_token(t, end + i, &mut self.state)?;
                }
            }
            Ok(drafts)
        })();
        // The draft rows beyond the history are dropped whatever happened.
        let keep = self.fed.len();
        self.cut(keep);
        result
    }

    /// Cuts the draft KV (and the record of fed tokens) to the first `len` positions.
    fn cut(&mut self, len: usize) {
        for kv in self.state.kv_caches.iter_mut().flatten() {
            kv.truncate(len);
        }
        self.fed.truncate(len);
        self.state.tokens_processed = len;
    }
}

/// Index of the largest finite value (ties keep the first), `None` when nothing is finite.
fn argmax_finite(v: &[f32]) -> Option<usize> {
    v.iter()
        .enumerate()
        .filter(|(_, x)| x.is_finite())
        .fold(None, |acc: Option<(usize, f32)>, (i, &x)| match acc {
            Some((_, bx)) if bx >= x => acc,
            _ => Some((i, x)),
        })
        .map(|(i, _)| i)
}

/// Speculative-decoding options (prompt-lookup or early-exit drafting, greedy verification).
#[derive(Debug, Clone)]
pub struct SpecOptions {
    /// Master switch. Off by default; `NEXUS_SPECULATIVE=prompt-lookup` or `early-exit` turns it on.
    pub enabled: bool,
    /// Drafter configuration (n-gram key length and draft length; the draft length also bounds early-exit drafts).
    pub lookup: PromptLookupConfig,
    /// RCR-8 cube folding: draft with the model's own first `n` layers (an early exit through the final norm and
    /// LM head) instead of n-gram lookup, then verify with the full depth. `Some(0)` picks three quarters of the
    /// depth; a value outside `1..layers` is refused when the session starts. `None` keeps prompt lookup.
    pub early_exit: Option<usize>,
    /// RCR-9: draft with this model at reduced width (`NEXUS_SPECULATIVE=width`); full width verifies every token.
    pub width: Option<WidthDraftOptions>,
    /// UNX-RUN-15 / N3: draft with the engine's attached `draft-model` component when one is attached (attaching it
    /// is the opt-in). `false` for paths that cannot verify multi-token plans (the batching scheduler).
    pub allow_draft_model: bool,
}

impl SpecOptions {
    /// Speculation off.
    pub fn off() -> Self {
        Self {
            enabled: false,
            lookup: PromptLookupConfig::default(),
            early_exit: None,
            width: None,
            allow_draft_model: false,
        }
    }

    /// RCR-8: self-speculative drafting from the first `exit_layers` layers (`0` = three quarters of the depth),
    /// `draft` tokens per round (at most [`MAX_EARLY_EXIT_DRAFT`]), greedy verification by the full model.
    pub fn early_exit(exit_layers: usize, draft: usize) -> Self {
        let lookup = PromptLookupConfig {
            draft_m: draft,
            ..PromptLookupConfig::default()
        };
        Self {
            enabled: true,
            lookup,
            early_exit: Some(exit_layers),
            width: None,
            allow_draft_model: false,
        }
    }

    /// RCR-9: self-speculative drafting at reduced width, `draft` tokens per round (at most
    /// [`MAX_EARLY_EXIT_DRAFT`]), greedy verification by the full-width model.
    pub fn width_draft(width: WidthDraftOptions, draft: usize) -> Self {
        Self {
            enabled: true,
            lookup: PromptLookupConfig {
                draft_m: draft,
                ..PromptLookupConfig::default()
            },
            early_exit: None,
            width: Some(width),
            allow_draft_model: false,
        }
    }

    /// Reads `NEXUS_SPECULATIVE` (`prompt-lookup`, `suffix`, `early-exit`, `mtp` or `width` enables; anything else is off) and
    /// the optional `NEXUS_SPEC_NGRAM` / `NEXUS_SPEC_DRAFT` bounds (invalid values keep the defaults, `CWE-20`).
    pub fn from_env() -> Self {
        Self::from_env_or_saved(false)
    }

    /// [`Self::from_env`], with the runtime's saved `speculative_decoding` setting deciding while
    /// `NEXUS_SPECULATIVE` is not set: `saved_on` then means prompt lookup.
    pub fn from_env_or_saved(saved_on: bool) -> Self {
        let env = std::env::var("NEXUS_SPECULATIVE").ok();
        let mode = speculation_mode(env.as_deref(), saved_on);
        // BSL-1: `suffix` is prompt lookup with the indexed suffix drafter (crate::spec_suffix).
        // BSL-4 step 2b: `mtp` drafts with the model's own multi-token-prediction block (Qwen3.5).
        // RCR-9: `width` drafts with this model at reduced width.
        let enabled = matches!(
            mode,
            "prompt-lookup" | "early-exit" | "suffix" | "mtp" | "width"
        );
        let mut lookup = PromptLookupConfig::default();
        let get = |k: &str| {
            std::env::var(k)
                .ok()
                .and_then(|v| v.trim().parse::<usize>().ok())
        };
        if let Some(n) = get("NEXUS_SPEC_NGRAM") {
            lookup.ngram_n = n;
        }
        // RCR-8: early-exit drafts are costlier than lookups, so their default round is shorter (4).
        let early_exit = (mode == "early-exit").then(|| get("NEXUS_SPEC_EXIT_LAYERS").unwrap_or(0));
        let width = (mode == "width").then(WidthDraftOptions::from_env);
        if early_exit.is_some() || width.is_some() {
            lookup.draft_m = 4;
        }
        // BSL-4 step 2b: each MTP draft costs one block plus the LM head, so its default round is short (2).
        if mode == "mtp" {
            lookup.draft_m = 2;
        }
        if let Some(m) = get("NEXUS_SPEC_DRAFT") {
            lookup.draft_m = m;
        }
        if lookup.validate().is_err() {
            lookup = PromptLookupConfig::default();
        }
        Self {
            enabled,
            lookup,
            early_exit,
            width,
            allow_draft_model: true,
        }
    }
}

/// RCR-9: how narrow a width draft starts. Each field is a share of the full model, `0 < x <= 1`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WidthDraftOptions {
    /// Share of the key heads that attend (whole query groups; at least one).
    pub heads: f64,
    /// Share of the FFN neurons that run.
    pub ffn: f64,
    /// Share of KV pages the heads read, percent (`0` = all; see [`crate::kv_page_select`]).
    pub page_percent: u8,
}

impl Default for WidthDraftOptions {
    /// All heads, a quarter of the neurons, a quarter of the pages: narrow heads lose nearly every draft. None of the
    /// five measured mixes was faster than plain decoding on a cloud CPU (RCR-9, 2026-12-26), so nothing turns this on.
    fn default() -> Self {
        Self {
            heads: 1.0,
            ffn: 0.25,
            page_percent: 25,
        }
    }
}

impl WidthDraftOptions {
    /// Reads `NEXUS_SPEC_WIDTH_HEADS`, `NEXUS_SPEC_WIDTH_FFN` (shares) and `NEXUS_SPEC_WIDTH_PAGES` (percent);
    /// invalid values keep the defaults (CWE-20).
    pub fn from_env() -> Self {
        let share = |key: &str, default: f64| {
            std::env::var(key)
                .ok()
                .and_then(|v| v.trim().parse::<f64>().ok())
                .filter(|v| v.is_finite() && *v > 0.0 && *v <= 1.0)
                .unwrap_or(default)
        };
        let d = Self::default();
        Self {
            heads: share("NEXUS_SPEC_WIDTH_HEADS", d.heads),
            ffn: share("NEXUS_SPEC_WIDTH_FFN", d.ffn),
            page_percent: std::env::var("NEXUS_SPEC_WIDTH_PAGES")
                .ok()
                .and_then(|v| v.trim().parse::<u8>().ok())
                .map_or(d.page_percent, crate::kv_page_select::normalise_percent),
        }
    }
}

/// RCR-9: the width drafter of one session. Its width grows when too few drafts are accepted (dynamic promotion);
/// at full width a draft costs as much as the real pass, so drafting then stops.
#[derive(Debug, Clone)]
struct WidthRun {
    opts: WidthDraftOptions,
    plan: crate::width_submodel::WidthSubmodelPlan,
    /// Drafts per round.
    k: usize,
    /// Drafts proposed and accepted since the last width decision.
    proposed: usize,
    accepted: usize,
}

/// RCR-9: drafts between two width decisions (enough for a stable acceptance rate, few enough to react).
const WIDTH_DECISION_DRAFTS: usize = 48;

impl WidthRun {
    /// Plans the first width for a model with `q_heads` / `kv_heads`; `None` when the geometry cannot be cut.
    fn new(opts: WidthDraftOptions, q_heads: usize, kv_heads: usize, k: usize) -> Option<Self> {
        let plan = Self::plan(opts, q_heads, kv_heads)?;
        Some(Self {
            opts,
            plan,
            k,
            proposed: 0,
            accepted: 0,
        })
    }

    fn plan(
        opts: WidthDraftOptions,
        q_heads: usize,
        kv_heads: usize,
    ) -> Option<crate::width_submodel::WidthSubmodelPlan> {
        crate::width_submodel::plan_width_parts(
            q_heads,
            kv_heads,
            crate::sharding::MAX_TENSOR_SHARDS,
            opts.heads,
            opts.ffn,
        )
    }

    /// Books one verified round. Returns `false` when drafting should stop (the promoted width is the full model).
    fn on_round(&mut self, proposed: usize, accepted: usize) -> bool {
        use crate::width_submodel::{
            promote_width_fraction, DEFAULT_MIN_ACCEPTANCE, DEFAULT_PROMOTE_STEP,
        };
        self.proposed += proposed;
        self.accepted += accepted;
        if self.proposed < WIDTH_DECISION_DRAFTS {
            return true;
        }
        let rate = self.accepted as f64 / self.proposed as f64;
        self.proposed = 0;
        self.accepted = 0;
        let up = |x| promote_width_fraction(x, rate, DEFAULT_MIN_ACCEPTANCE, DEFAULT_PROMOTE_STEP);
        let next = WidthDraftOptions {
            heads: up(self.opts.heads),
            ffn: up(self.opts.ffn),
            page_percent: self.opts.page_percent,
        };
        if next != self.opts {
            self.opts = next;
            match Self::plan(next, self.plan.q_heads_total, self.plan.kv_heads_total) {
                Some(p) => self.plan = p,
                None => return false,
            }
        }
        !self.plan.is_full_width
    }
}

/// The drafting mode of a generation: the value of `NEXUS_SPECULATIVE` when it is set and not blank (so `off` there
/// wins over the saved setting), else `prompt-lookup` when the saved setting is on, else none.
fn speculation_mode(env: Option<&str>, saved_on: bool) -> &str {
    match env {
        Some(v) if !v.trim().is_empty() => v,
        _ if saved_on => "prompt-lookup",
        _ => "",
    }
}

/// The drafter greedy answers use now: `off`, `prompt-lookup`, `suffix`, `early-exit`, `mtp` or `width`. For status answers;
/// `saved_on` is the saved `speculative_decoding` setting.
///
/// Security: only these fixed names are returned, never the text of the environment variable (CWE-200, CWE-116).
pub fn speculation_in_use(saved_on: bool) -> &'static str {
    let env = std::env::var("NEXUS_SPECULATIVE").ok();
    match speculation_mode(env.as_deref(), saved_on) {
        "prompt-lookup" => "prompt-lookup",
        "suffix" => "suffix",
        "early-exit" => "early-exit",
        "mtp" => "mtp",
        "width" => "width",
        _ => "off",
    }
}

/// Log line for early-exit drafting on a model with recurrent layers ([`early_exit_replaced`]).
const EARLY_EXIT_REPLACED_NOTE: &str =
    "[nexus-runtime] early-exit drafting cannot run on a model with recurrent layers, because \
     their state cannot be taken back; prompt lookup drafts instead. NEXUS_SPECULATIVE=mtp and \
     NEXUS_SPECULATIVE=suffix work on such models.";

/// Whether a session that asked for early-exit drafts gets prompt lookup instead: drafting is allowed, but the model
/// has recurrent layers (`NEXUS_SPEC_RECURRENT=1`), whose state an early exit would change for good.
fn early_exit_replaced(
    spec_enabled: bool,
    attention_only: bool,
    early_exit: Option<usize>,
) -> bool {
    spec_enabled && !attention_only && early_exit.is_some()
}

/// What speculation did during one generation (all zero when it was off).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SpecReport {
    /// Draft rounds attempted (a round needs a non-empty proposal).
    pub rounds: u64,
    /// Draft tokens proposed.
    pub proposed: u64,
    /// Draft tokens confirmed by the target model and emitted.
    pub accepted: u64,
    /// KV tokens rolled back after a rejected draft suffix.
    pub rolled_back: u64,
    /// AR-10: drafting was switched off mid-session because too few drafts were accepted.
    #[serde(default)]
    pub auto_off: bool,
}

/// What one decode step still needs from the model: `tokens[0]` is the sampled token, the rest are speculative
/// drafts; they occupy positions `pos..pos + tokens.len()` of the sequence.
#[derive(Debug, Clone)]
pub struct StepPlan {
    pub tokens: Vec<u32>,
    pub pos: usize,
}

/// BSL-4 step 2b: `NEXUS_MTP_VOCAB` = how many leading LM-head rows (token ids) an MTP draft scores; unset or `0` =
/// all. Values below 1024 are ignored (too few to draft with). Read once.
pub(crate) fn mtp_draft_vocab() -> Option<usize> {
    static V: std::sync::OnceLock<Option<usize>> = std::sync::OnceLock::new();
    *V.get_or_init(|| {
        std::env::var("NEXUS_MTP_VOCAB")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&v| v >= 1024)
    })
}

/// BSL-4 step 2b: `NEXUS_SPECULATIVE=mtp` selects the MTP self-drafter.
pub(crate) fn mtp_selected() -> bool {
    std::env::var("NEXUS_SPECULATIVE").is_ok_and(|v| v.trim() == "mtp")
}

/// BSL-4 step 2b: the MTP self-drafter of one session. The model's multi-token-prediction block keeps its own KV
/// history: one entry per verified position `c`, built from the main model's normed final hidden at `c` and the
/// token at `c + 1` (Basalt's pairing). Each round it catches up on positions verified since the last round (from the
/// main state's hidden tap), then chains `k` greedy guesses from the last verified hidden, and cuts its cache back to
/// the verified entries. The main model verifies every guess, so the output equals plain greedy decoding; the drafter
/// only changes how many forward passes it takes.
///
/// # Security
/// Bounded: drafts per round <= `PROMPT_LOOKUP_MAX_DRAFT_M`, the tap holds at most [`MTP_TAP_MAX`] rows, and
/// pending rows at or after the current position are dropped each round (CWE-400). Any error disables the drafter for
/// the session (fail safe, never a wrong token).
#[derive(Clone)]
struct MtpRun {
    /// The block's own state (one KV cache).
    state: InferenceState,
    /// Final residuals by position, not yet turned into history entries.
    pending: std::collections::BTreeMap<usize, Vec<f32>>,
    /// Verified entries in the block's cache.
    entries: usize,
    /// The last position with a verified entry.
    last: Option<usize>,
    /// Drafts per round (the upper bound when `policy` is set).
    k: usize,
    /// BSL-3: chance-binned window policy (`NEXUS_SPEC_POLICY=chance`; `None` = always `k` drafts).
    policy: Option<crate::spec_chance::ChancePolicy>,
    /// BSL-3: stated chances of the drafts proposed this round.
    chances: Vec<f32>,
}

impl MtpRun {
    /// Catches up on verified positions and proposes up to `k` drafts for positions `pos + 1 ..`. `history[pos]` is
    /// the token just emitted; `main` is the session's state (its tap is drained here).
    fn propose(
        &mut self,
        engine: &NexusEngine,
        main: &mut InferenceState,
        history: &[u32],
        pos: usize,
        remaining: usize,
    ) -> Result<Vec<u32>> {
        if let Some(tap) = main.hidden_tap.as_mut() {
            for (p, h) in tap.drain(..) {
                self.pending.insert(p, h);
            }
        }
        // Rows at or after `pos` belong to drafts that were rejected (their positions are run again later).
        self.pending.split_off(&pos);
        if pos == 0 || history.len() != pos + 1 {
            return Ok(Vec::new());
        }
        // The session went back (rollback or rewind): start the block's history again.
        if self.last.is_some_and(|l| l + 1 > pos - 1) {
            for kv in self.state.kv_caches.iter_mut().flatten() {
                kv.truncate(0);
            }
            self.entries = 0;
            self.last = None;
        }
        // Catch up: entries for verified positions c <= pos - 2 (the entry for pos - 1 is the first draft step).
        let todo: Vec<usize> = self
            .pending
            .range(..pos - 1)
            .map(|(&c, _)| c)
            .filter(|&c| self.last.is_none_or(|l| c > l))
            .collect();
        for c in todo {
            let h = self.pending.remove(&c).unwrap_or_default();
            let hn = engine.output_normed(&h)?;
            let next = *history
                .get(c + 1)
                .ok_or_else(|| RuntimeError::InvalidInput("MTP history gap".into()))?;
            engine.mtp_step(&hn, next, c, &mut self.state, false)?;
            self.entries += 1;
            self.last = Some(c);
        }
        // Rows before `pos - 1` are used or out of date; keep only `pos - 1` (the first draft step's input).
        self.pending = self.pending.split_off(&(pos - 1));
        self.chances.clear();
        // BSL-3: no window can beat a plain step at the measured costs: draft nothing this round. Row `pos - 1` stays
        // pending, so the next round's catch-up turns it into a history entry.
        if let Some(p) = self.policy.as_mut() {
            if !p.should_draft(self.k.min(remaining)) {
                return Ok(Vec::new());
            }
        }
        let Some(h) = self.pending.remove(&(pos - 1)) else {
            return Ok(Vec::new());
        };
        let k = self.k.min(remaining);
        let mut drafts = Vec::with_capacity(k);
        let mut hn = engine.output_normed(&h)?;
        let mut next = history[pos];
        for i in 0..k {
            let t0 = Instant::now();
            let (out, tok) = engine.mtp_step(&hn, next, pos - 1 + i, &mut self.state, true)?;
            if let Some(p) = self.policy.as_mut() {
                p.note_draft(t0.elapsed().as_secs_f64() * 1e3);
            }
            if i == 0 {
                self.entries += 1;
                self.last = Some(pos - 1);
            }
            let (t, chance) =
                tok.ok_or_else(|| RuntimeError::Format("MTP step gave no token".into()))?;
            // BSL-3: stop once no window holding this draft can win; the draft is dropped, not verified.
            if let Some(p) = &self.policy {
                self.chances.push(chance);
                if !p.may_continue(&self.chances, k) {
                    self.chances.pop();
                    break;
                }
            }
            drafts.push(t);
            hn = out;
            next = t;
        }
        // BSL-3: keep the best window of the drafts made (exact either way: every kept draft is verified).
        if let Some(p) = &self.policy {
            let keep = p.keep(&self.chances, k);
            drafts.truncate(keep);
            self.chances.truncate(keep);
        }
        // Entries after the first are guesses: cut the block's cache back to the verified ones.
        for kv in self.state.kv_caches.iter_mut().flatten() {
            kv.truncate(self.entries);
        }
        Ok(drafts)
    }
}

/// One in-flight generation, advanced by [`GenSession::prefill`] and [`GenSession::step`].
///
/// Holds the per-request state (KV pages, sampler, output buffer) so a scheduler can interleave many sessions
/// token by token (continuous batching) while each one produces exactly what a serial run would.
#[derive(Clone)]
pub struct GenSession<'e> {
    engine: &'e NexusEngine,
    params: GenParams,
    prompt_ids: Vec<u32>,
    history: Vec<u32>,
    state: InferenceState,
    sampler: Sampler,
    output: OutputBuffer<'static>,
    decoder: crate::tokenizer::TokenStreamDecoder<'e>,
    start: Instant,
    ttft_ms: f64,
    finish_reason: String,
    matched_stop: bool,
    prefill_pos: usize,
    /// NR-9: count of this prompt's leading tokens whose KV came from the prefix cache (RAM, disk, media, a
    /// late lookup or an adopted flight) instead of being prefilled in this request. Honest cache-hit telemetry:
    /// it is set only where cached KV is attached, is at most `prompt_ids.len()`, and surfaces as
    /// `prompt_cache_hit_tokens` so the gateway can report a real `cached_tokens` instead of a fabricated 0.
    /// Unlike `prefill_pos` (which advances through prefill to the whole prompt), this never moves once set.
    cached_prefix_tokens: usize,
    last_logits: Vec<f32>,
    step: usize,
    max_gen: usize,
    done: bool,
    drafter: Option<PromptLookupDrafter>,
    /// BSL-1/BSL-2: indexed suffix drafter (and optional policy) when `NEXUS_SPECULATIVE=suffix`.
    suffix: Option<crate::spec_suffix::SuffixRun>,
    /// BSL-4 step 2b: the MTP self-drafter (`NEXUS_SPECULATIVE=mtp`).
    mtp: Option<MtpRun>,
    /// RTM-6: adaptive draft length for prompt lookup (`NEXUS_SPEC_ADAPTIVE=1`; `None` = fixed length).
    draft_tuner: Option<crate::spec_adaptive::DraftTuner>,
    /// RCR-9: drafts from this model at reduced width (`NEXUS_SPECULATIVE=width`).
    width: Option<WidthRun>,
    /// RCR-8: `(exit layers, draft length)` when drafts come from the model's own early exit instead of `drafter`.
    early_exit: Option<(usize, usize)>,
    /// UNX-RUN-15 / N3: drafts from an attached `draft-model` component (its own KV), verified by this engine.
    draft_run: Option<DraftRun>,
    spec_report: SpecReport,
    /// Image soft-token runs of the prompt, fed as embeddings during prefill (NRT-1).
    image_spans: Vec<ImageSpan>,
    /// BSL-17: the media key this session's prompt is cached under (`NEXUS_PREFIX_MEDIA=1`, prompts with pictures).
    prefix_key: Option<Vec<u32>>,
    prefix_offered: bool,
    /// AR-02: this cold session may recheck the prefix cache once, just before its first prefill chunk.
    late_prefix: bool,
    /// AR-20 instrumentation: id of this session's cold fill in the prefix cache's flight list.
    prefix_flight: FlightSlot<'e>,
    first_chunk_seen: bool,
    /// AR-20: scheduler ticks this session has waited for an earlier fill of its prefix.
    flight_waits: u32,
    /// L9: top-1 probabilities of sampled steps (see [`crate::confidence`]).
    confidence: crate::confidence::ConfidenceTracker,
    /// Tokens injected mid-generation and not yet run through the model (RCR-4 Safe Mutation Window mailbox).
    pending_inject: Vec<u32>,
    /// MPI-3: picture soft-token runs inside `pending_inject` (`start` relative to that buffer), fed as embeddings
    /// with bidirectional attention when the injection is applied, exactly like a picture in the prompt.
    pending_inject_images: Vec<ImageSpan>,
    /// Tokens injected and already in the KV cache; shifts the position of every later token (RCR-4).
    injected: usize,
    /// MPX-1: the answer ended on the model's own stop token. That token was sampled but never written to the KV
    /// cache, so the session stands exactly at "reply written, turn not closed" and a follow-up turn can be appended.
    ended_on_stop_token: bool,
    /// MPX-1/3: the token budget one answer gets (`max_tokens` as clamped at the start); a follow-up or a context
    /// update gives the answer this much again from where it enters.
    answer_budget: usize,
    /// MPX-3: where the current assistant answer starts in `history` (0 = right after the prompt; set after each
    /// injected turn). The answer so far is `history[prompt + answer_start..]`.
    answer_start: usize,
    /// MPX-7 think longer: minimum tokens inside a thinking block before `</think>` is accepted (0 = off).
    min_think: usize,
    /// BML-11 thinking cap: most tokens inside a thinking block before `</think>` is forced (0 = off).
    max_think: usize,
    /// BML-11: times the cap closed a thinking block in this answer.
    think_caps: usize,
    /// MPX-7: `(<think>, </think>)` ids of this model, when it has a thinking block.
    think_markers: Option<(u32, u32)>,
    /// MPX-7: generation is inside a thinking block (opened in the prompt or by the model).
    in_think: bool,
    /// MPX-7: tokens emitted inside the current thinking block.
    think_tokens: usize,
    /// MPX-7: times `</think>` was replaced by the continuation cue in this answer (bounded).
    think_extensions: usize,
    /// MPX-7: cue tokens still to be emitted, in order, instead of sampled tokens.
    forced: std::collections::VecDeque<u32>,
    /// MPX-3: offset inside `pending_inject` where the answer that follows an injected turn begins (the carried
    /// partial answer, if any); applied to `answer_start` when the injection runs.
    pending_answer_mark: Option<usize>,
    /// MPX-9: `(token id, bias)` added to the logits before each sampled token (validated; empty = off).
    logit_bias: Vec<(u32, f32)>,
    /// UNX-RUN-05 (2026-12-08): `response_format` constraint; only tokens that keep the answer valid JSON for the
    /// schema are sampled, and the answer ends when the value is complete (None = plain text).
    json: Option<crate::json_constraint::JsonGuide>,
    /// MPX-9: live parameter updates applied to this session.
    live_updates: usize,
    /// MPX-11: the request's own parameters (before any live update); a rewind starts over with them.
    base_params: GenParams,
    /// MPX-13: context compaction asked for by the request: `(keep_head, keep_tail)` tokens (None = off).
    compact: Option<(usize, usize)>,
    /// MPX-13: answer tokens the request still wants beyond what the context window allows (set when compaction
    /// is turned on; carried, minus what was written, into the compacted session).
    compact_left: usize,
    /// MPX-13: compactions applied to this answer.
    compactions: usize,
}

/// MPX-13: what one context compaction did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct CompactReport {
    /// Tokens left out of the context (the middle).
    pub dropped: usize,
    /// Tokens kept (head plus tail; the marker is extra).
    pub kept: usize,
    /// Tokens of the new context that had to be computed again (the marker and the tail).
    pub recomputed: usize,
}

/// MPX-13: most compactions one answer may make (`CWE-400`, `CWE-835`).
pub const MAX_COMPACTIONS: usize = 32;
/// MPX-13: a compaction happens when this many or fewer positions of the context window are left.
pub const COMPACT_MARGIN: usize = 8;
/// MPX-13: the smallest tail a compaction keeps (the text the model is continuing).
pub const MIN_COMPACT_TAIL: usize = 32;

/// MPX-13: the fixed text that marks where a compaction left tokens out, so the model and anyone reading the
/// context see that something is missing (labelled lossy). Server text; nothing from the client goes in it.
pub fn compaction_marker(dropped: usize) -> String {
    format!(
        "\n\n[... {dropped} earlier tokens were left out here to fit the context window ...]\n\n"
    )
}

/// A saved point of a [`GenSession`] (RCR-6 rollback checkpoint): everything the session needs to continue exactly
/// from there (KV caches and SSM states, sampler and its random state, history, output and stop buffers, pending
/// injections). Made by [`GenSession::checkpoint`] and consumed by [`GenSession::rollback`].
///
/// KV pages are shared with the live session (reference counted, copy-on-write), so a checkpoint costs one page
/// reference per layer and page plus a copy of the small per-session buffers and SSM states, not a copy of the
/// cache; the live session copies only the page it writes next.
pub struct SessionCheckpoint<'e> {
    saved: Box<GenSession<'e>>,
}

impl SessionCheckpoint<'_> {
    /// Tokens generated at the checkpoint.
    pub fn generated(&self) -> usize {
        self.saved.generated()
    }
}

/// Most draft tokens one early-exit round may propose (`CWE-400`, RCR-8).
pub const MAX_EARLY_EXIT_DRAFT: usize = 16;

/// Most tokens one session may have waiting in its injection mailbox (`CWE-400`, RCR-4).
pub const MAX_INJECT_TOKENS: usize = 4096;

/// Largest answer-budget extension one injection may ask for (`CWE-400`, MPX-2). The model's context window bounds
/// the total as well.
pub const MAX_EXTEND_TOKENS: usize = 8192;

/// MPX-7: largest minimum thinking budget a request may ask for (`CWE-400`).
pub const MAX_MIN_THINK_TOKENS: usize = 16384;
/// MPX-7: most "think longer" cues written into one answer (`CWE-835`).
pub const MAX_THINK_EXTENSIONS: usize = 16;
/// MPX-7: a cue is only written while at least this many answer tokens remain after it.
pub const THINK_ANSWER_ROOM: usize = 64;
/// MPX-7: fixed continuation cue that replaces an early `</think>` (the "Wait" of s1 budget forcing).
pub const THINK_CONTINUE_CUE: &str = "\nWait,";

impl<'e> GenSession<'e> {
    /// Saves this session's exact point (RCR-6), so an injection or a drafted branch can be undone with
    /// [`Self::rollback`]. Cheap: KV pages are shared copy-on-write (see [`SessionCheckpoint`]).
    pub fn checkpoint(&self) -> SessionCheckpoint<'e> {
        SessionCheckpoint {
            saved: Box::new(self.clone()),
        }
    }

    /// Returns the session to `checkpoint`: the next tokens are exactly what this session would have produced from
    /// that point (same KV, SSM state, sampler random state, stop and UTF-8 buffers), for attention, SSM and
    /// hybrid models alike. Text already passed to a callback after the checkpoint cannot be recalled; the caller
    /// tells its client to drop it (for example from the checkpoint's [`SessionCheckpoint::generated`] count).
    ///
    /// # Errors
    /// `InvalidInput` when the checkpoint was made by a session of another engine (fails closed, `CWE-664`).
    pub fn rollback(&mut self, checkpoint: SessionCheckpoint<'e>) -> Result<()> {
        // SECURITY: a checkpoint carries KV rows of its own model; never graft it onto another engine (CWE-664).
        if !std::ptr::eq(self.engine, checkpoint.saved.engine) {
            return Err(RuntimeError::InvalidInput(
                "checkpoint belongs to a session of another model".into(),
            ));
        }
        *self = *checkpoint.saved;
        Ok(())
    }

    /// A second, independent session continuing from this exact point (RCR-6 drafted branch): both share the KV
    /// pages written so far (copy-on-write) and diverge from here, e.g. one with an injection and one without.
    pub fn fork(&self) -> GenSession<'e> {
        self.clone()
    }

    /// RTM-13: a fork that draws its tokens from `seed`: exactly the session a request with this seed would be at
    /// this point. Only valid before the first token (an answer in progress already used its own draws).
    ///
    /// # Errors
    /// `InvalidInput` once tokens were generated.
    pub fn fork_with_seed(&self, seed: u64) -> Result<GenSession<'e>> {
        if self.step > 0 {
            return Err(RuntimeError::InvalidInput(
                "a session can only be reseeded before its first token".into(),
            ));
        }
        let mut s = self.clone();
        s.params.seed = seed;
        s.base_params.seed = seed;
        s.sampler = Sampler::new(seed);
        Ok(s)
    }

    /// True once generation ended (stop, length, cancel).
    pub fn is_done(&self) -> bool {
        self.done
    }

    /// Ends the session now with finish reason `"cancelled"` (a no-op once it has ended). `finish` then returns
    /// the tokens produced so far.
    pub fn cancel(&mut self) {
        if !self.done {
            self.finish_reason = "cancelled".to_string();
            self.done = true;
        }
    }

    /// True while prompt tokens remain to be prefilled.
    /// AR-20 prefix flights (arena-nexus-engine ch.53): `true` when this untouched session should skip its prefill
    /// this scheduler tick because an earlier session is still computing the same prompt prefix; once that fill is
    /// published the session's late lookup attaches its pages instead of computing them again. Only a scheduler that
    /// keeps running the other sessions should call it (the serving loop does); plain `prefill` never waits.
    /// SECURITY: bounded by [`PREFIX_FLIGHT_MAX_WAIT_TICKS`] and by flight age, and a waiter only waits for a fill
    /// that started earlier, so waits cannot form a cycle (CWE-833) or last for ever (CWE-400). Output is unchanged:
    /// pages are attached only through the late lookup's existing gates.
    pub fn prefix_wait(&mut self) -> bool {
        let Some(id) = self.prefix_flight.0.as_ref().map(|g| g.id) else {
            return false;
        };
        if !self.late_prefix
            || self.first_chunk_seen
            || self.flight_waits >= PREFIX_FLIGHT_MAX_WAIT_TICKS
            || !prefix_flights_enabled()
        {
            return false;
        }
        let mut cache = self
            .engine
            .prefix_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if !cache.should_wait(&self.prompt_ids, id, self.prefill_pos) {
            return false;
        }
        cache.note_wait(self.flight_waits == 0);
        self.flight_waits += 1;
        true
    }

    pub fn needs_prefill(&self) -> bool {
        self.prefill_pos < self.prompt_ids.len()
    }

    /// Prompt tokens still waiting for prefill (0 once decoding).
    pub fn prefill_remaining(&self) -> usize {
        self.prompt_ids.len().saturating_sub(self.prefill_pos)
    }

    /// BML-13: how many prompt tokens a caller should give [`Self::prefill`] at a time when it wants to do something else
    /// about every `asked` tokens. When each pass reads the model from the disk, a short pass takes about as long as a
    /// long one, so the answer is then at least one whole pass.
    pub fn prefill_chunk(&self, asked: usize) -> usize {
        let rule = self.engine.pass_rule();
        if rule.from_disk && self.engine.takes_batched_pass(rule.longest) {
            asked.max(rule.longest)
        } else {
            asked
        }
    }

    /// Bytes the KV pages of this session hold in their stored format, summed over all attention layers.
    pub fn kv_stored_bytes(&self) -> usize {
        self.state
            .kv_caches
            .iter()
            .flatten()
            .map(KvLayerCache::stored_bytes)
            .sum()
    }

    /// KV pages of this session shared with the prefix cache (first attention layer).
    pub fn shared_kv_pages(&self) -> usize {
        self.state
            .kv_caches
            .iter()
            .flatten()
            .map(KvLayerCache::shared_page_count)
            .next()
            .unwrap_or(0)
    }

    /// Prompt length in tokens.
    pub fn prompt_len(&self) -> usize {
        self.prompt_ids.len()
    }

    /// Tokens this session may still generate at most.
    pub fn max_new_tokens(&self) -> usize {
        self.max_gen
    }

    /// Tokens emitted so far.
    pub fn generated(&self) -> usize {
        self.step
    }

    /// Speculation counters so far.
    pub fn spec_report(&self) -> &SpecReport {
        &self.spec_report
    }

    /// KV pages currently held across attention layers (per layer, the first attention layer's count).
    pub fn kv_pages(&self) -> usize {
        self.state
            .kv_caches
            .iter()
            .flatten()
            .map(KvLayerCache::page_count)
            .next()
            .unwrap_or(0)
    }

    /// Feeds up to `max_tokens` prompt tokens through the model (chunked prefill: a scheduler passes a small
    /// chunk so running decodes are not stalled behind a long prompt). Returns `true` when prefill is complete.
    pub fn prefill(&mut self, max_tokens: usize) -> Result<bool> {
        // AR-02 late lookup (arena-nexus-engine chapter 53, patch B): a session that missed the prefix cache when
        // it was created rechecks it once before running any prompt token, because another request may have
        // finished the same prefix in the meantime (two cold requests started together). Only an untouched session
        // qualifies: nothing processed, no pictures, no injection, no adapter -- the same gates as the lookup at
        // creation, so the KV attached is exactly what this session would have computed.
        // SECURITY: never replaces non-empty state; pages are copied (truncated clones), not shared mutably (CWE-362).
        if std::mem::take(&mut self.late_prefix)
            && self.prefill_pos == 0
            && self.state.tokens_processed == 0
            && self.image_spans.is_empty()
            && self.pending_inject.is_empty()
            && self.injected == 0
            && self.state.adapter.is_none()
            && self.history.len() == self.prompt_ids.len()
        {
            let hit = self
                .engine
                .prefix_cache
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .late_lookup(&self.prompt_ids);
            if let Some((kv, k)) = hit {
                if kv.len() == self.state.kv_caches.len() {
                    self.state.kv_caches = kv;
                    self.state.tokens_processed = k;
                    self.prefill_pos = k;
                    // NR-9: a late prefix lookup that landed is still cached prompt tokens for this request.
                    self.cached_prefix_tokens = self.cached_prefix_tokens.max(k);
                }
            }
        }
        if !std::mem::replace(&mut self.first_chunk_seen, true) && self.prefix_flight.0.is_some() {
            self.engine
                .prefix_cache
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .note_first_chunk(
                    &self.prompt_ids,
                    self.prefix_flight.0.as_ref().map(|g| g.id),
                    self.prefill_pos,
                );
        }
        let end = self
            .prefill_pos
            .saturating_add(max_tokens)
            .min(self.prompt_ids.len());
        while self.prefill_pos < end {
            // NTI-115: a client that has gone stops prompt reading at the next sub-chunk (at most 64 tokens, or the next
            // layer of a longer pass), so an abandoned long prompt does not keep the CPU busy for minutes (CWE-400).
            if crate::request_cancel::requested() {
                return Err(crate::request_cancel::cancelled_error());
            }
            // An image span starting here goes through the model as embeddings, whole, with bidirectional
            // attention among its positions (it may run past `max_tokens`; a span is never split).
            if let Some(sp) = self
                .image_spans
                .iter()
                .find(|s| s.start == self.prefill_pos)
            {
                let n = sp.embeds.len();
                self.last_logits =
                    self.engine
                        .forward_image_span(sp, self.prefill_pos, &mut self.state)?;
                self.prefill_pos += n;
                continue;
            }
            // Batched prefill: a sub-chunk of prompt tokens is one weight pass; only the last token's logits are
            // needed (the rest only fill the KV cache). A chunk stops at the next image span.
            let next_span = self
                .image_spans
                .iter()
                .map(|s| s.start)
                .filter(|&st| st > self.prefill_pos)
                .min()
                .unwrap_or(usize::MAX);
            let rest = end.min(next_span) - self.prefill_pos;
            let stop = self.prefill_pos + self.engine.next_prompt_pass(rest);
            let toks = self.prompt_ids[self.prefill_pos..stop].to_vec();
            // LAT-A2: only the chunk that ends the prompt needs logits; earlier chunks (and a chunk that stops at an
            // image span, which sets `last_logits` itself) skip the LM head. Same KV cache, same final logits.
            let ends_prompt = stop == self.prompt_ids.len();
            let mut logits = self.engine.forward_chain_opt(
                &toks,
                self.prefill_pos,
                &mut self.state,
                false,
                ends_prompt,
            )?;
            if ends_prompt {
                self.last_logits = logits
                    .pop()
                    .ok_or_else(|| RuntimeError::InvalidInput("empty prefill chunk".into()))?;
            }
            self.prefill_pos = stop;
        }
        if let (Some(id), true) = (
            self.prefix_flight.0.as_ref().map(|g| g.id),
            self.needs_prefill(),
        ) {
            self.engine
                .prefix_cache
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .flight_progress(id, self.prefill_pos);
        }
        if !self.needs_prefill() && !self.prefix_offered {
            self.prefix_offered = true;
            // RCR-5: KV computed under a session adapter is not shared with other sessions.
            if self.state.ssm_states.iter().all(Option::is_none) && self.state.adapter.is_none() {
                self.engine
                    .prefix_cache
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .insert(
                        self.prefix_key.as_deref().unwrap_or(&self.prompt_ids),
                        &self.state,
                    );
            }
            if let Some(g) = self.prefix_flight.0.take() {
                // The cache lock is released at the end of this statement, before `g` drops (its drop locks too).
                self.engine
                    .prefix_cache
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .finish_flight(Some(g.id));
            }
        }
        if self.max_gen == 0 && !self.needs_prefill() {
            self.done = true;
        }
        Ok(!self.needs_prefill())
    }

    /// Handles one accepted token exactly as the serial loop does: stop token, streaming, stop sequences,
    /// cancellation. Returns `false` when generation ended.
    /// UNX-RUN-05: samples under the JSON constraint. The usual sample is kept when the schema allows it; otherwise
    /// the logits are masked to the allowed tokens and sampled again, which draws from exactly the masked
    /// distribution. Logit bias applies first, as for unconstrained sampling.
    ///
    /// # Errors
    /// `InvalidInput("json-constraint-dead-end")` when no token of the vocabulary can continue the answer.
    fn sample_constrained(&mut self) -> Result<u32> {
        let mut logits = self.last_logits.clone();
        for &(id, b) in &self.logit_bias {
            if let Some(v) = logits.get_mut(id as usize) {
                *v += b;
            }
        }
        let first = self.sampler.sample(&logits, &self.history, &self.params)?;
        let guide = self.json.as_ref().expect("constrained session");
        if guide.allows(first) {
            return Ok(first);
        }
        if !guide.mask(&mut logits, 512) {
            return Err(RuntimeError::InvalidInput(
                "json-constraint-dead-end: no token of this vocabulary can continue the JSON answer".into(),
            ));
        }
        self.sampler.sample(&logits, &self.history, &self.params)
    }

    fn emit<F: FnMut(u32, &str) -> bool>(&mut self, tok: u32, on_token: &mut F) -> bool {
        // PRC-19: a gpt-oss reasoning message ends with `<|end|>` and the call or answer follows in the same turn.
        if self.engine.tokenizer.is_stop_token(tok)
            && !self
                .engine
                .tokenizer
                .harmony_turn_continues(tok, &self.history)
        {
            self.finish_reason = "stop".to_string();
            self.done = true;
            // MPX-1: the stop token is not written to the KV cache or the history, so this end can be continued.
            self.ended_on_stop_token = true;
            return false;
        }
        let piece = self.decoder.push(tok);
        self.history.push(tok);
        let (matched, cancelled) =
            self.output
                .push(tok, &piece, self.decoder.has_pending(), on_token);
        if cancelled {
            self.finish_reason = "cancelled".to_string();
            self.done = true;
            return false;
        }
        if matched {
            self.matched_stop = true;
            self.finish_reason = "stop".to_string();
            self.done = true;
            return false;
        }
        self.step += 1;
        if self.step >= self.max_gen {
            self.done = true;
            return false;
        }
        true
    }

    /// Generates one token (plus, with speculation on, any draft tokens the model confirms in the same round).
    /// Prefill must be complete.
    pub fn step<F: FnMut(u32, &str) -> bool>(&mut self, on_token: &mut F) -> Result<()> {
        // BSL-8: one timed decode step (parts below add up to it; no-op unless NEXUS_STEP_CLOCK=1).
        let _clock = crate::step_clock::step();
        let Some(plan) = self.begin_step(on_token)? else {
            return Ok(());
        };
        let chain = self
            .engine
            .forward_chain(&plan.tokens, plan.pos, &mut self.state, true)?;
        self.complete_step(plan, chain, on_token)
    }

    /// First half of [`Self::step`]: samples and emits the next token and proposes drafts. Returns the tokens that
    /// still have to go through the model (`tok` then the drafts, starting at `plan.pos`), or `None` when the
    /// session ended or nothing needs a forward pass. A scheduler gathers the plans of many sessions, runs them in
    /// one [`NexusEngine::forward_batch`] over [`Self::state_mut`], and hands each its logits to
    /// [`Self::complete_step`]. The pair is exactly `step`, so batched and serial runs cannot diverge.
    pub fn begin_step<F: FnMut(u32, &str) -> bool>(
        &mut self,
        on_token: &mut F,
    ) -> Result<Option<StepPlan>> {
        if self.done {
            return Ok(None);
        }
        if self.needs_prefill() {
            return Err(RuntimeError::InvalidInput(
                "step called before prefill finished".into(),
            ));
        }
        // RCR-4 Safe Mutation Window: injected context enters here, between two decode steps, as a delta prefill at
        // the next positions (RoPE continues; nothing earlier is recomputed and no other session is touched).
        self.apply_injection()?;
        if self.done {
            return Ok(None);
        }
        // MPX-7: cue tokens of a "think longer" extension are written as if the model had sampled them.
        // L9: record the raw (pre-bias) top-1 probability of every step the sampler decides.
        let sampled = self.forced.is_empty();
        if sampled {
            self.confidence.observe(&self.last_logits);
        }
        let sample_clock = crate::step_clock::part(crate::step_clock::Part::Sample); // BSL-8
        let mut tok = match self.forced.pop_front() {
            Some(t) => t,
            None if self.json.is_some() => self.sample_constrained()?,
            None if self.logit_bias.is_empty() => {
                self.sampler
                    .sample(&self.last_logits, &self.history, &self.params)?
            }
            None => {
                // MPX-9: the bias is added to a copy, so the logits a checkpoint or a draft check sees stay raw.
                let mut biased = self.last_logits.clone();
                for &(id, b) in &self.logit_bias {
                    // SECURITY: ids were range-checked against the vocabulary; `get_mut` keeps a model whose head
                    // is narrower than its manifest from indexing past the end (CWE-129).
                    if let Some(v) = biased.get_mut(id as usize) {
                        *v += b;
                    }
                }
                self.sampler.sample(&biased, &self.history, &self.params)?
            }
        };
        drop(sample_clock);
        // MPX-13: a compacted session keeps the time to first token of the answer it continues.
        if self.step == 0 && self.ttft_ms == 0.0 {
            self.ttft_ms = self.start.elapsed().as_secs_f64() * 1000.0;
        }
        tok = self.think_longer(tok);
        // BML-11: a thinking block at its cap is closed here, so the model goes on to the answer.
        tok = self.think_cap(tok, sampled);
        // CAP-358: the emitted token's own probability for the confidence colours (only while a TokenProbGuard is
        // set on this thread; a forced token has no sampling distribution of its own, so it is recorded as unknown).
        crate::confidence::record_token(sampled.then_some(self.last_logits.as_slice()), tok);
        if !self.emit(tok, on_token) {
            return Ok(None);
        }
        // UNX-RUN-05: the constrained answer ends exactly when its JSON value is complete.
        if let Some(g) = &mut self.json {
            g.advance(tok);
            if g.machine.is_complete() {
                self.finish_reason = "stop".to_string();
                self.done = true;
                return Ok(None);
            }
        }
        self.track_think(tok);
        let pos = self.prompt_ids.len() + self.injected + self.step - 1;
        let remaining = self.max_gen - self.step;
        let mut tokens = vec![tok];
        // MPX-7: no drafts while the thinking budget is enforced or a cue is being written: a drafted `</think>`
        // would enter the context before the budget check could replace it.
        // UNX-RUN-05: no drafts under a JSON constraint either (a draft token is not checked against the schema).
        // BML-11: the same holds under a thinking cap (a drafted token past the cap would skip the forced close).
        let think_guard = (self.min_think > 0 && (self.in_think || !self.forced.is_empty()))
            || (self.max_think > 0 && self.in_think)
            || self.json.is_some();
        // AR-10: stop drafting for the rest of the session once its drafts keep failing (same tokens, less work).
        if (self.drafter.is_some()
            || self.suffix.is_some()
            || self.mtp.is_some()
            || self.early_exit.is_some()
            || self.width.is_some()
            || self.draft_run.is_some())
            && crate::spec_auto_off::should_stop(
                self.spec_report.proposed,
                self.spec_report.accepted,
            )
            && crate::spec_auto_off::enabled()
        {
            self.drafter = None;
            self.suffix = None;
            self.mtp = None;
            self.state.hidden_tap = None;
            self.early_exit = None;
            self.width = None;
            self.draft_run = None;
            self.spec_report.auto_off = true;
        }
        let draft_clock = crate::step_clock::part(crate::step_clock::Part::Draft); // BSL-8
        if think_guard {
            // Plain one-token step.
        } else if self.draft_run.is_some()
            && self.image_spans.is_empty()
            && self.history.len() == pos + 1
        {
            // UNX-RUN-15 / N3: the draft model proposes; this engine verifies `tok` + drafts in one chain. Picture
            // soft tokens (image spans) have no meaning to the draft, so those sessions decode plainly.
            let d = self.draft_run.as_mut().expect("checked above");
            match d.propose(&self.history, remaining) {
                Ok(v) => tokens.extend_from_slice(&v),
                Err(e) => {
                    // A failing draft must never fail the answer: drop it and decode plainly (fail safe).
                    eprintln!("[nexus-runtime] draft model disabled for this session: {e}");
                    self.draft_run = None;
                }
            }
        } else if self.mtp.is_some() && self.image_spans.is_empty() && self.history.len() == pos + 1
        {
            // BSL-4 step 2b: the model's own MTP block proposes; verified with `tok` in one chain like every drafter.
            let m = self.mtp.as_mut().expect("checked above");
            match m.propose(self.engine, &mut self.state, &self.history, pos, remaining) {
                Ok(v) => tokens.extend_from_slice(&v),
                Err(e) => {
                    // A failing drafter must never fail the answer: drop it and decode plainly (fail safe).
                    eprintln!("[nexus-runtime] MTP drafter disabled for this session: {e}");
                    self.mtp = None;
                    self.state.hidden_tap = None;
                }
            }
        } else if let Some(d) = &self.drafter {
            let mut v = d.draft(&self.history);
            v.truncate(remaining);
            // RTM-6: shorten the proposal to the length with the best expected tokens per pass time. At least
            // one draft stays when the lookup matched, so the acceptance estimate keeps learning (no lock-in at 0).
            if let Some(t) = &self.draft_tuner {
                v.truncate(t.choose(v.len()).max(1));
            }
            tokens.extend_from_slice(&v);
        } else if let Some(s) = &mut self.suffix {
            // BSL-1/BSL-2: indexed suffix lookup; drafts are verified greedily like every other drafter.
            let v = s.plan(&self.history, remaining);
            tokens.extend_from_slice(&v);
        } else if let Some((exit, n)) = self.early_exit {
            // RCR-8 cube folding: the first `exit` layers draft the next tokens; the full model verifies them in
            // the same forward chain as `tok`, so the output equals plain greedy decoding.
            let v =
                self.engine
                    .early_exit_drafts(tok, pos, &mut self.state, exit, n.min(remaining))?;
            tokens.extend_from_slice(&v);
        } else if let Some(w) = &self.width {
            // RCR-9: the same model at reduced width proposes; the full width verifies `tok` + drafts in one chain.
            let v = self.engine.width_drafts(
                tok,
                pos,
                &mut self.state,
                &w.plan,
                w.opts.page_percent,
                w.k.min(remaining),
            )?;
            tokens.extend_from_slice(&v);
        }
        drop(draft_clock);
        if let Some(t) = &mut self.draft_tuner {
            t.on_plan(tokens.len());
        }
        if let Some(p) = self.suffix.as_mut().and_then(|s| s.policy.as_mut()) {
            p.on_plan(tokens.len());
        }
        // BSL-3: the chance policy learns from MTP rounds only (a plain step clears the round's chances).
        if let Some(m) = self.mtp.as_mut() {
            if tokens.len() == 1 {
                m.chances.clear();
            }
            if let Some(p) = m.policy.as_mut() {
                p.on_plan(&m.chances, tokens.len());
            }
        }
        // BSL-4 step 2a: arm the recurrent-state trail for this verify window (positions of `tok` and every draft but
        // the last); a plain one-token step records nothing.
        let recurrent = self.state.ssm_states.iter().any(Option::is_some);
        self.state.ssm_trail = (recurrent && tokens.len() > 1).then(|| SsmTrail {
            from: pos,
            upto: pos + tokens.len() - 1,
            at: Default::default(),
        });
        Ok(Some(StepPlan { tokens, pos }))
    }

    /// The sequence state a scheduler passes to `forward_batch` for this session's [`StepPlan`].
    pub fn state_mut(&mut self) -> &mut InferenceState {
        &mut self.state
    }

    /// MPX-10 hot session: keeps this session's KV (prompt and everything written so far that is in the cache) for
    /// `ttl` under a new random id, so a later request that starts with the same tokens can start from it
    /// ([`Self::resume_lingering`]) instead of prefilling them again. Call when the session has ended. Returns the
    /// id and the number of tokens kept, or `None` when lingering is off or the session cannot linger: SSM or
    /// hybrid state (it cannot be cut back to a shared prefix), a session adapter, or picture tokens.
    ///
    /// # Security
    /// The KV stays in this process; only the holder of the id can resume it, once (CWE-639). Idle time, count and
    /// tokens are bounded by the store (CWE-400).
    pub fn linger(&self, ttl: std::time::Duration) -> Option<(String, usize)> {
        if !self.can_share_kv() {
            return None;
        }
        let kv_len = self
            .state
            .kv_caches
            .iter()
            .flatten()
            .map(|c| c.seq_len)
            .next()?;
        if kv_len == 0 || kv_len > self.history.len() {
            return None;
        }
        let tokens = self.history[..kv_len].to_vec();
        let id = self
            .engine
            .prefix_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .linger
            .put(tokens, self.state.kv_caches.clone(), ttl)?;
        Some((id, kv_len))
    }

    /// MPX-10: takes the lingering session `id` and, when this session's prompt starts with its tokens, starts from
    /// its KV instead of prefilling them (only before those tokens were prefilled). Returns the tokens reused (0
    /// when the id is unknown, expired or used, nothing matches, or this session cannot share KV).
    pub fn resume_lingering(&mut self, id: &str) -> usize {
        match self.take_lingering(id) {
            Some((kv, k)) => self.start_from_kv(kv, k),
            None => 0,
        }
    }

    /// MPX-10: the lingering KV for `id` cut to what this session's prompt shares with it (consumes the id).
    pub(crate) fn take_lingering(&self, id: &str) -> Option<(Vec<Option<KvLayerCache>>, usize)> {
        if !self.can_share_kv() {
            return None;
        }
        self.engine
            .prefix_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .linger
            .take(id, &self.prompt_ids)
    }

    /// MPX-10: replaces the KV of the first `k` prompt tokens with `kv` when that skips prefill work. Returns `k`
    /// when applied, else 0.
    ///
    /// # Security
    /// Applied only when the layer layout matches and `k` lies inside the prompt (minus its last token), so the KV
    /// cannot describe tokens other than this prompt's (CWE-664, CWE-20).
    pub(crate) fn start_from_kv(&mut self, kv: Vec<Option<KvLayerCache>>, k: usize) -> usize {
        let layout_ok = kv.len() == self.state.kv_caches.len()
            && kv
                .iter()
                .zip(&self.state.kv_caches)
                .all(|(a, b)| a.is_some() == b.is_some())
            && kv.iter().flatten().all(|c| c.seq_len == k);
        if !layout_ok
            || k == 0
            || k >= self.prompt_ids.len()
            || k <= self.prefill_pos
            || self.step > 0
        {
            return 0;
        }
        self.state.kv_caches = kv;
        self.state.tokens_processed = k;
        self.prefill_pos = k;
        // NR-9: KV adopted from a concurrent prefix flight is cached prompt tokens for this request.
        self.cached_prefix_tokens = self.cached_prefix_tokens.max(k);
        k
    }

    /// MPX-11 rewind and replace (V9, "edit my prompt while it answers"): starts the answer over for `new_prompt`.
    /// The KV of the longest common prefix of this session's context and `new_prompt` is kept (copy-on-write, the
    /// last prompt token is always recomputed); only the rest of the new prompt is prefilled, then a new answer is
    /// written with the request's own parameters (live updates are dropped; the random stream starts again from the
    /// seed; drafting is off). The result equals a fresh session on `new_prompt`. Returns the tokens kept.
    ///
    /// # Errors
    /// `InvalidInput` for an empty prompt, ids outside the vocabulary, a prompt longer than the context window, or a
    /// session whose state cannot be cut back (SSM or hybrid layers) or whose prompt holds pictures.
    ///
    /// # Security
    /// Ids are range-checked and the prompt length is bounded by the context window before anything changes (CWE-20,
    /// CWE-400); the kept KV describes exactly the shared tokens (CWE-664).
    pub fn rewind(&mut self, new_prompt: Vec<u32>) -> Result<usize> {
        if self.state.ssm_states.iter().any(Option::is_some) {
            return Err(RuntimeError::InvalidInput(
                "this model keeps a recurrent state that cannot be rewound to an earlier token"
                    .into(),
            ));
        }
        if !self.image_spans.is_empty() || !self.pending_inject_images.is_empty() {
            return Err(RuntimeError::InvalidInput(
                "a prompt with pictures cannot be rewound".into(),
            ));
        }
        let vocab = self.engine.manifest().architecture.vocab_size;
        // SECURITY: range check before any lookup or forward pass (CWE-20, CWE-129).
        if new_prompt.is_empty() || new_prompt.iter().any(|&t| t as usize >= vocab) {
            return Err(RuntimeError::InvalidInput(
                "rewind prompt is empty or has ids outside the vocabulary".into(),
            ));
        }
        let mut next = self.engine.begin_session_inner(
            new_prompt,
            &self.base_params,
            SpecOptions::off(),
            false,
        )?;
        // The KV this session holds covers `history[..kv_len]`.
        let kv_len = self
            .state
            .kv_caches
            .iter()
            .flatten()
            .map(|c| c.seq_len)
            .next()
            .unwrap_or(0);
        let usable = next.prompt_ids.len().saturating_sub(1);
        let k = self.history[..kv_len.min(self.history.len())]
            .iter()
            .zip(&next.prompt_ids)
            .take(usable)
            .take_while(|(a, b)| a == b)
            .count();
        next.state.adapter = self.state.adapter.clone();
        if k > 0 {
            let mut kv = self.state.kv_caches.clone();
            for c in kv.iter_mut().flatten() {
                c.truncate(k);
            }
            next.state.kv_caches = kv;
            next.state.tokens_processed = k;
            next.prefill_pos = k;
        }
        if self.min_think > 0 {
            next.set_min_think_tokens(self.min_think)?;
        }
        if self.max_think > 0 {
            next.set_max_think_tokens(self.max_think)?;
        }
        *self = next;
        Ok(k)
    }

    /// MPX-13 context compaction (V13), on request only: when the context window is nearly full, the answer goes on
    /// in a shorter context made of the first `keep_head` tokens (system prompt and first turn), a fixed marker that
    /// says how many tokens were left out, and the last `keep_tail` tokens. `max_tokens` then bounds the answer as
    /// requested instead of the window. Lossy: the model no longer sees the middle.
    ///
    /// # Errors
    /// `InvalidInput` when the sizes leave no room to drop anything (`keep_head + keep_tail` must be at most half
    /// the window, `keep_tail` at least [`MIN_COMPACT_TAIL`]).
    ///
    /// # Security
    /// Sizes are checked against the window (CWE-20); compactions per answer are bounded (CWE-400, CWE-835).
    pub fn set_compaction(&mut self, keep_head: usize, keep_tail: usize) -> Result<()> {
        let max_seq = self.engine.manifest().architecture.max_seq_len;
        if keep_tail < MIN_COMPACT_TAIL || keep_head.saturating_add(keep_tail) > max_seq / 2 {
            return Err(RuntimeError::InvalidInput(format!(
                "nexus_compact: keep_tail must be at least {MIN_COMPACT_TAIL} and keep_head + keep_tail at most {} \
                 (half the context window)",
                max_seq / 2
            )));
        }
        self.compact = Some((keep_head, keep_tail));
        self.compact_left = self.params.max_tokens.saturating_sub(self.step);
        Ok(())
    }

    /// MPX-13: compactions applied to this answer.
    pub fn compactions(&self) -> usize {
        self.compactions
    }

    /// MPX-13: the tokens and text emitted so far (what a recompute of a compacted context does not produce again).
    pub(crate) fn output_so_far(&self) -> (Vec<u32>, String) {
        (self.output.tokens.clone(), self.output.text.clone())
    }

    /// MPX-13: the prompt this session was started from (after a compaction, the compacted context).
    pub fn prompt_ids(&self) -> &[u32] {
        &self.prompt_ids
    }

    /// MPX-13: the request's own parameters with the answer budget still left; a recompute after a preemption
    /// starts the compacted context with these (live updates are replayed on top).
    pub(crate) fn compacted_params(&self) -> GenParams {
        let mut p = self.base_params.clone();
        p.max_tokens = self.compact_left.max(1);
        p
    }

    /// MPX-13: true at a step boundary when compaction is on, the window has at most [`COMPACT_MARGIN`] positions
    /// left, the answer still wants more tokens than fit, and the context can be compacted.
    pub fn wants_compaction(&self) -> bool {
        let Some((head, tail)) = self.compact else {
            return false;
        };
        if self.done
            || self.needs_prefill()
            || self.compactions >= MAX_COMPACTIONS
            || !self.can_share_kv()
        {
            return false;
        }
        // Held-back text (a possible stop string or a split character) must be out first, so a recompute of the
        // compacted context after a preemption continues from text the caller already has.
        if !self.pending_inject.is_empty()
            || !self.forced.is_empty()
            || self.output.has_pending()
            || self.decoder.has_pending()
        {
            return false;
        }
        let max_seq = self.engine.manifest().architecture.max_seq_len;
        let room = max_seq.saturating_sub(self.history.len());
        let window_left = self.max_gen.saturating_sub(self.step);
        room <= COMPACT_MARGIN
            && self.compact_left.saturating_sub(self.step) > window_left
            && self.history.len() > head + tail + 64
    }

    /// MPX-13: compacts the context now (see [`Self::set_compaction`]). The KV of the kept head is reused; the marker
    /// and the tail are computed again (call `prefill` before the next step). Sampling state, output, stop
    /// strings, live settings and timing carry over, so the answer continues seamlessly. Returns what it did.
    ///
    /// # Errors
    /// `InvalidInput` when compaction is off or the context cannot be compacted (recurrent state, pictures,
    /// adapter, or nothing to drop).
    ///
    /// # Security
    /// The marker is fixed server text encoded as text (CWE-74); the new context is shorter than the window by
    /// construction and re-checked by `begin_session_inner` (CWE-20, CWE-400).
    pub fn compact(&mut self) -> Result<CompactReport> {
        let Some((head, tail)) = self.compact else {
            return Err(RuntimeError::InvalidInput(
                "compaction is off for this request".into(),
            ));
        };
        if !self.can_share_kv() || !self.pending_inject.is_empty() {
            return Err(RuntimeError::InvalidInput(
                "this context cannot be compacted".into(),
            ));
        }
        let n = self.history.len();
        if n <= head + tail + 64 {
            return Err(RuntimeError::InvalidInput("nothing to compact".into()));
        }
        let head = head.min(self.prompt_ids.len());
        let dropped = n - head - tail;
        let marker = self
            .engine
            .tokenizer
            .encode(&compaction_marker(dropped), false);
        let mut new_prompt = Vec::with_capacity(head + marker.len() + tail);
        new_prompt.extend_from_slice(&self.history[..head]);
        new_prompt.extend_from_slice(&marker);
        new_prompt.extend_from_slice(&self.history[n - tail..]);
        let left = self.compact_left.saturating_sub(self.step).max(1);
        let mut params = self.params.clone();
        params.max_tokens = left;
        let mut next =
            self.engine
                .begin_session_inner(new_prompt, &params, SpecOptions::off(), false)?;
        let kv_len = self
            .state
            .kv_caches
            .iter()
            .flatten()
            .map(|c| c.seq_len)
            .next()
            .unwrap_or(0);
        let usable = next.prompt_ids.len().saturating_sub(1);
        let k = self.history[..kv_len.min(n)]
            .iter()
            .zip(&next.prompt_ids)
            .take(usable)
            .take_while(|(a, b)| a == b)
            .count();
        if k > 0 {
            let mut kv = self.state.kv_caches.clone();
            for c in kv.iter_mut().flatten() {
                c.truncate(k);
            }
            next.state.kv_caches = kv;
            next.state.tokens_processed = k;
            next.prefill_pos = k;
        }
        let recomputed = next.prompt_ids.len() - k;
        // Carry everything that belongs to the answer rather than to the context.
        let old = std::mem::replace(self, next);
        self.sampler = old.sampler;
        self.output = old.output;
        self.decoder = old.decoder;
        self.start = old.start;
        self.ttft_ms = old.ttft_ms;
        self.spec_report = old.spec_report;
        self.logit_bias = old.logit_bias;
        self.json = old.json;
        self.live_updates = old.live_updates;
        self.base_params = old.base_params;
        self.min_think = old.min_think;
        self.max_think = old.max_think;
        self.think_caps = old.think_caps;
        self.think_markers = old.think_markers;
        self.in_think = old.in_think;
        self.think_tokens = old.think_tokens;
        self.think_extensions = old.think_extensions;
        self.compact = old.compact;
        self.compact_left = left;
        self.compactions = old.compactions + 1;
        Ok(CompactReport {
            dropped,
            kept: head + tail,
            recomputed,
        })
    }

    /// MPX-11 branch (V10): keeps this exact point (context and KV, shared copy-on-write) as a lingering session for
    /// `ttl` and returns its id, its tokens and the request's own parameters. A second request built from those
    /// tokens plus an injection and resumed from the id is the branch "with the injection", while this session goes
    /// on without it. `None` when this session cannot share its KV (see [`Self::linger`]).
    pub fn branch_point(&self, ttl: std::time::Duration) -> Option<(String, Vec<u32>, GenParams)> {
        let (id, kept) = self.linger(ttl)?;
        Some((id, self.history[..kept].to_vec(), self.base_params.clone()))
    }

    /// KV of this session may be cut back and shared: attention-only, no session adapter, no picture tokens.
    fn can_share_kv(&self) -> bool {
        self.state.ssm_states.iter().all(Option::is_none)
            && self.state.adapter.is_none()
            && self.image_spans.is_empty()
    }

    /// MPX-9 live parameter update (V12): changes temperature, top-k, top-p, repetition penalty, the request's stop
    /// strings and the logit bias from the next sampled token on. No token is added and nothing in the KV cache
    /// changes; the random stream continues, so the result equals a run that switched settings at the same step.
    /// The whole update is checked before anything changes (all or nothing).
    ///
    /// Speculative drafts are exact only for plain greedy decoding, so an update that leaves greedy decoding (a
    /// temperature, a repetition penalty or a logit bias) turns them off for the rest of the session.
    ///
    /// # Errors
    /// `InvalidInput` for an empty update, a value out of range, bad stop strings or a bad logit bias.
    ///
    /// # Security
    /// The patched parameters pass the same validation as a new request (`GenParams::validate`: CWE-20, NIST
    /// SI-10); stop strings keep the model's own stops and their caps; logit-bias ids are range-checked and the
    /// entry count is bounded (CWE-129, CWE-400). The output token cap cannot be raised here.
    pub fn set_live_params(&mut self, update: &crate::sampler::LiveParams) -> Result<()> {
        if update.is_empty() {
            return Err(RuntimeError::InvalidInput(
                "the parameter update changes nothing".into(),
            ));
        }
        let next = update.applied_to(&self.params)?;
        let vocab = self.engine.manifest().architecture.vocab_size;
        update.validate_logit_bias(vocab)?;
        let stops = match &update.stop_sequences {
            Some(s) => Some(combined_stop_sequences(
                &self.engine.file.manifest().tokenizer.stop_sequences,
                s,
            )?),
            None => None,
        };
        // Everything is valid: commit.
        self.params = next;
        if let Some(stops) = stops {
            self.output.set_stops(stops);
        }
        if let Some(bias) = &update.logit_bias {
            self.logit_bias = bias.iter().copied().filter(|&(_, b)| b != 0.0).collect();
        }
        let greedy = self.params.temperature <= 0.0
            && (self.params.repetition_penalty - 1.0).abs() <= 1e-6
            && self.logit_bias.is_empty();
        if !greedy {
            self.drafter = None;
            self.suffix = None;
            self.early_exit = None;
            self.width = None;
        }
        self.live_updates += 1;
        Ok(())
    }

    /// MPX-9: the sampling parameters in force now (after any live updates) and how many updates were applied.
    pub fn live_params(&self) -> (&GenParams, usize) {
        (&self.params, self.live_updates)
    }

    /// MPX-7 think longer (budget forcing): while the model is inside a thinking block, an end-of-thinking token
    /// that comes before `min_tokens` thinking tokens is replaced by a short continuation cue ("Wait,"), so the
    /// model keeps reasoning; the cue is written to the output like model text. `0` turns it off. Models without
    /// `<think>`/`</think>` tokens are refused. Call before the first step: the budget is part of the request, so
    /// a recomputed (preempted) request reproduces the same output.
    ///
    /// # Errors
    /// `InvalidInput` when the model has no thinking block, generation already started, or `min_tokens` is over
    /// [`MAX_MIN_THINK_TOKENS`].
    ///
    /// # Security
    /// Bounded: at most [`MAX_THINK_EXTENSIONS`] cues per answer, and a cue is only written while the answer
    /// budget still has room for it plus [`THINK_ANSWER_ROOM`] tokens, so it cannot hold a request open past its
    /// `max_tokens` (`CWE-400`, `CWE-835`). The cue is fixed server text, never client text (`CWE-74`).
    pub fn set_min_think_tokens(&mut self, min_tokens: usize) -> Result<()> {
        if min_tokens == 0 {
            self.min_think = 0;
            return Ok(());
        }
        if min_tokens > MAX_MIN_THINK_TOKENS {
            return Err(RuntimeError::InvalidInput(format!(
                "min_think_tokens must be 0..={MAX_MIN_THINK_TOKENS}"
            )));
        }
        let Some((open, close)) = self.think_markers else {
            return Err(RuntimeError::InvalidInput(
                "this model has no thinking block (<think> ... </think>)".into(),
            ));
        };
        if self.step > 0 {
            return Err(RuntimeError::InvalidInput(
                "min_think_tokens must be set before generation starts".into(),
            ));
        }
        // BML-11: a minimum above the cap could never be met.
        if self.max_think > 0 && min_tokens > self.max_think {
            return Err(RuntimeError::InvalidInput(
                "min_think_tokens must not be above max_think_tokens".into(),
            ));
        }
        // A template that opens the block itself (DeepSeek-R1, Qwen3 with thinking on in some renderers) leaves
        // an unclosed `<think>` at the end of the prompt.
        let last_open = self.prompt_ids.iter().rposition(|&t| t == open);
        let last_close = self.prompt_ids.iter().rposition(|&t| t == close);
        self.in_think = match (last_open, last_close) {
            (Some(o), Some(c)) => o > c,
            (Some(_), None) => true,
            _ => false,
        };
        self.think_tokens = 0;
        self.min_think = min_tokens;
        Ok(())
    }

    /// BML-11 thinking cap: once the current thinking block holds `max_tokens` tokens, the next token is replaced by
    /// the model's own end-of-thinking token, so a model that reasons in circles still reaches its answer inside the
    /// request's `max_tokens` (and a long silent stretch behind a tunnel ends). `0` turns it off. The forced token is
    /// the model's own marker, so the rest of the output is ordinary model text. Call before the first step: the
    /// cap is part of the request, so a recomputed (preempted) request reproduces the same output.
    ///
    /// # Errors
    /// `InvalidInput` when the model has no thinking block, generation already started, `max_tokens` is over
    /// [`MAX_MIN_THINK_TOKENS`], it is below a minimum set with [`Self::set_min_think_tokens`], or the answer is
    /// JSON-constrained (`json_constraint`).
    ///
    /// # Security
    /// Bounded value from an allow-listed range (`CWE-20`); it can only shorten work, never extend a request
    /// (`CWE-400`). The forced token is a fixed model marker, never client text (`CWE-74`).
    pub fn set_max_think_tokens(&mut self, max_tokens: usize) -> Result<()> {
        if max_tokens == 0 {
            self.max_think = 0;
            return Ok(());
        }
        if max_tokens > MAX_MIN_THINK_TOKENS {
            return Err(RuntimeError::InvalidInput(format!(
                "max_think_tokens must be 0..={MAX_MIN_THINK_TOKENS}"
            )));
        }
        if self.min_think > max_tokens {
            return Err(RuntimeError::InvalidInput(
                "max_think_tokens must not be below min_think_tokens".into(),
            ));
        }
        // A JSON-constrained answer is checked token by token against its grammar, and a template that opens the
        // thinking block itself makes every JSON token count as thinking. A marker forced into that answer would
        // break the JSON, so the pair is refused instead of returning broken output (CWE-754).
        if self.json.is_some() {
            return Err(RuntimeError::InvalidInput(
                "max_think_tokens cannot be combined with a JSON-constrained answer".into(),
            ));
        }
        let Some((open, close)) = self.think_markers else {
            return Err(RuntimeError::InvalidInput(
                "this model has no thinking block (<think> ... </think>)".into(),
            ));
        };
        if self.step > 0 {
            return Err(RuntimeError::InvalidInput(
                "max_think_tokens must be set before generation starts".into(),
            ));
        }
        // Same rule as the minimum: a template may leave an unclosed `<think>` at the end of the prompt.
        let last_open = self.prompt_ids.iter().rposition(|&t| t == open);
        let last_close = self.prompt_ids.iter().rposition(|&t| t == close);
        self.in_think = match (last_open, last_close) {
            (Some(o), Some(c)) => o > c,
            (Some(_), None) => true,
            _ => false,
        };
        self.think_tokens = 0;
        self.max_think = max_tokens;
        Ok(())
    }

    /// BML-11: times the thinking cap closed a block in this answer.
    pub fn think_caps(&self) -> usize {
        self.think_caps
    }

    /// BML-11: replaces the token after a full thinking block with `</think>`.
    ///
    /// `sampled` is false for a token taken from the forced queue (a "think longer" cue token). Such a token is
    /// written as it is, so a cue is never cut in the middle; the close then replaces the next sampled token.
    fn think_cap(&mut self, tok: u32, sampled: bool) -> u32 {
        let Some((_, close)) = self.think_markers else {
            return tok;
        };
        // A "think longer" cue is written out first, both its queued tokens (`!sampled`) and the first one, which
        // `think_longer` has just put in place of `tok` (`forced` not empty). Because min <= max, this delays the
        // close by the length of the cue at most.
        if self.max_think == 0
            || !sampled
            || !self.in_think
            || tok == close
            || self.think_tokens < self.max_think
            || !self.forced.is_empty()
        {
            return tok;
        }
        self.think_caps += 1;
        close
    }

    /// MPX-7: thinking tokens counted so far in the current (or last) thinking block, and cues written.
    pub fn think_progress(&self) -> (usize, usize) {
        (self.think_tokens, self.think_extensions)
    }

    /// MPX-7: replaces an early `</think>` with the first cue token and queues the rest of the cue.
    fn think_longer(&mut self, tok: u32) -> u32 {
        let Some((_, close)) = self.think_markers else {
            return tok;
        };
        if self.min_think == 0
            || tok != close
            || !self.in_think
            || self.think_tokens >= self.min_think
            || self.think_extensions >= MAX_THINK_EXTENSIONS
        {
            return tok;
        }
        let cue = self.engine.tokenizer.encode(THINK_CONTINUE_CUE, false);
        let remaining = self.max_gen.saturating_sub(self.step);
        if cue.is_empty() || remaining < cue.len() + THINK_ANSWER_ROOM {
            return tok;
        }
        self.think_extensions += 1;
        self.forced.extend(cue[1..].iter().copied());
        cue[0]
    }

    /// MPX-7: follows `<think>` / `</think>` in the emitted tokens.
    fn track_think(&mut self, tok: u32) {
        let Some((open, close)) = self.think_markers else {
            return;
        };
        if tok == open {
            self.in_think = true;
            self.think_tokens = 0;
        } else if tok == close {
            self.in_think = false;
        } else if self.in_think {
            self.think_tokens += 1;
        }
    }

    /// Queues token ids to enter this running session at its next step boundary (RCR-4, the spec's Safe Mutation
    /// Window and `DeltaContextBus`). The tokens become context after everything generated so far, exactly as if
    /// they had been part of the prompt at that point; they are never emitted as output. Typical use: a chat
    /// template's "end assistant turn, user turn, start assistant turn" tokens carrying a correction.
    ///
    /// # Errors
    /// `InvalidInput` when the session ended, the ids are empty, out of the vocabulary, the mailbox would exceed
    /// [`MAX_INJECT_TOKENS`], or the context would pass `max_seq_len`.
    ///
    /// # Security
    /// Injected text is untrusted like any prompt: ids are range-checked and the mailbox is bounded (`CWE-20`,
    /// `CWE-400`); only the holder of this session (`&mut self`) can inject, so another session cannot.
    pub fn inject_tokens(&mut self, ids: &[u32]) -> Result<()> {
        if self.done {
            return Err(RuntimeError::InvalidInput("session already ended".into()));
        }
        if ids.is_empty() {
            return Err(RuntimeError::InvalidInput("nothing to inject".into()));
        }
        let vocab = self.engine.manifest().architecture.vocab_size;
        if ids.iter().any(|&t| t as usize >= vocab) {
            return Err(RuntimeError::InvalidInput(
                "injected token id out of range".into(),
            ));
        }
        let queued = self.pending_inject.len().saturating_add(ids.len());
        if queued > MAX_INJECT_TOKENS {
            return Err(RuntimeError::InvalidInput(format!(
                "injection mailbox holds at most {MAX_INJECT_TOKENS} tokens"
            )));
        }
        let max_seq = self.engine.manifest().architecture.max_seq_len;
        let used = self.prompt_ids.len() + self.injected + self.step;
        if used.saturating_add(queued) >= max_seq {
            return Err(RuntimeError::InvalidInput(
                "injection would pass the model's context length".into(),
            ));
        }
        self.pending_inject.extend_from_slice(ids);
        Ok(())
    }

    /// Tokenizes `text` as ordinary text (no BOS; markup such as `<|im_start|>` is NOT turned into control tokens)
    /// and queues it with [`Self::inject_tokens`]. Use [`Self::inject_user_turn`] for a new chat message.
    pub fn inject_text(&mut self, text: &str) -> Result<()> {
        if text.len() > MAX_PROMPT_BYTES {
            return Err(RuntimeError::InvalidInput("injected text too large".into()));
        }
        let ids = self.engine.tokenizer.encode(text, false);
        self.inject_tokens(&ids)
    }

    /// Injects a user turn into a running chat (RCR-4): closes the assistant turn being generated, adds `content`
    /// as a user message and opens a new assistant turn, using the model's own turn markers.
    ///
    /// # Errors
    /// `InvalidInput` when the model's chat template has no supported turn markers (inject raw tokens instead), or
    /// for the reasons of [`Self::inject_tokens`].
    pub fn inject_user_turn(&mut self, content: &str) -> Result<()> {
        if content.len() > MAX_PROMPT_BYTES {
            return Err(RuntimeError::InvalidInput("injected text too large".into()));
        }
        let ids = self.engine.tokenizer.chat_turn_injection(content).ok_or_else(|| {
            RuntimeError::InvalidInput(
                "this model's chat template does not support turn injection; inject tokens instead".into(),
            )
        })?;
        self.inject_tokens(&ids)
    }

    /// MPI-3: queues `ids` like [`Self::inject_tokens`], with picture soft tokens: each span covers
    /// `ids[span.start..span.start + span.embeds.len()]` (placeholder ids from the chat template's image markers) and
    /// is fed as embeddings with bidirectional attention among its positions, exactly as
    /// [`NexusEngine::begin_session_with_images`] feeds a picture in the prompt. The result therefore equals a
    /// session whose prompt already held the same ids and spans at that point.
    ///
    /// # Errors
    /// `InvalidInput` when a span is empty, overlaps another, runs past `ids` or has embeddings of the wrong width,
    /// or for the reasons of [`Self::inject_tokens`]. Nothing is queued on error.
    ///
    /// # Security
    /// Spans are bounds-checked against the injected ids and the model width before anything is queued (CWE-20,
    /// CWE-787 class: no write outside the session's buffers); a picture session never feeds the prefix cache, so an
    /// injected picture cannot be served to another session (CWE-200).
    pub fn inject_tokens_with_images(&mut self, ids: &[u32], spans: Vec<ImageSpan>) -> Result<()> {
        let hs = self.engine.manifest().architecture.hidden_size;
        let mut last_end = 0usize;
        for sp in &spans {
            let end = sp.start.checked_add(sp.embeds.len());
            if sp.embeds.is_empty()
                || sp.start < last_end
                || end.is_none_or(|e| e > ids.len())
                || sp
                    .embeds
                    .iter()
                    .any(|e| e.len() != hs || e.iter().any(|v| !v.is_finite()))
            {
                return Err(RuntimeError::InvalidInput(
                    "injected image spans do not fit the injected tokens".into(),
                ));
            }
            last_end = end.unwrap_or(0);
        }
        let base = self.pending_inject.len();
        self.inject_tokens(ids)?;
        // SECURITY: never offer this session's KV to the prefix cache (it may already be offered; it is then
        // offered only up to the prompt, which holds no injected picture).
        self.prefix_offered = true;
        self.pending_inject_images
            .extend(spans.into_iter().map(|sp| ImageSpan {
                start: base + sp.start,
                embeds: sp.embeds,
                grid: sp.grid,
                deepstack: sp.deepstack,
            }));
        Ok(())
    }

    /// MPI-3: injects a user turn that carries `image` (placed by the chat template's own image markers) and
    /// `content`, then opens a new assistant turn. The picture is encoded by the model's vision encoder.
    ///
    /// The turn ids are derived like [`crate::tokenizer::RuntimeTokenizer::chat_turn_injection`]: the template
    /// renders `[user "x", assistant "1", user (picture + content)]` and the same with assistant `"2"`; the shared tail
    /// is exactly what the template writes after an assistant reply, and the picture's placeholder run is located
    /// inside it.
    ///
    /// # Errors
    /// The model has no vision encoder or no image-capable chat format, the derivation is not unambiguous, or the
    /// reasons of [`Self::inject_tokens_with_images`].
    pub fn inject_image(&mut self, content: &str, image: &crate::image_codec::Rgb) -> Result<()> {
        let (ids, spans) = self.engine.image_turn_injection(content, image)?;
        self.inject_tokens_with_images(&ids, spans)
    }

    /// The logits the next token will be sampled from (after prefill: those after the last prompt position). Read-only;
    /// used by reference checks (NRT-5). Only meaningful once prefill is complete: since LAT-A2 the chunks before the
    /// last one compute no logits.
    pub fn current_logits(&self) -> &[f32] {
        &self.last_logits
    }

    /// Tokens waiting in the injection mailbox.
    /// MPX-1: true when the answer ended on the model's own stop token (not by length, cancel, a stop string or an
    /// error), so a follow-up turn can be appended with [`Self::reopen_for_follow_up`] and equals the longer
    /// conversation exactly (every template's user-turn injection starts with the end-of-turn marker).
    pub fn can_follow_up(&self) -> bool {
        self.done && self.ended_on_stop_token && !self.matched_stop && self.finish_reason == "stop"
    }

    /// MPX-1: re-opens a session that ended on its stop token so a follow-up can be injected; the follow-up answer
    /// gets a fresh budget of [`Self::answer_budget`] tokens (bounded by the context window when it is applied).
    ///
    /// # Errors
    /// `InvalidInput` when the session did not end on its stop token (fails closed: a cut answer would need a
    /// recompute, so it is never continued by guessing, `CWE-754`).
    pub fn reopen_for_follow_up(&mut self) -> Result<()> {
        if !self.can_follow_up() {
            return Err(RuntimeError::InvalidInput(
                "the answer did not end on its stop token; a follow-up cannot be attached".into(),
            ));
        }
        self.done = false;
        self.ended_on_stop_token = false;
        self.finish_reason = "length".to_string();
        self.max_gen = self.step.saturating_add(self.answer_budget);
        Ok(())
    }

    /// MPX-3: gives the running answer a fresh budget of [`Self::answer_budget`] tokens from here (never lowers it).
    /// The context window still bounds it when the next injection is applied.
    pub fn refresh_budget(&mut self) {
        self.max_gen = self
            .max_gen
            .max(self.step.saturating_add(self.answer_budget));
    }

    /// MPX-2: raises the answer's token budget by `n` (the request then runs longer as one prompt). Returns the new
    /// budget. The context window bounds it (`apply_injection` and `inject_tokens` keep generation inside it).
    ///
    /// # Errors
    /// `InvalidInput` when the session ended or `n` exceeds [`MAX_EXTEND_TOKENS`].
    ///
    /// # Security
    /// Bounded per call and by the context window, so a client cannot keep a stream running without end (`CWE-400`).
    pub fn extend_budget(&mut self, n: usize) -> Result<usize> {
        if self.done {
            return Err(RuntimeError::InvalidInput("session already ended".into()));
        }
        // SECURITY: bounded extension (CWE-400).
        if n > MAX_EXTEND_TOKENS {
            return Err(RuntimeError::InvalidInput(format!(
                "extend_tokens must be 0..={MAX_EXTEND_TOKENS}"
            )));
        }
        let max_seq = self.engine.manifest().architecture.max_seq_len;
        let room = max_seq
            .saturating_sub(self.prompt_ids.len() + self.injected + self.pending_inject.len());
        self.max_gen = self.max_gen.saturating_add(n).min(room);
        Ok(self.max_gen)
    }

    /// MPX-3: queues a turn (the template's "close the answer, user turn, open the next answer" ids, `turn`) and,
    /// with `carry_answer`, a copy of the answer written so far right after it, so the model's new answer starts
    /// with the old one and continues it instead of starting over (a context update). Without `carry_answer` this is
    /// a plain turn injection that also marks where the next answer starts. Returns the number of carried tokens.
    ///
    /// The carried copy is a delta prefill of tokens already known (nothing earlier is recomputed). When the answer
    /// is longer than the mailbox allows, only its last tokens are carried (`MAX_INJECT_TOKENS` overall).
    ///
    /// # Errors
    /// As [`Self::inject_tokens`] / [`Self::inject_tokens_with_images`].
    ///
    /// # Security
    /// The carried tokens are this session's own output, already in its history; picture spans are checked as for
    /// any injection; the mailbox stays bounded (`CWE-20`, `CWE-400`).
    pub fn inject_turn(
        &mut self,
        turn: &[u32],
        images: Vec<ImageSpan>,
        carry_answer: bool,
    ) -> Result<usize> {
        let from = (self.prompt_ids.len() + self.answer_start).min(self.history.len());
        let answer = &self.history[from..];
        let room = MAX_INJECT_TOKENS.saturating_sub(self.pending_inject.len() + turn.len());
        let carried: Vec<u32> = if carry_answer {
            answer[answer.len().saturating_sub(room)..].to_vec()
        } else {
            Vec::new()
        };
        let mut ids = turn.to_vec();
        ids.extend_from_slice(&carried);
        let mark = self.pending_inject.len() + turn.len();
        if images.is_empty() {
            self.inject_tokens(&ids)?;
        } else {
            self.inject_tokens_with_images(&ids, images)?;
        }
        self.pending_answer_mark = Some(mark);
        Ok(carried.len())
    }

    /// The token budget one answer gets (`max_tokens` as clamped at the start, MPX-3).
    pub fn answer_budget(&self) -> usize {
        self.answer_budget
    }

    pub fn pending_injection(&self) -> usize {
        self.pending_inject.len()
    }

    /// Tokens injected so far that are already in the context.
    pub fn injected_tokens(&self) -> usize {
        self.injected
    }

    /// Runs queued injected tokens through the model at the next positions (a delta prefill) and makes the logits
    /// after the last one the basis of the next sample. No-op when the mailbox is empty.
    fn apply_injection(&mut self) -> Result<()> {
        if self.pending_inject.is_empty() {
            return Ok(());
        }
        let ids = std::mem::take(&mut self.pending_inject);
        let spans = std::mem::take(&mut self.pending_inject_images);
        let cursor = self.prompt_ids.len() + self.injected + self.step;
        // MPI-3: text runs go through the chain, picture runs as one bidirectional embedding block (as in prefill).
        let mut at = 0usize;
        let mut last: Option<Vec<f32>> = None;
        for sp in spans.iter().map(Some).chain(std::iter::once(None)) {
            let text_end = sp.map_or(ids.len(), |s| s.start);
            if text_end > at {
                let mut logits = self.engine.forward_chain(
                    &ids[at..text_end],
                    cursor + at,
                    &mut self.state,
                    false,
                )?;
                last = logits.pop();
                at = text_end;
            }
            if let Some(sp) = sp {
                last = Some(
                    self.engine
                        .forward_image_span(sp, cursor + at, &mut self.state)?,
                );
                at += sp.embeds.len();
            }
        }
        self.last_logits =
            last.ok_or_else(|| RuntimeError::InvalidInput("empty injection".into()))?;
        self.injected += ids.len();
        let before = self.history.len();
        self.history.extend_from_slice(&ids);
        // MPX-3: the next answer starts at the mark of the last injected turn (its carried copy included).
        if let Some(mark) = self.pending_answer_mark.take() {
            self.answer_start = (before + mark).saturating_sub(self.prompt_ids.len());
        }
        // Generated tokens plus context must stay inside the model's window.
        let max_seq = self.engine.manifest().architecture.max_seq_len;
        let room = max_seq.saturating_sub(self.prompt_ids.len() + self.injected);
        self.max_gen = self.max_gen.min(room);
        if self.step >= self.max_gen {
            self.done = true;
        }
        Ok(())
    }

    /// Second half of [`Self::step`]: `chain[i]` is the logits after `plan.tokens[i]`. Verifies drafts, rolls back
    /// the KV entries of rejected ones and emits the accepted ones.
    pub fn complete_step<F: FnMut(u32, &str) -> bool>(
        &mut self,
        plan: StepPlan,
        mut chain: Vec<Vec<f32>>,
        on_token: &mut F,
    ) -> Result<()> {
        if chain.len() != plan.tokens.len() {
            return Err(RuntimeError::InvalidInput(
                "step logits do not match the planned tokens".into(),
            ));
        }
        let drafts = &plan.tokens[1..];
        if drafts.is_empty() {
            if let Some(t) = &mut self.draft_tuner {
                t.on_complete(0, 0);
                // RTM-6: width 1 (no drafts) is a measured cost too.
                t.publish(
                    &mut self
                        .engine
                        .width_costs
                        .lock()
                        .unwrap_or_else(|p| p.into_inner()),
                );
            }
            if let Some(p) = self.suffix.as_mut().and_then(|s| s.policy.as_mut()) {
                p.on_complete(0, 0);
                p.publish(
                    &mut self
                        .engine
                        .width_costs
                        .lock()
                        .unwrap_or_else(|p| p.into_inner()),
                );
            }
            if let Some(p) = self.mtp.as_mut().and_then(|m| m.policy.as_mut()) {
                p.on_complete(0, 0);
                p.publish(
                    &mut self
                        .engine
                        .width_costs
                        .lock()
                        .unwrap_or_else(|p| p.into_inner()),
                );
            }
            self.last_logits = chain.swap_remove(0);
            return Ok(());
        }
        let pos = plan.pos;
        let draft_usize: Vec<usize> = drafts.iter().map(|&d| d as usize).collect();
        let accepted = crate::speculative::verify_greedy_speculative_step(&draft_usize, &chain)
            .map(|o| o.accepted_draft_count)
            .unwrap_or(0);
        if let Some(w) = &mut self.width {
            // `accepted` counts only drafts the full-width pass chose too, so no narrow token is emitted unchecked.
            if !w.on_round(drafts.len(), accepted) {
                self.width = None;
            }
        }
        if let Some(t) = &mut self.draft_tuner {
            t.on_complete(drafts.len(), accepted);
            // RTM-6: share the measured widths with the model's later sessions.
            t.publish(
                &mut self
                    .engine
                    .width_costs
                    .lock()
                    .unwrap_or_else(|p| p.into_inner()),
            );
        }
        if let Some(p) = self.suffix.as_mut().and_then(|s| s.policy.as_mut()) {
            p.on_complete(drafts.len(), accepted);
            p.publish(
                &mut self
                    .engine
                    .width_costs
                    .lock()
                    .unwrap_or_else(|p| p.into_inner()),
            );
        }
        if let Some(p) = self.mtp.as_mut().and_then(|m| m.policy.as_mut()) {
            p.on_complete(drafts.len(), accepted);
            p.publish(
                &mut self
                    .engine
                    .width_costs
                    .lock()
                    .unwrap_or_else(|p| p.into_inner()),
            );
        }
        self.spec_report.rounds += 1;
        self.spec_report.proposed += drafts.len() as u64;
        self.spec_report.accepted += accepted as u64;
        if self.draft_run.is_some() {
            use std::sync::atomic::Ordering::Relaxed;
            let c = &self.engine.draft_counters;
            c[0].fetch_add(1, Relaxed);
            c[1].fetch_add(drafts.len() as u64, Relaxed);
            c[2].fetch_add(accepted as u64, Relaxed);
        }
        self.spec_report.rolled_back += (drafts.len() - accepted) as u64;
        // BSL-4 step 2a: recurrent layers go back to the state they had right after the last kept position.
        let trail = self.state.ssm_trail.take();
        if accepted < drafts.len() && self.state.ssm_states.iter().any(Option::is_some) {
            let kept = pos + accepted;
            let row = trail.and_then(|mut t| t.at.remove(&kept)).ok_or_else(|| {
                // SECURITY: fail closed: never continue from a recurrent state that includes rejected drafts (CWE-664).
                RuntimeError::InvalidInput(
                    "no recurrent-state snapshot for the rejected draft".into(),
                )
            })?;
            for (live, snap) in self.state.ssm_states.iter_mut().zip(row) {
                if live.is_some() {
                    *live = Some(snap.ok_or_else(|| {
                        RuntimeError::InvalidInput(
                            "recurrent-state snapshot is missing a layer".into(),
                        )
                    })?);
                }
            }
        }
        // Roll back KV entries of the rejected suffix: valid entries are `tok` plus the accepted drafts.
        let keep = pos + 1 + accepted;
        for kv in self.state.kv_caches.iter_mut().flatten() {
            kv.truncate(keep);
        }
        self.state.tokens_processed = self
            .state
            .tokens_processed
            .saturating_sub(drafts.len() - accepted);
        for &d in drafts.iter().take(accepted) {
            if !self.emit(d, on_token) {
                return Ok(());
            }
            self.track_think(d);
        }
        self.last_logits = chain.swap_remove(accepted);
        Ok(())
    }

    /// Flushes the decoder tail and builds the result. Call once after [`Self::is_done`].
    pub fn finish<F: FnMut(u32, &str) -> bool>(mut self, on_token: &mut F) -> GenerationResult {
        if self.finish_reason != "cancelled" && !self.matched_stop {
            let trailing = self.decoder.finish();
            let (matched, cancelled) = self.output.finish(&trailing, on_token);
            if cancelled {
                self.finish_reason = "cancelled".to_string();
            } else if matched {
                self.finish_reason = "stop".to_string();
            }
        }
        let total_ms = self.start.elapsed().as_secs_f64() * 1000.0;
        if self.ttft_ms == 0.0 {
            self.ttft_ms = total_ms;
        }
        let generated = self.output.tokens.len();
        let tokens_per_sec = if total_ms > 0.0 {
            generated as f64 / (total_ms / 1000.0)
        } else {
            0.0
        };
        let eng = self.engine;
        // For the Auto panel: only plain CPU decoding reads the planned number of weight bytes per token.
        if self.finish_reason != "cancelled"
            && self.spec_report.rounds == 0
            && self.state.gpu_q8_matvecs == 0
        {
            crate::decode_rate::note(
                generated,
                total_ms - self.ttft_ms,
                eng.tier_plan.estimated_active_bytes_per_token,
            );
        }
        GenerationResult {
            text: self.output.text,
            generated_tokens: generated,
            token_ids: self.output.tokens,
            prompt_tokens: self.prompt_ids.len(),
            // NR-9: clamp to the prompt length (defensive; a cached prefix is always <= the prompt, CWE-20).
            cached_prompt_tokens: self.cached_prefix_tokens.min(self.prompt_ids.len()),
            ttft_ms: self.ttft_ms,
            total_ms,
            tokens_per_sec,
            active_param_ratio: eng.tier_plan.active_param_ratio,
            experts_evaluated: self.state.experts_evaluated,
            experts_skipped: self.state.experts_skipped,
            kv_cache_bytes: self.state.kv_cache_bytes(),
            ssm_state_bytes: self.state.ssm_state_bytes(),
            finish_reason: self.finish_reason,
            gpu_q8_matvecs: self.state.gpu_q8_matvecs,
            cpu_matvecs: self.state.cpu_matvecs,
            gpu_q8_device: eng.gpu_q8.as_ref().map(|gpu| gpu.device().clone()),
            speculative: self.spec_report,
            confidence: self.confidence.report(),
        }
    }
}

impl GenerationResult {
    /// NTI-131: the result of a batched request cancelled while it still waited in the queue: no prompt token was
    /// read and nothing was generated; finish reason `"cancelled"` like any other cancel.
    pub fn cancelled_before_start() -> Self {
        GenerationResult {
            text: String::new(),
            token_ids: Vec::new(),
            prompt_tokens: 0,
            cached_prompt_tokens: 0, // NR-9: nothing was prefilled, so nothing came from cache.
            generated_tokens: 0,
            ttft_ms: 0.0,
            total_ms: 0.0,
            tokens_per_sec: 0.0,
            active_param_ratio: 0.0,
            experts_evaluated: 0,
            experts_skipped: 0,
            kv_cache_bytes: 0,
            ssm_state_bytes: 0,
            finish_reason: "cancelled".to_string(),
            gpu_q8_matvecs: 0,
            cpu_matvecs: 0,
            gpu_q8_device: None,
            speculative: SpecReport::default(),
            confidence: None,
        }
    }
}

/// Source stop strings and request stop strings are additive, with duplicate removal.
fn combined_stop_sequences(model: &[String], request: &[String]) -> Result<Vec<String>> {
    let mut stops = model.to_vec();
    for stop in request {
        if !stops.contains(stop) {
            stops.push(stop.clone());
        }
    }
    nexus_ollama::nexus_format::validate_stop_sequences(&stops)
        .map_err(|e| RuntimeError::InvalidInput(format!("invalid combined stop sequences: {e}")))?;
    Ok(stops)
}

/// Apply the same RMSNorm weight vector to each independent attention head.
fn normalize_attention_heads(
    values: &mut [f32],
    head_dim: usize,
    weight: &[f32],
    eps: f32,
) -> Result<()> {
    if head_dim == 0 || values.len().checked_rem(head_dim) != Some(0) || weight.len() != head_dim {
        return Err(RuntimeError::Format(format!(
            "invalid attention head norm dimensions: values={}, head_dim={head_dim}, weight={}",
            values.len(),
            weight.len()
        )));
    }
    let mut normalized = vec![0.0_f32; head_dim];
    for head in values.chunks_mut(head_dim) {
        rmsnorm(head, weight, eps, &mut normalized)?;
        head.copy_from_slice(&normalized);
    }
    Ok(())
}

/// Zero-copy matrix-vector product `out = W * x` dispatching across all 5 `.nexus`
/// tensor dtypes directly against `memmap2` slices.
///
/// # Security
/// Validates 2D tensor shape parity (`out.len() == rows`, `x.len() == cols`) prior
/// to dispatching to Track 2 SIMD/scalar kernels (`CWE-125`).
pub fn matvec_tensor(nf: &NexusFile, tensor_name: &str, x: &[f32], out: &mut [f32]) -> Result<()> {
    // Small matrices stay serial (thread start-up would cost more than it saves); big ones are row-sharded.
    let big = nf
        .tensor_entry(tensor_name)
        .map(|e| e.shape.iter().product::<usize>() >= crate::matvec_parallel_min_elems())
        .unwrap_or(false);
    matvec_tensor_threads(
        nf,
        tensor_name,
        x,
        out,
        if big { crate::matvec_threads() } else { 1 },
    )
}

/// BSL-4 step 2b: `out = W[..out.len()] * x` for the FIRST `out.len()` rows of a row-major Q8_0 / Q4_0 / F16 matrix
/// (fixed bytes per row), row-sharded over the matvec threads. Used by the MTP drafter to score a token-id prefix of
/// the LM head ("draft vocabulary"). Returns `Ok(false)` (nothing computed) for any other dtype.
///
/// # Security
/// The byte length must divide evenly into rows and the prefix must fit (checked, CWE-125/CWE-190); threads write
/// disjoint output ranges and are joined before return (CWE-362, CWE-400).
pub(crate) fn matvec_tensor_row_prefix(
    nf: &NexusFile,
    tensor_name: &str,
    x: &[f32],
    out: &mut [f32],
) -> Result<bool> {
    let entry = nf.tensor_entry(tensor_name).ok_or_else(|| {
        RuntimeError::Format(format!("tensor '{tensor_name}' not found in .nexus file"))
    })?;
    let fixed_rows = matches!(
        entry.dtype,
        NexusTensorDtype::Q8_0 | NexusTensorDtype::Q4_0 | NexusTensorDtype::F16
    );
    if entry.shape.len() != 2 || !fixed_rows {
        return Ok(false);
    }
    let (rows, cols) = (entry.shape[0], entry.shape[1]);
    let keep = out.len();
    let bytes = nf.tensor_bytes(entry)?;
    // SECURITY: fixed-width rows, prefix inside the tensor, input of the right width (CWE-125, CWE-190).
    if rows == 0 || keep == 0 || keep > rows || x.len() != cols || bytes.len() % rows != 0 {
        return Err(RuntimeError::Format(format!(
            "row prefix does not fit '{tensor_name}'"
        )));
    }
    let row_bytes = bytes.len() / rows;
    let dtype = entry.dtype;
    let run = |r: usize, b: &[u8], o: &mut [f32]| -> Result<()> {
        match dtype {
            NexusTensorDtype::Q8_0 => matvec_q8_0(r, cols, b, x, o)?,
            NexusTensorDtype::Q4_0 => matvec_q4_0(r, cols, b, x, o)?,
            _ => matvec_f16(r, cols, b, x, o)?,
        }
        Ok(())
    };
    let threads = crate::matvec_threads()
        .clamp(1, crate::MATVEC_MAX_THREADS)
        .min(keep);
    let per = keep.div_ceil(threads);
    std::thread::scope(|sc| -> Result<()> {
        let mut handles = Vec::with_capacity(threads);
        for (i, o) in out.chunks_mut(per).enumerate() {
            let start = i * per;
            let b = &bytes[start * row_bytes..(start + o.len()) * row_bytes];
            let run = &run;
            handles.push(sc.spawn(move || run(o.len(), b, o)));
        }
        for h in handles {
            h.join()
                .map_err(|_| RuntimeError::Format("row prefix worker panicked".into()))??;
        }
        Ok(())
    })?;
    Ok(true)
}

/// [`matvec_tensor`] with an explicit row-shard thread count (`1` = the serial reference path).
///
/// # Security
/// `threads` is clamped by the caller (`matvec_threads()` caps at [`crate::MATVEC_MAX_THREADS`], `CWE-400`).
pub fn matvec_tensor_threads(
    nf: &NexusFile,
    tensor_name: &str,
    x: &[f32],
    out: &mut [f32],
    threads: usize,
) -> Result<()> {
    let threads = threads.clamp(1, crate::MATVEC_MAX_THREADS);
    let entry = nf.tensor_entry(tensor_name).ok_or_else(|| {
        RuntimeError::Format(format!("tensor '{tensor_name}' not found in .nexus file"))
    })?;
    if entry.shape.len() != 2 {
        return Err(RuntimeError::Format(format!(
            "matvec tensor '{tensor_name}' must be 2D, got shape {:?}",
            entry.shape
        )));
    }
    let rows = entry.shape[0];
    let cols = entry.shape[1];
    if x.len() != cols || out.len() != rows {
        return Err(RuntimeError::Format(format!(
            "matvec shape mismatch for '{tensor_name}': W=[{rows},{cols}], x={}, out={}",
            x.len(),
            out.len()
        )));
    }

    // BML-13 (opt-in): the input laid out once for all shards; `None` = the kernels in use without the switches.
    let panel = InputPanel::for_one(&[entry.dtype], rows, x);
    // SECURITY: shard plan validated by `plan_row_shards` (checked lengths, bounded count, CWE-190/400);
    // each shard writes a disjoint `out` row range, so threads never alias (CWE-362).
    if threads > 1 && rows >= 2 * threads {
        if let Some(()) = matvec_sharded(nf, entry, rows, cols, x, panel.as_ref(), out, threads)? {
            return Ok(());
        }
    }
    if let Some(p) = &panel {
        if p.matvec(entry.dtype, rows, nf.tensor_bytes(entry)?, &mut [&mut *out])? {
            return Ok(());
        }
    }
    matvec_serial_rows(nf, entry, tensor_name, rows, cols, x, out)
}

/// Count of matvecs that really ran row-sharded on threads (observability for tests and `/v1/nexus` stats).
static SHARDED_MATVECS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Number of matvecs executed row-sharded so far in this process.
pub fn sharded_matvec_count() -> u64 {
    SHARDED_MATVECS.load(std::sync::atomic::Ordering::Relaxed)
}

/// NFL-2 (opt-in): row encoding of the in-place K-quant / BF16 dtypes, `None` for every other dtype.
fn kquant_row_encoding(dtype: NexusTensorDtype) -> Option<crate::sharding::RowEncoding> {
    use crate::sharding::RowEncoding;
    use nexus_ternary_kernels::kquant::{
        Q4_K_BLOCK_BYTES, Q5_K_BLOCK_BYTES, Q6_K_BLOCK_BYTES, QK_K,
    };
    match dtype {
        NexusTensorDtype::Q4_K => Some(RowEncoding::Blocks {
            block_elems: QK_K,
            block_bytes: Q4_K_BLOCK_BYTES,
        }),
        NexusTensorDtype::Q5_K => Some(RowEncoding::Blocks {
            block_elems: QK_K,
            block_bytes: Q5_K_BLOCK_BYTES,
        }),
        NexusTensorDtype::Q6_K => Some(RowEncoding::Blocks {
            block_elems: QK_K,
            block_bytes: Q6_K_BLOCK_BYTES,
        }),
        NexusTensorDtype::BF16 => Some(RowEncoding::Blocks {
            block_elems: 8,
            block_bytes: 16,
        }),
        // BML-1 (opt-in): in-place low-bit blocks.
        NexusTensorDtype::LowBit(k) => Some(RowEncoding::Blocks {
            block_elems: k.block_elems(),
            block_bytes: k.block_bytes(),
        }),
        _ => None,
    }
}

/// BSL-7: multi-item native K-quant kernels in batched matvecs; on unless `NEXUS_KQUANT_MULTI=0` (A/B; results are
/// identical either way). Read once.
fn k_multi_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| {
        !matches!(
            std::env::var("NEXUS_KQUANT_MULTI").as_deref(),
            Ok("0") | Ok("off")
        )
    })
}

/// NFL-2 (opt-in): runs the native K-quant / BF16 kernel for `dtype` (the kernels check every length).
///
/// # Errors
/// A kernel length check, or a dtype that has no such kernel.
fn kquant_matvec(
    dtype: NexusTensorDtype,
    rows: usize,
    cols: usize,
    data: &[u8],
    x: &[f32],
    out: &mut [f32],
) -> Result<()> {
    use nexus_ternary_kernels::kquant::{matvec_bf16, matvec_q4_k, matvec_q5_k, matvec_q6_k};
    match dtype {
        NexusTensorDtype::Q4_K => matvec_q4_k(rows, cols, data, x, out)?,
        NexusTensorDtype::Q5_K => matvec_q5_k(rows, cols, data, x, out)?,
        NexusTensorDtype::Q6_K => matvec_q6_k(rows, cols, data, x, out)?,
        NexusTensorDtype::BF16 => matvec_bf16(rows, cols, data, x, out)?,
        // BML-1 (opt-in): in-place low-bit kernels.
        NexusTensorDtype::LowBit(k) => crate::lowbit::matvec_lowbit(k, rows, cols, data, x, out)?,
        other => {
            return Err(RuntimeError::Format(format!(
                "{} has no K-quant kernel",
                other.as_str()
            )))
        }
    }
    Ok(())
}

/// Serial row-matvec for `entry` over all of its rows: the reference path every sharded run must equal.
fn matvec_serial_rows(
    nf: &NexusFile,
    entry: &nexus_ollama::NexusTensorEntry,
    tensor_name: &str,
    rows: usize,
    cols: usize,
    x: &[f32],
    out: &mut [f32],
) -> Result<()> {
    match entry.dtype {
        NexusTensorDtype::Ternary2BitGrouped => {
            let (scales_bytes, packed, group_size) = nf.tensor_ternary_slices(entry)?;
            matmul_packed_bytes(rows, cols, group_size, scales_bytes, packed, x, out)?;
        }
        NexusTensorDtype::F32 => {
            let raw = nf.tensor_bytes(entry)?;
            #[cfg(target_endian = "little")]
            if let Ok(weights_f32) = bytemuck::try_cast_slice::<u8, f32>(raw) {
                matvec_f32(rows, cols, weights_f32, x, out)?;
                return Ok(());
            }
            let expected_bytes = rows
                .checked_mul(cols)
                .and_then(|n| n.checked_mul(4))
                .ok_or_else(|| {
                    RuntimeError::Format(format!("F32 tensor '{tensor_name}' byte length overflow"))
                })?;
            if raw.len() != expected_bytes {
                return Err(RuntimeError::Format(format!(
                    "F32 tensor '{tensor_name}' byte length mismatch: expected {}, got {}",
                    expected_bytes,
                    raw.len()
                )));
            }
            // The length check above guarantees every chunk has four bytes.
            let weights_f32: Vec<f32> = raw
                .chunks(4)
                .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                .collect();
            matvec_f32(rows, cols, &weights_f32, x, out)?;
        }
        NexusTensorDtype::F16 => {
            matvec_f16(rows, cols, nf.tensor_bytes(entry)?, x, out)?;
        }
        NexusTensorDtype::Q8_0 => {
            matvec_q8_0(rows, cols, nf.tensor_bytes(entry)?, x, out)?;
        }
        NexusTensorDtype::Q4_0 => {
            matvec_q4_0(rows, cols, nf.tensor_bytes(entry)?, x, out)?;
        }
        NexusTensorDtype::Q4_K
        | NexusTensorDtype::Q5_K
        | NexusTensorDtype::Q6_K
        | NexusTensorDtype::BF16
        | NexusTensorDtype::LowBit(_) => {
            kquant_matvec(entry.dtype, rows, cols, nf.tensor_bytes(entry)?, x, out)?;
        }
    }
    Ok(())
}

/// Row-sharded parallel matvec (wires `sharding::plan_row_shards` into serving).
///
/// Splits the matrix into `threads` contiguous row shards, runs each on a scoped thread over its own byte range
/// and its own disjoint `out` range. Every output row is computed by the same per-row kernel as the serial
/// path, so the result is bit-identical (asserted by `sharded_matvec_equals_serial`). Returns `Ok(None)` when
/// the layout cannot be sharded safely (unaligned F32 or a refused plan): the caller then runs serially.
///
/// # Security
/// Plan lengths are verified against the real tensor bytes before any slicing (`CWE-125`, `CWE-190`); shard
/// count is bounded by `matvec_threads()` (`CWE-400`); threads write disjoint slices (`CWE-362`).
#[allow(clippy::too_many_arguments)]
fn matvec_sharded(
    nf: &NexusFile,
    entry: &nexus_ollama::NexusTensorEntry,
    rows: usize,
    cols: usize,
    x: &[f32],
    panel: Option<&InputPanel>,
    out: &mut [f32],
    threads: usize,
) -> Result<Option<()>> {
    // LAT-A12 / LAT-20: more shards than threads lets the pool's dynamic task claiming even out cores that finish at
    // different times; rows only move between threads, so results are unchanged (`NEXUS_MATVEC_SHARDS_PER_THREAD`,
    // default 2 from the PC measurement).
    let shards = (threads * crate::matvec_shards_per_thread())
        .min(rows)
        .min(crate::sharding::MAX_TENSOR_SHARDS);
    let Some(items) = shard_items(nf, entry, rows, cols, out, shards)? else {
        return Ok(None);
    };
    // LAT-21: matrices below the old serial threshold are only split because the spinning pool dispatches in a few
    // microseconds; if it is busy they run inline rather than paying a rayon wake-up.
    let small = rows.saturating_mul(cols) < crate::MATVEC_PARALLEL_MIN_ELEMS;
    let kernel = |item: ShardItem<'_>| run_shard_item(item, x, panel);
    if small {
        crate::matvec_pool::run_shards_prefer_inline(items, kernel)?;
    } else {
        crate::matvec_pool::run_shards(items, kernel)?;
    }
    SHARDED_MATVECS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    Ok(Some(()))
}

/// One row shard of one weight tensor: the shard's rows (raw bytes, plus scales for ternary) and the disjoint slice
/// of the output those rows write.
struct ShardItem<'a> {
    dtype: NexusTensorDtype,
    rows: usize,
    cols: usize,
    group_size: usize,
    data: &'a [u8],
    scales: &'a [u8],
    out: &'a mut [f32],
}

/// Runs one shard with the same per-row kernel as the serial path (so results are bit-identical). `panel` is `x` laid
/// out for the opt-in kernels of BML-13, which take over the types they have a kernel for.
///
/// # Errors
/// A kernel length check failing, or an F32 shard that is not 4-byte aligned.
fn run_shard_item(item: ShardItem<'_>, x: &[f32], panel: Option<&InputPanel>) -> Result<()> {
    let ShardItem {
        dtype,
        rows,
        cols,
        group_size,
        data,
        scales,
        out,
    } = item;
    if let Some(p) = panel {
        if p.matvec(dtype, rows, data, &mut [&mut *out])? {
            return Ok(());
        }
    }
    match dtype {
        NexusTensorDtype::Ternary2BitGrouped => {
            matmul_packed_bytes(rows, cols, group_size, scales, data, x, out)?
        }
        NexusTensorDtype::F32 => {
            let w = bytemuck::try_cast_slice::<u8, f32>(data)
                .map_err(|_| RuntimeError::Format("misaligned F32 shard".into()))?;
            matvec_f32(rows, cols, w, x, out)?
        }
        NexusTensorDtype::F16 => matvec_f16(rows, cols, data, x, out)?,
        NexusTensorDtype::Q8_0 => matvec_q8_0(rows, cols, data, x, out)?,
        NexusTensorDtype::Q4_0 => matvec_q4_0(rows, cols, data, x, out)?,
        NexusTensorDtype::Q4_K
        | NexusTensorDtype::Q5_K
        | NexusTensorDtype::Q6_K
        | NexusTensorDtype::BF16
        | NexusTensorDtype::LowBit(_) => kquant_matvec(dtype, rows, cols, data, x, out)?,
    }
    Ok(())
}

/// Splits `entry` (`rows x cols`) into `shards` contiguous row shards over its verified bytes, each with its own
/// disjoint slice of `out`. `Ok(None)` when the layout cannot be sharded safely (unaligned F32 or a refused plan):
/// the caller then runs serially.
///
/// # Security
/// Plan lengths are verified against the real tensor bytes before any slicing (`CWE-125`, `CWE-190`); the shard
/// count is bounded by the caller and by `plan_row_shards` (`CWE-400`); output slices are disjoint (`CWE-362`).
fn shard_items<'a>(
    nf: &'a NexusFile,
    entry: &nexus_ollama::NexusTensorEntry,
    rows: usize,
    cols: usize,
    out: &'a mut [f32],
    shards: usize,
) -> Result<Option<Vec<ShardItem<'a>>>> {
    use crate::sharding::{plan_row_shards, RowEncoding};
    let (encoding, data, scales, group_size): (RowEncoding, &[u8], &[u8], usize) = match entry.dtype
    {
        NexusTensorDtype::Ternary2BitGrouped => {
            let (s, p, g) = nf.tensor_ternary_slices(entry)?;
            (
                RowEncoding::Ternary {
                    group_size: g,
                    scales_bytes: s.len(),
                },
                p,
                s,
                g,
            )
        }
        NexusTensorDtype::F32 => (RowEncoding::F32, nf.tensor_bytes(entry)?, &[][..], 0),
        NexusTensorDtype::F16 => (RowEncoding::F16, nf.tensor_bytes(entry)?, &[][..], 0),
        NexusTensorDtype::Q8_0 => (RowEncoding::Q8, nf.tensor_bytes(entry)?, &[][..], 0),
        NexusTensorDtype::Q4_0 => (RowEncoding::Q4, nf.tensor_bytes(entry)?, &[][..], 0),
        NexusTensorDtype::Q4_K
        | NexusTensorDtype::Q5_K
        | NexusTensorDtype::Q6_K
        | NexusTensorDtype::BF16
        | NexusTensorDtype::LowBit(_) => {
            let enc = kquant_row_encoding(entry.dtype).ok_or_else(|| {
                RuntimeError::Format("K-quant dtype without a row encoding".into())
            })?;
            (enc, nf.tensor_bytes(entry)?, &[][..], 0)
        }
    };
    // plan_row_shards counts ternary tensor bytes as scales followed by codes.
    let tensor_bytes = data.len() + scales.len();
    let Ok(plan) = plan_row_shards(rows, cols, encoding, tensor_bytes, shards, shards) else {
        return Ok(None);
    };
    // F32 shards are cast in place; refuse (serial fallback) when a shard start is misaligned.
    if entry.dtype == NexusTensorDtype::F32 && bytemuck::try_cast_slice::<u8, f32>(data).is_err() {
        return Ok(None);
    }
    let dtype = entry.dtype;
    // NNS-10: shards run on the persistent matvec pool (`matvec_pool.rs`) instead of fresh scoped threads; each
    // shard is the same kernel on the same rows, so the output is bit-identical.
    let mut items = Vec::with_capacity(plan.len());
    let mut rest: &mut [f32] = out;
    for shard in &plan {
        let n = shard.row_end - shard.row_start;
        // SECURITY: disjoint output slices per shard (CWE-362).
        let (chunk, tail) = rest.split_at_mut(n);
        rest = tail;
        // For ternary, `data` holds only codes (offsets in the plan are tensor-relative incl. scales).
        let (d_range, s_range) = match dtype {
            NexusTensorDtype::Ternary2BitGrouped => {
                let stride = cols.div_ceil(4);
                (
                    shard.row_start * stride..shard.row_end * stride,
                    shard.scales.map(|r| r.start..r.end),
                )
            }
            _ => (shard.data.start..shard.data.end, None),
        };
        let d = &data[d_range];
        let sc = s_range.map(|r| &scales[r]).unwrap_or(&[][..]);
        items.push(ShardItem {
            dtype,
            rows: n,
            cols,
            group_size,
            data: d,
            scales: sc,
            out: chunk,
        });
    }
    Ok(Some(items))
}

/// LAT-8: several matvecs that share one input (q/k/v, or gate/up) in ONE pool dispatch: each tensor is split into
/// row shards in proportion to its size and all shards go to the pool together, so the layer pays one fork/join
/// instead of one per projection. Every row still runs the serial path's kernel, so results are bit-identical.
/// Returns `Ok(false)` (nothing written) when the group cannot run this way (a tensor is missing, not 2-D, has a
/// shape that does not match, or cannot be sharded); the caller then runs the projections one by one.
///
/// # Security
/// Shapes are checked against `x` and each output before slicing (`CWE-125`); the total shard count is bounded by
/// `MAX_TENSOR_SHARDS` per tensor and by the thread count (`CWE-400`); outputs are disjoint (`CWE-362`).
pub(crate) fn matvec_tensor_group(
    nf: &NexusFile,
    names: &[&str],
    x: &[f32],
    outs: &mut [&mut [f32]],
) -> Result<bool> {
    if !crate::matvec_pool::pool_enabled() {
        return Ok(false);
    }
    matvec_tensor_group_threads(
        nf,
        names,
        x,
        outs,
        crate::matvec_threads(),
        crate::matvec_parallel_min_elems(),
    )
}

/// [`matvec_tensor_group`] with an explicit thread count and size threshold (tests use `min_elems = 0` so tiny
/// fixtures take the grouped path). Not a stable API.
///
/// # Security
/// `threads` is clamped to [`crate::MATVEC_MAX_THREADS`] (`CWE-400`); see [`matvec_tensor_group`].
#[doc(hidden)]
pub fn matvec_tensor_group_threads(
    nf: &NexusFile,
    names: &[&str],
    x: &[f32],
    outs: &mut [&mut [f32]],
    threads: usize,
    min_elems: usize,
) -> Result<bool> {
    let threads = threads.clamp(1, crate::MATVEC_MAX_THREADS);
    if threads < 2 || names.len() != outs.len() || names.len() < 2 {
        return Ok(false);
    }
    let mut entries = Vec::with_capacity(names.len());
    let mut total = 0usize;
    for (name, out) in names.iter().zip(outs.iter()) {
        let Some(entry) = nf.tensor_entry(name) else {
            return Ok(false);
        };
        if entry.shape.len() != 2 || entry.shape[1] != x.len() || entry.shape[0] != out.len() {
            return Ok(false);
        }
        total = total.saturating_add(entry.shape[0].saturating_mul(entry.shape[1]));
        entries.push(entry);
    }
    if total < min_elems {
        return Ok(false);
    }
    let mut items = Vec::new();
    for (entry, out) in entries.iter().zip(outs.iter_mut()) {
        let (rows, cols) = (entry.shape[0], entry.shape[1]);
        // Shards in proportion to this tensor's share of the work (at least one, at most one per thread).
        let share = (rows.saturating_mul(cols).saturating_mul(threads)).div_ceil(total.max(1));
        let shards = share
            .clamp(1, threads)
            .min(rows)
            .min(crate::sharding::MAX_TENSOR_SHARDS);
        match shard_items(nf, entry, rows, cols, out, shards)? {
            Some(mut v) => items.append(&mut v),
            None => return Ok(false),
        }
    }
    // BML-13 (opt-in): one layout of the shared input for all matrices of the group.
    let dtypes: Vec<NexusTensorDtype> = entries.iter().map(|e| e.dtype).collect();
    let rows = entries.iter().map(|e| e.shape[0]).sum();
    let panel = InputPanel::for_one(&dtypes, rows, x);
    let kernel = |item: ShardItem<'_>| run_shard_item(item, x, panel.as_ref());
    if total < crate::MATVEC_PARALLEL_MIN_ELEMS {
        crate::matvec_pool::run_shards_prefer_inline(items, kernel)?;
    } else {
        crate::matvec_pool::run_shards(items, kernel)?;
    }
    SHARDED_MATVECS.fetch_add(names.len() as u64, std::sync::atomic::Ordering::Relaxed);
    Ok(true)
}

/// Weight-sharing batched matvec: `outs[i] = W * xs[i]` for every input, reading each block of weight rows from
/// memory once and reusing it for all inputs while it is cache-resident (the CPU form of a batched matmul).
///
/// Rows are processed in cache-sized chunks; per chunk every input runs the *same per-row kernel* as the
/// single-vector path, so each result is bit-identical to `matvec_tensor` of that input. Chunks are spread over
/// `threads` scoped threads (disjoint row ranges and disjoint output slices, `CWE-362`).
///
/// # Security
/// Shapes, byte lengths and the shard plan are validated before any slicing (`CWE-125`, `CWE-190`); the batch size
/// is bounded by `MAX_PROMPT_BLOCK` (`CWE-400`).
pub fn matvec_tensor_batch(
    nf: &NexusFile,
    tensor_name: &str,
    xs: &[&[f32]],
    outs: &mut [Vec<f32>],
    threads: usize,
) -> Result<()> {
    let entry = nf.tensor_entry(tensor_name).ok_or_else(|| {
        RuntimeError::Format(format!("tensor '{tensor_name}' not found in .nexus file"))
    })?;
    if entry.shape.len() != 2 {
        return Err(RuntimeError::Format(format!(
            "batched matvec tensor '{tensor_name}' must be 2D"
        )));
    }
    let (rows, cols) = (entry.shape[0], entry.shape[1]);
    if xs.len() != outs.len() || xs.is_empty() || xs.len() > crate::MAX_PROMPT_BLOCK {
        return Err(RuntimeError::InvalidInput(
            "batched matvec: bad batch size".into(),
        ));
    }
    for (x, o) in xs.iter().zip(outs.iter()) {
        if x.len() != cols || o.len() != rows {
            return Err(RuntimeError::Format(format!(
                "batched matvec shape mismatch for '{tensor_name}': W=[{rows},{cols}], x={}, out={}",
                x.len(),
                o.len()
            )));
        }
    }
    let dtype = entry.dtype;
    // Per-row byte strides (scales stride only for ternary).
    let (data, scales, group_size): (&[u8], &[u8], usize) = match dtype {
        NexusTensorDtype::Ternary2BitGrouped => {
            let (s, p, g) = nf.tensor_ternary_slices(entry)?;
            (p, s, g)
        }
        _ => (nf.tensor_bytes(entry)?, &[][..], 0),
    };
    let data_stride = match dtype {
        NexusTensorDtype::Ternary2BitGrouped => cols.div_ceil(4),
        NexusTensorDtype::F32 => cols * 4,
        NexusTensorDtype::F16 => cols * 2,
        NexusTensorDtype::Q8_0 => {
            if cols % 32 != 0 {
                return matvec_batch_serial_fallback(nf, tensor_name, xs, outs);
            }
            cols / 32 * 34
        }
        NexusTensorDtype::Q4_0 => {
            if cols % 32 != 0 {
                return matvec_batch_serial_fallback(nf, tensor_name, xs, outs);
            }
            cols / 32 * 18
        }
        // NFL-2: per-item kernels below; unaligned columns go to the serial fallback (which refuses them).
        NexusTensorDtype::Q4_K
        | NexusTensorDtype::Q5_K
        | NexusTensorDtype::Q6_K
        | NexusTensorDtype::BF16
        | NexusTensorDtype::LowBit(_) => match kquant_row_encoding(dtype) {
            Some(crate::sharding::RowEncoding::Blocks {
                block_elems,
                block_bytes,
            }) if cols % block_elems == 0 => cols / block_elems * block_bytes,
            _ => return matvec_batch_serial_fallback(nf, tensor_name, xs, outs),
        },
    };
    let scale_stride = if dtype == NexusTensorDtype::Ternary2BitGrouped {
        cols.div_ceil(group_size.max(1)) * 4
    } else {
        0
    };
    if data.len() != rows * data_stride
        || (scale_stride != 0 && scales.len() != rows * scale_stride)
    {
        return matvec_batch_serial_fallback(nf, tensor_name, xs, outs);
    }
    if dtype == NexusTensorDtype::F32 && bytemuck::try_cast_slice::<u8, f32>(data).is_err() {
        return matvec_batch_serial_fallback(nf, tensor_name, xs, outs);
    }
    // Rows per cache chunk: about 256 KiB of weights, at least 4 rows.
    let chunk_rows = (256 * 1024 / data_stride.max(1)).clamp(4, 1024);
    // LAT-4: with several items each row carries several items of work, so a thread may own as few as 16 rows
    // (row ranges only change which thread runs a row, never the row's arithmetic: results are unchanged).
    let min_rows = if xs.len() >= 4 { 16 } else { chunk_rows };
    let threads = threads
        .clamp(1, crate::MATVEC_MAX_THREADS)
        .min(rows.div_ceil(min_rows).max(1));
    let rows_per_thread = rows.div_ceil(threads);

    // Split every output into one slice per thread.
    let mut per_thread: Vec<Vec<&mut [f32]>> = (0..threads).map(|_| Vec::new()).collect();
    for o in outs.iter_mut() {
        let mut rest: &mut [f32] = o.as_mut_slice();
        for slot in per_thread.iter_mut() {
            let n = rows_per_thread.min(rest.len());
            let (head, tail) = rest.split_at_mut(n);
            slot.push(head);
            rest = tail;
        }
    }
    // BML-13 (opt-in): the inputs in the layout of the panel kernels; empty = the kernels below.
    let panels = InputPanel::for_batch(dtype, rows, xs);
    // NNS-10: one item per thread's row range on the persistent matvec pool; the same per-row kernels run on the
    // same rows, so every result is unchanged. SECURITY: disjoint output slices (CWE-362).
    let items: Vec<(usize, usize, Vec<&mut [f32]>)> = per_thread
        .into_iter()
        .enumerate()
        .map(|(t, outs_t)| {
            (
                t * rows_per_thread,
                ((t * rows_per_thread) + rows_per_thread).min(rows),
                outs_t,
            )
        })
        .filter(|(row0, row1, _)| row0 < row1)
        .collect();
    crate::matvec_pool::run_shards(items, |(row0, row1, mut outs_t)| -> Result<()> {
        let mut r = row0;
        while r < row1 {
            let n = chunk_rows.min(row1 - r);
            let d = &data[r * data_stride..(r + n) * data_stride];
            let sc = if scale_stride != 0 {
                &scales[r * scale_stride..(r + n) * scale_stride]
            } else {
                &[][..]
            };
            // BML-13: all panels work on this chunk while it is in the cache. SECURITY: the panel kernels check the
            // byte length and every output slice again (CWE-125, CWE-787); a chunk that a panel did not take is
            // computed below, so no output can stay unwritten.
            if !panels.is_empty() {
                let mut rest = outs_t.as_mut_slice();
                let mut done = true;
                for panel in &panels {
                    let (group, tail) = rest.split_at_mut(panel.inputs());
                    let mut dsts: Vec<&mut [f32]> = group
                        .iter_mut()
                        .map(|o| &mut o[r - row0..r - row0 + n])
                        .collect();
                    done &= panel.matvec(dtype, n, d, &mut dsts)?;
                    rest = tail;
                }
                if done {
                    r += n;
                    continue;
                }
            }
            // RTM-6: Q8_0 rows are decoded once for up to 8 items (bit-identical to the per-item
            // kernel of the same mode). `None` = classic mode or no AVX2/F16C: per-item loop below.
            if dtype == NexusTensorDtype::Q8_0 && xs.len() > 1 {
                let mut dsts: Vec<&mut [f32]> = outs_t
                    .iter_mut()
                    .map(|o| &mut o[r - row0..r - row0 + n])
                    .collect();
                if let Some(res) = nexus_ternary_kernels::fast_kernels::try_matmul_q8_0_multi(
                    n, cols, d, xs, &mut dsts,
                ) {
                    res?;
                    r += n;
                    continue;
                }
            }
            // NRT-4: Q4_0 rows are decoded once for up to 8 items (bit-identical to the per-item AVX2 kernel).
            // `None` = no AVX2: per-item loop below.
            if dtype == NexusTensorDtype::Q4_0 && xs.len() > 1 {
                let mut dsts: Vec<&mut [f32]> = outs_t
                    .iter_mut()
                    .map(|o| &mut o[r - row0..r - row0 + n])
                    .collect();
                if let Some(res) =
                    nexus_ternary_kernels::ops::try_matmul_q4_0_multi(n, cols, d, xs, &mut dsts)
                {
                    res?;
                    r += n;
                    continue;
                }
            }
            // BML-1 / BML-3: in-place low-bit rows are decoded ONCE for up to 8 items (batched decode, speculative
            // verify, prefill chunks); every item gets the bits of the one-item kernel.
            if let NexusTensorDtype::LowBit(k) = dtype {
                if xs.len() > 1 && k_multi_enabled() {
                    for (xg, og) in xs
                        .chunks(crate::lowbit::MULTI_MAX)
                        .zip(outs_t.chunks_mut(crate::lowbit::MULTI_MAX))
                    {
                        let mut dsts: Vec<&mut [f32]> = og
                            .iter_mut()
                            .map(|o| &mut o[r - row0..r - row0 + n])
                            .collect();
                        crate::lowbit::matvec_lowbit_multi(k, n, cols, d, xg, &mut dsts)?;
                    }
                    r += n;
                    continue;
                }
            }
            // BSL-7 (Basalt plan): Q4_K / Q5_K / Q6_K rows kept in place (NFL-2) are decoded once for up to 8
            // items; every item gets the bits of the one-item kernel. `None` = no AVX2: per-item loop below.
            if matches!(
                dtype,
                NexusTensorDtype::Q4_K | NexusTensorDtype::Q5_K | NexusTensorDtype::Q6_K
            ) && xs.len() > 1
                && k_multi_enabled()
            {
                let kind = match dtype {
                    NexusTensorDtype::Q4_K => "Q4_K",
                    NexusTensorDtype::Q5_K => "Q5_K",
                    _ => "Q6_K",
                };
                for (xg, og) in xs
                    .chunks(nexus_ternary_kernels::kquant::MULTI_MAX)
                    .zip(outs_t.chunks_mut(nexus_ternary_kernels::kquant::MULTI_MAX))
                {
                    let mut dsts: Vec<&mut [f32]> = og
                        .iter_mut()
                        .map(|o| &mut o[r - row0..r - row0 + n])
                        .collect();
                    match nexus_ternary_kernels::kquant::try_matvec_k_multi(
                        kind, n, cols, d, xg, &mut dsts,
                    ) {
                        Some(res) => res?,
                        None => {
                            // A one-item tail (or no AVX2) runs the one-item kernel.
                            for (x, o) in xg.iter().zip(dsts.iter_mut()) {
                                kquant_matvec(dtype, n, cols, d, x, o)?;
                            }
                        }
                    }
                }
                r += n;
                continue;
            }
            for (x, o) in xs.iter().zip(outs_t.iter_mut()) {
                let dst = &mut o[r - row0..r - row0 + n];
                match dtype {
                    NexusTensorDtype::Ternary2BitGrouped => {
                        matmul_packed_bytes(n, cols, group_size, sc, d, x, dst)?
                    }
                    NexusTensorDtype::F32 => {
                        let w = bytemuck::try_cast_slice::<u8, f32>(d)
                            .map_err(|_| RuntimeError::Format("misaligned F32 chunk".into()))?;
                        matvec_f32(n, cols, w, x, dst)?
                    }
                    NexusTensorDtype::F16 => matvec_f16(n, cols, d, x, dst)?,
                    NexusTensorDtype::Q8_0 => matvec_q8_0(n, cols, d, x, dst)?,
                    NexusTensorDtype::Q4_0 => matvec_q4_0(n, cols, d, x, dst)?,
                    NexusTensorDtype::Q4_K
                    | NexusTensorDtype::Q5_K
                    | NexusTensorDtype::Q6_K
                    | NexusTensorDtype::BF16
                    | NexusTensorDtype::LowBit(_) => kquant_matvec(dtype, n, cols, d, x, dst)?,
                }
            }
            r += n;
        }
        Ok(())
    })
}

fn matvec_batch_serial_fallback(
    nf: &NexusFile,
    name: &str,
    xs: &[&[f32]],
    outs: &mut [Vec<f32>],
) -> Result<()> {
    for (x, o) in xs.iter().zip(outs.iter_mut()) {
        matvec_tensor_threads(nf, name, x, o, 1)?;
    }
    Ok(())
}

/// Zero-copy single-row embedding lookup from `token_embd.weight`, supporting
/// all 5 `.nexus` tensor dtypes (`F32`, `F16`, `Q8_0`, `Q4_0`, `Ternary2BitGrouped`).
///
/// # Security
/// Strictly bounds-checks `token_id < vocab_size` and byte slice ranges (`CWE-125`, `CWE-190`).
pub fn embed_lookup(nf: &NexusFile, token_id: u32, out: &mut [f32]) -> Result<()> {
    embed_lookup_named(nf, "token_embd.weight", token_id, out)
}

/// Row `token_id` of the embedding-like table `name` (`[rows, cols]`), dequantised into `out` (`cols` long). Used for
/// `token_embd.weight` and the Gemma 4 per-layer table (NRT-3).
///
/// # Security
/// Row and length are bounds-checked before any byte is read (CWE-125, CWE-787).
pub fn embed_lookup_named(
    nf: &NexusFile,
    name: &str,
    token_id: u32,
    out: &mut [f32],
) -> Result<()> {
    let entry = nf
        .tensor_entry(name)
        .ok_or_else(|| RuntimeError::Format(format!("missing required tensor '{name}'")))?;
    if entry.shape.len() != 2 {
        return Err(RuntimeError::Format(format!(
            "{name} must be 2D, got {:?}",
            entry.shape
        )));
    }
    let vocab_size = entry.shape[0];
    let cols = entry.shape[1];
    let row = token_id as usize;
    if row >= vocab_size {
        return Err(RuntimeError::InvalidInput(format!(
            "token_id {row} >= vocab_size {vocab_size}"
        )));
    }
    if out.len() != cols {
        return Err(RuntimeError::Format(format!(
            "embedding output len {} != hidden_size {cols}",
            out.len()
        )));
    }

    match entry.dtype {
        NexusTensorDtype::F32 => {
            let raw = nf.tensor_bytes(entry)?;
            let row_bytes = cols
                .checked_mul(4)
                .ok_or_else(|| RuntimeError::Format("F32 embed row overflow".into()))?;
            let start = row
                .checked_mul(row_bytes)
                .ok_or_else(|| RuntimeError::Format("F32 embed offset overflow".into()))?;
            let slice = raw
                .get(start..start + row_bytes)
                .ok_or_else(|| RuntimeError::Format("F32 embedding row out of bounds".into()))?;
            // The selected row is exactly cols * 4 bytes long.
            for (dst, chunk) in out.iter_mut().zip(slice.chunks(4)) {
                *dst = f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            }
        }
        NexusTensorDtype::F16 => {
            let raw = nf.tensor_bytes(entry)?;
            let row_bytes = cols
                .checked_mul(2)
                .ok_or_else(|| RuntimeError::Format("F16 embed row overflow".into()))?;
            let start = row
                .checked_mul(row_bytes)
                .ok_or_else(|| RuntimeError::Format("F16 embed offset overflow".into()))?;
            let slice = raw
                .get(start..start + row_bytes)
                .ok_or_else(|| RuntimeError::Format("F16 embedding row out of bounds".into()))?;
            // The selected row is exactly cols * 2 bytes long.
            for (dst, chunk) in out.iter_mut().zip(slice.chunks(2)) {
                *dst = f16_to_f32(u16::from_le_bytes([chunk[0], chunk[1]]));
            }
        }
        NexusTensorDtype::Q8_0 => {
            if cols % 32 != 0 {
                return Err(RuntimeError::Format(format!(
                    "Q8_0 embedding cols ({cols}) must be multiple of 32"
                )));
            }
            let raw = nf.tensor_bytes(entry)?;
            let blocks = cols / 32;
            let row_bytes = blocks * 34;
            let start = row * row_bytes;
            let slice = raw
                .get(start..start + row_bytes)
                .ok_or_else(|| RuntimeError::Format("Q8_0 embedding row out of bounds".into()))?;
            for b in 0..blocks {
                let blk = &slice[b * 34..(b + 1) * 34];
                let d = f16_to_f32(u16::from_le_bytes([blk[0], blk[1]]));
                for j in 0..32 {
                    out[b * 32 + j] = (blk[2 + j] as i8 as f32) * d;
                }
            }
        }
        NexusTensorDtype::Q4_0 => {
            if cols % 32 != 0 {
                return Err(RuntimeError::Format(format!(
                    "Q4_0 embedding cols ({cols}) must be multiple of 32"
                )));
            }
            let raw = nf.tensor_bytes(entry)?;
            let blocks = cols / 32;
            let row_bytes = blocks * 18;
            let start = row * row_bytes;
            let slice = raw
                .get(start..start + row_bytes)
                .ok_or_else(|| RuntimeError::Format("Q4_0 embedding row out of bounds".into()))?;
            for b in 0..blocks {
                let blk = &slice[b * 18..(b + 1) * 18];
                let d = f16_to_f32(u16::from_le_bytes([blk[0], blk[1]]));
                for j in 0..16 {
                    let byte = blk[2 + j];
                    out[b * 32 + j] = ((byte & 0x0f) as i32 - 8) as f32 * d;
                    out[b * 32 + j + 16] = ((byte >> 4) as i32 - 8) as f32 * d;
                }
            }
        }
        // NFL-2 (opt-in): one embedding row of an in-place K-quant / BF16 table, decoded with the kernels' own
        // block decoders (bit-identical to the load-time dequantiser).
        NexusTensorDtype::Q4_K
        | NexusTensorDtype::Q5_K
        | NexusTensorDtype::Q6_K
        | NexusTensorDtype::BF16
        | NexusTensorDtype::LowBit(_) => {
            use nexus_ternary_kernels::kquant as kq;
            let Some(crate::sharding::RowEncoding::Blocks {
                block_elems,
                block_bytes,
            }) = kquant_row_encoding(entry.dtype)
            else {
                return Err(RuntimeError::Format(
                    "K-quant dtype without a row encoding".into(),
                ));
            };
            // SECURITY: whole blocks per row and an overflow-checked, bounds-checked row slice (CWE-125, CWE-190).
            if cols % block_elems != 0 {
                return Err(RuntimeError::Format(format!(
                    "{} embedding cols ({cols}) must be a multiple of {block_elems}",
                    entry.dtype.as_str()
                )));
            }
            let raw = nf.tensor_bytes(entry)?;
            let row_bytes = cols / block_elems * block_bytes;
            let start = row
                .checked_mul(row_bytes)
                .ok_or_else(|| RuntimeError::Format("embedding offset overflow".into()))?;
            let slice = raw
                .get(start..start + row_bytes)
                .ok_or_else(|| RuntimeError::Format("embedding row out of bounds".into()))?;
            match entry.dtype {
                // BML-1: one row of an in-place low-bit table, decoded with the kernels' own block decoder.
                NexusTensorDtype::LowBit(k) => {
                    let mut buf = [0.0f32; crate::lowbit::LOWBIT_BLOCK];
                    for (blk, dst) in slice
                        .chunks_exact(block_bytes)
                        .zip(out.as_chunks_mut::<{ crate::lowbit::LOWBIT_BLOCK }>().0)
                    {
                        nexus_ollama::quant::dequantize_block_into(k.ggml_type(), blk, &mut buf)
                            .map_err(|e| {
                                RuntimeError::Format(format!("{} block: {e}", k.as_str()))
                            })?;
                        dst.copy_from_slice(&buf);
                    }
                }
                NexusTensorDtype::BF16 => {
                    for (dst, c) in out.iter_mut().zip(slice.as_chunks::<2>().0) {
                        *dst = kq::bf16_to_f32(u16::from_le_bytes([c[0], c[1]]));
                    }
                }
                dt => {
                    let mut buf = [0.0f32; kq::QK_K];
                    for (blk, dst) in slice
                        .chunks_exact(block_bytes)
                        .zip(out.as_chunks_mut::<{ kq::QK_K }>().0)
                    {
                        if dt == NexusTensorDtype::Q4_K {
                            let b: &[u8; kq::Q4_K_BLOCK_BYTES] = blk
                                .try_into()
                                .map_err(|_| RuntimeError::Format("Q4_K block size".into()))?;
                            kq::dequant_block_q4_k(b, &mut buf);
                        } else if dt == NexusTensorDtype::Q5_K {
                            let b: &[u8; kq::Q5_K_BLOCK_BYTES] = blk
                                .try_into()
                                .map_err(|_| RuntimeError::Format("Q5_K block size".into()))?;
                            kq::dequant_block_q5_k(b, &mut buf);
                        } else {
                            let b: &[u8; kq::Q6_K_BLOCK_BYTES] = blk
                                .try_into()
                                .map_err(|_| RuntimeError::Format("Q6_K block size".into()))?;
                            kq::dequant_block_q6_k(b, &mut buf);
                        }
                        dst.copy_from_slice(&buf);
                    }
                }
            }
        }
        NexusTensorDtype::Ternary2BitGrouped => {
            let (scales_bytes, packed, group_size) = nf.tensor_ternary_slices(entry)?;
            let groups_per_row = cols.div_ceil(group_size);
            let row_packed_bytes = cols.div_ceil(4);
            let p_start = row * row_packed_bytes;
            let row_p = packed
                .get(p_start..p_start + row_packed_bytes)
                .ok_or_else(|| {
                    RuntimeError::Format("Ternary embedding row packed slice out of bounds".into())
                })?;
            for g in 0..groups_per_row {
                let s_off = (row * groups_per_row + g) * 4;
                let sb = scales_bytes.get(s_off..s_off + 4).ok_or_else(|| {
                    RuntimeError::Format("Ternary embedding scale out of bounds".into())
                })?;
                let alpha = f32::from_le_bytes([sb[0], sb[1], sb[2], sb[3]]);
                let c_start = g * group_size;
                let c_end = (c_start + group_size).min(cols);
                for c in c_start..c_end {
                    let code = (row_p[c >> 2] >> ((c & 3) * 2)) & 0b11;
                    let tv = TernaryValue::from_two_bit_code(code);
                    out[c] = (tv as i8 as f32) * alpha;
                }
            }
        }
    }

    Ok(())
}

/// Per-head sizes of multi-head latent attention (NRT-3): non-rotary and rotary query/key parts, value size and the
/// latent rank.
#[derive(Debug, Clone, Copy)]
pub struct MlaHeadGeometry {
    pub dn: usize,
    pub dr: usize,
    pub dv: usize,
    pub r: usize,
}

/// Absorbed MLA attention for one head (NRT-3). `q_nope` and `q_pe` are the head's query parts, `w_h` its rows of
/// `kv_b_proj` (`dn` key rows, then `dv` value rows, each `r` wide), `pages` the cached `[c_kv ; k_pe]` entries in
/// pages of [`KV_PAGE_TOKENS`]. Writes the head's `dv` outputs.
///
/// score(t) = scale * ((W_UK^T q_nope) . c_t + q_pe . k_pe_t); out = W_UV (sum_t softmax(score)_t c_t).
///
/// # Security
/// Every slice length is checked before use (CWE-125); the softmax subtracts the maximum, and a non-finite score
/// fails closed instead of spreading NaN (CWE-754).
#[allow(clippy::too_many_arguments)]
pub fn mla_attend_head(
    q_nope: &[f32],
    q_pe: &[f32],
    w_h: &[f32],
    pages: &[&[f32]],
    seq: usize,
    g: &MlaHeadGeometry,
    scale: f32,
    out: &mut [f32],
) -> Result<()> {
    let stride = g.r + g.dr;
    if q_nope.len() != g.dn
        || q_pe.len() != g.dr
        || w_h.len() != (g.dn + g.dv) * g.r
        || out.len() != g.dv
        || pages.len() * KV_PAGE_TOKENS < seq
        || pages.iter().any(|p| p.len() < KV_PAGE_TOKENS * stride)
    {
        return Err(RuntimeError::Format(
            "MLA head inputs do not match the geometry".into(),
        ));
    }
    let q_abs = mla_latent_query(q_nope, w_h, g);
    let entry = |t: usize| {
        let off = (t % KV_PAGE_TOKENS) * stride;
        &pages[t / KV_PAGE_TOKENS][off..off + stride]
    };
    let mut scores = Vec::with_capacity(seq);
    let mut max = f32::NEG_INFINITY;
    for t in 0..seq {
        let e = entry(t);
        let s = (dot(&q_abs, &e[..g.r]) + dot(q_pe, &e[g.r..])) * scale;
        if !s.is_finite() {
            return Err(RuntimeError::Format(
                "non-finite MLA attention score".into(),
            ));
        }
        max = max.max(s);
        scores.push(s);
    }
    let mut sum = 0.0f32;
    for s in scores.iter_mut() {
        *s = (*s - max).exp();
        sum += *s;
    }
    let mut o_c = vec![0.0f32; g.r];
    for (t, &p) in scores.iter().enumerate() {
        let c = &entry(t)[..g.r];
        let p = p / sum;
        for (o, &cv) in o_c.iter_mut().zip(c) {
            *o += p * cv;
        }
    }
    for (j, o) in out.iter_mut().enumerate() {
        let row = &w_h[(g.dn + j) * g.r..(g.dn + j + 1) * g.r];
        *o = dot(row, &o_c);
    }
    Ok(())
}

/// One head's query mapped into latent space: `q_abs = W_UK^T q_nope` (lengths checked by the callers).
fn mla_latent_query(q_nope: &[f32], w_h: &[f32], g: &MlaHeadGeometry) -> Vec<f32> {
    let mut q_abs = vec![0.0f32; g.r];
    for (i, &qi) in q_nope.iter().enumerate() {
        let row = &w_h[i * g.r..(i + 1) * g.r];
        for (a, &wv) in q_abs.iter_mut().zip(row) {
            *a += qi * wv;
        }
    }
    q_abs
}

/// One head's inputs to [`mla_attend_heads_compressed`]: the two query parts and the head's `kv_b_proj` rows, laid
/// out as for [`mla_attend_head`].
#[derive(Debug, Clone, Copy)]
pub struct MlaHead<'a> {
    pub q_nope: &'a [f32],
    pub q_pe: &'a [f32],
    pub w_h: &'a [f32],
}

/// BML-6: absorbed MLA attention for several heads over **compressed** latent pages (`f16`, `int8c`).
///
/// Decodes one page (16 rows, about 36 KiB for DeepSeek, so it stays in the L2 cache) into a scratch buffer, uses it
/// for every head, then moves on: once for the scores and once for the weighted latents. The history is therefore
/// never rebuilt as `f32` as a whole, and memory traffic from the cache itself shrinks with the page format. The
/// arithmetic and its order are those of [`mla_attend_head`], so the result is bit-identical to running that kernel on
/// decoded pages (tested). `group` and `centre` are the cache's int8 scale group and centre row; `out` receives
/// `heads.len() * dv` values.
///
/// # Security
/// Head, centre and output lengths and the page count are checked against the geometry before any read (CWE-125);
/// page reads themselves are bounds-checked slices; a non-finite score fails closed (CWE-754). No `unsafe`.
#[allow(clippy::too_many_arguments)]
pub fn mla_attend_heads_compressed(
    heads: &[MlaHead<'_>],
    pages: &[std::sync::Arc<crate::kv_store::KvPageBuf>],
    group: usize,
    centre: Option<&[f32]>,
    seq: usize,
    g: &MlaHeadGeometry,
    scale: f32,
    out: &mut [f32],
) -> Result<()> {
    let stride = g.r + g.dr;
    let heads_ok = heads.iter().all(|h| {
        h.q_nope.len() == g.dn && h.q_pe.len() == g.dr && h.w_h.len() == (g.dn + g.dv) * g.r
    });
    if !heads_ok
        || out.len() != heads.len() * g.dv
        || g.dv == 0
        || group == 0
        || !stride.is_multiple_of(group)
        || centre.is_some_and(|c| c.len() != stride)
        || pages.len() * KV_PAGE_TOKENS < seq
        || pages.iter().any(|p| !p.fits(stride, group))
    {
        return Err(RuntimeError::Format(
            "MLA head inputs do not match the geometry".into(),
        ));
    }
    let q_abs: Vec<Vec<f32>> = heads
        .iter()
        .map(|h| mla_latent_query(h.q_nope, h.w_h, g))
        .collect();
    let mut rows = vec![0.0f32; KV_PAGE_TOKENS * stride];
    // `scores[h * seq + t]`: head h's score of token t.
    let mut scores = vec![0.0f32; heads.len() * seq];
    let mut max = vec![f32::NEG_INFINITY; heads.len()];
    for t0 in (0..seq).step_by(KV_PAGE_TOKENS) {
        let n = (seq - t0).min(KV_PAGE_TOKENS);
        let page = &pages[t0 / KV_PAGE_TOKENS];
        for (slot, row) in rows.chunks_exact_mut(stride).take(n).enumerate() {
            page.decode_head_into(slot, stride, group, 0, centre, row);
        }
        for (h, hq) in heads.iter().enumerate() {
            for (slot, e) in rows.chunks_exact(stride).take(n).enumerate() {
                let s = (dot(&q_abs[h], &e[..g.r]) + dot(hq.q_pe, &e[g.r..])) * scale;
                if !s.is_finite() {
                    return Err(RuntimeError::Format(
                        "non-finite MLA attention score".into(),
                    ));
                }
                max[h] = max[h].max(s);
                scores[h * seq + t0 + slot] = s;
            }
        }
    }
    // Softmax weights in place, normalised as in `mla_attend_head`.
    for (hs, &m) in scores.chunks_exact_mut(seq.max(1)).zip(&max) {
        let mut sum = 0.0f32;
        for s in hs.iter_mut() {
            *s = (*s - m).exp();
            sum += *s;
        }
        for s in hs.iter_mut() {
            *s /= sum;
        }
    }
    // Second pass: only the latent part of each row is needed.
    let mut o_c = vec![0.0f32; heads.len() * g.r];
    for t0 in (0..seq).step_by(KV_PAGE_TOKENS) {
        let n = (seq - t0).min(KV_PAGE_TOKENS);
        let page = &pages[t0 / KV_PAGE_TOKENS];
        for (slot, row) in rows.chunks_exact_mut(stride).take(n).enumerate() {
            page.decode_head_into(slot, stride, group, 0, centre, &mut row[..g.r]);
        }
        for (h, o) in o_c.chunks_exact_mut(g.r).enumerate() {
            for (slot, e) in rows.chunks_exact(stride).take(n).enumerate() {
                let p = scores[h * seq + t0 + slot];
                for (o, &cv) in o.iter_mut().zip(&e[..g.r]) {
                    *o += p * cv;
                }
            }
        }
    }
    for ((h, o), out_h) in heads
        .iter()
        .zip(o_c.chunks_exact(g.r))
        .zip(out.chunks_exact_mut(g.dv))
    {
        for (j, v) in out_h.iter_mut().enumerate() {
            *v = dot(&h.w_h[(g.dn + j) * g.r..(g.dn + j + 1) * g.r], o);
        }
    }
    Ok(())
}

fn dot(a: &[f32], b: &[f32]) -> f32 {
    a.iter().zip(b).map(|(x, y)| x * y).sum()
}

/// Expert routing with a model's own rule (NRT-3): softmax or sigmoid scores, an optional selection-only bias
/// (DeepSeek-V3 `exp_probs_b`), optional group-limited choice (best `kept` of `groups` groups; a group scores the
/// maximum of its experts under softmax gating, as in DeepSeek-V2, and the sum of its best two under sigmoid gating,
/// as in DeepSeek-V3), then the top `top_k` experts weighted by their un-biased scores, optionally renormalised and
/// scaled. Ties go to the lower expert index, as in [`moe_topk_select`].
///
/// # Security
/// Non-finite logits are treated as never chosen; a bias or group setting that does not fit the expert count is
/// refused (CWE-20, CWE-754).
pub fn route_experts_with(
    routing: &nexus_ollama::MoeRouting,
    logits: &[f32],
    select_bias: Option<&[f32]>,
    top_k: usize,
) -> Result<Vec<(usize, f32)>> {
    let n = logits.len();
    if n == 0 || top_k == 0 {
        return Ok(Vec::new());
    }
    let probs: Vec<f32> = match routing.gating.as_str() {
        "softmax" => {
            let max = logits
                .iter()
                .copied()
                .filter(|x| x.is_finite())
                .fold(f32::NEG_INFINITY, f32::max);
            let e: Vec<f32> = logits
                .iter()
                .map(|&x| if x.is_finite() { (x - max).exp() } else { 0.0 })
                .collect();
            let s: f32 = e.iter().sum();
            if s > 0.0 {
                e.iter().map(|v| v / s).collect()
            } else {
                vec![1.0 / n as f32; n]
            }
        }
        "sigmoid" => logits
            .iter()
            .map(|&x| {
                if x.is_finite() {
                    1.0 / (1.0 + (-x).exp())
                } else {
                    0.0
                }
            })
            .collect(),
        other => {
            return Err(RuntimeError::Format(format!(
                "unsupported expert gating '{other}'"
            )))
        }
    };
    let mut sel = probs.clone();
    if let Some(b) = select_bias {
        if b.len() != n {
            return Err(RuntimeError::Format(
                "expert selection bias does not match the expert count".into(),
            ));
        }
        sel.iter_mut().zip(b).for_each(|(s, x)| *s += x);
    }
    if let Some((groups, kept)) = routing.groups {
        if groups == 0 || !n.is_multiple_of(groups) || kept == 0 || kept > groups {
            return Err(RuntimeError::Format(
                "expert groups do not fit the expert count".into(),
            ));
        }
        let size = n / groups;
        let mut gscore: Vec<(usize, f32)> = (0..groups)
            .map(|g| {
                let mut v: Vec<f32> = sel[g * size..(g + 1) * size].to_vec();
                v.sort_by(|a, b| b.total_cmp(a));
                let score = if routing.gating == "sigmoid" {
                    v.iter().take(2).sum()
                } else {
                    v[0]
                };
                (g, score)
            })
            .collect();
        gscore.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let keep: Vec<usize> = gscore.iter().take(kept).map(|(g, _)| *g).collect();
        for (i, s) in sel.iter_mut().enumerate() {
            if !keep.contains(&(i / size)) {
                *s = f32::NEG_INFINITY;
            }
        }
    }
    let mut order: Vec<usize> = (0..n)
        .filter(|&i| logits[i].is_finite() && sel[i] > f32::NEG_INFINITY)
        .collect();
    order.sort_by(|&a, &b| sel[b].total_cmp(&sel[a]).then_with(|| a.cmp(&b)));
    order.truncate(top_k.min(n));
    let mut chosen: Vec<(usize, f32)> = order.into_iter().map(|i| (i, probs[i])).collect();
    if routing.norm_topk {
        let s: f32 = chosen.iter().map(|(_, w)| w).sum();
        if s > 0.0 && s.is_finite() {
            chosen.iter_mut().for_each(|(_, w)| *w /= s);
        }
    }
    chosen.iter_mut().for_each(|(_, w)| *w *= routing.scale);
    Ok(chosen)
}

fn require_role<'a>(layer: &'a LayerDescriptor, role: &str) -> Result<&'a str> {
    layer.tensors.get(role).map(String::as_str).ok_or_else(|| {
        RuntimeError::Format(format!(
            "layer {} ({:?}) missing required tensor role '{role}'",
            layer.index, layer.kind
        ))
    })
}

/// Loads and checks one Mamba-2 layer's small parameters (MA-25).
///
/// # Security
/// Every length is checked against the declared `d_inner`, `d_state`, heads and groups before use, and the
/// head/group split must divide exactly (CWE-125, CWE-190, CWE-754); a mismatching file is refused.
/// Reads the small parameters of a Gated DeltaNet layer (conv taps, `A`, `dt_bias`, gated-norm weight) and checks
/// them against the manifest's validated geometry.
///
/// # Security
/// Geometry bounded by `GatedDeltaSpec::is_valid` (CWE-190, CWE-400); every tensor length checked (CWE-125); `A`
/// must be finite and not positive so the decay `exp(A softplus(.))` stays in `(0, 1]` (CWE-754).
fn load_gdn_layer_weights(
    nf: &NexusFile,
    layer: &LayerDescriptor,
) -> Result<crate::gated_delta::GdnWeights> {
    let arch = &nf.manifest().architecture;
    let bad =
        |what: &str| RuntimeError::Format(format!("Gated DeltaNet layer {}: {what}", layer.index));
    let spec = arch
        .variant
        .gated_delta
        .clone()
        .ok_or_else(|| bad("missing gated_delta geometry"))?;
    if !spec.is_valid() {
        return Err(bad("invalid geometry"));
    }
    let read = |role: &str, len: usize| -> Result<Vec<f32>> {
        let v = nf.read_tensor_f32(require_role(layer, role)?)?;
        if v.len() != len || v.iter().any(|x| !x.is_finite()) {
            return Err(bad(&format!(
                "tensor '{role}' has {} values (want {len}) or is not finite",
                v.len()
            )));
        }
        Ok(v)
    };
    let a = read("a_log", spec.v_heads)?;
    if a.iter().any(|x| *x > 0.0) {
        return Err(bad("A must not be positive"));
    }
    // The projections must have the rows the geometry needs (checked once here, not per token).
    for (role, rows) in [
        ("gdn_qkv", spec.conv_dim()),
        ("gdn_z", spec.value_dim()),
        ("gdn_beta", spec.v_heads),
        ("gdn_alpha", spec.v_heads),
    ] {
        let name = require_role(layer, role)?;
        let have = nf
            .tensor_entry(name)
            .filter(|t| t.shape.len() == 2)
            .and_then(|t| t.shape.first().copied())
            .ok_or_else(|| bad(&format!("tensor '{role}' missing")))?;
        if have != rows {
            return Err(bad(&format!(
                "tensor '{role}' has {have} rows, expected {rows}"
            )));
        }
    }
    Ok(crate::gated_delta::GdnWeights {
        conv_weight: read("conv1d_weight", spec.conv_dim() * spec.conv_kernel)?,
        dt_bias: read("dt_proj_bias", spec.v_heads)?,
        norm_weight: read("ssm_norm", spec.head_v_dim)?,
        a,
        spec,
    })
}

/// Reads and checks one LFM2 short-conv layer (NRT-3): `sc_in` is `[3 * hidden, hidden]`, `sc_out` is
/// `[hidden, hidden]` and the depthwise kernel `sc_conv` is `[hidden, L]` with `2 <= L <= 16`.
///
/// # Security
/// Shapes come from the untrusted model file and are checked before any state is sized from them (CWE-20, CWE-400).
fn load_shortconv_layer_weights(
    nf: &NexusFile,
    layer: &LayerDescriptor,
) -> Result<(Vec<f32>, usize)> {
    let h = nf.manifest().architecture.hidden_size;
    let bad =
        |what: &str| RuntimeError::Format(format!("short-conv layer {}: {what}", layer.index));
    let shape = |role: &str| -> Result<Vec<usize>> {
        nf.tensor_entry(require_role(layer, role)?)
            .map(|e| e.shape.clone())
            .ok_or_else(|| bad("missing tensor"))
    };
    if shape("sc_in")? != [3 * h, h] || shape("sc_out")? != [h, h] {
        return Err(bad("projection shapes do not match the hidden size"));
    }
    let conv = shape("sc_conv")?;
    let l = match conv.as_slice() {
        [rows, l] if *rows == h && (2..=16).contains(l) => *l,
        _ => return Err(bad("conv kernel must be [hidden, L] with 2 <= L <= 16")),
    };
    let w = nf.read_tensor_f32(require_role(layer, "sc_conv")?)?;
    if w.len() != h * l || w.iter().any(|v| !v.is_finite()) {
        return Err(bad("conv kernel values are invalid"));
    }
    Ok((w, l))
}

fn load_mamba2_layer_weights(
    nf: &NexusFile,
    layer: &LayerDescriptor,
) -> Result<OwnedMamba2Weights> {
    let arch = &nf.manifest().architecture;
    let bad = |what: &str| RuntimeError::Format(format!("Mamba-2 layer {}: {what}", layer.index));
    let d_inner = layer
        .ssm_d_inner
        .or(arch.ssm_d_inner)
        .ok_or_else(|| bad("missing d_inner"))?;
    let d_conv = layer
        .ssm_d_conv
        .or(arch.ssm_d_conv)
        .ok_or_else(|| bad("missing d_conv"))?;
    let d_state = layer
        .ssm_d_state
        .or(arch.ssm_d_state)
        .ok_or_else(|| bad("missing d_state"))?;
    let n_head = layer
        .ssm_dt_rank
        .or(arch.ssm_dt_rank)
        .ok_or_else(|| bad("missing head count"))?;
    let n_group = arch.variant.ssm_groups.unwrap_or(1);
    if [d_inner, d_conv, d_state, n_head, n_group].contains(&0)
        || n_head % n_group != 0
        || d_inner % n_head != 0
        || d_inner % n_group != 0
        || d_conv > 64
    {
        return Err(bad("invalid geometry"));
    }
    let conv_channels = n_group
        .checked_mul(d_state)
        .and_then(|v| v.checked_mul(2))
        .and_then(|v| v.checked_add(d_inner))
        .ok_or_else(|| bad("size overflow"))?;
    let read = |role: &str, len: usize| -> Result<Vec<f32>> {
        let v = nf.read_tensor_f32(require_role(layer, role)?)?;
        if v.len() != len {
            return Err(bad(&format!(
                "tensor '{role}' has {} values, expected {len}",
                v.len()
            )));
        }
        Ok(v)
    };
    let conv_weight = read("conv1d_weight", conv_channels * d_conv)?;
    let conv_bias = match layer.tensors.get("conv1d_bias") {
        Some(_) => Some(read("conv1d_bias", conv_channels)?),
        None => None,
    };
    let a = read("a_log", n_head)?;
    if a.iter().any(|x| !x.is_finite() || *x > 0.0) {
        return Err(bad("A must be finite and not positive"));
    }
    Ok(OwnedMamba2Weights {
        conv_weight,
        conv_bias,
        dt_bias: read("dt_proj_bias", n_head)?,
        a,
        d_skip: read("d_skip", n_head)?,
        norm_weight: read("ssm_norm", d_inner)?,
        d_inner,
        conv_channels,
        d_conv,
        d_state,
        n_head,
        n_group,
    })
}

fn load_ssm_layer_weights(nf: &NexusFile, layer: &LayerDescriptor) -> Result<OwnedSsmLayerWeights> {
    let arch = &nf.manifest().architecture;
    let conv_name = require_role(layer, "conv1d_weight")?;
    let x_proj_name = require_role(layer, "x_proj")?;
    let dt_proj_name = require_role(layer, "dt_proj_weight")?;
    let a_log_name = require_role(layer, "a_log")?;
    let d_skip_name = require_role(layer, "d_skip")?;

    let conv_entry = nf
        .tensor_entry(conv_name)
        .ok_or_else(|| RuntimeError::Format(format!("missing tensor '{conv_name}'")))?;
    let a_log_entry = nf
        .tensor_entry(a_log_name)
        .ok_or_else(|| RuntimeError::Format(format!("missing tensor '{a_log_name}'")))?;
    let dt_entry = nf
        .tensor_entry(dt_proj_name)
        .ok_or_else(|| RuntimeError::Format(format!("missing tensor '{dt_proj_name}'")))?;

    let d_inner = layer
        .ssm_d_inner
        .or(arch.ssm_d_inner)
        .or_else(|| a_log_entry.shape.first().copied())
        .ok_or_else(|| RuntimeError::Format("unable to determine SSM d_inner".into()))?;
    let d_conv = layer
        .ssm_d_conv
        .or(arch.ssm_d_conv)
        .or_else(|| conv_entry.shape.last().copied())
        .ok_or_else(|| RuntimeError::Format("unable to determine SSM d_conv".into()))?;
    let d_state = layer
        .ssm_d_state
        .or(arch.ssm_d_state)
        .or_else(|| a_log_entry.shape.get(1).copied())
        .ok_or_else(|| RuntimeError::Format("unable to determine SSM d_state".into()))?;
    let dt_rank = layer
        .ssm_dt_rank
        .or(arch.ssm_dt_rank)
        .or_else(|| dt_entry.shape.get(1).copied())
        .ok_or_else(|| RuntimeError::Format("unable to determine SSM dt_rank".into()))?;

    let conv_weight = nf.read_tensor_f32(conv_name)?;
    let conv_bias = match layer.tensors.get("conv1d_bias") {
        Some(name) => Some(nf.read_tensor_f32(name)?),
        None => None,
    };
    let x_proj_weight = nf.read_tensor_f32(x_proj_name)?;
    let dt_proj_weight = nf.read_tensor_f32(dt_proj_name)?;
    let dt_proj_bias = match layer.tensors.get("dt_proj_bias") {
        Some(name) => Some(nf.read_tensor_f32(name)?),
        None => None,
    };
    let a_log = nf.read_tensor_f32(a_log_name)?;
    let d_skip = nf.read_tensor_f32(d_skip_name)?;

    Ok(OwnedSsmLayerWeights {
        conv_weight,
        conv_bias,
        x_proj_weight,
        dt_proj_weight,
        dt_proj_bias,
        a_log,
        d_skip,
        d_inner,
        d_conv,
        d_state,
        dt_rank,
    })
}

#[cfg(test)]
mod attention_head_norm_tests {
    use super::{combined_stop_sequences, normalize_attention_heads};

    #[test]
    fn model_and_request_stops_are_additive_and_bounded() {
        let model = vec!["<|endoftext|>".to_string(), "<|im_end|>".to_string()];
        let request = vec!["<|im_end|>".to_string(), "CUSTOM".to_string()];
        assert_eq!(
            combined_stop_sequences(&model, &request).unwrap(),
            vec!["<|endoftext|>", "<|im_end|>", "CUSTOM"]
        );
        let many: Vec<String> = (0..32).map(|i| format!("stop{i}")).collect();
        assert!(combined_stop_sequences(&model, &many).is_err());
    }

    #[test]
    fn norms_are_applied_separately_to_each_head() {
        let mut values = vec![3.0, 4.0, 0.0, 10.0];
        normalize_attention_heads(&mut values, 2, &[2.0, 0.5], 1e-5).unwrap();
        let expected = [
            3.0 * 2.0 / (12.5_f32 + 1e-5).sqrt(),
            4.0 * 0.5 / (12.5_f32 + 1e-5).sqrt(),
            0.0,
            5.0 / (50.0_f32 + 1e-5).sqrt(),
        ];
        for (actual, reference) in values.iter().zip(expected) {
            assert!((actual - reference).abs() < 1e-6);
        }
        assert!(normalize_attention_heads(&mut values, 0, &[], 1e-5).is_err());
        assert!(normalize_attention_heads(&mut values, 3, &[1.0; 3], 1e-5).is_err());
        assert!(normalize_attention_heads(&mut values, 2, &[1.0], 1e-5).is_err());
    }
}

#[cfg(test)]
mod speculation_choice_tests {
    use super::{early_exit_replaced, speculation_mode};

    #[test]
    fn the_environment_wins_over_the_saved_setting() {
        assert_eq!(speculation_mode(None, false), "");
        assert_eq!(speculation_mode(None, true), "prompt-lookup");
        // A blank value counts as not set.
        assert_eq!(speculation_mode(Some("  "), true), "prompt-lookup");
        for v in ["off", "suffix", "mtp", "early-exit", "nonsense"] {
            assert_eq!(speculation_mode(Some(v), true), v);
            assert_eq!(speculation_mode(Some(v), false), v);
        }
    }

    #[test]
    fn early_exit_is_replaced_only_where_a_recurrent_model_may_draft() {
        assert!(early_exit_replaced(true, false, Some(0)));
        // An attention-only model runs the early exit that was asked for.
        assert!(!early_exit_replaced(true, true, Some(0)));
        // Drafting is off for the request, or another drafter was asked for: nothing to say.
        assert!(!early_exit_replaced(false, false, Some(0)));
        assert!(!early_exit_replaced(true, false, None));
    }
}

#[cfg(test)]
mod prefix_limit_tests {
    use super::*;

    const MIB: usize = 1024 * 1024;

    #[test]
    fn the_token_cap_comes_from_the_setting_within_its_limits() {
        for (value, cap) in [
            (None, 16_384),
            (Some("nonsense"), 16_384),
            (Some(" 32768 "), 32_768),
            (Some("0"), KV_PAGE_TOKENS),
            (Some("99999999"), 1_048_576),
        ] {
            assert_eq!(prefix_cache_tokens(value), cap, "{value:?}");
        }
    }

    #[test]
    fn a_beginning_over_a_limit_is_named_with_its_sizes() {
        assert_eq!(prefix_too_large_note(128, MIB, 128, MIB), None);
        assert_eq!(prefix_too_large_note(128, usize::MAX, 128, 0), None);
        let bytes = prefix_too_large_note(4096, 600 * MIB + 1, 16_384, 512 * MIB).unwrap();
        assert!(bytes.contains("4096 tokens"), "{bytes}");
        assert!(bytes.contains("601 MiB"), "{bytes}");
        assert!(bytes.contains("512 MiB"), "{bytes}");
        assert!(bytes.contains("NEXUS_PREFIX_CACHE_MIB"), "{bytes}");
        let tokens = prefix_too_large_note(20_000, 0, 16_384, 512 * MIB).unwrap();
        assert!(tokens.contains("20000 tokens"), "{tokens}");
        assert!(tokens.contains("NEXUS_PREFIX_CACHE_TOKENS"), "{tokens}");
        assert!(!bytes.contains('\n') && !tokens.contains('\n'));
    }

    #[test]
    fn the_log_line_is_written_once_per_loaded_model() {
        let mut cache = PrefixCache {
            max_entries: 4,
            max_tokens: 64,
            max_bytes: MIB,
            ..PrefixCache::default()
        };
        assert!(cache.fits_limits(64, MIB));
        assert!(!cache.too_large_said);
        assert!(!cache.fits_limits(65, 0));
        assert!(cache.too_large_said);
        assert!(!cache.fits_limits(64, MIB + 1), "still refused");
    }

    #[test]
    fn a_server_gets_an_eighth_of_the_memory_for_prompt_beginnings() {
        const GIB: u64 = 1 << 30;
        let cap =
            |total: u64, weights: u64| super::server_prefix_cache_bytes(total, weights) as u64;
        assert_eq!(cap(16 * GIB, 4 * GIB), 2 * GIB);
        assert_eq!(cap(96 * GIB, 20 * GIB), 8 * GIB, "never more than 8 GiB");
        assert_eq!(cap(2 * GIB, GIB / 2), GIB / 2, "never less than 512 MiB");
        assert_eq!(
            cap(16 * GIB, 9 * GIB),
            GIB / 2,
            "a model over half the memory"
        );
        assert_eq!(cap(0, GIB), GIB / 2, "memory size unknown");
        assert_eq!(cap(u64::MAX, u64::MAX), GIB / 2);
    }

    #[test]
    fn a_large_cache_gives_memory_back_when_it_runs_low() {
        let entry = |first: u32, used: u64| super::PrefixEntry {
            tokens: vec![first; 16],
            kv: Vec::new(),
            used,
            bytes: 400 * MIB,
            persisted: false,
        };
        let mut cache = PrefixCache {
            max_entries: 8,
            max_tokens: 1024,
            max_bytes: 2048 * MIB,
            free_memory: Some(|| 1 << 40),
            ..PrefixCache::default()
        };
        cache.entries = vec![entry(1, 1), entry(2, 2), entry(3, 3)];
        cache.evict();
        assert_eq!(cache.entries.len(), 3, "enough free memory: all stay");
        cache.free_memory = Some(|| 0);
        cache.evict();
        assert_eq!(cache.entries.len(), 1, "low memory: back to 512 MiB");
        assert_eq!(cache.entries[0].used, 3, "the newest stays");
        // A cap at or under the default never reads the free memory.
        cache.max_bytes = 512 * MIB;
        cache.free_memory = Some(|| unreachable!());
        cache.entries = vec![entry(1, 1), entry(2, 2)];
        cache.evict();
        assert_eq!(cache.entries.len(), 1);
    }
}

#[cfg(test)]
mod lm_head_padding_tests {
    /// Ollama Gemma 3 12B: the head has one row fewer than the tokenizer (image placeholder). The missing ids get
    /// `-inf` after the soft-cap, so they can never be sampled; a full-size head is left unchanged.
    #[test]
    fn missing_head_rows_become_unproducible() {
        let mut logits = vec![1.0f32, -2.0];
        super::pad_unproducible_logits(&mut logits, 3);
        assert_eq!(logits.len(), 3);
        assert!(logits[2] == f32::NEG_INFINITY);
        let mut full = vec![0.5f32; 3];
        super::pad_unproducible_logits(&mut full, 3);
        assert_eq!(full, vec![0.5; 3]);
    }
}

#[cfg(test)]
mod mrope_tests {
    use super::{
        mrope_apply, rope_apply, InferenceState, RopeSpec, SsmLayerState, SsmTrail, MTP_TAP_MAX,
    };

    fn spec() -> RopeSpec<'static> {
        RopeSpec {
            head_dim: 16,
            rope_dim: 16,
            theta: 10_000.0,
            freq_scale: 1.0,
            factors: None,
            interleaved: false,
            mscale: 1.0,
            yarn: None,
        }
    }

    fn input() -> Vec<f32> {
        (0..32).map(|i| (i as f32 * 0.37).sin()).collect()
    }

    /// NRT-5: with one position on all three axes M-RoPE is ordinary RoPE (text tokens of Qwen2-VL).
    #[test]
    fn equal_positions_are_ordinary_rope() {
        let (mut a, mut b) = (input(), input());
        mrope_apply(&mut a, 2, [7, 7, 7], [2, 3, 3], false, &spec()).unwrap();
        rope_apply(&mut b, 2, 7, &spec()).unwrap();
        assert_eq!(a, b);
    }

    /// Each rotary pair takes the rotation of its own section's axis, in both halves of every head.
    #[test]
    fn sections_pick_their_axis() {
        let p = [3usize, 11, 20];
        let mut got = input();
        mrope_apply(&mut got, 2, p, [2, 3, 3], false, &spec()).unwrap();
        let by_axis: Vec<Vec<f32>> = p
            .iter()
            .map(|&q| {
                let mut v = input();
                rope_apply(&mut v, 2, q, &spec()).unwrap();
                v
            })
            .collect();
        for h in 0..2 {
            for i in 0..8 {
                let axis = if i < 2 {
                    0
                } else if i < 5 {
                    1
                } else {
                    2
                };
                for k in [h * 16 + i, h * 16 + i + 8] {
                    assert_eq!(got[k], by_axis[axis][k], "head {h} pair {i}");
                }
            }
        }
        // Sections that do not cover the rotary pairs are refused (CWE-129).
        assert!(mrope_apply(&mut input(), 2, p, [2, 3, 2], false, &spec()).is_err());
    }

    /// PRC-18 Qwen3-VL interleaved M-RoPE: pair i takes h when i % 3 == 1 and i < 3 * h, w when i % 3 == 2 and
    /// i < 3 * w, t otherwise (Hugging Face `apply_interleaved_mrope`).
    #[test]
    fn interleaved_sections_pick_their_axis() {
        let p = [3usize, 11, 20];
        let mut got = input();
        mrope_apply(&mut got, 2, p, [4, 2, 2], true, &spec()).unwrap();
        let by_axis: Vec<Vec<f32>> = p
            .iter()
            .map(|&q| {
                let mut v = input();
                rope_apply(&mut v, 2, q, &spec()).unwrap();
                v
            })
            .collect();
        // Pairs 0..8 with sections h = 2, w = 2: pair 1, 4 -> h; 2, 5 -> w; 0, 3, 6, 7 -> t.
        let want = [0, 1, 2, 0, 1, 2, 0, 0];
        for h in 0..2 {
            for (i, &axis) in want.iter().enumerate() {
                for k in [h * 16 + i, h * 16 + i + 8] {
                    assert_eq!(got[k], by_axis[axis][k], "head {h} pair {i}");
                }
            }
        }
    }

    /// The text-position shift after a picture is checked arithmetic.
    #[test]
    fn rope_shift_is_checked() {
        let st = InferenceState {
            kv_caches: Vec::new(),
            ssm_states: Vec::new(),
            experts_evaluated: 0,
            experts_skipped: 0,
            tokens_processed: 0,
            gpu_q8_matvecs: 0,
            cpu_matvecs: 0,
            adapter: None,
            rope_shift: -5,
            mrope_block: Some((10, vec![[10, 10, 10], [10, 10, 11]])),
            deepstack_block: None,
            ple: None,
            altup: None,
            gate: None,
            gate_profile: None,
            expert_offload: None,
            width_draft: None,
            route_tap: None,
            ssm_trail: None,
            hidden_tap: None,
            in_chain: false,
        };
        assert_eq!(st.rope_pos(12).unwrap(), 7);
        assert!(st.rope_pos(4).is_err());
        assert_eq!(st.mrope_pos(11), Some([10, 10, 11]));
        assert_eq!(st.mrope_pos(12), None);
        assert_eq!(st.mrope_pos(9), None);
    }

    /// BSL-4 step 2a: the trail records only positions inside its window and layer positions inside the state.
    #[test]
    fn ssm_trail_records_only_inside_its_window() {
        let st = SsmLayerState::new(4, 2, 3).unwrap();
        let mut t = SsmTrail {
            from: 10,
            upto: 12,
            at: Default::default(),
        };
        t.record(9, 0, 2, &st); // before the window
        t.record(12, 0, 2, &st); // the last draft: never needed
        t.record(10, 5, 2, &st); // layer outside the state
        assert!(t.at.is_empty());
        t.record(10, 1, 2, &st);
        t.record(11, 0, 2, &st);
        assert_eq!(t.at.len(), 2);
        assert!(t.at[&10][0].is_none() && t.at[&10][1].is_some());
    }

    /// BSL-4 step 2b: the hidden tap keeps at most `MTP_TAP_MAX` rows, dropping the oldest, and is a no-op when off.
    #[test]
    fn hidden_tap_is_bounded_and_off_by_default() {
        let mut st = InferenceState {
            kv_caches: Vec::new(),
            ssm_states: Vec::new(),
            experts_evaluated: 0,
            experts_skipped: 0,
            tokens_processed: 0,
            gpu_q8_matvecs: 0,
            cpu_matvecs: 0,
            adapter: None,
            rope_shift: 0,
            mrope_block: None,
            deepstack_block: None,
            ple: None,
            altup: None,
            gate: None,
            gate_profile: None,
            expert_offload: None,
            width_draft: None,
            route_tap: None,
            ssm_trail: None,
            hidden_tap: None,
            in_chain: false,
        };
        st.tap_hidden(0, &[1.0]);
        assert!(st.hidden_tap.is_none());
        st.hidden_tap = Some(Default::default());
        for p in 0..MTP_TAP_MAX + 5 {
            st.tap_hidden(p, &[p as f32]);
        }
        let tap = st.hidden_tap.as_ref().unwrap();
        assert_eq!(tap.len(), MTP_TAP_MAX);
        assert_eq!(tap.front().unwrap().0, 5);
    }
}

#[cfg(test)]
mod latent_kv_tests {
    use super::{KvLayerCache, KV_PAGE_TOKENS};
    use crate::kv_store::{push_le, KvStore, RowForm};
    use crate::prefix_disk::{LayerRows, Side};

    /// Token `t`'s row: small values that differ per token and seed.
    fn row(stride: usize, t: usize, seed: usize) -> Vec<f32> {
        (0..stride)
            .map(|i| (((i * 7 + t * 3 + seed * 5) % 97) as f32 - 48.0) * 0.021)
            .collect()
    }

    /// `proto` with rows `from..to` appended.
    fn filled(proto: &KvLayerCache, from: usize, to: usize) -> KvLayerCache {
        let mut c = proto.clone();
        for t in from..to {
            let k = row(c.kv_stride, t, 1);
            if c.is_latent() {
                c.append_latent(&k).unwrap();
            } else {
                c.append(&k, &row(c.kv_stride, t, 2)).unwrap();
            }
        }
        c
    }

    /// Bytes one side holds.
    fn side_bytes(s: &Side) -> usize {
        s.exact.len() + s.cols.iter().map(Vec::len).sum::<usize>()
    }

    /// `f32` bytes of a side's rows, as files from before 2026-12-26 held them.
    fn as_f32_side(rows: &[f32]) -> Side {
        let mut c = Vec::new();
        push_le(&mut c, rows, f32::to_le_bytes);
        Side {
            exact: Vec::new(),
            cols: vec![c],
        }
    }

    /// Every cache kind in every page format: DeepSeek-style latent, 64-value heads, and heads `k8v5` cannot rotate.
    fn caches() -> Vec<KvLayerCache> {
        let mut out = Vec::new();
        for s in [
            KvStore::F32,
            KvStore::F16,
            KvStore::Int8Centered,
            KvStore::K8V5,
        ] {
            out.push(KvLayerCache::new_latent(48, 16, s));
            out.push(KvLayerCache::with_store(128, 64, s));
            out.push(KvLayerCache::with_store(48, 24, s));
        }
        out
    }

    /// NXDB-81: whatever the page format, a prefix that went through its disk form is the same cache: same pages,
    /// same centre, and the same rows after both grow further.
    #[test]
    fn a_prefix_rebuilds_the_same_cache_in_every_format() {
        for proto in caches() {
            for n in [
                5,
                KV_PAGE_TOKENS,
                KV_PAGE_TOKENS * 2 + 3,
                KV_PAGE_TOKENS * 3,
            ] {
                let what = format!("{:?} latent {} n {n}", proto.store(), proto.is_latent());
                let c = filled(&proto, 0, n);
                let out = c.export_prefix(n).expect(&what);
                assert_eq!(out.v.is_none(), proto.is_latent(), "{what}");
                let back = proto.from_prefix(&out, n).expect(&what);
                assert_eq!(back.export_prefix(n).as_ref(), Some(&out), "{what}");
                assert_eq!(back.stored_bytes(), c.stored_bytes(), "{what}");
                assert_eq!((back.seq_len, back.store()), (n, c.store()), "{what}");
                let bits = |c: &KvLayerCache| {
                    c.centre
                        .as_ref()
                        .map(|v| v.iter().map(|x| x.to_bits()).collect::<Vec<_>>())
                };
                assert_eq!(bits(&back), bits(&c), "{what}");
                // The next tokens are quantized around the same centre into the same half-filled page.
                let (a, b) = (filled(&c, n, n + 20), filled(&back, n, n + 20));
                assert_eq!(a.decoded_rows(n + 20), b.decoded_rows(n + 20), "{what}");
                // A shorter prefix of the same cache is its first rows, so files can be chained.
                if n > KV_PAGE_TOKENS {
                    let short = c.export_prefix(KV_PAGE_TOKENS).unwrap();
                    assert_eq!(short.head, out.head, "{what}");
                    assert_eq!(short.k.exact, out.k.exact, "{what}");
                    for (s, l) in short.k.cols.iter().zip(&out.k.cols) {
                        assert!(l.starts_with(s), "{what}");
                    }
                }
            }
        }
    }

    /// NXDB-81: a prefix takes the page format's own bytes per token, once for a latent row.
    #[test]
    fn a_prefix_costs_the_formats_own_bytes() {
        let per_token = |proto: KvLayerCache| {
            let (a, b) = (KV_PAGE_TOKENS * 2, KV_PAGE_TOKENS * 3);
            let c = filled(&proto, 0, b);
            let size = |n: usize| {
                let l = c.export_prefix(n).unwrap();
                side_bytes(&l.k) + l.v.as_ref().map_or(0, side_bytes)
            };
            (size(b) - size(a)) / (b - a)
        };
        // DeepSeek-V2 and V3: 512 latent and 64 rotary values. int8c adds nine 4-byte scales.
        let ds = |s| per_token(KvLayerCache::new_latent(512, 64, s));
        assert_eq!(ds(KvStore::F32), 576 * 4);
        assert_eq!(ds(KvStore::F16), 576 * 2);
        assert_eq!(ds(KvStore::Int8Centered), 576 + 9 * 4);
        // Eight heads of 128 values, keys and values: int8c has 8 scales a side; k8v5 has 8.5 and 6 bits a value.
        let mha = |s| per_token(KvLayerCache::with_store(1024, 128, s));
        assert_eq!(mha(KvStore::F32), 2 * 1024 * 4);
        assert_eq!(mha(KvStore::F16), 2 * 1024 * 2);
        assert_eq!(mha(KvStore::Int8Centered), 2 * (1024 + 8 * 4));
        assert_eq!(mha(KvStore::K8V5), 1024 * 17 / 16 + 1024 * 6 / 8);
    }

    /// NXDB-81: files from before 2026-12-26 (every row as `f32`, a latent row written twice) still give the same
    /// cache, and one whose two latent copies differ is refused (NIST SI-7).
    #[test]
    fn older_prefix_rows_still_load() {
        let n = KV_PAGE_TOKENS * 2 + 3;
        for proto in caches() {
            if !matches!(proto.store(), KvStore::F32 | KvStore::F16) {
                continue;
            }
            let c = filled(&proto, 0, n);
            let mut new = c.export_prefix(n).unwrap();
            let (k, v) = c.decoded_rows(n).unwrap();
            let mut old = LayerRows {
                head: new.head.clone(),
                k: as_f32_side(&k),
                v: Some(as_f32_side(&v)),
            };
            (old.head.latent, old.head.half) = (false, false);
            let back = proto.from_prefix(&old, n).unwrap();
            assert_eq!(back.stored_bytes(), c.stored_bytes(), "halves again");
            assert_eq!(back.export_prefix(n).unwrap(), new);
            if proto.is_latent() {
                old.v.as_mut().unwrap().cols[0][5] ^= 1;
                assert!(proto.from_prefix(&old, n).is_err());
                // The new layout has one side, and says so.
                new.v = Some(new.k.clone());
                assert!(proto.from_prefix(&new, n).is_err());
            }
        }
    }

    /// NXDB-81: an `f16` page widened by a value a half cannot hold keeps that value on disk, and only that page
    /// comes back wide.
    #[test]
    fn a_widened_half_page_keeps_its_values() {
        for proto in [
            KvLayerCache::new_latent(48, 16, KvStore::F16),
            KvLayerCache::with_store(64, 32, KvStore::F16),
        ] {
            let mut c = filled(&proto, 0, KV_PAGE_TOKENS + 2);
            let mut big = row(64, 99, 1);
            big[7] = 70_000.0;
            if c.is_latent() {
                c.append_latent(&big).unwrap();
            } else {
                c.append(&big, &row(64, 99, 2)).unwrap();
            }
            let n = c.seq_len;
            let out = c.export_prefix(n).unwrap();
            assert!(!out.head.half, "one wide page sends the layer out as f32");
            let back = proto.from_prefix(&out, n).unwrap();
            assert_eq!(back.decoded_rows(n), c.decoded_rows(n));
            assert_eq!(back.decoded_rows(n).unwrap().0[(n - 1) * 64 + 7], 70_000.0);
            let forms = |c: &KvLayerCache| c.k_pages.iter().map(|p| p.form()).collect::<Vec<_>>();
            assert_eq!(forms(&back), [RowForm::Half, RowForm::F32]);
        }
    }

    /// NXDB-81: nothing is written for a cache its file could not give back: too few tokens, freed pages, or a
    /// `k8v5` page that was widened.
    #[test]
    fn what_cannot_come_back_is_not_exported() {
        for proto in caches() {
            let c = filled(&proto, 0, 20);
            assert!(c.export_prefix(0).is_none() && c.export_prefix(21).is_none());
            assert!(c.decoded_rows(0).is_none() && c.decoded_rows(21).is_none());
        }
        let mut swa = KvLayerCache::with_store(64, 32, KvStore::F32);
        swa.set_reclaim_window(8);
        let mut swa = filled(&swa, 0, KV_PAGE_TOKENS * 8);
        assert!(swa.reclaim() > 0);
        assert!(swa.export_prefix(KV_PAGE_TOKENS).is_none());
        let mut wide = filled(
            &KvLayerCache::with_store(64, 32, KvStore::K8V5),
            0,
            KV_PAGE_TOKENS + 1,
        );
        wide.append(&[1e30; 64], &row(64, 0, 2)).unwrap();
        assert!(wide.export_prefix(KV_PAGE_TOKENS + 2).is_none());
        assert!(wide.export_prefix(KV_PAGE_TOKENS).is_some(), "page 0 alone");
    }

    /// NXDB-81: rows of another shape, format or scale group, wrong lengths, and numbers no page can hold are
    /// refused with an error, never a panic (CWE-20, CWE-131, CWE-345, CWE-754).
    #[test]
    fn hostile_prefix_rows_are_refused() {
        let n = KV_PAGE_TOKENS * 2;
        let all = caches();
        for (i, proto) in all.iter().enumerate() {
            let good = filled(proto, 0, n).export_prefix(n).unwrap();
            // Only a cache of the same kind and format takes it. (`k8v5` turns a latent cache into an `f16` one.)
            for (j, other) in all.iter().enumerate() {
                let same = other.kv_stride == proto.kv_stride
                    && other.store() == proto.store()
                    && other.is_latent() == proto.is_latent();
                assert_eq!(other.from_prefix(&good, n).is_ok(), same, "{i} into {j}");
            }
            assert!(proto.from_prefix(&good, 0).is_err());
            assert!(proto.from_prefix(&good, n - 1).is_err());
            assert!(proto.from_prefix(&good, n + 1).is_err());
            assert!(proto.from_prefix(&good, usize::MAX).is_err());
            let refused = |f: &dyn Fn(&mut LayerRows)| {
                let mut l = good.clone();
                f(&mut l);
                let r = proto.from_prefix(&l, n);
                assert!(l != good && r.is_err(), "{:?}: {:?}", proto.store(), l.head);
            };
            refused(&|l| l.head.store = "int9".into());
            refused(&|l| l.head.stride += 1);
            refused(&|l| l.head.group += 1);
            refused(&|l| l.head.half = !l.head.half);
            refused(&|l| l.head.latent = !l.head.latent);
            refused(&|l| l.k.cols[0].truncate(3));
            refused(&|l| l.k.cols[0].push(0));
            refused(&|l| l.k.cols.push(Vec::new()));
            refused(&|l| l.k.exact.extend([0; 4]));
            refused(&|l| {
                l.k.cols.pop();
            });
            if good.v.is_some() {
                refused(&|l| l.v = None);
                refused(&|l| l.v.as_mut().unwrap().cols[0].truncate(3));
            }
        }
        // Scales and halves that are not finite numbers, a negative int8 scale, and (compressed latent caches, which
        // never take such a row) a non-finite exact row.
        let latent = |s| KvLayerCache::new_latent(48, 16, s);
        let spoil = |proto: &KvLayerCache, value: bool, col: usize, bytes: &[u8]| {
            let mut l = filled(proto, 0, n).export_prefix(n).unwrap();
            let side = if value {
                l.v.as_mut().unwrap()
            } else {
                &mut l.k
            };
            side.cols[col][..bytes.len()].copy_from_slice(bytes);
            proto.from_prefix(&l, n).is_err()
        };
        for bad in [f32::NAN, f32::INFINITY, -1.0] {
            assert!(spoil(
                &latent(KvStore::Int8Centered),
                false,
                1,
                &bad.to_le_bytes()
            ));
        }
        let nan = 0x7e00u16.to_le_bytes();
        assert!(spoil(&latent(KvStore::F16), false, 0, &nan));
        let rotated = KvLayerCache::with_store(128, 64, KvStore::K8V5);
        assert!(spoil(&rotated, false, 1, &nan));
        assert!(spoil(&rotated, true, 2, &nan) && spoil(&rotated, true, 3, &nan));
        let proto = latent(KvStore::Int8Centered);
        let mut l = filled(&proto, 0, n).export_prefix(n).unwrap();
        l.k.exact[..4].copy_from_slice(&f32::NAN.to_le_bytes());
        assert!(proto.from_prefix(&l, n).is_err());
    }
}

/// BML-13: prompts longer than one ordinary batch in one pass, and models that count as larger than half the memory.
#[cfg(test)]
mod long_pass_tests {
    use super::{BatchToken, NexusEngine, Result};
    use crate::ordered_reader::ReaderSnapshot;
    use crate::prompt_blocks::PassRule;
    use crate::request_cancel::CancelGuard;
    use nexus_ollama::{
        build_synthetic_deepseek2_gguf, build_synthetic_packed_moe_gguf,
        build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy,
    };

    /// Longer than the 128 items that a pass over several sequences may have.
    const LONG: usize = 300;

    /// Token `i` of the test prompt, inside the 128-word vocabulary of the synthetic models.
    fn token(i: usize) -> u32 {
        1 + (i * 37 % 120) as u32
    }

    /// The first `n` tokens of the prompt for the sequence `state`, as one batch.
    fn items(state: usize, n: usize) -> Vec<BatchToken> {
        (0..n)
            .map(|pos| BatchToken {
                state,
                token: token(pos),
                pos,
                want_logits: true,
            })
            .collect()
    }

    /// A small model without experts, one with experts, and one shaped like DeepSeek-V3.
    fn engine(kind: &str, test: &str) -> NexusEngine {
        let dir = std::env::temp_dir().join(format!(
            "nexus-long-pass-{test}-{kind}-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let (gguf, out) = (dir.join("m.gguf"), dir.join("m.nexus"));
        match kind {
            "dense" => build_synthetic_transformer_gguf(&gguf),
            "experts" => build_synthetic_packed_moe_gguf(&gguf),
            _ => build_synthetic_deepseek2_gguf(&gguf, true),
        }
        .unwrap();
        let options = CompileOptions {
            policy: QuantPolicy::Q8_0,
            group_size: 32,
            verify_digest: false,
        };
        compile_gguf(&gguf, &out, &options).unwrap();
        let engine = NexusEngine::load(&out, None).unwrap();
        // The mapping keeps the file alive on Linux; elsewhere the folder stays until the next clean-up.
        let _ = std::fs::remove_dir_all(dir);
        engine
    }

    /// The same model as if its weights were larger than half the memory.
    fn from_disk(engine: NexusEngine) -> NexusEngine {
        let rule = PassRule::new(2, 2, 0, 0, false, None);
        assert!(rule.from_disk && engine.pass_rule.set(rule).is_ok());
        engine
    }

    /// Logits of the first `n` tokens of the prompt, read one at a time.
    fn one_at_a_time(engine: &NexusEngine, n: usize) -> Vec<Vec<f32>> {
        let mut state = engine.new_state().unwrap();
        (0..n)
            .map(|pos| engine.forward_token(token(pos), pos, &mut state).unwrap())
            .collect()
    }

    /// Logits of the first `n` tokens of the prompt, read in one pass.
    fn in_one_pass(engine: &NexusEngine, n: usize) -> Result<Vec<Vec<f32>>> {
        let mut state = engine.new_state()?;
        let out = engine.forward_batch(&mut [&mut state], &items(0, n))?;
        Ok(out.into_iter().map(|logits| logits.unwrap()).collect())
    }

    #[test]
    fn one_long_pass_gives_the_bits_of_single_tokens() {
        for kind in ["dense", "experts", "deepseek"] {
            let small = engine(kind, "small");
            let want = one_at_a_time(&small, LONG);
            assert_eq!(small.ordered_reader_stats(), None, "{kind}: fits in memory");

            let large = from_disk(engine(kind, "large"));
            assert!(in_one_pass(&large, LONG).unwrap() == want, "{kind}");
            // On Linux the next layers were read ahead without a switch; elsewhere the reader waits for its switch.
            let after_pass = large.ordered_reader_stats();
            assert_eq!(after_pass.is_some(), cfg!(target_os = "linux"), "{kind}");
            let jobs = |s: ReaderSnapshot| s.jobs_submitted + s.jobs_dropped_full;
            assert!(
                after_pass.is_none_or(|s| jobs(s) > 0),
                "{kind}: {after_pass:?}"
            );

            assert!(one_at_a_time(&large, LONG) == want, "{kind}: reading ahead");
            let after_all = large.ordered_reader_stats();
            assert!(
                after_all.map(jobs) >= after_pass.map(|s| jobs(s) + 1),
                "{kind}"
            );
        }
    }

    #[test]
    fn long_passes_are_bounded_and_only_for_one_sequence() {
        let engine = engine("dense", "bounds");
        assert!(in_one_pass(&engine, crate::MAX_PROMPT_BLOCK + 1).is_err());
        let (mut a, mut b) = (engine.new_state().unwrap(), engine.new_state().unwrap());
        let mut both = items(0, crate::MAX_BATCH_ITEMS);
        both.extend(items(1, 1));
        assert!(engine.forward_batch(&mut [&mut a, &mut b], &both).is_err());
        // Nothing was written for the refused batch, so the same sequences still take one of the right size.
        both.remove(crate::MAX_BATCH_ITEMS - 1);
        assert!(engine.forward_batch(&mut [&mut a, &mut b], &both).is_ok());
    }

    #[test]
    fn a_client_that_has_gone_stops_a_slow_pass_between_two_layers() {
        let engine_in_memory = engine("dense", "gone");
        let engine_from_disk = from_disk(engine("dense", "gone-disk"));
        let _gone = CancelGuard::set(|| true);
        // Short passes finish, also the ones that check a few drafted tokens of a model from the disk.
        assert!(in_one_pass(&engine_in_memory, crate::MAX_BATCH_ITEMS).is_ok());
        assert!(in_one_pass(&engine_from_disk, super::BML3_SHORT_CHAIN_MAX).is_ok());
        for (engine, n) in [(&engine_in_memory, LONG), (&engine_from_disk, 9)] {
            let error = in_one_pass(engine, n).unwrap_err().to_string();
            assert!(error.contains("client-disconnected"), "{error}");
        }
    }
}
